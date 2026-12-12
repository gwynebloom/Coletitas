// Asignador sobre ColeHostVtable (malloc/free/calloc/realloc) con respaldo mmap
// + registro de tamaños para malloc_usable_size / HeapSize y builtins de memoria.
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};
use crate::syscall::mem_proc::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, mmap, munmap};
use crate::types::SyncCell;

#[cfg(target_pointer_width = "64")]
const MMAP_MAGIC: usize = 0x434F_4C45_4D4D_4150;
#[cfg(target_pointer_width = "32")]
const MMAP_MAGIC: usize = 0x434F_4C45;
const MMAP_HEADER_SIZE: usize = 16;

#[repr(C)]
struct MmapHeader {
    magic: usize,
    total_size: usize,
}

pub unsafe fn mmap_alloc(size: usize) -> *mut c_void {
    let req = size.max(1);
    let total = (req + MMAP_HEADER_SIZE + 4095) & !4095;
    let p = mmap(core::ptr::null_mut(), total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if p.is_null() || (p as usize) == usize::MAX {
        return core::ptr::null_mut();
    }
    let hdr = p as *mut MmapHeader;
    (*hdr).magic = MMAP_MAGIC;
    (*hdr).total_size = total;
    (p as *mut u8).add(MMAP_HEADER_SIZE) as *mut c_void
}

pub unsafe fn mmap_free(ptr: *mut c_void) {
    if ptr.is_null() || (ptr as usize) < 4096 {
        return;
    }
    let raw = (ptr as *mut u8).sub(MMAP_HEADER_SIZE);
    let hdr = raw as *const MmapHeader;
    if (*hdr).magic == MMAP_MAGIC {
        let total = (*hdr).total_size;
        let _ = munmap(raw as *mut c_void, total);
    }
}

pub unsafe fn mmap_calloc(nmemb: usize, size: usize) -> *mut c_void {
    let total = nmemb.saturating_mul(size);
    mmap_alloc(total)
}

pub unsafe fn mmap_realloc(ptr: *mut c_void, new_size: usize) -> *mut c_void {
    if ptr.is_null() {
        return mmap_alloc(new_size);
    }
    if new_size == 0 {
        mmap_free(ptr);
        return core::ptr::null_mut();
    }
    let raw = (ptr as *mut u8).sub(MMAP_HEADER_SIZE);
    let hdr = raw as *const MmapHeader;
    if (*hdr).magic == MMAP_MAGIC {
        let old_usable = (*hdr).total_size.saturating_sub(MMAP_HEADER_SIZE);
        if new_size <= old_usable {
            return ptr;
        }
        let next = mmap_alloc(new_size);
        if !next.is_null() {
            core::ptr::copy_nonoverlapping(ptr as *const u8, next as *mut u8, old_usable.min(new_size));
            mmap_free(ptr);
        }
        return next;
    }
    let next = mmap_alloc(new_size);
    if !next.is_null() {
        core::ptr::copy_nonoverlapping(ptr as *const u8, next as *mut u8, new_size);
    }
    next
}

// Tabla de tamaños para soportar malloc_usable_size / HeapSize sin depender de glibc
const SIZE_TABLE_CAP: usize = 8192;
static SIZE_LOCK: AtomicU32 = AtomicU32::new(0);
#[derive(Copy, Clone)]
struct SizeEntry {
    ptr: usize,
    size: usize,
}
static SIZE_TABLE: SyncCell<[SizeEntry; SIZE_TABLE_CAP]> =
    SyncCell::new([SizeEntry { ptr: 0, size: 0 }; SIZE_TABLE_CAP]);

#[inline]
unsafe fn size_lock() {
    while SIZE_LOCK.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
}

#[inline]
unsafe fn size_unlock() {
    SIZE_LOCK.store(0, Ordering::Release);
}

pub unsafe fn record_alloc_size(ptr: *mut c_void, size: usize) {
    if ptr.is_null() {
        return;
    }
    size_lock();
    let tbl = &mut *SIZE_TABLE.get();
    let addr = ptr as usize;
    let start = (addr >> 4) % SIZE_TABLE_CAP;
    for i in 0..64 {
        let idx = (start + i) % SIZE_TABLE_CAP;
        if tbl[idx].ptr == 0 || tbl[idx].ptr == addr {
            tbl[idx] = SizeEntry { ptr: addr, size };
            break;
        }
    }
    size_unlock();
}

pub unsafe fn remove_alloc_size(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }
    size_lock();
    let tbl = &mut *SIZE_TABLE.get();
    let addr = ptr as usize;
    let start = (addr >> 4) % SIZE_TABLE_CAP;
    for i in 0..64 {
        let idx = (start + i) % SIZE_TABLE_CAP;
        if tbl[idx].ptr == addr {
            tbl[idx].ptr = 0;
            tbl[idx].size = 0;
            break;
        }
    }
    size_unlock();
}

pub unsafe fn lookup_alloc_size(ptr: *mut c_void) -> usize {
    if ptr.is_null() {
        return 0;
    }
    size_lock();
    let tbl = &*SIZE_TABLE.get();
    let addr = ptr as usize;
    let start = (addr >> 4) % SIZE_TABLE_CAP;
    let mut found = 0usize;
    for i in 0..64 {
        let idx = (start + i) % SIZE_TABLE_CAP;
        if tbl[idx].ptr == addr {
            found = tbl[idx].size;
            break;
        }
    }
    size_unlock();
    if found == 0 {
        // Verificar si tiene cabecera mmap
        if addr >= 4096 {
            let raw = (ptr as *mut u8).sub(MMAP_HEADER_SIZE);
            let hdr = raw as *const MmapHeader;
            if (*hdr).magic == MMAP_MAGIC {
                return (*hdr).total_size.saturating_sub(MMAP_HEADER_SIZE);
            }
        }
    }
    found
}

#[inline(always)]
pub unsafe fn host_malloc(size: usize) -> *mut c_void {
    let p = (crate::vtable::host_vtable().malloc)(size.max(1));
    if !p.is_null() {
        record_alloc_size(p, size);
    }
    p
}

#[inline(always)]
pub unsafe fn host_calloc(nmemb: usize, size: usize) -> *mut c_void {
    let total = nmemb.saturating_mul(size);
    let p = (crate::vtable::host_vtable().calloc)(nmemb.max(1), size.max(1));
    if !p.is_null() {
        record_alloc_size(p, total);
    }
    p
}

#[inline(always)]
pub unsafe fn host_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    if !ptr.is_null() {
        remove_alloc_size(ptr);
    }
    let p = (crate::vtable::host_vtable().realloc)(ptr, size.max(1));
    if !p.is_null() {
        record_alloc_size(p, size);
    }
    p
}

#[inline(always)]
pub unsafe fn host_free(ptr: *mut c_void) {
    if !ptr.is_null() {
        remove_alloc_size(ptr);
        (crate::vtable::host_vtable().free)(ptr);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    let d = dst as *mut u8;
    let s = src as *const u8;
    let mut i = 0usize;
    while i < n {
        *d.add(i) = *s.add(i);
        i += 1;
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    let d = dst as *mut u8;
    let s = src as *const u8;
    if (d as usize) < (s as usize) {
        let mut i = 0usize;
        while i < n {
            *d.add(i) = *s.add(i);
            i += 1;
        }
    } else if (d as usize) > (s as usize) {
        let mut i = n;
        while i > 0 {
            i -= 1;
            *d.add(i) = *s.add(i);
        }
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memset(dst: *mut c_void, c: i32, n: usize) -> *mut c_void {
    let d = dst as *mut u8;
    let b = c as u8;
    let mut i = 0usize;
    while i < n {
        *d.add(i) = b;
        i += 1;
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcmp(s1: *const c_void, s2: *const c_void, n: usize) -> i32 {
    let a = s1 as *const u8;
    let b = s2 as *const u8;
    let mut i = 0usize;
    while i < n {
        let x = *a.add(i);
        let y = *b.add(i);
        if x != y {
            return (x as i32) - (y as i32);
        }
        i += 1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn bcmp(s1: *const c_void, s2: *const c_void, n: usize) -> i32 {
    memcmp(s1, s2, n)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn strlen(s: *const u8) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while *s.add(i) != 0 {
        i += 1;
    }
    i
}
