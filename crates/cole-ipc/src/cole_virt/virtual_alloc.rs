//! KERNEL32 — Virtual* extras, FLS, SRWLock, ConditionVariable, InitOnce (bloque 9).

use crate::types::{set_last_error, ColeHandle, ColeCriticalSection};
use crate::SyncCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

unsafe extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    fn mlock(addr: *const c_void, len: usize) -> i32;
    fn munlock(addr: *const c_void, len: usize) -> i32;
    fn sysconf(name: i32) -> i64;
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn pthread_rwlock_init(l: *mut RwLock, a: *const c_void) -> i32;
    fn pthread_rwlock_destroy(l: *mut RwLock) -> i32;
    fn pthread_rwlock_rdlock(l: *mut RwLock) -> i32;
    fn pthread_rwlock_wrlock(l: *mut RwLock) -> i32;
    fn pthread_rwlock_tryrdlock(l: *mut RwLock) -> i32;
    fn pthread_rwlock_trywrlock(l: *mut RwLock) -> i32;
    fn pthread_rwlock_unlock(l: *mut RwLock) -> i32;
    fn pthread_cond_init(c: *mut Cond, a: *const c_void) -> i32;
    fn pthread_cond_destroy(c: *mut Cond) -> i32;
    fn pthread_cond_wait(c: *mut Cond, m: *mut Mutex) -> i32;
    fn pthread_cond_timedwait(c: *mut Cond, m: *mut Mutex, t: *const Timespec) -> i32;
    fn pthread_cond_signal(c: *mut Cond) -> i32;
    fn pthread_cond_broadcast(c: *mut Cond) -> i32;
    fn pthread_mutex_init(m: *mut Mutex, a: *const c_void) -> i32;
    fn pthread_mutex_lock(m: *mut Mutex) -> i32;
    fn pthread_mutex_unlock(m: *mut Mutex) -> i32;
    fn clock_gettime(clk: i32, ts: *mut Timespec) -> i32;
}

const PROT_NONE: i32 = 0;
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FAILED: usize = !0usize;
const _SC_PAGESIZE: i32 = 30;

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_HANDLE: u32 = 6;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_DECOMMIT: u32 = 0x4000;

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

#[repr(C)]
struct RwLock {
    data: [u8; 56],
}
#[repr(C)]
struct Cond {
    data: [u8; 48],
}
#[repr(C)]
struct Mutex {
    data: [u8; 40],
}
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

fn win_prot_to_posix(prot: u32) -> i32 {
    let mut p = PROT_NONE;
    if prot & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE) != 0 {
        p |= PROT_READ;
    }
    if prot & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE) != 0 {
        p |= PROT_WRITE;
    }
    if prot & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE) != 0 {
        p |= PROT_EXEC;
    }
    if p == PROT_NONE && prot == PAGE_NOACCESS {
        return PROT_NONE;
    }
    if p == PROT_NONE {
        p = PROT_READ | PROT_WRITE;
    }
    p
}

// ---------------------------------------------------------------------------
// VirtualAllocEx / ProtectEx / QueryEx / Lock
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualAllocEx(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> *mut c_void {
    crate::log::cole_trace_api("VirtualAllocEx");
    crate::cole_ipc::remote_virtual_alloc(process, address, size, alloc_type, protect)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualProtectEx(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("VirtualProtectEx");
    crate::cole_ipc::remote_virtual_protect(process, address, size, new_protect, old_protect)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualQueryEx(
    process: ColeHandle,
    address: *const c_void,
    buffer: *mut c_void,
    length: usize,
) -> usize {
    crate::log::cole_trace_api("VirtualQueryEx");
    crate::cole_ipc::remote_virtual_query(process, address, buffer, length)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualLock(address: *const c_void, size: usize) -> i32 {
    crate::log::cole_trace_api("VirtualLock");
    if mlock(address, size) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualUnlock(address: *const c_void, size: usize) -> i32 {
    crate::log::cole_trace_api("VirtualUnlock");
    if munlock(address, size) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlushInstructionCache(
    _process: ColeHandle,
    _base: *const c_void,
    _size: usize,
) -> i32 {
    crate::log::cole_trace_api("FlushInstructionCache");
    // x86_64 coherent I/D cache for user self-mod typically OK; still serialize
    core::arch::asm!("mfence", options(nostack, preserves_flags));
    1
}
}

// ---------------------------------------------------------------------------
// FLS (Fiber Local Storage) — proceso global slots + per-tid values simplified
// ---------------------------------------------------------------------------

const FLS_MAX: usize = 256;
const TID_SLOTS: usize = 4096;

#[derive(Copy, Clone)]
struct FlsSlot {
    used: bool,
    callback: usize, // optional
}

static FLS_META: SyncCell<[FlsSlot; FLS_MAX]> = SyncCell::new(
    [FlsSlot {
        used: false,
        callback: 0,
    }; FLS_MAX],
);

// values[tid % TID_SLOTS][slot]
static FLS_VALS: SyncCell<[[*mut c_void; FLS_MAX]; TID_SLOTS]> =
    SyncCell::new([[ptr::null_mut(); FLS_MAX]; TID_SLOTS]);

fn tid_slot() -> usize {
    unsafe {
        unsafe extern "C" {
            fn gettid() -> i32;
        }
        (gettid() as usize) % TID_SLOTS
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlsAlloc(callback: usize) -> u32 {
    crate::log::cole_trace_api("FlsAlloc");
    let m = &mut *FLS_META.get();
    for i in 0..FLS_MAX {
        if !m[i].used {
            m[i].used = true;
            m[i].callback = callback;
            return i as u32;
        }
    }
    set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    0xFFFF_FFFF
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlsFree(index: u32) -> i32 {
    crate::log::cole_trace_api("FlsFree");
    if index as usize >= FLS_MAX {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let m = &mut *FLS_META.get();
    if !m[index as usize].used {
        return 0;
    }
    // callback on free if set
    let cb = m[index as usize].callback;
    if cb != 0 {
        let v = FlsGetValue(index);
        if !v.is_null() {
            type Cb = cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void));
            let f: Cb = core::mem::transmute(cb);
            f(v);
        }
    }
    m[index as usize].used = false;
    m[index as usize].callback = 0;
    let vals = &mut *FLS_VALS.get();
    for t in 0..TID_SLOTS {
        vals[t][index as usize] = ptr::null_mut();
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlsGetValue(index: u32) -> *mut c_void {
    if index as usize >= FLS_MAX {
        return ptr::null_mut();
    }
    let vals = &*FLS_VALS.get();
    vals[tid_slot()][index as usize]
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlsSetValue(index: u32, data: *mut c_void) -> i32 {
    if index as usize >= FLS_MAX {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let vals = &mut *FLS_VALS.get();
    vals[tid_slot()][index as usize] = data;
    1
}
}

// ---------------------------------------------------------------------------
// SRWLock
// ---------------------------------------------------------------------------

/// Opaque: we store pthread_rwlock inside the pointer-sized SRWLOCK (pointer to heap lock)
/// Win SRWLOCK is PVOID-sized. We use bit pattern: heap pointer.
#[repr(C)]
pub struct SrwLock {
    pub ptr: usize,
}

fn srw_get(lock: *mut SrwLock) -> *mut RwLock {
    if lock.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        let p = (*lock).ptr;
        if p == 0 {
            let r = malloc(core::mem::size_of::<RwLock>()) as *mut RwLock;
            if r.is_null() {
                return ptr::null_mut();
            }
            ptr::write_bytes(r as *mut u8, 0, core::mem::size_of::<RwLock>());
            pthread_rwlock_init(r, ptr::null());
            match (&*(&(*lock).ptr as *const usize as *const AtomicUsize))
                .compare_exchange(0, r as usize, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => r,
                Err(existing) => {
                    pthread_rwlock_destroy(r);
                    free(r as *mut c_void);
                    existing as *mut RwLock
                }
            }
        } else {
            p as *mut RwLock
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitializeSRWLock(lock: *mut SrwLock) {
    crate::log::cole_trace_api("InitializeSRWLock");
    if lock.is_null() {
        return;
    }
    (*lock).ptr = 0;
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AcquireSRWLockExclusive(lock: *mut SrwLock) {
    crate::log::cole_trace_api("AcquireSRWLockExclusive");
    let r = srw_get(lock);
    if !r.is_null() {
        pthread_rwlock_wrlock(r);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AcquireSRWLockShared(lock: *mut SrwLock) {
    crate::log::cole_trace_api("AcquireSRWLockShared");
    let r = srw_get(lock);
    if !r.is_null() {
        pthread_rwlock_rdlock(r);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReleaseSRWLockExclusive(lock: *mut SrwLock) {
    crate::log::cole_trace_api("ReleaseSRWLockExclusive");
    let r = srw_get(lock);
    if !r.is_null() {
        pthread_rwlock_unlock(r);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReleaseSRWLockShared(lock: *mut SrwLock) {
    crate::log::cole_trace_api("ReleaseSRWLockShared");
    let r = srw_get(lock);
    if !r.is_null() {
        pthread_rwlock_unlock(r);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TryAcquireSRWLockExclusive(lock: *mut SrwLock) -> u8 {
    crate::log::cole_trace_api("TryAcquireSRWLockExclusive");
    let r = srw_get(lock);
    if r.is_null() {
        return 0;
    }
    if pthread_rwlock_trywrlock(r) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TryAcquireSRWLockShared(lock: *mut SrwLock) -> u8 {
    crate::log::cole_trace_api("TryAcquireSRWLockShared");
    let r = srw_get(lock);
    if r.is_null() {
        return 0;
    }
    if pthread_rwlock_tryrdlock(r) == 0 {
        1
    } else {
        0
    }
}
}

// ---------------------------------------------------------------------------
// ConditionVariable
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct ConditionVariable {
    pub ptr: usize,
}

struct CondBox {
    cond: Cond,
    mutex: Mutex, // used only for SleepConditionVariableSRW path pairing
}

