//! Rtl* / LdrRes* / Nls* de ntdll (sin prefijo Nt) — en ld-gnu-coledll, no cole-ntsup.

use crate::types::ColeHandle;
use core::ffi::c_void;
use core::ptr;

// Win64 UNICODE_STRING / STRING (ANSI)
#[repr(C)]
pub struct UnicodeString {
    pub length: u16,        // bytes
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

#[repr(C)]
pub struct AnsiString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut i8,
}

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_INVALID_PARAMETER: i32 = -1073741811; // 0xC000000D
pub const STATUS_NO_MEMORY: i32 = -1073741801; // 0xC0000017
pub const STATUS_BUFFER_OVERFLOW: i32 = -2147483643; // 0x80000005
pub const STATUS_RESOURCE_NAME_NOT_FOUND: i32 = -1073741511; // 0xC000008B approx use NOT_FOUND
pub const STATUS_NOT_FOUND: i32 = -1073741275; // 0xC0000225

/// NLS: 0 = no es code page multibyte “DBCS system”. Export de datos.
#[unsafe(no_mangle)]
pub static mut NlsMbCodePageTag: u8 = 0;

#[unsafe(no_mangle)]
pub static mut NlsMbOemCodePageTag: u8 = 0;

unsafe extern "C" {
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn memcpy(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void;
}

// ---------------------------------------------------------------------------
// Init / Free strings
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlInitUnicodeString(dest: *mut UnicodeString, src: *const u16) {
    if dest.is_null() {
        return;
    }
    if src.is_null() {
        (*dest).length = 0;
        (*dest).maximum_length = 0;
        (*dest).buffer = ptr::null_mut();
        return;
    }
    let mut n = 0usize;
    while *src.add(n) != 0 {
        n += 1;
        if n > 0x7FFE {
            break;
        }
    }
    (*dest).length = (n * 2) as u16;
    (*dest).maximum_length = (*dest).length.saturating_add(2);
    (*dest).buffer = src as *mut u16;
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlInitAnsiString(dest: *mut AnsiString, src: *const i8) {
    if dest.is_null() {
        return;
    }
    if src.is_null() {
        (*dest).length = 0;
        (*dest).maximum_length = 0;
        (*dest).buffer = ptr::null_mut();
        return;
    }
    let mut n = 0usize;
    while *src.add(n) != 0 {
        n += 1;
        if n > 0xFFFE {
            break;
        }
    }
    (*dest).length = n as u16;
    (*dest).maximum_length = (*dest).length.saturating_add(1);
    (*dest).buffer = src as *mut i8;
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlFreeUnicodeString(s: *mut UnicodeString) {
    if s.is_null() {
        return;
    }
    if !(*s).buffer.is_null() {
        free((*s).buffer as *mut c_void);
        (*s).buffer = ptr::null_mut();
    }
    (*s).length = 0;
    (*s).maximum_length = 0;
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlFreeAnsiString(s: *mut AnsiString) {
    if s.is_null() {
        return;
    }
    if !(*s).buffer.is_null() {
        free((*s).buffer as *mut c_void);
        (*s).buffer = ptr::null_mut();
    }
    (*s).length = 0;
    (*s).maximum_length = 0;
}
}

// ---------------------------------------------------------------------------
// Convert
// ---------------------------------------------------------------------------

// allocate_dest != 0 → malloc buffer en dest
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlUnicodeStringToAnsiString(
    dest: *mut AnsiString,
    src: *const UnicodeString,
    allocate_dest: i32,
) -> i32 {
    if dest.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let nchars = ((*src).length / 2) as usize;
    let need = nchars + 1;
    let buf: *mut i8;
    if allocate_dest != 0 {
        buf = malloc(need) as *mut i8;
        if buf.is_null() {
            return STATUS_NO_MEMORY;
        }
        (*dest).buffer = buf;
        (*dest).maximum_length = need as u16;
    } else {
        if (*dest).buffer.is_null() || ((*dest).maximum_length as usize) < need {
            return STATUS_BUFFER_OVERFLOW;
        }
        buf = (*dest).buffer;
    }
    if !(*src).buffer.is_null() {
        for i in 0..nchars {
            let w = *(*src).buffer.add(i);
            *buf.add(i) = if w < 128 { w as i8 } else { b'?' as i8 };
        }
    }
    *buf.add(nchars) = 0;
    (*dest).length = nchars as u16;
    STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlAnsiStringToUnicodeString(
    dest: *mut UnicodeString,
    src: *const AnsiString,
    allocate_dest: i32,
) -> i32 {
    if dest.is_null() || src.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let nchars = (*src).length as usize;
    let need_bytes = (nchars + 1) * 2;
    let buf: *mut u16;
    if allocate_dest != 0 {
        buf = malloc(need_bytes) as *mut u16;
        if buf.is_null() {
            return STATUS_NO_MEMORY;
        }
        (*dest).buffer = buf;
        (*dest).maximum_length = need_bytes as u16;
    } else {
        if (*dest).buffer.is_null() || ((*dest).maximum_length as usize) < need_bytes {
            return STATUS_BUFFER_OVERFLOW;
        }
        buf = (*dest).buffer;
    }
    if !(*src).buffer.is_null() {
        for i in 0..nchars {
            *buf.add(i) = (*(*src).buffer.add(i)) as u8 as u16;
        }
    }
    *buf.add(nchars) = 0;
    (*dest).length = (nchars * 2) as u16;
    STATUS_SUCCESS
}
}

// ---------------------------------------------------------------------------
// Heap
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlAllocateHeap(
    heap: ColeHandle,
    flags: u32,
    size: usize,
) -> *mut c_void {
    crate::gnu_bridge::gnu_k32_heap_alloc(heap, flags, size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlFreeHeap(
    heap: ColeHandle,
    flags: u32,
    ptr_: *mut c_void,
) -> u8 {
    // gnu returns i32 BOOL
    crate::gnu_bridge::gnu_k32_heap_free(heap, flags, ptr_) as u8
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlReAllocateHeap(
    heap: ColeHandle,
    flags: u32,
    ptr_: *mut c_void,
    size: usize,
) -> *mut c_void {
    crate::gnu_bridge::gnu_k32_heap_realloc(heap, flags, ptr_, size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlSizeHeap(
    heap: ColeHandle,
    flags: u32,
    ptr_: *mut c_void,
) -> usize {
    let _ = (heap, flags);
    // Prefer heap block header if ColeHeap
    crate::gnu_bridge::gnu_k32_heap_size(heap, flags, ptr_)
}
}

