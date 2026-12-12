//! Rtl* / LdrRes* / Nls* de ntdll (sin prefijo Nt) — en ld-gnu-coledll, no cole-ntsup.

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use cole_sys::types::ColeHandle;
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
    crate::k32_ntdll::gnu_k32_heap_alloc(heap, flags, size)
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
    crate::k32_ntdll::gnu_k32_heap_free(heap, flags, ptr_) as u8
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
    crate::k32_ntdll::gnu_k32_heap_realloc(heap, flags, ptr_, size)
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
    crate::k32_ntdll::gnu_k32_heap_size(heap, flags, ptr_)
}
}

// ---------------------------------------------------------------------------
// LdrResSearchResource — búsqueda de recurso en PE
// ---------------------------------------------------------------------------

// LdrResSearchResource — recorre el directorio de recursos PE (.rsrc).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrResSearchResource(
    base: *mut c_void,
    paths: *const *const u16,
    npaths: u32,
    flags: u32,
    resource: *mut *mut c_void,
    size: *mut u32,
    _a: *mut c_void,
    _b: *mut c_void,
) -> i32 {
    let _ = flags;
    if base.is_null() || paths.is_null() || npaths == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if !resource.is_null() {
        *resource = ptr::null_mut();
    }
    if !size.is_null() {
        *size = 0;
    }

    let base_u = (base as usize) & !3usize;
    let dos_e_lfanew = *((base_u + 0x3C) as *const u32) as usize;
    let pe = base_u + dos_e_lfanew;
    if *((pe as *const u32)) != 0x0000_4550 {
        return STATUS_INVALID_PARAMETER;
    }
    // PE32+ optional header magic at pe+0x18 → 0x20B
    let magic = *((pe + 0x18) as *const u16);
    let data_dir_off = if magic == 0x20B {
        pe + 0x18 + 0x70 // DataDirectory[0] for PE32+
    } else {
        pe + 0x18 + 0x60
    };
    // Resource dir is index 2
    let rva = *((data_dir_off + 2 * 8) as *const u32) as usize;
    let rsz = *((data_dir_off + 2 * 8 + 4) as *const u32) as usize;
    if rva == 0 || rsz == 0 {
        return STATUS_RESOURCE_NAME_NOT_FOUND;
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Dir {
        characteristics: u32,
        time: u32,
        major: u16,
        minor: u16,
        nname: u16,
        nid: u16,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Entry {
        name_or_id: u32,
        offset: u32,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct DataEntry {
        rva: u32,
        size: u32,
        codepage: u32,
        reserved: u32,
    }

    unsafe fn walk_level(
        root: usize,
        dir_rva: usize,
        path_idx: u32,
        npaths: u32,
        paths: *const *const u16,
        base_u: usize,
    ) -> Option<(usize, u32)> {
        let dir = (root + dir_rva) as *const Dir;
        let n = (*dir).nname as u32 + (*dir).nid as u32;
        let entries = (root + dir_rva + core::mem::size_of::<Dir>()) as *const Entry;
        let want = if path_idx < npaths {
            *paths.add(path_idx as usize)
        } else {
            ptr::null()
        };
        for pass in 0..2 {
          if pass == 1 && path_idx < 2 {
              break;
          }
          for i in 0..n {
            let e = *entries.add(i as usize);
            let is_string = (e.name_or_id & 0x8000_0000) != 0;
            let id = e.name_or_id & 0x7FFF_FFFF;
            if pass == 0 && path_idx < npaths && !res_id_match(is_string, id, want) {
                if !want.is_null() {
                    continue;
                }
            }
            let off = e.offset & 0x7FFF_FFFF;
            let is_dir = (e.offset & 0x8000_0000) != 0;
            if is_dir {
                if path_idx + 1 < npaths {
                    if let Some(x) = walk_level(root, off as usize, path_idx + 1, npaths, paths, base_u) {
                        return Some(x);
                    }
                } else {
                    // última ruta: bajar al primer data entry
                    if let Some(x) = walk_level(root, off as usize, path_idx + 1, path_idx + 2, paths, base_u) {
                        return Some(x);
                    }
                }
            } else {
                let de = (root + off as usize) as *const DataEntry;
                let data_rva = (*de).rva as usize;
                let data_sz = (*de).size;
                return Some((base_u + data_rva, data_sz));
            }
          }
        }
        None
    }

    let root = base_u + rva;
    match walk_level(root, 0, 0, npaths, paths, base_u) {
        Some((addr, sz)) => {
            if !resource.is_null() {
                *resource = addr as *mut c_void;
            }
            if !size.is_null() {
                *size = sz;
            }
            STATUS_SUCCESS
        }
        None => STATUS_RESOURCE_NAME_NOT_FOUND,
    }
}
}

// helpers used above
fn res_id_match(entry_name_is_string: bool, entry_id: u32, want: *const u16) -> bool {
    if want.is_null() {
        return true;
    }
    if is_intresource(want) {
        !entry_name_is_string && entry_id == (want as usize as u32)
    } else {
        false
    }
}

fn is_intresource(p: *const u16) -> bool {
    (p as usize) < 0x10000
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlCaptureStackBackTrace(
    frames_to_skip: u32,
    frames_to_capture: u32,
    back_trace: *mut *mut c_void,
    back_trace_hash: *mut u32,
) -> u16 {
    cole_sys::log::cole_trace_api("RtlCaptureStackBackTrace");
    if !back_trace_hash.is_null() {
        *back_trace_hash = 0;
    }
    if back_trace.is_null() || frames_to_capture == 0 {
        return 0;
    }

    let mut ctx = core::mem::zeroed::<crate::k32_ntdll::ContextX64>();
    crate::k32_ntdll::gnu_rtl_capture_context(&mut ctx);
    let mut sf = core::mem::zeroed::<crate::ext_hooks::cole_dbghelp::StackFrame64>();
    sf.AddrPC.Offset = ctx.rip;
    sf.AddrPC.Mode = 3;
    sf.AddrStack.Offset = ctx.rsp;
    sf.AddrStack.Mode = 3;
    sf.AddrFrame.Offset = ctx.rbp;
    sf.AddrFrame.Mode = 3;

    let max_cap = (frames_to_capture as usize).min(128);
    let skip = (frames_to_skip as usize).saturating_add(1);
    let mut captured = 0usize;
    let mut hash = 0u32;

    for step in 0..(skip + max_cap) {
        let ok = crate::ext_hooks::cole_dbghelp::StackWalk64(
            0x8664,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sf,
            &mut ctx as *mut _ as *mut c_void,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        if ok == 0 || sf.AddrPC.Offset < 0x10000 {
            break;
        }
        if step >= skip {
            let pc = sf.AddrPC.Offset as *mut c_void;
            *back_trace.add(captured) = pc;
            hash = hash.wrapping_add(sf.AddrPC.Offset as u32).wrapping_mul(33);
            captured += 1;
            if captured >= max_cap {
                break;
            }
        }
    }

    if !back_trace_hash.is_null() {
        *back_trace_hash = hash;
    }
    captured as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CaptureStackBackTrace(
    frames_to_skip: u32,
    frames_to_capture: u32,
    back_trace: *mut *mut c_void,
    back_trace_hash: *mut u32,
) -> u16 {
    RtlCaptureStackBackTrace(frames_to_skip, frames_to_capture, back_trace, back_trace_hash)
}
}

// ntdll RtlVerifyVersionInfo — delegar a VerifyVersionInfo lógico (siempre "sí" para Win10).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlVerifyVersionInfo(
    _version_info: *mut core::ffi::c_void,
    _type_mask: u32,
    _condition_mask: u64,
) -> i32 {
    // STATUS_SUCCESS = 0 → versión cumple
    0
}
}
