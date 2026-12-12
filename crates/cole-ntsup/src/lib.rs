//! Los tokens (`NtOpen*Token`, etc.) no se exportan todavía.
//!
//! con nombres `Nt*`. Cada export `Nt*` redirige a la implementación interna `Cole*`.
//! `libcole-ntsup.so` — soporte para aplicaciones que llaman a ntdll/ntoskrnl
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, suspicious_runtime_symbol_definitions, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

use cole_sys::posix::*;
use cole_sys::vtable::{ColeHostVtable, register_host_vtable};

use core::ffi::c_void;

pub type ColeStatus = i32;
pub type ColeHandle = *mut c_void;

pub const COLE_OK: ColeStatus = 0;
pub const COLE_STATUS_INVALID_HANDLE: ColeStatus = -1073741816; // 0xC0000008
pub const COLE_STATUS_NOT_IMPLEMENTED: ColeStatus = -1073741822; // 0xC0000002
pub const COLE_STATUS_INVALID_PARAM: ColeStatus = -1073741811; // 0xC000000D

// ---------------------------------------------------------------------------
// Tabla de handles mínima (compartida semánticamente con ld-gnu-coledll)
// ---------------------------------------------------------------------------

const MAX_HANDLES: usize = 4096;
const HANDLE_FREE: u32 = 0;
const HANDLE_FD: u32 = 1;
const HANDLE_OPAQUE: u32 = 2;

#[derive(Copy, Clone)]
struct HandleSlot {
    kind: u32,
    value: isize,
}

static mut HANDLES: [HandleSlot; MAX_HANDLES] = [HandleSlot {
    kind: HANDLE_FREE,
    value: 0,
}; MAX_HANDLES];

/// Reserva un slot; devuelve handle codificado (índice+1) o null.
pub unsafe fn cole_handle_alloc(kind: u32, value: isize) -> ColeHandle {
    unsafe {
        for i in 1..MAX_HANDLES {
            if HANDLES[i].kind == HANDLE_FREE {
                HANDLES[i].kind = kind;
                HANDLES[i].value = value;
                return i as ColeHandle;
            }
        }
        core::ptr::null_mut()
    }
}

pub unsafe fn cole_handle_lookup(h: ColeHandle) -> Option<(u32, isize)> {
    unsafe {
        let i = h as usize;
        if i == 0 || i >= MAX_HANDLES {
            return None;
        }
        if HANDLES[i].kind == HANDLE_FREE {
            return None;
        }
        Some((HANDLES[i].kind, HANDLES[i].value))
    }
}

// `ColeClose` — cierra un handle Coletitas (fd Linux u opaco).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeClose(handle: ColeHandle) -> ColeStatus {
    unsafe {
        if handle.is_null() {
            return COLE_STATUS_INVALID_HANDLE;
        }
        // Pseudo-handles de proceso/hilo
        let hv = handle as isize;
        if hv == -1 || hv == -2 {
            return COLE_OK;
        }
        // ¿Handle de tabla?
        let i = handle as usize;
        if i > 0 && i < MAX_HANDLES && HANDLES[i].kind != HANDLE_FREE {
            if HANDLES[i].kind == HANDLE_FD {
                let fd = HANDLES[i].value as i32;
                if fd >= 0 {
                    libc_close(fd);
                }
            }
            HANDLES[i].kind = HANDLE_FREE;
            HANDLES[i].value = 0;
            return COLE_OK;
        }
        // ¿FD crudo pequeño?
        if hv > 2 && hv < 1024 {
            libc_close(hv as i32);
            return COLE_OK;
        }
        COLE_STATUS_INVALID_HANDLE
    }
}
}

// Wrapper ntdll: `NtClose` → `ColeClose`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtClose(handle: ColeHandle) -> ColeStatus {
    unsafe { ColeClose(handle) }
}
}

// `ColeQueryInformationProcess` — subconjunto ProcessBasicInformation / etc.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeQueryInformationProcess(
    _process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> ColeStatus {
    unsafe {
        // ProcessBasicInformation = 0
        if info_class == 0 {
            if info.is_null() || info_len < 48 {
                return COLE_STATUS_INVALID_PARAM;
            }
            // Estructura mínima a cero; PebBaseAddress lo rellena el loader en otros caminos
            core::ptr::write_bytes(info as *mut u8, 0, info_len as usize);
            if !return_len.is_null() {
                *return_len = 48;
            }
            return COLE_OK;
        }
        COLE_STATUS_NOT_IMPLEMENTED
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtQueryInformationProcess(
    process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> ColeStatus {
    unsafe { ColeQueryInformationProcess(process, info_class, info, info_len, return_len) }
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeQueryInformationThread(
    _thread: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> ColeStatus {
    unsafe {
        if info.is_null() {
            return COLE_STATUS_INVALID_PARAM;
        }
        core::ptr::write_bytes(info as *mut u8, 0, info_len as usize);
        match info_class {
            0 => {
                // ThreadBasicInformation (48 bytes on x64)
                if info_len < 48 {
                    return COLE_STATUS_INVALID_PARAM;
                }
                *(info as *mut i32) = 259; // STILL_ACTIVE
                let teb: usize;
                #[cfg(target_arch = "x86_64")]
                core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nomem, nostack, preserves_flags));
                #[cfg(target_arch = "x86")]
                core::arch::asm!("mov {}, fs:[0x18]", out(reg) teb, options(nomem, nostack, preserves_flags));
                *((info as *mut u8).add(8) as *mut usize) = teb;
                *((info as *mut u8).add(32) as *mut usize) = !0usize;
                *((info as *mut u8).add(40) as *mut i32) = 8;
                *((info as *mut u8).add(44) as *mut i32) = 8;
                if !return_len.is_null() {
                    *return_len = 48;
                }
                COLE_OK
            }
            9 => {
                // ThreadQuerySetWin32StartAddress (8 bytes on x64)
                if info_len < 8 {
                    return COLE_STATUS_INVALID_PARAM;
                }
                if !return_len.is_null() {
                    *return_len = 8;
                }
                COLE_OK
            }
            _ => {
                if !return_len.is_null() {
                    *return_len = info_len;
                }
                COLE_OK
            }
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtQueryInformationThread(
    thread: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> ColeStatus {
    unsafe { ColeQueryInformationThread(thread, info_class, info, info_len, return_len) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ZwQueryInformationThread(
    thread: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> ColeStatus {
    unsafe { ColeQueryInformationThread(thread, info_class, info, info_len, return_len) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeSetInformationProcess(
    _process: ColeHandle,
    _info_class: u32,
    _info: *mut c_void,
    _info_len: u32,
) -> ColeStatus {
    COLE_STATUS_NOT_IMPLEMENTED
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtSetInformationProcess(
    process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
) -> ColeStatus {
    unsafe { ColeSetInformationProcess(process, info_class, info, info_len) }
}
}

// `ColeFsControlFile` — FSCTL genérico; aún no implementado de verdad.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeFsControlFile(
    _file: ColeHandle,
    _event: ColeHandle,
    _apc_routine: *mut c_void,
    _apc_context: *mut c_void,
    iosb: *mut u64,
    _fs_control_code: u32,
    _in_buf: *mut c_void,
    _in_len: u32,
    _out_buf: *mut c_void,
    _out_len: u32,
) -> ColeStatus {
    unsafe {
        if !iosb.is_null() {
            *iosb = COLE_STATUS_NOT_IMPLEMENTED as u64;
        }
        COLE_STATUS_NOT_IMPLEMENTED
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtFsControlFile(
    file: ColeHandle,
    event: ColeHandle,
    apc_routine: *mut c_void,
    apc_context: *mut c_void,
    iosb: *mut u64,
    fs_control_code: u32,
    in_buf: *mut c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> ColeStatus {
    unsafe {
        ColeFsControlFile(
            file,
            event,
            apc_routine,
            apc_context,
            iosb,
            fs_control_code,
            in_buf,
            in_len,
            out_buf,
            out_len,
        )
    }
}
}



#[inline]
unsafe fn libc_close(fd: i32) {
    unsafe {
        let _ = close(fd);
    }
}

#[cfg(not(test))]

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ntsup_resolve_symbol(name: *const u8, len: usize) -> usize {
    if name.is_null() || len == 0 {
        return 0;
    }
    let sym = core::slice::from_raw_parts(name, len);
    match sym {
        b"ColeClose" => ColeClose as *const () as usize,
        b"NtClose" => NtClose as *const () as usize,
        b"ColeQueryInformationProcess" => ColeQueryInformationProcess as *const () as usize,
        b"NtQueryInformationProcess" => NtQueryInformationProcess as *const () as usize,
        b"ColeQueryInformationThread" => ColeQueryInformationThread as *const () as usize,
        b"NtQueryInformationThread" => NtQueryInformationThread as *const () as usize,
        b"ZwQueryInformationThread" => ZwQueryInformationThread as *const () as usize,
        b"ColeSetInformationProcess" => ColeSetInformationProcess as *const () as usize,
        b"NtSetInformationProcess" => NtSetInformationProcess as *const () as usize,
        b"ColeFsControlFile" => ColeFsControlFile as *const () as usize,
        b"NtFsControlFile" => NtFsControlFile as *const () as usize,
        _ => 0,
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}
