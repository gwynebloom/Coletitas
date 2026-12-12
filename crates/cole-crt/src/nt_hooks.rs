//! mediante `cole_sys::vtable::resolve_win_symbol`.
//! Puentes dinámicos sin enlace estático hacia `libcole-nt.so`, `ld-cole` y `libcole-ipc.so`
use core::ffi::c_void;
use cole_sys::types::*;
use cole_sys::vtable::resolve_win_symbol;

pub mod cole_console {
    use super::*;
    pub use cole_sys::types::{DispatcherContext, ExceptionPointers, ExceptionRecord};

    cole_sys::cole_winapi! {
    pub unsafe fn RtlPcToFileHeader(
        pc_value: *mut c_void,
        base_of_image: *mut *mut c_void,
    ) -> *mut c_void {
        let f = resolve_win_symbol(b"RtlPcToFileHeader");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut c_void) -> *mut c_void) =
                core::mem::transmute(f);
            return func(pc_value, base_of_image);
        }
        if !base_of_image.is_null() {
            *base_of_image = core::ptr::null_mut();
        }
        core::ptr::null_mut()
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn RtlUnwindEx(
        target_frame: *mut c_void,
        target_ip: *mut c_void,
        exception_record: *mut ExceptionRecord,
        return_value: *mut c_void,
        original_context: *mut ContextX64,
        history_table: *mut c_void,
    ) {
        let f = resolve_win_symbol(b"RtlUnwindEx");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(
                *mut c_void,
                *mut c_void,
                *mut ExceptionRecord,
                *mut c_void,
                *mut ContextX64,
                *mut c_void,
            )) = core::mem::transmute(f);
            func(target_frame, target_ip, exception_record, return_value, original_context, history_table);
        }
    }
    }

    pub unsafe fn cole_raise_exception_with_ctx(
        code: u32,
        flags: u32,
        nparams: u32,
        args: *const usize,
        ctx: &ContextX64,
    ) {
        let f = resolve_win_symbol(b"cole_nt_raise_exception_with_ctx");
        if f != 0 {
            let func: unsafe extern "C" fn(u32, u32, u32, *const usize, *const ContextX64) =
                core::mem::transmute(f);
            func(code, flags, nparams, args, ctx as *const ContextX64);
        }
    }
}

pub mod cole_env {
    use super::*;

    cole_sys::cole_winapi! {
    pub unsafe fn GetCommandLineA() -> *mut u8 {
        let f = resolve_win_symbol(b"GetCommandLineA");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn() -> *mut u8) = core::mem::transmute(f);
            return func();
        }
        core::ptr::null_mut()
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn GetCommandLineW() -> *mut u16 {
        let f = resolve_win_symbol(b"GetCommandLineW");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn() -> *mut u16) = core::mem::transmute(f);
            return func();
        }
        core::ptr::null_mut()
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn GetEnvironmentVariableW(
        name: *const u16,
        buf: *mut u16,
        size: u32,
    ) -> u32 {
        let f = resolve_win_symbol(b"GetEnvironmentVariableW");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(*const u16, *mut u16, u32) -> u32) =
                core::mem::transmute(f);
            return func(name, buf, size);
        }
        0
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn SetEnvironmentVariableA(
        name: *const u8,
        val: *const u8,
    ) -> i32 {
        let f = resolve_win_symbol(b"SetEnvironmentVariableA");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(*const u8, *const u8) -> i32) =
                core::mem::transmute(f);
            return func(name, val);
        }
        0
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn SetEnvironmentVariableW(
        name: *const u16,
        val: *const u16,
    ) -> i32 {
        let f = resolve_win_symbol(b"SetEnvironmentVariableW");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(*const u16, *const u16) -> i32) =
                core::mem::transmute(f);
            return func(name, val);
        }
        0
    }
    }
}

pub mod cole_fs {
    use super::*;
    pub use cole_sys::posix::{ansi_to_unix, utf16_to_unix, win_path_a_to_unix_buf, win_path_w_to_unix_buf};
    pub use cole_sys::types::Win32FindDataW;

    pub unsafe fn handle_fd(handle: ColeHandle) -> Option<i32> {
        let f = resolve_win_symbol(b"cole_nt_handle_fd");
        if f != 0 {
            let func: unsafe extern "C" fn(ColeHandle) -> i32 = core::mem::transmute(f);
            let fd = func(handle);
            if fd >= 0 {
                return Some(fd);
            }
        }
        let hv = handle as usize;
        if (hv & 0xFFFF_0000) == 0x0001_0000 {
            return Some((hv & 0xFFFF) as i32);
        }
        None
    }

    pub unsafe fn on_close_host_fd(fd: i32) {
        let f = resolve_win_symbol(b"cole_nt_on_close_host_fd");
        if f != 0 {
            let func: unsafe extern "C" fn(i32) = core::mem::transmute(f);
            func(fd);
        }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn GetFullPathNameA(
        file_name: *const u8,
        buffer_length: u32,
        buffer: *mut u8,
        file_part: *mut *mut u8,
    ) -> u32 {
        let f = resolve_win_symbol(b"GetFullPathNameA");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(*const u8, u32, *mut u8, *mut *mut u8) -> u32) =
                core::mem::transmute(f);
            return func(file_name, buffer_length, buffer, file_part);
        }
        0
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn GetFullPathNameW(
        file_name: *const u16,
        buffer_length: u32,
        buffer: *mut u16,
        file_part: *mut *mut u16,
    ) -> u32 {
        let f = resolve_win_symbol(b"GetFullPathNameW");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(*const u16, u32, *mut u16, *mut *mut u16) -> u32) =
                core::mem::transmute(f);
            return func(file_name, buffer_length, buffer, file_part);
        }
        0
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn FindFirstFileW(
        file_name: *const u16,
        find_file_data: *mut Win32FindDataW,
    ) -> ColeHandle {
        let f = resolve_win_symbol(b"FindFirstFileW");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(*const u16, *mut Win32FindDataW) -> ColeHandle) =
                core::mem::transmute(f);
            return func(file_name, find_file_data);
        }
        (-1isize) as ColeHandle
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn FindNextFileW(
        find_file: ColeHandle,
        find_file_data: *mut Win32FindDataW,
    ) -> i32 {
        let f = resolve_win_symbol(b"FindNextFileW");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(ColeHandle, *mut Win32FindDataW) -> i32) =
                core::mem::transmute(f);
            return func(find_file, find_file_data);
        }
        0
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn FindClose(find_file: ColeHandle) -> i32 {
        let f = resolve_win_symbol(b"FindClose");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(ColeHandle) -> i32) = core::mem::transmute(f);
            return func(find_file);
        }
        0
    }
    }
}

pub mod cole_sync {
    use super::*;

    cole_sys::cole_winapi! {
    pub unsafe fn CreateThread(
        attrs: *mut c_void,
        stack_size: usize,
        start: usize,
        param: *mut c_void,
        flags: u32,
        tid_out: *mut u32,
    ) -> ColeHandle {
        let f = resolve_win_symbol(b"CreateThread");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(
                *mut c_void,
                usize,
                usize,
                *mut c_void,
                u32,
                *mut u32,
            ) -> ColeHandle) = core::mem::transmute(f);
            return func(attrs, stack_size, start, param, flags, tid_out);
        }
        core::ptr::null_mut()
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn ExitThread(code: u32) -> ! {
        let f = resolve_win_symbol(b"ExitThread");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(u32) -> !) = core::mem::transmute(f);
            func(code);
        }
        cole_sys::posix::pthread_exit(code as usize as *mut c_void);
    }
    }
}

pub mod cole_time {
    use super::*;

    cole_sys::cole_winapi! {
    pub unsafe fn Sleep(ms: u32) {
        let f = resolve_win_symbol(b"Sleep");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(u32)) = core::mem::transmute(f);
            func(ms);
            return;
        }
        let req = cole_sys::futex::Timespec {
            tv_sec: (ms / 1000) as i64,
            tv_nsec: ((ms % 1000) as i64) * 1_000_000,
        };
        let _ = cole_sys::posix::nanosleep(&req, core::ptr::null_mut());
    }
    }
}

pub mod cole_ipc {
    use super::*;

    pub unsafe fn notify_process_exit(exit_code: u32) {
        let f = resolve_win_symbol(b"cole_ipc_notify_process_exit");
        if f != 0 {
            let func: unsafe extern "C" fn(u32) = core::mem::transmute(f);
            func(exit_code);
        }
    }
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_get_module_handle_a(name: *const u8) -> ColePtr {
    let f = resolve_win_symbol(b"GetModuleHandleA");
    if f != 0 {
        let func: cole_sys::cole_winapi_ty!(unsafe fn(*const u8) -> ColePtr) = core::mem::transmute(f);
        return func(name);
    }
    core::ptr::null_mut()
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_get_tick_count64() -> u64 {
    let mut ts = cole_sys::futex::Timespec { tv_sec: 0, tv_nsec: 0 };
    if cole_sys::posix::clock_gettime(1, &mut ts) == 0 {
        (ts.tv_sec as u64)
            .wrapping_mul(1000)
            .wrapping_add((ts.tv_nsec as u64) / 1_000_000)
    } else {
        0
    }
}
}

pub mod crash {
    pub fn report_exit(api: &str, code: i64) {
        cole_sys::log::cole_log("[cole-crt] Salida solicitada por ", api);
        cole_sys::log::cole_log_hex("[cole-crt] ", "Código de salida = ", code as u64);
    }
}
