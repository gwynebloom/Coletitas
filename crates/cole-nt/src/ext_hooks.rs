//! usando `cole_sys::vtable::{shared_runtime, resolve_win_symbol}`.
//! Puentes dinámicos hacia `ld-cole`, `libcole-dbg.so`, `libcole-ole.so` y `libcole-crt.so`
use core::ffi::c_void;
use cole_sys::types::*;
use cole_sys::vtable::{resolve_win_symbol, shared_runtime};

pub mod pe_loader {
    use super::*;

    pub unsafe fn ldr_pool_slice() -> &'static [ColeLdrDataTableEntry] {
        let rt = shared_runtime();
        if rt.ldr_entries_ptr.is_null() || rt.ldr_pool_used_ptr.is_null() {
            return &[];
        }
        let used = (*rt.ldr_pool_used_ptr).min(64);
        core::slice::from_raw_parts(rt.ldr_entries_ptr, used)
    }

    pub unsafe fn query_pe_module_mbi(addr: usize, out: &mut ColeMemoryBasicInformation) -> bool {
        let f = resolve_win_symbol(b"cole_ldr_query_pe_module_mbi");
        if f != 0 {
            let func: unsafe extern "C" fn(usize, *mut ColeMemoryBasicInformation) -> bool = core::mem::transmute(f);
            return func(addr, out as *mut ColeMemoryBasicInformation);
        }
        false
    }

    pub unsafe fn find_loaded_module_by_base(base: usize) -> *mut ColeLdrDataTableEntry {
        let f = resolve_win_symbol(b"cole_ldr_find_module_by_base");
        if f != 0 {
            let func: unsafe extern "C" fn(usize) -> *mut ColeLdrDataTableEntry = core::mem::transmute(f);
            return func(base);
        }
        let rt = shared_runtime();
        if rt.ldr_entries_ptr.is_null() || rt.ldr_pool_used_ptr.is_null() {
            return core::ptr::null_mut();
        }
        let used = (*rt.ldr_pool_used_ptr).min(64);
        for i in 0..used {
            let e = rt.ldr_entries_ptr.add(i);
            let b = (*e).DllBase as usize;
            let sz = (*e).SizeOfImage as usize;
            if b != 0 && (base == b || (sz > 0 && base >= b && base < b + sz)) {
                return e;
            }
        }
        core::ptr::null_mut()
    }

    pub unsafe fn populate_thread_static_tls(tls_array: *mut usize) {
        let f = resolve_win_symbol(b"cole_ldr_populate_thread_static_tls");
        if f != 0 {
            let func: unsafe extern "C" fn(*mut usize) = core::mem::transmute(f);
            func(tls_array);
        }
    }

    pub unsafe fn register_thread_tls_array(tls_array: *mut usize) {
        let f = resolve_win_symbol(b"cole_ldr_register_thread_tls_array");
        if f != 0 {
            let func: unsafe extern "C" fn(*mut usize) = core::mem::transmute(f);
            func(tls_array);
        }
    }

    pub unsafe fn run_pe_tls_thread_callbacks(reason: u32) {
        let f = resolve_win_symbol(b"cole_ldr_run_pe_tls_thread_callbacks");
        if f != 0 {
            let func: unsafe extern "C" fn(u32) = core::mem::transmute(f);
            func(reason);
        }
    }
}

pub mod cole_dbghelp {
    use super::*;
    pub use cole_sys::types::{Address64, KdHelp64, StackFrame64};

    cole_sys::cole_winapi! {
    pub unsafe fn SymGetModuleBase64(
        h_process: ColeHandle,
        qw_addr: u64,
    ) -> u64 {
        let f = resolve_win_symbol(b"SymGetModuleBase64");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(ColeHandle, u64) -> u64) = core::mem::transmute(f);
            return func(h_process, qw_addr);
        }
        0
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn StackWalk64(
        machine_type: u32,
        h_process: ColeHandle,
        h_thread: ColeHandle,
        stack_frame: *mut StackFrame64,
        context_record: *mut c_void,
        read_memory_routine: *mut c_void,
        function_table_access_routine: *mut c_void,
        get_module_base_routine: *mut c_void,
        translate_address: *mut c_void,
    ) -> i32 {
        let f = resolve_win_symbol(b"StackWalk64");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(
                u32,
                ColeHandle,
                ColeHandle,
                *mut StackFrame64,
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
                *mut c_void,
            ) -> i32) = core::mem::transmute(f);
            return func(
                machine_type,
                h_process,
                h_thread,
                stack_frame,
                context_record,
                read_memory_routine,
                function_table_access_routine,
                get_module_base_routine,
                translate_address,
            );
        }
        0
    }
    }
}

pub mod cole_winrt {
    use super::*;

    cole_sys::cole_winapi! {
    pub unsafe fn CoTaskMemAlloc(cb: usize) -> *mut c_void {
        cole_sys::posix::malloc(cb.max(1))
    }
    }
}

pub mod crash {
    pub fn report_exit(api: &str, code: i64) {
        cole_sys::log::cole_log("[cole-nt] Salida solicitada por ", api);
        cole_sys::log::cole_log_hex("[cole-nt] ", "Código de salida = ", code as u64);
    }
}

cole_sys::cole_winapi! {
pub unsafe fn GetModuleFileNameW(
    h_module: ColePtr,
    lp_filename: *mut u16,
    n_size: u32,
) -> u32 {
    let f = resolve_win_symbol(b"GetModuleFileNameW");
    if f != 0 {
        let func: cole_sys::cole_winapi_ty!(unsafe fn(ColePtr, *mut u16, u32) -> u32) = core::mem::transmute(f);
        return func(h_module, lp_filename, n_size);
    }
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetModuleFileNameA(
    h_module: ColePtr,
    lp_filename: *mut u8,
    n_size: u32,
) -> u32 {
    let f = resolve_win_symbol(b"GetModuleFileNameA");
    if f != 0 {
        let func: cole_sys::cole_winapi_ty!(unsafe fn(ColePtr, *mut u8, u32) -> u32) = core::mem::transmute(f);
        return func(h_module, lp_filename, n_size);
    }
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetModuleHandleA(lp_module_name: *const u8) -> ColePtr {
    let f = resolve_win_symbol(b"GetModuleHandleA");
    if f != 0 {
        let func: cole_sys::cole_winapi_ty!(unsafe fn(*const u8) -> ColePtr) = core::mem::transmute(f);
        return func(lp_module_name);
    }
    if lp_module_name.is_null() {
        let peb = current_peb();
        if !peb.is_null() {
            #[cfg(target_arch = "x86_64")]
            return *(peb.add(0x10) as *const ColePtr);
            #[cfg(target_arch = "x86")]
            return *(peb.add(0x08) as *const ColePtr);
        }
    }
    core::ptr::null_mut()
}
}

pub unsafe extern "C" fn cole_nt_handle_fd(handle: ColeHandle) -> i32 {
    crate::cole_fs::handle_fd(handle).unwrap_or(-1)
}

pub unsafe extern "C" fn cole_nt_on_close_host_fd(fd: i32) {
    crate::cole_fs::on_close_host_fd(fd);
}

pub unsafe extern "C" fn cole_nt_raise_exception_with_ctx(
    code: u32,
    flags: u32,
    nparams: u32,
    args: *const usize,
    ctx: *const ContextX64,
) {
    if !ctx.is_null() {
        crate::cole_console::cole_raise_exception_with_ctx(code, flags, nparams, args, ctx as *mut ContextX64);
    }
}
