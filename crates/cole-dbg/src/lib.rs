//! `libcole-dbg.so` — Subsistema de introspección PE, DWARF/ELF y desenrollado de pila (`dbghelp.dll`) 100% `no_std`.
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, suspicious_runtime_symbol_definitions, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

pub mod ldr_hooks {
    use cole_sys::types::{ColeLdrDataTableEntry, ColePtr};
    use cole_sys::vtable::{resolve_win_symbol, shared_runtime};

    pub use cole_sys::types::{VIRTUAL_COLESYS_BASE, VIRTUAL_COLEUI_BASE, VIRTUAL_COLEGL_BASE};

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

    cole_sys::cole_winapi! {
    pub unsafe fn GetModuleHandleA(name: *const u8) -> ColePtr {
        let f = resolve_win_symbol(b"GetModuleHandleA");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(*const u8) -> ColePtr) = core::mem::transmute(f);
            return func(name);
        }
        core::ptr::null_mut()
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn GetModuleHandleW(name: *const u16) -> ColePtr {
        let f = resolve_win_symbol(b"GetModuleHandleW");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(*const u16) -> ColePtr) = core::mem::transmute(f);
            return func(name);
        }
        core::ptr::null_mut()
    }
    }
}

#[path = "dbghelp/mod.rs"]
pub mod cole_dbghelp;

use cole_sys::vtable::{ColeHostVtable, register_host_vtable};

#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_dbg_resolve_symbol(name: *const u8, len: usize) -> usize {
    if name.is_null() || len == 0 {
        return 0;
    }
    let sym = core::slice::from_raw_parts(name, len);
    match sym {
        b"SymInitialize" => return fn_addr(crate::cole_dbghelp::SymInitialize as *const ()),
        b"SymInitializeW" => return fn_addr(crate::cole_dbghelp::SymInitializeW as *const ()),
        b"SymCleanup" => return fn_addr(crate::cole_dbghelp::SymCleanup as *const ()),
        b"SymGetOptions" => return fn_addr(crate::cole_dbghelp::SymGetOptions as *const ()),
        b"SymSetOptions" => return fn_addr(crate::cole_dbghelp::SymSetOptions as *const ()),
        b"SymGetSearchPath" => return fn_addr(crate::cole_dbghelp::SymGetSearchPath as *const ()),
        b"SymGetSearchPathW" => return fn_addr(crate::cole_dbghelp::SymGetSearchPathW as *const ()),
        b"SymSetSearchPath" => return fn_addr(crate::cole_dbghelp::SymSetSearchPath as *const ()),
        b"SymSetSearchPathW" => return fn_addr(crate::cole_dbghelp::SymSetSearchPathW as *const ()),
        b"SymFunctionTableAccess64" => return fn_addr(crate::cole_dbghelp::SymFunctionTableAccess64 as *const ()),
        b"SymFunctionTableAccess" => return fn_addr(crate::cole_dbghelp::SymFunctionTableAccess as *const ()),
        b"SymGetModuleBase64" => return fn_addr(crate::cole_dbghelp::SymGetModuleBase64 as *const ()),
        b"SymGetModuleBase" => return fn_addr(crate::cole_dbghelp::SymGetModuleBase as *const ()),
        b"SymGetModuleInfo64" => return fn_addr(crate::cole_dbghelp::SymGetModuleInfo64 as *const ()),
        b"SymGetModuleInfoW64" => return fn_addr(crate::cole_dbghelp::SymGetModuleInfoW64 as *const ()),
        b"SymGetSymFromAddr64" => return fn_addr(crate::cole_dbghelp::SymGetSymFromAddr64 as *const ()),
        b"SymFromAddr" => return fn_addr(crate::cole_dbghelp::SymFromAddr as *const ()),
        b"SymFromAddrW" => return fn_addr(crate::cole_dbghelp::SymFromAddrW as *const ()),
        b"SymGetLineFromAddr64" => return fn_addr(crate::cole_dbghelp::SymGetLineFromAddr64 as *const ()),
        b"SymGetLineFromAddrW64" => return fn_addr(crate::cole_dbghelp::SymGetLineFromAddrW64 as *const ()),
        b"SymLoadModule64" => return fn_addr(crate::cole_dbghelp::SymLoadModule64 as *const ()),
        b"SymLoadModuleEx" => return fn_addr(crate::cole_dbghelp::SymLoadModuleEx as *const ()),
        b"SymLoadModuleExW" => return fn_addr(crate::cole_dbghelp::SymLoadModuleExW as *const ()),
        b"SymUnloadModule64" => return fn_addr(crate::cole_dbghelp::SymUnloadModule64 as *const ()),
        b"UnDecorateSymbolName" => return fn_addr(crate::cole_dbghelp::UnDecorateSymbolName as *const ()),
        b"UnDecorateSymbolNameW" => return fn_addr(crate::cole_dbghelp::UnDecorateSymbolNameW as *const ()),
        b"StackWalk64" => return fn_addr(crate::cole_dbghelp::StackWalk64 as *const ()),
        b"StackWalk" => return fn_addr(crate::cole_dbghelp::StackWalk as *const ()),
        b"ImageNtHeader" | b"RtlImageNtHeader" => return fn_addr(crate::cole_dbghelp::ImageNtHeader as *const ()),
        b"ImageDirectoryEntryToData" | b"RtlImageDirectoryEntryToData" => { return fn_addr(crate::cole_dbghelp::ImageDirectoryEntryToData as *const ()) }
        b"ImageDirectoryEntryToDataEx" => { return fn_addr(crate::cole_dbghelp::ImageDirectoryEntryToDataEx as *const ()) }
        b"MiniDumpWriteDump" => return fn_addr(crate::cole_dbghelp::MiniDumpWriteDump as *const ()),
        b"SymRegisterFunctionEntryCallback64" => return fn_addr(crate::cole_dbghelp::SymRegisterFunctionEntryCallback64 as *const ()),
        b"SymRegisterCallback64" => return fn_addr(crate::cole_dbghelp::SymRegisterCallback64 as *const ()),
        b"SymRegisterCallbackW64" => return fn_addr(crate::cole_dbghelp::SymRegisterCallbackW64 as *const ()),
        _ => 0,
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}
