#![no_std]
#![no_main]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, suspicious_runtime_symbol_definitions, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

pub use cole_sys::{SyncCell, log, types};
#[path = "env_setup/mod.rs"]
pub mod env_setup;
#[path = "pe/mod.rs"]
pub mod pe;
#[path = "pe_loader/mod.rs"]
pub mod pe_loader;
#[path = "ldr_api/mod.rs"]
pub mod ldr_api;
#[path = "module_api/mod.rs"]
pub mod module_api;
#[path = "sym_router/mod.rs"]
pub mod sym_router;
#[path = "crash/mod.rs"]
pub mod crash;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe { cole_sys::posix::exit(134) }
}

use cole_sys::log::{cole_log, cole_log_hex};
use cole_sys::posix::{O_RDONLY, close, exit, open};
use crate::env_setup::{parse_initial_stack, setup_coletitas_peb_teb};
use crate::ldr_api::ColeLdrInitialize;
use crate::pe::map_pe_image_from_fd;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ld_main(sp: *const usize) -> ! {
    let mut boot = parse_initial_stack(sp);
    crate::crash::install();
    crate::sym_router::init_process_crt_state(boot.argc, boot.argv, boot.envp);

    let mut exe_path: *const u8 = core::ptr::null();
    if boot.argc >= 2 {
        let arg0 = *boot.argv;
        let arg1 = *boot.argv.add(1);
        let mut is_interp = false;
        if !arg0.is_null() {
            let n = cole_sys::posix::strlen(arg0);
            let s = core::slice::from_raw_parts(arg0, n);
            if s.ends_with(b".so") || s.windows(7).any(|w| w == b"ld-cole" || w == b"coledll") {
                is_interp = true;
            }
        }
        exe_path = if is_interp { arg1 } else { arg0 };
    } else if boot.argc == 1 {
        exe_path = *boot.argv;
    }

    if exe_path.is_null() || *exe_path == 0 {
        cole_log("[ld-cole] ", "Modo interprete activo. Uso: ./coletitas <archivo.exe>");
        exit(0);
    }

    let fd = open(exe_path, O_RDONLY, 0);
    if fd < 0 {
        cole_log("[ld-cole] ERROR: No se pudo abrir el ejecutable PE", "");
        exit(127);
    }

    let mapped = match map_pe_image_from_fd(fd, true) {
        Ok(m) => m,
        Err(st) => {
            let _ = close(fd);
            cole_log_hex("[ld-cole] ERROR mapeando PE, status = ", "", st as u32 as u64);
            exit(126);
        }
    };
    let _ = close(fd);

    boot.exe_base = mapped.base;
    boot.exe_entry = mapped.entry_point;
    boot.exe_size = mapped.size_of_image;

    let (peb, _teb) = match setup_coletitas_peb_teb(&boot) {
        Ok(v) => v,
        Err(st) => {
            cole_log_hex("[ld-cole] ERROR setup PEB/TEB, status = ", "", st as u32 as u64);
            exit(125);
        }
    };

    ColeLdrInitialize(peb as *mut core::ffi::c_void, mapped.base as *mut core::ffi::c_void);
    exit(0);
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "mov rdi, rsp",
        "and rsp, -16",
        "call {main}",
        "ud2",
        main = sym cole_ld_main,
    );
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "mov eax, esp",
        "and esp, -16",
        "sub esp, 12",
        "push eax",
        "call {main}",
        "ud2",
        main = sym cole_ld_main,
    );
}
