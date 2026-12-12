//! Cero dependencia de `glibc` (`NEEDED: ninguno`) y cero duplicación de estado estático con `cole-nt`.
//! procesos/hilos remotos y snapshots Toolhelp32) 100% `no_std`.
//! `libcole-ipc.so` — Enrutador modular de IPC multiproceso (`/dev/shm` + `futex` compartido,
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, suspicious_runtime_symbol_definitions, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

use cole_sys::vtable::{ColeHostVtable, register_host_vtable, resolve_win_symbol};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ipc_resolve_symbol(name: *const u8, len: usize) -> usize {
    if name.is_null() || len == 0 {
        return 0;
    }
    let sym = core::slice::from_raw_parts(name, len);
    match sym {
        b"VirtualFreeEx" => return resolve_win_symbol(b"cole_nt_ipc_VirtualFreeEx"),
        b"CreateProcessA" | b"CreateProcessAsUserA" => return resolve_win_symbol(b"cole_nt_ipc_CreateProcessA"),
        b"WriteProcessMemory" => return resolve_win_symbol(b"cole_nt_ipc_WriteProcessMemory"),
        b"CreateRemoteThread" => return resolve_win_symbol(b"cole_nt_ipc_CreateRemoteThread"),
        b"CreateRemoteThreadEx" => return resolve_win_symbol(b"cole_nt_ipc_CreateRemoteThreadEx"),
        b"NtAllocateVirtualMemory" | b"ZwAllocateVirtualMemory" => return resolve_win_symbol(b"cole_nt_ipc_NtAllocateVirtualMemory"),
        b"NtFreeVirtualMemory" | b"ZwFreeVirtualMemory" => return resolve_win_symbol(b"cole_nt_ipc_NtFreeVirtualMemory"),
        b"NtProtectVirtualMemory" | b"ZwProtectVirtualMemory" => return resolve_win_symbol(b"cole_nt_ipc_NtProtectVirtualMemory"),
        b"NtWriteVirtualMemory" | b"ZwWriteVirtualMemory" => return resolve_win_symbol(b"cole_nt_ipc_NtWriteVirtualMemory"),
        b"NtReadVirtualMemory" | b"ZwReadVirtualMemory" => return resolve_win_symbol(b"cole_nt_ipc_NtReadVirtualMemory"),
        b"NtCreateThreadEx" | b"ZwCreateThreadEx" => return resolve_win_symbol(b"cole_nt_ipc_NtCreateThreadEx"),
        b"NtResumeThread" | b"ZwResumeThread" => return resolve_win_symbol(b"cole_nt_ipc_NtResumeThread"),
        b"NtSuspendThread" | b"ZwSuspendThread" => return resolve_win_symbol(b"cole_nt_ipc_NtSuspendThread"),
        b"NtGetContextThread" | b"ZwGetContextThread" => return resolve_win_symbol(b"cole_nt_ipc_NtGetContextThread"),
        b"NtSetContextThread" | b"ZwSetContextThread" => return resolve_win_symbol(b"cole_nt_ipc_NtSetContextThread"),
        b"NtWaitForSingleObject" | b"ZwWaitForSingleObject" => return resolve_win_symbol(b"cole_nt_ipc_NtWaitForSingleObject"),
        b"NtDuplicateObject" | b"ZwDuplicateObject" => return resolve_win_symbol(b"cole_nt_ipc_NtDuplicateObject"),
        b"Process32FirstW" => return resolve_win_symbol(b"cole_nt_ipc_Process32FirstW"),
        b"Process32NextW" => return resolve_win_symbol(b"cole_nt_ipc_Process32NextW"),
        b"Process32First" => return resolve_win_symbol(b"cole_nt_ipc_Process32First"),
        b"Process32Next" => return resolve_win_symbol(b"cole_nt_ipc_Process32Next"),
        b"Module32FirstW" => return resolve_win_symbol(b"cole_nt_ipc_Module32FirstW"),
        b"Module32NextW" => return resolve_win_symbol(b"cole_nt_ipc_Module32NextW"),
        b"Module32First" => return resolve_win_symbol(b"cole_nt_ipc_Module32First"),
        b"Module32Next" => return resolve_win_symbol(b"cole_nt_ipc_Module32Next"),
        b"cole_ipc_notify_process_exit" => return resolve_win_symbol(b"cole_nt_ipc_notify_process_exit"),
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
