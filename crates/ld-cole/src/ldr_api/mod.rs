//! binario (`Ldr*`) para compatibilidad directa con ejecutables `.exe` y `.dll`.
//! Expone tanto los nombres propios de Coletitas (`ColeLdr*`) como los símbolos estándar del ABI
//! Funciones públicas del cargador exportadas por `ld-dll-linux.so` con MS x64 ABI (`extern "win64"`).

use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use cole_sys::posix::{gettid, exit as libc_exit};
use crate::log::{cole_log, cole_log_hex};
use crate::types::*;
use crate::pe_loader::*;
use crate::types::{VIRTUAL_COLESYS_BASE, VIRTUAL_COLEUI_BASE, VIRTUAL_COLEGL_BASE};

static LDR_LOCK_TID: AtomicU32 = AtomicU32::new(0);
static LDR_LOCK_DEPTH: AtomicI32 = AtomicI32::new(0);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeLdrLock(
    flags: u32,
    disposition: *mut u32,
    cookie: *mut usize,
) -> ColeStatus {
    unsafe {
        if !disposition.is_null() {
            *disposition = 1;
        }
        let tid = gettid() as u32;
        loop {
            let owner = LDR_LOCK_TID.load(Ordering::Acquire);
            if owner == tid {
                let d = LDR_LOCK_DEPTH.fetch_add(1, Ordering::AcqRel) + 1;
                if !cookie.is_null() {
                    *cookie = ((tid as usize) << 16) | (d as usize & 0xFFFF);
                }
                return COLE_OK;
            }
            if owner == 0
                && LDR_LOCK_TID
                    .compare_exchange_weak(0, tid, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                LDR_LOCK_DEPTH.store(1, Ordering::Release);
                if !cookie.is_null() {
                    *cookie = ((tid as usize) << 16) | 1;
                }
                return COLE_OK;
            }
            if (flags & 0x02) != 0 {
                if !disposition.is_null() {
                    *disposition = 2;
                }
                return COLE_OK;
            }
            core::hint::spin_loop();
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrLockLoaderLock(
    flags: u32,
    disposition: *mut u32,
    cookie: *mut usize,
) -> ColeStatus {
    unsafe { ColeLdrLock(flags, disposition, cookie) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeLdrUnlock(_flags: u32, _cookie: usize) -> ColeStatus {
    let tid = unsafe { gettid() as u32 };
    if LDR_LOCK_TID.load(Ordering::Acquire) == tid {
        let prev = LDR_LOCK_DEPTH.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            LDR_LOCK_DEPTH.store(0, Ordering::Release);
            LDR_LOCK_TID.store(0, Ordering::Release);
        }
    }
    COLE_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrUnlockLoaderLock(flags: u32, cookie: usize) -> ColeStatus {
    unsafe { ColeLdrUnlock(flags, cookie) }
}
}

unsafe fn extract_unicode_leaf_ascii(us: *const ColeUnicodeString, out: &mut [u8; 64]) -> usize {
    unsafe {
        if us.is_null() || !is_valid_user_ptr(us as usize) {
            return 0;
        }
        let s = (*us).as_slice();
        let mut start = 0usize;
        for (i, &w) in s.iter().enumerate() {
            if w == b'\\' as u16 || w == b'/' as u16 {
                start = i + 1;
            }
        }
        let mut len = 0usize;
        for &w in &s[start..] {
            if len >= 63 || w == 0 {
                break;
            }
            out[len] = if w < 128 { (w as u8).to_ascii_lowercase() } else { b'?' };
            len += 1;
        }
        out[len] = 0;
        len
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeLdrGetModuleHandle(
    _dll_path: *const u16,
    _dll_characteristics: *const u32,
    dll_name: *const ColeUnicodeString,
    base_address: *mut ColePtr,
) -> ColeStatus {
    unsafe {
        if base_address.is_null() {
            return COLE_ERR_INVALID_PARAM;
        }
        *base_address = core::ptr::null_mut();
        if dll_name.is_null() || (*dll_name).Length == 0 {
            let peb = current_peb();
            if is_valid_user_ptr(peb as usize) {
                #[cfg(target_pointer_width = "64")]
                { *base_address = *(peb.add(0x10) as *const ColePtr); }
                #[cfg(target_pointer_width = "32")]
                { *base_address = *(peb.add(0x08) as *const ColePtr); }
                return COLE_OK;
            }
            return COLE_ERR_MOD_NOT_FOUND;
        }
        let mut ascii = [0u8; 64];
        let n = extract_unicode_leaf_ascii(dll_name, &mut ascii);
        let name_str = core::str::from_utf8(&ascii[..n]).unwrap_or("");
        let entry = find_loaded_module(name_str);
        if !entry.is_null() {
            *base_address = (*entry).DllBase;
            return COLE_OK;
        }
        COLE_ERR_MOD_NOT_FOUND
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrGetDllHandle(
    dll_path: *const u16,
    dll_characteristics: *const u32,
    dll_name: *const ColeUnicodeString,
    base_address: *mut ColePtr,
) -> ColeStatus {
    unsafe { ColeLdrGetModuleHandle(dll_path, dll_characteristics, dll_name, base_address) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeLdrGetModuleHandleEx(
    _flags: u32,
    dll_path: *const u16,
    dll_characteristics: *const u32,
    dll_name: *const ColeUnicodeString,
    base_address: *mut ColePtr,
) -> ColeStatus {
    unsafe { ColeLdrGetModuleHandle(dll_path, dll_characteristics, dll_name, base_address) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrGetDllHandleEx(
    flags: u32,
    dll_path: *const u16,
    dll_characteristics: *const u32,
    dll_name: *const ColeUnicodeString,
    base_address: *mut ColePtr,
) -> ColeStatus {
    unsafe { ColeLdrGetModuleHandleEx(flags, dll_path, dll_characteristics, dll_name, base_address) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeLdrLoadModule(
    _dll_path: *const u16,
    _dll_characteristics: *const u32,
    dll_name: *const ColeUnicodeString,
    base_address: *mut ColePtr,
) -> ColeStatus {
    unsafe {
        if dll_name.is_null() || base_address.is_null() {
            return COLE_ERR_INVALID_PARAM;
        }
        *base_address = core::ptr::null_mut();
        let mut full_ascii = [0u8; 512];
        let mut flen = 0usize;
        if is_valid_user_ptr(dll_name as usize) {
            for &w in (*dll_name).as_slice() {
                if flen >= 511 || w == 0 {
                    break;
                }
                full_ascii[flen] = if w < 128 { w as u8 } else { b'?' };
                flen += 1;
            }
        }
        full_ascii[flen] = 0;
        let full_str = core::str::from_utf8(&full_ascii[..flen]).unwrap_or("");
        let mut ascii = [0u8; 64];
        let n = extract_unicode_leaf_ascii(dll_name, &mut ascii);
        let name_str = core::str::from_utf8(&ascii[..n]).unwrap_or("");
        let load_res = if !full_str.is_empty() {
            load_or_map_dependency(full_str).or_else(|_| load_or_map_dependency(name_str))
        } else {
            load_or_map_dependency(name_str)
        };
        match load_res {
            Ok(entry) => {
                *base_address = (*entry).DllBase;
                run_pe_initializers();
                COLE_OK
            }
            Err(st) => st,
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrLoadDll(
    dll_path: *const u16,
    dll_characteristics: *const u32,
    dll_name: *const ColeUnicodeString,
    base_address: *mut ColePtr,
) -> ColeStatus {
    unsafe { ColeLdrLoadModule(dll_path, dll_characteristics, dll_name, base_address) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeLdrGetProcAddress(
    base_address: ColePtr,
    name: *const ColeAnsiString,
    ordinal: u16,
    procedure_address: *mut ColePtr,
) -> ColeStatus {
    unsafe {
        if procedure_address.is_null() {
            return COLE_ERR_INVALID_PARAM;
        }
        *procedure_address = core::ptr::null_mut();
        let mod_base = base_address as usize;
        let is_elf = mod_base == VIRTUAL_COLESYS_BASE || mod_base == VIRTUAL_COLEUI_BASE || mod_base == VIRTUAL_COLEGL_BASE;

        let mut ord = ordinal;
        let name_slice: Option<&[u8]> = if !name.is_null() {
            let n_addr = name as usize;
            if n_addr < 0x10000 {
                ord = n_addr as u16;
                None
            } else {
                Some((*name).as_slice())
            }
        } else {
            None
        };

        let addr = find_export_in_module(mod_base, is_elf, name_slice, ord);
        if addr != 0 {
            *procedure_address = addr as ColePtr;
            return COLE_OK;
        }
        COLE_ERR_PROC_NOT_FOUND
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrGetProcedureAddress(
    base_address: ColePtr,
    name: *const ColeAnsiString,
    ordinal: u16,
    procedure_address: *mut ColePtr,
) -> ColeStatus {
    unsafe { ColeLdrGetProcAddress(base_address, name, ordinal, procedure_address) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeLdrGetProcAddressEx(
    base_address: ColePtr,
    name: *const ColeAnsiString,
    ordinal: u16,
    procedure_address: *mut ColePtr,
    _flags: u32,
) -> ColeStatus {
    unsafe { ColeLdrGetProcAddress(base_address, name, ordinal, procedure_address) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrGetProcedureAddressEx(
    base_address: ColePtr,
    name: *const ColeAnsiString,
    ordinal: u16,
    procedure_address: *mut ColePtr,
    flags: u32,
) -> ColeStatus {
    unsafe { ColeLdrGetProcAddressEx(base_address, name, ordinal, procedure_address, flags) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeLdrUnloadModule(_base_address: ColePtr) -> ColeStatus {
    COLE_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrUnloadDll(base_address: ColePtr) -> ColeStatus {
    unsafe { ColeLdrUnloadModule(base_address) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeLdrDisableThreadCallouts(base_address: ColePtr) -> ColeStatus {
    unsafe {
        let entry = find_loaded_module_by_base(base_address as usize);
        if !entry.is_null() {
            (*entry).Flags |= LDR_FLAG_DONT_CALL_FOR_THREADS;
            COLE_OK
        } else {
            COLE_ERR_MOD_NOT_FOUND
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrDisableThreadCalloutsForDll(base_address: ColePtr) -> ColeStatus {
    unsafe { ColeLdrDisableThreadCallouts(base_address) }
}
}

// Punto de entrada de inicialización PE invocado tras configurar `PEB`/`TEB`/`GS`/`FS`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeLdrInitialize(peb_ptr: ColePtr, exe_base_arg: ColePtr) -> ! {
    unsafe {
        let exe_base = exe_base_arg as usize;
        cole_log_hex("[ld-gnu-coledll.so] ", "ColeLdrInitialize exe_base=", exe_base as u64);

        // 1. Registrar PRIMERO el `.exe` principal en PEB->Ldr (como hace Windows NT) con su nombre y ruta real,
        //    y actualizar PEB->ProcessParameters->ImagePathName y CommandLine con formato Windows (`C:\...`).
        if is_valid_user_ptr(exe_base) {
            let b = exe_base as *const u8;
            let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
            let opt = b.add(e_lfanew + 24);
            let ep_rva = core::ptr::read_unaligned(opt.add(16) as *const u32) as usize;
            let soi = core::ptr::read_unaligned(opt.add(56) as *const u32);
            let exe_ep = if ep_rva != 0 { exe_base + ep_rva } else { 0 };

            let win_bytes = cole_sys::vtable::exe_win_path_bytes();
            let exe_leaf = if !win_bytes.is_empty() {
                let start = win_bytes
                    .iter()
                    .rposition(|&c| c == b'\\' || c == b'/')
                    .map(|p| p + 1)
                    .unwrap_or(0);
                core::str::from_utf8(&win_bytes[start..]).unwrap_or("main.exe")
            } else {
                "main.exe"
            };

            let exe_entry = allocate_and_insert_ldr_entry(
                exe_base,
                exe_ep,
                soi,
                exe_leaf,
                LDR_FLAG_LOAD_IN_PROGRESS,
            );
            if !exe_entry.is_null() && !win_bytes.is_empty() {
                crate::pe_loader::set_full_dll_path_from_win_bytes(exe_entry, win_bytes);
            }

            // Actualizar PEB->ProcessParameters->ImagePathName (+0x60) y CommandLine (+0x70)
            if is_valid_user_ptr(peb_ptr as usize) && !win_bytes.is_empty() {
                #[cfg(target_arch = "x86_64")]
                let params = *((peb_ptr as *const u8).add(0x20) as *const *mut u8);
                #[cfg(target_arch = "x86")]
                let params = *((peb_ptr as *const u8).add(0x10) as *const *mut u8);
                if is_valid_user_ptr(params as usize) {
                    let img_wbuf = params.add(0x400) as *mut u16;
                    let n = win_bytes.len().min(250);
                    for i in 0..n {
                        *img_wbuf.add(i) = win_bytes[i] as u16;
                    }
                    *img_wbuf.add(n) = 0;
                    let img_us = params.add(0x60) as *mut ColeUnicodeString;
                    (*img_us).Length = (n * 2) as u16;
                    (*img_us).MaximumLength = ((n + 1) * 2) as u16;
                    (*img_us).Buffer = img_wbuf;

                    let cmd_w: *mut u16 = {
                        let f = crate::sym_router::resolve_cole_symbol(b"GetCommandLineW");
                        if f != 0 {
                            let func: cole_sys::cole_winapi_ty!(unsafe fn() -> *mut u16)= core::mem::transmute(f);
                            func()
                        } else {
                            core::ptr::null_mut()
                        }
                    };
                    if !cmd_w.is_null() {
                        let mut clen = 0usize;
                        while clen < 1024 && *cmd_w.add(clen) != 0 {
                            clen += 1;
                        }
                        let cmd_us = params.add(0x70) as *mut ColeUnicodeString;
                        (*cmd_us).Length = (clen * 2) as u16;
                        (*cmd_us).MaximumLength = ((clen + 1) * 2) as u16;
                        (*cmd_us).Buffer = cmd_w;
                    }
                }
            }

            // 2. Registrar el nodo virtual `colesys.dll` (que agrupa los `.so` de Coletitas).
            let core = allocate_and_insert_ldr_entry(
                VIRTUAL_COLESYS_BASE,
                0,
                0x100000,
                "colesys.dll",
                LDR_FLAG_IMAGE_DLL | LDR_FLAG_ENTRY_PROCESSED | LDR_FLAG_ELF_NATIVE_SO,
            );
            if !core.is_null() {
                (*core).LoadCount = -1;
            }

            // Notificar a CreateProcessW (y suspender si fue creado con CREATE_SUSPENDED)
            // antes de caminar imports/DllMain para permitir inyección temprana (ej. SmartSteamEmu).
            let exe_ep: usize = {
                let f = crate::sym_router::resolve_cole_symbol(b"cole_nt_ipc_on_process_ready_before_entry");
                if f != 0 {
                    let func: unsafe fn(ColePtr, usize, usize) -> usize = core::mem::transmute(f);
                    func(peb_ptr, exe_base, exe_ep)
                } else {
                    exe_ep
                }
            };

            let _ = walk_pe_imports(exe_entry);
            (*exe_entry).Flags &= !LDR_FLAG_LOAD_IN_PROGRESS;
            (*exe_entry).Flags |= LDR_FLAG_ENTRY_PROCESSED;

            init_pe_tls_directory(exe_base);
            run_pe_initializers();

            if is_valid_user_ptr(exe_ep) {
                cole_log_hex("[ld-gnu-coledll.so] ", "Saltando a EntryPoint del EXE en ", exe_ep as u64);
                crate::log::enable_api_trace();
                let main_fn: cole_sys::cole_winapi_ty!(unsafe fn(ColePtr) -> ColeStatus)=
                    core::mem::transmute(exe_ep);
                let ret = main_fn(peb_ptr);
                cole_log_hex("[ld-gnu-coledll.so] ", "EXE retorno codigo=", ret as u32 as u64);
                {
                    let f = crate::sym_router::resolve_cole_symbol(b"cole_ipc_notify_process_exit");
                    if f != 0 {
                        let func: unsafe fn(u32) = core::mem::transmute(f);
                        func(ret as u32);
                    }
                }
                libc_exit(ret);
            }
        }

        cole_log("[ld-gnu-coledll.so] ", "ERROR: exe_base o EntryPoint invalido");
        libc_exit(1);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrInitializeThunk(context: ColePtr, system_argument1: ColePtr) -> ! {
    unsafe { ColeLdrInitialize(context, system_argument1) }
}
}
