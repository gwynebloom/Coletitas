//! API de módulos del cargador (`GetModuleHandle*`, `GetModuleFileName*`, `LoadLibrary*`, `FreeLibrary`, `GetProcAddress`, `SetDllDirectory*`)
use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use cole_sys::log::{cole_log, cole_log_hex};
use cole_sys::posix::{getcwd, strlen};
use cole_sys::types::*;
use crate::pe_loader::{
    VIRTUAL_COLEGL_BASE, VIRTUAL_COLESYS_BASE, VIRTUAL_COLEUI_BASE,
    find_export_in_module, find_loaded_module, find_loaded_module_by_base,
    is_coletitas_gl_module_name, is_coletitas_ui_module_name, load_or_map_dependency,
};
use crate::sym_router::{
    ensure_cole_gl_loaded, ensure_cole_ui_loaded, lookup_cole_ui_symbol,
    resolve_cole_gl_symbol_logged,
};

pub const MAX_ADDED_DLL_DIRS: usize = 16;
static DLL_DIR_UTF8: SyncCell<[u8; 512]> = SyncCell::new([0u8; 512]);
static ADDED_DLL_DIRS: SyncCell<[[u8; 512]; MAX_ADDED_DLL_DIRS]> =
    SyncCell::new([[0u8; 512]; MAX_ADDED_DLL_DIRS]);

pub unsafe fn cole_dll_directory() -> &'static [u8] {
    let b = &*DLL_DIR_UTF8.get();
    let n = b.iter().position(|&c| c == 0).unwrap_or(0);
    &b[..n]
}

pub unsafe fn cole_get_added_dll_dir(idx: usize) -> &'static [u8] {
    if idx >= MAX_ADDED_DLL_DIRS {
        return b"";
    }
    let b = &(*ADDED_DLL_DIRS.get())[idx];
    let n = b.iter().position(|&c| c == 0).unwrap_or(0);
    &b[..n]
}

pub unsafe fn cole_add_dll_directory_utf8(dir: &[u8]) -> usize {
    if dir.is_empty() {
        return 0;
    }
    let dirs = &mut *ADDED_DLL_DIRS.get();
    for (i, slot) in dirs.iter_mut().enumerate() {
        if slot[0] == 0 {
            let n = dir.len().min(slot.len() - 1);
            slot[..n].copy_from_slice(&dir[..n]);
            slot[n] = 0;
            return i + 1;
        }
    }
    0
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DisableThreadLibraryCalls(h_lib_module: ColePtr) -> i32 {
    if crate::ldr_api::ColeLdrDisableThreadCallouts(h_lib_module) == COLE_OK { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_get_module_handle_a(module_name: *const u8) -> ColePtr {
    unsafe {
        if module_name.is_null() {
            let peb = current_peb();
            if is_valid_user_ptr(peb as usize) {
                #[cfg(target_pointer_width = "64")]
                { return *(peb.add(0x10) as *const usize) as ColePtr; }
                #[cfg(target_pointer_width = "32")]
                { return *(peb.add(0x08) as *const usize) as ColePtr; }
            }
            #[cfg(target_pointer_width = "64")]
            { return 0x140000000usize as ColePtr; }
            #[cfg(target_pointer_width = "32")]
            { return 0x0040_0000usize as ColePtr; }
        }
        let mut buf = [0u8; 64];
        let mut n = 0usize;
        while n < 63 && *module_name.add(n) != 0 {
            buf[n] = *module_name.add(n);
            n += 1;
        }
        let name_str = core::str::from_utf8(&buf[..n]).unwrap_or("");
        let entry = find_loaded_module(name_str);
        if !entry.is_null() {
            (*entry).DllBase
        } else if crate::pe_loader::is_coletitas_core_module_name(name_str) {
            VIRTUAL_COLESYS_BASE as ColePtr
        } else if is_coletitas_ui_module_name(name_str) && ensure_cole_ui_loaded() {
            VIRTUAL_COLEUI_BASE as ColePtr
        } else if crate::pe_loader::is_coletitas_gl_module_name(name_str) && ensure_cole_gl_loaded() {
            crate::pe_loader::VIRTUAL_COLEGL_BASE as ColePtr
        } else {
            core::ptr::null_mut()
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_load_library_a(file_name: *const u8) -> ColePtr {
    unsafe {
        if file_name.is_null() {
            return core::ptr::null_mut();
        }
        let mut buf = [0u8; 512];
        let mut n = 0usize;
        while n < 511 && *file_name.add(n) != 0 {
            buf[n] = *file_name.add(n);
            n += 1;
        }
        let name_str = core::str::from_utf8(&buf[..n]).unwrap_or("");
        if crate::log::trace_enabled() {
            cole_log("[ld-gnu-coledll.so] LoadLibraryA: ", name_str);
        }
        let leaf = leaf_name(name_str);
        match load_or_map_dependency(name_str) {
            Ok(entry) => {
                crate::pe_loader::run_pe_initializers();
                set_last_error(0);
                (*entry).DllBase
            }
            Err(_) if name_str != leaf => match load_or_map_dependency(leaf) {
                Ok(entry) => {
                    crate::pe_loader::run_pe_initializers();
                    set_last_error(0);
                    (*entry).DllBase
                }
                Err(_) => {
                    set_last_error(126);
                    core::ptr::null_mut()
                }
            },
            Err(_) => {
                set_last_error(126);
                core::ptr::null_mut()
            }
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_free_library(module: ColePtr) -> i32 {
    unsafe {
        if module.is_null() || module as usize == VIRTUAL_COLESYS_BASE || module as usize == VIRTUAL_COLEUI_BASE || module as usize == crate::pe_loader::VIRTUAL_COLEGL_BASE {
            // Nunca descargamos el nodo virtual del sistema
            return 1;
        }
        let entry = find_loaded_module_by_base(module as usize);
        if entry.is_null() {
            return 0;
        }
        // LoadCount == -1 → pinned (sistema)
        if (*entry).LoadCount < 0 {
            return 1;
        }
        if (*entry).LoadCount > 1 {
            (*entry).LoadCount -= 1;
            return 1;
        }
        // Última referencia: marcar y (por ahora) no unmapear realmente
        // (un mapeo completo de PE requiere unloader más sofisticado)
        (*entry).LoadCount = 0;
        (*entry).Flags |= LDR_FLAG_UNLOAD_IN_PROGRESS;
        1
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_proc_address(
    module: ColePtr,
    proc_name: *const u8,
) -> usize {
    unsafe {
        if proc_name.is_null() {
            return 0;
        }
        let mod_base = module as usize;
        let is_virtual = mod_base == VIRTUAL_COLESYS_BASE || mod_base == VIRTUAL_COLEUI_BASE || mod_base == 0;

        // Ordinal?
        if (proc_name as usize) < 0x10000 {
            let ord = (proc_name as usize & 0xFFFF) as u16;
            let addr = find_export_in_module(mod_base, is_virtual, None, ord);
            if addr == 0 {
                cole_log_hex("[ld-cole.so] ", "GetProcAddress FALLO ordinal=", ord as u64);
                cole_log_hex("[ld-cole.so] ", "  en mod_base=", mod_base as u64);
            }
            return addr;
        }

        let mut len = 0usize;
        while len < 128 && *proc_name.add(len) != 0 {
            len += 1;
        }
        let slice = core::slice::from_raw_parts(proc_name, len);
        if let Ok(sym_s) = core::str::from_utf8(slice) {
            crate::log::cole_trace_api(sym_s);
        }

        // Si es el módulo virtual del sistema, o el símbolo es de kernel32/ntdll/CRT,
        // ir primero al multiplexor de Coletitas (glibc + wrappers).
        if mod_base == VIRTUAL_COLEUI_BASE {
            let addr = lookup_cole_ui_symbol(slice);
            if addr != 0 {
                return addr;
            }
        }
        if mod_base == crate::pe_loader::VIRTUAL_COLEGL_BASE {
            let addr = resolve_cole_gl_symbol_logged(slice);
            if addr != 0 {
                return addr;
            }
            set_last_error(127);
            return 0;
        }
        if is_virtual {
            let addr = crate::sym_router::resolve_cole_symbol(slice);
            if addr == 0 {
                if let Ok(sym_s) = core::str::from_utf8(slice) {
                    cole_log("[ld-cole.so] GetProcAddress FALLO: ", sym_s);
                }
            }
            return addr;
        }

        // Intentar export table del PE real
        let addr = find_export_in_module(mod_base, is_virtual, Some(slice), 0);
        if addr != 0 {
            return addr;
        }

        // Si el módulo es un PE real (.exe o .dll) y el símbolo no está en su tabla de exports,
        // devolver NULL con ERROR_PROC_NOT_FOUND (127) sin buscar en las DLLs del sistema.
        set_last_error(127);
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_set_unhandled_exception_filter(filter: ColePtr) -> ColePtr {
    filter
}
}

// ---------------------------------------------------------------------------
// KERNEL32 loader surface (bloque 6) — W / Ex / FileName
// ---------------------------------------------------------------------------

fn utf16_z_to_utf8(src: *const u16, out: &mut [u8]) -> usize {
    if src.is_null() || out.is_empty() {
        return 0;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    unsafe {
        while o + 1 < out.len() {
            let w = *src.add(i);
            if w == 0 {
                break;
            }
            if w < 0x80 {
                out[o] = w as u8;
                o += 1;
            } else if w < 0x800 && o + 2 < out.len() {
                out[o] = 0xC0 | ((w >> 6) as u8);
                out[o + 1] = 0x80 | ((w & 0x3F) as u8);
                o += 2;
            } else if o + 3 < out.len() {
                out[o] = 0xE0 | ((w >> 12) as u8);
                out[o + 1] = 0x80 | (((w >> 6) & 0x3F) as u8);
                out[o + 2] = 0x80 | ((w & 0x3F) as u8);
                o += 3;
            }
            i += 1;
            if i > 32768 {
                break;
            }
        }
    }
    out[o] = 0;
    o
}

fn leaf_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadLibraryW(file_name: *const u16) -> ColePtr {
    if file_name.is_null() {
        set_last_error(87);
        return core::ptr::null_mut();
    }
    let mut buf = [0u8; 512];
    utf16_z_to_utf8(file_name, &mut buf);
    let name_str = core::str::from_utf8(&buf[..buf.iter().position(|&c| c == 0).unwrap_or(0)]).unwrap_or("");
    if crate::log::trace_enabled() {
        cole_log("[ld-gnu-coledll.so] LoadLibraryW: ", name_str);
    }
    let leaf = leaf_name(name_str);
    match load_or_map_dependency(name_str) {
        Ok(entry) => {
            crate::pe_loader::run_pe_initializers();
            set_last_error(0);
            (*entry).DllBase
        }
        Err(_) if name_str != leaf => {
            match load_or_map_dependency(leaf) {
                Ok(entry) => {
                    crate::pe_loader::run_pe_initializers();
                    set_last_error(0);
                    (*entry).DllBase
                }
                Err(_) => {
                    set_last_error(126); // ERROR_MOD_NOT_FOUND
                    core::ptr::null_mut()
                }
            }
        }
        Err(_) => {
            set_last_error(126);
            core::ptr::null_mut()
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadLibraryExW(
    file_name: *const u16,
    _file: ColeHandle,
    _flags: u32,
) -> ColePtr {
    // Flags (LOAD_LIBRARY_SEARCH_*, DONT_RESOLVE_DLL_REFERENCES…) — carga vía mismo LDR
    LoadLibraryW(file_name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadLibraryExA(
    file_name: *const u8,
    _file: ColeHandle,
    _flags: u32,
) -> ColePtr {
    gnu_k32_load_library_a(file_name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetModuleHandleW(module_name: *const u16) -> ColePtr {
    if module_name.is_null() {
        return gnu_k32_get_module_handle_a(core::ptr::null());
    }
    let mut buf = [0u8; 256];
    utf16_z_to_utf8(module_name, &mut buf);
    let name_str = core::str::from_utf8(&buf[..buf.iter().position(|&c| c == 0).unwrap_or(0)]).unwrap_or("");
    let leaf = leaf_name(name_str);
    let entry = find_loaded_module(leaf);
    if !entry.is_null() {
        return (*entry).DllBase;
    }
    if crate::pe_loader::is_coletitas_core_module_name(leaf) {
        return VIRTUAL_COLESYS_BASE as ColePtr;
    }
    if is_coletitas_ui_module_name(leaf) && ensure_cole_ui_loaded() {
        return VIRTUAL_COLEUI_BASE as ColePtr;
    }
    if crate::pe_loader::is_coletitas_gl_module_name(leaf) && ensure_cole_gl_loaded() {
        return crate::pe_loader::VIRTUAL_COLEGL_BASE as ColePtr;
    }
    // case-insensitive retry via original A path
    gnu_k32_get_module_handle_a(buf.as_ptr())
}
}

// GET_MODULE_HANDLE_EX_FLAG_PIN = 1, UNCHANGED_REFCOUNT = 2, FROM_ADDRESS = 4
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetModuleHandleExW(
    flags: u32,
    name_or_addr: *const u16,
    module: *mut ColePtr,
) -> i32 {
    if module.is_null() {
        set_last_error(87);
        return 0;
    }
    *module = core::ptr::null_mut();
    const FROM_ADDRESS: u32 = 4;
    if flags & FROM_ADDRESS != 0 {
        let addr = name_or_addr as usize;
        // buscar módulo cuyo rango contenga addr (base .. base+size approx by list)
        let entry = find_loaded_module_by_base(addr);
        if !entry.is_null() {
            *module = (*entry).DllBase;
            return 1;
        }
        // scan: addr within any loaded image — use PEB LDR list coarsely
        // fallback: null
        set_last_error(126);
        return 0;
    }
    if name_or_addr.is_null() {
        *module = gnu_k32_get_module_handle_a(core::ptr::null());
        return if (*module).is_null() { 0 } else { 1 };
    }
    let h = GetModuleHandleW(name_or_addr);
    if h.is_null() {
        set_last_error(126);
        return 0;
    }
    *module = h;
    // PIN: LoadCount = -1
    if flags & 1 != 0 {
        let entry = find_loaded_module_by_base(h as usize);
        if !entry.is_null() && (*entry).LoadCount >= 0 {
            (*entry).LoadCount = -1;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetModuleHandleExA(
    flags: u32,
    name_or_addr: *const u8,
    module: *mut ColePtr,
) -> i32 {
    if module.is_null() {
        set_last_error(87);
        return 0;
    }
    const FROM_ADDRESS: u32 = 4;
    if flags & FROM_ADDRESS != 0 {
        let addr = name_or_addr as usize;
        let entry = find_loaded_module_by_base(addr);
        if !entry.is_null() {
            *module = (*entry).DllBase;
            return 1;
        }
        set_last_error(126);
        *module = core::ptr::null_mut();
        return 0;
    }
    let h = gnu_k32_get_module_handle_a(name_or_addr);
    if h.is_null() {
        set_last_error(126);
        *module = core::ptr::null_mut();
        return 0;
    }
    *module = h;
    if flags & 1 != 0 {
        let entry = find_loaded_module_by_base(h as usize);
        if !entry.is_null() && (*entry).LoadCount >= 0 {
            (*entry).LoadCount = -1;
        }
    }
    1
}
}

fn module_path_to_wide(entry: *mut crate::types::ColeLdrEntry, buf: *mut u16, size: u32) -> u32 {
    if entry.is_null() || buf.is_null() || size == 0 {
        return 0;
    }
    unsafe {
        let us = &(*entry).FullDllName;
        let slice = us.as_slice(); // &[u16] hopefully
        let n = slice.len().min(size as usize - 1);
        for i in 0..n {
            *buf.add(i) = slice[i];
        }
        *buf.add(n) = 0;
        n as u32
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetModuleFileNameW(
    module: ColePtr,
    filename: *mut u16,
    size: u32,
) -> u32 {
    crate::log::cole_trace_api("GetModuleFileNameW");
    if filename.is_null() || size == 0 {
        set_last_error(87);
        return 0;
    }
    let exe_base = gnu_k32_get_module_handle_a(core::ptr::null()) as usize;
    let base = if module.is_null() { exe_base } else { module as usize };
    let exe_win = cole_sys::vtable::exe_win_path_bytes();
    if (module.is_null() || base == exe_base) && !exe_win.is_empty() {
        let src = exe_win;
        let full_len = src.len();
        let n = full_len.min(size as usize - 1);
        for i in 0..n {
            *filename.add(i) = src[i] as u16;
        }
        *filename.add(n) = 0;
        crate::log::cole_trace_path("GetModuleFileNameW", src.as_ptr(), true, 0);
        if n < full_len {
            set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        }
        return n as u32;
    }
    if module.is_null() || base == exe_base {
        
        let mut cwd = [0u8; 512];
        let mut full = [0u8; 768];
        let mut pos = 0usize;
        full[0] = b'C';
        full[1] = b':';
        pos = 2;
        if !getcwd(cwd.as_mut_ptr(), cwd.len()).is_null() {
            let mut k = 0usize;
            while k < cwd.len() && cwd[k] != 0 && pos + 1 < full.len() {
                full[pos] = if cwd[k] == b'/' { b'\\' } else { cwd[k] };
                pos += 1;
                k += 1;
            }
        }
        if pos == 2 || full[pos - 1] != b'\\' {
            full[pos] = b'\\';
            pos += 1;
        }
        let argv_ptr = cole_sys::vtable::crt_argv();
        let argv0 = if !argv_ptr.is_null() { *argv_ptr } else { core::ptr::null_mut() };
        let mut exe_slice: &[u8] = b"app.exe";
        if !argv0.is_null() {
            let mut alen = 0usize;
            while alen < 256 && *argv0.add(alen) != 0 {
                alen += 1;
            }
            if alen > 0 {
                let raw_arg = core::slice::from_raw_parts(argv0 as *const u8, alen);
                // Tomar el nombre tras el último '/' o '\'
                let mut start = 0usize;
                for (idx, &ch) in raw_arg.iter().enumerate() {
                    if ch == b'/' || ch == b'\\' {
                        start = idx + 1;
                    }
                }
                if start < raw_arg.len() {
                    exe_slice = &raw_arg[start..];
                }
            }
        }
        for &b in exe_slice {
            if pos + 1 >= full.len() {
                break;
            }
            full[pos] = b;
            pos += 1;
        }
        let n = pos.min(size as usize - 1);
        for i in 0..n {
            *filename.add(i) = full[i] as u16;
        }
        *filename.add(n) = 0;
        return n as u32;
    }
    let entry = find_loaded_module_by_base(base);
    if entry.is_null() {
        // synthetic for exe
        let s = b"C:\\Coletitas\\app.exe";
        let n = s.len().min(size as usize - 1);
        for i in 0..n {
            *filename.add(i) = s[i] as u16;
        }
        *filename.add(n) = 0;
        return n as u32;
    }
    let n = module_path_to_wide(entry, filename, size);
    if n == 0 {
        let us = &(*entry).BaseDllName;
        let slice = us.as_slice();
        let n = slice.len().min(size as usize - 1);
        for i in 0..n {
            *filename.add(i) = slice[i];
        }
        *filename.add(n) = 0;
        return n as u32;
    }
    n
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetModuleFileNameA(
    module: ColePtr,
    filename: *mut u8,
    size: u32,
) -> u32 {
    if filename.is_null() || size == 0 {
        set_last_error(87);
        return 0;
    }
    let mut tmp = [0u16; 520];
    let n = GetModuleFileNameW(module, tmp.as_mut_ptr(), 520);
    let mut o = 0usize;
    while o < n as usize && o + 1 < size as usize {
        *filename.add(o) = tmp[o] as u8;
        o += 1;
    }
    *filename.add(o.min(size as usize - 1)) = 0;
    o as u32
}
}

// Aliases KERNEL32 nombres canónicos → implementaciones existentes
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadLibraryA(file_name: *const u8) -> ColePtr {
    gnu_k32_load_library_a(file_name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetModuleHandleA(module_name: *const u8) -> ColePtr {
    gnu_k32_get_module_handle_a(module_name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeLibrary(module: ColePtr) -> i32 {
    gnu_k32_free_library(module)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcAddress(module: ColePtr, proc_name: *const u8) -> usize {
    gnu_k32_get_proc_address(module, proc_name)
}
}
