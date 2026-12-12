// Puente de `ld-gnu-coledll.so` hacia `glibc` (`libc.so.6`) para los ejecutables PE32+
// compilados con `x86_64-w64-mingw32-gcc` (por ejemplo, `hola.c` -> `hola.exe`).
//
// Resuelve exactamente las DLLs y símbolos mostrados por `x86_64-w64-mingw32-objdump -p hola.exe`:
// - `KERNEL32.dll` (`DeleteCriticalSection`, `EnterCriticalSection`, `FreeLibrary`, `GetLastError`,
//   `GetModuleHandleA`, `GetProcAddress`, `InitializeCriticalSection`, `LeaveCriticalSection`,
//   `LoadLibraryA`, `SetUnhandledExceptionFilter`, `Sleep`, `TlsGetValue`, `VirtualProtect`, `VirtualQuery`)
// - `api-ms-win-crt-environment-l1-1-0.dll` (`__p__environ`)
// - `api-ms-win-crt-heap-l1-1-0.dll` (`_set_new_mode`, `calloc`, `free`, `malloc`)
// - `api-ms-win-crt-locale-l1-1-0.dll` (`_configthreadlocale`)
// - `api-ms-win-crt-math-l1-1-0.dll` (`__setusermatherr`)
// - `api-ms-win-crt-private-l1-1-0.dll` (`__C_specific_handler`, `memcpy`)
// - `api-ms-win-crt-runtime-l1-1-0.dll` (`_set_app_type`, `__p___argc`, `__p___argv`, `_cexit`,
//   `_configure_narrow_argv`, `_crt_atexit`, `_exit`, `_initialize_narrow_environment`,
//   `_initterm`, `_initterm_e`, `_set_invalid_parameter_handler`, `abort`, `exit`, `signal`)
// - `api-ms-win-crt-stdio-l1-1-0.dll` (`__acrt_iob_func`, `__p__commode`, `__p__fmode`,
//   `__stdio_common_vfprintf`, `fflush`, `puts`, `setvbuf`)
// - `api-ms-win-crt-string-l1-1-0.dll` (`strlen`, `strncmp`)

use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};
use crate::log::{cole_log, cole_log_hex};
use crate::pe_loader::{
    VIRTUAL_COLESYS_BASE, VIRTUAL_COLEUI_BASE, find_export_in_module, find_loaded_module,
    find_loaded_module_by_base, is_coletitas_ui_module_name, load_or_map_dependency,
};
use crate::types::LDR_FLAG_UNLOAD_IN_PROGRESS;
use crate::types::*;
use crate::SyncCell;

pub const RTLD_DEFAULT: *mut c_void = core::ptr::null_mut();
pub const RTLD_NOW: i32 = 0x00002;
pub const RTLD_GLOBAL: i32 = 0x00100;

unsafe extern "C" {
    pub fn dlopen(filename: *const u8, flags: i32) -> *mut c_void;
    pub fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void;
    pub fn dlerror() -> *mut i8;

    // Funciones reales de `glibc` (`libc.so.6`)
    static mut stdin: *mut c_void;
    static mut stdout: *mut c_void;
    static mut stderr: *mut c_void;

    fn puts(s: *const u8) -> i32;
    fn putchar(c: i32) -> i32;
    fn fflush(stream: *mut c_void) -> i32;
    fn setvbuf(stream: *mut c_void, buf: *mut u8, mode: i32, size: usize) -> i32;

    fn malloc(size: usize) -> *mut c_void;
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);

    fn memcpy(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
    fn memmove(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
    fn memset(s: *mut c_void, c: i32, n: usize) -> *mut c_void;
    fn memcmp(s1: *const c_void, s2: *const c_void, n: usize) -> i32;

    fn strlen(s: *const i8) -> usize;
    fn strcpy(dest: *mut u8, src: *const u8) -> *mut u8;
    fn strcmp(s1: *const u8, s2: *const u8) -> i32;
    fn strncmp(s1: *const u8, s2: *const u8, n: usize) -> i32;

    fn exit(status: i32) -> !;
    fn _exit(status: i32) -> !;
    fn abort() -> !;
}

/// Estado global de argumentos (`__p___argc`, `__p___argv`, `__p__environ`) inicializado desde `BootStackInfo`
static CRT_ARGC: SyncCell<i32> = SyncCell::new(1);
static CRT_ARGV_STORAGE: SyncCell<[*mut u8; 64]> = SyncCell::new([core::ptr::null_mut(); 64]);
static CRT_ARGV_PTR: SyncCell<*mut *mut u8> = SyncCell::new(core::ptr::null_mut());
static CRT_ENV_STORAGE: SyncCell<[*mut u8; 256]> = SyncCell::new([core::ptr::null_mut(); 256]);
static CRT_ENV_PTR: SyncCell<*mut *mut u8> = SyncCell::new(core::ptr::null_mut());
/// Ruta REAL del .exe en forma Windows (`C:\\home\\user\\juego\\Juego.exe`), calculada una sola vez al
/// arrancar con `realpath(argv[0])`. Antes `GetModuleFileNameW` usaba `getcwd()` + el nombre del exe, asi que
/// si el .exe no estaba en el directorio actual el juego buscaba su `<Nombre>_Data` en el lugar equivocado.
static EXE_WIN_PATH: SyncCell<[u8; 1024]> = SyncCell::new([0u8; 1024]);
static EXE_WIN_LEN: AtomicUsize = AtomicUsize::new(0);
static COLE_INTERP_ABS_PATH: SyncCell<[u8; 512]> = SyncCell::new([0u8; 512]);
static COLE_INTERP_ABS_LEN: AtomicUsize = AtomicUsize::new(0);
static COLE_INTERP_DIR: SyncCell<[u8; 512]> = SyncCell::new([0u8; 512]);
static COLE_INTERP_DIR_LEN: AtomicUsize = AtomicUsize::new(0);
static COLE_RUNTIME_DIR: SyncCell<[u8; 512]> = SyncCell::new([0u8; 512]);
static COLE_RUNTIME_DIR_LEN: AtomicUsize = AtomicUsize::new(0);

pub fn cole_interp_abs_path_bytes() -> &'static [u8] {
    unsafe {
        let len = COLE_INTERP_ABS_LEN.load(Ordering::Acquire);
        let buf = &*COLE_INTERP_ABS_PATH.get();
        &buf[..len.min(buf.len())]
    }
}

pub fn cole_interp_dir_bytes() -> &'static [u8] {
    unsafe {
        let len = COLE_INTERP_DIR_LEN.load(Ordering::Acquire);
        let buf = &*COLE_INTERP_DIR.get();
        &buf[..len.min(buf.len())]
    }
}

pub fn cole_runtime_dir_bytes() -> &'static [u8] {
    unsafe {
        let len = COLE_RUNTIME_DIR_LEN.load(Ordering::Acquire);
        let buf = &*COLE_RUNTIME_DIR.get();
        &buf[..len.min(buf.len())]
    }
}
static CRT_FMODE: SyncCell<i32> = SyncCell::new(0);
static CRT_COMMODE: SyncCell<i32> = SyncCell::new(0);
static CRT_NEW_MODE: AtomicI32 = AtomicI32::new(0);

const MAX_TLS_SLOTS: usize = 1088;
static TLS_SLOTS_BY_TID: SyncCell<[[usize; MAX_TLS_SLOTS]; 256]> = SyncCell::new([[0; MAX_TLS_SLOTS]; 256]);
static TLS_USED: SyncCell<[bool; MAX_TLS_SLOTS]> = SyncCell::new([false; MAX_TLS_SLOTS]);
static NEXT_TLS_INDEX: AtomicU32 = AtomicU32::new(1);

static ATEXIT_FUNCS: SyncCell<[Option<unsafe extern "win64" fn()>; 64]> = SyncCell::new([None; 64]);
static ATEXIT_COUNT: SyncCell<usize> = SyncCell::new(0);

/// Inicializa las variables globales de CRT (`argc`, `argv`, `environ`) con los argumentos del `.exe`
pub fn exe_win_path_bytes() -> &'static [u8] {
    unsafe {
        let len = EXE_WIN_LEN.load(Ordering::Acquire);
        let buf = &*EXE_WIN_PATH.get();
        &buf[..len.min(buf.len())]
    }
}

pub unsafe fn init_gnu_crt_state(argc: usize, argv: *const *const u8, envp: *const *const u8) {
    unsafe {
        unsafe extern "C" {
            static mut environ: *mut *mut u8;
            fn realpath(path: *const u8, resolved: *mut u8) -> *mut u8;
            fn getcwd(buf: *mut u8, size: usize) -> *mut u8;
        }

        // 1. Inicializar `environ` de glibc inmediatamente (indispensable con -nostartfiles)
        let env_arr = &mut *CRT_ENV_STORAGE.get();
        let mut e_idx = 0usize;
        if !envp.is_null() {
            while e_idx < 254 && !(*envp.add(e_idx)).is_null() {
                env_arr[e_idx] = *envp.add(e_idx) as *mut u8;
                e_idx += 1;
            }
        }
        env_arr[e_idx] = core::ptr::null_mut();
        *CRT_ENV_PTR.get() = env_arr.as_mut_ptr();
        environ = env_arr.as_mut_ptr();

        // 2. Registrar directorio de trabajo inicial
        if COLE_RUNTIME_DIR_LEN.load(Ordering::Acquire) == 0 {
            let mut cwd_tmp = [0u8; 512];
            if !getcwd(cwd_tmp.as_mut_ptr(), 500).is_null() && cwd_tmp[0] != 0 {
                let mut l = strlen(cwd_tmp.as_ptr() as *const i8).min(508);
                let rt = &mut *COLE_RUNTIME_DIR.get();
                rt[..l].copy_from_slice(&cwd_tmp[..l]);
                if l > 0 && rt[l - 1] != b'/' {
                    rt[l] = b'/';
                    l += 1;
                }
                rt[l] = 0;
                COLE_RUNTIME_DIR_LEN.store(l, Ordering::Release);
            }
        }

        // 3. Saltar todos los tokens iniciales que sean ld-linux*.so*, *ld-gnu-coledll.so o coletitas
        let mut skip = 0usize;
        if !argv.is_null() && argc >= 2 {
            while skip + 1 < argc {
                let p = *argv.add(skip);
                if p.is_null() {
                    break;
                }
                let len = strlen(p as *const i8);
                let tok = core::slice::from_raw_parts(p, len);
                let is_so = tok.windows(3).any(|w| w == b".so");
                let is_coletitas = tok.ends_with(b"/coletitas") || tok == b"coletitas";
                if is_so && tok.windows(7).any(|w| w == b"coledll") && COLE_INTERP_ABS_LEN.load(Ordering::Acquire) == 0 {
                    let mut rso = [0u8; 4096];
                    if !realpath(p, rso.as_mut_ptr()).is_null() && rso[0] != 0 {
                        let slen = strlen(rso.as_ptr() as *const i8).min(510);
                        let abs_dst = &mut *COLE_INTERP_ABS_PATH.get();
                        abs_dst[..slen].copy_from_slice(&rso[..slen]);
                        abs_dst[slen] = 0;
                        COLE_INTERP_ABS_LEN.store(slen, Ordering::Release);
                        if let Some(slash) = rso[..slen].iter().rposition(|&b| b == b'/') {
                            let dlen = (slash + 1).min(510);
                            let dir_dst = &mut *COLE_INTERP_DIR.get();
                            dir_dst[..dlen].copy_from_slice(&rso[..dlen]);
                            dir_dst[dlen] = 0;
                            COLE_INTERP_DIR_LEN.store(dlen, Ordering::Release);
                        }
                    }
                }
                if is_so || is_coletitas {
                    skip += 1;
                } else {
                    break;
                }
            }
        }

        // Fallback: descubrir ruta absoluta de ld-gnu-coledll.so desde /proc/self/maps
        if COLE_INTERP_ABS_LEN.load(Ordering::Acquire) == 0 {
            let mfd = open(b"/proc/self/maps\0".as_ptr(), O_RDONLY);
            if mfd >= 0 {
                let mut mbuf = [0u8; 8192];
                let nr = read(mfd, mbuf.as_mut_ptr() as *mut c_void, mbuf.len());
                let _ = close(mfd);
                if nr > 0 {
                    let mslice = &mbuf[..nr as usize];
                    for line in mslice.split(|&b| b == b'\n') {
                        if line.windows(17).any(|w| w == b"ld-gnu-coledll.so") {
                            if let Some(pos) = line.iter().position(|&b| b == b'/') {
                                let path_part = &line[pos..];
                                let plen = path_part.len().min(510);
                                let abs_dst = &mut *COLE_INTERP_ABS_PATH.get();
                                abs_dst[..plen].copy_from_slice(&path_part[..plen]);
                                abs_dst[plen] = 0;
                                COLE_INTERP_ABS_LEN.store(plen, Ordering::Release);
                                if let Some(slash) = path_part[..plen].iter().rposition(|&b| b == b'/') {
                                    let dlen = (slash + 1).min(510);
                                    let dir_dst = &mut *COLE_INTERP_DIR.get();
                                    dir_dst[..dlen].copy_from_slice(&path_part[..dlen]);
                                    dir_dst[dlen] = 0;
                                    COLE_INTERP_DIR_LEN.store(dlen, Ordering::Release);
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }

        let eff_argc = argc.saturating_sub(skip).max(1).min(62);
        *CRT_ARGC.get() = eff_argc as i32;

        let argv_arr = &mut *CRT_ARGV_STORAGE.get();
        for i in 0..eff_argc {
            let p = if !argv.is_null() { *argv.add(skip + i) } else { core::ptr::null() };
            argv_arr[i] = if !p.is_null() { p as *mut u8 } else { b"hola.exe\0".as_ptr() as *mut u8 };
        }
        argv_arr[eff_argc] = core::ptr::null_mut();
        *CRT_ARGV_PTR.get() = argv_arr.as_mut_ptr();

        // Ruta real del .exe (ver EXE_WIN_PATH) y actualizar argv[0] a formato Windows (`C:\...`)
        let mut real = [0u8; 4096];
        if !argv_arr[0].is_null() && !realpath(argv_arr[0], real.as_mut_ptr()).is_null() {
            let dst = &mut *EXE_WIN_PATH.get();
            dst[0] = b'C';
            dst[1] = b':';
            let mut o = 2usize;
            let mut k = 0usize;
            while k < real.len() && real[k] != 0 && o + 1 < dst.len() {
                dst[o] = if real[k] == b'/' { b'\\' } else { real[k] };
                o += 1;
                k += 1;
            }
            dst[o] = 0;
            EXE_WIN_LEN.store(o, Ordering::Release);
            argv_arr[0] = dst.as_mut_ptr();
            crate::log::cole_trace_path("ruta real del exe", real.as_ptr(), true, 0);
        }
    }
}

/// Accesores de solo lectura al estado CRT narrow (los usa `cole_crt.rs` para derivar argv/environ anchos).
pub unsafe fn crt_argc() -> i32 {
    unsafe { *CRT_ARGC.get() }
}

pub unsafe fn crt_argv() -> *mut *mut u8 {
    unsafe { *CRT_ARGV_PTR.get() }
}

pub unsafe fn crt_environ() -> *mut *mut u8 {
    unsafe { *CRT_ENV_PTR.get() }
}

// ============================================================================
// 1. KERNEL32.dll (Las 14 funciones importadas por `hola.exe`)
// ============================================================================

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_initialize_critical_section(cs: *mut ColeCriticalSection) {
    unsafe {
        if !cs.is_null() {
            (*cs).DebugInfo = core::ptr::null_mut();
            (*cs).LockCount = -1;
            (*cs).RecursionCount = 0;
            (*cs).OwningThread = core::ptr::null_mut();
            (*cs).LockSemaphore = core::ptr::null_mut();
            (*cs).SpinCount = 0;
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_enter_critical_section(cs: *mut ColeCriticalSection) {
    unsafe {
        if cs.is_null() {
            return;
        }
        let tid = current_tid() as usize as ColeHandle;
        let owner_atom = &*(&(*cs).OwningThread as *const ColeHandle as *const core::sync::atomic::AtomicPtr<c_void>);
        if owner_atom.load(Ordering::Acquire) == tid {
            (*cs).RecursionCount += 1;
            return;
        }
        while owner_atom
            .compare_exchange_weak(core::ptr::null_mut(), tid, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        (*cs).RecursionCount = 1;
        (*cs).LockCount = 0;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_leave_critical_section(cs: *mut ColeCriticalSection) {
    unsafe {
        if cs.is_null() {
            return;
        }
        let owner_atom = &*(&(*cs).OwningThread as *const ColeHandle as *const core::sync::atomic::AtomicPtr<c_void>);
        if (*cs).RecursionCount > 1 {
            (*cs).RecursionCount -= 1;
            return;
        }
        (*cs).RecursionCount = 0;
        (*cs).LockCount = -1;
        owner_atom.store(core::ptr::null_mut(), Ordering::Release);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_delete_critical_section(cs: *mut ColeCriticalSection) {
    unsafe {
        if !cs.is_null() {
            (*cs).LockCount = -1;
            (*cs).RecursionCount = 0;
            (*cs).OwningThread = core::ptr::null_mut();
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_last_error() -> u32 {
    get_last_error()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_set_last_error(err: u32) {
    set_last_error(err);
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_module_handle_a(module_name: *const u8) -> ColePtr {
    unsafe {
        if module_name.is_null() {
            let peb = current_peb();
            if is_valid_user_ptr(peb as usize) {
                return *(peb.add(0x10) as *const usize) as ColePtr;
            }
            return 0x140000000usize as ColePtr;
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

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_load_library_a(file_name: *const u8) -> ColePtr {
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

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_free_library(module: ColePtr) -> i32 {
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

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_proc_address(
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
            return find_export_in_module(
                mod_base,
                is_virtual,
                None,
                (proc_name as usize & 0xFFFF) as u16,
            );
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
            return resolve_gnu_coledll_symbol(slice);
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

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_set_unhandled_exception_filter(filter: ColePtr) -> ColePtr {
    filter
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

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn LoadLibraryW(file_name: *const u16) -> ColePtr {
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

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn LoadLibraryExW(
    file_name: *const u16,
    _file: ColeHandle,
    _flags: u32,
) -> ColePtr {
    // Flags (LOAD_LIBRARY_SEARCH_*, DONT_RESOLVE_DLL_REFERENCES…) — carga vía mismo LDR
    LoadLibraryW(file_name)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn LoadLibraryExA(
    file_name: *const u8,
    _file: ColeHandle,
    _flags: u32,
) -> ColePtr {
    gnu_k32_load_library_a(file_name)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn GetModuleHandleW(module_name: *const u16) -> ColePtr {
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

/// GET_MODULE_HANDLE_EX_FLAG_PIN = 1, UNCHANGED_REFCOUNT = 2, FROM_ADDRESS = 4
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn GetModuleHandleExW(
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

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn GetModuleHandleExA(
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

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn GetModuleFileNameW(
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
    if (module.is_null() || base == exe_base) && EXE_WIN_LEN.load(Ordering::Acquire) > 0 {
        let src = &*EXE_WIN_PATH.get();
        let full_len = EXE_WIN_LEN.load(Ordering::Acquire);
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
        unsafe extern "C" {
            fn getcwd(buf: *mut u8, size: usize) -> *mut u8;
        }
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
        let argv0 = (*CRT_ARGV_STORAGE.get())[0];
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

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn GetModuleFileNameA(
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

// Aliases KERNEL32 nombres canónicos → implementaciones existentes
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn LoadLibraryA(file_name: *const u8) -> ColePtr {
    gnu_k32_load_library_a(file_name)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn GetModuleHandleA(module_name: *const u8) -> ColePtr {
    gnu_k32_get_module_handle_a(module_name)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn FreeLibrary(module: ColePtr) -> i32 {
    gnu_k32_free_library(module)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn GetProcAddress(module: ColePtr, proc_name: *const u8) -> usize {
    gnu_k32_get_proc_address(module, proc_name)
}



#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_sleep(milliseconds: u32) {
    unsafe {
        let req = CTimeSpec {
            tv_sec: (milliseconds / 1000) as i64,
            tv_nsec: ((milliseconds % 1000) as i64) * 1_000_000,
        };
        let _ = nanosleep(&req, core::ptr::null_mut());
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_tls_alloc() -> u32 {
    unsafe {
        let used = &mut *TLS_USED.get();
        let hint = (NEXT_TLS_INDEX.load(Ordering::Relaxed) as usize).max(1);
        for off in 0..(MAX_TLS_SLOTS - 1) {
            let idx = 1 + ((hint - 1 + off) % (MAX_TLS_SLOTS - 1));
            if !used[idx] {
                used[idx] = true;
                NEXT_TLS_INDEX.store((idx + 1) as u32, Ordering::Relaxed);
                let slots = &mut *TLS_SLOTS_BY_TID.get();
                for t in 0..256 {
                    slots[t][idx] = 0;
                }
                return idx as u32;
            }
        }
        set_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
        0xFFFF_FFFF
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_tls_get_value(tls_index: u32) -> ColePtr {
    unsafe {
        set_last_error(0);
        let idx = tls_index as usize;
        if idx < MAX_TLS_SLOTS {
            let tslot = (gettid() as usize) % 256;
            (&*TLS_SLOTS_BY_TID.get())[tslot][idx] as ColePtr
        } else {
            core::ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_tls_set_value(tls_index: u32, tls_value: ColePtr) -> i32 {
    unsafe {
        let idx = tls_index as usize;
        if idx < MAX_TLS_SLOTS {
            let tslot = (gettid() as usize) % 256;
            (&mut *TLS_SLOTS_BY_TID.get())[tslot][idx] = tls_value as usize;
            if idx < 64 {
                let teb = current_teb();
                if is_valid_user_ptr(teb as usize) {
                    *(teb.add(0x1480 + idx * 8) as *mut usize) = tls_value as usize;
                }
            }
            1
        } else {
            0
        }
    }
}

/// Stub seguro para entradas IAT cuyo símbolo aún no fue resuelto: evita saltar a RIP=0x0 (SIGSEGV)
/// e imprime la dirección de retorno del módulo PE que intentó llamarlo.
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "win64" fn gnu_stub_unimplemented_import() -> usize {
    let ret: usize;
    unsafe {
        let fp: usize;
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags));
        if fp != 0 && (fp & 7) == 0 && is_valid_user_ptr(fp) {
            ret = *((fp + 8) as *const usize);
        } else {
            ret = 0;
        }
    }
    crate::log::cole_log_hex("[ld-gnu-coledll.so] WARN: llamada a import no implementado ret=", "", ret as u64);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_tls_free(tls_index: u32) -> i32 {
    unsafe {
        let idx = tls_index as usize;
        if idx > 0 && idx < MAX_TLS_SLOTS {
            (&mut *TLS_USED.get())[idx] = false;
            let slots = &mut *TLS_SLOTS_BY_TID.get();
            for t in 0..256 {
                slots[t][idx] = 0;
            }
        }
        1
    }
}

/// Pseudo-handle del proceso actual (−1)
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_current_process() -> ColeHandle {
    (-1isize) as ColeHandle
}

/// Pseudo-handle del hilo actual (−2)
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_current_thread() -> ColeHandle {
    (-2isize) as ColeHandle
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_current_process_id() -> u32 {
    unsafe { getpid() as u32 }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_current_thread_id() -> u32 {
    unsafe { gettid() as u32 }
}

/// IsDebuggerPresent → siempre 0 (no hay depurador Windows)
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_is_debugger_present() -> i32 {
    0
}

/// GetTickCount64 usando clock_gettime(CLOCK_MONOTONIC)
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_tick_count64() -> u64 {
    unsafe {
        let mut ts = CTimeSpec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // CLOCK_MONOTONIC = 1
        if clock_gettime(1, &mut ts) == 0 {
            (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
        } else {
            0
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_tick_count() -> u32 {
    unsafe { gnu_k32_get_tick_count64() as u32 }
}

#[derive(Copy, Clone)]
struct VAllocRegion {
    base: usize,
    size: usize,
    alloc_protect: u32,
}

const MAX_VALLOC_REGIONS: usize = 65536;
static VALLOC_REGIONS: SyncCell<[VAllocRegion; MAX_VALLOC_REGIONS]> = SyncCell::new([
    VAllocRegion {
        base: 0,
        size: 0,
        alloc_protect: 0,
    };
    MAX_VALLOC_REGIONS
]);
static VALLOC_LOCK: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

unsafe fn valloc_lock() {
    while VALLOC_LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

unsafe fn valloc_unlock() {
    VALLOC_LOCK.store(0, Ordering::Release);
}

unsafe fn valloc_record(base: usize, size: usize, alloc_protect: u32) {
    valloc_lock();
    let t = &mut *VALLOC_REGIONS.get();
    let mut empty: Option<usize> = None;
    let mut same: Option<usize> = None;
    for (i, slot) in t.iter().enumerate() {
        if slot.base == base {
            same = Some(i);
            break;
        }
        if slot.base == 0 && empty.is_none() {
            empty = Some(i);
        }
    }
    if let Some(i) = same.or(empty) {
        t[i] = VAllocRegion { base, size, alloc_protect };
    }
    valloc_unlock();
}

unsafe fn valloc_find(addr: usize) -> Option<VAllocRegion> {
    valloc_lock();
    let t = &*VALLOC_REGIONS.get();
    let mut r = None;
    for slot in t.iter() {
        if slot.base != 0 && addr >= slot.base && addr < slot.base.saturating_add(slot.size) {
            r = Some(*slot);
            break;
        }
    }
    valloc_unlock();
    r
}

unsafe fn valloc_remove(addr: usize) -> Option<VAllocRegion> {
    valloc_lock();
    let t = &mut *VALLOC_REGIONS.get();
    let mut r = None;
    for slot in t.iter_mut() {
        if slot.base != 0 && addr >= slot.base && addr < slot.base.saturating_add(slot.size) {
            r = Some(*slot);
            slot.base = 0;
            slot.size = 0;
            slot.alloc_protect = 0;
            break;
        }
    }
    valloc_unlock();
    r
}

fn parse_hex_range_line(line: &[u8]) -> Option<(usize, usize, [u8; 4])> {
    let mut i = 0usize;
    let mut start: usize = 0;
    let mut has_start = false;
    while i < line.len() {
        let c = line[i];
        let d = if c >= b'0' && c <= b'9' {
            (c - b'0') as usize
        } else if c >= b'a' && c <= b'f' {
            (c - b'a' + 10) as usize
        } else if c >= b'A' && c <= b'F' {
            (c - b'A' + 10) as usize
        } else {
            break;
        };
        start = (start << 4) | d;
        has_start = true;
        i += 1;
    }
    if !has_start || i >= line.len() || line[i] != b'-' {
        return None;
    }
    i += 1;
    let mut end: usize = 0;
    let mut has_end = false;
    while i < line.len() {
        let c = line[i];
        let d = if c >= b'0' && c <= b'9' {
            (c - b'0') as usize
        } else if c >= b'a' && c <= b'f' {
            (c - b'a' + 10) as usize
        } else if c >= b'A' && c <= b'F' {
            (c - b'A' + 10) as usize
        } else {
            break;
        };
        end = (end << 4) | d;
        has_end = true;
        i += 1;
    }
    if !has_end || i + 5 > line.len() || line[i] != b' ' {
        return None;
    }
    let perms = [line[i + 1], line[i + 2], line[i + 3], line[i + 4]];
    Some((start, end, perms))
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_virtual_query(
    address: ColePtr,
    buffer: *mut ColeMemoryBasicInformation,
    length: usize,
) -> usize {
    unsafe {
        let need = core::mem::size_of::<ColeMemoryBasicInformation>();
        if buffer.is_null() || length < need {
            set_last_error(87);
            return 0;
        }
        let addr = address as usize;
        const MAX_USER_VA: usize = 0x0000_7FFF_FFFF_0000;
        if addr >= MAX_USER_VA {
            set_last_error(87);
            return 0;
        }
        let page = addr & !0xFFF;

        // 1. Si cae dentro de una imagen PE cargada (.exe o .dll), devolver su sección exacta con Type = MEM_IMAGE
        if crate::pe_loader::query_pe_module_mbi(addr, &mut *buffer) {
            return need;
        }

        // 1b. Pila del hilo actual (TEB). Windows devuelve el rango de la pila, no el VMA de Linux:
        // los VMA de varias pilas contiguas se fusionan y el GC de IL2CPP (Boehm) calcularia
        // BaseAddress+RegionSize como tope de pila mucho mas alla del real.
        {
            let sb: usize;
            let sl: usize;
            core::arch::asm!(
                "mov {0}, gs:[0x08]",
                "mov {1}, gs:[0x10]",
                out(reg) sb,
                out(reg) sl,
                options(nostack, readonly, preserves_flags)
            );
            if sl != 0 && sb > sl && addr >= sl && addr < sb {
                *buffer = ColeMemoryBasicInformation {
                    BaseAddress: page as ColePtr,
                    AllocationBase: sl as ColePtr,
                    AllocationProtect: PAGE_READWRITE,
                    PartitionId: 0,
                    _pad0: 0,
                    RegionSize: sb.saturating_sub(page).max(0x1000),
                    State: MEM_COMMIT,
                    Protect: PAGE_READWRITE,
                    Type: MEM_PRIVATE,
                    _pad1: 0,
                };
                return need;
            }
        }

        // 2. Consultar /proc/self/maps para obtener el rango VMA real (o hueco MEM_FREE hasta el siguiente VMA)
        let fd = open(b"/proc/self/maps\0".as_ptr(), O_RDONLY);
        if fd >= 0 {
            let mut chunk = [0u8; 4096];
            let mut line = [0u8; 512];
            let mut lpos = 0usize;
            let mut found = false;

            'outer: loop {
                let n = read(fd, chunk.as_mut_ptr() as *mut c_void, chunk.len());
                if n <= 0 {
                    break;
                }
                for k in 0..(n as usize) {
                    let b = chunk[k];
                    if b == b'\n' {
                        if let Some((vma_start, vma_end, perms)) = parse_hex_range_line(&line[..lpos]) {
                            let capped_end = vma_end.min(MAX_USER_VA);
                            if capped_end > page {
                                if page < vma_start {
                                    // Hueco no mapeado antes de este VMA -> MEM_FREE
                                    let free_end = vma_start.min(MAX_USER_VA);
                                    *buffer = ColeMemoryBasicInformation {
                                        BaseAddress: page as ColePtr,
                                        AllocationBase: core::ptr::null_mut(),
                                        AllocationProtect: 0,
                                        PartitionId: 0,
                                        _pad0: 0,
                                        RegionSize: free_end.saturating_sub(page).max(0x1000),
                                        State: MEM_FREE,
                                        Protect: PAGE_NOACCESS,
                                        Type: 0,
                                        _pad1: 0,
                                    };
                                    found = true;
                                    break 'outer;
                                } else {
                                    // Dentro de este VMA [vma_start .. capped_end)
                                    let r = perms[0] == b'r';
                                    let w = perms[1] == b'w';
                                    let x = perms[2] == b'x';
                                    let shared = perms[3] == b's';
                                    let (state, prot) = if !r && !w && !x {
                                        (MEM_RESERVE, PAGE_NOACCESS)
                                    } else {
                                        let p = match (r, w, x) {
                                            (_, true, true) => PAGE_EXECUTE_READWRITE,
                                            (_, true, false) => PAGE_READWRITE,
                                            (_, false, true) => PAGE_EXECUTE_READ,
                                            (true, false, false) => PAGE_READONLY,
                                            _ => PAGE_NOACCESS,
                                        };
                                        (MEM_COMMIT, p)
                                    };
                                    let (alloc_base, alloc_prot) = if let Some(vr) = valloc_find(page) {
                                        (vr.base, vr.alloc_protect)
                                    } else {
                                        (vma_start, prot)
                                    };
                                    *buffer = ColeMemoryBasicInformation {
                                        BaseAddress: page as ColePtr,
                                        AllocationBase: alloc_base as ColePtr,
                                        AllocationProtect: alloc_prot,
                                        PartitionId: 0,
                                        _pad0: 0,
                                        RegionSize: capped_end.saturating_sub(page).max(0x1000),
                                        State: state,
                                        Protect: prot,
                                        Type: if shared { MEM_MAPPED } else { MEM_PRIVATE },
                                        _pad1: 0,
                                    };
                                    found = true;
                                    break 'outer;
                                }
                            }
                        }
                        lpos = 0;
                    } else if lpos + 1 < line.len() {
                        line[lpos] = b;
                        lpos += 1;
                    }
                }
            }
            let _ = close(fd);
            if found {
                return need;
            }
            // Si page está por encima del último VMA de usuario hasta MAX_USER_VA -> MEM_FREE
            *buffer = ColeMemoryBasicInformation {
                BaseAddress: page as ColePtr,
                AllocationBase: core::ptr::null_mut(),
                AllocationProtect: 0,
                PartitionId: 0,
                _pad0: 0,
                RegionSize: MAX_USER_VA.saturating_sub(page).max(0x1000),
                State: MEM_FREE,
                Protect: PAGE_NOACCESS,
                Type: 0,
                _pad1: 0,
            };
            return need;
        }

        *buffer = ColeMemoryBasicInformation {
            BaseAddress: page as ColePtr,
            AllocationBase: page as ColePtr,
            AllocationProtect: PAGE_READWRITE,
            PartitionId: 0,
            _pad0: 0,
            RegionSize: 0x10000,
            State: MEM_COMMIT,
            Protect: PAGE_READWRITE,
            Type: MEM_PRIVATE,
            _pad1: 0,
        };
        need
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_virtual_protect(
    address: ColePtr,
    size: usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    unsafe {
        if !old_protect.is_null() && is_valid_user_ptr(old_protect as usize) {
            *old_protect = PAGE_EXECUTE_READWRITE;
        }
        let page = (address as usize) & !0xFFF;
        let sz = ((address as usize - page) + size.max(1) + 0xFFF) & !0xFFF;
        if page >= USER_ADDR_MIN {
            // Mantener R/W/X en las secciones PE para que el pseudo-relocator de MinGW pueda escribir
            let prot = match new_protect & 0xFF {
                PAGE_NOACCESS => PROT_NONE,
                PAGE_READONLY => PROT_READ | PROT_EXEC,
                _ => PROT_READ | PROT_WRITE | PROT_EXEC,
            };
            let _ = mprotect(page as *mut c_void, sz, prot);
        }
        1
    }
}

// ============================================================================
// 2. api-ms-win-crt-* (UCRT / MSVCRT de MinGW resueltas contra `glibc`)
// ============================================================================

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_p_environ() -> *mut *mut *mut u8 {
    CRT_ENV_PTR.get()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_p_argc() -> *mut i32 {
    CRT_ARGC.get()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_p_argv() -> *mut *mut *mut u8 {
    CRT_ARGV_PTR.get()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_p_commode() -> *mut i32 {
    CRT_COMMODE.get()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_p_fmode() -> *mut i32 {
    CRT_FMODE.get()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_set_new_mode(new_mode: i32) -> i32 {
    CRT_NEW_MODE.swap(new_mode, Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_configthreadlocale(_flag: i32) -> i32 {
    -1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_setusermatherr(_pf: ColePtr) {}

#[repr(C)]
#[derive(Copy, Clone)]
struct CScopeRecord {
    begin_address: u32,
    end_address: u32,
    handler_address: u32,
    jump_target: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_c_specific_handler(
    exception_record: *mut crate::cole_console::ExceptionRecord,
    establisher_frame: u64,
    context_record: *mut ContextX64,
    dispatcher_context: *mut crate::cole_console::DispatcherContext,
) -> i32 {
    unsafe {
        if exception_record.is_null() || dispatcher_context.is_null() {
            return 1; // ExceptionContinueSearch
        }
        let handler_data = (*dispatcher_context).HandlerData as *const u32;
        if handler_data.is_null() || !is_valid_user_ptr(handler_data as usize) {
            return 1;
        }
        let image_base = (*dispatcher_context).ImageBase;
        let control_rva = ((*dispatcher_context).ControlPc.wrapping_sub(image_base)) as u32;
        let count = (*handler_data).min(1024) as usize;
        let records = handler_data.add(1) as *const CScopeRecord;
        let start_idx = ((*dispatcher_context).ScopeIndex as usize).min(count);

        if ((*exception_record).flags & 0x6) == 0 {
            // Pasada 1: búsqueda de manejador __except
            let mut ep = crate::cole_console::ExceptionPointers {
                ExceptionRecord: exception_record,
                ContextRecord: context_record,
            };
            for i in start_idx..count {
                let rec = *records.add(i);
                if control_rva >= rec.begin_address
                    && control_rva < rec.end_address
                    && rec.jump_target != 0
                {
                    let filter_res: i32 = if rec.handler_address == 1 {
                        1 // EXCEPTION_EXECUTE_HANDLER
                    } else {
                        let filter_va = (image_base + rec.handler_address as u64) as usize;
                        if is_valid_user_ptr(filter_va) {
                            type FilterFn = unsafe extern "win64" fn(
                                *mut crate::cole_console::ExceptionPointers,
                                u64,
                            ) -> i32;
                            let f: FilterFn = core::mem::transmute(filter_va);
                            f(&mut ep, establisher_frame)
                        } else {
                            0
                        }
                    };
                    if filter_res < 0 {
                        return 0; // ExceptionContinueExecution
                    }
                    if filter_res > 0 {
                        let target_va = (image_base + rec.jump_target as u64) as *mut c_void;
                        (*dispatcher_context).ScopeIndex = (i + 1) as u32;
                        crate::cole_console::RtlUnwindEx(
                            establisher_frame as *mut c_void,
                            target_va,
                            exception_record,
                            (*exception_record).code as usize as *mut c_void,
                            context_record,
                            (*dispatcher_context).HistoryTable,
                        );
                    }
                }
            }
        } else {
            // Pasada 2: desenrollado y ejecución de bloques __finally (jump_target == 0)
            let target_rva = ((*dispatcher_context).TargetIp.wrapping_sub(image_base)) as u32;
            for i in start_idx..count {
                let rec = *records.add(i);
                if control_rva >= rec.begin_address && control_rva < rec.end_address {
                    if rec.jump_target == 0 {
                        if ((*exception_record).flags & 4) != 0
                            && target_rva >= rec.begin_address
                            && target_rva < rec.end_address
                        {
                            break;
                        }
                        let term_va = (image_base + rec.handler_address as u64) as usize;
                        if is_valid_user_ptr(term_va) {
                            type TermFn = unsafe extern "win64" fn(u8, u64);
                            let tf: TermFn = core::mem::transmute(term_va);
                            tf(1, establisher_frame);
                        }
                    } else if rec.jump_target == target_rva {
                        break;
                    }
                }
            }
        }
        1 // ExceptionContinueSearch
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_set_app_type(_app_type: i32) {}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_configure_narrow_argv(_mode: i32) -> i32 {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_initialize_narrow_environment() -> i32 {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_set_invalid_parameter_handler(handler: ColePtr) -> ColePtr {
    handler
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_signal(_sig: i32, handler: ColePtr) -> ColePtr {
    handler
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_crt_atexit(func: Option<unsafe extern "win64" fn()>) -> i32 {
    unsafe {
        if let Some(f) = func {
            let cnt = *ATEXIT_COUNT.get();
            if cnt < 64 {
                (&mut *ATEXIT_FUNCS.get())[cnt] = Some(f);
                *ATEXIT_COUNT.get() = cnt + 1;
            }
        }
        0
    }
}

/// Estructura mínima compatible con `_onexit_table_t` del UCRT.
/// Layout: { _first, _last, _end } (3 punteros).
#[repr(C)]
pub struct OnExitTable {
    first: *mut usize,
    last: *mut usize,
    end: *mut usize,
}

/// Tabla estática de respaldo cuando el CRT no aporta su propia tabla.
static ONEXIT_STORAGE: SyncCell<[usize; 64]> = SyncCell::new([0; 64]);
static ONEXIT_USED: SyncCell<usize> = SyncCell::new(0);

/// `_initialize_onexit_table` — deja la tabla vacía y lista.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_initialize_onexit_table(table: *mut OnExitTable) -> i32 {
    unsafe {
        if table.is_null() {
            return -1;
        }
        let storage = ONEXIT_STORAGE.get() as *mut usize;
        (*table).first = storage;
        (*table).last = storage;
        (*table).end = storage.add(64);
        *ONEXIT_USED.get() = 0;
        0
    }
}

/// `_register_onexit_function` — registra un callback de salida.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_register_onexit_function(
    table: *mut OnExitTable,
    func: Option<unsafe extern "win64" fn()>,
) -> i32 {
    unsafe {
        if table.is_null() || func.is_none() {
            return -1;
        }
        let f = func.unwrap();
        // Preferir la tabla que nos pasan; si está llena o inválida, usar la global de atexit
        if !(*table).last.is_null()
            && !(*table).end.is_null()
            && ((*table).last as usize) < ((*table).end as usize)
        {
            *(*table).last = f as usize;
            (*table).last = (*table).last.add(1);
            return 0;
        }
        // Fallback a la tabla global
        let cnt = *ATEXIT_COUNT.get();
        if cnt < 64 {
            (&mut *ATEXIT_FUNCS.get())[cnt] = Some(f);
            *ATEXIT_COUNT.get() = cnt + 1;
            0
        } else {
            -1
        }
    }
}

/// `_execute_onexit_table` — ejecuta los callbacks en orden LIFO y vacía la tabla.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_execute_onexit_table(table: *mut OnExitTable) -> i32 {
    unsafe {
        if table.is_null() {
            return -1;
        }
        // Ejecutar desde last-1 hasta first (LIFO)
        let mut cur = (*table).last;
        let first = (*table).first;
        while !cur.is_null() && (cur as usize) > (first as usize) {
            cur = cur.sub(1);
            let addr = *cur;
            if addr != 0 {
                let f: unsafe extern "win64" fn() = core::mem::transmute(addr);
                f();
            }
            *cur = 0;
        }
        (*table).last = first;
        0
    }
}

unsafe fn run_atexit_handlers() {
    unsafe {
        let mut cnt = *ATEXIT_COUNT.get();
        while cnt > 0 {
            cnt -= 1;
            if let Some(f) = (&mut *ATEXIT_FUNCS.get())[cnt].take() {
                f();
            }
        }
        *ATEXIT_COUNT.get() = 0;
        let _ = fflush(core::ptr::null_mut());
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_cexit() {
    unsafe {
        run_atexit_handlers();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_exit(status: i32) -> ! {
    unsafe {
        crate::crash::report_exit("exit/ExitProcess", status as i64);
        crate::cole_ipc::notify_process_exit(status as u32);
        run_atexit_handlers();
        exit(status)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_quick_exit(status: i32) -> ! {
    unsafe {
        crate::crash::report_exit("_exit/quick_exit", status as i64);
        crate::cole_ipc::notify_process_exit(status as u32);
        let _ = fflush(core::ptr::null_mut());
        _exit(status)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_abort() -> ! {
    unsafe {
        crate::crash::report_exit("abort", 134);
        crate::cole_ipc::notify_process_exit(134);
        abort()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_initterm(
    first: *const Option<unsafe extern "win64" fn()>,
    last: *const Option<unsafe extern "win64" fn()>,
) {
    unsafe {
        let mut p = first;
        while (p as usize) < (last as usize) {
            if let Some(f) = *p {
                f();
            }
            p = p.add(1);
        }
    }
}
