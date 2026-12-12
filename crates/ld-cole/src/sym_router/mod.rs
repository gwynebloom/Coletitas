//! Reemplaza por completo al antiguo `gnu_bridge`.
//! `libcole-net.so`, `libcole-ole.so`, `libcole-dbg.so`, `libcole-ipc.so`, `libcole-ntsup.so` y `backends/*`).
//! Enrutador modular de símbolos PE -> `.so` (`libcole-nt.so`, `libcole-crt.so`, `libcole-advapi.so`,
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, Ordering};
use cole_sys::log::{cole_log, cole_log_hex};
use cole_sys::posix::{dlopen, dlsym, getcwd, realpath, stat, strlen};
use cole_sys::types::*;
use cole_sys::vtable::{
    ColeHostVtable, cole_interp_dir_bytes, cole_runtime_dir_bytes,
    host_vtable, register_win_symbol_resolver, shared_runtime,
};

pub const RTLD_LAZY: i32 = 1;
pub const RTLD_NOW: i32 = 2;
pub const RTLD_GLOBAL: i32 = 0x100;

type ResolveSymFn = unsafe extern "C" fn(*const u8, usize) -> usize;
type ResolveOrdFn = unsafe extern "C" fn(u16) -> usize;
type BackendInitFn = unsafe extern "C" fn(*const ColeHostVtable) -> i32;

struct SoModuleSlot {
    handle: SyncCell<*mut c_void>,
    resolve_sym: SyncCell<Option<ResolveSymFn>>,
    resolve_ord: SyncCell<Option<ResolveOrdFn>>,
    tried: AtomicI32,
}

impl SoModuleSlot {
    const fn new() -> Self {
        Self {
            handle: SyncCell::new(core::ptr::null_mut()),
            resolve_sym: SyncCell::new(None),
            resolve_ord: SyncCell::new(None),
            tried: AtomicI32::new(0),
        }
    }
}

static MOD_NT: SoModuleSlot = SoModuleSlot::new();
static MOD_CRT: SoModuleSlot = SoModuleSlot::new();
static MOD_ADVAPI: SoModuleSlot = SoModuleSlot::new();
static MOD_NET: SoModuleSlot = SoModuleSlot::new();
static MOD_OLE: SoModuleSlot = SoModuleSlot::new();
static MOD_DBG: SoModuleSlot = SoModuleSlot::new();
static MOD_IPC: SoModuleSlot = SoModuleSlot::new();
static MOD_NTSUP: SoModuleSlot = SoModuleSlot::new();
static MOD_UI: SoModuleSlot = SoModuleSlot::new();
static MOD_GL: SoModuleSlot = SoModuleSlot::new();
static MOD_AUDIO: SoModuleSlot = SoModuleSlot::new();
static MOD_TLS: SoModuleSlot = SoModuleSlot::new();

const PATHS_NT: [&[u8]; 4] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_nt.so\0",
    b"target/release/libcole_nt.so\0",
    b"./dist/libcole-nt.so\0",
    b"./libcole-nt.so\0",
];
#[cfg(any(target_env = "musl", feature = "musl"))]
const PATHS_CRT: [&[u8]; 4] = [
    b"./dist/libcole-hostc-musl.so\0",
    b"./libcole-hostc-musl.so\0",
    b"target/x86_64-unknown-linux-musl/release/libcole_hostc.so\0",
    b"target/release/libcole_hostc.so\0",
];
#[cfg(not(any(target_env = "musl", feature = "musl")))]
const PATHS_CRT: [&[u8]; 4] = [
    b"./dist/libcole-hostc-glibc.so\0",
    b"./libcole-hostc-glibc.so\0",
    b"target/x86_64-unknown-linux-gnu/release/libcole_hostc.so\0",
    b"target/release/libcole_hostc.so\0",
];
const PATHS_ADVAPI: [&[u8]; 4] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_advapi.so\0",
    b"target/release/libcole_advapi.so\0",
    b"./dist/libcole-advapi.so\0",
    b"./libcole-advapi.so\0",
];
const PATHS_NET: [&[u8]; 4] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_net.so\0",
    b"target/release/libcole_net.so\0",
    b"./dist/libcole-net.so\0",
    b"./libcole-net.so\0",
];
const PATHS_OLE: [&[u8]; 4] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_ole.so\0",
    b"target/release/libcole_ole.so\0",
    b"./dist/libcole-ole.so\0",
    b"./libcole-ole.so\0",
];
const PATHS_TLS: [&[u8]; 6] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_tls_openssl.so\0",
    b"target/release/libcole_tls_openssl.so\0",
    b"./dist/backends/libcole-tls-openssl.so\0",
    b"./backends/libcole-tls-openssl.so\0",
    b"./dist/libcole-tls-openssl.so\0",
    b"./libcole-tls-openssl.so\0",
];
const PATHS_DBG: [&[u8]; 4] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_dbg.so\0",
    b"target/release/libcole_dbg.so\0",
    b"./dist/libcole-dbg.so\0",
    b"./libcole-dbg.so\0",
];
const PATHS_IPC: [&[u8]; 4] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_ipc.so\0",
    b"target/release/libcole_ipc.so\0",
    b"./dist/libcole-ipc.so\0",
    b"./libcole-ipc.so\0",
];
const PATHS_NTSUP: [&[u8]; 4] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_ntsup.so\0",
    b"target/release/libcole_ntsup.so\0",
    b"./dist/libcole-ntsup.so\0",
    b"./libcole-ntsup.so\0",
];
const PATHS_UI: [&[u8]; 9] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_ui_wayland.so\0",
    b"./dist/backends/libcole-ui-wayland.so\0",
    b"./backends/libcole-ui-wayland.so\0",
    b"./libcole-ui-wayland.so\0",
    b"./dist/libcole-ui.so\0",
    b"./libcole-ui.so\0",
    b"target/x86_64-unknown-linux-gnu/release/libcole_ui_x11.so\0",
    b"./dist/backends/libcole-ui-x11.so\0",
    b"./backends/libcole-ui-x11.so\0",
];
const PATHS_GL: [&[u8]; 9] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_gl_egl.so\0",
    b"./dist/backends/libcole-gl-egl.so\0",
    b"./backends/libcole-gl-egl.so\0",
    b"./libcole-gl-egl.so\0",
    b"./dist/libcole-gl.so\0",
    b"./libcole-gl.so\0",
    b"target/x86_64-unknown-linux-gnu/release/libcole_gl_vk.so\0",
    b"./dist/backends/libcole-gl-vk.so\0",
    b"./backends/libcole-gl-vk.so\0",
];
const PATHS_AUDIO_PIPEWIRE: [&[u8]; 5] = [
    b"./dist/backends/libcole-audio-pipewire.so\0",
    b"./backends/libcole-audio-pipewire.so\0",
    b"./libcole-audio-pipewire.so\0",
    b"target/x86_64-unknown-linux-gnu/release/libcole_audio_pipewire.so\0",
    b"target/release/libcole_audio_pipewire.so\0",
];
const PATHS_AUDIO_ALSA: [&[u8]; 5] = [
    b"./dist/backends/libcole-audio-alsa.so\0",
    b"./backends/libcole-audio-alsa.so\0",
    b"./libcole-audio-alsa.so\0",
    b"target/x86_64-unknown-linux-gnu/release/libcole_audio_alsa.so\0",
    b"target/release/libcole_audio_alsa.so\0",
];
const PATHS_AUDIO_NOAUDIO: [&[u8]; 5] = [
    b"./dist/backends/libcole-noaudio.so\0",
    b"./backends/libcole-noaudio.so\0",
    b"./libcole-noaudio.so\0",
    b"target/x86_64-unknown-linux-gnu/release/libcole_noaudio.so\0",
    b"target/release/libcole_noaudio.so\0",
];
const PATHS_AUDIO: [&[u8]; 9] = [
    b"./dist/backends/libcole-audio-pipewire.so\0",
    b"./backends/libcole-audio-pipewire.so\0",
    b"./libcole-audio-pipewire.so\0",
    b"./dist/backends/libcole-audio-alsa.so\0",
    b"./backends/libcole-audio-alsa.so\0",
    b"./libcole-audio-alsa.so\0",
    b"./dist/backends/libcole-noaudio.so\0",
    b"./backends/libcole-noaudio.so\0",
    b"./libcole-noaudio.so\0",
];

/// Detecta si el entorno tiene PipeWire activo ($XDG_RUNTIME_DIR/pipewire-0 o libpipewire).
unsafe fn detect_pipewire_available() -> bool {
    let xdg = cole_sys::posix::getenv(b"XDG_RUNTIME_DIR\0".as_ptr());
    if !xdg.is_null() {
        let xlen = strlen(xdg);
        let mut pbuf = [0u8; 320];
        if xlen > 0 && xlen + 12 < pbuf.len() {
            pbuf[..xlen].copy_from_slice(core::slice::from_raw_parts(xdg, xlen));
            let suffix = b"/pipewire-0\0";
            pbuf[xlen..xlen + suffix.len()].copy_from_slice(suffix);
            let mut st = [0u8; 144];
            if stat(pbuf.as_ptr(), st.as_mut_ptr()) == 0 {
                return true;
            }
        }
    }
    let h = dlopen(b"libpipewire-0.3.so.0\0".as_ptr(), 1);
    !h.is_null()
}

pub unsafe fn init_process_crt_state(argc: usize, argv: *const *const u8, envp: *const *const u8) {
    let rt = shared_runtime();
    rt.ldr_entries_ptr = (*crate::pe_loader::LDR_ENTRIES_POOL.get()).as_mut_ptr();
    rt.ldr_pool_used_ptr = crate::pe_loader::LDR_POOL_USED.get();
    register_win_symbol_resolver(exported_resolve_win_symbol, exported_resolve_win_ordinal);

    if argc == 0 || argv.is_null() {
        return;
    }
    let mut exe_idx = 0usize;
    if argc >= 2 {
        let a0 = *argv;
        if !a0.is_null() {
            let len0 = strlen(a0);
            let s0 = core::slice::from_raw_parts(a0, len0);
            if s0.ends_with(b".so") || s0.windows(7).any(|w| w == b"ld-cole" || w == b"coledll") {
                exe_idx = 1;
            }
        }
    }

    // Guardar ruta del intérprete
    if exe_idx == 1 {
        let interp_arg = *argv;
        if !interp_arg.is_null() {
            let mut rbuf = [0u8; 512];
            let rp = realpath(interp_arg, rbuf.as_mut_ptr());
            let src = if !rp.is_null() { rp } else { interp_arg };
            let slen = strlen(src).min(rt.interp_abs_path.len() - 1);
            rt.interp_abs_path[..slen].copy_from_slice(core::slice::from_raw_parts(src, slen));
            rt.interp_abs_path[slen] = 0;
            rt.interp_abs_len = slen;
            if let Some(slash) = rt.interp_abs_path[..slen].iter().rposition(|&b| b == b'/') {
                rt.interp_dir[..=slash].copy_from_slice(&rt.interp_abs_path[..=slash]);
                rt.interp_dir[slash + 1] = 0;
                rt.interp_dir_len = slash + 1;
            }
        }
    }

    // Construir argv para el .exe
    let win_argc = (argc - exe_idx).min(31);
    rt.crt_argc = win_argc as i32;
    for i in 0..win_argc {
        rt.argv_storage[i] = *argv.add(exe_idx + i) as *mut u8;
    }
    rt.argv_storage[win_argc] = core::ptr::null_mut();
    rt.crt_argv = rt.argv_storage.as_mut_ptr();

    // Calcular ruta Windows C:\\... del .exe
    let exe_arg = *argv.add(exe_idx);
    if !exe_arg.is_null() {
        let mut rbuf = [0u8; 512];
        let rp = realpath(exe_arg, rbuf.as_mut_ptr());
        let unix_path = if !rp.is_null() {
            core::slice::from_raw_parts(rp, strlen(rp))
        } else {
            core::slice::from_raw_parts(exe_arg, strlen(exe_arg))
        };
        let mut wpos = 0usize;
        rt.exe_win_path[0] = b'C';
        rt.exe_win_path[1] = b':';
        wpos = 2;
        if unix_path.first() != Some(&b'/') {
            rt.exe_win_path[wpos] = b'\\';
            wpos += 1;
        }
        for &b in unix_path {
            if wpos + 1 >= rt.exe_win_path.len() {
                break;
            }
            rt.exe_win_path[wpos] = if b == b'/' { b'\\' } else { b };
            wpos += 1;
        }
        rt.exe_win_path[wpos] = 0;
        rt.exe_win_len = wpos;
    }

    // Copiar envp
    if !envp.is_null() {
        let mut ei = 0usize;
        while ei < 63 {
            let e = *envp.add(ei);
            if e.is_null() {
                break;
            }
            rt.env_storage[ei] = e as *mut u8;
            ei += 1;
        }
        rt.env_storage[ei] = core::ptr::null_mut();
        rt.crt_environ = rt.env_storage.as_mut_ptr();
    }
}

unsafe fn dlopen_newest(paths: &[&'static [u8]], flags: i32) -> (*mut c_void, &'static [u8]) {
    let interp_dir = cole_interp_dir_bytes();
    let local_rt_dir = cole_runtime_dir_bytes();
    let base_dirs: [&[u8]; 3] = [interp_dir, b"", local_rt_dir];

    let mut cand_paths = [[0u8; 512]; 16];
    let mut cand_labels: [&'static [u8]; 16] = [b""; 16];
    let mut cand_mtimes = [-1i64; 16];
    let mut cand_count = 0usize;

    for &bdir in &base_dirs {
        for &raw in paths {
            if cand_count >= 16 {
                break;
            }
            let raw_no_nul = if !raw.is_empty() && raw[raw.len() - 1] == 0 {
                &raw[..raw.len() - 1]
            } else {
                raw
            };
            if !bdir.is_empty() && raw_no_nul.starts_with(b"/") {
                continue;
            }
            let rel = if !bdir.is_empty() && raw_no_nul.starts_with(b"./") {
                &raw_no_nul[2..]
            } else {
                raw_no_nul
            };
            let total_len = bdir.len() + rel.len();
            if total_len == 0 || total_len >= 510 {
                continue;
            }
            let dst = &mut cand_paths[cand_count];
            dst[..bdir.len()].copy_from_slice(bdir);
            dst[bdir.len()..total_len].copy_from_slice(rel);
            dst[total_len] = 0;

            let mut st = [0u8; 144];
            if stat(dst.as_ptr(), st.as_mut_ptr()) == 0 {
                cand_mtimes[cand_count] = *(st.as_ptr().add(88) as *const i64);
            } else if !bdir.is_empty() {
                continue;
            }
            cand_labels[cand_count] = raw;
            cand_count += 1;
        }
    }

    for k in 0..cand_count {
        let h = dlopen(cand_paths[k].as_ptr(), flags);
        if !h.is_null() {
            // Inyectar ColeHostVtable inmediatamente en el módulo recién abierto
            let init_sym = dlsym(h, b"cole_backend_init\0".as_ptr());
            if !init_sym.is_null() {
                let init_fn: BackendInitFn = core::mem::transmute(init_sym);
                let _ = init_fn(host_vtable() as *const ColeHostVtable);
            }
            return (h, cand_labels[k]);
        }
    }
    (core::ptr::null_mut(), b"")
}

unsafe fn ensure_slot_loaded(
    slot: &SoModuleSlot,
    paths: &[&'static [u8]],
    sym_fn_name: &[u8],
    ord_fn_name: Option<&[u8]>,
) -> bool {
    if !(*slot.handle.get()).is_null() {
        return true;
    }
    if slot.tried.load(Ordering::Acquire) != 0 {
        return false;
    }
    let (h, _) = dlopen_newest(paths, RTLD_NOW | RTLD_GLOBAL);
    if !h.is_null() {
        *slot.handle.get() = h;
        let init_sym = dlsym(h, b"cole_backend_init\0".as_ptr());
        if !init_sym.is_null() {
            let init_fn: unsafe extern "C" fn(*const cole_sys::vtable::ColeHostVtable) -> i32 =
                core::mem::transmute(init_sym);
            let _ = init_fn(cole_sys::vtable::host_vtable() as *const cole_sys::vtable::ColeHostVtable);
        }
        let s = dlsym(h, sym_fn_name.as_ptr());
        if !s.is_null() {
            *slot.resolve_sym.get() = Some(core::mem::transmute(s));
        }
        if let Some(oname) = ord_fn_name {
            let o = dlsym(h, oname.as_ptr());
            if !o.is_null() {
                *slot.resolve_ord.get() = Some(core::mem::transmute(o));
            }
        }
        return true;
    }
    slot.tried.store(1, Ordering::Release);
    false
}

/// Consulta únicamente el despachador explícito `cole_*_resolve_symbol` (`extern "win64"`).
/// Nunca hace fallback a `dlsym`, evitando devolver símbolos SysV de `compiler_builtins`/`libc`
/// (como `memcmp`, `memcpy`, `memset`, `strlen`, `malloc`, `free`) a una IAT de Windows PE.
unsafe fn query_slot_explicit(
    slot: &SoModuleSlot,
    paths: &[&'static [u8]],
    sym_fn_name: &[u8],
    ord_fn_name: Option<&[u8]>,
    name: &[u8],
) -> usize {
    if !ensure_slot_loaded(slot, paths, sym_fn_name, ord_fn_name) {
        return 0;
    }
    if let Some(f) = *slot.resolve_sym.get() {
        let addr = f(name.as_ptr(), name.len());
        if addr != 0 {
            return addr;
        }
    }
    0
}

/// Fallback `dlsym` estricto solo para símbolos Win32 PascalCase (`A-Z`), nunca para C/POSIX/compiler_builtins.
unsafe fn query_slot_dlsym_win32(slot: &SoModuleSlot, name: &[u8]) -> usize {
    if name.is_empty() || !name[0].is_ascii_uppercase() || name.len() >= 127 {
        return 0;
    }
    let h = *slot.handle.get();
    if !h.is_null() {
        let mut cbuf = [0u8; 128];
        cbuf[..name.len()].copy_from_slice(name);
        cbuf[name.len()] = 0;
        let p = dlsym(h, cbuf.as_ptr());
        if !p.is_null() {
            return p as usize;
        }
    }
    0
}

unsafe fn query_slot(
    slot: &SoModuleSlot,
    paths: &[&'static [u8]],
    sym_fn_name: &[u8],
    ord_fn_name: Option<&[u8]>,
    name: &[u8],
) -> usize {
    let a = query_slot_explicit(slot, paths, sym_fn_name, ord_fn_name, name);
    if a != 0 {
        return a;
    }
    query_slot_dlsym_win32(slot, name)
}

pub unsafe fn ensure_cole_ui_loaded() -> bool {
    ensure_slot_loaded(&MOD_UI, &PATHS_UI, b"cole_ui_resolve_symbol\0", None)
}

pub unsafe fn ensure_cole_gl_loaded() -> bool {
    ensure_slot_loaded(&MOD_GL, &PATHS_GL, b"cole_gl_resolve_symbol\0", None)
}

unsafe fn try_load_slot(
    slot: &SoModuleSlot,
    paths: &[&'static [u8]],
    sym_fn_name: &[u8],
    ord_fn_name: Option<&[u8]>,
) -> bool {
    if !(*slot.handle.get()).is_null() {
        return true;
    }
    let (h, _) = dlopen_newest(paths, RTLD_NOW | RTLD_GLOBAL);
    if !h.is_null() {
        *slot.handle.get() = h;
        let init_sym = dlsym(h, b"cole_backend_init\0".as_ptr());
        if !init_sym.is_null() {
            let init_fn: unsafe extern "C" fn(*const cole_sys::vtable::ColeHostVtable) -> i32 =
                core::mem::transmute(init_sym);
            let _ = init_fn(cole_sys::vtable::host_vtable() as *const cole_sys::vtable::ColeHostVtable);
        }
        let s = dlsym(h, sym_fn_name.as_ptr());
        if !s.is_null() {
            *slot.resolve_sym.get() = Some(core::mem::transmute(s));
        }
        if let Some(oname) = ord_fn_name {
            let o = dlsym(h, oname.as_ptr());
            if !o.is_null() {
                *slot.resolve_ord.get() = Some(core::mem::transmute(o));
            }
        }
        return true;
    }
    false
}

pub unsafe fn ensure_cole_audio_loaded() -> bool {
    if !(*MOD_AUDIO.handle.get()).is_null() {
        return true;
    }
    if MOD_AUDIO.tried.load(Ordering::Acquire) != 0 {
        return false;
    }
    if detect_pipewire_available() {
        if try_load_slot(&MOD_AUDIO, &PATHS_AUDIO_PIPEWIRE, b"cole_audio_resolve_symbol\0", None) {
            cole_log("[ld-cole] Audio detectado: ", "PipeWire (libcole-audio-pipewire.so)");
            return true;
        }
    }
    if try_load_slot(&MOD_AUDIO, &PATHS_AUDIO_ALSA, b"cole_audio_resolve_symbol\0", None) {
        cole_log("[ld-cole] Audio detectado: ", "ALSA (libcole-audio-alsa.so)");
        return true;
    }
    if try_load_slot(&MOD_AUDIO, &PATHS_AUDIO_NOAUDIO, b"cole_audio_resolve_symbol\0", None) {
        cole_log("[ld-cole] Audio: sin servidor detectado, usando ", "libcole-noaudio.so");
        return true;
    }
    MOD_AUDIO.tried.store(1, Ordering::Release);
    false
}

pub unsafe fn lookup_cole_ui_symbol(name: &[u8]) -> usize {
    query_slot(&MOD_UI, &PATHS_UI, b"cole_ui_resolve_symbol\0", None, name)
}

pub unsafe fn resolve_cole_ui_symbol_logged(name: &[u8]) -> usize {
    let a = lookup_cole_ui_symbol(name);
    if a == 0 {
        if let Ok(s) = core::str::from_utf8(name) {
            cole_log("[ld-cole] SIMBOLO UI NO RESUELTO: ", s);
        }
    }
    a
}

pub unsafe fn lookup_cole_gl_symbol(name: &[u8]) -> usize {
    query_slot(&MOD_GL, &PATHS_GL, b"cole_gl_resolve_symbol\0", None, name)
}

pub unsafe fn resolve_cole_gl_symbol_logged(name: &[u8]) -> usize {
    let a = lookup_cole_gl_symbol(name);
    if a == 0 {
        if let Ok(s) = core::str::from_utf8(name) {
            cole_log("[ld-cole] SIMBOLO GL NO RESUELTO: ", s);
        }
    }
    a
}

pub unsafe fn lookup_cole_audio_symbol(name: &[u8]) -> usize {
    let _ = ensure_cole_audio_loaded();
    query_slot(&MOD_AUDIO, &PATHS_AUDIO, b"cole_audio_resolve_symbol\0", None, name)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn cole_stub_unimplemented_import() -> usize {
    0
}
}

#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

/// Resuelve únicamente los 28 símbolos propios del cargador PE (`ld-cole`) y delega el resto
/// a `libcole-nt.so`, `libcole-crt.so`, `libcole-advapi.so`, `libcole-net.so`, `libcole-ole.so`,
/// `libcole-dbg.so`, `libcole-ipc.so`, `libcole-ntsup.so` y `backends/*`.
pub unsafe fn resolve_cole_symbol(name: &[u8]) -> usize {
    if name.is_empty() {
        return 0;
    }

    // 1. Símbolos nativos del cargador PE (ld-cole)
    match name {
        b"GetModuleHandleA" => return fn_addr(crate::module_api::GetModuleHandleA as *const ()),
        b"GetModuleHandleW" => return fn_addr(crate::module_api::GetModuleHandleW as *const ()),
        b"GetModuleHandleExA" => return fn_addr(crate::module_api::GetModuleHandleExA as *const ()),
        b"GetModuleHandleExW" => return fn_addr(crate::module_api::GetModuleHandleExW as *const ()),
        b"GetModuleFileNameA" => return fn_addr(crate::module_api::GetModuleFileNameA as *const ()),
        b"GetModuleFileNameW" => return fn_addr(crate::module_api::GetModuleFileNameW as *const ()),
        b"LoadLibraryA" => return fn_addr(crate::module_api::LoadLibraryA as *const ()),
        b"LoadLibraryW" => return fn_addr(crate::module_api::LoadLibraryW as *const ()),
        b"LoadLibraryExA" => return fn_addr(crate::module_api::LoadLibraryExA as *const ()),
        b"LoadLibraryExW" => return fn_addr(crate::module_api::LoadLibraryExW as *const ()),
        b"FreeLibrary" => return fn_addr(crate::module_api::FreeLibrary as *const ()),
        b"GetProcAddress" => return fn_addr(crate::module_api::GetProcAddress as *const ()),
        b"DisableThreadLibraryCalls" => return fn_addr(crate::module_api::DisableThreadLibraryCalls as *const ()),
        b"FindResourceW" => return fn_addr(crate::pe_loader::FindResourceW as *const ()),
        b"FindResourceExW" => return fn_addr(crate::pe_loader::FindResourceExW as *const ()),
        b"FindResourceA" => return fn_addr(crate::pe_loader::FindResourceA as *const ()),
        b"FindResourceExA" => return fn_addr(crate::pe_loader::FindResourceExA as *const ()),
        b"LoadResource" => return fn_addr(crate::pe_loader::LoadResource as *const ()),
        b"LockResource" => return fn_addr(crate::pe_loader::LockResource as *const ()),
        b"SizeofResource" => return fn_addr(crate::pe_loader::SizeofResource as *const ()),
        b"FreeResource" => return fn_addr(crate::pe_loader::FreeResource as *const ()),
        b"EnumResourceNamesW" => return fn_addr(crate::pe_loader::EnumResourceNamesW as *const ()),
        b"EnumResourceNamesA" => return fn_addr(crate::pe_loader::EnumResourceNamesA as *const ()),
        b"LdrLoadDll" | b"ColeLdrLoadModule" => return fn_addr(crate::ldr_api::ColeLdrLoadModule as *const ()),
        b"LdrGetDllHandle" | b"ColeLdrGetModuleHandle" => return fn_addr(crate::ldr_api::ColeLdrGetModuleHandle as *const ()),
        b"LdrGetProcedureAddress" | b"ColeLdrGetProcAddress" => return fn_addr(crate::ldr_api::ColeLdrGetProcAddress as *const ()),
        b"LdrLockLoaderLock" | b"ColeLdrLock" => return fn_addr(crate::ldr_api::ColeLdrLock as *const ()),
        b"LdrUnlockLoaderLock" | b"ColeLdrUnlock" => return fn_addr(crate::ldr_api::ColeLdrUnlock as *const ()),
        b"LdrDisableThreadCalloutsForDll" | b"ColeLdrDisableThreadCallouts" => return fn_addr(crate::ldr_api::ColeLdrDisableThreadCallouts as *const ()),
        b"cole_ldr_find_module_by_base" => return fn_addr(crate::pe_loader::find_loaded_module_by_base as *const ()),
        b"cole_ldr_query_pe_module_mbi" => return fn_addr(crate::pe_loader::query_pe_module_mbi as *const ()),
        b"cole_ldr_populate_thread_static_tls" => return fn_addr(crate::pe_loader::populate_thread_static_tls as *const ()),
        b"cole_ldr_register_thread_tls_array" => return fn_addr(crate::pe_loader::register_thread_tls_array as *const ()),
        b"cole_ldr_run_pe_tls_thread_callbacks" => return fn_addr(crate::pe_loader::run_pe_tls_thread_callbacks as *const ()),
        _ => {}
    }

    // 2. Pasada explícita por los despachadores `cole_*_resolve_symbol` (siempre `extern "win64"`)
    let a = query_slot_explicit(&MOD_NT, &PATHS_NT, b"cole_nt_resolve_symbol\0", None, name);
    if a != 0 { return a; }

    let a = query_slot_explicit(&MOD_CRT, &PATHS_CRT, b"cole_crt_resolve_symbol\0", None, name);
    if a != 0 { return a; }

    let a = query_slot_explicit(&MOD_ADVAPI, &PATHS_ADVAPI, b"cole_advapi_resolve_symbol\0", None, name);
    if a != 0 { return a; }

    let a = query_slot_explicit(&MOD_NET, &PATHS_NET, b"cole_net_resolve_symbol\0", Some(b"cole_net_resolve_ordinal\0"), name);
    if a != 0 { return a; }

    let a = query_slot_explicit(&MOD_OLE, &PATHS_OLE, b"cole_ole_resolve_symbol\0", Some(b"cole_ole_resolve_ordinal\0"), name);
    if a != 0 { return a; }

    let a = query_slot_explicit(&MOD_DBG, &PATHS_DBG, b"cole_dbg_resolve_symbol\0", None, name);
    if a != 0 { return a; }

    let a = query_slot_explicit(&MOD_IPC, &PATHS_IPC, b"cole_ipc_resolve_symbol\0", None, name);
    if a != 0 { return a; }

    let a = query_slot_explicit(&MOD_NTSUP, &PATHS_NTSUP, b"cole_ntsup_resolve_symbol\0", None, name);
    if a != 0 { return a; }

    let a = query_slot_explicit(&MOD_UI, &PATHS_UI, b"cole_ui_resolve_symbol\0", None, name);
    if a != 0 { return a; }

    let _ = ensure_cole_audio_loaded();
    let a = query_slot_explicit(&MOD_AUDIO, &PATHS_AUDIO, b"cole_audio_resolve_symbol\0", None, name);
    if a != 0 { return a; }

    let a = query_slot_explicit(&MOD_GL, &PATHS_GL, b"cole_gl_resolve_symbol\0", None, name);
    if a != 0 { return a; }

    let a = query_slot_explicit(&MOD_TLS, &PATHS_TLS, b"cole_tls_resolve_symbol\0", None, name);
    if a != 0 { return a; }

    // 3. Fallback `dlsym` solo para símbolos Win32 PascalCase (nunca sobre MOD_CRT ni símbolos C/POSIX)
    if name[0].is_ascii_uppercase() {
        for slot in [
            &MOD_NT, &MOD_ADVAPI, &MOD_NET, &MOD_OLE, &MOD_DBG,
            &MOD_IPC, &MOD_NTSUP, &MOD_UI, &MOD_AUDIO, &MOD_GL, &MOD_TLS,
        ] {
            let a = query_slot_dlsym_win32(slot, name);
            if a != 0 { return a; }
        }
    }

    0
}

pub unsafe fn resolve_cole_ordinal_for_dll(dll_name: &str, ordinal: u16) -> usize {
    let bare = crate::pe_loader::strip_pe_ext(dll_name);
    if bare.eq_ignore_ascii_case("oleaut32") {
        if ensure_slot_loaded(&MOD_OLE, &PATHS_OLE, b"cole_ole_resolve_symbol\0", Some(b"cole_ole_resolve_ordinal\0")) {
            if let Some(f) = *MOD_OLE.resolve_ord.get() {
                let a = f(ordinal);
                if a != 0 {
                    return a;
                }
            }
        }
    }
    resolve_cole_ordinal(ordinal)
}

pub unsafe fn resolve_cole_ordinal(ordinal: u16) -> usize {
    if ensure_slot_loaded(&MOD_NET, &PATHS_NET, b"cole_net_resolve_symbol\0", Some(b"cole_net_resolve_ordinal\0")) {
        if let Some(f) = *MOD_NET.resolve_ord.get() {
            let a = f(ordinal);
            if a != 0 {
                return a;
            }
        }
    }
    0
}

pub unsafe extern "C" fn exported_resolve_win_symbol(name: *const u8, len: usize) -> usize {
    if name.is_null() || len == 0 {
        return 0;
    }
    resolve_cole_symbol(core::slice::from_raw_parts(name, len))
}

pub unsafe extern "C" fn exported_resolve_win_ordinal(dll: *const u8, len: usize, ordinal: u16) -> usize {
    let d = if dll.is_null() || len == 0 {
        ""
    } else {
        core::str::from_utf8(core::slice::from_raw_parts(dll, len)).unwrap_or("")
    };
    resolve_cole_ordinal_for_dll(d, ordinal)
}

pub unsafe fn cole_nt_dll_directory() -> *const u8 {
    let h = *MOD_NT.handle.get();
    if h.is_null() {
        return core::ptr::null();
    }
    let sym = dlsym(h, b"cole_nt_get_dll_directory\0".as_ptr());
    if sym.is_null() {
        return core::ptr::null();
    }
    let f: unsafe extern "C" fn() -> *const u8 = core::mem::transmute(sym);
    f()
}

pub unsafe fn cole_nt_added_dll_dir(idx: usize) -> *const u8 {
    let h = *MOD_NT.handle.get();
    if h.is_null() {
        return core::ptr::null();
    }
    let sym = dlsym(h, b"cole_nt_get_added_dll_dir\0".as_ptr());
    if sym.is_null() {
        return core::ptr::null();
    }
    let f: unsafe extern "C" fn(usize) -> *const u8 = core::mem::transmute(sym);
    f(idx)
}
