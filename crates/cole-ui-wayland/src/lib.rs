//! Protocolos: wl_compositor, xdg_wm_base, wl_shm, wl_seat (básico).
//! USER32 + GDI mínimo — Fase A: ventana Wayland + cola de mensajes.
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]


use core::cell::UnsafeCell;

#[path = "dialog/mod.rs"]
mod dialog;
#[path = "font/mod.rs"]
mod font;
mod gdiplus;

pub struct SyncCell<T>(pub UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    pub const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }
    #[inline(always)]
    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

#[inline(always)]
pub fn set_last_error(err: u32) {
    let mut teb: usize;
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "mov {0}, gs:[0x30]",
            out(reg) teb,
            options(nostack, preserves_flags, readonly)
        );
        #[cfg(target_arch = "x86")]
        core::arch::asm!(
            "mov {0}, fs:[0x18]",
            out(reg) teb,
            options(nostack, preserves_flags, readonly)
        );
        if teb < 0x10000 || teb >= cole_sys::types::USER_ADDR_MAX {
            teb = 0x0000_0000_7FFD_E000;
        }
        *((teb + 0x68) as *mut u32) = err;
    }
}

pub mod log {
    use cole_sys::posix::*;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    

    const RING: usize = 32;
    const MAX_LINES_PER_SEC: u64 = 400;
    static RECENT: [AtomicUsize; RING] = [const { AtomicUsize::new(0) }; RING];
    static RECENT_IDX: AtomicUsize = AtomicUsize::new(0);
    static WIN_START_MS: AtomicU64 = AtomicU64::new(0);
    static WIN_LINES: AtomicU64 = AtomicU64::new(0);
    static WIN_DROPPED: AtomicU64 = AtomicU64::new(0);

    fn now_ms() -> u64 {
        let mut ts = cole_sys::futex::Timespec { tv_sec: 0, tv_nsec: 0 };
        unsafe { clock_gettime(1, &mut ts) };
        (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
    }

    fn put(b: &[u8]) {
        unsafe {
            let _ = write(2, b.as_ptr(), b.len());
        }
    }

    static ST_PEEK: AtomicU64 = AtomicU64::new(0);
    static ST_ENUM: AtomicU64 = AtomicU64::new(0);
    static ST_IMM: AtomicU64 = AtomicU64::new(0);
    static ST_TICK: AtomicU64 = AtomicU64::new(0);
    static ST_LAST_MS: AtomicU64 = AtomicU64::new(0);

    use core::sync::atomic::AtomicI32;
    static UI_TRACE_ENABLED: AtomicI32 = AtomicI32::new(0);

    

    pub fn ui_trace_enabled() -> bool {
        let st = UI_TRACE_ENABLED.load(Ordering::Relaxed);
        if st != 0 {
            return st > 0;
        }
        let on = unsafe {
            let e1 = getenv(b"COLE_TRACE\0".as_ptr());
            let e2 = getenv(b"COLE_LOG\0".as_ptr());
            (!e1.is_null() && *e1 != 0 && *e1 != b'0')
                || (!e2.is_null() && *e2 != 0 && *e2 != b'0')
        };
        UI_TRACE_ENABLED.store(if on { 1 } else { -1 }, Ordering::Relaxed);
        on
    }

    fn put_u64(out: &mut [u8; 160], pos: &mut usize, mut v: u64) {
        let mut tmp = [0u8; 20];
        let mut n = 0;
        if v == 0 {
            tmp[0] = b'0';
            n = 1;
        }
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        while n > 0 && *pos < 158 {
            n -= 1;
            out[*pos] = tmp[n];
            *pos += 1;
        }
    }

    fn put_str(out: &mut [u8; 160], pos: &mut usize, s: &[u8]) {
        for &b in s {
            if *pos < 158 {
                out[*pos] = b;
                *pos += 1;
            }
        }
    }

    fn rss_mb() -> u64 {
        unsafe {
            let fd = open(b"/proc/self/statm\0".as_ptr(), 0, 0);
            if fd < 0 {
                return 0;
            }
            let mut b = [0u8; 128];
            let n = read(fd, b.as_mut_ptr(), 127);
            close(fd);
            if n <= 0 {
                return 0;
            }
            // formato: size resident shared ... (en paginas de 4 KiB)
            let mut i = 0usize;
            while i < n as usize && b[i] != b' ' {
                i += 1;
            }
            i += 1;
            let mut v = 0u64;
            while i < n as usize && b[i].is_ascii_digit() {
                v = v * 10 + (b[i] - b'0') as u64;
                i += 1;
            }
            v * 4096 / (1024 * 1024)
        }
    }

    /// kind: 0 = PeekMessage, 1 = EnumDisplaySettings, 2 = ImmGetContext.
    /// Cada ~1 s imprime llamadas/s y RSS, para ver que bucle gira y si crece la memoria.
    pub fn stat_tick(kind: u8) {
        if !ui_trace_enabled() {
            return;
        }
        match kind {
            0 => ST_PEEK.fetch_add(1, Ordering::Relaxed),
            1 => ST_ENUM.fetch_add(1, Ordering::Relaxed),
            _ => ST_IMM.fetch_add(1, Ordering::Relaxed),
        };
        if ST_TICK.fetch_add(1, Ordering::Relaxed) & 0xFF != 0 {
            return;
        }
        let now = now_ms();
        let last = ST_LAST_MS.load(Ordering::Relaxed);
        if last == 0 {
            ST_LAST_MS.store(now, Ordering::Relaxed);
            return;
        }
        if now - last < 1000 {
            return;
        }
        ST_LAST_MS.store(now, Ordering::Relaxed);
        let mut o = [0u8; 160];
        let mut p = 0usize;
        put_str(&mut o, &mut p, b"[cole_ui][stats] peek/s=");
        put_u64(&mut o, &mut p, ST_PEEK.swap(0, Ordering::Relaxed));
        put_str(&mut o, &mut p, b" enumdisp/s=");
        put_u64(&mut o, &mut p, ST_ENUM.swap(0, Ordering::Relaxed));
        put_str(&mut o, &mut p, b" imm/s=");
        put_u64(&mut o, &mut p, ST_IMM.swap(0, Ordering::Relaxed));
        put_str(&mut o, &mut p, b" rss_mb=");
        put_u64(&mut o, &mut p, rss_mb());
        put_str(&mut o, &mut p, b"\n");
        put(&o[..p]);
    }

    fn is_ui_error(prefix: &str, msg: &str) -> bool {
        let has = |h: &[u8], n: &[u8]| -> bool {
            if h.len() < n.len() { return false; }
            let mut i = 0usize;
            while i <= h.len() - n.len() {
                if &h[i..i + n.len()] == n { return true; }
                i += 1;
            }
            false
        };
        let pb = prefix.as_bytes();
        let mb = msg.as_bytes();
        for pat in &[b"ERROR".as_slice(), b"FATAL", b"PANIC", b"FALLO", b"fallo", b"fall\xC3\xB3"] {
            if has(pb, pat) || has(mb, pat) {
                return true;
            }
        }
        false
    }

    pub fn cole_log(prefix: &str, msg: &str) {
        // Silenciar logs informativos de UI por defecto (activar con COLE_LOG=1 o COLE_TRACE=1).
        if !ui_trace_enabled() && !is_ui_error(prefix, msg) {
            return;
        }
        // 1) Dedupe contra las ultimas RING entradas (no solo la ultima): un bucle caliente que
        //    alterna A,B,A,B (p.ej. ImmGetContext/EnumDisplaySettingsW por frame) quedaba sin filtrar
        //    y inundaba stderr a decenas de miles de lineas por segundo.
        let mut h64: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in prefix.as_bytes().iter().chain(msg.as_bytes()) {
            h64 = (h64 ^ b as u64).wrapping_mul(0x0100_0000_01b3);
        }
        let mut h: usize = (h64 ^ (h64 >> 32)) as usize;
        if h == 0 {
            h = 1;
        }
        for r in RECENT.iter() {
            if r.load(Ordering::Relaxed) == h {
                return;
            }
        }
        RECENT[RECENT_IDX.fetch_add(1, Ordering::Relaxed) % RING].store(h, Ordering::Relaxed);

        // 2) Tope global de lineas por segundo (red de seguridad contra cualquier otro bucle).
        let now = now_ms();
        let start = WIN_START_MS.load(Ordering::Relaxed);
        if now.wrapping_sub(start) >= 1000 {
            WIN_START_MS.store(now, Ordering::Relaxed);
            WIN_LINES.store(0, Ordering::Relaxed);
            let d = WIN_DROPPED.swap(0, Ordering::Relaxed);
            if d > 0 {
                put(b"[cole_ui] log: lineas suprimidas por rate-limit\n");
            }
        }
        if WIN_LINES.fetch_add(1, Ordering::Relaxed) >= MAX_LINES_PER_SEC {
            WIN_DROPPED.fetch_add(1, Ordering::Relaxed);
            return;
        }

        if !prefix.is_empty() {
            put(prefix.as_bytes());
        }
        if !msg.is_empty() {
            put(msg.as_bytes());
        }
        put(b"\n");
    }
}
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// libwayland-client (FFI mínimo)
// ---------------------------------------------------------------------------



// Opaque
#[repr(C)]
struct WlDisplay {
    _x: u8,
}
#[repr(C)]
struct WlRegistry {
    _x: u8,
}

#[repr(C)]
struct WlMessage {
    name: *const u8,
    signature: *const u8,
    types: *const *const WlInterface,
}
#[repr(C)]
struct WlInterface {
    name: *const u8,
    version: i32,
    method_count: i32,
    methods: *const WlMessage,
    event_count: i32,
    events: *const WlMessage,
}

// We use the system lib's interface symbols
unsafe impl Sync for WlMessage {}
unsafe impl Sync for WlInterface {}

#[repr(C)]
struct PtrArray<const N: usize>([*const WlInterface; N]);
unsafe impl<const N: usize> Sync for PtrArray<N> {}

#[repr(C)]
struct ListenerTable<const N: usize>([*const c_void; N]);
unsafe impl<const N: usize> Sync for ListenerTable<N> {}
use cole_sys::posix::*;
use cole_sys::vtable::{ColeHostVtable, register_host_vtable};

static WL_LIB: SyncCell<*mut c_void> = SyncCell::new(core::ptr::null_mut());

unsafe fn get_wl_sym(name: &[u8]) -> *mut c_void {
    let mut h = *WL_LIB.get();
    if h.is_null() {
        for cand in [
            b"libwayland-client.so.0\0".as_slice(),
            b"libwayland-client.so\0".as_slice(),
        ] {
            h = dlopen(cand.as_ptr(), 2);
            if !h.is_null() {
                *WL_LIB.get() = h;
                init_wl_interfaces(h);
                break;
            }
        }
    }
    if h.is_null() {
        return core::ptr::null_mut();
    }
    dlsym(h, name.as_ptr())
}

const fn empty_wl_iface(name: &'static [u8]) -> WlInterface {
    WlInterface {
        name: name.as_ptr(),
        version: 1,
        method_count: 0,
        methods: core::ptr::null(),
        event_count: 0,
        events: core::ptr::null(),
    }
}

static mut wl_registry_interface: WlInterface = empty_wl_iface(b"wl_registry\0");
static mut wl_compositor_interface: WlInterface = empty_wl_iface(b"wl_compositor\0");
static mut wl_shm_interface: WlInterface = empty_wl_iface(b"wl_shm\0");
static mut wl_shm_pool_interface: WlInterface = empty_wl_iface(b"wl_shm_pool\0");
static mut wl_buffer_interface: WlInterface = empty_wl_iface(b"wl_buffer\0");
static mut wl_surface_interface: WlInterface = empty_wl_iface(b"wl_surface\0");
static mut wl_seat_interface: WlInterface = empty_wl_iface(b"wl_seat\0");
static mut wl_pointer_interface: WlInterface = empty_wl_iface(b"wl_pointer\0");
static mut wl_keyboard_interface: WlInterface = empty_wl_iface(b"wl_keyboard\0");
static mut wl_output_interface: WlInterface = empty_wl_iface(b"wl_output\0");
static mut wl_subcompositor_interface: WlInterface = empty_wl_iface(b"wl_subcompositor\0");
static mut wl_subsurface_interface: WlInterface = empty_wl_iface(b"wl_subsurface\0");

unsafe fn init_wl_interfaces(h: *mut c_void) {
    for (sym, dst) in [
        (b"wl_registry_interface\0".as_slice(), &raw mut wl_registry_interface),
        (b"wl_compositor_interface\0".as_slice(), &raw mut wl_compositor_interface),
        (b"wl_shm_interface\0".as_slice(), &raw mut wl_shm_interface),
        (b"wl_shm_pool_interface\0".as_slice(), &raw mut wl_shm_pool_interface),
        (b"wl_buffer_interface\0".as_slice(), &raw mut wl_buffer_interface),
        (b"wl_surface_interface\0".as_slice(), &raw mut wl_surface_interface),
        (b"wl_seat_interface\0".as_slice(), &raw mut wl_seat_interface),
        (b"wl_pointer_interface\0".as_slice(), &raw mut wl_pointer_interface),
        (b"wl_keyboard_interface\0".as_slice(), &raw mut wl_keyboard_interface),
        (b"wl_output_interface\0".as_slice(), &raw mut wl_output_interface),
        (b"wl_subcompositor_interface\0".as_slice(), &raw mut wl_subcompositor_interface),
        (b"wl_subsurface_interface\0".as_slice(), &raw mut wl_subsurface_interface),
    ] {
        let p = dlsym(h, sym.as_ptr()) as *const WlInterface;
        if !p.is_null() {
            core::ptr::copy_nonoverlapping(p, dst, 1);
        }
    }
}

#[inline] unsafe fn wl_display_connect(name: *const u8) -> *mut WlDisplay {
    let p = get_wl_sym(b"wl_display_connect\0");
    if p.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn(*const u8) -> *mut WlDisplay = core::mem::transmute(p);
    f(name)
}
#[inline] unsafe fn wl_display_disconnect(d: *mut WlDisplay) {
    let p = get_wl_sym(b"wl_display_disconnect\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut WlDisplay) = core::mem::transmute(p);
        f(d);
    }
}
#[inline] unsafe fn wl_display_dispatch(d: *mut WlDisplay) -> i32 {
    let p = get_wl_sym(b"wl_display_dispatch\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(p);
    f(d)
}
#[inline] unsafe fn wl_display_dispatch_pending(d: *mut WlDisplay) -> i32 {
    let p = get_wl_sym(b"wl_display_dispatch_pending\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(p);
    f(d)
}
#[inline] unsafe fn wl_display_flush(d: *mut WlDisplay) -> i32 {
    let p = get_wl_sym(b"wl_display_flush\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(p);
    f(d)
}
#[inline] unsafe fn wl_display_roundtrip(d: *mut WlDisplay) -> i32 {
    let p = get_wl_sym(b"wl_display_roundtrip\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(p);
    f(d)
}
#[inline] unsafe fn wl_display_get_fd(d: *mut WlDisplay) -> i32 {
    let p = get_wl_sym(b"wl_display_get_fd\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(p);
    f(d)
}
#[inline] unsafe fn wl_display_prepare_read(d: *mut WlDisplay) -> i32 {
    let p = get_wl_sym(b"wl_display_prepare_read\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(p);
    f(d)
}
#[inline] unsafe fn wl_display_read_events(d: *mut WlDisplay) -> i32 {
    let p = get_wl_sym(b"wl_display_read_events\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(p);
    f(d)
}
#[inline] unsafe fn wl_display_cancel_read(d: *mut WlDisplay) {
    let p = get_wl_sym(b"wl_display_cancel_read\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut WlDisplay) = core::mem::transmute(p);
        f(d);
    }
}
#[inline] unsafe fn wl_proxy_add_listener(p_obj: *mut c_void, impl_fn: *const *const c_void, data: *mut c_void) -> i32 {
    let p = get_wl_sym(b"wl_proxy_add_listener\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut c_void, *const *const c_void, *mut c_void) -> i32 = core::mem::transmute(p);
    f(p_obj, impl_fn, data)
}
#[inline] unsafe fn wl_proxy_destroy(p_obj: *mut c_void) {
    let p = get_wl_sym(b"wl_proxy_destroy\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut c_void) = core::mem::transmute(p);
        f(p_obj);
    }
}

macro_rules! wl_proxy_marshal {
    ($($arg:tt)*) => {{
        let p = get_wl_sym(b"wl_proxy_marshal\0");
        if !p.is_null() {
            let f: unsafe extern "C" fn(*mut c_void, u32, ...) = core::mem::transmute(p);
            f($($arg)*);
        }
    }};
}

macro_rules! wl_proxy_marshal_constructor {
    ($($arg:tt)*) => {{
        let p = get_wl_sym(b"wl_proxy_marshal_constructor\0");
        if !p.is_null() {
            let f: unsafe extern "C" fn(*mut c_void, u32, *const WlInterface, ...) -> *mut c_void = core::mem::transmute(p);
            f($($arg)*)
        } else {
            core::ptr::null_mut()
        }
    }};
}

macro_rules! wl_proxy_marshal_constructor_versioned {
    ($($arg:tt)*) => {{
        let p = get_wl_sym(b"wl_proxy_marshal_constructor_versioned\0");
        if !p.is_null() {
            let f: unsafe extern "C" fn(*mut c_void, u32, *const WlInterface, u32, ...) -> *mut c_void = core::mem::transmute(p);
            f($($arg)*)
        } else {
            core::ptr::null_mut()
        }
    }};
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}




static NULL_IFACES_4: PtrArray<4> = PtrArray([ptr::null(); 4]);
static XDG_WM_BASE_GET_SURFACE_TYPES: PtrArray<2> = PtrArray([
    &raw const xdg_surface_interface,
    &raw const wl_surface_interface,
]);
static XDG_SURFACE_GET_TOPLEVEL_TYPES: PtrArray<1> = PtrArray([
    &raw const xdg_toplevel_interface,
]);

static XDG_WM_BASE_METHODS: [WlMessage; 4] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"create_positioner\0".as_ptr(), signature: b"n\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"get_xdg_surface\0".as_ptr(), signature: b"no\0".as_ptr(), types: XDG_WM_BASE_GET_SURFACE_TYPES.0.as_ptr() },
    WlMessage { name: b"pong\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static XDG_WM_BASE_EVENTS: [WlMessage; 1] = [
    WlMessage { name: b"ping\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static xdg_wm_base_interface: WlInterface = WlInterface {
    name: b"xdg_wm_base\0".as_ptr(),
    version: 1,
    method_count: 4,
    methods: XDG_WM_BASE_METHODS.as_ptr(),
    event_count: 1,
    events: XDG_WM_BASE_EVENTS.as_ptr(),
};

static XDG_SURFACE_METHODS: [WlMessage; 5] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"get_toplevel\0".as_ptr(), signature: b"n\0".as_ptr(), types: XDG_SURFACE_GET_TOPLEVEL_TYPES.0.as_ptr() },
    WlMessage { name: b"get_popup\0".as_ptr(), signature: b"n?oo\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_window_geometry\0".as_ptr(), signature: b"iiii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"ack_configure\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static XDG_SURFACE_EVENTS: [WlMessage; 1] = [
    WlMessage { name: b"configure\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static xdg_surface_interface: WlInterface = WlInterface {
    name: b"xdg_surface\0".as_ptr(),
    version: 1,
    method_count: 5,
    methods: XDG_SURFACE_METHODS.as_ptr(),
    event_count: 1,
    events: XDG_SURFACE_EVENTS.as_ptr(),
};

static XDG_TOPLEVEL_METHODS: [WlMessage; 14] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_parent\0".as_ptr(), signature: b"?o\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_title\0".as_ptr(), signature: b"s\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_app_id\0".as_ptr(), signature: b"s\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"show_window_menu\0".as_ptr(), signature: b"ouii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"move\0".as_ptr(), signature: b"ou\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"resize\0".as_ptr(), signature: b"ouu\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_max_size\0".as_ptr(), signature: b"ii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_min_size\0".as_ptr(), signature: b"ii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_maximized\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"unset_maximized\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_fullscreen\0".as_ptr(), signature: b"?o\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"unset_fullscreen\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_minimized\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static XDG_TOPLEVEL_EVENTS: [WlMessage; 2] = [
    WlMessage { name: b"configure\0".as_ptr(), signature: b"iia\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"close\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static xdg_toplevel_interface: WlInterface = WlInterface {
    name: b"xdg_toplevel\0".as_ptr(),
    version: 1,
    method_count: 14,
    methods: XDG_TOPLEVEL_METHODS.as_ptr(),
    event_count: 2,
    events: XDG_TOPLEVEL_EVENTS.as_ptr(),
};

static WP_VIEWPORTER_GET_VIEWPORT_TYPES: PtrArray<2> = PtrArray([
    &raw const wp_viewport_interface,
    &raw const wl_surface_interface,
]);
static WP_VIEWPORTER_METHODS: [WlMessage; 2] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"get_viewport\0".as_ptr(), signature: b"no\0".as_ptr(), types: WP_VIEWPORTER_GET_VIEWPORT_TYPES.0.as_ptr() },
];
static wp_viewporter_interface: WlInterface = WlInterface {
    name: b"wp_viewporter\0".as_ptr(),
    version: 1,
    method_count: 2,
    methods: WP_VIEWPORTER_METHODS.as_ptr(),
    event_count: 0,
    events: ptr::null(),
};

static WP_VIEWPORT_METHODS: [WlMessage; 3] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_source\0".as_ptr(), signature: b"ffff\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_destination\0".as_ptr(), signature: b"ii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static wp_viewport_interface: WlInterface = WlInterface {
    name: b"wp_viewport\0".as_ptr(),
    version: 1,
    method_count: 3,
    methods: WP_VIEWPORT_METHODS.as_ptr(),
    event_count: 0,
    events: ptr::null(),
};

static ZXDG_OUTPUT_MGR_GET_TYPES: PtrArray<2> = PtrArray([
    &raw const zxdg_output_v1_interface,
    &raw const wl_output_interface,
]);
static ZXDG_OUTPUT_MGR_METHODS: [WlMessage; 2] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"get_xdg_output\0".as_ptr(), signature: b"no\0".as_ptr(), types: ZXDG_OUTPUT_MGR_GET_TYPES.0.as_ptr() },
];
static zxdg_output_manager_v1_interface: WlInterface = WlInterface {
    name: b"zxdg_output_manager_v1\0".as_ptr(),
    version: 3,
    method_count: 2,
    methods: ZXDG_OUTPUT_MGR_METHODS.as_ptr(),
    event_count: 0,
    events: ptr::null(),
};

static ZXDG_OUTPUT_METHODS: [WlMessage; 1] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static ZXDG_OUTPUT_EVENTS: [WlMessage; 5] = [
    WlMessage { name: b"logical_position\0".as_ptr(), signature: b"ii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"logical_size\0".as_ptr(), signature: b"ii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"done\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"name\0".as_ptr(), signature: b"s\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"description\0".as_ptr(), signature: b"s\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static zxdg_output_v1_interface: WlInterface = WlInterface {
    name: b"zxdg_output_v1\0".as_ptr(),
    version: 3,
    method_count: 1,
    methods: ZXDG_OUTPUT_METHODS.as_ptr(),
    event_count: 5,
    events: ZXDG_OUTPUT_EVENTS.as_ptr(),
};

static ZXDG_DECORATION_MGR_GET_TYPES: PtrArray<2> = PtrArray([
    &raw const zxdg_toplevel_decoration_v1_interface,
    &raw const xdg_toplevel_interface,
]);
static ZXDG_DECORATION_MGR_METHODS: [WlMessage; 2] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"get_toplevel_decoration\0".as_ptr(), signature: b"no\0".as_ptr(), types: ZXDG_DECORATION_MGR_GET_TYPES.0.as_ptr() },
];
static zxdg_decoration_manager_v1_interface: WlInterface = WlInterface {
    name: b"zxdg_decoration_manager_v1\0".as_ptr(),
    version: 1,
    method_count: 2,
    methods: ZXDG_DECORATION_MGR_METHODS.as_ptr(),
    event_count: 0,
    events: ptr::null(),
};

static ZXDG_TOPLEVEL_DECORATION_METHODS: [WlMessage; 3] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_mode\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"unset_mode\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static ZXDG_TOPLEVEL_DECORATION_EVENTS: [WlMessage; 1] = [
    WlMessage { name: b"configure\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static zxdg_toplevel_decoration_v1_interface: WlInterface = WlInterface {
    name: b"zxdg_toplevel_decoration_v1\0".as_ptr(),
    version: 1,
    method_count: 3,
    methods: ZXDG_TOPLEVEL_DECORATION_METHODS.as_ptr(),
    event_count: 1,
    events: ZXDG_TOPLEVEL_DECORATION_EVENTS.as_ptr(),
};

static KDE_SERVER_DECORATION_MGR_CREATE_TYPES: PtrArray<2> = PtrArray([
    &raw const org_kde_kwin_server_decoration_interface,
    &raw const wl_surface_interface,
]);
static KDE_SERVER_DECORATION_MGR_METHODS: [WlMessage; 1] = [
    WlMessage { name: b"create\0".as_ptr(), signature: b"no\0".as_ptr(), types: KDE_SERVER_DECORATION_MGR_CREATE_TYPES.0.as_ptr() },
];
static KDE_SERVER_DECORATION_MGR_EVENTS: [WlMessage; 1] = [
    WlMessage { name: b"default_mode\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static org_kde_kwin_server_decoration_manager_interface: WlInterface = WlInterface {
    name: b"org_kde_kwin_server_decoration_manager\0".as_ptr(),
    version: 1,
    method_count: 1,
    methods: KDE_SERVER_DECORATION_MGR_METHODS.as_ptr(),
    event_count: 1,
    events: KDE_SERVER_DECORATION_MGR_EVENTS.as_ptr(),
};

static KDE_SERVER_DECORATION_METHODS: [WlMessage; 2] = [
    WlMessage { name: b"release\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"request_mode\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static KDE_SERVER_DECORATION_EVENTS: [WlMessage; 1] = [
    WlMessage { name: b"mode\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static org_kde_kwin_server_decoration_interface: WlInterface = WlInterface {
    name: b"org_kde_kwin_server_decoration\0".as_ptr(),
    version: 1,
    method_count: 2,
    methods: KDE_SERVER_DECORATION_METHODS.as_ptr(),
    event_count: 1,
    events: KDE_SERVER_DECORATION_EVENTS.as_ptr(),
};

static XDG_TOPLEVEL_ICON_MGR_CREATE_TYPES: PtrArray<1> = PtrArray([
    &raw const xdg_toplevel_icon_v1_interface,
]);
static XDG_TOPLEVEL_ICON_MGR_SET_TYPES: PtrArray<2> = PtrArray([
    &raw const xdg_toplevel_interface,
    &raw const xdg_toplevel_icon_v1_interface,
]);
static XDG_TOPLEVEL_ICON_MGR_METHODS: [WlMessage; 3] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"create_icon\0".as_ptr(), signature: b"n\0".as_ptr(), types: XDG_TOPLEVEL_ICON_MGR_CREATE_TYPES.0.as_ptr() },
    WlMessage { name: b"set_icon\0".as_ptr(), signature: b"o?o\0".as_ptr(), types: XDG_TOPLEVEL_ICON_MGR_SET_TYPES.0.as_ptr() },
];
static XDG_TOPLEVEL_ICON_MGR_EVENTS: [WlMessage; 2] = [
    WlMessage { name: b"icon_size\0".as_ptr(), signature: b"i\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"done\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static xdg_toplevel_icon_manager_v1_interface: WlInterface = WlInterface {
    name: b"xdg_toplevel_icon_manager_v1\0".as_ptr(),
    version: 1,
    method_count: 3,
    methods: XDG_TOPLEVEL_ICON_MGR_METHODS.as_ptr(),
    event_count: 2,
    events: XDG_TOPLEVEL_ICON_MGR_EVENTS.as_ptr(),
};

static XDG_TOPLEVEL_ICON_ADD_BUF_TYPES: PtrArray<2> = PtrArray([
    &raw const wl_buffer_interface,
    ptr::null(),
]);
static XDG_TOPLEVEL_ICON_METHODS: [WlMessage; 3] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_name\0".as_ptr(), signature: b"s\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"add_buffer\0".as_ptr(), signature: b"oi\0".as_ptr(), types: XDG_TOPLEVEL_ICON_ADD_BUF_TYPES.0.as_ptr() },
];
static xdg_toplevel_icon_v1_interface: WlInterface = WlInterface {
    name: b"xdg_toplevel_icon_v1\0".as_ptr(),
    version: 1,
    method_count: 3,
    methods: XDG_TOPLEVEL_ICON_METHODS.as_ptr(),
    event_count: 0,
    events: ptr::null(),
};

// Without xdg-shell codegen, Phase A creates connection + surface via compositor only
// and uses a minimal message queue so the PE does not crash on USER32 imports.

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_CLASS_DOES_NOT_EXIST: u32 = 1411;
const ERROR_CANNOT_FIND_WND_CLASS: u32 = 1411;

// Window messages
const WM_NULL: u32 = 0x0000;
const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_MOVE: u32 = 0x0003;
const WM_SIZE: u32 = 0x0005;
const WM_WINDOWPOSCHANGED: u32 = 0x0047;

#[repr(C)]
struct WindowPos {
    hwnd: *mut c_void,
    hwnd_insert_after: *mut c_void,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    flags: u32,
    _pad: u32,
}
const WM_CLOSE: u32 = 0x0010;
const WM_QUIT: u32 = 0x0012;
const WM_PAINT: u32 = 0x000F;
const WM_SETTEXT: u32 = 0x000C;
const WM_GETTEXT: u32 = 0x000D;
const WM_TIMER: u32 = 0x0113;

const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const SW_SHOWNORMAL: i32 = 1;

const GWLP_USERDATA: i32 = -21;
const GWLP_WNDPROC: i32 = -4;
const GWL_STYLE: i32 = -16;
const GWL_EXSTYLE: i32 = -20;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

const MAX_CLASS: usize = 64;
const MAX_HWND: usize = 128;
const MAX_MSG: usize = 512;

type WndProc = cole_sys::cole_winapi_ty!(unsafe fn(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize);

#[derive(Copy, Clone)]
struct WndClass {
    used: bool,
    name: [u16; 64],
    wndproc: usize,
    style: u32,
    cb_wnd_extra: i32,
    hicon_big: usize,
    hicon_sm: usize,
}

#[derive(Copy, Clone)]
struct Window {
    used: bool,
    class_i: usize,
    wndproc: usize,
    style: u32,
    ex_style: u32,
    userdata: isize,
    hinstance: usize,
    extra: [isize; 16],
    visible: bool,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    title: [u16; 128],
    destroy: bool,
    parent: usize,
    wl_surface: *mut c_void,
    xdg_surface: *mut c_void,
    xdg_toplevel: *mut c_void,
    fullscreen: bool,
    hicon_big: usize,
    hicon_sm: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Msg {
    pub hwnd: *mut c_void,
    pub message: u32,
    pub wparam: usize,
    pub lparam: isize,
    pub time: u32,
    pub pt_x: i32,
    pub pt_y: i32,
}

static CLASSES: SyncCell<[WndClass; MAX_CLASS]> = SyncCell::new(
    [WndClass {
        used: false,
        name: [0; 64],
        wndproc: 0,
        style: 0,
        cb_wnd_extra: 0,
        hicon_big: 0,
        hicon_sm: 0,
    }; MAX_CLASS],
);

static WINDOWS: SyncCell<[Window; MAX_HWND]> = SyncCell::new(
    [Window {
        used: false,
        class_i: 0,
        wndproc: 0,
        style: 0,
        ex_style: 0,
        userdata: 0,
        hinstance: 0,
        extra: [0; 16],
        visible: false,
        x: 0,
        y: 0,
        w: 800,
        h: 600,
        title: [0; 128],
        destroy: false,
        parent: 0,
        wl_surface: ptr::null_mut(),
        xdg_surface: ptr::null_mut(),
        xdg_toplevel: ptr::null_mut(),
        fullscreen: false,
        hicon_big: 0,
        hicon_sm: 0,
    }; MAX_HWND],
);

static MSGQ: SyncCell<[Msg; MAX_MSG]> = SyncCell::new(
    [Msg {
        hwnd: ptr::null_mut(),
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt_x: 0,
        pt_y: 0,
    }; MAX_MSG],
);
static MSG_HEAD: AtomicU32 = AtomicU32::new(0);
static MSG_TAIL: AtomicU32 = AtomicU32::new(0);
static MSG_COUNT: AtomicU32 = AtomicU32::new(0);
static QUIT_POSTED: AtomicI32 = AtomicI32::new(0);
static QUIT_CODE: AtomicI32 = AtomicI32::new(0);

static DISPLAY: AtomicUsize = AtomicUsize::new(0);
static COMPOSITOR: AtomicUsize = AtomicUsize::new(0);
static XDG_WM_BASE: AtomicUsize = AtomicUsize::new(0);
static VIEWPORTER: AtomicUsize = AtomicUsize::new(0);
static SUBCOMPOSITOR: AtomicUsize = AtomicUsize::new(0);
static XDG_DECORATION_MGR: AtomicUsize = AtomicUsize::new(0);
static KDE_DECORATION_MGR: AtomicUsize = AtomicUsize::new(0);
static XDG_ICON_MGR: AtomicUsize = AtomicUsize::new(0);
static WIN_VIEWPORT: [AtomicUsize; MAX_HWND] = [const { AtomicUsize::new(0) }; MAX_HWND];
static WIN_XDG_DECORATION: [AtomicUsize; MAX_HWND] = [const { AtomicUsize::new(0) }; MAX_HWND];
static WIN_KDE_DECORATION: [AtomicUsize; MAX_HWND] = [const { AtomicUsize::new(0) }; MAX_HWND];
static WIN_SSD_MODE: [AtomicU32; MAX_HWND] = [const { AtomicU32::new(0) }; MAX_HWND];
static WIN_CSD_SURF: [AtomicUsize; MAX_HWND] = [const { AtomicUsize::new(0) }; MAX_HWND];
static WIN_CSD_SUBSURF: [AtomicUsize; MAX_HWND] = [const { AtomicUsize::new(0) }; MAX_HWND];
static WIN_CSD_BUF: [AtomicUsize; MAX_HWND] = [const { AtomicUsize::new(0) }; MAX_HWND];
static WIN_ICON_BUF64: [AtomicUsize; MAX_HWND] = [const { AtomicUsize::new(0) }; MAX_HWND];
static WIN_ICON_BUF32: [AtomicUsize; MAX_HWND] = [const { AtomicUsize::new(0) }; MAX_HWND];
static WIN_MAXIMIZED: [AtomicU32; MAX_HWND] = [const { AtomicU32::new(0) }; MAX_HWND];
static WIN_FS_SENT: [AtomicU32; MAX_HWND] = [const { AtomicU32::new(0) }; MAX_HWND];
static WIN_CDS_FS: [AtomicU32; MAX_HWND] = [const { AtomicU32::new(0) }; MAX_HWND];
static WIN_FS_ACK: [AtomicU32; MAX_HWND] = [const { AtomicU32::new(0) }; MAX_HWND];
static WIN_UNFS_PENDING: [AtomicU32; MAX_HWND] = [const { AtomicU32::new(0) }; MAX_HWND];
static WIN_PRE_FS_W: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
static WIN_PRE_FS_H: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
static WIN_FS_MON_W: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
static WIN_FS_MON_H: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
static VIRTUAL_MODE_W: AtomicI32 = AtomicI32::new(0);
static VIRTUAL_MODE_H: AtomicI32 = AtomicI32::new(0);
static VIRTUAL_MODE_MON: AtomicUsize = AtomicUsize::new(usize::MAX);
static XDG_OUTPUT_MGR: AtomicUsize = AtomicUsize::new(0);
static WIN_OUTPUT_MON: [AtomicUsize; MAX_HWND] = [const { AtomicUsize::new(usize::MAX) }; MAX_HWND];
static WL_OUTPUT_COUNT: AtomicUsize = AtomicUsize::new(0);
static WIN_PRE_MAX_W: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
static WIN_PRE_MAX_H: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];

#[repr(C)]
struct WlArray {
    size: usize,
    alloc: usize,
    data: *const u32,
}
static POINTER_CSD_WIN: AtomicUsize = AtomicUsize::new(0);
static CSD_PTR_X: AtomicI32 = AtomicI32::new(0);
static CSD_PTR_Y: AtomicI32 = AtomicI32::new(0);
static LAST_PTR_SERIAL: AtomicU32 = AtomicU32::new(0);
const CSD_TITLE_H: i32 = 30;
static WIN_SURF_W: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
static WIN_SURF_H: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
static WIN_STALE_CFG_W: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
static WIN_STALE_CFG_H: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
static SEAT: AtomicUsize = AtomicUsize::new(0);
static POINTER: AtomicUsize = AtomicUsize::new(0);
static KEYBOARD: AtomicUsize = AtomicUsize::new(0);
static WL_OK: AtomicI32 = AtomicI32::new(0);
static FOCUS_HWND: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_HWND: AtomicUsize = AtomicUsize::new(0);
static RENDER_WIN_IDX: AtomicUsize = AtomicUsize::new(0);

fn hwnd_of(i: usize) -> *mut c_void {
    (0xE000_0000usize | i) as *mut c_void
}
fn hwnd_idx(h: *mut c_void) -> Option<usize> {
    let v = h as usize;
    if v & 0xE000_0000 != 0xE000_0000 {
        return None;
    }
    let i = v & 0x0FFF_FFFF;
    if i == 0 || i >= MAX_HWND {
        return None;
    }
    unsafe {
        if (*WINDOWS.get())[i].used {
            Some(i)
        } else {
            None
        }
    }
}

fn utf16_eq_name(a: &[u16], b: *const u16) -> bool {
    if b.is_null() {
        return false;
    }
    let mut i = 0usize;
    unsafe {
        while i < a.len() {
            let wb = *b.add(i);
            if a[i] != wb {
                return false;
            }
            if wb == 0 {
                return true;
            }
            i += 1;
        }
    }
    false
}

fn copy_utf16(dst: &mut [u16], src: *const u16) {
    if src.is_null() {
        dst[0] = 0;
        return;
    }
    let mut i = 0usize;
    unsafe {
        while i + 1 < dst.len() {
            let w = *src.add(i);
            dst[i] = w;
            if w == 0 {
                return;
            }
            i += 1;
        }
    }
    dst[dst.len() - 1] = 0;
}

fn utf16_slice_to_utf8_cstr(src: &[u16], out: &mut [u8]) -> usize {
    if out.is_empty() {
        return 0;
    }
    let max_out = out.len() - 1;
    let mut i = 0usize;
    let mut k = 0usize;
    while i < src.len() && src[i] != 0 {
        let u = src[i] as u32;
        i += 1;
        let cp = if (0xD800..=0xDBFF).contains(&u) && i < src.len() && (0xDC00..=0xDFFF).contains(&(src[i] as u32)) {
            let lo = src[i] as u32;
            i += 1;
            0x10000 + (((u - 0xD800) << 10) | (lo - 0xDC00))
        } else {
            u
        };
        if cp < 0x80 {
            if k + 1 > max_out { break; }
            out[k] = cp as u8;
            k += 1;
        } else if cp < 0x800 {
            if k + 2 > max_out { break; }
            out[k] = (0xC0 | (cp >> 6)) as u8;
            out[k + 1] = (0x80 | (cp & 0x3F)) as u8;
            k += 2;
        } else if cp < 0x10000 {
            if k + 3 > max_out { break; }
            out[k] = (0xE0 | (cp >> 12)) as u8;
            out[k + 1] = (0x80 | ((cp >> 6) & 0x3F)) as u8;
            out[k + 2] = (0x80 | (cp & 0x3F)) as u8;
            k += 3;
        } else {
            if k + 4 > max_out { break; }
            out[k] = (0xF0 | (cp >> 18)) as u8;
            out[k + 1] = (0x80 | ((cp >> 12) & 0x3F)) as u8;
            out[k + 2] = (0x80 | ((cp >> 6) & 0x3F)) as u8;
            out[k + 3] = (0x80 | (cp & 0x3F)) as u8;
            k += 4;
        }
    }
    out[k] = 0;
    k
}

unsafe fn ansi_or_utf8_to_utf16(src: *const u8, dst: &mut [u16]) {
    if dst.is_empty() {
        return;
    }
    if src.is_null() {
        dst[0] = 0;
        return;
    }
    let mut len = 0usize;
    while len < 512 && *src.add(len) != 0 {
        len += 1;
    }
    let bytes = core::slice::from_raw_parts(src, len);
    let mut out_i = 0usize;
    let cap = dst.len() - 1;
    if let Ok(s) = core::str::from_utf8(bytes) {
        for ch in s.encode_utf16() {
            if out_i >= cap { break; }
            dst[out_i] = ch;
            out_i += 1;
        }
    } else {
        for &b in bytes {
            if out_i >= cap { break; }
            dst[out_i] = b as u16;
            out_i += 1;
        }
    }
    dst[out_i] = 0;
}

static MSG_LOCK: AtomicU32 = AtomicU32::new(0);

#[inline(always)]
fn msgq_lock() {
    while MSG_LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline(always)]
fn msgq_unlock() {
    MSG_LOCK.store(0, Ordering::Release);
}

static DIAG_PEEK_N: AtomicU32 = AtomicU32::new(0);
static DIAG_DISP_N: AtomicU32 = AtomicU32::new(0);
static DIAG_RAWB_N: AtomicU32 = AtomicU32::new(0);
static DIAG_RAWD_N: AtomicU32 = AtomicU32::new(0);
static DIAG_GAKS_N: AtomicU32 = AtomicU32::new(0);
static DIAG_GKS_N: AtomicU32 = AtomicU32::new(0);
static DIAG_LAST_MS: AtomicU32 = AtomicU32::new(0);
static DIAG_LINES: AtomicU32 = AtomicU32::new(0);

fn fmt_u64_to(out: &mut [u8], mut pos: usize, prefix: &[u8], mut val: u64) -> usize {
    for &b in prefix {
        if pos < out.len() {
            out[pos] = b;
            pos += 1;
        }
    }
    let mut d = [0u8; 20];
    let mut n = 0usize;
    if val == 0 {
        d[0] = b'0';
        n = 1;
    } else {
        while val > 0 {
            d[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
    }
    while n > 0 && pos < out.len() {
        n -= 1;
        out[pos] = d[n];
        pos += 1;
    }
    pos
}

fn fmt_hex_to(out: &mut [u8], mut pos: usize, prefix: &[u8], val: usize, nibbles: usize) -> usize {
    for &b in prefix {
        if pos < out.len() {
            out[pos] = b;
            pos += 1;
        }
    }
    for sh in (0..nibbles).rev() {
        if pos < out.len() {
            let nib = ((val >> (sh * 4)) & 0xF) as u8;
            out[pos] = if nib < 10 { b'0' + nib } else { b'A' + (nib - 10) };
            pos += 1;
        }
    }
    pos
}

unsafe fn emit_raw_stderr(line: &[u8]) {
    if !crate::log::ui_trace_enabled() {
        return;
    }
    let _ = write(2, line.as_ptr(), line.len());
}

unsafe fn diag_input_tick() {
    if !crate::log::ui_trace_enabled() {
        return;
    }
    if DIAG_LINES.load(Ordering::Relaxed) >= 600 {
        return;
    }
    let now = now_ms() as u32;
    let last = DIAG_LAST_MS.load(Ordering::Relaxed);
    if last == 0 {
        DIAG_LAST_MS.store(now, Ordering::Relaxed);
        return;
    }
    if now.wrapping_sub(last) < 2000 {
        return;
    }
    DIAG_LAST_MS.store(now, Ordering::Relaxed);
    DIAG_LINES.fetch_add(1, Ordering::Relaxed);
    
    let mut b = [0u8; 192];
    let mut p = 0usize;
    let push_s = |buf: &mut [u8; 192], pos: &mut usize, s: &[u8]| {
        for &c in s {
            if *pos < 190 {
                buf[*pos] = c;
                *pos += 1;
            }
        }
    };
    let push_u = |buf: &mut [u8; 192], pos: &mut usize, mut v: u32| {
        let mut tmp = [0u8; 12];
        let mut n = 0;
        if v == 0 {
            tmp[0] = b'0';
            n = 1;
        }
        while v > 0 {
            tmp[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        while n > 0 && *pos < 190 {
            n -= 1;
            buf[*pos] = tmp[n];
            *pos += 1;
        }
    };
    push_s(&mut b, &mut p, b"[cole_ui][diag] peek=");
    push_u(&mut b, &mut p, DIAG_PEEK_N.swap(0, Ordering::Relaxed));
    push_s(&mut b, &mut p, b" disp=");
    push_u(&mut b, &mut p, DIAG_DISP_N.swap(0, Ordering::Relaxed));
    push_s(&mut b, &mut p, b" rawBuf=");
    push_u(&mut b, &mut p, DIAG_RAWB_N.swap(0, Ordering::Relaxed));
    push_s(&mut b, &mut p, b" rawDat=");
    push_u(&mut b, &mut p, DIAG_RAWD_N.swap(0, Ordering::Relaxed));
    push_s(&mut b, &mut p, b" gaks=");
    push_u(&mut b, &mut p, DIAG_GAKS_N.swap(0, Ordering::Relaxed));
    push_s(&mut b, &mut p, b" gks=");
    push_u(&mut b, &mut p, DIAG_GKS_N.swap(0, Ordering::Relaxed));
    push_s(&mut b, &mut p, b" msgq=");
    push_u(&mut b, &mut p, MSG_COUNT.load(Ordering::Relaxed));
    push_s(&mut b, &mut p, b"\n");
    let _ = write(2, b.as_ptr(), p);
}

#[inline]
fn is_input_or_focus_msg(msg: u32) -> bool {
    matches!(
        msg,
        0x00FF // WM_INPUT
        | 0x0100..=0x0109 // WM_KEYFIRST..WM_KEYLAST
        | 0x0200..=0x020E // WM_MOUSEFIRST..WM_MOUSELAST
        | 0x0006 // WM_ACTIVATE
        | 0x0007 // WM_SETFOCUS
        | 0x001C // WM_ACTIVATEAPP
        | 0x0086 // WM_NCACTIVATE
    )
}

static LAST_MSG_TIME: AtomicU32 = AtomicU32::new(0);

unsafe fn sync_key_state_on_pop(m: &Msg) {
    let ks = &mut *KEY_SYNC.get();
    match m.message {
        0x0100 | 0x0104 | 0x0101 | 0x0105 => {
            let down = m.message == 0x0100 || m.message == 0x0104;
            let vk = (m.wparam & 0xFF) as usize;
            let sc = ((m.lparam >> 16) & 0xFF) as u32;
            let ext = ((m.lparam >> 24) & 1) != 0;
            let val: u8 = if down { 0x80 | ((ks[vk] & 1) ^ 1) } else { ks[vk] & 1 };
            ks[vk] = val;
            if vk == 0x10 {
                if sc == 0x36 {
                    ks[0xA1] = val;
                } else {
                    ks[0xA0] = val;
                }
            } else if vk == 0x11 {
                if ext {
                    ks[0xA3] = val;
                } else {
                    ks[0xA2] = val;
                }
            } else if vk == 0x12 {
                if ext {
                    ks[0xA5] = val;
                } else {
                    ks[0xA4] = val;
                }
            }
        }
        0x0201 => ks[VK_LBUTTON as usize] = 0x81,
        0x0202 => ks[VK_LBUTTON as usize] = 0,
        0x0204 => ks[VK_RBUTTON as usize] = 0x81,
        0x0205 => ks[VK_RBUTTON as usize] = 0,
        0x0207 => ks[VK_MBUTTON as usize] = 0x81,
        0x0208 => ks[VK_MBUTTON as usize] = 0,
        0x00FF => {
            let slot = (m.lparam as usize) & 0xFF;
            let pkt = &(*RAW_PACKETS.get())[slot];
            let dw_type = u32::from_ne_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
            if dw_type == 1 {
                let sc = u16::from_ne_bytes([pkt[24], pkt[25]]);
                let flags = u16::from_ne_bytes([pkt[26], pkt[27]]);
                let vk = (u16::from_ne_bytes([pkt[30], pkt[31]]) & 0xFF) as usize;
                let down = (flags & 1) == 0;
                let ext = (flags & 2) != 0;
                let val: u8 = if down { 0x80 | ((ks[vk] & 1) ^ 1) } else { ks[vk] & 1 };
                ks[vk] = val;
                if vk == 0x10 {
                    if sc == 0x36 {
                        ks[0xA1] = val;
                    } else {
                        ks[0xA0] = val;
                    }
                } else if vk == 0x11 {
                    if ext {
                        ks[0xA3] = val;
                    } else {
                        ks[0xA2] = val;
                    }
                } else if vk == 0x12 {
                    if ext {
                        ks[0xA5] = val;
                    } else {
                        ks[0xA4] = val;
                    }
                }
            } else if dw_type == 0 {
                let btn_flags = u16::from_ne_bytes([pkt[28], pkt[29]]);
                if (btn_flags & 0x0001) != 0 { ks[VK_LBUTTON as usize] = 0x81; }
                if (btn_flags & 0x0002) != 0 { ks[VK_LBUTTON as usize] = 0; }
                if (btn_flags & 0x0004) != 0 { ks[VK_RBUTTON as usize] = 0x81; }
                if (btn_flags & 0x0008) != 0 { ks[VK_RBUTTON as usize] = 0; }
                if (btn_flags & 0x0010) != 0 { ks[VK_MBUTTON as usize] = 0x81; }
                if (btn_flags & 0x0020) != 0 { ks[VK_MBUTTON as usize] = 0; }
            }
        }
        _ => {}
    }
}

fn post_msg(mut m: Msg) {
    if m.time == 0 {
        m.time = now_ms() as u32;
    }
    if m.pt_x == 0 && m.pt_y == 0 {
        m.pt_x = CURSOR_X.load(Ordering::Relaxed);
        m.pt_y = CURSOR_Y.load(Ordering::Relaxed);
    }
    msgq_lock();
    unsafe {
        let mut c = MSG_COUNT.load(Ordering::Relaxed) as usize;
        let mut head = MSG_HEAD.load(Ordering::Relaxed) as usize;
        if c >= MAX_MSG {
            // Si la cola se llena, descartar el mensaje más viejo para nunca bloquear post_msg
            head = (head + 1) % MAX_MSG;
            MSG_HEAD.store(head as u32, Ordering::Relaxed);
            c = MAX_MSG - 1;
        }
        let t = (head + c) % MAX_MSG;
        (*MSGQ.get())[t] = m;
        MSG_TAIL.store(((t + 1) % MAX_MSG) as u32, Ordering::Relaxed);
        MSG_COUNT.store((c + 1) as u32, Ordering::Release);
    }
    msgq_unlock();
}

fn fetch_msg(filter_hwnd: *mut c_void, min: u32, max: u32, remove: bool) -> Option<Msg> {
    if MSG_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    msgq_lock();
    let mut found = None;
    unsafe {
        let c = MSG_COUNT.load(Ordering::Relaxed) as usize;
        let head = MSG_HEAD.load(Ordering::Relaxed) as usize;
        let q = &mut *MSGQ.get();
        let has_range = min != 0 || max != 0;
        let hi = if max == 0 && min != 0 { u32::MAX } else { max };
        let filter_is_valid_win = !filter_hwnd.is_null()
            && (filter_hwnd as isize) != -1
            && hwnd_idx(filter_hwnd).is_some();
        for k in 0..c {
            let idx = (head + k) % MAX_MSG;
            let mut m = q[idx];
            let hwnd_ok = if filter_hwnd.is_null() {
                true
            } else if (filter_hwnd as isize) == -1 {
                m.hwnd.is_null()
            } else if m.hwnd == filter_hwnd || m.hwnd.is_null() {
                true
            } else if filter_is_valid_win && is_input_or_focus_msg(m.message) {
                m.hwnd = filter_hwnd;
                true
            } else {
                false
            };
            let range_ok = !has_range || (m.message >= min && m.message <= hi) || m.message == WM_QUIT;
            if hwnd_ok && range_ok {
                if remove {
                    sync_key_state_on_pop(&m);
                    for s in k..(c - 1) {
                        let dst = (head + s) % MAX_MSG;
                        let src_i = (head + s + 1) % MAX_MSG;
                        q[dst] = q[src_i];
                    }
                    let new_c = c - 1;
                    MSG_COUNT.store(new_c as u32, Ordering::Release);
                    MSG_TAIL.store(((head + new_c) % MAX_MSG) as u32, Ordering::Relaxed);
                }
                found = Some(m);
                break;
            }
        }
    }
    msgq_unlock();
    found
}

fn pop_msg() -> Option<Msg> {
    fetch_msg(ptr::null_mut(), 0, 0, true)
}

fn peek_msg() -> Option<Msg> {
    fetch_msg(ptr::null_mut(), 0, 0, false)
}





/// Bombea el socket de Wayland: prepare_read → poll → read_events → dispatch_pending.
/// Sin esto los eventos (configure, foco, input, ping) nunca salen del socket.
static WL_PUMP_LOCK: AtomicU32 = AtomicU32::new(0);
static WL_LAST_PUMP_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

unsafe fn wl_pump(d: *mut WlDisplay, timeout_ms: i32) {
    if d.is_null() {
        return;
    }
    // En bombeos no bloqueantes (PeekMessageW), espaciar a 2 ms (~500 Hz) para evitar
    // cientos de syscalls poll() + wl_display_flush() por frame en bucles calientes.
    if timeout_ms == 0 {
        let mut ts = cole_sys::futex::Timespec { tv_sec: 0, tv_nsec: 0 };
        clock_gettime(1, &mut ts);
        let now = (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000;
        let last = WL_LAST_PUMP_MS.load(Ordering::Relaxed);
        if last != 0 && now.wrapping_sub(last) < 1 {
            return;
        }
        WL_LAST_PUMP_MS.store(now, Ordering::Relaxed);
    }
    if WL_PUMP_LOCK
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    unsafe {
        wl_display_dispatch_pending(d);
        wl_display_flush(d);
        while wl_display_prepare_read(d) != 0 {
            wl_display_dispatch_pending(d);
        }
        wl_display_flush(d);
        let mut pfd = PollFd { fd: wl_display_get_fd(d), events: 1, revents: 0 };
        if poll(&mut pfd, 1, timeout_ms) > 0 && (pfd.revents & 1) != 0 {
            wl_display_read_events(d);
        } else {
            wl_display_cancel_read(d);
        }
        wl_display_dispatch_pending(d);
        wl_display_flush(d);
    }
    WL_PUMP_LOCK.store(0, Ordering::Release);
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ui_pump() {
    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
    if !d.is_null() {
        wl_pump(d, 0);
    }
}

static EMPTY_PEEKS: AtomicU32 = AtomicU32::new(0);

static SHM: AtomicUsize = AtomicUsize::new(0);
/// 1 si la ventana la maneja EGL (libcole-gl): no se le pone buffer shm.
static GL_OWNED: [AtomicU32; MAX_HWND] = [const { AtomicU32::new(0) }; MAX_HWND];
static SHM_BUF: [AtomicUsize; MAX_HWND] = [const { AtomicUsize::new(0) }; MAX_HWND];

/// Adjunta un buffer wl_shm gris (0xF0F0F0, como un diálogo de Windows) para que la
/// superficie se mapee. Sin ningún buffer el compositor nunca muestra la ventana.
unsafe fn present_placeholder(win_idx: usize) {
    present_shm(win_idx, &|px, w, h| {
        for i in 0..(w * h) as usize {
            *px.add(i) = 0xFF14_141E;
        }
    });
}

/// Crea un buffer wl_shm del tamaño actual de la ventana, lo rellena con `painter(pixeles, ancho, alto)`
/// (XRGB8888) y lo adjunta a la superficie. Reemplaza (y destruye) el buffer anterior de esa ventana.
unsafe fn present_shm(win_idx: usize, painter: &dyn Fn(*mut u32, i32, i32)) {
    
    unsafe {
        if GL_OWNED[win_idx].load(Ordering::Acquire) != 0 {
            return;
        }
        let shm = SHM.load(Ordering::Acquire) as *mut c_void;
        let win = &(*WINDOWS.get())[win_idx];
        let surf = win.wl_surface;
        if shm.is_null() || surf.is_null() {
            return;
        }
        let w = win.w.clamp(1, 8192);
        let h = win.h.clamp(1, 8192);
        let stride = w * 4;
        let size = (stride * h) as usize;

        let fd = memfd_create(b"cole-shm\0".as_ptr(), 1 /* MFD_CLOEXEC */);
        if fd < 0 {
            return;
        }
        if ftruncate(fd, size as i64) != 0 {
            close(fd);
            return;
        }
        let map = mmap(ptr::null_mut(), size, 3 /* RW */, 1 /* MAP_SHARED */, fd, 0);
        if map as isize == -1 {
            close(fd);
            return;
        }
        let px = map as *mut u32;
        painter(px, w, h);
        munmap(map, size);

        // wl_shm.create_pool(new_id, fd, size)
        let pool = wl_proxy_marshal_constructor!(
            shm,
            0,
            &raw const wl_shm_pool_interface,
            ptr::null::<c_void>(),
            fd,
            size as i32,
        );
        close(fd);
        if pool.is_null() {
            return;
        }
        // wl_shm_pool.create_buffer(new_id, offset, w, h, stride, format=XRGB8888)
        let buf = wl_proxy_marshal_constructor!(
            pool,
            0,
            &raw const wl_buffer_interface,
            ptr::null::<c_void>(),
            0i32,
            w,
            h,
            stride,
            1u32,
        );
        wl_proxy_marshal!(pool, 1); // wl_shm_pool.destroy
        wl_proxy_destroy(pool);
        if buf.is_null() {
            return;
        }
        wl_proxy_marshal!(surf, 1, buf, 0i32, 0i32); // attach
        wl_proxy_marshal!(surf, 2, 0i32, 0i32, w, h); // damage
        wl_proxy_marshal!(surf, 6); // commit
        let old = SHM_BUF[win_idx].swap(buf as usize, Ordering::AcqRel);
        if old != 0 {
            wl_proxy_marshal!(old as *mut c_void, 0); // wl_buffer.destroy
            wl_proxy_destroy(old as *mut c_void);
        }
    }
}

static CURSOR_SURF: AtomicUsize = AtomicUsize::new(0);
static CURSOR_BUF: AtomicUsize = AtomicUsize::new(0);
static CURRENT_HCURSOR: AtomicUsize = AtomicUsize::new(0xC000_7F00); // IDC_ARROW default

unsafe fn ensure_default_cursor_surface() -> *mut c_void {
    let existing = CURSOR_SURF.load(Ordering::Acquire);
    if existing != 0 {
        return existing as *mut c_void;
    }
    let comp = COMPOSITOR.load(Ordering::Acquire) as *mut c_void;
    let shm = SHM.load(Ordering::Acquire) as *mut c_void;
    if comp.is_null() || shm.is_null() {
        return ptr::null_mut();
    }
    let surf = wl_proxy_marshal_constructor!(
        comp,
        0, // wl_compositor.create_surface
        &raw const wl_surface_interface,
        ptr::null::<c_void>(),
    );
    if surf.is_null() {
        return ptr::null_mut();
    }
    const CW: i32 = 24;
    const CH: i32 = 24;
    const STRIDE: i32 = CW * 4;
    const SIZE: usize = (STRIDE * CH) as usize;
    let fd = memfd_create(b"cole-cursor ".as_ptr(), 1 /* MFD_CLOEXEC */);
    if fd < 0 {
        return ptr::null_mut();
    }
    if ftruncate(fd, SIZE as i64) != 0 {
        close(fd);
        return ptr::null_mut();
    }
    let map = mmap(ptr::null_mut(), SIZE, 3 /* RW */, 1 /* MAP_SHARED */, fd, 0);
    if map as isize == -1 {
        close(fd);
        return ptr::null_mut();
    }
    // Flecha blanca clásica con borde negro (24x24 ARGB8888 premultiplicado, hotspot 1,1)
    let px = map as *mut u32;
    core::ptr::write_bytes(px as *mut u8, 0, SIZE);
    const SHAPE: [&[u8; 16]; 20] = [
        b"B...............",
        b"BB..............",
        b"BWB.............",
        b"BWWB............",
        b"BWWWB...........",
        b"BWWWWB..........",
        b"BWWWWWB.........",
        b"BWWWWWWB........",
        b"BWWWWWWWB.......",
        b"BWWWWWWWWB......",
        b"BWWWWWWWWWB.....",
        b"BWWWWWWWWWWB....",
        b"BWWWWWWBBBBB....",
        b"BWWWBWWB........",
        b"BWWB.BWWB.......",
        b"BWB..BWWB.......",
        b"BB....BWWB......",
        b"B.....BWWB......",
        b".......BB.......",
        b"................",
    ];
    for (y, row) in SHAPE.iter().enumerate() {
        for (x, &ch) in row.iter().enumerate() {
            let color: u32 = match ch {
                b'B' => 0xFF00_0000,
                b'W' => 0xFFFF_FFFF,
                _ => 0x0000_0000,
            };
            if color != 0 {
                *px.add((y + 1) * (CW as usize) + (x + 1)) = color;
            }
        }
    }
    munmap(map, SIZE);

    let pool = wl_proxy_marshal_constructor!(
        shm,
        0,
        &raw const wl_shm_pool_interface,
        ptr::null::<c_void>(),
        fd,
        SIZE as i32,
    );
    close(fd);
    if pool.is_null() {
        return ptr::null_mut();
    }
    // format = 0 (WL_SHM_FORMAT_ARGB8888)
    let buf = wl_proxy_marshal_constructor!(
        pool,
        0,
        &raw const wl_buffer_interface,
        ptr::null::<c_void>(),
        0i32,
        CW,
        CH,
        STRIDE,
        0u32,
    );
    wl_proxy_marshal!(pool, 1); // wl_shm_pool.destroy
    wl_proxy_destroy(pool);
    if buf.is_null() {
        return ptr::null_mut();
    }
    wl_proxy_marshal!(surf, 1, buf, 0i32, 0i32); // attach
    wl_proxy_marshal!(surf, 2, 0i32, 0i32, CW, CH); // damage
    wl_proxy_marshal!(surf, 6); // commit
    CURSOR_BUF.store(buf as usize, Ordering::Release);
    CURSOR_SURF.store(surf as usize, Ordering::Release);
    surf
}

unsafe fn apply_wayland_cursor(serial: u32) {
    let ptr_obj = POINTER.load(Ordering::Acquire) as *mut c_void;
    if ptr_obj.is_null() {
        return;
    }
    let show_cnt = CURSOR_SHOW.load(Ordering::Acquire);
    let on_csd = POINTER_CSD_WIN.load(Ordering::Acquire) != 0;
    let visible = on_csd || show_cnt >= 0;
    if visible {
        let surf = ensure_default_cursor_surface();
        let buf = CURSOR_BUF.load(Ordering::Acquire) as *mut c_void;
        if !surf.is_null() {
            // wl_pointer opcode 0 = set_cursor(serial, surface, hotspot_x, hotspot_y)
            wl_proxy_marshal!(ptr_obj, 0, serial, surf, 1i32, 1i32);
            if !buf.is_null() {
                wl_proxy_marshal!(surf, 1, buf, 0i32, 0i32); // attach
                wl_proxy_marshal!(surf, 2, 0i32, 0i32, 24i32, 24i32); // damage
                wl_proxy_marshal!(surf, 6); // commit
            }
        }
    } else {
        wl_proxy_marshal!(ptr_obj, 0, serial, ptr::null::<c_void>(), 0i32, 0i32);
    }
    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
    if !d.is_null() {
        let _ = wl_display_flush(d);
    }
}


/// app_id del toplevel: $COLETITAS_APP_ID, o el nombre del .exe (sin extensión) tomado de
/// /proc/self/cmdline, o "coletitas". El compositor lo usa para elegir el .desktop/ícono.
fn app_id_cstr() -> [u8; 96] {
    
    let mut out = [0u8; 96];
    unsafe {
        let e = getenv(b"COLETITAS_APP_ID\0".as_ptr());
        if !e.is_null() {
            let mut l = 0usize;
            while l < 95 && *e.add(l) != 0 {
                out[l] = *e.add(l);
                l += 1;
            }
            if l > 0 {
                return out;
            }
        }
        let fd = open(b"/proc/self/cmdline\0".as_ptr(), 0, 0);
        if fd >= 0 {
            let mut buf = [0u8; 4096];
            let n = read(fd, buf.as_mut_ptr(), buf.len() - 1);
            close(fd);
            if n > 0 {
                for arg in buf[..n as usize].split(|&b| b == 0).skip(1) {
                    if arg.len() > 4 && arg[arg.len() - 4..].eq_ignore_ascii_case(b".exe") {
                        let base = arg.rsplit(|&b| b == b'/' || b == b'\\').next().unwrap_or(arg);
                        let stem = &base[..base.len() - 4];
                        let l = stem.len().min(95);
                        out[..l].copy_from_slice(&stem[..l]);
                        return out;
                    }
                }
            }
        }
    }
    let d = b"coletitas";
    out[..d.len()].copy_from_slice(d);
    out
}

// ---------------------------------------------------------------------------
// Wayland connect (best-effort)
// ---------------------------------------------------------------------------

unsafe fn cstr_eq(a: *const u8, b: &[u8]) -> bool {
    if a.is_null() {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if *a.add(i) != ch {
            return false;
        }
    }
    *a.add(b.len()) == 0
}

unsafe extern "C" fn xdg_wm_base_handle_ping(
    _data: *mut c_void,
    wm_base: *mut c_void,
    serial: u32,
) {
    // opcode 3 = pong(serial)
    wl_proxy_marshal!(wm_base, 3, serial);
}

static XDG_WM_BASE_LISTENER: ListenerTable<1> = ListenerTable([xdg_wm_base_handle_ping as *const c_void]);

unsafe extern "C" fn zxdg_decoration_handle_configure(
    data: *mut c_void,
    _dec: *mut c_void,
    mode: u32,
) {
    let win_idx = data as usize;
    if win_idx > 0 && win_idx < MAX_HWND {
        WIN_SSD_MODE[win_idx].store(mode, Ordering::Release);
        if mode == 2 {
            destroy_csd_titlebar(win_idx);
        } else if !(*WINDOWS.get())[win_idx].fullscreen {
            ensure_csd_titlebar(win_idx);
        }
    }
}

static ZXDG_DECORATION_LISTENER: ListenerTable<1> =
    ListenerTable([zxdg_decoration_handle_configure as *const c_void]);

unsafe extern "C" fn kde_decoration_handle_mode(
    data: *mut c_void,
    _dec: *mut c_void,
    mode: u32,
) {
    let win_idx = data as usize;
    if win_idx > 0 && win_idx < MAX_HWND {
        if mode == 2 {
            WIN_SSD_MODE[win_idx].store(2, Ordering::Release);
            destroy_csd_titlebar(win_idx);
        }
    }
}

static KDE_DECORATION_LISTENER: ListenerTable<1> =
    ListenerTable([kde_decoration_handle_mode as *const c_void]);

unsafe extern "C" fn xdg_icon_mgr_handle_icon_size(_data: *mut c_void, _mgr: *mut c_void, _size: i32) {}
unsafe extern "C" fn xdg_icon_mgr_handle_done(_data: *mut c_void, _mgr: *mut c_void) {}
static XDG_TOPLEVEL_ICON_MGR_LISTENER: ListenerTable<2> = ListenerTable([
    xdg_icon_mgr_handle_icon_size as *const c_void,
    xdg_icon_mgr_handle_done as *const c_void,
]);

// ---------------------------------------------------------------------------
// Almacén de Iconos (DIB / PNG / .rsrc de PE .exe) + xdg_toplevel_icon_v1
// ---------------------------------------------------------------------------
const MAX_ICONS: usize = 16;

#[derive(Copy, Clone)]
struct IconSlot {
    used: bool,
    handle: usize,
    pixels: [u32; 4096], // 64x64 ARGB8888 (straight alpha 0xAARRGGBB)
}

const EMPTY_ICON_SLOT: IconSlot = IconSlot {
    used: false,
    handle: 0,
    pixels: [0u32; 4096],
};

static ICONS: SyncCell<[IconSlot; MAX_ICONS]> = SyncCell::new([EMPTY_ICON_SLOT; MAX_ICONS]);
static NEXT_ICON_HANDLE: AtomicUsize = AtomicUsize::new(0x4943_0100);
static EXE_DEFAULT_HICON: AtomicUsize = AtomicUsize::new(0);
static EXE_ICON_TRIED: AtomicU32 = AtomicU32::new(0);

unsafe fn register_icon_pixels64(px64: &[u32; 4096]) -> usize {
    let h = NEXT_ICON_HANDLE.fetch_add(1, Ordering::Relaxed);
    let tab = &mut *ICONS.get();
    for slot in tab.iter_mut() {
        if !slot.used {
            slot.used = true;
            slot.handle = h;
            slot.pixels = *px64;
            return h;
        }
    }
    let idx = h % MAX_ICONS;
    tab[idx].used = true;
    tab[idx].handle = h;
    tab[idx].pixels = *px64;
    h
}

unsafe fn find_icon_slot(hicon: usize) -> Option<&'static IconSlot> {
    if hicon == 0 {
        return None;
    }
    let tab = &*ICONS.get();
    for slot in tab.iter() {
        if slot.used && slot.handle == hicon {
            return Some(slot);
        }
    }
    None
}

fn paeth_predictor(a: i32, b: i32, c: i32) -> u8 {
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

unsafe fn decode_png_to_argb64(data: &[u8], out_px: &mut [u32; 4096]) -> bool {
    
    if data.len() < 33 || &data[0..8] != b"\x89PNG\r\n\x1a\n" {
        return false;
    }
    let mut pos = 8usize;
    let mut w = 0usize;
    let mut h = 0usize;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut palette = [[0u8; 4]; 256];
    for p in palette.iter_mut() { p[3] = 255; }
    let mut idat_total = 0usize;
    let mut scan_pos = 8usize;
    while scan_pos + 12 <= data.len() {
        let clen = u32::from_be_bytes([data[scan_pos], data[scan_pos + 1], data[scan_pos + 2], data[scan_pos + 3]]) as usize;
        if scan_pos + 12 + clen > data.len() { break; }
        if &data[scan_pos + 4..scan_pos + 8] == b"IDAT" {
            idat_total += clen;
        }
        scan_pos += 12 + clen;
    }
    if idat_total == 0 {
        return false;
    }
    let idat_buf = calloc(1, idat_total) as *mut u8;
    if idat_buf.is_null() {
        return false;
    }
    let mut idat_off = 0usize;
    while pos + 12 <= data.len() {
        let clen = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let ctype = &data[pos + 4..pos + 8];
        let cdata_start = pos + 8;
        if cdata_start + clen + 4 > data.len() { break; }
        let cdata = &data[cdata_start..cdata_start + clen];
        if ctype == b"IHDR" && clen >= 13 {
            w = u32::from_be_bytes([cdata[0], cdata[1], cdata[2], cdata[3]]) as usize;
            h = u32::from_be_bytes([cdata[4], cdata[5], cdata[6], cdata[7]]) as usize;
            bit_depth = cdata[8];
            color_type = cdata[9];
            interlace = cdata[12];
        } else if ctype == b"PLTE" {
            let entries = (clen / 3).min(256);
            for i in 0..entries {
                palette[i][0] = cdata[i * 3];
                palette[i][1] = cdata[i * 3 + 1];
                palette[i][2] = cdata[i * 3 + 2];
            }
        } else if ctype == b"tRNS" && color_type == 3 {
            let entries = clen.min(256);
            for i in 0..entries {
                palette[i][3] = cdata[i];
            }
        } else if ctype == b"IDAT" {
            core::ptr::copy_nonoverlapping(cdata.as_ptr(), idat_buf.add(idat_off), clen);
            idat_off += clen;
        } else if ctype == b"IEND" {
            break;
        }
        pos += 12 + clen;
    }
    if w == 0 || h == 0 || w > 1024 || h > 1024 || bit_depth != 8 || interlace != 0 {
        free(idat_buf as *mut c_void);
        return false;
    }
    let bpp = match color_type {
        6 => 4usize,
        2 => 3usize,
        4 => 2usize,
        0 | 3 => 1usize,
        _ => {
            free(idat_buf as *mut c_void);
            return false;
        }
    };
    let mut zh = dlopen(b"libz.so.1\0".as_ptr(), 1);
    if zh.is_null() {
        zh = dlopen(b"libz.so\0".as_ptr(), 1);
    }
    if zh.is_null() {
        free(idat_buf as *mut c_void);
        return false;
    }
    let unc_sym = dlsym(zh, b"uncompress\0".as_ptr());
    if unc_sym.is_null() {
        free(idat_buf as *mut c_void);
        return false;
    }
    type UncompressFn = unsafe extern "C" fn(*mut u8, *mut usize, *const u8, usize) -> i32;
    let uncompress_fn: UncompressFn = core::mem::transmute(unc_sym);
    let stride = w * bpp;
    let raw_size = (stride + 1) * h;
    let raw_buf = calloc(1, raw_size + 64) as *mut u8;
    if raw_buf.is_null() {
        free(idat_buf as *mut c_void);
        return false;
    }
    let mut dest_len = raw_size + 64;
    let rc = uncompress_fn(raw_buf, &mut dest_len, idat_buf, idat_off);
    free(idat_buf as *mut c_void);
    if rc != 0 || dest_len < raw_size {
        free(raw_buf as *mut c_void);
        return false;
    }
    let recon = calloc(1, stride * h) as *mut u8;
    if recon.is_null() {
        free(raw_buf as *mut c_void);
        return false;
    }
    for y in 0..h {
        let ftype = *raw_buf.add(y * (stride + 1));
        let src_row = raw_buf.add(y * (stride + 1) + 1);
        let dst_row = recon.add(y * stride);
        for x in 0..stride {
            let raw_b = *src_row.add(x);
            let a = if x >= bpp { *dst_row.add(x - bpp) as i32 } else { 0 };
            let b = if y > 0 { *recon.add((y - 1) * stride + x) as i32 } else { 0 };
            let c = if y > 0 && x >= bpp { *recon.add((y - 1) * stride + x - bpp) as i32 } else { 0 };
            let val = match ftype {
                0 => raw_b,
                1 => raw_b.wrapping_add(a as u8),
                2 => raw_b.wrapping_add(b as u8),
                3 => raw_b.wrapping_add(((a + b) / 2) as u8),
                4 => raw_b.wrapping_add(paeth_predictor(a, b, c)),
                _ => raw_b,
            };
            *dst_row.add(x) = val;
        }
    }
    free(raw_buf as *mut c_void);
    for oy in 0..64usize {
        let sy = (oy * h) / 64;
        for ox in 0..64usize {
            let sx = (ox * w) / 64;
            let p = recon.add(sy * stride + sx * bpp);
            let (r, g, b, a) = match color_type {
                6 => (*p, *p.add(1), *p.add(2), *p.add(3)),
                2 => (*p, *p.add(1), *p.add(2), 255u8),
                4 => (*p, *p, *p, *p.add(1)),
                0 => (*p, *p, *p, 255u8),
                3 => {
                    let idx = *p as usize;
                    (palette[idx][0], palette[idx][1], palette[idx][2], palette[idx][3])
                }
                _ => (0, 0, 0, 0),
            };
            out_px[oy * 64 + ox] = ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
        }
    }
    free(recon as *mut c_void);
    true
}

unsafe fn decode_icon_bytes_to_argb64(mut data: &[u8], out_px: &mut [u32; 4096]) -> bool {
    if data.len() < 40 {
        return false;
    }
    // Si es un archivo .ico completo (00 00 01 00 count_lo count_hi), elegir la mejor entrada
    if data.len() >= 22 && data[0] == 0 && data[1] == 0 && (data[2] == 1 || data[2] == 2) && data[3] == 0 {
        let count = u16::from_le_bytes([data[4], data[5]]) as usize;
        if count > 0 && count <= 64 && data.len() >= 6 + count * 16 {
            let mut best_off = 0usize;
            let mut best_sz = 0usize;
            let mut best_score = 0u32;
            for i in 0..count {
                let ent = &data[6 + i * 16..6 + (i + 1) * 16];
                let ew = if ent[0] == 0 { 256u32 } else { ent[0] as u32 };
                let ebpp = u16::from_le_bytes([ent[6], ent[7]]) as u32;
                let esz = u32::from_le_bytes([ent[8], ent[9], ent[10], ent[11]]) as usize;
                let eoff = u32::from_le_bytes([ent[12], ent[13], ent[14], ent[15]]) as usize;
                if esz >= 40 && eoff + esz <= data.len() {
                    let size_score = if ew == 64 { 200 } else if ew == 48 { 180 } else if ew == 128 { 170 } else if ew == 32 { 160 } else if ew == 256 { 150 } else { ew.min(100) };
                    let sc = ebpp * 10 + size_score;
                    if sc >= best_score {
                        best_score = sc;
                        best_off = eoff;
                        best_sz = esz;
                    }
                }
            }
            if best_sz >= 40 {
                data = &data[best_off..best_off + best_sz];
            }
        }
    }
    if data.len() >= 8 && &data[0..8] == b"\x89PNG\r\n\x1a\n" {
        return decode_png_to_argb64(data, out_px);
    }
    if data.len() < 40 {
        return false;
    }
    let bi_size = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if bi_size < 40 || bi_size > data.len() {
        return false;
    }
    let raw_w = i32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let raw_h = i32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let bpp = u16::from_le_bytes([data[14], data[15]]) as usize;
    let compression = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
    let clr_used = u32::from_le_bytes([data[32], data[33], data[34], data[35]]) as usize;
    let w = raw_w.unsigned_abs() as usize;
    let abs_h = raw_h.unsigned_abs() as usize;
    let h = if abs_h == w * 2 { w } else { abs_h };
    let top_down = raw_h < 0;
    if w == 0 || h == 0 || w > 512 || h > 512 || !matches!(bpp, 1 | 4 | 8 | 24 | 32) {
        return false;
    }
    let pal_offset = bi_size + if compression == 3 && bi_size == 40 { 12 } else { 0 };
    let pal_count = if bpp <= 8 {
        if clr_used > 0 && clr_used <= (1usize << bpp) { clr_used } else { 1usize << bpp }
    } else {
        0
    };
    let xor_offset = pal_offset + pal_count * 4;
    let xor_stride = ((w * bpp + 31) / 32) * 4;
    let xor_bytes = xor_stride * h;
    if xor_offset + xor_bytes > data.len() {
        return false;
    }
    let and_offset = xor_offset + xor_bytes;
    let and_stride = ((w + 31) / 32) * 4;
    let has_and_mask = and_offset + and_stride * h <= data.len();

    let mut has_alpha_32 = false;
    if bpp == 32 {
        for y in 0..h {
            let row = &data[xor_offset + y * xor_stride..xor_offset + (y + 1) * xor_stride];
            for x in 0..w {
                if row[x * 4 + 3] != 0 {
                    has_alpha_32 = true;
                    break;
                }
            }
            if has_alpha_32 {
                break;
            }
        }
    }

    let sample_src = |sx: usize, sy: usize| -> u32 {
        let row_idx = if top_down { sy } else { h - 1 - sy };
        let xor_row = &data[xor_offset + row_idx * xor_stride..xor_offset + (row_idx + 1) * xor_stride];
        let mask_transparent = if has_and_mask {
            let and_row = &data[and_offset + row_idx * and_stride..and_offset + (row_idx + 1) * and_stride];
            (and_row[sx >> 3] & (0x80 >> (sx & 7))) != 0
        } else {
            false
        };
        match bpp {
            32 => {
                let b = xor_row[sx * 4] as u32;
                let g = xor_row[sx * 4 + 1] as u32;
                let r = xor_row[sx * 4 + 2] as u32;
                let a = if has_alpha_32 {
                    xor_row[sx * 4 + 3] as u32
                } else if mask_transparent {
                    0
                } else {
                    255
                };
                (a << 24) | (r << 16) | (g << 8) | b
            }
            24 => {
                let b = xor_row[sx * 3] as u32;
                let g = xor_row[sx * 3 + 1] as u32;
                let r = xor_row[sx * 3 + 2] as u32;
                let a = if mask_transparent { 0u32 } else { 255u32 };
                (a << 24) | (r << 16) | (g << 8) | b
            }
            8 => {
                let idx = (xor_row[sx] as usize).min(pal_count.saturating_sub(1));
                let p = &data[pal_offset + idx * 4..pal_offset + idx * 4 + 4];
                let a = if mask_transparent { 0u32 } else { 255u32 };
                (a << 24) | ((p[2] as u32) << 16) | ((p[1] as u32) << 8) | (p[0] as u32)
            }
            4 => {
                let byte = xor_row[sx >> 1];
                let idx = (if (sx & 1) == 0 { byte >> 4 } else { byte & 0x0F } as usize).min(pal_count.saturating_sub(1));
                let p = &data[pal_offset + idx * 4..pal_offset + idx * 4 + 4];
                let a = if mask_transparent { 0u32 } else { 255u32 };
                (a << 24) | ((p[2] as u32) << 16) | ((p[1] as u32) << 8) | (p[0] as u32)
            }
            1 => {
                let bit = (xor_row[sx >> 3] >> (7 - (sx & 7))) & 1;
                let idx = (bit as usize).min(pal_count.saturating_sub(1));
                let p = &data[pal_offset + idx * 4..pal_offset + idx * 4 + 4];
                let a = if mask_transparent { 0u32 } else { 255u32 };
                (a << 24) | ((p[2] as u32) << 16) | ((p[1] as u32) << 8) | (p[0] as u32)
            }
            _ => 0,
        }
    };

    for oy in 0..64usize {
        let sy = (oy * h) / 64;
        for ox in 0..64usize {
            let sx = (ox * w) / 64;
            out_px[oy * 64 + ox] = sample_src(sx.min(w - 1), sy.min(h - 1));
        }
    }
    true
}

/// Busca el ícono embebido en la sección `.rsrc` (`RT_ICON` = 3) del `.exe` principal en memoria
unsafe fn ensure_exe_default_icon() -> usize {
    let cached = EXE_DEFAULT_HICON.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    if EXE_ICON_TRIED.swap(1, Ordering::AcqRel) != 0 {
        return 0;
    }
    
    let mut exe_base = 0usize;
    let gmh = dlsym(ptr::null_mut(), b"GetModuleHandleW\0".as_ptr());
    if !gmh.is_null() {
        let f: cole_sys::cole_winapi_ty!(unsafe fn(*const u16) -> usize) = core::mem::transmute(gmh);
        exe_base = f(ptr::null());
    }
    if exe_base < 0x10000 {
        #[cfg(target_arch = "x86_64")]
        { exe_base = 0x0000_0001_4000_0000usize; }
        #[cfg(target_arch = "x86")]
        { exe_base = 0x0040_0000usize; }
    }
    if core::ptr::read_unaligned(exe_base as *const u16) != 0x5A4D {
        return 0;
    }
    let lfanew = core::ptr::read_unaligned((exe_base + 0x3C) as *const i32) as usize;
    let nt = exe_base + lfanew;
    if core::ptr::read_unaligned(nt as *const u32) != 0x0000_4550 {
        return 0;
    }
    let opt_magic = core::ptr::read_unaligned((nt + 24) as *const u16);
    let dd_offset = if opt_magic == 0x20B { 24 + 112 } else { 24 + 96 };
    let rsrc_rva = core::ptr::read_unaligned((nt + dd_offset + 2 * 8) as *const u32) as usize;
    let rsrc_size = core::ptr::read_unaligned((nt + dd_offset + 2 * 8 + 4) as *const u32) as usize;
    if rsrc_rva == 0 || rsrc_size < 16 {
        return 0;
    }
    let rsrc_base = exe_base + rsrc_rva;
    let num_named1 = core::ptr::read_unaligned((rsrc_base + 12) as *const u16) as usize;
    let num_id1 = core::ptr::read_unaligned((rsrc_base + 14) as *const u16) as usize;
    let total1 = (num_named1 + num_id1).min(256);

    let mut best_slice: Option<&[u8]> = None;
    let mut best_score = 0u32;

    for i1 in 0..total1 {
        let e1_off = rsrc_base + 16 + i1 * 8;
        let name_or_id1 = core::ptr::read_unaligned(e1_off as *const u32);
        let off1 = core::ptr::read_unaligned((e1_off + 4) as *const u32);
        // RT_ICON = 3
        if name_or_id1 == 3 && (off1 & 0x8000_0000) != 0 {
            let dir2 = rsrc_base + ((off1 & 0x7FFF_FFFF) as usize);
            let num_named2 = core::ptr::read_unaligned((dir2 + 12) as *const u16) as usize;
            let num_id2 = core::ptr::read_unaligned((dir2 + 14) as *const u16) as usize;
            let total2 = (num_named2 + num_id2).min(256);
            for i2 in 0..total2 {
                let e2_off = dir2 + 16 + i2 * 8;
                let off2 = core::ptr::read_unaligned((e2_off + 4) as *const u32);
                if (off2 & 0x8000_0000) != 0 {
                    let dir3 = rsrc_base + ((off2 & 0x7FFF_FFFF) as usize);
                    let num_named3 = core::ptr::read_unaligned((dir3 + 12) as *const u16) as usize;
                    let num_id3 = core::ptr::read_unaligned((dir3 + 14) as *const u16) as usize;
                    if num_named3 + num_id3 > 0 {
                        let e3_off = dir3 + 16;
                        let off3 = core::ptr::read_unaligned((e3_off + 4) as *const u32);
                        if (off3 & 0x8000_0000) == 0 {
                            let data_entry = rsrc_base + (off3 as usize);
                            let data_rva = core::ptr::read_unaligned(data_entry as *const u32) as usize;
                            let data_sz = core::ptr::read_unaligned((data_entry + 4) as *const u32) as usize;
                            if data_rva != 0 && data_sz >= 40 && data_sz <= 1024 * 1024 {
                                let slice = core::slice::from_raw_parts((exe_base + data_rva) as *const u8, data_sz);
                                let mut sc = 10u32;
                                if slice.len() >= 24 && &slice[0..8] == b"\x89PNG\r\n\x1a\n" {
                                    let pw = u32::from_be_bytes([slice[16], slice[17], slice[18], slice[19]]);
                                    sc = 320 + if pw == 64 { 190 } else if pw == 48 { 175 } else if pw == 128 { 165 } else if pw == 256 { 155 } else { 100 };
                                } else {
                                    let bi_sz = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                                    if bi_sz == 40 {
                                        let iw = i32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]).unsigned_abs();
                                        let ibpp = u16::from_le_bytes([slice[14], slice[15]]) as u32;
                                        let sz_sc = if iw == 64 { 200 } else if iw == 48 { 185 } else if iw == 32 { 170 } else if iw == 128 { 160 } else if iw == 256 { 150 } else { iw.min(100) };
                                        sc = ibpp * 10 + sz_sc;
                                    }
                                }
                                if sc >= best_score {
                                    best_score = sc;
                                    best_slice = Some(slice);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(bytes) = best_slice {
        let mut px64 = [0u32; 4096];
        if decode_icon_bytes_to_argb64(bytes, &mut px64) {
            let h = register_icon_pixels64(&px64);
            EXE_DEFAULT_HICON.store(h, Ordering::Release);
            crate::log::cole_log("[cole_ui] ", "Icono PE (.rsrc) extraido del .exe");
            return h;
        }
    }
    0
}

unsafe fn get_window_icon_slot(win_idx: usize) -> Option<&'static IconSlot> {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return None;
    }
    let w = &(*WINDOWS.get())[win_idx];
    if let Some(s) = find_icon_slot(w.hicon_big) {
        return Some(s);
    }
    if let Some(s) = find_icon_slot(w.hicon_sm) {
        return Some(s);
    }
    let ci = w.class_i;
    if ci > 0 && ci < MAX_CLASS {
        let c = &(*CLASSES.get())[ci];
        if let Some(s) = find_icon_slot(c.hicon_big) {
            return Some(s);
        }
        if let Some(s) = find_icon_slot(c.hicon_sm) {
            return Some(s);
        }
    }
    let def_h = ensure_exe_default_icon();
    find_icon_slot(def_h)
}

unsafe fn destroy_window_icon_buffers(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let b64 = WIN_ICON_BUF64[win_idx].swap(0, Ordering::AcqRel) as *mut c_void;
    if !b64.is_null() {
        wl_proxy_marshal!(b64, 0);
        wl_proxy_destroy(b64);
    }
    let b32 = WIN_ICON_BUF32[win_idx].swap(0, Ordering::AcqRel) as *mut c_void;
    if !b32.is_null() {
        wl_proxy_marshal!(b32, 0);
        wl_proxy_destroy(b32);
    }
}

unsafe fn sync_window_icon_to_wayland(win_idx: usize) {
    
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let Some(icon_slot) = get_window_icon_slot(win_idx) else {
        return;
    };
    let top = (*WINDOWS.get())[win_idx].xdg_toplevel;
    let icon_mgr = XDG_ICON_MGR.load(Ordering::Acquire) as *mut c_void;
    let shm = SHM.load(Ordering::Acquire) as *mut c_void;
    if !top.is_null() && !icon_mgr.is_null() && !shm.is_null() {
        let size64 = 64 * 64 * 4usize;
        let size32 = 32 * 32 * 4usize;
        let total_size = size64 + size32;
        let fd = memfd_create(b"cole-icon\0".as_ptr(), 1);
        if fd >= 0 {
            if ftruncate(fd, total_size as i64) == 0 {
                let map = mmap(ptr::null_mut(), total_size, 3, 1, fd, 0);
                if map as isize != -1 {
                    let px64 = map as *mut u32;
                    for i in 0..4096usize {
                        let c = icon_slot.pixels[i];
                        let a = (c >> 24) & 0xFF;
                        let r = (((c >> 16) & 0xFF) * a) / 255;
                        let g = (((c >> 8) & 0xFF) * a) / 255;
                        let b = ((c & 0xFF) * a) / 255;
                        *px64.add(i) = (a << 24) | (r << 16) | (g << 8) | b;
                    }
                    let px32 = (map as *mut u8).add(size64) as *mut u32;
                    for y in 0..32usize {
                        for x in 0..32usize {
                            let c = icon_slot.pixels[(y * 2) * 64 + (x * 2)];
                            let a = (c >> 24) & 0xFF;
                            let r = (((c >> 16) & 0xFF) * a) / 255;
                            let g = (((c >> 8) & 0xFF) * a) / 255;
                            let b = ((c & 0xFF) * a) / 255;
                            *px32.add(y * 32 + x) = (a << 24) | (r << 16) | (g << 8) | b;
                        }
                    }
                    munmap(map, total_size);
                    let pool = wl_proxy_marshal_constructor!(
                        shm,
                        0,
                        &raw const wl_shm_pool_interface,
                        ptr::null::<c_void>(),
                        fd,
                        total_size as i32,
                    );
                    close(fd);
                    if !pool.is_null() {
                        // format 0 = WL_SHM_FORMAT_ARGB8888
                        let buf64 = wl_proxy_marshal_constructor!(
                            pool,
                            0,
                            &raw const wl_buffer_interface,
                            ptr::null::<c_void>(),
                            0i32,
                            64i32,
                            64i32,
                            256i32,
                            0u32,
                        );
                        let buf32 = wl_proxy_marshal_constructor!(
                            pool,
                            0,
                            &raw const wl_buffer_interface,
                            ptr::null::<c_void>(),
                            size64 as i32,
                            32i32,
                            32i32,
                            128i32,
                            0u32,
                        );
                        wl_proxy_marshal!(pool, 1);
                        wl_proxy_destroy(pool);
                        if !buf64.is_null() && !buf32.is_null() {
                            let icon_obj = wl_proxy_marshal_constructor!(
                                icon_mgr,
                                1, // create_icon(new_id)
                                &raw const xdg_toplevel_icon_v1_interface,
                                ptr::null::<c_void>(),
                            );
                            if !icon_obj.is_null() {
                                wl_proxy_marshal!(icon_obj, 2, buf64, 1i32); // add_buffer 64x64
                                wl_proxy_marshal!(icon_obj, 2, buf32, 1i32); // add_buffer 32x32
                                wl_proxy_marshal!(icon_mgr, 2, top, icon_obj); // set_icon(toplevel, icon)
                                wl_proxy_marshal!(icon_obj, 0); // destroy icon_obj
                                wl_proxy_destroy(icon_obj);
                            }
                            let old64 = WIN_ICON_BUF64[win_idx].swap(buf64 as usize, Ordering::AcqRel) as *mut c_void;
                            if !old64.is_null() {
                                wl_proxy_marshal!(old64, 0);
                                wl_proxy_destroy(old64);
                            }
                            let old32 = WIN_ICON_BUF32[win_idx].swap(buf32 as usize, Ordering::AcqRel) as *mut c_void;
                            if !old32.is_null() {
                                wl_proxy_marshal!(old32, 0);
                                wl_proxy_destroy(old32);
                            }
                        }
                    }
                } else {
                    close(fd);
                }
            } else {
                close(fd);
            }
        }
    }
    if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 {
        redraw_csd_titlebar(win_idx);
    }
    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
    if !d.is_null() {
        let _ = wl_display_flush(d);
    }
}

unsafe fn destroy_csd_titlebar(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let sub = WIN_CSD_SUBSURF[win_idx].swap(0, Ordering::AcqRel) as *mut c_void;
    if !sub.is_null() {
        wl_proxy_marshal!(sub, 0); // wl_subsurface.destroy
        wl_proxy_destroy(sub);
    }
    let surf = WIN_CSD_SURF[win_idx].swap(0, Ordering::AcqRel) as *mut c_void;
    if !surf.is_null() {
        wl_proxy_marshal!(surf, 0); // wl_surface.destroy
        wl_proxy_destroy(surf);
    }
    let buf = WIN_CSD_BUF[win_idx].swap(0, Ordering::AcqRel) as *mut c_void;
    if !buf.is_null() {
        wl_proxy_marshal!(buf, 0); // wl_buffer.destroy
        wl_proxy_destroy(buf);
    }
}

unsafe fn redraw_csd_titlebar(win_idx: usize) {
    
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let csd_surf = WIN_CSD_SURF[win_idx].load(Ordering::Acquire) as *mut c_void;
    let shm = SHM.load(Ordering::Acquire) as *mut c_void;
    if csd_surf.is_null() || shm.is_null() {
        return;
    }
    let w_ref = &(*WINDOWS.get())[win_idx];
    let sw = WIN_SURF_W[win_idx].load(Ordering::Acquire).max(w_ref.w).clamp(128, 8192);
    let th = CSD_TITLE_H;
    let stride = sw * 4;
    let size = (stride * th) as usize;

    let fd = memfd_create(b"cole-csd\0".as_ptr(), 1);
    if fd < 0 {
        return;
    }
    if ftruncate(fd, size as i64) != 0 {
        close(fd);
        return;
    }
    let map = mmap(ptr::null_mut(), size, 3, 1, fd, 0);
    if map as isize == -1 {
        close(fd);
        return;
    }
    let px = map as *mut u32;
    // Fondo oscuro estilo Adwaita/Breeze (#242428) con borde superior (#3A3A40) e inferior (#161618)
    for y in 0..th {
        let bg = if y == 0 {
            0xFF3A_3A40u32
        } else if y == th - 1 {
            0xFF16_1618u32
        } else {
            0xFF24_2428u32
        };
        for x in 0..sw {
            *px.add((y * sw + x) as usize) = bg;
        }
    }
    // Botones a la derecha: Minimize [sw-108..sw-72], Maximize [sw-72..sw-36], Close [sw-36..sw]
    if sw >= 140 {
        for y in 6..24 {
            for x in (sw - 30)..(sw - 10) {
                let dx = x - (sw - 20);
                let dy = y - 15;
                if dx * dx + dy * dy <= 81 {
                    *px.add((y * sw + x) as usize) = 0xFFC8_3A3Au32;
                }
            }
        }
        for d in -4i32..=4i32 {
            let x1 = (sw - 20) + d;
            let y1 = 15 + d;
            let y2 = 15 - d;
            *px.add((y1 * sw + x1) as usize) = 0xFFFF_FFFFu32;
            *px.add((y2 * sw + x1) as usize) = 0xFFFF_FFFFu32;
        }
        for x in (sw - 61)..=(sw - 51) {
            *px.add((10 * sw + x) as usize) = 0xFFD8_D8E0u32;
            *px.add((11 * sw + x) as usize) = 0xFFD8_D8E0u32;
            *px.add((20 * sw + x) as usize) = 0xFFD8_D8E0u32;
        }
        for y in 10..=20 {
            *px.add((y * sw + (sw - 61)) as usize) = 0xFFD8_D8E0u32;
            *px.add((y * sw + (sw - 51)) as usize) = 0xFFD8_D8E0u32;
        }
        for x in (sw - 97)..=(sw - 87) {
            *px.add((18 * sw + x) as usize) = 0xFFD8_D8E0u32;
            *px.add((19 * sw + x) as usize) = 0xFFD8_D8E0u32;
        }
    }
    // Dibujar ícono de la ventana (20x20) en x=8..28, y=5..25 si existe
    let mut text_start_x = 12i32;
    if let Some(icon_slot) = get_window_icon_slot(win_idx) {
        if sw >= 160 {
            for iy in 0..20i32 {
                let sy = ((iy as usize) * 64) / 20;
                let dst_y = 5 + iy;
                for ix in 0..20i32 {
                    let sx = ((ix as usize) * 64) / 20;
                    let dst_x = 8 + ix;
                    let src_c = icon_slot.pixels[sy * 64 + sx];
                    let a = (src_c >> 24) & 0xFF;
                    if a > 0 {
                        let sr = (src_c >> 16) & 0xFF;
                        let sg = (src_c >> 8) & 0xFF;
                        let sb = src_c & 0xFF;
                        let bg_c = *px.add((dst_y * sw + dst_x) as usize);
                        let br = (bg_c >> 16) & 0xFF;
                        let bg = (bg_c >> 8) & 0xFF;
                        let bb = bg_c & 0xFF;
                        let out_r = (sr * a + br * (255 - a)) / 255;
                        let out_g = (sg * a + bg * (255 - a)) / 255;
                        let out_b = (sb * a + bb * (255 - a)) / 255;
                        *px.add((dst_y * sw + dst_x) as usize) = 0xFF00_0000 | (out_r << 16) | (out_g << 8) | out_b;
                    }
                }
            }
            text_start_x = 34;
        }
    }
    // Dibujar texto del título usando FONT8X16
    let mut title_ascii = [0u8; 128];
    let mut tlen = 0usize;
    while tlen < 120 && w_ref.title[tlen] != 0 {
        let ch = w_ref.title[tlen];
        title_ascii[tlen] = if ch >= 32 && ch < 127 { ch as u8 } else { b'?' };
        tlen += 1;
    }
    if tlen == 0 {
        let app = app_id_cstr();
        while tlen < 95 && app[tlen] != 0 {
            title_ascii[tlen] = app[tlen];
            tlen += 1;
        }
    }
    let max_x = (sw - 116).max(text_start_x + 8);
    let mut cx = text_start_x;
    for k in 0..tlen {
        if cx + 8 >= max_x {
            break;
        }
        let ch = title_ascii[k];
        if ch >= 32 && ch <= 126 {
            let glyph = &crate::font::FONT8X16[(ch - 32) as usize];
            for row in 0..16i32 {
                let bits = glyph[row as usize];
                let py = 7 + row;
                if py >= 0 && py < th {
                    for col in 0..8i32 {
                        if (bits & (0x80 >> col)) != 0 {
                            *px.add((py * sw + (cx + col)) as usize) = 0xFFF0_F0F5u32;
                        }
                    }
                }
            }
        }
        cx += 8;
    }
    munmap(map, size);

    let pool = wl_proxy_marshal_constructor!(
        shm,
        0,
        &raw const wl_shm_pool_interface,
        ptr::null::<c_void>(),
        fd,
        size as i32,
    );
    close(fd);
    if pool.is_null() {
        return;
    }
    let buf = wl_proxy_marshal_constructor!(
        pool,
        0,
        &raw const wl_buffer_interface,
        ptr::null::<c_void>(),
        0i32,
        sw,
        th,
        stride,
        1u32,
    );
    wl_proxy_marshal!(pool, 1);
    wl_proxy_destroy(pool);
    if buf.is_null() {
        return;
    }
    wl_proxy_marshal!(csd_surf, 1, buf, 0i32, 0i32); // attach
    wl_proxy_marshal!(csd_surf, 2, 0i32, 0i32, sw, th); // damage
    wl_proxy_marshal!(csd_surf, 6); // commit
    let old = WIN_CSD_BUF[win_idx].swap(buf as usize, Ordering::AcqRel);
    if old != 0 {
        wl_proxy_marshal!(old as *mut c_void, 0);
        wl_proxy_destroy(old as *mut c_void);
    }
}

unsafe fn ensure_csd_titlebar(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    if dialog::DIALOG_IDX.load(Ordering::Acquire) == win_idx {
        return;
    }
    if WIN_SSD_MODE[win_idx].load(Ordering::Acquire) == 2 {
        return;
    }
    let w_ref = &(*WINDOWS.get())[win_idx];
    if w_ref.fullscreen || w_ref.wl_surface.is_null() {
        return;
    }
    // Solo para ventanas con barra de título o estilo normal (no popups puros sin WS_CAPTION)
    if (w_ref.style & 0x8000_0000) != 0 && (w_ref.style & 0x00C0_0000) == 0 {
        return;
    }
    if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) == 0 {
        let comp = COMPOSITOR.load(Ordering::Acquire) as *mut c_void;
        let subcomp = SUBCOMPOSITOR.load(Ordering::Acquire) as *mut c_void;
        if comp.is_null() || subcomp.is_null() {
            return;
        }
        let csd_surf = wl_proxy_marshal_constructor!(
            comp,
            0,
            &raw const wl_surface_interface,
            ptr::null::<c_void>(),
        );
        if csd_surf.is_null() {
            return;
        }
        let subsurf = wl_proxy_marshal_constructor!(
            subcomp,
            1, // get_subsurface(id, surface, parent)
            &raw const wl_subsurface_interface,
            ptr::null::<c_void>(),
            csd_surf,
            w_ref.wl_surface,
        );
        if subsurf.is_null() {
            wl_proxy_marshal!(csd_surf, 0);
            wl_proxy_destroy(csd_surf);
            return;
        }
        // wl_subsurface opcode 5 = set_desync, opcode 1 = set_position(0, -CSD_TITLE_H)
        wl_proxy_marshal!(subsurf, 5);
        wl_proxy_marshal!(subsurf, 1, 0i32, -CSD_TITLE_H);
        WIN_CSD_SURF[win_idx].store(csd_surf as usize, Ordering::Release);
        WIN_CSD_SUBSURF[win_idx].store(subsurf as usize, Ordering::Release);
    }
    redraw_csd_titlebar(win_idx);
}

unsafe fn sync_window_title_to_wayland(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let w = &(*WINDOWS.get())[win_idx];
    if !w.xdg_toplevel.is_null() {
        let mut utf8_title = [0u8; 256];
        let mut k = utf16_slice_to_utf8_cstr(&w.title, &mut utf8_title);
        if k == 0 {
            let app_fallback = app_id_cstr();
            while k + 1 < utf8_title.len() && k < app_fallback.len() && app_fallback[k] != 0 {
                utf8_title[k] = app_fallback[k];
                k += 1;
            }
            utf8_title[k] = 0;
        }
        wl_proxy_marshal!(w.xdg_toplevel, 2, utf8_title.as_ptr());
        if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 {
            redraw_csd_titlebar(win_idx);
        }
        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
        if !d.is_null() {
            let _ = wl_display_flush(d);
        }
    }
}

unsafe extern "C" fn xdg_surface_handle_configure(
    data: *mut c_void,
    xdg_surface: *mut c_void,
    serial: u32,
) {
    let win_idx = data as usize;
    if win_idx > 0 && win_idx < MAX_HWND {
        let w_ref = &(*WINDOWS.get())[win_idx];
        let mut sw = WIN_SURF_W[win_idx].load(Ordering::Acquire);
        let mut sh = WIN_SURF_H[win_idx].load(Ordering::Acquire);
        if sw <= 0 {
            sw = w_ref.w.max(1);
            WIN_SURF_W[win_idx].store(sw, Ordering::Release);
        }
        if sh <= 0 {
            sh = w_ref.h.max(1);
            WIN_SURF_H[win_idx].store(sh, Ordering::Release);
        }
        if sw > 0 && sh > 0 {
            let is_dialog = dialog::DIALOG_IDX.load(Ordering::Acquire) == win_idx;
            if !is_dialog {
                let vp = WIN_VIEWPORT[win_idx].load(Ordering::Acquire) as *mut c_void;
                if !vp.is_null() {
                    // Siempre ajustar el buffer completo al tamaño lógico de la ventana (DXGI_SCALING_STRETCH):
                    // si el swapchain ya es sw x sh es 1:1 exacto; si en borderless/fullscreen el backbuffer es menor/mayor, escala sin achicarse en una esquina.
                    wl_proxy_marshal!(vp, 2, sw, sh);
                }
            }
            let has_csd = WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 && !w_ref.fullscreen;
            if has_csd {
                wl_proxy_marshal!(xdg_surface, 3, 0i32, -CSD_TITLE_H, sw, sh + CSD_TITLE_H);
            } else {
                wl_proxy_marshal!(xdg_surface, 3, 0i32, 0i32, sw, sh);
            }
        }
    }
    // opcode 4 = ack_configure(serial)
    wl_proxy_marshal!(xdg_surface, 4, serial);
    if win_idx > 0 && win_idx < MAX_HWND {
        let surf = (*WINDOWS.get())[win_idx].wl_surface;
        if !surf.is_null() {
            if dialog::DIALOG_IDX.load(Ordering::Acquire) == win_idx && SHM.load(Ordering::Acquire) != 0 {
                dialog::redraw(win_idx);
            } else if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 {
                redraw_csd_titlebar(win_idx);
            }
        }
    }
}

static XDG_SURFACE_LISTENER: ListenerTable<1> = ListenerTable([xdg_surface_handle_configure as *const c_void]);

unsafe extern "C" fn xdg_toplevel_handle_configure(
    data: *mut c_void,
    _toplevel: *mut c_void,
    width: i32,
    height: i32,
    states: *mut c_void,
) {
    let win_idx = data as usize;
    if win_idx > 0 && win_idx < MAX_HWND {
        let is_dialog = dialog::DIALOG_IDX.load(Ordering::Acquire) == win_idx;
        let w = &mut (*WINDOWS.get())[win_idx];

        // Parse standard xdg_toplevel::state wl_array (1=MAXIMIZED, 2=FULLSCREEN, 3=RESIZING, 4=ACTIVATED, 5..=8=TILED)
        let mut st_maximized = false;
        let mut st_fullscreen = false;
        let mut st_resizing = false;
        let mut st_tiled = false;
        if !states.is_null() {
            let arr = &*(states as *const WlArray);
            if !arr.data.is_null() && arr.size >= 4 {
                let count = arr.size / 4;
                for k in 0..count {
                    match *arr.data.add(k) {
                        1 => st_maximized = true,
                        2 => st_fullscreen = true,
                        3 => st_resizing = true,
                        5 | 6 | 7 | 8 => st_tiled = true,
                        _ => {}
                    }
                }
            }
        }
        let prev_max = WIN_MAXIMIZED[win_idx].load(Ordering::Acquire) != 0;
        let mut effective_st_fs = st_fullscreen;
        if !is_dialog {
            if st_maximized && !prev_max && w.w > 0 && w.h > 0 {
                WIN_PRE_MAX_W[win_idx].store(w.w, Ordering::Release);
                WIN_PRE_MAX_H[win_idx].store(w.h, Ordering::Release);
            }
            WIN_MAXIMIZED[win_idx].store(if st_maximized { 1 } else { 0 }, Ordering::Release);
            if st_maximized {
                w.style |= 0x0100_0000; // WS_MAXIMIZE
            } else {
                w.style &= !0x0100_0000;
            }
            if WIN_UNFS_PENDING[win_idx].load(Ordering::Acquire) != 0 {
                if st_fullscreen {
                    // Configure viejo en vuelo previo a unset_fullscreen: ignorar para no forzar fullscreen/resolución del monitor
                    effective_st_fs = false;
                } else {
                    WIN_UNFS_PENDING[win_idx].store(0, Ordering::Release);
                }
            }
            if effective_st_fs {
                if !w.fullscreen && w.w > 0 && w.h > 0 {
                    WIN_PRE_FS_W[win_idx].store(w.w, Ordering::Release);
                    WIN_PRE_FS_H[win_idx].store(w.h, Ordering::Release);
                }
                WIN_FS_ACK[win_idx].store(1, Ordering::Release);
                w.fullscreen = true;
            } else if !st_fullscreen
                && WIN_FS_ACK[win_idx].swap(0, Ordering::AcqRel) != 0
                && WIN_CDS_FS[win_idx].load(Ordering::Acquire) == 0
            {
                w.fullscreen = false;
                WIN_FS_SENT[win_idx].store(0, Ordering::Release);
            }
        }

        let is_fs = w.fullscreen || effective_st_fs;
        // Respetar estrictamente si el programa NO acepta redimensionamiento (sin WS_THICKFRAME = 0x0004_0000).
        // Además en modo ventana solo aceptar cambios de tamaño del compositor si el usuario está redimensionando, maximizando o en tiling
        // (nunca dejar que un configure suelto post-unset_fullscreen o de activación pise la resolución pedida por el juego).
        let can_resize = (w.style & 0x0004_0000) != 0;
        let compositor_may_resize = can_resize && (st_resizing || st_maximized || st_tiled || (prev_max && !st_maximized));
        let resizable = !is_fs && compositor_may_resize;
        let stale_w = WIN_STALE_CFG_W[win_idx].load(Ordering::Acquire);
        let stale_h = WIN_STALE_CFG_H[win_idx].load(Ordering::Acquire);
        let is_stale_old_cfg = !is_dialog
            && !is_fs
            && !st_maximized
            && width > 0
            && height > 0
            && stale_w > 0
            && stale_h > 0
            && width == stale_w
            && height == stale_h
            && (w.w != width || w.h != height);
        if !is_stale_old_cfg && width > 0 && height > 0 && (width != stale_w || height != stale_h) {
            WIN_STALE_CFG_W[win_idx].store(0, Ordering::Release);
            WIN_STALE_CFG_H[win_idx].store(0, Ordering::Release);
        }
        // On GNOME/Mutter or Sway, unmaximizing sends width=0, height=0 -> restore saved pre-max size
        let mut req_w = width;
        let mut req_h = height;
        if !is_dialog && prev_max && !st_maximized && width == 0 && height == 0 && can_resize {
            let pw = WIN_PRE_MAX_W[win_idx].load(Ordering::Acquire);
            let ph = WIN_PRE_MAX_H[win_idx].load(Ordering::Acquire);
            if pw > 0 && ph > 0 {
                req_w = pw;
                req_h = ph;
            }
        }
        if is_dialog {
            let eff_w = if width > 0 { width.min(2048) } else { w.w.max(1) };
            let eff_h = if height > 0 { height.min(2048) } else { w.h.max(1) };
            w.w = eff_w;
            w.h = eff_h;
            WIN_SURF_W[win_idx].store(eff_w, Ordering::Release);
            WIN_SURF_H[win_idx].store(eff_h, Ordering::Release);
        } else if is_fs {
            // Respetar SIEMPRE la resolución exacta que el juego/Unity pidió (w.w x w.h),
            // y ajustar el destino Wayland (wp_viewport) con fit_aspect_preserving al monitor real
            // para que siempre quepa completo (ni gigante ni diminuto, con barras negras limpias si cambia el aspect ratio).
            let mon_w = if width > 0 { width } else {
                let m = &(*MONITORS.get())[window_monitor_idx(win_idx)];
                m.w.max(640)
            };
            let mon_h = if height > 0 { height } else {
                let m = &(*MONITORS.get())[window_monitor_idx(win_idx)];
                m.h.max(360)
            };
            WIN_FS_MON_W[win_idx].store(mon_w, Ordering::Release);
            WIN_FS_MON_H[win_idx].store(mon_h, Ordering::Release);
            let cds_fs = WIN_CDS_FS[win_idx].load(Ordering::Acquire) != 0;
            let vw = VIRTUAL_MODE_W.load(Ordering::Acquire);
            let vh = VIRTUAL_MODE_H.load(Ordering::Acquire);
            let mut notify_size = false;
            if cds_fs && vw > 0 && vh > 0 {
                if w.w != vw || w.h != vh {
                    w.w = vw;
                    w.h = vh;
                    notify_size = true;
                }
            } else if w.w <= 0 || w.h <= 0 {
                w.w = mon_w;
                w.h = mon_h;
                notify_size = true;
            }
            let (surf_w, surf_h) = fit_aspect_preserving(w.w, w.h, mon_w, mon_h);
            WIN_SURF_W[win_idx].store(surf_w, Ordering::Release);
            WIN_SURF_H[win_idx].store(surf_h, Ordering::Release);
            if notify_size {
                if !w.wl_surface.is_null() {
                    let sym = dlsym(ptr::null_mut(), b"cole_gl_resize_wl_surface\0".as_ptr());
                    if !sym.is_null() {
                        let f: unsafe extern "C" fn(*mut c_void, i32, i32) = core::mem::transmute(sym);
                        f(w.wl_surface, w.w, w.h);
                    }
                }
                post_msg(Msg {
                    hwnd: hwnd_of(win_idx),
                    message: WM_WINDOWPOSCHANGED,
                    wparam: 0,
                    lparam: 0,
                    time: now_ms() as u32,
                    pt_x: 0,
                    pt_y: 0,
                });
            }
            let vp = WIN_VIEWPORT[win_idx].load(Ordering::Acquire) as *mut c_void;
            if !vp.is_null() {
                wl_proxy_marshal!(vp, 2, surf_w, surf_h);
            }
            let mut lb = [0u8; 128];
            let mut lp = 0usize;
            lp = fmt_u64_to(&mut lb, lp, b"[cole_ui][xdg] configure-fs surf=", surf_w as u64);
            lp = fmt_u64_to(&mut lb, lp, b"x", surf_h as u64);
            lp = fmt_u64_to(&mut lb, lp, b" win=", w.w as u64);
            lp = fmt_u64_to(&mut lb, lp, b"x", w.h as u64);
            lb[lp] = b'\n';
            lp += 1;
            emit_raw_stderr(&lb[..lp]);
        } else {
            let eff_w = if req_w > 0 && !is_stale_old_cfg && resizable { req_w } else { w.w.max(1) };
            let eff_h = if req_h > 0 && !is_stale_old_cfg && resizable { req_h } else { w.h.max(1) };
            WIN_SURF_W[win_idx].store(eff_w, Ordering::Release);
            WIN_SURF_H[win_idx].store(eff_h, Ordering::Release);
            if req_w > 0 && req_h > 0 && !is_stale_old_cfg && resizable && (w.w != eff_w || w.h != eff_h) {
                w.w = eff_w;
                w.h = eff_h;
                if !w.wl_surface.is_null() {
                    let sym = dlsym(ptr::null_mut(), b"cole_gl_resize_wl_surface\0".as_ptr());
                    if !sym.is_null() {
                        let f: unsafe extern "C" fn(*mut c_void, i32, i32) = core::mem::transmute(sym);
                        f(w.wl_surface, eff_w, eff_h);
                    }
                }
                post_msg(Msg {
                    hwnd: hwnd_of(win_idx),
                    message: WM_WINDOWPOSCHANGED,
                    wparam: 0,
                    lparam: 0,
                    time: now_ms() as u32,
                    pt_x: 0,
                    pt_y: 0,
                });
            }
            let vp = WIN_VIEWPORT[win_idx].load(Ordering::Acquire) as *mut c_void;
            if !vp.is_null() {
                wl_proxy_marshal!(vp, 2, eff_w, eff_h);
            }
            if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 {
                redraw_csd_titlebar(win_idx);
            }
            let mut lb = [0u8; 128];
            let mut lp = 0usize;
            lp = fmt_u64_to(&mut lb, lp, b"[cole_ui][xdg] configure width=", eff_w as u64);
            lp = fmt_u64_to(&mut lb, lp, b" height=", eff_h as u64);
            lb[lp] = b'\n';
            lp += 1;
            emit_raw_stderr(&lb[..lp]);
        }
    }
}

unsafe extern "C" fn xdg_toplevel_handle_close(data: *mut c_void, _toplevel: *mut c_void) {
    let win_idx = data as usize;
    if win_idx > 0 && win_idx < MAX_HWND {
        post_msg(Msg {
            hwnd: hwnd_of(win_idx),
            message: WM_CLOSE,
            wparam: 0,
            lparam: 0,
            time: now_ms() as u32,
            pt_x: 0,
            pt_y: 0,
        });
    }
}

static XDG_TOPLEVEL_LISTENER: ListenerTable<2> = ListenerTable([
    xdg_toplevel_handle_configure as *const c_void,
    xdg_toplevel_handle_close as *const c_void,
]);

/// Mapea keycode `evdev` de Linux a `(VK_*, set1_scancode, is_extended)`
fn evdev_to_vk_and_scancode(key: u32) -> (i32, u16, bool) {
    let (vk, sc, ext): (i32, u16, bool) = match key {
        1 => (0x1B, 0x01, false),  // KEY_ESC -> VK_ESCAPE
        2..=10 => ((0x31 + (key - 2)) as i32, key as u16, false), // '1'..'9'
        11 => (0x30, 0x0B, false), // '0'
        12 => (0xBD, 0x0C, false), // KEY_MINUS -> VK_OEM_MINUS
        13 => (0xBB, 0x0D, false), // KEY_EQUAL -> VK_OEM_PLUS
        14 => (0x08, 0x0E, false), // KEY_BACKSPACE -> VK_BACK
        15 => (0x09, 0x0F, false), // KEY_TAB -> VK_TAB
        16 => (b'Q' as i32, 0x10, false),
        17 => (b'W' as i32, 0x11, false),
        18 => (b'E' as i32, 0x12, false),
        19 => (b'R' as i32, 0x13, false),
        20 => (b'T' as i32, 0x14, false),
        21 => (b'Y' as i32, 0x15, false),
        22 => (b'U' as i32, 0x16, false),
        23 => (b'I' as i32, 0x17, false),
        24 => (b'O' as i32, 0x18, false),
        25 => (b'P' as i32, 0x19, false),
        26 => (0xDB, 0x1A, false), // KEY_LEFTBRACE '[' -> VK_OEM_4
        27 => (0xDD, 0x1B, false), // KEY_RIGHTBRACE ']' -> VK_OEM_6
        28 => (0x0D, 0x1C, false), // KEY_ENTER -> VK_RETURN
        29 => (0xA2, 0x1D, false), // KEY_LEFTCTRL -> VK_LCONTROL
        30 => (b'A' as i32, 0x1E, false),
        31 => (b'S' as i32, 0x1F, false),
        32 => (b'D' as i32, 0x20, false),
        33 => (b'F' as i32, 0x21, false),
        34 => (b'G' as i32, 0x22, false),
        35 => (b'H' as i32, 0x23, false),
        36 => (b'J' as i32, 0x24, false),
        37 => (b'K' as i32, 0x25, false),
        38 => (b'L' as i32, 0x26, false),
        39 => (0xBA, 0x27, false), // KEY_SEMICOLON ';' -> VK_OEM_1
        40 => (0xDE, 0x28, false), // KEY_APOSTROPHE ''' -> VK_OEM_7
        41 => (0xC0, 0x29, false), // KEY_GRAVE '`' -> VK_OEM_3
        42 => (0xA0, 0x2A, false), // KEY_LEFTSHIFT -> VK_LSHIFT
        43 => (0xDC, 0x2B, false), // KEY_BACKSLASH '\' -> VK_OEM_5
        44 => (b'Z' as i32, 0x2C, false),
        45 => (b'X' as i32, 0x2D, false),
        46 => (b'C' as i32, 0x2E, false),
        47 => (b'V' as i32, 0x2F, false),
        48 => (b'B' as i32, 0x30, false),
        49 => (b'N' as i32, 0x31, false),
        50 => (b'M' as i32, 0x32, false),
        51 => (0xBC, 0x33, false), // KEY_COMMA ',' -> VK_OEM_COMMA
        52 => (0xBE, 0x34, false), // KEY_DOT '.' -> VK_OEM_PERIOD
        53 => (0xBF, 0x35, false), // KEY_SLASH '/' -> VK_OEM_2
        54 => (0xA1, 0x36, false), // KEY_RIGHTSHIFT -> VK_RSHIFT
        55 => (0x6A, 0x37, false), // KEY_KPASTERISK -> VK_MULTIPLY
        56 => (0xA4, 0x38, false), // KEY_LEFTALT -> VK_LMENU
        57 => (0x20, 0x39, false), // KEY_SPACE -> VK_SPACE
        58 => (0x14, 0x3A, false), // KEY_CAPSLOCK -> VK_CAPITAL
        59..=68 => ((0x70 + (key - 59)) as i32, key as u16, false), // VK_F1..VK_F10
        69 => (0x90, 0x45, true),  // KEY_NUMLOCK -> VK_NUMLOCK
        70 => (0x91, 0x46, false), // KEY_SCROLLLOCK -> VK_SCROLL
        71 => (0x67, 0x47, false), // KEY_KP7 -> VK_NUMPAD7
        72 => (0x68, 0x48, false), // KEY_KP8 -> VK_NUMPAD8
        73 => (0x69, 0x49, false), // KEY_KP9 -> VK_NUMPAD9
        74 => (0x6D, 0x4A, false), // KEY_KPMINUS -> VK_SUBTRACT
        75 => (0x64, 0x4B, false), // KEY_KP4 -> VK_NUMPAD4
        76 => (0x65, 0x4C, false), // KEY_KP5 -> VK_NUMPAD5
        77 => (0x66, 0x4D, false), // KEY_KP6 -> VK_NUMPAD6
        78 => (0x6B, 0x4E, false), // KEY_KPPLUS -> VK_ADD
        79 => (0x61, 0x4F, false), // KEY_KP1 -> VK_NUMPAD1
        80 => (0x62, 0x50, false), // KEY_KP2 -> VK_NUMPAD2
        81 => (0x63, 0x51, false), // KEY_KP3 -> VK_NUMPAD3
        82 => (0x60, 0x52, false), // KEY_KP0 -> VK_NUMPAD0
        83 => (0x6E, 0x53, false), // KEY_KPDOT -> VK_DECIMAL
        87 => (0x7A, 0x57, false), // VK_F11
        88 => (0x7B, 0x58, false), // VK_F12
        96 => (0x0D, 0x1C, true),  // KEY_KPENTER -> VK_RETURN (extended)
        97 => (0xA3, 0x1D, true),  // KEY_RIGHTCTRL -> VK_RCONTROL (extended)
        98 => (0x6F, 0x35, true),  // KEY_KPSLASH -> VK_DIVIDE (extended)
        99 => (0x2C, 0x37, true),  // KEY_SYSRQ -> VK_SNAPSHOT
        100 => (0xA5, 0x38, true), // KEY_RIGHTALT -> VK_RMENU (extended)
        102 => (0x24, 0x47, true), // KEY_HOME -> VK_HOME (extended)
        103 => (0x26, 0x48, true), // KEY_UP -> VK_UP (extended)
        104 => (0x21, 0x49, true), // KEY_PAGEUP -> VK_PRIOR (extended)
        105 => (0x25, 0x4B, true), // KEY_LEFT -> VK_LEFT (extended)
        106 => (0x27, 0x4D, true), // KEY_RIGHT -> VK_RIGHT (extended)
        107 => (0x23, 0x4F, true), // KEY_END -> VK_END (extended)
        108 => (0x28, 0x50, true), // KEY_DOWN -> VK_DOWN (extended)
        109 => (0x22, 0x51, true), // KEY_PAGEDOWN -> VK_NEXT (extended)
        110 => (0x2D, 0x52, true), // KEY_INSERT -> VK_INSERT (extended)
        111 => (0x2E, 0x53, true), // KEY_DELETE -> VK_DELETE (extended)
        119 => (0x13, 0x45, false),// KEY_PAUSE -> VK_PAUSE
        125 => (0x5B, 0x5B, true), // KEY_LEFTMETA -> VK_LWIN
        126 => (0x5C, 0x5C, true), // KEY_RIGHTMETA -> VK_RWIN
        _ => (0, 0, false),
    };
    (vk, sc, ext)
}

fn vk_to_scancode(vk: u32) -> (u16, bool) {
    match vk {
        0x1B => (0x01, false),
        0x31..=0x39 => ((0x02 + (vk - 0x31)) as u16, false),
        0x30 => (0x0B, false),
        0xBD => (0x0C, false),
        0xBB => (0x0D, false),
        0x08 => (0x0E, false),
        0x09 => (0x0F, false),
        0x51 => (0x10, false), // Q
        0x57 => (0x11, false), // W
        0x45 => (0x12, false), // E
        0x52 => (0x13, false), // R
        0x54 => (0x14, false), // T
        0x59 => (0x15, false), // Y
        0x55 => (0x16, false), // U
        0x49 => (0x17, false), // I
        0x4F => (0x18, false), // O
        0x50 => (0x19, false), // P
        0xDB => (0x1A, false),
        0xDD => (0x1B, false),
        0x0D => (0x1C, false),
        0x11 | 0xA2 => (0x1D, false),
        0xA3 => (0x1D, true),
        0x41 => (0x1E, false), // A
        0x53 => (0x1F, false), // S
        0x44 => (0x20, false), // D
        0x46 => (0x21, false), // F
        0x47 => (0x22, false), // G
        0x48 => (0x23, false), // H
        0x4A => (0x24, false), // J
        0x4B => (0x25, false), // K
        0x4C => (0x26, false), // L
        0xBA => (0x27, false),
        0xDE => (0x28, false),
        0xC0 => (0x29, false),
        0x10 | 0xA0 => (0x2A, false),
        0xDC => (0x2B, false),
        0x5A => (0x2C, false), // Z
        0x58 => (0x2D, false), // X
        0x43 => (0x2E, false), // C
        0x56 => (0x2F, false), // V
        0x42 => (0x30, false), // B
        0x4E => (0x31, false), // N
        0x4D => (0x32, false), // M
        0xBC => (0x33, false),
        0xBE => (0x34, false),
        0xBF => (0x35, false),
        0xA1 => (0x36, false),
        0x6A => (0x37, false),
        0x12 | 0xA4 => (0x38, false),
        0xA5 => (0x38, true),
        0x20 => (0x39, false),
        0x14 => (0x3A, false),
        0x70..=0x79 => ((0x3B + (vk - 0x70)) as u16, false),
        0x7A => (0x57, false),
        0x7B => (0x58, false),
        0x24 => (0x47, true), // VK_HOME
        0x26 => (0x48, true), // VK_UP
        0x21 => (0x49, true), // VK_PRIOR
        0x25 => (0x4B, true), // VK_LEFT
        0x27 => (0x4D, true), // VK_RIGHT
        0x23 => (0x4F, true), // VK_END
        0x28 => (0x50, true), // VK_DOWN
        0x22 => (0x51, true), // VK_NEXT
        0x2D => (0x52, true), // VK_INSERT
        0x2E => (0x53, true), // VK_DELETE
        0x60 => (0x52, false),
        0x61 => (0x4F, false),
        0x62 => (0x50, false),
        0x63 => (0x51, false),
        0x64 => (0x4B, false),
        0x65 => (0x4C, false),
        0x66 => (0x4D, false),
        0x67 => (0x47, false),
        0x68 => (0x48, false),
        0x69 => (0x49, false),
        0x6B => (0x4E, false),
        0x6D => (0x4A, false),
        0x6E => (0x53, false),
        0x6F => (0x35, true),
        0x5B => (0x5B, true),
        0x5C => (0x5C, true),
        _ => (0, false),
    }
}

fn scancode_to_vk(sc_raw: u32, distinguish_lr: bool) -> u32 {
    let ext = (sc_raw & 0xE000) == 0xE000 || (sc_raw & 0x0100) != 0;
    let sc = sc_raw & 0xFF;
    match sc {
        0x01 => 0x1B,
        0x02..=0x0A => 0x31 + (sc - 0x02),
        0x0B => 0x30,
        0x0C => 0xBD,
        0x0D => 0xBB,
        0x0E => 0x08,
        0x0F => 0x09,
        0x10 => b'Q' as u32,
        0x11 => b'W' as u32,
        0x12 => b'E' as u32,
        0x13 => b'R' as u32,
        0x14 => b'T' as u32,
        0x15 => b'Y' as u32,
        0x16 => b'U' as u32,
        0x17 => b'I' as u32,
        0x18 => b'O' as u32,
        0x19 => b'P' as u32,
        0x1A => 0xDB,
        0x1B => 0xDD,
        0x1C => 0x0D,
        0x1D => if distinguish_lr { if ext { 0xA3 } else { 0xA2 } } else { 0x11 },
        0x1E => b'A' as u32,
        0x1F => b'S' as u32,
        0x20 => b'D' as u32,
        0x21 => b'F' as u32,
        0x22 => b'G' as u32,
        0x23 => b'H' as u32,
        0x24 => b'J' as u32,
        0x25 => b'K' as u32,
        0x26 => b'L' as u32,
        0x27 => 0xBA,
        0x28 => 0xDE,
        0x29 => 0xC0,
        0x2A => if distinguish_lr { 0xA0 } else { 0x10 },
        0x2B => 0xDC,
        0x2C => b'Z' as u32,
        0x2D => b'X' as u32,
        0x2E => b'C' as u32,
        0x2F => b'V' as u32,
        0x30 => b'B' as u32,
        0x31 => b'N' as u32,
        0x32 => b'M' as u32,
        0x33 => 0xBC,
        0x34 => 0xBE,
        0x35 => if ext { 0x6F } else { 0xBF },
        0x36 => if distinguish_lr { 0xA1 } else { 0x10 },
        0x37 => 0x6A,
        0x38 => if distinguish_lr { if ext { 0xA5 } else { 0xA4 } } else { 0x12 },
        0x39 => 0x20,
        0x3A => 0x14,
        0x3B..=0x44 => 0x70 + (sc - 0x3B),
        0x47 => 0x24, // VK_HOME
        0x48 => 0x26, // VK_UP
        0x49 => 0x21, // VK_PRIOR
        0x4A => 0x6D,
        0x4B => 0x25, // VK_LEFT
        0x4C => 0x65,
        0x4D => 0x27, // VK_RIGHT
        0x4E => 0x6B,
        0x4F => 0x23, // VK_END
        0x50 => 0x28, // VK_DOWN
        0x51 => 0x22, // VK_NEXT
        0x52 => 0x2D, // VK_INSERT
        0x53 => 0x2E, // VK_DELETE
        0x57 => 0x7A,
        0x58 => 0x7B,
        0x5B => 0x5B,
        0x5C => 0x5C,
        _ => 0,
    }
}

unsafe fn current_mouse_buttons_mask() -> u8 {
    let kd = &*KEY_DOWN.get();
    let mut b = 0u8;
    if (kd[VK_LBUTTON as usize] & 0x80) != 0 {
        b |= 1;
    }
    if (kd[VK_RBUTTON as usize] & 0x80) != 0 {
        b |= 2;
    }
    if (kd[VK_MBUTTON as usize] & 0x80) != 0 {
        b |= 4;
    }
    b
}

unsafe fn current_mk_flags() -> usize {
    let kd = &*KEY_DOWN.get();
    let mut f = 0usize;
    if (kd[VK_LBUTTON as usize] & 0x80) != 0 {
        f |= 0x0001; // MK_LBUTTON
    }
    if (kd[VK_RBUTTON as usize] & 0x80) != 0 {
        f |= 0x0002; // MK_RBUTTON
    }
    if (kd[VK_SHIFT as usize] & 0x80) != 0 {
        f |= 0x0004; // MK_SHIFT
    }
    if (kd[VK_CONTROL as usize] & 0x80) != 0 {
        f |= 0x0008; // MK_CONTROL
    }
    if (kd[VK_MBUTTON as usize] & 0x80) != 0 {
        f |= 0x0010; // MK_MBUTTON
    }
    f
}

// ---------------------------------------------------------------------------
// Cola circular de paquetes RAWINPUT (x64: 48 bytes para mouse, 40 para teclado)
// ---------------------------------------------------------------------------
const WM_INPUT_: u32 = 0x00FF;
static RAW_PACKETS: SyncCell<[[u8; 48]; 256]> = SyncCell::new([[0u8; 48]; 256]);
static RAW_HEAD: AtomicU32 = AtomicU32::new(0);
static RAW_TAIL: AtomicU32 = AtomicU32::new(0);
static RAW_MOUSE_REG: AtomicU32 = AtomicU32::new(1);
static RAW_KB_REG: AtomicU32 = AtomicU32::new(1);
static RAW_MOUSE_HWND: AtomicUsize = AtomicUsize::new(0);
static RAW_KB_HWND: AtomicUsize = AtomicUsize::new(0);
static KB_DBG_COUNT: AtomicU32 = AtomicU32::new(0);
static MOUSE_DBG_COUNT: AtomicU32 = AtomicU32::new(0);

unsafe fn scale_surface_coords(surface: *mut c_void, sx_fixed: i32, sy_fixed: i32) -> (i32, i32) {
    let mut x = sx_fixed / 256;
    let mut y = sy_fixed / 256;
    let mut idx = RENDER_WIN_IDX.load(Ordering::Acquire);
    if !surface.is_null() {
        let h = hwnd_of_surface(surface);
        if let Some(i) = hwnd_idx(h) {
            idx = i;
        }
    }
    if idx > 0 && idx < MAX_HWND {
        let sw = WIN_SURF_W[idx].load(Ordering::Acquire);
        let sh = WIN_SURF_H[idx].load(Ordering::Acquire);
        let ww = (*WINDOWS.get())[idx].w;
        let wh = (*WINDOWS.get())[idx].h;
        if sw > 0 && sh > 0 && ww > 0 && wh > 0 && (sw != ww || sh != wh) {
            x = ((x as i64) * (ww as i64) / (sw as i64)) as i32;
            y = ((y as i64) * (wh as i64) / (sh as i64)) as i32;
        }
    }
    (x, y)
}

unsafe fn enqueue_raw_keyboard(vk_msg: u16, scancode: u16, extended: bool, down: bool, hwnd_fallback: *mut c_void) {
    let slot = (RAW_HEAD.fetch_add(1, Ordering::AcqRel) & 0xFF) as usize;
    let pkt = &mut (*RAW_PACKETS.get())[slot];
    *pkt = [0u8; 48];
    // RAWINPUTHEADER (24 bytes on x64): dwType=1 (RIM_TYPEKEYBOARD), dwSize=40, hDevice=0x10002, wParam=0
    pkt[0..4].copy_from_slice(&1u32.to_ne_bytes());
    pkt[4..8].copy_from_slice(&40u32.to_ne_bytes());
    pkt[8..16].copy_from_slice(&0x10002usize.to_ne_bytes());
    pkt[16..24].copy_from_slice(&0usize.to_ne_bytes());
    // RAWKEYBOARD (16 bytes at +24): MakeCode, Flags, Reserved, VKey, Message, ExtraInformation
    let mut flags: u16 = if down { 0 } else { 1 }; // RI_KEY_MAKE=0, RI_KEY_BREAK=1
    if extended {
        flags |= 2; // RI_KEY_E0
    }
    let msg: u32 = if down { WM_KEYDOWN } else { WM_KEYUP };
    pkt[24..26].copy_from_slice(&scancode.to_ne_bytes());
    pkt[26..28].copy_from_slice(&flags.to_ne_bytes());
    pkt[28..30].copy_from_slice(&0u16.to_ne_bytes());
    pkt[30..32].copy_from_slice(&vk_msg.to_ne_bytes());
    pkt[32..36].copy_from_slice(&msg.to_ne_bytes());
    pkt[36..40].copy_from_slice(&0u32.to_ne_bytes());

    let hraw = (0x5249_0000usize | slot) as isize;
    let t = now_ms() as u32;
    let px = CURSOR_X.load(Ordering::Relaxed);
    let py = CURSOR_Y.load(Ordering::Relaxed);
    let th = RAW_KB_HWND.load(Ordering::Acquire);
    let hwnd = if th != 0 && hwnd_idx(th as *mut c_void).is_some() {
        th as *mut c_void
    } else {
        hwnd_fallback
    };
    if !hwnd.is_null() {
        post_msg(Msg {
            hwnd,
            message: WM_INPUT_,
            wparam: 0,
            lparam: hraw,
            time: t,
            pt_x: px,
            pt_y: py,
        });
    }
}

unsafe fn enqueue_raw_mouse(dx: i32, dy: i32, btn_flags: u16, btn_data: u16, hwnd_fallback: *mut c_void) {
    let slot = (RAW_HEAD.fetch_add(1, Ordering::AcqRel) & 0xFF) as usize;
    let pkt = &mut (*RAW_PACKETS.get())[slot];
    *pkt = [0u8; 48];
    // RAWINPUTHEADER (24 bytes on x64): dwType=0 (RIM_TYPEMOUSE), dwSize=48, hDevice=0x10001, wParam=0
    pkt[0..4].copy_from_slice(&0u32.to_ne_bytes());
    pkt[4..8].copy_from_slice(&48u32.to_ne_bytes());
    pkt[8..16].copy_from_slice(&0x10001usize.to_ne_bytes());
    pkt[16..24].copy_from_slice(&0usize.to_ne_bytes());
    pkt[24..26].copy_from_slice(&0u16.to_ne_bytes());
    pkt[26..28].copy_from_slice(&0u16.to_ne_bytes());
    pkt[28..30].copy_from_slice(&btn_flags.to_ne_bytes());
    pkt[30..32].copy_from_slice(&btn_data.to_ne_bytes());
    pkt[32..36].copy_from_slice(&0u32.to_ne_bytes());
    pkt[36..40].copy_from_slice(&dx.to_ne_bytes());
    pkt[40..44].copy_from_slice(&dy.to_ne_bytes());
    pkt[44..48].copy_from_slice(&0u32.to_ne_bytes());

    let hraw = (0x5249_0000usize | slot) as isize;
    let t = now_ms() as u32;
    let px = CURSOR_X.load(Ordering::Relaxed);
    let py = CURSOR_Y.load(Ordering::Relaxed);
    let th = RAW_MOUSE_HWND.load(Ordering::Acquire);
    let hwnd = if th != 0 && hwnd_idx(th as *mut c_void).is_some() {
        th as *mut c_void
    } else {
        hwnd_fallback
    };
    if !hwnd.is_null() {
        post_msg(Msg {
            hwnd,
            message: WM_INPUT_,
            wparam: 0,
            lparam: hraw,
            time: t,
            pt_x: px,
            pt_y: py,
        });
    }
}

unsafe extern "C" fn wl_pointer_enter(
    _data: *mut c_void,
    _ptr: *mut c_void,
    serial: u32,
    surface: *mut c_void,
    sx_fixed: i32,
    sy_fixed: i32,
) {
    LAST_PTR_SERIAL.store(serial, Ordering::Release);
    if !surface.is_null() {
        for i in 1..MAX_HWND {
            if WIN_CSD_SURF[i].load(Ordering::Acquire) == surface as usize {
                POINTER_CSD_WIN.store(i, Ordering::Release);
                CSD_PTR_X.store(sx_fixed / 256, Ordering::Release);
                CSD_PTR_Y.store(sy_fixed / 256, Ordering::Release);
                apply_wayland_cursor(serial);
                return;
            }
        }
    }
    POINTER_CSD_WIN.store(0, Ordering::Release);
    apply_wayland_cursor(serial);
    let (x, y) = scale_surface_coords(surface, sx_fixed, sy_fixed);
    CURSOR_X.store(x, Ordering::Release);
    CURSOR_Y.store(y, Ordering::Release);
    let t = target_input_hwnd();
    if !t.is_null() {
        post_activation(t, true);
        post_msg(Msg {
            hwnd: t,
            message: 0x0020, // WM_SETCURSOR
            wparam: t as usize,
            lparam: ((WM_MOUSEMOVE as isize) << 16) | 1, // HTCLIENT = 1
            time: now_ms() as u32,
            pt_x: x,
            pt_y: y,
        });
        post_pointer_mouse(t, 0x0249 /* WM_POINTERENTER */, x, y, 0x0000_0001 /* NEW */, 0, 0);
    }
    cole_ui_set_mouse(x, y, current_mouse_buttons_mask(), true);
}

unsafe extern "C" fn wl_pointer_leave(
    _data: *mut c_void,
    _ptr: *mut c_void,
    serial: u32,
    surface: *mut c_void,
) {
    LAST_PTR_SERIAL.store(serial, Ordering::Release);
    if !surface.is_null() {
        let cw = POINTER_CSD_WIN.load(Ordering::Acquire);
        if cw > 0 && cw < MAX_HWND && WIN_CSD_SURF[cw].load(Ordering::Acquire) == surface as usize {
            POINTER_CSD_WIN.store(0, Ordering::Release);
        }
    }
}

unsafe extern "C" fn wl_pointer_motion(
    _data: *mut c_void,
    _ptr: *mut c_void,
    _time: u32,
    sx_fixed: i32,
    sy_fixed: i32,
) {
    if POINTER_CSD_WIN.load(Ordering::Acquire) != 0 {
        CSD_PTR_X.store(sx_fixed / 256, Ordering::Release);
        CSD_PTR_Y.store(sy_fixed / 256, Ordering::Release);
        return;
    }
    let (x, y) = scale_surface_coords(ptr::null_mut(), sx_fixed, sy_fixed);
    cole_ui_set_mouse(x, y, current_mouse_buttons_mask(), true);
}

unsafe extern "C" fn wl_pointer_button(
    _data: *mut c_void,
    _ptr: *mut c_void,
    serial: u32,
    _time: u32,
    button: u32,
    state: u32,
) {
    LAST_PTR_SERIAL.store(serial, Ordering::Release);
    let down = state != 0;
    let csd_win = POINTER_CSD_WIN.load(Ordering::Acquire);
    if csd_win > 0 && csd_win < MAX_HWND {
        if down {
            let w_ref = &(*WINDOWS.get())[csd_win];
            let top = w_ref.xdg_toplevel;
            let seat = SEAT.load(Ordering::Acquire) as *mut c_void;
            let x = CSD_PTR_X.load(Ordering::Acquire);
            let y = CSD_PTR_Y.load(Ordering::Acquire);
            let sw = WIN_SURF_W[csd_win].load(Ordering::Acquire).max(w_ref.w);
            if button == 0x110 {
                if x >= sw - 36 {
                    // Botón Cerrar (X)
                    post_msg(Msg {
                        hwnd: hwnd_of(csd_win),
                        message: WM_CLOSE,
                        wparam: 0,
                        lparam: 0,
                        time: now_ms() as u32,
                        pt_x: 0,
                        pt_y: 0,
                    });
                } else if x >= sw - 72 {
                    // Botón Maximizar / Restaurar
                    if !top.is_null() {
                        let was_max = WIN_MAXIMIZED[csd_win].fetch_xor(1, Ordering::AcqRel);
                        if was_max == 0 {
                            wl_proxy_marshal!(top, 9); // set_maximized
                        } else {
                            wl_proxy_marshal!(top, 10); // unset_maximized
                        }
                        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                        if !d.is_null() {
                            let _ = wl_display_flush(d);
                        }
                    }
                } else if x >= sw - 108 {
                    // Botón Minimizar
                    if !top.is_null() {
                        wl_proxy_marshal!(top, 13); // set_minimized
                        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                        if !d.is_null() {
                            let _ = wl_display_flush(d);
                        }
                    }
                } else if !top.is_null() && !seat.is_null() {
                    // Arrastrar ventana desde la barra de título
                    wl_proxy_marshal!(top, 5, seat, serial); // xdg_toplevel.move
                    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                    if !d.is_null() {
                        let _ = wl_display_flush(d);
                    }
                }
            } else if button == 0x111 && !top.is_null() && !seat.is_null() {
                // Menú contextual del sistema de ventanas al hacer clic derecho en la barra
                wl_proxy_marshal!(top, 4, seat, serial, x, y - CSD_TITLE_H);
                let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                if !d.is_null() {
                    let _ = wl_display_flush(d);
                }
            }
        }
        return;
    }
    let (vk, msg, ri_flag) = match button {
        0x110 => (
            VK_LBUTTON,
            if down { WM_LBUTTONDOWN } else { WM_LBUTTONUP },
            if down { 0x0001u16 } else { 0x0002u16 },
        ),
        0x111 => (
            VK_RBUTTON,
            if down { WM_RBUTTONDOWN } else { WM_RBUTTONUP },
            if down { 0x0004u16 } else { 0x0008u16 },
        ),
        0x112 => (
            VK_MBUTTON,
            if down { WM_MBUTTONDOWN } else { WM_MBUTTONUP },
            if down { 0x0010u16 } else { 0x0020u16 },
        ),
        _ => return,
    };
    if let Some(i) = vk_clamp(vk) {
        let kd = &mut *KEY_DOWN.get();
        kd[i] = if down { 0x81 } else { kd[i] & 0x01 };
        if MSG_COUNT.load(Ordering::Relaxed) == 0 {
            let ks = &mut *KEY_SYNC.get();
            ks[i] = if down { 0x80 | ((ks[i] & 1) ^ 1) } else { ks[i] & 1 };
        }
    }
    let hwnd = target_input_hwnd();
    if !hwnd.is_null() {
        post_activation(hwnd, true);
        enqueue_raw_mouse(0, 0, ri_flag, 0, hwnd);
        let x = CURSOR_X.load(Ordering::Relaxed);
        let y = CURSOR_Y.load(Ordering::Relaxed);
        if MOUSE_DBG_COUNT.fetch_add(1, Ordering::Relaxed) < 64 {
            let idx = hwnd_idx(hwnd).unwrap_or(1);
            let sw = WIN_SURF_W[idx].load(Ordering::Relaxed).max(0);
            let sh = WIN_SURF_H[idx].load(Ordering::Relaxed).max(0);
            let ww = (*WINDOWS.get())[idx].w.max(0);
            let wh = (*WINDOWS.get())[idx].h.max(0);
            let mut lb = [0u8; 192];
            let mut lp = 0usize;
            lp = fmt_hex_to(&mut lb, lp, b"[cole_ui][mouse] btn=0x", button as usize, 3);
            let st_s: &[u8] = if down { b" DOWN" } else { b" UP" };
            for &b in st_s { lb[lp] = b; lp += 1; }
            lp = fmt_u64_to(&mut lb, lp, b" x=", x.max(0) as u64);
            lp = fmt_u64_to(&mut lb, lp, b" y=", y.max(0) as u64);
            lp = fmt_u64_to(&mut lb, lp, b" surf=", sw as u64);
            lp = fmt_u64_to(&mut lb, lp, b"x", sh as u64);
            lp = fmt_u64_to(&mut lb, lp, b" win=", ww as u64);
            lp = fmt_u64_to(&mut lb, lp, b"x", wh as u64);
            lp = fmt_hex_to(&mut lb, lp, b" hwnd=0x", hwnd as usize, 8);
            lb[lp] = b'\n';
            lp += 1;
            emit_raw_stderr(&lb[..lp]);
        }
        LAST_MSG_X.store(x, Ordering::Release);
        LAST_MSG_Y.store(y, Ordering::Release);
        let (p_msg, p_act, p_chg) = match (button, down) {
            (0x110, true)  => (0x0246u32 /* WM_POINTERDOWN */, 0x0001_0000u32, 1u32),
            (0x110, false) => (0x0247u32 /* WM_POINTERUP */,   0x0004_0000u32, 2u32),
            (0x111, true)  => (0x0246u32, 0x0001_0000u32, 3u32),
            (0x111, false) => (0x0247u32, 0x0004_0000u32, 4u32),
            (0x112, true)  => (0x0246u32, 0x0001_0000u32, 5u32),
            (0x112, false) => (0x0247u32, 0x0004_0000u32, 6u32),
            _              => (0x0245u32, 0x0002_0000u32, 0u32),
        };
        post_pointer_mouse(hwnd, p_msg, x, y, p_act, p_chg, 0);
        let lp = (((y as usize & 0xFFFF) << 16) | (x as usize & 0xFFFF)) as isize;
        let wp = current_mk_flags();
        post_msg(Msg {
            hwnd,
            message: msg,
            wparam: wp,
            lparam: lp,
            time: now_ms() as u32,
            pt_x: x,
            pt_y: y,
        });
    }
}

unsafe extern "C" fn wl_pointer_axis(
    _data: *mut c_void,
    _ptr: *mut c_void,
    _time: u32,
    axis: u32,
    value_fixed: i32,
) {
    if axis == 0 && value_fixed != 0 {
        let hwnd = target_input_hwnd();
        if !hwnd.is_null() {
            let delta: i16 = if value_fixed < 0 { 120 } else { -120 };
            enqueue_raw_mouse(0, 0, 0x0400 /* RI_MOUSE_WHEEL */, delta as u16, hwnd);
            let wp = (((delta as u16 as usize) << 16) & 0xFFFF_0000) | current_mk_flags();
            let x = CURSOR_X.load(Ordering::Relaxed);
            let y = CURSOR_Y.load(Ordering::Relaxed);
            post_pointer_mouse(hwnd, 0x024E /* WM_POINTERWHEEL */, x, y, 0x0008_0000 /* WHEEL */, 0, delta as i32);
            let lp = (((y as usize & 0xFFFF) << 16) | (x as usize & 0xFFFF)) as isize;
            post_msg(Msg {
                hwnd,
                message: WM_MOUSEWHEEL,
                wparam: wp,
                lparam: lp,
                time: now_ms() as u32,
                pt_x: x,
                pt_y: y,
            });
        }
    }
}

static WL_POINTER_LISTENER: ListenerTable<5> = ListenerTable([
    wl_pointer_enter as *const c_void,
    wl_pointer_leave as *const c_void,
    wl_pointer_motion as *const c_void,
    wl_pointer_button as *const c_void,
    wl_pointer_axis as *const c_void,
]);

unsafe extern "C" fn wl_keyboard_keymap(
    _data: *mut c_void,
    _kb: *mut c_void,
    _format: u32,
    fd: i32,
    _size: u32,
) {
    
    if fd >= 0 {
        let _ = close(fd);
    }
}


const WM_SETFOCUS_: u32 = 0x0007;
const WM_KILLFOCUS_: u32 = 0x0008;
const WM_SHOWWINDOW_: u32 = 0x0018;
const WM_ACTIVATEAPP_: u32 = 0x001C;
const WM_NCACTIVATE_: u32 = 0x0086;
const WM_ACTIVATE_: u32 = 0x0006;

static WIN_ACTIVATED: [AtomicU32; MAX_HWND] = [const { AtomicU32::new(0) }; MAX_HWND];
static DEFWNDPROC_CALLED: AtomicU32 = AtomicU32::new(0);

unsafe fn post_activation(hwnd: *mut c_void, active: bool) {
    let Some(idx) = hwnd_idx(hwnd) else {
        return;
    };
    let t = now_ms() as u32;
    let mk = |message: u32, wparam: usize| Msg {
        hwnd,
        message,
        wparam,
        lparam: 0,
        time: t,
        pt_x: CURSOR_X.load(Ordering::Relaxed),
        pt_y: CURSOR_Y.load(Ordering::Relaxed),
    };
    if active {
        FOCUS_HWND.store(hwnd as usize, Ordering::Release);
        ACTIVE_HWND.store(hwnd as usize, Ordering::Release);
        if WIN_ACTIVATED[idx].swap(1, Ordering::AcqRel) == 0 {
            post_msg(mk(WM_ACTIVATEAPP_, 1));
            post_msg(mk(WM_NCACTIVATE_, 1));
            post_msg(mk(WM_ACTIVATE_, 1)); // WA_ACTIVE
            post_msg(mk(WM_SETFOCUS_, 0));
        }
    } else {
        if WIN_ACTIVATED[idx].swap(0, Ordering::AcqRel) != 0 {
            post_msg(mk(WM_KILLFOCUS_, 0));
            post_msg(mk(WM_ACTIVATE_, 0)); // WA_INACTIVE
            post_msg(mk(WM_NCACTIVATE_, 0));
            post_msg(mk(WM_ACTIVATEAPP_, 0));
        }
        if FOCUS_HWND.load(Ordering::Acquire) == hwnd as usize {
            FOCUS_HWND.store(0, Ordering::Release);
        }
    }
}

unsafe fn hwnd_of_surface(surface: *mut c_void) -> *mut c_void {
    if surface.is_null() {
        return ptr::null_mut();
    }
    for i in 1..MAX_HWND {
        let w = &(*WINDOWS.get())[i];
        if w.used && w.wl_surface == surface {
            return hwnd_of(i);
        }
    }
    ptr::null_mut()
}

unsafe extern "C" fn wl_keyboard_enter(
    _data: *mut c_void,
    _kb: *mut c_void,
    _serial: u32,
    _surface: *mut c_void,
    _keys: *mut c_void,
) {
    let t = target_input_hwnd();
    if !t.is_null() {
        post_activation(t, true);
    }
}

unsafe extern "C" fn wl_keyboard_leave(
    _data: *mut c_void,
    _kb: *mut c_void,
    _serial: u32,
    _surface: *mut c_void,
) {
    // No enviamos WM_KILLFOCUS/WM_ACTIVATE(0) al salir porque en Wayland
    // desactiva el input loop de Unity mientras la ventana sigue visible.
}

unsafe extern "C" fn wl_keyboard_key(
    _data: *mut c_void,
    _kb: *mut c_void,
    _serial: u32,
    _time: u32,
    key: u32,
    state: u32,
) {
    // En Wayland (wl_keyboard::key), `key` ya es el keycode Linux/evdev directo (sin +8).
    let (vk, sc, ext) = evdev_to_vk_and_scancode(key);
    if vk != 0 {
        let down = state != 0;
        let t = target_input_hwnd();
        if !t.is_null() {
            post_activation(t, true);
        }
        if KB_DBG_COUNT.fetch_add(1, Ordering::Relaxed) < 128 {
            let mut lb = [0u8; 160];
            let mut lp = 0usize;
            lp = fmt_u64_to(&mut lb, lp, b"[cole_ui][key] evdev=", key as u64);
            lp = fmt_hex_to(&mut lb, lp, b" vk=0x", vk as usize, 2);
            lp = fmt_hex_to(&mut lb, lp, b" sc=0x", sc as usize, 2);
            lp = fmt_u64_to(&mut lb, lp, b" ext=", if ext { 1 } else { 0 });
            let st_s: &[u8] = if down { b" DOWN" } else { b" UP" };
            for &b in st_s { lb[lp] = b; lp += 1; }
            lp = fmt_hex_to(&mut lb, lp, b" hwnd=0x", t as usize, 8);
            lb[lp] = b'\n';
            lp += 1;
            emit_raw_stderr(&lb[..lp]);
        }
        cole_ui_set_key_ex(vk, sc, ext, down, true);
        let base_vk = match vk {
            0xA0 | 0xA1 => 0x10,
            0xA2 | 0xA3 => 0x11,
            0xA4 | 0xA5 => 0x12,
            v => v,
        };
        if down && ((base_vk >= 0x30 && base_vk <= 0x5A) || base_vk == 0x20 || base_vk == 0x0D || base_vk == 0x08) {
            let hwnd = target_input_hwnd();
            if !hwnd.is_null() {
                let ch = if base_vk >= b'A' as i32 && base_vk <= b'Z' as i32 {
                    let shift = ((*KEY_DOWN.get())[VK_SHIFT as usize] & 0x80) != 0;
                    if shift { base_vk as usize } else { (base_vk + 32) as usize }
                } else {
                    base_vk as usize
                };
                let lp = 1isize | ((sc as isize) << 16) | if ext { 1isize << 24 } else { 0 };
                post_msg(Msg {
                    hwnd,
                    message: WM_CHAR,
                    wparam: ch,
                    lparam: lp,
                    time: now_ms() as u32,
                    pt_x: CURSOR_X.load(Ordering::Relaxed),
                    pt_y: CURSOR_Y.load(Ordering::Relaxed),
                });
            }
        }
    }
}

unsafe extern "C" fn wl_keyboard_modifiers(
    _data: *mut c_void,
    _kb: *mut c_void,
    _serial: u32,
    _depressed: u32,
    _latched: u32,
    _locked: u32,
    _group: u32,
) {
}

static WL_KEYBOARD_LISTENER: ListenerTable<5> = ListenerTable([
    wl_keyboard_keymap as *const c_void,
    wl_keyboard_enter as *const c_void,
    wl_keyboard_leave as *const c_void,
    wl_keyboard_key as *const c_void,
    wl_keyboard_modifiers as *const c_void,
]);

unsafe extern "C" fn wl_seat_handle_capabilities(
    _data: *mut c_void,
    seat: *mut c_void,
    caps: u32,
) {
    // WL_SEAT_CAPABILITY_POINTER = 1, WL_SEAT_CAPABILITY_KEYBOARD = 2
    if (caps & 1) != 0 && POINTER.load(Ordering::Acquire) == 0 {
        let ptr_obj = wl_proxy_marshal_constructor!(
            seat,
            0, // get_pointer
            &raw const wl_pointer_interface,
            ptr::null::<c_void>(),
        );
        if !ptr_obj.is_null() {
            let _ = wl_proxy_add_listener(ptr_obj, WL_POINTER_LISTENER.0.as_ptr(), ptr::null_mut());
            POINTER.store(ptr_obj as usize, Ordering::Release);
        }
    }
    if (caps & 2) != 0 && KEYBOARD.load(Ordering::Acquire) == 0 {
        let kb_obj = wl_proxy_marshal_constructor!(
            seat,
            1, // get_keyboard
            &raw const wl_keyboard_interface,
            ptr::null::<c_void>(),
        );
        if !kb_obj.is_null() {
            let _ = wl_proxy_add_listener(kb_obj, WL_KEYBOARD_LISTENER.0.as_ptr(), ptr::null_mut());
            KEYBOARD.store(kb_obj as usize, Ordering::Release);
        }
    }
}

unsafe extern "C" fn wl_seat_handle_name(
    _data: *mut c_void,
    _seat: *mut c_void,
    _name: *const u8,
) {
}

static WL_SEAT_LISTENER: ListenerTable<2> = ListenerTable([
    wl_seat_handle_capabilities as *const c_void,
    wl_seat_handle_name as *const c_void,
]);

unsafe extern "C" fn wl_surface_handle_enter(
    data: *mut c_void,
    _surf: *mut c_void,
    output: *mut c_void,
) {
    let win_idx = data as usize;
    if win_idx == 0 || win_idx >= MAX_HWND || output.is_null() {
        return;
    }
    let out_p = output as usize;
    let m = &*MONITORS.get();
    for k in 0..MAX_MON {
        if m[k].used && m[k].wl_output == out_p {
            WIN_OUTPUT_MON[win_idx].store(k, Ordering::Release);
            break;
        }
    }
}

unsafe extern "C" fn wl_surface_handle_leave(
    _data: *mut c_void,
    _surf: *mut c_void,
    _output: *mut c_void,
) {
}

static WL_SURFACE_LISTENER: ListenerTable<2> = ListenerTable([
    wl_surface_handle_enter as *const c_void,
    wl_surface_handle_leave as *const c_void,
]);

unsafe extern "C" fn zxdg_output_handle_logical_position(
    data: *mut c_void,
    _xdg_out: *mut c_void,
    x: i32,
    y: i32,
) {
    let idx = data as usize;
    if idx >= MAX_MON {
        return;
    }
    let m = &mut *MONITORS.get();
    m[idx].used = true;
    m[idx].x = x;
    m[idx].y = y;
    m[idx].has_xdg_pos = true;
    if x == 0 && y == 0 {
        let already_primary_at_zero = (0..MAX_MON).any(|k| k != idx && m[k].used && m[k].primary && m[k].has_xdg_pos && m[k].x == 0 && m[k].y == 0);
        if !already_primary_at_zero {
            for k in 0..MAX_MON {
                m[k].primary = k == idx;
            }
            if m[idx].refresh_mhz >= 24_000 && m[idx].refresh_mhz <= 500_000 {
                MONITOR_REFRESH_MHZ.store(m[idx].refresh_mhz, Ordering::Relaxed);
            }
        }
    }
}

unsafe extern "C" fn zxdg_output_handle_logical_size(
    data: *mut c_void,
    _xdg_out: *mut c_void,
    width: i32,
    height: i32,
) {
    let idx = data as usize;
    if idx >= MAX_MON || width <= 0 || height <= 0 {
        return;
    }
    let m = &mut *MONITORS.get();
    m[idx].used = true;
    m[idx].w = width;
    m[idx].h = height;
    m[idx].has_xdg_size = true;
}

unsafe extern "C" fn zxdg_output_handle_done(_data: *mut c_void, _xdg_out: *mut c_void) {}
unsafe extern "C" fn zxdg_output_handle_name(_data: *mut c_void, _xdg_out: *mut c_void, _name: *const u8) {}
unsafe extern "C" fn zxdg_output_handle_desc(_data: *mut c_void, _xdg_out: *mut c_void, _desc: *const u8) {}

static ZXDG_OUTPUT_LISTENER: ListenerTable<5> = ListenerTable([
    zxdg_output_handle_logical_position as *const c_void,
    zxdg_output_handle_logical_size as *const c_void,
    zxdg_output_handle_done as *const c_void,
    zxdg_output_handle_name as *const c_void,
    zxdg_output_handle_desc as *const c_void,
]);

unsafe fn attach_xdg_output(mon_idx: usize) {
    if mon_idx >= MAX_MON {
        return;
    }
    let mgr = XDG_OUTPUT_MGR.load(Ordering::Acquire) as *mut c_void;
    if mgr.is_null() {
        return;
    }
    let m = &mut *MONITORS.get();
    if !m[mon_idx].used || m[mon_idx].wl_output == 0 || m[mon_idx].xdg_output != 0 {
        return;
    }
    let xout = wl_proxy_marshal_constructor!(
        mgr,
        1, // get_xdg_output(id, output)
        &raw const zxdg_output_v1_interface,
        ptr::null::<c_void>(),
        m[mon_idx].wl_output as *mut c_void,
    );
    if !xout.is_null() {
        m[mon_idx].xdg_output = xout as usize;
        let _ = wl_proxy_add_listener(xout, ZXDG_OUTPUT_LISTENER.0.as_ptr(), mon_idx as *mut c_void);
    }
}

unsafe extern "C" fn wl_output_handle_geometry(
    data: *mut c_void,
    out: *mut c_void,
    x: i32,
    y: i32,
    _phys_w: i32,
    _phys_h: i32,
    _subpixel: i32,
    _make: *const u8,
    _model: *const u8,
    _transform: i32,
) {
    let idx = data as usize;
    if idx >= MAX_MON {
        return;
    }
    let m = &mut *MONITORS.get();
    m[idx].used = true;
    m[idx].wl_output = out as usize;
    if !m[idx].has_xdg_pos {
        // Si otro monitor ya ocupa (0, 0) y el compositor no dio posición distinta en wl_output, no solapar ni robar primary
        let clash_zero = idx > 0 && x == 0 && y == 0 && (0..idx).any(|k| m[k].used && m[k].x == 0 && m[k].y == 0);
        if clash_zero {
            let mut right_edge = 0i32;
            for k in 0..idx {
                if m[k].used {
                    let re = m[k].x + m[k].w.max(640);
                    if re > right_edge { right_edge = re; }
                }
            }
            m[idx].x = right_edge;
            m[idx].y = 0;
        } else {
            m[idx].x = x;
            m[idx].y = y;
            if x == 0 && y == 0 && idx == 0 {
                for k in 0..MAX_MON {
                    m[k].primary = k == idx;
                }
            }
        }
    }
}

static MONITOR_REFRESH_MHZ: AtomicU32 = AtomicU32::new(60_000);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ui_get_frame_period_us() -> u32 {
    let mhz = MONITOR_REFRESH_MHZ.load(Ordering::Relaxed);
    if mhz >= 24_000 && mhz <= 500_000 {
        (1_000_000_000u64 / (mhz as u64)) as u32
    } else {
        16_666
    }
}

unsafe extern "C" fn wl_output_handle_mode(
    data: *mut c_void,
    out: *mut c_void,
    flags: u32,
    width: i32,
    height: i32,
    refresh: i32,
) {
    // WL_OUTPUT_MODE_CURRENT = 0x1; refresh viene en mHz (p.ej. 60000 = 60Hz, 144000 = 144Hz)
    let idx = data as usize;
    if idx >= MAX_MON {
        return;
    }
    if (flags & 1) != 0 {
        let m = &mut *MONITORS.get();
        m[idx].used = true;
        m[idx].wl_output = out as usize;
        if width > 0 && height > 0 && !m[idx].has_xdg_size {
            m[idx].w = width;
            m[idx].h = height;
        }
        if refresh >= 24_000 && refresh <= 500_000 {
            m[idx].refresh_mhz = refresh as u32;
            if m[idx].primary || idx == 0 {
                MONITOR_REFRESH_MHZ.store(refresh as u32, Ordering::Relaxed);
            }
        }
    }
}

unsafe extern "C" fn wl_output_handle_done(_data: *mut c_void, _out: *mut c_void) {}
unsafe extern "C" fn wl_output_handle_scale(data: *mut c_void, _out: *mut c_void, factor: i32) {
    let idx = data as usize;
    if idx < MAX_MON && factor > 0 {
        (*MONITORS.get())[idx].scale = factor;
    }
}
unsafe extern "C" fn wl_output_handle_name(_data: *mut c_void, _out: *mut c_void, _name: *const u8) {}
unsafe extern "C" fn wl_output_handle_desc(_data: *mut c_void, _out: *mut c_void, _desc: *const u8) {}

static WL_OUTPUT_LISTENER: ListenerTable<6> = ListenerTable([
    wl_output_handle_geometry as *const c_void,
    wl_output_handle_mode as *const c_void,
    wl_output_handle_done as *const c_void,
    wl_output_handle_scale as *const c_void,
    wl_output_handle_name as *const c_void,
    wl_output_handle_desc as *const c_void,
]);

unsafe extern "C" fn registry_handle_global(
    _data: *mut c_void,
    registry: *mut c_void,
    name: u32,
    interface: *const u8,
    version: u32,
) {
    if cstr_eq(interface, b"wl_compositor") {
        let v = version.clamp(1, 4);
        let comp = wl_proxy_marshal_constructor_versioned!(
            registry,
            0,
            &raw const wl_compositor_interface,
            v,
            name,
            wl_compositor_interface.name,
            v,
            ptr::null::<c_void>(),
        );
        if !comp.is_null() {
            COMPOSITOR.store(comp as usize, Ordering::Release);
        }
    } else if cstr_eq(interface, b"xdg_wm_base") {
        let wm = wl_proxy_marshal_constructor_versioned!(
            registry,
            0,
            &raw const xdg_wm_base_interface,
            1,
            name,
            xdg_wm_base_interface.name,
            1u32,
            ptr::null::<c_void>(),
        );
        if !wm.is_null() {
            let _ = wl_proxy_add_listener(wm, XDG_WM_BASE_LISTENER.0.as_ptr(), ptr::null_mut());
            XDG_WM_BASE.store(wm as usize, Ordering::Release);
        }
    } else if cstr_eq(interface, b"wl_shm") {
        let shm = wl_proxy_marshal_constructor_versioned!(
            registry,
            0,
            &raw const wl_shm_interface,
            1,
            name,
            wl_shm_interface.name,
            1u32,
            ptr::null::<c_void>(),
        );
        if !shm.is_null() {
            SHM.store(shm as usize, Ordering::Release);
        }
    } else if cstr_eq(interface, b"wp_viewporter") {
        let vp_mgr = wl_proxy_marshal_constructor_versioned!(
            registry,
            0,
            &raw const wp_viewporter_interface,
            1,
            name,
            wp_viewporter_interface.name,
            1u32,
            ptr::null::<c_void>(),
        );
        if !vp_mgr.is_null() {
            VIEWPORTER.store(vp_mgr as usize, Ordering::Release);
        }
    } else if cstr_eq(interface, b"wl_output") {
        let idx = WL_OUTPUT_COUNT.fetch_add(1, Ordering::AcqRel);
        if idx < MAX_MON {
            let v = version.clamp(1, 2);
            let out = wl_proxy_marshal_constructor_versioned!(
                registry,
                0,
                &raw const wl_output_interface,
                v,
                name,
                wl_output_interface.name,
                v,
                ptr::null::<c_void>(),
            );
            if !out.is_null() {
                let m = &mut *MONITORS.get();
                m[idx].used = true;
                m[idx].wl_output = out as usize;
                m[idx].primary = idx == 0;
                m[idx].refresh_mhz = 60_000;
                m[idx].scale = 1;
                set_monitor_display_name(&mut m[idx].name, idx);
                let _ = wl_proxy_add_listener(out, WL_OUTPUT_LISTENER.0.as_ptr(), idx as *mut c_void);
                attach_xdg_output(idx);
            }
        }
    } else if cstr_eq(interface, b"zxdg_output_manager_v1") {
        let v = version.clamp(1, 3);
        let mgr = wl_proxy_marshal_constructor_versioned!(
            registry,
            0,
            &raw const zxdg_output_manager_v1_interface,
            v,
            name,
            zxdg_output_manager_v1_interface.name,
            v,
            ptr::null::<c_void>(),
        );
        if !mgr.is_null() {
            XDG_OUTPUT_MGR.store(mgr as usize, Ordering::Release);
            for k in 0..MAX_MON {
                attach_xdg_output(k);
            }
        }
    } else if cstr_eq(interface, b"wl_seat") {
        let seat = wl_proxy_marshal_constructor_versioned!(
            registry,
            0,
            &raw const wl_seat_interface,
            1,
            name,
            wl_seat_interface.name,
            1u32,
            ptr::null::<c_void>(),
        );
        if !seat.is_null() {
            let _ = wl_proxy_add_listener(seat, WL_SEAT_LISTENER.0.as_ptr(), ptr::null_mut());
            SEAT.store(seat as usize, Ordering::Release);
        }
    } else if cstr_eq(interface, b"wl_subcompositor") {
        let sub = wl_proxy_marshal_constructor_versioned!(
            registry,
            0,
            &raw const wl_subcompositor_interface,
            1,
            name,
            wl_subcompositor_interface.name,
            1u32,
            ptr::null::<c_void>(),
        );
        if !sub.is_null() {
            SUBCOMPOSITOR.store(sub as usize, Ordering::Release);
        }
    } else if cstr_eq(interface, b"zxdg_decoration_manager_v1") {
        let dm = wl_proxy_marshal_constructor_versioned!(
            registry,
            0,
            &raw const zxdg_decoration_manager_v1_interface,
            1,
            name,
            zxdg_decoration_manager_v1_interface.name,
            1u32,
            ptr::null::<c_void>(),
        );
        if !dm.is_null() {
            XDG_DECORATION_MGR.store(dm as usize, Ordering::Release);
        }
    } else if cstr_eq(interface, b"org_kde_kwin_server_decoration_manager") {
        let kdm = wl_proxy_marshal_constructor_versioned!(
            registry,
            0,
            &raw const org_kde_kwin_server_decoration_manager_interface,
            1,
            name,
            org_kde_kwin_server_decoration_manager_interface.name,
            1u32,
            ptr::null::<c_void>(),
        );
        if !kdm.is_null() {
            KDE_DECORATION_MGR.store(kdm as usize, Ordering::Release);
        }
    } else if cstr_eq(interface, b"xdg_toplevel_icon_manager_v1") {
        let im = wl_proxy_marshal_constructor_versioned!(
            registry,
            0,
            &raw const xdg_toplevel_icon_manager_v1_interface,
            1,
            name,
            xdg_toplevel_icon_manager_v1_interface.name,
            1u32,
            ptr::null::<c_void>(),
        );
        if !im.is_null() {
            let _ = wl_proxy_add_listener(im, XDG_TOPLEVEL_ICON_MGR_LISTENER.0.as_ptr(), ptr::null_mut());
            XDG_ICON_MGR.store(im as usize, Ordering::Release);
        }
    }
}

unsafe extern "C" fn registry_handle_global_remove(
    _data: *mut c_void,
    _registry: *mut c_void,
    _name: u32,
) {
}

static REGISTRY_LISTENER: ListenerTable<2> = ListenerTable([
    registry_handle_global as *const c_void,
    registry_handle_global_remove as *const c_void,
]);

unsafe fn target_input_hwnd() -> *mut c_void {
    let c = CAPTURE_HWND.load(Ordering::Acquire);
    if c != 0 && hwnd_idx(c as *mut c_void).is_some() {
        return c as *mut c_void;
    }
    let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
    if rw > 0 && rw < MAX_HWND && (*WINDOWS.get())[rw].used {
        return hwnd_of(rw);
    }
    let f = FOCUS_HWND.load(Ordering::Acquire);
    if f != 0 && hwnd_idx(f as *mut c_void).is_some() {
        return f as *mut c_void;
    }
    let a = ACTIVE_HWND.load(Ordering::Acquire);
    if a != 0 && hwnd_idx(a as *mut c_void).is_some() {
        return a as *mut c_void;
    }
    let w = &*WINDOWS.get();
    for i in 1..MAX_HWND {
        if w[i].used && w[i].visible && w[i].parent == 0 {
            return hwnd_of(i);
        }
    }
    for i in 1..MAX_HWND {
        if w[i].used && w[i].parent == 0 {
            return hwnd_of(i);
        }
    }
    for i in 1..MAX_HWND {
        if w[i].used {
            return hwnd_of(i);
        }
    }
    ptr::null_mut()
}

unsafe fn active_or_first_hwnd() -> *mut c_void {
    target_input_hwnd()
}

fn ensure_wayland() -> bool {
    if WL_OK.load(Ordering::Acquire) == 1 {
        return true;
    }
    if WL_OK.load(Ordering::Acquire) == -1 {
        return false;
    }
    unsafe {
        let d = wl_display_connect(ptr::null());
        if d.is_null() {
            WL_OK.store(-1, Ordering::Release);
            crate::log::cole_log(
                "[cole_ui] ",
                "Wayland no disponible (WAYLAND_DISPLAY?); HWND lógico sin surface",
            );
            return false;
        }
        DISPLAY.store(d as usize, Ordering::Release);
        // wl_display opcode 1 = get_registry
        let reg = wl_proxy_marshal_constructor!(
            d as *mut c_void,
            1,
            &raw const wl_registry_interface,
            ptr::null::<c_void>(),
        );
        if !reg.is_null() {
            let _ = wl_proxy_add_listener(reg, REGISTRY_LISTENER.0.as_ptr(), ptr::null_mut());
            let _ = wl_display_roundtrip(d);
            let _ = wl_display_roundtrip(d);
            let _ = wl_display_roundtrip(d);
        }
        WL_OK.store(1, Ordering::Release);
        crate::log::cole_log("[cole_ui] ", "Wayland display + xdg_wm_base + wl_seat listos");
        true
    }
}

unsafe fn create_wayland_window_surface(win_idx: usize) {
    let comp = COMPOSITOR.load(Ordering::Acquire) as *mut c_void;
    let wm = XDG_WM_BASE.load(Ordering::Acquire) as *mut c_void;
    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
    if comp.is_null() || d.is_null() {
        return;
    }
    let w = &mut (*WINDOWS.get())[win_idx];
    if !w.wl_surface.is_null() {
        // Ya hay surface: si pide fullscreen y aún no, aplicarlo
        if w.fullscreen && !w.xdg_toplevel.is_null() {
            wl_proxy_marshal!(w.xdg_toplevel, 11, core::ptr::null::<c_void>());
            wl_proxy_marshal!(w.wl_surface, 6);
            let _ = wl_display_roundtrip(d);
        }
        return;
    }
    // wl_compositor opcode 0 = create_surface
    let surf = wl_proxy_marshal_constructor!(
        comp,
        0,
        &raw const wl_surface_interface,
        ptr::null::<c_void>(),
    );
    if surf.is_null() {
        return;
    }
    let _ = wl_proxy_add_listener(surf, WL_SURFACE_LISTENER.0.as_ptr(), win_idx as *mut c_void);
    w.wl_surface = surf;

    let mut xdg_surf_p: *mut c_void = ptr::null_mut();
    let mut top_p: *mut c_void = ptr::null_mut();
    if !wm.is_null() {
        // xdg_wm_base opcode 2 = get_xdg_surface(id, surface)
        let xdg_surf = wl_proxy_marshal_constructor!(
            wm,
            2,
            &raw const xdg_surface_interface,
            ptr::null::<c_void>(),
            surf,
        );
        if !xdg_surf.is_null() {
            xdg_surf_p = xdg_surf;
            let _ = wl_proxy_add_listener(
                xdg_surf,
                XDG_SURFACE_LISTENER.0.as_ptr(),
                win_idx as *mut c_void,
            );
            // xdg_surface opcode 1 = get_toplevel(id)
            let top = wl_proxy_marshal_constructor!(
                xdg_surf,
                1,
                &raw const xdg_toplevel_interface,
                ptr::null::<c_void>(),
            );
            if !top.is_null() {
                top_p = top;
                let _ = wl_proxy_add_listener(
                    top,
                    XDG_TOPLEVEL_LISTENER.0.as_ptr(),
                    win_idx as *mut c_void,
                );
                let mut utf8_title = [0u8; 256];
                let mut k = utf16_slice_to_utf8_cstr(&w.title, &mut utf8_title);
                if k == 0 {
                    let app_fallback = app_id_cstr();
                    while k + 1 < utf8_title.len() && k < app_fallback.len() && app_fallback[k] != 0 {
                        utf8_title[k] = app_fallback[k];
                        k += 1;
                    }
                    utf8_title[k] = 0;
                }
                wl_proxy_marshal!(top, 2, utf8_title.as_ptr());
                let app = app_id_cstr();
                wl_proxy_marshal!(top, 3, app.as_ptr());
            }
        }
    }
    w.xdg_surface = xdg_surf_p;
    w.xdg_toplevel = top_p;

    let is_dialog = dialog::DIALOG_IDX.load(Ordering::Acquire) == win_idx;
    if !is_dialog {
        let vp_mgr = VIEWPORTER.load(Ordering::Acquire) as *mut c_void;
        if !vp_mgr.is_null() && WIN_VIEWPORT[win_idx].load(Ordering::Acquire) == 0 {
            // wp_viewporter opcode 1 = get_viewport(id, surface)
            let vp = wl_proxy_marshal_constructor!(
                vp_mgr,
                1,
                &raw const wp_viewport_interface,
                ptr::null::<c_void>(),
                surf,
            );
            if !vp.is_null() {
                WIN_VIEWPORT[win_idx].store(vp as usize, Ordering::Release);
            }
        }
    }

    if !is_dialog && !top_p.is_null() {
        if w.w < 128 {
            w.w = 1280;
        }
        if w.h < 128 {
            w.h = 720;
        }
        WIN_SURF_W[win_idx].store(w.w, Ordering::Release);
        WIN_SURF_H[win_idx].store(w.h, Ordering::Release);

        // Negociar decoración del marco de ventana (Server-Side Decoration en Plasma/Sway/Hyprland/KWin)
        let xdg_dm = XDG_DECORATION_MGR.load(Ordering::Acquire) as *mut c_void;
        let kde_dm = KDE_DECORATION_MGR.load(Ordering::Acquire) as *mut c_void;
        if !xdg_dm.is_null() && WIN_XDG_DECORATION[win_idx].load(Ordering::Acquire) == 0 {
            let dec = wl_proxy_marshal_constructor!(
                xdg_dm,
                1, // get_toplevel_decoration(id, toplevel)
                &raw const zxdg_toplevel_decoration_v1_interface,
                ptr::null::<c_void>(),
                top_p,
            );
            if !dec.is_null() {
                let _ = wl_proxy_add_listener(
                    dec,
                    ZXDG_DECORATION_LISTENER.0.as_ptr(),
                    win_idx as *mut c_void,
                );
                // mode 2 = SERVER_SIDE, mode 1 = CLIENT_SIDE (borderless/fullscreen sin barra)
                let want_ssd = !w.fullscreen && (w.style & 0x00C0_0000) != 0;
                let mode: u32 = if want_ssd { 2 } else { 1 };
                wl_proxy_marshal!(dec, 1, mode);
                WIN_XDG_DECORATION[win_idx].store(dec as usize, Ordering::Release);
                WIN_SSD_MODE[win_idx].store(mode, Ordering::Release);
            }
        } else if !kde_dm.is_null() && WIN_KDE_DECORATION[win_idx].load(Ordering::Acquire) == 0 {
            let dec = wl_proxy_marshal_constructor!(
                kde_dm,
                0, // create(id, surface)
                &raw const org_kde_kwin_server_decoration_interface,
                ptr::null::<c_void>(),
                surf,
            );
            if !dec.is_null() {
                let _ = wl_proxy_add_listener(
                    dec,
                    KDE_DECORATION_LISTENER.0.as_ptr(),
                    win_idx as *mut c_void,
                );
                // mode 2 = SERVER, mode 1 = CLIENT (borderless/fullscreen sin barra)
                let want_ssd = !w.fullscreen && (w.style & 0x00C0_0000) != 0;
                let mode: u32 = if want_ssd { 2 } else { 1 };
                wl_proxy_marshal!(dec, 1, mode);
                WIN_KDE_DECORATION[win_idx].store(dec as usize, Ordering::Release);
                WIN_SSD_MODE[win_idx].store(mode, Ordering::Release);
            }
        }

        apply_window_size_constraints(win_idx);
        if w.fullscreen {
            WIN_FS_SENT[win_idx].store(1, Ordering::Release);
            let target_out = (*MONITORS.get())[window_monitor_idx(win_idx)].wl_output as *const c_void;
            wl_proxy_marshal!(top_p, 11, target_out);
            crate::log::cole_log("[cole_ui] ", "xdg_toplevel.set_fullscreen solicitado");
        }
    }

    if !is_dialog {
        sync_window_icon_to_wayland(win_idx);
    }
    // Commit inicial (sin buffer) para que el compositor envíe xdg_toplevel.configure + xdg_surface.configure
    wl_proxy_marshal!(surf, 6);
    let _ = wl_display_roundtrip(d);
    if !is_dialog
        && !(*WINDOWS.get())[win_idx].fullscreen
        && ((*WINDOWS.get())[win_idx].style & 0x00C0_0000) != 0
        && WIN_SSD_MODE[win_idx].load(Ordering::Acquire) != 2
    {
        ensure_csd_titlebar(win_idx);
        wl_proxy_marshal!(surf, 6);
    }
    let _ = wl_display_flush(d);
    let hwnd = hwnd_of(win_idx);
    ACTIVE_HWND.store(hwnd as usize, Ordering::Release);
    FOCUS_HWND.store(hwnd as usize, Ordering::Release);
    RENDER_WIN_IDX.store(win_idx, Ordering::Release);
}

unsafe fn apply_window_size_constraints(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let w = &(*WINDOWS.get())[win_idx];
    if w.xdg_toplevel.is_null() || w.parent != 0 {
        return;
    }
    let is_max = WIN_MAXIMIZED[win_idx].load(Ordering::Acquire) != 0;
    let resizable = (w.style & 0x0004_0000) != 0; // WS_THICKFRAME
    if w.fullscreen || is_max || resizable {
        wl_proxy_marshal!(w.xdg_toplevel, 8, 0i32, 0i32); // set_min_size(0, 0)
        wl_proxy_marshal!(w.xdg_toplevel, 7, 0i32, 0i32); // set_max_size(0, 0)
    } else {
        let cw = w.w.max(1);
        let ch = w.h.max(1);
        wl_proxy_marshal!(w.xdg_toplevel, 8, cw, ch); // set_min_size(w, h)
        wl_proxy_marshal!(w.xdg_toplevel, 7, cw, ch); // set_max_size(w, h)
    }
}

unsafe fn sync_window_decorations(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let w = &(*WINDOWS.get())[win_idx];
    if w.wl_surface.is_null() || w.parent != 0 {
        return;
    }
    // WS_CAPTION = 0x00C0_0000
    let want_ssd = !w.fullscreen && (w.style & 0x00C0_0000) != 0;
    let mode: u32 = if want_ssd { 2 } else { 1 };
    let xdec = WIN_XDG_DECORATION[win_idx].load(Ordering::Acquire) as *mut c_void;
    if !xdec.is_null() {
        wl_proxy_marshal!(xdec, 1, mode);
        WIN_SSD_MODE[win_idx].store(mode, Ordering::Release);
    } else {
        let kdec = WIN_KDE_DECORATION[win_idx].load(Ordering::Acquire) as *mut c_void;
        if !kdec.is_null() {
            wl_proxy_marshal!(kdec, 1, mode);
            WIN_SSD_MODE[win_idx].store(mode, Ordering::Release);
        }
    }
    if want_ssd && WIN_SSD_MODE[win_idx].load(Ordering::Acquire) != 2 {
        ensure_csd_titlebar(win_idx);
    } else {
        destroy_csd_titlebar(win_idx);
    }
}

unsafe fn sync_wayland_window_geometry(win_idx: usize, target_w: i32, target_h: i32) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let w = &(*WINDOWS.get())[win_idx];
    if w.parent != 0 {
        return;
    }
    let tw = target_w.max(1);
    let th = target_h.max(1);
    WIN_SURF_W[win_idx].store(tw, Ordering::Release);
    WIN_SURF_H[win_idx].store(th, Ordering::Release);
    if !w.wl_surface.is_null() {
        let sym = dlsym(ptr::null_mut(), b"cole_gl_resize_wl_surface\0".as_ptr());
        if !sym.is_null() {
            let f: unsafe extern "C" fn(*mut c_void, i32, i32) = core::mem::transmute(sym);
            f(w.wl_surface, tw, th);
        }
    }
    let vp = WIN_VIEWPORT[win_idx].load(Ordering::Acquire) as *mut c_void;
    if !vp.is_null() {
        // Destino lógico tw x th (1:1 si el buffer coincide, escalado limpio si el swapchain tiene otra resolución interna)
        wl_proxy_marshal!(vp, 2, tw, th);
    }
    apply_window_size_constraints(win_idx);
    if !w.xdg_surface.is_null() {
        let has_csd = WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 && !w.fullscreen;
        if has_csd {
            wl_proxy_marshal!(w.xdg_surface, 3, 0i32, -CSD_TITLE_H, tw, th + CSD_TITLE_H);
        } else {
            wl_proxy_marshal!(w.xdg_surface, 3, 0i32, 0i32, tw, th);
        }
    }
    if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 && !w.fullscreen {
        redraw_csd_titlebar(win_idx);
    }
    if !w.wl_surface.is_null() && GL_OWNED[win_idx].load(Ordering::Acquire) == 0 {
        wl_proxy_marshal!(w.wl_surface, 6); // wl_surface::commit solo si no hay swapchain activo
    }
    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
    if !d.is_null() {
        let _ = wl_display_flush(d);
    }
}

fn fit_aspect_preserving(src_w: i32, src_h: i32, max_w: i32, max_h: i32) -> (i32, i32) {
    let sw = src_w.max(1) as i64;
    let sh = src_h.max(1) as i64;
    let mw = max_w.max(1) as i64;
    let mh = max_h.max(1) as i64;
    if sw * mh >= mw * sh {
        // Limitado por ancho (letterbox arriba/abajo, ej. 16:9 en monitor 4:3)
        let dh = ((mw * sh) / sw).max(1).min(mh) as i32;
        (mw as i32, dh)
    } else {
        // Limitado por alto (pillarbox izq/der, ej. 4:3 en monitor 16:9)
        let dw = ((mh * sw) / sh).max(1).min(mw) as i32;
        (dw, mh as i32)
    }
}

unsafe fn window_monitor_idx(win_idx: usize) -> usize {
    if win_idx > 0 && win_idx < MAX_HWND {
        let m_idx = WIN_OUTPUT_MON[win_idx].load(Ordering::Acquire);
        if m_idx < MAX_MON && (*MONITORS.get())[m_idx].used {
            return m_idx;
        }
        let w = &(*WINDOWS.get())[win_idx];
        return monitor_from_point(w.x + w.w / 2, w.y + w.h / 2);
    }
    primary_mon()
}

unsafe fn is_fullscreen_style_and_size(win_idx: usize, style: u32, w: i32, h: i32) -> bool {
    if win_idx > 0 && win_idx < MAX_HWND && WIN_CDS_FS[win_idx].load(Ordering::Acquire) != 0 {
        return true;
    }
    // WS_CHILD = 0x4000_0000, WS_CAPTION = 0x00C0_0000, WS_THICKFRAME = 0x0004_0000
    if (style & 0x4000_0000) != 0 {
        return false;
    }
    let is_borderless = (style & 0x00C4_0000) == 0;
    if !is_borderless {
        return false;
    }
    let mon_i = if win_idx > 0 && win_idx < MAX_HWND {
        window_monitor_idx(win_idx)
    } else {
        primary_mon()
    };
    let m = &(*MONITORS.get())[mon_i];
    let mw = if m.w > 0 { m.w } else { 1280 };
    let mh = if m.h > 0 { m.h } else { 720 };
    if w >= mw - 2 && h >= mh - 2 {
        return true;
    }
    let vw = VIRTUAL_MODE_W.load(Ordering::Acquire);
    let vh = VIRTUAL_MODE_H.load(Ordering::Acquire);
    vw > 0 && vh > 0 && w >= vw - 2 && h >= vh - 2
}

unsafe fn sync_fullscreen_viewport(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let w = &(*WINDOWS.get())[win_idx];
    if !w.fullscreen || w.parent != 0 {
        return;
    }
    let m = &(*MONITORS.get())[window_monitor_idx(win_idx)];
    let fm_w = WIN_FS_MON_W[win_idx].load(Ordering::Acquire);
    let fm_h = WIN_FS_MON_H[win_idx].load(Ordering::Acquire);
    let mon_w = if fm_w > 0 { fm_w } else { m.w.max(640) };
    let mon_h = if fm_h > 0 { fm_h } else { m.h.max(360) };
    let (surf_w, surf_h) = fit_aspect_preserving(w.w.max(1), w.h.max(1), mon_w, mon_h);
    WIN_SURF_W[win_idx].store(surf_w, Ordering::Release);
    WIN_SURF_H[win_idx].store(surf_h, Ordering::Release);
    if !w.wl_surface.is_null() {
        let sym = dlsym(ptr::null_mut(), b"cole_gl_resize_wl_surface\0".as_ptr());
        if !sym.is_null() {
            let f: unsafe extern "C" fn(*mut c_void, i32, i32) = core::mem::transmute(sym);
            f(w.wl_surface, w.w.max(1), w.h.max(1));
        }
    }
    let vp = WIN_VIEWPORT[win_idx].load(Ordering::Acquire) as *mut c_void;
    if !vp.is_null() {
        wl_proxy_marshal!(vp, 2, surf_w, surf_h);
    }
    if !w.xdg_surface.is_null() {
        wl_proxy_marshal!(w.xdg_surface, 3, 0i32, 0i32, surf_w, surf_h);
    }
    if !w.wl_surface.is_null() && GL_OWNED[win_idx].load(Ordering::Acquire) == 0 {
        wl_proxy_marshal!(w.wl_surface, 6);
    }
    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
    if !d.is_null() {
        let _ = wl_display_flush(d);
    }
}

unsafe fn request_window_fullscreen(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    WIN_UNFS_PENDING[win_idx].store(0, Ordering::Release);
    let w = &mut (*WINDOWS.get())[win_idx];
    if !w.fullscreen && w.w > 0 && w.h > 0 {
        WIN_PRE_FS_W[win_idx].store(w.w, Ordering::Release);
        WIN_PRE_FS_H[win_idx].store(w.h, Ordering::Release);
    }
    w.fullscreen = true;
    w.x = 0;
    w.y = 0;
    sync_window_decorations(win_idx);
    apply_window_size_constraints(win_idx);
    let target_out = (*MONITORS.get())[window_monitor_idx(win_idx)].wl_output as *const c_void;
    let w = &(*WINDOWS.get())[win_idx];
    if !w.xdg_toplevel.is_null() && !w.wl_surface.is_null() {
        if WIN_FS_SENT[win_idx].swap(1, Ordering::AcqRel) == 0 {
            wl_proxy_marshal!(w.xdg_toplevel, 11, target_out);
        }
        sync_fullscreen_viewport(win_idx);
    }
}

unsafe fn unset_window_fullscreen(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let (was_fs, cur_w, cur_h, has_top) = {
        let w = &mut (*WINDOWS.get())[win_idx];
        let was = w.fullscreen;
        w.fullscreen = false;
        (was, w.w.max(1), w.h.max(1), !w.xdg_toplevel.is_null() && !w.wl_surface.is_null())
    };
    if !was_fs {
        return;
    }
    WIN_FS_SENT[win_idx].store(0, Ordering::Release);
    WIN_FS_ACK[win_idx].store(0, Ordering::Release);
    WIN_UNFS_PENDING[win_idx].store(1, Ordering::Release);
    if has_top {
        let top = (*WINDOWS.get())[win_idx].xdg_toplevel;
        wl_proxy_marshal!(top, 12); // unset_fullscreen
        sync_window_decorations(win_idx);
        sync_wayland_window_geometry(win_idx, cur_w, cur_h);
    }
}



// ---------------------------------------------------------------------------
// USER32 Fase A
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct WndClassW {
    pub style: u32,
    pub wndproc: usize,
    pub cb_cls: i32,
    pub cb_wnd: i32,
    pub instance: *mut c_void,
    pub icon: *mut c_void,
    pub cursor: *mut c_void,
    pub background: *mut c_void,
    pub menu_name: *const u16,
    pub class_name: *const u16,
}

#[repr(C)]
pub struct WndClassExW {
    pub cb_size: u32,
    pub style: u32,
    pub wndproc: usize,
    pub cb_cls: i32,
    pub cb_wnd: i32,
    pub instance: *mut c_void,
    pub icon: *mut c_void,
    pub cursor: *mut c_void,
    pub background: *mut c_void,
    pub menu_name: *const u16,
    pub class_name: *const u16,
    pub icon_sm: *mut c_void,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterClassW(wc: *const WndClassW) -> u16 {
    crate::log::cole_log("[trace-ui] -> ", "RegisterClassW");
    if wc.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let t = &mut *CLASSES.get();
    for i in 1..MAX_CLASS {
        if !t[i].used {
            WIN_ACTIVATED[i].store(0, Ordering::Release);
            t[i].used = true;
            t[i].wndproc = (*wc).wndproc;
            t[i].style = (*wc).style;
            t[i].cb_wnd_extra = (*wc).cb_wnd;
            t[i].hicon_big = (*wc).icon as usize;
            t[i].hicon_sm = (*wc).icon as usize;
            copy_utf16(&mut t[i].name, (*wc).class_name);
            return i as u16;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterClassExW(wc: *const WndClassExW) -> u16 {
    crate::log::cole_log("[trace-ui] -> ", "RegisterClassExW");
    if wc.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let t = &mut *CLASSES.get();
    for i in 1..MAX_CLASS {
        if !t[i].used {
            t[i].used = true;
            t[i].wndproc = (*wc).wndproc;
            t[i].style = (*wc).style;
            t[i].cb_wnd_extra = (*wc).cb_wnd;
            t[i].hicon_big = (*wc).icon as usize;
            t[i].hicon_sm = if !(*wc).icon_sm.is_null() { (*wc).icon_sm as usize } else { (*wc).icon as usize };
            copy_utf16(&mut t[i].name, (*wc).class_name);
            return i as u16;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnregisterClassW(name: *const u16, _inst: *mut c_void) -> i32 {
    let t = &mut *CLASSES.get();
    for i in 1..MAX_CLASS {
        if t[i].used && utf16_eq_name(&t[i].name, name) {
            t[i].used = false;
            return 1;
        }
    }
    0
}
}

fn find_class(name: *const u16) -> Option<usize> {
    if name.is_null() {
        return None;
    }
    // atom?
    let v = name as usize;
    if v < MAX_CLASS && v > 0 {
        unsafe {
            if (*CLASSES.get())[v].used {
                return Some(v);
            }
        }
    }
    let t = unsafe { &*CLASSES.get() };
    for i in 1..MAX_CLASS {
        if t[i].used && utf16_eq_name(&t[i].name, name) {
            return Some(i);
        }
    }
    None
}

#[repr(C)]
struct CreateStructW {
    lp_create_params: *mut c_void,
    h_instance: *mut c_void,
    h_menu: *mut c_void,
    hwnd_parent: *mut c_void,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    lpsz_name: *const u16,
    lpsz_class: *const u16,
    dw_ex_style: u32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateWindowExW(
    ex_style: u32,
    class_name: *const u16,
    window_name: *const u16,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: *mut c_void,
    _menu: *mut c_void,
    _instance: *mut c_void,
    _param: *mut c_void,
) -> *mut c_void {
    crate::log::cole_log("[trace-ui] -> ", "CreateWindowExW");
    let _ = ensure_wayland();
    let Some(ci) = find_class(class_name) else {
        set_last_error(ERROR_CANNOT_FIND_WND_CLASS);
        return ptr::null_mut();
    };
    let t = &mut *WINDOWS.get();
    for i in 1..MAX_HWND {
        if !t[i].used {
            t[i].used = true;
            t[i].class_i = ci;
            t[i].wndproc = (*CLASSES.get())[ci].wndproc;
            t[i].style = style;
            t[i].ex_style = ex_style;
            t[i].userdata = 0;
            t[i].hinstance = _instance as usize;
            t[i].extra = [0; 16];
            let is_msg_only = (parent as isize) == -3; // HWND_MESSAGE
            let has_parent = is_msg_only || (!parent.is_null() && parent != hwnd_of(0));
            let is_small_hidden = (style & 0x1000_0000) == 0 && w >= 0 && h >= 0 && w <= 256 && h <= 256;
            let is_hidden_helper = has_parent || is_small_hidden;
            if is_hidden_helper {
                t[i].x = if x == 0x8000_0000u32 as i32 { 0 } else { x };
                t[i].y = if y == 0x8000_0000u32 as i32 { 0 } else { y };
                t[i].w = w.max(1);
                t[i].h = h.max(1);
                t[i].visible = false;
            } else {
                t[i].x = if x == 0x8000_0000u32 as i32 { 0 } else { x };
                t[i].y = if y == 0x8000_0000u32 as i32 { 0 } else { y };
                t[i].w = if w <= 0 || w == 0x8000_0000u32 as i32 { 1280 } else { w };
                t[i].h = if h <= 0 || h == 0x8000_0000u32 as i32 { 720 } else { h };
                t[i].visible = (style & 0x1000_0000) != 0;
            }
            t[i].destroy = false;
            t[i].parent = if is_msg_only {
                usize::MAX
            } else if parent == hwnd_of(0) {
                0
            } else {
                hwnd_idx(parent).unwrap_or(0)
            };
            t[i].wl_surface = ptr::null_mut();
            t[i].xdg_surface = ptr::null_mut();
            t[i].xdg_toplevel = ptr::null_mut();
            t[i].fullscreen = is_fullscreen_style_and_size(0, style, t[i].w, t[i].h);
            let cls_big = (*CLASSES.get())[ci].hicon_big;
            let cls_sm = (*CLASSES.get())[ci].hicon_sm;
            let def_ico = if !is_hidden_helper { ensure_exe_default_icon() } else { 0 };
            t[i].hicon_big = if cls_big != 0 { cls_big } else { def_ico };
            t[i].hicon_sm = if cls_sm != 0 { cls_sm } else { def_ico };
            WIN_XDG_DECORATION[i].store(0, Ordering::Release);
            WIN_KDE_DECORATION[i].store(0, Ordering::Release);
            WIN_SSD_MODE[i].store(0, Ordering::Release);
            WIN_CSD_SURF[i].store(0, Ordering::Release);
            WIN_CSD_SUBSURF[i].store(0, Ordering::Release);
            WIN_CSD_BUF[i].store(0, Ordering::Release);
            WIN_ICON_BUF64[i].store(0, Ordering::Release);
            WIN_ICON_BUF32[i].store(0, Ordering::Release);
            WIN_MAXIMIZED[i].store(0, Ordering::Release);
            WIN_FS_SENT[i].store(0, Ordering::Release);
            WIN_CDS_FS[i].store(0, Ordering::Release);
            WIN_FS_ACK[i].store(0, Ordering::Release);
            WIN_UNFS_PENDING[i].store(0, Ordering::Release);
            WIN_PRE_FS_W[i].store(0, Ordering::Release);
            WIN_PRE_FS_H[i].store(0, Ordering::Release);
            WIN_FS_MON_W[i].store(0, Ordering::Release);
            WIN_FS_MON_H[i].store(0, Ordering::Release);
            if x != 0x8000_0000u32 as i32 && y != 0x8000_0000u32 as i32 && !is_hidden_helper {
                WIN_OUTPUT_MON[i].store(monitor_from_point(x + t[i].w / 2, y + t[i].h / 2), Ordering::Release);
            } else {
                WIN_OUTPUT_MON[i].store(usize::MAX, Ordering::Release);
            }
            WIN_PRE_MAX_W[i].store(0, Ordering::Release);
            WIN_PRE_MAX_H[i].store(0, Ordering::Release);
            WIN_VIEWPORT[i].store(0, Ordering::Release);
            WIN_SURF_W[i].store(0, Ordering::Release);
            WIN_SURF_H[i].store(0, Ordering::Release);
            WIN_STALE_CFG_W[i].store(0, Ordering::Release);
            WIN_STALE_CFG_H[i].store(0, Ordering::Release);
            WIN_ACTIVATED[i].store(0, Ordering::Release);
            copy_utf16(&mut t[i].title, window_name);
            let win_w = t[i].w;
            let win_h = t[i].h;
            let win_x = t[i].x;
            let win_y = t[i].y;
            let wp_addr = t[i].wndproc;
            let hwnd = hwnd_of(i);
            let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
            if rw == 0 && (t[i].visible || (!is_hidden_helper && ACTIVE_HWND.load(Ordering::Acquire) == 0)) {
                RENDER_WIN_IDX.store(i, Ordering::Release);
                ACTIVE_HWND.store(hwnd as usize, Ordering::Release);
                FOCUS_HWND.store(hwnd as usize, Ordering::Release);
            }
            {
                let mut lb = [0u8; 160];
                let mut lp = 0usize;
                lp = fmt_hex_to(&mut lb, lp, b"[cole_ui] CreateWindowExW -> HWND=0x", hwnd as usize, 8);
                lp = fmt_hex_to(&mut lb, lp, b" wndproc=0x", wp_addr, 12);
                lp = fmt_hex_to(&mut lb, lp, b" style=0x", style as usize, 8);
                lp = fmt_u64_to(&mut lb, lp, b" w=", win_w as u64);
                lp = fmt_u64_to(&mut lb, lp, b" h=", win_h as u64);
                lb[lp] = b'\n';
                lp += 1;
                emit_raw_stderr(&lb[..lp]);
            }
            let cs = CreateStructW {
                lp_create_params: _param,
                h_instance: _instance,
                h_menu: _menu,
                hwnd_parent: parent,
                cy: win_h,
                cx: win_w,
                y: win_y,
                x: win_x,
                style: style as i32,
                lpsz_name: window_name,
                lpsz_class: class_name,
                dw_ex_style: ex_style,
            };
            let cs_ptr = (&cs as *const CreateStructW) as isize;
            call_wndproc(hwnd, 0x0081, 0, cs_ptr);
            call_wndproc(hwnd, WM_CREATE, 0, cs_ptr);
            if !is_hidden_helper && (style & 0x1000_0000) != 0 {
                let lp_sz = (((win_h as usize) << 16) | (win_w as usize & 0xFFFF)) as isize;
                call_wndproc(hwnd, WM_SIZE, 0, lp_sz);
                call_wndproc(hwnd, WM_SHOWWINDOW_, 1, 0);
            }
            return hwnd;
        }
    }
    set_last_error(ERROR_INVALID_HANDLE);
    ptr::null_mut()
}
}

static WNDPROC_DBG_N: AtomicU32 = AtomicU32::new(0);

fn is_quiet_wndproc_msg(msg: u32, lp: isize) -> bool {
    if msg == WM_MOUSEMOVE || msg == WM_PAINT || msg == WM_TIMER || msg == 0x0020 || msg == 0x0084 {
        return true;
    }
    if msg == WM_INPUT_ {
        let slot = (lp as usize) & 0xFF;
        let pkt = unsafe { &(*RAW_PACKETS.get())[slot] };
        let dw_type = u32::from_ne_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
        let btn_flags = u16::from_ne_bytes([pkt[28], pkt[29]]);
        if dw_type == 0 && btn_flags == 0 {
            return true;
        }
    }
    false
}

fn call_wndproc(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize {
    unsafe {
        if let Some(i) = hwnd_idx(hwnd) {
            let wp_fn = (*WINDOWS.get())[i].wndproc;
            if wp_fn != 0 {
                DEFWNDPROC_CALLED.store(0, Ordering::Relaxed);
                let f: WndProc = core::mem::transmute(wp_fn);
                let ret = f(hwnd, msg, wp, lp);
                let def_c = DEFWNDPROC_CALLED.load(Ordering::Relaxed);
                if def_c == 0 {
                    if msg == WM_SETTEXT && lp != 0 {
                        copy_utf16(&mut (*WINDOWS.get())[i].title, lp as *const u16);
                        sync_window_title_to_wayland(i);
                    } else if msg == 0x0080 {
                        // WM_SETICON
                        let hicon = lp as usize;
                        if wp == 1 {
                            (*WINDOWS.get())[i].hicon_big = hicon;
                        } else {
                            (*WINDOWS.get())[i].hicon_sm = hicon;
                        }
                        sync_window_icon_to_wayland(i);
                    }
                }
                if !is_quiet_wndproc_msg(msg, lp) && WNDPROC_DBG_N.fetch_add(1, Ordering::Relaxed) < 128 {
                    let mut lb = [0u8; 180];
                    let mut p = 0usize;
                    p = fmt_hex_to(&mut lb, p, b"[cole_ui][wndproc] hwnd=0x", hwnd as usize, 8);
                    p = fmt_hex_to(&mut lb, p, b" msg=0x", msg as usize, 4);
                    p = fmt_hex_to(&mut lb, p, b" wp=0x", wp, 4);
                    p = fmt_hex_to(&mut lb, p, b" lp=0x", lp as usize, 8);
                    p = fmt_hex_to(&mut lb, p, b" -> ret=0x", ret as usize, 4);
                    p = fmt_u64_to(&mut lb, p, b" def=", def_c as u64);
                    lb[p] = b'\n';
                    p += 1;
                    emit_raw_stderr(&lb[..p]);
                }
                return ret;
            }
        }
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}

/// Activa síncronamente la ventana (como hace Windows en ShowWindow/SetForegroundWindow/SetFocus)
/// una vez que `CreateWindowExW` ya retornó y `s_MainWindow` ya está asignado en Unity.
unsafe fn ensure_window_activated_sync(hwnd: *mut c_void) {
    let Some(i) = hwnd_idx(hwnd) else { return };
    ACTIVE_HWND.store(hwnd as usize, Ordering::Release);
    FOCUS_HWND.store(hwnd as usize, Ordering::Release);
    if WIN_ACTIVATED[i].swap(1, Ordering::AcqRel) == 0 {
        call_wndproc(hwnd, WM_ACTIVATEAPP_, 1, 0);
        call_wndproc(hwnd, WM_NCACTIVATE_, 1, 0);
        call_wndproc(hwnd, WM_ACTIVATE_, 1, 0); // WA_ACTIVE = 1
        call_wndproc(hwnd, WM_SETFOCUS_, 0, 0);
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DefWindowProcW(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    DEFWNDPROC_CALLED.store(1, Ordering::Relaxed);
    match msg {
        0x0081 | 0x0086 => 1, // WM_NCCREATE | WM_NCACTIVATE -> TRUE
        0x0014 => 1, // WM_ERASEBKGND -> 1
        0x0020 => 1, // WM_SETCURSOR -> TRUE
        0x0021 => 1, // WM_MOUSEACTIVATE -> MA_ACTIVATE (1)
        0x0084 => 1, // WM_NCHITTEST -> HTCLIENT (1)
        0x0087 => 4, // WM_GETDLGCODE -> DLGC_WANTALLKEYS (4)
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => 0,
        WM_WINDOWPOSCHANGED => {
            if lp != 0 {
                let wp_s = &*(lp as *const WindowPos);
                if (wp_s.flags & 1) == 0 && wp_s.cx > 0 && wp_s.cy > 0 {
                    let size_wp = if let Some(i) = hwnd_idx(hwnd) {
                        if WIN_MAXIMIZED[i].load(Ordering::Acquire) != 0 { 2 } else { 0 }
                    } else {
                        0
                    };
                    let lp_sz = (((wp_s.cy as usize) & 0xFFFF) << 16) | ((wp_s.cx as usize) & 0xFFFF);
                    call_wndproc(hwnd, WM_SIZE, size_wp, lp_sz as isize);
                }
                if (wp_s.flags & 2) == 0 {
                    let lp_mv = (((wp_s.y as usize) & 0xFFFF) << 16) | ((wp_s.x as usize) & 0xFFFF);
                    call_wndproc(hwnd, WM_MOVE, 0, lp_mv as isize);
                }
            }
            0
        }
        WM_SETTEXT => {
            if let Some(i) = hwnd_idx(hwnd) {
                copy_utf16(&mut (*WINDOWS.get())[i].title, lp as *const u16);
                sync_window_title_to_wayland(i);
            }
            1
        }
        0x007F => {
            // WM_GETICON
            if let Some(i) = hwnd_idx(hwnd) {
                let w = &(*WINDOWS.get())[i];
                if wp == 1 {
                    w.hicon_big as isize
                } else {
                    w.hicon_sm as isize
                }
            } else {
                0
            }
        }
        0x0080 => {
            // WM_SETICON (ICON_SMALL=0, ICON_BIG=1, ICON_SMALL2=2)
            if let Some(i) = hwnd_idx(hwnd) {
                let prev = if wp == 1 {
                    let p = (*WINDOWS.get())[i].hicon_big;
                    (*WINDOWS.get())[i].hicon_big = lp as usize;
                    p
                } else {
                    let p = (*WINDOWS.get())[i].hicon_sm;
                    (*WINDOWS.get())[i].hicon_sm = lp as usize;
                    if (*WINDOWS.get())[i].hicon_big == 0 {
                        (*WINDOWS.get())[i].hicon_big = lp as usize;
                    }
                    p
                };
                sync_window_icon_to_wayland(i);
                let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
                if rw > 0 && rw < MAX_HWND && rw != i {
                    if (*WINDOWS.get())[rw].hicon_big == 0 {
                        (*WINDOWS.get())[rw].hicon_big = lp as usize;
                    }
                    if (*WINDOWS.get())[rw].hicon_sm == 0 {
                        (*WINDOWS.get())[rw].hicon_sm = lp as usize;
                    }
                    sync_window_icon_to_wayland(rw);
                }
                prev as isize
            } else {
                0
            }
        }
        0x00A1 => {
            // WM_NCLBUTTONDOWN (HTCAPTION = 2)
            if wp == 2 {
                if let Some(i) = hwnd_idx(hwnd) {
                    let top = (*WINDOWS.get())[i].xdg_toplevel;
                    let seat = SEAT.load(Ordering::Acquire) as *mut c_void;
                    let serial = LAST_PTR_SERIAL.load(Ordering::Acquire);
                    if !top.is_null() && !seat.is_null() {
                        wl_proxy_marshal!(top, 5, seat, serial);
                        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                        if !d.is_null() {
                            let _ = wl_display_flush(d);
                        }
                    }
                }
            }
            0
        }
        0x0112 => {
            // WM_SYSCOMMAND
            if let Some(i) = hwnd_idx(hwnd) {
                let top = (*WINDOWS.get())[i].xdg_toplevel;
                let seat = SEAT.load(Ordering::Acquire) as *mut c_void;
                let serial = LAST_PTR_SERIAL.load(Ordering::Acquire);
                match wp & 0xFFF0 {
                    0xF010 => {
                        if !top.is_null() && !seat.is_null() {
                            wl_proxy_marshal!(top, 5, seat, serial);
                        }
                    }
                    0xF020 => {
                        if !top.is_null() {
                            wl_proxy_marshal!(top, 13);
                        }
                    }
                    0xF030 => {
                        if !top.is_null() {
                            WIN_MAXIMIZED[i].store(1, Ordering::Release);
                            wl_proxy_marshal!(top, 9);
                        }
                    }
                    0xF120 => {
                        if !top.is_null() {
                            WIN_MAXIMIZED[i].store(0, Ordering::Release);
                            wl_proxy_marshal!(top, 10);
                            unset_window_fullscreen(i);
                        }
                    }
                    0xF060 => {
                        post_msg(Msg {
                            hwnd,
                            message: WM_CLOSE,
                            wparam: 0,
                            lparam: 0,
                            time: now_ms() as u32,
                            pt_x: 0,
                            pt_y: 0,
                        });
                    }
                    _ => {}
                }
                let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                if !d.is_null() {
                    let _ = wl_display_flush(d);
                }
            }
            0
        }
        _ => 0,
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DefWindowProcA(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    if msg == WM_SETTEXT && lp != 0 {
        let mut wbuf = [0u16; 128];
        ansi_or_utf8_to_utf16(lp as *const u8, &mut wbuf);
        return DefWindowProcW(hwnd, msg, wp, wbuf.as_ptr() as isize);
    }
    DefWindowProcW(hwnd, msg, wp, lp)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShowWindow(hwnd: *mut c_void, cmd: i32) -> i32 {
    crate::log::cole_log("[trace-ui] -> ", "ShowWindow");
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    let was = (*WINDOWS.get())[i].visible;
    let vis = !(cmd == SW_HIDE);
    (*WINDOWS.get())[i].visible = vis;
    if vis {
        (*WINDOWS.get())[i].style |= 0x1000_0000; // WS_VISIBLE
        if (*WINDOWS.get())[i].parent == 0 {
            if (*WINDOWS.get())[i].w < 128 {
                (*WINDOWS.get())[i].w = 1280;
            }
            if (*WINDOWS.get())[i].h < 128 {
                (*WINDOWS.get())[i].h = 720;
            }
            if dialog::DIALOG_IDX.load(Ordering::Acquire) == i && (*WINDOWS.get())[i].wl_surface.is_null() {
                create_wayland_window_surface(i);
            }
        }
        let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
        if rw == 0 || rw == i {
            ensure_window_activated_sync(hwnd);
        }
        if cmd == 3 {
            // SW_MAXIMIZE: solo si la ventana permite maximizar o redimensionar (WS_THICKFRAME | WS_MAXIMIZEBOX)
            let st = (*WINDOWS.get())[i].style;
            let top = (*WINDOWS.get())[i].xdg_toplevel;
            if !top.is_null() && (st & 0x0005_0000) != 0 {
                if WIN_MAXIMIZED[i].load(Ordering::Acquire) == 0 {
                    WIN_PRE_MAX_W[i].store((*WINDOWS.get())[i].w, Ordering::Release);
                    WIN_PRE_MAX_H[i].store((*WINDOWS.get())[i].h, Ordering::Release);
                }
                WIN_MAXIMIZED[i].store(1, Ordering::Release);
                (*WINDOWS.get())[i].style |= 0x0100_0000; // WS_MAXIMIZE
                wl_proxy_marshal!(top, 9); // xdg_toplevel::set_maximized
                let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                if !d.is_null() { let _ = wl_display_flush(d); }
            }
        } else if cmd == 9 || cmd == 1 {
            // SW_RESTORE / SW_SHOWNORMAL
            if WIN_MAXIMIZED[i].swap(0, Ordering::AcqRel) != 0 {
                (*WINDOWS.get())[i].style &= !0x0100_0000;
                let top = (*WINDOWS.get())[i].xdg_toplevel;
                if !top.is_null() {
                    wl_proxy_marshal!(top, 10); // xdg_toplevel::unset_maximized
                    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                    if !d.is_null() { let _ = wl_display_flush(d); }
                }
            }
        } else if cmd == 6 || cmd == 2 || cmd == 7 {
            // SW_MINIMIZE / SW_SHOWMINIMIZED / SW_SHOWMINNOACTIVE
            let top = (*WINDOWS.get())[i].xdg_toplevel;
            if !top.is_null() {
                wl_proxy_marshal!(top, 13); // xdg_toplevel::set_minimized
                let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                if !d.is_null() { let _ = wl_display_flush(d); }
            }
        }
        if (*WINDOWS.get())[i].fullscreen {
            request_window_fullscreen(i);
        }
        if !was {
            post_msg(Msg {
                hwnd,
                message: WM_PAINT,
                wparam: 0,
                lparam: 0,
                time: now_ms() as u32,
                pt_x: 0,
                pt_y: 0,
            });
        }
    } else {
        (*WINDOWS.get())[i].style &= !0x1000_0000;
    }
    let _ = (cmd, SW_SHOW, SW_SHOWNORMAL);
    if was {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UpdateWindow(hwnd: *mut c_void) -> i32 {
    if let Some(i) = hwnd_idx(hwnd) {
        if (*WINDOWS.get())[i].visible {
            call_wndproc(hwnd, WM_PAINT, 0, 0);
        }
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DestroyWindow(hwnd: *mut c_void) -> i32 {
    
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    call_wndproc(hwnd, WM_DESTROY, 0, 0);
    WIN_ACTIVATED[i].store(0, Ordering::Release);
    GL_OWNED[i].store(0, Ordering::Release);
    WIN_STALE_CFG_W[i].store(0, Ordering::Release);
    WIN_STALE_CFG_H[i].store(0, Ordering::Release);
    WIN_CDS_FS[i].store(0, Ordering::Release);
    WIN_FS_ACK[i].store(0, Ordering::Release);
    WIN_UNFS_PENDING[i].store(0, Ordering::Release);
    WIN_PRE_FS_W[i].store(0, Ordering::Release);
    WIN_PRE_FS_H[i].store(0, Ordering::Release);
    WIN_FS_MON_W[i].store(0, Ordering::Release);
    WIN_FS_MON_H[i].store(0, Ordering::Release);
    WIN_OUTPUT_MON[i].store(usize::MAX, Ordering::Release);
    let w = &mut (*WINDOWS.get())[i];
    if !w.wl_surface.is_null() {
        let sym = dlsym(ptr::null_mut(), b"cole_gl_destroy_wl_surface\0".as_ptr());
        if !sym.is_null() {
            let f: unsafe extern "C" fn(*mut c_void) = core::mem::transmute(sym);
            f(w.wl_surface);
        }
    }
    destroy_csd_titlebar(i);
    destroy_window_icon_buffers(i);
    let xdec = WIN_XDG_DECORATION[i].swap(0, Ordering::AcqRel) as *mut c_void;
    if !xdec.is_null() {
        wl_proxy_marshal!(xdec, 0);
        wl_proxy_destroy(xdec);
    }
    let kdec = WIN_KDE_DECORATION[i].swap(0, Ordering::AcqRel) as *mut c_void;
    if !kdec.is_null() {
        wl_proxy_marshal!(kdec, 0);
        wl_proxy_destroy(kdec);
    }
    if !w.xdg_toplevel.is_null() {
        wl_proxy_marshal!(w.xdg_toplevel, 0);
        w.xdg_toplevel = ptr::null_mut();
    }
    if !w.xdg_surface.is_null() {
        wl_proxy_marshal!(w.xdg_surface, 0);
        w.xdg_surface = ptr::null_mut();
    }
    let vp = WIN_VIEWPORT[i].swap(0, Ordering::AcqRel) as *mut c_void;
    if !vp.is_null() {
        wl_proxy_marshal!(vp, 0);
    }
    if !w.wl_surface.is_null() {
        wl_proxy_marshal!(w.wl_surface, 0);
        w.wl_surface = ptr::null_mut();
        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
        if !d.is_null() {
            let _ = wl_display_flush(d);
        }
    }
    w.used = false;
    w.visible = false;
    let dcs = &mut *DCS.get();
    for di in 1..MAX_DC {
        if dcs[di].used && dcs[di].hwnd_i == i {
            dcs[di].used = false;
            dcs[di].hwnd_i = 0;
        }
    }
    if RENDER_WIN_IDX.load(Ordering::Acquire) == i {
        let mut next_rw = 0usize;
        let wins = &*WINDOWS.get();
        for k in 1..MAX_HWND {
            if wins[k].used && wins[k].visible && wins[k].w > 256 && wins[k].h > 256 {
                next_rw = k;
                break;
            }
        }
        RENDER_WIN_IDX.store(next_rw, Ordering::Release);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClientRect(hwnd: *mut c_void, rect: *mut i32) -> i32 {
    // RECT: left top right bottom
    if rect.is_null() {
        return 0;
    }
    if hwnd.is_null() || hwnd == hwnd_of(0) {
        let m = &(*MONITORS.get())[primary_mon()];
        *rect.add(0) = 0;
        *rect.add(1) = 0;
        *rect.add(2) = m.w.max(640);
        *rect.add(3) = m.h.max(360);
        return 1;
    }
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    let w = &(*WINDOWS.get())[i];
    *rect.add(0) = 0;
    *rect.add(1) = 0;
    *rect.add(2) = w.w;
    *rect.add(3) = w.h;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowRect(hwnd: *mut c_void, rect: *mut i32) -> i32 {
    if rect.is_null() {
        return 0;
    }
    if hwnd.is_null() || hwnd == hwnd_of(0) {
        let m = &(*MONITORS.get())[primary_mon()];
        *rect.add(0) = 0;
        *rect.add(1) = 0;
        *rect.add(2) = m.w.max(640);
        *rect.add(3) = m.h.max(360);
        return 1;
    }
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    let w = &(*WINDOWS.get())[i];
    *rect.add(0) = w.x;
    *rect.add(1) = w.y;
    *rect.add(2) = w.x + w.w;
    *rect.add(3) = w.y + w.h;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowPos(
    hwnd: *mut c_void,
    _after: *mut c_void,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    flags: u32,
) -> i32 {
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    let w = &mut (*WINDOWS.get())[i];
    // SWP_NOMOVE=2, SWP_NOSIZE=1
    if flags & 2 == 0 {
        if w.parent == 0 {
            let probe_w = if flags & 1 == 0 && cx > 0 { cx } else { w.w };
            let probe_h = if flags & 1 == 0 && cy > 0 { cy } else { w.h };
            let m_target = monitor_from_point(x + probe_w / 2, y + probe_h / 2);
            WIN_OUTPUT_MON[i].store(m_target, Ordering::Release);
            w.x = 0;
            w.y = 0;
        } else {
            w.x = x;
            w.y = y;
        }
    }
    let old_w = w.w;
    let old_h = w.h;
    let mut size_changed = false;
    let mut changed_wp: Option<WindowPos> = None;
    if flags & 1 == 0 {
        if cx > 0 {
            w.w = cx.min(7680);
        }
        if cy > 0 {
            w.h = cy.min(4320);
        }
        if w.w != old_w || w.h != old_h {
            size_changed = true;
            changed_wp = Some(WindowPos {
                hwnd,
                hwnd_insert_after: _after,
                x: w.x,
                y: w.y,
                cx: w.w,
                cy: w.h,
                flags,
                _pad: 0,
            });
        }
    }
    // SWP_SHOWWINDOW = 0x0040, SWP_HIDEWINDOW = 0x0080
    if (flags & 0x0040) != 0 {
        w.visible = true;
        w.style |= 0x1000_0000; // WS_VISIBLE
    } else if (flags & 0x0080) != 0 {
        w.visible = false;
        w.style &= !0x1000_0000;
    }
    let is_vis = w.visible;
    let parent0 = w.parent == 0;
    let new_w = w.w;
    let new_h = w.h;
    let cur_style = w.style;
    let was_fs = w.fullscreen;
    let want_fs = is_fullscreen_style_and_size(i, cur_style, new_w, new_h);
    let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
    if want_fs {
        request_window_fullscreen(i);
    } else if was_fs {
        if size_changed {
            WIN_STALE_CFG_W[i].store(old_w, Ordering::Release);
            WIN_STALE_CFG_H[i].store(old_h, Ordering::Release);
        }
        unset_window_fullscreen(i);
    } else if size_changed && parent0 {
        if WIN_MAXIMIZED[i].swap(0, Ordering::AcqRel) != 0 {
            let w_m = &mut (*WINDOWS.get())[i];
            w_m.style &= !0x0100_0000;
            if !w_m.xdg_toplevel.is_null() {
                wl_proxy_marshal!(w_m.xdg_toplevel, 10); // xdg_toplevel::unset_maximized
            }
        }
        WIN_STALE_CFG_W[i].store(old_w, Ordering::Release);
        WIN_STALE_CFG_H[i].store(old_h, Ordering::Release);
        sync_wayland_window_geometry(i, new_w, new_h);
    } else if (flags & 0x0020) != 0 && parent0 {
        // SWP_FRAMECHANGED: refrescar decoraciones y restricciones de tamaño
        sync_window_decorations(i);
        apply_window_size_constraints(i);
        if !(*WINDOWS.get())[i].wl_surface.is_null() && GL_OWNED[i].load(Ordering::Acquire) == 0 {
            wl_proxy_marshal!((*WINDOWS.get())[i].wl_surface, 6);
        }
        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
        if !d.is_null() {
            let _ = wl_display_flush(d);
        }
    } else if WIN_CSD_SURF[i].load(Ordering::Acquire) != 0 {
        redraw_csd_titlebar(i);
    }
    if GL_OWNED[i].load(Ordering::Acquire) != 0 {
        ACTIVE_HWND.store(hwnd as usize, Ordering::Release);
        FOCUS_HWND.store(hwnd as usize, Ordering::Release);
        RENDER_WIN_IDX.store(i, Ordering::Release);
    } else if rw == 0 && is_vis && parent0 {
        ACTIVE_HWND.store(hwnd as usize, Ordering::Release);
        FOCUS_HWND.store(hwnd as usize, Ordering::Release);
    }
    if let Some(wp_s) = changed_wp {
        call_wndproc(hwnd, WM_WINDOWPOSCHANGED, 0, &wp_s as *const WindowPos as isize);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MoveWindow(
    hwnd: *mut c_void,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    _repaint: i32,
) -> i32 {
    SetWindowPos(hwnd, ptr::null_mut(), x, y, w, h, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AdjustWindowRect(
    rect: *mut Rect,
    style: u32,
    menu: i32,
) -> i32 {
    AdjustWindowRectEx(rect, style, menu, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowTextW(hwnd: *mut c_void, text: *const u16) -> i32 {
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    copy_utf16(&mut (*WINDOWS.get())[i].title, text);
    sync_window_title_to_wayland(i);
    let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
    if rw > 0 && rw < MAX_HWND && rw != i && (*WINDOWS.get())[i].parent == 0 {
        copy_utf16(&mut (*WINDOWS.get())[rw].title, text);
        sync_window_title_to_wayland(rw);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowLongPtrW(hwnd: *mut c_void, idx: i32) -> isize {
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    let w = &(*WINDOWS.get())[i];
    if idx >= 0 {
        let slot = ((idx as usize) / core::mem::size_of::<usize>()).min(15);
        return w.extra[slot];
    }
    match idx {
        GWLP_USERDATA => w.userdata,
        GWLP_WNDPROC => w.wndproc as isize,
        GWL_STYLE => w.style as isize,
        GWL_EXSTYLE => w.ex_style as isize,
        -6 => w.hinstance as isize, // GWLP_HINSTANCE
        -8 => {
            if w.parent == 0 || w.parent == usize::MAX {
                0
            } else {
                hwnd_of(w.parent) as isize
            }
        }
        -12 => w.extra[15], // GWLP_ID
        _ => 0,
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowLongPtrW(hwnd: *mut c_void, idx: i32, val: isize) -> isize {
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    let prev = GetWindowLongPtrW(hwnd, idx);
    let w = &mut (*WINDOWS.get())[i];
    if idx >= 0 {
        let slot = ((idx as usize) / core::mem::size_of::<usize>()).min(15);
        w.extra[slot] = val;
        return prev;
    }
    match idx {
        GWLP_USERDATA => w.userdata = val,
        GWLP_WNDPROC => {
            w.wndproc = val as usize;
            let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
            if rw == i || (rw == 0 && w.visible && w.parent == 0) {
                WIN_ACTIVATED[i].store(0, Ordering::Release);
                post_activation(hwnd, true);
            }
        }
        GWL_STYLE => {
            w.style = val as u32;
            if w.visible {
                w.style |= 0x1000_0000;
            }
            let st = w.style;
            let ww = w.w;
            let wh = w.h;
            let was_fs = w.fullscreen;
            let parent0 = w.parent == 0;
            if is_fullscreen_style_and_size(i, st, ww, wh) {
                request_window_fullscreen(i);
            } else if was_fs {
                unset_window_fullscreen(i);
            } else if parent0 {
                sync_window_decorations(i);
                apply_window_size_constraints(i);
                if !(*WINDOWS.get())[i].wl_surface.is_null() && GL_OWNED[i].load(Ordering::Acquire) == 0 {
                    wl_proxy_marshal!((*WINDOWS.get())[i].wl_surface, 6);
                }
                let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                if !d.is_null() {
                    let _ = wl_display_flush(d);
                }
            }
        }
        GWL_EXSTYLE => w.ex_style = val as u32,
        -6 => w.hinstance = val as usize,
        -12 => w.extra[15] = val,
        _ => {}
    }
    prev
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowLongPtrA(hwnd: *mut c_void, idx: i32) -> isize {
    GetWindowLongPtrW(hwnd, idx)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowLongPtrA(hwnd: *mut c_void, idx: i32, val: isize) -> isize {
    SetWindowLongPtrW(hwnd, idx, val)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowLongA(hwnd: *mut c_void, idx: i32) -> i32 {
    GetWindowLongPtrW(hwnd, idx) as i32
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowLongA(hwnd: *mut c_void, idx: i32, val: i32) -> i32 {
    SetWindowLongPtrW(hwnd, idx, val as isize) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDesktopWindow() -> *mut c_void {
    hwnd_of(0) // logical desktop pseudo — idx 0 unused for real windows; return token
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetParent(hwnd: *mut c_void) -> *mut c_void {
    let Some(i) = hwnd_idx(hwnd) else {
        return ptr::null_mut();
    };
    let p = (*WINDOWS.get())[i].parent;
    if p == 0 {
        ptr::null_mut()
    } else {
        hwnd_of(p)
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PostQuitMessage(code: i32) {
    QUIT_POSTED.store(1, Ordering::Release);
    QUIT_CODE.store(code, Ordering::Release);
    post_msg(Msg {
        hwnd: ptr::null_mut(),
        message: WM_QUIT,
        wparam: code as usize,
        lparam: 0,
        time: 0,
        pt_x: 0,
        pt_y: 0,
    });
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PeekMessageA(
    msg: *mut Msg,
    hwnd: *mut c_void,
    _min: u32,
    _max: u32,
    remove: u32,
) -> i32 {
    PeekMessageW(msg, hwnd, _min, _max, remove)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PeekMessageW(
    msg: *mut Msg,
    _hwnd: *mut c_void,
    _min: u32,
    _max: u32,
    remove: u32,
) -> i32 {
    unsafe {
        crate::log::stat_tick(0);
        DIAG_PEEK_N.fetch_add(1, Ordering::Relaxed);
        diag_input_tick();
        cole_ui_fire_timers();
        // PM_REMOVE = 1; intentar extraer primero de MSGQ y si no hubo match para el filtro,
        // bombear Wayland (throttled a 1 ms) y reintentar para nunca congelar el input.
        let mut m = fetch_msg(_hwnd, _min, _max, (remove & 1) != 0);
        if m.is_none() {
            let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
            if !d.is_null() {
                wl_pump(d, 0);
            }
            m = fetch_msg(_hwnd, _min, _max, (remove & 1) != 0);
        }
        if let Some(m) = m {
            if (remove & 1) != 0 {
                LAST_MSG_X.store(m.pt_x, Ordering::Release);
                LAST_MSG_Y.store(m.pt_y, Ordering::Release);
                LAST_MSG_TIME.store(m.time, Ordering::Release);
            }
            if !msg.is_null() {
                *msg = m;
            }
            EMPTY_PEEKS.store(0, Ordering::Relaxed);
            return 1;
        }
        // Anti busy-loop sin frenar pantallas de carga: ceder CPU via sched_yield en vez de dormir 1 ms.
        if EMPTY_PEEKS.fetch_add(1, Ordering::Relaxed) >= 127 {
            EMPTY_PEEKS.store(0, Ordering::Relaxed);
            let _ = cole_sys::posix::sched_yield();
        }
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMessageA(
    msg: *mut Msg,
    hwnd: *mut c_void,
    min: u32,
    max: u32,
) -> i32 {
    GetMessageW(msg, hwnd, min, max)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMessageW(
    msg: *mut Msg,
    hwnd: *mut c_void,
    min: u32,
    max: u32,
) -> i32 {
    loop {
        if PeekMessageW(msg, hwnd, min, max, 1) != 0 {
            if !msg.is_null() && (*msg).message == WM_QUIT {
                return 0;
            }
            return 1;
        }
        if QUIT_POSTED.load(Ordering::Acquire) != 0 {
            if !msg.is_null() {
                (*msg).message = WM_QUIT;
                (*msg).wparam = QUIT_CODE.load(Ordering::Acquire) as usize;
            }
            return 0;
        }
        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
        if !d.is_null() {
            wl_pump(d, 1);
        } else {
            
            usleep(1000);
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TranslateMessage(_msg: *const Msg) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DispatchMessageA(msg: *const Msg) -> isize {
    DispatchMessageW(msg)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DispatchMessageW(msg: *const Msg) -> isize {
    if msg.is_null() {
        return 0;
    }
    let m = *msg;
    if m.message == WM_QUIT {
        return 0;
    }
    if m.hwnd.is_null() {
        return 0;
    }
    DIAG_DISP_N.fetch_add(1, Ordering::Relaxed);
    LAST_DISPATCHED_MSG.store(m.message, Ordering::Release);
    LAST_MSG_X.store(m.pt_x, Ordering::Release);
    LAST_MSG_Y.store(m.pt_y, Ordering::Release);
    if m.time != 0 {
        LAST_MSG_TIME.store(m.time, Ordering::Release);
    }
    let primary_idx = hwnd_idx(m.hwnd).unwrap_or(0);
    let primary_wp = if primary_idx != 0 {
        (*WINDOWS.get())[primary_idx].wndproc
    } else {
        0
    };
    let _ = (primary_idx, primary_wp);
    if m.message == WM_WINDOWPOSCHANGED && m.lparam == 0 && primary_idx != 0 {
        let w = &(*WINDOWS.get())[primary_idx];
        let wp_s = WindowPos {
            hwnd: m.hwnd,
            hwnd_insert_after: ptr::null_mut(),
            x: w.x,
            y: w.y,
            cx: w.w,
            cy: w.h,
            flags: 0x0004, // SWP_NOZORDER
            _pad: 0,
        };
        return call_wndproc(m.hwnd, WM_WINDOWPOSCHANGED, 0, &wp_s as *const WindowPos as isize);
    }
    call_wndproc(m.hwnd, m.message, m.wparam, m.lparam)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SendMessageW(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    call_wndproc(hwnd, msg, wp, lp)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SendMessageA(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    if msg == WM_SETTEXT && lp != 0 {
        let mut wbuf = [0u16; 128];
        ansi_or_utf8_to_utf16(lp as *const u8, &mut wbuf);
        return SendMessageW(hwnd, msg, wp, wbuf.as_ptr() as isize);
    }
    SendMessageW(hwnd, msg, wp, lp)
}
}

// =============================================================================
// Fase D — GDI DC + pixel format (puente hacia GL/EGL)
// =============================================================================

const MAX_DC: usize = 64;

#[derive(Copy, Clone)]
struct ColeDc {
    used: bool,
    hwnd_i: usize, // 0 = screen DC
    pixel_format: i32,
    bits_pp: i32,
    depth_bits: i32,
    stencil_bits: i32,
    double_buf: bool,
    refcount: i32,
}

static DCS: SyncCell<[ColeDc; MAX_DC]> = SyncCell::new([
    ColeDc {
        used: false,
        hwnd_i: 0,
        pixel_format: 0,
        bits_pp: 32,
        depth_bits: 24,
        stencil_bits: 8,
        double_buf: true,
        refcount: 0,
    };
    MAX_DC
]);

fn hdc_of(i: usize) -> *mut c_void {
    (0xE200_0000usize | i) as *mut c_void
}
fn hdc_idx(h: *mut c_void) -> Option<usize> {
    let v = h as usize;
    if (v & 0xFFFF_0000) != 0xE200_0000 {
        return None;
    }
    let i = v & 0xFFFF;
    if i == 0 || i >= MAX_DC {
        return None;
    }
    unsafe {
        if (*DCS.get())[i].used {
            Some(i)
        } else {
            None
        }
    }
}

fn alloc_dc(hwnd_i: usize) -> *mut c_void {
    let t = unsafe { &mut *DCS.get() };
    for i in 1..MAX_DC {
        if !t[i].used {
            t[i] = ColeDc {
                used: true,
                hwnd_i,
                pixel_format: 0,
                bits_pp: 32,
                depth_bits: 24,
                stencil_bits: 8,
                double_buf: true,
                refcount: 1,
            };
            return hdc_of(i);
        }
    }
    ptr::null_mut()
}

/// PIXELFORMATDESCRIPTOR (parcial)
#[repr(C)]
#[derive(Copy, Clone)]
pub struct PixelFormatDescriptor {
    pub size: u16,
    pub version: u16,
    pub flags: u32,
    pub pixel_type: u8,
    pub color_bits: u8,
    pub red_bits: u8,
    pub red_shift: u8,
    pub green_bits: u8,
    pub green_shift: u8,
    pub blue_bits: u8,
    pub blue_shift: u8,
    pub alpha_bits: u8,
    pub alpha_shift: u8,
    pub accum_bits: u8,
    pub accum_red: u8,
    pub accum_green: u8,
    pub accum_blue: u8,
    pub accum_alpha: u8,
    pub depth_bits: u8,
    pub stencil_bits: u8,
    pub aux_buffers: u8,
    pub layer_type: u8,
    pub reserved: u8,
    pub layer_mask: u32,
    pub visible_mask: u32,
    pub damage_mask: u32,
}

// PFD flags
const PFD_DOUBLEBUFFER: u32 = 0x0001;
const PFD_DRAW_TO_WINDOW: u32 = 0x0004;
const PFD_SUPPORT_OPENGL: u32 = 0x0020;
const PFD_TYPE_RGBA: u8 = 0;

fn default_pfd() -> PixelFormatDescriptor {
    PixelFormatDescriptor {
        size: core::mem::size_of::<PixelFormatDescriptor>() as u16,
        version: 1,
        flags: PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER,
        pixel_type: PFD_TYPE_RGBA,
        color_bits: 32,
        red_bits: 8,
        red_shift: 0,
        green_bits: 8,
        green_shift: 8,
        blue_bits: 8,
        blue_shift: 16,
        alpha_bits: 8,
        alpha_shift: 24,
        accum_bits: 0,
        accum_red: 0,
        accum_green: 0,
        accum_blue: 0,
        accum_alpha: 0,
        depth_bits: 24,
        stencil_bits: 8,
        aux_buffers: 0,
        layer_type: 0,
        reserved: 0,
        layer_mask: 0,
        visible_mask: 0,
        damage_mask: 0,
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDC(hwnd: *mut c_void) -> *mut c_void {
    let hi = if hwnd.is_null() {
        0usize
    } else {
        hwnd_idx(hwnd).unwrap_or(0)
    };
    let h = alloc_dc(hi);
    if h.is_null() {
        set_last_error(ERROR_INVALID_HANDLE);
    }
    h
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDCEx(hwnd: *mut c_void, _clip: *mut c_void, _flags: u32) -> *mut c_void {
    GetDC(hwnd)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowDC(hwnd: *mut c_void) -> *mut c_void {
    GetDC(hwnd)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReleaseDC(_hwnd: *mut c_void, hdc: *mut c_void) -> i32 {
    let Some(i) = hdc_idx(hdc) else {
        return 0;
    };
    let d = &mut (*DCS.get())[i];
    d.refcount -= 1;
    if d.refcount <= 0 {
        d.used = false;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeleteDC(hdc: *mut c_void) -> i32 {
    ReleaseDC(ptr::null_mut(), hdc)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDeviceCaps(hdc: *mut c_void, index: i32) -> i32 {
    let (w, h, bpp) = if let Some(i) = hdc_idx(hdc) {
        let d = &(*DCS.get())[i];
        let (ww, hh) = if d.hwnd_i != 0 && d.hwnd_i < MAX_HWND {
            let win = &(*WINDOWS.get())[d.hwnd_i];
            if win.used {
                (win.w, win.h)
            } else {
                (1920, 1080)
            }
        } else {
            let m = &(*MONITORS.get())[primary_mon()];
            (m.w, m.h)
        };
        (ww, hh, d.bits_pp)
    } else {
        (1920, 1080, 32)
    };
    // https://learn.microsoft.com/en-us/windows/win32/api/wingdi/nf-wingdi-getdevicecaps
    match index {
        2 => 0x300,           // DRIVERVERSION
        4 => 0,               // TECHNOLOGY = DT_RASDISPLAY 0? actually DT_RASDISPLAY=0
        6 => 320,             // HORZSIZE mm rough
        8 => w,               // HORZRES
        10 => h,              // VERTRES
        12 => bpp,            // BITSPIXEL
        14 => 1,              // PLANES
        16 => 1,              // NUMBRUSHES
        18 => 1,              // NUMPENS
        20 => 0,              // NUMMARKERS
        22 => 1,              // NUMFONTS
        24 => 1 << bpp.min(24), // NUMCOLORS
        40 => w,              // DESKTOPHORZRES
        42 => h,              // DESKTOPVERTRES
        44 => 1,              // BLTALIGNMENT
        88 => 96,             // LOGPIXELSX
        90 => 96,             // LOGPIXELSY
        110 => 24,            // SIZEPALETTE
        112 => 0,             // NUMRESERVED
        114 => 24,            // COLORRES
        118 => 24,            // VREFRESH alternate?
        116 => ((MONITOR_REFRESH_MHZ.load(Ordering::Relaxed) + 500) / 1000).max(60) as i32, // VREFRESH
        _ => 0,
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChoosePixelFormat(
    hdc: *mut c_void,
    ppfd: *const PixelFormatDescriptor,
) -> i32 {
    let _ = hdc;
    if ppfd.is_null() {
        return 1; // default format index
    }
    // Siempre ofrecemos formato 1 compatible OpenGL RGBA double-buffer
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DescribePixelFormat(
    hdc: *mut c_void,
    format: i32,
    bytes: u32,
    ppfd: *mut PixelFormatDescriptor,
) -> i32 {
    let _ = hdc;
    if format != 1 {
        return 0;
    }
    let d = default_pfd();
    if !ppfd.is_null() && bytes as usize >= core::mem::size_of::<PixelFormatDescriptor>() {
        *ppfd = d;
    }
    // número de formatos
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetPixelFormat(
    hdc: *mut c_void,
    format: i32,
    ppfd: *const PixelFormatDescriptor,
) -> i32 {
    let Some(i) = hdc_idx(hdc) else {
        // algunos call paths pasan hwnd-as-hdc legacy — intentar GetDC implícito no
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if format <= 0 {
        return 0;
    }
    let d = &mut (*DCS.get())[i];
    d.pixel_format = format;
    if !ppfd.is_null() {
        d.bits_pp = (*ppfd).color_bits as i32;
        if d.bits_pp == 0 {
            d.bits_pp = 32;
        }
        d.depth_bits = (*ppfd).depth_bits as i32;
        d.stencil_bits = (*ppfd).stencil_bits as i32;
        d.double_buf = ((*ppfd).flags & PFD_DOUBLEBUFFER) != 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPixelFormat(hdc: *mut c_void) -> i32 {
    if let Some(i) = hdc_idx(hdc) {
        (*DCS.get())[i].pixel_format
    } else {
        0
    }
}
}

/// Exportado para `libcole-gl.so`: obtiene el `wl_display*` activo de Wayland
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ui_get_wl_display() -> *mut c_void {
    let _ = ensure_wayland();
    DISPLAY.load(Ordering::Acquire) as *mut c_void
}

/// Exportado para `libcole-gl.so`: obtiene la `wl_surface*` y dimensiones `(w, h)` asociadas a un `HDC` (o primera ventana)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ui_get_hdc_wl_surface(
    hdc: *mut c_void,
    out_w: *mut i32,
    out_h: *mut i32,
) -> *mut c_void {
    let _ = ensure_wayland();
    let mut win_i = 0usize;
    if let Some(di) = hdc_idx(hdc) {
        win_i = (*DCS.get())[di].hwnd_i;
    } else if let Some(hi) = hwnd_idx(hdc) {
        win_i = hi;
    }
    if win_i == 0 {
        let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
        if rw > 0 && rw < MAX_HWND && (*WINDOWS.get())[rw].used {
            win_i = rw;
        } else if let Some(ai) = hwnd_idx(ACTIVE_HWND.load(Ordering::Acquire) as *mut c_void) {
            win_i = ai;
        } else {
            let wins = &*WINDOWS.get();
            for i in 1..MAX_HWND {
                if wins[i].used && wins[i].parent == 0 {
                    win_i = i;
                    break;
                }
            }
        }
    }
    if win_i > 0 && win_i < MAX_HWND {
        let is_dummy = !(*WINDOWS.get())[win_i].visible
            && (*WINDOWS.get())[win_i].w <= 256
            && (*WINDOWS.get())[win_i].h <= 256;
        if is_dummy {
            let w = &(*WINDOWS.get())[win_i];
            if !out_w.is_null() {
                *out_w = w.w.max(1);
            }
            if !out_h.is_null() {
                *out_h = w.h.max(1);
            }
            return ptr::null_mut();
        }
        if !hdc.is_null() {
            if (*WINDOWS.get())[win_i].wl_surface.is_null() {
                create_wayland_window_surface(win_i);
            }
            GL_OWNED[win_i].store(1, Ordering::Release);
            RENDER_WIN_IDX.store(win_i, Ordering::Release);
        }
        let w = &(*WINDOWS.get())[win_i];
        if !out_w.is_null() {
            *out_w = w.w.max(1);
        }
        if !out_h.is_null() {
            *out_h = w.h.max(1);
        }
        return w.wl_surface;
    }
    if !out_w.is_null() {
        *out_w = 1920;
    }
    if !out_h.is_null() {
        *out_h = 1080;
    }
    ptr::null_mut()
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SwapBuffers(hdc: *mut c_void) -> i32 {
    
    let sym = dlsym(ptr::null_mut(), b"cole_gl_swap_buffers\0".as_ptr());
    if !sym.is_null() {
        let gl_swap: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32) = core::mem::transmute(sym);
        let _ = gl_swap(hdc);
    }
    let disp = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
    if !disp.is_null() {
        wl_pump(disp, 0);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SaveDC(hdc: *mut c_void) -> i32 {
    if hdc_idx(hdc).is_some() {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RestoreDC(hdc: *mut c_void, _saved: i32) -> i32 {
    if hdc_idx(hdc).is_some() {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SelectObject(hdc: *mut c_void, obj: *mut c_void) -> *mut c_void {
    let _ = hdc;
    // devolver objeto previo nulo
    obj
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeleteObject(_obj: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdiFlush() -> i32 {
    let disp = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
    if !disp.is_null() {
        wl_display_flush(disp);
    }
    1
}
}


// =============================================================================
// Fase B — input (estado Cole + APIs USER32)
// Wayland seat/xkb se engancharán al tener xdg_toplevel; aquí estado usable ya.
// =============================================================================

const VK_LBUTTON: i32 = 0x01;
const VK_RBUTTON: i32 = 0x02;
const VK_MBUTTON: i32 = 0x04;
const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: i32 = 0x11;
const VK_MENU: i32 = 0x12; // ALT
const VK_CAPITAL: i32 = 0x14;
const VK_ESCAPE: i32 = 0x1B;
const VK_SPACE: i32 = 0x20;
const VK_LEFT: i32 = 0x25;
const VK_UP: i32 = 0x26;
const VK_RIGHT: i32 = 0x27;
const VK_DOWN: i32 = 0x28;

const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_MOUSELEAVE: u32 = 0x02A3;

/// Estado asíncrono de teclas/botones (para GetAsyncKeyState): bit 7 = presionada ahora, bit 0 = presionada desde la última consulta
static KEY_DOWN: SyncCell<[u8; 256]> = SyncCell::new([0u8; 256]);
/// Estado síncrono de teclas/botones (para GetKeyState y GetKeyboardState): actualizado al extraer mensajes en PeekMessageW/GetMessageW
static KEY_SYNC: SyncCell<[u8; 256]> = SyncCell::new([0u8; 256]);
static CURSOR_X: AtomicI32 = AtomicI32::new(0);
static CURSOR_Y: AtomicI32 = AtomicI32::new(0);
static LAST_MSG_X: AtomicI32 = AtomicI32::new(0);
static LAST_MSG_Y: AtomicI32 = AtomicI32::new(0);
static EXTRA_INFO: AtomicUsize = AtomicUsize::new(0);
static CAPTURE_HWND: AtomicUsize = AtomicUsize::new(0);
static CURSOR_SHOW: AtomicI32 = AtomicI32::new(0); // contador ShowCursor
static TRACK_HWND: AtomicUsize = AtomicUsize::new(0);
static TRACK_LEAVE: AtomicI32 = AtomicI32::new(0);
static LAYOUT_HKL: AtomicUsize = AtomicUsize::new(0x0409_0409); // en-US

fn vk_clamp(vk: i32) -> Option<usize> {
    if vk < 0 || vk > 255 {
        None
    } else {
        Some(vk as usize)
    }
}

/// Actualiza estado de tecla (incluyendo VK_SHIFT/CONTROL/MENU y variantes L/R),
/// encola paquete RAWINPUT (`WM_INPUT`) y mensaje clásico `WM_KEYDOWN`/`WM_KEYUP` con scancode real.
pub unsafe fn cole_ui_set_key_ex(vk: i32, scancode: u16, extended: bool, down: bool, post: bool) {
    let Some(i) = vk_clamp(vk) else { return };
    let kd = &mut *KEY_DOWN.get();
    let val: u8 = if down { 0x81 } else { kd[i] & 0x01 };
    kd[i] = val;
    // Si aún no hay mensajes pendientes en MSGQ, reflejar también en KEY_SYNC
    if MSG_COUNT.load(Ordering::Relaxed) == 0 {
        let ks = &mut *KEY_SYNC.get();
        ks[i] = if down { 0x80 | ((ks[i] & 1) ^ 1) } else { ks[i] & 1 };
    }
    // Sincronizar modificadores genéricos <-> específicos L/R
    let msg_vk: i32 = match vk {
        0xA0 | 0xA1 => {
            kd[VK_SHIFT as usize] = if (kd[0xA0] & 0x80) != 0 || (kd[0xA1] & 0x80) != 0 {
                0x81
            } else {
                kd[VK_SHIFT as usize] & 0x01
            };
            VK_SHIFT
        }
        0x10 => {
            kd[0xA0] = val;
            VK_SHIFT
        }
        0xA2 | 0xA3 => {
            kd[VK_CONTROL as usize] = if (kd[0xA2] & 0x80) != 0 || (kd[0xA3] & 0x80) != 0 {
                0x81
            } else {
                kd[VK_CONTROL as usize] & 0x01
            };
            VK_CONTROL
        }
        0x11 => {
            kd[0xA2] = val;
            VK_CONTROL
        }
        0xA4 | 0xA5 => {
            kd[VK_MENU as usize] = if (kd[0xA4] & 0x80) != 0 || (kd[0xA5] & 0x80) != 0 {
                0x81
            } else {
                kd[VK_MENU as usize] & 0x01
            };
            VK_MENU
        }
        0x12 => {
            kd[0xA4] = val;
            VK_MENU
        }
        other => other,
    };

    if !post {
        return;
    }
    let hwnd = target_input_hwnd();
    if hwnd.is_null() {
        return;
    }
    let (sc, ext) = if scancode != 0 {
        (scancode, extended)
    } else {
        vk_to_scancode(vk as u32)
    };
    enqueue_raw_keyboard(msg_vk as u16, sc, ext, down, hwnd);

    let msg = if down { WM_KEYDOWN } else { WM_KEYUP };
    let x = CURSOR_X.load(Ordering::Acquire);
    let y = CURSOR_Y.load(Ordering::Acquire);
    LAST_MSG_X.store(x, Ordering::Release);
    LAST_MSG_Y.store(y, Ordering::Release);
    let mut lp: isize = 1 | (((sc & 0xFF) as isize) << 16);
    if ext {
        lp |= 1 << 24;
    }
    if !down {
        lp |= (1 << 30) | (1 << 31);
    }
    post_msg(Msg {
        hwnd,
        message: msg,
        wparam: msg_vk as usize,
        lparam: lp,
        time: now_ms() as u32,
        pt_x: x,
        pt_y: y,
    });
}

pub unsafe fn cole_ui_set_key(vk: i32, down: bool, post: bool) {
    let (sc, ext) = vk_to_scancode(vk as u32);
    cole_ui_set_key_ex(vk, sc, ext, down, post);
}

pub unsafe fn cole_ui_set_mouse(x: i32, y: i32, buttons: u8, post_move: bool) {
    let ox = CURSOR_X.swap(x, Ordering::AcqRel);
    let oy = CURSOR_Y.swap(y, Ordering::AcqRel);
    LAST_MSG_X.store(x, Ordering::Release);
    LAST_MSG_Y.store(y, Ordering::Release);
    let kd = &mut *KEY_DOWN.get();
    let prev_l = (kd[VK_LBUTTON as usize] & 0x80) != 0;
    let prev_r = (kd[VK_RBUTTON as usize] & 0x80) != 0;
    let prev_m = (kd[VK_MBUTTON as usize] & 0x80) != 0;
    let now_l = (buttons & 1) != 0;
    let now_r = (buttons & 2) != 0;
    let now_m = (buttons & 4) != 0;
    kd[VK_LBUTTON as usize] = if now_l { 0x81 } else { kd[VK_LBUTTON as usize] & 0x01 };
    kd[VK_RBUTTON as usize] = if now_r { 0x81 } else { kd[VK_RBUTTON as usize] & 0x01 };
    kd[VK_MBUTTON as usize] = if now_m { 0x81 } else { kd[VK_MBUTTON as usize] & 0x01 };

    let hwnd = target_input_hwnd();
    if hwnd.is_null() {
        return;
    }
    let dx = x.saturating_sub(ox);
    let dy = y.saturating_sub(oy);
    let mut ri_flags: u16 = 0;
    if now_l != prev_l {
        ri_flags |= if now_l { 0x0001 } else { 0x0002 };
    }
    if now_r != prev_r {
        ri_flags |= if now_r { 0x0004 } else { 0x0008 };
    }
    if now_m != prev_m {
        ri_flags |= if now_m { 0x0010 } else { 0x0020 };
    }
    if (post_move && (dx != 0 || dy != 0)) || ri_flags != 0 {
        enqueue_raw_mouse(dx, dy, ri_flags, 0, hwnd);
    }

    let lp = (((y as usize & 0xFFFF) << 16) | (x as usize & 0xFFFF)) as isize;
    let mk = current_mk_flags();
    let t = now_ms() as u32;
    if post_move && (x != ox || y != oy) {
        post_pointer_mouse(hwnd, 0x0245 /* WM_POINTERUPDATE */, x, y, 0x0002_0000 /* UPDATE */, 0, 0);
        post_msg(Msg {
            hwnd,
            message: WM_MOUSEMOVE,
            wparam: mk,
            lparam: lp,
            time: t,
            pt_x: x,
            pt_y: y,
        });
    }
    if now_l != prev_l {
        post_msg(Msg {
            hwnd,
            message: if now_l { WM_LBUTTONDOWN } else { WM_LBUTTONUP },
            wparam: mk,
            lparam: lp,
            time: t,
            pt_x: x,
            pt_y: y,
        });
    }
    if now_r != prev_r {
        post_msg(Msg {
            hwnd,
            message: if now_r { WM_RBUTTONDOWN } else { WM_RBUTTONUP },
            wparam: mk,
            lparam: lp,
            time: t,
            pt_x: x,
            pt_y: y,
        });
    }
    if now_m != prev_m {
        post_msg(Msg {
            hwnd,
            message: if now_m { WM_MBUTTONDOWN } else { WM_MBUTTONUP },
            wparam: mk,
            lparam: lp,
            time: t,
            pt_x: x,
            pt_y: y,
        });
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetKeyState(vk: i32) -> i16 {
    DIAG_GKS_N.fetch_add(1, Ordering::Relaxed);
    diag_input_tick();
    let Some(i) = vk_clamp(vk) else {
        return 0;
    };
    let st = (*KEY_SYNC.get())[i] | ((*KEY_DOWN.get())[i] & 0x80);
    if (st & 0x80) != 0 {
        (0x8000u16 | (st & 1) as u16) as i16
    } else {
        (st & 1) as i16
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetAsyncKeyState(vk: i32) -> i16 {
    DIAG_GAKS_N.fetch_add(1, Ordering::Relaxed);
    diag_input_tick();
    cole_ui_pump();
    let Some(i) = vk_clamp(vk) else {
        return 0;
    };
    let kd = &mut *KEY_DOWN.get();
    let st = kd[i] | ((*KEY_SYNC.get())[i] & 0x80);
    // Bit 0 indica si se presionó desde la última consulta a GetAsyncKeyState
    kd[i] &= 0x80;
    if (st & 0x80) != 0 {
        (0x8000u16 | (st & 1) as u16) as i16
    } else if (st & 1) != 0 {
        // Si hubo un tap rápido entre consultas, reportar igualmente el pulso
        0x8001u16 as i16
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetKeyboardState(lp_key_state: *mut u8) -> i32 {
    if lp_key_state.is_null() {
        return 0;
    }
    let ks = &*KEY_SYNC.get();
    let kd = &*KEY_DOWN.get();
    for i in 0..256 {
        *lp_key_state.add(i) = ks[i] | (kd[i] & 0x80);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetKeyboardState(lp_key_state: *const u8) -> i32 {
    if lp_key_state.is_null() {
        return 0;
    }
    let kd = &mut *KEY_DOWN.get();
    let ks = &mut *KEY_SYNC.get();
    core::ptr::copy_nonoverlapping(lp_key_state, kd.as_mut_ptr(), 256);
    core::ptr::copy_nonoverlapping(lp_key_state, ks.as_mut_ptr(), 256);
    1
}
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCursorPos(pt: *mut Point) -> i32 {
    if pt.is_null() {
        return 0;
    }
    cole_ui_pump();
    let mut ox = 0i32;
    let mut oy = 0i32;
    let th = target_input_hwnd();
    if let Some(i) = hwnd_idx(th) {
        let w = &(*WINDOWS.get())[i];
        ox = w.x;
        oy = w.y;
    }
    let rx = CURSOR_X.load(Ordering::Acquire) + ox;
    let ry = CURSOR_Y.load(Ordering::Acquire) + oy;
    (*pt).x = rx;
    (*pt).y = ry;
    if GCP_DBG_N.fetch_add(1, Ordering::Relaxed) < 16 {
        let mut lb = [0u8; 128];
        let mut p = 0usize;
        p = fmt_u64_to(&mut lb, p, b"[cole_ui][cursor] GetCursorPos x=", rx.max(0) as u64);
        p = fmt_u64_to(&mut lb, p, b" y=", ry.max(0) as u64);
        lb[p] = b'\n';
        p += 1;
        emit_raw_stderr(&lb[..p]);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetCursorPos(x: i32, y: i32) -> i32 {
    CURSOR_X.store(x, Ordering::Release);
    CURSOR_Y.store(y, Ordering::Release);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMessagePos() -> u32 {
    let x = LAST_MSG_X.load(Ordering::Acquire) as u32;
    let y = LAST_MSG_Y.load(Ordering::Acquire) as u32;
    (y << 16) | (x & 0xFFFF)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMessageTime() -> i32 {
    let t = LAST_MSG_TIME.load(Ordering::Acquire);
    if t != 0 {
        t as i32
    } else {
        now_ms() as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetActiveWindow(hwnd: *mut c_void) -> *mut c_void {
    let prev = ACTIVE_HWND.swap(hwnd as usize, Ordering::AcqRel);
    if !hwnd.is_null() {
        ensure_window_activated_sync(hwnd);
    }
    prev as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMessageExtraInfo() -> isize {
    EXTRA_INFO.load(Ordering::Acquire) as isize
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetCapture(hwnd: *mut c_void) -> *mut c_void {
    let prev = CAPTURE_HWND.swap(hwnd as usize, Ordering::AcqRel);
    if prev == 0 {
        ptr::null_mut()
    } else {
        prev as *mut c_void
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCapture() -> *mut c_void {
    let c = CAPTURE_HWND.load(Ordering::Acquire);
    if c == 0 {
        ptr::null_mut()
    } else {
        c as *mut c_void
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReleaseCapture() -> i32 {
    CAPTURE_HWND.store(0, Ordering::Release);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetGUIThreadInfo(_id_thread: u32, lpgui: *mut u8) -> i32 {
    if lpgui.is_null() {
        return 0;
    }
    let cb = core::ptr::read_unaligned(lpgui as *const u32) as usize;
    if cb >= 48 {
        let hwnd = target_input_hwnd() as usize;
        core::ptr::write_bytes(lpgui.add(4), 0, cb - 4);
        core::ptr::write_unaligned(lpgui.add(8) as *mut usize, hwnd);  // hwndActive
        core::ptr::write_unaligned(lpgui.add(16) as *mut usize, hwnd); // hwndFocus
        core::ptr::write_unaligned(lpgui.add(24) as *mut usize, CAPTURE_HWND.load(Ordering::Acquire)); // hwndCapture
    }
    1
}
}

#[unsafe(no_mangle)]
static MOUSE_IN_POINTER: AtomicI32 = AtomicI32::new(0);

cole_sys::cole_winapi! {
pub unsafe fn EnableMouseInPointer(f_enable: i32) -> i32 {
    MOUSE_IN_POINTER.store(if f_enable != 0 { 1 } else { 0 }, Ordering::Release);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsMouseInPointerEnabled() -> i32 {
    MOUSE_IN_POINTER.load(Ordering::Acquire)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPointerTouchInfoHistory(
    pointer_id: u32,
    entries_count: *mut u32,
    touch_info: *mut c_void,
) -> i32 {
    if entries_count.is_null() || touch_info.is_null() || *entries_count == 0 {
        return 0;
    }
    if GetPointerTouchInfo(pointer_id, touch_info) != 0 {
        *entries_count = 1;
        1
    } else {
        *entries_count = 0;
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPointerPenInfoHistory(
    pointer_id: u32,
    entries_count: *mut u32,
    pen_info: *mut c_void,
) -> i32 {
    if entries_count.is_null() || pen_info.is_null() || *entries_count == 0 {
        return 0;
    }
    if GetPointerPenInfo(pointer_id, pen_info) != 0 {
        *entries_count = 1;
        1
    } else {
        *entries_count = 0;
        0
    }
}
}

#[repr(C)]
pub struct TrackMouseEventArgs {
    pub cb_size: u32,
    pub flags: u32,
    pub hwnd: *mut c_void,
    pub hover_time: u32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TrackMouseEvent(ev: *mut TrackMouseEventArgs) -> i32 {
    if ev.is_null() {
        return 0;
    }
    // TME_LEAVE = 2
    let flags = (*ev).flags;
    if flags & 2 != 0 {
        TRACK_HWND.store((*ev).hwnd as usize, Ordering::Release);
        TRACK_LEAVE.store(1, Ordering::Release);
    }
    if flags & 0x8000_0000 != 0 {
        // TME_CANCEL
        TRACK_LEAVE.store(0, Ordering::Release);
        TRACK_HWND.store(0, Ordering::Release);
    }
    1
}
}

// MapVirtualKey: MAPVK_VK_TO_VSC=0, VSC_TO_VK=1, VK_TO_CHAR=2, VSC_TO_VK_EX=3, VK_TO_VSC_EX=4
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MapVirtualKeyA(code: u32, map_type: u32) -> u32 {
    MapVirtualKeyExW(code, map_type, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MapVirtualKeyW(code: u32, map_type: u32) -> u32 {
    MapVirtualKeyExW(code, map_type, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MapVirtualKeyExA(code: u32, map_type: u32, hkl: usize) -> u32 {
    MapVirtualKeyExW(code, map_type, hkl)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MapVirtualKeyExW(code: u32, map_type: u32, _hkl: usize) -> u32 {
    match map_type {
        0 => {
            let (sc, _) = vk_to_scancode(code);
            sc as u32
        }
        4 => {
            let (sc, ext) = vk_to_scancode(code);
            if ext {
                0xE000 | (sc as u32)
            } else {
                sc as u32
            }
        }
        1 => scancode_to_vk(code, false),
        3 => scancode_to_vk(code, true),
        2 => {
            if (0x30..=0x39).contains(&code) || (0x41..=0x5A).contains(&code) {
                code
            } else {
                match code {
                    0x20 => 0x20,
                    0x0D => 0x0D,
                    0x08 => 0x08,
                    0x09 => 0x09,
                    0x1B => 0x1B,
                    0xBA => b';' as u32,
                    0xBB => b'=' as u32,
                    0xBC => b',' as u32,
                    0xBD => b'-' as u32,
                    0xBE => b'.' as u32,
                    0xBF => b'/' as u32,
                    0xC0 => b'`' as u32,
                    0xDB => b'[' as u32,
                    0xDC => b'\\' as u32,
                    0xDD => b']' as u32,
                    0xDE => b'\'' as u32,
                    _ => 0,
                }
            }
        }
        _ => 0,
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VkKeyScanW(ch: u16) -> i16 {
    if ch >= b'a' as u16 && ch <= b'z' as u16 {
        return (ch - 32) as i16;
    }
    if ch >= b'A' as u16 && ch <= b'Z' as u16 {
        return (0x0100 | ch) as i16;
    }
    if ch >= b'0' as u16 && ch <= b'9' as u16 {
        return ch as i16;
    }
    match ch as u8 {
        b' ' => 0x20,
        b'\r' | b'\n' => 0x0D,
        b'\t' => 0x09,
        b'-' => 0xBD as u16 as i16,
        b'=' => 0xBB as u16 as i16,
        b'[' => 0xDB as u16 as i16,
        b']' => 0xDD as u16 as i16,
        b'\\' => 0xDC as u16 as i16,
        b';' => 0xBA as u16 as i16,
        b'\'' => 0xDE as u16 as i16,
        b',' => 0xBC as u16 as i16,
        b'.' => 0xBE as u16 as i16,
        b'/' => 0xBF as u16 as i16,
        b'`' => 0xC0 as u16 as i16,
        _ => -1,
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VkKeyScanA(ch: u8) -> i16 {
    VkKeyScanW(ch as u16)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VkKeyScanExW(ch: u16, _hkl: usize) -> i16 {
    VkKeyScanW(ch)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VkKeyScanExA(ch: u8, _hkl: usize) -> i16 {
    VkKeyScanW(ch as u16)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ToUnicode(
    w_virt_key: u32,
    w_scan_code: u32,
    lp_key_state: *const u8,
    pwsz_buff: *mut u16,
    cch_buff: i32,
    w_flags: u32,
) -> i32 {
    ToUnicodeEx(w_virt_key, w_scan_code, lp_key_state, pwsz_buff, cch_buff, w_flags, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ToUnicodeEx(
    w_virt_key: u32,
    _w_scan_code: u32,
    lp_key_state: *const u8,
    pwsz_buff: *mut u16,
    cch_buff: i32,
    _w_flags: u32,
    _hkl: usize,
) -> i32 {
    if pwsz_buff.is_null() || cch_buff <= 0 {
        return 0;
    }
    let ch = MapVirtualKeyExW(w_virt_key, 2, 0);
    if ch == 0 {
        return 0;
    }
    let shift = if !lp_key_state.is_null() {
        (*lp_key_state.add(VK_SHIFT as usize) & 0x80) != 0
            || (*lp_key_state.add(0xA0) & 0x80) != 0
            || (*lp_key_state.add(0xA1) & 0x80) != 0
    } else {
        ((*KEY_DOWN.get())[VK_SHIFT as usize] & 0x80) != 0
    };
    let out_ch = if (0x41..=0x5A).contains(&ch) && !shift {
        (ch + 32) as u16
    } else {
        ch as u16
    };
    *pwsz_buff = out_ch;
    if cch_buff > 1 {
        *pwsz_buff.add(1) = 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ToAscii(
    u_virt_key: u32,
    u_scan_code: u32,
    lp_key_state: *const u8,
    lp_char: *mut u16,
    u_flags: u32,
) -> i32 {
    ToAsciiEx(u_virt_key, u_scan_code, lp_key_state, lp_char, u_flags, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ToAsciiEx(
    u_virt_key: u32,
    u_scan_code: u32,
    lp_key_state: *const u8,
    lp_char: *mut u16,
    u_flags: u32,
    hkl: usize,
) -> i32 {
    let mut tmp = [0u16; 2];
    let r = ToUnicodeEx(u_virt_key, u_scan_code, lp_key_state, tmp.as_mut_ptr(), 2, u_flags, hkl);
    if r > 0 && !lp_char.is_null() {
        *lp_char = tmp[0] & 0xFF;
    }
    r
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetKeyNameTextW(lparam: i32, buf: *mut u16, cch: i32) -> i32 {
    if buf.is_null() || cch <= 0 {
        return 0;
    }
    let sc = ((lparam >> 16) & 0xFF) as u32;
    let ext = (lparam & (1 << 24)) != 0;
    let sc_ex = if ext { 0xE000 | sc } else { sc };
    let vk = MapVirtualKeyExW(sc_ex, 3, 0);
    if (0x30..=0x39).contains(&vk) || (0x41..=0x5A).contains(&vk) {
        *buf = vk as u16;
        if cch > 1 {
            *buf.add(1) = 0;
        }
        return 1;
    }
    let name: &[u8] = match vk {
        0x08 => b"Backspace",
        0x09 => b"Tab",
        0x0D => b"Enter",
        0x10 | 0xA0 => b"Shift",
        0xA1 => b"Right Shift",
        0x11 | 0xA2 => b"Ctrl",
        0xA3 => b"Right Ctrl",
        0x12 | 0xA4 => b"Alt",
        0xA5 => b"Right Alt",
        0x14 => b"Caps Lock",
        0x1B => b"Esc",
        0x20 => b"Space",
        0x21 => b"Page Up",
        0x22 => b"Page Down",
        0x23 => b"End",
        0x24 => b"Home",
        0x25 => b"Left",
        0x26 => b"Up",
        0x27 => b"Right",
        0x28 => b"Down",
        0x2D => b"Insert",
        0x2E => b"Delete",
        0x70 => b"F1",
        0x71 => b"F2",
        0x72 => b"F3",
        0x73 => b"F4",
        0x74 => b"F5",
        0x75 => b"F6",
        0x76 => b"F7",
        0x77 => b"F8",
        0x78 => b"F9",
        0x79 => b"F10",
        0x7A => b"F11",
        0x7B => b"F12",
        0xBA => b";",
        0xBB => b"=",
        0xBC => b",",
        0xBD => b"-",
        0xBE => b".",
        0xBF => b"/",
        0xC0 => b"`",
        0xDB => b"[",
        0xDC => b"\\",
        0xDD => b"]",
        0xDE => b"'",
        _ => b"Key",
    };
    let mut n = 0i32;
    while (n as usize) < name.len() && n + 1 < cch {
        *buf.add(n as usize) = name[n as usize] as u16;
        n += 1;
    }
    if n < cch {
        *buf.add(n as usize) = 0;
    }
    n
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetKeyNameTextA(lparam: i32, buf: *mut u8, cch: i32) -> i32 {
    if buf.is_null() || cch <= 0 {
        return 0;
    }
    let mut wbuf = [0u16; 64];
    let cap = cch.min(64);
    let n = GetKeyNameTextW(lparam, wbuf.as_mut_ptr(), cap);
    for i in 0..(n as usize) {
        *buf.add(i) = wbuf[i] as u8;
    }
    if n < cch {
        *buf.add(n as usize) = 0;
    }
    n
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetKeyboardLayout(_tid: u32) -> usize {
    LAYOUT_HKL.load(Ordering::Acquire)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetKeyboardLayoutNameW(buf: *mut u16) -> i32 {
    if buf.is_null() {
        return 0;
    }
    // "00000409"
    let s = b"00000409";
    for i in 0..8 {
        *buf.add(i) = s[i] as u16;
    }
    *buf.add(8) = 0;
    1
}
}

static CUR_DBG_N: AtomicU32 = AtomicU32::new(0);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShowCursor(show: i32) -> i32 {
    let v = if show != 0 {
        CURSOR_SHOW.fetch_add(1, Ordering::AcqRel) + 1
    } else {
        CURSOR_SHOW.fetch_sub(1, Ordering::AcqRel) - 1
    };
    if CUR_DBG_N.fetch_add(1, Ordering::Relaxed) < 32 {
        let mut lb = [0u8; 128];
        let mut p = 0usize;
        p = fmt_u64_to(&mut lb, p, b"[cole_ui][cursor] ShowCursor show=", if show != 0 { 1 } else { 0 });
        p = fmt_u64_to(&mut lb, p, b" cnt_p1000=", (v + 1000).max(0) as u64);
        lb[p] = b'\n';
        p += 1;
        emit_raw_stderr(&lb[..p]);
    }
    let serial = LAST_PTR_SERIAL.load(Ordering::Acquire);
    if serial != 0 {
        apply_wayland_cursor(serial);
    }
    v
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetCursor(cursor: *mut c_void) -> *mut c_void {
    let prev = CURRENT_HCURSOR.swap(cursor as usize, Ordering::AcqRel);
    if CUR_DBG_N.fetch_add(1, Ordering::Relaxed) < 32 {
        let mut lb = [0u8; 128];
        let mut p = 0usize;
        p = fmt_hex_to(&mut lb, p, b"[cole_ui][cursor] SetCursor cur=0x", cursor as usize, 8);
        p = fmt_hex_to(&mut lb, p, b" prev=0x", prev, 8);
        lb[p] = b'\n';
        p += 1;
        emit_raw_stderr(&lb[..p]);
    }
    let serial = LAST_PTR_SERIAL.load(Ordering::Acquire);
    if serial != 0 {
        apply_wayland_cursor(serial);
    }
    prev as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadCursorA(_inst: *mut c_void, name: usize) -> *mut c_void {
    // IDC_* are MAKEINTRESOURCE — devolver token no-null
    if name < 0x10000 {
        (0xC000_1000usize | (name & 0xFFFF)) as *mut c_void
    } else {
        (0xC000_1001usize) as *mut c_void
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadCursorW(_inst: *mut c_void, name: usize) -> *mut c_void {
    LoadCursorA(_inst, name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadCursorFromFileW(_name: *const u16) -> *mut c_void {
    0xC000_1003usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadCursorFromFileA(_name: *const u8) -> *mut c_void {
    0xC000_1003usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DestroyCursor(_c: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ClipCursor(rect: *const i32) -> i32 {
    let _ = rect; // sin constraint compositor aún
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetForegroundWindow(hwnd: *mut c_void) -> i32 {
    if hwnd_idx(hwnd).is_some() {
        ensure_window_activated_sync(hwnd);
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AllowSetForegroundWindow(_pid: u32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFocus(hwnd: *mut c_void) -> *mut c_void {
    let prev = FOCUS_HWND.swap(hwnd as usize, Ordering::AcqRel);
    if !hwnd.is_null() {
        ACTIVE_HWND.store(hwnd as usize, Ordering::Release);
        if prev != hwnd as usize {
            call_wndproc(hwnd, WM_SETFOCUS_, prev, 0);
        }
    }
    prev as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFocus() -> *mut c_void {
    target_input_hwnd()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetActiveWindow() -> *mut c_void {
    GetFocus()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsWindowVisible(hwnd: *mut c_void) -> i32 {
    if let Some(i) = hwnd_idx(hwnd) {
        if (*WINDOWS.get())[i].visible {
            1
        } else {
            0
        }
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsIconic(_hwnd: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ClientToScreen(hwnd: *mut c_void, pt: *mut Point) -> i32 {
    if pt.is_null() {
        return 0;
    }
    if let Some(i) = hwnd_idx(hwnd) {
        let w = &(*WINDOWS.get())[i];
        (*pt).x += w.x;
        (*pt).y += w.y;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ScreenToClient(hwnd: *mut c_void, pt: *mut Point) -> i32 {
    if pt.is_null() {
        return 0;
    }
    if let Some(i) = hwnd_idx(hwnd) {
        let w = &(*WINDOWS.get())[i];
        (*pt).x -= w.x;
        (*pt).y -= w.y;
    }
    1
}
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PtInRect(rect: *const Rect, pt_packed: u64) -> i32 {
    if rect.is_null() {
        return 0;
    }
    let x = (pt_packed & 0xFFFF_FFFF) as i32;
    let y = (pt_packed >> 32) as i32;
    if x >= (*rect).left && x < (*rect).right && y >= (*rect).top && y < (*rect).bottom {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn cole_PtInRect(rect: *const Rect, pt_packed: u64) -> i32 {
    PtInRect(rect, pt_packed)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyRect(dst: *mut Rect, src: *const Rect) -> i32 {
    if dst.is_null() || src.is_null() {
        return 0;
    }
    *dst = *src;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OffsetRect(rect: *mut Rect, dx: i32, dy: i32) -> i32 {
    if rect.is_null() {
        return 0;
    }
    (*rect).left += dx;
    (*rect).right += dx;
    (*rect).top += dy;
    (*rect).bottom += dy;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AdjustWindowRectEx(
    rect: *mut Rect,
    _style: u32,
    _menu: i32,
    _ex: u32,
) -> i32 {
    if rect.is_null() {
        return 0;
    }
    // En Wayland la superficie tiene dimensiones 1:1 con el área cliente (GetWindowRect == GetClientRect).
    // No inflar rect con bordes ficticios: de lo contrario el ciclo WM_SIZE -> ResizeTarget ->
    // AdjustWindowRectEx -> SetWindowPos -> WM_SIZE incrementa el swapchain +16x38 en cada iteración.
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AdjustWindowRectExForDpi(
    rect: *mut Rect,
    _style: u32,
    _menu: i32,
    _ex: u32,
    _dpi: u32,
) -> i32 {
    if rect.is_null() {
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDoubleClickTime() -> u32 {
    500
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCaretBlinkTime() -> u32 {
    530
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemMetrics(index: i32) -> i32 {
    let _ = ensure_wayland();
    let pm = primary_mon();
    let m = &(*MONITORS.get())[pm];
    let vmon = VIRTUAL_MODE_MON.load(Ordering::Acquire);
    let vw = VIRTUAL_MODE_W.load(Ordering::Acquire);
    let vh = VIRTUAL_MODE_H.load(Ordering::Acquire);
    let mw = if vmon == pm && vw > 0 { vw } else { m.w.max(640) };
    let mh = if vmon == pm && vh > 0 { vh } else { m.h.max(360) };
    match index {
        0 => mw,    // SM_CXSCREEN
        1 => mh,    // SM_CYSCREEN
        2 => 16,    // SM_CXVSCROLL
        3 => 16,    // SM_CYHSCROLL
        4 => 0,     // SM_CYCAPTION (0 en Wayland client-side)
        5 | 6 | 7 | 8 | 32 | 33 | 92 => 0, // SM_CXBORDER/CYBORDER/CXDLGFRAME/CXFRAME/CXPADDEDBORDER = 0
        11 | 12 | 13 | 14 => 32, // SM_CXICON / SM_CYICON / SM_CXCURSOR / SM_CYCURSOR
        16 => mw,   // SM_CXFULLSCREEN
        17 => mh,   // SM_CYFULLSCREEN
        19 => 1,    // SM_MOUSEPRESENT (Input.mousePresent en Unity)
        23 => 0,    // SM_SWAPBUTTON
        36 | 37 => 4, // SM_CXDOUBLECLK / SM_CYDOUBLECLK
        43 => 5,    // SM_CMOUSEBUTTONS
        68 | 69 => 4, // SM_CXDRAG / SM_CYDRAG
        75 => 1,    // SM_MOUSEWHEELPRESENT
        76 | 77 | 78 | 79 | 80 => {
            let mons = &*MONITORS.get();
            let mut count = 0i32;
            let mut min_x = i32::MAX;
            let mut min_y = i32::MAX;
            let mut max_x = i32::MIN;
            let mut max_y = i32::MIN;
            for k in 0..MAX_MON {
                if mons[k].used && mons[k].w > 0 && mons[k].h > 0 {
                    count += 1;
                    if mons[k].x < min_x { min_x = mons[k].x; }
                    if mons[k].y < min_y { min_y = mons[k].y; }
                    if mons[k].x + mons[k].w > max_x { max_x = mons[k].x + mons[k].w; }
                    if mons[k].y + mons[k].h > max_y { max_y = mons[k].y + mons[k].h; }
                }
            }
            if count == 0 {
                min_x = 0; min_y = 0; max_x = mw; max_y = mh; count = 1;
            }
            match index {
                76 => min_x,
                77 => min_y,
                78 => (max_x - min_x).max(mw),
                79 => (max_y - min_y).max(mh),
                _ => count,
            }
        }
        82 => 1,    // SM_IMMENABLED
        91 => 1,    // SM_MOUSEHORIZONTALWHEELPRESENT
        94 => 0,    // SM_DIGITIZER: 0 (PC desktop sin touchscreen para no bloquear mouse)
        95 => 0,    // SM_MAXIMUMTOUCHES
        _ => 0,
    }
}
}

// =============================================================================
// Fase C — monitores / display / SystemParametersInfo
// =============================================================================

const MONITOR_DEFAULTTONULL: u32 = 0;
const MONITOR_DEFAULTTOPRIMARY: u32 = 1;
const MONITOR_DEFAULTTONEAREST: u32 = 2;

#[derive(Copy, Clone)]
struct MonitorInfo {
    used: bool,
    wl_output: usize,
    xdg_output: usize,
    has_xdg_pos: bool,
    has_xdg_size: bool,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    refresh_mhz: u32,
    scale: i32,
    primary: bool,
    name: [u8; 32],
}

const MAX_MON: usize = 8;
const EMPTY_MON: MonitorInfo = MonitorInfo {
    used: false,
    wl_output: 0,
    xdg_output: 0,
    has_xdg_pos: false,
    has_xdg_size: false,
    x: 0,
    y: 0,
    w: 0,
    h: 0,
    refresh_mhz: 60_000,
    scale: 1,
    primary: false,
    name: [0; 32],
};
static MONITORS: SyncCell<[MonitorInfo; MAX_MON]> = SyncCell::new([
    MonitorInfo {
        used: true,
        wl_output: 0,
        xdg_output: 0,
        has_xdg_pos: false,
        has_xdg_size: false,
        x: 0,
        y: 0,
        w: 1920,
        h: 1080,
        refresh_mhz: 60_000,
        scale: 1,
        primary: true,
        name: [0; 32],
    },
    EMPTY_MON,
    EMPTY_MON,
    EMPTY_MON,
    EMPTY_MON,
    EMPTY_MON,
    EMPTY_MON,
    EMPTY_MON,
]);

fn hmon_of(i: usize) -> *mut c_void {
    (0xE100_0000usize | i) as *mut c_void
}
fn hmon_idx(h: *mut c_void) -> Option<usize> {
    let v = h as usize;
    if (v & 0xFFFF_0000) != 0xE100_0000 {
        return None;
    }
    let i = v & 0xFFFF;
    if i >= MAX_MON {
        return None;
    }
    unsafe {
        if (*MONITORS.get())[i].used {
            Some(i)
        } else {
            None
        }
    }
}

fn primary_mon() -> usize {
    let m = unsafe { &*MONITORS.get() };
    for i in 0..MAX_MON {
        if m[i].used && m[i].primary {
            return i;
        }
    }
    0
}

fn monitor_from_point(x: i32, y: i32) -> usize {
    let m = unsafe { &*MONITORS.get() };
    for i in 0..MAX_MON {
        if !m[i].used {
            continue;
        }
        if x >= m[i].x && x < m[i].x + m[i].w && y >= m[i].y && y < m[i].y + m[i].h {
            return i;
        }
    }
    primary_mon()
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct MonitorInfoW {
    pub cb_size: u32,
    pub rc_monitor: Rect,
    pub rc_work: Rect,
    pub flags: u32,
    // MONITORINFOEX adds szDevice[32] WCHAR when cb_size large
}

fn set_monitor_display_name(dst: &mut [u8; 32], idx: usize) {
    *dst = [0; 32];
    let prefix = b"\\\\.\\DISPLAY";
    dst[..prefix.len()].copy_from_slice(prefix);
    let num = (idx + 1) as u8;
    dst[prefix.len()] = b'0' + num;
}

fn ensure_monitor_names() {
    unsafe {
        let m = &mut *MONITORS.get();
        for i in 0..MAX_MON {
            if m[i].used && m[i].name[0] == 0 {
                set_monitor_display_name(&mut m[i].name, i);
            }
        }
    }
}

unsafe fn monitor_idx_from_device_w(device: *const u16) -> usize {
    if device.is_null() || *device == 0 {
        return primary_mon();
    }
    ensure_monitor_names();
    let m = &*MONITORS.get();
    for i in 0..MAX_MON {
        if !m[i].used { continue; }
        let mut eq = true;
        for k in 0..32 {
            let a = *device.add(k);
            let b = m[i].name[k] as u16;
            let au = if a >= b'a' as u16 && a <= b'z' as u16 { a - 32 } else { a };
            let bu = if b >= b'a' as u16 && b <= b'z' as u16 { b - 32 } else { b };
            if au != bu {
                eq = false;
                break;
            }
            if b == 0 {
                break;
            }
        }
        if eq {
            return i;
        }
    }
    primary_mon()
}

unsafe fn monitor_idx_from_device_a(device: *const u8) -> usize {
    if device.is_null() || *device == 0 {
        return primary_mon();
    }
    ensure_monitor_names();
    let m = &*MONITORS.get();
    for i in 0..MAX_MON {
        if !m[i].used { continue; }
        let mut eq = true;
        for k in 0..32 {
            let a = *device.add(k);
            let b = m[i].name[k];
            if a.to_ascii_uppercase() != b.to_ascii_uppercase() {
                eq = false;
                break;
            }
            if b == 0 {
                break;
            }
        }
        if eq {
            return i;
        }
    }
    primary_mon()
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumDisplayMonitors(
    _hdc: *mut c_void,
    clip: *const Rect,
    proc: usize,
    data: isize,
) -> i32 {
    crate::log::cole_log("[trace-ui] -> ", "EnumDisplayMonitors");
    ensure_monitor_names();
    if proc == 0 {
        return 0;
    }
    type MonEnumProc =
        cole_sys::cole_winapi_ty!(unsafe fn(hmon: *mut c_void, hdc: *mut c_void, rc: *mut Rect, data: isize) -> i32);
    let f: MonEnumProc = core::mem::transmute(proc);
    let m = &*MONITORS.get();
    for i in 0..MAX_MON {
        if !m[i].used {
            continue;
        }
        let mut rc = Rect {
            left: m[i].x,
            top: m[i].y,
            right: m[i].x + m[i].w,
            bottom: m[i].y + m[i].h,
        };
        if !clip.is_null() {
            // intersección simple: si no solapa, skip
            if rc.right <= (*clip).left
                || rc.left >= (*clip).right
                || rc.bottom <= (*clip).top
                || rc.top >= (*clip).bottom
            {
                continue;
            }
        }
        if f(hmon_of(i), ptr::null_mut(), &mut rc, data) == 0 {
            break;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMonitorInfoW(hmon: *mut c_void, info: *mut MonitorInfoW) -> i32 {
    if info.is_null() {
        return 0;
    }
    ensure_monitor_names();
    let i = hmon_idx(hmon).unwrap_or_else(primary_mon);
    let m = &(*MONITORS.get())[i];
    if !m.used {
        return 0;
    }
    let cb = (*info).cb_size;
    let vmon = VIRTUAL_MODE_MON.load(Ordering::Acquire);
    let vw = VIRTUAL_MODE_W.load(Ordering::Acquire);
    let vh = VIRTUAL_MODE_H.load(Ordering::Acquire);
    let (mw, mh) = if vmon == i && vw > 0 && vh > 0 { (vw, vh) } else { (m.w, m.h) };
    (*info).rc_monitor = Rect {
        left: m.x,
        top: m.y,
        right: m.x + mw,
        bottom: m.y + mh,
    };
    (*info).rc_work = (*info).rc_monitor;
    (*info).flags = if m.primary { 1 } else { 0 }; // MONITORINFOF_PRIMARY
    // MONITORINFOEXW: device name after flags
    if cb as usize >= core::mem::size_of::<MonitorInfoW>() + 32 * 2 {
        let name_ptr = (info as *mut u8).add(core::mem::size_of::<MonitorInfoW>()) as *mut u16;
        for k in 0..31 {
            let c = m.name[k];
            *name_ptr.add(k) = c as u16;
            if c == 0 {
                break;
            }
        }
        *name_ptr.add(31) = 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMonitorInfoA(hmon: *mut c_void, info: *mut MonitorInfoW) -> i32 {
    // misma layout base; nombre EX en ANSI si cb grande
    if info.is_null() {
        return 0;
    }
    ensure_monitor_names();
    let i = hmon_idx(hmon).unwrap_or_else(primary_mon);
    let m = &(*MONITORS.get())[i];
    let vmon = VIRTUAL_MODE_MON.load(Ordering::Acquire);
    let vw = VIRTUAL_MODE_W.load(Ordering::Acquire);
    let vh = VIRTUAL_MODE_H.load(Ordering::Acquire);
    let (mw, mh) = if vmon == i && vw > 0 && vh > 0 { (vw, vh) } else { (m.w, m.h) };
    (*info).rc_monitor = Rect {
        left: m.x,
        top: m.y,
        right: m.x + mw,
        bottom: m.y + mh,
    };
    (*info).rc_work = (*info).rc_monitor;
    (*info).flags = if m.primary { 1 } else { 0 };
    if (*info).cb_size as usize >= core::mem::size_of::<MonitorInfoW>() + 32 {
        let name_ptr = (info as *mut u8).add(core::mem::size_of::<MonitorInfoW>());
        for k in 0..32 {
            *name_ptr.add(k) = m.name[k];
            if m.name[k] == 0 {
                break;
            }
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MonitorFromRect(rect: *const Rect, flags: u32) -> *mut c_void {
    let (cx, cy) = if rect.is_null() {
        (0, 0)
    } else {
        (
            ((*rect).left + (*rect).right) / 2,
            ((*rect).top + (*rect).bottom) / 2,
        )
    };
    let i = monitor_from_point(cx, cy);
    if flags == MONITOR_DEFAULTTONULL {
        let m = &*MONITORS.get();
        if !(cx >= m[i].x && cx < m[i].x + m[i].w && cy >= m[i].y && cy < m[i].y + m[i].h) {
            return ptr::null_mut();
        }
    }
    hmon_of(i)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MonitorFromWindow(hwnd: *mut c_void, flags: u32) -> *mut c_void {
    if let Some(wi) = hwnd_idx(hwnd) {
        return hmon_of(window_monitor_idx(wi));
    }
    if flags == MONITOR_DEFAULTTONULL {
        return ptr::null_mut();
    }
    let _ = MONITOR_DEFAULTTOPRIMARY;
    let _ = MONITOR_DEFAULTTONEAREST;
    hmon_of(primary_mon())
}
}

#[repr(C)]
pub struct DevModeW {
    pub device_name: [u16; 32],
    pub spec_version: u16,
    pub driver_version: u16,
    pub size: u16,
    pub driver_extra: u16,
    pub fields: u32,
    pub position_x: i32,
    pub position_y: i32,
    pub display_orientation: u32,
    pub display_fixed_output: u32,
    pub color: i16,
    pub duplex: i16,
    pub y_resolution: i16,
    pub tt_option: i16,
    pub collate: i16,
    pub form_name: [u16; 32],
    pub log_pixels: u16,
    pub bits_per_pel: u32,
    pub pels_width: u32,
    pub pels_height: u32,
    pub display_flags: u32,
    pub display_frequency: u32,
}

#[repr(C)]
pub struct DevModeA {
    pub device_name: [u8; 32],
    pub spec_version: u16,
    pub driver_version: u16,
    pub size: u16,
    pub driver_extra: u16,
    pub fields: u32,
    pub position_x: i32,
    pub position_y: i32,
    pub display_orientation: u32,
    pub display_fixed_output: u32,
    pub color: i16,
    pub duplex: i16,
    pub y_resolution: i16,
    pub tt_option: i16,
    pub collate: i16,
    pub form_name: [u8; 32],
    pub log_pixels: u16,
    pub bits_per_pel: u32,
    pub pels_width: u32,
    pub pels_height: u32,
    pub display_flags: u32,
    pub display_frequency: u32,
}

fn resolve_display_mode_for_mon(mon_idx: usize, mode_num: u32) -> Option<(u32, u32)> {
    let m = unsafe { &(*MONITORS.get())[mon_idx] };
    let mw = m.w.max(640) as u32;
    let mh = m.h.max(360) as u32;
    if mode_num == 0xFFFFFFFF {
        if VIRTUAL_MODE_MON.load(Ordering::Acquire) == mon_idx {
            let vw = VIRTUAL_MODE_W.load(Ordering::Acquire);
            let vh = VIRTUAL_MODE_H.load(Ordering::Acquire);
            if vw > 0 && vh > 0 {
                return Some((vw as u32, vh as u32));
            }
        }
        return Some((mw, mh));
    }
    if mode_num == 0xFFFFFFFE || mode_num == 0 {
        return Some((mw, mh));
    }
    const CANDIDATES: [(u32, u32); 11] = [
        (3840, 2160),
        (2560, 1440),
        (1920, 1080),
        (1600, 900),
        (1366, 768),
        (1280, 1024),
        (1280, 960),
        (1280, 720),
        (1024, 768),
        (800, 600),
        (640, 480),
    ];
    let mut idx = 1u32;
    for &(cw, ch) in &CANDIDATES {
        if cw <= mw && ch <= mh && !(cw == mw && ch == mh) {
            if idx == mode_num {
                return Some((cw, ch));
            }
            idx += 1;
        }
    }
    None
}

fn fill_devmode_w_for_mon(mon_idx: usize, dm: *mut DevModeW, mode_num: u32) -> i32 {
    if dm.is_null() {
        return 0;
    }
    ensure_monitor_names();
    let m = unsafe { &(*MONITORS.get())[mon_idx] };
    let Some((w, h)) = resolve_display_mode_for_mon(mon_idx, mode_num) else {
        return 0;
    };
    unsafe {
        core::ptr::write_bytes(dm as *mut u8, 0, core::mem::size_of::<DevModeW>());
        (*dm).size = core::mem::size_of::<DevModeW>() as u16;
        (*dm).fields = 0x5C0020; // DM_POSITION|DM_BITSPERPEL|PELSWIDTH|PELSHEIGHT|DISPLAYFREQUENCY
        (*dm).position_x = m.x;
        (*dm).position_y = m.y;
        (*dm).bits_per_pel = 32;
        (*dm).pels_width = w;
        (*dm).pels_height = h;
        let mhz = if m.refresh_mhz >= 24_000 { m.refresh_mhz } else { MONITOR_REFRESH_MHZ.load(Ordering::Relaxed) };
        (*dm).display_frequency = ((mhz + 500) / 1000).max(60);
        for i in 0..31 {
            (*dm).device_name[i] = m.name[i] as u16;
            if m.name[i] == 0 {
                break;
            }
        }
    }
    1
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumDisplaySettingsW(
    device: *const u16,
    mode_num: u32,
    dm: *mut DevModeW,
) -> i32 {
    crate::log::stat_tick(1);
    crate::log::cole_log("[trace-ui] -> ", "EnumDisplaySettingsW");
    let mon_idx = monitor_idx_from_device_w(device);
    fill_devmode_w_for_mon(mon_idx, dm, mode_num)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumDisplaySettingsA(
    device: *const u8,
    mode_num: u32,
    dm: *mut DevModeA,
) -> i32 {
    if dm.is_null() {
        return 0;
    }
    ensure_monitor_names();
    let mon_idx = monitor_idx_from_device_a(device);
    let m = &(*MONITORS.get())[mon_idx];
    let Some((w, h)) = resolve_display_mode_for_mon(mon_idx, mode_num) else {
        return 0;
    };
    core::ptr::write_bytes(dm as *mut u8, 0, core::mem::size_of::<DevModeA>());
    (*dm).size = core::mem::size_of::<DevModeA>() as u16;
    (*dm).fields = 0x5C0020;
    (*dm).position_x = m.x;
    (*dm).position_y = m.y;
    (*dm).bits_per_pel = 32;
    (*dm).pels_width = w;
    (*dm).pels_height = h;
    let mhz = if m.refresh_mhz >= 24_000 { m.refresh_mhz } else { MONITOR_REFRESH_MHZ.load(Ordering::Relaxed) };
    (*dm).display_frequency = ((mhz + 500) / 1000).max(60);
    for i in 0..31 {
        (*dm).device_name[i] = m.name[i];
        if m.name[i] == 0 {
            break;
        }
    }
    1
}
}

#[repr(C)]
pub struct DisplayDeviceA {
    pub cb: u32,
    pub device_name: [u8; 32],
    pub device_string: [u8; 128],
    pub state_flags: u32,
    pub device_id: [u8; 128],
    pub device_key: [u8; 128],
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumDisplaySettingsExW(
    device: *const u16,
    mode_num: u32,
    dm: *mut DevModeW,
    _flags: u32,
) -> i32 {
    EnumDisplaySettingsW(device, mode_num, dm)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumDisplaySettingsExA(
    device: *const u8,
    mode_num: u32,
    dm: *mut DevModeA,
    _flags: u32,
) -> i32 {
    EnumDisplaySettingsA(device, mode_num, dm)
}
}

#[repr(C)]
pub struct DisplayDeviceW {
    pub cb: u32,
    pub device_name: [u16; 32],
    pub device_string: [u16; 128],
    pub state_flags: u32,
    pub device_id: [u16; 128],
    pub device_key: [u16; 128],
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumDisplayDevicesW(
    device: *const u16,
    dev_num: u32,
    info: *mut DisplayDeviceW,
    _flags: u32,
) -> i32 {
    if info.is_null() {
        return 0;
    }
    ensure_monitor_names();
    let is_monitor_query = !device.is_null() && *device != 0;
    let m = &*MONITORS.get();
    let mon_idx = if is_monitor_query {
        if dev_num != 0 {
            return 0;
        }
        monitor_idx_from_device_w(device)
    } else {
        let mut nth = 0u32;
        let mut found = usize::MAX;
        for k in 0..MAX_MON {
            if m[k].used {
                if nth == dev_num {
                    found = k;
                    break;
                }
                nth += 1;
            }
        }
        if found == usize::MAX {
            return 0;
        }
        found
    };
    core::ptr::write_bytes(info as *mut u8, 0, core::mem::size_of::<DisplayDeviceW>());
    (*info).cb = core::mem::size_of::<DisplayDeviceW>() as u32;
    let mut pos = 0usize;
    while pos < 31 && m[mon_idx].name[pos] != 0 {
        (*info).device_name[pos] = m[mon_idx].name[pos] as u16;
        pos += 1;
    }
    if is_monitor_query {
        let suf = b"\\Monitor0";
        for &b in suf {
            if pos >= 31 { break; }
            (*info).device_name[pos] = b as u16;
            pos += 1;
        }
    }
    let s: &[u8] = if is_monitor_query {
        b"Generic PnP Monitor"
    } else {
        b"Cole Wayland Display"
    };
    for i in 0..s.len().min(127) {
        (*info).device_string[i] = s[i] as u16;
    }
    (*info).state_flags = if is_monitor_query {
        0x1 | 0x2 // DISPLAY_DEVICE_ACTIVE | ATTACHED
    } else if m[mon_idx].primary {
        0x1 | 0x4 // ATTACHED_TO_DESKTOP | PRIMARY_DEVICE
    } else {
        0x1 // ATTACHED_TO_DESKTOP
    };
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumDisplayDevicesA(
    device: *const u8,
    dev_num: u32,
    info: *mut DisplayDeviceA,
    _flags: u32,
) -> i32 {
    crate::log::cole_log("[trace-ui] -> ", "EnumDisplayDevicesA");
    if info.is_null() {
        return 0;
    }
    ensure_monitor_names();
    let is_monitor_query = !device.is_null() && *device != 0;
    let m = &*MONITORS.get();
    let mon_idx = if is_monitor_query {
        if dev_num != 0 {
            return 0;
        }
        monitor_idx_from_device_a(device)
    } else {
        let mut nth = 0u32;
        let mut found = usize::MAX;
        for k in 0..MAX_MON {
            if m[k].used {
                if nth == dev_num {
                    found = k;
                    break;
                }
                nth += 1;
            }
        }
        if found == usize::MAX {
            return 0;
        }
        found
    };
    core::ptr::write_bytes(info as *mut u8, 0, core::mem::size_of::<DisplayDeviceA>());
    (*info).cb = core::mem::size_of::<DisplayDeviceA>() as u32;
    let mut pos = 0usize;
    while pos < 31 && m[mon_idx].name[pos] != 0 {
        (*info).device_name[pos] = m[mon_idx].name[pos];
        pos += 1;
    }
    if is_monitor_query {
        let suf = b"\\Monitor0";
        for &b in suf {
            if pos >= 31 { break; }
            (*info).device_name[pos] = b;
            pos += 1;
        }
    }
    let s: &[u8] = if is_monitor_query {
        b"Generic PnP Monitor"
    } else {
        b"Cole Wayland Display"
    };
    for i in 0..s.len().min(127) {
        (*info).device_string[i] = s[i];
    }
    (*info).state_flags = if is_monitor_query {
        0x1 | 0x2
    } else if m[mon_idx].primary {
        0x1 | 0x4
    } else {
        0x1
    };
    1
}
}

// SystemParametersInfoW — subconjunto útil para juegos/Unity
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SystemParametersInfoW(
    action: u32,
    ui_param: u32,
    pv: *mut c_void,
    _fwinini: u32,
) -> i32 {
    // SPI_GETWORKAREA=0x0030, GETMOUSE=0x0003, GETWHEELSCROLLLINES=0x0068
    // GETNONCLIENTMETRICS=0x0029, GETHIGHCONTRAST=0x0042
    // SET/GET FOREGROUNDLOCKTIMEOUT=0x2000/0x2001
    match action {
        0x0030 => {
            // GETWORKAREA → RECT
            if pv.is_null() {
                return 0;
            }
            let m = &(*MONITORS.get())[primary_mon()];
            let r = pv as *mut Rect;
            (*r).left = m.x;
            (*r).top = m.y;
            (*r).right = m.x + m.w;
            (*r).bottom = m.y + m.h;
            1
        }
        0x0068 => {
            // GETWHEELSCROLLLINES
            if !pv.is_null() {
                *(pv as *mut u32) = 3;
            }
            1
        }
        0x0069 => {
            // GETWHEELSCROLLCHARS
            if !pv.is_null() {
                *(pv as *mut u32) = 3;
            }
            1
        }
        0x0010 => {
            // GETSCREENSAVERRUNNING
            if !pv.is_null() {
                *(pv as *mut i32) = 0;
            }
            1
        }
        0x0048 => {
            // GETFONTSMOOTHING
            if !pv.is_null() {
                *(pv as *mut i32) = 1;
            }
            1
        }
        0x2000 | 0x2001 => {
            // FOREGROUNDLOCKTIMEOUT get/set — ignorar
            if action == 0x2000 && !pv.is_null() {
                *(pv as *mut u32) = 0;
            }
            1
        }
        0x101E => {
            // SPI_GETMOUSESPEED
            if !pv.is_null() {
                *(pv as *mut i32) = 10;
            }
            1
        }
        0x0070 => {
            // SPI_GETMOUSEVANISH
            if !pv.is_null() {
                *(pv as *mut i32) = 0;
            }
            1
        }
        _ => {
            let _ = ui_param;
            // éxito optimista para no romper apps que solo consultan
            1
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SystemParametersInfoA(
    action: u32,
    ui_param: u32,
    pv: *mut c_void,
    fwinini: u32,
) -> i32 {
    SystemParametersInfoW(action, ui_param, pv, fwinini)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowPlacement(hwnd: *mut c_void, wp: *mut u8) -> i32 {
    // WINDOWPLACEMENT
    if wp.is_null() {
        return 0;
    }
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    let w = &(*WINDOWS.get())[i];
    // length at offset 0 = 44
    let len = 44u32;
    core::ptr::copy_nonoverlapping(len.to_le_bytes().as_ptr(), wp, 4);
    // flags=0, showCmd=SW_SHOWNORMAL=1
    let show = if WIN_MAXIMIZED[i].load(Ordering::Acquire) != 0 { 3u32 } else if w.visible { 1u32 } else { 0u32 };
    core::ptr::copy_nonoverlapping(show.to_le_bytes().as_ptr(), wp.add(8), 4);
    // rcNormalPosition at offset 28: left top right bottom
    let coords = [w.x, w.y, w.x + w.w, w.y + w.h];
    for (k, v) in coords.iter().enumerate() {
        core::ptr::copy_nonoverlapping(v.to_le_bytes().as_ptr(), wp.add(28 + k * 4), 4);
    }
    1
}
}

// =============================================================================
// Fase E — MessageBox, timers, iconos, diálogos mínimos, clipboard, misc
// =============================================================================

const IDOK: i32 = 1;
const IDCANCEL: i32 = 2;
const IDYES: i32 = 6;
const IDNO: i32 = 7;

fn utf16_to_stdout(prefix: &[u8], s: *const u16) {
    
    unsafe {
        write(2, prefix.as_ptr(), prefix.len());
        if s.is_null() {
            write(2, b"(null)\n".as_ptr(), 7);
            return;
        }
        let mut buf = [0u8; 512];
        let mut i = 0usize;
        while i + 1 < buf.len() {
            let w = *s.add(i);
            if w == 0 {
                break;
            }
            buf[i] = if w < 128 { w as u8 } else { b'?' };
            i += 1;
        }
        write(2, buf.as_ptr(), i);
        write(2, b"\n".as_ptr(), 1);
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MessageBoxW(
    _hwnd: *mut c_void,
    text: *const u16,
    caption: *const u16,
    utype: u32,
) -> i32 {
    crate::log::cole_log("[trace-ui] -> ", "MessageBoxW");
    utf16_to_stdout(b"[MessageBox] ", caption);
    utf16_to_stdout(b"  ", text);
    // MB_YESNO=4, MB_YESNOCANCEL=3, MB_OKCANCEL=1
    let buttons = utype & 0xF;
    if buttons == 4 || buttons == 3 {
        IDYES
    } else if buttons == 1 {
        IDOK
    } else {
        IDOK
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MessageBoxA(
    hwnd: *mut c_void,
    text: *const u8,
    caption: *const u8,
    utype: u32,
) -> i32 {
    crate::log::cole_log("[trace-ui] -> ", "MessageBoxA");
    let mut tw = [0u16; 256];
    let mut cw = [0u16; 128];
    if !text.is_null() {
        let mut i = 0usize;
        while i < 255 {
            let c = *text.add(i);
            if c == 0 {
                break;
            }
            tw[i] = c as u16;
            i += 1;
        }
    }
    if !caption.is_null() {
        let mut i = 0usize;
        while i < 127 {
            let c = *caption.add(i);
            if c == 0 {
                break;
            }
            cw[i] = c as u16;
            i += 1;
        }
    }
    MessageBoxW(hwnd, tw.as_ptr(), cw.as_ptr(), utype)
}
}

// --- Timers ---
const MAX_TIMER: usize = 64;
#[derive(Copy, Clone)]
struct TimerSlot {
    used: bool,
    hwnd_i: usize,
    id: usize,
    elapse_ms: u32,
    due_ms: u64,
    proc: usize, // TIMERPROC or 0 → WM_TIMER
}

static TIMERS: SyncCell<[TimerSlot; MAX_TIMER]> = SyncCell::new([
    TimerSlot {
        used: false,
        hwnd_i: 0,
        id: 0,
        elapse_ms: 0,
        due_ms: 0,
        proc: 0,
    };
    MAX_TIMER
]);

fn now_ms() -> u64 {
    
    let mut ts = [0i64; 2];
    unsafe {
        clock_gettime(1, ts.as_mut_ptr()); // CLOCK_MONOTONIC
    }
    (ts[0] as u64) * 1000 + (ts[1] as u64) / 1_000_000
}

/// Llamar desde Peek/GetMessage para disparar timers
pub unsafe fn cole_ui_fire_timers() {
    let now = now_ms();
    let t = &mut *TIMERS.get();
    for i in 1..MAX_TIMER {
        if !t[i].used {
            continue;
        }
        if now < t[i].due_ms {
            continue;
        }
        t[i].due_ms = now + t[i].elapse_ms as u64;
        let hwnd = if t[i].hwnd_i != 0 {
            hwnd_of(t[i].hwnd_i)
        } else {
            ptr::null_mut()
        };
        if t[i].proc != 0 {
            type TimerProc =
                cole_sys::cole_winapi_ty!(unsafe fn(hwnd: *mut c_void, msg: u32, id: usize, time: u32));
            let f: TimerProc = core::mem::transmute(t[i].proc);
            f(hwnd, WM_TIMER, t[i].id, now as u32);
        } else {
            post_msg(Msg {
                hwnd,
                message: WM_TIMER,
                wparam: t[i].id,
                lparam: 0,
                time: now as u32,
                pt_x: 0,
                pt_y: 0,
            });
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetTimer(
    hwnd: *mut c_void,
    id: usize,
    elapse: u32,
    proc: usize,
) -> usize {
    let hi = hwnd_idx(hwnd).unwrap_or(0);
    let ms = if elapse == 0 { 1 } else { elapse };
    let t = &mut *TIMERS.get();
    // reemplazar mismo id
    for i in 1..MAX_TIMER {
        if t[i].used && t[i].hwnd_i == hi && t[i].id == id {
            t[i].elapse_ms = ms;
            t[i].due_ms = now_ms() + ms as u64;
            t[i].proc = proc;
            return id;
        }
    }
    for i in 1..MAX_TIMER {
        if !t[i].used {
            t[i].used = true;
            t[i].hwnd_i = hi;
            t[i].id = if id == 0 { i } else { id };
            t[i].elapse_ms = ms;
            t[i].due_ms = now_ms() + ms as u64;
            t[i].proc = proc;
            return t[i].id;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn KillTimer(hwnd: *mut c_void, id: usize) -> i32 {
    let hi = hwnd_idx(hwnd).unwrap_or(0);
    let t = &mut *TIMERS.get();
    for i in 1..MAX_TIMER {
        if t[i].used && t[i].id == id && (hi == 0 || t[i].hwnd_i == hi) {
            t[i].used = false;
            return 1;
        }
    }
    0
}
}

// Hook timers into PeekMessageW
// (patch below)

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadIconA(inst: *mut c_void, name: usize) -> *mut c_void {
    let exe_ico = ensure_exe_default_icon();
    if exe_ico != 0 && (!inst.is_null() || name < 0x7F00) {
        return exe_ico as *mut c_void;
    }
    if exe_ico != 0 {
        return exe_ico as *mut c_void;
    }
    if name < 0x10000 {
        (0xC000_2000usize | (name & 0xFFFF)) as *mut c_void
    } else {
        0xC000_2001usize as *mut c_void
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadIconW(inst: *mut c_void, name: usize) -> *mut c_void {
    LoadIconA(inst, name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DestroyIcon(_i: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadImageW(
    inst: *mut c_void,
    name: *const u16,
    typ: u32,
    _cx: i32,
    _cy: i32,
    _fu: u32,
) -> *mut c_void {
    let _ = (inst, name);
    // IMAGE_ICON=1, IMAGE_CURSOR=2, IMAGE_BITMAP=0
    match typ {
        1 => {
            let exe_ico = ensure_exe_default_icon();
            if exe_ico != 0 {
                exe_ico as *mut c_void
            } else {
                0xC000_2002usize as *mut c_void
            }
        }
        2 => 0xC000_1002usize as *mut c_void,
        _ => 0xC000_3000usize as *mut c_void,
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LoadImageA(
    inst: *mut c_void,
    name: *const u8,
    typ: u32,
    cx: i32,
    cy: i32,
    fu: u32,
) -> *mut c_void {
    LoadImageW(inst, name as *const u16, typ, cx, cy, fu)
}
}

// Diálogos mínimos: DialogBoxParam → ejecuta proc con WM_INITDIALOG y EndDialog
static DIALOG_RESULT: AtomicI32 = AtomicI32::new(0);
static DIALOG_ACTIVE: AtomicI32 = AtomicI32::new(0);
static DIALOG_PROC: AtomicUsize = AtomicUsize::new(0);

fn log_w(prefix: &str, w: *const u16) {
    let mut b = [0u8; 256];
    let mut i = 0usize;
    unsafe {
        while !w.is_null() && i < 255 {
            let c = *w.add(i);
            if c == 0 {
                break;
            }
            b[i] = if c < 128 { c as u8 } else { b'?' };
            i += 1;
        }
    }
    if let Ok(t) = core::str::from_utf8(&b[..i]) {
        crate::log::cole_log(prefix, t);
    }
}

fn log_num(prefix: &str, mut v: usize) {
    let mut b = [0u8; 24];
    let mut i = b.len();
    loop {
        i -= 1;
        b[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if let Ok(t) = core::str::from_utf8(&b[i..]) {
        crate::log::cole_log(prefix, t);
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DialogBoxParamW(
    _inst: *mut c_void,
    _tmpl: *const u16,
    parent: *mut c_void,
    proc: usize,
    param: isize,
) -> isize {
    crate::log::cole_log("[trace-ui] -> ", "DialogBoxParamW");
    if (_tmpl as usize) < 0x10000 {
        log_num("[trace-ui]   dialog template id = ", _tmpl as usize);
    } else {
        log_w("[trace-ui]   dialog template = ", _tmpl);
    }
    if proc == 0 {
        return -1;
    }
    DIALOG_ACTIVE.store(1, Ordering::Release);
    DIALOG_RESULT.store(IDOK, Ordering::Release);
    dialog::reset();
    // HWND diálogo sintético
    let hwnd = CreateWindowExW(
        0,
        // class atom 1 if exists else create generic
        {
            // use first registered class name pointer from class 1 if any
            let c = &*CLASSES.get();
            if c[1].used {
                c[1].name.as_ptr()
            } else {
                // register ephemeral
                static EP: [u16; 8] = [
                    b'D' as u16,
                    b'L' as u16,
                    b'G' as u16,
                    0,
                    0,
                    0,
                    0,
                    0,
                ];
                // ensure class
                let mut wc = WndClassW {
                    style: 0,
                    wndproc: DefWindowProcW as *const () as usize,
                    cb_cls: 0,
                    cb_wnd: 0,
                    instance: ptr::null_mut(),
                    icon: ptr::null_mut(),
                    cursor: ptr::null_mut(),
                    background: ptr::null_mut(),
                    menu_name: ptr::null(),
                    class_name: EP.as_ptr(),
                };
                RegisterClassW(&wc);
                EP.as_ptr()
            }
        },
        ptr::null(),
        0x80CF0000u32, // WS_POPUP|CAPTION|SYSMENU rough
        100,
        100,
        dialog::DLG_W,
        200,
        parent,
        ptr::null_mut(),
        ptr::null_mut(),
        ptr::null_mut(),
    );
    type DlgProc =
        cole_sys::cole_winapi_ty!(unsafe fn(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize);
    let f: DlgProc = core::mem::transmute(proc);
    let dlg_idx = hwnd_idx(hwnd).unwrap_or(0);
    if dlg_idx != 0 {
        dialog::DIALOG_IDX.store(dlg_idx, Ordering::Release);
    }
    // WM_INITDIALOG = 0x0110
    f(hwnd, 0x0110, 0, param);
    if dlg_idx != 0 {
        // la app ya puso sus textos (SetDlgItemTextW): ajustar tamaño y dibujar
        dialog::fit_window(dlg_idx);
        dialog::redraw(dlg_idx);
    }
    ShowWindow(hwnd, SW_SHOW);
    // mini loop until EndDialog
    let mut msg = Msg {
        hwnd: ptr::null_mut(),
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt_x: 0,
        pt_y: 0,
    };
    while DIALOG_ACTIVE.load(Ordering::Acquire) != 0 {
        if GetMessageW(&mut msg, ptr::null_mut(), 0, 0) == 0 {
            break;
        }
        if dlg_idx != 0 && dialog::handle_msg(hwnd, dlg_idx, &msg, proc) {
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    dialog::DIALOG_IDX.store(0, Ordering::Release);
    DestroyWindow(hwnd);
    DIALOG_RESULT.load(Ordering::Acquire) as isize
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EndDialog(hwnd: *mut c_void, result: isize) -> i32 {
    DIALOG_RESULT.store(result as i32, Ordering::Release);
    DIALOG_ACTIVE.store(0, Ordering::Release);
    let _ = hwnd;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDlgItemTextW(
    _hwnd: *mut c_void,
    _id: i32,
    text: *const u16,
) -> i32 {
    log_num("[trace-ui] SetDlgItemTextW id = ", _id as u32 as usize);
    log_w("[trace-ui] SetDlgItemTextW text = ", text);
    dialog::set_item_text(_id, text);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDlgItemTextA(
    hwnd: *mut c_void,
    id: i32,
    text: *const u8,
) -> i32 {
    let mut w = [0u16; 256];
    if !text.is_null() {
        let mut i = 0usize;
        while i < 255 {
            let c = *text.add(i);
            if c == 0 {
                break;
            }
            w[i] = c as u16;
            i += 1;
        }
    }
    SetDlgItemTextW(hwnd, id, w.as_ptr())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SendDlgItemMessageW(
    hwnd: *mut c_void,
    _id: i32,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    SendMessageW(hwnd, msg, wp, lp)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SendDlgItemMessageA(
    hwnd: *mut c_void,
    id: i32,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    SendDlgItemMessageW(hwnd, id, msg, wp, lp)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDlgItem(hwnd: *mut c_void, _id: i32) -> *mut c_void {
    hwnd
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDialogParamW(
    _inst: *mut c_void,
    _tmpl: *const u16,
    parent: *mut c_void,
    proc: usize,
    param: isize,
) -> *mut c_void {
    crate::log::cole_log("[trace-ui] -> ", "CreateDialogParamW");
    DIALOG_ACTIVE.store(1, Ordering::Release);
    DIALOG_PROC.store(proc, Ordering::Release);
    dialog::reset();
    static EP_MODELESS: [u16; 8] = [
        b'D' as u16,
        b'L' as u16,
        b'G' as u16,
        0, 0, 0, 0, 0,
    ];
    if find_class(EP_MODELESS.as_ptr()).is_none() {
        let wc = WndClassW {
            style: 0,
            wndproc: DefWindowProcW as *const () as usize,
            cb_cls: 0,
            cb_wnd: 0,
            instance: ptr::null_mut(),
            icon: ptr::null_mut(),
            cursor: ptr::null_mut(),
            background: ptr::null_mut(),
            menu_name: ptr::null(),
            class_name: EP_MODELESS.as_ptr(),
        };
        RegisterClassW(&wc);
    }
    let prev_rw = RENDER_WIN_IDX.load(Ordering::Acquire);
    let hwnd = CreateWindowExW(
        0,
        EP_MODELESS.as_ptr(),
        ptr::null(),
        0x00CF0000u32,
        100,
        100,
        200,
        120,
        parent,
        ptr::null_mut(),
        ptr::null_mut(),
        ptr::null_mut(),
    );
    if prev_rw == 0 {
        RENDER_WIN_IDX.store(0, Ordering::Release);
    }
    let dlg_idx = hwnd_idx(hwnd).unwrap_or(0);
    if dlg_idx != 0 {
        dialog::DIALOG_IDX.store(dlg_idx, Ordering::Release);
        (*WINDOWS.get())[dlg_idx].w = dialog::DLG_W;
        (*WINDOWS.get())[dlg_idx].h = 200;
    }
    if proc != 0 {
        type DlgProc =
            cole_sys::cole_winapi_ty!(unsafe fn(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize);
        let f: DlgProc = core::mem::transmute(proc);
        f(hwnd, 0x0110, 0, param);
    }
    if dlg_idx != 0 {
        dialog::fit_window(dlg_idx);
    }
    hwnd
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDialogParamA(
    inst: *mut c_void,
    tmpl: *const u8,
    parent: *mut c_void,
    proc: usize,
    param: isize,
) -> *mut c_void {
    CreateDialogParamW(inst, tmpl as *const u16, parent, proc, param)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDialogIndirectParamW(
    inst: *mut c_void,
    tmpl: *const c_void,
    parent: *mut c_void,
    proc: usize,
    param: isize,
) -> *mut c_void {
    CreateDialogParamW(inst, tmpl as *const u16, parent, proc, param)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDialogIndirectParamA(
    inst: *mut c_void,
    tmpl: *const c_void,
    parent: *mut c_void,
    proc: usize,
    param: isize,
) -> *mut c_void {
    CreateDialogParamW(inst, tmpl as *const u16, parent, proc, param)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsDialogMessageW(h_dlg: *mut c_void, lp_msg: *const Msg) -> i32 {
    if h_dlg.is_null() || lp_msg.is_null() {
        return 0;
    }
    let m = *lp_msg;
    if m.hwnd != h_dlg && !m.hwnd.is_null() {
        return 0;
    }
    let dlg_idx = hwnd_idx(h_dlg).unwrap_or(0);
    let proc = DIALOG_PROC.load(Ordering::Acquire);
    if dlg_idx != 0 && proc != 0 {
        if dialog::handle_msg(h_dlg, dlg_idx, &m, proc) {
            return 1;
        }
        type DlgProc =
            cole_sys::cole_winapi_ty!(unsafe fn(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize);
        let f: DlgProc = core::mem::transmute(proc);
        f(h_dlg, m.message, m.wparam, m.lparam);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsDialogMessageA(h_dlg: *mut c_void, lp_msg: *const Msg) -> i32 {
    IsDialogMessageW(h_dlg, lp_msg)
}
}

// Clipboard en memoria de proceso
static CLIP_OPEN: AtomicI32 = AtomicI32::new(0);
static CLIP_SEQ: AtomicU32 = AtomicU32::new(0);
const CLIP_MAX: usize = 65536;
static CLIP_DATA: SyncCell<[u8; CLIP_MAX]> = SyncCell::new([0u8; CLIP_MAX]);
static CLIP_LEN: AtomicU32 = AtomicU32::new(0);
static CLIP_FMT: AtomicU32 = AtomicU32::new(0);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenClipboard(_hwnd: *mut c_void) -> i32 {
    if CLIP_OPEN.swap(1, Ordering::AcqRel) != 0 {
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CloseClipboard() -> i32 {
    CLIP_OPEN.store(0, Ordering::Release);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EmptyClipboard() -> i32 {
    CLIP_LEN.store(0, Ordering::Release);
    CLIP_FMT.store(0, Ordering::Release);
    CLIP_SEQ.fetch_add(1, Ordering::AcqRel);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetClipboardData(fmt: u32, mem: *mut c_void) -> *mut c_void {
    // CF_UNICODETEXT=13, CF_TEXT=1 — copiamos como blob opaco si es puntero a bytes con size desconocido
    CLIP_FMT.store(fmt, Ordering::Release);
    if mem.is_null() {
        return ptr::null_mut();
    }
    // asumir cadena UTF-16 terminada en 0 para CF_UNICODETEXT
    if fmt == 13 {
        let mut n = 0usize;
        let p = mem as *const u16;
        while n < CLIP_MAX / 2 - 1 {
            let w = *p.add(n);
            // store little-endian bytes
            let b = w.to_le_bytes();
            (*CLIP_DATA.get())[n * 2] = b[0];
            (*CLIP_DATA.get())[n * 2 + 1] = b[1];
            n += 1;
            if w == 0 {
                break;
            }
        }
        CLIP_LEN.store((n * 2) as u32, Ordering::Release);
    } else if fmt == 1 {
        let mut n = 0usize;
        let p = mem as *const u8;
        while n < CLIP_MAX - 1 {
            let c = *p.add(n);
            (*CLIP_DATA.get())[n] = c;
            n += 1;
            if c == 0 {
                break;
            }
        }
        CLIP_LEN.store(n as u32, Ordering::Release);
    }
    CLIP_SEQ.fetch_add(1, Ordering::AcqRel);
    mem
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClipboardData(fmt: u32) -> *mut c_void {
    if CLIP_FMT.load(Ordering::Acquire) != fmt {
        return ptr::null_mut();
    }
    // devolver puntero al buffer interno (válido hasta Empty)
    (*CLIP_DATA.get()).as_mut_ptr() as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsClipboardFormatAvailable(fmt: u32) -> i32 {
    if CLIP_FMT.load(Ordering::Acquire) == fmt && CLIP_LEN.load(Ordering::Acquire) > 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterWindowMessageA(name: *const u8) -> u32 {
    // hash simple → rango 0xC000-0xFFFF
    let mut h: u32 = 0xC000;
    if !name.is_null() {
        let mut i = 0usize;
        while i < 128 {
            let c = *name.add(i);
            if c == 0 {
                break;
            }
            h = h.wrapping_mul(16777619) ^ (c as u32);
            i += 1;
        }
    }
    0xC000 | (h & 0x3FFF)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterWindowMessageW(name: *const u16) -> u32 {
    let mut a = [0u8; 128];
    if !name.is_null() {
        let mut i = 0usize;
        while i < 127 {
            let w = *name.add(i);
            if w == 0 {
                break;
            }
            a[i] = w as u8;
            i += 1;
        }
    }
    RegisterWindowMessageA(a.as_ptr())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SendMessageTimeoutA(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
    _flags: u32,
    _timeout: u32,
    result: *mut usize,
) -> isize {
    let r = SendMessageA(hwnd, msg, wp, lp) as usize;
    if !result.is_null() {
        *result = r;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SendMessageTimeoutW(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
    _flags: u32,
    _timeout: u32,
    result: *mut usize,
) -> isize {
    let r = SendMessageW(hwnd, msg, wp, lp) as usize;
    if !result.is_null() {
        *result = r;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindow(hwnd: *mut c_void, cmd: u32) -> *mut c_void {
    const GW_HWNDFIRST: u32 = 0;
    const GW_HWNDLAST: u32 = 1;
    const GW_HWNDNEXT: u32 = 2;
    const GW_HWNDPREV: u32 = 3;
    const GW_OWNER: u32 = 4;
    const GW_CHILD: u32 = 5;
    const GW_ENABLEDPOPUP: u32 = 6;

    let Some(cur) = hwnd_idx(hwnd) else {
        return ptr::null_mut();
    };
    let wins = &*WINDOWS.get();
    let target_parent = wins[cur].parent;

    match cmd {
        GW_OWNER => {
            if target_parent != 0 && target_parent < MAX_HWND && wins[target_parent].used {
                hwnd_of(target_parent)
            } else {
                ptr::null_mut()
            }
        }
        GW_CHILD => {
            for j in 1..MAX_HWND {
                if wins[j].used && wins[j].parent == cur {
                    return hwnd_of(j);
                }
            }
            ptr::null_mut()
        }
        GW_HWNDFIRST => {
            for j in 1..MAX_HWND {
                if wins[j].used && wins[j].parent == target_parent {
                    return hwnd_of(j);
                }
            }
            ptr::null_mut()
        }
        GW_HWNDLAST => {
            for j in (1..MAX_HWND).rev() {
                if wins[j].used && wins[j].parent == target_parent {
                    return hwnd_of(j);
                }
            }
            ptr::null_mut()
        }
        GW_HWNDNEXT => {
            for j in (cur + 1)..MAX_HWND {
                if wins[j].used && wins[j].parent == target_parent {
                    return hwnd_of(j);
                }
            }
            ptr::null_mut()
        }
        GW_HWNDPREV => {
            for j in (1..cur).rev() {
                if wins[j].used && wins[j].parent == target_parent {
                    return hwnd_of(j);
                }
            }
            ptr::null_mut()
        }
        GW_ENABLEDPOPUP => {
            for j in 1..MAX_HWND {
                if wins[j].used && wins[j].visible && wins[j].parent == cur {
                    return hwnd_of(j);
                }
            }
            ptr::null_mut()
        }
        _ => ptr::null_mut(),
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ValidateRect(_hwnd: *mut c_void, _rect: *const Rect) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InvalidateRect(
    hwnd: *mut c_void,
    _rect: *const Rect,
    _erase: i32,
) -> i32 {
    if hwnd_idx(hwnd).is_some() {
        post_msg(Msg {
            hwnd,
            message: WM_PAINT,
            wparam: 0,
            lparam: 0,
            time: 0,
            pt_x: 0,
            pt_y: 0,
        });
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DragDetect(_hwnd: *mut c_void, _pt: Point) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterDeviceNotificationW(
    _recipient: *mut c_void,
    _filter: *mut c_void,
    _flags: u32,
) -> *mut c_void {
    0xC000_4000usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnregisterDeviceNotification(_handle: *mut c_void) -> i32 {
    1
}
}

// Station / desktop tokens
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcessWindowStation() -> *mut c_void {
    0xC000_5000usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetThreadDesktop(_tid: u32) -> *mut c_void {
    0xC000_5001usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserObjectInformationW(
    _obj: *mut c_void,
    index: i32,
    info: *mut c_void,
    len: u32,
    needed: *mut u32,
) -> i32 {
    // UOI_NAME=2
    let n = b"WinSta0";
    let _ = index;
    let bytes = (n.len() + 1) * 2;
    if !needed.is_null() {
        *needed = bytes as u32;
    }
    if info.is_null() || (len as usize) < bytes {
        set_last_error(122);
        return 0;
    }
    let p = info as *mut u16;
    for i in 0..n.len() {
        *p.add(i) = n[i] as u16;
    }
    *p.add(n.len()) = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserObjectInformationA(
    obj: *mut c_void,
    index: i32,
    info: *mut c_void,
    len: u32,
    needed: *mut u32,
) -> i32 {
    let n = b"WinSta0";
    if !needed.is_null() {
        *needed = (n.len() + 1) as u32;
    }
    if info.is_null() || (len as usize) < n.len() + 1 {
        set_last_error(122);
        return 0;
    }
    let _ = (obj, index);
    core::ptr::copy_nonoverlapping(n.as_ptr(), info as *mut u8, n.len());
    *(info as *mut u8).add(n.len()) = 0;
    1
}
}

// Raw Input real (Mouse 0x10001 + Teclado 0x10002 + cola circular WM_INPUT)
#[unsafe(no_mangle)]
static RID_API_DBG_N: AtomicU32 = AtomicU32::new(0);
static RAWBUF_DBG_N: AtomicU32 = AtomicU32::new(0);
static GCP_DBG_N: AtomicU32 = AtomicU32::new(0);

cole_sys::cole_winapi! {
pub unsafe fn GetRawInputDeviceList(
    list: *mut c_void,
    num: *mut u32,
    size: u32,
) -> u32 {
    if RID_API_DBG_N.fetch_add(1, Ordering::Relaxed) < 32 {
        let mut lb = [0u8; 128];
        let mut p = 0usize;
        p = fmt_u64_to(&mut lb, p, b"[cole_ui][rid-list] list_nn=", if list.is_null() { 0 } else { 1 });
        p = fmt_u64_to(&mut lb, p, b" sz=", size as u64);
        lb[p] = b'\n';
        p += 1;
        emit_raw_stderr(&lb[..p]);
    }
    if num.is_null() {
        return 0xFFFFFFFF;
    }
    // RAWINPUTDEVICELIST en x64: { HANDLE hDevice (8 bytes); DWORD dwType (4 bytes); _pad (4 bytes) } = 16 bytes
    if list.is_null() {
        *num = 2;
        return 0;
    }
    let min_sz: u32 = if core::mem::size_of::<usize>() == 8 { 16 } else { 8 };
    let type_off: usize = core::mem::size_of::<usize>();
    if *num < 2 || size < min_sz {
        *num = 2;
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0xFFFFFFFF;
    }
    let p = list as *mut u8;
    // Device 0: Mouse (hDevice = 0x10001, dwType = 0 RIM_TYPEMOUSE)
    core::ptr::write_unaligned(p as *mut usize, 0x10001usize);
    core::ptr::write_unaligned(p.add(type_off) as *mut u32, 0u32);
    if size >= 16 { core::ptr::write_unaligned(p.add(12) as *mut u32, 0u32); }
    // Device 1: Keyboard (hDevice = 0x10002, dwType = 1 RIM_TYPEKEYBOARD)
    let p1 = p.add(size as usize);
    core::ptr::write_unaligned(p1 as *mut usize, 0x10002usize);
    core::ptr::write_unaligned(p1.add(type_off) as *mut u32, 1u32);
    if size >= 16 { core::ptr::write_unaligned(p1.add(12) as *mut u32, 0u32); }
    *num = 2;
    2
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterRawInputDevices(
    devs: *const c_void,
    num: u32,
    size: u32,
) -> i32 {
    let min_rid_sz: u32 = if core::mem::size_of::<usize>() == 8 { 16 } else { 12 };
    if !devs.is_null() && num > 0 && size >= min_rid_sz {
        let base = devs as *const u8;
        for i in 0..(num as usize) {
            let entry = base.add(i * (size as usize));
            let usage_page = core::ptr::read_unaligned(entry as *const u16);
            let usage = core::ptr::read_unaligned(entry.add(2) as *const u16);
            let flags = core::ptr::read_unaligned(entry.add(4) as *const u32);
            let hwnd_target = core::ptr::read_unaligned(entry.add(8) as *const usize);
            {
                let mut lb = [0u8; 160];
                let mut lp = 0usize;
                lp = fmt_u64_to(&mut lb, lp, b"[cole_ui][raw-reg] page=", usage_page as u64);
                lp = fmt_u64_to(&mut lb, lp, b" usage=", usage as u64);
                lp = fmt_hex_to(&mut lb, lp, b" flags=0x", flags as usize, 8);
                lp = fmt_hex_to(&mut lb, lp, b" hwnd=0x", hwnd_target, 8);
                lb[lp] = b'\n';
                lp += 1;
                emit_raw_stderr(&lb[..lp]);
            }
            let remove = (flags & 0x0000_0001) != 0; // RIDEV_REMOVE
            if usage_page == 1 && usage == 2 {
                RAW_MOUSE_REG.store(if remove { 0 } else { 1 }, Ordering::Release);
                RAW_MOUSE_HWND.store(if remove { 0 } else { hwnd_target }, Ordering::Release);
            } else if usage_page == 1 && usage == 6 {
                RAW_KB_REG.store(if remove { 0 } else { 1 }, Ordering::Release);
                RAW_KB_HWND.store(if remove { 0 } else { hwnd_target }, Ordering::Release);
            }
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetRegisteredRawInputDevices(
    devs: *mut c_void,
    num: *mut u32,
    size: u32,
) -> u32 {
    if num.is_null() {
        set_last_error(87);
        return 0xFFFFFFFF;
    }
    let has_mouse = RAW_MOUSE_REG.load(Ordering::Acquire) != 0;
    let has_kb = RAW_KB_REG.load(Ordering::Acquire) != 0;
    let total = (has_mouse as u32) + (has_kb as u32);
    if devs.is_null() {
        *num = total;
        return 0;
    }
    let min_rid_sz: u32 = if core::mem::size_of::<usize>() == 8 { 16 } else { 12 };
    if *num < total || size < min_rid_sz {
        *num = total;
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0xFFFFFFFF;
    }
    let mut written = 0u32;
    let base = devs as *mut u8;
    if has_mouse {
        let p = base.add((written as usize) * (size as usize));
        core::ptr::write_unaligned(p as *mut u16, 1u16); // HID_USAGE_PAGE_GENERIC
        core::ptr::write_unaligned(p.add(2) as *mut u16, 2u16); // HID_USAGE_GENERIC_MOUSE
        core::ptr::write_unaligned(p.add(4) as *mut u32, 0u32);
        core::ptr::write_unaligned(p.add(8) as *mut usize, RAW_MOUSE_HWND.load(Ordering::Acquire));
        written += 1;
    }
    if has_kb {
        let p = base.add((written as usize) * (size as usize));
        core::ptr::write_unaligned(p as *mut u16, 1u16);
        core::ptr::write_unaligned(p.add(2) as *mut u16, 6u16); // HID_USAGE_GENERIC_KEYBOARD
        core::ptr::write_unaligned(p.add(4) as *mut u32, 0u32);
        core::ptr::write_unaligned(p.add(8) as *mut usize, RAW_KB_HWND.load(Ordering::Acquire));
        written += 1;
    }
    *num = written;
    written
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetRawInputDeviceInfoW(
    device: *mut c_void,
    cmd: u32,
    data: *mut c_void,
    size: *mut u32,
) -> u32 {
    if RID_API_DBG_N.fetch_add(1, Ordering::Relaxed) < 32 {
        let mut lb = [0u8; 160];
        let mut p = 0usize;
        p = fmt_hex_to(&mut lb, p, b"[cole_ui][rid-info] dev=0x", device as usize, 6);
        p = fmt_hex_to(&mut lb, p, b" cmd=0x", cmd as usize, 8);
        p = fmt_u64_to(&mut lb, p, b" data_nn=", if data.is_null() { 0 } else { 1 });
        lb[p] = b'\n';
        p += 1;
        emit_raw_stderr(&lb[..p]);
    }
    if size.is_null() {
        return 0xFFFFFFFF;
    }
    let is_kb = (device as usize) == 0x10002;
    match cmd {
        0x2000_0007 => {
            // RIDI_DEVICENAME (en caracteres UTF-16)
            let name: &[u8] = if is_kb {
                b"\\\\?\\HID#VID_045E&PID_0750#1\0"
            } else {
                b"\\\\?\\HID#VID_045E&PID_0040#1\0"
            };
            let len = name.len() as u32;
            if data.is_null() {
                *size = len;
                return 0;
            }
            if *size < len {
                *size = len;
                return 0xFFFFFFFF;
            }
            let dst = data as *mut u16;
            for (k, &b) in name.iter().enumerate() {
                *dst.add(k) = b as u16;
            }
            *size = len;
            len
        }
        0x2000_000b => {
            // RIDI_DEVICEINFO (sizeof(RID_DEVICE_INFO) = 32 bytes)
            let need = 32u32;
            if data.is_null() {
                *size = need;
                return 0;
            }
            if *size < need {
                *size = need;
                return 0xFFFFFFFF;
            }
            let dst = data as *mut u32;
            core::ptr::write_bytes(dst as *mut u8, 0, 32);
            *dst.add(0) = 32; // cbSize
            if is_kb {
                *dst.add(1) = 1; // RIM_TYPEKEYBOARD
                *dst.add(2) = 81; // dwType
                *dst.add(3) = 0; // dwSubType
                *dst.add(4) = 1; // dwKeyboardMode
                *dst.add(5) = 12; // dwNumberOfFunctionKeys
                *dst.add(6) = 3; // dwNumberOfIndicators
                *dst.add(7) = 104; // dwNumberOfKeysTotal
            } else {
                *dst.add(1) = 0; // RIM_TYPEMOUSE
                *dst.add(2) = 2; // dwId = MOUSE_HID_HARDWARE
                *dst.add(3) = 5; // dwNumberOfButtons
                *dst.add(4) = 100; // dwSampleRate
                *dst.add(5) = 0; // fHasHorizontalWheel
            }
            *size = need;
            need
        }
        _ => {
            *size = 0;
            0
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetRawInputDeviceInfoA(
    device: *mut c_void,
    cmd: u32,
    data: *mut c_void,
    size: *mut u32,
) -> u32 {
    if cmd == 0x2000_0007 {
        if size.is_null() {
            return 0xFFFFFFFF;
        }
        let is_kb = (device as usize) == 0x10002;
        let name: &[u8] = if is_kb {
            b"\\\\?\\HID#VID_045E&PID_0750#1\0"
        } else {
            b"\\\\?\\HID#VID_045E&PID_0040#1\0"
        };
        let len = name.len() as u32;
        if data.is_null() {
            *size = len;
            return 0;
        }
        if *size < len {
            *size = len;
            return 0xFFFFFFFF;
        }
        core::ptr::copy_nonoverlapping(name.as_ptr(), data as *mut u8, name.len());
        *size = len;
        return len;
    }
    GetRawInputDeviceInfoW(device, cmd, data, size)
}
}

static RAWDAT_DBG_N: AtomicU32 = AtomicU32::new(0);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetRawInputData(
    raw: *mut c_void,
    cmd: u32,
    data: *mut c_void,
    size: *mut u32,
    _header: u32,
) -> u32 {
    DIAG_RAWD_N.fetch_add(1, Ordering::Relaxed);
    if size.is_null() {
        set_last_error(87);
        return 0xFFFFFFFF;
    }
    let slot = (raw as usize) & 0xFF;
    let pkt = &(*RAW_PACKETS.get())[slot];
    let mut pkt_sz = u32::from_ne_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if pkt_sz == 0 || pkt_sz > 48 {
        pkt_sz = 48;
    }
    // RID_HEADER = 0x10000005 (24 bytes en x64), RID_INPUT = 0x10000003 (pkt_sz bytes)
    let need = if cmd == 0x1000_0005 { 24u32 } else { pkt_sz };
    if data.is_null() {
        *size = need;
        return 0;
    }
    let size_in = *size;
    if size_in < need {
        *size = need;
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0xFFFFFFFF;
    }
    core::ptr::copy_nonoverlapping(pkt.as_ptr(), data as *mut u8, need as usize);
    if size_in >= 48 && (need as usize) < 48 {
        core::ptr::write_bytes((data as *mut u8).add(need as usize), 0, 48 - (need as usize));
    }
    *size = need;
    let dw_type = u32::from_ne_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    if dw_type == 1 && RAWDAT_DBG_N.fetch_add(1, Ordering::Relaxed) < 32 {
        let sc = u16::from_ne_bytes([pkt[24], pkt[25]]);
        let fl = u16::from_ne_bytes([pkt[26], pkt[27]]);
        let vk = u16::from_ne_bytes([pkt[30], pkt[31]]);
        let mut lb = [0u8; 160];
        let mut p = 0usize;
        p = fmt_u64_to(&mut lb, p, b"[cole_ui][raw-kb] size_in=", size_in as u64);
        p = fmt_u64_to(&mut lb, p, b" need=", need as u64);
        p = fmt_hex_to(&mut lb, p, b" vk=0x", vk as usize, 2);
        p = fmt_hex_to(&mut lb, p, b" sc=0x", sc as usize, 2);
        p = fmt_hex_to(&mut lb, p, b" flags=0x", fl as usize, 2);
        lb[p] = b'\n';
        p += 1;
        emit_raw_stderr(&lb[..p]);
    } else if dw_type == 0 {
        let btn_fl = u16::from_ne_bytes([pkt[28], pkt[29]]);
        if btn_fl != 0 && RAWDAT_DBG_N.fetch_add(1, Ordering::Relaxed) < 32 {
            let mut lb = [0u8; 160];
            let mut p = 0usize;
            p = fmt_u64_to(&mut lb, p, b"[cole_ui][raw-ms] size_in=", size_in as u64);
            p = fmt_u64_to(&mut lb, p, b" need=", need as u64);
            p = fmt_hex_to(&mut lb, p, b" btn_flags=0x", btn_fl as usize, 4);
            lb[p] = b'\n';
            p += 1;
            emit_raw_stderr(&lb[..p]);
        }
    }
    need
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetRawInputBuffer(
    data: *mut c_void,
    size: *mut u32,
    _size_header: u32,
) -> u32 {
    DIAG_RAWB_N.fetch_add(1, Ordering::Relaxed);
    diag_input_tick();
    cole_ui_pump();
    if size.is_null() {
        set_last_error(87);
        return 0xFFFFFFFF;
    }
    // Si data == NULL, reportar el tamano requerido (48 bytes = sizeof(RAWINPUT) en x64)
    if data.is_null() {
        let has_any = fetch_msg(ptr::null_mut(), WM_INPUT_, WM_INPUT_, false).is_some();
        *size = if has_any { 48 } else { 0 };
        return 0;
    }
    let cap = *size as usize;
    let mut off = 0usize;
    let mut count = 0u32;
    while off + 48 <= cap {
        let Some(m) = fetch_msg(ptr::null_mut(), WM_INPUT_, WM_INPUT_, true) else {
            break;
        };
        let slot = (m.lparam as usize) & 0xFF;
        let pkt = &(*RAW_PACKETS.get())[slot];
        let mut pkt_sz = u32::from_ne_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) as usize;
        if pkt_sz < 24 || pkt_sz > 48 {
            pkt_sz = 48;
        }
        // Alinear a 8 bytes (QWORD) como exige NEXTRAWINPUTBLOCK en x64
        let aligned = (pkt_sz + 7) & !7;
        if off + aligned > cap {
            if count == 0 {
                *size = aligned as u32;
                set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
                return 0xFFFFFFFF;
            }
            break;
        }
        let dst_p = (data as *mut u8).add(off);
        core::ptr::copy_nonoverlapping(pkt.as_ptr(), dst_p, pkt_sz);
        if aligned > pkt_sz {
            core::ptr::write_bytes(dst_p.add(pkt_sz), 0, aligned - pkt_sz);
        }
        // Actualizar dwSize al tamano alineado para que NEXTRAWINPUTBLOCK avance exacto
        core::ptr::write_unaligned(dst_p.add(4) as *mut u32, aligned as u32);
        off += aligned;
        count += 1;
    }
    if RAWBUF_DBG_N.fetch_add(1, Ordering::Relaxed) < 16 {
        let mut lb = [0u8; 128];
        let mut p = 0usize;
        p = fmt_u64_to(&mut lb, p, b"[cole_ui][raw-buf] count=", count as u64);
        p = fmt_u64_to(&mut lb, p, b" bytes=", off as u64);
        p = fmt_u64_to(&mut lb, p, b" cap=", cap as u64);
        lb[p] = b'\n';
        p += 1;
        emit_raw_stderr(&lb[..p]);
    }
    count
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DefRawInputProc(
    _pa_raw_input: *const *mut c_void,
    _n_input: i32,
    _cb_size_header: u32,
) -> isize {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MsgWaitForMultipleObjects(
    count: u32,
    _handles: *const *mut c_void,
    _wait_all: i32,
    ms: u32,
    _wake: u32,
) -> u32 {
    let mut msg = Msg {
        hwnd: ptr::null_mut(),
        message: 0,
        wparam: 0,
        lparam: 0,
        time: 0,
        pt_x: 0,
        pt_y: 0,
    };
    cole_ui_fire_timers();
    if PeekMessageW(&mut msg, ptr::null_mut(), 0, 0, 0) != 0 {
        return count; // WAIT_OBJECT_0 + count indica que hay mensajes en la cola
    }
    
    type WaitMultiFn = cole_sys::cole_winapi_ty!(unsafe fn(u32, *const *mut c_void, i32, u32) -> u32);
    let wait_fn: Option<WaitMultiFn> = if count > 0 && !_handles.is_null() {
        let s = dlsym(ptr::null_mut(), b"WaitForMultipleObjects\0".as_ptr());
        if !s.is_null() {
            Some(core::mem::transmute(s))
        } else {
            None
        }
    } else {
        None
    };
    if let Some(wf) = wait_fn {
        let r = wf(count, _handles, _wait_all, 0);
        if r < count {
            return r;
        }
    }
    if ms == 0 {
        return 0x102; // WAIT_TIMEOUT
    }
    let wait_cap = ms.min(16);
    let deadline = now_ms() + wait_cap as u64;
    loop {
        cole_ui_fire_timers();
        if PeekMessageW(&mut msg, ptr::null_mut(), 0, 0, 0) != 0 {
            return count;
        }
        if let Some(wf) = wait_fn {
            let r = wf(count, _handles, _wait_all, 0);
            if r < count {
                return r;
            }
        }
        if now_ms() >= deadline {
            return 0x102;
        }
        usleep(1000);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MsgWaitForMultipleObjectsEx(
    count: u32,
    handles: *const *mut c_void,
    ms: u32,
    wake: u32,
    flags: u32,
) -> u32 {
    let wait_all = if (flags & 1) != 0 { 1 } else { 0 };
    MsgWaitForMultipleObjects(count, handles, wait_all, ms, wake)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetQueueStatus(flags: u32) -> u32 {
    cole_ui_pump();
    if MSG_COUNT.load(Ordering::Acquire) > 0 || RAW_HEAD.load(Ordering::Acquire) != RAW_TAIL.load(Ordering::Acquire) {
        let f = flags & 0xFFFF;
        (f << 16) | f
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetInputState() -> i32 {
    cole_ui_pump();
    if MSG_COUNT.load(Ordering::Acquire) > 0 || RAW_HEAD.load(Ordering::Acquire) != RAW_TAIL.load(Ordering::Acquire) {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumWindows(proc: usize, param: isize) -> i32 {
    crate::log::cole_log("[trace-ui] -> ", "EnumWindows");
    if proc == 0 {
        return 0;
    }
    type EnumProc = cole_sys::cole_winapi_ty!(unsafe fn(hwnd: *mut c_void, lp: isize) -> i32);
    let f: EnumProc = core::mem::transmute(proc);
    let w = &*WINDOWS.get();
    for i in 1..MAX_HWND {
        if w[i].used {
            if f(hwnd_of(i), param) == 0 {
                break;
            }
        }
    }
    1
}
}



// =============================================================================
// SHELL32.dll — SHGetFolderPathW, SHFileOperationW, ShellExecuteW, CommandLineToArgvW
// =============================================================================



unsafe fn ensure_unix_dir_tree(path: &[u8]) {
    let mut tmp = [0u8; 512];
    let mut i = 1usize;
    while i < path.len() && path[i] != 0 {
        if path[i] == b'/' {
            core::ptr::copy_nonoverlapping(path.as_ptr(), tmp.as_mut_ptr(), i);
            tmp[i] = 0;
            let _ = mkdir(tmp.as_ptr(), 0o755);
        }
        i += 1;
    }
    let _ = mkdir(path.as_ptr(), 0o755);
}

// `SHGetFolderPathW`: mapea `CSIDL_*` (`CSIDL_APPDATA=0x1a`, `CSIDL_LOCAL_APPDATA=0x1c`,
// `CSIDL_PERSONAL=0x05`, `CSIDL_COMMON_APPDATA=0x23`) a rutas reales en `$HOME/.local/share/coletitas/...`
// formateadas como ruta Windows `C:\...` para que `CreateFileW` las traduzca directamente a `/...`.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetFolderPathW(
    _hwnd: *mut c_void,
    csidl: i32,
    _htoken: *mut c_void,
    _flags: u32,
    psz_path: *mut u16,
) -> i32 {
    crate::log::cole_log("[trace-ui] -> ", "SHGetFolderPathW");
    if psz_path.is_null() {
        return -2147024809; // E_INVALIDARG
    }
    let mut base = [0u8; 384];
    let mut blen = 0usize;
    let home = getenv(b"HOME\0".as_ptr());
    if !home.is_null() {
        while blen < 240 && *home.add(blen) != 0 {
            base[blen] = *home.add(blen);
            blen += 1;
        }
    } else {
        let tmp = b"/tmp";
        base[..tmp.len()].copy_from_slice(tmp);
        blen = tmp.len();
    }

    let folder_id = csidl & 0x00FF;
    let suffix: &[u8] = match folder_id {
        0x1a => b"/.local/share/coletitas/AppData/Roaming", // CSIDL_APPDATA
        0x1c => b"/.local/share/coletitas/AppData/Local",   // CSIDL_LOCAL_APPDATA
        0x05 => b"/.local/share/coletitas/Documents",       // CSIDL_PERSONAL
        0x23 => b"/.local/share/coletitas/ProgramData",     // CSIDL_COMMON_APPDATA
        0x00 | 0x10 => b"/.local/share/coletitas/Desktop",  // CSIDL_DESKTOP
        0x26 => b"/.local/share/coletitas/ProgramFiles",    // CSIDL_PROGRAM_FILES
        0x24 => b"/.local/share/coletitas/Windows",         // CSIDL_WINDOWS
        0x25 => b"/.local/share/coletitas/Windows/System32",// CSIDL_SYSTEM
        _ => b"/.local/share/coletitas/AppData/LocalLow",
    };
    if blen + suffix.len() < base.len() - 1 {
        base[blen..blen + suffix.len()].copy_from_slice(suffix);
        blen += suffix.len();
    }
    base[blen] = 0;
    ensure_unix_dir_tree(&base);

    // Escribir como C:\home\... (el traductor DOS->Unix de cole_fs quita "C:" y convierte '\' -> '/')
    let mut out_pos = 0usize;
    *psz_path.add(0) = b'C' as u16;
    *psz_path.add(1) = b':' as u16;
    out_pos = 2;
    for i in 0..blen {
        if out_pos >= 259 {
            break;
        }
        let ch = base[i];
        *psz_path.add(out_pos) = if ch == b'/' { b'\\' as u16 } else { ch as u16 };
        out_pos += 1;
    }
    *psz_path.add(out_pos) = 0;
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetFolderPathA(
    hwnd: *mut c_void,
    csidl: i32,
    htoken: *mut c_void,
    flags: u32,
    psz_path: *mut u8,
) -> i32 {
    if psz_path.is_null() {
        return -2147024809;
    }
    let mut wbuf = [0u16; 260];
    let hr = SHGetFolderPathW(hwnd, csidl, htoken, flags, wbuf.as_mut_ptr());
    if hr < 0 {
        return hr;
    }
    let mut i = 0usize;
    while i < 259 && wbuf[i] != 0 {
        *psz_path.add(i) = wbuf[i] as u8;
        i += 1;
    }
    *psz_path.add(i) = 0;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetSpecialFolderPathW(
    hwnd: *mut c_void,
    psz_path: *mut u16,
    csidl: i32,
    _f_create: i32,
) -> i32 {
    if SHGetFolderPathW(hwnd, csidl, ptr::null_mut(), 0, psz_path) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetKnownFolderPath(
    _rfid: *const c_void,
    _dw_flags: u32,
    h_token: *mut c_void,
    ppsz_path: *mut *mut u16,
) -> i32 {
    if ppsz_path.is_null() {
        return -2147024809;
    }
    let buf = malloc(260 * 2) as *mut u16;
    if buf.is_null() {
        *ppsz_path = ptr::null_mut();
        return -2147024882;
    }
    // CSIDL_LOCAL_APPDATA (0x1c) / LocalLow para Unity
    let _ = SHGetFolderPathW(ptr::null_mut(), 0x1c, h_token, 0, buf);
    *ppsz_path = buf;
    0
}
}

#[repr(C)]
pub struct ShFileOpStructW {
    pub hwnd: *mut c_void,
    pub w_func: u32,
    pub p_from: *const u16,
    pub p_to: *const u16,
    pub f_flags: u16,
    pub f_any_operations_aborted: i32,
    pub h_name_mappings: *mut c_void,
    pub lpsz_progress_title: *const u16,
}

unsafe fn wpath_to_unix_simple(src: *const u16, out: &mut [u8; 512]) -> usize {
    if src.is_null() {
        out[0] = 0;
        return 0;
    }
    let mut start = 0usize;
    if *src.add(0) != 0 && *src.add(1) == b':' as u16 {
        start = 2;
    }
    let mut pos = 0usize;
    let mut i = start;
    while pos + 1 < out.len() {
        let w = *src.add(i);
        if w == 0 {
            break;
        }
        out[pos] = if w == b'\\' as u16 {
            b'/'
        } else if w < 128 {
            w as u8
        } else {
            b'_'
        };
        pos += 1;
        i += 1;
    }
    out[pos] = 0;
    pos
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHFileOperationW(lp_file_op: *mut ShFileOpStructW) -> i32 {
    if lp_file_op.is_null() {
        return 87;
    }
    (*lp_file_op).f_any_operations_aborted = 0;
    let func = (*lp_file_op).w_func;
    let from = (*lp_file_op).p_from;
    let to = (*lp_file_op).p_to;
    // FO_MOVE = 1, FO_COPY = 2, FO_DELETE = 3, FO_RENAME = 4
    if !from.is_null() {
        let mut up_from = [0u8; 512];
        let flen = wpath_to_unix_simple(from, &mut up_from);
        if flen > 0 {
            if func == 3 {
                // FO_DELETE
                if unlink(up_from.as_ptr()) != 0 {
                    let _ = rmdir(up_from.as_ptr());
                }
            } else if (func == 1 || func == 4) && !to.is_null() {
                let mut up_to = [0u8; 512];
                if wpath_to_unix_simple(to, &mut up_to) > 0 {
                    let _ = rename(up_from.as_ptr(), up_to.as_ptr());
                }
            }
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHFileOperationA(_lp_file_op: *mut c_void) -> i32 {
    0
}
}

unsafe fn launch_url_xdg_open(url: &[u8]) {
    if url.is_empty() || url.len() >= 1020 {
        return;
    }
    let mut ubuf = [0u8; 1024];
    ubuf[..url.len()].copy_from_slice(url);
    ubuf[url.len()] = 0;
    let pid = cole_sys::posix::fork();
    if pid == 0 {
        let argv = [b"xdg-open\0".as_ptr(), ubuf.as_ptr(), core::ptr::null()];
        let envp = cole_sys::vtable::shared_runtime().crt_environ as *const *const u8;
        let _ = cole_sys::posix::execve(b"/usr/bin/xdg-open\0".as_ptr(), argv.as_ptr(), envp);
        let _ = cole_sys::posix::execve(b"/bin/xdg-open\0".as_ptr(), argv.as_ptr(), envp);
        cole_sys::posix::_exit(127);
    }
}

unsafe fn shell_exec_common_w(
    file: *const u16,
    params: *const u16,
    dir: *const u16,
    out_hproc: *mut *mut c_void,
) -> usize {
    if file.is_null() {
        return 2;
    }
    let mut f_utf8 = [0u8; 1024];
    let mut flen = 0usize;
    while flen < 1020 {
        let w = *file.add(flen);
        if w == 0 { break; }
        f_utf8[flen] = if w < 128 { w as u8 } else { b'?' };
        flen += 1;
    }
    let fslice = &f_utf8[..flen];
    if fslice.starts_with(b"http://") || fslice.starts_with(b"https://") || fslice.starts_with(b"mailto:") {
        launch_url_xdg_open(fslice);
        return 42;
    }
    let is_exe = flen >= 4 && fslice[flen - 4..].eq_ignore_ascii_case(b".exe");
    if is_exe {
        let cp = cole_sys::vtable::resolve_win_symbol(b"CreateProcessW");
        if cp != 0 {
            let mut cmd_w = [0u16; 2048];
            let mut pos = 0usize;
            cmd_w[pos] = b'"' as u16;
            pos += 1;
            let mut i = 0usize;
            while pos + 4 < cmd_w.len() && *file.add(i) != 0 {
                cmd_w[pos] = *file.add(i);
                pos += 1;
                i += 1;
            }
            cmd_w[pos] = b'"' as u16;
            pos += 1;
            if !params.is_null() && *params != 0 {
                cmd_w[pos] = b' ' as u16;
                pos += 1;
                let mut j = 0usize;
                while pos + 2 < cmd_w.len() && *params.add(j) != 0 {
                    cmd_w[pos] = *params.add(j);
                    pos += 1;
                    j += 1;
                }
            }
            cmd_w[pos] = 0;
            let mut si = [0u8; 104];
            *(si.as_mut_ptr() as *mut u32) = 104;
            let mut pi = [0usize; 3];
            let create_proc: cole_sys::cole_winapi_ty!(unsafe fn(
                *const u16, *mut u16, *mut c_void, *mut c_void, i32, u32, *mut c_void, *const u16, *mut c_void, *mut c_void
            ) -> i32) = core::mem::transmute(cp);
            let ok = create_proc(
                file,
                cmd_w.as_mut_ptr(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
                0,
                core::ptr::null_mut(),
                dir,
                si.as_mut_ptr() as *mut c_void,
                pi.as_mut_ptr() as *mut c_void,
            );
            if ok != 0 {
                if !out_hproc.is_null() {
                    *out_hproc = pi[0] as *mut c_void;
                }
                return 42;
            }
        }
    }
    42
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShellExecuteW(
    _hwnd: *mut c_void,
    _lp_operation: *const u16,
    lp_file: *const u16,
    lp_parameters: *const u16,
    lp_directory: *const u16,
    _n_show_cmd: i32,
) -> *mut c_void {
    shell_exec_common_w(lp_file, lp_parameters, lp_directory, core::ptr::null_mut()) as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShellExecuteA(
    _hwnd: *mut c_void,
    _lp_operation: *const u8,
    lp_file: *const u8,
    lp_parameters: *const u8,
    lp_directory: *const u8,
    _n_show_cmd: i32,
) -> *mut c_void {
    if lp_file.is_null() {
        return 2usize as *mut c_void;
    }
    let mut wf = [0u16; 1024];
    let mut wp = [0u16; 1024];
    let mut wd = [0u16; 1024];
    let mut i = 0usize;
    while i < 1023 && *lp_file.add(i) != 0 { wf[i] = *lp_file.add(i) as u16; i += 1; }
    let mut j = 0usize;
    if !lp_parameters.is_null() {
        while j < 1023 && *lp_parameters.add(j) != 0 { wp[j] = *lp_parameters.add(j) as u16; j += 1; }
    }
    let mut k = 0usize;
    if !lp_directory.is_null() {
        while k < 1023 && *lp_directory.add(k) != 0 { wd[k] = *lp_directory.add(k) as u16; k += 1; }
    }
    shell_exec_common_w(
        wf.as_ptr(),
        if j > 0 { wp.as_ptr() } else { core::ptr::null() },
        if k > 0 { wd.as_ptr() } else { core::ptr::null() },
        core::ptr::null_mut(),
    ) as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShellExecuteExW(p_exec_info: *mut c_void) -> i32 {
    if p_exec_info.is_null() {
        return 0;
    }
    let base = p_exec_info as *mut u8;
    let lp_file = *(base.add(24) as *const *const u16);
    let lp_params = *(base.add(32) as *const *const u16);
    let lp_dir = *(base.add(40) as *const *const u16);
    let mut hproc: *mut c_void = core::ptr::null_mut();
    let r = shell_exec_common_w(lp_file, lp_params, lp_dir, &mut hproc);
    *(base.add(56) as *mut usize) = r;
    if !hproc.is_null() {
        *(base.add(104) as *mut *mut c_void) = hproc;
    }
    if r > 32 { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShellExecuteExA(p_exec_info: *mut c_void) -> i32 {
    if p_exec_info.is_null() {
        return 0;
    }
    let base = p_exec_info as *mut u8;
    let lp_file = *(base.add(24) as *const *const u8);
    let lp_params = *(base.add(32) as *const *const u8);
    let lp_dir = *(base.add(40) as *const *const u8);
    let r = ShellExecuteA(core::ptr::null_mut(), core::ptr::null(), lp_file, lp_params, lp_dir, 1) as usize;
    *(base.add(56) as *mut usize) = r;
    if r > 32 { 1 } else { 0 }
}
}

// `CommandLineToArgvW`: parsea una línea de comandos UTF-16 en un único bloque contiguo
// `[LPWSTR; argc + 1]` seguido de los caracteres UTF-16, liberable con un solo `LocalFree`.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CommandLineToArgvW(
    lp_cmd_line: *const u16,
    p_num_args: *mut i32,
) -> *mut *mut u16 {
    crate::log::cole_log("[trace-ui] -> ", "CommandLineToArgvW");
    if p_num_args.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }

    // Extraer tokens (máximo 128 argumentos)
    let mut tok_start = [0usize; 128];
    let mut tok_len = [0usize; 128];
    let mut argc = 0usize;
    let mut total_chars = 0usize;

    if !lp_cmd_line.is_null() && *lp_cmd_line != 0 {
        let mut i = 0usize;
        while *lp_cmd_line.add(i) != 0 && argc < 128 {
            while *lp_cmd_line.add(i) == b' ' as u16 || *lp_cmd_line.add(i) == b'\t' as u16 {
                i += 1;
            }
            if *lp_cmd_line.add(i) == 0 {
                break;
            }
            let in_quotes = *lp_cmd_line.add(i) == b'"' as u16;
            if in_quotes {
                i += 1;
            }
            let s = i;
            while *lp_cmd_line.add(i) != 0 {
                let c = *lp_cmd_line.add(i);
                if in_quotes {
                    if c == b'"' as u16 {
                        break;
                    }
                } else if c == b' ' as u16 || c == b'\t' as u16 {
                    break;
                }
                i += 1;
            }
            let l = i - s;
            tok_start[argc] = s;
            tok_len[argc] = l;
            total_chars += l + 1;
            argc += 1;
            if in_quotes && *lp_cmd_line.add(i) == b'"' as u16 {
                i += 1;
            }
        }
    }

    if argc == 0 {
        // Fallback: 1 argumento con nombre por defecto "main.exe"
        let def = b"main.exe";
        let ptrs_bytes = 2 * core::mem::size_of::<*mut u16>();
        let str_bytes = (def.len() + 1) * 2;
        let block = malloc(ptrs_bytes + str_bytes) as *mut u8;
        if block.is_null() {
            return ptr::null_mut();
        }
        let argv = block as *mut *mut u16;
        let str_dst = block.add(ptrs_bytes) as *mut u16;
        for (k, &b) in def.iter().enumerate() {
            *str_dst.add(k) = b as u16;
        }
        *str_dst.add(def.len()) = 0;
        *argv.add(0) = str_dst;
        *argv.add(1) = ptr::null_mut();
        *p_num_args = 1;
        return argv;
    }

    let ptrs_bytes = (argc + 1) * core::mem::size_of::<*mut u16>();
    let str_bytes = total_chars * 2;
    let block = malloc(ptrs_bytes + str_bytes) as *mut u8;
    if block.is_null() {
        return ptr::null_mut();
    }
    let argv = block as *mut *mut u16;
    let mut str_cursor = block.add(ptrs_bytes) as *mut u16;

    for a in 0..argc {
        *argv.add(a) = str_cursor;
        let s = tok_start[a];
        let l = tok_len[a];
        for k in 0..l {
            *str_cursor.add(k) = *lp_cmd_line.add(s + k);
        }
        *str_cursor.add(l) = 0;
        str_cursor = str_cursor.add(l + 1);
    }
    *argv.add(argc) = ptr::null_mut();
    *p_num_args = argc as i32;
    argv
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DragAcceptFiles(_hwnd: *mut c_void, _accept: i32) {}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DragQueryFileW(
    _hdrop: *mut c_void,
    _ifile: u32,
    _lpsz_file: *mut u16,
    _cch: u32,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DragQueryFileA(
    _hdrop: *mut c_void,
    _ifile: u32,
    _lpsz_file: *mut u8,
    _cch: u32,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DragQueryPoint(_hdrop: *mut c_void, ppt: *mut Point) -> i32 {
    if !ppt.is_null() {
        (*ppt).x = CURSOR_X.load(Ordering::Acquire);
        (*ppt).y = CURSOR_Y.load(Ordering::Acquire);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DragFinish(_hdrop: *mut c_void) {}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeWindowMessageFilterEx(
    _hwnd: *mut c_void,
    _message: u32,
    action: u32,
    p_change_filter_struct: *mut u32,
) -> i32 {
    if !p_change_filter_struct.is_null() {
        let cb_size = *p_change_filter_struct;
        if cb_size >= 8 {
            // MSGFLTINFO_NONE (0), o MSGFLTINFO_ALREADYALLOWED_FORWND (1) si MSGFLT_ALLOW (1)
            *p_change_filter_struct.add(1) = if action == 1 { 1 } else { 0 };
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeWindowMessageFilter(_message: u32, _dw_flag: u32) -> i32 {
    1
}
}

// =============================================================================
// IMM32.dll — Input Method Manager (contexto IME sintético para Unity/Juegos)
// =============================================================================

const SYNTH_HIMC: usize = 0x1EE0_0001;
static IME_CONVERSION: AtomicU32 = AtomicU32::new(0);
static IME_SENTENCE: AtomicU32 = AtomicU32::new(0);
static IME_OPEN: AtomicI32 = AtomicI32::new(0);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetContext(_hwnd: *mut c_void) -> *mut c_void {
    crate::log::stat_tick(2);
    crate::log::cole_log("[trace-ui] -> ", "ImmGetContext");
    SYNTH_HIMC as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmReleaseContext(_hwnd: *mut c_void, _himc: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmAssociateContext(
    _hwnd: *mut c_void,
    himc: *mut c_void,
) -> *mut c_void {
    if himc.is_null() {
        SYNTH_HIMC as *mut c_void
    } else {
        himc
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmAssociateContextEx(
    _hwnd: *mut c_void,
    _himc: *mut c_void,
    _dw_flags: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCompositionStringW(
    _himc: *mut c_void,
    _dw_index: u32,
    _lp_buf: *mut c_void,
    _dw_buf_len: u32,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCompositionStringA(
    _himc: *mut c_void,
    _dw_index: u32,
    _lp_buf: *mut c_void,
    _dw_buf_len: u32,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetCompositionStringW(
    _himc: *mut c_void,
    _dw_index: u32,
    _lp_comp: *const c_void,
    _dw_comp_len: u32,
    _lp_read: *const c_void,
    _dw_read_len: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetCompositionStringA(
    _himc: *mut c_void,
    _dw_index: u32,
    _lp_comp: *const c_void,
    _dw_comp_len: u32,
    _lp_read: *const c_void,
    _dw_read_len: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetConversionStatus(
    _himc: *mut c_void,
    lpfdw_conversion: *mut u32,
    lpfdw_sentence: *mut u32,
) -> i32 {
    if !lpfdw_conversion.is_null() {
        *lpfdw_conversion = IME_CONVERSION.load(Ordering::Relaxed);
    }
    if !lpfdw_sentence.is_null() {
        *lpfdw_sentence = IME_SENTENCE.load(Ordering::Relaxed);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetConversionStatus(
    _himc: *mut c_void,
    fdw_conversion: u32,
    fdw_sentence: u32,
) -> i32 {
    IME_CONVERSION.store(fdw_conversion, Ordering::Relaxed);
    IME_SENTENCE.store(fdw_sentence, Ordering::Relaxed);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmNotifyIME(
    _himc: *mut c_void,
    _dw_action: u32,
    _dw_index: u32,
    _dw_value: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetOpenStatus(_himc: *mut c_void) -> i32 {
    IME_OPEN.load(Ordering::Relaxed)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetOpenStatus(_himc: *mut c_void, f_open: i32) -> i32 {
    IME_OPEN.store(f_open, Ordering::Relaxed);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetCompositionWindow(
    _himc: *mut c_void,
    _lp_comp_form: *const c_void,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetCandidateWindow(
    _himc: *mut c_void,
    _lp_cand_form: *const c_void,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmCreateContext() -> *mut c_void {
    SYNTH_HIMC as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmDestroyContext(_himc: *mut c_void) -> i32 {
    1
}
}

// =============================================================================
// SETUPAPI.dll — Enumeración de dispositivos (HID / Gamepads)
// =============================================================================

const ERROR_NO_MORE_ITEMS: u32 = 259;
const SYNTH_HDEVINFO: usize = 0x5E70_0001;

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetClassDevsA(
    _class_guid: *const c_void,
    _enumerator: *const u8,
    _hwnd_parent: *mut c_void,
    _flags: u32,
) -> *mut c_void {
    crate::log::cole_log("[trace-ui] -> ", "SetupDiGetClassDevsA");
    set_last_error(0);
    SYNTH_HDEVINFO as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetClassDevsW(
    _class_guid: *const c_void,
    _enumerator: *const u16,
    _hwnd_parent: *mut c_void,
    _flags: u32,
) -> *mut c_void {
    set_last_error(0);
    SYNTH_HDEVINFO as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiEnumDeviceInfo(
    _device_info_set: *mut c_void,
    _member_index: u32,
    _device_info_data: *mut c_void,
) -> i32 {
    set_last_error(ERROR_NO_MORE_ITEMS);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiEnumDeviceInterfaces(
    _device_info_set: *mut c_void,
    _device_info_data: *mut c_void,
    _interface_class_guid: *const c_void,
    _member_index: u32,
    _device_interface_data: *mut c_void,
) -> i32 {
    set_last_error(ERROR_NO_MORE_ITEMS);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceInterfaceDetailW(
    _device_info_set: *mut c_void,
    _device_interface_data: *mut c_void,
    _device_interface_detail_data: *mut c_void,
    _device_interface_detail_data_size: u32,
    required_size: *mut u32,
    _device_info_data: *mut c_void,
) -> i32 {
    if !required_size.is_null() {
        *required_size = 0;
    }
    set_last_error(ERROR_NO_MORE_ITEMS);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceInterfaceDetailA(
    device_info_set: *mut c_void,
    device_interface_data: *mut c_void,
    device_interface_detail_data: *mut c_void,
    device_interface_detail_data_size: u32,
    required_size: *mut u32,
    device_info_data: *mut c_void,
) -> i32 {
    SetupDiGetDeviceInterfaceDetailW(
        device_info_set,
        device_interface_data,
        device_interface_detail_data,
        device_interface_detail_data_size,
        required_size,
        device_info_data,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiDestroyDeviceInfoList(_device_info_set: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceRegistryPropertyW(
    _device_info_set: *mut c_void,
    _device_info_data: *mut c_void,
    _property: u32,
    _property_reg_data_type: *mut u32,
    _property_buffer: *mut u8,
    _property_buffer_size: u32,
    required_size: *mut u32,
) -> i32 {
    if !required_size.is_null() {
        *required_size = 0;
    }
    set_last_error(ERROR_NO_MORE_ITEMS);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceRegistryPropertyA(
    device_info_set: *mut c_void,
    device_info_data: *mut c_void,
    property: u32,
    property_reg_data_type: *mut u32,
    property_buffer: *mut u8,
    property_buffer_size: u32,
    required_size: *mut u32,
) -> i32 {
    SetupDiGetDeviceRegistryPropertyW(
        device_info_set,
        device_info_data,
        property,
        property_reg_data_type,
        property_buffer,
        property_buffer_size,
        required_size,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceInstanceIdA(
    _device_info_set: *mut c_void,
    _device_info_data: *mut c_void,
    device_instance_id: *mut u8,
    device_instance_id_size: u32,
    required_size: *mut u32,
) -> i32 {
    const ID: &[u8] = b"ROOT\\COLETITAS\\0000\0";
    if !required_size.is_null() {
        *required_size = ID.len() as u32;
    }
    if device_instance_id.is_null() || (device_instance_id_size as usize) < ID.len() {
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    core::ptr::copy_nonoverlapping(ID.as_ptr(), device_instance_id, ID.len());
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceInstanceIdW(
    _device_info_set: *mut c_void,
    _device_info_data: *mut c_void,
    device_instance_id: *mut u16,
    device_instance_id_size: u32,
    required_size: *mut u32,
) -> i32 {
    const ID: &[u8] = b"ROOT\\COLETITAS\\0000\0";
    if !required_size.is_null() {
        *required_size = ID.len() as u32;
    }
    if device_instance_id.is_null() || (device_instance_id_size as usize) < ID.len() {
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    for (i, &b) in ID.iter().enumerate() {
        *device_instance_id.add(i) = b as u16;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDevicePropertyW(
    _device_info_set: *mut c_void,
    _device_info_data: *mut c_void,
    _property_key: *const c_void,
    _property_type: *mut u32,
    _property_buffer: *mut u8,
    _property_buffer_size: u32,
    required_size: *mut u32,
    _flags: u32,
) -> i32 {
    if !required_size.is_null() {
        *required_size = 0;
    }
    set_last_error(1168); // ERROR_NOT_FOUND
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiCreateDeviceInfoList(
    _class_guid: *const c_void,
    _hwnd_parent: *mut c_void,
) -> *mut c_void {
    set_last_error(0);
    SYNTH_HDEVINFO as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetClassDevsExA(
    _class_guid: *const c_void,
    _enumerator: *const u8,
    _hwnd_parent: *mut c_void,
    _flags: u32,
    _device_info_set: *mut c_void,
    _machine_name: *const u8,
    _reserved: *mut c_void,
) -> *mut c_void {
    set_last_error(0);
    SYNTH_HDEVINFO as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetClassDevsExW(
    _class_guid: *const c_void,
    _enumerator: *const u16,
    _hwnd_parent: *mut c_void,
    _flags: u32,
    _device_info_set: *mut c_void,
    _machine_name: *const u16,
    _reserved: *mut c_void,
) -> *mut c_void {
    set_last_error(0);
    SYNTH_HDEVINFO as *mut c_void
}
}

// =============================================================================
// HID.DLL — HidD_* y HidP_*
// =============================================================================

const HIDP_STATUS_SUCCESS: i32 = 0x0011_0000;

#[repr(C)]
pub struct HidDAttributes {
    pub size: u32,
    pub vendor_id: u16,
    pub product_id: u16,
    pub version_number: u16,
}

#[repr(C)]
pub struct HidPCaps {
    pub usage: u16,
    pub usage_page: u16,
    pub input_report_byte_length: u16,
    pub output_report_byte_length: u16,
    pub feature_report_byte_length: u16,
    pub reserved: [u16; 17],
    pub number_link_collection_nodes: u16,
    pub number_input_button_caps: u16,
    pub number_input_value_caps: u16,
    pub number_input_data_indices: u16,
    pub number_output_button_caps: u16,
    pub number_output_value_caps: u16,
    pub number_output_data_indices: u16,
    pub number_feature_button_caps: u16,
    pub number_feature_value_caps: u16,
    pub number_feature_data_indices: u16,
}

// GUID estándar de clase HID: `{4D1E55B2-F16F-11CF-88CB-001111000030}`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetHidGuid(hid_guid: *mut [u8; 16]) {
    if !hid_guid.is_null() {
        *hid_guid = [
            0xB2, 0x55, 0x1E, 0x4D,
            0x6F, 0xF1,
            0xCF, 0x11,
            0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30,
        ];
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetPreparsedData(
    _hid_device_object: *mut c_void,
    preparsed_data: *mut *mut c_void,
) -> u8 {
    if !preparsed_data.is_null() {
        *preparsed_data = ptr::null_mut();
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_FreePreparsedData(_preparsed_data: *mut c_void) -> u8 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetAttributes(
    _hid_device_object: *mut c_void,
    _attributes: *mut HidDAttributes,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetManufacturerString(
    _hid_device_object: *mut c_void,
    _buffer: *mut u16,
    _buffer_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetProductString(
    _hid_device_object: *mut c_void,
    _buffer: *mut u16,
    _buffer_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetSerialNumberString(
    _hid_device_object: *mut c_void,
    _buffer: *mut u16,
    _buffer_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetCaps(
    _preparsed_data: *mut c_void,
    _capabilities: *mut HidPCaps,
) -> i32 {
    -1072627711 // HIDP_STATUS_INVALID_PREPARSED_DATA
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetButtonCaps(
    _report_type: i32,
    _button_caps: *mut c_void,
    button_caps_length: *mut u16,
    _preparsed_data: *mut c_void,
) -> i32 {
    if !button_caps_length.is_null() {
        *button_caps_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetValueCaps(
    _report_type: i32,
    _value_caps: *mut c_void,
    value_caps_length: *mut u16,
    _preparsed_data: *mut c_void,
) -> i32 {
    if !value_caps_length.is_null() {
        *value_caps_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_MaxDataListLength(
    _report_type: i32,
    _preparsed_data: *mut c_void,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetData(
    _report_type: i32,
    _data_list: *mut c_void,
    data_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    if !data_length.is_null() {
        *data_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_SetUsages(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage_list: *const u16,
    _usage_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *mut u8,
    _report_length: u32,
) -> i32 {
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_SetUsageValue(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    _usage_value: u32,
    _preparsed_data: *mut c_void,
    _report: *mut u8,
    _report_length: u32,
) -> i32 {
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_SetFeature(
    _hid_device_object: *mut c_void,
    _report_buffer: *const c_void,
    _report_buffer_length: u32,
) -> u8 {
    set_last_error(ERROR_INVALID_HANDLE);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetFeature(
    _hid_device_object: *mut c_void,
    _report_buffer: *mut c_void,
    _report_buffer_length: u32,
) -> u8 {
    set_last_error(ERROR_INVALID_HANDLE);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_SetOutputReport(
    _hid_device_object: *mut c_void,
    _report_buffer: *const c_void,
    _report_buffer_length: u32,
) -> u8 {
    set_last_error(ERROR_INVALID_HANDLE);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetInputReport(
    _hid_device_object: *mut c_void,
    _report_buffer: *mut c_void,
    _report_buffer_length: u32,
) -> u8 {
    set_last_error(ERROR_INVALID_HANDLE);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_SetNumInputBuffers(
    _hid_device_object: *mut c_void,
    _number_buffers: u32,
) -> u8 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetNumInputBuffers(
    _hid_device_object: *mut c_void,
    number_buffers: *mut u32,
) -> u8 {
    if !number_buffers.is_null() {
        *number_buffers = 32;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_FlushQueue(_hid_device_object: *mut c_void) -> u8 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetIndexedString(
    _hid_device_object: *mut c_void,
    _string_index: u32,
    _buffer: *mut u16,
    _buffer_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetPhysicalDescriptor(
    _hid_device_object: *mut c_void,
    _buffer: *mut c_void,
    _buffer_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetConfiguration(
    _hid_device_object: *mut c_void,
    _config: *mut c_void,
    _config_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_SetConfiguration(
    _hid_device_object: *mut c_void,
    _config: *const c_void,
    _config_length: u32,
) -> u8 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetUsages(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage_list: *mut u16,
    usage_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    if !usage_length.is_null() {
        *usage_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetUsagesEx(
    _report_type: i32,
    _link_collection: u16,
    _button_list: *mut c_void,
    usage_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    if !usage_length.is_null() {
        *usage_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetUsageValue(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    usage_value: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    if !usage_value.is_null() {
        *usage_value = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetScaledUsageValue(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    usage_value: *mut i32,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    if !usage_value.is_null() {
        *usage_value = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetUsageValueArray(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    _usage_value: *mut u8,
    _usage_value_byte_length: u16,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_MaxUsageListLength(
    _report_type: i32,
    _usage_page: u16,
    _preparsed_data: *mut c_void,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetLinkCollectionNodes(
    _link_collection_nodes: *mut c_void,
    link_collection_nodes_length: *mut u32,
    _preparsed_data: *mut c_void,
) -> i32 {
    if !link_collection_nodes_length.is_null() {
        *link_collection_nodes_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetSpecificButtonCaps(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    _button_caps: *mut c_void,
    button_caps_length: *mut u16,
    _preparsed_data: *mut c_void,
) -> i32 {
    if !button_caps_length.is_null() {
        *button_caps_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetSpecificValueCaps(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    _value_caps: *mut c_void,
    value_caps_length: *mut u16,
    _preparsed_data: *mut c_void,
) -> i32 {
    if !value_caps_length.is_null() {
        *value_caps_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_InitializeReportForID(
    _report_type: i32,
    _report_id: u8,
    _preparsed_data: *mut c_void,
    _report: *mut u8,
    _report_length: u32,
) -> i32 {
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_SetData(
    _report_type: i32,
    _data_list: *mut c_void,
    data_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *mut u8,
    _report_length: u32,
) -> i32 {
    if !data_length.is_null() {
        *data_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_UnsetUsages(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage_list: *const u16,
    _usage_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *mut u8,
    _report_length: u32,
) -> i32 {
    HIDP_STATUS_SUCCESS
}
}

#[repr(C)]
pub struct WindowInfo {
    pub cb_size: u32,
    pub rc_window: Rect,
    pub rc_client: Rect,
    pub dw_style: u32,
    pub dw_ex_style: u32,
    pub dw_window_status: u32,
    pub cx_window_borders: u32,
    pub cy_window_borders: u32,
    pub atom_window_type: u16,
    pub w_creator_version: u16,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowInfo(hwnd: *mut c_void, pwi: *mut WindowInfo) -> i32 {
    if pwi.is_null() {
        return 0;
    }
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    let w = &(*WINDOWS.get())[i];
    (*pwi).cb_size = core::mem::size_of::<WindowInfo>() as u32;
    (*pwi).rc_window = Rect {
        left: w.x,
        top: w.y,
        right: w.x + w.w,
        bottom: w.y + w.h,
    };
    (*pwi).rc_client = Rect {
        left: w.x,
        top: w.y,
        right: w.x + w.w,
        bottom: w.y + w.h,
    };
    (*pwi).dw_style = w.style;
    (*pwi).dw_ex_style = w.ex_style;
    (*pwi).dw_window_status = 1; // WS_ACTIVECAPTION
    (*pwi).cx_window_borders = 1;
    (*pwi).cy_window_borders = 1;
    (*pwi).atom_window_type = 0xC000 | (w.class_i as u16);
    (*pwi).w_creator_version = 0x0500;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTitleBarInfo(_hwnd: *mut c_void, pti: *mut u8) -> i32 {
    if pti.is_null() {
        return 0;
    }
    core::ptr::write_bytes(pti.add(4), 0, 40);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawMenuBar(_hwnd: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawCaption(
    _hwnd: *mut c_void,
    _hdc: *mut c_void,
    _lprect: *const Rect,
    _flags: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawFrameControl(
    _hdc: *mut c_void,
    _lprc: *mut Rect,
    _u_type: u32,
    _u_state: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawEdge(
    _hdc: *mut c_void,
    _qrc: *mut Rect,
    _edge: u32,
    _grf_flags: u32,
) -> i32 {
    1
}
}

// =============================================================================
// Extras frecuentes de USER32.dll / GDI32.dll para motores de juegos (Unity/SDL)
// =============================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetForegroundWindow() -> *mut c_void {
    GetFocus()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn BringWindowToTop(_hwnd: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsWindow(hwnd: *mut c_void) -> i32 {
    if hwnd_idx(hwnd).is_some() { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsWindowEnabled(_hwnd: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnableWindow(_hwnd: *mut c_void, _enable: i32) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsZoomed(hwnd: *mut c_void) -> i32 {
    if let Some(i) = hwnd_idx(hwnd) {
        if WIN_MAXIMIZED[i].load(Ordering::Acquire) != 0 {
            return 1;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowLongW(hwnd: *mut c_void, idx: i32) -> i32 {
    GetWindowLongPtrW(hwnd, idx) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowLongW(hwnd: *mut c_void, idx: i32, val: i32) -> i32 {
    SetWindowLongPtrW(hwnd, idx, val as isize) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PostMessageW(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> i32 {
    post_msg(Msg {
        hwnd,
        message: msg,
        wparam: wp,
        lparam: lp,
        time: now_ms() as u32,
        pt_x: CURSOR_X.load(Ordering::Relaxed),
        pt_y: CURSOR_Y.load(Ordering::Relaxed),
    });
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PostMessageA(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> i32 {
    PostMessageW(hwnd, msg, wp, lp)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CallWindowProcW(
    lp_prev_wnd_func: usize,
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    if lp_prev_wnd_func != 0 {
        let f: WndProc = core::mem::transmute(lp_prev_wnd_func);
        f(hwnd, msg, wp, lp)
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CallWindowProcA(
    lp_prev_wnd_func: usize,
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    CallWindowProcW(lp_prev_wnd_func, hwnd, msg, wp, lp)
}
}

unsafe fn apply_display_settings_change(mon_idx: usize, req_w: i32, req_h: i32, has_dm: bool, flags: u32) -> i32 {
    // CDS_TEST = 0x2: solo validar sin cambiar estado
    if (flags & 0x2) != 0 {
        return 0;
    }
    let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
    let idx = if rw > 0 {
        rw
    } else {
        let mut f = 0usize;
        for i in 1..MAX_HWND {
            if (*WINDOWS.get())[i].used && (*WINDOWS.get())[i].parent == 0 {
                f = i;
                break;
            }
        }
        f
    };
    if has_dm && (flags & 0x4) != 0 {
        // CDS_FULLSCREEN = 0x4
        if req_w > 0 && req_h > 0 {
            VIRTUAL_MODE_MON.store(mon_idx, Ordering::Release);
            VIRTUAL_MODE_W.store(req_w.min(7680), Ordering::Release);
            VIRTUAL_MODE_H.store(req_h.min(4320), Ordering::Release);
        }
        if idx > 0 {
            WIN_OUTPUT_MON[idx].store(mon_idx, Ordering::Release);
            WIN_CDS_FS[idx].store(1, Ordering::Release);
            if req_w > 0 && req_h > 0 {
                let w = &mut (*WINDOWS.get())[idx];
                w.w = req_w.min(7680);
                w.h = req_h.min(4320);
            }
            request_window_fullscreen(idx);
        }
    } else if !has_dm && flags == 0 {
        VIRTUAL_MODE_MON.store(usize::MAX, Ordering::Release);
        VIRTUAL_MODE_W.store(0, Ordering::Release);
        VIRTUAL_MODE_H.store(0, Ordering::Release);
        if idx > 0 {
            WIN_CDS_FS[idx].store(0, Ordering::Release);
            unset_window_fullscreen(idx);
        }
    }
    0 // DISP_CHANGE_SUCCESSFUL
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeDisplaySettingsW(dev_mode: *const c_void, flags: u32) -> i32 {
    ChangeDisplaySettingsExW(ptr::null(), dev_mode, ptr::null_mut(), flags, ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeDisplaySettingsA(dev_mode: *const c_void, flags: u32) -> i32 {
    ChangeDisplaySettingsExA(ptr::null(), dev_mode, ptr::null_mut(), flags, ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeDisplaySettingsExW(
    device_name: *const u16,
    dev_mode: *const c_void,
    _hwnd: *mut c_void,
    flags: u32,
    _lparam: *mut c_void,
) -> i32 {
    let mon_idx = monitor_idx_from_device_w(device_name);
    let (req_w, req_h) = if !dev_mode.is_null() {
        let dm = &*(dev_mode as *const DevModeW);
        // DM_PELSWIDTH = 0x80000, DM_PELSHEIGHT = 0x100000
        let w = if (dm.fields & 0x0008_0000) != 0 { dm.pels_width as i32 } else { 0 };
        let h = if (dm.fields & 0x0010_0000) != 0 { dm.pels_height as i32 } else { 0 };
        (w, h)
    } else {
        (0, 0)
    };
    apply_display_settings_change(mon_idx, req_w, req_h, !dev_mode.is_null(), flags)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeDisplaySettingsExA(
    lpsz_device_name: *const u8,
    dev_mode: *const c_void,
    _hwnd: *mut c_void,
    dwflags: u32,
    _lparam: *mut c_void,
) -> i32 {
    let mon_idx = monitor_idx_from_device_a(lpsz_device_name);
    let (req_w, req_h) = if !dev_mode.is_null() {
        let dm = &*(dev_mode as *const DevModeA);
        let w = if (dm.fields & 0x0008_0000) != 0 { dm.pels_width as i32 } else { 0 };
        let h = if (dm.fields & 0x0010_0000) != 0 { dm.pels_height as i32 } else { 0 };
        (w, h)
    } else {
        (0, 0)
    };
    apply_display_settings_change(mon_idx, req_w, req_h, !dev_mode.is_null(), dwflags)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetProcessDPIAware() -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDpiForWindow(_hwnd: *mut c_void) -> u32 {
    96
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDpiForSystem() -> u32 {
    96
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void {
    GetDC(hdc)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateCompatibleBitmap(
    _hdc: *mut c_void,
    _cx: i32,
    _cy: i32,
) -> *mut c_void {
    0xE210_0001usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetStockObject(_i: i32) -> *mut c_void {
    0xE220_0001usize as *mut c_void
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowThreadProcessId(
    _hwnd: *mut c_void,
    lpdw_process_id: *mut u32,
) -> u32 {
    
    if !lpdw_process_id.is_null() {
        *lpdw_process_id = getpid() as u32;
    }
    gettid() as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetSpecialFolderPathA(
    hwnd: *mut c_void,
    psz_path: *mut u8,
    csidl: i32,
    _f_create: i32,
) -> i32 {
    if SHGetFolderPathA(hwnd, csidl, ptr::null_mut(), 0, psz_path) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetSpecialFolderLocation(
    _hwnd: *mut c_void,
    csidl: i32,
    ppidl: *mut *mut c_void,
) -> i32 {
    if ppidl.is_null() {
        return -2147024809;
    }
    let p = malloc(16) as *mut i32;
    if p.is_null() {
        *ppidl = ptr::null_mut();
        return -2147024882;
    }
    *p = csidl;
    *p.add(1) = 0;
    *ppidl = p as *mut c_void;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHBrowseForFolderW(_lpbi: *mut c_void) -> *mut c_void {
    let p = malloc(16) as *mut i32;
    if !p.is_null() {
        *p = 0x05; // CSIDL_PERSONAL
        *p.add(1) = 0;
    }
    p as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHBrowseForFolderA(lpbi: *mut c_void) -> *mut c_void {
    SHBrowseForFolderW(lpbi)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetPathFromIDListW(
    pidl: *const c_void,
    psz_path: *mut u16,
) -> i32 {
    if pidl.is_null() || psz_path.is_null() {
        return 0;
    }
    if SHGetFolderPathW(ptr::null_mut(), 0x05, ptr::null_mut(), 0, psz_path) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetPathFromIDListA(
    pidl: *const c_void,
    psz_path: *mut u8,
) -> i32 {
    if pidl.is_null() || psz_path.is_null() {
        return 0;
    }
    if SHGetFolderPathA(ptr::null_mut(), 0x05, ptr::null_mut(), 0, psz_path) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetPathFromIDListEx(
    pidl: *const c_void,
    psz_path: *mut u16,
    cch_path: u32,
    _opts: u32,
) -> i32 {
    if pidl.is_null() || psz_path.is_null() || cch_path < 4 {
        return 0;
    }
    SHGetPathFromIDListW(pidl, psz_path)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ILFree(pidl: *mut c_void) {
    
    if !pidl.is_null() && (pidl as usize) >= 0x10000 && (pidl as usize & 0xF) == 0 {
        free(pidl);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ILCreateFromPathW(_psz_path: *const u16) -> *mut c_void {
    let p = malloc(16) as *mut i32;
    if !p.is_null() {
        *p = 0x05;
        *p.add(1) = 0;
    }
    p as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ILCreateFromPathA(_psz_path: *const u8) -> *mut c_void {
    ILCreateFromPathW(ptr::null())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetDesktopFolder(ppshf: *mut *mut c_void) -> i32 {
    if !ppshf.is_null() {
        *ppshf = ptr::null_mut();
    }
    -2147467263 // E_NOTIMPL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetFileInfoW(
    _psz_path: *const u16,
    _dw_file_attributes: u32,
    psfi: *mut u8,
    cb_file_info: u32,
    _u_flags: u32,
) -> usize {
    if !psfi.is_null() && cb_file_info > 0 {
        core::ptr::write_bytes(psfi, 0, cb_file_info as usize);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetFileInfoA(
    _psz_path: *const u8,
    _dw_file_attributes: u32,
    psfi: *mut u8,
    cb_file_info: u32,
    _u_flags: u32,
) -> usize {
    if !psfi.is_null() && cb_file_info > 0 {
        core::ptr::write_bytes(psfi, 0, cb_file_info as usize);
    }
    1
}
}

// --- COMDLG32.dll ---
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetOpenFileNameW(_lpofn: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetOpenFileNameA(_lpofn: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSaveFileNameW(_lpofn: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSaveFileNameA(_lpofn: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CommDlgExtendedError() -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChooseColorW(_lpcc: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChooseColorA(_lpcc: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChooseFontW(_lpcf: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChooseFontA(_lpcf: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PrintDlgW(_lppd: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PrintDlgA(_lppd: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PrintDlgExW(_lppd: *mut c_void) -> i32 {
    -2147467259 // E_FAIL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PrintDlgExA(_lppd: *mut c_void) -> i32 {
    -2147467259
}
}

#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}


// --- USER32 / GDI32 adicionales para aplicaciones Win32 ---
unsafe fn pe_find_rt_string(hinst: usize, str_id: u32) -> (*const u16, usize) {
    let base = if hinst != 0 {
        hinst
    } else {
        let peb = cole_sys::types::current_peb();
        if !cole_sys::types::is_valid_user_ptr(peb as usize) {
            return (core::ptr::null(), 0);
        }
        #[cfg(target_pointer_width = "64")]
        { *(peb.add(0x10) as *const usize) }
        #[cfg(target_pointer_width = "32")]
        { *(peb.add(0x08) as *const usize) }
    };
    if !cole_sys::types::is_valid_user_ptr(base) {
        return (core::ptr::null(), 0);
    }
    let b = base as *const u8;
    if core::ptr::read_unaligned(b as *const u16) != 0x5A4D {
        return (core::ptr::null(), 0);
    }
    let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
    let opt = b.add(e_lfanew + 24);
    let magic = core::ptr::read_unaligned(opt as *const u16);
    let dd_off = if magic == 0x020B { 0x70 } else if magic == 0x010B { 0x60 } else { return (core::ptr::null(), 0); };
    let rsrc_rva = core::ptr::read_unaligned(opt.add(dd_off + 2 * 8) as *const u32) as usize;
    let rsrc_sz = core::ptr::read_unaligned(opt.add(dd_off + 2 * 8 + 4) as *const u32) as usize;
    if rsrc_rva == 0 || rsrc_sz < 16 {
        return (core::ptr::null(), 0);
    }
    let rsrc = b.add(rsrc_rva);
    unsafe fn find_dir_id(rsrc: *const u8, dir_off: usize, target_id: u32) -> Option<usize> {
        let dir = rsrc.add(dir_off);
        let n_named = core::ptr::read_unaligned(dir.add(12) as *const u16) as usize;
        let n_id = core::ptr::read_unaligned(dir.add(14) as *const u16) as usize;
        let entries = dir.add(16 + n_named * 8);
        for i in 0..n_id {
            let name_or_id = core::ptr::read_unaligned(entries.add(i * 8) as *const u32);
            let off_to_data = core::ptr::read_unaligned(entries.add(i * 8 + 4) as *const u32);
            if name_or_id == target_id {
                return Some(off_to_data as usize);
            }
        }
        None
    }
    unsafe fn first_dir_child(rsrc: *const u8, dir_off: usize) -> Option<usize> {
        let dir = rsrc.add(dir_off);
        let n_named = core::ptr::read_unaligned(dir.add(12) as *const u16) as usize;
        let n_id = core::ptr::read_unaligned(dir.add(14) as *const u16) as usize;
        if n_named + n_id == 0 { return None; }
        let entries = dir.add(16);
        Some(core::ptr::read_unaligned(entries.add(4) as *const u32) as usize)
    }
    let rt_off = match find_dir_id(rsrc, 0, 6) {
        Some(v) if (v & 0x8000_0000) != 0 => v & 0x7FFF_FFFF,
        _ => return (core::ptr::null(), 0),
    };
    let block_id = (str_id >> 4) + 1;
    let blk_off = match find_dir_id(rsrc, rt_off, block_id) {
        Some(v) if (v & 0x8000_0000) != 0 => v & 0x7FFF_FFFF,
        _ => return (core::ptr::null(), 0),
    };
    let data_entry_off = match first_dir_child(rsrc, blk_off) {
        Some(v) if (v & 0x8000_0000) == 0 => v,
        _ => return (core::ptr::null(), 0),
    };
    let de = rsrc.add(data_entry_off);
    let data_rva = core::ptr::read_unaligned(de as *const u32) as usize;
    let data_sz = core::ptr::read_unaligned(de.add(4) as *const u32) as usize;
    if data_rva == 0 || data_sz < 2 {
        return (core::ptr::null(), 0);
    }
    let mut ptr_u16 = b.add(data_rva) as *const u16;
    let end_u16 = b.add(data_rva + data_sz) as *const u16;
    let idx_in_blk = str_id & 0xF;
    for k in 0..16 {
        if ptr_u16 >= end_u16 { break; }
        let slen = core::ptr::read_unaligned(ptr_u16) as usize;
        ptr_u16 = ptr_u16.add(1);
        if k == idx_in_blk {
            return (ptr_u16, slen);
        }
        ptr_u16 = ptr_u16.add(slen);
    }
    (core::ptr::null(), 0)
}

cole_sys::cole_winapi! {
pub unsafe fn LoadStringW(h_instance: usize, u_id: u32, lp_buffer: *mut u16, cch_buffer_max: i32) -> i32 {
    if lp_buffer.is_null() { return 0; }
    let (src, slen) = pe_find_rt_string(h_instance, u_id);
    if src.is_null() || slen == 0 {
        if cch_buffer_max > 0 { *lp_buffer = 0; }
        return 0;
    }
    if cch_buffer_max == 0 {
        *(lp_buffer as *mut *const u16) = src;
        return slen as i32;
    }
    let copy_n = slen.min((cch_buffer_max - 1) as usize);
    for i in 0..copy_n {
        *lp_buffer.add(i) = core::ptr::read_unaligned(src.add(i));
    }
    *lp_buffer.add(copy_n) = 0;
    copy_n as i32
}
}

cole_sys::cole_winapi! {
pub unsafe fn LoadStringA(h_instance: usize, u_id: u32, lp_buffer: *mut u8, cch_buffer_max: i32) -> i32 {
    if lp_buffer.is_null() || cch_buffer_max <= 0 { return 0; }
    let (src, slen) = pe_find_rt_string(h_instance, u_id);
    if src.is_null() || slen == 0 {
        *lp_buffer = 0;
        return 0;
    }
    let copy_n = slen.min((cch_buffer_max - 1) as usize);
    for i in 0..copy_n {
        let ch = core::ptr::read_unaligned(src.add(i));
        *lp_buffer.add(i) = if ch < 0x80 { ch as u8 } else { b'?' };
    }
    *lp_buffer.add(copy_n) = 0;
    copy_n as i32
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetPriorityClipboardFormat(_pa_format_priority_list: *const u32, _c_formats: i32) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetSysColor(n_index: i32) -> u32 {
    match n_index {
        0 => 0x00C8_D0D4,
        1 => 0x0000_0000,
        2 => 0x00D1_B499,
        3 => 0x00DB_CDBF,
        4 => 0x00F0_F0F0,
        5 => 0x00FF_FFFF,
        6 => 0x0064_6464,
        7 => 0x0000_0000,
        8 => 0x0000_0000,
        13 => 0x00D7_7800,
        14 => 0x00FF_FFFF,
        15 => 0x00F0_F0F0,
        16 => 0x00A0_A0A0,
        17 => 0x006D_6D6D,
        18 => 0x0000_0000,
        20 => 0x00FF_FFFF,
        _ => 0x00F0_F0F0,
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn BeginPaint(hwnd: *mut core::ffi::c_void, lp_paint: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
    let hdc = GetDC(hwnd);
    if !lp_paint.is_null() {
        core::ptr::write_bytes(lp_paint as *mut u8, 0, if cfg!(target_pointer_width = "64") { 72 } else { 64 });
        *(lp_paint as *mut *mut core::ffi::c_void) = hdc;
        let rc_off = core::mem::size_of::<usize>() + 4;
        let mut rc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
        let _ = GetClientRect(hwnd, &mut rc as *mut Rect as *mut i32);
        core::ptr::copy_nonoverlapping(&rc as *const Rect as *const u8, (lp_paint as *mut u8).add(rc_off), 16);
    }
    hdc
}
}

cole_sys::cole_winapi! {
pub unsafe fn EndPaint(hwnd: *mut core::ffi::c_void, lp_paint: *const core::ffi::c_void) -> i32 {
    if !lp_paint.is_null() {
        let hdc = *(lp_paint as *const *mut core::ffi::c_void);
        if !hdc.is_null() {
            let _ = ReleaseDC(hwnd, hdc);
        }
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetSystemMenu(_hwnd: *mut core::ffi::c_void, _b_revert: i32) -> *mut core::ffi::c_void {
    core::ptr::null_mut()
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetCursor() -> *mut core::ffi::c_void {
    0x10001usize as *mut core::ffi::c_void
}
}

cole_sys::cole_winapi! {
pub unsafe fn CreateAcceleratorTableW(_paccel: *const core::ffi::c_void, c_elem: i32) -> *mut core::ffi::c_void {
    if c_elem <= 0 { core::ptr::null_mut() } else { 0x20001usize as *mut core::ffi::c_void }
}
}
cole_sys::cole_winapi! {
pub unsafe fn DestroyAcceleratorTable(_h_accel: *mut core::ffi::c_void) -> i32 {
    1
}
}
cole_sys::cole_winapi! {
pub unsafe fn TranslateAcceleratorW(_hwnd: *mut core::ffi::c_void, _h_acc_table: *mut core::ffi::c_void, _lp_msg: *const core::ffi::c_void) -> i32 {
    0
}
}
cole_sys::cole_winapi! {
pub unsafe fn LoadAcceleratorsW(_h_instance: usize, _lp_table_name: *const u16) -> *mut core::ffi::c_void {
    core::ptr::null_mut()
}
}

cole_sys::cole_winapi! {
pub unsafe fn WaitMessage() -> i32 {
    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
    if !d.is_null() {
        wl_pump(d, 0);
    }
    let ts = cole_sys::posix::Timespec { tv_sec: 0, tv_nsec: 1_000_000 };
    let _ = cole_sys::posix::nanosleep(&ts, core::ptr::null_mut());
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn EnumFontFamiliesExW(
    hdc: *mut core::ffi::c_void,
    lp_logfont: *const core::ffi::c_void,
    lp_proc: *const core::ffi::c_void,
    l_param: usize,
    _dw_flags: u32,
) -> i32 {
    if lp_proc.is_null() { return 0; }
    let _ = (hdc, lp_logfont);
    type EnumProc = cole_sys::cole_winapi_ty!(unsafe fn(*const core::ffi::c_void, *const core::ffi::c_void, u32, usize) -> i32);
    let cb: EnumProc = core::mem::transmute(lp_proc);
    let mut lf = [0u8; 348];
    let mut tm = [0u8; 76];
    *(lf.as_mut_ptr() as *mut i32) = 16;
    *(lf.as_mut_ptr().add(16) as *mut i32) = 400;
    *lf.as_mut_ptr().add(23) = 128;
    *(tm.as_mut_ptr() as *mut i32) = 16;
    *(tm.as_mut_ptr().add(4) as *mut i32) = 13;
    *(tm.as_mut_ptr().add(8) as *mut i32) = 3;
    *(tm.as_mut_ptr().add(20) as *mut i32) = 8;
    *(tm.as_mut_ptr().add(24) as *mut i32) = 16;
    let names: &[&[u16]] = &[
        &[b'M' as u16, b'S' as u16, b' ' as u16, b'U' as u16, b'I' as u16, b' ' as u16, b'G' as u16, b'o' as u16, b't' as u16, b'h' as u16, b'i' as u16, b'c' as u16, 0],
        &[b'M' as u16, b'e' as u16, b'i' as u16, b'r' as u16, b'y' as u16, b'o' as u16, 0],
        &[b'S' as u16, b'e' as u16, b'g' as u16, b'o' as u16, b'e' as u16, b' ' as u16, b'U' as u16, b'I' as u16, 0],
        &[b'A' as u16, b'r' as u16, b'i' as u16, b'a' as u16, b'l' as u16, 0],
    ];
    let mut ret = 1i32;
    for nm in names {
        let face = lf.as_mut_ptr().add(28) as *mut u16;
        for i in 0..32 { *face.add(i) = 0; }
        for (i, &c) in nm.iter().enumerate() { *face.add(i) = c; }
        ret = cb(lf.as_ptr() as *const core::ffi::c_void, tm.as_ptr() as *const core::ffi::c_void, 4, l_param);
        if ret == 0 { break; }
    }
    ret
}
}

cole_sys::cole_winapi! {
pub unsafe fn EnumFontsW(
    hdc: *mut core::ffi::c_void,
    _lp_face_name: *const u16,
    lp_proc: *const core::ffi::c_void,
    l_param: usize,
) -> i32 {
    EnumFontFamiliesExW(hdc, core::ptr::null(), lp_proc, l_param, 0)
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetFontData(
    _hdc: *mut core::ffi::c_void,
    _dw_table: u32,
    _dw_offset: u32,
    _pv_buffer: *mut core::ffi::c_void,
    _cj_buffer: u32,
) -> u32 {
    0xFFFF_FFFF
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetOutlineTextMetricsW(
    _hdc: *mut core::ffi::c_void,
    _cj_copy: u32,
    _potm: *mut core::ffi::c_void,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetGlyphOutlineW(
    _hdc: *mut core::ffi::c_void,
    _u_char: u32,
    _fu_format: u32,
    lpgm: *mut core::ffi::c_void,
    _cj_buffer: u32,
    _pv_buffer: *mut core::ffi::c_void,
    _lpmat2: *const core::ffi::c_void,
) -> u32 {
    if !lpgm.is_null() {
        core::ptr::write_bytes(lpgm as *mut u8, 0, 20);
        *(lpgm as *mut u32).add(0) = 12;
        *(lpgm as *mut u32).add(1) = 16;
        *(lpgm as *mut i16).add(8) = 12;
    }
    0xFFFF_FFFF
}
}

cole_sys::cole_winapi! {
pub unsafe fn CreateDIBitmap(
    hdc: *mut core::ffi::c_void,
    pbmih: *const u32,
    _fl_init: u32,
    _pj_bits: *const core::ffi::c_void,
    _pbmi: *const core::ffi::c_void,
    _i_usage: u32,
) -> *mut core::ffi::c_void {
    let w = if !pbmih.is_null() { *pbmih.add(1) as i32 } else { 1 };
    let h = if !pbmih.is_null() { (*pbmih.add(2) as i32).abs() } else { 1 };
    CreateCompatibleBitmap(hdc, w.max(1), h.max(1))
}
}

cole_sys::cole_winapi! {
pub unsafe fn SetPixel(_hdc: *mut core::ffi::c_void, _x: i32, _y: i32, color: u32) -> u32 {
    color
}
}

cole_sys::cole_winapi! {
pub unsafe fn ExtCreateRegion(
    _lpx: *const core::ffi::c_void,
    _n_count: u32,
    _lp_data: *const core::ffi::c_void,
) -> *mut core::ffi::c_void {
    0x30001usize as *mut core::ffi::c_void
}
}

/// Resuelve cualquier símbolo exportado por `libcole-ui.so` (`user32.dll`, `gdi32.dll`, etc.)
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ui_resolve_symbol(name_ptr: *const u8, name_len: usize) -> usize {
    if name_ptr.is_null() || name_len == 0 {
        return 0;
    }
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
    match name {
        b"RegisterClassW" => fn_addr(RegisterClassW as *const ()),
        b"RegisterClassExW" => fn_addr(RegisterClassExW as *const ()),
        b"UnregisterClassW" => fn_addr(UnregisterClassW as *const ()),
        b"CreateWindowExW" => fn_addr(CreateWindowExW as *const ()),
        b"DefWindowProcW" => fn_addr(DefWindowProcW as *const ()),
        b"DefWindowProcA" => fn_addr(DefWindowProcA as *const ()),
        b"ShowWindow" => fn_addr(ShowWindow as *const ()),
        b"UpdateWindow" => fn_addr(UpdateWindow as *const ()),
        b"DestroyWindow" => fn_addr(DestroyWindow as *const ()),
        b"GetClientRect" => fn_addr(GetClientRect as *const ()),
        b"GetWindowRect" => fn_addr(GetWindowRect as *const ()),
        b"SetWindowPos" => fn_addr(SetWindowPos as *const ()),
        b"SetWindowTextW" => fn_addr(SetWindowTextW as *const ()),
        b"GetWindowLongPtrW" => fn_addr(GetWindowLongPtrW as *const ()),
        b"SetWindowLongPtrW" => fn_addr(SetWindowLongPtrW as *const ()),
        b"GetWindowLongPtrA" => fn_addr(GetWindowLongPtrA as *const ()),
        b"SetWindowLongPtrA" => fn_addr(SetWindowLongPtrA as *const ()),
        b"GetWindowLongA" => fn_addr(GetWindowLongA as *const ()),
        b"SetWindowLongA" => fn_addr(SetWindowLongA as *const ()),
        b"GetDesktopWindow" => fn_addr(GetDesktopWindow as *const ()),
        b"GetParent" => fn_addr(GetParent as *const ()),
        b"PostQuitMessage" => fn_addr(PostQuitMessage as *const ()),
        b"PeekMessageA" => fn_addr(PeekMessageA as *const ()),
        b"PeekMessageW" => fn_addr(PeekMessageW as *const ()),
        b"GetMessageA" => fn_addr(GetMessageA as *const ()),
        b"GetMessageW" => fn_addr(GetMessageW as *const ()),
        b"TranslateMessage" => fn_addr(TranslateMessage as *const ()),
        b"DispatchMessageA" => fn_addr(DispatchMessageA as *const ()),
        b"DispatchMessageW" => fn_addr(DispatchMessageW as *const ()),
        b"SendMessageW" => fn_addr(SendMessageW as *const ()),
        b"SendMessageA" => fn_addr(SendMessageA as *const ()),
        b"GetDC" => fn_addr(GetDC as *const ()),
        b"GetDCEx" => fn_addr(GetDCEx as *const ()),
        b"GetWindowDC" => fn_addr(GetWindowDC as *const ()),
        b"ReleaseDC" => fn_addr(ReleaseDC as *const ()),
        b"DeleteDC" => fn_addr(DeleteDC as *const ()),
        b"GetDeviceCaps" => fn_addr(GetDeviceCaps as *const ()),
        b"ChoosePixelFormat" => fn_addr(ChoosePixelFormat as *const ()),
        b"DescribePixelFormat" => fn_addr(DescribePixelFormat as *const ()),
        b"SetPixelFormat" => fn_addr(SetPixelFormat as *const ()),
        b"GetPixelFormat" => fn_addr(GetPixelFormat as *const ()),
        b"SwapBuffers" => fn_addr(SwapBuffers as *const ()),
        b"SaveDC" => fn_addr(SaveDC as *const ()),
        b"RestoreDC" => fn_addr(RestoreDC as *const ()),
        b"SelectObject" => fn_addr(SelectObject as *const ()),
        b"DeleteObject" => fn_addr(DeleteObject as *const ()),
        b"GdiFlush" => fn_addr(GdiFlush as *const ()),
        b"GetKeyState" => fn_addr(GetKeyState as *const ()),
        b"GetAsyncKeyState" => fn_addr(GetAsyncKeyState as *const ()),
        b"GetCursorPos" => fn_addr(GetCursorPos as *const ()),
        b"SetCursorPos" => fn_addr(SetCursorPos as *const ()),
        b"GetMessagePos" => fn_addr(GetMessagePos as *const ()),
        b"GetMessageTime" => fn_addr(GetMessageTime as *const ()),
        b"SetActiveWindow" => fn_addr(SetActiveWindow as *const ()),
        b"GetMessageExtraInfo" => fn_addr(GetMessageExtraInfo as *const ()),
        b"SetCapture" => fn_addr(SetCapture as *const ()),
        b"GetCapture" => fn_addr(GetCapture as *const ()),
        b"ReleaseCapture" => fn_addr(ReleaseCapture as *const ()),
        b"GetGUIThreadInfo" => fn_addr(GetGUIThreadInfo as *const ()),
        b"EnableMouseInPointer" => fn_addr(EnableMouseInPointer as *const ()),
        b"IsMouseInPointerEnabled" => fn_addr(IsMouseInPointerEnabled as *const ()),
        b"TrackMouseEvent" => fn_addr(TrackMouseEvent as *const ()),
        b"GetKeyboardState" => fn_addr(GetKeyboardState as *const ()),
        b"SetKeyboardState" => fn_addr(SetKeyboardState as *const ()),
        b"MapVirtualKeyA" => fn_addr(MapVirtualKeyA as *const ()),
        b"MapVirtualKeyW" => fn_addr(MapVirtualKeyW as *const ()),
        b"MapVirtualKeyExA" => fn_addr(MapVirtualKeyExA as *const ()),
        b"MapVirtualKeyExW" => fn_addr(MapVirtualKeyExW as *const ()),
        b"VkKeyScanA" => fn_addr(VkKeyScanA as *const ()),
        b"VkKeyScanW" => fn_addr(VkKeyScanW as *const ()),
        b"VkKeyScanExA" => fn_addr(VkKeyScanExA as *const ()),
        b"VkKeyScanExW" => fn_addr(VkKeyScanExW as *const ()),
        b"ToUnicode" => fn_addr(ToUnicode as *const ()),
        b"ToUnicodeEx" => fn_addr(ToUnicodeEx as *const ()),
        b"ToAscii" => fn_addr(ToAscii as *const ()),
        b"ToAsciiEx" => fn_addr(ToAsciiEx as *const ()),
        b"GetKeyNameTextW" => fn_addr(GetKeyNameTextW as *const ()),
        b"GetKeyNameTextA" => fn_addr(GetKeyNameTextA as *const ()),
        b"GetKeyboardLayout" => fn_addr(GetKeyboardLayout as *const ()),
        b"GetKeyboardLayoutNameW" => fn_addr(GetKeyboardLayoutNameW as *const ()),
        b"ShowCursor" => fn_addr(ShowCursor as *const ()),
        b"SetCursor" => fn_addr(SetCursor as *const ()),
        b"LoadCursorA" => fn_addr(LoadCursorA as *const ()),
        b"LoadCursorW" => fn_addr(LoadCursorW as *const ()),
        b"LoadCursorFromFileA" => fn_addr(LoadCursorFromFileA as *const ()),
        b"LoadCursorFromFileW" => fn_addr(LoadCursorFromFileW as *const ()),
        b"DestroyCursor" => fn_addr(DestroyCursor as *const ()),
        b"ClipCursor" => fn_addr(ClipCursor as *const ()),
        b"SetForegroundWindow" => fn_addr(SetForegroundWindow as *const ()),
        b"AllowSetForegroundWindow" => fn_addr(AllowSetForegroundWindow as *const ()),
        b"SetFocus" => fn_addr(SetFocus as *const ()),
        b"GetFocus" => fn_addr(GetFocus as *const ()),
        b"GetActiveWindow" => fn_addr(GetActiveWindow as *const ()),
        b"IsWindowVisible" => fn_addr(IsWindowVisible as *const ()),
        b"IsIconic" => fn_addr(IsIconic as *const ()),
        b"ClientToScreen" => fn_addr(ClientToScreen as *const ()),
        b"ScreenToClient" => fn_addr(ScreenToClient as *const ()),
        b"PtInRect" => fn_addr(cole_PtInRect as *const ()),
        b"cole_PtInRect" => fn_addr(cole_PtInRect as *const ()),
        b"CopyRect" => fn_addr(CopyRect as *const ()),
        b"OffsetRect" => fn_addr(OffsetRect as *const ()),
        b"SetRect" => fn_addr(SetRect as *const ()),
        b"AdjustWindowRectEx" => fn_addr(AdjustWindowRectEx as *const ()),
        b"AdjustWindowRectExForDpi" => fn_addr(AdjustWindowRectExForDpi as *const ()),
        b"GetDoubleClickTime" => fn_addr(GetDoubleClickTime as *const ()),
        b"GetCaretBlinkTime" => fn_addr(GetCaretBlinkTime as *const ()),
        b"GetSystemMetrics" => fn_addr(GetSystemMetrics as *const ()),
        b"EnumDisplayMonitors" => fn_addr(EnumDisplayMonitors as *const ()),
        b"GetMonitorInfoW" => fn_addr(GetMonitorInfoW as *const ()),
        b"GetMonitorInfoA" => fn_addr(GetMonitorInfoA as *const ()),
        b"MonitorFromRect" => fn_addr(MonitorFromRect as *const ()),
        b"MonitorFromWindow" => fn_addr(MonitorFromWindow as *const ()),
        b"EnumDisplaySettingsW" => fn_addr(EnumDisplaySettingsW as *const ()),
        b"EnumDisplaySettingsA" => fn_addr(EnumDisplaySettingsA as *const ()),
        b"EnumDisplaySettingsExW" => fn_addr(EnumDisplaySettingsExW as *const ()),
        b"EnumDisplaySettingsExA" => fn_addr(EnumDisplaySettingsExA as *const ()),
        b"EnumDisplayDevicesW" => fn_addr(EnumDisplayDevicesW as *const ()),
        b"EnumDisplayDevicesA" => fn_addr(EnumDisplayDevicesA as *const ()),
        b"SystemParametersInfoW" => fn_addr(SystemParametersInfoW as *const ()),
        b"SystemParametersInfoA" => fn_addr(SystemParametersInfoA as *const ()),
        b"GetWindowPlacement" => fn_addr(GetWindowPlacement as *const ()),
        b"MessageBoxW" => fn_addr(MessageBoxW as *const ()),
        b"MessageBoxA" => fn_addr(MessageBoxA as *const ()),
        b"SetTimer" => fn_addr(SetTimer as *const ()),
        b"KillTimer" => fn_addr(KillTimer as *const ()),
        b"LoadIconA" => fn_addr(LoadIconA as *const ()),
        b"LoadIconW" => fn_addr(LoadIconW as *const ()),
        b"DestroyIcon" => fn_addr(DestroyIcon as *const ()),
        b"LoadImageW" => fn_addr(LoadImageW as *const ()),
        b"LoadImageA" => fn_addr(LoadImageA as *const ()),
        b"DialogBoxParamW" => fn_addr(DialogBoxParamW as *const ()),
        b"CreateDialogParamW" => fn_addr(CreateDialogParamW as *const ()),
        b"CreateDialogParamA" => fn_addr(CreateDialogParamA as *const ()),
        b"CreateDialogIndirectParamW" => fn_addr(CreateDialogIndirectParamW as *const ()),
        b"CreateDialogIndirectParamA" => fn_addr(CreateDialogIndirectParamA as *const ()),
        b"IsDialogMessageW" => fn_addr(IsDialogMessageW as *const ()),
        b"IsDialogMessageA" => fn_addr(IsDialogMessageA as *const ()),
        b"GetDlgItem" => fn_addr(GetDlgItem as *const ()),
        b"EndDialog" => fn_addr(EndDialog as *const ()),
        b"SetDlgItemTextW" => fn_addr(SetDlgItemTextW as *const ()),
        b"SetDlgItemTextA" => fn_addr(SetDlgItemTextA as *const ()),
        b"SendDlgItemMessageW" => fn_addr(SendDlgItemMessageW as *const ()),
        b"SendDlgItemMessageA" => fn_addr(SendDlgItemMessageA as *const ()),
        b"OpenClipboard" => fn_addr(OpenClipboard as *const ()),
        b"CloseClipboard" => fn_addr(CloseClipboard as *const ()),
        b"EmptyClipboard" => fn_addr(EmptyClipboard as *const ()),
        b"SetClipboardData" => fn_addr(SetClipboardData as *const ()),
        b"GetClipboardData" => fn_addr(GetClipboardData as *const ()),
        b"IsClipboardFormatAvailable" => fn_addr(IsClipboardFormatAvailable as *const ()),
        b"RegisterWindowMessageA" => fn_addr(RegisterWindowMessageA as *const ()),
        b"RegisterWindowMessageW" => fn_addr(RegisterWindowMessageW as *const ()),
        b"SendMessageTimeoutA" => fn_addr(SendMessageTimeoutA as *const ()),
        b"SendMessageTimeoutW" => fn_addr(SendMessageTimeoutW as *const ()),
        b"GetWindow" => fn_addr(GetWindow as *const ()),
        b"ValidateRect" => fn_addr(ValidateRect as *const ()),
        b"InvalidateRect" => fn_addr(InvalidateRect as *const ()),
        b"DragDetect" => fn_addr(DragDetect as *const ()),
        b"RegisterDeviceNotificationW" => fn_addr(RegisterDeviceNotificationW as *const ()),
        b"UnregisterDeviceNotification" => fn_addr(UnregisterDeviceNotification as *const ()),
        b"GetProcessWindowStation" => fn_addr(GetProcessWindowStation as *const ()),
        b"GetThreadDesktop" => fn_addr(GetThreadDesktop as *const ()),
        b"GetUserObjectInformationW" => fn_addr(GetUserObjectInformationW as *const ()),
        b"GetUserObjectInformationA" => fn_addr(GetUserObjectInformationA as *const ()),
        b"GetRawInputDeviceList" => fn_addr(GetRawInputDeviceList as *const ()),
        b"RegisterRawInputDevices" => fn_addr(RegisterRawInputDevices as *const ()),
        b"GetRegisteredRawInputDevices" => fn_addr(GetRegisteredRawInputDevices as *const ()),
        b"GetRawInputDeviceInfoW" => fn_addr(GetRawInputDeviceInfoW as *const ()),
        b"GetRawInputDeviceInfoA" => fn_addr(GetRawInputDeviceInfoA as *const ()),
        b"GetRawInputData" => fn_addr(GetRawInputData as *const ()),
        b"GetRawInputBuffer" => fn_addr(GetRawInputBuffer as *const ()),
        b"DefRawInputProc" => fn_addr(DefRawInputProc as *const ()),
        b"MsgWaitForMultipleObjects" => fn_addr(MsgWaitForMultipleObjects as *const ()),
        b"MsgWaitForMultipleObjectsEx" => fn_addr(MsgWaitForMultipleObjectsEx as *const ()),
        b"GetQueueStatus" => fn_addr(GetQueueStatus as *const ()),
        b"GetInputState" => fn_addr(GetInputState as *const ()),
        b"EnumWindows" => fn_addr(EnumWindows as *const ()),
        b"GetForegroundWindow" => fn_addr(GetForegroundWindow as *const ()),
        b"BringWindowToTop" => fn_addr(BringWindowToTop as *const ()),
        b"IsWindow" => fn_addr(IsWindow as *const ()),
        b"IsWindowEnabled" => fn_addr(IsWindowEnabled as *const ()),
        b"EnableWindow" => fn_addr(EnableWindow as *const ()),
        b"IsZoomed" => fn_addr(IsZoomed as *const ()),
        b"GetWindowLongW" => fn_addr(GetWindowLongW as *const ()),
        b"SetWindowLongW" => fn_addr(SetWindowLongW as *const ()),
        b"PostMessageW" => fn_addr(PostMessageW as *const ()),
        b"PostMessageA" => fn_addr(PostMessageA as *const ()),
        b"CallWindowProcW" => fn_addr(CallWindowProcW as *const ()),
        b"CallWindowProcA" => fn_addr(CallWindowProcA as *const ()),
        b"ChangeDisplaySettingsW" => fn_addr(ChangeDisplaySettingsW as *const ()),
        b"ChangeDisplaySettingsA" => fn_addr(ChangeDisplaySettingsA as *const ()),
        b"ChangeDisplaySettingsExW" => fn_addr(ChangeDisplaySettingsExW as *const ()),
        b"ChangeDisplaySettingsExA" => fn_addr(ChangeDisplaySettingsExA as *const ()),
        b"SetProcessDPIAware" => fn_addr(SetProcessDPIAware as *const ()),
        b"GetDpiForWindow" => fn_addr(GetDpiForWindow as *const ()),
        b"GetDpiForSystem" => fn_addr(GetDpiForSystem as *const ()),
        b"CreateCompatibleDC" => fn_addr(CreateCompatibleDC as *const ()),
        b"CreateCompatibleBitmap" => fn_addr(CreateCompatibleBitmap as *const ()),
        b"GetStockObject" => fn_addr(GetStockObject as *const ()),

        // --- SHELL32.dll ---
        b"GetWindowThreadProcessId" => fn_addr(GetWindowThreadProcessId as *const ()),
        b"SHGetSpecialFolderPathA" => fn_addr(SHGetSpecialFolderPathA as *const ()),
        b"SHGetSpecialFolderLocation" => fn_addr(SHGetSpecialFolderLocation as *const ()),
        b"SHBrowseForFolderW" => fn_addr(SHBrowseForFolderW as *const ()),
        b"SHBrowseForFolderA" => fn_addr(SHBrowseForFolderA as *const ()),
        b"SHGetPathFromIDListW" => fn_addr(SHGetPathFromIDListW as *const ()),
        b"SHGetPathFromIDListA" => fn_addr(SHGetPathFromIDListA as *const ()),
        b"SHGetPathFromIDListEx" => fn_addr(SHGetPathFromIDListEx as *const ()),
        b"ILFree" => fn_addr(ILFree as *const ()),
        b"ILCreateFromPathW" => fn_addr(ILCreateFromPathW as *const ()),
        b"ILCreateFromPathA" => fn_addr(ILCreateFromPathA as *const ()),
        b"SHGetDesktopFolder" => fn_addr(SHGetDesktopFolder as *const ()),
        b"SHGetFileInfoW" => fn_addr(SHGetFileInfoW as *const ()),
        b"SHGetFileInfoA" => fn_addr(SHGetFileInfoA as *const ()),
        b"GetOpenFileNameW" => fn_addr(GetOpenFileNameW as *const ()),
        b"GetOpenFileNameA" => fn_addr(GetOpenFileNameA as *const ()),
        b"GetSaveFileNameW" => fn_addr(GetSaveFileNameW as *const ()),
        b"GetSaveFileNameA" => fn_addr(GetSaveFileNameA as *const ()),
        b"CommDlgExtendedError" => fn_addr(CommDlgExtendedError as *const ()),
        b"ChooseColorW" => fn_addr(ChooseColorW as *const ()),
        b"ChooseColorA" => fn_addr(ChooseColorA as *const ()),
        b"ChooseFontW" => fn_addr(ChooseFontW as *const ()),
        b"ChooseFontA" => fn_addr(ChooseFontA as *const ()),
        b"PrintDlgW" => fn_addr(PrintDlgW as *const ()),
        b"PrintDlgA" => fn_addr(PrintDlgA as *const ()),
        b"PrintDlgExW" => fn_addr(PrintDlgExW as *const ()),
        b"PrintDlgExA" => fn_addr(PrintDlgExA as *const ()),
        b"SHGetFolderPathW" => fn_addr(SHGetFolderPathW as *const ()),
        b"SHGetFolderPathA" => fn_addr(SHGetFolderPathA as *const ()),
        b"SHGetSpecialFolderPathW" => fn_addr(SHGetSpecialFolderPathW as *const ()),
        b"SHGetKnownFolderPath" => fn_addr(SHGetKnownFolderPath as *const ()),
        b"SHFileOperationW" => fn_addr(SHFileOperationW as *const ()),
        b"SHFileOperationA" => fn_addr(SHFileOperationA as *const ()),
        b"ShellExecuteW" => fn_addr(ShellExecuteW as *const ()),
        b"ShellExecuteA" => fn_addr(ShellExecuteA as *const ()),
        b"ShellExecuteExW" => fn_addr(ShellExecuteExW as *const ()),
        b"ShellExecuteExA" => fn_addr(ShellExecuteExA as *const ()),
        b"CreatePolygonRgn" => fn_addr(CreatePolygonRgn as *const ()),
        b"GetPixel" => fn_addr(GetPixel as *const ()),
        b"SetDIBitsToDevice" => fn_addr(SetDIBitsToDevice as *const ()),
        b"SHGetPropertyStoreForWindow" => fn_addr(SHGetPropertyStoreForWindow as *const ()),
        b"SHCreateItemFromParsingName" => fn_addr(SHCreateItemFromParsingName as *const ()),
        b"SetCurrentProcessExplicitAppUserModelID" => fn_addr(SetCurrentProcessExplicitAppUserModelID as *const ()),
        b"Shell_NotifyIconW" => fn_addr(Shell_NotifyIconW as *const ()),
        b"Shell_NotifyIconGetRect" => fn_addr(Shell_NotifyIconGetRect as *const ()),
        b"ActivateKeyboardLayout" => fn_addr(ActivateKeyboardLayout as *const ()),
        b"AttachThreadInput" => fn_addr(AttachThreadInput as *const ()),
        b"CreateCaret" => fn_addr(CreateCaret as *const ()),
        b"DestroyCaret" => fn_addr(DestroyCaret as *const ()),
        b"SetCaretPos" => fn_addr(SetCaretPos as *const ()),
        b"CreatePopupMenu" => fn_addr(CreatePopupMenu as *const ()),
        b"DestroyMenu" => fn_addr(DestroyMenu as *const ()),
        b"GetMenuItemCount" => fn_addr(GetMenuItemCount as *const ()),
        b"GetMenuItemInfoW" => fn_addr(GetMenuItemInfoW as *const ()),
        b"GetMenuItemRect" => fn_addr(GetMenuItemRect as *const ()),
        b"InsertMenuItemW" => fn_addr(InsertMenuItemW as *const ()),
        b"RemoveMenu" => fn_addr(RemoveMenu as *const ()),
        b"SetMenuInfo" => fn_addr(SetMenuInfo as *const ()),
        b"SetMenuItemInfoW" => fn_addr(SetMenuItemInfoW as *const ()),
        b"TrackPopupMenuEx" => fn_addr(TrackPopupMenuEx as *const ()),
        b"TrackPopupMenu" => fn_addr(TrackPopupMenu as *const ()),
        b"AppendMenuA" => fn_addr(AppendMenuA as *const ()),
        b"AppendMenuW" => fn_addr(AppendMenuW as *const ()),
        b"InsertMenuA" => fn_addr(InsertMenuA as *const ()),
        b"InsertMenuW" => fn_addr(InsertMenuW as *const ()),
        b"CheckMenuItem" => fn_addr(CheckMenuItem as *const ()),
        b"GetSubMenu" => fn_addr(GetSubMenu as *const ()),
        b"GetMenuState" => fn_addr(GetMenuState as *const ()),
        b"ModifyMenuA" => fn_addr(ModifyMenuA as *const ()),
        b"ModifyMenuW" => fn_addr(ModifyMenuW as *const ()),
        b"SetMenuDefaultItem" => fn_addr(SetMenuDefaultItem as *const ()),
        b"SetRectEmpty" => fn_addr(SetRectEmpty as *const ()),
        b"FrameRect" => fn_addr(FrameRect as *const ()),
        b"InvertRect" => fn_addr(InvertRect as *const ()),
        b"DrawFocusRect" => fn_addr(DrawFocusRect as *const ()),
        b"GetMenuItemInfoA" => fn_addr(GetMenuItemInfoA as *const ()),
        b"SetMenuItemInfoA" => fn_addr(SetMenuItemInfoA as *const ()),
        b"CreateCursor" => fn_addr(CreateCursor as *const ()),
        b"GetCursorInfo" => fn_addr(GetCursorInfo as *const ()),
        b"GetKeyboardLayoutNameA" => fn_addr(GetKeyboardLayoutNameA as *const ()),
        b"RegisterDeviceNotificationA" => fn_addr(RegisterDeviceNotificationA as *const ()),
        b"SetProcessDpiAwarenessContext" => fn_addr(SetProcessDpiAwarenessContext as *const ()),
        b"GetSystemMetricsForDpi" => fn_addr(GetSystemMetricsForDpi as *const ()),
        b"FillRect" => fn_addr(FillRect as *const ()),
        b"GetKeyboardLayoutList" => fn_addr(GetKeyboardLayoutList as *const ()),
        b"IsProcessDPIAware" => fn_addr(IsProcessDPIAware as *const ()),
        b"RegisterClipboardFormatA" => fn_addr(RegisterClipboardFormatA as *const ()),
        b"RegisterClipboardFormatW" => fn_addr(RegisterClipboardFormatW as *const ()),
        b"GetClipboardFormatNameA" => fn_addr(GetClipboardFormatNameA as *const ()),
        b"GetClipboardFormatNameW" => fn_addr(GetClipboardFormatNameW as *const ()),
        b"EnumClipboardFormats" => fn_addr(EnumClipboardFormats as *const ()),
        b"CountClipboardFormats" => fn_addr(CountClipboardFormats as *const ()),
        b"GetClipboardOwner" => fn_addr(GetClipboardOwner as *const ()),
        b"GetOpenClipboardWindow" => fn_addr(GetOpenClipboardWindow as *const ()),
        b"AddClipboardFormatListener" => fn_addr(AddClipboardFormatListener as *const ()),
        b"RemoveClipboardFormatListener" => fn_addr(RemoveClipboardFormatListener as *const ()),
        b"SetClipboardViewer" => fn_addr(SetClipboardViewer as *const ()),
        b"ChangeClipboardChain" => fn_addr(ChangeClipboardChain as *const ()),
        b"SendInput" => fn_addr(SendInput as *const ()),
        b"SetWindowDisplayAffinity" => fn_addr(SetWindowDisplayAffinity as *const ()),
        b"WindowFromPoint" => fn_addr(WindowFromPoint as *const ()),
        b"CommandLineToArgvW" => fn_addr(CommandLineToArgvW as *const ()),
        b"DragAcceptFiles" => fn_addr(DragAcceptFiles as *const ()),
        b"DragQueryFileA" => fn_addr(DragQueryFileA as *const ()),
        b"DragQueryFileW" => fn_addr(DragQueryFileW as *const ()),
        b"DragQueryPoint" => fn_addr(DragQueryPoint as *const ()),
        b"DragFinish" => fn_addr(DragFinish as *const ()),
        b"ChangeWindowMessageFilterEx" => fn_addr(ChangeWindowMessageFilterEx as *const ()),
        b"ChangeWindowMessageFilter" => fn_addr(ChangeWindowMessageFilter as *const ()),

        // --- IMM32.dll ---
        b"ImmGetContext" => fn_addr(ImmGetContext as *const ()),
        b"ImmReleaseContext" => fn_addr(ImmReleaseContext as *const ()),
        b"ImmAssociateContext" => fn_addr(ImmAssociateContext as *const ()),
        b"ImmAssociateContextEx" => fn_addr(ImmAssociateContextEx as *const ()),
        b"ImmGetCompositionStringW" => fn_addr(ImmGetCompositionStringW as *const ()),
        b"ImmGetCompositionStringA" => fn_addr(ImmGetCompositionStringA as *const ()),
        b"ImmSetCompositionStringW" => fn_addr(ImmSetCompositionStringW as *const ()),
        b"ImmSetCompositionStringA" => fn_addr(ImmSetCompositionStringA as *const ()),
        b"ImmGetConversionStatus" => fn_addr(ImmGetConversionStatus as *const ()),
        b"ImmSetConversionStatus" => fn_addr(ImmSetConversionStatus as *const ()),
        b"ImmNotifyIME" => fn_addr(ImmNotifyIME as *const ()),
        b"ImmGetOpenStatus" => fn_addr(ImmGetOpenStatus as *const ()),
        b"ImmSetOpenStatus" => fn_addr(ImmSetOpenStatus as *const ()),
        b"ImmSetCompositionWindow" => fn_addr(ImmSetCompositionWindow as *const ()),
        b"ImmSetCandidateWindow" => fn_addr(ImmSetCandidateWindow as *const ()),
        b"ImmCreateContext" => fn_addr(ImmCreateContext as *const ()),
        b"ImmDestroyContext" => fn_addr(ImmDestroyContext as *const ()),

        // --- SETUPAPI.dll ---
        b"SetupDiGetClassDevsA" => fn_addr(SetupDiGetClassDevsA as *const ()),
        b"SetupDiGetClassDevsW" => fn_addr(SetupDiGetClassDevsW as *const ()),
        b"SetupDiEnumDeviceInfo" => fn_addr(SetupDiEnumDeviceInfo as *const ()),
        b"SetupDiEnumDeviceInterfaces" => fn_addr(SetupDiEnumDeviceInterfaces as *const ()),
        b"SetupDiGetDeviceInterfaceDetailW" => fn_addr(SetupDiGetDeviceInterfaceDetailW as *const ()),
        b"SetupDiGetDeviceInterfaceDetailA" => fn_addr(SetupDiGetDeviceInterfaceDetailA as *const ()),
        b"SetupDiDestroyDeviceInfoList" => fn_addr(SetupDiDestroyDeviceInfoList as *const ()),
        b"SetupDiGetDeviceRegistryPropertyW" => fn_addr(SetupDiGetDeviceRegistryPropertyW as *const ()),
        b"SetupDiGetDeviceRegistryPropertyA" => fn_addr(SetupDiGetDeviceRegistryPropertyA as *const ()),
        b"SetupDiGetDeviceInstanceIdA" => fn_addr(SetupDiGetDeviceInstanceIdA as *const ()),
        b"SetupDiGetDeviceInstanceIdW" => fn_addr(SetupDiGetDeviceInstanceIdW as *const ()),
        b"SetupDiGetDevicePropertyW" => fn_addr(SetupDiGetDevicePropertyW as *const ()),
        b"SetupDiCreateDeviceInfoList" => fn_addr(SetupDiCreateDeviceInfoList as *const ()),
        b"SetupDiGetClassDevsExA" => fn_addr(SetupDiGetClassDevsExA as *const ()),
        b"SetupDiGetClassDevsExW" => fn_addr(SetupDiGetClassDevsExW as *const ()),

        // --- HID.DLL ---
        b"HidD_GetHidGuid" => fn_addr(HidD_GetHidGuid as *const ()),
        b"HidD_GetPreparsedData" => fn_addr(HidD_GetPreparsedData as *const ()),
        b"HidD_FreePreparsedData" => fn_addr(HidD_FreePreparsedData as *const ()),
        b"HidD_GetAttributes" => fn_addr(HidD_GetAttributes as *const ()),
        b"HidD_GetManufacturerString" => fn_addr(HidD_GetManufacturerString as *const ()),
        b"HidD_GetProductString" => fn_addr(HidD_GetProductString as *const ()),
        b"HidD_GetSerialNumberString" => fn_addr(HidD_GetSerialNumberString as *const ()),
        b"HidP_GetCaps" => fn_addr(HidP_GetCaps as *const ()),
        b"HidP_GetButtonCaps" => fn_addr(HidP_GetButtonCaps as *const ()),
        b"HidP_GetValueCaps" => fn_addr(HidP_GetValueCaps as *const ()),
        b"HidP_MaxDataListLength" => fn_addr(HidP_MaxDataListLength as *const ()),
        b"HidP_GetData" => fn_addr(HidP_GetData as *const ()),
        b"HidP_SetUsages" => fn_addr(HidP_SetUsages as *const ()),
        b"HidP_SetUsageValue" => fn_addr(HidP_SetUsageValue as *const ()),
        b"HidD_SetFeature" => fn_addr(HidD_SetFeature as *const ()),
        b"HidD_GetFeature" => fn_addr(HidD_GetFeature as *const ()),
        b"HidD_SetOutputReport" => fn_addr(HidD_SetOutputReport as *const ()),
        b"HidD_GetInputReport" => fn_addr(HidD_GetInputReport as *const ()),
        b"HidD_SetNumInputBuffers" => fn_addr(HidD_SetNumInputBuffers as *const ()),
        b"HidD_GetNumInputBuffers" => fn_addr(HidD_GetNumInputBuffers as *const ()),
        b"HidD_FlushQueue" => fn_addr(HidD_FlushQueue as *const ()),
        b"HidD_GetIndexedString" => fn_addr(HidD_GetIndexedString as *const ()),
        b"HidD_GetPhysicalDescriptor" => fn_addr(HidD_GetPhysicalDescriptor as *const ()),
        b"HidD_GetConfiguration" => fn_addr(HidD_GetConfiguration as *const ()),
        b"HidD_SetConfiguration" => fn_addr(HidD_SetConfiguration as *const ()),
        b"HidP_GetUsages" => fn_addr(HidP_GetUsages as *const ()),
        b"HidP_GetUsagesEx" => fn_addr(HidP_GetUsagesEx as *const ()),
        b"HidP_GetUsageValue" => fn_addr(HidP_GetUsageValue as *const ()),
        b"HidP_GetScaledUsageValue" => fn_addr(HidP_GetScaledUsageValue as *const ()),
        b"HidP_GetUsageValueArray" => fn_addr(HidP_GetUsageValueArray as *const ()),
        b"HidP_MaxUsageListLength" => fn_addr(HidP_MaxUsageListLength as *const ()),
        b"HidP_GetLinkCollectionNodes" => fn_addr(HidP_GetLinkCollectionNodes as *const ()),
        b"HidP_GetSpecificButtonCaps" => fn_addr(HidP_GetSpecificButtonCaps as *const ()),
        b"HidP_GetSpecificValueCaps" => fn_addr(HidP_GetSpecificValueCaps as *const ()),
        b"HidP_InitializeReportForID" => fn_addr(HidP_InitializeReportForID as *const ()),
        b"HidP_SetData" => fn_addr(HidP_SetData as *const ()),
        b"HidP_UnsetUsages" => fn_addr(HidP_UnsetUsages as *const ()),
        b"GetWindowInfo" => fn_addr(GetWindowInfo as *const ()),
        b"GetTitleBarInfo" => fn_addr(GetTitleBarInfo as *const ()),
        b"DrawMenuBar" => fn_addr(DrawMenuBar as *const ()),
        b"DrawCaption" => fn_addr(DrawCaption as *const ()),
        b"DrawFrameControl" => fn_addr(DrawFrameControl as *const ()),
        b"DrawEdge" => fn_addr(DrawEdge as *const ()),
        b"MoveWindow" => fn_addr(MoveWindow as *const ()),
        b"AdjustWindowRect" => fn_addr(AdjustWindowRect as *const ()),
        b"GetCurrentInputMessageSource" => fn_addr(GetCurrentInputMessageSource as *const ()),
        b"GetPointerDevices" => fn_addr(GetPointerDevices as *const ()),
        b"GetPointerPenInfo" => fn_addr(GetPointerPenInfo as *const ()),
        b"GetPointerType" => fn_addr(GetPointerType as *const ()),
        b"GetPointerInfo" => fn_addr(GetPointerInfo as *const ()),
        b"GetPointerTouchInfo" => fn_addr(GetPointerTouchInfo as *const ()),
        b"GetPointerTouchInfoHistory" => fn_addr(GetPointerTouchInfoHistory as *const ()),
        b"GetPointerPenInfoHistory" => fn_addr(GetPointerPenInfoHistory as *const ()),
        b"XInputGetState" | b"XInputGetStateEx" => fn_addr(XInputGetState as *const ()),
        b"XInputSetState" => fn_addr(XInputSetState as *const ()),
        b"XInputGetCapabilities" => fn_addr(XInputGetCapabilities as *const ()),
        b"XInputEnable" => fn_addr(XInputEnable as *const ()),
        b"XInputGetBatteryInformation" => fn_addr(XInputGetBatteryInformation as *const ()),
        b"XInputGetKeystroke" => fn_addr(XInputGetKeystroke as *const ()),
        b"XInputGetDSoundAudioDeviceGuids" => fn_addr(XInputGetDSoundAudioDeviceGuids as *const ()),
        b"XInputGetAudioDeviceIds" => fn_addr(XInputGetAudioDeviceIds as *const ()),
        b"DirectInput8Create" => fn_addr(DirectInput8Create as *const ()),
        b"DwmGetWindowAttribute" => fn_addr(DwmGetWindowAttribute as *const ()),
        b"DwmSetWindowAttribute" => fn_addr(DwmSetWindowAttribute as *const ()),
        b"DwmIsCompositionEnabled" => fn_addr(DwmIsCompositionEnabled as *const ()),
        b"DwmExtendFrameIntoClientArea" => fn_addr(DwmExtendFrameIntoClientArea as *const ()),
        b"DwmFlush" => fn_addr(DwmFlush as *const ()),
        b"RegisterTouchWindow" => fn_addr(RegisterTouchWindow as *const ()),
        b"UnregisterTouchWindow" => fn_addr(UnregisterTouchWindow as *const ()),
        b"IsTouchWindow" => fn_addr(IsTouchWindow as *const ()),
        b"GetTouchInputInfo" => fn_addr(GetTouchInputInfo as *const ()),
        b"CloseTouchInputHandle" => fn_addr(CloseTouchInputHandle as *const ()),
        b"cole_ui_get_wayland" => fn_addr(cole_ui_get_wayland as *const ()),
        b"cole_ui_pump" => fn_addr(cole_ui_pump as *const ()),
        b"CreateBitmap" => fn_addr(CreateBitmap as *const ()),
        b"BitBlt" => fn_addr(BitBlt as *const ()),
        b"StretchBlt" => fn_addr(StretchBlt as *const ()),
        b"CreateIconIndirect" => fn_addr(CreateIconIndirect as *const ()),
        b"IsWindowUnicode" => fn_addr(IsWindowUnicode as *const ()),
        b"MonitorFromPoint" => fn_addr(MonitorFromPoint as *const ()),
        b"GetDisplayConfigBufferSizes" => fn_addr(GetDisplayConfigBufferSizes as *const ()),
        b"QueryDisplayConfig" => fn_addr(QueryDisplayConfig as *const ()),
        b"DisplayConfigGetDeviceInfo" => fn_addr(DisplayConfigGetDeviceInfo as *const ()),
        b"SetupDiOpenDevRegKey" => fn_addr(SetupDiOpenDevRegKey as *const ()),
        b"D3DKMTCloseAdapter" => fn_addr(D3DKMTCloseAdapter as *const ()),
        b"D3DKMTCreateDCFromMemory" => fn_addr(D3DKMTCreateDCFromMemory as *const ()),
        b"D3DKMTCreateDevice" => fn_addr(D3DKMTCreateDevice as *const ()),
        b"D3DKMTCreateKeyedMutex2" => fn_addr(D3DKMTCreateKeyedMutex2 as *const ()),
        b"D3DKMTDestroyAllocation" => fn_addr(D3DKMTDestroyAllocation as *const ()),
        b"D3DKMTDestroyDCFromMemory" => fn_addr(D3DKMTDestroyDCFromMemory as *const ()),
        b"D3DKMTDestroyDevice" => fn_addr(D3DKMTDestroyDevice as *const ()),
        b"D3DKMTDestroyKeyedMutex" => fn_addr(D3DKMTDestroyKeyedMutex as *const ()),
        b"D3DKMTDestroySynchronizationObject" => fn_addr(D3DKMTDestroySynchronizationObject as *const ()),
        b"D3DKMTEscape" => fn_addr(D3DKMTEscape as *const ()),
        b"D3DKMTOpenAdapterFromLuid" => fn_addr(D3DKMTOpenAdapterFromLuid as *const ()),
        b"D3DKMTOpenKeyedMutex" => fn_addr(D3DKMTOpenKeyedMutex as *const ()),
        b"D3DKMTOpenResource2" => fn_addr(D3DKMTOpenResource2 as *const ()),
        b"D3DKMTOpenResourceFromNtHandle" => fn_addr(D3DKMTOpenResourceFromNtHandle as *const ()),
        b"D3DKMTOpenSyncObjectFromNtHandle" => fn_addr(D3DKMTOpenSyncObjectFromNtHandle as *const ()),
        b"D3DKMTOpenSynchronizationObject" => fn_addr(D3DKMTOpenSynchronizationObject as *const ()),
        b"D3DKMTAcquireKeyedMutex" => fn_addr(D3DKMTAcquireKeyedMutex as *const ()),
        b"D3DKMTReleaseKeyedMutex" => fn_addr(D3DKMTReleaseKeyedMutex as *const ()),
        b"D3DKMTQueryResourceInfo" => fn_addr(D3DKMTQueryResourceInfo as *const ()),
        b"D3DKMTQueryResourceInfoFromNtHandle" => fn_addr(D3DKMTQueryResourceInfoFromNtHandle as *const ()),
        b"D3DKMTShareObjects" => fn_addr(D3DKMTShareObjects as *const ()),
        b"InflateRect" => fn_addr(InflateRect as *const ()),
        b"UnionRect" => fn_addr(UnionRect as *const ()),
        b"SubtractRect" => fn_addr(SubtractRect as *const ()),
        b"IsRectEmpty" => fn_addr(IsRectEmpty as *const ()),
        b"EqualRect" => fn_addr(EqualRect as *const ()),
        b"LookupIconIdFromDirectoryEx" => fn_addr(LookupIconIdFromDirectoryEx as *const ()),
        b"LookupIconIdFromDirectory" => fn_addr(LookupIconIdFromDirectory as *const ()),
        b"CreateIconFromResourceEx" => fn_addr(CreateIconFromResourceEx as *const ()),
        b"CreateIconFromResource" => fn_addr(CreateIconFromResource as *const ()),
        b"GetIconInfo" => fn_addr(GetIconInfo as *const ()),
        b"CopyIcon" => fn_addr(CopyIcon as *const ()),
        b"DrawIcon" => fn_addr(DrawIcon as *const ()),
        b"DrawIconEx" => fn_addr(DrawIconEx as *const ()),
        b"GetObjectW" => fn_addr(GetObjectW as *const ()),
        b"GetObjectA" => fn_addr(GetObjectA as *const ()),
        b"DialogBoxParamA" => fn_addr(DialogBoxParamA as *const ()),
        b"SHCreateDirectoryExW" => fn_addr(SHCreateDirectoryExW as *const ()),
        b"SHCreateDirectoryExA" => fn_addr(SHCreateDirectoryExA as *const ()),
        b"CreateRectRgn" => fn_addr(CreateRectRgn as *const ()),
        b"CreateRectRgnIndirect" => fn_addr(CreateRectRgnIndirect as *const ()),
        b"CreateRoundRectRgn" => fn_addr(CreateRoundRectRgn as *const ()),
        b"SetRectRgn" => fn_addr(SetRectRgn as *const ()),
        b"CombineRgn" => fn_addr(CombineRgn as *const ()),
        b"GetRgnBox" => fn_addr(GetRgnBox as *const ()),
        b"OffsetRgn" => fn_addr(OffsetRgn as *const ()),
        b"PtInRegion" => fn_addr(PtInRegion as *const ()),
        b"RectInRegion" => fn_addr(RectInRegion as *const ()),
        b"EqualRgn" => fn_addr(EqualRgn as *const ()),
        b"WindowFromDC" => fn_addr(WindowFromDC as *const ()),
        b"DwmGetColorizationColor" => fn_addr(DwmGetColorizationColor as *const ()),
        b"DwmEnableBlurBehindWindow" => fn_addr(DwmEnableBlurBehindWindow as *const ()),
        b"DwmDefWindowProc" => fn_addr(DwmDefWindowProc as *const ()),
        b"SetupDiOpenDeviceInterfaceRegKey" => fn_addr(SetupDiOpenDeviceInterfaceRegKey as *const ()),
        b"SetupDiGetDeviceInterfaceAlias" => fn_addr(SetupDiGetDeviceInterfaceAlias as *const ()),
        b"CallNextHookEx" => fn_addr(CallNextHookEx as *const ()),
        b"SetWindowsHookExW" => fn_addr(SetWindowsHookExW as *const ()),
        b"SetWindowsHookExA" => fn_addr(SetWindowsHookExA as *const ()),
        b"UnhookWindowsHookEx" => fn_addr(UnhookWindowsHookEx as *const ()),
        b"CopyImage" => fn_addr(CopyImage as *const ()),
        b"RegisterClassExA" => fn_addr(RegisterClassExA as *const ()),
        b"RegisterClassA" => fn_addr(RegisterClassA as *const ()),
        b"UnregisterClassA" => fn_addr(UnregisterClassA as *const ()),
        b"CreateWindowExA" => fn_addr(CreateWindowExA as *const ()),
        b"DialogBoxIndirectParamW" => fn_addr(DialogBoxIndirectParamW as *const ()),
        b"DialogBoxIndirectParamA" => fn_addr(DialogBoxIndirectParamA as *const ()),
        b"DrawTextW" => fn_addr(DrawTextW as *const ()),
        b"DrawTextA" => fn_addr(DrawTextA as *const ()),
        b"DrawTextExW" => fn_addr(DrawTextExW as *const ()),
        b"DrawTextExA" => fn_addr(DrawTextExA as *const ()),
        b"EnumChildWindows" => fn_addr(EnumChildWindows as *const ()),
        b"FlashWindowEx" => fn_addr(FlashWindowEx as *const ()),
        b"FlashWindow" => fn_addr(FlashWindow as *const ()),
        b"GetClassInfoExW" => fn_addr(GetClassInfoExW as *const ()),
        b"GetClassInfoExA" => fn_addr(GetClassInfoExA as *const ()),
        b"GetClassInfoW" => fn_addr(GetClassInfoW as *const ()),
        b"GetClassInfoA" => fn_addr(GetClassInfoA as *const ()),
        b"GetClassNameW" => fn_addr(GetClassNameW as *const ()),
        b"GetClassNameA" => fn_addr(GetClassNameA as *const ()),
        b"GetClipCursor" => fn_addr(GetClipCursor as *const ()),
        b"GetClipboardSequenceNumber" => fn_addr(GetClipboardSequenceNumber as *const ()),
        b"GetMenu" => fn_addr(GetMenu as *const ()),
        b"SetMenu" => fn_addr(SetMenu as *const ()),
        b"GetPropW" => fn_addr(GetPropW as *const ()),
        b"SetPropW" => fn_addr(SetPropW as *const ()),
        b"RemovePropW" => fn_addr(RemovePropW as *const ()),
        b"GetPropA" => fn_addr(GetPropA as *const ()),
        b"SetPropA" => fn_addr(SetPropA as *const ()),
        b"RemovePropA" => fn_addr(RemovePropA as *const ()),
        b"GetUpdateRect" => fn_addr(GetUpdateRect as *const ()),
        b"GetWindowTextLengthW" => fn_addr(GetWindowTextLengthW as *const ()),
        b"GetWindowTextW" => fn_addr(GetWindowTextW as *const ()),
        b"GetWindowTextLengthA" => fn_addr(GetWindowTextLengthA as *const ()),
        b"GetWindowTextA" => fn_addr(GetWindowTextA as *const ()),
        b"SetWindowTextA" => fn_addr(SetWindowTextA as *const ()),
        b"IntersectRect" => fn_addr(IntersectRect as *const ()),
        b"MessageBeep" => fn_addr(MessageBeep as *const ()),
        b"PostThreadMessageW" => fn_addr(PostThreadMessageW as *const ()),
        b"PostThreadMessageA" => fn_addr(PostThreadMessageA as *const ()),
        b"SetLayeredWindowAttributes" => fn_addr(SetLayeredWindowAttributes as *const ()),
        b"GetLayeredWindowAttributes" => fn_addr(GetLayeredWindowAttributes as *const ()),
        b"SetWindowRgn" => fn_addr(SetWindowRgn as *const ()),
        b"GetWindowRgn" => fn_addr(GetWindowRgn as *const ()),
        b"WaitForInputIdle" => fn_addr(WaitForInputIdle as *const ()),
        b"ExtractIconExW" => fn_addr(ExtractIconExW as *const ()),
        b"ExtractIconExA" => fn_addr(ExtractIconExA as *const ()),
        b"ExtractIconW" => fn_addr(ExtractIconW as *const ()),
        b"ExtractIconA" => fn_addr(ExtractIconA as *const ()),
        b"CreateDCW" => fn_addr(CreateDCW as *const ()),
        b"CreateDCA" => fn_addr(CreateDCA as *const ()),
        b"CreateICW" => fn_addr(CreateICW as *const ()),
        b"CreateICA" => fn_addr(CreateICA as *const ()),
        b"CreateDIBSection" => fn_addr(CreateDIBSection as *const ()),
        b"GetDIBits" => fn_addr(GetDIBits as *const ()),
        b"SetDIBits" => fn_addr(SetDIBits as *const ()),
        b"CreateFontIndirectW" => fn_addr(CreateFontIndirectW as *const ()),
        b"CreateFontIndirectA" => fn_addr(CreateFontIndirectA as *const ()),
        b"CreateFontW" => fn_addr(CreateFontW as *const ()),
        b"CreateFontA" => fn_addr(CreateFontA as *const ()),
        b"CreatePen" => fn_addr(CreatePen as *const ()),
        b"CreatePenIndirect" => fn_addr(CreatePenIndirect as *const ()),
        b"CreateSolidBrush" => fn_addr(CreateSolidBrush as *const ()),
        b"CreateBrushIndirect" => fn_addr(CreateBrushIndirect as *const ()),
        b"ExtTextOutW" => fn_addr(ExtTextOutW as *const ()),
        b"ExtTextOutA" => fn_addr(ExtTextOutA as *const ()),
        b"TextOutW" => fn_addr(TextOutW as *const ()),
        b"TextOutA" => fn_addr(TextOutA as *const ()),
        b"GetDeviceGammaRamp" => fn_addr(GetDeviceGammaRamp as *const ()),
        b"SetDeviceGammaRamp" => fn_addr(SetDeviceGammaRamp as *const ()),
        b"GetICMProfileW" => fn_addr(GetICMProfileW as *const ()),
        b"GetICMProfileA" => fn_addr(GetICMProfileA as *const ()),
        b"GetTextExtentPoint32W" => fn_addr(GetTextExtentPoint32W as *const ()),
        b"GetTextExtentPoint32A" => fn_addr(GetTextExtentPoint32A as *const ()),
        b"GetTextMetricsW" => fn_addr(GetTextMetricsW as *const ()),
        b"GetTextMetricsA" => fn_addr(GetTextMetricsA as *const ()),
        b"Rectangle" => fn_addr(Rectangle as *const ()),
        b"Ellipse" => fn_addr(Ellipse as *const ()),
        b"MoveToEx" => fn_addr(MoveToEx as *const ()),
        b"LineTo" => fn_addr(LineTo as *const ()),
        b"SetBkMode" => fn_addr(SetBkMode as *const ()),
        b"GetBkMode" => fn_addr(GetBkMode as *const ()),
        b"SetTextColor" => fn_addr(SetTextColor as *const ()),
        b"GetTextColor" => fn_addr(GetTextColor as *const ()),
        b"SetBkColor" => fn_addr(SetBkColor as *const ()),
        b"GetBkColor" => fn_addr(GetBkColor as *const ()),
        b"CM_Locate_DevNodeA" => fn_addr(CM_Locate_DevNodeA as *const ()),
        b"CM_Locate_DevNodeW" => fn_addr(CM_Locate_DevNodeW as *const ()),
        b"CM_Get_Parent" => fn_addr(CM_Get_Parent as *const ()),
        b"CM_Get_Child" => fn_addr(CM_Get_Child as *const ()),
        b"CM_Get_Sibling" => fn_addr(CM_Get_Sibling as *const ()),
        b"CM_Get_Device_IDA" => fn_addr(CM_Get_Device_IDA as *const ()),
        b"CM_Get_Device_IDW" => fn_addr(CM_Get_Device_IDW as *const ()),
        b"CM_Get_Device_ID_Size" => fn_addr(CM_Get_Device_ID_Size as *const ()),
        b"ImmGetCandidateListW" => fn_addr(ImmGetCandidateListW as *const ()),
        b"ImmGetCandidateListA" => fn_addr(ImmGetCandidateListA as *const ()),
        b"ImmGetCandidateListCountW" => fn_addr(ImmGetCandidateListCountW as *const ()),
        b"ImmGetCandidateListCountA" => fn_addr(ImmGetCandidateListCountA as *const ()),
        b"ImmGetIMEFileNameA" => fn_addr(ImmGetIMEFileNameA as *const ()),
        b"ImmGetIMEFileNameW" => fn_addr(ImmGetIMEFileNameW as *const ()),
        b"ImmLockIMC" => fn_addr(ImmLockIMC as *const ()),
        b"ImmUnlockIMC" => fn_addr(ImmUnlockIMC as *const ()),
        b"ImmGetIMCLockCount" => fn_addr(ImmGetIMCLockCount as *const ()),
        b"ImmLockIMCC" => fn_addr(ImmLockIMCC as *const ()),
        b"ImmUnlockIMCC" => fn_addr(ImmUnlockIMCC as *const ()),
        b"ImmGetIMCCLockCount" => fn_addr(ImmGetIMCCLockCount as *const ()),
        b"ImmCreateIMCC" => fn_addr(ImmCreateIMCC as *const ()),
        b"ImmDestroyIMCC" => fn_addr(ImmDestroyIMCC as *const ()),
        b"ImmReSizeIMCC" => fn_addr(ImmReSizeIMCC as *const ()),
        b"ImmGetIMCCSize" => fn_addr(ImmGetIMCCSize as *const ()),
        b"ImmGetDefaultIMEWnd" => fn_addr(ImmGetDefaultIMEWnd as *const ()),
        b"ImmIsIME" => fn_addr(ImmIsIME as *const ()),
        b"ImmIsUIMessageA" => fn_addr(ImmIsUIMessageA as *const ()),
        b"ImmIsUIMessageW" => fn_addr(ImmIsUIMessageW as *const ()),
        b"ImmGetProperty" => fn_addr(ImmGetProperty as *const ()),
        b"ImmGetDescriptionA" => fn_addr(ImmGetDescriptionA as *const ()),
        b"ImmGetDescriptionW" => fn_addr(ImmGetDescriptionW as *const ()),
        b"ImmGetCompositionWindow" => fn_addr(ImmGetCompositionWindow as *const ()),
        b"ImmGetCandidateWindow" => fn_addr(ImmGetCandidateWindow as *const ()),
        b"ImmGetCompositionFontA" => fn_addr(ImmGetCompositionFontA as *const ()),
        b"ImmGetCompositionFontW" => fn_addr(ImmGetCompositionFontW as *const ()),
        b"ImmSetCompositionFontA" => fn_addr(ImmSetCompositionFontA as *const ()),
        b"ImmSetCompositionFontW" => fn_addr(ImmSetCompositionFontW as *const ()),
        b"ImmSimulateHotKey" => fn_addr(ImmSimulateHotKey as *const ()),
        b"ImmDisableIME" => fn_addr(ImmDisableIME as *const ()),
        b"ImmDisableTextFrameService" => fn_addr(ImmDisableTextFrameService as *const ()),
        b"ImmDisableLegacyIME" => fn_addr(ImmDisableLegacyIME as *const ()),
        b"ImmGetVirtualKey" => fn_addr(ImmGetVirtualKey as *const ()),
        b"ImmEscapeA" => fn_addr(ImmEscapeA as *const ()),
        b"ImmEscapeW" => fn_addr(ImmEscapeW as *const ()),
        b"ImmConfigureIMEA" => fn_addr(ImmConfigureIMEA as *const ()),
        b"ImmConfigureIMEW" => fn_addr(ImmConfigureIMEW as *const ()),
        b"ImmGetGuideLineA" => fn_addr(ImmGetGuideLineA as *const ()),
        b"ImmGetGuideLineW" => fn_addr(ImmGetGuideLineW as *const ()),
        b"ImmGetStatusWindowPos" => fn_addr(ImmGetStatusWindowPos as *const ()),
        b"ImmSetStatusWindowPos" => fn_addr(ImmSetStatusWindowPos as *const ()),
        b"ImmGenerateMessage" => fn_addr(ImmGenerateMessage as *const ()),
        b"ImmRequestMessageA" => fn_addr(ImmRequestMessageA as *const ()),
        b"ImmRequestMessageW" => fn_addr(ImmRequestMessageW as *const ()),
        b"ImmEnumInputContext" => fn_addr(ImmEnumInputContext as *const ()),
        b"GetClassLongPtrW" => fn_addr(GetClassLongPtrW as *const ()),
        b"GetClassLongPtrA" => fn_addr(GetClassLongPtrA as *const ()),
        b"GetClassLongW" => fn_addr(GetClassLongW as *const ()),
        b"GetClassLongA" => fn_addr(GetClassLongA as *const ()),
        b"SetClassLongPtrW" => fn_addr(SetClassLongPtrW as *const ()),
        b"SetClassLongPtrA" => fn_addr(SetClassLongPtrA as *const ()),
        b"SetClassLongW" => fn_addr(SetClassLongW as *const ()),
        b"SetClassLongA" => fn_addr(SetClassLongA as *const ()),
        b"GetClassWord" => fn_addr(GetClassWord as *const ()),
        b"SetClassWord" => fn_addr(SetClassWord as *const ()),
        b"CreateIcon" => fn_addr(CreateIcon as *const ()),
        b"LoadStringW" => fn_addr(LoadStringW as *const ()),
        b"LoadStringA" => fn_addr(LoadStringA as *const ()),
        b"GetPriorityClipboardFormat" => fn_addr(GetPriorityClipboardFormat as *const ()),
        b"GetSysColor" => fn_addr(GetSysColor as *const ()),
        b"BeginPaint" => fn_addr(BeginPaint as *const ()),
        b"EndPaint" => fn_addr(EndPaint as *const ()),
        b"GetSystemMenu" => fn_addr(GetSystemMenu as *const ()),
        b"GetCursor" => fn_addr(GetCursor as *const ()),
        b"CreateAcceleratorTableW" => fn_addr(CreateAcceleratorTableW as *const ()),
        b"DestroyAcceleratorTable" => fn_addr(DestroyAcceleratorTable as *const ()),
        b"TranslateAcceleratorW" => fn_addr(TranslateAcceleratorW as *const ()),
        b"LoadAcceleratorsW" => fn_addr(LoadAcceleratorsW as *const ()),
        b"WaitMessage" => fn_addr(WaitMessage as *const ()),
        b"EnumFontFamiliesExW" => fn_addr(EnumFontFamiliesExW as *const ()),
        b"EnumFontsW" => fn_addr(EnumFontsW as *const ()),
        b"GetFontData" => fn_addr(GetFontData as *const ()),
        b"GetOutlineTextMetricsW" => fn_addr(GetOutlineTextMetricsW as *const ()),
        b"GetGlyphOutlineW" => fn_addr(GetGlyphOutlineW as *const ()),
        b"CreateDIBitmap" => fn_addr(CreateDIBitmap as *const ()),
        b"SetPixel" => fn_addr(SetPixel as *const ()),
        b"ExtCreateRegion" => fn_addr(ExtCreateRegion as *const ()),
        b"AddFontMemResourceEx" => fn_addr(AddFontMemResourceEx as *const ()),
        b"RemoveFontMemResourceEx" => fn_addr(RemoveFontMemResourceEx as *const ()),
        b"AddFontResourceExW" => fn_addr(AddFontResourceExW as *const ()),
        b"RemoveFontResourceExW" => fn_addr(RemoveFontResourceExW as *const ()),
        b"SHGetMalloc" => fn_addr(SHGetMalloc as *const ()),
        b"FindWindowExW" => fn_addr(FindWindowExW as *const ()),
        b"CreateMenu" => fn_addr(CreateMenu as *const ()),
        b"RedrawWindow" => fn_addr(RedrawWindow as *const ()),
        b"GetDlgItemInt" => fn_addr(GetDlgItemInt as *const ()),
        b"MapDialogRect" => fn_addr(MapDialogRect as *const ()),
        b"SetParent" => fn_addr(SetParent as *const ()),
        b"LockWindowUpdate" => fn_addr(LockWindowUpdate as *const ()),
        b"SetDlgItemInt" => fn_addr(SetDlgItemInt as *const ()),
        b"GetScrollInfo" => fn_addr(GetScrollInfo as *const ()),
        b"GetDlgItemTextW" => fn_addr(GetDlgItemTextW as *const ()),
        b"MapWindowPoints" => fn_addr(MapWindowPoints as *const ()),
        b"GetDlgCtrlID" => fn_addr(GetDlgCtrlID as *const ()),
        b"SetScrollInfo" => fn_addr(SetScrollInfo as *const ()),
        b"GetDialogBaseUnits" => fn_addr(GetDialogBaseUnits as *const ()),
        b"SetWindowPlacement" => fn_addr(SetWindowPlacement as *const ()),
        b"GetMenuItemID" => fn_addr(GetMenuItemID as *const ()),
        b"DeleteMenu" => fn_addr(DeleteMenu as *const ()),
        b"EnableMenuItem" => fn_addr(EnableMenuItem as *const ()),
        b"EnumThreadWindows" => fn_addr(EnumThreadWindows as *const ()),
        b"DuplicateIcon" => fn_addr(DuplicateIcon as *const ()),
        b"D3DXMatrixMultiply" => fn_addr(D3DXMatrixMultiply as *const ()),
        b"D3DXMatrixTranspose" => fn_addr(D3DXMatrixTranspose as *const ()),
        b"D3DXMatrixLookAtLH" => fn_addr(D3DXMatrixLookAtLH as *const ()),
        b"D3DXVec3Project" => fn_addr(D3DXVec3Project as *const ()),
        b"D3DXMatrixIdentity" => fn_addr(D3DXMatrixIdentity as *const ()),
        b"D3DXMatrixTranslation" => fn_addr(D3DXMatrixTranslation as *const ()),
        b"D3DXMatrixScaling" => fn_addr(D3DXMatrixScaling as *const ()),
        b"D3DXVec3TransformCoord" => fn_addr(D3DXVec3TransformCoord as *const ()),
        _ => gdiplus::resolve_gdiplus_symbol(name),
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}


/// Para libcole-d3d11: obtiene wl_display + wl_surface del HWND (acepta 0xE000_0000|idx, índice directo o 0 para ventana activa).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ui_get_wayland(
    hwnd: usize,
    out_display: *mut *mut core::ffi::c_void,
    out_surface: *mut *mut core::ffi::c_void,
) -> i32 {
    if out_display.is_null() || out_surface.is_null() {
        return -1;
    }
    *out_display = core::ptr::null_mut();
    *out_surface = core::ptr::null_mut();
    if !ensure_wayland() {
        return -2;
    }
    let d = DISPLAY.load(core::sync::atomic::Ordering::Acquire);
    if d == 0 {
        return -3;
    }
    *out_display = d as *mut core::ffi::c_void;

    let mut win_i = if let Some(idx) = hwnd_idx(hwnd as *mut core::ffi::c_void) {
        idx
    } else if hwnd > 0 && hwnd < MAX_HWND && (*WINDOWS.get())[hwnd].used {
        hwnd
    } else {
        let act = ACTIVE_HWND.load(core::sync::atomic::Ordering::Acquire);
        if let Some(idx) = hwnd_idx(act as *mut core::ffi::c_void) {
            idx
        } else {
            let mut found = 0usize;
            for i in 1..MAX_HWND {
                if (*WINDOWS.get())[i].used {
                    found = i;
                    break;
                }
            }
            found
        }
    };

    if win_i == 0 || win_i >= MAX_HWND {
        return -4;
    }

    // Si es ventana hija sin wl_surface propia, subir al padre toplevel
    let mut guard = 0usize;
    while (*WINDOWS.get())[win_i].wl_surface.is_null()
        && (*WINDOWS.get())[win_i].parent > 0
        && (*WINDOWS.get())[win_i].parent < MAX_HWND
        && guard < 8
    {
        win_i = (*WINDOWS.get())[win_i].parent;
        guard += 1;
    }

    GL_OWNED[win_i].store(1, core::sync::atomic::Ordering::Release);
    RENDER_WIN_IDX.store(win_i, core::sync::atomic::Ordering::Release);
    (*WINDOWS.get())[win_i].visible = true;
    (*WINDOWS.get())[win_i].style |= 0x1000_0000; // WS_VISIBLE
    if (*WINDOWS.get())[win_i].w < 128 {
        (*WINDOWS.get())[win_i].w = 1280;
    }
    if (*WINDOWS.get())[win_i].h < 128 {
        (*WINDOWS.get())[win_i].h = 720;
    }
    let hwnd_ptr = hwnd_of(win_i);
    let hwnd_val = hwnd_ptr as usize;
    ACTIVE_HWND.store(hwnd_val, core::sync::atomic::Ordering::Release);
    FOCUS_HWND.store(hwnd_val, core::sync::atomic::Ordering::Release);
    if (*WINDOWS.get())[win_i].wl_surface.is_null() {
        create_wayland_window_surface(win_i);
    } else if (*WINDOWS.get())[win_i].fullscreen {
        request_window_fullscreen(win_i);
    }
    ensure_window_activated_sync(hwnd_ptr);

    let surf = (*WINDOWS.get())[win_i].wl_surface;
    if surf.is_null() {
        return -6;
    }
    *out_surface = surf;
    0
}


// --- Pointer / InputMessageSource / XInput / DirectInput8 ---
static LAST_DISPATCHED_MSG: AtomicU32 = AtomicU32::new(0);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCurrentInputMessageSource(out_src: *mut u32) -> i32 {
    if !out_src.is_null() {
        let msg = LAST_DISPATCHED_MSG.load(Ordering::Acquire);
        // INPUT_MESSAGE_DEVICE_TYPE: IMDT_KEYBOARD=1, IMDT_MOUSE=2, IMDT_TOUCH=4, IMDT_PEN=8
        let dev_type = if (0x0100..=0x0109).contains(&msg) {
            1u32 // IMDT_KEYBOARD
        } else {
            2u32 // IMDT_MOUSE
        };
        *out_src.add(0) = dev_type;
        *out_src.add(1) = 1; // IMO_HARDWARE
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPointerDevices(device_count: *mut u32, _devices: *mut c_void) -> i32 {
    if !device_count.is_null() {
        *device_count = 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPointerPenInfo(_pointer_id: u32, _pen_info: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPointerType(_pointer_id: u32, pointer_type: *mut u32) -> i32 {
    if !pointer_type.is_null() {
        *pointer_type = 4; // PT_MOUSE
    }
    1
}
}


#[repr(C)]
#[derive(Copy, Clone)]
struct LinuxJsEvent {
    time: u32,
    value: i16,
    type_: u8,
    number: u8,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct XInputPadState {
    packet_number: u32,
    buttons: u16,
    left_trigger: u8,
    right_trigger: u8,
    thumb_lx: i16,
    thumb_ly: i16,
    thumb_rx: i16,
    thumb_ry: i16,
}

static JS_FDS: [AtomicI32; 4] = [
    AtomicI32::new(-1),
    AtomicI32::new(-1),
    AtomicI32::new(-1),
    AtomicI32::new(-1),
];
static JS_LAST_PROBE_MS: [AtomicU32; 4] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];
static JS_STATES: SyncCell<[XInputPadState; 4]> = SyncCell::new([
    XInputPadState {
        packet_number: 0,
        buttons: 0,
        left_trigger: 0,
        right_trigger: 0,
        thumb_lx: 0,
        thumb_ly: 0,
        thumb_rx: 0,
        thumb_ry: 0,
    };
    4
]);

unsafe fn poll_linux_joystick(user_index: u32) -> bool {
    if user_index >= 4 {
        return false;
    }
    
    let idx = user_index as usize;
    let mut fd = JS_FDS[idx].load(Ordering::Acquire);
    if fd < 0 {
        let now = now_ms() as u32;
        let last = JS_LAST_PROBE_MS[idx].load(Ordering::Relaxed);
        if last != 0 && now.wrapping_sub(last) < 2000 {
            return false;
        }
        JS_LAST_PROBE_MS[idx].store(now.max(1), Ordering::Relaxed);
        let mut path = *b"/dev/input/js0\0";
        path[13] = b'0' + (idx as u8);
        fd = open(path.as_ptr(), 0o4000 /* O_RDONLY | O_NONBLOCK */, 0);
        if fd < 0 {
            return false;
        }
        JS_FDS[idx].store(fd, Ordering::Release);
    }

    let st = &mut (*JS_STATES.get())[idx];
    let mut ev = LinuxJsEvent { time: 0, value: 0, type_: 0, number: 0 };
    loop {
        let n = read(fd, (&mut ev as *mut LinuxJsEvent) as *mut c_void, 8);
        if n == 8 {
            let kind = ev.type_ & !0x80; // strip JS_EVENT_INIT
            if kind == 1 {
                // JS_EVENT_BUTTON
                let mask: u16 = match ev.number {
                    0 => 0x1000, // XINPUT_GAMEPAD_A
                    1 => 0x2000, // XINPUT_GAMEPAD_B
                    2 => 0x4000, // XINPUT_GAMEPAD_X
                    3 => 0x8000, // XINPUT_GAMEPAD_Y
                    4 => 0x0100, // XINPUT_GAMEPAD_LEFT_SHOULDER
                    5 => 0x0200, // XINPUT_GAMEPAD_RIGHT_SHOULDER
                    6 => 0x0020, // XINPUT_GAMEPAD_BACK
                    7 => 0x0010, // XINPUT_GAMEPAD_START
                    8 => 0x0040, // XINPUT_GAMEPAD_LEFT_THUMB
                    9 => 0x0080, // XINPUT_GAMEPAD_RIGHT_THUMB
                    _ => 0,
                };
                if mask != 0 {
                    if ev.value != 0 {
                        st.buttons |= mask;
                    } else {
                        st.buttons &= !mask;
                    }
                    st.packet_number = st.packet_number.wrapping_add(1);
                }
            } else if kind == 2 {
                // JS_EVENT_AXIS
                match ev.number {
                    0 => st.thumb_lx = ev.value,
                    1 => st.thumb_ly = ev.value.saturating_neg(),
                    2 => st.left_trigger = (((ev.value as i32) + 32768) * 255 / 65535).clamp(0, 255) as u8,
                    3 => st.thumb_rx = ev.value,
                    4 => st.thumb_ry = ev.value.saturating_neg(),
                    5 => st.right_trigger = (((ev.value as i32) + 32768) * 255 / 65535).clamp(0, 255) as u8,
                    6 => {
                        st.buttons &= !(0x0004 | 0x0008);
                        if ev.value < -16000 {
                            st.buttons |= 0x0004; // DPAD_LEFT
                        } else if ev.value > 16000 {
                            st.buttons |= 0x0008; // DPAD_RIGHT
                        }
                    }
                    7 => {
                        st.buttons &= !(0x0001 | 0x0002);
                        if ev.value < -16000 {
                            st.buttons |= 0x0001; // DPAD_UP
                        } else if ev.value > 16000 {
                            st.buttons |= 0x0002; // DPAD_DOWN
                        }
                    }
                    _ => {}
                }
                st.packet_number = st.packet_number.wrapping_add(1);
            }
        } else if n < 0 {
            let err = *__errno_location();
            if err == 11 || err == 4 {
                // EAGAIN / EINTR: sin más eventos pendientes
                break;
            }
            let _ = close(fd);
            JS_FDS[idx].store(-1, Ordering::Release);
            *st = XInputPadState {
                packet_number: 0,
                buttons: 0,
                left_trigger: 0,
                right_trigger: 0,
                thumb_lx: 0,
                thumb_ly: 0,
                thumb_rx: 0,
                thumb_ry: 0,
            };
            return false;
        } else {
            break;
        }
    }
    true
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn XInputGetState(user_index: u32, p_state: *mut u8) -> u32 {
    if !p_state.is_null() {
        core::ptr::write_bytes(p_state, 0, 16);
    }
    if !poll_linux_joystick(user_index) {
        return 1167; // ERROR_DEVICE_NOT_CONNECTED
    }
    if !p_state.is_null() {
        let st = (*JS_STATES.get())[user_index as usize];
        core::ptr::write_unaligned(p_state as *mut XInputPadState, st);
    }
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn XInputSetState(user_index: u32, _p_vibration: *const c_void) -> u32 {
    if poll_linux_joystick(user_index) {
        0
    } else {
        1167
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn XInputGetCapabilities(
    user_index: u32,
    _flags: u32,
    p_caps: *mut u8,
) -> u32 {
    if !p_caps.is_null() {
        core::ptr::write_bytes(p_caps, 0, 20);
    }
    if !poll_linux_joystick(user_index) {
        return 1167; // ERROR_DEVICE_NOT_CONNECTED
    }
    if !p_caps.is_null() {
        *p_caps.add(0) = 1; // XINPUT_DEVTYPE_GAMEPAD
        *p_caps.add(1) = 1; // XINPUT_DEVSUBTYPE_GAMEPAD
        core::ptr::write_unaligned(p_caps.add(4) as *mut u16, 0xF3FF);
        *p_caps.add(6) = 0xFF;
        *p_caps.add(7) = 0xFF;
        core::ptr::write_unaligned(p_caps.add(8) as *mut i16, -32768);
        core::ptr::write_unaligned(p_caps.add(10) as *mut i16, -32768);
        core::ptr::write_unaligned(p_caps.add(12) as *mut i16, -32768);
        core::ptr::write_unaligned(p_caps.add(14) as *mut i16, -32768);
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn XInputEnable(_enable: i32) {}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn XInputGetBatteryInformation(
    user_index: u32,
    _dev_type: u8,
    p_battery: *mut u8,
) -> u32 {
    if !p_battery.is_null() {
        core::ptr::write_bytes(p_battery, 0, 2);
    }
    if poll_linux_joystick(user_index) {
        0
    } else {
        1167
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn XInputGetKeystroke(
    _user_index: u32,
    _reserved: u32,
    _p_keystroke: *mut c_void,
) -> u32 {
    4306 // ERROR_EMPTY
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn XInputGetDSoundAudioDeviceGuids(
    _user_index: u32,
    p_render_guid: *mut u8,
    p_capture_guid: *mut u8,
) -> u32 {
    if !p_render_guid.is_null() {
        core::ptr::write_bytes(p_render_guid, 0, 16);
    }
    if !p_capture_guid.is_null() {
        core::ptr::write_bytes(p_capture_guid, 0, 16);
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn XInputGetAudioDeviceIds(
    _user_index: u32,
    _render_str: *mut u16,
    p_render_cnt: *mut u32,
    _capture_str: *mut u16,
    p_capture_cnt: *mut u32,
) -> u32 {
    if !p_render_cnt.is_null() {
        *p_render_cnt = 0;
    }
    if !p_capture_cnt.is_null() {
        *p_capture_cnt = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DirectInput8Create(
    _hinst: *mut c_void,
    _dw_version: u32,
    _riid: *const c_void,
    ppv_out: *mut *mut c_void,
    _punk_outer: *mut c_void,
) -> i32 {
    if !ppv_out.is_null() {
        *ppv_out = ptr::null_mut();
    }
    0x8000_4002u32 as i32 // E_NOINTERFACE
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DwmGetWindowAttribute(
    _hwnd: *mut c_void,
    _attr: u32,
    pv_attr: *mut u8,
    cb_attr: u32,
) -> i32 {
    if !pv_attr.is_null() && cb_attr > 0 {
        core::ptr::write_bytes(pv_attr, 0, cb_attr as usize);
    }
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DwmSetWindowAttribute(
    _hwnd: *mut c_void,
    _attr: u32,
    _pv_attr: *const c_void,
    _cb_attr: u32,
) -> i32 {
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DwmIsCompositionEnabled(pf_enabled: *mut i32) -> i32 {
    if !pf_enabled.is_null() {
        *pf_enabled = 1;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DwmExtendFrameIntoClientArea(
    _hwnd: *mut c_void,
    _margins: *const c_void,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DwmFlush() -> i32 {
    0
}
}

static TOUCH_HWND: AtomicUsize = AtomicUsize::new(0);
static TOUCH_FLAGS: AtomicU32 = AtomicU32::new(0);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterTouchWindow(hwnd: *mut c_void, flags: u32) -> i32 {
    if !hwnd.is_null() {
        TOUCH_HWND.store(hwnd as usize, Ordering::Release);
    }
    TOUCH_FLAGS.store(flags, Ordering::Release);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnregisterTouchWindow(hwnd: *mut c_void) -> i32 {
    if hwnd.is_null() || hwnd as usize == TOUCH_HWND.load(Ordering::Acquire) {
        TOUCH_HWND.store(0, Ordering::Release);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsTouchWindow(hwnd: *mut c_void, pul_flags: *mut u32) -> i32 {
    let th = TOUCH_HWND.load(Ordering::Acquire);
    let ok = th != 0 && !hwnd.is_null() && hwnd as usize == th;
    if !pul_flags.is_null() {
        *pul_flags = if ok { TOUCH_FLAGS.load(Ordering::Acquire) } else { 0 };
    }
    if ok { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTouchInputInfo(
    _h_touch: *mut c_void,
    _c_inputs: u32,
    _p_inputs: *mut c_void,
    _cb_size: i32,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CloseTouchInputHandle(_h_touch: *mut c_void) -> i32 {
    1
}
}

#[repr(C)]
#[derive(Copy, Clone)]
struct PointerInfo {
    pointer_type: u32,       // offset 0:  PT_MOUSE = 4
    pointer_id: u32,         // offset 4:  1
    frame_id: u32,           // offset 8:  monotonic frame id
    pointer_flags: u32,      // offset 12: POINTER_FLAG_*
    source_device: usize,    // offset 16: 0x10001
    hwnd_target: *mut c_void,// offset 24: hwnd
    pt_pixel_x: i32,         // offset 32
    pt_pixel_y: i32,         // offset 36
    pt_himetric_x: i32,      // offset 40
    pt_himetric_y: i32,      // offset 44
    pt_pixel_raw_x: i32,     // offset 48
    pt_pixel_raw_y: i32,     // offset 52
    pt_himetric_raw_x: i32,  // offset 56
    pt_himetric_raw_y: i32,  // offset 60
    dw_time: u32,            // offset 64
    history_count: u32,      // offset 68: 1
    input_data: i32,         // offset 72: wheel delta or 0
    dw_key_states: u32,      // offset 76: POINTER_MOD_SHIFT(4)|CTRL(8)
    perf_count: u64,         // offset 80: QPC (CLOCK_MONOTONIC ns)
    button_change_type: u32, // offset 88: POINTER_CHANGE_*
    _pad: u32,               // offset 92 -> total 96 bytes on x64
}

static POINTER_FRAME_ID: AtomicU32 = AtomicU32::new(1);
static LAST_POINTER_INFO: SyncCell<PointerInfo> = SyncCell::new(PointerInfo {
    pointer_type: 4,
    pointer_id: 1,
    frame_id: 1,
    pointer_flags: 0x0002_2002, // UPDATE | PRIMARY | INRANGE
    source_device: 0x10001,
    hwnd_target: ptr::null_mut(),
    pt_pixel_x: 0,
    pt_pixel_y: 0,
    pt_himetric_x: 0,
    pt_himetric_y: 0,
    pt_pixel_raw_x: 0,
    pt_pixel_raw_y: 0,
    pt_himetric_raw_x: 0,
    pt_himetric_raw_y: 0,
    dw_time: 0,
    history_count: 1,
    input_data: 0,
    dw_key_states: 0,
    perf_count: 0,
    button_change_type: 0,
    _pad: 0,
});

unsafe fn now_qpc_ns() -> u64 {
    let mut ts = cole_sys::futex::Timespec { tv_sec: 0, tv_nsec: 0 };
    let _ = cole_sys::posix::clock_gettime(1, &mut ts);
    (ts.tv_sec as u64).wrapping_mul(1_000_000_000).wrapping_add(ts.tv_nsec as u64)
}

unsafe fn post_pointer_mouse(
    hwnd: *mut c_void,
    msg: u32,
    client_x: i32,
    client_y: i32,
    action_flag: u32,
    btn_change: u32,
    wheel_delta: i32,
) {
    if MOUSE_IN_POINTER.load(Ordering::Acquire) == 0 || hwnd.is_null() {
        return;
    }
    let (ox, oy) = if let Some(i) = hwnd_idx(hwnd) {
        let w = &(*WINDOWS.get())[i];
        (w.x, w.y)
    } else {
        (0, 0)
    };
    let sx = client_x + ox;
    let sy = client_y + oy;

    let kd = &*KEY_DOWN.get();
    let mut flags: u32 = 0x0000_2000 | action_flag; // POINTER_FLAG_PRIMARY
    if msg != 0x024A {
        flags |= 0x0000_0002; // POINTER_FLAG_INRANGE
    }
    let mut any_btn = false;
    if (kd[VK_LBUTTON as usize] & 0x80) != 0 {
        flags |= 0x0000_0010; // POINTER_FLAG_FIRSTBUTTON
        any_btn = true;
    }
    if (kd[VK_RBUTTON as usize] & 0x80) != 0 {
        flags |= 0x0000_0020; // POINTER_FLAG_SECONDBUTTON
        any_btn = true;
    }
    if (kd[VK_MBUTTON as usize] & 0x80) != 0 {
        flags |= 0x0000_0040; // POINTER_FLAG_THIRDBUTTON
        any_btn = true;
    }
    if any_btn {
        flags |= 0x0000_0004; // POINTER_FLAG_INCONTACT
    }

    let mut key_states: u32 = 0;
    if (kd[VK_SHIFT as usize] & 0x80) != 0 {
        key_states |= 4; // POINTER_MOD_SHIFT
    }
    if (kd[VK_CONTROL as usize] & 0x80) != 0 {
        key_states |= 8; // POINTER_MOD_CTRL
    }

    let t = now_ms() as u32;
    let fid = POINTER_FRAME_ID.fetch_add(1, Ordering::Relaxed);
    let qpc = now_qpc_ns();
    *LAST_POINTER_INFO.get() = PointerInfo {
        pointer_type: 4, // PT_MOUSE
        pointer_id: 1,
        frame_id: fid,
        pointer_flags: flags,
        source_device: 0x10001,
        hwnd_target: hwnd,
        pt_pixel_x: sx,
        pt_pixel_y: sy,
        pt_himetric_x: sx.saturating_mul(26),
        pt_himetric_y: sy.saturating_mul(26),
        pt_pixel_raw_x: sx,
        pt_pixel_raw_y: sy,
        pt_himetric_raw_x: sx.saturating_mul(26),
        pt_himetric_raw_y: sy.saturating_mul(26),
        dw_time: t,
        history_count: 1,
        input_data: wheel_delta,
        dw_key_states: key_states,
        perf_count: qpc,
        button_change_type: btn_change,
        _pad: 0,
    };

    let wp: usize = if msg == 0x024E || msg == 0x024F {
        // WM_POINTERWHEEL / WM_POINTERHWHEEL: HIWORD = wheel delta, LOWORD = pointerId (1)
        (((wheel_delta as i16 as u16) as usize) << 16) | 1usize
    } else {
        // HIWORD = low 16 bits of pointerFlags (e.g. 0x2002 for hover), LOWORD = pointerId (1)
        (((flags & 0xFFFF) as usize) << 16) | 1usize
    };
    let lp = (((sy as usize & 0xFFFF) << 16) | (sx as usize & 0xFFFF)) as isize;
    post_msg(Msg {
        hwnd,
        message: msg,
        wparam: wp,
        lparam: lp,
        time: t,
        pt_x: sx,
        pt_y: sy,
    });
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPointerInfo(pointer_id: u32, info: *mut c_void) -> i32 {
    if info.is_null() || pointer_id == 0 {
        set_last_error(87);
        return 0;
    }
    let mut pi = *LAST_POINTER_INFO.get();
    pi.pointer_id = pointer_id;
    if pi.hwnd_target.is_null() {
        pi.hwnd_target = target_input_hwnd();
    }
    core::ptr::write_unaligned(info as *mut PointerInfo, pi);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPointerTouchInfo(_pointer_id: u32, _info: *mut c_void) -> i32 {
    0
}
}

// --- GDI32 / USER32 / SETUPAPI / D3DKMT extras para DXVK ---

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateBitmap(
    width: i32,
    height: i32,
    _planes: u32,
    _bit_count: u32,
    _bits: *const c_void,
) -> *mut c_void {
    CreateCompatibleBitmap(ptr::null_mut(), width.max(1), height.max(1))
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn BitBlt(
    _hdc_dest: *mut c_void,
    _x_dest: i32,
    _y_dest: i32,
    _w_dest: i32,
    _h_dest: i32,
    _hdc_src: *mut c_void,
    _x_src: i32,
    _y_src: i32,
    _rop: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn StretchBlt(
    _hdc_dest: *mut c_void,
    _x_dest: i32,
    _y_dest: i32,
    _w_dest: i32,
    _h_dest: i32,
    _hdc_src: *mut c_void,
    _x_src: i32,
    _y_src: i32,
    _w_src: i32,
    _h_src: i32,
    _rop: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateIconIndirect(piconinfo: *const IconInfo) -> *mut c_void {
    if !piconinfo.is_null() {
        let info = &*piconinfo;
        if let Some((w, h, bpp, bits)) = lookup_dib_section(info.hbm_color) {
            if !bits.is_null() && w > 0 && h != 0 && (bpp == 32 || bpp == 24) {
                let abs_w = w.unsigned_abs() as usize;
                let abs_h = h.unsigned_abs() as usize;
                let stride = ((abs_w * (bpp as usize) + 31) / 32) * 4;
                let src_bytes = core::slice::from_raw_parts(bits as *const u8, stride * abs_h);
                let mut px64 = [0u32; 4096];
                for oy in 0..64usize {
                    let sy = (oy * abs_h) / 64;
                    for ox in 0..64usize {
                        let sx = (ox * abs_w) / 64;
                        let off = sy * stride + sx * ((bpp as usize) / 8);
                        let b = src_bytes[off] as u32;
                        let g = src_bytes[off + 1] as u32;
                        let r = src_bytes[off + 2] as u32;
                        let a = if bpp == 32 { src_bytes[off + 3] as u32 } else { 255u32 };
                        px64[oy * 64 + ox] = (a << 24) | (r << 16) | (g << 8) | b;
                    }
                }
                return register_icon_pixels64(&px64) as *mut c_void;
            }
        }
    }
    let def_ico = ensure_exe_default_icon();
    if def_ico != 0 {
        def_ico as *mut c_void
    } else {
        0x5002usize as *mut c_void
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsWindowUnicode(_hwnd: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MonitorFromPoint(pt: u64, _flags: u32) -> *mut c_void {
    let x = (pt & 0xFFFF_FFFF) as i32;
    let y = (pt >> 32) as i32;
    hmon_of(monitor_from_point(x, y))
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDisplayConfigBufferSizes(
    _flags: u32,
    num_path_array_elements: *mut u32,
    num_mode_info_array_elements: *mut u32,
) -> i32 {
    if !num_path_array_elements.is_null() {
        *num_path_array_elements = 1;
    }
    if !num_mode_info_array_elements.is_null() {
        *num_mode_info_array_elements = 1;
    }
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryDisplayConfig(
    _flags: u32,
    num_path_array_elements: *mut u32,
    path_array: *mut u8,
    num_mode_info_array_elements: *mut u32,
    mode_info_array: *mut u8,
    current_topology_id: *mut u32,
) -> i32 {
    if !num_path_array_elements.is_null() {
        if *num_path_array_elements >= 1 && !path_array.is_null() {
            ptr::write_bytes(path_array, 0, 72);
            // flags = DISPLAYCONFIG_PATH_ACTIVE (1) at offset 68
            core::ptr::write_unaligned(path_array.add(68) as *mut u32, 1);
        }
        *num_path_array_elements = 1;
    }
    if !num_mode_info_array_elements.is_null() {
        if *num_mode_info_array_elements >= 1 && !mode_info_array.is_null() {
            ptr::write_bytes(mode_info_array, 0, 64);
        }
        *num_mode_info_array_elements = 1;
    }
    if !current_topology_id.is_null() {
        *current_topology_id = 1;
    }
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DisplayConfigGetDeviceInfo(request_packet: *mut u8) -> i32 {
    if request_packet.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    let req_type = core::ptr::read_unaligned(request_packet as *const u32);
    let req_size = core::ptr::read_unaligned(request_packet.add(4) as *const u32) as usize;
    if req_type == 1 && req_size >= 84 {
        // DISPLAYCONFIG_DEVICE_INFO_GET_SOURCE_NAME: viewGdiDeviceName[32] (WCHAR) at offset 20
        let dst = request_packet.add(20) as *mut u16;
        let s = b"\\\\.\\DISPLAY1\0";
        for (i, &b) in s.iter().enumerate() {
            *dst.add(i) = b as u16;
        }
        return 0;
    }
    if req_type == 2 && req_size >= 420 {
        // DISPLAYCONFIG_DEVICE_INFO_GET_TARGET_NAME:
        // monitorFriendlyDeviceName[64] at offset 36, monitorDevicePath[128] at offset 164
        let friendly = request_packet.add(36) as *mut u16;
        for (i, &b) in b"Generic PnP Monitor\0".iter().enumerate() {
            *friendly.add(i) = b as u16;
        }
        let devpath = request_packet.add(164) as *mut u16;
        for (i, &b) in b"\\\\?\\DISPLAY#DEFAULT#0\0".iter().enumerate() {
            *devpath.add(i) = b as u16;
        }
        return 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiOpenDevRegKey(
    _dev_info_set: *mut c_void,
    _dev_info_data: *const c_void,
    _scope: u32,
    _hw_profile: u32,
    _key_type: u32,
    _sam_desired: u32,
) -> isize {
    -1isize // INVALID_HANDLE_VALUE
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTOpenAdapterFromLuid(p_data: *mut u32) -> i32 {
    if !p_data.is_null() {
        *p_data.add(2) = 1; // hAdapter = 1
    }
    0 // STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTCloseAdapter(_p_data: *const c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTCreateDevice(p_data: *mut u32) -> i32 {
    if !p_data.is_null() {
        *p_data.add(2) = 1; // hDevice = 1
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTDestroyDevice(_p_data: *const c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTCreateDCFromMemory(p_data: *mut usize) -> i32 {
    if !p_data.is_null() {
        // D3DKMT_CREATEDCFROMMEMORY: hDc at offset 40 (5*8), hBitmap at offset 48 (6*8) on x64
        *p_data.add(5) = 0x2001;
        *p_data.add(6) = 0x3001;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTDestroyDCFromMemory(_p_data: *const c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTCreateKeyedMutex2(_p_data: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTDestroyAllocation(_p_data: *const c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTDestroyKeyedMutex(_p_data: *const c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTDestroySynchronizationObject(_p_data: *const c_void) -> i32 {
    0
}
}

#[derive(Copy, Clone)]
struct KmtResourcePrivEntry {
    handle: u32,
    size: u32,
    data: [u8; 264],
}

const MAX_KMT_PRIV_ENTRIES: usize = 64;
static KMT_PRIV_TABLE: SyncCell<[KmtResourcePrivEntry; MAX_KMT_PRIV_ENTRIES]> = SyncCell::new([
    KmtResourcePrivEntry {
        handle: 0,
        size: 0,
        data: [0u8; 264],
    };
    MAX_KMT_PRIV_ENTRIES
]);
static KMT_PRIV_NEXT: AtomicUsize = AtomicUsize::new(0);
static KMT_LAST_PRIV: SyncCell<KmtResourcePrivEntry> = SyncCell::new(KmtResourcePrivEntry {
    handle: 0,
    size: 0,
    data: [0u8; 264],
});

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTAcquireKeyedMutex(_p_data: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTReleaseKeyedMutex(_p_data: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTEscape(p_data: *mut u8) -> i32 {
    if !p_data.is_null() {
        let p_priv = core::ptr::read_unaligned(p_data.add(16) as *const *const u8);
        let priv_sz = core::ptr::read_unaligned(p_data.add(24) as *const u32) as usize;
        let h_ctx = core::ptr::read_unaligned(p_data.add(28) as *const u32);
        if !p_priv.is_null() && priv_sz > 0 && priv_sz <= 264 {
            let mut entry = KmtResourcePrivEntry {
                handle: if h_ctx != 0 { h_ctx } else { 0x4000_0100 },
                size: priv_sz as u32,
                data: [0u8; 264],
            };
            core::ptr::copy_nonoverlapping(p_priv, entry.data.as_mut_ptr(), priv_sz);
            *KMT_LAST_PRIV.get() = entry;
            let table = &mut *KMT_PRIV_TABLE.get();
            let mut placed = false;
            for slot in table.iter_mut() {
                if slot.handle == entry.handle || slot.size == 0 {
                    *slot = entry;
                    placed = true;
                    break;
                }
            }
            if !placed {
                let idx = KMT_PRIV_NEXT.fetch_add(1, Ordering::Relaxed) % MAX_KMT_PRIV_ENTRIES;
                table[idx] = entry;
            }
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTOpenKeyedMutex(p_data: *mut u8) -> i32 {
    if !p_data.is_null() {
        let h_shared = core::ptr::read_unaligned(p_data as *const u32);
        core::ptr::write_unaligned(
            p_data.add(4) as *mut u32,
            if h_shared != 0 { h_shared } else { 1 },
        );
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetRect(
    rect: *mut Rect,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
) -> i32 {
    if rect.is_null() {
        return 0;
    }
    (*rect).left = left;
    (*rect).top = top;
    (*rect).right = right;
    (*rect).bottom = bottom;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTOpenResource2(p_data: *mut u8) -> i32 {
    if !p_data.is_null() {
        let h_global = core::ptr::read_unaligned(p_data.add(0x04) as *const u32);
        let h_res = if h_global != 0 { h_global } else { 0x4000_0100 };
        core::ptr::write_unaligned(p_data.add(0x44) as *mut u32, h_res);
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTOpenResourceFromNtHandle(p_data: *mut u8) -> i32 {
    if !p_data.is_null() {
        core::ptr::write_unaligned(p_data.add(0x50) as *mut u32, 0x4000_0100);
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTOpenSyncObjectFromNtHandle(p_data: *mut u8) -> i32 {
    if !p_data.is_null() {
        core::ptr::write_unaligned(p_data.add(8) as *mut u32, 1);
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTOpenSynchronizationObject(p_data: *mut u8) -> i32 {
    if !p_data.is_null() {
        let h_shared = core::ptr::read_unaligned(p_data as *const u32);
        core::ptr::write_unaligned(
            p_data.add(4) as *mut u32,
            if h_shared != 0 { h_shared } else { 1 },
        );
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTQueryResourceInfo(p_data: *mut u8) -> i32 {
    if !p_data.is_null() {
        let h_global = core::ptr::read_unaligned(p_data.add(4) as *const u32);
        let p_priv_out = core::ptr::read_unaligned(p_data.add(8) as *const *mut u8);
        let priv_cap = core::ptr::read_unaligned(p_data.add(16) as *const u32) as usize;
        let table = &*KMT_PRIV_TABLE.get();
        let mut found: Option<&KmtResourcePrivEntry> = None;
        for slot in table.iter() {
            if slot.size > 0 && slot.handle == h_global {
                found = Some(slot);
                break;
            }
        }
        if found.is_none() {
            let last = &*KMT_LAST_PRIV.get();
            if last.size > 0 {
                found = Some(last);
            }
        }
        if let Some(entry) = found {
            let sz = entry.size as usize;
            if !p_priv_out.is_null() && priv_cap >= sz {
                core::ptr::copy_nonoverlapping(entry.data.as_ptr(), p_priv_out, sz);
            }
            core::ptr::write_unaligned(p_data.add(16) as *mut u32, entry.size);
        } else {
            core::ptr::write_unaligned(p_data.add(16) as *mut u32, 0);
        }
        core::ptr::write_unaligned(p_data.add(28) as *mut u32, 1);
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTQueryResourceInfoFromNtHandle(p_data: *mut u8) -> i32 {
    if !p_data.is_null() {
        let p_priv_out = core::ptr::read_unaligned(p_data.add(16) as *const *mut u8);
        let priv_cap = core::ptr::read_unaligned(p_data.add(24) as *const u32) as usize;
        let last = &*KMT_LAST_PRIV.get();
        if last.size > 0 {
            let sz = last.size as usize;
            if !p_priv_out.is_null() && priv_cap >= sz {
                core::ptr::copy_nonoverlapping(last.data.as_ptr(), p_priv_out, sz);
            }
            core::ptr::write_unaligned(p_data.add(24) as *mut u32, last.size);
        } else {
            core::ptr::write_unaligned(p_data.add(24) as *mut u32, 0);
        }
        core::ptr::write_unaligned(p_data.add(36) as *mut u32, 1);
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DKMTShareObjects(
    _count: u32,
    _handles: *const u32,
    _attribs: *const c_void,
    _access: u32,
    out_nt_handle: *mut *mut c_void,
) -> i32 {
    if !out_nt_handle.is_null() {
        *out_nt_handle = 0x7001usize as *mut c_void;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InflateRect(lprc: *mut Rect, dx: i32, dy: i32) -> i32 {
    if lprc.is_null() {
        return 0;
    }
    let r = &mut *lprc;
    r.left = r.left.saturating_sub(dx);
    r.top = r.top.saturating_sub(dy);
    r.right = r.right.saturating_add(dx);
    r.bottom = r.bottom.saturating_add(dy);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnionRect(
    lprc_dst: *mut Rect,
    lprc_src1: *const Rect,
    lprc_src2: *const Rect,
) -> i32 {
    if lprc_dst.is_null() || lprc_src1.is_null() || lprc_src2.is_null() {
        return 0;
    }
    let s1 = &*lprc_src1;
    let s2 = &*lprc_src2;
    let e1 = s1.left >= s1.right || s1.top >= s1.bottom;
    let e2 = s2.left >= s2.right || s2.top >= s2.bottom;
    let dst = &mut *lprc_dst;
    if e1 && e2 {
        *dst = Rect { left: 0, top: 0, right: 0, bottom: 0 };
        return 0;
    }
    if e1 {
        *dst = *s2;
        return 1;
    }
    if e2 {
        *dst = *s1;
        return 1;
    }
    dst.left = s1.left.min(s2.left);
    dst.top = s1.top.min(s2.top);
    dst.right = s1.right.max(s2.right);
    dst.bottom = s1.bottom.max(s2.bottom);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SubtractRect(
    lprc_dst: *mut Rect,
    lprc_src1: *const Rect,
    _lprc_src2: *const Rect,
) -> i32 {
    if lprc_dst.is_null() || lprc_src1.is_null() {
        return 0;
    }
    *lprc_dst = *lprc_src1;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsRectEmpty(lprc: *const Rect) -> i32 {
    if lprc.is_null() {
        return 1;
    }
    let r = &*lprc;
    if r.left >= r.right || r.top >= r.bottom { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EqualRect(lprc1: *const Rect, lprc2: *const Rect) -> i32 {
    if lprc1.is_null() || lprc2.is_null() {
        return 0;
    }
    let a = &*lprc1;
    let b = &*lprc2;
    if a.left == b.left && a.top == b.top && a.right == b.right && a.bottom == b.bottom {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LookupIconIdFromDirectoryEx(
    presbits: *const u8,
    _f_icon: i32,
    _cx_desired: i32,
    _cy_desired: i32,
    _flags: u32,
) -> i32 {
    if presbits.is_null() || (presbits as usize) < 0x10000 {
        return 1;
    }
    let count = u16::from_le_bytes([*presbits.add(4), *presbits.add(5)]) as usize;
    if count > 0 && count < 256 {
        let id = u16::from_le_bytes([*presbits.add(6 + 12), *presbits.add(6 + 13)]) as i32;
        if id > 0 {
            return id;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LookupIconIdFromDirectory(
    presbits: *const u8,
    f_icon: i32,
) -> i32 {
    LookupIconIdFromDirectoryEx(presbits, f_icon, 0, 0, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateIconFromResourceEx(
    presbits: *const u8,
    dw_res_size: u32,
    _f_icon: i32,
    _dw_ver: u32,
    _cx_desired: i32,
    _cy_desired: u32,
    _flags: u32,
) -> usize {
    if !presbits.is_null() && (presbits as usize) >= 0x10000 && dw_res_size >= 40 && dw_res_size <= 16 * 1024 * 1024 {
        let slice = core::slice::from_raw_parts(presbits, dw_res_size as usize);
        let mut px64 = [0u32; 4096];
        if decode_icon_bytes_to_argb64(slice, &mut px64) {
            let h = register_icon_pixels64(&px64);
            let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
            if rw > 0 && rw < MAX_HWND {
                if (*WINDOWS.get())[rw].hicon_big == 0 || (*WINDOWS.get())[rw].hicon_big == EXE_DEFAULT_HICON.load(Ordering::Relaxed) {
                    (*WINDOWS.get())[rw].hicon_big = h;
                    (*WINDOWS.get())[rw].hicon_sm = h;
                    sync_window_icon_to_wayland(rw);
                }
            }
            return h;
        }
    }
    let def_ico = ensure_exe_default_icon();
    if def_ico != 0 { def_ico } else { 0x4943_0001 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateIconFromResource(
    presbits: *const u8,
    dw_res_size: u32,
    f_icon: i32,
    dw_ver: u32,
) -> usize {
    CreateIconFromResourceEx(presbits, dw_res_size, f_icon, dw_ver, 0, 0, 0)
}
}

#[repr(C)]
pub struct IconInfo {
    pub f_icon: i32,
    pub x_hotspot: u32,
    pub y_hotspot: u32,
    pub hbm_mask: usize,
    pub hbm_color: usize,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetIconInfo(_h_icon: usize, piconinfo: *mut IconInfo) -> i32 {
    if piconinfo.is_null() {
        return 0;
    }
    let info = &mut *piconinfo;
    info.f_icon = 1;
    info.x_hotspot = 0;
    info.y_hotspot = 0;
    info.hbm_mask = 0x424D_0001;
    info.hbm_color = 0x424D_0002;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyIcon(h_icon: usize) -> usize {
    if h_icon == 0 { 0x4943_0001 } else { h_icon }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawIcon(_hdc: usize, _x: i32, _y: i32, _h_icon: usize) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawIconEx(
    _hdc: usize,
    _x_left: i32,
    _y_top: i32,
    _h_icon: usize,
    _cx_width: i32,
    _cy_width: i32,
    _istep_if_ani_cur: u32,
    _hbr_flicker_free_draw: usize,
    _di_flags: u32,
) -> i32 {
    1
}
}

#[repr(C)]
pub struct GdiBitmap {
    pub bm_type: i32,
    pub bm_width: i32,
    pub bm_height: i32,
    pub bm_width_bytes: i32,
    pub bm_planes: u16,
    pub bm_bits_pixel: u16,
    pub _pad: u32,
    pub bm_bits: *mut c_void,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetObjectW(h: usize, c: i32, pv: *mut c_void) -> i32 {
    let bm_sz = core::mem::size_of::<GdiBitmap>() as i32;
    if pv.is_null() {
        return bm_sz;
    }
    if c <= 0 {
        return 0;
    }
    core::ptr::write_bytes(pv as *mut u8, 0, c as usize);
    if c >= 24 {
        let bm = &mut *(pv as *mut GdiBitmap);
        bm.bm_type = 0;
        if let Some((w, h_px, bpp, bits)) = lookup_dib_section(h) {
            bm.bm_width = w;
            bm.bm_height = h_px;
            bm.bm_width_bytes = ((w * (bpp as i32) + 31) / 32) * 4;
            bm.bm_planes = 1;
            bm.bm_bits_pixel = bpp;
            bm.bm_bits = bits;
        } else {
            bm.bm_width = 32;
            bm.bm_height = 32;
            bm.bm_width_bytes = 128;
            bm.bm_planes = 1;
            bm.bm_bits_pixel = 32;
        }
    }
    c.min(bm_sz)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetObjectA(h: usize, c: i32, pv: *mut c_void) -> i32 {
    GetObjectW(h, c, pv)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DialogBoxParamA(
    h_instance: *mut c_void,
    lp_template_name: *const u8,
    h_wnd_parent: *mut c_void,
    lp_dialog_func: usize,
    dw_init_param: isize,
) -> isize {
    if (lp_template_name as usize) < 0x10000 {
        return DialogBoxParamW(
            h_instance,
            lp_template_name as *const u16,
            h_wnd_parent,
            lp_dialog_func,
            dw_init_param,
        );
    }
    let mut wtmpl = [0u16; 260];
    let mut i = 0usize;
    while i + 1 < wtmpl.len() && *lp_template_name.add(i) != 0 {
        wtmpl[i] = *lp_template_name.add(i) as u16;
        i += 1;
    }
    wtmpl[i] = 0;
    DialogBoxParamW(
        h_instance,
        wtmpl.as_ptr(),
        h_wnd_parent,
        lp_dialog_func,
        dw_init_param,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHCreateDirectoryExW(
    _hwnd: usize,
    psz_path: *const u16,
    _psa: *const c_void,
) -> i32 {
    
    if psz_path.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    let mut upath = [0u8; 1024];
    let mut i = 0usize;
    let mut o = 0usize;
    if *psz_path >= b'A' as u16 && *psz_path <= b'z' as u16 && *psz_path.add(1) == b':' as u16 {
        i = 2;
    }
    while o + 1 < upath.len() {
        let w = *psz_path.add(i);
        if w == 0 {
            break;
        }
        upath[o] = if w == 0x5Cu16 { 0x2Fu8 } else { w as u8 };
        o += 1;
        i += 1;
    }
    upath[o] = 0;
    for k in 1..=o {
        if k == o || upath[k] == b"/"[0] {
            let saved = upath[k];
            upath[k] = 0;
            let _ = mkdir(upath.as_ptr(), 0o777);
            upath[k] = saved;
        }
    }
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHCreateDirectoryExA(
    hwnd: usize,
    psz_path: *const u8,
    psa: *const c_void,
) -> i32 {
    if psz_path.is_null() {
        return 87;
    }
    let mut wpath = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < wpath.len() && *psz_path.add(i) != 0 {
        wpath[i] = *psz_path.add(i) as u16;
        i += 1;
    }
    wpath[i] = 0;
    SHCreateDirectoryExW(hwnd, wpath.as_ptr(), psa)
}
}

// ============================================================================
// GDI Regions (HRGN), WindowFromDC, DWM extensions & SetupDi extensions
// ============================================================================

const MAX_RGN: usize = 256;
const RGN_HANDLE_BASE: usize = 0x5247_0000;
const NULLREGION: i32 = 1;
const SIMPLEREGION: i32 = 2;

#[derive(Copy, Clone)]
struct ColeRgn {
    used: bool,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

static RGNS: SyncCell<[ColeRgn; MAX_RGN]> = SyncCell::new(
    [ColeRgn {
        used: false,
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    }; MAX_RGN],
);

unsafe fn alloc_rgn(left: i32, top: i32, right: i32, bottom: i32) -> *mut c_void {
    let pool = &mut *RGNS.get();
    for i in 1..MAX_RGN {
        if !pool[i].used {
            pool[i] = ColeRgn {
                used: true,
                left,
                top,
                right,
                bottom,
            };
            return (RGN_HANDLE_BASE | i) as *mut c_void;
        }
    }
    pool[1] = ColeRgn {
        used: true,
        left,
        top,
        right,
        bottom,
    };
    (RGN_HANDLE_BASE | 1) as *mut c_void
}

unsafe fn rgn_idx(hrgn: *mut c_void) -> Option<usize> {
    let v = hrgn as usize;
    if (v & 0xFFFF_0000) == RGN_HANDLE_BASE {
        let idx = v & 0xFFFF;
        if idx > 0 && idx < MAX_RGN && (*RGNS.get())[idx].used {
            return Some(idx);
        }
    }
    None
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateRectRgn(x1: i32, y1: i32, x2: i32, y2: i32) -> *mut c_void {
    alloc_rgn(x1, y1, x2, y2)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateRectRgnIndirect(lprc: *const Rect) -> *mut c_void {
    if lprc.is_null() {
        return alloc_rgn(0, 0, 0, 0);
    }
    let r = &*lprc;
    alloc_rgn(r.left, r.top, r.right, r.bottom)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateRoundRectRgn(
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
    _w: i32,
    _h: i32,
) -> *mut c_void {
    alloc_rgn(x1, y1, x2, y2)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetRectRgn(
    hrgn: *mut c_void,
    x1: i32,
    y1: i32,
    x2: i32,
    y2: i32,
) -> i32 {
    if let Some(i) = rgn_idx(hrgn) {
        let r = &mut (*RGNS.get())[i];
        r.left = x1;
        r.top = y1;
        r.right = x2;
        r.bottom = y2;
        return 1;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CombineRgn(
    hrgn_dst: *mut c_void,
    hrgn_src1: *mut c_void,
    hrgn_src2: *mut c_void,
    fn_combine_mode: i32,
) -> i32 {
    let Some(di) = rgn_idx(hrgn_dst) else { return 0 };
    let Some(s1i) = rgn_idx(hrgn_src1) else { return 0 };
    let pool = &mut *RGNS.get();
    let s1 = pool[s1i];
    // RGN_COPY = 5
    if fn_combine_mode == 5 {
        pool[di] = s1;
    } else if let Some(s2i) = rgn_idx(hrgn_src2) {
        let s2 = pool[s2i];
        // RGN_AND = 1, RGN_OR = 2, RGN_XOR = 3, RGN_DIFF = 4
        if fn_combine_mode == 1 {
            pool[di].left = s1.left.max(s2.left);
            pool[di].top = s1.top.max(s2.top);
            pool[di].right = s1.right.min(s2.right);
            pool[di].bottom = s1.bottom.min(s2.bottom);
        } else {
            pool[di].left = s1.left.min(s2.left);
            pool[di].top = s1.top.min(s2.top);
            pool[di].right = s1.right.max(s2.right);
            pool[di].bottom = s1.bottom.max(s2.bottom);
        }
    } else {
        pool[di] = s1;
    }
    let d = pool[di];
    if d.left >= d.right || d.top >= d.bottom {
        NULLREGION
    } else {
        SIMPLEREGION
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetRgnBox(hrgn: *mut c_void, lprc: *mut Rect) -> i32 {
    if lprc.is_null() {
        return 0;
    }
    if let Some(i) = rgn_idx(hrgn) {
        let r = (*RGNS.get())[i];
        *lprc = Rect {
            left: r.left,
            top: r.top,
            right: r.right,
            bottom: r.bottom,
        };
        if r.left >= r.right || r.top >= r.bottom {
            return NULLREGION;
        }
        return SIMPLEREGION;
    }
    *lprc = Rect { left: 0, top: 0, right: 0, bottom: 0 };
    NULLREGION
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OffsetRgn(hrgn: *mut c_void, x: i32, y: i32) -> i32 {
    if let Some(i) = rgn_idx(hrgn) {
        let r = &mut (*RGNS.get())[i];
        r.left = r.left.saturating_add(x);
        r.right = r.right.saturating_add(x);
        r.top = r.top.saturating_add(y);
        r.bottom = r.bottom.saturating_add(y);
        return if r.left >= r.right || r.top >= r.bottom { NULLREGION } else { SIMPLEREGION };
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PtInRegion(hrgn: *mut c_void, x: i32, y: i32) -> i32 {
    if let Some(i) = rgn_idx(hrgn) {
        let r = (*RGNS.get())[i];
        if x >= r.left && x < r.right && y >= r.top && y < r.bottom {
            return 1;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RectInRegion(hrgn: *mut c_void, lprc: *const Rect) -> i32 {
    if lprc.is_null() {
        return 0;
    }
    if let Some(i) = rgn_idx(hrgn) {
        let r = (*RGNS.get())[i];
        let q = &*lprc;
        if q.left < r.right && q.right > r.left && q.top < r.bottom && q.bottom > r.top {
            return 1;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EqualRgn(hrgn1: *mut c_void, hrgn2: *mut c_void) -> i32 {
    if let (Some(i1), Some(i2)) = (rgn_idx(hrgn1), rgn_idx(hrgn2)) {
        let a = (*RGNS.get())[i1];
        let b = (*RGNS.get())[i2];
        if a.left == b.left && a.top == b.top && a.right == b.right && a.bottom == b.bottom {
            return 1;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowFromDC(hdc: *mut c_void) -> *mut c_void {
    if let Some(di) = hdc_idx(hdc) {
        let hi = (*DCS.get())[di].hwnd_i;
        if hi > 0 && hi < MAX_HWND && (*WINDOWS.get())[hi].used {
            return hwnd_of(hi);
        }
    }
    let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
    if rw > 0 && rw < MAX_HWND && (*WINDOWS.get())[rw].used {
        return hwnd_of(rw);
    }
    let act = ACTIVE_HWND.load(Ordering::Acquire) as *mut c_void;
    if !act.is_null() {
        return act;
    }
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DwmGetColorizationColor(
    pcr_colorization: *mut u32,
    pf_opaque_blend: *mut i32,
) -> i32 {
    if !pcr_colorization.is_null() {
        *pcr_colorization = 0xFF3A_78D4;
    }
    if !pf_opaque_blend.is_null() {
        *pf_opaque_blend = 1;
    }
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DwmEnableBlurBehindWindow(
    _hwnd: *mut c_void,
    _p_blur_behind: *const c_void,
) -> i32 {
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DwmDefWindowProc(
    _hwnd: *mut c_void,
    _msg: u32,
    _wparam: usize,
    _lparam: isize,
    pl_result: *mut isize,
) -> i32 {
    if !pl_result.is_null() {
        *pl_result = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiOpenDeviceInterfaceRegKey(
    _device_info_set: *mut c_void,
    _device_interface_data: *const c_void,
    _reserved: u32,
    _sam_desired: u32,
) -> isize {
    set_last_error(2); // ERROR_FILE_NOT_FOUND
    -1isize // INVALID_HANDLE_VALUE
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceInterfaceAlias(
    _device_info_set: *mut c_void,
    _device_interface_data: *const c_void,
    _alias_interface_class_guid: *const c_void,
    _alias_device_interface_data: *mut c_void,
) -> i32 {
    set_last_error(259); // ERROR_NO_MORE_ITEMS
    0
}
}

// ============================================================================
// Extensiones completas USER32 / GDI32 / SHELL32 / SETUPAPI / IMM32 (SDL2 / Ren'Py)
// ============================================================================

#[derive(Copy, Clone)]
struct WinPropEntry {
    used: bool,
    hwnd: usize,
    key_hash: u64,
    data: usize,
}

const EMPTY_PROP: WinPropEntry = WinPropEntry {
    used: false,
    hwnd: 0,
    key_hash: 0,
    data: 0,
};
static WIN_PROPS: SyncCell<[WinPropEntry; 256]> = SyncCell::new([EMPTY_PROP; 256]);

unsafe fn prop_key_hash_w(lp_string: *const u16) -> u64 {
    let addr = lp_string as usize;
    if addr < 0x10000 {
        return addr as u64;
    }
    let mut h: u64 = 0xcbf29ce484222325;
    let mut i = 0usize;
    while i < 256 {
        let mut c = *lp_string.add(i);
        if c == 0 {
            break;
        }
        if c >= b'A' as u16 && c <= b'Z' as u16 {
            c += 32;
        }
        h ^= c as u64;
        h = h.wrapping_mul(0x100000001b3);
        i += 1;
    }
    h
}

unsafe fn prop_key_hash_a(lp_string: *const u8) -> u64 {
    let addr = lp_string as usize;
    if addr < 0x10000 {
        return addr as u64;
    }
    let mut h: u64 = 0xcbf29ce484222325;
    let mut i = 0usize;
    while i < 256 {
        let mut c = *lp_string.add(i);
        if c == 0 {
            break;
        }
        if c >= b'A' && c <= b'Z' {
            c += 32;
        }
        h ^= c as u64;
        h = h.wrapping_mul(0x100000001b3);
        i += 1;
    }
    h
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetPropW(hwnd: *mut c_void, lp_string: *const u16, h_data: usize) -> i32 {
    if lp_string.is_null() {
        return 0;
    }
    let kh = prop_key_hash_w(lp_string);
    let hw = hwnd as usize;
    let props = &mut *WIN_PROPS.get();
    for p in props.iter_mut() {
        if p.used && p.hwnd == hw && p.key_hash == kh {
            p.data = h_data;
            return 1;
        }
    }
    for p in props.iter_mut() {
        if !p.used {
            p.used = true;
            p.hwnd = hw;
            p.key_hash = kh;
            p.data = h_data;
            return 1;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPropW(hwnd: *mut c_void, lp_string: *const u16) -> usize {
    if lp_string.is_null() {
        return 0;
    }
    let kh = prop_key_hash_w(lp_string);
    let hw = hwnd as usize;
    let props = &*WIN_PROPS.get();
    for p in props.iter() {
        if p.used && p.hwnd == hw && p.key_hash == kh {
            return p.data;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemovePropW(hwnd: *mut c_void, lp_string: *const u16) -> usize {
    if lp_string.is_null() {
        return 0;
    }
    let kh = prop_key_hash_w(lp_string);
    let hw = hwnd as usize;
    let props = &mut *WIN_PROPS.get();
    for p in props.iter_mut() {
        if p.used && p.hwnd == hw && p.key_hash == kh {
            p.used = false;
            return p.data;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetPropA(hwnd: *mut c_void, lp_string: *const u8, h_data: usize) -> i32 {
    if lp_string.is_null() {
        return 0;
    }
    let kh = prop_key_hash_a(lp_string);
    let hw = hwnd as usize;
    let props = &mut *WIN_PROPS.get();
    for p in props.iter_mut() {
        if p.used && p.hwnd == hw && p.key_hash == kh {
            p.data = h_data;
            return 1;
        }
    }
    for p in props.iter_mut() {
        if !p.used {
            p.used = true;
            p.hwnd = hw;
            p.key_hash = kh;
            p.data = h_data;
            return 1;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPropA(hwnd: *mut c_void, lp_string: *const u8) -> usize {
    if lp_string.is_null() {
        return 0;
    }
    let kh = prop_key_hash_a(lp_string);
    let hw = hwnd as usize;
    let props = &*WIN_PROPS.get();
    for p in props.iter() {
        if p.used && p.hwnd == hw && p.key_hash == kh {
            return p.data;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemovePropA(hwnd: *mut c_void, lp_string: *const u8) -> usize {
    if lp_string.is_null() {
        return 0;
    }
    let kh = prop_key_hash_a(lp_string);
    let hw = hwnd as usize;
    let props = &mut *WIN_PROPS.get();
    for p in props.iter_mut() {
        if p.used && p.hwnd == hw && p.key_hash == kh {
            p.used = false;
            return p.data;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CallNextHookEx(
    _hhk: usize,
    _n_code: i32,
    _w_param: usize,
    _l_param: isize,
) -> isize {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowsHookExW(
    _id_hook: i32,
    _lpfn: usize,
    _hmod: usize,
    _dw_thread_id: u32,
) -> usize {
    0x5001
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowsHookExA(
    _id_hook: i32,
    _lpfn: usize,
    _hmod: usize,
    _dw_thread_id: u32,
) -> usize {
    0x5001
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnhookWindowsHookEx(_hhk: usize) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyImage(
    h: usize,
    _type: u32,
    _cx: i32,
    _cy: i32,
    _flags: u32,
) -> usize {
    if h == 0 { 0x3001 } else { h }
}
}

#[repr(C)]
pub struct WndClassA {
    pub style: u32,
    pub wndproc: usize,
    pub cb_cls: i32,
    pub cb_wnd: i32,
    pub instance: *mut c_void,
    pub icon: *mut c_void,
    pub cursor: *mut c_void,
    pub background: *mut c_void,
    pub menu_name: *const u8,
    pub class_name: *const u8,
}

#[repr(C)]
pub struct WndClassExA {
    pub cb_size: u32,
    pub style: u32,
    pub wndproc: usize,
    pub cb_cls: i32,
    pub cb_wnd: i32,
    pub instance: *mut c_void,
    pub icon: *mut c_void,
    pub cursor: *mut c_void,
    pub background: *mut c_void,
    pub menu_name: *const u8,
    pub class_name: *const u8,
    pub icon_sm: *mut c_void,
}

unsafe fn ansi_class_to_w(src: *const u8, wbuf: &mut [u16; 64]) -> *const u16 {
    let addr = src as usize;
    if addr < 0x10000 {
        return src as *const u16;
    }
    let mut i = 0usize;
    while i < 63 && *src.add(i) != 0 {
        wbuf[i] = *src.add(i) as u16;
        i += 1;
    }
    wbuf[i] = 0;
    wbuf.as_ptr()
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterClassExA(wc: *const WndClassExA) -> u16 {
    if wc.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wname = [0u16; 64];
    let cname = ansi_class_to_w((*wc).class_name, &mut wname);
    let wcx = WndClassExW {
        cb_size: core::mem::size_of::<WndClassExW>() as u32,
        style: (*wc).style,
        wndproc: (*wc).wndproc,
        cb_cls: (*wc).cb_cls,
        cb_wnd: (*wc).cb_wnd,
        instance: (*wc).instance,
        icon: (*wc).icon,
        cursor: (*wc).cursor,
        background: (*wc).background,
        menu_name: ptr::null(),
        class_name: cname,
        icon_sm: (*wc).icon_sm,
    };
    RegisterClassExW(&wcx)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterClassA(wc: *const WndClassA) -> u16 {
    if wc.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wname = [0u16; 64];
    let cname = ansi_class_to_w((*wc).class_name, &mut wname);
    let wcw = WndClassW {
        style: (*wc).style,
        wndproc: (*wc).wndproc,
        cb_cls: (*wc).cb_cls,
        cb_wnd: (*wc).cb_wnd,
        instance: (*wc).instance,
        icon: (*wc).icon,
        cursor: (*wc).cursor,
        background: (*wc).background,
        menu_name: ptr::null(),
        class_name: cname,
    };
    RegisterClassW(&wcw)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnregisterClassA(name: *const u8, inst: *mut c_void) -> i32 {
    let mut wname = [0u16; 64];
    let cname = ansi_class_to_w(name, &mut wname);
    UnregisterClassW(cname, inst)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateWindowExA(
    ex_style: u32,
    class_name: *const u8,
    window_name: *const u8,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: *mut c_void,
    menu: *mut c_void,
    instance: *mut c_void,
    param: *mut c_void,
) -> *mut c_void {
    let mut wclass = [0u16; 64];
    let mut wtitle = [0u16; 128];
    let cptr = ansi_class_to_w(class_name, &mut wclass);
    let tptr = if window_name.is_null() {
        ptr::null()
    } else {
        ansi_or_utf8_to_utf16(window_name, &mut wtitle);
        wtitle.as_ptr()
    };
    CreateWindowExW(ex_style, cptr, tptr, style, x, y, w, h, parent, menu, instance, param)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DialogBoxIndirectParamW(
    inst: *mut c_void,
    _tmpl: *const c_void,
    parent: *mut c_void,
    proc: usize,
    param: isize,
) -> isize {
    DialogBoxParamW(inst, ptr::null(), parent, proc, param)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DialogBoxIndirectParamA(
    inst: *mut c_void,
    _tmpl: *const c_void,
    parent: *mut c_void,
    proc: usize,
    param: isize,
) -> isize {
    DialogBoxParamW(inst, ptr::null(), parent, proc, param)
}
}



cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawTextW(
    _hdc: *mut c_void,
    lpch_text: *const u16,
    cch_text: i32,
    lprc: *mut Rect,
    format: u32,
) -> i32 {
    if lprc.is_null() {
        return 16;
    }
    let mut len = 0usize;
    if !lpch_text.is_null() {
        if cch_text >= 0 {
            len = cch_text as usize;
        } else {
            while len < 4096 && *lpch_text.add(len) != 0 {
                len += 1;
            }
        }
    }
    if (format & 0x400) != 0 {
        (*lprc).right = (*lprc).left + (len as i32) * 8;
        (*lprc).bottom = (*lprc).top + 16;
    }
    16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawTextA(
    _hdc: *mut c_void,
    lpch_text: *const u8,
    cch_text: i32,
    lprc: *mut Rect,
    format: u32,
) -> i32 {
    if lprc.is_null() {
        return 16;
    }
    let mut len = 0usize;
    if !lpch_text.is_null() {
        if cch_text >= 0 {
            len = cch_text as usize;
        } else {
            while len < 4096 && *lpch_text.add(len) != 0 {
                len += 1;
            }
        }
    }
    if (format & 0x400) != 0 {
        (*lprc).right = (*lprc).left + (len as i32) * 8;
        (*lprc).bottom = (*lprc).top + 16;
    }
    16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawTextExW(
    hdc: *mut c_void,
    lpch_text: *mut u16,
    cch_text: i32,
    lprc: *mut Rect,
    format: u32,
    _dtp: *mut c_void,
) -> i32 {
    DrawTextW(hdc, lpch_text, cch_text, lprc, format)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawTextExA(
    hdc: *mut c_void,
    lpch_text: *mut u8,
    cch_text: i32,
    lprc: *mut Rect,
    format: u32,
    _dtp: *mut c_void,
) -> i32 {
    DrawTextA(hdc, lpch_text, cch_text, lprc, format)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumChildWindows(
    _hwnd_parent: *mut c_void,
    _lp_enum_func: usize,
    _l_param: isize,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlashWindowEx(_pfwi: *const c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlashWindow(_hwnd: *mut c_void, _b_invert: i32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassInfoExW(
    h_inst: *mut c_void,
    lpsz_class: *const u16,
    lpwcx: *mut WndClassExW,
) -> i32 {
    if lpwcx.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(ci) = find_class(lpsz_class) else {
        set_last_error(1411); // ERROR_CLASS_DOES_NOT_EXIST
        return 0;
    };
    let t = &*CLASSES.get();
    (*lpwcx).cb_size = core::mem::size_of::<WndClassExW>() as u32;
    (*lpwcx).style = t[ci].style;
    (*lpwcx).wndproc = t[ci].wndproc;
    (*lpwcx).cb_cls = 0;
    (*lpwcx).cb_wnd = t[ci].cb_wnd_extra;
    (*lpwcx).instance = h_inst;
    (*lpwcx).icon = t[ci].hicon_big as *mut c_void;
    (*lpwcx).cursor = ptr::null_mut();
    (*lpwcx).background = ptr::null_mut();
    (*lpwcx).menu_name = ptr::null();
    (*lpwcx).class_name = lpsz_class;
    (*lpwcx).icon_sm = t[ci].hicon_sm as *mut c_void;
    ci as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassInfoExA(
    h_inst: *mut c_void,
    lpsz_class: *const u8,
    lpwcx: *mut WndClassExA,
) -> i32 {
    if lpwcx.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wname = [0u16; 64];
    let cname = ansi_class_to_w(lpsz_class, &mut wname);
    let Some(ci) = find_class(cname) else {
        set_last_error(1411); // ERROR_CLASS_DOES_NOT_EXIST
        return 0;
    };
    let t = &*CLASSES.get();
    (*lpwcx).cb_size = core::mem::size_of::<WndClassExA>() as u32;
    (*lpwcx).style = t[ci].style;
    (*lpwcx).wndproc = t[ci].wndproc;
    (*lpwcx).cb_cls = 0;
    (*lpwcx).cb_wnd = t[ci].cb_wnd_extra;
    (*lpwcx).instance = h_inst;
    (*lpwcx).icon = t[ci].hicon_big as *mut c_void;
    (*lpwcx).cursor = ptr::null_mut();
    (*lpwcx).background = ptr::null_mut();
    (*lpwcx).menu_name = ptr::null();
    (*lpwcx).class_name = lpsz_class;
    (*lpwcx).icon_sm = t[ci].hicon_sm as *mut c_void;
    ci as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassInfoW(
    h_inst: *mut c_void,
    lpsz_class: *const u16,
    lpwc: *mut WndClassW,
) -> i32 {
    if lpwc.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wcx: WndClassExW = core::mem::zeroed();
    let r = GetClassInfoExW(h_inst, lpsz_class, &mut wcx);
    if r == 0 {
        return 0;
    }
    (*lpwc).style = wcx.style;
    (*lpwc).wndproc = wcx.wndproc;
    (*lpwc).cb_cls = wcx.cb_cls;
    (*lpwc).cb_wnd = wcx.cb_wnd;
    (*lpwc).instance = wcx.instance;
    (*lpwc).icon = wcx.icon;
    (*lpwc).cursor = wcx.cursor;
    (*lpwc).background = wcx.background;
    (*lpwc).menu_name = wcx.menu_name;
    (*lpwc).class_name = wcx.class_name;
    r
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassInfoA(
    h_inst: *mut c_void,
    lpsz_class: *const u8,
    lpwc: *mut WndClassA,
) -> i32 {
    if lpwc.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wcx: WndClassExA = core::mem::zeroed();
    let r = GetClassInfoExA(h_inst, lpsz_class, &mut wcx);
    if r == 0 {
        return 0;
    }
    (*lpwc).style = wcx.style;
    (*lpwc).wndproc = wcx.wndproc;
    (*lpwc).cb_cls = wcx.cb_cls;
    (*lpwc).cb_wnd = wcx.cb_wnd;
    (*lpwc).instance = wcx.instance;
    (*lpwc).icon = wcx.icon;
    (*lpwc).cursor = wcx.cursor;
    (*lpwc).background = wcx.background;
    (*lpwc).menu_name = wcx.menu_name;
    (*lpwc).class_name = wcx.class_name;
    r
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassNameW(
    hwnd: *mut c_void,
    lp_class_name: *mut u16,
    n_max_count: i32,
) -> i32 {
    if lp_class_name.is_null() || n_max_count <= 0 {
        return 0;
    }
    let cap = (n_max_count as usize) - 1;
    if let Some(wi) = hwnd_idx(hwnd) {
        let ci = (*WINDOWS.get())[wi].class_i;
        if ci > 0 && ci < MAX_CLASS && (*CLASSES.get())[ci].used {
            let cname = &(*CLASSES.get())[ci].name;
            let mut n = 0usize;
            while n < cap && n < cname.len() && cname[n] != 0 {
                *lp_class_name.add(n) = cname[n];
                n += 1;
            }
            *lp_class_name.add(n) = 0;
            return n as i32;
        }
    }
    let def = b"SDL_app";
    let n = def.len().min(cap);
    for i in 0..n {
        *lp_class_name.add(i) = def[i] as u16;
    }
    *lp_class_name.add(n) = 0;
    n as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassNameA(
    hwnd: *mut c_void,
    lp_class_name: *mut u8,
    n_max_count: i32,
) -> i32 {
    if lp_class_name.is_null() || n_max_count <= 0 {
        return 0;
    }
    let mut wbuf = [0u16; 128];
    let n = GetClassNameW(hwnd, wbuf.as_mut_ptr(), 128.min(n_max_count)) as usize;
    for i in 0..n {
        *lp_class_name.add(i) = (wbuf[i] & 0xFF) as u8;
    }
    *lp_class_name.add(n) = 0;
    n as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClipCursor(lp_rect: *mut Rect) -> i32 {
    if !lp_rect.is_null() {
        (*lp_rect).left = 0;
        (*lp_rect).top = 0;
        (*lp_rect).right = 1920;
        (*lp_rect).bottom = 1080;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClipboardSequenceNumber() -> u32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMenu(_hwnd: *mut c_void) -> *mut c_void {
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetMenu(_hwnd: *mut c_void, _hmenu: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUpdateRect(
    _hwnd: *mut c_void,
    lp_rect: *mut Rect,
    _b_erase: i32,
) -> i32 {
    if !lp_rect.is_null() {
        (*lp_rect).left = 0;
        (*lp_rect).top = 0;
        (*lp_rect).right = 0;
        (*lp_rect).bottom = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowTextLengthW(hwnd: *mut c_void) -> i32 {
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    let title = &(*WINDOWS.get())[i].title;
    let mut len = 0usize;
    while len < title.len() && title[len] != 0 {
        len += 1;
    }
    len as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowTextW(
    hwnd: *mut c_void,
    lp_string: *mut u16,
    n_max_count: i32,
) -> i32 {
    if lp_string.is_null() || n_max_count <= 0 {
        return 0;
    }
    let Some(i) = hwnd_idx(hwnd) else {
        *lp_string = 0;
        return 0;
    };
    let title = &(*WINDOWS.get())[i].title;
    let cap = (n_max_count as usize) - 1;
    let mut n = 0usize;
    while n < cap && n < title.len() && title[n] != 0 {
        *lp_string.add(n) = title[n];
        n += 1;
    }
    *lp_string.add(n) = 0;
    n as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowTextLengthA(hwnd: *mut c_void) -> i32 {
    GetWindowTextLengthW(hwnd)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowTextA(
    hwnd: *mut c_void,
    lp_string: *mut u8,
    n_max_count: i32,
) -> i32 {
    if lp_string.is_null() || n_max_count <= 0 {
        return 0;
    }
    let mut wbuf = [0u16; 128];
    let n = GetWindowTextW(hwnd, wbuf.as_mut_ptr(), 128.min(n_max_count)) as usize;
    for i in 0..n {
        *lp_string.add(i) = (wbuf[i] & 0xFF) as u8;
    }
    *lp_string.add(n) = 0;
    n as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowTextA(hwnd: *mut c_void, text: *const u8) -> i32 {
    let mut wbuf = [0u16; 128];
    ansi_or_utf8_to_utf16(text, &mut wbuf);
    SetWindowTextW(hwnd, wbuf.as_ptr())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IntersectRect(
    lprc_dst: *mut Rect,
    lprc_src1: *const Rect,
    lprc_src2: *const Rect,
) -> i32 {
    if lprc_dst.is_null() || lprc_src1.is_null() || lprc_src2.is_null() {
        return 0;
    }
    let l = (*lprc_src1).left.max((*lprc_src2).left);
    let t = (*lprc_src1).top.max((*lprc_src2).top);
    let r = (*lprc_src1).right.min((*lprc_src2).right);
    let b = (*lprc_src1).bottom.min((*lprc_src2).bottom);
    if l < r && t < b {
        (*lprc_dst).left = l;
        (*lprc_dst).top = t;
        (*lprc_dst).right = r;
        (*lprc_dst).bottom = b;
        1
    } else {
        (*lprc_dst).left = 0;
        (*lprc_dst).top = 0;
        (*lprc_dst).right = 0;
        (*lprc_dst).bottom = 0;
        0
    }
}
}













cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MessageBeep(_u_type: u32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PostThreadMessageW(
    _id_thread: u32,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> i32 {
    PostMessageW(ptr::null_mut(), msg, w_param, l_param)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PostThreadMessageA(
    _id_thread: u32,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> i32 {
    PostMessageA(ptr::null_mut(), msg, w_param, l_param)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetLayeredWindowAttributes(
    _hwnd: *mut c_void,
    _cr_key: u32,
    _b_alpha: u8,
    _dw_flags: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLayeredWindowAttributes(
    _hwnd: *mut c_void,
    pcr_key: *mut u32,
    pb_alpha: *mut u8,
    pdw_flags: *mut u32,
) -> i32 {
    if !pcr_key.is_null() { *pcr_key = 0; }
    if !pb_alpha.is_null() { *pb_alpha = 255; }
    if !pdw_flags.is_null() { *pdw_flags = 2; }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowRgn(
    _hwnd: *mut c_void,
    _h_rgn: *mut c_void,
    _b_redraw: i32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowRgn(_hwnd: *mut c_void, _h_rgn: *mut c_void) -> i32 {
    1 // SIMPLEREGION
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitForInputIdle(_h_process: *mut c_void, _dw_milliseconds: u32) -> u32 {
    0
}
}

// SHELL32 icon extraction
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ExtractIconExW(
    _lpsz_file: *const u16,
    n_icon_index: i32,
    phicon_large: *mut usize,
    phicon_small: *mut usize,
    n_icons: u32,
) -> u32 {
    if n_icon_index == -1 {
        return 1;
    }
    if n_icons == 0 {
        return 0;
    }
    let h = ensure_exe_default_icon();
    let ico = if h != 0 { h } else { 0x3001 };
    if !phicon_large.is_null() {
        *phicon_large = ico;
    }
    if !phicon_small.is_null() {
        *phicon_small = ico;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ExtractIconExA(
    _lpsz_file: *const u8,
    n_icon_index: i32,
    phicon_large: *mut usize,
    phicon_small: *mut usize,
    n_icons: u32,
) -> u32 {
    ExtractIconExW(ptr::null(), n_icon_index, phicon_large, phicon_small, n_icons)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ExtractIconW(
    _h_inst: *mut c_void,
    _lpsz_exe_file_name: *const u16,
    n_icon_index: u32,
) -> usize {
    if n_icon_index == u32::MAX {
        return 1;
    }
    let h = ensure_exe_default_icon();
    if h != 0 { h } else { 0x3001 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ExtractIconA(
    _h_inst: *mut c_void,
    _lpsz_exe_file_name: *const u8,
    n_icon_index: u32,
) -> usize {
    if n_icon_index == u32::MAX {
        return 1;
    }
    let h = ensure_exe_default_icon();
    if h != 0 { h } else { 0x3001 }
}
}

// GDI32 Extended Functions
#[derive(Copy, Clone)]
struct DibSectionEntry {
    used: bool,
    handle: usize,
    width: i32,
    height: i32,
    bpp: u16,
    bits: *mut c_void,
}

const EMPTY_DIB: DibSectionEntry = DibSectionEntry {
    used: false,
    handle: 0,
    width: 0,
    height: 0,
    bpp: 32,
    bits: ptr::null_mut(),
};
static DIB_SECTIONS: SyncCell<[DibSectionEntry; 64]> = SyncCell::new([EMPTY_DIB; 64]);
static NEXT_DIB_HANDLE: AtomicUsize = AtomicUsize::new(0xE250_0001);

unsafe fn lookup_dib_section(h: usize) -> Option<(i32, i32, u16, *mut c_void)> {
    let tab = &*DIB_SECTIONS.get();
    for e in tab.iter() {
        if e.used && e.handle == h {
            return Some((e.width, e.height, e.bpp, e.bits));
        }
    }
    None
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDCW(
    _pwsz_driver: *const u16,
    _pwsz_device: *const u16,
    _psz_port: *const u16,
    _pdm: *const c_void,
) -> *mut c_void {
    GetDC(ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDCA(
    _psz_driver: *const u8,
    _psz_device: *const u8,
    _psz_port: *const u8,
    _pdm: *const c_void,
) -> *mut c_void {
    GetDC(ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateICW(
    pwsz_driver: *const u16,
    pwsz_device: *const u16,
    psz_port: *const u16,
    pdm: *const c_void,
) -> *mut c_void {
    CreateDCW(pwsz_driver, pwsz_device, psz_port, pdm)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateICA(
    psz_driver: *const u8,
    psz_device: *const u8,
    psz_port: *const u8,
    pdm: *const c_void,
) -> *mut c_void {
    CreateDCA(psz_driver, psz_device, psz_port, pdm)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDIBSection(
    _hdc: *mut c_void,
    pbmi: *const u8,
    _usage: u32,
    ppv_bits: *mut *mut c_void,
    _h_section: *mut c_void,
    _offset: u32,
) -> *mut c_void {
    
    let mut w = 64i32;
    let mut h = 64i32;
    let mut bpp = 32u16;
    if !pbmi.is_null() {
        w = core::ptr::read_unaligned(pbmi.add(4) as *const i32).abs().max(1);
        let raw_h = core::ptr::read_unaligned(pbmi.add(8) as *const i32);
        h = if raw_h == 0 { 1 } else { raw_h.abs() };
        let b = core::ptr::read_unaligned(pbmi.add(14) as *const u16);
        if b != 0 {
            bpp = b;
        }
    }
    let stride = (((w as usize) * (bpp as usize) + 31) / 32) * 4;
    let total_bytes = (stride * (h as usize)).max(64);
    let bits = calloc(1, total_bytes);
    if !ppv_bits.is_null() {
        *ppv_bits = bits;
    }
    let handle = NEXT_DIB_HANDLE.fetch_add(1, Ordering::Relaxed);
    let tab = &mut *DIB_SECTIONS.get();
    for slot in tab.iter_mut() {
        if !slot.used {
            slot.used = true;
            slot.handle = handle;
            slot.width = w;
            slot.height = h;
            slot.bpp = bpp;
            slot.bits = bits;
            break;
        }
    }
    handle as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDIBits(
    _hdc: *mut c_void,
    hbmp: usize,
    _u_start_scan: u32,
    c_scan_lines: u32,
    lpv_bits: *mut u8,
    lpbi: *mut u8,
    _u_usage: u32,
) -> i32 {
    let (w, h, bpp, src_bits) = lookup_dib_section(hbmp).unwrap_or((32, 32, 32, ptr::null_mut()));
    let stride = (((w as usize) * (bpp as usize) + 31) / 32) * 4;
    if !lpbi.is_null() {
        core::ptr::write_unaligned(lpbi.add(4) as *mut i32, w);
        core::ptr::write_unaligned(lpbi.add(8) as *mut i32, h);
        core::ptr::write_unaligned(lpbi.add(12) as *mut u16, 1);
        core::ptr::write_unaligned(lpbi.add(14) as *mut u16, bpp);
        core::ptr::write_unaligned(lpbi.add(20) as *mut u32, (stride * (h.abs() as usize)) as u32);
    }
    let lines = (c_scan_lines as usize).min(h.abs() as usize);
    if !lpv_bits.is_null() && lines > 0 {
        let bytes = stride * lines;
        if !src_bits.is_null() {
            core::ptr::copy_nonoverlapping(src_bits as *const u8, lpv_bits, bytes);
        } else {
            core::ptr::write_bytes(lpv_bits, 0, bytes);
        }
    }
    lines.max(1) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDIBits(
    _hdc: *mut c_void,
    hbmp: usize,
    _u_start_scan: u32,
    c_scan_lines: u32,
    lpv_bits: *const u8,
    _lpbi: *const u8,
    _fu_color_use: u32,
) -> i32 {
    if let Some((w, h, bpp, dst_bits)) = lookup_dib_section(hbmp) {
        if !dst_bits.is_null() && !lpv_bits.is_null() {
            let stride = (((w as usize) * (bpp as usize) + 31) / 32) * 4;
            let lines = (c_scan_lines as usize).min(h.abs() as usize);
            core::ptr::copy_nonoverlapping(lpv_bits, dst_bits as *mut u8, stride * lines);
        }
    }
    c_scan_lines.max(1) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateFontIndirectW(_lplf: *const c_void) -> *mut c_void {
    0xE230_0001usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateFontIndirectA(_lplf: *const c_void) -> *mut c_void {
    0xE230_0001usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateFontW(
    _c_height: i32,
    _c_width: i32,
    _c_escapement: i32,
    _c_orientation: i32,
    _c_weight: i32,
    _b_italic: u32,
    _b_underline: u32,
    _b_strike_out: u32,
    _i_char_set: u32,
    _i_out_precision: u32,
    _i_clip_precision: u32,
    _i_quality: u32,
    _i_pitch_and_family: u32,
    _psz_face_name: *const u16,
) -> *mut c_void {
    0xE230_0001usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateFontA(
    _c_height: i32,
    _c_width: i32,
    _c_escapement: i32,
    _c_orientation: i32,
    _c_weight: i32,
    _b_italic: u32,
    _b_underline: u32,
    _b_strike_out: u32,
    _i_char_set: u32,
    _i_out_precision: u32,
    _i_clip_precision: u32,
    _i_quality: u32,
    _i_pitch_and_family: u32,
    _psz_face_name: *const u8,
) -> *mut c_void {
    0xE230_0001usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreatePen(_i_style: i32, _c_width: i32, _color: u32) -> *mut c_void {
    0xE240_0001usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreatePenIndirect(_plpen: *const c_void) -> *mut c_void {
    0xE240_0001usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateSolidBrush(_color: u32) -> *mut c_void {
    0xE240_0002usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateBrushIndirect(_plbrush: *const c_void) -> *mut c_void {
    0xE240_0002usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ExtTextOutW(
    _hdc: *mut c_void,
    _x: i32,
    _y: i32,
    _options: u32,
    _lprect: *const Rect,
    _lp_string: *const u16,
    _c: u32,
    _lp_dx: *const i32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ExtTextOutA(
    _hdc: *mut c_void,
    _x: i32,
    _y: i32,
    _options: u32,
    _lprect: *const Rect,
    _lp_string: *const u8,
    _c: u32,
    _lp_dx: *const i32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TextOutW(
    _hdc: *mut c_void,
    _x: i32,
    _y: i32,
    _lp_string: *const u16,
    _c: i32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TextOutA(
    _hdc: *mut c_void,
    _x: i32,
    _y: i32,
    _lp_string: *const u8,
    _c: i32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDeviceGammaRamp(_hdc: *mut c_void, lp_ramp: *mut u16) -> i32 {
    if lp_ramp.is_null() {
        return 0;
    }
    for ch in 0..3usize {
        for i in 0..256usize {
            *lp_ramp.add(ch * 256 + i) = (i * 257) as u16;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDeviceGammaRamp(_hdc: *mut c_void, _lp_ramp: *const u16) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetICMProfileW(
    _hdc: *mut c_void,
    lpcb_name: *mut u32,
    lpsz_filename: *mut u16,
) -> i32 {
    let prof = b"C:\\Windows\\System32\\spool\\drivers\\color\\sRGB.icm\0";
    if lpcb_name.is_null() {
        return 0;
    }
    let need = prof.len() as u32;
    if lpsz_filename.is_null() || *lpcb_name < need {
        *lpcb_name = need;
        return 0;
    }
    for (i, &b) in prof.iter().enumerate() {
        *lpsz_filename.add(i) = b as u16;
    }
    *lpcb_name = need;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetICMProfileA(
    _hdc: *mut c_void,
    lpcb_name: *mut u32,
    lpsz_filename: *mut u8,
) -> i32 {
    let prof = b"C:\\Windows\\System32\\spool\\drivers\\color\\sRGB.icm\0";
    if lpcb_name.is_null() {
        return 0;
    }
    let need = prof.len() as u32;
    if lpsz_filename.is_null() || *lpcb_name < need {
        *lpcb_name = need;
        return 0;
    }
    core::ptr::copy_nonoverlapping(prof.as_ptr(), lpsz_filename, prof.len());
    *lpcb_name = need;
    1
}
}

#[repr(C)]
pub struct Size {
    pub cx: i32,
    pub cy: i32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTextExtentPoint32W(
    _hdc: *mut c_void,
    _lp_string: *const u16,
    c: i32,
    psizl: *mut Size,
) -> i32 {
    if !psizl.is_null() {
        (*psizl).cx = c.max(0) * 8;
        (*psizl).cy = 16;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTextExtentPoint32A(
    _hdc: *mut c_void,
    _lp_string: *const u8,
    c: i32,
    psizl: *mut Size,
) -> i32 {
    if !psizl.is_null() {
        (*psizl).cx = c.max(0) * 8;
        (*psizl).cy = 16;
    }
    1
}
}

#[repr(C)]
pub struct TextMetricW {
    pub tm_height: i32,
    pub tm_ascent: i32,
    pub tm_descent: i32,
    pub tm_internal_leading: i32,
    pub tm_external_leading: i32,
    pub tm_ave_char_width: i32,
    pub tm_max_char_width: i32,
    pub tm_weight: i32,
    pub tm_overhang: i32,
    pub tm_digitized_aspect_x: i32,
    pub tm_digitized_aspect_y: i32,
    pub tm_first_char: u16,
    pub tm_last_char: u16,
    pub tm_default_char: u16,
    pub tm_break_char: u16,
    pub tm_italic: u8,
    pub tm_underlined: u8,
    pub tm_struck_out: u8,
    pub tm_pitch_and_family: u8,
    pub tm_char_set: u8,
}

#[repr(C)]
pub struct TextMetricA {
    pub tm_height: i32,
    pub tm_ascent: i32,
    pub tm_descent: i32,
    pub tm_internal_leading: i32,
    pub tm_external_leading: i32,
    pub tm_ave_char_width: i32,
    pub tm_max_char_width: i32,
    pub tm_weight: i32,
    pub tm_overhang: i32,
    pub tm_digitized_aspect_x: i32,
    pub tm_digitized_aspect_y: i32,
    pub tm_first_char: u8,
    pub tm_last_char: u8,
    pub tm_default_char: u8,
    pub tm_break_char: u8,
    pub tm_italic: u8,
    pub tm_underlined: u8,
    pub tm_struck_out: u8,
    pub tm_pitch_and_family: u8,
    pub tm_char_set: u8,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTextMetricsW(_hdc: *mut c_void, lptm: *mut TextMetricW) -> i32 {
    if lptm.is_null() {
        return 0;
    }
    core::ptr::write_bytes(lptm as *mut u8, 0, core::mem::size_of::<TextMetricW>());
    (*lptm).tm_height = 16;
    (*lptm).tm_ascent = 13;
    (*lptm).tm_descent = 3;
    (*lptm).tm_ave_char_width = 8;
    (*lptm).tm_max_char_width = 16;
    (*lptm).tm_weight = 400;
    (*lptm).tm_digitized_aspect_x = 96;
    (*lptm).tm_digitized_aspect_y = 96;
    (*lptm).tm_first_char = 32;
    (*lptm).tm_last_char = 255;
    (*lptm).tm_default_char = b'?' as u16;
    (*lptm).tm_break_char = b' ' as u16;
    (*lptm).tm_char_set = 1;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTextMetricsA(_hdc: *mut c_void, lptm: *mut TextMetricA) -> i32 {
    if lptm.is_null() {
        return 0;
    }
    core::ptr::write_bytes(lptm as *mut u8, 0, core::mem::size_of::<TextMetricA>());
    (*lptm).tm_height = 16;
    (*lptm).tm_ascent = 13;
    (*lptm).tm_descent = 3;
    (*lptm).tm_ave_char_width = 8;
    (*lptm).tm_max_char_width = 16;
    (*lptm).tm_weight = 400;
    (*lptm).tm_digitized_aspect_x = 96;
    (*lptm).tm_digitized_aspect_y = 96;
    (*lptm).tm_first_char = 32;
    (*lptm).tm_last_char = 255;
    (*lptm).tm_default_char = b'?';
    (*lptm).tm_break_char = b' ';
    (*lptm).tm_char_set = 1;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Rectangle(
    _hdc: *mut c_void,
    _left: i32,
    _top: i32,
    _right: i32,
    _bottom: i32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Ellipse(
    _hdc: *mut c_void,
    _left: i32,
    _top: i32,
    _right: i32,
    _bottom: i32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MoveToEx(
    _hdc: *mut c_void,
    x: i32,
    y: i32,
    lppt: *mut Point,
) -> i32 {
    if !lppt.is_null() {
        (*lppt).x = x;
        (*lppt).y = y;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LineTo(_hdc: *mut c_void, _x: i32, _y: i32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetBkMode(_hdc: *mut c_void, mode: i32) -> i32 {
    if mode == 0 { 1 } else { mode }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetBkMode(_hdc: *mut c_void) -> i32 {
    1 // TRANSPARENT
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetTextColor(_hdc: *mut c_void, color: u32) -> u32 {
    color
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTextColor(_hdc: *mut c_void) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetBkColor(_hdc: *mut c_void, color: u32) -> u32 {
    color
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetBkColor(_hdc: *mut c_void) -> u32 {
    0x00FF_FFFF
}
}

// CFGMGR32 / SETUPAPI Device Node APIs
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CM_Locate_DevNodeA(
    pdn_dev_inst: *mut u32,
    _p_device_id: *const u8,
    _ul_flags: u32,
) -> u32 {
    if !pdn_dev_inst.is_null() {
        *pdn_dev_inst = 1;
    }
    0 // CR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CM_Locate_DevNodeW(
    pdn_dev_inst: *mut u32,
    _p_device_id: *const u16,
    _ul_flags: u32,
) -> u32 {
    if !pdn_dev_inst.is_null() {
        *pdn_dev_inst = 1;
    }
    0 // CR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CM_Get_Parent(
    pdn_dev_inst: *mut u32,
    _dn_dev_inst: u32,
    _ul_flags: u32,
) -> u32 {
    if !pdn_dev_inst.is_null() {
        *pdn_dev_inst = 0;
    }
    0x0000_000D // CR_NO_SUCH_DEVNODE
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CM_Get_Child(
    pdn_dev_inst: *mut u32,
    _dn_dev_inst: u32,
    _ul_flags: u32,
) -> u32 {
    if !pdn_dev_inst.is_null() {
        *pdn_dev_inst = 0;
    }
    0x0000_000D // CR_NO_SUCH_DEVNODE
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CM_Get_Sibling(
    pdn_dev_inst: *mut u32,
    _dn_dev_inst: u32,
    _ul_flags: u32,
) -> u32 {
    if !pdn_dev_inst.is_null() {
        *pdn_dev_inst = 0;
    }
    0x0000_000D // CR_NO_SUCH_DEVNODE
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CM_Get_Device_IDA(
    _dn_dev_inst: u32,
    buffer: *mut u8,
    buffer_len: u32,
    _ul_flags: u32,
) -> u32 {
    let id = b"ACPI\\PNP0303\\0\0";
    if buffer.is_null() || (buffer_len as usize) < id.len() {
        return 0x0000_001A; // CR_BUFFER_SMALL
    }
    core::ptr::copy_nonoverlapping(id.as_ptr(), buffer, id.len());
    0 // CR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CM_Get_Device_IDW(
    _dn_dev_inst: u32,
    buffer: *mut u16,
    buffer_len: u32,
    _ul_flags: u32,
) -> u32 {
    let id = b"ACPI\\PNP0303\\0\0";
    if buffer.is_null() || (buffer_len as usize) < id.len() {
        return 0x0000_001A; // CR_BUFFER_SMALL
    }
    for (i, &b) in id.iter().enumerate() {
        *buffer.add(i) = b as u16;
    }
    0 // CR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CM_Get_Device_ID_Size(
    pul_len: *mut u32,
    _dn_dev_inst: u32,
    _ul_flags: u32,
) -> u32 {
    if !pul_len.is_null() {
        *pul_len = 15;
    }
    0
}
}

// IMM32 Candidate List & IME Filename
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCandidateListW(
    _himc: usize,
    _de_index: u32,
    _lp_cand_list: *mut c_void,
    _dw_buf_len: u32,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCandidateListA(
    _himc: usize,
    _de_index: u32,
    _lp_cand_list: *mut c_void,
    _dw_buf_len: u32,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCandidateListCountW(
    _himc: usize,
    lpdw_list_count: *mut u32,
) -> u32 {
    if !lpdw_list_count.is_null() {
        *lpdw_list_count = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCandidateListCountA(
    _himc: usize,
    lpdw_list_count: *mut u32,
) -> u32 {
    if !lpdw_list_count.is_null() {
        *lpdw_list_count = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetIMEFileNameA(
    _hkl: usize,
    lpsz_file_name: *mut u8,
    u_buf_len: u32,
) -> u32 {
    if !lpsz_file_name.is_null() && u_buf_len > 0 {
        *lpsz_file_name = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetIMEFileNameW(
    _hkl: usize,
    lpsz_file_name: *mut u16,
    u_buf_len: u32,
) -> u32 {
    if !lpsz_file_name.is_null() && u_buf_len > 0 {
        *lpsz_file_name = 0;
    }
    0
}
}

// =============================================================================
// IMM32 — ImmLockIMC / ImmUnlockIMC / ImmLockIMCC / ImmUnlockIMCC y funciones extra
// =============================================================================
const SYNTH_HIMCC: usize = 0x494D_4343;
static SYNTH_IMC_BUF: SyncCell<[u8; 1024]> = SyncCell::new([0u8; 1024]);
static SYNTH_IMCC_BUF: SyncCell<[u8; 1024]> = SyncCell::new([0u8; 1024]);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmLockIMC(_himc: *mut c_void) -> *mut c_void {
    let imc = (*SYNTH_IMC_BUF.get()).as_mut_ptr();
    // Inicializar hCompStr (+0x120), hCandInfo (+0x128), hGuideLine (+0x130), hPrivate (+0x138), hMsgBuf (+0x148)
    // en el layout de INPUTCONTEXT de 64 bits para que ImmLockIMCC reciba un handle no nulo.
    for &off in &[0x120usize, 0x128, 0x130, 0x138, 0x148] {
        let p = imc.add(off) as *mut usize;
        if core::ptr::read_unaligned(p) == 0 {
            core::ptr::write_unaligned(p, SYNTH_HIMCC);
        }
    }
    imc as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmUnlockIMC(_himc: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetIMCLockCount(_himc: *mut c_void) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmLockIMCC(_himcc: *mut c_void) -> *mut c_void {
    let imcc = (*SYNTH_IMCC_BUF.get()).as_mut_ptr();
    // dwSize = 1024 al inicio de COMPOSITIONSTRING / CANDIDATEINFO
    if core::ptr::read_unaligned(imcc as *const u32) == 0 {
        core::ptr::write_unaligned(imcc as *mut u32, 1024);
    }
    imcc as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmUnlockIMCC(_himcc: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetIMCCLockCount(_himcc: *mut c_void) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmCreateIMCC(_size: u32) -> *mut c_void {
    SYNTH_HIMCC as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmDestroyIMCC(_himcc: *mut c_void) -> *mut c_void {
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmReSizeIMCC(_himcc: *mut c_void, _size: u32) -> *mut c_void {
    SYNTH_HIMCC as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetIMCCSize(_himcc: *mut c_void) -> u32 {
    1024
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetDefaultIMEWnd(hwnd: *mut c_void) -> *mut c_void {
    if hwnd.is_null() {
        hwnd_of(1)
    } else {
        hwnd
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmIsIME(_hkl: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmIsUIMessageA(
    _hwnd: *mut c_void,
    _msg: u32,
    _wp: usize,
    _lp: isize,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmIsUIMessageW(
    _hwnd: *mut c_void,
    _msg: u32,
    _wp: usize,
    _lp: isize,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetProperty(_hkl: *mut c_void, _index: u32) -> u32 {
    0x0008_0000 // IME_PROP_UNICODE
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetDescriptionA(
    _hkl: *mut c_void,
    lpsz: *mut u8,
    u_buf_len: u32,
) -> u32 {
    if !lpsz.is_null() && u_buf_len > 0 {
        *lpsz = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetDescriptionW(
    _hkl: *mut c_void,
    lpsz: *mut u16,
    u_buf_len: u32,
) -> u32 {
    if !lpsz.is_null() && u_buf_len > 0 {
        *lpsz = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCompositionWindow(
    _himc: *mut c_void,
    lp_comp_form: *mut u8,
) -> i32 {
    if !lp_comp_form.is_null() {
        core::ptr::write_bytes(lp_comp_form, 0, 28);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCandidateWindow(
    _himc: *mut c_void,
    _dw_index: u32,
    lp_candidate: *mut u8,
) -> i32 {
    if !lp_candidate.is_null() {
        core::ptr::write_bytes(lp_candidate, 0, 32);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCompositionFontA(
    _himc: *mut c_void,
    lplf: *mut u8,
) -> i32 {
    if !lplf.is_null() {
        core::ptr::write_bytes(lplf, 0, 60);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCompositionFontW(
    _himc: *mut c_void,
    lplf: *mut u8,
) -> i32 {
    if !lplf.is_null() {
        core::ptr::write_bytes(lplf, 0, 92);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetCompositionFontA(
    _himc: *mut c_void,
    _lplf: *const u8,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetCompositionFontW(
    _himc: *mut c_void,
    _lplf: *const u8,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSimulateHotKey(_hwnd: *mut c_void, _dw_hotkey_id: u32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmDisableIME(_id_thread: u32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmDisableTextFrameService(_id_thread: u32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmDisableLegacyIME() -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetVirtualKey(_hwnd: *mut c_void) -> u32 {
    0xE5 // VK_PROCESSKEY
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmEscapeA(
    _hkl: *mut c_void,
    _himc: *mut c_void,
    _u_escape: u32,
    _lp_data: *mut c_void,
) -> isize {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmEscapeW(
    _hkl: *mut c_void,
    _himc: *mut c_void,
    _u_escape: u32,
    _lp_data: *mut c_void,
) -> isize {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmConfigureIMEA(
    _hkl: *mut c_void,
    _hwnd: *mut c_void,
    _dw_mode: u32,
    _lp_data: *mut c_void,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmConfigureIMEW(
    _hkl: *mut c_void,
    _hwnd: *mut c_void,
    _dw_mode: u32,
    _lp_data: *mut c_void,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetGuideLineA(
    _himc: *mut c_void,
    _dw_index: u32,
    _lp_buf: *mut u8,
    _dw_buf_len: u32,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetGuideLineW(
    _himc: *mut c_void,
    _dw_index: u32,
    _lp_buf: *mut u16,
    _dw_buf_len: u32,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetStatusWindowPos(
    _himc: *mut c_void,
    lppt_pos: *mut Point,
) -> i32 {
    if !lppt_pos.is_null() {
        (*lppt_pos).x = 0;
        (*lppt_pos).y = 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetStatusWindowPos(
    _himc: *mut c_void,
    _lppt_pos: *const Point,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGenerateMessage(_himc: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmRequestMessageA(
    _himc: *mut c_void,
    _wp: usize,
    _lp: isize,
) -> isize {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmRequestMessageW(
    _himc: *mut c_void,
    _wp: usize,
    _lp: isize,
) -> isize {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmEnumInputContext(
    _id_thread: u32,
    _lpfn: usize,
    _lparam: isize,
) -> i32 {
    1
}
}

// =============================================================================
// USER32 — GetClassLongPtr / SetClassLongPtr / CreateIcon
// =============================================================================
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassLongPtrW(hwnd: *mut c_void, n_index: i32) -> usize {
    let Some(wi) = hwnd_idx(hwnd) else {
        return 0;
    };
    let w = &(*WINDOWS.get())[wi];
    let ci = w.class_i;
    let c = if ci > 0 && ci < MAX_CLASS {
        Some(&(*CLASSES.get())[ci])
    } else {
        None
    };
    match n_index {
        -14 => {
            // GCLP_HICON
            if w.hicon_big != 0 {
                w.hicon_big
            } else if let Some(cl) = c {
                cl.hicon_big
            } else {
                0
            }
        }
        -34 => {
            // GCLP_HICONSM
            if w.hicon_sm != 0 {
                w.hicon_sm
            } else if let Some(cl) = c {
                cl.hicon_sm
            } else {
                0
            }
        }
        -24 => {
            // GCLP_WNDPROC
            if let Some(cl) = c { cl.wndproc } else { w.wndproc }
        }
        -26 => {
            // GCL_STYLE
            if let Some(cl) = c { cl.style as usize } else { 0 }
        }
        -16 => w.hinstance, // GCLP_HMODULE
        -12 => 0xC000_1001, // GCLP_HCURSOR
        -10 => 0,           // GCLP_HBRBACKGROUND
        _ => 0,
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassLongPtrA(hwnd: *mut c_void, n_index: i32) -> usize {
    GetClassLongPtrW(hwnd, n_index)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassLongW(hwnd: *mut c_void, n_index: i32) -> u32 {
    GetClassLongPtrW(hwnd, n_index) as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassLongA(hwnd: *mut c_void, n_index: i32) -> u32 {
    GetClassLongPtrW(hwnd, n_index) as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetClassLongPtrW(
    hwnd: *mut c_void,
    n_index: i32,
    dw_new_long: usize,
) -> usize {
    let prev = GetClassLongPtrW(hwnd, n_index);
    let Some(wi) = hwnd_idx(hwnd) else {
        return prev;
    };
    let ci = (*WINDOWS.get())[wi].class_i;
    match n_index {
        -14 => {
            // GCLP_HICON
            (*WINDOWS.get())[wi].hicon_big = dw_new_long;
            if ci > 0 && ci < MAX_CLASS {
                (*CLASSES.get())[ci].hicon_big = dw_new_long;
            }
            sync_window_icon_to_wayland(wi);
        }
        -34 => {
            // GCLP_HICONSM
            (*WINDOWS.get())[wi].hicon_sm = dw_new_long;
            if ci > 0 && ci < MAX_CLASS {
                (*CLASSES.get())[ci].hicon_sm = dw_new_long;
            }
            sync_window_icon_to_wayland(wi);
        }
        -24 => {
            if ci > 0 && ci < MAX_CLASS {
                (*CLASSES.get())[ci].wndproc = dw_new_long;
            }
        }
        -26 => {
            if ci > 0 && ci < MAX_CLASS {
                (*CLASSES.get())[ci].style = dw_new_long as u32;
            }
        }
        _ => {}
    }
    prev
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetClassLongPtrA(
    hwnd: *mut c_void,
    n_index: i32,
    dw_new_long: usize,
) -> usize {
    SetClassLongPtrW(hwnd, n_index, dw_new_long)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetClassLongW(
    hwnd: *mut c_void,
    n_index: i32,
    dw_new_long: u32,
) -> u32 {
    SetClassLongPtrW(hwnd, n_index, dw_new_long as usize) as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetClassLongA(
    hwnd: *mut c_void,
    n_index: i32,
    dw_new_long: u32,
) -> u32 {
    SetClassLongPtrW(hwnd, n_index, dw_new_long as usize) as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClassWord(hwnd: *mut c_void, n_index: i32) -> u16 {
    GetClassLongPtrW(hwnd, n_index) as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetClassWord(hwnd: *mut c_void, n_index: i32, w_new_word: u16) -> u16 {
    SetClassLongPtrW(hwnd, n_index, w_new_word as usize) as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateIcon(
    _h_inst: *mut c_void,
    n_width: i32,
    n_height: i32,
    _c_planes: u8,
    c_bits_pixel: u8,
    lpb_AND_bits: *const u8,
    lpb_XOR_bits: *const u8,
) -> *mut c_void {
    if !lpb_XOR_bits.is_null() && n_width > 0 && n_height > 0 && (c_bits_pixel == 32 || c_bits_pixel == 24) {
        let w = n_width as usize;
        let h = n_height as usize;
        let bpp = (c_bits_pixel as usize) / 8;
        let stride = w * bpp;
        let and_stride = (w + 7) / 8;
        let mut px64 = [0u32; 4096];
        for oy in 0..64usize {
            let sy = (oy * h) / 64;
            for ox in 0..64usize {
                let sx = (ox * w) / 64;
                let p = lpb_XOR_bits.add(sy * stride + sx * bpp);
                let b = *p as u32;
                let g = *p.add(1) as u32;
                let r = *p.add(2) as u32;
                let a = if bpp == 4 {
                    *p.add(3) as u32
                } else if !lpb_AND_bits.is_null() {
                    let ab = *lpb_AND_bits.add(sy * and_stride + (sx >> 3));
                    if (ab & (0x80 >> (sx & 7))) != 0 { 0 } else { 255 }
                } else {
                    255
                };
                px64[oy * 64 + ox] = (a << 24) | (r << 16) | (g << 8) | b;
            }
        }
        return register_icon_pixels64(&px64) as *mut c_void;
    }
    let def_ico = ensure_exe_default_icon();
    if def_ico != 0 { def_ico as *mut c_void } else { 0x4943_0002usize as *mut c_void }
}
}


// ---------------------------------------------------------------------------
// Godot 4 UI extras (GDI32 / SHELL32 / USER32)
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreatePolygonRgn(_pptl: *const c_void, _cpoint: i32, _imode: i32) -> *mut c_void {
    0x4752_0001usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPixel(_hdc: *mut c_void, _x: i32, _y: i32) -> u32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDIBitsToDevice(
    _hdc: *mut c_void, _xdest: i32, _ydest: i32, _w: u32, _h: u32,
    _xsrc: i32, _ysrc: i32, _start: u32, _clines: u32,
    _bits: *const c_void, _lpbmi: *const c_void, _color_use: u32,
) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetPropertyStoreForWindow(
    _hwnd: *mut c_void,
    _riid: *const c_void,
    ppv: *mut *mut c_void,
) -> i32 {
    if !ppv.is_null() { *ppv = core::ptr::null_mut(); }
    -2147467263 // E_NOTIMPL — evita dereferenciar IPropertyStore* NULL en Godot 4
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHCreateItemFromParsingName(
    _psz_path: *const u16,
    _pbc: *mut c_void,
    _riid: *const c_void,
    ppv: *mut *mut c_void,
) -> i32 {
    if !ppv.is_null() { *ppv = core::ptr::null_mut(); }
    -2147467263 // E_NOTIMPL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetCurrentProcessExplicitAppUserModelID(_app_id: *const u16) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Shell_NotifyIconW(_dw_message: u32, _lp_data: *mut c_void) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Shell_NotifyIconGetRect(_ident: *const c_void, rect: *mut i32) -> i32 {
    if !rect.is_null() {
        *rect.add(0) = 0; *rect.add(1) = 0; *rect.add(2) = 0; *rect.add(3) = 0;
    }
    -2147467259 // E_FAIL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ActivateKeyboardLayout(hkl: usize, _flags: u32) -> usize { hkl }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AttachThreadInput(_id_attach: u32, _id_attach_to: u32, _f_attach: i32) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateCaret(_hwnd: *mut c_void, _hbmp: *mut c_void, _w: i32, _h: i32) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DestroyCaret() -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetCaretPos(_x: i32, _y: i32) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreatePopupMenu() -> *mut c_void { 0x4D4E_0001usize as *mut c_void }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DestroyMenu(_hmenu: *mut c_void) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMenuItemCount(_hmenu: *mut c_void) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMenuItemInfoW(_hmenu: *mut c_void, _item: u32, _by_pos: i32, _lpmii: *mut c_void) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMenuItemRect(_hwnd: *mut c_void, _hmenu: *mut c_void, _uitem: u32, _lprc: *mut c_void) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InsertMenuItemW(_hmenu: *mut c_void, _item: u32, _by_pos: i32, _lpmii: *const c_void) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveMenu(_hmenu: *mut c_void, _pos: u32, _flags: u32) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetMenuInfo(_hmenu: *mut c_void, _lpmi: *const c_void) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetMenuItemInfoW(_hmenu: *mut c_void, _item: u32, _by_pos: i32, _lpmii: *const c_void) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TrackPopupMenuEx(_hmenu: *mut c_void, _flags: u32, _x: i32, _y: i32, _hwnd: *mut c_void, _lptpm: *mut c_void) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TrackPopupMenu(
    _hmenu: *mut c_void,
    _uflags: u32,
    _x: i32,
    _y: i32,
    _nreserved: i32,
    _hwnd: *mut c_void,
    _prcrect: *const c_void,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AppendMenuA(_hmenu: *mut c_void, _uflags: u32, _uid_new_item: usize, _lp_new_item: *const u8) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AppendMenuW(_hmenu: *mut c_void, _uflags: u32, _uid_new_item: usize, _lp_new_item: *const u16) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InsertMenuA(_hmenu: *mut c_void, _uposition: u32, _uflags: u32, _uid_new_item: usize, _lp_new_item: *const u8) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InsertMenuW(_hmenu: *mut c_void, _uposition: u32, _uflags: u32, _uid_new_item: usize, _lp_new_item: *const u16) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CheckMenuItem(_hmenu: *mut c_void, _uid_check_item: u32, _ucheck: u32) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSubMenu(_hmenu: *mut c_void, _npos: i32) -> *mut c_void {
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMenuState(_hmenu: *mut c_void, _uid: u32, _uflags: u32) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ModifyMenuA(_hmenu: *mut c_void, _uposition: u32, _uflags: u32, _uid_new_item: usize, _lp_new_item: *const u8) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ModifyMenuW(_hmenu: *mut c_void, _uposition: u32, _uflags: u32, _uid_new_item: usize, _lp_new_item: *const u16) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetMenuDefaultItem(_hmenu: *mut c_void, _uitem: u32, _fbypos: u32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetRectEmpty(lprc: *mut [i32; 4]) -> i32 {
    if lprc.is_null() {
        return 0;
    }
    *lprc = [0, 0, 0, 0];
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FrameRect(_hdc: *mut c_void, _lprc: *const [i32; 4], _hbr: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InvertRect(_hdc: *mut c_void, _lprc: *const [i32; 4]) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawFocusRect(_hdc: *mut c_void, _lprc: *const [i32; 4]) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMenuItemInfoA(_hmenu: *mut c_void, _item: u32, _by_pos: i32, _lpmii: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetMenuItemInfoA(_hmenu: *mut c_void, _item: u32, _by_pos: i32, _lpmii: *const c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateCursor(
    _hinst: *mut c_void,
    _x_hot: i32,
    _y_hot: i32,
    _width: i32,
    _height: i32,
    _and_plane: *const c_void,
    _xor_plane: *const c_void,
) -> *mut c_void {
    0x0001_0001usize as *mut c_void
}
}

#[repr(C)]
struct WinCursorInfo {
    cb_size: u32,
    flags: u32,
    h_cursor: *mut c_void,
    pt_x: i32,
    pt_y: i32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCursorInfo(pci: *mut c_void) -> i32 {
    if pci.is_null() {
        set_last_error(87);
        return 0;
    }
    let ci = pci as *mut WinCursorInfo;
    (*ci).flags = 1; // CURSOR_SHOWING
    (*ci).h_cursor = 0x0001_0001usize as *mut c_void;
    let mut pt = Point { x: 0, y: 0 };
    let _ = GetCursorPos(&mut pt);
    (*ci).pt_x = pt.x;
    (*ci).pt_y = pt.y;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetKeyboardLayoutNameA(pwsz_klid: *mut u8) -> i32 {
    if pwsz_klid.is_null() {
        return 0;
    }
    const KLID: &[u8] = b"00000409\0";
    core::ptr::copy_nonoverlapping(KLID.as_ptr(), pwsz_klid, KLID.len());
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterDeviceNotificationA(
    _h_recipient: *mut c_void,
    _notification_filter: *mut c_void,
    _flags: u32,
) -> *mut c_void {
    0x4445_564Eusize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetProcessDpiAwarenessContext(_value: isize) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemMetricsForDpi(n_index: i32, _dpi: u32) -> i32 {
    GetSystemMetrics(n_index)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FillRect(_hdc: *mut c_void, _lprc: *const c_void, _hbr: *mut c_void) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetKeyboardLayoutList(nbuff: i32, lp_list: *mut usize) -> i32 {
    if nbuff > 0 && !lp_list.is_null() {
        *lp_list = 0x0409_0409;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsProcessDPIAware() -> i32 { 1 }
}

const CLIP_REG_MAX: usize = 64;
const CLIP_REG_NAME_MAX: usize = 128;
static CLIP_REG_NAMES: SyncCell<[[u8; CLIP_REG_NAME_MAX]; CLIP_REG_MAX]> =
    SyncCell::new([[0u8; CLIP_REG_NAME_MAX]; CLIP_REG_MAX]);
static CLIP_REG_COUNT: AtomicU32 = AtomicU32::new(0);
static CLIP_OWNER_HWND: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

unsafe fn clip_register_name_bytes(name: &[u8]) -> u32 {
    if name.is_empty() {
        return 0;
    }
    let len = name.len().min(CLIP_REG_NAME_MAX - 1);
    let cnt = (CLIP_REG_COUNT.load(Ordering::Acquire) as usize).min(CLIP_REG_MAX);
    let table = &mut *CLIP_REG_NAMES.get();
    for i in 0..cnt {
        let mut eq = true;
        for j in 0..len {
            if table[i][j].to_ascii_lowercase() != name[j].to_ascii_lowercase() {
                eq = false;
                break;
            }
        }
        if eq && table[i][len] == 0 {
            return 0xC000u32 + i as u32;
        }
    }
    if cnt >= CLIP_REG_MAX {
        return 0;
    }
    let idx = CLIP_REG_COUNT.fetch_add(1, Ordering::AcqRel) as usize;
    if idx >= CLIP_REG_MAX {
        return 0;
    }
    table[idx][..len].copy_from_slice(&name[..len]);
    table[idx][len] = 0;
    0xC000u32 + idx as u32
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterClipboardFormatA(name: *const u8) -> u32 {
    if name.is_null() {
        set_last_error(87);
        return 0;
    }
    let mut len = 0usize;
    while len < CLIP_REG_NAME_MAX - 1 && *name.add(len) != 0 {
        len += 1;
    }
    clip_register_name_bytes(core::slice::from_raw_parts(name, len))
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterClipboardFormatW(name: *const u16) -> u32 {
    if name.is_null() {
        set_last_error(87);
        return 0;
    }
    let mut buf = [0u8; CLIP_REG_NAME_MAX];
    let mut len = 0usize;
    while len < CLIP_REG_NAME_MAX - 1 {
        let w = *name.add(len);
        if w == 0 {
            break;
        }
        buf[len] = if w < 128 { w as u8 } else { b'?' };
        len += 1;
    }
    clip_register_name_bytes(&buf[..len])
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClipboardFormatNameA(format: u32, lpsz_format_name: *mut u8, cch_max_count: i32) -> i32 {
    if lpsz_format_name.is_null() || cch_max_count <= 0 || format < 0xC000 {
        set_last_error(87);
        return 0;
    }
    let idx = (format - 0xC000) as usize;
    let cnt = (CLIP_REG_COUNT.load(Ordering::Acquire) as usize).min(CLIP_REG_MAX);
    if idx >= cnt {
        set_last_error(87);
        return 0;
    }
    let table = &*CLIP_REG_NAMES.get();
    let max_copy = (cch_max_count as usize - 1).min(CLIP_REG_NAME_MAX - 1);
    let mut n = 0usize;
    while n < max_copy && table[idx][n] != 0 {
        *lpsz_format_name.add(n) = table[idx][n];
        n += 1;
    }
    *lpsz_format_name.add(n) = 0;
    n as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClipboardFormatNameW(format: u32, lpsz_format_name: *mut u16, cch_max_count: i32) -> i32 {
    if lpsz_format_name.is_null() || cch_max_count <= 0 || format < 0xC000 {
        set_last_error(87);
        return 0;
    }
    let idx = (format - 0xC000) as usize;
    let cnt = (CLIP_REG_COUNT.load(Ordering::Acquire) as usize).min(CLIP_REG_MAX);
    if idx >= cnt {
        set_last_error(87);
        return 0;
    }
    let table = &*CLIP_REG_NAMES.get();
    let max_copy = (cch_max_count as usize - 1).min(CLIP_REG_NAME_MAX - 1);
    let mut n = 0usize;
    while n < max_copy && table[idx][n] != 0 {
        *lpsz_format_name.add(n) = table[idx][n] as u16;
        n += 1;
    }
    *lpsz_format_name.add(n) = 0;
    n as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumClipboardFormats(format: u32) -> u32 {
    let cur = CLIP_FMT.load(Ordering::Acquire);
    let len = CLIP_LEN.load(Ordering::Acquire);
    if format == 0 && cur != 0 && len > 0 {
        return cur;
    }
    set_last_error(0);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CountClipboardFormats() -> i32 {
    if CLIP_FMT.load(Ordering::Acquire) != 0 && CLIP_LEN.load(Ordering::Acquire) > 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetClipboardOwner() -> *mut c_void {
    CLIP_OWNER_HWND.load(Ordering::Acquire) as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetOpenClipboardWindow() -> *mut c_void {
    if CLIP_OPEN.load(Ordering::Acquire) != 0 {
        CLIP_OWNER_HWND.load(Ordering::Acquire) as *mut c_void
    } else {
        ptr::null_mut()
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AddClipboardFormatListener(_hwnd: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveClipboardFormatListener(_hwnd: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetClipboardViewer(_hwnd_new_viewer: *mut c_void) -> *mut c_void {
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeClipboardChain(_hwnd_remove: *mut c_void, _hwnd_next: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SendInput(cinputs: u32, _pinputs: *mut c_void, _cbsize: i32) -> u32 { cinputs }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowDisplayAffinity(_hwnd: *mut c_void, _affinity: u32) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowFromPoint(_pt: u64) -> *mut c_void {
    GetForegroundWindow()
}
}

// ============================================================================
// GDI32 Font Resource APIs & SHELL32 SHGetMalloc (IMalloc COM real)
// ============================================================================

static NEXT_FONT_RES_ID: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0xF001_0001);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AddFontMemResourceEx(
    p_file_view: *const core::ffi::c_void,
    cj_size: u32,
    _pv_reserved: *const core::ffi::c_void,
    p_num_fonts: *mut u32,
) -> *mut core::ffi::c_void {
    if p_file_view.is_null() || cj_size == 0 {
        return core::ptr::null_mut();
    }
    if !p_num_fonts.is_null() {
        *p_num_fonts = 1;
    }
    let id = NEXT_FONT_RES_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    id as *mut core::ffi::c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveFontMemResourceEx(fh: *mut core::ffi::c_void) -> i32 {
    if fh.is_null() { 0 } else { 1 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AddFontResourceExW(
    name: *const u16,
    _fl: u32,
    _res: *const core::ffi::c_void,
) -> i32 {
    if name.is_null() { 0 } else { 1 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveFontResourceExW(
    name: *const u16,
    _fl: u32,
    _res: *const core::ffi::c_void,
) -> i32 {
    if name.is_null() { 0 } else { 1 }
}
}

#[repr(C)]
struct ColeIMallocVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *const core::ffi::c_void, *mut *mut core::ffi::c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void) -> u32),
    alloc: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, usize) -> *mut core::ffi::c_void),
    realloc: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *mut core::ffi::c_void, usize) -> *mut core::ffi::c_void),
    free: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *mut core::ffi::c_void)),
    get_size: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *mut core::ffi::c_void) -> usize),
    did_alloc: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *mut core::ffi::c_void) -> i32),
    heap_minimize: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void)),
}

#[repr(C)]
struct ColeIMalloc {
    vtbl: *const ColeIMallocVtbl,
}
unsafe impl Sync for ColeIMalloc {}

cole_sys::cole_winapi! {
unsafe fn imalloc_qi(this: *mut core::ffi::c_void, _riid: *const core::ffi::c_void, ppv: *mut *mut core::ffi::c_void) -> i32 {
    if !ppv.is_null() { *ppv = this; }
    0
}
}
cole_sys::cole_winapi! { unsafe fn imalloc_addref(_this: *mut core::ffi::c_void) -> u32 { 1 } }
cole_sys::cole_winapi! { unsafe fn imalloc_release(_this: *mut core::ffi::c_void) -> u32 { 1 } }
cole_sys::cole_winapi! {
unsafe fn imalloc_alloc(_this: *mut core::ffi::c_void, cb: usize) -> *mut core::ffi::c_void {
    (cole_sys::vtable::host_vtable().calloc)(1, cb.max(1))
}
}
cole_sys::cole_winapi! {
unsafe fn imalloc_realloc(_this: *mut core::ffi::c_void, pv: *mut core::ffi::c_void, cb: usize) -> *mut core::ffi::c_void {
    (cole_sys::vtable::host_vtable().realloc)(pv, cb.max(1))
}
}
cole_sys::cole_winapi! {
unsafe fn imalloc_free(_this: *mut core::ffi::c_void, pv: *mut core::ffi::c_void) {
    if !pv.is_null() { (cole_sys::vtable::host_vtable().free)(pv); }
}
}
cole_sys::cole_winapi! { unsafe fn imalloc_get_size(_this: *mut core::ffi::c_void, _pv: *mut core::ffi::c_void) -> usize { 0 } }
cole_sys::cole_winapi! { unsafe fn imalloc_did_alloc(_this: *mut core::ffi::c_void, pv: *mut core::ffi::c_void) -> i32 { if pv.is_null() { -1 } else { 1 } } }
cole_sys::cole_winapi! { unsafe fn imalloc_heap_minimize(_this: *mut core::ffi::c_void) {} }

static IMALLOC_VTBL: ColeIMallocVtbl = ColeIMallocVtbl {
    query_interface: imalloc_qi,
    add_ref: imalloc_addref,
    release: imalloc_release,
    alloc: imalloc_alloc,
    realloc: imalloc_realloc,
    free: imalloc_free,
    get_size: imalloc_get_size,
    did_alloc: imalloc_did_alloc,
    heap_minimize: imalloc_heap_minimize,
};

static IMALLOC_OBJ: ColeIMalloc = ColeIMalloc { vtbl: &IMALLOC_VTBL };

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetMalloc(pp_malloc: *mut *mut core::ffi::c_void) -> i32 {
    if pp_malloc.is_null() {
        return -2147024809; // E_INVALIDARG
    }
    *pp_malloc = (&IMALLOC_OBJ as *const ColeIMalloc) as *mut core::ffi::c_void;
    0 // S_OK
}
}

// ============================================================================
// USER32 / SHELL32 adicionales para plugins Kirikiri (windowEx, menu, etc.)
// ============================================================================

static NEXT_MENU_HANDLE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0x0040_0001);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindWindowExW(
    _hwnd_parent: *mut core::ffi::c_void,
    _hwnd_child_after: *mut core::ffi::c_void,
    _lpsz_class: *const u16,
    lpsz_window: *const u16,
) -> *mut core::ffi::c_void {
    if !lpsz_window.is_null() {
        let w = &*WINDOWS.get();
        for i in 1..MAX_HWND {
            if w[i].used {
                let mut eq = true;
                for j in 0..128 {
                    let a = w[i].title[j];
                    let b = *lpsz_window.add(j);
                    if a != b { eq = false; break; }
                    if a == 0 { break; }
                }
                if eq { return hwnd_of(i); }
            }
        }
    }
    core::ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateMenu() -> *mut core::ffi::c_void {
    NEXT_MENU_HANDLE.fetch_add(1, core::sync::atomic::Ordering::Relaxed) as *mut core::ffi::c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RedrawWindow(
    hwnd: *mut core::ffi::c_void,
    _lprc_update: *const core::ffi::c_void,
    _hrgn_update: *mut core::ffi::c_void,
    _flags: u32,
) -> i32 {
    if hwnd.is_null() { 0 } else { 1 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDlgItemInt(
    _hdlg: *mut core::ffi::c_void,
    _nid: i32,
    lp_translated: *mut i32,
    _b_signed: i32,
) -> u32 {
    if !lp_translated.is_null() { *lp_translated = 0; }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MapDialogRect(
    _hdlg: *mut core::ffi::c_void,
    lprc: *mut Rect,
) -> i32 {
    if lprc.is_null() { return 0; }
    // Unidades base estandar 8x16 -> (x * 8) / 4, (y * 16) / 8
    (*lprc).left = (*lprc).left.saturating_mul(2);
    (*lprc).right = (*lprc).right.saturating_mul(2);
    (*lprc).top = (*lprc).top.saturating_mul(2);
    (*lprc).bottom = (*lprc).bottom.saturating_mul(2);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetParent(
    hwnd_child: *mut core::ffi::c_void,
    hwnd_new_parent: *mut core::ffi::c_void,
) -> *mut core::ffi::c_void {
    if let Some(idx) = hwnd_idx(hwnd_child) {
        let w = &mut (*WINDOWS.get())[idx];
        let old = w.parent;
        w.parent = hwnd_new_parent as usize;
        return old as *mut core::ffi::c_void;
    }
    core::ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LockWindowUpdate(_hwnd_lock: *mut core::ffi::c_void) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDlgItemInt(
    _hdlg: *mut core::ffi::c_void,
    _nid: i32,
    _u_value: u32,
    _b_signed: i32,
) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetScrollInfo(
    _hwnd: *mut core::ffi::c_void,
    _nbar: i32,
    lpsi: *mut u32,
) -> i32 {
    if lpsi.is_null() { return 0; }
    // SCROLLINFO: cbSize(0), fMask(1), nMin(2), nMax(3), nPage(4), nPos(5), nTrackPos(6)
    *lpsi.add(2) = 0;
    *lpsi.add(3) = 100;
    *lpsi.add(4) = 10;
    *lpsi.add(5) = 0;
    *lpsi.add(6) = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetScrollInfo(
    _hwnd: *mut core::ffi::c_void,
    _nbar: i32,
    lpsi: *const u32,
    _redraw: i32,
) -> i32 {
    if lpsi.is_null() { 0 } else { *lpsi.add(5) as i32 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDlgItemTextW(
    _hdlg: *mut core::ffi::c_void,
    _nid: i32,
    lp_string: *mut u16,
    cch_max: i32,
) -> u32 {
    if !lp_string.is_null() && cch_max > 0 {
        *lp_string = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MapWindowPoints(
    _hwnd_from: *mut core::ffi::c_void,
    _hwnd_to: *mut core::ffi::c_void,
    _lp_points: *mut core::ffi::c_void,
    _c_points: u32,
) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDlgCtrlID(_hwnd: *mut core::ffi::c_void) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDialogBaseUnits() -> i32 {
    (16 << 16) | 8
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowPlacement(
    hwnd: *mut core::ffi::c_void,
    lpwndpl: *const u32,
) -> i32 {
    if hwnd.is_null() || lpwndpl.is_null() { return 0; }
    // WINDOWPLACEMENT: length(0), flags(1), showCmd(2), ptMin(3,4), ptMax(5,6), rcNormal(7,8,9,10)
    if let Some(idx) = hwnd_idx(hwnd) {
        let w = &mut (*WINDOWS.get())[idx];
        let l = *lpwndpl.add(7) as i32;
        let t = *lpwndpl.add(8) as i32;
        let r = *lpwndpl.add(9) as i32;
        let b = *lpwndpl.add(10) as i32;
        if r > l && b > t {
            w.x = l;
            w.y = t;
            w.w = r - l;
            w.h = b - t;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetMenuItemID(_hmenu: *mut core::ffi::c_void, _npos: i32) -> u32 { 0xFFFF_FFFF }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeleteMenu(_hmenu: *mut core::ffi::c_void, _upos: u32, _uflags: u32) -> i32 { 1 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnableMenuItem(_hmenu: *mut core::ffi::c_void, _uid: u32, _uenable: u32) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumThreadWindows(
    _dw_thread_id: u32,
    lpfn: *const core::ffi::c_void,
    lparam: isize,
) -> i32 {
    EnumWindows(lpfn as usize, lparam)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DuplicateIcon(_hinst: *mut core::ffi::c_void, hicon: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
    hicon
}
}

// ============================================================================
// D3DX9 Math (d3dx9_43.dll) — Algebra lineal exacta DirectX 9 (row-major LH)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
pub struct D3DViewport9 {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub min_z: f32,
    pub max_z: f32,
}

#[inline(always)]
fn d3dx_sqrt(x: f32) -> f32 {
    if x <= 0.0 { return 0.0; }
    let mut g = x;
    let mut i = x.to_bits();
    i = 0x5f3759df - (i >> 1);
    let y = f32::from_bits(i);
    let inv = y * (1.5 - 0.5 * x * y * y);
    g = x * inv;
    for _ in 0..3 {
        g = 0.5 * (g + x / g);
    }
    g
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DXMatrixIdentity(p_out: *mut f32) -> *mut f32 {
    if !p_out.is_null() {
        let id: [f32; 16] = [
            1.0, 0.0, 0.0, 0.0,
            0.0, 1.0, 0.0, 0.0,
            0.0, 0.0, 1.0, 0.0,
            0.0, 0.0, 0.0, 1.0,
        ];
        core::ptr::copy_nonoverlapping(id.as_ptr(), p_out, 16);
    }
    p_out
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DXMatrixMultiply(p_out: *mut f32, p_m1: *const f32, p_m2: *const f32) -> *mut f32 {
    if p_out.is_null() || p_m1.is_null() || p_m2.is_null() {
        return p_out;
    }
    let mut tmp = [0.0f32; 16];
    for i in 0..4 {
        for j in 0..4 {
            let mut sum = 0.0f32;
            for k in 0..4 {
                sum += *p_m1.add(i * 4 + k) * *p_m2.add(k * 4 + j);
            }
            tmp[i * 4 + j] = sum;
        }
    }
    core::ptr::copy_nonoverlapping(tmp.as_ptr(), p_out, 16);
    p_out
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DXMatrixTranspose(p_out: *mut f32, p_m: *const f32) -> *mut f32 {
    if p_out.is_null() || p_m.is_null() {
        return p_out;
    }
    let mut tmp = [0.0f32; 16];
    for i in 0..4 {
        for j in 0..4 {
            tmp[j * 4 + i] = *p_m.add(i * 4 + j);
        }
    }
    core::ptr::copy_nonoverlapping(tmp.as_ptr(), p_out, 16);
    p_out
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DXMatrixLookAtLH(
    p_out: *mut f32,
    p_eye: *const f32,
    p_at: *const f32,
    p_up: *const f32,
) -> *mut f32 {
    if p_out.is_null() || p_eye.is_null() || p_at.is_null() || p_up.is_null() {
        return p_out;
    }
    let ex = *p_eye.add(0); let ey = *p_eye.add(1); let ez = *p_eye.add(2);
    let ax = *p_at.add(0);  let ay = *p_at.add(1);  let az = *p_at.add(2);
    let ux = *p_up.add(0);  let uy = *p_up.add(1);  let uz = *p_up.add(2);

    // zaxis = normal(At - Eye)
    let mut zx = ax - ex; let mut zy = ay - ey; let mut zz = az - ez;
    let zl = d3dx_sqrt(zx * zx + zy * zy + zz * zz);
    if zl > 1e-12 { zx /= zl; zy /= zl; zz /= zl; }

    // xaxis = normal(cross(Up, zaxis))
    let mut xx = uy * zz - uz * zy;
    let mut xy = uz * zx - ux * zz;
    let mut xz = ux * zy - uy * zx;
    let xl = d3dx_sqrt(xx * xx + xy * xy + xz * xz);
    if xl > 1e-12 { xx /= xl; xy /= xl; xz /= xl; }

    // yaxis = cross(zaxis, xaxis)
    let yx = zy * xz - zz * xy;
    let yy = zz * xx - zx * xz;
    let yz = zx * xy - zy * xx;

    let m: [f32; 16] = [
        xx, yx, zx, 0.0,
        xy, yy, zy, 0.0,
        xz, yz, zz, 0.0,
        -(xx * ex + xy * ey + xz * ez),
        -(yx * ex + yy * ey + yz * ez),
        -(zx * ex + zy * ey + zz * ez),
        1.0,
    ];
    core::ptr::copy_nonoverlapping(m.as_ptr(), p_out, 16);
    p_out
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DXMatrixTranslation(p_out: *mut f32, x: f32, y: f32, z: f32) -> *mut f32 {
    if !p_out.is_null() {
        let m: [f32; 16] = [
            1.0, 0.0, 0.0, 0.0,
            0.0, 1.0, 0.0, 0.0,
            0.0, 0.0, 1.0, 0.0,
            x,   y,   z,   1.0,
        ];
        core::ptr::copy_nonoverlapping(m.as_ptr(), p_out, 16);
    }
    p_out
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DXMatrixScaling(p_out: *mut f32, sx: f32, sy: f32, sz: f32) -> *mut f32 {
    if !p_out.is_null() {
        let m: [f32; 16] = [
            sx,  0.0, 0.0, 0.0,
            0.0, sy,  0.0, 0.0,
            0.0, 0.0, sz,  0.0,
            0.0, 0.0, 0.0, 1.0,
        ];
        core::ptr::copy_nonoverlapping(m.as_ptr(), p_out, 16);
    }
    p_out
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DXVec3TransformCoord(p_out: *mut f32, p_v: *const f32, p_m: *const f32) -> *mut f32 {
    if p_out.is_null() || p_v.is_null() || p_m.is_null() {
        return p_out;
    }
    let vx = *p_v.add(0); let vy = *p_v.add(1); let vz = *p_v.add(2);
    let x = vx * *p_m.add(0) + vy * *p_m.add(4) + vz * *p_m.add(8)  + *p_m.add(12);
    let y = vx * *p_m.add(1) + vy * *p_m.add(5) + vz * *p_m.add(9)  + *p_m.add(13);
    let z = vx * *p_m.add(2) + vy * *p_m.add(6) + vz * *p_m.add(10) + *p_m.add(14);
    let w = vx * *p_m.add(3) + vy * *p_m.add(7) + vz * *p_m.add(11) + *p_m.add(15);
    let iw = if w.abs() > 1e-12 { 1.0 / w } else { 1.0 };
    *p_out.add(0) = x * iw;
    *p_out.add(1) = y * iw;
    *p_out.add(2) = z * iw;
    p_out
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn D3DXVec3Project(
    p_out: *mut f32,
    p_v: *const f32,
    p_vp: *const D3DViewport9,
    p_proj: *const f32,
    p_view: *const f32,
    p_world: *const f32,
) -> *mut f32 {
    if p_out.is_null() || p_v.is_null() || p_vp.is_null() {
        return p_out;
    }
    let mut m = [0.0f32; 16];
    D3DXMatrixIdentity(m.as_mut_ptr());
    if !p_world.is_null() {
        D3DXMatrixMultiply(m.as_mut_ptr(), m.as_ptr(), p_world);
    }
    if !p_view.is_null() {
        D3DXMatrixMultiply(m.as_mut_ptr(), m.as_ptr(), p_view);
    }
    if !p_proj.is_null() {
        D3DXMatrixMultiply(m.as_mut_ptr(), m.as_ptr(), p_proj);
    }
    let mut ndc = [0.0f32; 3];
    D3DXVec3TransformCoord(ndc.as_mut_ptr(), p_v, m.as_ptr());
    let vp = *p_vp;
    *p_out.add(0) = (vp.x as f32) + (1.0 + ndc[0]) * (vp.width as f32) * 0.5;
    *p_out.add(1) = (vp.y as f32) + (1.0 - ndc[1]) * (vp.height as f32) * 0.5;
    *p_out.add(2) = vp.min_z + ndc[2] * (vp.max_z - vp.min_z);
    p_out
}
}
