// ===========================================================================
// Carga dinámica de `libEGL.so.1`, `libwayland-egl.so.1` y `libGL.so.1`
// ===========================================================================

type EglGetDisplayFn = unsafe extern "C" fn(native_display: *mut c_void) -> *mut c_void;
type EglGetPlatformDisplayFn = unsafe extern "C" fn(
    platform: u32,
    native_display: *mut c_void,
    attrib_list: *const isize,
) -> *mut c_void;
type EglInitializeFn =
    unsafe extern "C" fn(dpy: *mut c_void, major: *mut i32, minor: *mut i32) -> u32;
type EglBindApiFn = unsafe extern "C" fn(api: u32) -> u32;
type EglChooseConfigFn = unsafe extern "C" fn(
    dpy: *mut c_void,
    attribs: *const i32,
    configs: *mut *mut c_void,
    config_size: i32,
    num_config: *mut i32,
) -> u32;
type EglCreateContextFn = unsafe extern "C" fn(
    dpy: *mut c_void,
    config: *mut c_void,
    share_ctx: *mut c_void,
    attribs: *const i32,
) -> *mut c_void;
type EglDestroyContextFn = unsafe extern "C" fn(dpy: *mut c_void, ctx: *mut c_void) -> u32;
type EglCreateWindowSurfaceFn = unsafe extern "C" fn(
    dpy: *mut c_void,
    config: *mut c_void,
    win: *mut c_void,
    attribs: *const i32,
) -> *mut c_void;
type EglCreatePbufferSurfaceFn =
    unsafe extern "C" fn(dpy: *mut c_void, config: *mut c_void, attribs: *const i32) -> *mut c_void;
type EglDestroySurfaceFn = unsafe extern "C" fn(dpy: *mut c_void, surface: *mut c_void) -> u32;
type EglMakeCurrentFn = unsafe extern "C" fn(
    dpy: *mut c_void,
    draw: *mut c_void,
    read: *mut c_void,
    ctx: *mut c_void,
) -> u32;
type EglSwapBuffersFn = unsafe extern "C" fn(dpy: *mut c_void, surface: *mut c_void) -> u32;
type EglSwapIntervalFn = unsafe extern "C" fn(dpy: *mut c_void, interval: i32) -> u32;
type EglGetProcAddressFn = unsafe extern "C" fn(procname: *const u8) -> *mut c_void;

type WlEglWindowCreateFn =
    unsafe extern "C" fn(surface: *mut c_void, width: i32, height: i32) -> *mut c_void;
type WlEglWindowDestroyFn = unsafe extern "C" fn(egl_window: *mut c_void);
type WlEglWindowResizeFn =
    unsafe extern "C" fn(egl_window: *mut c_void, width: i32, height: i32, dx: i32, dy: i32);

static GL_BACKEND_INIT: AtomicI32 = AtomicI32::new(0);
static LIBGL_HANDLE: AtomicUsize = AtomicUsize::new(0);
static LIBEGL_HANDLE: AtomicUsize = AtomicUsize::new(0);

static FN_EGL_GET_DISPLAY: SyncCell<Option<EglGetDisplayFn>> = SyncCell::new(None);
static FN_EGL_GET_PLATFORM_DISPLAY: SyncCell<Option<EglGetPlatformDisplayFn>> = SyncCell::new(None);
static FN_EGL_INITIALIZE: SyncCell<Option<EglInitializeFn>> = SyncCell::new(None);
static FN_EGL_BIND_API: SyncCell<Option<EglBindApiFn>> = SyncCell::new(None);
static FN_EGL_CHOOSE_CONFIG: SyncCell<Option<EglChooseConfigFn>> = SyncCell::new(None);
static FN_EGL_CREATE_CONTEXT: SyncCell<Option<EglCreateContextFn>> = SyncCell::new(None);
static FN_EGL_DESTROY_CONTEXT: SyncCell<Option<EglDestroyContextFn>> = SyncCell::new(None);
static FN_EGL_CREATE_WINDOW_SURFACE: SyncCell<Option<EglCreateWindowSurfaceFn>> =
    SyncCell::new(None);
static FN_EGL_CREATE_PBUFFER_SURFACE: SyncCell<Option<EglCreatePbufferSurfaceFn>> =
    SyncCell::new(None);
static FN_EGL_DESTROY_SURFACE: SyncCell<Option<EglDestroySurfaceFn>> = SyncCell::new(None);
static FN_EGL_MAKE_CURRENT: SyncCell<Option<EglMakeCurrentFn>> = SyncCell::new(None);
static FN_EGL_SWAP_BUFFERS: SyncCell<Option<EglSwapBuffersFn>> = SyncCell::new(None);
static FN_EGL_SWAP_INTERVAL: SyncCell<Option<EglSwapIntervalFn>> = SyncCell::new(None);
static FN_EGL_GET_PROC_ADDRESS: SyncCell<Option<EglGetProcAddressFn>> = SyncCell::new(None);

static FN_WL_EGL_WINDOW_CREATE: SyncCell<Option<WlEglWindowCreateFn>> = SyncCell::new(None);
static FN_WL_EGL_WINDOW_DESTROY: SyncCell<Option<WlEglWindowDestroyFn>> = SyncCell::new(None);
static FN_WL_EGL_WINDOW_RESIZE: SyncCell<Option<WlEglWindowResizeFn>> = SyncCell::new(None);

unsafe fn ensure_gl_libs() -> bool {
    let st = GL_BACKEND_INIT.load(Ordering::Acquire);
    if st == 1 {
        return true;
    }
    if st == -1 {
        return false;
    }

    let mut h_gl = dlopen(b"libGL.so.1\0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL);
    if h_gl.is_null() {
        h_gl = dlopen(b"libGLX.so.0\0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL);
    }
    if !h_gl.is_null() {
        LIBGL_HANDLE.store(h_gl as usize, Ordering::Release);
    }

    let h_egl = dlopen(b"libEGL.so.1\0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL);
    let h_wlegl = dlopen(b"libwayland-egl.so.1\0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL);

    if !h_egl.is_null() {
        LIBEGL_HANDLE.store(h_egl as usize, Ordering::Release);
        let s_gd = dlsym(h_egl, b"eglGetDisplay\0".as_ptr());
        let s_gpd = dlsym(h_egl, b"eglGetPlatformDisplay\0".as_ptr());
        let s_init = dlsym(h_egl, b"eglInitialize\0".as_ptr());
        let s_bind = dlsym(h_egl, b"eglBindAPI\0".as_ptr());
        let s_cc = dlsym(h_egl, b"eglChooseConfig\0".as_ptr());
        let s_cctx = dlsym(h_egl, b"eglCreateContext\0".as_ptr());
        let s_dctx = dlsym(h_egl, b"eglDestroyContext\0".as_ptr());
        let s_cws = dlsym(h_egl, b"eglCreateWindowSurface\0".as_ptr());
        let s_cps = dlsym(h_egl, b"eglCreatePbufferSurface\0".as_ptr());
        let s_ds = dlsym(h_egl, b"eglDestroySurface\0".as_ptr());
        let s_mc = dlsym(h_egl, b"eglMakeCurrent\0".as_ptr());
        let s_sb = dlsym(h_egl, b"eglSwapBuffers\0".as_ptr());
        let s_si = dlsym(h_egl, b"eglSwapInterval\0".as_ptr());
        let s_gpa = dlsym(h_egl, b"eglGetProcAddress\0".as_ptr());

        if !s_gd.is_null() {
            *FN_EGL_GET_DISPLAY.get() = Some(core::mem::transmute(s_gd));
        }
        if !s_gpd.is_null() {
            *FN_EGL_GET_PLATFORM_DISPLAY.get() = Some(core::mem::transmute(s_gpd));
        }
        if !s_init.is_null() {
            *FN_EGL_INITIALIZE.get() = Some(core::mem::transmute(s_init));
        }
        if !s_bind.is_null() {
            *FN_EGL_BIND_API.get() = Some(core::mem::transmute(s_bind));
        }
        if !s_cc.is_null() {
            *FN_EGL_CHOOSE_CONFIG.get() = Some(core::mem::transmute(s_cc));
        }
        if !s_cctx.is_null() {
            *FN_EGL_CREATE_CONTEXT.get() = Some(core::mem::transmute(s_cctx));
        }
        if !s_dctx.is_null() {
            *FN_EGL_DESTROY_CONTEXT.get() = Some(core::mem::transmute(s_dctx));
        }
        if !s_cws.is_null() {
            *FN_EGL_CREATE_WINDOW_SURFACE.get() = Some(core::mem::transmute(s_cws));
        }
        if !s_cps.is_null() {
            *FN_EGL_CREATE_PBUFFER_SURFACE.get() = Some(core::mem::transmute(s_cps));
        }
        if !s_ds.is_null() {
            *FN_EGL_DESTROY_SURFACE.get() = Some(core::mem::transmute(s_ds));
        }
        if !s_mc.is_null() {
            *FN_EGL_MAKE_CURRENT.get() = Some(core::mem::transmute(s_mc));
        }
        if !s_sb.is_null() {
            *FN_EGL_SWAP_BUFFERS.get() = Some(core::mem::transmute(s_sb));
        }
        if !s_si.is_null() {
            *FN_EGL_SWAP_INTERVAL.get() = Some(core::mem::transmute(s_si));
        }
        if !s_gpa.is_null() {
            *FN_EGL_GET_PROC_ADDRESS.get() = Some(core::mem::transmute(s_gpa));
        }
    }

    if !h_wlegl.is_null() {
        let s_wc = dlsym(h_wlegl, b"wl_egl_window_create\0".as_ptr());
        let s_wd = dlsym(h_wlegl, b"wl_egl_window_destroy\0".as_ptr());
        let s_wr = dlsym(h_wlegl, b"wl_egl_window_resize\0".as_ptr());
        if !s_wc.is_null() {
            *FN_WL_EGL_WINDOW_CREATE.get() = Some(core::mem::transmute(s_wc));
        }
        if !s_wd.is_null() {
            *FN_WL_EGL_WINDOW_DESTROY.get() = Some(core::mem::transmute(s_wd));
        }
        if !s_wr.is_null() {
            *FN_WL_EGL_WINDOW_RESIZE.get() = Some(core::mem::transmute(s_wr));
        }
    }

    GL_BACKEND_INIT.store(1, Ordering::Release);
    true
}

/// Busca un símbolo crudo `sysv64` en `libGL.so.1` o vía `eglGetProcAddress`
unsafe fn lookup_raw_linux_gl(name_cstr: *const u8) -> usize {
    let _ = ensure_gl_libs();
    let h_gl = LIBGL_HANDLE.load(Ordering::Acquire) as *mut c_void;
    if !h_gl.is_null() {
        let p = dlsym(h_gl, name_cstr);
        if !p.is_null() {
            return p as usize;
        }
    }
    if let Some(gpa) = *FN_EGL_GET_PROC_ADDRESS.get() {
        let p = gpa(name_cstr);
        if !p.is_null() {
            return p as usize;
        }
    }
    let h_egl = LIBEGL_HANDLE.load(Ordering::Acquire) as *mut c_void;
    if !h_egl.is_null() {
        let p = dlsym(h_egl, name_cstr);
        if !p.is_null() {
            return p as usize;
        }
    }
    0
}

// ===========================================================================
// Gestión de contextos WGL (`HGLRC`) sobre EGL + Wayland
// ===========================================================================

const EGL_OPENGL_API: u32 = 0x30A2;
const EGL_OPENGL_ES_API: u32 = 0x30A0;
const EGL_PLATFORM_WAYLAND_KHR: u32 = 0x31D8;

const EGL_RED_SIZE: i32 = 0x3024;
const EGL_GREEN_SIZE: i32 = 0x3023;
const EGL_BLUE_SIZE: i32 = 0x3022;
const EGL_ALPHA_SIZE: i32 = 0x3021;
const EGL_DEPTH_SIZE: i32 = 0x3025;
const EGL_STENCIL_SIZE: i32 = 0x3026;
const EGL_SURFACE_TYPE: i32 = 0x3033;
const EGL_WINDOW_BIT: i32 = 0x0004;
const EGL_PBUFFER_BIT: i32 = 0x0001;
const EGL_RENDERABLE_TYPE: i32 = 0x3040;
const EGL_OPENGL_BIT: i32 = 0x0008;
const EGL_NONE: i32 = 0x3038;
const EGL_WIDTH: i32 = 0x3057;
const EGL_HEIGHT: i32 = 0x3056;

const WGL_CONTEXT_MAJOR_VERSION_ARB: i32 = 0x2091;
const WGL_CONTEXT_MINOR_VERSION_ARB: i32 = 0x2092;
const WGL_CONTEXT_PROFILE_MASK_ARB: i32 = 0x9126;
const WGL_CONTEXT_CORE_PROFILE_BIT_ARB: i32 = 0x0001;
const EGL_CONTEXT_MAJOR_VERSION: i32 = 0x3098;
const EGL_CONTEXT_MINOR_VERSION: i32 = 0x30FB;
const EGL_CONTEXT_OPENGL_PROFILE_MASK_KHR: i32 = 0x30FD;
const EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT_KHR: i32 = 0x0001;
const EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT_KHR: i32 = 0x0002;

static EGL_DPY: AtomicUsize = AtomicUsize::new(0);
static EGL_CFG: AtomicUsize = AtomicUsize::new(0);
static CURRENT_HDC: AtomicUsize = AtomicUsize::new(0);
static CURRENT_HGLRC: AtomicUsize = AtomicUsize::new(0);
static CURRENT_EGL_SURF: AtomicUsize = AtomicUsize::new(0);
static LAST_WINDOW_EGL_SURF: AtomicUsize = AtomicUsize::new(0);
static SWAP_INTERVAL: AtomicI32 = AtomicI32::new(1);
static SWAP_LOG_COUNT: AtomicU32 = AtomicU32::new(0);

const MAX_GLRC: usize = 32;
const MAX_WL_SURFS: usize = 16;

#[derive(Copy, Clone)]
struct GlrcSlot {
    used: bool,
    egl_ctx: *mut c_void,
    egl_surf: *mut c_void,
    is_pbuffer: bool,
}

static GLRCS: SyncCell<[GlrcSlot; MAX_GLRC]> = SyncCell::new([
    GlrcSlot {
        used: false,
        egl_ctx: ptr::null_mut(),
        egl_surf: ptr::null_mut(),
        is_pbuffer: false,
    };
    MAX_GLRC
]);

#[derive(Copy, Clone)]
struct WlSurfEglEntry {
    used: bool,
    wl_surf: *mut c_void,
    wl_egl_win: *mut c_void,
    egl_surf: *mut c_void,
    w: i32,
    h: i32,
}

static WL_SURFS: SyncCell<[WlSurfEglEntry; MAX_WL_SURFS]> = SyncCell::new([
    WlSurfEglEntry {
        used: false,
        wl_surf: ptr::null_mut(),
        wl_egl_win: ptr::null_mut(),
        egl_surf: ptr::null_mut(),
        w: 0,
        h: 0,
    };
    MAX_WL_SURFS
]);

fn hglrc_of(idx: usize) -> *mut c_void {
    (0x6100_0000usize | idx) as *mut c_void
}

fn hglrc_idx(h: *mut c_void) -> Option<usize> {
    let v = h as usize;
    if (v & 0xFFFF_0000) != 0x6100_0000 {
        return None;
    }
    let idx = v & 0xFFFF;
    if idx == 0 || idx >= MAX_GLRC {
        return None;
    }
    unsafe {
        if (*GLRCS.get())[idx].used {
            Some(idx)
        } else {
            None
        }
    }
}

unsafe fn query_cole_ui_wl_display() -> *mut c_void {
    let sym = dlsym(ptr::null_mut(), b"cole_ui_get_wl_display\0".as_ptr());
    if !sym.is_null() {
        let f: unsafe extern "C" fn() -> *mut c_void = core::mem::transmute(sym);
        return f();
    }
    ptr::null_mut()
}

unsafe fn query_cole_ui_hdc_surface(hdc: *mut c_void, w: *mut i32, h: *mut i32) -> *mut c_void {
    let sym = dlsym(ptr::null_mut(), b"cole_ui_get_hdc_wl_surface\0".as_ptr());
    if !sym.is_null() {
        let f: unsafe extern "C" fn(*mut c_void, *mut i32, *mut i32) -> *mut c_void =
            core::mem::transmute(sym);
        return f(hdc, w, h);
    }
    ptr::null_mut()
}

unsafe fn get_or_create_wl_egl_surface(
    dpy: *mut c_void,
    cfg: *mut c_void,
    wl_surf: *mut c_void,
    w: i32,
    h: i32,
) -> *mut c_void {
    if wl_surf.is_null() || dpy.is_null() {
        return ptr::null_mut();
    }
    let table = &mut *WL_SURFS.get();
    for i in 0..MAX_WL_SURFS {
        if table[i].used && table[i].wl_surf == wl_surf && !table[i].egl_surf.is_null() {
            if (w != table[i].w || h != table[i].h) && w > 0 && h > 0 && !table[i].wl_egl_win.is_null() {
                if let Some(resize) = *FN_WL_EGL_WINDOW_RESIZE.get() {
                    resize(table[i].wl_egl_win, w, h, 0, 0);
                }
                table[i].w = w;
                table[i].h = h;
            }
            LAST_WINDOW_EGL_SURF.store(table[i].egl_surf as usize, Ordering::Release);
            return table[i].egl_surf;
        }
    }
    let (Some(wc), Some(cws)) = (
        *FN_WL_EGL_WINDOW_CREATE.get(),
        *FN_EGL_CREATE_WINDOW_SURFACE.get(),
    ) else {
        return ptr::null_mut();
    };
    let egl_win = wc(wl_surf, w.max(1), h.max(1));
    if egl_win.is_null() {
        return ptr::null_mut();
    }
    let surf_attribs = [EGL_NONE];
    let egl_surf = cws(dpy, cfg, egl_win, surf_attribs.as_ptr());
    if egl_surf.is_null() {
        if let Some(destroy_win) = *FN_WL_EGL_WINDOW_DESTROY.get() {
            destroy_win(egl_win);
        }
        return ptr::null_mut();
    }
    for i in 0..MAX_WL_SURFS {
        if !table[i].used {
            table[i] = WlSurfEglEntry {
                used: true,
                wl_surf,
                wl_egl_win: egl_win,
                egl_surf,
                w: w.max(1),
                h: h.max(1),
            };
            break;
        }
    }
    LAST_WINDOW_EGL_SURF.store(egl_surf as usize, Ordering::Release);
    gl_log("EGLWindowSurface de Wayland asociada a la ventana del juego");
    egl_surf
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_gl_destroy_wl_surface(wl_surf: *mut c_void) {
    if wl_surf.is_null() {
        return;
    }
    let dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
    let table = &mut *WL_SURFS.get();
    for i in 0..MAX_WL_SURFS {
        if table[i].used && table[i].wl_surf == wl_surf {
            let surf = table[i].egl_surf;
            let egl_win = table[i].wl_egl_win;
            if CURRENT_EGL_SURF.load(Ordering::Acquire) == surf as usize {
                CURRENT_EGL_SURF.store(0, Ordering::Release);
                if !dpy.is_null() {
                    if let Some(mc) = *FN_EGL_MAKE_CURRENT.get() {
                        let _ = mc(dpy, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
                    }
                }
            }
            if LAST_WINDOW_EGL_SURF.load(Ordering::Acquire) == surf as usize {
                LAST_WINDOW_EGL_SURF.store(0, Ordering::Release);
            }
            if !dpy.is_null() && !surf.is_null() {
                if let Some(ds) = *FN_EGL_DESTROY_SURFACE.get() {
                    let _ = ds(dpy, surf);
                }
            }
            if !egl_win.is_null() {
                if let Some(dw) = *FN_WL_EGL_WINDOW_DESTROY.get() {
                    dw(egl_win);
                }
            }
            table[i] = WlSurfEglEntry {
                used: false,
                wl_surf: ptr::null_mut(),
                wl_egl_win: ptr::null_mut(),
                egl_surf: ptr::null_mut(),
                w: 0,
                h: 0,
            };
        }
    }
}

unsafe fn ensure_egl_display_and_config() -> (*mut c_void, *mut c_void) {
    let _ = ensure_gl_libs();
    let mut dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
    let mut cfg = EGL_CFG.load(Ordering::Acquire) as *mut c_void;
    if !dpy.is_null() {
        return (dpy, cfg);
    }

    let wl_dpy = query_cole_ui_wl_display();
    if !wl_dpy.is_null() {
        if let Some(gpd) = *FN_EGL_GET_PLATFORM_DISPLAY.get() {
            dpy = gpd(EGL_PLATFORM_WAYLAND_KHR, wl_dpy, ptr::null());
        }
        if dpy.is_null() {
            if let Some(gd) = *FN_EGL_GET_DISPLAY.get() {
                dpy = gd(wl_dpy);
            }
        }
    }
    if dpy.is_null() {
        if let Some(gd) = *FN_EGL_GET_DISPLAY.get() {
            dpy = gd(ptr::null_mut());
        }
    }
    if dpy.is_null() {
        return (ptr::null_mut(), ptr::null_mut());
    }

    if let Some(init) = *FN_EGL_INITIALIZE.get() {
        let mut maj = 0i32;
        let mut min = 0i32;
        if init(dpy, &mut maj, &mut min) == 0 {
            return (ptr::null_mut(), ptr::null_mut());
        }
    }

    if let Some(bind) = *FN_EGL_BIND_API.get() {
        if bind(EGL_OPENGL_API) == 0 {
            let _ = bind(EGL_OPENGL_ES_API);
        }
    }

    if let Some(choose) = *FN_EGL_CHOOSE_CONFIG.get() {
        let attribs = [
            EGL_SURFACE_TYPE,
            EGL_WINDOW_BIT | EGL_PBUFFER_BIT,
            EGL_RED_SIZE,
            8,
            EGL_GREEN_SIZE,
            8,
            EGL_BLUE_SIZE,
            8,
            EGL_ALPHA_SIZE,
            8,
            EGL_DEPTH_SIZE,
            24,
            EGL_STENCIL_SIZE,
            8,
            EGL_RENDERABLE_TYPE,
            EGL_OPENGL_BIT,
            EGL_NONE,
        ];
        let mut out_cfg: *mut c_void = ptr::null_mut();
        let mut num = 0i32;
        if choose(dpy, attribs.as_ptr(), &mut out_cfg, 1, &mut num) != 0 && num > 0 {
            cfg = out_cfg;
        } else {
            let win_attribs = [
                EGL_RED_SIZE,
                8,
                EGL_GREEN_SIZE,
                8,
                EGL_BLUE_SIZE,
                8,
                EGL_ALPHA_SIZE,
                8,
                EGL_DEPTH_SIZE,
                24,
                EGL_STENCIL_SIZE,
                8,
                EGL_RENDERABLE_TYPE,
                EGL_OPENGL_BIT,
                EGL_NONE,
            ];
            if choose(dpy, win_attribs.as_ptr(), &mut out_cfg, 1, &mut num) != 0 && num > 0 {
                cfg = out_cfg;
            } else {
                let simple_attribs = [EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_NONE];
                let _ = choose(dpy, simple_attribs.as_ptr(), &mut out_cfg, 1, &mut num);
                cfg = out_cfg;
            }
        }
    }

    EGL_DPY.store(dpy as usize, Ordering::Release);
    EGL_CFG.store(cfg as usize, Ordering::Release);
    gl_log("Contexto EGL inicializado sobre Wayland/Mesa");
    (dpy, cfg)
}

cole_sys::cole_winapi! {
pub unsafe fn wglCreateContext(hdc: *mut c_void) -> *mut c_void {
    gl_log("-> wglCreateContext");
    wglCreateContextAttribsARB(hdc, ptr::null_mut(), ptr::null())
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglCreateContextAttribsARB(
    _hdc: *mut c_void,
    h_share_context: *mut c_void,
    attrib_list: *const i32,
) -> *mut c_void {
    gl_log("-> wglCreateContextAttribsARB");
    let (dpy, cfg) = ensure_egl_display_and_config();
    let slots = &mut *GLRCS.get();
    for i in 1..MAX_GLRC {
        if !slots[i].used {
            let mut egl_ctx: *mut c_void = ptr::null_mut();
            if !dpy.is_null() {
                if let Some(create_ctx) = *FN_EGL_CREATE_CONTEXT.get() {
                    let share = hglrc_idx(h_share_context)
                        .map(|si| slots[si].egl_ctx)
                        .unwrap_or(ptr::null_mut());

                    let mut maj = 0i32;
                    let mut min = 0i32;
                    let mut profile_mask = 0i32;
                    if !attrib_list.is_null() {
                        let mut k = 0usize;
                        while k < 32 {
                            let attr = *attrib_list.add(k);
                            if attr == 0 {
                                break;
                            }
                            let val = *attrib_list.add(k + 1);
                            if attr == WGL_CONTEXT_MAJOR_VERSION_ARB {
                                maj = val;
                            } else if attr == WGL_CONTEXT_MINOR_VERSION_ARB {
                                min = val;
                            } else if attr == WGL_CONTEXT_PROFILE_MASK_ARB {
                                profile_mask = val;
                            }
                            k += 2;
                        }
                    }
                    let want_core = (profile_mask & WGL_CONTEXT_CORE_PROFILE_BIT_ARB) != 0
                        && (maj > 3 || (maj == 3 && min >= 2));
                    if want_core {
                        let core_attribs = [
                            EGL_CONTEXT_MAJOR_VERSION,
                            maj,
                            EGL_CONTEXT_MINOR_VERSION,
                            min,
                            EGL_CONTEXT_OPENGL_PROFILE_MASK_KHR,
                            EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT_KHR,
                            EGL_NONE,
                        ];
                        egl_ctx = create_ctx(dpy, cfg, share, core_attribs.as_ptr());
                    } else {
                        let compat_attribs = [
                            EGL_CONTEXT_OPENGL_PROFILE_MASK_KHR,
                            EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT_KHR,
                            EGL_NONE,
                        ];
                        egl_ctx = create_ctx(dpy, cfg, share, compat_attribs.as_ptr());
                        if egl_ctx.is_null() && maj > 0 {
                            let ver_compat_attribs = [
                                EGL_CONTEXT_MAJOR_VERSION,
                                maj,
                                EGL_CONTEXT_MINOR_VERSION,
                                min,
                                EGL_CONTEXT_OPENGL_PROFILE_MASK_KHR,
                                EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT_KHR,
                                EGL_NONE,
                            ];
                            egl_ctx = create_ctx(dpy, cfg, share, ver_compat_attribs.as_ptr());
                        }
                    }
                    if egl_ctx.is_null() && maj > 0 {
                        let ver_attribs = [
                            EGL_CONTEXT_MAJOR_VERSION,
                            maj,
                            EGL_CONTEXT_MINOR_VERSION,
                            min,
                            EGL_NONE,
                        ];
                        egl_ctx = create_ctx(dpy, cfg, share, ver_attribs.as_ptr());
                    }
                    if egl_ctx.is_null() {
                        let fallback_attribs = [EGL_NONE];
                        egl_ctx = create_ctx(dpy, cfg, share, fallback_attribs.as_ptr());
                    }
                }
            }
            slots[i] = GlrcSlot {
                used: true,
                egl_ctx,
                egl_surf: ptr::null_mut(),
                is_pbuffer: false,
            };
            return hglrc_of(i);
        }
    }
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglDeleteContext(hglrc: *mut c_void) -> i32 {
    let Some(idx) = hglrc_idx(hglrc) else {
        return 0;
    };
    let slot = &mut (&mut *GLRCS.get())[idx];
    let dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
    if CURRENT_HGLRC.load(Ordering::Acquire) == hglrc as usize {
        CURRENT_HGLRC.store(0, Ordering::Release);
        if !dpy.is_null() {
            if let Some(mc) = *FN_EGL_MAKE_CURRENT.get() {
                let _ = mc(dpy, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            }
        }
    }
    if !dpy.is_null() && !slot.egl_ctx.is_null() {
        if let Some(destroy) = *FN_EGL_DESTROY_CONTEXT.get() {
            let _ = destroy(dpy, slot.egl_ctx);
        }
    }
    if slot.is_pbuffer && !dpy.is_null() && !slot.egl_surf.is_null() {
        if let Some(ds) = *FN_EGL_DESTROY_SURFACE.get() {
            let _ = ds(dpy, slot.egl_surf);
        }
    }
    slot.used = false;
    slot.egl_ctx = ptr::null_mut();
    slot.egl_surf = ptr::null_mut();
    slot.is_pbuffer = false;
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglMakeCurrent(hdc: *mut c_void, hglrc: *mut c_void) -> i32 {
    gl_log("-> wglMakeCurrent");
    if hglrc.is_null() {
        CURRENT_HDC.store(0, Ordering::Release);
        CURRENT_HGLRC.store(0, Ordering::Release);
        CURRENT_EGL_SURF.store(0, Ordering::Release);
        let dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
        if !dpy.is_null() {
            if let Some(mc) = *FN_EGL_MAKE_CURRENT.get() {
                let _ = mc(dpy, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            }
        }
        return 1;
    }

    let Some(idx) = hglrc_idx(hglrc) else {
        return 0;
    };
    let (dpy, cfg) = ensure_egl_display_and_config();
    let slot = &mut (&mut *GLRCS.get())[idx];

    if !dpy.is_null() && !slot.egl_ctx.is_null() {
        let mut w = 1280i32;
        let mut h = 720i32;
        let wl_surf = query_cole_ui_hdc_surface(hdc, &mut w, &mut h);
        if !wl_surf.is_null() {
            let win_egl_surf = get_or_create_wl_egl_surface(dpy, cfg, wl_surf, w, h);
            if !win_egl_surf.is_null() {
                if slot.is_pbuffer && !slot.egl_surf.is_null() {
                    if let Some(ds) = *FN_EGL_DESTROY_SURFACE.get() {
                        let _ = ds(dpy, slot.egl_surf);
                    }
                }
                slot.egl_surf = win_egl_surf;
                slot.is_pbuffer = false;
            }
        }
        if slot.egl_surf.is_null() {
            let last_win_surf = LAST_WINDOW_EGL_SURF.load(Ordering::Acquire) as *mut c_void;
            if !last_win_surf.is_null() && wl_surf.is_null() && hdc.is_null() {
                slot.egl_surf = last_win_surf;
                slot.is_pbuffer = false;
            } else if let Some(cps) = *FN_EGL_CREATE_PBUFFER_SURFACE.get() {
                let pb_attribs = [EGL_WIDTH, w.max(1), EGL_HEIGHT, h.max(1), EGL_NONE];
                slot.egl_surf = cps(dpy, cfg, pb_attribs.as_ptr());
                slot.is_pbuffer = true;
            }
        }
        if let Some(mc) = *FN_EGL_MAKE_CURRENT.get() {
            let _ = mc(dpy, slot.egl_surf, slot.egl_surf, slot.egl_ctx);
        }
    }

    CURRENT_HDC.store(hdc as usize, Ordering::Release);
    CURRENT_HGLRC.store(hglrc as usize, Ordering::Release);
    CURRENT_EGL_SURF.store(slot.egl_surf as usize, Ordering::Release);
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglGetCurrentContext() -> *mut c_void {
    CURRENT_HGLRC.load(Ordering::Acquire) as *mut c_void
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglGetCurrentDC() -> *mut c_void {
    CURRENT_HDC.load(Ordering::Acquire) as *mut c_void
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglShareLists(_hglrc1: *mut c_void, _hglrc2: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn cole_gl_swap_buffers(_hdc: *mut c_void) -> i32 {
    let dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
    let mut surf = CURRENT_EGL_SURF.load(Ordering::Acquire) as *mut c_void;
    let last_win = LAST_WINDOW_EGL_SURF.load(Ordering::Acquire) as *mut c_void;
    if !last_win.is_null() && surf != last_win {
        surf = last_win;
    }
    if !dpy.is_null() && !surf.is_null() {
        let n = SWAP_LOG_COUNT.fetch_add(1, Ordering::Relaxed);
        if n < 3 {
            gl_log("-> eglSwapBuffers (presentando frame en Wayland)");
        }
        if let Some(sb) = *FN_EGL_SWAP_BUFFERS.get() {
            let _ = sb(dpy, surf);
        }
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglSwapBuffers(hdc: *mut c_void) -> i32 {
    cole_gl_swap_buffers(hdc)
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglSwapIntervalEXT(interval: i32) -> i32 {
    SWAP_INTERVAL.store(interval, Ordering::Release);
    let dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
    if !dpy.is_null() {
        if let Some(si) = *FN_EGL_SWAP_INTERVAL.get() {
            let _ = si(dpy, interval);
        }
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglGetSwapIntervalEXT() -> i32 {
    SWAP_INTERVAL.load(Ordering::Acquire)
}
}

static WGL_EXTENSIONS_STR: &[u8] = b"WGL_ARB_create_context WGL_ARB_create_context_profile WGL_ARB_pixel_format WGL_ARB_extensions_string WGL_EXT_extensions_string WGL_EXT_swap_control WGL_EXT_framebuffer_sRGB\0";

cole_sys::cole_winapi! {
pub unsafe fn wglGetExtensionsStringARB(_hdc: *mut c_void) -> *const u8 {
    WGL_EXTENSIONS_STR.as_ptr()
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglGetExtensionsStringEXT() -> *const u8 {
    WGL_EXTENSIONS_STR.as_ptr()
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglChoosePixelFormatARB(
    _hdc: *mut c_void,
    _pi_attrib_i_list: *const i32,
    _pf_attrib_f_list: *const f32,
    n_max_formats: u32,
    pi_formats: *mut i32,
    n_num_formats: *mut u32,
) -> i32 {
    if !pi_formats.is_null() && n_max_formats >= 1 {
        *pi_formats = 1;
    }
    if !n_num_formats.is_null() {
        *n_num_formats = 1;
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn wglGetPixelFormatAttribivARB(
    _hdc: *mut c_void,
    _i_pixel_format: i32,
    _i_layer_plane: i32,
    n_attributes: u32,
    pi_attributes: *const i32,
    pi_values: *mut i32,
) -> i32 {
    if pi_attributes.is_null() || pi_values.is_null() {
        return 0;
    }
    for i in 0..n_attributes as usize {
        let attr = *pi_attributes.add(i);
        *pi_values.add(i) = match attr {
            0x2000 => 1,      // WGL_NUMBER_PIXEL_FORMATS_ARB
            0x2001 => 1,      // WGL_DRAW_TO_WINDOW_ARB
            0x2010 => 1,      // WGL_SUPPORT_OPENGL_ARB
            0x2011 => 1,      // WGL_DOUBLE_BUFFER_ARB
            0x2013 => 0x202B, // WGL_TYPE_RGBA_ARB
            0x2014 => 32,     // WGL_COLOR_BITS_ARB
            0x2022 => 24,     // WGL_DEPTH_BITS_ARB
            0x2023 => 8,      // WGL_STENCIL_BITS_ARB
            _ => 1,
        };
    }
    1
}
}

