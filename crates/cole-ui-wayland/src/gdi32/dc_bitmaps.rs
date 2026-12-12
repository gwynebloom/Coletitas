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
            *out_w = w.w.max(640);
        }
        if !out_h.is_null() {
            *out_h = w.h.max(360);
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
    unsafe extern "C" {
        fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void;
    }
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
    (*pt).x = CURSOR_X.load(Ordering::Acquire);
    (*pt).y = CURSOR_Y.load(Ordering::Acquire);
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

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnableMouseInPointer(_f_enable: i32) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsMouseInPointerEnabled() -> i32 {
    0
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

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShowCursor(show: i32) -> i32 {
    if show != 0 {
        CURSOR_SHOW.fetch_add(1, Ordering::AcqRel) + 1
    } else {
        CURSOR_SHOW.fetch_sub(1, Ordering::AcqRel) - 1
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetCursor(cursor: *mut c_void) -> *mut c_void {
    // opaco: devolver el anterior (null)
    let _ = cursor;
    ptr::null_mut()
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
    let m = &(*MONITORS.get())[primary_mon()];
    let mw = m.w.max(640);
    let mh = m.h.max(360);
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
        76 => 0,    // SM_XVIRTUALSCREEN
        77 => 0,    // SM_YVIRTUALSCREEN
        78 => mw,   // SM_CXVIRTUALSCREEN
        79 => mh,   // SM_CYVIRTUALSCREEN
        80 => 1,    // SM_CMONITORS
        82 => 1,    // SM_IMMENABLED
        91 => 1,    // SM_MOUSEHORIZONTALWHEELPRESENT
        94 => 0,    // SM_DIGITIZER: 0 (PC desktop sin touchscreen para no bloquear mouse)
        95 => 0,    // SM_MAXIMUMTOUCHES
        _ => 0,
    }
}
}

// =============================================================================
