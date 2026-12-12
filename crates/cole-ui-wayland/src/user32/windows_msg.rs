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
                t[i].visible = true;
                t[i].style |= 0x1000_0000; // WS_VISIBLE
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
            t[i].fullscreen = is_fullscreen_style_and_size(style, t[i].w, t[i].h);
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
            WIN_VIEWPORT[i].store(0, Ordering::Release);
            WIN_SURF_W[i].store(0, Ordering::Release);
            WIN_SURF_H[i].store(0, Ordering::Release);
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
            if !is_hidden_helper {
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
                        wl_proxy_marshal(top, 5, seat, serial);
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
                            wl_proxy_marshal(top, 5, seat, serial);
                        }
                    }
                    0xF020 => {
                        if !top.is_null() {
                            wl_proxy_marshal(top, 13);
                        }
                    }
                    0xF030 => {
                        if !top.is_null() {
                            WIN_MAXIMIZED[i].store(1, Ordering::Release);
                            wl_proxy_marshal(top, 9);
                        }
                    }
                    0xF120 => {
                        if !top.is_null() {
                            WIN_MAXIMIZED[i].store(0, Ordering::Release);
                            wl_proxy_marshal(top, 10);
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
            // SW_MAXIMIZE
            let top = (*WINDOWS.get())[i].xdg_toplevel;
            if !top.is_null() {
                WIN_MAXIMIZED[i].store(1, Ordering::Release);
                wl_proxy_marshal(top, 9);
            }
        } else if cmd == 6 || cmd == 2 || cmd == 7 {
            // SW_MINIMIZE / SW_SHOWMINIMIZED / SW_SHOWMINNOACTIVE
            let top = (*WINDOWS.get())[i].xdg_toplevel;
            if !top.is_null() {
                wl_proxy_marshal(top, 13);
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
    if hwnd_idx(hwnd).is_some() {
        call_wndproc(hwnd, WM_PAINT, 0, 0);
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DestroyWindow(hwnd: *mut c_void) -> i32 {
    unsafe extern "C" {
        fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void;
    }
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    call_wndproc(hwnd, WM_DESTROY, 0, 0);
    WIN_ACTIVATED[i].store(0, Ordering::Release);
    GL_OWNED[i].store(0, Ordering::Release);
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
        wl_proxy_marshal(xdec, 0);
        wl_proxy_destroy(xdec);
    }
    let kdec = WIN_KDE_DECORATION[i].swap(0, Ordering::AcqRel) as *mut c_void;
    if !kdec.is_null() {
        wl_proxy_marshal(kdec, 0);
        wl_proxy_destroy(kdec);
    }
    if !w.xdg_toplevel.is_null() {
        wl_proxy_marshal(w.xdg_toplevel, 0);
        w.xdg_toplevel = ptr::null_mut();
    }
    if !w.xdg_surface.is_null() {
        wl_proxy_marshal(w.xdg_surface, 0);
        w.xdg_surface = ptr::null_mut();
    }
    let vp = WIN_VIEWPORT[i].swap(0, Ordering::AcqRel) as *mut c_void;
    if !vp.is_null() {
        wl_proxy_marshal(vp, 0);
    }
    if !w.wl_surface.is_null() {
        wl_proxy_marshal(w.wl_surface, 0);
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
            w.x = 0;
            w.y = 0;
        } else {
            w.x = x;
            w.y = y;
        }
    }
    if flags & 1 == 0 {
        let old_w = w.w;
        let old_h = w.h;
        if cx >= 320 || w.parent != 0 {
            if cx > 0 {
                w.w = cx.min(3840);
            }
        }
        if cy >= 200 || w.parent != 0 {
            if cy > 0 {
                w.h = cy.min(2160);
            }
        }
        if w.w != old_w || w.h != old_h {
            if !w.fullscreen && w.parent == 0 {
                WIN_SURF_W[i].store(w.w, Ordering::Release);
                WIN_SURF_H[i].store(w.h, Ordering::Release);
                let vp = WIN_VIEWPORT[i].load(Ordering::Acquire) as *mut c_void;
                if !vp.is_null() {
                    wl_proxy_marshal(vp, 2, w.w, w.h);
                }
                if !w.xdg_surface.is_null() {
                    let has_csd = WIN_CSD_SURF[i].load(Ordering::Acquire) != 0;
                    if has_csd {
                        wl_proxy_marshal(w.xdg_surface, 3, 0i32, -CSD_TITLE_H, w.w, w.h + CSD_TITLE_H);
                    } else {
                        wl_proxy_marshal(w.xdg_surface, 3, 0i32, 0i32, w.w, w.h);
                    }
                }
            }
            post_msg(Msg {
                hwnd,
                message: WM_SIZE,
                wparam: 0,
                lparam: (((w.h as usize) << 16) | (w.w as usize & 0xFFFF)) as isize,
                time: 0,
                pt_x: 0,
                pt_y: 0,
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
    let want_fs = is_fullscreen_style_and_size(w.style, w.w, w.h);
    let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
    if want_fs {
        request_window_fullscreen(i);
    } else if w.fullscreen {
        unset_window_fullscreen(i);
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
        let slot = ((idx as usize) / 8).min(15);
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
        let slot = ((idx as usize) / 8).min(15);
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
            if is_fullscreen_style_and_size(w.style, w.w, w.h) {
                request_window_fullscreen(i);
            } else if w.fullscreen {
                unset_window_fullscreen(i);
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
        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
        if !d.is_null() {
            wl_pump(d, 0);
        }
        // PM_REMOVE = 1; filtrando por (_hwnd, _min, _max) tal como exige Win32/Unity.
        let m = fetch_msg(_hwnd, _min, _max, (remove & 1) != 0);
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
        // Anti busy-loop: tras 64 peeks vacíos seguidos, ceder 1 ms.
        if EMPTY_PEEKS.fetch_add(1, Ordering::Relaxed) >= 63 {
            EMPTY_PEEKS.store(0, Ordering::Relaxed);
            unsafe extern "C" {
                fn usleep(us: u32) -> i32;
            }
            usleep(1000);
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
            unsafe extern "C" {
                fn usleep(us: u32) -> i32;
            }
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
