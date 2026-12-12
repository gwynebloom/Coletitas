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
                return;
            }
        }
    }
    POINTER_CSD_WIN.store(0, Ordering::Release);
    let (x, y) = scale_surface_coords(surface, sx_fixed, sy_fixed);
    CURSOR_X.store(x, Ordering::Release);
    CURSOR_Y.store(y, Ordering::Release);
    let t = target_input_hwnd();
    if !t.is_null() {
        post_activation(t, true);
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
                            wl_proxy_marshal(top, 9); // set_maximized
                        } else {
                            wl_proxy_marshal(top, 10); // unset_maximized
                        }
                        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                        if !d.is_null() {
                            let _ = wl_display_flush(d);
                        }
                    }
                } else if x >= sw - 108 {
                    // Botón Minimizar
                    if !top.is_null() {
                        wl_proxy_marshal(top, 13); // set_minimized
                        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                        if !d.is_null() {
                            let _ = wl_display_flush(d);
                        }
                    }
                } else if !top.is_null() && !seat.is_null() {
                    // Arrastrar ventana desde la barra de título
                    wl_proxy_marshal(top, 5, seat, serial); // xdg_toplevel.move
                    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
                    if !d.is_null() {
                        let _ = wl_display_flush(d);
                    }
                }
            } else if button == 0x111 && !top.is_null() && !seat.is_null() {
                // Menú contextual del sistema de ventanas al hacer clic derecho en la barra
                wl_proxy_marshal(top, 4, seat, serial, x, y - CSD_TITLE_H);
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
    unsafe extern "C" {
        fn close(fd: i32) -> i32;
    }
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
        let ptr_obj = wl_proxy_marshal_constructor(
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
        let kb_obj = wl_proxy_marshal_constructor(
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

unsafe extern "C" fn wl_output_handle_geometry(
    _data: *mut c_void,
    _out: *mut c_void,
    _x: i32,
    _y: i32,
    _phys_w: i32,
    _phys_h: i32,
    _subpixel: i32,
    _make: *const u8,
    _model: *const u8,
    _transform: i32,
) {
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
    _data: *mut c_void,
    _out: *mut c_void,
    flags: u32,
    width: i32,
    height: i32,
    refresh: i32,
) {
    // WL_OUTPUT_MODE_CURRENT = 0x1; refresh viene en mHz (p.ej. 60000 = 60Hz, 144000 = 144Hz)
    if (flags & 1) != 0 {
        if width > 0 && height > 0 {
            let m = &mut *MONITORS.get();
            m[0].w = width;
            m[0].h = height;
        }
        if refresh >= 24_000 && refresh <= 500_000 {
            MONITOR_REFRESH_MHZ.store(refresh as u32, Ordering::Relaxed);
        }
    }
}

unsafe extern "C" fn wl_output_handle_done(_data: *mut c_void, _out: *mut c_void) {}
unsafe extern "C" fn wl_output_handle_scale(_data: *mut c_void, _out: *mut c_void, _factor: i32) {}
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
        let comp = wl_proxy_marshal_constructor_versioned(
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
        let wm = wl_proxy_marshal_constructor_versioned(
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
        let shm = wl_proxy_marshal_constructor_versioned(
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
        let vp_mgr = wl_proxy_marshal_constructor_versioned(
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
        let out = wl_proxy_marshal_constructor_versioned(
            registry,
            0,
            &raw const wl_output_interface,
            1,
            name,
            wl_output_interface.name,
            1u32,
            ptr::null::<c_void>(),
        );
        if !out.is_null() {
            let _ = wl_proxy_add_listener(out, WL_OUTPUT_LISTENER.0.as_ptr(), ptr::null_mut());
        }
    } else if cstr_eq(interface, b"wl_seat") {
        let seat = wl_proxy_marshal_constructor_versioned(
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
        let sub = wl_proxy_marshal_constructor_versioned(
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
        let dm = wl_proxy_marshal_constructor_versioned(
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
        let kdm = wl_proxy_marshal_constructor_versioned(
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
        let im = wl_proxy_marshal_constructor_versioned(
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
        let reg = wl_proxy_marshal_constructor(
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
            wl_proxy_marshal(w.xdg_toplevel, 11, core::ptr::null::<c_void>());
            wl_proxy_marshal(w.wl_surface, 6);
            let _ = wl_display_roundtrip(d);
        }
        return;
    }
    // wl_compositor opcode 0 = create_surface
    let surf = wl_proxy_marshal_constructor(
        comp,
        0,
        &raw const wl_surface_interface,
        ptr::null::<c_void>(),
    );
    if surf.is_null() {
        return;
    }
    w.wl_surface = surf;

    let mut xdg_surf_p: *mut c_void = ptr::null_mut();
    let mut top_p: *mut c_void = ptr::null_mut();
    if !wm.is_null() {
        // xdg_wm_base opcode 2 = get_xdg_surface(id, surface)
        let xdg_surf = wl_proxy_marshal_constructor(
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
            let top = wl_proxy_marshal_constructor(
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
                wl_proxy_marshal(top, 2, utf8_title.as_ptr());
                let app = app_id_cstr();
                wl_proxy_marshal(top, 3, app.as_ptr());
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
            let vp = wl_proxy_marshal_constructor(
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
            let dec = wl_proxy_marshal_constructor(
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
                // mode 2 = SERVER_SIDE, mode 1 = CLIENT_SIDE
                let mode: u32 = if w.fullscreen { 1 } else { 2 };
                wl_proxy_marshal(dec, 1, mode);
                WIN_XDG_DECORATION[win_idx].store(dec as usize, Ordering::Release);
                if !w.fullscreen {
                    WIN_SSD_MODE[win_idx].store(2, Ordering::Release);
                }
            }
        } else if !kde_dm.is_null() && WIN_KDE_DECORATION[win_idx].load(Ordering::Acquire) == 0 {
            let dec = wl_proxy_marshal_constructor(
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
                // mode 2 = SERVER
                let mode: u32 = if w.fullscreen { 1 } else { 2 };
                wl_proxy_marshal(dec, 1, mode);
                WIN_KDE_DECORATION[win_idx].store(dec as usize, Ordering::Release);
                if !w.fullscreen {
                    WIN_SSD_MODE[win_idx].store(2, Ordering::Release);
                }
            }
        }

        if w.fullscreen {
            wl_proxy_marshal(top_p, 11, core::ptr::null::<c_void>());
            crate::log::cole_log("[cole_ui] ", "xdg_toplevel.set_fullscreen solicitado");
        }
    }

    if !is_dialog {
        sync_window_icon_to_wayland(win_idx);
    }
    // Commit inicial (sin buffer) para que el compositor envíe xdg_toplevel.configure + xdg_surface.configure
    wl_proxy_marshal(surf, 6);
    let _ = wl_display_roundtrip(d);
    if !is_dialog && !(*WINDOWS.get())[win_idx].fullscreen && WIN_SSD_MODE[win_idx].load(Ordering::Acquire) != 2 {
        ensure_csd_titlebar(win_idx);
        wl_proxy_marshal(surf, 6);
    }
    let _ = wl_display_flush(d);
    let hwnd = hwnd_of(win_idx);
    ACTIVE_HWND.store(hwnd as usize, Ordering::Release);
    FOCUS_HWND.store(hwnd as usize, Ordering::Release);
    RENDER_WIN_IDX.store(win_idx, Ordering::Release);
}

unsafe fn is_fullscreen_style_and_size(style: u32, w: i32, h: i32) -> bool {
    // WS_POPUP = 0x8000_0000, WS_CAPTION = 0x00C0_0000, WS_THICKFRAME = 0x0004_0000
    let is_borderless_popup = (style & 0x8000_0000) != 0 && (style & 0x00C4_0000) == 0;
    if !is_borderless_popup {
        return false;
    }
    let m = &(*MONITORS.get())[0];
    let mw = m.w.max(1920);
    let mh = m.h.max(1080);
    w >= mw && h >= mh
}

unsafe fn request_window_fullscreen(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let w = &mut (*WINDOWS.get())[win_idx];
    w.fullscreen = true;
    w.x = 0;
    w.y = 0;
    destroy_csd_titlebar(win_idx);
    if !w.xdg_toplevel.is_null() && !w.wl_surface.is_null() {
        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
        wl_proxy_marshal(w.xdg_toplevel, 11, core::ptr::null::<c_void>());
        if !d.is_null() {
            let _ = wl_display_flush(d);
        }
    }
}

unsafe fn unset_window_fullscreen(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let w = &mut (*WINDOWS.get())[win_idx];
    if !w.fullscreen {
        return;
    }
    w.fullscreen = false;
    if !w.xdg_toplevel.is_null() && !w.wl_surface.is_null() {
        wl_proxy_marshal(w.xdg_toplevel, 12); // unset_fullscreen
        let dec = WIN_XDG_DECORATION[win_idx].load(Ordering::Acquire) as *mut c_void;
        if !dec.is_null() {
            wl_proxy_marshal(dec, 1, 2u32); // set_mode(SERVER_SIDE)
        }
        if WIN_SSD_MODE[win_idx].load(Ordering::Acquire) != 2 {
            ensure_csd_titlebar(win_idx);
        }
        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
        if !d.is_null() {
            let _ = wl_display_flush(d);
        }
    }
}



// ---------------------------------------------------------------------------
