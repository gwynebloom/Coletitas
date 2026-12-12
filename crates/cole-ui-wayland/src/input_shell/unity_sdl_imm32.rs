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
        return 0;
    }
    let ci = find_class(lpsz_class).unwrap_or(1);
    let t = &*CLASSES.get();
    (*lpwcx).cb_size = core::mem::size_of::<WndClassExW>() as u32;
    (*lpwcx).style = if t[ci].used { t[ci].style } else { 0 };
    (*lpwcx).wndproc = if t[ci].used { t[ci].wndproc } else { DefWindowProcW as *const () as usize };
    (*lpwcx).cb_cls = 0;
    (*lpwcx).cb_wnd = if t[ci].used { t[ci].cb_wnd_extra } else { 0 };
    (*lpwcx).instance = h_inst;
    (*lpwcx).icon = ptr::null_mut();
    (*lpwcx).cursor = ptr::null_mut();
    (*lpwcx).background = ptr::null_mut();
    (*lpwcx).menu_name = ptr::null();
    (*lpwcx).class_name = lpsz_class;
    (*lpwcx).icon_sm = ptr::null_mut();
    1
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
        return 0;
    }
    let mut wname = [0u16; 64];
    let cname = ansi_class_to_w(lpsz_class, &mut wname);
    let ci = find_class(cname).unwrap_or(1);
    let t = &*CLASSES.get();
    (*lpwcx).cb_size = core::mem::size_of::<WndClassExA>() as u32;
    (*lpwcx).style = if t[ci].used { t[ci].style } else { 0 };
    (*lpwcx).wndproc = if t[ci].used { t[ci].wndproc } else { DefWindowProcA as *const () as usize };
    (*lpwcx).cb_cls = 0;
    (*lpwcx).cb_wnd = if t[ci].used { t[ci].cb_wnd_extra } else { 0 };
    (*lpwcx).instance = h_inst;
    (*lpwcx).icon = ptr::null_mut();
    (*lpwcx).cursor = ptr::null_mut();
    (*lpwcx).background = ptr::null_mut();
    (*lpwcx).menu_name = ptr::null();
    (*lpwcx).class_name = lpsz_class;
    (*lpwcx).icon_sm = ptr::null_mut();
    1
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
        return 0;
    }
    let mut wcx: WndClassExW = core::mem::zeroed();
    let _ = GetClassInfoExW(h_inst, lpsz_class, &mut wcx);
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
    1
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
        return 0;
    }
    let mut wcx: WndClassExA = core::mem::zeroed();
    let _ = GetClassInfoExA(h_inst, lpsz_class, &mut wcx);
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
    1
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
    unsafe extern "C" {
        fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    }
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
