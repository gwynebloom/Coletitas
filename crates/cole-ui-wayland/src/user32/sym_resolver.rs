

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
        0 => 0x00C8_D0D4,  // COLOR_SCROLLBAR
        1 => 0x0000_0000,  // COLOR_BACKGROUND
        2 => 0x00D1_B499,  // COLOR_ACTIVECAPTION
        3 => 0x00DB_CDBF,  // COLOR_INACTIVECAPTION
        4 => 0x00F0_F0F0,  // COLOR_MENU
        5 => 0x00FF_FFFF,  // COLOR_WINDOW
        6 => 0x0064_6464,  // COLOR_WINDOWFRAME
        7 => 0x0000_0000,  // COLOR_MENUTEXT
        8 => 0x0000_0000,  // COLOR_WINDOWTEXT
        13 => 0x00D7_7800, // COLOR_HIGHLIGHT
        14 => 0x00FF_FFFF, // COLOR_HIGHLIGHTTEXT
        15 => 0x00F0_F0F0, // COLOR_BTNFACE
        16 => 0x00A0_A0A0, // COLOR_BTNSHADOW
        17 => 0x006D_6D6D, // COLOR_GRAYTEXT
        18 => 0x0000_0000, // COLOR_BTNTEXT
        20 => 0x00FF_FFFF, // COLOR_BTNHIGHLIGHT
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
        let _ = GetClientRect(hwnd, &mut rc);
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
    pump_wayland_events_nonblocking();
    let ts = cole_sys::types::Timespec { tv_sec: 0, tv_nsec: 1_000_000 };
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
    let mut lf = [0u8; 348]; // ENUMLOGFONTEXW
    let mut tm = [0u8; 76];  // NEWTEXTMETRICEXW
    *(lf.as_mut_ptr() as *mut i32) = 16; // lfHeight
    *(lf.as_mut_ptr().add(16) as *mut i32) = 400; // lfWeight
    *lf.as_mut_ptr().add(23) = 128; // SHIFTJIS_CHARSET
    *(tm.as_mut_ptr() as *mut i32) = 16; // tmHeight
    *(tm.as_mut_ptr().add(4) as *mut i32) = 13; // tmAscent
    *(tm.as_mut_ptr().add(8) as *mut i32) = 3; // tmDescent
    *(tm.as_mut_ptr().add(20) as *mut i32) = 8; // tmAveCharWidth
    *(tm.as_mut_ptr().add(24) as *mut i32) = 16; // tmMaxCharWidth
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
    0xFFFF_FFFF // GDI_ERROR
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
        *(lpgm as *mut u32).add(0) = 12; // gmBlackBoxX
        *(lpgm as *mut u32).add(1) = 16; // gmBlackBoxY
        *(lpgm as *mut i16).add(8) = 12; // gmCellIncX
    }
    0xFFFF_FFFF // GDI_ERROR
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
        b"CommandLineToArgvW" => fn_addr(CommandLineToArgvW as *const ()),
        b"DragAcceptFiles" => fn_addr(DragAcceptFiles as *const ()),
        b"DragQueryFileW" => fn_addr(DragQueryFileW as *const ()),
        b"DragFinish" => fn_addr(DragFinish as *const ()),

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
        b"SetupDiOpenDevRegKey" => fn_addr(SetupDiOpenDevRegKey as *const ()),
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
        _ => 0,
    }
}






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
