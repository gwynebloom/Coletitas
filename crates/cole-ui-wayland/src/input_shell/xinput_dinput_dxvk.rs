cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCurrentInputMessageSource(out_src: *mut u32) -> i32 {
    if !out_src.is_null() {
        *out_src.add(0) = 4; // IMDT_MOUSE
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
    unsafe extern "C" {
        fn open(path: *const u8, flags: i32, ...) -> i32;
        fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
        fn __errno_location() -> *mut i32;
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
        fd = open(path.as_ptr(), 0o4000 /* O_RDONLY | O_NONBLOCK */);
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

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPointerInfo(_pointer_id: u32, _info: *mut c_void) -> i32 {
    0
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
    unsafe extern "C" {
        fn mkdir(path: *const u8, mode: u32) -> i32;
    }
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
