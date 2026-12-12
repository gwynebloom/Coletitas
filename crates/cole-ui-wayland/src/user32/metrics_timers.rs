// Fase C — monitores / display / SystemParametersInfo
// =============================================================================

const MONITOR_DEFAULTTONULL: u32 = 0;
const MONITOR_DEFAULTTOPRIMARY: u32 = 1;
const MONITOR_DEFAULTTONEAREST: u32 = 2;

/// Un monitor lógico (hasta que wl_output rellene varios).
#[derive(Copy, Clone)]
struct MonitorInfo {
    used: bool,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    primary: bool,
    name: [u8; 32],
}

const MAX_MON: usize = 8;
static MONITORS: SyncCell<[MonitorInfo; MAX_MON]> = SyncCell::new([
    MonitorInfo {
        used: true,
        x: 0,
        y: 0,
        w: 1920,
        h: 1080,
        primary: true,
        name: [0; 32],
    },
    MonitorInfo { used: false, x: 0, y: 0, w: 0, h: 0, primary: false, name: [0; 32] },
    MonitorInfo { used: false, x: 0, y: 0, w: 0, h: 0, primary: false, name: [0; 32] },
    MonitorInfo { used: false, x: 0, y: 0, w: 0, h: 0, primary: false, name: [0; 32] },
    MonitorInfo { used: false, x: 0, y: 0, w: 0, h: 0, primary: false, name: [0; 32] },
    MonitorInfo { used: false, x: 0, y: 0, w: 0, h: 0, primary: false, name: [0; 32] },
    MonitorInfo { used: false, x: 0, y: 0, w: 0, h: 0, primary: false, name: [0; 32] },
    MonitorInfo { used: false, x: 0, y: 0, w: 0, h: 0, primary: false, name: [0; 32] },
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

fn ensure_monitor_names() {
    unsafe {
        let m = &mut *MONITORS.get();
        if m[0].used && m[0].name[0] == 0 {
            let s = b"\\\\.\\DISPLAY1";
            m[0].name[..s.len()].copy_from_slice(s);
        }
    }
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
    (*info).rc_monitor = Rect {
        left: m.x,
        top: m.y,
        right: m.x + m.w,
        bottom: m.y + m.h,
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
    (*info).rc_monitor = Rect {
        left: m.x,
        top: m.y,
        right: m.x + m.w,
        bottom: m.y + m.h,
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
    let (x, y) = if let Some(i) = hwnd_idx(hwnd) {
        let w = &(*WINDOWS.get())[i];
        (w.x + w.w / 2, w.y + w.h / 2)
    } else {
        (0, 0)
    };
    let i = monitor_from_point(x, y);
    if flags == MONITOR_DEFAULTTONULL && hwnd_idx(hwnd).is_none() {
        return ptr::null_mut();
    }
    let _ = MONITOR_DEFAULTTOPRIMARY;
    let _ = MONITOR_DEFAULTTONEAREST;
    hmon_of(i)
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

fn fill_devmode_w(dm: *mut DevModeW, mode_num: u32) -> i32 {
    if dm.is_null() {
        return 0;
    }
    let m = unsafe { &(*MONITORS.get())[primary_mon()] };
    let (w, h) = match mode_num {
        0xFFFFFFFF | 0xFFFFFFFE | 0 => (m.w as u32, m.h as u32),
        1 => (1920, 1080),
        2 => (1600, 900),
        3 => (1366, 768),
        4 => (1280, 720),
        5 => (1024, 768),
        _ => return 0,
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
        (*dm).display_frequency = ((MONITOR_REFRESH_MHZ.load(Ordering::Relaxed) + 500) / 1000).max(60);
        let name = b"\\\\.\\DISPLAY1";
        for i in 0..name.len().min(31) {
            (*dm).device_name[i] = name[i] as u16;
        }
    }
    1
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumDisplaySettingsW(
    _device: *const u16,
    mode_num: u32,
    dm: *mut DevModeW,
) -> i32 {
    crate::log::stat_tick(1);
    crate::log::cole_log("[trace-ui] -> ", "EnumDisplaySettingsW");
    fill_devmode_w(dm, mode_num)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumDisplaySettingsA(
    _device: *const u8,
    mode_num: u32,
    dm: *mut DevModeA,
) -> i32 {
    if dm.is_null() {
        return 0;
    }
    if mode_num != 0 && mode_num != 0xFFFFFFFF {
        return 0;
    }
    let m = &(*MONITORS.get())[primary_mon()];
    core::ptr::write_bytes(dm as *mut u8, 0, core::mem::size_of::<DevModeA>());
    (*dm).size = core::mem::size_of::<DevModeA>() as u16;
    (*dm).fields = 0x5C0000;
    (*dm).bits_per_pel = 32;
    (*dm).pels_width = m.w as u32;
    (*dm).pels_height = m.h as u32;
    (*dm).display_frequency = ((MONITOR_REFRESH_MHZ.load(Ordering::Relaxed) + 500) / 1000).max(60);
    let name = b"\\\\.\\DISPLAY1";
    for i in 0..name.len().min(31) {
        (*dm).device_name[i] = name[i];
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
    if info.is_null() || dev_num != 0 {
        return 0;
    }
    core::ptr::write_bytes(info as *mut u8, 0, core::mem::size_of::<DisplayDeviceW>());
    (*info).cb = core::mem::size_of::<DisplayDeviceW>() as u32;
    let is_monitor_query = !device.is_null() && *device != 0;
    let n: &[u8] = if is_monitor_query {
        b"\\\\.\\DISPLAY1\\Monitor0"
    } else {
        b"\\\\.\\DISPLAY1"
    };
    for i in 0..n.len().min(31) {
        (*info).device_name[i] = n[i] as u16;
    }
    let s: &[u8] = if is_monitor_query {
        b"Generic PnP Monitor"
    } else {
        b"Cole Virtual Display"
    };
    for i in 0..s.len().min(127) {
        (*info).device_string[i] = s[i] as u16;
    }
    (*info).state_flags = if is_monitor_query { 0x1 | 0x2 } else { 0x1 | 0x4 | 0x5 };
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
    if info.is_null() || dev_num != 0 {
        return 0;
    }
    core::ptr::write_bytes(info as *mut u8, 0, core::mem::size_of::<DisplayDeviceA>());
    (*info).cb = core::mem::size_of::<DisplayDeviceA>() as u32;
    let is_monitor_query = !device.is_null() && *device != 0;
    let n: &[u8] = if is_monitor_query {
        b"\\\\.\\DISPLAY1\\Monitor0"
    } else {
        b"\\\\.\\DISPLAY1"
    };
    for i in 0..n.len().min(31) {
        (*info).device_name[i] = n[i];
    }
    let s: &[u8] = if is_monitor_query {
        b"Generic PnP Monitor"
    } else {
        b"Cole Virtual Display"
    };
    for i in 0..s.len().min(127) {
        (*info).device_string[i] = s[i];
    }
    (*info).state_flags = if is_monitor_query { 0x1 | 0x2 } else { 0x1 | 0x4 | 0x5 };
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
    let show = if w.visible { 1u32 } else { 0u32 };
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
    unsafe extern "C" {
        fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    }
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
    unsafe extern "C" {
        fn clock_gettime(clk: i32, ts: *mut i64) -> i32;
    }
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
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetRawInputDeviceList(
    list: *mut c_void,
    num: *mut u32,
    size: u32,
) -> u32 {
    if num.is_null() {
        return 0xFFFFFFFF;
    }
    // RAWINPUTDEVICELIST en x64: { HANDLE hDevice (8 bytes); DWORD dwType (4 bytes); _pad (4 bytes) } = 16 bytes
    if list.is_null() {
        *num = 2;
        return 0;
    }
    if *num < 2 || size < 16 {
        *num = 2;
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0xFFFFFFFF;
    }
    let p = list as *mut u8;
    // Device 0: Mouse (hDevice = 0x10001, dwType = 0 RIM_TYPEMOUSE)
    core::ptr::write_unaligned(p as *mut usize, 0x10001usize);
    core::ptr::write_unaligned(p.add(8) as *mut u32, 0u32);
    core::ptr::write_unaligned(p.add(12) as *mut u32, 0u32);
    // Device 1: Keyboard (hDevice = 0x10002, dwType = 1 RIM_TYPEKEYBOARD)
    let p1 = p.add(size as usize);
    core::ptr::write_unaligned(p1 as *mut usize, 0x10002usize);
    core::ptr::write_unaligned(p1.add(8) as *mut u32, 1u32);
    core::ptr::write_unaligned(p1.add(12) as *mut u32, 0u32);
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
    if !devs.is_null() && num > 0 && size >= 16 {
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
    _devs: *mut c_void,
    num: *mut u32,
    _size: u32,
) -> u32 {
    if !num.is_null() {
        *num = 0;
    }
    0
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
    _data: *mut c_void,
    size: *mut u32,
    _size_header: u32,
) -> u32 {
    DIAG_RAWB_N.fetch_add(1, Ordering::Relaxed);
    diag_input_tick();
    cole_ui_pump();
    if !size.is_null() {
        *size = 0;
    }
    0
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
    unsafe extern "C" {
        fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void;
        fn usleep(us: u32) -> i32;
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
