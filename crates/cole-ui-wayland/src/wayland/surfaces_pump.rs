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
static POINTER_CSD_WIN: AtomicUsize = AtomicUsize::new(0);
static CSD_PTR_X: AtomicI32 = AtomicI32::new(0);
static CSD_PTR_Y: AtomicI32 = AtomicI32::new(0);
static LAST_PTR_SERIAL: AtomicU32 = AtomicU32::new(0);
const CSD_TITLE_H: i32 = 30;
static WIN_SURF_W: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
static WIN_SURF_H: [AtomicI32; MAX_HWND] = [const { AtomicI32::new(0) }; MAX_HWND];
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
    unsafe extern "C" {
        fn write(fd: i32, buf: *const u8, count: usize) -> isize;
    }
    let _ = write(2, line.as_ptr(), line.len());
}

unsafe fn diag_input_tick() {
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
    unsafe extern "C" {
        fn write(fd: i32, buf: *const u8, count: usize) -> isize;
    }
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

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
}

/// Bombea el socket de Wayland: prepare_read → poll → read_events → dispatch_pending.
/// Sin esto los eventos (configure, foco, input, ping) nunca salen del socket.
static WL_PUMP_LOCK: AtomicU32 = AtomicU32::new(0);

unsafe fn wl_pump(d: *mut WlDisplay, timeout_ms: i32) {
    if d.is_null() {
        return;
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
    unsafe extern "C" {
        fn memfd_create(name: *const u8, flags: u32) -> i32;
        fn ftruncate(fd: i32, len: i64) -> i32;
        fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn close(fd: i32) -> i32;
    }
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
        let pool = wl_proxy_marshal_constructor(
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
        let buf = wl_proxy_marshal_constructor(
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
        wl_proxy_marshal(pool, 1); // wl_shm_pool.destroy
        wl_proxy_destroy(pool);
        if buf.is_null() {
            return;
        }
        wl_proxy_marshal(surf, 1, buf, 0i32, 0i32); // attach
        wl_proxy_marshal(surf, 2, 0i32, 0i32, w, h); // damage
        wl_proxy_marshal(surf, 6); // commit
        let old = SHM_BUF[win_idx].swap(buf as usize, Ordering::AcqRel);
        if old != 0 {
            wl_proxy_marshal(old as *mut c_void, 0); // wl_buffer.destroy
            wl_proxy_destroy(old as *mut c_void);
        }
    }
}

/// app_id del toplevel: $COLETITAS_APP_ID, o el nombre del .exe (sin extensión) tomado de
/// /proc/self/cmdline, o "coletitas". El compositor lo usa para elegir el .desktop/ícono.
fn app_id_cstr() -> [u8; 96] {
    unsafe extern "C" {
        fn getenv(n: *const u8) -> *const u8;
        fn open(p: *const u8, flags: i32, mode: u32) -> i32;
        fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
        fn close(fd: i32) -> i32;
    }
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
    wl_proxy_marshal(wm_base, 3, serial);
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
