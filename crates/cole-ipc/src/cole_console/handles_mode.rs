//! KERNEL32 — consola, debug y versión (bloque 7).

use crate::types::set_last_error;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

unsafe extern "C" {
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn isatty(fd: i32) -> i32;
    fn tcgetattr(fd: i32, t: *mut Termios) -> i32;
    fn getenv(name: *const u8) -> *const u8;
    fn uname(buf: *mut UtsName) -> i32;
}

#[repr(C)]
struct Termios {
    data: [u8; 60],
}

#[repr(C)]
struct UtsName {
    sysname: [u8; 65],
    nodename: [u8; 65],
    release: [u8; 65],
    version: [u8; 65],
    machine: [u8; 65],
    domain: [u8; 65],
}

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_HANDLE: u32 = 6;

static ERROR_MODE: AtomicU32 = AtomicU32::new(0);
static CONSOLE_MODE_IN: AtomicU32 = AtomicU32::new(0x1F); // ENABLE_PROCESSED_INPUT | LINE | ECHO …
static CONSOLE_MODE_OUT: AtomicU32 = AtomicU32::new(0x3); // PROCESSED | WRAP

fn std_fd_from_handle(h: *mut c_void) -> Option<i32> {
    if h.is_null() || (h as isize) == -1 {
        return None;
    }
    let v = h as isize;
    match v {
        -10 => Some(0), // STD_INPUT
        -11 => Some(1), // STD_OUTPUT
        -12 => Some(2), // STD_ERROR
        0..=2 => Some(v as i32),
        _ => {
            if let Some(fd) = unsafe { crate::cole_fs::handle_fd(h as crate::types::ColeHandle) } {
                Some(fd)
            } else if (h as usize) >= 0x10000 && (h as usize) < 0x10000 + 65536 {
                Some(((h as usize) - 0x10000) as i32)
            } else {
                None
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Consola
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleCP() -> u32 {
    crate::log::cole_trace_api("GetConsoleCP");
    65001 // UTF-8
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleOutputCP() -> u32 {
    crate::log::cole_trace_api("GetConsoleOutputCP");
    65001
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleCP(_cp: u32) -> i32 {
    crate::log::cole_trace_api("SetConsoleCP");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleOutputCP(_cp: u32) -> i32 {
    crate::log::cole_trace_api("SetConsoleOutputCP");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleMode(h: *mut c_void, mode: *mut u32) -> i32 {
    crate::log::cole_trace_api("GetConsoleMode");
    if mode.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(fd) = std_fd_from_handle(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if isatty(fd) == 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    *mode = if fd == 0 {
        CONSOLE_MODE_IN.load(Ordering::Relaxed)
    } else {
        CONSOLE_MODE_OUT.load(Ordering::Relaxed)
    };
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleMode(h: *mut c_void, mode: u32) -> i32 {
    crate::log::cole_trace_api("SetConsoleMode");
    let Some(fd) = std_fd_from_handle(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd == 0 {
        CONSOLE_MODE_IN.store(mode, Ordering::Relaxed);
    } else {
        CONSOLE_MODE_OUT.store(mode, Ordering::Relaxed);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleWindow() -> *mut c_void {
    crate::log::cole_trace_api("GetConsoleWindow");
    // Sin HWND real: null
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleTitleW(buf: *mut u16, size: u32) -> u32 {
    crate::log::cole_trace_api("GetConsoleTitleW");
    if buf.is_null() || size == 0 {
        return 0;
    }
    let title: &[u8] = b"Coletitas";
    let n = title.len().min(size as usize - 1);
    for i in 0..n {
        *buf.add(i) = title[i] as u16;
    }
    *buf.add(n) = 0;
    n as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleTitleW(title: *const u16) -> i32 {
    crate::log::cole_trace_api("SetConsoleTitleW");
    let _ = title;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WriteConsoleW(
    h: *mut c_void,
    buffer: *const u16,
    nchars: u32,
    written: *mut u32,
    _reserved: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("WriteConsoleW");
    let Some(fd) = std_fd_from_handle(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd == 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if buffer.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut utf8 = [0u8; 4096];
    let mut i = 0usize;
    let n = nchars as usize;
    while i < n {
        let mut o = 0usize;
        while i < n && o + 4 < utf8.len() {
            let w = *buffer.add(i);
            i += 1;
            if w < 0x80 {
                utf8[o] = w as u8;
                o += 1;
            } else if w < 0x800 {
                utf8[o] = 0xC0 | ((w >> 6) as u8);
                utf8[o + 1] = 0x80 | ((w & 0x3F) as u8);
                o += 2;
            } else if (0xD800..=0xDBFF).contains(&w) && i < n {
                let w2 = *buffer.add(i);
                if (0xDC00..=0xDFFF).contains(&w2) {
                    i += 1;
                    let cp = 0x10000 + (((w as u32 & 0x3FF) << 10) | (w2 as u32 & 0x3FF));
                    utf8[o] = 0xF0 | ((cp >> 18) as u8);
                    utf8[o + 1] = 0x80 | (((cp >> 12) & 0x3F) as u8);
                    utf8[o + 2] = 0x80 | (((cp >> 6) & 0x3F) as u8);
                    utf8[o + 3] = 0x80 | ((cp & 0x3F) as u8);
                    o += 4;
                } else {
                    utf8[o] = 0xE0 | ((w >> 12) as u8);
                    utf8[o + 1] = 0x80 | (((w >> 6) & 0x3F) as u8);
                    utf8[o + 2] = 0x80 | ((w & 0x3F) as u8);
                    o += 3;
                }
            } else {
                utf8[o] = 0xE0 | ((w >> 12) as u8);
                utf8[o + 1] = 0x80 | (((w >> 6) & 0x3F) as u8);
                utf8[o + 2] = 0x80 | ((w & 0x3F) as u8);
                o += 3;
            }
        }
        if o > 0 {
            let _ = write(fd, utf8.as_ptr(), o);
        }
    }
    if !written.is_null() {
        *written = nchars;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WriteConsoleA(
    h: *mut c_void,
    buffer: *const u8,
    nchars: u32,
    written: *mut u32,
    _reserved: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("WriteConsoleA");
    let Some(fd) = std_fd_from_handle(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if buffer.is_null() {
        return 0;
    }
    let r = write(fd, buffer, nchars as usize);
    if !written.is_null() {
        *written = if r > 0 { r as u32 } else { 0 };
    }
    if r < 0 {
        0
    } else {
        1
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReadConsoleW(
    h: *mut c_void,
    buffer: *mut u16,
    nchars: u32,
    read_count: *mut u32,
    _input_control: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("ReadConsoleW");
    let Some(fd) = std_fd_from_handle(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd != 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if buffer.is_null() || nchars == 0 {
        return 0;
    }
    let mut tmp = [0u8; 2048];
    let want = (nchars as usize).min(tmp.len());
    let r = read(fd, tmp.as_mut_ptr(), want);
    if r <= 0 {
        if !read_count.is_null() {
            *read_count = 0;
        }
        return if r == 0 { 1 } else { 0 };
    }
    let n = r as usize;
    for i in 0..n {
        *buffer.add(i) = tmp[i] as u16;
    }
    if !read_count.is_null() {
        *read_count = n as u32;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlushConsoleInputBuffer(h: *mut c_void) -> i32 {
    crate::log::cole_trace_api("FlushConsoleInputBuffer");
    let _ = h;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetStdHandle(nstd: u32) -> *mut c_void {
    crate::log::cole_trace_api("GetStdHandle");
    // STD_INPUT_HANDLE=-10, OUTPUT=-11, ERROR=-12 as unsigned
    match nstd {
        0xFFFF_FFF6 => (-10isize) as *mut c_void, // -10
        0xFFFF_FFF5 => (-11isize) as *mut c_void,
        0xFFFF_FFF4 => (-12isize) as *mut c_void,
        _ => ptr::null_mut(),
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetStdHandle(nstd: u32, h: *mut c_void) -> i32 {
    crate::log::cole_trace_api("SetStdHandle");
    let _ = (nstd, h);
    1
}
}

// ---------------------------------------------------------------------------
// Debug
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OutputDebugStringA(s: *const u8) {
    crate::log::cole_trace_api("OutputDebugStringA");
    if s.is_null() {
        return;
    }
    let mut n = 0usize;
    while *s.add(n) != 0 && n < 4096 {
        n += 1;
    }
    let _ = write(2, s, n);
    let _ = write(2, b"\n".as_ptr(), 1);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OutputDebugStringW(s: *const u16) {
    crate::log::cole_trace_api("OutputDebugStringW");
    if s.is_null() {
        return;
    }
    let mut utf8 = [0u8; 4096];
    let mut i = 0usize;
    let mut o = 0usize;
    while o + 4 < utf8.len() {
        let w = *s.add(i);
        if w == 0 {
            break;
        }
        i += 1;
        if w < 0x80 {
            utf8[o] = w as u8;
            o += 1;
        } else if w < 0x800 {
            utf8[o] = 0xC0 | ((w >> 6) as u8);
            utf8[o + 1] = 0x80 | ((w & 0x3F) as u8);
            o += 2;
        } else {
            utf8[o] = 0xE0 | ((w >> 12) as u8);
            utf8[o + 1] = 0x80 | (((w >> 6) & 0x3F) as u8);
            utf8[o + 2] = 0x80 | ((w & 0x3F) as u8);
            o += 3;
        }
    }
    let _ = write(2, utf8.as_ptr(), o);
    let _ = write(2, b"\n".as_ptr(), 1);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DebugBreak() {
    crate::log::cole_trace_api("DebugBreak");
    // SIGTRAP
    unsafe extern "C" {
        fn raise(sig: i32) -> i32;
    }
    const SIGTRAP: i32 = 5;
    let _ = raise(SIGTRAP);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsDebuggerPresent() -> i32 {
    crate::log::cole_trace_api("IsDebuggerPresent");
    // TracerPid in /proc/self/status
    let fd = {
        unsafe extern "C" {
            fn open(path: *const u8, flags: i32, mode: u32) -> i32;
            fn close(fd: i32) -> i32;
        }
        open(b"/proc/self/status\0".as_ptr(), 0, 0)
    };
    if fd < 0 {
        return 0;
    }
    let mut buf = [0u8; 4096];
    let n = read(fd, buf.as_mut_ptr(), buf.len());
    unsafe extern "C" {
        fn close(fd: i32) -> i32;
    }
    close(fd);
    if n <= 0 {
        return 0;
    }
    // look for TracerPid:\t<non-zero>
    let text = core::str::from_utf8(&buf[..n as usize]).unwrap_or("");
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            let v = rest.trim().parse::<i32>().unwrap_or(0);
            return if v != 0 { 1 } else { 0 };
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CheckRemoteDebuggerPresent(
    _process: *mut c_void,
    present: *mut i32,
) -> i32 {
    crate::log::cole_trace_api("CheckRemoteDebuggerPresent");
    if present.is_null() {
        return 0;
    }
    *present = IsDebuggerPresent();
    1
}
}

// ---------------------------------------------------------------------------
// Error mode
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetErrorMode(mode: u32) -> u32 {
    crate::log::cole_trace_api("SetErrorMode");
    ERROR_MODE.swap(mode, Ordering::AcqRel)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetErrorMode() -> u32 {
    crate::log::cole_trace_api("GetErrorMode");
    ERROR_MODE.load(Ordering::Relaxed)
}
}

// ---------------------------------------------------------------------------
// Version
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct OsVersionInfoW {
    pub size: u32,
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub platform_id: u32,
    pub csd: [u16; 128],
}

#[repr(C)]
pub struct OsVersionInfoExW {
    pub size: u32,
    pub major: u32,
    pub minor: u32,
    pub build: u32,
    pub platform_id: u32,
    pub csd: [u16; 128],
    pub service_pack_major: u16,
    pub service_pack_minor: u16,
    pub suite_mask: u16,
    pub product_type: u8,
    pub reserved: u8,
}

// Reportamos Windows 10 (10.0.19041) como baseline compatible.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVersion() -> u32 {
    crate::log::cole_trace_api("GetVersion");
    // low: major|minor, high: build — classic GetVersion packing
    // 0x0000000A | (0 << 8) with build in high — simplified
    0x1E00000A // major 10, minor 0, roughly
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVersionExW(info: *mut OsVersionInfoW) -> i32 {
    crate::log::cole_trace_api("GetVersionExW");
    if info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let size = (*info).size;
    ptr::write_bytes(info as *mut u8, 0, size as usize);
    (*info).size = size;
    (*info).major = 10;
    (*info).minor = 0;
    (*info).build = 19041;
    (*info).platform_id = 2; // VER_PLATFORM_WIN32_NT
    let csd = b"Service Pack 0";
    for (i, &c) in csd.iter().enumerate() {
        if i < 127 {
            (*info).csd[i] = c as u16;
        }
    }
    if size >= core::mem::size_of::<OsVersionInfoExW>() as u32 {
        let ex = info as *mut OsVersionInfoExW;
        (*ex).service_pack_major = 0;
        (*ex).service_pack_minor = 0;
        (*ex).suite_mask = 0;
        (*ex).product_type = 1; // VER_NT_WORKSTATION
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVersionExA(info: *mut c_void) -> i32 {
    crate::log::cole_trace_api("GetVersionExA");
    // Treat as ExW-sized zero + fill major fields via W path using temp
    if info.is_null() {
        return 0;
    }
    let mut tmp = core::mem::zeroed::<OsVersionInfoExW>();
    tmp.size = core::mem::size_of::<OsVersionInfoExW>() as u32;
    GetVersionExW(&mut tmp as *mut _ as *mut OsVersionInfoW);
    // ANSI struct: same numbers, CSD as char
    #[repr(C)]
    struct OsA {
        size: u32,
        major: u32,
        minor: u32,
        build: u32,
        platform_id: u32,
        csd: [u8; 128],
    }
    let a = info as *mut OsA;
    let sz = (*a).size;
    (*a).major = tmp.major;
    (*a).minor = tmp.minor;
    (*a).build = tmp.build;
    (*a).platform_id = tmp.platform_id;
    for i in 0..128 {
        (*a).csd[i] = tmp.csd[i] as u8;
    }
    (*a).size = sz;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VerSetConditionMask(mask: u64, type_mask: u32, condition: u8) -> u64 {
    crate::log::cole_trace_api("VerSetConditionMask");
    let shift = (type_mask.trailing_zeros().min(7)) * 3;
    let mut m = mask;
    m &= !(0x7u64 << shift);
    m |= ((condition as u64) & 7) << shift;
    m
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VerifyVersionInfoW(
    _info: *mut OsVersionInfoExW,
    _type_mask: u32,
    _condition_mask: u64,
) -> i32 {
    crate::log::cole_trace_api("VerifyVersionInfoW");
    // Aceptamos comprobaciones típicas de Win10+
    1
}
}

// ---------------------------------------------------------------------------
// FormatMessageW (subset)
// ---------------------------------------------------------------------------

const FORMAT_MESSAGE_ALLOCATE_BUFFER: u32 = 0x0000_0100;
const FORMAT_MESSAGE_FROM_STRING: u32 = 0x0000_0400;
const FORMAT_MESSAGE_FROM_SYSTEM: u32 = 0x0000_1000;
const FORMAT_MESSAGE_IGNORE_INSERTS: u32 = 0x0000_0200;

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FormatMessageW(
    flags: u32,
    source: *const c_void,
    message_id: u32,
    _language_id: u32,
    buffer: *mut u16,
    size: u32,
    _args: *mut c_void,
) -> u32 {
    crate::log::cole_trace_api("FormatMessageW");
    let mut text = [0u8; 256];
    let msg: &[u8] = if flags & FORMAT_MESSAGE_FROM_STRING != 0 && !source.is_null() {
        // source is LPCWSTR
        let mut o = 0usize;
        let s = source as *const u16;
        while o + 1 < text.len() {
            let w = *s.add(o);
            if w == 0 {
                break;
            }
            text[o] = if w < 128 { w as u8 } else { b'?' };
            o += 1;
        }
        &text[..o]
    } else if flags & FORMAT_MESSAGE_FROM_SYSTEM != 0 {
        match message_id {
            0 => b"The operation completed successfully.",
            2 => b"The system cannot find the file specified.",
            5 => b"Access is denied.",
            6 => b"The handle is invalid.",
            8 => b"Not enough memory resources are available.",
            87 => b"The parameter is incorrect.",
            122 => b"The data area passed to a system call is too small.",
            126 => b"The specified module could not be found.",
            127 => b"The specified procedure could not be found.",
            1460 => b"This operation returned because the timeout period expired.",
            _ => {
                // "Error <id>"
                let mut i = 0usize;
                for &c in b"Error " {
                    text[i] = c;
                    i += 1;
                }
                let mut id = message_id;
                let mut digs = [0u8; 10];
                let mut d = 0usize;
                if id == 0 {
                    digs[0] = b'0';
                    d = 1;
                } else {
                    while id > 0 && d < 10 {
                        digs[d] = b'0' + (id % 10) as u8;
                        id /= 10;
                        d += 1;
                    }
                }
                while d > 0 {
                    d -= 1;
                    text[i] = digs[d];
                    i += 1;
                }
                &text[..i]
            }
        }
    } else {
        b""
    };

    let need = msg.len() + 1;
    if flags & FORMAT_MESSAGE_ALLOCATE_BUFFER != 0 {
        // buffer is pointer to pointer
        let out_ptr = buffer as *mut *mut u16;
        unsafe extern "C" {
            fn malloc(n: usize) -> *mut c_void;
        }
        let p = malloc(need * 2) as *mut u16;
        if p.is_null() {
            return 0;
        }
        for i in 0..msg.len() {
            *p.add(i) = msg[i] as u16;
        }
        *p.add(msg.len()) = 0;
        *out_ptr = p;
        return msg.len() as u32;
    }
    if buffer.is_null() || size == 0 {
        return 0;
    }
    let n = msg.len().min(size as usize - 1);
    for i in 0..n {
        *buffer.add(i) = msg[i] as u16;
    }
    *buffer.add(n) = 0;
    let _ = FORMAT_MESSAGE_IGNORE_INSERTS;
    n as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FormatMessageA(
    flags: u32,
    source: *const c_void,
    message_id: u32,
    language_id: u32,
    buffer: *mut u8,
    size: u32,
    args: *mut c_void,
) -> u32 {
    crate::log::cole_trace_api("FormatMessageA");
    let mut tmp = [0u16; 256];
    let n = FormatMessageW(
        flags & !FORMAT_MESSAGE_ALLOCATE_BUFFER,
        source,
        message_id,
        language_id,
        tmp.as_mut_ptr(),
        256,
        args,
    );
    if buffer.is_null() || size == 0 {
        return 0;
    }
    let n = n.min(size - 1) as usize;
    for i in 0..n {
        *buffer.add(i) = tmp[i] as u8;
    }
    *buffer.add(n) = 0;
    n as u32
}
}


// ---------------------------------------------------------------------------
// Consola extra + excepciones (símbolos pendientes Win32/PE)
// ---------------------------------------------------------------------------

type CtrlHandler = cole_sys::cole_winapi_ty!(unsafe fn(u32) -> i32);
static CTRL_HANDLER: AtomicUsize = AtomicUsize::new(0);
static UEF: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    fn signal(sig: i32, handler: usize) -> usize;
}

const SIGINT: i32 = 2;
const CTRL_C_EVENT: u32 = 0;

unsafe extern "C" fn posix_sigint(_sig: i32) {
    let h = CTRL_HANDLER.load(Ordering::Acquire);
    if h != 0 {
        let f: CtrlHandler = core::mem::transmute(h);
        let _ = f(CTRL_C_EVENT);
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleCtrlHandler(handler: usize, add: i32) -> i32 {
    crate::log::cole_trace_api("SetConsoleCtrlHandler");
    if add != 0 {
        CTRL_HANDLER.store(handler, Ordering::Release);
        // instalar SIGINT
        signal(SIGINT, posix_sigint as *const () as usize);
    } else {
        CTRL_HANDLER.store(0, Ordering::Release);
    }
    1
}
}

// ATTACH_PARENT_PROCESS = 0xFFFFFFFF
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AttachConsole(process_id: u32) -> i32 {
    crate::log::cole_trace_api("AttachConsole");
    let _ = process_id;
    // Si hay TTY en stdin/stdout, considerar "attached"
    if isatty(0) != 0 || isatty(1) != 0 {
        1
    } else {
        set_last_error(ERROR_INVALID_HANDLE);
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AllocConsole() -> i32 {
    crate::log::cole_trace_api("AllocConsole");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeConsole() -> i32 {
    crate::log::cole_trace_api("FreeConsole");
    1
}
}

/// INPUT_RECORD KEY_EVENT
#[repr(C)]
pub struct KeyEventRecord {
    key_down: i32,
    repeat_count: u16,
    virtual_key: u16,
    virtual_scan: u16,
    uchar: u16,
    control_key_state: u32,
}

#[repr(C)]
pub struct InputRecord {
    event_type: u16,
    _pad: u16,
    key: KeyEventRecord,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReadConsoleInputW(
    h: *mut c_void,
    buffer: *mut c_void,
    length: u32,
    nread: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("ReadConsoleInputW");
    if buffer.is_null() || length == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(fd) = std_fd_from_handle(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd != 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    let mut ch = 0u8;
    let r = read(fd, &mut ch, 1);
    if r <= 0 {
        if !nread.is_null() {
            *nread = 0;
        }
        return if r == 0 { 1 } else { 0 };
    }
    let rec = buffer as *mut InputRecord;
    ptr::write_bytes(rec as *mut u8, 0, core::mem::size_of::<InputRecord>());
    (*rec).event_type = 1; // KEY_EVENT
    (*rec).key.key_down = 1;
    (*rec).key.repeat_count = 1;
    (*rec).key.virtual_key = ch as u16;
    (*rec).key.uchar = ch as u16;
    if !nread.is_null() {
        *nread = 1;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PeekConsoleInputW(
    h: *mut c_void,
    buffer: *mut c_void,
    length: u32,
    nread: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("PeekConsoleInputW");
    let Some(fd) = std_fd_from_handle(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd != 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    let _ = (buffer, length);
    if !nread.is_null() {
        *nread = 0;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetUnhandledExceptionFilter(filter: usize) -> usize {
    crate::log::cole_trace_api("SetUnhandledExceptionFilter");
    UEF.swap(filter, Ordering::AcqRel)
}
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ExceptionRecord {
    pub code: u32,
    pub flags: u32,
    pub record: *mut ExceptionRecord,
    pub address: *mut c_void,
    pub nparams: u32,
    pub _pad: u32,
    pub info: [usize; 15],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ExceptionPointers {
    pub record: *mut ExceptionRecord,
    pub context: *mut c_void,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct DispatcherContext {
    pub ControlPc: u64,
    pub ImageBase: u64,
    pub FunctionEntry: *mut c_void,
    pub EstablisherFrame: u64,
    pub TargetIp: u64,
    pub ContextRecord: *mut crate::gnu_bridge::ContextX64,
    pub LanguageHandler: *mut c_void,
    pub HandlerData: *mut c_void,
    pub HistoryTable: *mut c_void,
    pub ScopeIndex: u32,
    pub Fill0: u32,
}

type VectoredHandler = cole_sys::cole_winapi_ty!(unsafe fn(*mut ExceptionPointers) -> i32);

const MAX_VEH: usize = 32;
static VEH_HANDLERS: crate::SyncCell<[usize; MAX_VEH]> = crate::SyncCell::new([0usize; MAX_VEH]);
static VCH_HANDLERS: crate::SyncCell<[usize; MAX_VEH]> = crate::SyncCell::new([0usize; MAX_VEH]);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AddVectoredExceptionHandler(
    first: u32,
    handler: usize,
) -> *mut c_void {
    crate::log::cole_trace_api("AddVectoredExceptionHandler");
    if handler == 0 {
        return ptr::null_mut();
    }
    let arr = &mut *VEH_HANDLERS.get();
    if first != 0 {
        for i in (1..MAX_VEH).rev() {
            arr[i] = arr[i - 1];
        }
        arr[0] = handler;
        return handler as *mut c_void;
    }
    for i in 0..MAX_VEH {
        if arr[i] == 0 {
            arr[i] = handler;
            return handler as *mut c_void;
        }
    }
    handler as *mut c_void
}
}
