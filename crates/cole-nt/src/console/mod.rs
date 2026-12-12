//! KERNEL32 — consola, debug y versión (bloque 7).

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use cole_sys::types::set_last_error;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};



#[repr(C)]
struct Termios {
    data: [u8; 60],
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
            if let Some(fd) = unsafe { crate::cole_fs::handle_fd(h as cole_sys::types::ColeHandle) } {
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
    cole_sys::log::cole_trace_api("GetConsoleCP");
    65001 // UTF-8
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleOutputCP() -> u32 {
    cole_sys::log::cole_trace_api("GetConsoleOutputCP");
    65001
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleCP(_cp: u32) -> i32 {
    cole_sys::log::cole_trace_api("SetConsoleCP");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleOutputCP(_cp: u32) -> i32 {
    cole_sys::log::cole_trace_api("SetConsoleOutputCP");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleMode(h: *mut c_void, mode: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("GetConsoleMode");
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
    cole_sys::log::cole_trace_api("SetConsoleMode");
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
    cole_sys::log::cole_trace_api("GetConsoleWindow");
    // Sin HWND real: null
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleTitleW(buf: *mut u16, size: u32) -> u32 {
    cole_sys::log::cole_trace_api("GetConsoleTitleW");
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
    cole_sys::log::cole_trace_api("SetConsoleTitleW");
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
    cole_sys::log::cole_trace_api("WriteConsoleW");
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
    cole_sys::log::cole_trace_api("WriteConsoleA");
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
    cole_sys::log::cole_trace_api("ReadConsoleW");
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
    cole_sys::log::cole_trace_api("FlushConsoleInputBuffer");
    let _ = h;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetStdHandle(nstd: u32) -> *mut c_void {
    cole_sys::log::cole_trace_api("GetStdHandle");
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
    cole_sys::log::cole_trace_api("SetStdHandle");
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
    cole_sys::log::cole_trace_api("OutputDebugStringA");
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
    cole_sys::log::cole_trace_api("OutputDebugStringW");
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
    cole_sys::log::cole_trace_api("DebugBreak");
    // SIGTRAP
    
    const SIGTRAP: i32 = 5;
    let _ = raise(SIGTRAP);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsDebuggerPresent() -> i32 {
    cole_sys::log::cole_trace_api("IsDebuggerPresent");
    // TracerPid in /proc/self/status
    let fd = {
        
        open(b"/proc/self/status\0".as_ptr(), 0, 0)
    };
    if fd < 0 {
        return 0;
    }
    let mut buf = [0u8; 4096];
    let n = read(fd, buf.as_mut_ptr(), buf.len());
    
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
    cole_sys::log::cole_trace_api("CheckRemoteDebuggerPresent");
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
    cole_sys::log::cole_trace_api("SetErrorMode");
    ERROR_MODE.swap(mode, Ordering::AcqRel)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetErrorMode() -> u32 {
    cole_sys::log::cole_trace_api("GetErrorMode");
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
    cole_sys::log::cole_trace_api("GetVersion");
    // low: major|minor, high: build — classic GetVersion packing
    // 0x0000000A | (0 << 8) with build in high — simplified
    0x1E00000A // major 10, minor 0, roughly
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVersionExW(info: *mut OsVersionInfoW) -> i32 {
    cole_sys::log::cole_trace_api("GetVersionExW");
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
    cole_sys::log::cole_trace_api("GetVersionExA");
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
    cole_sys::log::cole_trace_api("VerSetConditionMask");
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
    cole_sys::log::cole_trace_api("VerifyVersionInfoW");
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
    cole_sys::log::cole_trace_api("FormatMessageW");
    if cole_sys::log::trace_enabled() {
        cole_sys::log::cole_log_hex("[fmtmsg] ", "FormatMessageW id=", message_id as u64);
        cole_sys::log::cole_log_hex("[fmtmsg] ", "  flags=", flags as u64);
        #[cfg(target_arch = "x86")]
        if message_id == 0x7A {
            let mut fp: usize;
            core::arch::asm!("mov {}, ebp", out(reg) fp, options(nomem, nostack));
            for _ in 0..16usize {
                if !cole_sys::types::is_valid_user_ptr(fp) || !cole_sys::types::is_valid_user_ptr(fp + 4) {
                    break;
                }
                let next_fp = *(fp as *const u32) as usize;
                let ret = *((fp + 4) as *const u32) as usize;
                if ret >= 0x0040_0000 && ret < 0x7F00_0000 {
                    cole_sys::log::cole_log_hex("[fmtmsg]   bt_ret=", "", ret as u64);
                }
                if next_fp <= fp || next_fp.wrapping_sub(fp) > 0x40000 {
                    break;
                }
                fp = next_fp;
            }
        }
    }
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
    cole_sys::log::cole_trace_api("FormatMessageA");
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
    cole_sys::log::cole_trace_api("SetConsoleCtrlHandler");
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
    cole_sys::log::cole_trace_api("AttachConsole");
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
    cole_sys::log::cole_trace_api("AllocConsole");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeConsole() -> i32 {
    cole_sys::log::cole_trace_api("FreeConsole");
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
    cole_sys::log::cole_trace_api("ReadConsoleInputW");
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
    cole_sys::log::cole_trace_api("PeekConsoleInputW");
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
    cole_sys::log::cole_trace_api("SetUnhandledExceptionFilter");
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
    pub ContextRecord: *mut crate::k32_ntdll::ContextX64,
    pub LanguageHandler: *mut c_void,
    pub HandlerData: *mut c_void,
    pub HistoryTable: *mut c_void,
    pub ScopeIndex: u32,
    pub Fill0: u32,
}

type VectoredHandler = cole_sys::cole_winapi_ty!(unsafe fn(*mut ExceptionPointers) -> i32);

const MAX_VEH: usize = 32;
static VEH_HANDLERS: crate::SyncCell<[usize; MAX_VEH]> = SyncCell::new([0usize; MAX_VEH]);
static VCH_HANDLERS: crate::SyncCell<[usize; MAX_VEH]> = SyncCell::new([0usize; MAX_VEH]);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AddVectoredExceptionHandler(
    first: u32,
    handler: usize,
) -> *mut c_void {
    cole_sys::log::cole_trace_api("AddVectoredExceptionHandler");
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

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32 {
    cole_sys::log::cole_trace_api("RemoveVectoredExceptionHandler");
    let h = handle as usize;
    if h == 0 {
        return 0;
    }
    let arr = &mut *VEH_HANDLERS.get();
    for i in 0..MAX_VEH {
        if arr[i] == h {
            arr[i] = 0;
            return 1;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AddVectoredContinueHandler(
    first: u32,
    handler: usize,
) -> *mut c_void {
    cole_sys::log::cole_trace_api("AddVectoredContinueHandler");
    if handler == 0 {
        return ptr::null_mut();
    }
    let arr = &mut *VCH_HANDLERS.get();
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

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveVectoredContinueHandler(handle: *mut c_void) -> u32 {
    cole_sys::log::cole_trace_api("RemoveVectoredContinueHandler");
    let h = handle as usize;
    if h == 0 {
        return 0;
    }
    let arr = &mut *VCH_HANDLERS.get();
    for i in 0..MAX_VEH {
        if arr[i] == h {
            arr[i] = 0;
            return 1;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnhandledExceptionFilter(ptrs: *mut ExceptionPointers) -> i32 {
    cole_sys::log::cole_trace_api("UnhandledExceptionFilter");
    // EXCEPTION_EXECUTE_HANDLER = 1, CONTINUE_SEARCH = 0, CONTINUE_EXECUTION = -1
    let f = UEF.load(Ordering::Acquire);
    if f != 0 {
        type Filter = cole_sys::cole_winapi_ty!(unsafe fn(*mut ExceptionPointers) -> i32);
        let filter: Filter = core::mem::transmute(f);
        return filter(ptrs);
    }
    1
}
}

/// Implementación real de `RaiseException` tras capturar el `ContextX64` exacto del llamador.
const MAX_RAISE_CTX_SLOTS: usize = 64;
static RAISE_CTX_KEYS: crate::SyncCell<[usize; MAX_RAISE_CTX_SLOTS]> =
    SyncCell::new([0; MAX_RAISE_CTX_SLOTS]);
static RAISE_CTX_VALS: crate::SyncCell<[*mut crate::k32_ntdll::ContextX64; MAX_RAISE_CTX_SLOTS]> =
    SyncCell::new([core::ptr::null_mut(); MAX_RAISE_CTX_SLOTS]);

unsafe fn save_thread_raise_ctx(teb_key: usize, ctx: *const crate::k32_ntdll::ContextX64) {
    if teb_key == 0 || ctx.is_null() {
        return;
    }
    let keys = &mut *RAISE_CTX_KEYS.get();
    let vals = &mut *RAISE_CTX_VALS.get();
    for i in 0..MAX_RAISE_CTX_SLOTS {
        if keys[i] == teb_key || keys[i] == 0 {
            keys[i] = teb_key;
            if vals[i].is_null() {
                vals[i] = crate::k32_ntdll::gnu_ucrt_calloc(
                    1,
                    core::mem::size_of::<crate::k32_ntdll::ContextX64>(),
                ) as *mut crate::k32_ntdll::ContextX64;
            }
            if !vals[i].is_null() {
                *vals[i] = *ctx;
            }
            return;
        }
    }
}

unsafe fn load_thread_raise_ctx(teb_key: usize) -> Option<crate::k32_ntdll::ContextX64> {
    if teb_key == 0 {
        return None;
    }
    let keys = &*RAISE_CTX_KEYS.get();
    let vals = &*RAISE_CTX_VALS.get();
    for i in 0..MAX_RAISE_CTX_SLOTS {
        if keys[i] == teb_key && !vals[i].is_null() {
            return Some(*vals[i]);
        }
    }
    None
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn cole_raise_exception_with_ctx(
    code: u32,
    flags: u32,
    nargs: u32,
    args: *const usize,
    caller_ctx: *mut crate::k32_ntdll::ContextX64,
) {
    #[cfg(target_arch = "x86")]
    {
        let _ = caller_ctx;
        RaiseException(code, flags, nargs, args);
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
    cole_sys::log::cole_trace_api("RaiseException");

    // 1. Excepción MSVC SetThreadName (0x406D1388): asignar nombre real al hilo en Linux y continuar
    if code == 0x406D_1388 {
        if !args.is_null() && nargs >= 2 && cole_sys::types::is_valid_user_ptr(args as usize) {
            let dw_type = *args.add(0) as u32;
            let sz_name = *args.add(1) as *const u8;
            if dw_type == 0x1000 && cole_sys::types::is_valid_user_ptr(sz_name as usize) {
                let mut comm = [0u8; 16];
                let mut i = 0usize;
                while i < 15 {
                    let b = *sz_name.add(i);
                    if b == 0 {
                        break;
                    }
                    comm[i] = b;
                    i += 1;
                }
                comm[i] = 0;
                
                let _ = prctl(15 /* PR_SET_NAME */, comm.as_ptr() as usize, 0, 0, 0);
            }
        }
        return;
    }

    // 2. Excepciones informativas / depurador benignas (OutputDebugString, Breakpoint, etc.)
    if code == 0x4001_0006
        || code == 0x4001_000A
        || code == 0x8000_0003
        || code == 0x8000_0004
        || code == 0x4000_0015
        || code == 0x406D_1389
    {
        return;
    }

    let caller_rip = if !caller_ctx.is_null() {
        (*caller_ctx).rip as *mut c_void
    } else {
        RaiseException as *mut c_void
    };

    let mut rec = ExceptionRecord {
        code,
        flags,
        record: ptr::null_mut(),
        address: caller_rip,
        nparams: nargs.min(15),
        _pad: 0,
        info: [0; 15],
    };
    if !args.is_null() && cole_sys::types::is_valid_user_ptr(args as usize) {
        for i in 0..(nargs as usize).min(15) {
            rec.info[i] = *args.add(i);
        }
    }

    if caller_ctx.is_null() {
        return;
    }

    let mut ep = ExceptionPointers {
        record: &mut rec,
        context: caller_ctx as *mut c_void,
    };

    // 3. Vectored Exception Handlers (AddVectoredExceptionHandler)
    let veh = &*VEH_HANDLERS.get();
    for i in 0..MAX_VEH {
        let h = veh[i];
        if h != 0 {
            let f: VectoredHandler = core::mem::transmute(h);
            let r = f(&mut ep);
            if r == -1 {
                // EXCEPTION_CONTINUE_EXECUTION
                return;
            }
        }
    }

    // Guardar caller_ctx en tabla estática por TEB (¡NUNCA en teb+0x1700 porque ContextX64 mide 0x4D0 y pisa tls_array en teb+0x1800!)
    save_thread_raise_ctx(cole_sys::types::current_teb() as usize, caller_ctx);

    // 4. Despacho estructurado x64 por frames (.pdata / UNWIND_INFO -> __CxxFrameHandler3 / __C_specific_handler)
    let mut cur_ctx = *caller_ctx;
    for _frame_idx in 0..64 {
        let control_pc = cur_ctx.rip;
        if control_pc < 0x10000 {
            break;
        }
        let mut image_base = 0u64;
        let rf = crate::k32_ntdll::gnu_rtl_lookup_function_entry(
            control_pc,
            &mut image_base,
            ptr::null_mut(),
        );
        if rf.is_null() || image_base == 0 {
            // Si estamos en una función hoja (leaf PE sin .pdata) o puente ELF, buscar dirección de retorno PE en la pila
            let mut stepped = false;
            for step in 0..16usize {
                let slot = cur_ctx.rsp.wrapping_add((step * 8) as u64);
                if step > 0 && (slot & 0xFFF) == 0 {
                    break;
                }
                if !cole_sys::types::is_valid_user_ptr(slot as usize) {
                    break;
                }
                let cand = *(slot as *const u64);
                if cand >= 0x10000 && cand != control_pc {
                    let mut cand_base = 0u64;
                    let cand_rf = crate::k32_ntdll::gnu_rtl_lookup_function_entry(
                        cand,
                        &mut cand_base,
                        ptr::null_mut(),
                    );
                    if !cand_rf.is_null() && cand_base != 0 {
                        cur_ctx.rip = cand;
                        cur_ctx.rsp = slot + 8;
                        stepped = true;
                        break;
                    }
                }
            }
            if stepped {
                continue;
            }
            break;
        }
        let mut next_ctx = cur_ctx;
        let mut handler_data: *mut c_void = ptr::null_mut();
        let mut establisher = 0u64;
        let language_handler = crate::k32_ntdll::gnu_rtl_virtual_unwind(
            1, // UNW_FLAG_EHANDLER
            image_base,
            control_pc,
            rf,
            &mut next_ctx,
            &mut handler_data,
            &mut establisher,
            ptr::null_mut(),
        );
        if !language_handler.is_null() && cole_sys::types::is_valid_user_ptr(language_handler as usize) {
            let mut disp_ctx = DispatcherContext {
                ControlPc: control_pc,
                ImageBase: image_base,
                FunctionEntry: rf,
                EstablisherFrame: establisher,
                TargetIp: 0,
                ContextRecord: &mut cur_ctx,
                LanguageHandler: language_handler,
                HandlerData: handler_data,
                HistoryTable: ptr::null_mut(),
                ScopeIndex: 0,
                Fill0: 0,
            };
            type ExceptionRoutine = cole_sys::cole_winapi_ty!(unsafe fn(
                *mut ExceptionRecord,
                u64,
                *mut crate::k32_ntdll::ContextX64,
                *mut DispatcherContext,
            ) -> u32);
            let routine: ExceptionRoutine = core::mem::transmute(language_handler);
            let disp = routine(&mut rec, establisher, &mut cur_ctx, &mut disp_ctx);
            if disp == 0 {
                // ExceptionContinueExecution (0 en enum EXCEPTION_DISPOSITION)
                crate::k32_ntdll::gnu_rtl_restore_context(&cur_ctx, &rec as *const _ as *const c_void);
            }
        }
        if next_ctx.rsp <= cur_ctx.rsp || next_ctx.rip < 0x10000 {
            break;
        }
        cur_ctx = next_ctx;
    }

    // 5. Si la excepción es continuable (flags & 1 == 0), continuar ejecución sin invocar crash handler
    if (flags & 1) == 0 {
        return;
    }

    // 6. Último recurso: UnhandledExceptionFilter
    let r = UnhandledExceptionFilter(&mut ep);
    if r == -1 {
        return;
    }
    cole_sys::log::cole_log_hex(
        "[ld-gnu-coledll.so] ",
        "Excepcion no capturada code=",
        code as u64,
    );
    cole_sys::log::cole_log_hex(
        "[ld-gnu-coledll.so] ",
        "  caller_rip=",
        caller_rip as usize as u64,
    );
    
    _exit(code as i32);
    }
}
}

#[cfg(target_arch = "x86")]
#[repr(C)]
struct ExceptionRecord32 {
    code: u32,
    flags: u32,
    record: *mut ExceptionRecord32,
    address: *mut c_void,
    nparams: u32,
    info: [u32; 15],
}

#[cfg(target_arch = "x86")]
#[repr(C)]
#[derive(Clone, Copy)]
struct ContextX86 {
    context_flags: u32,
    dr0: u32,
    dr1: u32,
    dr2: u32,
    dr3: u32,
    dr6: u32,
    dr7: u32,
    float_save: [u8; 112],
    seg_gs: u32,
    seg_fs: u32,
    seg_es: u32,
    seg_ds: u32,
    edi: u32,
    esi: u32,
    ebx: u32,
    edx: u32,
    ecx: u32,
    eax: u32,
    ebp: u32,
    eip: u32,
    seg_cs: u32,
    eflags: u32,
    esp: u32,
    seg_ss: u32,
    ext: [u8; 512],
}

#[cfg(target_arch = "x86")]
type SehHandler32 = unsafe extern "C" fn(
    *mut ExceptionRecord32,
    *mut ExceptionRegistrationRecord32,
    *mut ContextX86,
    *mut *mut ExceptionRegistrationRecord32,
) -> u32;

#[cfg(target_arch = "x86")]
#[repr(C)]
struct ExceptionRegistrationRecord32 {
    next: *mut ExceptionRegistrationRecord32,
    handler: SehHandler32,
}

#[cfg(target_arch = "x86")]
unsafe fn rtl_unwind_x86(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
) {
    let mut local_rec = ExceptionRecord32 {
        code: 0xC000_0027, // STATUS_UNWIND
        flags: 0x2 | if target_frame.is_null() { 0x4 } else { 0 },
        record: ptr::null_mut(),
        address: target_ip,
        nparams: 0,
        info: [0u32; 15],
    };
    let rec_ptr: *mut ExceptionRecord32 = if exception_record.is_null() {
        &mut local_rec
    } else {
        let r = exception_record as *mut ExceptionRecord32;
        (*r).flags |= 0x2 | if target_frame.is_null() { 0x4 } else { 0 };
        r
    };

    let mut ctx: ContextX86 = core::mem::zeroed();
    ctx.context_flags = 0x0001_0007;

    let teb = cole_sys::types::current_teb();
    if !cole_sys::types::is_valid_user_ptr(teb as usize) {
        return;
    }
    let fs0_slot = teb as *mut *mut ExceptionRegistrationRecord32;
    let target = target_frame as *mut ExceptionRegistrationRecord32;
    let mut cur = *fs0_slot;
    let mut guard = 0usize;
    while !cur.is_null()
        && (cur as usize) != 0xFFFF_FFFF
        && cur != target
        && cole_sys::types::is_valid_user_ptr(cur as usize)
        && guard < 256
    {
        guard += 1;
        let next = (*cur).next;
        let handler = (*cur).handler;
        // Desenlazar el frame de FS:[0] antes de invocar el handler de unwind
        *fs0_slot = next;
        if (handler as usize) >= 0x10000 && cole_sys::types::is_valid_user_ptr(handler as usize) {
            let mut disp: *mut ExceptionRegistrationRecord32 = ptr::null_mut();
            let _ = handler(rec_ptr, cur, &mut ctx, &mut disp);
        }
        if next == cur {
            break;
        }
        cur = next;
    }
}

#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub unsafe extern "stdcall" fn RaiseException(
    code: u32,
    flags: u32,
    nargs: u32,
    args: *const usize,
) {
    #[repr(align(32))]
    struct _ColeStackAlign32([u8; 32]);
    let mut _cole_sa = core::mem::MaybeUninit::<_ColeStackAlign32>::uninit();
    core::hint::black_box(_cole_sa.as_mut_ptr());

    cole_sys::log::cole_trace_api("RaiseException");

    // 1. Excepción MSVC SetThreadName (0x406D1388)
    if code == 0x406D_1388 {
        if !args.is_null() && nargs >= 2 && cole_sys::types::is_valid_user_ptr(args as usize) {
            let dw_type = *args.add(0) as u32;
            let sz_name = *args.add(1) as *const u8;
            if dw_type == 0x1000 && cole_sys::types::is_valid_user_ptr(sz_name as usize) {
                let mut comm = [0u8; 16];
                let mut i = 0usize;
                while i < 15 {
                    let b = *sz_name.add(i);
                    if b == 0 {
                        break;
                    }
                    comm[i] = b;
                    i += 1;
                }
                comm[i] = 0;
                let _ = prctl(15 /* PR_SET_NAME */, comm.as_ptr() as usize, 0, 0, 0);
            }
        }
        return;
    }

    // 2. Excepciones informativas / depurador benignas
    if code == 0x4001_0006
        || code == 0x4001_000A
        || code == 0x8000_0003
        || code == 0x8000_0004
        || code == 0x4000_0015
        || code == 0x406D_1389
    {
        return;
    }

    let mut rec = ExceptionRecord32 {
        code,
        flags: flags & 1,
        record: ptr::null_mut(),
        address: RaiseException as *const () as *mut c_void,
        nparams: nargs.min(15),
        info: [0u32; 15],
    };
    if !args.is_null() && cole_sys::types::is_valid_user_ptr(args as usize) {
        let n = rec.nparams as usize;
        for i in 0..n {
            rec.info[i] = *args.add(i) as u32;
        }
    }

    let mut ctx: ContextX86 = core::mem::zeroed();
    ctx.context_flags = 0x0001_0007;

    let mut ep = ExceptionPointers {
        record: (&mut rec as *mut ExceptionRecord32) as *mut ExceptionRecord,
        context: (&mut ctx as *mut ContextX86) as *mut c_void,
    };

    if cole_sys::log::trace_enabled() {
        cole_sys::log::cole_log_hex("[seh32] ", "RaiseException code=", code as u64);
        if code == 0xE06D_7363 && rec.nparams >= 3 {
            let p_obj = rec.info[1] as usize;
            let p_ti = rec.info[2] as usize;
            cole_sys::log::cole_log_hex("[seh32] ", "  cxx obj=", p_obj as u64);
            cole_sys::log::cole_log_hex("[seh32] ", "  cxx throw_info=", p_ti as u64);
            if cole_sys::types::is_valid_user_ptr(p_ti) {
                let p_cta = *((p_ti + 0x0C) as *const u32) as usize;
                if cole_sys::types::is_valid_user_ptr(p_cta) {
                    let n_ct = *(p_cta as *const i32);
                    if n_ct > 0 {
                        let p_ct = *((p_cta + 0x04) as *const u32) as usize;
                        if cole_sys::types::is_valid_user_ptr(p_ct) {
                            let p_td = *((p_ct + 0x04) as *const u32) as usize;
                            if cole_sys::types::is_valid_user_ptr(p_td + 0x08) {
                                let name_ptr = (p_td + 0x08) as *const u8;
                                let mut nlen = 0usize;
                                while nlen < 120 && *name_ptr.add(nlen) != 0 {
                                    nlen += 1;
                                }
                                if let Ok(s) = core::str::from_utf8(core::slice::from_raw_parts(name_ptr, nlen)) {
                                    cole_sys::log::cole_log("[seh32] cxx type: ", s);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Vectored Exception Handlers (VEH)
    let veh = &*VEH_HANDLERS.get();
    for i in 0..MAX_VEH {
        let h = veh[i];
        if h != 0 {
            let f: VectoredHandler = core::mem::transmute(h);
            if f(&mut ep) == -1 {
                return;
            }
        }
    }

    // 4. Despacho SEH 32-bit real caminando la cadena FS:[0] (EXCEPTION_REGISTRATION_RECORD)
    let teb = cole_sys::types::current_teb();
    if cole_sys::types::is_valid_user_ptr(teb as usize) {
        let mut reg = *(teb as *const *mut ExceptionRegistrationRecord32);
        let mut guard = 0usize;
        while !reg.is_null()
            && (reg as usize) != 0xFFFF_FFFF
            && cole_sys::types::is_valid_user_ptr(reg as usize)
            && guard < 256
        {
            guard += 1;
            let next = (*reg).next;
            let handler = (*reg).handler;
            if (handler as usize) >= 0x10000 && cole_sys::types::is_valid_user_ptr(handler as usize) {
                let mut disp: *mut ExceptionRegistrationRecord32 = ptr::null_mut();
                let res = handler(&mut rec, reg, &mut ctx, &mut disp);
                if res == 0 {
                    // ExceptionContinueExecution
                    return;
                }
            }
            if next == reg {
                break;
            }
            reg = next;
        }
    }

    // 5. Si es continuable, retornar al llamador
    if (flags & 1) == 0 {
        return;
    }

    // 6. Último recurso: UnhandledExceptionFilter
    let uef_r = UnhandledExceptionFilter(&mut ep);
    if uef_r == -1 {
        return;
    }
    cole_sys::log::cole_log_hex("[cole-nt] ", "SEH32 no capturada code=", code as u64);
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn RaiseException(
    code: u32,
    flags: u32,
    nargs: u32,
    args: *const usize,
) {
    core::arch::naked_asm!(
        // Reservar 0x4D0 bytes para ContextX64 + 0x38 bytes para shadow space + 5to argumento (alineado a 16)
        "sub rsp, 0x518",
        "mov dword ptr [rsp + 0x30 + 0x30], 0x10000F",
        "stmxcsr dword ptr [rsp + 0x30 + 0x34]",
        "mov [rsp + 0x30 + 0x78], rax",
        "mov [rsp + 0x30 + 0x80], rcx",
        "mov [rsp + 0x30 + 0x88], rdx",
        "mov [rsp + 0x30 + 0x90], rbx",
        "lea rax, [rsp + 0x520]",
        "mov [rsp + 0x30 + 0x98], rax",
        "mov [rsp + 0x30 + 0xA0], rbp",
        "mov [rsp + 0x30 + 0xA8], rsi",
        "mov [rsp + 0x30 + 0xB0], rdi",
        "mov [rsp + 0x30 + 0xB8], r8",
        "mov [rsp + 0x30 + 0xC0], r9",
        "mov [rsp + 0x30 + 0xC8], r10",
        "mov [rsp + 0x30 + 0xD0], r11",
        "mov [rsp + 0x30 + 0xD8], r12",
        "mov [rsp + 0x30 + 0xE0], r13",
        "mov [rsp + 0x30 + 0xE8], r14",
        "mov [rsp + 0x30 + 0xF0], r15",
        "mov rax, [rsp + 0x518]",
        "mov [rsp + 0x30 + 0xF8], rax",
        "movups [rsp + 0x30 + 0x1A0], xmm0",
        "movups [rsp + 0x30 + 0x1B0], xmm1",
        "movups [rsp + 0x30 + 0x1C0], xmm2",
        "movups [rsp + 0x30 + 0x1D0], xmm3",
        "movups [rsp + 0x30 + 0x1E0], xmm4",
        "movups [rsp + 0x30 + 0x1F0], xmm5",
        "movups [rsp + 0x30 + 0x200], xmm6",
        "movups [rsp + 0x30 + 0x210], xmm7",
        "movups [rsp + 0x30 + 0x220], xmm8",
        "movups [rsp + 0x30 + 0x230], xmm9",
        "movups [rsp + 0x30 + 0x240], xmm10",
        "movups [rsp + 0x30 + 0x250], xmm11",
        "movups [rsp + 0x30 + 0x260], xmm12",
        "movups [rsp + 0x30 + 0x270], xmm13",
        "movups [rsp + 0x30 + 0x280], xmm14",
        "movups [rsp + 0x30 + 0x290], xmm15",
        "lea rax, [rsp + 0x30]",
        "mov [rsp + 0x20], rax",
        "call {impl_fn}",
        "add rsp, 0x518",
        "ret",
        impl_fn = sym cole_raise_exception_with_ctx,
    );
}

// RtlPcToFileHeader — base del módulo que contiene `pc`.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlPcToFileHeader(
    pc: *mut c_void,
    base_out: *mut *mut c_void,
) -> *mut c_void {
    cole_sys::log::cole_trace_api("RtlPcToFileHeader");
    let entry = crate::ext_hooks::pe_loader::find_loaded_module_by_base(pc as usize);
    if !entry.is_null() {
        let base = (*entry).DllBase as *mut c_void;
        if !base_out.is_null() {
            *base_out = base;
        }
        return base;
    }
    let mbase = crate::ext_hooks::cole_dbghelp::SymGetModuleBase64(ptr::null_mut(), pc as u64);
    if mbase != 0 {
        if !base_out.is_null() {
            *base_out = mbase as *mut c_void;
        }
        return mbase as *mut c_void;
    }
    if !base_out.is_null() {
        *base_out = ptr::null_mut();
    }
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn cole_rtl_unwind_ex_impl(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
    return_value: *mut c_void,
    original_ctx: *mut crate::k32_ntdll::ContextX64,
    history_table: *mut c_void,
    caller_ctx: *mut crate::k32_ntdll::ContextX64,
) {
    cole_sys::log::cole_trace_api("RtlUnwindEx");
    if target_ip.is_null() {
        return;
    }

    let mut local_rec = ExceptionRecord {
        code: 0xC000_0027, // STATUS_UNWIND
        flags: 2,          // EXCEPTION_UNWINDING
        record: ptr::null_mut(),
        address: target_ip,
        nparams: 0,
        _pad: 0,
        info: [0; 15],
    };
    let rec = if exception_record.is_null() {
        &mut local_rec as *mut ExceptionRecord
    } else {
        (*exception_record).flags |= 2; // EXCEPTION_UNWINDING
        exception_record
    };

    let mut local_ctx = *caller_ctx;
    let ctx = if !original_ctx.is_null() && cole_sys::types::is_valid_user_ptr(original_ctx as usize) {
        *original_ctx = *caller_ctx;
        original_ctx
    } else {
        &mut local_ctx as *mut crate::k32_ntdll::ContextX64
    };

    let target_f = target_frame as u64;
    if target_f == 0 {
        (*ctx).rax = return_value as u64;
        (*ctx).rip = target_ip as u64;
        crate::k32_ntdll::gnu_rtl_restore_context(ctx, rec as *const _ as *const c_void);
    }

    // Almacenar DispatcherContext en una región por-hilo dentro del TEB (+0x1680)
    // para que siga siendo válida después de restaurar RSP al frame destino.
    let teb = cole_sys::types::current_teb();
    let mut stack_disp = core::mem::zeroed::<DispatcherContext>();
    let disp_ptr = if cole_sys::types::is_valid_user_ptr(teb as usize) {
        teb.add(0x1680) as *mut DispatcherContext
    } else {
        &mut stack_disp as *mut DispatcherContext
    };

    for _step in 0..64 {
        let control_pc = (*ctx).rip;
        if control_pc < 0x10000 {
            break;
        }
        let mut image_base = 0u64;
        let rf = crate::k32_ntdll::gnu_rtl_lookup_function_entry(
            control_pc,
            &mut image_base,
            history_table,
        );
        if rf.is_null() || image_base == 0 {
            // Si llegamos al frame ELF de `cole_raise_exception_with_ctx` / `RaiseException`
            // y `target_f` está por encima en la pila PE, saltar al `caller_ctx` guardado para este hilo.
            if let Some(saved_ctx) = load_thread_raise_ctx(teb as usize) {
                if saved_ctx.rsp > (*ctx).rsp && saved_ctx.rsp <= target_f {
                    *ctx = saved_ctx;
                    if (*ctx).rsp == target_f {
                        (*ctx).rax = return_value as u64;
                        (*ctx).rcx = disp_ptr as u64;
                        (*ctx).rip = target_ip as u64;
                        crate::k32_ntdll::gnu_rtl_restore_context(ctx, rec as *const _ as *const c_void);
                    }
                    continue;
                }
            }
            break;
        }
        let mut next_ctx = *ctx;
        let mut handler_data: *mut c_void = ptr::null_mut();
        let mut cur_establisher = 0u64;
        let language_handler = crate::k32_ntdll::gnu_rtl_virtual_unwind(
            2, // UNW_FLAG_UHANDLER
            image_base,
            control_pc,
            rf,
            &mut next_ctx,
            &mut handler_data,
            &mut cur_establisher,
            ptr::null_mut(),
        );

        let is_target = cur_establisher == target_f || (*ctx).rsp == target_f;
        if is_target {
            (*rec).flags |= 4; // EXCEPTION_TARGET_UNWIND
        }

        *disp_ptr = DispatcherContext {
            ControlPc: control_pc,
            ImageBase: image_base,
            FunctionEntry: rf,
            EstablisherFrame: cur_establisher,
            TargetIp: target_ip as u64,
            ContextRecord: ctx,
            LanguageHandler: language_handler,
            HandlerData: handler_data,
            HistoryTable: history_table,
            ScopeIndex: 0,
            Fill0: 0,
        };

        if !language_handler.is_null() && cole_sys::types::is_valid_user_ptr(language_handler as usize) {
            type ExceptionRoutine = cole_sys::cole_winapi_ty!(unsafe fn(
                *mut ExceptionRecord,
                u64,
                *mut crate::k32_ntdll::ContextX64,
                *mut DispatcherContext,
            ) -> u32);
            let routine: ExceptionRoutine = core::mem::transmute(language_handler);
            let _ = routine(rec, cur_establisher, ctx, disp_ptr);
        }

        if is_target {
            (*ctx).rax = return_value as u64;
            (*ctx).rcx = disp_ptr as u64;
            (*ctx).rip = target_ip as u64;
            crate::k32_ntdll::gnu_rtl_restore_context(ctx, rec as *const _ as *const c_void);
        }

        if next_ctx.rsp <= (*ctx).rsp || next_ctx.rip < 0x10000 {
            break;
        }
        *ctx = next_ctx;
    }

    // Fallback directo si no se alcanzó por .pdata
    (*ctx).rsp = target_f;
    (*ctx).rax = return_value as u64;
    (*ctx).rcx = disp_ptr as u64;
    (*ctx).rip = target_ip as u64;
    crate::k32_ntdll::gnu_rtl_restore_context(ctx, rec as *const _ as *const c_void);
}
}

#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub unsafe extern "stdcall" fn RtlUnwindEx(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
    _return_value: *mut c_void,
    _original_ctx: *mut c_void,
    _history_table: *mut c_void,
) {
    #[repr(align(32))]
    struct _ColeStackAlign32([u8; 32]);
    let mut _cole_sa = core::mem::MaybeUninit::<_ColeStackAlign32>::uninit();
    core::hint::black_box(_cole_sa.as_mut_ptr());

    rtl_unwind_x86(target_frame, target_ip, exception_record);
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn RtlUnwindEx(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
    return_value: *mut c_void,
    original_ctx: *mut c_void,
    history_table: *mut c_void,
) {
    core::arch::naked_asm!(
        // En la entrada:
        // [rsp]      = return_rip
        // [rsp+0x28] = original_ctx (5to arg)
        // [rsp+0x30] = history_table (6to arg)
        "sub rsp, 0x528",
        "mov dword ptr [rsp + 0x40 + 0x30], 0x10000F",
        "stmxcsr dword ptr [rsp + 0x40 + 0x34]",
        "mov [rsp + 0x40 + 0x78], rax",
        "mov [rsp + 0x40 + 0x80], rcx",
        "mov [rsp + 0x40 + 0x88], rdx",
        "mov [rsp + 0x40 + 0x90], rbx",
        "lea rax, [rsp + 0x530]",
        "mov [rsp + 0x40 + 0x98], rax",
        "mov [rsp + 0x40 + 0xA0], rbp",
        "mov [rsp + 0x40 + 0xA8], rsi",
        "mov [rsp + 0x40 + 0xB0], rdi",
        "mov [rsp + 0x40 + 0xB8], r8",
        "mov [rsp + 0x40 + 0xC0], r9",
        "mov [rsp + 0x40 + 0xC8], r10",
        "mov [rsp + 0x40 + 0xD0], r11",
        "mov [rsp + 0x40 + 0xD8], r12",
        "mov [rsp + 0x40 + 0xE0], r13",
        "mov [rsp + 0x40 + 0xE8], r14",
        "mov [rsp + 0x40 + 0xF0], r15",
        "mov rax, [rsp + 0x528]",
        "mov [rsp + 0x40 + 0xF8], rax",
        "movups [rsp + 0x40 + 0x1A0], xmm0",
        "movups [rsp + 0x40 + 0x1B0], xmm1",
        "movups [rsp + 0x40 + 0x1C0], xmm2",
        "movups [rsp + 0x40 + 0x1D0], xmm3",
        "movups [rsp + 0x40 + 0x1E0], xmm4",
        "movups [rsp + 0x40 + 0x1F0], xmm5",
        "movups [rsp + 0x40 + 0x200], xmm6",
        "movups [rsp + 0x40 + 0x210], xmm7",
        "movups [rsp + 0x40 + 0x220], xmm8",
        "movups [rsp + 0x40 + 0x230], xmm9",
        "movups [rsp + 0x40 + 0x240], xmm10",
        "movups [rsp + 0x40 + 0x250], xmm11",
        "movups [rsp + 0x40 + 0x260], xmm12",
        "movups [rsp + 0x40 + 0x270], xmm13",
        "movups [rsp + 0x40 + 0x280], xmm14",
        "movups [rsp + 0x40 + 0x290], xmm15",
        // Pasar 5to arg (original_ctx), 6to arg (history_table) y 7mo arg (&caller_ctx)
        "mov rax, [rsp + 0x528 + 0x28]",
        "mov [rsp + 0x20], rax",
        "mov rax, [rsp + 0x528 + 0x30]",
        "mov [rsp + 0x28], rax",
        "lea rax, [rsp + 0x40]",
        "mov [rsp + 0x30], rax",
        "call {impl_fn}",
        "add rsp, 0x528",
        "ret",
        impl_fn = sym cole_rtl_unwind_ex_impl,
    );
}

#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub unsafe extern "stdcall" fn RtlUnwind(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
    _return_value: *mut c_void,
) {
    #[repr(align(32))]
    struct _ColeStackAlign32([u8; 32]);
    let mut _cole_sa = core::mem::MaybeUninit::<_ColeStackAlign32>::uninit();
    core::hint::black_box(_cole_sa.as_mut_ptr());

    rtl_unwind_x86(target_frame, target_ip, exception_record);
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn RtlUnwind(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
    return_value: *mut c_void,
) {
    core::arch::naked_asm!(
        "sub rsp, 0x38",
        "mov qword ptr [rsp + 0x20], 0",
        "mov qword ptr [rsp + 0x28], 0",
        "call {unwind_ex}",
        "add rsp, 0x38",
        "ret",
        unwind_ex = sym RtlUnwindEx,
    );
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ConsoleCoord {
    pub x: i16,
    pub y: i16,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ConsoleSmallRect {
    pub left: i16,
    pub top: i16,
    pub right: i16,
    pub bottom: i16,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ConsoleScreenBufferInfo {
    pub dw_size: ConsoleCoord,
    pub dw_cursor_position: ConsoleCoord,
    pub w_attributes: u16,
    pub sr_window: ConsoleSmallRect,
    pub dw_maximum_window_size: ConsoleCoord,
}

static CONSOLE_ATTR: AtomicU32 = AtomicU32::new(0x0007); // FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleScreenBufferInfo(
    h_console_output: *mut c_void,
    lp_console_screen_buffer_info: *mut ConsoleScreenBufferInfo,
) -> i32 {
    cole_sys::log::cole_trace_api("GetConsoleScreenBufferInfo");
    if lp_console_screen_buffer_info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(fd) = std_fd_from_handle(h_console_output) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd == 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    #[repr(C)]
    struct WinSize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }
    
    let mut ws = WinSize {
        ws_row: 30,
        ws_col: 120,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    const TIOCGWINSZ: usize = 0x5413;
    let _ = ioctl(1, TIOCGWINSZ as u64, &mut ws as *mut WinSize);
    let cols = if ws.ws_col > 0 { ws.ws_col as i16 } else { 120 };
    let rows = if ws.ws_row > 0 { ws.ws_row as i16 } else { 30 };

    let info = &mut *lp_console_screen_buffer_info;
    info.dw_size = ConsoleCoord { x: cols, y: rows.max(300) };
    info.dw_cursor_position = ConsoleCoord { x: 0, y: 0 };
    info.w_attributes = CONSOLE_ATTR.load(Ordering::Relaxed) as u16;
    info.sr_window = ConsoleSmallRect {
        left: 0,
        top: 0,
        right: cols.saturating_sub(1),
        bottom: rows.saturating_sub(1),
    };
    info.dw_maximum_window_size = ConsoleCoord { x: cols, y: rows };
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleTextAttribute(
    _h_console_output: *mut c_void,
    w_attributes: u16,
) -> i32 {
    cole_sys::log::cole_trace_api("SetConsoleTextAttribute");
    CONSOLE_ATTR.store(w_attributes as u32, Ordering::Relaxed);
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleCursorPosition(
    _h_console_output: *mut c_void,
    _dw_cursor_position: u32,
) -> i32 {
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FillConsoleOutputCharacterW(
    _h_console_output: *mut c_void,
    _c_character: u16,
    n_length: u32,
    _dw_write_coord: u32,
    lp_number_of_chars_written: *mut u32,
) -> i32 {
    if !lp_number_of_chars_written.is_null() {
        *lp_number_of_chars_written = n_length;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FillConsoleOutputCharacterA(
    _h_console_output: *mut c_void,
    _c_character: u8,
    n_length: u32,
    _dw_write_coord: u32,
    lp_number_of_chars_written: *mut u32,
) -> i32 {
    if !lp_number_of_chars_written.is_null() {
        *lp_number_of_chars_written = n_length;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FillConsoleOutputAttribute(
    _h_console_output: *mut c_void,
    _w_attribute: u16,
    n_length: u32,
    _dw_write_coord: u32,
    lp_number_of_attrs_written: *mut u32,
) -> i32 {
    if !lp_number_of_attrs_written.is_null() {
        *lp_number_of_attrs_written = n_length;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GenerateConsoleCtrlEvent(
    _dw_ctrl_event: u32,
    _dw_process_group_id: u32,
) -> i32 {
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNumberOfConsoleInputEvents(
    h_console_input: *mut c_void,
    lpc_number_of_events: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetNumberOfConsoleInputEvents");
    let Some(fd) = std_fd_from_handle(h_console_input) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd != 0 || isatty(fd) == 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if !lpc_number_of_events.is_null() {
        *lpc_number_of_events = 0;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReadConsoleA(
    h_console_input: *mut c_void,
    lp_buffer: *mut u8,
    n_number_of_chars_to_read: u32,
    lp_number_of_chars_read: *mut u32,
    _p_input_control: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("ReadConsoleA");
    let Some(fd) = std_fd_from_handle(h_console_input) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd != 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if lp_buffer.is_null() || n_number_of_chars_to_read == 0 {
        return 0;
    }
    let r = read(fd, lp_buffer, n_number_of_chars_to_read as usize);
    if r < 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if !lp_number_of_chars_read.is_null() {
        *lp_number_of_chars_read = r as u32;
    }
    set_last_error(0);
    1
}
}

#[repr(C)]
pub struct ConsoleCursorInfo {
    pub dw_size: u32,
    pub b_visible: i32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleCursorInfo(
    h_console_output: *mut c_void,
    lp_console_cursor_info: *mut ConsoleCursorInfo,
) -> i32 {
    cole_sys::log::cole_trace_api("GetConsoleCursorInfo");
    if lp_console_cursor_info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(fd) = std_fd_from_handle(h_console_output) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd == 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    (*lp_console_cursor_info).dw_size = 25;
    (*lp_console_cursor_info).b_visible = 1;
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleCursorInfo(
    _h_console_output: *mut c_void,
    _lp_console_cursor_info: *const ConsoleCursorInfo,
) -> i32 {
    cole_sys::log::cole_trace_api("SetConsoleCursorInfo");
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VerifyVersionInfoA(
    _lp_version_info: *mut c_void,
    _dw_type_mask: u32,
    _dwl_condition_mask: u64,
) -> i32 {
    set_last_error(0);
    1
}
}
