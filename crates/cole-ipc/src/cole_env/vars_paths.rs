//! KERNEL32 — entorno, cmdline, code pages, locale del sistema Linux (LANG/LC_*/setlocale).

use crate::types::{set_last_error, ColeHandle};
use crate::SyncCell;
use core::ffi::c_void;
use core::ptr;

unsafe extern "C" {
    fn getenv(name: *const u8) -> *mut u8;
    fn setenv(name: *const u8, value: *const u8, overwrite: i32) -> i32;
    fn unsetenv(name: *const u8) -> i32;
    fn setlocale(category: i32, locale: *const u8) -> *mut u8;
    fn strftime(s: *mut u8, max: usize, fmt: *const u8, tm: *const Tm) -> usize;
    fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
    fn time(tloc: *mut i64) -> i64;
    fn tolower(c: i32) -> i32;
    fn toupper(c: i32) -> i32;
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn strlen(s: *const u8) -> usize;
    static environ: *mut *mut u8;
}

const LC_ALL: i32 = 6;
const LC_TIME: i32 = 2;
const LC_CTYPE: i32 = 0;

#[repr(C)]
struct Tm {
    tm_sec: i32,
    tm_min: i32,
    tm_hour: i32,
    tm_mday: i32,
    tm_mon: i32,
    tm_year: i32,
    tm_wday: i32,
    tm_yday: i32,
    tm_isdst: i32,
    tm_gmtoff: i64,
    tm_zone: *const u8,
}

const ERROR_SUCCESS: u32 = 0;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;

const CP_ACP: u32 = 0;
const CP_OEMCP: u32 = 1;
const CP_UTF8: u32 = 65001;
const CP_UTF16_LE: u32 = 1200;

// ---------------------------------------------------------------------------
// Locale del sistema (no forzar en-US)
// ---------------------------------------------------------------------------

/// Lee LANG / LC_ALL / LC_CTYPE / setlocale. Ej: "es_AR.UTF-8" → base "es_AR"
fn sys_locale_raw(buf: &mut [u8]) -> usize {
    unsafe {
        let mut src = getenv(b"LC_ALL\0".as_ptr());
        if src.is_null() || *src == 0 {
            src = getenv(b"LANG\0".as_ptr());
        }
        if src.is_null() || *src == 0 {
            src = getenv(b"LC_CTYPE\0".as_ptr());
        }
        if src.is_null() || *src == 0 {
            // activa locale del entorno y pregunta
            setlocale(LC_ALL, b"\0".as_ptr());
            src = setlocale(LC_ALL, ptr::null());
        }
        if src.is_null() {
            let d = b"C\0";
            buf[..2].copy_from_slice(d);
            return 1;
        }
        let mut i = 0usize;
        while i + 1 < buf.len() && *src.add(i) != 0 {
            buf[i] = *src.add(i);
            i += 1;
        }
        buf[i] = 0;
        i
    }
}

/// "es_AR.UTF-8@euro" → "es-AR" (Windows locale name style) o "es_AR"
fn locale_to_win_name(raw: &[u8], out: &mut [u8]) -> usize {
    let mut i = 0usize;
    let mut o = 0usize;
    while i < raw.len() && raw[i] != 0 && raw[i] != b'.' && raw[i] != b'@' {
        if o + 1 >= out.len() {
            break;
        }
        // Windows suele usar guión: es-AR
        out[o] = if raw[i] == b'_' { b'-' } else { raw[i] };
        o += 1;
        i += 1;
    }
    if o == 0 {
        out[0] = b'C';
        out[1] = 0;
        return 1;
    }
    out[o] = 0;
    o
}

/// LCID aproximado desde idioma (no perfecto; suficiente para juegos).
fn locale_to_lcid(raw: &[u8]) -> u32 {
    // primary language tags
    let mut tag = [0u8; 8];
    let mut i = 0usize;
    while i < 2 && i < raw.len() && raw[i] != 0 && raw[i] != b'_' && raw[i] != b'-' {
        tag[i] = raw[i] | 0x20;
        i += 1;
    }
    match &tag[..2] {
        b"es" => 0x0C0A, // Spanish modern / es-ES default
        b"en" => 0x0409, // en-US
        b"pt" => 0x0416, // pt-BR-ish
        b"fr" => 0x040C,
        b"de" => 0x0407,
        b"it" => 0x0410,
        b"ja" => 0x0411,
        b"zh" => 0x0804,
        b"ko" => 0x0412,
        b"ru" => 0x0419,
        b"ar" => 0x0401,
        _ => 0x0400, // neutral
    }
}

fn utf8_to_utf16(dst: *mut u16, dst_chars: usize, src: &[u8]) -> usize {
    if dst.is_null() || dst_chars == 0 {
        return 0;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    while i < src.len() && src[i] != 0 && o + 1 < dst_chars {
        let c = src[i];
        if c < 0x80 {
            unsafe {
                *dst.add(o) = c as u16;
            }
            o += 1;
            i += 1;
        } else if c & 0xE0 == 0xC0 && i + 1 < src.len() {
            let cp = ((c as u32 & 0x1F) << 6) | (src[i + 1] as u32 & 0x3F);
            unsafe {
                *dst.add(o) = cp as u16;
            }
            o += 1;
            i += 2;
        } else if c & 0xF0 == 0xE0 && i + 2 < src.len() {
            let cp = ((c as u32 & 0x0F) << 12)
                | ((src[i + 1] as u32 & 0x3F) << 6)
                | (src[i + 2] as u32 & 0x3F);
            unsafe {
                *dst.add(o) = cp as u16;
            }
            o += 1;
            i += 3;
        } else {
            i += 1;
        }
    }
    if o < dst_chars {
        unsafe {
            *dst.add(o) = 0;
        }
    }
    o
}

fn utf16_to_utf8(dst: &mut [u8], src: *const u16, max_w: usize) -> usize {
    if src.is_null() || dst.is_empty() {
        return 0;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    unsafe {
        while i < max_w && o + 1 < dst.len() {
            let w = *src.add(i);
            if w == 0 {
                break;
            }
            if w < 0x80 {
                dst[o] = w as u8;
                o += 1;
            } else if w < 0x800 && o + 2 < dst.len() {
                dst[o] = 0xC0 | (w >> 6) as u8;
                dst[o + 1] = 0x80 | (w & 0x3F) as u8;
                o += 2;
            } else if o + 3 < dst.len() {
                dst[o] = 0xE0 | (w >> 12) as u8;
                dst[o + 1] = 0x80 | ((w >> 6) & 0x3F) as u8;
                dst[o + 2] = 0x80 | (w & 0x3F) as u8;
                o += 3;
            }
            i += 1;
        }
    }
    if o < dst.len() {
        dst[o] = 0;
    }
    o
}

fn cstr_len_u8(p: *const u8) -> usize {
    if p.is_null() {
        return 0;
    }
    unsafe { strlen(p) }
}

// ---------------------------------------------------------------------------
// Environment
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetEnvironmentVariableA(
    name: *const u8,
    buffer: *mut u8,
    size: u32,
) -> u32 {
    crate::log::cole_trace_api("GetEnvironmentVariableA");
    if name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let v = getenv(name);
    if v.is_null() {
        set_last_error(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    let n = strlen(v);
    if buffer.is_null() || size == 0 {
        return (n + 1) as u32;
    }
    if (size as usize) <= n {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return (n + 1) as u32;
    }
    let mut i = 0usize;
    while i < n {
        *buffer.add(i) = *v.add(i);
        i += 1;
    }
    *buffer.add(n) = 0;
    set_last_error(ERROR_SUCCESS);
    n as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetEnvironmentVariableW(
    name: *const u16,
    buffer: *mut u16,
    size: u32,
) -> u32 {
    crate::log::cole_trace_api("GetEnvironmentVariableW");
    let mut nbuf = [0u8; 512];
    utf16_to_utf8(&mut nbuf, name, 511);
    let v = getenv(nbuf.as_ptr());
    if v.is_null() {
        set_last_error(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    let sl = strlen(v);
    let slice = core::slice::from_raw_parts(v, sl + 1);
    if buffer.is_null() || size == 0 {
        return (sl + 1) as u32;
    }
    let written = utf8_to_utf16(buffer, size as usize, slice);
    if (size as usize) <= written {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return (written + 1) as u32;
    }
    set_last_error(ERROR_SUCCESS);
    written as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetEnvironmentVariableA(name: *const u8, value: *const u8) -> i32 {
    crate::log::cole_trace_api("SetEnvironmentVariableA");
    if name.is_null() || *name == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if value.is_null() {
        if unsetenv(name) != 0 {
            set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    if setenv(name, value, 1) != 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetEnvironmentVariableW(name: *const u16, value: *const u16) -> i32 {
    crate::log::cole_trace_api("SetEnvironmentVariableW");
    let mut nbuf = [0u8; 512];
    let mut vbuf = [0u8; 4096];
    utf16_to_utf8(&mut nbuf, name, 511);
    if value.is_null() {
        if unsetenv(nbuf.as_ptr()) != 0 {
            set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
        return 1;
    }
    utf16_to_utf8(&mut vbuf, value, 4095);
    if setenv(nbuf.as_ptr(), vbuf.as_ptr(), 1) != 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetEnvironmentStringsW() -> *mut u16 {
    crate::log::cole_trace_api("GetEnvironmentStringsW");
    // Bloque UTF-16: KEY=VAL\0 KEY=VAL\0 \0
    let mut total_chars = 2usize;
    let mut e = environ;
    if e.is_null() {
        let p = malloc(4) as *mut u16;
        if !p.is_null() {
            *p = 0;
            *p.add(1) = 0;
        }
        return p;
    }
    while !(*e).is_null() {
        let s = *e;
        let n = strlen(s);
        // worst case utf8→utf16 = n chars + 1 null
        total_chars += n + 1;
        e = e.add(1);
    }
    let p = malloc(total_chars * 2) as *mut u16;
    if p.is_null() {
        return ptr::null_mut();
    }
    let mut o = 0usize;
    e = environ;
    while !(*e).is_null() {
        let s = *e;
        let n = strlen(s);
        let slice = core::slice::from_raw_parts(s, n + 1);
        let w = utf8_to_utf16(p.add(o), total_chars - o, slice);
        o += w + 1;
        e = e.add(1);
    }
    *p.add(o) = 0;
    p
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeEnvironmentStringsW(s: *mut u16) -> i32 {
    crate::log::cole_trace_api("FreeEnvironmentStringsW");
    if !s.is_null() {
        free(s as *mut c_void);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ExpandEnvironmentStringsW(
    src: *const u16,
    dst: *mut u16,
    size: u32,
) -> u32 {
    crate::log::cole_trace_api("ExpandEnvironmentStringsW");
    if src.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut out_u8 = [0u8; 8192];
    let mut o = 0usize;
    let mut i = 0usize;
    while i < 4096 {
        let w = *src.add(i);
        if w == 0 {
            break;
        }
        if w == b'%' as u16 {
            // %VAR%
            i += 1;
            let start = i;
            while i < 4096 && *src.add(i) != 0 && *src.add(i) != b'%' as u16 {
                i += 1;
            }
            if *src.add(i) == b'%' as u16 {
                let mut name = [0u8; 256];
                let mut ni = 0usize;
                let mut j = start;
                while j < i && ni + 1 < name.len() {
                    name[ni] = *src.add(j) as u8;
                    ni += 1;
                    j += 1;
                }
                name[ni] = 0;
                let val = getenv(name.as_ptr());
                if !val.is_null() {
                    let mut k = 0usize;
                    while o + 1 < out_u8.len() && *val.add(k) != 0 {
                        out_u8[o] = *val.add(k);
                        o += 1;
                        k += 1;
                    }
                }
                i += 1; // skip closing %
                continue;
            }
            // literal %
            out_u8[o] = b'%';
            o += 1;
            continue;
        }
        // simple BMP
        if w < 128 && o + 1 < out_u8.len() {
            out_u8[o] = w as u8;
            o += 1;
        }
        i += 1;
    }
    out_u8[o] = 0;
    let need = o + 1;
    if dst.is_null() || size == 0 {
        return need as u32;
    }
    let written = utf8_to_utf16(dst, size as usize, &out_u8);
    if (size as usize) <= written {
        return (written + 1) as u32;
    }
    (written + 1) as u32 // Win returns chars including null when success... actually length of string
}
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

static CMD_LINE_W: SyncCell<*mut u16> = SyncCell::new(ptr::null_mut());
static CMD_LINE_A: SyncCell<*mut u8> = SyncCell::new(ptr::null_mut());

fn ensure_cmdline() {
    unsafe {
        if !(*CMD_LINE_W.get()).is_null() {
            return;
        }
        let mut buf = [0u8; 8192];
        let mut o = 0usize;
        let win_exe = crate::gnu_bridge::exe_win_path_bytes();
        if !win_exe.is_empty() && win_exe.len() + 4 < buf.len() {
            buf[o] = b'"';
            o += 1;
            buf[o..o + win_exe.len()].copy_from_slice(win_exe);
            o += win_exe.len();
            buf[o] = b'"';
            o += 1;
            let argc = crate::gnu_bridge::crt_argc();
            let argv = crate::gnu_bridge::crt_argv();
            if !argv.is_null() && argc > 1 {
                for idx in 1..(argc as usize) {
                    let arg = *argv.add(idx);
                    if arg.is_null() {
                        continue;
                    }
                    let alen = strlen(arg);
                    if o + alen + 4 >= buf.len() {
                        break;
                    }
                    buf[o] = b' ';
                    o += 1;
                    let arg_slice = core::slice::from_raw_parts(arg, alen);
                    let has_space = arg_slice.iter().any(|&c| c == b' ' || c == b'\t');
                    if has_space {
                        buf[o] = b'"';
                        o += 1;
                    }
                    buf[o..o + alen].copy_from_slice(arg_slice);
                    o += alen;
                    if has_space {
                        buf[o] = b'"';
                        o += 1;
                    }
                }
            }
            buf[o] = 0;
            let a = malloc(o + 1) as *mut u8;
            if !a.is_null() {
                for i in 0..=o {
                    *a.add(i) = buf[i];
                }
                *CMD_LINE_A.get() = a;
            }
            let w = malloc((o + 1) * 2) as *mut u16;
            if !w.is_null() {
                utf8_to_utf16(w, o + 1, &buf);
                *CMD_LINE_W.get() = w;
            }
            return;
        }
        unsafe extern "C" {
            fn open(path: *const u8, flags: i32, mode: u32) -> i32;
            fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
            fn close(fd: i32) -> i32;
        }
        let fd = open(b"/proc/self/cmdline\0".as_ptr(), 0, 0);
        if fd >= 0 {
            let mut raw = [0u8; 8192];
            let n = read(fd, raw.as_mut_ptr(), raw.len());
            close(fd);
            if n > 0 {
                let n = n as usize;
                // Saltar tokens iniciales que sean ld-linux*.so* o *ld-gnu-coledll.so
                let mut start_idx = 0usize;
                let mut scan = 0usize;
                while scan < n {
                    let tok_start = scan;
                    while scan < n && raw[scan] != 0 {
                        scan += 1;
                    }
                    let tok = &raw[tok_start..scan];
                    let is_so = tok.windows(3).any(|w| w == b".so");
                    let is_coletitas_bin = tok.ends_with(b"/coletitas") || tok == b"coletitas";
                    scan += 1;
                    if is_so || is_coletitas_bin {
                        start_idx = scan;
                    } else {
                        break;
                    }
                }
                let mut i = if start_idx < n { start_idx } else { 0 };
                let mut need_space = false;
                while i < n {
                    if raw[i] == 0 {
                        need_space = true;
                        i += 1;
                        continue;
                    }
                    if need_space && o + 1 < buf.len() {
                        buf[o] = b' ';
                        o += 1;
                        need_space = false;
                    }
                    if o + 1 < buf.len() {
                        buf[o] = raw[i];
                        o += 1;
                    }
                    i += 1;
                }
            }
        }
        if o == 0 {
            let d = b"app.exe\0";
            buf[..d.len()].copy_from_slice(d);
            o = d.len() - 1;
        }
        buf[o] = 0;
        let a = malloc(o + 1) as *mut u8;
        if !a.is_null() {
            for i in 0..=o {
                *a.add(i) = buf[i];
            }
            *CMD_LINE_A.get() = a;
        }
        let w = malloc((o + 1) * 2) as *mut u16;
        if !w.is_null() {
            utf8_to_utf16(w, o + 1, &buf);
            *CMD_LINE_W.get() = w;
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCommandLineA() -> *mut u8 {
    crate::log::cole_trace_api("GetCommandLineA");
    ensure_cmdline();
    *CMD_LINE_A.get()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCommandLineW() -> *mut u16 {
    crate::log::cole_trace_api("GetCommandLineW");
    ensure_cmdline();
    *CMD_LINE_W.get()
}
}

// ---------------------------------------------------------------------------
// Code pages / string conversion
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetACP() -> u32 {
    crate::log::cole_trace_api("GetACP");
    CP_UTF8 // Linux desktop: UTF-8
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetOEMCP() -> u32 {
    crate::log::cole_trace_api("GetOEMCP");
    CP_UTF8
}
}

#[repr(C)]
pub struct CpInfo {
    pub max_char_size: u32,
    pub default_char: [u8; 2],
    pub lead_byte: [u8; 12],
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCPInfo(cp: u32, info: *mut CpInfo) -> i32 {
    crate::log::cole_trace_api("GetCPInfo");
    if info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let c = if cp == CP_ACP || cp == CP_OEMCP {
        CP_UTF8
    } else {
        cp
    };
    (*info).default_char = [b'?', 0];
    (*info).lead_byte = [0; 12];
    match c {
        CP_UTF8 => {
            (*info).max_char_size = 4;
            1
        }
        1252 | 437 | 850 => {
            (*info).max_char_size = 1;
            1
        }
        _ => {
            if c == 0 || c == CP_UTF16_LE {
                (*info).max_char_size = 2;
                1
            } else {
                // aceptar como 1 byte
                (*info).max_char_size = 1;
                1
            }
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsValidCodePage(cp: u32) -> i32 {
    crate::log::cole_trace_api("IsValidCodePage");
    match cp {
        0 | 437 | 850 | 1252 | 65001 | 1200 | 28591 => 1,
        _ => 1, // permisivo
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsDBCSLeadByte(_b: u8) -> i32 {
    crate::log::cole_trace_api("IsDBCSLeadByte");
    0 // UTF-8 ACP
}
}

// ---------------------------------------------------------------------------
// MultiByteToWideChar / WideCharToMultiByte
//
// Semantica Win32 (la que espera Unity/UCRT):
//  - cb/cch < 0  => la cadena de origen incluye el NUL terminador y se convierte.
//  - cb/cch >= 0 => longitud explicita; NO se agrega NUL (los NUL internos se convierten).
//  - cch/cb == 0 => solo devuelve el tamano necesario.
//  - Buffer chico => ERROR_INSUFFICIENT_BUFFER y retorno 0.
// El retorno es siempre la cantidad EXACTA de unidades escritas (sin reservar hueco extra
// para el NUL): reservarlo recortaba el ultimo caracter de cada path
// (globalgamemanagers -> globalgamemanager, boot.config -> boot.confi, ...).
// ---------------------------------------------------------------------------

/// Decodifica un codepoint UTF-8 en `s[i..]`. Devuelve (codepoint, bytes consumidos).
/// Secuencia invalida/truncada => U+FFFD consumiendo 1 byte.
fn decode_utf8_at(s: &[u8], i: usize) -> (u32, usize) {
    let c = s[i];
    let rest = s.len() - i;
    if c < 0x80 {
        (c as u32, 1)
    } else if c & 0xE0 == 0xC0 && rest >= 2 && s[i + 1] & 0xC0 == 0x80 {
        ((((c & 0x1F) as u32) << 6) | (s[i + 1] & 0x3F) as u32, 2)
    } else if c & 0xF0 == 0xE0 && rest >= 3 && s[i + 1] & 0xC0 == 0x80 && s[i + 2] & 0xC0 == 0x80 {
        (
            (((c & 0x0F) as u32) << 12)
                | (((s[i + 1] & 0x3F) as u32) << 6)
                | (s[i + 2] & 0x3F) as u32,
            3,
        )
    } else if c & 0xF8 == 0xF0
        && rest >= 4
        && s[i + 1] & 0xC0 == 0x80
        && s[i + 2] & 0xC0 == 0x80
        && s[i + 3] & 0xC0 == 0x80
    {
        (
            (((c & 0x07) as u32) << 18)
                | (((s[i + 1] & 0x3F) as u32) << 12)
                | (((s[i + 2] & 0x3F) as u32) << 6)
                | (s[i + 3] & 0x3F) as u32,
            4,
        )
    } else {
        (0xFFFD, 1)
    }
}

/// Recorre `src` y entrega cada unidad UTF-16 a `emit`. Devuelve la cantidad de unidades.
fn utf8_to_utf16_each(src: &[u8], mut emit: impl FnMut(usize, u16)) -> usize {
    let mut i = 0usize;
    let mut n = 0usize;
    while i < src.len() {
        let (cp, adv) = decode_utf8_at(src, i);
        i += adv;
        if cp >= 0x10000 {
            let v = cp - 0x10000;
            emit(n, 0xD800 | (v >> 10) as u16);
            emit(n + 1, 0xDC00 | (v & 0x3FF) as u16);
            n += 2;
        } else {
            emit(n, cp as u16);
            n += 1;
        }
    }
    n
}

/// Recorre `src` (UTF-16) y entrega cada byte UTF-8 a `emit`. Devuelve la cantidad de bytes.
fn utf16_to_utf8_each(src: &[u16], mut emit: impl FnMut(usize, u8)) -> usize {
    let mut i = 0usize;
    let mut o = 0usize;
    while i < src.len() {
        let w = src[i] as u32;
        i += 1;
        let cp = if (0xD800..0xDC00).contains(&w) && i < src.len() && (0xDC00..0xE000).contains(&(src[i] as u32)) {
            let lo = src[i] as u32;
            i += 1;
            0x10000 + ((w - 0xD800) << 10) + (lo - 0xDC00)
        } else if (0xD800..0xE000).contains(&w) {
            0xFFFD // sustituto suelto
        } else {
            w
        };
        let mut put = |b: u8| {
            emit(o, b);
            o += 1;
        };
        if cp < 0x80 {
            put(cp as u8);
        } else if cp < 0x800 {
            put(0xC0 | (cp >> 6) as u8);
            put(0x80 | (cp & 0x3F) as u8);
        } else if cp < 0x10000 {
            put(0xE0 | (cp >> 12) as u8);
            put(0x80 | ((cp >> 6) & 0x3F) as u8);
            put(0x80 | (cp & 0x3F) as u8);
        } else {
            put(0xF0 | (cp >> 18) as u8);
            put(0x80 | ((cp >> 12) & 0x3F) as u8);
            put(0x80 | ((cp >> 6) & 0x3F) as u8);
            put(0x80 | (cp & 0x3F) as u8);
        }
    }
    o
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MultiByteToWideChar(
    cp: u32,
    _flags: u32,
    src: *const u8,
    cb: i32,
    dst: *mut u16,
    cch: i32,
) -> i32 {
    let _ = cp; // ACP/OEM/UTF-8 => UTF-8 (ver GetCPInfo)
    if src.is_null() || cch < 0 || cb == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // cb < 0: cadena terminada en NUL, el NUL se convierte tambien.
    let len = if cb < 0 { strlen(src) + 1 } else { cb as usize };
    let slice = core::slice::from_raw_parts(src, len);
    if cch == 0 || dst.is_null() {
        return utf8_to_utf16_each(slice, |_, _| {}) as i32;
    }
    let need = utf8_to_utf16_each(slice, |_, _| {});
    if need > cch as usize {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    utf8_to_utf16_each(slice, |k, w| *dst.add(k) = w);
    need as i32
}
}

