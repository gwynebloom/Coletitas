//! KERNEL32 — entorno, cmdline, code pages, locale del sistema Linux (LANG/LC_*/setlocale).

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use cole_sys::types::{set_last_error, ColeHandle};
use core::ffi::c_void;
use core::ptr;



const LC_ALL: i32 = 6;
const LC_TIME: i32 = 2;
const LC_CTYPE: i32 = 0;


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
    cole_sys::log::cole_trace_api("GetEnvironmentVariableA");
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
    cole_sys::log::cole_trace_api("GetEnvironmentVariableW");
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
    cole_sys::log::cole_trace_api("SetEnvironmentVariableA");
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
    cole_sys::log::cole_trace_api("SetEnvironmentVariableW");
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
    cole_sys::log::cole_trace_api("GetEnvironmentStringsW");
    // Bloque UTF-16: KEY=VAL\0 KEY=VAL\0 \0
    let mut total_chars = 2usize;
    let mut e = cole_sys::vtable::crt_environ();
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
    e = cole_sys::vtable::crt_environ();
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
    cole_sys::log::cole_trace_api("FreeEnvironmentStringsW");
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
    cole_sys::log::cole_trace_api("ExpandEnvironmentStringsW");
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
        let win_exe = crate::k32_ntdll::exe_win_path_bytes();
        if !win_exe.is_empty() && win_exe.len() + 4 < buf.len() {
            buf[o] = b'"';
            o += 1;
            buf[o..o + win_exe.len()].copy_from_slice(win_exe);
            o += win_exe.len();
            buf[o] = b'"';
            o += 1;
            let argc = crate::k32_ntdll::crt_argc();
            let argv = crate::k32_ntdll::crt_argv();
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
    cole_sys::log::cole_trace_api("GetCommandLineA");
    ensure_cmdline();
    *CMD_LINE_A.get()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCommandLineW() -> *mut u16 {
    cole_sys::log::cole_trace_api("GetCommandLineW");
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
    cole_sys::log::cole_trace_api("GetACP");
    CP_UTF8 // Linux desktop: UTF-8
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetOEMCP() -> u32 {
    cole_sys::log::cole_trace_api("GetOEMCP");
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
    cole_sys::log::cole_trace_api("GetCPInfo");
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
    cole_sys::log::cole_trace_api("IsValidCodePage");
    match cp {
        0 | 437 | 850 | 1252 | 65001 | 1200 | 28591 => 1,
        _ => 1, // permisivo
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsDBCSLeadByte(_b: u8) -> i32 {
    cole_sys::log::cole_trace_api("IsDBCSLeadByte");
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
        if cole_sys::log::trace_enabled() {
            cole_sys::log::cole_log_hex("[err122] ", "MB2WC cp=", cp as u64);
            cole_sys::log::cole_log_hex("[err122] ", "  cch=", cch as u64);
            cole_sys::log::cole_log_hex("[err122] ", "  need=", need as u64);
            let mut preview = [0u8; 64];
            let mut k = 0usize;
            while k < 63 && k < slice.len() {
                let b = slice[k];
                if b == 0 { break; }
                preview[k] = if b >= 0x20 && b < 0x7F { b } else { b'.' };
                k += 1;
            }
            if let Ok(ps) = core::str::from_utf8(&preview[..k]) {
                cole_sys::log::cole_log("[err122]   src=", ps);
            }
        }
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    utf8_to_utf16_each(slice, |k, w| *dst.add(k) = w);
    need as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WideCharToMultiByte(
    cp: u32,
    _flags: u32,
    src: *const u16,
    cch: i32,
    dst: *mut u8,
    cb: i32,
    _def: *const u8,
    used_def: *mut i32,
) -> i32 {
    let _ = cp;
    if !used_def.is_null() {
        *used_def = 0;
    }
    if src.is_null() || cb < 0 || cch == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // cch < 0: cadena terminada en NUL, el NUL se convierte tambien.
    let len = if cch < 0 {
        let mut i = 0usize;
        while *src.add(i) != 0 {
            i += 1;
        }
        i + 1
    } else {
        cch as usize
    };
    let slice = core::slice::from_raw_parts(src, len);
    let need = utf16_to_utf8_each(slice, |_, _| {});
    if cb == 0 || dst.is_null() {
        return need as i32;
    }
    if need > cb as usize {
        if cole_sys::log::trace_enabled() { cole_sys::log::cole_log_hex("[err122] ", "WideCharToMultiByte need=", need as u64); }
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    utf16_to_utf8_each(slice, |k, b| *dst.add(k) = b);
    need as i32
}
}

// ---------------------------------------------------------------------------
// String APIs
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn lstrlenA(s: *const u8) -> i32 {
    cole_sys::log::cole_trace_api("lstrlenA");
    if s.is_null() {
        0
    } else {
        strlen(s) as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn lstrlenW(s: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("lstrlenW");
    if s.is_null() {
        return 0;
    }
    let mut i = 0i32;
    while *s.add(i as usize) != 0 {
        i += 1;
    }
    i
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn lstrcmpiA(a: *const u8, b: *const u8) -> i32 {
    cole_sys::log::cole_trace_api("lstrcmpiA");
    if a.is_null() || b.is_null() {
        return 0;
    }
    let mut i = 0usize;
    loop {
        let ca = tolower(*a.add(i) as i32) as u8;
        let cb = tolower(*b.add(i) as i32) as u8;
        if ca != cb || ca == 0 {
            return ca as i32 - cb as i32;
        }
        i += 1;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn lstrcmpiW(a: *const u16, b: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("lstrcmpiW");
    if a.is_null() || b.is_null() {
        return 0;
    }
    let mut i = 0usize;
    loop {
        let mut ca = *a.add(i);
        let mut cb = *b.add(i);
        if ca >= b'A' as u16 && ca <= b'Z' as u16 {
            ca += 32;
        }
        if cb >= b'A' as u16 && cb <= b'Z' as u16 {
            cb += 32;
        }
        if ca != cb || ca == 0 {
            return ca as i32 - cb as i32;
        }
        i += 1;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CompareStringW(
    _locale: u32,
    cmp_flags: u32,
    a: *const u16,
    alen: i32,
    b: *const u16,
    blen: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("CompareStringW");
    // CSTR_LESS_THAN=1 EQUAL=2 GREATER=3
    const NORM_IGNORECASE: u32 = 1;
    let ignore = cmp_flags & NORM_IGNORECASE != 0;
    let mut i = 0usize;
    let al = if alen < 0 { 1_000_000 } else { alen as usize };
    let bl = if blen < 0 { 1_000_000 } else { blen as usize };
    loop {
        if i >= al && i >= bl {
            return 2;
        }
        if i >= al {
            return 1;
        }
        if i >= bl {
            return 3;
        }
        let mut ca = *a.add(i);
        let mut cb = *b.add(i);
        if alen < 0 && ca == 0 && cb == 0 {
            return 2;
        }
        if alen < 0 && ca == 0 {
            return 1;
        }
        if blen < 0 && cb == 0 {
            return 3;
        }
        if ignore {
            if ca >= b'A' as u16 && ca <= b'Z' as u16 {
                ca += 32;
            }
            if cb >= b'A' as u16 && cb <= b'Z' as u16 {
                cb += 32;
            }
        }
        if ca < cb {
            return 1;
        }
        if ca > cb {
            return 3;
        }
        i += 1;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CompareStringA(
    locale: u32,
    flags: u32,
    a: *const u8,
    alen: i32,
    b: *const u8,
    blen: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("CompareStringA");
    // convert stack small
    let mut aw = [0u16; 2048];
    let mut bw = [0u16; 2048];
    let al = if alen < 0 {
        strlen(a)
    } else {
        alen as usize
    };
    let bl = if blen < 0 {
        strlen(b)
    } else {
        blen as usize
    };
    for i in 0..al.min(2047) {
        aw[i] = *a.add(i) as u16;
    }
    for i in 0..bl.min(2047) {
        bw[i] = *b.add(i) as u16;
    }
    CompareStringW(
        locale,
        flags,
        aw.as_ptr(),
        al as i32,
        bw.as_ptr(),
        bl as i32,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetStringTypeW(
    _info_type: u32,
    src: *const u16,
    cch: i32,
    char_type: *mut u16,
) -> i32 {
    cole_sys::log::cole_trace_api("GetStringTypeW");
    if src.is_null() || char_type.is_null() {
        return 0;
    }
    let n = if cch < 0 {
        let mut i = 0usize;
        while *src.add(i) != 0 {
            i += 1;
        }
        i
    } else {
        cch as usize
    };
    for i in 0..n {
        let c = *src.add(i);
        let mut t = 0u16;
        // C1_* rough
        if c >= b'0' as u16 && c <= b'9' as u16 {
            t |= 0x4; // digit
        }
        if (c >= b'A' as u16 && c <= b'Z' as u16) || (c >= b'a' as u16 && c <= b'z' as u16) {
            t |= 0x1; // alpha
        }
        if c == b' ' as u16 || c == 9 {
            t |= 0x8; // space
        }
        if c < 32 {
            t |= 0x20;
        }
        *char_type.add(i) = t;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LCMapStringW(
    _locale: u32,
    map_flags: u32,
    src: *const u16,
    cch_src: i32,
    dest: *mut u16,
    cch_dest: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("LCMapStringW");
    const LCMAP_LOWERCASE: u32 = 0x100;
    const LCMAP_UPPERCASE: u32 = 0x200;
    if src.is_null() {
        return 0;
    }
    let n = if cch_src < 0 {
        let mut i = 0usize;
        while *src.add(i) != 0 {
            i += 1;
        }
        i + 1
    } else {
        cch_src as usize
    };
    if cch_dest == 0 {
        return n as i32;
    }
    if dest.is_null() {
        return 0;
    }
    let copy = n.min(cch_dest as usize);
    for i in 0..copy {
        let mut c = *src.add(i);
        if map_flags & LCMAP_LOWERCASE != 0 && c >= b'A' as u16 && c <= b'Z' as u16 {
            c += 32;
        }
        if map_flags & LCMAP_UPPERCASE != 0 && c >= b'a' as u16 && c <= b'z' as u16 {
            c -= 32;
        }
        *dest.add(i) = c;
    }
    copy as i32
}
}

// ---------------------------------------------------------------------------
// Locale info from system
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetStringTypeA(
    _locale: u32,
    _info_type: u32,
    src: *const u8,
    cch: i32,
    char_type: *mut u16,
) -> i32 {
    cole_sys::log::cole_trace_api("GetStringTypeA");
    if src.is_null() || char_type.is_null() {
        return 0;
    }
    let n = if cch < 0 {
        let mut i = 0usize;
        while *src.add(i) != 0 {
            i += 1;
        }
        i
    } else {
        cch as usize
    };
    for i in 0..n {
        let c = *src.add(i);
        let mut t = 0u16;
        if c >= b'A' && c <= b'Z' {
            t |= 0x0101; // C1_UPPER | C1_ALPHA
        } else if c >= b'a' && c <= b'z' {
            t |= 0x0102; // C1_LOWER | C1_ALPHA
        }
        if c >= b'0' && c <= b'9' {
            t |= 0x0084; // C1_DIGIT | C1_XDIGIT
        } else if (c >= b'A' && c <= b'F') || (c >= b'a' && c <= b'f') {
            t |= 0x0080; // C1_XDIGIT
        }
        if c == b' ' || c == b'\t' {
            t |= 0x0048; // C1_SPACE | C1_BLANK
        } else if c == b'\n' || c == b'\r' || c == 0x0B || c == 0x0C {
            t |= 0x0008; // C1_SPACE
        }
        if c < 0x20 || c == 0x7F {
            t |= 0x0020; // C1_CNTRL
        } else if (c >= 0x21 && c <= 0x2F)
            || (c >= 0x3A && c <= 0x40)
            || (c >= 0x5B && c <= 0x60)
            || (c >= 0x7B && c <= 0x7E)
        {
            t |= 0x0010; // C1_PUNCT
        }
        *char_type.add(i) = t;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LCMapStringA(
    _locale: u32,
    map_flags: u32,
    src: *const u8,
    cch_src: i32,
    dest: *mut u8,
    cch_dest: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("LCMapStringA");
    const LCMAP_LOWERCASE: u32 = 0x100;
    const LCMAP_UPPERCASE: u32 = 0x200;
    if src.is_null() {
        return 0;
    }
    let n = if cch_src < 0 {
        let mut i = 0usize;
        while *src.add(i) != 0 {
            i += 1;
        }
        i + 1
    } else {
        cch_src as usize
    };
    if cch_dest == 0 {
        return n as i32;
    }
    if dest.is_null() {
        return 0;
    }
    let copy = n.min(cch_dest as usize);
    for i in 0..copy {
        let mut c = *src.add(i);
        if map_flags & LCMAP_LOWERCASE != 0 && c >= b'A' && c <= b'Z' {
            c += 32;
        }
        if map_flags & LCMAP_UPPERCASE != 0 && c >= b'a' && c <= b'z' {
            c -= 32;
        }
        *dest.add(i) = c;
    }
    copy as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetHandleCount(u_number: u32) -> u32 {
    cole_sys::log::cole_trace_api("SetHandleCount");
    u_number
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FatalAppExitA(_action: u32, msg: *const u8) {
    cole_sys::log::cole_trace_api("FatalAppExitA");
    if !msg.is_null() && cole_sys::types::is_valid_user_ptr(msg as usize) {
        let mut len = 0usize;
        while len < 512 && *msg.add(len) != 0 {
            len += 1;
        }
        if let Ok(s) = core::str::from_utf8(core::slice::from_raw_parts(msg, len)) {
            cole_sys::log::cole_log("[FatalAppExitA] ", s);
        }
    }
    cole_sys::syscall::mem_proc::exit_group(1);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FatalAppExitW(_action: u32, msg: *const u16) {
    cole_sys::log::cole_trace_api("FatalAppExitW");
    if !msg.is_null() && cole_sys::types::is_valid_user_ptr(msg as usize) {
        let mut buf = [0u8; 512];
        let mut n = 0usize;
        while n < 511 {
            let c = *msg.add(n);
            if c == 0 {
                break;
            }
            buf[n] = if c < 128 { c as u8 } else { b'?' };
            n += 1;
        }
        if let Ok(s) = core::str::from_utf8(&buf[..n]) {
            cole_sys::log::cole_log("[FatalAppExitW] ", s);
        }
    }
    cole_sys::syscall::mem_proc::exit_group(1);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CorExitProcess(code: i32) {
    cole_sys::log::cole_trace_api("CorExitProcess");
    cole_sys::syscall::mem_proc::exit_group(code);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserDefaultLCID() -> u32 {
    cole_sys::log::cole_trace_api("GetUserDefaultLCID");
    let mut raw = [0u8; 64];
    sys_locale_raw(&mut raw);
    locale_to_lcid(&raw)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserDefaultLocaleName(buf: *mut u16, cch: i32) -> i32 {
    cole_sys::log::cole_trace_api("GetUserDefaultLocaleName");
    if buf.is_null() || cch <= 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut raw = [0u8; 64];
    sys_locale_raw(&mut raw);
    let mut name = [0u8; 64];
    locale_to_win_name(&raw, &mut name);
    let n = utf8_to_utf16(buf, cch as usize, &name);
    (n + 1) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsValidLocale(_lcid: u32, _flags: u32) -> i32 {
    cole_sys::log::cole_trace_api("IsValidLocale");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumSystemLocalesW(callback: usize, _flags: u32) -> i32 {
    cole_sys::log::cole_trace_api("EnumSystemLocalesW");
    if callback == 0 {
        return 0;
    }
    // Una entrada: locale actual como string LCID hex
    let lcid = GetUserDefaultLCID();
    let mut s = [0u16; 16];
    // "%08x"
    let hex = b"0123456789ABCDEF";
    for i in 0..8 {
        let shift = (7 - i) * 4;
        s[i] = hex[((lcid >> shift) & 0xF) as usize] as u16;
    }
    s[8] = 0;
    type Cb = cole_sys::cole_winapi_ty!(unsafe fn(*mut u16) -> i32);
    let f: Cb = core::mem::transmute(callback);
    f(s.as_mut_ptr());
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLocaleInfoW(
    lcid: u32,
    lc_type: u32,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetLocaleInfoW");
    let mut raw = [0u8; 64];
    sys_locale_raw(&mut raw);
    let mut name = [0u8; 64];
    locale_to_win_name(&raw, &mut name);
    // LOCALE_SNAME = 0x5c, LOCALE_SLANGUAGE rough
    let loc_str: &[u8] = &name;
    let _ = (lcid, lc_type);
    if cch == 0 {
        return (cstr_len_u8(loc_str.as_ptr()) + 1) as i32;
    }
    if buf.is_null() {
        return 0;
    }
    let n = utf8_to_utf16(buf, cch as usize, loc_str);
    (n + 1) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTimeFormatW(
    _lcid: u32,
    _flags: u32,
    st: *const SystemTime,
    _fmt: *const u16,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetTimeFormatW");
    
    let mut tm = Tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 1,
        tm_mon: 0,
        tm_year: 70,
        tm_wday: 0,
        tm_yday: 0,
        tm_isdst: -1,
        tm_gmtoff: 0,
        tm_zone: ptr::null(),
    };
    if !st.is_null() {
        tm.tm_year = (*st).year as i32 - 1900;
        tm.tm_mon = (*st).month as i32 - 1;
        tm.tm_mday = (*st).day as i32;
        tm.tm_hour = (*st).hour as i32;
        tm.tm_min = (*st).minute as i32;
        tm.tm_sec = (*st).second as i32;
    } else {
        let mut t = 0i64;
        time(&mut t);
        localtime_r(&t, &mut tm);
    }
    setlocale(LC_TIME, b"\0".as_ptr());
    let mut out = [0u8; 64];
    strftime(out.as_mut_ptr(), out.len(), b"%H:%M:%S\0".as_ptr(), &tm);
    if cch == 0 {
        return (strlen(out.as_ptr()) + 1) as i32;
    }
    if buf.is_null() {
        return 0;
    }
    let n = utf8_to_utf16(buf, cch as usize, &out);
    (n + 1) as i32
}
}

#[repr(C)]
pub struct SystemTime {
    pub year: u16,
    pub month: u16,
    pub day_of_week: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDateFormatW(
    _lcid: u32,
    _flags: u32,
    st: *const SystemTime,
    _fmt: *const u16,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetDateFormatW");
    let mut tm = Tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 1,
        tm_mon: 0,
        tm_year: 70,
        tm_wday: 0,
        tm_yday: 0,
        tm_isdst: -1,
        tm_gmtoff: 0,
        tm_zone: ptr::null(),
    };
    if !st.is_null() {
        tm.tm_year = (*st).year as i32 - 1900;
        tm.tm_mon = (*st).month as i32 - 1;
        tm.tm_mday = (*st).day as i32;
    } else {
        let mut t = 0i64;
        time(&mut t);
        localtime_r(&t, &mut tm);
    }
    setlocale(LC_TIME, b"\0".as_ptr());
    let mut out = [0u8; 64];
    strftime(out.as_mut_ptr(), out.len(), b"%x\0".as_ptr(), &tm);
    if cch == 0 {
        return (strlen(out.as_ptr()) + 1) as i32;
    }
    if buf.is_null() {
        return 0;
    }
    let n = utf8_to_utf16(buf, cch as usize, &out);
    (n + 1) as i32
}
}

// ---------------------------------------------------------------------------
// Windows / System directories (sintéticos) + SetDllDirectory
// ---------------------------------------------------------------------------

static DLL_DIR: SyncCell<[u8; 512]> = SyncCell::new([0u8; 512]);
pub const MAX_ADDED_DLL_DIRS: usize = 16;
static ADDED_DLL_DIRS: SyncCell<[[u8; 512]; MAX_ADDED_DLL_DIRS]> =
    SyncCell::new([[0u8; 512]; MAX_ADDED_DLL_DIRS]);

pub unsafe fn cole_add_dll_directory_utf8(raw_path: &[u8]) -> *mut c_void {
    let mut norm = [0u8; 512];
    let mut rlen = 0usize;
    while rlen < raw_path.len() && raw_path[rlen] != 0 {
        rlen += 1;
    }
    if rlen == 0 {
        return ptr::null_mut();
    }
    let mut start = 0usize;
    if rlen >= 4
        && (raw_path[0] == b'\\' || raw_path[0] == b'/')
        && (raw_path[1] == b'\\' || raw_path[1] == b'/' || raw_path[1] == b'?')
        && (raw_path[2] == b'?' || raw_path[2] == b'.')
        && (raw_path[3] == b'\\' || raw_path[3] == b'/')
    {
        start = 4;
    }
    if rlen >= start + 2 && raw_path[start + 1] == b':' {
        start += 2;
    }
    let mut nlen = 0usize;
    for &b in &raw_path[start..rlen] {
        if nlen < 509 {
            norm[nlen] = if b == b'\\' { b'/' } else { b };
            nlen += 1;
        }
    }
    if nlen == 0 {
        return ptr::null_mut();
    }
    if norm[nlen - 1] != b'/' {
        norm[nlen] = b'/';
        nlen += 1;
    }
    norm[nlen] = 0;

    let dirs = &mut *ADDED_DLL_DIRS.get();
    for i in 0..MAX_ADDED_DLL_DIRS {
        if dirs[i][0] != 0 && dirs[i][..=nlen] == norm[..=nlen] {
            return (0xADD1_0001usize + i) as *mut c_void;
        }
    }
    for i in 0..MAX_ADDED_DLL_DIRS {
        if dirs[i][0] == 0 {
            dirs[i][..=nlen].copy_from_slice(&norm[..=nlen]);
            return (0xADD1_0001usize + i) as *mut c_void;
        }
    }
    0xADD1_0001usize as *mut c_void
}

pub unsafe fn cole_add_dll_directory_w(new_directory: *const u16) -> *mut c_void {
    if new_directory.is_null() || *new_directory == 0 {
        return ptr::null_mut();
    }
    let mut buf = [0u8; 512];
    utf16_to_utf8(&mut buf, new_directory, 510);
    cole_add_dll_directory_utf8(&buf)
}

pub unsafe fn cole_remove_dll_directory(cookie: *mut c_void) -> i32 {
    let c = cookie as usize;
    if c >= 0xADD1_0001 && c < 0xADD1_0001 + MAX_ADDED_DLL_DIRS {
        let idx = c - 0xADD1_0001;
        (*ADDED_DLL_DIRS.get())[idx][0] = 0;
        return 1;
    }
    0
}

pub fn cole_get_added_dll_dir(idx: usize) -> *const u8 {
    if idx >= MAX_ADDED_DLL_DIRS {
        return ptr::null();
    }
    unsafe {
        let d = &(*ADDED_DLL_DIRS.get())[idx];
        if d[0] == 0 {
            ptr::null()
        } else {
            d.as_ptr()
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowsDirectoryW(buf: *mut u16, size: u32) -> u32 {
    cole_sys::log::cole_trace_api("GetWindowsDirectoryW");
    let s = b"C:\\Windows\0";
    if buf.is_null() || size < 11 {
        return 11;
    }
    utf8_to_utf16(buf, size as usize, s) as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32 {
    cole_sys::log::cole_trace_api("GetSystemDirectoryW");
    let s = b"C:\\Windows\\System32\0";
    if buf.is_null() || size < 20 {
        return 20;
    }
    utf8_to_utf16(buf, size as usize, s) as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDirectoryA(buf: *mut u8, size: u32) -> u32 {
    cole_sys::log::cole_trace_api("GetSystemDirectoryA");
    let s = b"C:\\Windows\\System32";
    if buf.is_null() || size < 20 {
        return 20;
    }
    let n = s.len().min(size as usize - 1);
    for i in 0..n {
        *buf.add(i) = s[i];
    }
    *buf.add(n) = 0;
    n as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDllDirectoryW(path: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("SetDllDirectoryW");
    let d = &mut *DLL_DIR.get();
    if path.is_null() {
        d[0] = 0;
        return 1;
    }
    if *path == 0 {
        return 1;
    }
    utf16_to_utf8(d, path, 511);
    let _ = cole_add_dll_directory_utf8(d);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDllDirectoryA(path: *const u8) -> i32 {
    cole_sys::log::cole_trace_api("SetDllDirectoryA");
    let d = &mut *DLL_DIR.get();
    if path.is_null() {
        d[0] = 0;
        return 1;
    }
    if *path == 0 {
        return 1;
    }
    let n = strlen(path).min(510);
    for i in 0..n {
        d[i] = *path.add(i);
    }
    d[n] = 0;
    let _ = cole_add_dll_directory_utf8(&d[..=n]);
    1
}
}

/// Para el loader: directorio extra de búsqueda de DLLs (UTF-8).
pub fn cole_dll_directory() -> *const u8 {
    unsafe {
        let d = &*DLL_DIR.get();
        if d[0] == 0 {
            ptr::null()
        } else {
            d.as_ptr()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_nt_get_dll_directory() -> *const u8 {
    cole_dll_directory()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_nt_get_added_dll_dir(idx: usize) -> *const u8 {
    if idx >= MAX_ADDED_DLL_DIRS {
        return ptr::null();
    }
    let d = &(*ADDED_DLL_DIRS.get())[idx];
    if d[0] == 0 {
        ptr::null()
    } else {
        d.as_ptr()
    }
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CompareStringEx(
    _locale: *const u16,
    flags: u32,
    s1: *const u16,
    c1: i32,
    s2: *const u16,
    c2: i32,
    _version: *mut c_void,
    _reserved: *mut c_void,
    _param: isize,
) -> i32 {
    cole_sys::log::cole_trace_api("CompareStringEx");
    CompareStringW(0x400, flags, s1, c1, s2, c2)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLocaleInfoEx(
    _locale: *const u16,
    lc_type: u32,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetLocaleInfoEx");
    GetLocaleInfoW(0x400, lc_type, buf, cch)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LCMapStringEx(
    _locale: *const u16,
    flags: u32,
    src: *const u16,
    cch_src: i32,
    dest: *mut u16,
    cch_dest: i32,
    _version: *mut c_void,
    _reserved: *mut c_void,
    _param: isize,
) -> i32 {
    cole_sys::log::cole_trace_api("LCMapStringEx");
    LCMapStringW(0x400, flags, src, cch_src, dest, cch_dest)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AreFileApisANSI() -> i32 {
    cole_sys::log::cole_trace_api("AreFileApisANSI");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFileApisToANSI() {
    cole_sys::log::cole_trace_api("SetFileApisToANSI");
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFileApisToOEM() {
    cole_sys::log::cole_trace_api("SetFileApisToOEM");
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetThreadLocale() -> u32 {
    cole_sys::log::cole_trace_api("GetThreadLocale");
    GetUserDefaultLCID()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadLocale(_lcid: u32) -> i32 {
    cole_sys::log::cole_trace_api("SetThreadLocale");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDefaultLCID() -> u32 {
    cole_sys::log::cole_trace_api("GetSystemDefaultLCID");
    GetUserDefaultLCID()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDefaultLangID() -> u16 {
    cole_sys::log::cole_trace_api("GetSystemDefaultLangID");
    (GetUserDefaultLCID() & 0xFFFF) as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserDefaultLangID() -> u16 {
    cole_sys::log::cole_trace_api("GetUserDefaultLangID");
    (GetUserDefaultLCID() & 0xFFFF) as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDefaultUILanguage() -> u16 {
    cole_sys::log::cole_trace_api("GetSystemDefaultUILanguage");
    (GetUserDefaultLCID() & 0xFFFF) as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserDefaultUILanguage() -> u16 {
    cole_sys::log::cole_trace_api("GetUserDefaultUILanguage");
    (GetUserDefaultLCID() & 0xFFFF) as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDefaultLocaleName(buf: *mut u16, cch: i32) -> i32 {
    cole_sys::log::cole_trace_api("GetSystemDefaultLocaleName");
    GetUserDefaultLocaleName(buf, cch)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetEnvironmentStringsA() -> *mut u8 {
    cole_sys::log::cole_trace_api("GetEnvironmentStringsA");
    let mut total_bytes = 2usize;
    let mut e = cole_sys::vtable::crt_environ();
    if e.is_null() {
        let p = malloc(2) as *mut u8;
        if !p.is_null() {
            *p = 0;
            *p.add(1) = 0;
        }
        return p;
    }
    while !(*e).is_null() {
        let s = *e;
        total_bytes += strlen(s) + 1;
        e = e.add(1);
    }
    let p = malloc(total_bytes) as *mut u8;
    if p.is_null() {
        return ptr::null_mut();
    }
    let mut o = 0usize;
    e = cole_sys::vtable::crt_environ();
    while !(*e).is_null() {
        let s = *e;
        let n = strlen(s);
        for i in 0..=n {
            *p.add(o + i) = *s.add(i);
        }
        o += n + 1;
        e = e.add(1);
    }
    *p.add(o) = 0;
    p
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetEnvironmentStrings() -> *mut u8 {
    GetEnvironmentStringsA()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeEnvironmentStringsA(s: *mut u8) -> i32 {
    cole_sys::log::cole_trace_api("FreeEnvironmentStringsA");
    if !s.is_null() {
        free(s as *mut c_void);
    }
    1
}
}
