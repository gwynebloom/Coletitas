// KERNEL32 (locale "Ex") + api-ms-win-appmodel-runtime + combase (`RoSetErrorReportingFlags`).
//
// Cubre lo que el log de PE/CRT marca como `SIMBOLO NO RESUELTO`:
//   EnumSystemLocalesEx, GetDateFormatEx, GetTimeFormatEx, IsValidLocaleName,
//   LCIDToLocaleName, LocaleNameToLCID, RoSetErrorReportingFlags,
//   AppPolicyGetProcessTerminationMethod (+ las otras AppPolicy* que usa la UCRT).
//
// Ademas reemplaza `GetLocaleInfoW/Ex`: la version anterior devolvia SIEMPRE el nombre del
// locale ("en-US") sin mirar `LCTYPE`, asi que la UCRT recibia basura en cada
// `LOCALE_RETURN_NUMBER` (code pages, etc.) y en los nombres de dias/meses.
//
// Se engancha con `crate::cole_locale::lookup(name)` al inicio de `resolve_gnu_coledll_symbol`
// (antes del `match` grande, asi que gana sobre las versiones viejas de `cole_env`).

use crate::types::set_last_error;
use core::ffi::c_void;

unsafe extern "C" {
    fn strftime(s: *mut u8, max: usize, fmt: *const u8, tm: *const Tm) -> usize;
    fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
    fn time(tloc: *mut i64) -> i64;
}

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

#[repr(C)]
#[derive(Copy, Clone)]
pub struct SysTime {
    pub year: u16,
    pub month: u16,
    pub dow: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub ms: u16,
}

const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_INVALID_PARAMETER: u32 = 87;

// ---------------------------------------------------------------------------
// Helpers de locale
// ---------------------------------------------------------------------------

/// Nombre de locale estilo Windows ("es-AR") en ASCII. Si Linux esta en "C"/"POSIX" => "en-US".
unsafe fn user_locale_ascii(out: &mut [u8; 86]) -> usize {
    let mut w = [0u16; 86];
    let r = crate::cole_env::GetUserDefaultLocaleName(w.as_mut_ptr(), 86);
    let mut n = 0usize;
    if r > 0 {
        while n < 85 && w[n] != 0 && w[n] < 0x80 {
            out[n] = w[n] as u8;
            n += 1;
        }
    }
    let c_like = n == 0
        || (out[0] == b'C' && (n == 1 || out[1] == b'-'))
        || (n >= 5 && &out[..5] == b"POSIX");
    if c_like {
        let d = b"en-US";
        out[..5].copy_from_slice(d);
        n = 5;
    }
    out[n] = 0;
    n
}

fn lcid_for_name(name: &[u8]) -> u32 {
    // tags completos mas comunes; si no, por idioma primario
    let eq = |a: &[u8]| name.len() == a.len() && name.iter().zip(a).all(|(x, y)| x.to_ascii_lowercase() == y.to_ascii_lowercase());
    if eq(b"en-US") { return 0x0409; }
    if eq(b"en-GB") { return 0x0809; }
    if eq(b"es-AR") { return 0x2C0A; }
    if eq(b"es-ES") { return 0x0C0A; }
    if eq(b"es-MX") { return 0x080A; }
    if eq(b"pt-BR") { return 0x0416; }
    if eq(b"pt-PT") { return 0x0816; }
    if eq(b"zh-CN") { return 0x0804; }
    if eq(b"zh-TW") { return 0x0404; }
    if name.is_empty() { return 0x007F; } // invariante
    if name.len() < 2 { return 0x0409; }
    let a = name[0].to_ascii_lowercase();
    let b = name[1].to_ascii_lowercase();
    match (a, b) {
        (b'e', b's') => 0x0C0A,
        (b'e', b'n') => 0x0409,
        (b'p', b't') => 0x0416,
        (b'f', b'r') => 0x040C,
        (b'd', b'e') => 0x0407,
        (b'i', b't') => 0x0410,
        (b'j', b'a') => 0x0411,
        (b'z', b'h') => 0x0804,
        (b'k', b'o') => 0x0412,
        (b'r', b'u') => 0x0419,
        (b'a', b'r') => 0x0401,
        _ => 0x0409,
    }
}

unsafe fn read_wide_ascii(p: *const u16, out: &mut [u8; 86]) -> Option<usize> {
    if p.is_null() {
        return None;
    }
    let mut n = 0usize;
    while n < 85 {
        let c = *p.add(n);
        if c == 0 {
            break;
        }
        out[n] = if c < 0x80 { c as u8 } else { b'?' };
        n += 1;
    }
    out[n] = 0;
    Some(n)
}

/// Copia `src` (ASCII) a `buf` como UTF-16 con la semantica de las APIs de locale:
/// `cch == 0` => devuelve tamaño requerido; buffer chico => ERROR_INSUFFICIENT_BUFFER y 0.
unsafe fn emit_wide(src: &[u8], buf: *mut u16, cch: i32) -> i32 {
    let need = src.len() + 1;
    if cch == 0 {
        return need as i32;
    }
    if buf.is_null() || cch < 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (cch as usize) < need {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (i, &b) in src.iter().enumerate() {
        *buf.add(i) = b as u16;
    }
    *buf.add(src.len()) = 0;
    need as i32
}

// ---------------------------------------------------------------------------
// GetLocaleInfoW / GetLocaleInfoEx (con LCTYPE de verdad)
// ---------------------------------------------------------------------------

const LOCALE_RETURN_NUMBER: u32 = 0x2000_0000;

const DAYS: [&[u8]; 7] = [
    b"Sunday", b"Monday", b"Tuesday", b"Wednesday", b"Thursday", b"Friday", b"Saturday",
];
const DAYS_ABBR: [&[u8]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const MONTHS: [&[u8]; 12] = [
    b"January", b"February", b"March", b"April", b"May", b"June", b"July", b"August",
    b"September", b"October", b"November", b"December",
];
const MONTHS_ABBR: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

enum V {
    S(&'static [u8]),
    N(u32),
    Name,
    Lang,
    Ctry,
    Hex,
}

fn value_for(t: u32) -> Option<V> {
    use V::*;
    Some(match t {
        0x01 | 0x09 => Hex,
        0x02 | 0x04 | 0x1001 => S(b"English"),
        0x03 => S(b"ENU"),
        0x05 | 0x0A => N(1),
        0x06 | 0x08 | 0x1002 => S(b"United States"),
        0x07 => S(b"USA"),
        0x0B | 0x1004 => N(65001),
        0x1011 => N(10000),
        0x0C => S(b","),
        0x0D => N(0),
        0x0E | 0x16 => S(b"."),
        0x0F | 0x17 => S(b","),
        0x10 | 0x18 => S(b"3;0"),
        0x11 | 0x19 => N(2),
        0x12 | 0x1010 => N(1),
        0x13 => S(b"0123456789"),
        0x14 => S(b"$"),
        0x15 => S(b"USD"),
        0x1B | 0x1C => N(0),
        0x1D => S(b"/"),
        0x1E => S(b":"),
        0x1F => S(b"M/d/yyyy"),
        0x20 => S(b"dddd, MMMM d, yyyy"),
        0x1003 => S(b"h:mm:ss tt"),
        0x21 | 0x22 | 0x23 | 0x1005 | 0x25 | 0x100B | 0x100D => N(0),
        0x24 | 0x26 | 0x27 | 0x1009 | 0x1014 => N(1),
        0x28 => S(b"AM"),
        0x29 => S(b"PM"),
        0x100A => N(9),
        0x100C => N(6),
        0x50 => S(b""),
        0x51 => S(b"-"),
        0x59 => Lang,
        0x5A => Ctry,
        0x5C => Name,
        0x2A..=0x30 => S(DAYS[((t - 0x2A + 1) % 7) as usize]), // SDAYNAME1 = lunes
        0x31..=0x37 => S(DAYS_ABBR[((t - 0x31 + 1) % 7) as usize]),
        0x38..=0x43 => S(MONTHS[(t - 0x38) as usize]),
        0x44..=0x4F => S(MONTHS_ABBR[(t - 0x44) as usize]),
        _ => return None,
    })
}

fn dec(mut v: u32, out: &mut [u8; 12]) -> usize {
    let mut tmp = [0u8; 12];
    let mut i = 0;
    if v == 0 {
        tmp[0] = b'0';
        i = 1;
    }
    while v > 0 {
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i += 1;
    }
    for k in 0..i {
        out[k] = tmp[i - 1 - k];
    }
    i
}

unsafe fn locale_info(lc_type: u32, buf: *mut u16, cch: i32) -> i32 {
    let numeric = (lc_type & LOCALE_RETURN_NUMBER) != 0;
    let t = lc_type & 0x0FFF_FFFF & !0x4000_0000;

    let mut name = [0u8; 86];
    let nlen = user_locale_ascii(&mut name);
    let lcid = lcid_for_name(&name[..nlen]);

    let v = value_for(t);

    if numeric {
        let n: u32 = match v {
            Some(V::N(n)) => n,
            Some(V::Hex) => lcid,
            _ => 0,
        };
        if cch == 0 {
            return 2;
        }
        if buf.is_null() || cch < 2 {
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        core::ptr::write_unaligned(buf as *mut u32, n);
        return 2;
    }

    let mut tmp = [0u8; 96];
    let len: usize;
    match v {
        Some(V::S(s)) => {
            len = s.len().min(95);
            tmp[..len].copy_from_slice(&s[..len]);
        }
        Some(V::N(n)) => {
            let mut d = [0u8; 12];
            len = dec(n, &mut d);
            tmp[..len].copy_from_slice(&d[..len]);
        }
        Some(V::Name) => {
            len = nlen;
            tmp[..len].copy_from_slice(&name[..len]);
        }
        Some(V::Lang) => {
            let mut k = 0;
            while k < nlen && name[k] != b'-' {
                k += 1;
            }
            len = k;
            tmp[..len].copy_from_slice(&name[..len]);
        }
        Some(V::Ctry) => {
            let mut k = 0;
            while k < nlen && name[k] != b'-' {
                k += 1;
            }
            let rest = if k < nlen { &name[k + 1..nlen] } else { &b"US"[..] };
            len = rest.len().min(95);
            tmp[..len].copy_from_slice(&rest[..len]);
        }
        Some(V::Hex) => {
            const H: &[u8; 16] = b"0123456789ABCDEF";
            for i in 0..4 {
                tmp[i] = H[((lcid >> ((3 - i) * 4)) & 0xF) as usize];
            }
            len = 4;
        }
        None => {
            len = 0; // tipo desconocido: cadena vacia (exito) en vez de basura
        }
    }
    emit_wide(&tmp[..len], buf, cch)
}

cole_sys::cole_cdecl! {
pub unsafe fn GetLocaleInfoA(lcid: u32, lc_type: u32, buf: *mut u8, cch: i32) -> i32 {
    crate::log::cole_trace_api("GetLocaleInfoA");
    if (lc_type & LOCALE_RETURN_NUMBER) != 0 {
        return locale_info(lc_type, buf as *mut u16, cch / 2) * 2;
    }
    let mut wbuf = [0u16; 128];
    let n = GetLocaleInfoW(lcid, lc_type, wbuf.as_mut_ptr(), 128);
    if n <= 0 {
        return 0;
    }
    if cch == 0 {
        return n;
    }
    if buf.is_null() || cch < n {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    let count = (n as usize).min(127);
    for i in 0..count {
        *buf.add(i) = (wbuf[i] & 0xFF) as u8;
    }
    n
}
}

cole_sys::cole_cdecl! {
pub unsafe fn GetLocaleInfoW(_lcid: u32, lc_type: u32, buf: *mut u16, cch: i32) -> i32 {
    crate::log::cole_trace_api("GetLocaleInfoW");
    locale_info(lc_type, buf, cch)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn GetLocaleInfoEx(_name: *const u16, lc_type: u32, buf: *mut u16, cch: i32) -> i32 {
    crate::log::cole_trace_api("GetLocaleInfoEx");
    locale_info(lc_type, buf, cch)
}
}

// ---------------------------------------------------------------------------
// Nombres / LCID / validacion / enumeracion
// ---------------------------------------------------------------------------

cole_sys::cole_cdecl! {
pub unsafe fn IsValidLocaleName(name: *const u16) -> i32 {
    crate::log::cole_trace_api("IsValidLocaleName");
    let mut tmp = [0u8; 86];
    match read_wide_ascii(name, &mut tmp) {
        Some(n) if n < 85 => {
            // aceptamos "" (invariante), "xx", "xxx", "xx-YY", "xx-Latn-YY"...
            for &c in &tmp[..n] {
                if !(c.is_ascii_alphanumeric() || c == b'-' || c == b'_') {
                    return 0;
                }
            }
            1
        }
        _ => 0,
    }
}
}

