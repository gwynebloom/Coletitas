//! (antes del `match` grande, asi que gana sobre las versiones viejas de `cole_env`).
//! Se engancha con `crate::cole_locale::lookup(name)` al inicio de `resolve_gnu_coledll_symbol`
//!
//! `LOCALE_RETURN_NUMBER` (code pages, etc.) y en los nombres de dias/meses.
//! locale ("en-US") sin mirar `LCTYPE`, asi que la UCRT recibia basura en cada
//! Ademas reemplaza `GetLocaleInfoW/Ex`: la version anterior devolvia SIEMPRE el nombre del
//!
//!   AppPolicyGetProcessTerminationMethod (+ las otras AppPolicy* que usa la UCRT).
//!   LCIDToLocaleName, LocaleNameToLCID, RoSetErrorReportingFlags,
//!   EnumSystemLocalesEx, GetDateFormatEx, GetTimeFormatEx, IsValidLocaleName,
//! Cubre lo que el log de PE/CRT marca como `SIMBOLO NO RESUELTO`:
//!
//! KERNEL32 (locale "Ex") + api-ms-win-appmodel-runtime + combase (`RoSetErrorReportingFlags`).

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use cole_sys::types::set_last_error;
use core::ffi::c_void;



use cole_sys::time_fmt::Tm;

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

cole_sys::cole_winapi! {
pub unsafe fn GetLocaleInfoA(lcid: u32, lc_type: u32, buf: *mut u8, cch: i32) -> i32 {
    cole_sys::log::cole_trace_api("GetLocaleInfoA");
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

cole_sys::cole_winapi! {
pub unsafe fn GetLocaleInfoW(_lcid: u32, lc_type: u32, buf: *mut u16, cch: i32) -> i32 {
    cole_sys::log::cole_trace_api("GetLocaleInfoW");
    locale_info(lc_type, buf, cch)
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetLocaleInfoEx(_name: *const u16, lc_type: u32, buf: *mut u16, cch: i32) -> i32 {
    cole_sys::log::cole_trace_api("GetLocaleInfoEx");
    locale_info(lc_type, buf, cch)
}
}

// ---------------------------------------------------------------------------
// Nombres / LCID / validacion / enumeracion
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
pub unsafe fn IsValidLocaleName(name: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("IsValidLocaleName");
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

cole_sys::cole_winapi! {
pub unsafe fn LCIDToLocaleName(lcid: u32, buf: *mut u16, cch: i32, _flags: u32) -> i32 {
    cole_sys::log::cole_trace_api("LCIDToLocaleName");
    let s: &[u8] = match lcid {
        0x0409 => b"en-US",
        0x0809 => b"en-GB",
        0x2C0A => b"es-AR",
        0x0C0A | 0x040A => b"es-ES",
        0x080A => b"es-MX",
        0x0416 => b"pt-BR",
        0x0816 => b"pt-PT",
        0x040C => b"fr-FR",
        0x0407 => b"de-DE",
        0x0410 => b"it-IT",
        0x0411 => b"ja-JP",
        0x0412 => b"ko-KR",
        0x0419 => b"ru-RU",
        0x0401 => b"ar-SA",
        0x0804 => b"zh-CN",
        0x0404 => b"zh-TW",
        0x007F => b"",
        0x0400 | 0x0800 | 0x0000 => {
            let mut name = [0u8; 86];
            let n = user_locale_ascii(&mut name);
            return emit_wide(&name[..n], buf, cch);
        }
        _ => {
            set_last_error(ERROR_INVALID_PARAMETER);
            return 0;
        }
    };
    // invariante devuelve 1 (solo el terminador), como Windows
    emit_wide(s, buf, cch)
}
}

cole_sys::cole_winapi! {
pub unsafe fn LocaleNameToLCID(name: *const u16, _flags: u32) -> u32 {
    cole_sys::log::cole_trace_api("LocaleNameToLCID");
    let mut tmp = [0u8; 86];
    match read_wide_ascii(name, &mut tmp) {
        None => {
            let mut u = [0u8; 86];
            let n = user_locale_ascii(&mut u);
            lcid_for_name(&u[..n])
        }
        Some(n) => {
            for c in tmp[..n].iter_mut() {
                if *c == b'_' {
                    *c = b'-';
                }
            }
            lcid_for_name(&tmp[..n])
        }
    }
}
}

type EnumProcEx = cole_sys::cole_winapi_ty!(unsafe fn(*mut u16, u32, isize) -> i32);

cole_sys::cole_winapi! {
pub unsafe fn EnumSystemLocalesEx(
    proc_: usize,
    flags: u32,
    lparam: isize,
    _reserved: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("EnumSystemLocalesEx");
    if proc_ == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let f: EnumProcEx = core::mem::transmute(proc_);
    let mut name = [0u8; 86];
    let n = user_locale_ascii(&mut name);
    let mut cands: [&[u8]; 2] = [&name[..n], b"en-US"];
    let count = if &name[..n] == b"en-US" { 1 } else { 2 };
    for k in 0..count {
        let s = cands[k];
        let mut w = [0u16; 86];
        for (i, &b) in s.iter().enumerate() {
            w[i] = b as u16;
        }
        if f(w.as_mut_ptr(), flags, lparam) == 0 {
            break;
        }
    }
    1
}
}

// ---------------------------------------------------------------------------
// GetDateFormatEx / GetTimeFormatEx
// ---------------------------------------------------------------------------

struct Out {
    b: [u8; 192],
    n: usize,
}
impl Out {
    fn put(&mut self, s: &[u8]) {
        for &c in s {
            if self.n < self.b.len() - 1 {
                self.b[self.n] = c;
                self.n += 1;
            }
        }
    }
    fn num(&mut self, v: u32, width: usize) {
        let mut d = [0u8; 12];
        let l = dec(v, &mut d);
        for _ in l..width {
            self.put(b"0");
        }
        self.put(&d[..l]);
    }
}

fn run_len(p: &[u8], i: usize) -> usize {
    let c = p[i];
    let mut r = 1;
    while i + r < p.len() && p[i + r] == c {
        r += 1;
    }
    r
}

fn apply_pattern(pat: &[u8], st: &SysTime, out: &mut Out) {
    let mut i = 0;
    while i < pat.len() {
        let c = pat[i];
        if c == b'\'' {
            i += 1;
            while i < pat.len() {
                if pat[i] == b'\'' {
                    if i + 1 < pat.len() && pat[i + 1] == b'\'' {
                        out.put(b"'");
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                out.put(&pat[i..i + 1]);
                i += 1;
            }
            continue;
        }
        let r = run_len(pat, i);
        let dow = (st.dow as usize) % 7;
        let mon = (st.month as usize).clamp(1, 12) - 1;
        match c {
            b'd' => match r {
                1 => out.num(st.day as u32, 1),
                2 => out.num(st.day as u32, 2),
                3 => out.put(DAYS_ABBR[dow]),
                _ => out.put(DAYS[dow]),
            },
            b'M' => match r {
                1 => out.num(st.month as u32, 1),
                2 => out.num(st.month as u32, 2),
                3 => out.put(MONTHS_ABBR[mon]),
                _ => out.put(MONTHS[mon]),
            },
            b'y' => match r {
                1 => out.num(st.year as u32 % 100, 1),
                2 => out.num(st.year as u32 % 100, 2),
                _ => out.num(st.year as u32, 4),
            },
            b'g' => out.put(b"A.D."),
            b'h' => {
                let h = match st.hour % 12 {
                    0 => 12,
                    x => x,
                };
                out.num(h as u32, if r >= 2 { 2 } else { 1 });
            }
            b'H' => out.num(st.hour as u32, if r >= 2 { 2 } else { 1 }),
            b'm' => out.num(st.minute as u32, if r >= 2 { 2 } else { 1 }),
            b's' => out.num(st.second as u32, if r >= 2 { 2 } else { 1 }),
            b't' => {
                let pm = st.hour >= 12;
                if r >= 2 {
                    out.put(if pm { b"PM" } else { b"AM" });
                } else {
                    out.put(if pm { b"P" } else { b"A" });
                }
            }
            _ => {
                let l = if c < 0x80 { c } else { b'?' };
                for _ in 0..r {
                    out.put(&[l]);
                }
            }
        }
        i += r;
    }
}

unsafe fn now_systime() -> SysTime {
    let mut t = 0i64;
    time(&mut t);
    let mut tm: Tm = core::mem::zeroed();
    localtime_r(&t, &mut tm);
    SysTime {
        year: (tm.tm_year + 1900) as u16,
        month: (tm.tm_mon + 1) as u16,
        dow: tm.tm_wday as u16,
        day: tm.tm_mday as u16,
        hour: tm.tm_hour as u16,
        minute: tm.tm_min as u16,
        second: tm.tm_sec as u16,
        ms: 0,
    }
}

unsafe fn fmt_common(st: *const SysTime, fmt: *const u16, default_pat: &[u8], buf: *mut u16, cch: i32) -> i32 {
    let st = if st.is_null() { now_systime() } else { *st };
    let mut pat = [0u8; 86];
    let plen = match read_wide_ascii(fmt, &mut pat) {
        Some(n) => n,
        None => {
            let l = default_pat.len().min(85);
            pat[..l].copy_from_slice(&default_pat[..l]);
            l
        }
    };
    let mut o = Out { b: [0u8; 192], n: 0 };
    apply_pattern(&pat[..plen], &st, &mut o);
    emit_wide(&o.b[..o.n], buf, cch)
}

cole_sys::cole_winapi! {
pub unsafe fn GetDateFormatEx(
    _locale: *const u16,
    flags: u32,
    st: *const SysTime,
    fmt: *const u16,
    buf: *mut u16,
    cch: i32,
    _calendar: *const u16,
) -> i32 {
    cole_sys::log::cole_trace_api("GetDateFormatEx");
    let def: &[u8] = if (flags & 0x2) != 0 { b"dddd, MMMM d, yyyy" } else { b"M/d/yyyy" };
    fmt_common(st, fmt, def, buf, cch)
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetTimeFormatEx(
    _locale: *const u16,
    flags: u32,
    st: *const SysTime,
    fmt: *const u16,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetTimeFormatEx");
    // TIME_NOMINUTESORSECONDS=1, TIME_NOSECONDS=2, TIME_FORCE24HOURFORMAT=8
    let def: &[u8] = match (flags & 0x1 != 0, flags & 0x2 != 0, flags & 0x8 != 0) {
        (true, _, true) => b"HH",
        (true, _, false) => b"h tt",
        (_, true, true) => b"HH:mm",
        (_, true, false) => b"h:mm tt",
        (_, _, true) => b"HH:mm:ss",
        _ => b"h:mm:ss tt",
    };
    fmt_common(st, fmt, def, buf, cch)
}
}

// ---------------------------------------------------------------------------
// api-ms-win-appmodel-runtime-l1-1-x  (la UCRT las llama en exit/abort/arranque)
// ---------------------------------------------------------------------------

// `AppPolicyProcessTerminationMethod_ExitProcess` = 0
cole_sys::cole_winapi! {
pub unsafe fn AppPolicyGetProcessTerminationMethod(_token: isize, policy: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("AppPolicyGetProcessTerminationMethod");
    if policy.is_null() {
        return ERROR_INVALID_PARAMETER as i32;
    }
    *policy = 0;
    0
}
}

// `AppPolicyThreadInitializationType_None` = 0
cole_sys::cole_winapi! {
pub unsafe fn AppPolicyGetThreadInitializationType(_token: isize, policy: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("AppPolicyGetThreadInitializationType");
    if policy.is_null() {
        return ERROR_INVALID_PARAMETER as i32;
    }
    *policy = 0;
    0
}
}

// `AppPolicyShowDeveloperDiagnostic_None` = 0
cole_sys::cole_winapi! {
pub unsafe fn AppPolicyGetShowDeveloperDiagnostic(_token: isize, policy: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("AppPolicyGetShowDeveloperDiagnostic");
    if policy.is_null() {
        return ERROR_INVALID_PARAMETER as i32;
    }
    *policy = 0;
    0
}
}

// `AppPolicyWindowingModel_ClassicDesktop` = 2
cole_sys::cole_winapi! {
pub unsafe fn AppPolicyGetWindowingModel(_token: isize, policy: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("AppPolicyGetWindowingModel");
    if policy.is_null() {
        return ERROR_INVALID_PARAMETER as i32;
    }
    *policy = 2;
    0
}
}

// ---------------------------------------------------------------------------
// combase: RoSetErrorReportingFlags
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
pub unsafe fn RoSetErrorReportingFlags(_flags: u32) -> i32 {
    cole_sys::log::cole_trace_api("RoSetErrorReportingFlags");
    0 // S_OK
}
}

// ---------------------------------------------------------------------------
// Resolver
// ---------------------------------------------------------------------------

#[inline(always)]
fn a(p: *const ()) -> usize {
    p as usize
}

/// Devuelve la direccion del simbolo si lo implementa este modulo, o 0.
pub unsafe fn lookup(name: &[u8]) -> usize {
    match name {
        b"GetLocaleInfoA" => a(GetLocaleInfoA as *const ()),
        b"GetLocaleInfoW" => a(GetLocaleInfoW as *const ()),
        b"GetLocaleInfoEx" => a(GetLocaleInfoEx as *const ()),
        b"IsValidLocaleName" => a(IsValidLocaleName as *const ()),
        b"LCIDToLocaleName" => a(LCIDToLocaleName as *const ()),
        b"LocaleNameToLCID" => a(LocaleNameToLCID as *const ()),
        b"EnumSystemLocalesEx" => a(EnumSystemLocalesEx as *const ()),
        b"GetDateFormatEx" => a(GetDateFormatEx as *const ()),
        b"GetTimeFormatEx" => a(GetTimeFormatEx as *const ()),
        b"AppPolicyGetProcessTerminationMethod" => a(AppPolicyGetProcessTerminationMethod as *const ()),
        b"AppPolicyGetThreadInitializationType" => a(AppPolicyGetThreadInitializationType as *const ()),
        b"AppPolicyGetShowDeveloperDiagnostic" => a(AppPolicyGetShowDeveloperDiagnostic as *const ()),
        b"AppPolicyGetWindowingModel" => a(AppPolicyGetWindowingModel as *const ()),
        b"RoSetErrorReportingFlags" => a(RoSetErrorReportingFlags as *const ()),
        b"CompareStringOrdinal" => a(CompareStringOrdinal as *const ()),
        _ => 0,
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CompareStringOrdinal(
    lp_string1: *const u16,
    cch_count1: i32,
    lp_string2: *const u16,
    cch_count2: i32,
    b_ignore_case: i32,
) -> i32 {
    if lp_string1.is_null() || lp_string2.is_null() {
        set_last_error(87);
        return 0;
    }
    let len1 = if cch_count1 >= 0 {
        cch_count1 as usize
    } else {
        let mut n = 0usize;
        while *lp_string1.add(n) != 0 {
            n += 1;
        }
        n
    };
    let len2 = if cch_count2 >= 0 {
        cch_count2 as usize
    } else {
        let mut n = 0usize;
        while *lp_string2.add(n) != 0 {
            n += 1;
        }
        n
    };
    let min_len = len1.min(len2);
    for i in 0..min_len {
        let mut a = *lp_string1.add(i);
        let mut b = *lp_string2.add(i);
        if b_ignore_case != 0 {
            if a >= b'A' as u16 && a <= b'Z' as u16 { a += 32; }
            if b >= b'A' as u16 && b <= b'Z' as u16 { b += 32; }
        }
        if a < b {
            return 1; // CSTR_LESS_THAN
        }
        if a > b {
            return 3; // CSTR_GREATER_THAN
        }
    }
    if len1 < len2 {
        1 // CSTR_LESS_THAN
    } else if len1 > len2 {
        3 // CSTR_GREATER_THAN
    } else {
        2 // CSTR_EQUAL
    }
}
}
