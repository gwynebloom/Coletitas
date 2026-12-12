cole_sys::cole_cdecl! {
pub unsafe fn LCIDToLocaleName(lcid: u32, buf: *mut u16, cch: i32, _flags: u32) -> i32 {
    crate::log::cole_trace_api("LCIDToLocaleName");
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

cole_sys::cole_cdecl! {
pub unsafe fn LocaleNameToLCID(name: *const u16, _flags: u32) -> u32 {
    crate::log::cole_trace_api("LocaleNameToLCID");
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

type EnumProcEx = cole_sys::cole_cdecl_ty!(unsafe fn(*mut u16, u32, isize) -> i32);

cole_sys::cole_cdecl! {
pub unsafe fn EnumSystemLocalesEx(
    proc_: usize,
    flags: u32,
    lparam: isize,
    _reserved: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("EnumSystemLocalesEx");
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

cole_sys::cole_cdecl! {
pub unsafe fn GetDateFormatEx(
    _locale: *const u16,
    flags: u32,
    st: *const SysTime,
    fmt: *const u16,
    buf: *mut u16,
    cch: i32,
    _calendar: *const u16,
) -> i32 {
    crate::log::cole_trace_api("GetDateFormatEx");
    let def: &[u8] = if (flags & 0x2) != 0 { b"dddd, MMMM d, yyyy" } else { b"M/d/yyyy" };
    fmt_common(st, fmt, def, buf, cch)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn GetTimeFormatEx(
    _locale: *const u16,
    flags: u32,
    st: *const SysTime,
    fmt: *const u16,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    crate::log::cole_trace_api("GetTimeFormatEx");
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
cole_sys::cole_cdecl! {
pub unsafe fn AppPolicyGetProcessTerminationMethod(_token: isize, policy: *mut u32) -> i32 {
    crate::log::cole_trace_api("AppPolicyGetProcessTerminationMethod");
    if policy.is_null() {
        return ERROR_INVALID_PARAMETER as i32;
    }
    *policy = 0;
    0
}
}

// `AppPolicyThreadInitializationType_None` = 0
cole_sys::cole_cdecl! {
pub unsafe fn AppPolicyGetThreadInitializationType(_token: isize, policy: *mut u32) -> i32 {
    crate::log::cole_trace_api("AppPolicyGetThreadInitializationType");
    if policy.is_null() {
        return ERROR_INVALID_PARAMETER as i32;
    }
    *policy = 0;
    0
}
}

// `AppPolicyShowDeveloperDiagnostic_None` = 0
cole_sys::cole_cdecl! {
pub unsafe fn AppPolicyGetShowDeveloperDiagnostic(_token: isize, policy: *mut u32) -> i32 {
    crate::log::cole_trace_api("AppPolicyGetShowDeveloperDiagnostic");
    if policy.is_null() {
        return ERROR_INVALID_PARAMETER as i32;
    }
    *policy = 0;
    0
}
}

// `AppPolicyWindowingModel_ClassicDesktop` = 2
cole_sys::cole_cdecl! {
pub unsafe fn AppPolicyGetWindowingModel(_token: isize, policy: *mut u32) -> i32 {
    crate::log::cole_trace_api("AppPolicyGetWindowingModel");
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

cole_sys::cole_cdecl! {
pub unsafe fn RoSetErrorReportingFlags(_flags: u32) -> i32 {
    crate::log::cole_trace_api("RoSetErrorReportingFlags");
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

cole_sys::cole_cdecl! {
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
