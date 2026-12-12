// Conversión de fechas/horas Civil <-> Unix epoch y formateo strftime en Rust puro (no_std)

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct Tm {
    pub tm_sec: i32,
    pub tm_min: i32,
    pub tm_hour: i32,
    pub tm_mday: i32,
    pub tm_mon: i32,
    pub tm_year: i32,
    pub tm_wday: i32,
    pub tm_yday: i32,
    pub tm_isdst: i32,
    pub tm_gmtoff: i64,
    pub tm_zone: *const u8,
}

static UTC_ZONE: &[u8] = b"UTC\0";

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

pub fn unix_to_tm(sec: i64, out: &mut Tm) {
    let days = sec.div_euclid(86400);
    let rem = sec.rem_euclid(86400);
    out.tm_hour = (rem / 3600) as i32;
    out.tm_min = ((rem % 3600) / 60) as i32;
    out.tm_sec = (rem % 60) as i32;
    out.tm_wday = ((days + 4).rem_euclid(7)) as i32;

    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    out.tm_year = (y - 1900) as i32;
    out.tm_mon = (m as i32) - 1;
    out.tm_mday = d as i32;

    let month_days: [i32; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let mut yday = month_days[(out.tm_mon as usize).min(11)] + out.tm_mday - 1;
    if is_leap(y) && out.tm_mon >= 2 {
        yday += 1;
    }
    out.tm_yday = yday;
    out.tm_isdst = 0;
    out.tm_gmtoff = 0;
    out.tm_zone = UTC_ZONE.as_ptr();
}

pub unsafe fn gmtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm {
    if timep.is_null() || result.is_null() {
        return core::ptr::null_mut();
    }
    unix_to_tm(*timep, &mut *result);
    result
}

pub unsafe fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm {
    gmtime_r(timep, result)
}

pub unsafe fn timegm(tm: *mut Tm) -> i64 {
    if tm.is_null() {
        return 0;
    }
    let mut y = ((*tm).tm_year as i64) + 1900;
    let mut m = ((*tm).tm_mon as i64) + 1;
    if m <= 2 {
        y -= 1;
        m += 12;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m - 3) + 2) / 5 + ((*tm).tm_mday as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let total = days * 86400
        + ((*tm).tm_hour as i64) * 3600
        + ((*tm).tm_min as i64) * 60
        + ((*tm).tm_sec as i64);
    unix_to_tm(total, &mut *tm);
    total
}

pub unsafe fn mktime(tm: *mut Tm) -> i64 {
    timegm(tm)
}

pub unsafe fn strftime(s: *mut u8, max: usize, fmt: *const u8, tm: *const Tm) -> usize {
    if s.is_null() || max == 0 || fmt.is_null() || tm.is_null() {
        return 0;
    }
    let t = &*tm;
    let wdays = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
    let months = [b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec"];
    let mut out = 0usize;
    let mut i = 0usize;
    let push = |out: &mut usize, b: u8| -> bool {
        if *out + 1 >= max { return false; }
        unsafe { *s.add(*out) = b; }
        *out += 1;
        true
    };
    let push_2d = |out: &mut usize, v: i32| -> bool {
        let v = v.rem_euclid(100);
        push(out, b'0' + (v / 10) as u8) && push(out, b'0' + (v % 10) as u8)
    };
    let push_4d = |out: &mut usize, v: i32| -> bool {
        let v = v.clamp(0, 9999);
        push(out, b'0' + ((v / 1000) % 10) as u8)
            && push(out, b'0' + ((v / 100) % 10) as u8)
            && push(out, b'0' + ((v / 10) % 10) as u8)
            && push(out, b'0' + (v % 10) as u8)
    };

    while *fmt.add(i) != 0 {
        let c = *fmt.add(i);
        i += 1;
        if c != b'%' {
            if !push(&mut out, c) { break; }
            continue;
        }
        let mut spec = *fmt.add(i);
        if spec == 0 { break; }
        i += 1;
        if spec == b'#' || spec == b'E' || spec == b'O' {
            spec = *fmt.add(i);
            if spec == 0 { break; }
            i += 1;
        }
        match spec {
            b'Y' => { if !push_4d(&mut out, t.tm_year + 1900) { break; } }
            b'y' => { if !push_2d(&mut out, (t.tm_year + 1900) % 100) { break; } }
            b'm' => { if !push_2d(&mut out, t.tm_mon + 1) { break; } }
            b'd' | b'e' => { if !push_2d(&mut out, t.tm_mday) { break; } }
            b'H' => { if !push_2d(&mut out, t.tm_hour) { break; } }
            b'I' => {
                let h12 = match t.tm_hour % 12 { 0 => 12, v => v };
                if !push_2d(&mut out, h12) { break; }
            }
            b'M' => { if !push_2d(&mut out, t.tm_min) { break; } }
            b'S' => { if !push_2d(&mut out, t.tm_sec) { break; } }
            b'p' => {
                let ampm = if t.tm_hour < 12 { b"AM" } else { b"PM" };
                if !push(&mut out, ampm[0]) || !push(&mut out, ampm[1]) { break; }
            }
            b'a' | b'A' => {
                let w = wdays[(t.tm_wday.rem_euclid(7)) as usize];
                for &b in w { if !push(&mut out, b) { break; } }
            }
            b'b' | b'B' | b'h' => {
                let m = months[(t.tm_mon.rem_euclid(12)) as usize];
                for &b in m { if !push(&mut out, b) { break; } }
            }
            b'F' => {
                if !push_4d(&mut out, t.tm_year + 1900)
                    || !push(&mut out, b'-')
                    || !push_2d(&mut out, t.tm_mon + 1)
                    || !push(&mut out, b'-')
                    || !push_2d(&mut out, t.tm_mday) { break; }
            }
            b'T' | b'X' => {
                if !push_2d(&mut out, t.tm_hour)
                    || !push(&mut out, b':')
                    || !push_2d(&mut out, t.tm_min)
                    || !push(&mut out, b':')
                    || !push_2d(&mut out, t.tm_sec) { break; }
            }
            b'x' | b'D' => {
                if !push_2d(&mut out, t.tm_mon + 1)
                    || !push(&mut out, b'/')
                    || !push_2d(&mut out, t.tm_mday)
                    || !push(&mut out, b'/')
                    || !push_2d(&mut out, (t.tm_year + 1900) % 100) { break; }
            }
            b'Z' => {
                for &b in b"UTC" { if !push(&mut out, b) { break; } }
            }
            b'z' => {
                for &b in b"+0000" { if !push(&mut out, b) { break; } }
            }
            b'%' => { if !push(&mut out, b'%') { break; } }
            _ => { if !push(&mut out, spec) { break; } }
        }
    }
    *s.add(out) = 0;
    out
}
