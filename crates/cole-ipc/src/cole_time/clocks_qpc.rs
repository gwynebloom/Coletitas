//! KERNEL32 — tiempo y rendimiento (clock_gettime, FILETIME, zona horaria del sistema).

use crate::types::set_last_error;
use core::ffi::c_void;
use core::ptr;

unsafe extern "C" {
    fn clock_gettime(clk: i32, ts: *mut Timespec) -> i32;
    fn clock_nanosleep(clk: i32, flags: i32, req: *const Timespec, rem: *mut Timespec) -> i32;
    fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
    fn gmtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm;
    fn mktime(tm: *mut Tm) -> i64;
    fn time(tloc: *mut i64) -> i64;
    fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> i32;
}

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;

#[repr(C)]
#[derive(Copy, Clone)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
#[derive(Copy, Clone)]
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

#[repr(C)]
#[derive(Copy, Clone)]
pub struct FileTime {
    pub lo: u32,
    pub hi: u32,
}

#[repr(C)]
pub struct TimeZoneInformation {
    pub bias: i32,
    pub standard_name: [u16; 32],
    pub standard_date: SystemTime,
    pub standard_bias: i32,
    pub daylight_name: [u16; 32],
    pub daylight_date: SystemTime,
    pub daylight_bias: i32,
}

const ERROR_INVALID_PARAMETER: u32 = 87;
const FILETIME_EPOCH_DIFF: i64 = 11_644_473_600; // seconds 1601→1970

fn unix_to_filetime_u64(sec: i64, nsec: i64) -> u64 {
    let t = (sec + FILETIME_EPOCH_DIFF) * 10_000_000 + (nsec / 100);
    t as u64
}

fn filetime_u64_to_unix(ft: u64) -> (i64, i64) {
    let t = ft as i64;
    let sec = t / 10_000_000 - FILETIME_EPOCH_DIFF;
    let nsec = (t % 10_000_000) * 100;
    (sec, nsec)
}

fn ft_from_u64(v: u64) -> FileTime {
    FileTime {
        lo: v as u32,
        hi: (v >> 32) as u32,
    }
}

fn ft_to_u64(ft: &FileTime) -> u64 {
    ((ft.hi as u64) << 32) | ft.lo as u64
}

fn tm_to_systemtime(tm: &Tm, ms: u16) -> SystemTime {
    SystemTime {
        year: (tm.tm_year + 1900) as u16,
        month: (tm.tm_mon + 1) as u16,
        day_of_week: tm.tm_wday as u16,
        day: tm.tm_mday as u16,
        hour: tm.tm_hour as u16,
        minute: tm.tm_min as u16,
        second: tm.tm_sec as u16,
        milliseconds: ms,
    }
}

fn systemtime_to_tm(st: &SystemTime) -> Tm {
    Tm {
        tm_sec: st.second as i32,
        tm_min: st.minute as i32,
        tm_hour: st.hour as i32,
        tm_mday: st.day as i32,
        tm_mon: st.month as i32 - 1,
        tm_year: st.year as i32 - 1900,
        tm_wday: st.day_of_week as i32,
        tm_yday: 0,
        tm_isdst: -1,
        tm_gmtoff: 0,
        tm_zone: ptr::null(),
    }
}

// ---------------------------------------------------------------------------
// QPC
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryPerformanceCounter(count: *mut i64) -> i32 {
    if count.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    // Usar CLOCK_MONOTONIC (igual que GetTickCount/GetTickCount64/timeGetTime y MSG.time en cole-ui)
    // para que el New Input System de Unity no descarte eventos por deriva entre CLOCK_MONOTONIC_RAW y CLOCK_MONOTONIC.
    if clock_gettime(CLOCK_MONOTONIC, &mut ts) != 0 {
        if clock_gettime(CLOCK_MONOTONIC_RAW, &mut ts) != 0 {
            return 0;
        }
    }
    *count = ts.tv_sec * 1_000_000_000 + ts.tv_nsec;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryPerformanceFrequency(freq: *mut i64) -> i32 {
    if freq.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *freq = 1_000_000_000; // ns
    1
}
}

// ---------------------------------------------------------------------------
// System / local time
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemTime(st: *mut SystemTime) -> () {
    if st.is_null() {
        return;
    }
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    clock_gettime(CLOCK_REALTIME, &mut ts);
    let mut tm = core::mem::zeroed::<Tm>();
    gmtime_r(&ts.tv_sec, &mut tm);
    *st = tm_to_systemtime(&tm, (ts.tv_nsec / 1_000_000) as u16);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLocalTime(st: *mut SystemTime) -> () {
    if st.is_null() {
        return;
    }
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    clock_gettime(CLOCK_REALTIME, &mut ts);
    let mut tm = core::mem::zeroed::<Tm>();
    localtime_r(&ts.tv_sec, &mut tm);
    *st = tm_to_systemtime(&tm, (ts.tv_nsec / 1_000_000) as u16);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemTimeAsFileTime(ft: *mut FileTime) -> () {
    if ft.is_null() {
        return;
    }
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    clock_gettime(CLOCK_REALTIME, &mut ts);
    *ft = ft_from_u64(unix_to_filetime_u64(ts.tv_sec, ts.tv_nsec));
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FileTimeToSystemTime(ft: *const FileTime, st: *mut SystemTime) -> i32 {
    if ft.is_null() || st.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let (sec, nsec) = filetime_u64_to_unix(ft_to_u64(&*ft));
    let mut tm = core::mem::zeroed::<Tm>();
    gmtime_r(&sec, &mut tm);
    *st = tm_to_systemtime(&tm, (nsec / 1_000_000) as u16);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SystemTimeToFileTime(st: *const SystemTime, ft: *mut FileTime) -> i32 {
    if st.is_null() || ft.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut tm = systemtime_to_tm(&*st);
    // Interpret as UTC: use timegm if available; else adjust via mktime+gmtoff
    unsafe extern "C" {
        fn timegm(tm: *mut Tm) -> i64;
    }
    let sec = timegm(&mut tm);
    if sec == -1 {
        // fallback
        let sec2 = mktime(&mut tm);
        *ft = ft_from_u64(unix_to_filetime_u64(sec2, (*st).milliseconds as i64 * 1_000_000));
        return 1;
    }
    *ft = ft_from_u64(unix_to_filetime_u64(sec, (*st).milliseconds as i64 * 1_000_000));
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SystemTimeToTzSpecificLocalTime(
    _tz: *const TimeZoneInformation,
    universal: *const SystemTime,
    local: *mut SystemTime,
) -> i32 {
    if universal.is_null() || local.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut ft = FileTime { lo: 0, hi: 0 };
    if SystemTimeToFileTime(universal, &mut ft) == 0 {
        return 0;
    }
    let (sec, nsec) = filetime_u64_to_unix(ft_to_u64(&ft));
    let mut tm = core::mem::zeroed::<Tm>();
    localtime_r(&sec, &mut tm);
    *local = tm_to_systemtime(&tm, (nsec / 1_000_000) as u16);
    1
}
}

/// Obtiene el bias local en minutos al oeste de UTC (convención Windows).
pub unsafe fn current_local_bias_minutes() -> i32 {
    let mut now = 0i64;
    time(&mut now);
    let mut tm = core::mem::zeroed::<Tm>();
    localtime_r(&now, &mut tm);
    (-(tm.tm_gmtoff) / 60) as i32
}

