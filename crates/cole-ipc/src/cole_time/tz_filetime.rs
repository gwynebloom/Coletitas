// TIME_ZONE_ID_UNKNOWN=0 STANDARD=1 DAYLIGHT=2
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTimeZoneInformation(tz: *mut TimeZoneInformation) -> u32 {
    if tz.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0xFFFF_FFFF;
    }
    ptr::write_bytes(tz as *mut u8, 0, core::mem::size_of::<TimeZoneInformation>());
    let mut now = 0i64;
    time(&mut now);
    let mut tm = core::mem::zeroed::<Tm>();
    localtime_r(&now, &mut tm);
    // bias: minutes west of UTC (Windows); tm_gmtoff is seconds east of UTC
    let bias_min = (-(tm.tm_gmtoff) / 60) as i32;
    (*tz).bias = bias_min;
    (*tz).standard_bias = 0;
    (*tz).daylight_bias = if tm.tm_isdst > 0 { -60 } else { 0 };

    // Usar clave canónica de Windows "UTC" para que TimeZoneInfo en .NET/Mono/IL2CPP
    // encuentre la clave de registro en HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones\UTC
    // sin lanzar InvalidTimeZoneException / TimeZoneNotFoundException.
    (*tz).standard_name[0] = b'U' as u16;
    (*tz).standard_name[1] = b'T' as u16;
    (*tz).standard_name[2] = b'C' as u16;
    (*tz).standard_name[3] = 0;
    (*tz).daylight_name[0] = b'U' as u16;
    (*tz).daylight_name[1] = b'T' as u16;
    (*tz).daylight_name[2] = b'C' as u16;
    (*tz).daylight_name[3] = 0;

    if tm.tm_isdst > 0 {
        2
    } else {
        1
    }
}
}

// ---------------------------------------------------------------------------
// SleepEx
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SleepEx(ms: u32, alertable: i32) -> u32 {
    crate::log::cole_trace_api("SleepEx");
    if alertable != 0 && crate::cole_sync::run_current_thread_apcs() {
        return 0xC0; // WAIT_IO_COMPLETION
    }
    let mut req = Timespec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    loop {
        let r = nanosleep(&req, &mut req);
        if r == 0 {
            break;
        }
        if alertable != 0 && crate::cole_sync::run_current_thread_apcs() {
            return 0xC0;
        }
    }
    if alertable != 0 && crate::cole_sync::run_current_thread_apcs() {
        return 0xC0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Sleep(ms: u32) {
    SleepEx(ms, 0);
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemTimePreciseAsFileTime(ft: *mut FileTime) {
    GetSystemTimeAsFileTime(ft);
}
}


// ---------------------------------------------------------------------------
// Temporizadores Multimedia de WINMM.dll (`timeGetTime`, `timeBeginPeriod`, `timeEndPeriod`)
// (El audio `waveOut*` / `waveIn*` de `WINMM.dll` vive separado en `libcole-audio.so`)
// ---------------------------------------------------------------------------

use core::sync::atomic::{AtomicU32, Ordering};

const TIMERR_NOERROR: u32 = 0;
const TIMERR_NOCANDO: u32 = 97;

static TIMER_PERIOD_MS: AtomicU32 = AtomicU32::new(1);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn timeGetTime() -> u32 {
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    if clock_gettime(CLOCK_MONOTONIC, &mut ts) == 0 {
        ((ts.tv_sec as u64)
            .wrapping_mul(1000)
            .wrapping_add((ts.tv_nsec as u64) / 1_000_000)) as u32
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn timeBeginPeriod(period: u32) -> u32 {
    if period == 0 {
        return TIMERR_NOCANDO;
    }
    TIMER_PERIOD_MS.store(period, Ordering::Release);
    TIMERR_NOERROR
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn timeEndPeriod(period: u32) -> u32 {
    if period == 0 {
        return TIMERR_NOCANDO;
    }
    TIMERR_NOERROR
}
}

#[repr(C)]
pub struct DynamicTimeZoneInformation {
    pub tzi: TimeZoneInformation,
    pub time_zone_key_name: [u16; 128],
    pub dynamic_daylight_time_disabled: u8,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDynamicTimeZoneInformation(
    dtz: *mut DynamicTimeZoneInformation,
) -> u32 {
    crate::log::cole_trace_api("GetDynamicTimeZoneInformation");
    if dtz.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0xFFFF_FFFF;
    }
    ptr::write_bytes(
        dtz as *mut u8,
        0,
        core::mem::size_of::<DynamicTimeZoneInformation>(),
    );
    let r = GetTimeZoneInformation(&mut (*dtz).tzi);
    (*dtz).time_zone_key_name[0] = b'U' as u16;
    (*dtz).time_zone_key_name[1] = b'T' as u16;
    (*dtz).time_zone_key_name[2] = b'C' as u16;
    (*dtz).time_zone_key_name[3] = 0;
    (*dtz).dynamic_daylight_time_disabled = 1;
    r
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTimeZoneInformationForYear(
    _w_year: u16,
    _pdtzi: *const DynamicTimeZoneInformation,
    ptzi: *mut TimeZoneInformation,
) -> i32 {
    crate::log::cole_trace_api("GetTimeZoneInformationForYear");
    if ptzi.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    GetTimeZoneInformation(ptzi);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TzSpecificLocalTimeToSystemTime(
    _tz: *const TimeZoneInformation,
    local: *const SystemTime,
    universal: *mut SystemTime,
) -> i32 {
    crate::log::cole_trace_api("TzSpecificLocalTimeToSystemTime");
    if local.is_null() || universal.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut tm = systemtime_to_tm(&*local);
    let sec = mktime(&mut tm);
    let mut gtm = core::mem::zeroed::<Tm>();
    gmtime_r(&sec, &mut gtm);
    *universal = tm_to_systemtime(&gtm, (*local).milliseconds);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemTimes(
    idle_time: *mut FileTime,
    kernel_time: *mut FileTime,
    user_time: *mut FileTime,
) -> i32 {
    crate::log::cole_trace_api("GetSystemTimes");
    unsafe extern "C" {
        fn open(path: *const u8, flags: i32, mode: u32) -> i32;
        fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
        fn close(fd: i32) -> i32;
    }
    let mut user_100ns: u64 = 10_000_000;
    let mut kernel_100ns: u64 = 5_000_000;
    let mut idle_100ns: u64 = 100_000_000;

    let fd = open(b"/proc/stat\0".as_ptr(), 0, 0);
    if fd >= 0 {
        let mut buf = [0u8; 256];
        let n = read(fd, buf.as_mut_ptr(), buf.len() - 1);
        close(fd);
        if n > 5 && &buf[..4] == b"cpu " {
            let mut vals = [0u64; 8];
            let mut idx = 0usize;
            let mut i = 4usize;
            let len = n as usize;
            while i < len && idx < 8 {
                while i < len && buf[i] == b' ' {
                    i += 1;
                }
                if i >= len || buf[i] == b'\n' {
                    break;
                }
                let mut v = 0u64;
                while i < len && buf[i] >= b'0' && buf[i] <= b'9' {
                    v = v.saturating_mul(10).saturating_add((buf[i] - b'0') as u64);
                    i += 1;
                }
                vals[idx] = v;
                idx += 1;
            }
            if idx >= 4 {
                user_100ns = (vals[0] + vals[1]).saturating_mul(100_000);
                kernel_100ns = (vals[2] + vals[5] + vals[6]).saturating_mul(100_000);
                idle_100ns = (vals[3] + vals[4]).saturating_mul(100_000);
                kernel_100ns = kernel_100ns.saturating_add(idle_100ns);
            }
        }
    } else {
        let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
        clock_gettime(CLOCK_MONOTONIC, &mut ts);
        let ticks = (ts.tv_sec as u64)
            .saturating_mul(10_000_000)
            .saturating_add((ts.tv_nsec as u64) / 100);
        idle_100ns = ticks / 2;
        kernel_100ns = ticks / 2 + ticks / 8;
        user_100ns = ticks / 4;
    }

    if !idle_time.is_null() {
        *idle_time = ft_from_u64(idle_100ns);
    }
    if !kernel_time.is_null() {
        *kernel_time = ft_from_u64(kernel_100ns);
    }
    if !user_time.is_null() {
        *user_time = ft_from_u64(user_100ns);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcessTimes(
    _process: *mut c_void,
    creation: *mut FileTime,
    exit: *mut FileTime,
    kernel: *mut FileTime,
    user: *mut FileTime,
) -> i32 {
    crate::log::cole_trace_api("GetProcessTimes");
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    clock_gettime(CLOCK_MONOTONIC, &mut ts);
    let ticks = (ts.tv_sec as u64)
        .saturating_mul(10_000_000)
        .saturating_add((ts.tv_nsec as u64) / 100);
    if !creation.is_null() {
        *creation = FileTime { lo: 0, hi: 0 };
    }
    if !exit.is_null() {
        *exit = FileTime { lo: 0, hi: 0 };
    }
    if !kernel.is_null() {
        *kernel = ft_from_u64(ticks / 8);
    }
    if !user.is_null() {
        *user = ft_from_u64(ticks / 2);
    }
    1
}
}
