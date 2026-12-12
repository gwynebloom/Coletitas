//! KERNEL32 — tiempo y rendimiento (clock_gettime, FILETIME, zona horaria del sistema).

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use cole_sys::types::set_last_error;
use core::ffi::c_void;
use core::ptr;



const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_MONOTONIC_RAW: i32 = 4;



use cole_sys::time_fmt::Tm;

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
    cole_sys::log::cole_trace_api("SleepEx");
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

const MAX_MM_TIMERS: usize = 64;
const TIME_PERIODIC: u32 = 0x0001;
const TIME_CALLBACK_EVENT_SET: u32 = 0x0010;
const TIME_CALLBACK_EVENT_PULSE: u32 = 0x0020;

struct MmTimerSlot {
    active: AtomicU32, // 0=libre, 1=corriendo, 2=cancelado
    id: AtomicU32,
    delay_ms: u32,
    flags: u32,
    cb: usize,
    user: usize,
}

static MM_TIMERS: SyncCell<[MmTimerSlot; MAX_MM_TIMERS]> = SyncCell::new([const {
    MmTimerSlot {
        active: AtomicU32::new(0),
        id: AtomicU32::new(0),
        delay_ms: 0,
        flags: 0,
        cb: 0,
        user: 0,
    }
}; MAX_MM_TIMERS]);
static MM_NEXT_ID: AtomicU32 = AtomicU32::new(1);

unsafe extern "C" fn mm_timer_thread(arg: *mut c_void) -> *mut c_void {
    let idx = arg as usize;
    if idx >= MAX_MM_TIMERS {
        return ptr::null_mut();
    }
    let slot = &(*MM_TIMERS.get())[idx];
    let my_id = slot.id.load(Ordering::Acquire);
    let delay_ms = slot.delay_ms.max(1) as u64;
    let periodic = (slot.flags & TIME_PERIODIC) != 0;
    let cb = slot.cb;
    let user = slot.user;
    let cb_type = slot.flags & 0x0030;

    loop {
        if slot.active.load(Ordering::Acquire) != 1 || slot.id.load(Ordering::Acquire) != my_id {
            break;
        }
        // Dormir en bloques de <=20ms para responder rapido a timeKillEvent
        let mut rem = delay_ms;
        while rem > 0 {
            if slot.active.load(Ordering::Acquire) != 1 || slot.id.load(Ordering::Acquire) != my_id {
                slot.active.store(0, Ordering::Release);
                return ptr::null_mut();
            }
            let chunk = rem.min(20);
            let req = Timespec {
                tv_sec: (chunk / 1000) as i64,
                tv_nsec: ((chunk % 1000) * 1_000_000) as i64,
            };
            let _ = cole_sys::syscall::mem_proc::nanosleep(&req, ptr::null_mut::<Timespec>());
            rem -= chunk;
        }
        if slot.active.load(Ordering::Acquire) != 1 || slot.id.load(Ordering::Acquire) != my_id {
            break;
        }
        if cb != 0 {
            if cb_type == TIME_CALLBACK_EVENT_SET || cb_type == TIME_CALLBACK_EVENT_PULSE {
                let _ = crate::cole_sync::SetEvent(cb as *mut c_void);
            } else {
                let func: cole_sys::cole_winapi_ty!(unsafe fn(u32, u32, usize, usize, usize)) =
                    core::mem::transmute(cb);
                func(my_id, 0, user, 0, 0);
            }
        }
        if !periodic {
            break;
        }
    }
    slot.active.store(0, Ordering::Release);
    ptr::null_mut()
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn timeSetEvent(
    u_delay: u32,
    _u_resolution: u32,
    lp_time_proc: usize,
    dw_user: usize,
    fu_event: u32,
) -> u32 {
    if lp_time_proc == 0 || u_delay == 0 {
        return 0;
    }
    let slots = &mut *MM_TIMERS.get();
    for i in 0..MAX_MM_TIMERS {
        if slots[i]
            .active
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            let id = MM_NEXT_ID.fetch_add(1, Ordering::Relaxed).max(1);
            slots[i].id.store(id, Ordering::Release);
            slots[i].delay_ms = u_delay;
            slots[i].flags = fu_event;
            slots[i].cb = lp_time_proc;
            slots[i].user = dw_user;
            let mut tid: usize = 0;
            if pthread_create(&mut tid, ptr::null(), mm_timer_thread, i as *mut c_void) == 0 {
                let _ = pthread_detach(tid);
                return id;
            }
            slots[i].active.store(0, Ordering::Release);
            return 0;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn timeKillEvent(u_timer_id: u32) -> u32 {
    if u_timer_id == 0 {
        return TIMERR_NOCANDO;
    }
    let slots = &*MM_TIMERS.get();
    for i in 0..MAX_MM_TIMERS {
        if slots[i].id.load(Ordering::Acquire) == u_timer_id {
            slots[i].active.store(2, Ordering::Release);
            return TIMERR_NOERROR;
        }
    }
    TIMERR_NOCANDO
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
    cole_sys::log::cole_trace_api("GetDynamicTimeZoneInformation");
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
    cole_sys::log::cole_trace_api("GetTimeZoneInformationForYear");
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
    cole_sys::log::cole_trace_api("TzSpecificLocalTimeToSystemTime");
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
    cole_sys::log::cole_trace_api("GetSystemTimes");
    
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
    cole_sys::log::cole_trace_api("GetProcessTimes");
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
