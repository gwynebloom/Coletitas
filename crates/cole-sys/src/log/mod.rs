//! Utilidades de trazado de diagnóstico de `ld-gnu-coledll.so` sobre `glibc::write`

use crate::syscall::fs::write;
use crate::posix::getenv;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

static VERBOSE_LOG: AtomicI32 = AtomicI32::new(0);

#[inline]
pub fn verbose_log_enabled() -> bool {
    let st = VERBOSE_LOG.load(Ordering::Relaxed);
    if st != 0 {
        return st > 0;
    }
    let on = unsafe {
        let e1 = getenv(b"COLE_LOG\0".as_ptr());
        let e2 = getenv(b"COLE_TRACE\0".as_ptr());
        (!e1.is_null() && *e1 != 0 && *e1 != b'0')
            || (!e2.is_null() && *e2 != 0 && *e2 != b'0')
    };
    VERBOSE_LOG.store(if on { 1 } else { -1 }, Ordering::Relaxed);
    on
}

#[inline]
fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let mut i = 0usize;
    let lim = haystack.len() - needle.len();
    while i <= lim {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn is_error_log(prefix: &str, msg: &str) -> bool {
    let pb = prefix.as_bytes();
    let mb = msg.as_bytes();
    const PATS: &[&[u8]] = &[
        b"[crash]",
        b"[free-guard]",
        b"ERROR",
        b"FATAL",
        b"PANIC",
        b"CAIDA",
        b"SIGSEGV",
        b"SIGBUS",
        b"SIGILL",
        b"SIGABRT",
        b"SIGFPE",
        b"std::_Xerror",
        b"Uso:",
        b"ALERTA",
        b" status=",
        // DLLs y funciones faltantes: NUNCA se ocultan.
        b"FALTA ",
        b"NO RESUELTO",
        b"no encontrada",
        b"no encontrado",
        b"imports incompletos",
        b"no implementado",
    ];
    for pat in PATS {
        if contains_bytes(pb, pat) || contains_bytes(mb, pat) {
            return true;
        }
    }
    false
}

#[inline]
pub fn cole_write_stderr(s: &str) {
    let bytes = s.as_bytes();
    if !bytes.is_empty() {
        unsafe {
            let _ = write(2, bytes.as_ptr(), bytes.len());
        }
    }
}

pub fn cole_log(prefix: &str, msg: &str) {
    // Logs informativos silenciados por defecto (activar con COLE_LOG=1 o COLE_TRACE=1).
    if !verbose_log_enabled() && !trace_enabled() && !is_error_log(prefix, msg) {
        return;
    }
    let pb = prefix.as_bytes();
    let mb = msg.as_bytes();
    let mut buf = [0u8; 512];
    let mut pos = 0usize;
    let pn = pb.len().min(200);
    buf[pos..pos + pn].copy_from_slice(&pb[..pn]);
    pos += pn;
    let mn = mb.len().min(510 - pos);
    buf[pos..pos + mn].copy_from_slice(&mb[..mn]);
    pos += mn;
    buf[pos] = b'\n';
    pos += 1;
    unsafe {
        let _ = write(2, buf.as_ptr(), pos);
    }
}

pub fn cole_log_hex(prefix: &str, label: &str, val: u64) {
    // Mantener volcados de crash (prefijo vacio o [crash]) y errores; silenciar info.
    if !verbose_log_enabled() && !trace_enabled() && !prefix.is_empty() && !is_error_log(prefix, label) {
        return;
    }
    let mut hex_buf = [0u8; 18];
    hex_buf[0] = b'0';
    hex_buf[1] = b'x';
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for i in 0..16 {
        let nibble = ((val >> ((15 - i) * 4)) & 0xF) as usize;
        hex_buf[2 + i] = HEX[nibble];
    }
    let pb = prefix.as_bytes();
    let lb = label.as_bytes();
    let mut buf = [0u8; 512];
    let mut pos = 0usize;
    let pn = pb.len().min(200);
    buf[pos..pos + pn].copy_from_slice(&pb[..pn]);
    pos += pn;
    let ln = lb.len().min(280 - pos);
    buf[pos..pos + ln].copy_from_slice(&lb[..ln]);
    pos += ln;
    buf[pos..pos + 18].copy_from_slice(&hex_buf);
    pos += 18;
    buf[pos] = b'\n';
    pos += 1;
    unsafe {
        let _ = write(2, buf.as_ptr(), pos);
    }
}

static API_TRACE_ACTIVE: AtomicU32 = AtomicU32::new(0);
static API_TRACE_COUNT: AtomicU32 = AtomicU32::new(0);
static RECENT_TRACES: [AtomicUsize; 16] = [
    AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
    AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
    AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
    AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
];
static RECENT_IDX: AtomicUsize = AtomicUsize::new(0);

pub fn enable_api_trace() {
    let e = unsafe { getenv(b"COLE_TRACE\0".as_ptr()) };
    let on = !e.is_null() && unsafe { *e != 0 && *e != b'0' };
    API_TRACE_ACTIVE.store(if on { 2 } else { 1 }, Ordering::Release);
}

#[inline]
pub fn trace_enabled() -> bool {
    let st = API_TRACE_ACTIVE.load(Ordering::Relaxed);
    if st != 0 {
        return st == 2;
    }
    let e = unsafe { getenv(b"COLE_TRACE\0".as_ptr()) };
    let on = !e.is_null() && unsafe { *e != 0 && *e != b'0' };
    API_TRACE_ACTIVE.store(if on { 2 } else { 1 }, Ordering::Release);
    on
}

#[inline]
fn is_noisy_trace_api(api: &str) -> bool {
    matches!(
        api,
        "InitializeCriticalSection"
            | "InitializeCriticalSectionEx"
            | "InitializeCriticalSectionAndSpinCount"
            | "EnterCriticalSection"
            | "LeaveCriticalSection"
            | "DeleteCriticalSection"
            | "GetSystemInfo"
            | "GetNativeSystemInfo"
            | "InitializeSRWLock"
            | "AcquireSRWLockShared"
            | "ReleaseSRWLockShared"
            | "AcquireSRWLockExclusive"
            | "ReleaseSRWLockExclusive"
            | "GetLocaleInfoEx"
            | "GetLocaleInfoW"
            | "GetUserDefaultLocaleName"
            | "CompareStringEx"
            | "CompareStringW"
            | "CompareStringA"
            | "LCMapStringEx"
            | "LCMapStringW"
            | "GetStringTypeW"
            | "GetCPInfo"
            | "GetACP"
            | "IsValidCodePage"
            | "SetFilePointerEx"
            | "SetFilePointer"
            | "ReadFile"
            | "GetFileAttributesExW"
            | "GetModuleFileNameW"
            | "GetModuleFileNameA"
            | "GetFileType"
            | "CloseHandle"
            | "WaitForSingleObject"
            | "WaitForSingleObjectEx"
            | "ReleaseSemaphore"
            | "WakeAllConditionVariable"
            | "WakeConditionVariable"
            | "SleepConditionVariableCS"
            | "SleepConditionVariableSRW"
            | "SetThreadPriority"
            | "GetThreadPriority"
            | "OpenProcessToken"
            | "GetTokenInformation"
    )
}

static RECENT_PATHS: [AtomicUsize; 16] = [
    AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
    AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
    AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
    AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0), AtomicUsize::new(0),
];
static RECENT_PATH_IDX: AtomicUsize = AtomicUsize::new(0);

pub unsafe fn cole_trace_path(op: &str, upath: *const u8, ok: bool, errno: i32) {
    unsafe {
        if !trace_enabled() || upath.is_null() {
            return;
        }
        if op == "GetFileAttributesExW" || op == "GetModuleFileNameW" || op == "GetModuleFileNameA" {
            return;
        }
        let mut n = 0usize;
        while n < 380 && *upath.add(n) != 0 {
            n += 1;
        }
        let bytes = core::slice::from_raw_parts(upath, n);
        let mut h64: u64 = 0xcbf2_9ce4_8422_2325 ^ (ok as u64);
        for &b in op.as_bytes().iter().chain(bytes.iter()) {
            h64 = (h64 ^ b as u64).wrapping_mul(0x0100_0000_01b3);
        }
        let mut h: usize = (h64 ^ (h64 >> 32)) as usize;
        if h == 0 {
            h = 1;
        }
        for slot in &RECENT_PATHS {
            if slot.load(Ordering::Relaxed) == h {
                return;
            }
        }
        let pidx = RECENT_PATH_IDX.fetch_add(1, Ordering::Relaxed) & 15;
        RECENT_PATHS[pidx].store(h, Ordering::Relaxed);
        if API_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 50000 {
            return;
        }
        let s = core::str::from_utf8(bytes).unwrap_or("<ruta>");
        let mut buf = [0u8; 512];
        let mut pos = 0usize;
        for part in &["[fs] ", op, " '", s] {
            let pb = part.as_bytes();
            let take = pb.len().min(480 - pos);
            buf[pos..pos + take].copy_from_slice(&pb[..take]);
            pos += take;
        }
        if ok {
            let suf = b"' -> OK\n";
            buf[pos..pos + suf.len()].copy_from_slice(suf);
            pos += suf.len();
        } else {
            let suf = b"' -> FALLO errno=";
            buf[pos..pos + suf.len()].copy_from_slice(suf);
            pos += suf.len();
            let mut v = errno.unsigned_abs();
            let mut d = [0u8; 12];
            let mut di = 12usize;
            if v == 0 {
                di -= 1;
                d[di] = b'0';
            } else {
                while v > 0 && di > 0 {
                    di -= 1;
                    d[di] = b'0' + (v % 10) as u8;
                    v /= 10;
                }
            }
            let dn = 12 - di;
            buf[pos..pos + dn].copy_from_slice(&d[di..]);
            pos += dn;
            buf[pos] = b'\n';
            pos += 1;
        }
        let _ = write(2, buf.as_ptr(), pos);
    }
}

#[inline]
pub fn cole_trace_api(api_name: &str) {
    if !trace_enabled() {
        return;
    }
    if is_noisy_trace_api(api_name) {
        return;
    }
    static TRACE_ALL: AtomicU32 = AtomicU32::new(0);
    let ta = TRACE_ALL.load(Ordering::Relaxed);
    let all = if ta != 0 {
        ta == 2
    } else {
        let e = unsafe { getenv(b"COLE_TRACE_ALL\0".as_ptr()) };
        let on = !e.is_null() && unsafe { *e != 0 && *e != b'0' };
        TRACE_ALL.store(if on { 2 } else { 1 }, Ordering::Relaxed);
        on
    };
    let p = api_name.as_ptr() as usize;
    if !all {
        for slot in &RECENT_TRACES {
            if slot.load(Ordering::Relaxed) == p {
                return;
            }
        }
    }
    let idx = RECENT_IDX.fetch_add(1, Ordering::Relaxed) & 15;
    RECENT_TRACES[idx].store(p, Ordering::Relaxed);
    let n = API_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
    if n < 50000 {
        cole_log("[trace] -> ", api_name);
    }
}
