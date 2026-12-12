//! KERNEL32 — IOCP y E/S overlapped (bloque 8).

use crate::types::{set_last_error, ColeHandle};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

unsafe extern "C" {
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn pthread_create(
        t: *mut usize,
        attr: *const c_void,
        start: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> i32;
    fn pthread_detach(t: usize) -> i32;
    fn pthread_mutex_init(m: *mut [u8; 40], a: *const c_void) -> i32;
    fn pthread_mutex_lock(m: *mut [u8; 40]) -> i32;
    fn pthread_mutex_unlock(m: *mut [u8; 40]) -> i32;
    fn pthread_cond_init(c: *mut [u8; 48], a: *const c_void) -> i32;
    fn pthread_cond_wait(c: *mut [u8; 48], m: *mut [u8; 40]) -> i32;
    fn pthread_cond_timedwait(c: *mut [u8; 48], m: *mut [u8; 40], t: *const Timespec) -> i32;
    fn pthread_cond_signal(c: *mut [u8; 48]) -> i32;
    fn pthread_cond_broadcast(c: *mut [u8; 48]) -> i32;
    fn clock_gettime(clk: i32, ts: *mut Timespec) -> i32;
    fn pread(fd: i32, buf: *mut u8, n: usize, off: i64) -> isize;
    fn pwrite(fd: i32, buf: *const u8, n: usize, off: i64) -> isize;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    fn close(fd: i32) -> i32;
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_IO_PENDING: u32 = 997;
const ERROR_OPERATION_ABORTED: u32 = 995;
const ERROR_HANDLE_EOF: u32 = 38;
const WAIT_TIMEOUT: u32 = 258;

const STATUS_PENDING: usize = 0x103;
const STATUS_SUCCESS: usize = 0;
const STATUS_ABANDONED: usize = 0xC000_0000; // generic fail marker

/// OVERLAPPED layout Win64
#[repr(C)]
pub struct Overlapped {
    pub internal: usize,      // NTSTATUS when complete
    pub internal_high: usize, // bytes transferred
    pub offset: u32,
    pub offset_high: u32,
    pub event: *mut c_void,
}

const MAX_PORTS: usize = 64;
const MAX_QUEUE: usize = 256;

#[derive(Copy, Clone)]
struct CqEntry {
    bytes: u32,
    key: usize,
    overlapped: *mut Overlapped,
    valid: bool,
}

struct IoPort {
    used: bool,
    mutex: [u8; 40],
    cond: [u8; 48],
    queue: [CqEntry; MAX_QUEUE],
    head: usize,
    tail: usize,
    count: usize,
    closed: bool,
}

static PORTS_PTR: AtomicUsize = AtomicUsize::new(0);
static PORTS_INIT: AtomicI32 = AtomicI32::new(0);

fn ensure_ports() {
    if PORTS_INIT.load(Ordering::Acquire) != 0 {
        return;
    }
    unsafe {
        let p = malloc(core::mem::size_of::<IoPort>() * MAX_PORTS) as *mut IoPort;
        if p.is_null() {
            return;
        }
        for i in 0..MAX_PORTS {
            ptr::write(
                p.add(i),
                IoPort {
                    used: false,
                    mutex: [0; 40],
                    cond: [0; 48],
                    queue: [CqEntry {
                        bytes: 0,
                        key: 0,
                        overlapped: ptr::null_mut(),
                        valid: false,
                    }; MAX_QUEUE],
                    head: 0,
                    tail: 0,
                    count: 0,
                    closed: false,
                },
            );
            pthread_mutex_init(&mut (*p.add(i)).mutex, ptr::null());
            pthread_cond_init(&mut (*p.add(i)).cond, ptr::null());
        }
        match PORTS_PTR.compare_exchange(0, p as usize, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => PORTS_INIT.store(1, Ordering::Release),
            Err(_) => free(p as *mut c_void),
        }
    }
}

fn port_at(i: usize) -> *mut IoPort {
    ensure_ports();
    let base = PORTS_PTR.load(Ordering::Acquire) as *mut IoPort;
    if base.is_null() {
        return ptr::null_mut();
    }
    unsafe { base.add(i) }
}

fn h_port(i: usize) -> ColeHandle {
    // high bit mark for iocp handles
    (0xC000_0000usize | i) as ColeHandle
}

fn idx_port(h: ColeHandle) -> Option<usize> {
    let v = h as usize;
    if v & 0xC000_0000 != 0xC000_0000 {
        return None;
    }
    let i = v & 0x3FFF_FFFF;
    if i >= MAX_PORTS {
        return None;
    }
    ensure_ports();
    unsafe {
        if (*port_at(i)).used {
            Some(i)
        } else {
            None
        }
    }
}

unsafe fn port_push(p: *mut IoPort, bytes: u32, key: usize, ov: *mut Overlapped) -> bool {
    if p.is_null() {
        return false;
    }
    pthread_mutex_lock(&mut (*p).mutex);
    if (*p).count >= MAX_QUEUE {
        pthread_mutex_unlock(&mut (*p).mutex);
        return false;
    }
    let t = (*p).tail;
    (*p).queue[t] = CqEntry {
        bytes,
        key,
        overlapped: ov,
        valid: true,
    };
    (*p).tail = (t + 1) % MAX_QUEUE;
    (*p).count += 1;
    pthread_cond_signal(&mut (*p).cond);
    pthread_mutex_unlock(&mut (*p).mutex);
    true
}

unsafe fn abs_ms(ms: u32) -> Timespec {
    let mut now = Timespec { tv_sec: 0, tv_nsec: 0 };
    clock_gettime(0, &mut now);
    let add_sec = (ms / 1000) as i64;
    let add_ns = ((ms % 1000) * 1_000_000) as i64;
    let mut sec = now.tv_sec + add_sec;
    let mut nsec = now.tv_nsec + add_ns;
    if nsec >= 1_000_000_000 {
        sec += 1;
        nsec -= 1_000_000_000;
    }
    Timespec {
        tv_sec: sec,
        tv_nsec: nsec,
    }
}

// File handle → completion key / port binding
const MAX_BIND: usize = 1024;
struct Binding {
    file_h: usize,
    port_idx: usize,
    key: usize,
    used: bool,
}
static BINDS_PTR: AtomicUsize = AtomicUsize::new(0);

fn ensure_binds() {
    if BINDS_PTR.load(Ordering::Acquire) != 0 {
        return;
    }
    unsafe {
        let p = malloc(core::mem::size_of::<Binding>() * MAX_BIND) as *mut Binding;
        if p.is_null() {
            return;
        }
        for i in 0..MAX_BIND {
            ptr::write(
                p.add(i),
                Binding {
                    file_h: 0,
                    port_idx: 0,
                    key: 0,
                    used: false,
                },
            );
        }
        let _ = BINDS_PTR.compare_exchange(0, p as usize, Ordering::AcqRel, Ordering::Acquire);
    }
}

fn bind_file(file_h: ColeHandle, port_idx: usize, key: usize) {
    ensure_binds();
    let base = BINDS_PTR.load(Ordering::Acquire) as *mut Binding;
    if base.is_null() {
        return;
    }
    unsafe {
        for i in 0..MAX_BIND {
            let b = base.add(i);
            if !(*b).used {
                (*b).used = true;
                (*b).file_h = file_h as usize;
                (*b).port_idx = port_idx;
                (*b).key = key;
                return;
            }
            if (*b).file_h == file_h as usize {
                (*b).port_idx = port_idx;
                (*b).key = key;
                return;
            }
        }
    }
}

fn lookup_bind(file_h: ColeHandle) -> Option<(usize, usize)> {
    ensure_binds();
    let base = BINDS_PTR.load(Ordering::Acquire) as *mut Binding;
    if base.is_null() {
        return None;
    }
    unsafe {
        for i in 0..MAX_BIND {
            let b = base.add(i);
            if (*b).used && (*b).file_h == file_h as usize {
                return Some(((*b).port_idx, (*b).key));
            }
        }
    }
    None
}

// Cancel flags per overlapped
static CANCEL_GEN: AtomicU32 = AtomicU32::new(1);

// ---------------------------------------------------------------------------
// IOCP API
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateIoCompletionPort(
    file_handle: ColeHandle,
    existing_port: ColeHandle,
    completion_key: usize,
    _threads: u32,
) -> ColeHandle {
    ensure_ports();
    let port_idx = if existing_port.is_null() {
        let mut found = None;
        for i in 1..MAX_PORTS {
            let p = port_at(i);
            if !p.is_null() && !(*p).used {
                (*p).used = true;
                (*p).closed = false;
                (*p).head = 0;
                (*p).tail = 0;
                (*p).count = 0;
                found = Some(i);
                break;
            }
        }
        match found {
            Some(i) => i,
            None => {
                set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return ptr::null_mut();
            }
        }
    } else {
        match idx_port(existing_port) {
            Some(i) => i,
            None => {
                set_last_error(ERROR_INVALID_HANDLE);
                return ptr::null_mut();
            }
        }
    };

    // INVALID_HANDLE_VALUE (-1) means create port only
    if !file_handle.is_null() && file_handle as isize != -1 {
        bind_file(file_handle, port_idx, completion_key);
    }
    h_port(port_idx)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PostQueuedCompletionStatus(
    port: ColeHandle,
    bytes: u32,
    key: usize,
    overlapped: *mut Overlapped,
) -> i32 {
    let Some(i) = idx_port(port) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if !overlapped.is_null() {
        (*overlapped).internal = STATUS_SUCCESS;
        (*overlapped).internal_high = bytes as usize;
    }
    if port_push(port_at(i), bytes, key, overlapped) {
        1
    } else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetQueuedCompletionStatus(
    port: ColeHandle,
    bytes: *mut u32,
    key: *mut usize,
    overlapped: *mut *mut Overlapped,
    ms: u32,
) -> i32 {
    let Some(i) = idx_port(port) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let p = port_at(i);
    pthread_mutex_lock(&mut (*p).mutex);
    loop {
        if (*p).count > 0 {
            let h = (*p).head;
            let e = (*p).queue[h];
            (*p).queue[h].valid = false;
            (*p).head = (h + 1) % MAX_QUEUE;
            (*p).count -= 1;
            pthread_mutex_unlock(&mut (*p).mutex);
            if !bytes.is_null() {
                *bytes = e.bytes;
            }
            if !key.is_null() {
                *key = e.key;
            }
            if !overlapped.is_null() {
                *overlapped = e.overlapped;
            }
            return 1;
        }
        if (*p).closed {
            pthread_mutex_unlock(&mut (*p).mutex);
            set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        if ms == 0 {
            pthread_mutex_unlock(&mut (*p).mutex);
            set_last_error(WAIT_TIMEOUT);
            return 0;
        }
        if ms == 0xFFFF_FFFF {
            pthread_cond_wait(&mut (*p).cond, &mut (*p).mutex);
        } else {
            let abst = abs_ms(ms);
            let r = pthread_cond_timedwait(&mut (*p).cond, &mut (*p).mutex, &abst);
            if r != 0 {
                pthread_mutex_unlock(&mut (*p).mutex);
                set_last_error(WAIT_TIMEOUT);
                return 0;
            }
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetQueuedCompletionStatusEx(
    port: ColeHandle,
    entries: *mut c_void,
    count: u32,
    removed: *mut u32,
    ms: u32,
    _alertable: i32,
) -> i32 {
    // OVERLAPPED_ENTRY: { key, ov, internal, bytes }
    #[repr(C)]
    struct OvEntry {
        key: usize,
        ov: *mut Overlapped,
        internal: usize,
        bytes: u32,
    }
    if entries.is_null() || count == 0 || removed.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *removed = 0;
    let mut got = 0u32;
    let first_ms = ms;
    while got < count {
        let mut bytes = 0u32;
        let mut key = 0usize;
        let mut ov: *mut Overlapped = ptr::null_mut();
        let timeout = if got == 0 { first_ms } else { 0 };
        let ok = GetQueuedCompletionStatus(port, &mut bytes, &mut key, &mut ov, timeout);
        if ok == 0 {
            break;
        }
        let e = (entries as *mut OvEntry).add(got as usize);
        (*e).key = key;
        (*e).ov = ov;
        (*e).internal = if ov.is_null() {
            0
        } else {
            (*ov).internal
        };
        (*e).bytes = bytes;
        got += 1;
    }
    *removed = got;
    if got > 0 {
        1
    } else {
        0
    }
}
}

// ---------------------------------------------------------------------------
// Overlapped helpers
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetOverlappedResult(
    _handle: ColeHandle,
    ov: *mut Overlapped,
    transferred: *mut u32,
    wait: i32,
) -> i32 {
    if ov.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // Spin/wait until Internal != STATUS_PENDING
    if wait != 0 {
        for _ in 0..10_000_000 {
            if (*ov).internal != STATUS_PENDING {
                break;
            }
            core::hint::spin_loop();
        }
    }
    if (*ov).internal == STATUS_PENDING {
        set_last_error(ERROR_IO_PENDING);
        return 0;
    }
    if !transferred.is_null() {
        *transferred = (*ov).internal_high as u32;
    }
    if (*ov).internal == STATUS_SUCCESS {
        1
    } else {
        set_last_error(ERROR_OPERATION_ABORTED);
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetOverlappedResultEx(
    handle: ColeHandle,
    ov: *mut Overlapped,
    transferred: *mut u32,
    ms: u32,
    _alertable: i32,
) -> i32 {
    if ov.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if ms == 0 {
        return GetOverlappedResult(handle, ov, transferred, 0);
    }
    // timed spin
    let steps = if ms == 0xFFFF_FFFF {
        50_000_000
    } else {
        (ms as usize).saturating_mul(1000)
    };
    for _ in 0..steps {
        if (*ov).internal != STATUS_PENDING {
            break;
        }
        core::hint::spin_loop();
    }
    GetOverlappedResult(handle, ov, transferred, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CancelIo(_handle: ColeHandle) -> i32 {
    CANCEL_GEN.fetch_add(1, Ordering::AcqRel);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CancelIoEx(_handle: ColeHandle, ov: *mut Overlapped) -> i32 {
    if !ov.is_null() && (*ov).internal == STATUS_PENDING {
        (*ov).internal = STATUS_ABANDONED;
        (*ov).internal_high = 0;
        // signal event if present
        if !(*ov).event.is_null() {
            crate::cole_sync::SetEvent((*ov).event as ColeHandle);
        }
    }
    CANCEL_GEN.fetch_add(1, Ordering::AcqRel);
    1
}
}

// ---------------------------------------------------------------------------
// Async Read/Write via worker thread
// ---------------------------------------------------------------------------

struct IoJob {
    fd: i32,
    buf: *mut u8,
    len: u32,
    offset: i64,
    is_write: bool,
    ov: *mut Overlapped,
    port_idx: Option<usize>,
    key: usize,
    file_h: ColeHandle,
}

unsafe extern "C" fn io_worker(arg: *mut c_void) -> *mut c_void {
    let job = &*(arg as *const IoJob);
    let ov = job.ov;
    if ov.is_null() {
        free(arg);
        return ptr::null_mut();
    }
    // already cancelled?
    if (*ov).internal != STATUS_PENDING {
        free(arg);
        return ptr::null_mut();
    }
    let n = if job.is_write {
        if job.offset >= 0 {
            pwrite(job.fd, job.buf, job.len as usize, job.offset)
        } else {
            write(job.fd, job.buf, job.len as usize)
        }
    } else {
        if job.offset >= 0 {
            pread(job.fd, job.buf, job.len as usize, job.offset)
        } else {
            read(job.fd, job.buf, job.len as usize)
        }
    };
    if (*ov).internal != STATUS_PENDING {
        // cancelled mid-flight
        free(arg);
        return ptr::null_mut();
    }
    if n < 0 {
        (*ov).internal = STATUS_ABANDONED;
        (*ov).internal_high = 0;
    } else {
        (*ov).internal = STATUS_SUCCESS;
        (*ov).internal_high = n as usize;
    }
    if !(*ov).event.is_null() {
        let _ = crate::cole_sync::SetEvent((*ov).event as ColeHandle);
    }
    if let Some(pi) = job.port_idx {
        let _ = port_push(
            port_at(pi),
            if n > 0 { n as u32 } else { 0 },
            job.key,
            ov,
        );
    }
    free(arg);
    ptr::null_mut()
}

/// Ejecuta E/S posicional/overlapped de forma síncrona sobre `pread`/`pwrite` para evitar
/// condiciones de carrera cuando Unity (`LocalFileSystemWindows::Read` / `ArchiveStorageReader`)
/// pasa un `OVERLAPPED` en pila o reutiliza `ov.hEvent` entre lecturas de AssetBundles.
pub unsafe fn start_overlapped_io(
    handle: ColeHandle,
    fd: i32,
    buf: *mut u8,
    len: u32,
    ov: *mut Overlapped,
    is_write: bool,
) -> bool {
    if ov.is_null() {
        return false;
    }
    let _ = (io_worker as usize, core::mem::size_of::<IoJob>(), pthread_create as usize, pthread_detach as usize);
    let ev_raw = (*ov).event as usize;
    let ev_handle = (ev_raw & !1usize) as ColeHandle;
    if !ev_handle.is_null() {
        let _ = crate::cole_sync::ResetEvent(ev_handle);
    }
    let off = (((*ov).offset_high as u64) << 32) | ((*ov).offset as u64);
    (*ov).internal = STATUS_PENDING;
    (*ov).internal_high = 0;

    let mut total = 0usize;
    let target = len as usize;
    let mut had_err = false;
    let mut use_seq = false;
    while total < target && !buf.is_null() {
        let cur_off = (off as i64).saturating_add(total as i64);
        let r = if !use_seq {
            if is_write {
                pwrite(fd, buf.add(total), target - total, cur_off)
            } else {
                pread(fd, buf.add(total), target - total, cur_off)
            }
        } else if is_write {
            write(fd, buf.add(total), target - total)
        } else {
            read(fd, buf.add(total), target - total)
        };
        if r < 0 {
            unsafe extern "C" {
                fn __errno_location() -> *mut i32;
            }
            let err = *__errno_location();
            if err == 4 || err == 11 {
                // EINTR (p.ej. señal GC de IL2CPP/Boehm) o EAGAIN: reintentar en el mismo offset
                continue;
            }
            if !use_seq && total == 0 && err == 29 {
                // ESPIPE: descriptor no posicionable (pipe/socket)
                use_seq = true;
                continue;
            }
            had_err = true;
            break;
        }
        if r == 0 {
            break;
        }
        total += r as usize;
        if use_seq {
            break;
        }
    }
    if !use_seq && !had_err {
        unsafe extern "C" {
            fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
        }
        let _ = lseek(fd, (off as i64).saturating_add(total as i64), 0);
    }

    if had_err {
        (*ov).internal_high = 0;
        core::sync::atomic::fence(Ordering::Release);
        (*ov).internal = STATUS_ABANDONED;
        return false;
    }

    (*ov).internal_high = total;
    core::sync::atomic::fence(Ordering::Release);
    (*ov).internal = STATUS_SUCCESS;

    if !ev_handle.is_null() {
        let _ = crate::cole_sync::SetEvent(ev_handle);
    }
    if (ev_raw & 1) == 0 {
        if let Some((pi, key)) = lookup_bind(handle) {
            let _ = port_push(port_at(pi), total as u32, key, ov);
        }
    }
    set_last_error(0);
    true
}

// ReadFile overlapped hook — llamar desde cole_fs si ov != null
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReadFileEx(
    handle: ColeHandle,
    buffer: *mut c_void,
    to_read: u32,
    ov: *mut Overlapped,
    completion: usize,
) -> i32 {
    let fd = handle_to_fd_approx(handle);
    if fd < 0 || ov.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if start_overlapped_io(handle, fd, buffer as *mut u8, to_read, ov, false) {
        if completion != 0 {
            type CompFn = cole_sys::cole_winapi_ty!(unsafe fn(u32, u32, *mut Overlapped));
            let f: CompFn = core::mem::transmute(completion);
            f(0, (*ov).internal_high as u32, ov);
        }
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WriteFileEx(
    handle: ColeHandle,
    buffer: *const c_void,
    to_write: u32,
    ov: *mut Overlapped,
    completion: usize,
) -> i32 {
    let fd = handle_to_fd_approx(handle);
    if fd < 0 || ov.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if start_overlapped_io(handle, fd, buffer as *mut u8, to_write, ov, true) {
        if completion != 0 {
            type CompFn = cole_sys::cole_winapi_ty!(unsafe fn(u32, u32, *mut Overlapped));
            let f: CompFn = core::mem::transmute(completion);
            f(0, (*ov).internal_high as u32, ov);
        }
        1
    } else {
        0
    }
}
}

fn handle_to_fd_approx(h: ColeHandle) -> i32 {
    // cole_fs uses table indices; try to call into cole_fs if exported
    // Heuristic: handles from cole_fs are small non-null indices
    // Real path: use cole_fs internal — we import a helper
    unsafe { crate::cole_fs::handle_fd(h).unwrap_or(-1) }
}
