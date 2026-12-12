//! KERNEL32 — hilos y sincronización (pthread, atomics, /proc).

use crate::types::{set_last_error, ColeHandle, ColeCriticalSection};
use crate::SyncCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

unsafe extern "C" {
    fn pthread_create(
        thread: *mut usize,
        attr: *const c_void,
        start: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> i32;
    fn pthread_join(thread: usize, retval: *mut *mut c_void) -> i32;
    fn pthread_detach(thread: usize) -> i32;
    fn pthread_self() -> usize;
    fn pthread_exit(retval: *mut c_void) -> !;
    fn pthread_mutex_init(m: *mut PthreadMutex, a: *const c_void) -> i32;
    fn pthread_mutex_destroy(m: *mut PthreadMutex) -> i32;
    fn pthread_mutex_lock(m: *mut PthreadMutex) -> i32;
    fn pthread_mutex_trylock(m: *mut PthreadMutex) -> i32;
    fn pthread_mutex_unlock(m: *mut PthreadMutex) -> i32;
    fn pthread_cond_init(c: *mut PthreadCond, a: *const c_void) -> i32;
    fn pthread_cond_destroy(c: *mut PthreadCond) -> i32;
    fn pthread_cond_wait(c: *mut PthreadCond, m: *mut PthreadMutex) -> i32;
    fn pthread_cond_timedwait(c: *mut PthreadCond, m: *mut PthreadMutex, t: *const Timespec) -> i32;
    fn pthread_cond_signal(c: *mut PthreadCond) -> i32;
    fn pthread_cond_broadcast(c: *mut PthreadCond) -> i32;
    fn pthread_setschedparam(t: usize, policy: i32, param: *const SchedParam) -> i32;
    fn pthread_getschedparam(t: usize, policy: *mut i32, param: *mut SchedParam) -> i32;
    fn pthread_setaffinity_np(t: usize, cpusetsize: usize, cpuset: *const u8) -> i32;
    fn sched_yield() -> i32;
    fn gettid() -> i32;
    fn getpid() -> i32;
    fn tgkill(pid: i32, tid: i32, sig: i32) -> i32;
    fn sigaction(sig: i32, act: *const SigAction, old: *mut SigAction) -> i32;
    fn syscall(n: i64, a1: *const i32, a2: i32, a3: i32, a4: usize, a5: usize, a6: usize) -> i64;
    fn clock_gettime(clk: i32, ts: *mut Timespec) -> i32;
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn memcpy(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void;
    fn open(path: *const u8, flags: i32, mode: u32) -> i32;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn close(fd: i32) -> i32;
    fn opendir(name: *const u8) -> *mut c_void;
    fn readdir(dir: *mut c_void) -> *mut DirEnt;
    fn closedir(dir: *mut c_void) -> i32;
}

const SIGRTMIN: i32 = 34;
const SA_SIGINFO: i32 = 4;
const SA_RESTART: i32 = 0x10000000;
const FUTEX_WAIT: i32 = 0;
const FUTEX_WAKE: i32 = 1;
const SYS_FUTEX: i64 = 202;

#[repr(C)]
struct SigSet {
    bits: [u64; 16],
}

#[repr(C)]
struct SigAction {
    handler: usize,
    mask: SigSet,
    flags: i32,
    restorer: usize,
}

#[repr(C)]
struct SigInfo {
    data: [u8; 128],
}

#[repr(C)]
struct MContext {
    gregs: [i64; 23],
}

#[repr(C)]
struct UContext {
    uc_flags: u64,
    uc_link: *mut UContext,
    uc_stack: [u8; 24],
    uc_mcontext: MContext,
}

const REG_R8: usize = 0;
const REG_R9: usize = 1;
const REG_R10: usize = 2;
const REG_R11: usize = 3;
const REG_R12: usize = 4;
const REG_R13: usize = 5;
const REG_R14: usize = 6;
const REG_R15: usize = 7;
const REG_RDI: usize = 8;
const REG_RSI: usize = 9;
const REG_RBP: usize = 10;
const REG_RBX: usize = 11;
const REG_RDX: usize = 12;
const REG_RAX: usize = 13;
const REG_RCX: usize = 14;
const REG_RSP: usize = 15;
const REG_RIP: usize = 16;
const REG_EFL: usize = 17;

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
struct SchedParam {
    sched_priority: i32,
}

// opaque sizes for glibc x86_64
#[repr(C)]
struct PthreadMutex {
    data: [u8; 40],
}
#[repr(C)]
struct PthreadCond {
    data: [u8; 48],
}

#[repr(C)]
struct DirEnt {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
    d_name: [u8; 256],
}

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_TIMEOUT: u32 = 1460;
const WAIT_OBJECT_0: u32 = 0;
const WAIT_TIMEOUT: u32 = 258;
const WAIT_FAILED: u32 = 0xFFFF_FFFF;
const INFINITE: u32 = 0xFFFF_FFFF;

const KIND_FREE: u32 = 0;
const KIND_EVENT: u32 = 1;
const KIND_MUTEX: u32 = 2;
const KIND_SEM: u32 = 3;
const KIND_THREAD: u32 = 4;
const KIND_TIMER: u32 = 5;
const KIND_SNAPSHOT: u32 = 6;
const KIND_RESERVED: u32 = 0xFFFF;
const MAX_OBJ: usize = 4096;

struct ThreadCtx {
    rax: u64,
    rcx: u64,
    rdx: u64,
    rbx: u64,
    rsp: u64,
    rbp: u64,
    rsi: u64,
    rdi: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    eflags: u64,
    valid: bool,
}

struct SyncObj {
    kind: u32,
    ref_count: AtomicI32,
    state: AtomicI32,
    manual_reset: bool,
    mutex: PthreadMutex,
    cond: PthreadCond,
    tid: usize,
    linux_tid: i32,
    exit_code: u32,
    name: [u8; 64],
    suspend_count: AtomicI32,
    in_suspend_handler: AtomicI32,
    apc_fn: AtomicUsize,
    apc_data: AtomicUsize,
    /// 0 = handle abierto, 1 = CloseHandle ya llamado (liberar al terminar el hilo), 2 = ya liberado
    reap: AtomicI32,
    /// true si es un objeto creado por DuplicateHandle(GetCurrentThread()), sin thread_entry propio
    pseudo: bool,
    saved_ctx: ThreadCtx,
}

static OBJS_PTR: AtomicUsize = AtomicUsize::new(0);
static SUSPEND_HANDLER_READY: AtomicI32 = AtomicI32::new(0);
/// TLS por tid % 4096 (suficiente para juegos)
static CURRENT_OBJ_BY_TID: SyncCell<[usize; 4096]> = SyncCell::new([0; 4096]);

fn objs() -> *mut SyncObj {
    let p = OBJS_PTR.load(Ordering::Acquire);
    if p == 0 {
        ptr::null_mut()
    } else {
        p as *mut SyncObj
    }
}

fn ensure_table() {
    if OBJS_PTR.load(Ordering::Acquire) != 0 {
        return;
    }
    unsafe {
        let p = malloc(core::mem::size_of::<SyncObj>() * MAX_OBJ) as *mut SyncObj;
        if p.is_null() {
            return;
        }
        for i in 0..MAX_OBJ {
            ptr::write(
                p.add(i),
                SyncObj {
                    kind: KIND_FREE,
                    ref_count: AtomicI32::new(0),
                    state: AtomicI32::new(0),
                    manual_reset: false,
                    mutex: PthreadMutex { data: [0; 40] },
                    cond: PthreadCond { data: [0; 48] },
                    tid: 0,
                    linux_tid: 0,
                    exit_code: 0,
                    name: [0; 64],
                    suspend_count: AtomicI32::new(0),
                    in_suspend_handler: AtomicI32::new(0),
                    apc_fn: AtomicUsize::new(0),
                    apc_data: AtomicUsize::new(0),
                    reap: AtomicI32::new(0),
                    pseudo: false,
                    saved_ctx: ThreadCtx {
                        rax: 0, rcx: 0, rdx: 0, rbx: 0,
                        rsp: 0, rbp: 0, rsi: 0, rdi: 0,
                        r8: 0, r9: 0, r10: 0, r11: 0,
                        r12: 0, r13: 0, r14: 0, r15: 0,
                        rip: 0, eflags: 0, valid: false,
                    },
                },
            );
        }
        match OBJS_PTR.compare_exchange(0, p as usize, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {}
            Err(_) => free(p as *mut c_void),
        }
    }
}

unsafe fn obj_at(i: usize) -> *mut SyncObj {
    ensure_table();
    let base = objs();
    if base.is_null() {
        return ptr::null_mut();
    }
    base.add(i)
}

static ALLOC_LOCK: AtomicI32 = AtomicI32::new(0);

fn alloc_obj(kind: u32) -> Option<usize> {
    ensure_table();
    // Spinlock: sin esto dos hilos podian reclamar el mismo slot libre (handles duplicados,
    // eventos cruzados, deadlocks y corrupcion aleatoria).
    while ALLOC_LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let mut found: Option<usize> = None;
    unsafe {
        for i in 1..MAX_OBJ {
            let t = obj_at(i);
            if (*t).kind == KIND_FREE {
                (*t).kind = KIND_RESERVED;
                found = Some(i);
                break;
            }
        }
    }
    ALLOC_LOCK.store(0, Ordering::Release);
    let i = found?;
    unsafe {
        let t = obj_at(i);
        (*t).ref_count.store(1, Ordering::Relaxed);
        (*t).state.store(0, Ordering::Relaxed);
        (*t).manual_reset = false;
        (*t).tid = 0;
        (*t).linux_tid = 0;
        (*t).exit_code = 0;
        (*t).name = [0; 64];
        (*t).suspend_count.store(0, Ordering::Relaxed);
        (*t).in_suspend_handler.store(0, Ordering::Relaxed);
        (*t).apc_fn.store(0, Ordering::Relaxed);
        (*t).apc_data.store(0, Ordering::Relaxed);
        (*t).reap.store(0, Ordering::Relaxed);
        (*t).pseudo = false;
        (*t).saved_ctx.valid = false;
        pthread_mutex_init(&mut (*t).mutex, ptr::null());
        pthread_cond_init(&mut (*t).cond, ptr::null());
        // Publicar el tipo real al final: hasta aqui el slot esta reservado e invisible para idx().
        (*t).kind = kind;
    }
    Some(i)
}

fn h_of(i: usize) -> ColeHandle {
    (0x5000_0000usize | i) as ColeHandle
}

fn idx(h: ColeHandle) -> Option<usize> {
    let v = h as usize;
    let i = if (v & 0xFFFF_0000) == 0x5000_0000 {
        v & 0xFFFF
    } else {
        return None;
    };
    if i == 0 || i >= MAX_OBJ {
        return None;
    }
    ensure_table();
    unsafe {
        if objs().is_null() || (*obj_at(i)).kind == KIND_FREE || (*obj_at(i)).kind == KIND_RESERVED {
            None
        } else {
            Some(i)
        }
    }
}

/// Libera el slot de un hilo una sola vez (reap 1 -> 2).
unsafe fn try_reap_thread(i: usize) {
    let o = obj_at(i);
    if (*o).reap.compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        let cur = (*CURRENT_OBJ_BY_TID.get())[(*o).linux_tid.max(0) as usize % 4096];
        if cur == i {
            (*CURRENT_OBJ_BY_TID.get())[(*o).linux_tid.max(0) as usize % 4096] = 0;
        }
        (*o).kind = KIND_FREE;
    }
}

pub unsafe fn close_sync_handle(h: ColeHandle) -> bool {
    let Some(i) = idx(h) else {
        return false;
    };
    let o = obj_at(i);
    if o.is_null() {
        return false;
    }
    if (*o).ref_count.fetch_sub(1, Ordering::AcqRel) > 1 {
        return true;
    }
    if (*o).kind == KIND_THREAD {
        if (*o).pseudo {
            // Pseudo-handle del hilo actual: no hay thread_entry que lo recoja, liberar ya.
            (*o).reap.store(1, Ordering::Release);
            try_reap_thread(i);
            return true;
        }
        // Hilo real: si sigue corriendo, thread_entry/ExitThread liberan el slot al terminar.
        // Marcar PRIMERO y re-chequear despues, para no perder la carrera con el fin del hilo.
        (*o).reap.store(1, Ordering::Release);
        if (*o).state.load(Ordering::Acquire) != 0 {
            try_reap_thread(i);
        }
        return true;
    }
    (*o).kind = KIND_FREE;
    true
}

pub unsafe fn duplicate_sync_handle(src: ColeHandle) -> Option<ColeHandle> {
    if src as isize == -2 {
        ensure_suspend_handler();
        let tid = gettid();
        let tslot = (tid as usize) % 4096;
        let existing = (*CURRENT_OBJ_BY_TID.get())[tslot];
        if existing > 0 && existing < MAX_OBJ {
            let o = obj_at(existing);
            if !o.is_null() && (*o).kind == KIND_THREAD && (*o).linux_tid == tid {
                (*o).ref_count.fetch_add(1, Ordering::AcqRel);
                return Some(h_of(existing));
            }
        }
        if let Some(i) = alloc_obj(KIND_THREAD) {
            let o = obj_at(i);
            (*o).linux_tid = tid;
            (*o).pseudo = true;
            (*o).exit_code = 259; // STILL_ACTIVE
            (*o).state.store(0, Ordering::Release);
            (*CURRENT_OBJ_BY_TID.get())[tslot] = i;
            return Some(h_of(i));
        }
        return Some(src);
    }
    if let Some(i) = idx(src) {
        let o = obj_at(i);
        if !o.is_null() {
            (*o).ref_count.fetch_add(1, Ordering::AcqRel);
            return Some(src);
        }
    }
    None
}

fn copy_name(dst: &mut [u8], src: *const u16) {
    if src.is_null() {
        dst[0] = 0;
        return;
    }
    let mut i = 0usize;
    unsafe {
        while i + 1 < dst.len() {
            let w = *src.add(i);
            if w == 0 {
                break;
            }
            dst[i] = if w < 128 { w as u8 } else { b'?' };
            i += 1;
        }
    }
    dst[i] = 0;
}

fn copy_name_a(dst: &mut [u8], src: *const u8) {
    if src.is_null() {
        dst[0] = 0;
        return;
    }
    let mut i = 0usize;
    unsafe {
        while i + 1 < dst.len() {
            let c = *src.add(i);
            if c == 0 {
                break;
            }
            dst[i] = c;
            i += 1;
        }
    }
    dst[i] = 0;
}

fn abs_timeout_ms(ms: u32) -> Timespec {
    let mut now = Timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        clock_gettime(0, &mut now);
    }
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

// ---------------------------------------------------------------------------
// Critical section extensions
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitializeCriticalSectionEx(
    cs: *mut ColeCriticalSection,
    spin: u32,
    _flags: u32,
) -> i32 {
    crate::log::cole_trace_api("InitializeCriticalSectionEx");
    crate::gnu_bridge::gnu_k32_initialize_critical_section(cs);
    if !cs.is_null() {
        (*cs).SpinCount = spin as usize;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitializeCriticalSectionAndSpinCount(
    cs: *mut ColeCriticalSection,
    spin: u32,
) -> i32 {
    crate::log::cole_trace_api("InitializeCriticalSectionAndSpinCount");
    InitializeCriticalSectionEx(cs, spin, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TryEnterCriticalSection(cs: *mut ColeCriticalSection) -> i32 {
    crate::log::cole_trace_api("TryEnterCriticalSection");
    if cs.is_null() {
        return 0;
    }
    let tid = current_tid_handle();
    let owner_atom =
        &*(&(*cs).OwningThread as *const ColeHandle as *const core::sync::atomic::AtomicPtr<c_void>);
    if owner_atom.load(Ordering::Acquire) == tid {
        (*cs).RecursionCount += 1;
        return 1;
    }
    if owner_atom
        .compare_exchange(core::ptr::null_mut(), tid, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        (*cs).RecursionCount = 1;
        (*cs).LockCount = 0;
        1
    } else {
        0
    }
}
}

fn current_tid_handle() -> ColeHandle {
    unsafe { gettid() as usize as ColeHandle }
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

unsafe fn create_event(
    manual: bool,
    initial: bool,
    name: *const u8,
) -> ColeHandle {
    let h = crate::cole_ipc::create_event_ipc(manual, initial, name);
    if !h.is_null() {
        return h;
    }
    let Some(i) = alloc_obj(KIND_EVENT) else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let t = obj_at(i);
    (*t).manual_reset = manual;
    (*obj_at(i)).state.store(if initial { 1 } else { 0 }, Ordering::Release);
    if !name.is_null() {
        copy_name_a(&mut (*obj_at(i)).name, name);
    }
    h_of(i)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateEventW(
    _sec: *mut c_void,
    manual_reset: i32,
    initial_state: i32,
    name: *const u16,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateEventW");
    let mut n = [0u8; 128];
    if !name.is_null() {
        copy_name(&mut n, name);
    }
    create_event(manual_reset != 0, initial_state != 0, if name.is_null() { ptr::null() } else { n.as_ptr() })
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateEventA(
    _sec: *mut c_void,
    manual_reset: i32,
    initial_state: i32,
    name: *const u8,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateEventA");
    create_event(manual_reset != 0, initial_state != 0, name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateEventExW(
    _sec: *mut c_void,
    name: *const u16,
    flags: u32,
    _access: u32,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateEventExW");
    CreateEventW(
        ptr::null_mut(),
        if flags & 1 != 0 { 1 } else { 0 },
        if flags & 2 != 0 { 1 } else { 0 },
        name,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateEventExA(
    _sec: *mut c_void,
    name: *const u8,
    flags: u32,
    _access: u32,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateEventExA");
    CreateEventA(
        ptr::null_mut(),
        if flags & 1 != 0 { 1 } else { 0 },
        if flags & 2 != 0 { 1 } else { 0 },
        name,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetEvent(h: ColeHandle) -> i32 {
    crate::log::cole_trace_api("SetEvent");
    if let Some(r) = crate::cole_ipc::set_event_ipc(h) {
        return r;
    }
    let Some(i) = idx(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let t = obj_at(i);
    if (*t).kind != KIND_EVENT {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    pthread_mutex_lock(&mut (*obj_at(i)).mutex);
    (*obj_at(i)).state.store(1, Ordering::Release);
    if (*obj_at(i)).manual_reset {
        pthread_cond_broadcast(&mut (*obj_at(i)).cond);
    } else {
        pthread_cond_signal(&mut (*obj_at(i)).cond);
    }
    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ResetEvent(h: ColeHandle) -> i32 {
    crate::log::cole_trace_api("ResetEvent");
    if let Some(r) = crate::cole_ipc::reset_event_ipc(h) {
        return r;
    }
    let Some(i) = idx(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let t = obj_at(i);
    if (*t).kind != KIND_EVENT {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    (*obj_at(i)).state.store(0, Ordering::Release);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PulseEvent(h: ColeHandle) -> i32 {
    crate::log::cole_trace_api("PulseEvent");
    if let Some(r) = crate::cole_ipc::pulse_event_ipc(h) {
        return r;
    }
    if SetEvent(h) != 0 {
        let _ = ResetEvent(h);
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenEventA(
    _access: u32,
    _inherit: i32,
    name: *const u8,
) -> ColeHandle {
    crate::log::cole_trace_api("OpenEventA");
    let h = crate::cole_ipc::open_event_ipc_a(name);
    if !h.is_null() {
        return h;
    }
    if name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    ensure_table();
    for i in 1..MAX_OBJ {
        if (*obj_at(i)).kind == KIND_EVENT {
            let mut j = 0usize;
            let mut ok = true;
            while j < 64 {
                let a = (*obj_at(i)).name[j];
                let b = *name.add(j);
                if a != b {
                    ok = false;
                    break;
                }
                if a == 0 {
                    break;
                }
                j += 1;
            }
            if ok {
                return h_of(i);
            }
        }
    }
    set_last_error(2);
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenEventW(
    _access: u32,
    _inherit: i32,
    name: *const u16,
) -> ColeHandle {
    crate::log::cole_trace_api("OpenEventW");
    crate::cole_ipc::open_event_ipc_w(name)
}
}

// ---------------------------------------------------------------------------
// Mutex / Semaphore
// ---------------------------------------------------------------------------

unsafe fn create_mutex_common(initial_owner: bool, name: *const u8) -> ColeHandle {
    let h = crate::cole_ipc::create_mutex_ipc(initial_owner, name);
    if !h.is_null() {
        return h;
    }
    let Some(i) = alloc_obj(KIND_MUTEX) else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    if !name.is_null() {
        copy_name_a(&mut (*obj_at(i)).name, name);
    }
    if initial_owner {
        (*obj_at(i)).state.store(1, Ordering::Release);
        (*obj_at(i)).tid = pthread_self();
    }
    set_last_error(0);
    h_of(i)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateMutexA(
    _sec: *mut c_void,
    initial_owner: i32,
    name: *const u8,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateMutexA");
    create_mutex_common(initial_owner != 0, name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateMutexW(
    _sec: *mut c_void,
    initial_owner: i32,
    name: *const u16,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateMutexW");
    let mut n = [0u8; 128];
    if !name.is_null() {
        copy_name(&mut n, name);
    }
    create_mutex_common(
        initial_owner != 0,
        if name.is_null() { ptr::null() } else { n.as_ptr() },
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateMutexExW(
    _sec: *mut c_void,
    name: *const u16,
    flags: u32,
    _access: u32,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateMutexExW");
    CreateMutexW(ptr::null_mut(), if (flags & 1) != 0 { 1 } else { 0 }, name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateMutexExA(
    _sec: *mut c_void,
    name: *const u8,
    flags: u32,
    _access: u32,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateMutexExA");
    CreateMutexA(ptr::null_mut(), if (flags & 1) != 0 { 1 } else { 0 }, name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenMutexA(
    _access: u32,
    _inherit: i32,
    name: *const u8,
) -> ColeHandle {
    crate::log::cole_trace_api("OpenMutexA");
    crate::cole_ipc::open_mutex_ipc_a(name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenMutexW(
    access: u32,
    inherit: i32,
    name: *const u16,
) -> ColeHandle {
    crate::log::cole_trace_api("OpenMutexW");
    if name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    let mut n = [0u8; 128];
    copy_name(&mut n, name);
    OpenMutexA(access, inherit, n.as_ptr())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReleaseMutex(h: ColeHandle) -> i32 {
    crate::log::cole_trace_api("ReleaseMutex");
    if let Some(r) = crate::cole_ipc::release_mutex_ipc(h) {
        return r;
    }
    let Some(i) = idx(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let o = obj_at(i);
    if (*o).kind != KIND_MUTEX {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    pthread_mutex_lock(&mut (*o).mutex);
    let cur = (*o).state.load(Ordering::Acquire);
    if cur <= 0 {
        pthread_mutex_unlock(&mut (*o).mutex);
        set_last_error(288); // ERROR_NOT_OWNER
        return 0;
    }
    let next = cur - 1;
    (*o).state.store(next, Ordering::Release);
    if next == 0 {
        (*o).tid = 0;
        pthread_cond_signal(&mut (*o).cond);
    }
    pthread_mutex_unlock(&mut (*o).mutex);
    1
}
}

