//! KERNEL32 — hilos y sincronización (pthread, atomics, /proc).

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use cole_sys::types::{set_last_error, ColeHandle, ColeCriticalSection};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};



const SIGRTMIN: i32 = 34;
const SA_SIGINFO: usize = 4;
const SA_RESTORER: usize = 0x0400_0000;
const SA_RESTART: usize = 0x1000_0000;
const FUTEX_WAIT: i32 = 0;
const FUTEX_WAKE: i32 = 1;
const SYS_FUTEX: i64 = 202;

/// Layout exacto del kernel Linux x86_64 para `SYS_rt_sigaction` (sigsetsize = 8).
#[repr(C)]
struct KernelSigAction {
    sa_handler: usize,
    sa_flags: usize,
    sa_restorer: usize,
    sa_mask: u64,
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn rt_sigreturn_trampoline() {
    core::arch::naked_asm!(
        "mov eax, 15",
        "syscall",
    );
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
unsafe extern "C" fn rt_sigreturn_trampoline() {
    core::arch::naked_asm!(
        "mov eax, 173",
        "int 0x80",
    );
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
    timer_gen: AtomicUsize,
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
                    timer_gen: AtomicUsize::new(0),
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
    cole_sys::log::cole_trace_api("InitializeCriticalSectionEx");
    crate::k32_ntdll::gnu_k32_initialize_critical_section(cs);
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
    cole_sys::log::cole_trace_api("InitializeCriticalSectionAndSpinCount");
    InitializeCriticalSectionEx(cs, spin, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TryEnterCriticalSection(cs: *mut ColeCriticalSection) -> i32 {
    cole_sys::log::cole_trace_api("TryEnterCriticalSection");
    cole_sys::futex::cs_try_enter(cs)
}
}

#[inline(always)]
fn current_tid_handle() -> ColeHandle {
    cole_sys::types::current_tid() as usize as ColeHandle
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
    cole_sys::log::cole_trace_api("CreateEventW");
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
    cole_sys::log::cole_trace_api("CreateEventA");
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
    cole_sys::log::cole_trace_api("CreateEventExW");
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
    cole_sys::log::cole_trace_api("CreateEventExA");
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
    cole_sys::log::cole_trace_api("SetEvent");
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
    local_wake_notify();
    } else {
        pthread_cond_signal(&mut (*obj_at(i)).cond);
    local_wake_notify();
    }
    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ResetEvent(h: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("ResetEvent");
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
    cole_sys::log::cole_trace_api("PulseEvent");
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
    cole_sys::log::cole_trace_api("OpenEventA");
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
    cole_sys::log::cole_trace_api("OpenEventW");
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
    cole_sys::log::cole_trace_api("CreateMutexA");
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
    cole_sys::log::cole_trace_api("CreateMutexW");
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
    cole_sys::log::cole_trace_api("CreateMutexExW");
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
    cole_sys::log::cole_trace_api("CreateMutexExA");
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
    cole_sys::log::cole_trace_api("OpenMutexA");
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
    cole_sys::log::cole_trace_api("OpenMutexW");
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
    cole_sys::log::cole_trace_api("ReleaseMutex");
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
    local_wake_notify();
    }
    pthread_mutex_unlock(&mut (*o).mutex);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateSemaphoreExW(
    _sec: *mut c_void,
    initial: i32,
    max: i32,
    name: *const u16,
    _flags: u32,
    _access: u32,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("CreateSemaphoreExW");
    let mut n = [0u8; 128];
    if !name.is_null() {
        copy_name(&mut n, name);
    }
    let h = crate::cole_ipc::create_semaphore_ipc(
        initial,
        max.max(initial.max(1)),
        if name.is_null() { ptr::null() } else { n.as_ptr() },
    );
    if !h.is_null() {
        return h;
    }
    let Some(i) = alloc_obj(KIND_SEM) else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let t = obj_at(i);
    (*t).state.store(initial, Ordering::Release);
    if !name.is_null() {
        copy_name(&mut (*obj_at(i)).name, name);
    }
    h_of(i)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenSemaphoreA(
    _access: u32,
    _inherit: i32,
    name: *const u8,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("OpenSemaphoreA");
    crate::cole_ipc::open_semaphore_ipc_a(name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenSemaphoreW(
    _access: u32,
    _inherit: i32,
    name: *const u16,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("OpenSemaphoreW");
    crate::cole_ipc::open_semaphore_ipc_w(name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReleaseSemaphore(
    h: ColeHandle,
    release: i32,
    prev: *mut i32,
) -> i32 {
    cole_sys::log::cole_trace_api("ReleaseSemaphore");
    if let Some(r) = crate::cole_ipc::release_semaphore_ipc(h, release, prev) {
        return r;
    }
    let Some(i) = idx(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let t = obj_at(i);
    if (*t).kind != KIND_SEM {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    pthread_mutex_lock(&mut (*obj_at(i)).mutex);
    let old = (*obj_at(i)).state.fetch_add(release, Ordering::AcqRel);
    if !prev.is_null() {
        *prev = old;
    }
    pthread_cond_broadcast(&mut (*obj_at(i)).cond);
    local_wake_notify();
    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
    1
}
}

// ---------------------------------------------------------------------------
// Wait
// ---------------------------------------------------------------------------

unsafe fn wait_one(i: usize, ms: u32) -> u32 {
    let t = objs();
    match (*obj_at(i)).kind {
        KIND_EVENT => {
            pthread_mutex_lock(&mut (*obj_at(i)).mutex);
            loop {
                if (*obj_at(i)).state.load(Ordering::Acquire) != 0 {
                    if !(*obj_at(i)).manual_reset {
                        (*obj_at(i)).state.store(0, Ordering::Release);
                    }
                    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                    return WAIT_OBJECT_0;
                }
                if ms == 0 {
                    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                    return WAIT_TIMEOUT;
                }
                if ms == INFINITE {
                    pthread_cond_wait(&mut (*obj_at(i)).cond, &mut (*obj_at(i)).mutex);
                } else {
                    let abst = abs_timeout_ms(ms);
                    let r = pthread_cond_timedwait(&mut (*obj_at(i)).cond, &mut (*obj_at(i)).mutex, &abst);
                    if r != 0 {
                        pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                        return WAIT_TIMEOUT;
                    }
                }
            }
        }
        KIND_MUTEX => {
            let self_t = pthread_self();
            pthread_mutex_lock(&mut (*obj_at(i)).mutex);
            loop {
                let locked = (*obj_at(i)).state.load(Ordering::Acquire);
                if locked <= 0 {
                    (*obj_at(i)).state.store(1, Ordering::Release);
                    (*obj_at(i)).tid = self_t;
                    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                    return WAIT_OBJECT_0;
                } else if (*obj_at(i)).tid == self_t {
                    (*obj_at(i)).state.store(locked + 1, Ordering::Release);
                    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                    return WAIT_OBJECT_0;
                }
                if ms == 0 {
                    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                    return WAIT_TIMEOUT;
                }
                if ms == INFINITE {
                    pthread_cond_wait(&mut (*obj_at(i)).cond, &mut (*obj_at(i)).mutex);
                } else {
                    let abst = abs_timeout_ms(ms);
                    if pthread_cond_timedwait(&mut (*obj_at(i)).cond, &mut (*obj_at(i)).mutex, &abst) != 0 {
                        pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                        return WAIT_TIMEOUT;
                    }
                }
            }
        }
        KIND_SEM => {
            pthread_mutex_lock(&mut (*obj_at(i)).mutex);
            loop {
                let c = (*obj_at(i)).state.load(Ordering::Acquire);
                if c > 0 {
                    (*obj_at(i)).state.fetch_sub(1, Ordering::AcqRel);
                    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                    return WAIT_OBJECT_0;
                }
                if ms == 0 {
                    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                    return WAIT_TIMEOUT;
                }
                if ms == INFINITE {
                    pthread_cond_wait(&mut (*obj_at(i)).cond, &mut (*obj_at(i)).mutex);
                } else {
                    let abst = abs_timeout_ms(ms);
                    if pthread_cond_timedwait(&mut (*obj_at(i)).cond, &mut (*obj_at(i)).mutex, &abst) != 0 {
                        pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                        return WAIT_TIMEOUT;
                    }
                }
            }
        }
        KIND_THREAD => {
            if (*obj_at(i)).state.load(Ordering::Acquire) != 0 {
                return WAIT_OBJECT_0;
            }
            if ms == 0 {
                return WAIT_TIMEOUT;
            }
            pthread_mutex_lock(&mut (*obj_at(i)).mutex);
            loop {
                if (*obj_at(i)).state.load(Ordering::Acquire) != 0 {
                    pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                    return WAIT_OBJECT_0;
                }
                if ms == INFINITE {
                    pthread_cond_wait(&mut (*obj_at(i)).cond, &mut (*obj_at(i)).mutex);
                } else {
                    let abst = abs_timeout_ms(ms);
                    if pthread_cond_timedwait(&mut (*obj_at(i)).cond, &mut (*obj_at(i)).mutex, &abst) != 0 {
                        let done = (*obj_at(i)).state.load(Ordering::Acquire) != 0;
                        pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                        return if done { WAIT_OBJECT_0 } else { WAIT_TIMEOUT };
                    }
                }
            }
        }
        KIND_TIMER => {
            // signaled when state != 0
            wait_one_event_like(i, ms)
        }
        _ => WAIT_FAILED,
    }
}

static LOCAL_WAKE_SEQ: AtomicI32 = AtomicI32::new(0);
static LOCAL_WAITERS: AtomicI32 = AtomicI32::new(0);

#[inline(always)]
unsafe fn local_wake_notify() {
    LOCAL_WAKE_SEQ.fetch_add(1, Ordering::SeqCst);
    if LOCAL_WAITERS.load(Ordering::SeqCst) > 0 {
        unsafe {
            let _ = cole_sys::futex::futex_wake(&LOCAL_WAKE_SEQ, i32::MAX);
        }
    }
}

unsafe fn wait_one_event_like(i: usize, ms: u32) -> u32 {
    // same as event auto
    let t = objs();
    pthread_mutex_lock(&mut (*obj_at(i)).mutex);
    loop {
        if (*obj_at(i)).state.load(Ordering::Acquire) != 0 {
            if !(*obj_at(i)).manual_reset {
                (*obj_at(i)).state.store(0, Ordering::Release);
            }
            pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
            return WAIT_OBJECT_0;
        }
        if ms == 0 {
            pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
            return WAIT_TIMEOUT;
        }
        if ms == INFINITE {
            pthread_cond_wait(&mut (*obj_at(i)).cond, &mut (*obj_at(i)).mutex);
        } else {
            let abst = abs_timeout_ms(ms);
            if pthread_cond_timedwait(&mut (*obj_at(i)).cond, &mut (*obj_at(i)).mutex, &abst) != 0 {
                pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
                return WAIT_TIMEOUT;
            }
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitForSingleObject(h: ColeHandle, ms: u32) -> u32 {
    cole_sys::log::cole_trace_api("WaitForSingleObject");
    WaitForSingleObjectEx(h, ms, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitForSingleObjectEx(h: ColeHandle, ms: u32, _alertable: i32) -> u32 {
    cole_sys::log::cole_trace_api("WaitForSingleObjectEx");
    if let Some(si) = crate::cole_ipc::shm_sync_index(h) {
        return crate::cole_ipc::wait_shm_sync_single(si, ms);
    }
    if let Some(r) = crate::cole_ipc::wait_process_or_remote_thread(h, ms) {
        return r;
    }
    let Some(i) = idx(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    };
    wait_one(i, ms)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitForMultipleObjects(
    count: u32,
    handles: *const ColeHandle,
    wait_all: i32,
    ms: u32,
) -> u32 {
    cole_sys::log::cole_trace_api("WaitForMultipleObjects");
    WaitForMultipleObjectsEx(count, handles, wait_all, ms, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitForMultipleObjectsEx(
    count: u32,
    handles: *const ColeHandle,
    wait_all: i32,
    ms: u32,
    _alertable: i32,
) -> u32 {
    cole_sys::log::cole_trace_api("WaitForMultipleObjectsEx");
    if handles.is_null() || count == 0 || count > 64 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return WAIT_FAILED;
    }
    if count == 1 {
        return WaitForSingleObjectEx(*handles, ms, _alertable);
    }
    let start = {
        let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
        clock_gettime(1, &mut ts);
        ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000
    };
    let shm_tbl = crate::cole_ipc::shm();
    let mut has_shm = false;
    for n in 0..count as usize {
        let h = *handles.add(n);
        if crate::cole_ipc::shm_sync_index(h).is_some() {
            has_shm = true;
            break;
        }
    }
    loop {
        let local_seq_before = LOCAL_WAKE_SEQ.load(Ordering::Acquire);
        let seq_before = if has_shm && !shm_tbl.is_null() {
            (*shm_tbl).any_wake_seq.load(Ordering::Acquire)
        } else {
            0
        };
        if wait_all != 0 {
            let mut all = true;
            for n in 0..count as usize {
                let h = *handles.add(n);
                let ready = if let Some(sig) = crate::cole_ipc::is_handle_signaled_nonblocking(h) {
                    sig
                } else if let Some(i) = idx(h) {
                    match (*obj_at(i)).kind {
                        KIND_EVENT | KIND_TIMER => (*obj_at(i)).state.load(Ordering::Acquire) != 0,
                        KIND_SEM => (*obj_at(i)).state.load(Ordering::Acquire) > 0,
                        KIND_MUTEX => (*obj_at(i)).state.load(Ordering::Acquire) == 0,
                        KIND_THREAD => (*obj_at(i)).state.load(Ordering::Acquire) != 0,
                        _ => false,
                    }
                } else {
                    false
                };
                if !ready {
                    all = false;
                    break;
                }
            }
            if all {
                for n in 0..count as usize {
                    let _ = WaitForSingleObjectEx(*handles.add(n), 0, 0);
                }
                return WAIT_OBJECT_0;
            }
        } else {
            for n in 0..count as usize {
                let h = *handles.add(n);
                let r = WaitForSingleObjectEx(h, 0, 0);
                if r == WAIT_OBJECT_0 {
                    return WAIT_OBJECT_0 + n as u32;
                }
                if r == crate::cole_ipc::WAIT_ABANDONED_0 {
                    return crate::cole_ipc::WAIT_ABANDONED_0 + n as u32;
                }
            }
        }
        if ms == 0 {
            return WAIT_TIMEOUT;
        }
        let mut rem_ms: u32 = INFINITE;
        if ms != INFINITE {
            let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
            clock_gettime(1, &mut ts);
            let now = ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000;
            if now - start >= ms as i64 {
                return WAIT_TIMEOUT;
            }
            rem_ms = (ms as i64 - (now - start)) as u32;
        }
        if has_shm && !shm_tbl.is_null() {
            let step_ms = if rem_ms == INFINITE { 2 } else { rem_ms.min(2) };
            let _ = crate::cole_ipc::futex_wait_shared(&(*shm_tbl).any_wake_seq, seq_before, step_ms);
        } else {
            LOCAL_WAITERS.fetch_add(1, Ordering::SeqCst);
            if LOCAL_WAKE_SEQ.load(Ordering::SeqCst) == local_seq_before {
                if rem_ms == INFINITE {
                    let _ = cole_sys::futex::futex_wait(&LOCAL_WAKE_SEQ, local_seq_before, ptr::null());
                } else {
                    let ts = Timespec {
                        tv_sec: (rem_ms / 1000) as i64,
                        tv_nsec: ((rem_ms % 1000) as i64) * 1_000_000,
                    };
                    let _ = cole_sys::futex::futex_wait(&LOCAL_WAKE_SEQ, local_seq_before, &ts);
                }
            }
            LOCAL_WAITERS.fetch_sub(1, Ordering::Release);
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SignalObjectAndWait(
    signal: ColeHandle,
    wait: ColeHandle,
    ms: u32,
    alertable: i32,
) -> u32 {
    cole_sys::log::cole_trace_api("SignalObjectAndWait");
    if crate::cole_ipc::set_event_ipc(signal).is_none() {
        let _ = crate::cole_ipc::release_mutex_ipc(signal);
        let _ = crate::cole_ipc::release_semaphore_ipc(signal, 1, ptr::null_mut());
    }
    let _ = SetEvent(signal);
    if let Some(i) = idx(signal) {
        let t = obj_at(i);
        if (*t).kind == KIND_MUTEX {
            pthread_mutex_lock(&mut (*obj_at(i)).mutex);
            (*obj_at(i)).state.store(0, Ordering::Release);
            (*obj_at(i)).tid = 0;
            pthread_cond_signal(&mut (*obj_at(i)).cond);
    local_wake_notify();
            pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
        }
    }
    WaitForSingleObjectEx(wait, ms, alertable)
}
}

// ---------------------------------------------------------------------------
// Threads
// ---------------------------------------------------------------------------

#[repr(C)]
struct ThreadStart {
    start: usize,
    param: *mut c_void,
    obj_index: usize,
}

unsafe fn find_stack_vma_for_rsp(rsp: usize) -> Option<(usize, usize)> {
    let fd = open(c"/proc/self/maps".as_ptr() as *const u8, 0, 0);
    if fd < 0 {
        return None;
    }
    let mut chunk = [0u8; 4096];
    let mut line = [0u8; 512];
    let mut line_len = 0usize;
    let mut found = None;
    loop {
        let n = read(fd, chunk.as_mut_ptr(), chunk.len());
        if n <= 0 {
            break;
        }
        for &b in &chunk[..n as usize] {
            if b == b'\n' {
                if let Some((lo, hi)) = parse_maps_range(&line[..line_len]) {
                    if lo <= rsp && rsp < hi {
                        found = Some((lo, hi));
                        break;
                    }
                }
                line_len = 0;
            } else if line_len < line.len() {
                line[line_len] = b;
                line_len += 1;
            }
        }
        if found.is_some() {
            break;
        }
    }
    close(fd);
    found
}

fn parse_maps_range(line: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    let mut lo = 0usize;
    while i < line.len() {
        let d = match line[i] {
            b'0'..=b'9' => (line[i] - b'0') as usize,
            b'a'..=b'f' => (line[i] - b'a' + 10) as usize,
            b'A'..=b'F' => (line[i] - b'A' + 10) as usize,
            b'-' => break,
            _ => return None,
        };
        lo = (lo << 4) | d;
        i += 1;
    }
    if i == 0 || i >= line.len() || line[i] != b'-' {
        return None;
    }
    i += 1;
    let start_hi = i;
    let mut hi = 0usize;
    while i < line.len() {
        let d = match line[i] {
            b'0'..=b'9' => (line[i] - b'0') as usize,
            b'a'..=b'f' => (line[i] - b'a' + 10) as usize,
            b'A'..=b'F' => (line[i] - b'A' + 10) as usize,
            b' ' => break,
            _ => return None,
        };
        hi = (hi << 4) | d;
        i += 1;
    }
    if i == start_hi || hi <= lo {
        return None;
    }
    Some((lo, hi))
}

/// Inicializa un TEB propio + `arch_prctl(ARCH_SET_GS)` + array `.tls` para cada hilo creado con `pthread_create`
pub unsafe fn setup_child_thread_teb() {
    let teb = crate::k32_ntdll::gnu_ucrt_calloc(1, 0x2000) as *mut u8;
    if teb.is_null() {
        return;
    }
    let rsp_now: usize;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!("mov {}, rsp", out(reg) rsp_now, options(nomem, nostack));
    #[cfg(target_arch = "x86")]
    core::arch::asm!("mov {}, esp", out(reg) rsp_now, options(nomem, nostack));
    let pid = getpid() as usize;
    let tid = gettid() as usize;
    let peb = cole_sys::types::current_peb();

    // Obtener límites exactos de la pila del pthread desde la libc real del host (vía dlsym(RTLD_DEFAULT))
    // porque las pilas de pthread son VMAs anónimos que el kernel puede fusionar con otros mmaps en /proc/self/maps.
    let mut stack_base = (rsp_now + 0x1000) & !0xFFF;
    let mut stack_limit = rsp_now.saturating_sub(0x200000) & !0xFFF;
    let mut got_exact = false;

    let fn_getattr = dlsym(ptr::null_mut(), b"pthread_getattr_np\0".as_ptr());
    let fn_getstack = dlsym(ptr::null_mut(), b"pthread_attr_getstack\0".as_ptr());
    let fn_destroy = dlsym(ptr::null_mut(), b"pthread_attr_destroy\0".as_ptr());
    if !fn_getattr.is_null() && !fn_getstack.is_null() {
        let p_getattr: unsafe extern "C" fn(usize, *mut u8) -> i32 = core::mem::transmute(fn_getattr);
        let p_getstack: unsafe extern "C" fn(*const u8, *mut *mut c_void, *mut usize) -> i32 = core::mem::transmute(fn_getstack);
        let mut attr = [0u64; 8];
        if p_getattr(pthread_self(), attr.as_mut_ptr() as *mut u8) == 0 {
            let mut saddr: *mut c_void = ptr::null_mut();
            let mut ssize: usize = 0;
            if p_getstack(attr.as_ptr() as *const u8, &mut saddr, &mut ssize) == 0
                && !saddr.is_null()
                && ssize >= 0x4000
            {
                let lo = saddr as usize;
                let hi = lo.wrapping_add(ssize);
                if lo <= rsp_now && rsp_now < hi {
                    stack_limit = lo;
                    stack_base = hi;
                    got_exact = true;
                }
            }
            if !fn_destroy.is_null() {
                let p_destroy: unsafe extern "C" fn(*mut u8) -> i32 = core::mem::transmute(fn_destroy);
                let _ = p_destroy(attr.as_mut_ptr() as *mut u8);
            }
        }
    }
    if !got_exact {
        if let Some((lo, hi)) = find_stack_vma_for_rsp(rsp_now) {
            stack_limit = stack_limit.max(lo);
            stack_base = stack_base.min(hi);
        }
    }

    let tls_array = teb.add(0x1800) as *mut usize;
    #[cfg(target_pointer_width = "64")]
    {
        *(teb.add(0x00) as *mut usize) = usize::MAX;
        *(teb.add(0x08) as *mut usize) = stack_base;
        *(teb.add(0x10) as *mut usize) = stack_limit;
        *(teb.add(0x18) as *mut usize) = teb as usize;
        *(teb.add(0x30) as *mut usize) = teb as usize;
        *(teb.add(0x40) as *mut usize) = pid;
        *(teb.add(0x48) as *mut usize) = tid;
        *(teb.add(0x58) as *mut usize) = tls_array as usize;
        *(teb.add(0x60) as *mut usize) = peb as usize;
    }
    #[cfg(target_pointer_width = "32")]
    {
        *(teb.add(0x00) as *mut usize) = 0xFFFF_FFFF;        // NtTib.ExceptionList
        *(teb.add(0x04) as *mut usize) = stack_base;         // StackBase (fs:[0x04])
        *(teb.add(0x08) as *mut usize) = stack_limit;        // StackLimit (fs:[0x08])
        *(teb.add(0x18) as *mut usize) = teb as usize;       // NtTib.Self (fs:[0x18])
        *(teb.add(0x20) as *mut usize) = pid;                // ClientId.UniqueProcess
        *(teb.add(0x24) as *mut usize) = tid;                // ClientId.UniqueThread
        *(teb.add(0x2C) as *mut usize) = tls_array as usize; // ThreadLocalStoragePointer (fs:[0x2C])
        *(teb.add(0x30) as *mut usize) = peb as usize;       // ProcessEnvironmentBlock (fs:[0x30])
    }

    crate::ext_hooks::pe_loader::populate_thread_static_tls(tls_array);
    crate::ext_hooks::pe_loader::register_thread_tls_array(tls_array);
    let _ = crate::k32_ntdll::arch_prctl(crate::k32_ntdll::ARCH_SET_GS, teb as usize);
    crate::ext_hooks::pe_loader::run_pe_tls_thread_callbacks(2);
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadDescription(
    h_thread: ColeHandle,
    thread_description: *const u16,
) -> i32 {
    cole_sys::log::cole_trace_api("SetThreadDescription");
    if thread_description.is_null() || !cole_sys::types::is_valid_user_ptr(thread_description as usize) {
        return 0;
    }
    let mut comm = [0u8; 16];
    let mut len = 0usize;
    while len < 15 {
        let w = *thread_description.add(len);
        if w == 0 {
            break;
        }
        comm[len] = if w < 128 { w as u8 } else { b"?"[0] };
        len += 1;
    }
    comm[len] = 0;
    if let Some(i) = idx(h_thread) {
        let t = obj_at(i);
        let mut k = 0usize;
        while k < 63 {
            let w = *thread_description.add(k);
            if w == 0 {
                break;
            }
            (*t).name[k] = if w < 128 { w as u8 } else { b"?"[0] };
            k += 1;
        }
        (*t).name[k] = 0;
    }
    
    let _ = prctl(15 /* PR_SET_NAME */, comm.as_ptr() as usize, 0, 0, 0);
    0x1000_0000 // HRESULT_FROM_WIN32(NO_ERROR) / S_OK con FACILITY_WIN32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetThreadDescription(
    h_thread: ColeHandle,
    thread_description: *mut *mut u16,
) -> i32 {
    cole_sys::log::cole_trace_api("GetThreadDescription");
    if thread_description.is_null() {
        return -2147024809; // E_INVALIDARG
    }
    let mut name_buf = [0u8; 64];
    let mut nlen = 0usize;
    if let Some(i) = idx(h_thread) {
        let t = obj_at(i);
        while nlen < 63 && (*t).name[nlen] != 0 {
            name_buf[nlen] = (*t).name[nlen];
            nlen += 1;
        }
    }
    let out = crate::nt_sys::LocalAlloc(0x40, (nlen + 1) * 2) as *mut u16;
    if out.is_null() {
        return -2147024882; // E_OUTOFMEMORY
    }
    for i in 0..nlen {
        *out.add(i) = name_buf[i] as u16;
    }
    *out.add(nlen) = 0;
    *thread_description = out;
    0x1000_0000
}
}

unsafe extern "C" fn thread_entry(arg: *mut c_void) -> *mut c_void {
    let ts = &*(arg as *const ThreadStart);
    let idx = ts.obj_index;
    let start: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> usize) = core::mem::transmute(ts.start);
    let param = ts.param;
    // Publicar linux_tid real antes de despertar a CreateThread para que *tid_out coincida con GetCurrentThreadId()
    (*obj_at(idx)).linux_tid = gettid();
    (*obj_at(idx)).tid = pthread_self();
    bind_current_thread_obj(idx);
    setup_child_thread_teb();
    // Si fue creado con CREATE_SUSPENDED, esperar a ResumeThread
    loop {
        let c = (*obj_at(idx)).suspend_count.load(Ordering::Acquire);
        if c <= 0 {
            break;
        }
        futex_wait(&(*obj_at(idx)).suspend_count as *const AtomicI32 as *const i32, c);
    }
    let rax = start(param);
    crate::ext_hooks::pe_loader::run_pe_tls_thread_callbacks(3);
    let code = if rax != 0 && (rax as u32) == 0 {
        (((rax as u64) >> 32) as u32).max(1)
    } else {
        rax as u32
    };
    (*obj_at(idx)).exit_code = code;
    (*obj_at(idx)).state.store(1, Ordering::Release);
    // wake waiters
    pthread_mutex_lock(&mut (*obj_at(idx)).mutex);
    pthread_cond_broadcast(&mut (*obj_at(idx)).cond);
    local_wake_notify();
    pthread_mutex_unlock(&mut (*obj_at(idx)).mutex);
    free(arg);
    // Si CloseHandle ya se llamo mientras corria, liberar el slot ahora.
    try_reap_thread(idx);
    ptr::null_mut()
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe fn CreateThread(
    _sec: *mut c_void,
    _stack: usize,
    start: usize,
    param: *mut c_void,
    flags: u32,
    tid_out: *mut u32,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("CreateThread");
    if start == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    let Some(i) = alloc_obj(KIND_THREAD) else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let box_ = malloc(core::mem::size_of::<ThreadStart>()) as *mut ThreadStart;
    if box_.is_null() {
        (*obj_at(i)).kind = KIND_FREE;
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    }
    (*box_).start = start;
    (*box_).param = param;
    (*box_).obj_index = i;
    let mut pt: usize = 0;
    if (flags & 4) != 0 {
        (*obj_at(i)).suspend_count.store(1, Ordering::Release);
    }
    let r = pthread_create(&mut pt, ptr::null(), thread_entry, box_ as *mut c_void);
    if r != 0 {
        free(box_ as *mut c_void);
        (*obj_at(i)).kind = KIND_FREE;
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    }
    (*obj_at(i)).tid = pt;
    pthread_detach(pt);
    // Esperar brevemente a que thread_entry publique su linux_tid real (evita desajuste con GetCurrentThreadId())
    let mut spins = 0u32;
    let mut real_tid = 0i32;
    while spins < 20000 {
        let lt = core::ptr::read_volatile(&(*obj_at(i)).linux_tid);
        if lt > 0 {
            real_tid = lt;
            break;
        }
        core::hint::spin_loop();
        spins += 1;
    }
    if !tid_out.is_null() {
        *tid_out = if real_tid > 0 { real_tid as u32 } else { pt as u32 };
    }
    let _ = flags;
    h_of(i)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ExitThread(code: u32) -> ! {
    cole_sys::log::cole_trace_api("ExitThread");
    let self_t = pthread_self();
    let cur_ltid = gettid();
    let _ = objs();
    for i in 1..MAX_OBJ {
        if (*obj_at(i)).kind == KIND_THREAD
            && ((*obj_at(i)).tid == self_t
                || (cur_ltid != 0 && (*obj_at(i)).linux_tid == cur_ltid))
        {
            (*obj_at(i)).exit_code = code;
            (*obj_at(i)).state.store(1, Ordering::Release);
            pthread_mutex_lock(&mut (*obj_at(i)).mutex);
            pthread_cond_broadcast(&mut (*obj_at(i)).cond);
    local_wake_notify();
            pthread_mutex_unlock(&mut (*obj_at(i)).mutex);
            if !(*obj_at(i)).pseudo {
                try_reap_thread(i);
            }
        }
    }
    pthread_exit(code as usize as *mut c_void)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeLibraryAndExitThread(_module: *mut c_void, code: u32) -> ! {
    cole_sys::log::cole_trace_api("FreeLibraryAndExitThread");
    ExitThread(code)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SwitchToThread() -> i32 {
    cole_sys::log::cole_trace_api("SwitchToThread");
    sched_yield();
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadPriority(h: ColeHandle, priority: i32) -> i32 {
    cole_sys::log::cole_trace_api("SetThreadPriority");
    let Some(i) = idx(h) else {
        // current thread if pseudo
        let mut pol = 0i32;
        let mut sp = SchedParam { sched_priority: 0 };
        let tid = pthread_self();
        pthread_getschedparam(tid, &mut pol, &mut sp);
        // map Win priorities roughly
        sp.sched_priority = priority.clamp(0, 0);
        let _ = pthread_setschedparam(tid, pol, &sp);
        return 1;
    };
    let tid = (*obj_at(i)).tid;
    if tid == 0 {
        return 1;
    }
    let mut pol = 0i32;
    let mut sp = SchedParam { sched_priority: 0 };
    pthread_getschedparam(tid, &mut pol, &mut sp);
    let _ = pthread_setschedparam(tid, pol, &sp);
    let _ = priority;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetThreadPriority(_h: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("GetThreadPriority");
    0 // THREAD_PRIORITY_NORMAL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadAffinityMask(h: ColeHandle, mask: usize) -> usize {
    cole_sys::log::cole_trace_api("SetThreadAffinityMask");
    let tid = if let Some(i) = idx(h) {
        (*obj_at(i)).tid
    } else {
        pthread_self()
    };
    if tid == 0 {
        return 0;
    }
    // cpu_set_t is 1024 bits on linux; use first 8 bytes of mask
    let mut set = [0u8; 128];
    let bytes = core::mem::size_of::<usize>().min(8);
    for b in 0..bytes {
        set[b] = ((mask >> (b * 8)) & 0xFF) as u8;
    }
    let _ = pthread_setaffinity_np(tid, set.len(), set.as_ptr());
    mask
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenThread(
    _access: u32,
    _inherit: i32,
    tid: u32,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("OpenThread");
    ensure_table();
    let t = objs();
    for i in 1..MAX_OBJ {
        if (*obj_at(i)).kind == KIND_THREAD && ((*obj_at(i)).linux_tid as u32 == tid || (*obj_at(i)).tid as u32 == tid) {
            return h_of(i);
        }
    }
    // create stub handle for external tid
    if let Some(i) = alloc_obj(KIND_THREAD) {
        (*obj_at(i)).linux_tid = tid as i32;
        (*obj_at(i)).tid = tid as usize;
        return h_of(i);
    }
    ptr::null_mut()
}
}


unsafe fn futex_wait(addr: *const i32, val: i32) {
    let _ = cole_sys::syscall::raw::syscall6(SYS_FUTEX as usize, addr as usize, FUTEX_WAIT as usize, val as usize, 0, 0, 0);
}
unsafe fn futex_wake(addr: *const i32, n: i32) {
    let _ = cole_sys::syscall::raw::syscall6(SYS_FUTEX as usize, addr as usize, FUTEX_WAKE as usize, n as usize, 0, 0, 0);
}

unsafe fn save_ctx_from_ucontext(dst: *mut ThreadCtx, uctx: *mut UContext) {
    if dst.is_null() || uctx.is_null() {
        return;
    }
    let g = &(*uctx).uc_mcontext.gregs;
    (*dst).r8 = g[REG_R8] as u64;
    (*dst).r9 = g[REG_R9] as u64;
    (*dst).r10 = g[REG_R10] as u64;
    (*dst).r11 = g[REG_R11] as u64;
    (*dst).r12 = g[REG_R12] as u64;
    (*dst).r13 = g[REG_R13] as u64;
    (*dst).r14 = g[REG_R14] as u64;
    (*dst).r15 = g[REG_R15] as u64;
    (*dst).rdi = g[REG_RDI] as u64;
    (*dst).rsi = g[REG_RSI] as u64;
    (*dst).rbp = g[REG_RBP] as u64;
    (*dst).rbx = g[REG_RBX] as u64;
    (*dst).rdx = g[REG_RDX] as u64;
    (*dst).rax = g[REG_RAX] as u64;
    (*dst).rcx = g[REG_RCX] as u64;
    (*dst).rsp = g[REG_RSP] as u64;
    (*dst).rip = g[REG_RIP] as u64;
    (*dst).eflags = g[REG_EFL] as u64;
    (*dst).valid = true;
}

unsafe extern "C" fn suspend_sig_handler(sig: i32, _info: *mut SigInfo, uctx: *mut c_void) {
    let _ = sig;
    let idx = (*CURRENT_OBJ_BY_TID.get())[(gettid() as usize) % 4096];
    if idx == 0 || idx >= MAX_OBJ {
        return;
    }
    let o = obj_at(idx);
    if o.is_null() || (*o).kind != KIND_THREAD {
        return;
    }
    save_ctx_from_ucontext(&mut (*o).saved_ctx, uctx as *mut UContext);
    (*o).in_suspend_handler.store(1, Ordering::Release);
    futex_wake(&(*o).in_suspend_handler as *const AtomicI32 as *const i32, 1);
    loop {
        let c = (*o).suspend_count.load(Ordering::Acquire);
        if c <= 0 {
            break;
        }
        futex_wait(&(*o).suspend_count as *const AtomicI32 as *const i32, c);
    }
    (*o).in_suspend_handler.store(0, Ordering::Release);
}

fn ensure_suspend_handler() {
    if SUSPEND_HANDLER_READY.load(Ordering::Acquire) != 0 {
        return;
    }
    unsafe {
        let sa = KernelSigAction {
            sa_handler: suspend_sig_handler as *const () as usize,
            sa_flags: SA_SIGINFO | SA_RESTART | SA_RESTORER,
            sa_restorer: rt_sigreturn_trampoline as *const () as usize,
            sa_mask: 0,
        };
        if sigaction(SIGRTMIN, &sa, ptr::null_mut()) == 0 {
            SUSPEND_HANDLER_READY.store(1, Ordering::Release);
        }
    }
}

pub unsafe fn bind_current_thread_obj(i: usize) {
    (*CURRENT_OBJ_BY_TID.get())[(gettid() as usize) % 4096] = i;
    ensure_suspend_handler();
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SuspendThread(h: ColeHandle) -> u32 {
    cole_sys::log::cole_trace_api("SuspendThread");
    if let Some(r) = crate::cole_ipc::suspend_remote_or_main_thread(h) {
        return r;
    }
    ensure_suspend_handler();
    let Some(i) = idx(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0xFFFF_FFFF;
    };
    let o = obj_at(i);
    if o.is_null() || (*o).kind != KIND_THREAD {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0xFFFF_FFFF;
    }
    let prev = (*o).suspend_count.fetch_add(1, Ordering::AcqRel);
    if prev > 0 {
        return prev as u32;
    }
    let tid = (*o).linux_tid;
    if tid <= 0 {
        (*o).suspend_count.fetch_sub(1, Ordering::AcqRel);
        set_last_error(ERROR_INVALID_HANDLE);
        return 0xFFFF_FFFF;
    }
    let pid = getpid();
    let _ = tgkill(pid, tid, SIGRTMIN);
    for _ in 0..10000 {
        if (*o).in_suspend_handler.load(Ordering::Acquire) != 0 {
            break;
        }
        if (*o).state.load(Ordering::Acquire) != 0 {
            break;
        }
        futex_wait(&(*o).in_suspend_handler as *const AtomicI32 as *const i32, 0);
    }
    prev as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ResumeThread(h: ColeHandle) -> u32 {
    cole_sys::log::cole_trace_api("ResumeThread");
    if let Some(r) = crate::cole_ipc::resume_remote_or_main_thread(h) {
        return r;
    }
    let Some(i) = idx(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0xFFFF_FFFF;
    };
    let o = obj_at(i);
    if o.is_null() || (*o).kind != KIND_THREAD {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0xFFFF_FFFF;
    }
    let prev = (*o).suspend_count.load(Ordering::Acquire);
    if prev <= 0 {
        return 0;
    }
    let left = (*o).suspend_count.fetch_sub(1, Ordering::AcqRel) - 1;
    if left <= 0 {
        (*o).suspend_count.store(0, Ordering::Release);
        futex_wake(&(*o).suspend_count as *const AtomicI32 as *const i32, 1);
    }
    prev as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetThreadContext(h: ColeHandle, ctx: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("GetThreadContext");
    if ctx.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let c = ctx as *mut crate::k32_ntdll::ContextX64;
    if let Some(r) = crate::cole_ipc::get_remote_thread_context(h, c) {
        return r;
    }
    let fill = |saved: &ThreadCtx| {
        ptr::write_bytes(c as *mut u8, 0, core::mem::size_of::<crate::k32_ntdll::ContextX64>());
        (*c).context_flags = 0x10001F;
        (*c).rax = saved.rax;
        (*c).rcx = saved.rcx;
        (*c).rdx = saved.rdx;
        (*c).rbx = saved.rbx;
        (*c).rsp = saved.rsp;
        (*c).rbp = saved.rbp;
        (*c).rsi = saved.rsi;
        (*c).rdi = saved.rdi;
        (*c).r8 = saved.r8;
        (*c).r9 = saved.r9;
        (*c).r10 = saved.r10;
        (*c).r11 = saved.r11;
        (*c).r12 = saved.r12;
        (*c).r13 = saved.r13;
        (*c).r14 = saved.r14;
        (*c).r15 = saved.r15;
        (*c).rip = saved.rip;
        (*c).eflags = saved.eflags as u32;
        (*c).mx_csr = 0x1F80;
        (*c).flt_header[0] = 0x7F;
        (*c).flt_header[1] = 0x02;
        (*c).flt_header[0x18] = 0x80;
        (*c).flt_header[0x19] = 0x1F;
        (*c).flt_header[0x1C] = 0xFF;
        (*c).flt_header[0x1D] = 0xFF;
    };
    let self_tid = gettid();
    if let Some(i) = idx(h) {
        let o = obj_at(i);
        if !o.is_null() && (*o).kind == KIND_THREAD {
            if (*o).suspend_count.load(Ordering::Acquire) > 0 && (*o).saved_ctx.valid {
                fill(&(*o).saved_ctx);
                return 1;
            }
            if (*o).linux_tid == self_tid {
                crate::k32_ntdll::gnu_rtl_capture_context(c);
                return 1;
            }
            // suspender, leer contexto real, resumir
            let prev = SuspendThread(h);
            if prev != 0xFFFF_FFFF {
                if (*o).saved_ctx.valid {
                    fill(&(*o).saved_ctx);
                } else {
                    crate::k32_ntdll::gnu_rtl_capture_context(c);
                }
                ResumeThread(h);
                return 1;
            }
        }
    }
    crate::k32_ntdll::gnu_rtl_capture_context(c);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetThreadTimes(
    _h: ColeHandle,
    creation: *mut u64,
    exit: *mut u64,
    kernel: *mut u64,
    user: *mut u64,
) -> i32 {
    cole_sys::log::cole_trace_api("GetThreadTimes");
    if !creation.is_null() {
        *creation = 0;
    }
    if !exit.is_null() {
        *exit = 0;
    }
    if !kernel.is_null() {
        *kernel = 0;
    }
    if !user.is_null() {
        *user = 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryThreadCycleTime(_h: ColeHandle, cycle_time: *mut u64) -> i32 {
    cole_sys::log::cole_trace_api("QueryThreadCycleTime");
    if cycle_time.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    // CLOCK_THREAD_CPUTIME_ID = 3 en Linux; fallback a CLOCK_MONOTONIC = 1
    if clock_gettime(3, &mut ts) != 0 {
        let _ = clock_gettime(1, &mut ts);
    }
    let ns = (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64);
    *cycle_time = ns.saturating_mul(3);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryProcessCycleTime(_h: ColeHandle, cycle_time: *mut u64) -> i32 {
    cole_sys::log::cole_trace_api("QueryProcessCycleTime");
    if cycle_time.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    // CLOCK_PROCESS_CPUTIME_ID = 2 en Linux; fallback a CLOCK_MONOTONIC = 1
    if clock_gettime(2, &mut ts) != 0 {
        let _ = clock_gettime(1, &mut ts);
    }
    let ns = (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64);
    *cycle_time = ns.saturating_mul(3);
    1
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateWaitableTimerA(
    _sec: *mut c_void,
    manual: i32,
    name: *const u8,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("CreateWaitableTimerA");
    let Some(i) = alloc_obj(KIND_TIMER) else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    (*obj_at(i)).manual_reset = manual != 0;
    (*obj_at(i)).timer_gen.store(0, Ordering::Release);
    if !name.is_null() {
        copy_name_a(&mut (*obj_at(i)).name, name);
    }
    h_of(i)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWaitableTimer(
    h: ColeHandle,
    due: *const i64,
    period: i32,
    _comp: usize,
    _arg: *mut c_void,
    _resume: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("SetWaitableTimer");
    let Some(i) = idx(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let o = obj_at(i);
    if (*o).kind != KIND_TIMER {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    // due is in 100ns intervals; negative = relative, positive = absolute FILETIME
    let mut delay_ns: u64 = 0;
    if !due.is_null() {
        let d = *due;
        if d < 0 {
            delay_ns = ((-d) as u64).saturating_mul(100);
        } else if d > 0 {
            let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
            if clock_gettime(0, &mut ts) == 0 {
                let now_ft = ((ts.tv_sec as u64) + 11_644_473_600u64)
                    .saturating_mul(10_000_000)
                    .saturating_add((ts.tv_nsec as u64) / 100);
                let target = d as u64;
                if target > now_ft {
                    delay_ns = (target - now_ft).saturating_mul(100);
                }
            }
        }
    }
    let period_ns: u64 = if period > 0 { (period as u64).saturating_mul(1_000_000) } else { 0 };
    // Increment generation to cancel any previous timer thread on this handle and reset state
    let tgen = (*o).timer_gen.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    (*o).state.store(0, Ordering::Release);

    #[derive(Copy, Clone)]
    struct TArg {
        idx: usize,
        tgen: usize,
        delay_ns: u64,
        period_ns: u64,
    }
    unsafe extern "C" fn timer_fn(a: *mut c_void) -> *mut c_void {
        let ta = *(a as *const TArg);
        free(a);

        let now_mono_ns = || -> u64 {
            let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
            if clock_gettime(1, &mut ts) == 0 {
                (ts.tv_sec as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(ts.tv_nsec as u64)
            } else {
                0
            }
        };

        let mut target_ns = now_mono_ns().saturating_add(ta.delay_ns);
        loop {
            let now = now_mono_ns();
            if target_ns > now {
                let rem = target_ns - now;
                let req = Timespec {
                    tv_sec: (rem / 1_000_000_000) as _,
                    tv_nsec: (rem % 1_000_000_000) as _,
                };
                nanosleep(&req, ptr::null_mut());
            }
            let o = obj_at(ta.idx);
            if (*o).kind != KIND_TIMER
                || (*o).ref_count.load(Ordering::Acquire) <= 0
                || (*o).timer_gen.load(Ordering::Acquire) != ta.tgen
            {
                break;
            }
            pthread_mutex_lock(&mut (*o).mutex);
            (*o).state.store(1, Ordering::Release);
            pthread_cond_broadcast(&mut (*o).cond);
            local_wake_notify();
            pthread_mutex_unlock(&mut (*o).mutex);

            if ta.period_ns == 0 {
                break;
            }
            target_ns = target_ns.saturating_add(ta.period_ns);
            let after = now_mono_ns();
            if target_ns < after {
                // Avoid burst catch-up if system paused
                target_ns = after.saturating_add(ta.period_ns);
            }
        }
        ptr::null_mut()
    }

    let a = malloc(core::mem::size_of::<TArg>()) as *mut TArg;
    if a.is_null() {
        return 0;
    }
    (*a).idx = i;
    (*a).tgen = tgen;
    (*a).delay_ns = delay_ns;
    (*a).period_ns = period_ns;
    let mut pt = 0usize;
    if pthread_create(&mut pt, ptr::null(), timer_fn, a as *mut c_void) == 0 {
        pthread_detach(pt);
        1
    } else {
        free(a as *mut c_void);
        0
    }
}
}

// Timer queue: minimal
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateTimerQueue() -> ColeHandle {
    cole_sys::log::cole_trace_api("CreateTimerQueue");
    // return a dummy event object as queue handle
    create_event(true, false, ptr::null())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateTimerQueueTimer(
    new_timer: *mut ColeHandle,
    _queue: ColeHandle,
    callback: usize,
    param: *mut c_void,
    due: u32,
    period: u32,
    _flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("CreateTimerQueueTimer");
    if new_timer.is_null() {
        return 0;
    }
    let h = CreateWaitableTimerA(ptr::null_mut(), 0, ptr::null());
    *new_timer = h;
    let due64 = -(due as i64 * 10_000);
    SetWaitableTimer(h, &due64, period as i32, callback, param, 0);
    // if callback set, fire via thread after wait — simplified: ignore callback, only signal
    let _ = callback;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeTimerQueueTimer(
    _queue: ColeHandle,
    timer: ColeHandle,
    due: u32,
    period: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("ChangeTimerQueueTimer");
    let due64 = -(due as i64 * 10_000);
    SetWaitableTimer(timer, &due64, period as i32, 0, ptr::null_mut(), 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeleteTimerQueueTimer(
    _queue: ColeHandle,
    timer: ColeHandle,
    _completion: ColeHandle,
) -> i32 {
    cole_sys::log::cole_trace_api("DeleteTimerQueueTimer");
    // free object
    if let Some(i) = idx(timer) {
        let t = objs();
        pthread_mutex_destroy(&mut (*obj_at(i)).mutex);
        pthread_cond_destroy(&mut (*obj_at(i)).cond);
        (*obj_at(i)).kind = KIND_FREE;
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterWaitForSingleObject(
    ph_new: *mut ColeHandle,
    h: ColeHandle,
    callback: usize,
    ctx: *mut c_void,
    ms: u32,
    _flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("RegisterWaitForSingleObject");
    // spawn thread that waits then calls callback
    struct WArg {
        h: ColeHandle,
        cb: usize,
        ctx: *mut c_void,
        ms: u32,
    }
    unsafe extern "C" fn wait_cb(a: *mut c_void) -> *mut c_void {
        let w = &*(a as *const WArg);
        WaitForSingleObject(w.h, w.ms);
        if w.cb != 0 {
            type Cb = cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u8));
            let f: Cb = core::mem::transmute(w.cb);
            f(w.ctx, 1);
        }
        free(a);
        ptr::null_mut()
    }
    let a = malloc(core::mem::size_of::<WArg>()) as *mut WArg;
    (*a).h = h;
    (*a).cb = callback;
    (*a).ctx = ctx;
    (*a).ms = ms;
    let mut pt = 0usize;
    pthread_create(&mut pt, ptr::null(), wait_cb, a as *mut c_void);
    pthread_detach(pt);
    if !ph_new.is_null() {
        *ph_new = pt as ColeHandle;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnregisterWait(_h: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("UnregisterWait");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnregisterWaitEx(_h: ColeHandle, _completion: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("UnregisterWaitEx");
    1
}
}

// ---------------------------------------------------------------------------
// SList
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct SListHeader {
    pub alignment: u64,
    pub region: u64,
}

#[repr(C)]
pub struct SListEntry {
    pub next: *mut SListEntry,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitializeSListHead(list: *mut SListHeader) {
    cole_sys::log::cole_trace_api("InitializeSListHead");
    if !list.is_null() {
        (*list).alignment = 0;
        (*list).region = 0;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InterlockedPushEntrySList(
    list: *mut SListHeader,
    entry: *mut SListEntry,
) -> *mut SListEntry {
    cole_sys::log::cole_trace_api("InterlockedPushEntrySList");
    if list.is_null() || entry.is_null() {
        return ptr::null_mut();
    }
    let head = list as *mut AtomicUsize;
    let mut old = (*head).load(Ordering::Relaxed);
    loop {
        (*entry).next = old as *mut SListEntry;
        match (*head).compare_exchange_weak(old, entry as usize, Ordering::AcqRel, Ordering::Relaxed)
        {
            Ok(_) => return old as *mut SListEntry,
            Err(v) => old = v,
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InterlockedPopEntrySList(list: *mut SListHeader) -> *mut SListEntry {
    cole_sys::log::cole_trace_api("InterlockedPopEntrySList");
    if list.is_null() {
        return ptr::null_mut();
    }
    let head = list as *mut AtomicUsize;
    let mut old = (*head).load(Ordering::Relaxed);
    loop {
        if old == 0 {
            return ptr::null_mut();
        }
        let entry = old as *mut SListEntry;
        let next = (*entry).next as usize;
        match (*head).compare_exchange_weak(old, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return entry,
            Err(v) => old = v,
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InterlockedFlushSList(list: *mut SListHeader) -> *mut SListEntry {
    cole_sys::log::cole_trace_api("InterlockedFlushSList");
    if list.is_null() {
        return ptr::null_mut();
    }
    let head = list as *mut AtomicUsize;
    (*(head)).swap(0, Ordering::AcqRel) as *mut SListEntry
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryDepthSList(list: *const SListHeader) -> u16 {
    cole_sys::log::cole_trace_api("QueryDepthSList");
    if list.is_null() {
        return 0;
    }
    let mut n = 0u16;
    let mut p = (*(list as *const AtomicUsize)).load(Ordering::Acquire) as *mut SListEntry;
    while !p.is_null() && n < 65535 {
        n += 1;
        p = (*p).next;
    }
    n
}
}

// ---------------------------------------------------------------------------
// Toolhelp threads
// ---------------------------------------------------------------------------

struct SnapState {
    tids: [i32; 256],
    count: usize,
    pos: usize,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateToolhelp32Snapshot(flags: u32, _pid: u32) -> ColeHandle {
    cole_sys::log::cole_trace_api("CreateToolhelp32Snapshot");
    // TH32CS_SNAPTHREAD = 0x4
    let Some(i) = alloc_obj(KIND_SNAPSHOT) else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let snap = malloc(core::mem::size_of::<SnapState>()) as *mut SnapState;
    (*snap).count = 0;
    (*snap).pos = 0;
    let dir = opendir(b"/proc/self/task\0".as_ptr());
    if !dir.is_null() {
        loop {
            let ent = readdir(dir);
            if ent.is_null() {
                break;
            }
            let name = (*ent).d_name.as_ptr();
            if *name < b'0' || *name > b'9' {
                continue;
            }
            let mut v = 0i32;
            let mut k = 0usize;
            while *name.add(k) >= b'0' && *name.add(k) <= b'9' {
                v = v * 10 + (*name.add(k) - b'0') as i32;
                k += 1;
            }
            if (*snap).count < 256 {
                (*snap).tids[(*snap).count] = v;
                (*snap).count += 1;
            }
        }
        closedir(dir);
    }
    (*obj_at(i)).tid = snap as usize;
    let _ = flags;
    h_of(i)
}
}

#[repr(C)]
pub struct ThreadEntry32 {
    pub size: u32,
    pub usage: u32,
    pub tid: u32,
    pub owner_pid: u32,
    pub base_pri: i32,
    pub delta_pri: i32,
    pub flags: u32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Thread32First(h: ColeHandle, te: *mut ThreadEntry32) -> i32 {
    cole_sys::log::cole_trace_api("Thread32First");
    let Some(i) = idx(h) else {
        return 0;
    };
    if (*obj_at(i)).kind != KIND_SNAPSHOT {
        return 0;
    }
    let snap = (*obj_at(i)).tid as *mut SnapState;
    if snap.is_null() || (*snap).count == 0 {
        return 0;
    }
    (*snap).pos = 0;
    fill_te(snap, te)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Thread32Next(h: ColeHandle, te: *mut ThreadEntry32) -> i32 {
    cole_sys::log::cole_trace_api("Thread32Next");
    let Some(i) = idx(h) else {
        return 0;
    };
    let snap = (*obj_at(i)).tid as *mut SnapState;
    if snap.is_null() {
        return 0;
    }
    (*snap).pos += 1;
    if (*snap).pos >= (*snap).count {
        return 0;
    }
    fill_te(snap, te)
}
}

unsafe fn fill_te(snap: *mut SnapState, te: *mut ThreadEntry32) -> i32 {
    if te.is_null() {
        return 0;
    }
    let p = (*snap).pos;
    (*te).size = core::mem::size_of::<ThreadEntry32>() as u32;
    (*te).usage = 0;
    (*te).tid = (*snap).tids[p] as u32;
    (*te).owner_pid = getpid() as u32;
    (*te).base_pri = 0;
    (*te).delta_pri = 0;
    (*te).flags = 0;
    1
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateSemaphoreW(
    sec: *mut c_void,
    initial: i32,
    max: i32,
    name: *const u16,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("CreateSemaphoreW");
    CreateSemaphoreExW(sec, initial, max, name, 0, 0x1F0003)
}
}


// --- Threadpool (worker pthread + timer thread) ---

#[derive(Copy, Clone)]
struct TpWork {
    used: bool,
    cb: usize,
    arg: *mut c_void,
}
#[derive(Copy, Clone)]
struct TpTimer {
    used: bool,
    cb: usize,
    arg: *mut c_void,
    due_ms: i32,
    period_ms: i32,
    active: i32,
}
#[derive(Copy, Clone)]
struct TpWait {
    used: bool,
    cb: usize,
    arg: *mut c_void,
    handle: ColeHandle,
}

const MAX_TP: usize = 64;
static TP_WORK: SyncCell<[TpWork; MAX_TP]> = SyncCell::new([TpWork { used: false, cb: 0, arg: core::ptr::null_mut() }; MAX_TP]);
static TP_WORK_PENDING: [AtomicI32; MAX_TP] = [const { AtomicI32::new(0) }; MAX_TP];
static TP_TIMER: SyncCell<[TpTimer; MAX_TP]> = SyncCell::new([TpTimer {
    used: false, cb: 0, arg: core::ptr::null_mut(), due_ms: -1, period_ms: 0, active: 0,
}; MAX_TP]);
static TP_WAIT: SyncCell<[TpWait; MAX_TP]> = SyncCell::new([TpWait { used: false, cb: 0, arg: core::ptr::null_mut(), handle: core::ptr::null_mut() }; MAX_TP]);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateThreadpoolWork(
    cb: usize,
    arg: *mut c_void,
    _env: *mut c_void,
) -> *mut c_void {
    cole_sys::log::cole_trace_api("CreateThreadpoolWork");
    let t = &mut *TP_WORK.get();
    for i in 1..MAX_TP {
        if !t[i].used {
            t[i].used = true;
            t[i].cb = cb;
            t[i].arg = arg;
            TP_WORK_PENDING[i].store(0, Ordering::Release);
            return (0xD000_0000usize | i) as *mut c_void;
        }
    }
    core::ptr::null_mut()
}
}

unsafe extern "C" fn tp_work_trampoline(p: *mut c_void) -> *mut c_void {
    setup_child_thread_teb();
    let i = p as usize;
    if i > 0 && i < MAX_TP {
        let w = &(*TP_WORK.get())[i];
        if w.cb != 0 {
            type Cb = cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void, *mut c_void));
            let f: Cb = core::mem::transmute(w.cb);
            f(core::ptr::null_mut(), w.arg, (0xD000_0000usize | i) as *mut c_void);
        }
        TP_WORK_PENDING[i].fetch_sub(1, Ordering::AcqRel);
    }
    core::ptr::null_mut()
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SubmitThreadpoolWork(work: *mut c_void) {
    cole_sys::log::cole_trace_api("SubmitThreadpoolWork");
    let i = work as usize & 0xFFFF;
    if i == 0 || i >= MAX_TP { return; }
    TP_WORK_PENDING[i].fetch_add(1, Ordering::AcqRel);
    let mut tid = 0usize;
    let rc = pthread_create(&mut tid, core::ptr::null(), tp_work_trampoline, i as *mut c_void);
    if rc == 0 {
        pthread_detach(tid);
    } else {
        TP_WORK_PENDING[i].fetch_sub(1, Ordering::AcqRel);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitForThreadpoolWorkCallbacks(work: *mut c_void, _cancel_pending: i32) {
    cole_sys::log::cole_trace_api("WaitForThreadpoolWorkCallbacks");
    let i = work as usize & 0xFFFF;
    if i == 0 || i >= MAX_TP { return; }
    for _ in 0..30_000 {
        if TP_WORK_PENDING[i].load(Ordering::Acquire) <= 0 {
            break;
        }
        let req = Timespec { tv_sec: 0, tv_nsec: 1_000_000 };
        nanosleep(&req, core::ptr::null_mut());
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitForThreadpoolWaitCallbacks(_wait: *mut c_void, _cancel_pending: i32) {
    cole_sys::log::cole_trace_api("WaitForThreadpoolWaitCallbacks");
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CloseThreadpoolWork(work: *mut c_void) {
    cole_sys::log::cole_trace_api("CloseThreadpoolWork");
    let i = work as usize & 0xFFFF;
    if i > 0 && i < MAX_TP {
        (*TP_WORK.get())[i].used = false;
        TP_WORK_PENDING[i].store(0, Ordering::Release);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateThreadpoolTimer(
    cb: usize,
    arg: *mut c_void,
    _env: *mut c_void,
) -> *mut c_void {
    cole_sys::log::cole_trace_api("CreateThreadpoolTimer");
    let t = &mut *TP_TIMER.get();
    for i in 1..MAX_TP {
        if !t[i].used {
            t[i].used = true;
            t[i].cb = cb;
            t[i].arg = arg;
            t[i].active = 0;
            return (0xD100_0000usize | i) as *mut c_void;
        }
    }
    core::ptr::null_mut()
}
}

unsafe extern "C" fn tp_timer_thread(p: *mut c_void) -> *mut c_void {
    setup_child_thread_teb();
    let i = p as usize;
    while i > 0 && i < MAX_TP {
        let t = &(*TP_TIMER.get())[i];
        if t.active == 0 { break; }
        let due = t.due_ms;
        if due < 0 { break; }
        let ms = if due == 0 { 1u32 } else { due as u32 };
        let req = Timespec { tv_sec: (ms / 1000) as i64, tv_nsec: ((ms % 1000) * 1_000_000) as i64 };
        
        nanosleep(&req, core::ptr::null_mut());
        let t = &(*TP_TIMER.get())[i];
        if t.active == 0 { break; }
        if t.cb != 0 {
            type Cb = cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void, *mut c_void));
            let f: Cb = core::mem::transmute(t.cb);
            f(core::ptr::null_mut(), t.arg, core::ptr::null_mut());
        }
        let t = &mut (*TP_TIMER.get())[i];
        if t.period_ms <= 0 {
            t.active = 0;
            break;
        }
        t.due_ms = t.period_ms;
    }
    core::ptr::null_mut()
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadpoolTimer(
    timer: *mut c_void,
    due: *const i64,
    period_ms: u32,
    _window: u32,
) {
    cole_sys::log::cole_trace_api("SetThreadpoolTimer");
    let i = timer as usize & 0xFFFF;
    if i == 0 || i >= MAX_TP { return; }
    let t = &mut (*TP_TIMER.get())[i];
    if due.is_null() {
        t.active = 0;
        return;
    }
    let ft = *due;
    let ms = if ft < 0 { ((-ft) / 10_000) as i32 } else { 0 };
    t.due_ms = ms;
    t.period_ms = period_ms as i32;
    t.active = 1;
    let mut tid = 0usize;
    pthread_create(&mut tid, core::ptr::null(), tp_timer_thread, i as *mut c_void);
    pthread_detach(tid);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitForThreadpoolTimerCallbacks(timer: *mut c_void, _cancel: i32) {
    cole_sys::log::cole_trace_api("WaitForThreadpoolTimerCallbacks");
    let i = timer as usize & 0xFFFF;
    if i == 0 || i >= MAX_TP { return; }
    for _ in 0..10_000 {
        if (*TP_TIMER.get())[i].active == 0 { break; }
        let req = Timespec { tv_sec: 0, tv_nsec: 1_000_000 };
        
        nanosleep(&req, core::ptr::null_mut());
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CloseThreadpoolTimer(timer: *mut c_void) {
    cole_sys::log::cole_trace_api("CloseThreadpoolTimer");
    let i = timer as usize & 0xFFFF;
    if i > 0 && i < MAX_TP {
        (*TP_TIMER.get())[i].active = 0;
        (*TP_TIMER.get())[i].used = false;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateThreadpoolWait(
    cb: usize,
    arg: *mut c_void,
    _env: *mut c_void,
) -> *mut c_void {
    cole_sys::log::cole_trace_api("CreateThreadpoolWait");
    let t = &mut *TP_WAIT.get();
    for i in 1..MAX_TP {
        if !t[i].used {
            t[i].used = true;
            t[i].cb = cb;
            t[i].arg = arg;
            t[i].handle = core::ptr::null_mut();
            return (0xD200_0000usize | i) as *mut c_void;
        }
    }
    core::ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadpoolWait(wait: *mut c_void, h: ColeHandle, _timeout: *const i64) {
    cole_sys::log::cole_trace_api("SetThreadpoolWait");
    let i = wait as usize & 0xFFFF;
    if i == 0 || i >= MAX_TP { return; }
    (*TP_WAIT.get())[i].handle = h;
    let mut tid = 0usize;
    unsafe extern "C" fn wait_tr(p: *mut c_void) -> *mut c_void {
        setup_child_thread_teb();
        let i = p as usize;
        let w = &(*TP_WAIT.get())[i];
        if !w.handle.is_null() {
            WaitForSingleObject(w.handle, 0xFFFF_FFFF);
        }
        if w.cb != 0 {
            type Cb = cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void, *mut c_void, u32));
            let f: Cb = core::mem::transmute(w.cb);
            f(core::ptr::null_mut(), w.arg, core::ptr::null_mut(), 0);
        }
        core::ptr::null_mut()
    }
    pthread_create(&mut tid, core::ptr::null(), wait_tr, i as *mut c_void);
    pthread_detach(tid);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CloseThreadpoolWait(wait: *mut c_void) {
    cole_sys::log::cole_trace_api("CloseThreadpoolWait");
    let i = wait as usize & 0xFFFF;
    if i > 0 && i < MAX_TP {
        (*TP_WAIT.get())[i].used = false;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeLibraryWhenCallbackReturns(_instance: *mut c_void, _module: *mut c_void) {}
}

pub unsafe fn run_current_thread_apcs() -> bool {
    let idx = (*CURRENT_OBJ_BY_TID.get())[(gettid() as usize) % 4096];
    if idx == 0 || idx >= MAX_OBJ || objs().is_null() {
        return false;
    }
    let o = obj_at(idx);
    if o.is_null() || (*o).kind != KIND_THREAD {
        return false;
    }
    let pfn = (*o).apc_fn.swap(0, Ordering::AcqRel);
    if pfn != 0 {
        let data = (*o).apc_data.load(Ordering::Acquire);
        let f: cole_sys::cole_winapi_ty!(unsafe fn(usize)) = core::mem::transmute(pfn);
        f(data);
        return true;
    }
    false
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueueUserAPC(
    pfn_apc: usize,
    h_thread: ColeHandle,
    dw_data: usize,
) -> u32 {
    cole_sys::log::cole_trace_api("QueueUserAPC");
    if pfn_apc == 0 {
        return 0;
    }
    if (h_thread as isize) == -2 {
        let f: cole_sys::cole_winapi_ty!(unsafe fn(usize)) = core::mem::transmute(pfn_apc);
        f(dw_data);
        return 1;
    }
    if let Some(i) = idx(h_thread) {
        let o = obj_at(i);
        if !o.is_null() && (*o).kind == KIND_THREAD {
            if (*o).linux_tid == gettid() {
                let f: cole_sys::cole_winapi_ty!(unsafe fn(usize)) = core::mem::transmute(pfn_apc);
                f(dw_data);
                return 1;
            }
            (*o).apc_data.store(dw_data, Ordering::Release);
            (*o).apc_fn.store(pfn_apc, Ordering::Release);
            pthread_mutex_lock(&mut (*o).mutex);
            pthread_cond_broadcast(&mut (*o).cond);
    local_wake_notify();
            pthread_mutex_unlock(&mut (*o).mutex);
            return 1;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetExitCodeThread(
    h_thread: ColeHandle,
    lp_exit_code: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetExitCodeThread");
    if lp_exit_code.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if let Some(r) = crate::cole_ipc::get_exit_code_thread_ipc(h_thread, lp_exit_code) {
        return r;
    }
    if (h_thread as isize) == -2 {
        *lp_exit_code = 259; // STILL_ACTIVE
        return 1;
    }
    if let Some(i) = idx(h_thread) {
        let o = obj_at(i);
        if !o.is_null() && (*o).kind == KIND_THREAD {
            if (*o).state.load(Ordering::Acquire) == 0 {
                *lp_exit_code = 259; // STILL_ACTIVE
            } else {
                *lp_exit_code = (*o).exit_code;
            }
            return 1;
        }
    }
    *lp_exit_code = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetThreadId(h_thread: ColeHandle) -> u32 {
    cole_sys::log::cole_trace_api("GetThreadId");
    if (h_thread as isize) == -2 || h_thread as usize == 0xFFFF_FFFE {
        return gettid() as u32;
    }
    if let Some(tid) = crate::cole_ipc::get_thread_id_ipc(h_thread) {
        if tid != 0 {
            return tid;
        }
    }
    if let Some(i) = idx(h_thread) {
        let o = obj_at(i);
        if !o.is_null() && (*o).kind == KIND_THREAD && (*o).linux_tid > 0 {
            return (*o).linux_tid as u32;
        }
    }
    gettid() as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TerminateThread(h_thread: ColeHandle, dw_exit_code: u32) -> i32 {
    cole_sys::log::cole_trace_api("TerminateThread");
    if let Some(i) = idx(h_thread) {
        let o = obj_at(i);
        if !o.is_null() && (*o).kind == KIND_THREAD {
            (*o).exit_code = dw_exit_code;
            (*o).state.store(1, Ordering::Release);
            pthread_mutex_lock(&mut (*o).mutex);
            pthread_cond_broadcast(&mut (*o).cond);
    local_wake_notify();
            pthread_mutex_unlock(&mut (*o).mutex);
        }
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CancelWaitableTimer(h_timer: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("CancelWaitableTimer");
    if let Some(i) = idx(h_timer) {
        let o = obj_at(i);
        if !o.is_null() && (*o).kind == KIND_TIMER {
            (*o).timer_gen.fetch_add(1, Ordering::AcqRel);
            set_last_error(0);
            return 1;
        }
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateWaitableTimerW(
    sec: *mut c_void,
    manual_reset: i32,
    _name: *const u16,
) -> ColeHandle {
    CreateWaitableTimerA(sec, manual_reset, ptr::null())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateWaitableTimerExW(
    sec: *mut c_void,
    _name: *const u16,
    flags: u32,
    _access: u32,
) -> ColeHandle {
    let manual = if (flags & 1) != 0 { 1 } else { 0 };
    CreateWaitableTimerA(sec, manual, ptr::null())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateWaitableTimerExA(
    sec: *mut c_void,
    _name: *const u8,
    flags: u32,
    _access: u32,
) -> ColeHandle {
    let manual = if (flags & 1) != 0 { 1 } else { 0 };
    CreateWaitableTimerA(sec, manual, ptr::null())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWaitableTimerEx(
    timer: ColeHandle,
    due_time: *const i64,
    period: i32,
    completion_routine: usize,
    arg: *mut c_void,
    _wake_context: *mut c_void,
    _tolerable_delay: u32,
) -> i32 {
    SetWaitableTimer(timer, due_time, period, completion_routine, arg, 0)
}
}
