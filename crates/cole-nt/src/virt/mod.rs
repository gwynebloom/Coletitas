//! KERNEL32 — Virtual* extras, FLS, SRWLock, ConditionVariable, InitOnce (bloque 9).

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use cole_sys::types::{set_last_error, ColeHandle, ColeCriticalSection};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};



const PROT_NONE: i32 = 0;
const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FAILED: usize = !0usize;
const _SC_PAGESIZE: i32 = 30;

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_HANDLE: u32 = 6;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_DECOMMIT: u32 = 0x4000;

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;

#[repr(C)]
struct RwLock {
    data: [u8; 56],
}
#[repr(C)]
struct Cond {
    data: [u8; 48],
}
#[repr(C)]
struct Mutex {
    data: [u8; 40],
}


fn win_prot_to_posix(prot: u32) -> i32 {
    let mut p = PROT_NONE;
    if prot & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE) != 0 {
        p |= PROT_READ;
    }
    if prot & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE) != 0 {
        p |= PROT_WRITE;
    }
    if prot & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE) != 0 {
        p |= PROT_EXEC;
    }
    if p == PROT_NONE && prot == PAGE_NOACCESS {
        return PROT_NONE;
    }
    if p == PROT_NONE {
        p = PROT_READ | PROT_WRITE;
    }
    p
}

// ---------------------------------------------------------------------------
// VirtualAllocEx / ProtectEx / QueryEx / Lock
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualAllocEx(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> *mut c_void {
    cole_sys::log::cole_trace_api("VirtualAllocEx");
    crate::cole_ipc::remote_virtual_alloc(process, address, size, alloc_type, protect)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualProtectEx(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("VirtualProtectEx");
    crate::cole_ipc::remote_virtual_protect(process, address, size, new_protect, old_protect)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualQueryEx(
    process: ColeHandle,
    address: *const c_void,
    buffer: *mut c_void,
    length: usize,
) -> usize {
    cole_sys::log::cole_trace_api("VirtualQueryEx");
    crate::cole_ipc::remote_virtual_query(process, address, buffer, length)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualLock(address: *const c_void, size: usize) -> i32 {
    cole_sys::log::cole_trace_api("VirtualLock");
    if mlock(address, size) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualUnlock(address: *const c_void, size: usize) -> i32 {
    cole_sys::log::cole_trace_api("VirtualUnlock");
    if munlock(address, size) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlushInstructionCache(
    _process: ColeHandle,
    _base: *const c_void,
    _size: usize,
) -> i32 {
    cole_sys::log::cole_trace_api("FlushInstructionCache");
    // x86_64 coherent I/D cache for user self-mod typically OK; still serialize
    core::arch::asm!("mfence", options(nostack, preserves_flags));
    1
}
}

// ---------------------------------------------------------------------------
// FLS (Fiber Local Storage) — proceso global slots + per-tid values simplified
// ---------------------------------------------------------------------------

const FLS_MAX: usize = 256;
const TID_SLOTS: usize = 4096;

#[derive(Copy, Clone)]
struct FlsSlot {
    used: bool,
    callback: usize, // optional
}

static FLS_META: SyncCell<[FlsSlot; FLS_MAX]> = SyncCell::new(
    [FlsSlot {
        used: false,
        callback: 0,
    }; FLS_MAX],
);

// values[tid % TID_SLOTS][slot]
static FLS_VALS: SyncCell<[[*mut c_void; FLS_MAX]; TID_SLOTS]> =
    SyncCell::new([[ptr::null_mut(); FLS_MAX]; TID_SLOTS]);

fn tid_slot() -> usize {
    unsafe {
        
        (gettid() as usize) % TID_SLOTS
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlsAlloc(callback: usize) -> u32 {
    cole_sys::log::cole_trace_api("FlsAlloc");
    let m = &mut *FLS_META.get();
    for i in 0..FLS_MAX {
        if !m[i].used {
            m[i].used = true;
            m[i].callback = callback;
            return i as u32;
        }
    }
    set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    0xFFFF_FFFF
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlsFree(index: u32) -> i32 {
    cole_sys::log::cole_trace_api("FlsFree");
    if index as usize >= FLS_MAX {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let m = &mut *FLS_META.get();
    if !m[index as usize].used {
        return 0;
    }
    // callback on free if set
    let cb = m[index as usize].callback;
    if cb != 0 {
        let v = FlsGetValue(index);
        if !v.is_null() {
            type Cb = cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void));
            let f: Cb = core::mem::transmute(cb);
            f(v);
        }
    }
    m[index as usize].used = false;
    m[index as usize].callback = 0;
    let vals = &mut *FLS_VALS.get();
    for t in 0..TID_SLOTS {
        vals[t][index as usize] = ptr::null_mut();
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlsGetValue(index: u32) -> *mut c_void {
    if index as usize >= FLS_MAX {
        return ptr::null_mut();
    }
    let vals = &*FLS_VALS.get();
    vals[tid_slot()][index as usize]
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlsSetValue(index: u32, data: *mut c_void) -> i32 {
    if index as usize >= FLS_MAX {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let vals = &mut *FLS_VALS.get();
    vals[tid_slot()][index as usize] = data;
    1
}
}

// ---------------------------------------------------------------------------
// SRWLock
// ---------------------------------------------------------------------------

/// Opaque: we store pthread_rwlock inside the pointer-sized SRWLOCK (pointer to heap lock)
/// Win SRWLOCK is PVOID-sized. We use bit pattern: heap pointer.
#[repr(C)]
pub struct SrwLock {
    pub ptr: usize,
}

fn srw_get(lock: *mut SrwLock) -> *mut RwLock {
    if lock.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        let p = (*lock).ptr;
        if p == 0 {
            let r = malloc(core::mem::size_of::<RwLock>()) as *mut RwLock;
            if r.is_null() {
                return ptr::null_mut();
            }
            ptr::write_bytes(r as *mut u8, 0, core::mem::size_of::<RwLock>());
            pthread_rwlock_init(r, ptr::null());
            match (&*(&(*lock).ptr as *const usize as *const AtomicUsize))
                .compare_exchange(0, r as usize, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => r,
                Err(existing) => {
                    pthread_rwlock_destroy(r);
                    free(r as *mut c_void);
                    existing as *mut RwLock
                }
            }
        } else {
            p as *mut RwLock
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitializeSRWLock(lock: *mut SrwLock) {
    cole_sys::log::cole_trace_api("InitializeSRWLock");
    if lock.is_null() {
        return;
    }
    (*lock).ptr = 0;
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AcquireSRWLockExclusive(lock: *mut SrwLock) {
    cole_sys::log::cole_trace_api("AcquireSRWLockExclusive");
    let r = srw_get(lock);
    if !r.is_null() {
        pthread_rwlock_wrlock(r);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AcquireSRWLockShared(lock: *mut SrwLock) {
    cole_sys::log::cole_trace_api("AcquireSRWLockShared");
    let r = srw_get(lock);
    if !r.is_null() {
        pthread_rwlock_rdlock(r);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReleaseSRWLockExclusive(lock: *mut SrwLock) {
    cole_sys::log::cole_trace_api("ReleaseSRWLockExclusive");
    let r = srw_get(lock);
    if !r.is_null() {
        pthread_rwlock_unlock(r);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReleaseSRWLockShared(lock: *mut SrwLock) {
    cole_sys::log::cole_trace_api("ReleaseSRWLockShared");
    let r = srw_get(lock);
    if !r.is_null() {
        pthread_rwlock_unlock(r);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TryAcquireSRWLockExclusive(lock: *mut SrwLock) -> u8 {
    cole_sys::log::cole_trace_api("TryAcquireSRWLockExclusive");
    let r = srw_get(lock);
    if r.is_null() {
        return 0;
    }
    if pthread_rwlock_trywrlock(r) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TryAcquireSRWLockShared(lock: *mut SrwLock) -> u8 {
    cole_sys::log::cole_trace_api("TryAcquireSRWLockShared");
    let r = srw_get(lock);
    if r.is_null() {
        return 0;
    }
    if pthread_rwlock_tryrdlock(r) == 0 {
        1
    } else {
        0
    }
}
}

// ---------------------------------------------------------------------------
// ConditionVariable
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct ConditionVariable {
    pub ptr: usize,
}

struct CondBox {
    cond: Cond,
    mutex: Mutex, // used only for SleepConditionVariableSRW path pairing
}

fn cv_get(cv: *mut ConditionVariable) -> *mut CondBox {
    if cv.is_null() {
        return ptr::null_mut();
    }
    unsafe {
        if (*cv).ptr == 0 {
            let b = malloc(core::mem::size_of::<CondBox>()) as *mut CondBox;
            if b.is_null() {
                return ptr::null_mut();
            }
            ptr::write_bytes(b as *mut u8, 0, core::mem::size_of::<CondBox>());
            pthread_cond_init(&mut (*b).cond, ptr::null());
            pthread_mutex_init(&mut (*b).mutex, ptr::null());
            match (&*(&(*cv).ptr as *const usize as *const AtomicUsize)).compare_exchange(
                0,
                b as usize,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => b,
                Err(e) => {
                    pthread_cond_destroy(&mut (*b).cond);
                    free(b as *mut c_void);
                    e as *mut CondBox
                }
            }
        } else {
            (*cv).ptr as *mut CondBox
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitializeConditionVariable(cv: *mut ConditionVariable) {
    cole_sys::log::cole_trace_api("InitializeConditionVariable");
    if !cv.is_null() {
        (*cv).ptr = 0;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WakeConditionVariable(cv: *mut ConditionVariable) {
    cole_sys::log::cole_trace_api("WakeConditionVariable");
    let b = cv_get(cv);
    if !b.is_null() {
        pthread_mutex_lock(&mut (*b).mutex);
        pthread_cond_signal(&mut (*b).cond);
        pthread_mutex_unlock(&mut (*b).mutex);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WakeAllConditionVariable(cv: *mut ConditionVariable) {
    cole_sys::log::cole_trace_api("WakeAllConditionVariable");
    let b = cv_get(cv);
    if !b.is_null() {
        pthread_mutex_lock(&mut (*b).mutex);
        pthread_cond_broadcast(&mut (*b).cond);
        pthread_mutex_unlock(&mut (*b).mutex);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SleepConditionVariableCS(
    cv: *mut ConditionVariable,
    cs: *mut ColeCriticalSection,
    ms: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("SleepConditionVariableCS");
    let b = cv_get(cv);
    if b.is_null() || cs.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // Adquirir mutex interno ANTES de liberar CS para evitar lost wake-up
    pthread_mutex_lock(&mut (*b).mutex);
    crate::k32_ntdll::gnu_k32_leave_critical_section(cs);
    let eff_ms = if ms == 0xFFFF_FFFF { 15 } else { ms };
    let mut now = Timespec { tv_sec: 0, tv_nsec: 0 };
    clock_gettime(0, &mut now);
    let mut sec = now.tv_sec + (eff_ms / 1000) as i64;
    let mut nsec = now.tv_nsec + ((eff_ms % 1000) * 1_000_000) as i64;
    if nsec >= 1_000_000_000 {
        sec += 1;
        nsec -= 1_000_000_000;
    }
    let abst = Timespec {
        tv_sec: sec,
        tv_nsec: nsec,
    };
    let rc = pthread_cond_timedwait(&mut (*b).cond, &mut (*b).mutex, &abst);
    pthread_mutex_unlock(&mut (*b).mutex);
    crate::k32_ntdll::gnu_k32_enter_critical_section(cs);
    if rc == 0 || ms == 0xFFFF_FFFF {
        // En Win32 se permiten spurious wakeups; devolver TRUE cuando ms == INFINITE evita deadlocks
        1
    } else {
        set_last_error(1460); // ERROR_TIMEOUT
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SleepConditionVariableSRW(
    cv: *mut ConditionVariable,
    lock: *mut SrwLock,
    ms: u32,
    flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("SleepConditionVariableSRW");
    let b = cv_get(cv);
    if b.is_null() {
        return 0;
    }
    let shared = flags & 1 != 0;
    // Adquirir mutex interno ANTES de liberar SRWLock para evitar lost wake-up
    pthread_mutex_lock(&mut (*b).mutex);
    if shared {
        ReleaseSRWLockShared(lock);
    } else {
        ReleaseSRWLockExclusive(lock);
    }
    let eff_ms = if ms == 0xFFFF_FFFF { 15 } else { ms };
    let mut now = Timespec { tv_sec: 0, tv_nsec: 0 };
    clock_gettime(0, &mut now);
    let mut sec = now.tv_sec + (eff_ms / 1000) as i64;
    let mut nsec = now.tv_nsec + ((eff_ms % 1000) * 1_000_000) as i64;
    if nsec >= 1_000_000_000 {
        sec += 1;
        nsec -= 1_000_000_000;
    }
    let abst = Timespec {
        tv_sec: sec,
        tv_nsec: nsec,
    };
    let rc = pthread_cond_timedwait(&mut (*b).cond, &mut (*b).mutex, &abst);
    pthread_mutex_unlock(&mut (*b).mutex);
    if shared {
        AcquireSRWLockShared(lock);
    } else {
        AcquireSRWLockExclusive(lock);
    }
    if rc == 0 || ms == 0xFFFF_FFFF {
        1
    } else {
        set_last_error(1460);
        0
    }
}
}

// ---------------------------------------------------------------------------
// InitOnce
// ---------------------------------------------------------------------------

const INIT_ONCE_STATIC_INIT: usize = 0;
const INIT_ONCE_IN_PROGRESS: usize = 1;
const INIT_ONCE_DONE: usize = 2;

#[repr(C)]
pub struct InitOnce {
    pub ptr: usize,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitOnceInitialize(once: *mut InitOnce) {
    cole_sys::log::cole_trace_api("InitOnceInitialize");
    if !once.is_null() {
        (*once).ptr = INIT_ONCE_STATIC_INIT;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitOnceBeginInitialize(
    once: *mut InitOnce,
    flags: u32,
    pending: *mut i32,
    context: *mut *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("InitOnceBeginInitialize");
    if once.is_null() || pending.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let atom = &*(&(*once).ptr as *const usize as *const AtomicUsize);
    let mut spins = 0usize;
    loop {
        let s = atom.load(Ordering::Acquire);
        if (s & 3) == INIT_ONCE_DONE {
            *pending = 0;
            if !context.is_null() {
                *context = (s & !3usize) as *mut c_void;
            }
            return 1;
        }
        if flags & 1 != 0 {
            *pending = 0;
            return 0;
        }
        if s == INIT_ONCE_STATIC_INIT {
            if atom
                .compare_exchange(
                    INIT_ONCE_STATIC_INIT,
                    INIT_ONCE_IN_PROGRESS,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                *pending = 1;
                return 1;
            }
        } else if s == INIT_ONCE_IN_PROGRESS {
            spins += 1;
            if spins > 2_000_000 {
                // Evitar deadlock si el mismo hilo o un init previo quedó en progreso
                *pending = 1;
                return 1;
            }
            core::hint::spin_loop();
            continue;
        } else {
            // Valor preexistente distinto de 0/1: considerar completado
            *pending = 0;
            if !context.is_null() {
                *context = (s & !3usize) as *mut c_void;
            }
            return 1;
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitOnceComplete(
    once: *mut InitOnce,
    flags: u32,
    context: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("InitOnceComplete");
    if once.is_null() {
        return 0;
    }
    let atom = &*(&(*once).ptr as *const usize as *const AtomicUsize);
    if flags & 4 != 0 {
        atom.store(INIT_ONCE_STATIC_INIT, Ordering::Release);
    } else {
        let val = ((context as usize) & !3usize) | INIT_ONCE_DONE;
        atom.store(val, Ordering::Release);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitOnceExecuteOnce(
    once: *mut InitOnce,
    init_fn: usize,
    param: *mut c_void,
    context: *mut *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("InitOnceExecuteOnce");
    let mut pending = 0i32;
    if InitOnceBeginInitialize(once, 0, &mut pending, context) == 0 {
        return 0;
    }
    if pending != 0 {
        type InitFn = cole_sys::cole_winapi_ty!(unsafe fn(*mut InitOnce, *mut c_void, *mut *mut c_void) -> i32);
        let f: InitFn = core::mem::transmute(init_fn);
        let mut ctx: *mut c_void = ptr::null_mut();
        let ok = f(once, param, &mut ctx);
        if ok != 0 {
            InitOnceComplete(once, 0, ctx);
            if !context.is_null() {
                *context = ctx;
            }
            1
        } else {
            InitOnceComplete(once, 4, ptr::null_mut());
            0
        }
    } else {
        1
    }
}
}

// ---------------------------------------------------------------------------
// TlsFree export alias + WaitOnAddress lite
// ---------------------------------------------------------------------------

// Parking lot: tabla fija de cubetas {mutex, cond}. glibc acepta mutex/cond con todo en cero
// (equivalente a PTHREAD_*_INITIALIZER), asi que no hace falta init.
const WOA_BUCKETS: usize = 64;

#[repr(C)]
struct WoaBucket {
    mutex: Mutex,
    cond: Cond,
}

static WOA_TABLE: SyncCell<[WoaBucket; WOA_BUCKETS]> = SyncCell::new(
    [const {
        WoaBucket {
            mutex: Mutex { data: [0; 40] },
            cond: Cond { data: [0; 48] },
        }
    }; WOA_BUCKETS],
);

#[inline]
unsafe fn woa_bucket(address: *const c_void) -> *mut WoaBucket {
    let h = (((address as usize as u64) >> 3).wrapping_mul(0x9E37_79B9_7F4A_7C15u64) >> 58) as usize; // 6 bits
    (WOA_TABLE.get() as *mut WoaBucket).add(h & (WOA_BUCKETS - 1))
}

#[inline]
unsafe fn woa_same(address: *const c_void, compare: *const c_void, size: usize) -> bool {
    match size {
        1 => core::ptr::read_volatile(address as *const u8) == *(compare as *const u8),
        2 => core::ptr::read_volatile(address as *const u16) == *(compare as *const u16),
        4 => core::ptr::read_volatile(address as *const u32) == *(compare as *const u32),
        8 => core::ptr::read_volatile(address as *const u64) == *(compare as *const u64),
        _ => false,
    }
}

// WaitOnAddress real: duerme en una cond (sin gastar CPU) hasta que el valor cambie, llegue un
// Wake* o venza el timeout. INFINITE espera de verdad (antes giraba 500k vueltas y devolvia
// FALSE/timeout, lo que rompia a quien confiaba en INFINITE y quemaba CPU).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitOnAddress(
    address: *mut c_void,
    compare: *const c_void,
    size: usize,
    ms: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("WaitOnAddress");
    if address.is_null() || compare.is_null() || !matches!(size, 1 | 2 | 4 | 8) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let bk = woa_bucket(address);
    let mut deadline = Timespec { tv_sec: 0, tv_nsec: 0 };
    if ms != 0xFFFF_FFFF {
        clock_gettime(0, &mut deadline);
        deadline.tv_sec += (ms / 1000) as i64;
        deadline.tv_nsec += ((ms % 1000) as i64) * 1_000_000;
        if deadline.tv_nsec >= 1_000_000_000 {
            deadline.tv_sec += 1;
            deadline.tv_nsec -= 1_000_000_000;
        }
    }
    pthread_mutex_lock(&mut (*bk).mutex);
    let mut result = 1;
    loop {
        if !woa_same(address, compare, size) {
            break; // el valor ya cambio
        }
        if ms == 0 {
            set_last_error(1460); // ERROR_TIMEOUT
            result = 0;
            break;
        }
        if ms == 0xFFFF_FFFF {
            pthread_cond_wait(&mut (*bk).cond, &mut (*bk).mutex);
        } else if pthread_cond_timedwait(&mut (*bk).cond, &mut (*bk).mutex, &deadline) != 0
            && woa_same(address, compare, size)
        {
            set_last_error(1460);
            result = 0;
            break;
        }
    }
    pthread_mutex_unlock(&mut (*bk).mutex);
    result
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WakeByAddressSingle(address: *mut c_void) {
    cole_sys::log::cole_trace_api("WakeByAddressSingle");
    // Se despierta a todos los de la cubeta: cada uno revalida su valor (spurious wakeup valido).
    WakeByAddressAll(address);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WakeByAddressAll(address: *mut c_void) {
    cole_sys::log::cole_trace_api("WakeByAddressAll");
    if address.is_null() {
        return;
    }
    let bk = woa_bucket(address);
    // Tomar el mutex garantiza que un waiter que ya comparo pero aun no durmio no pierda el aviso.
    pthread_mutex_lock(&mut (*bk).mutex);
    pthread_cond_broadcast(&mut (*bk).cond);
    pthread_mutex_unlock(&mut (*bk).mutex);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWriteWatch(
    _flags: u32,
    _base_address: *mut c_void,
    _region_size: usize,
    _addresses: *mut *mut c_void,
    count: *mut usize,
    granularity: *mut u32,
) -> u32 {
    cole_sys::log::cole_trace_api("GetWriteWatch");
    if !count.is_null() {
        *count = 0;
    }
    if !granularity.is_null() {
        *granularity = 4096;
    }
    set_last_error(ERROR_INVALID_PARAMETER);
    0xFFFF_FFFF
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ResetWriteWatch(_base_address: *mut c_void, _region_size: usize) -> u32 {
    cole_sys::log::cole_trace_api("ResetWriteWatch");
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlsGetValue2(index: u32) -> *mut c_void {
    FlsGetValue(index)
}
}
