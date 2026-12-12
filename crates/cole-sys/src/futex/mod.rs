// Primitivas de sincronización en modo usuario sobre SYS_FUTEX del kernel Linux
// Reemplaza al 100% pthread_mutex_*, pthread_cond_*, pthread_rwlock_* de glibc
// e implementa ColeCriticalSection real compartido por cole-nt, cole-crt y cole-ipc.
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, Ordering};
use crate::syscall::raw::{nr, syscall4};
use crate::types::{ColeCriticalSection, current_tid};

pub const FUTEX_WAIT: i32 = 0;
pub const FUTEX_WAKE: i32 = 1;
pub const FUTEX_PRIVATE_FLAG: i32 = 128;
pub const FUTEX_WAIT_PRIVATE: i32 = FUTEX_WAIT | FUTEX_PRIVATE_FLAG;
pub const FUTEX_WAKE_PRIVATE: i32 = FUTEX_WAKE | FUTEX_PRIVATE_FLAG;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct Timespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[inline(always)]
pub unsafe fn futex_wait(uaddr: *const AtomicI32, val: i32, timeout: *const Timespec) -> isize {
    syscall4(
        nr::FUTEX,
        uaddr as usize,
        FUTEX_WAIT_PRIVATE as usize,
        val as usize,
        timeout as usize,
    )
}

#[inline(always)]
pub unsafe fn futex_wait_shared(uaddr: *const i32, val: i32, timeout_ms: u32) -> isize {
    let mut ts = Timespec::default();
    let ts_ptr = if timeout_ms == u32::MAX {
        core::ptr::null()
    } else {
        ts.tv_sec = (timeout_ms / 1000) as i64;
        ts.tv_nsec = ((timeout_ms % 1000) as i64) * 1_000_000;
        &ts as *const Timespec
    };
    syscall4(
        nr::FUTEX,
        uaddr as usize,
        FUTEX_WAIT as usize,
        val as usize,
        ts_ptr as usize,
    )
}

#[inline(always)]
pub unsafe fn futex_wake(uaddr: *const AtomicI32, count: i32) -> isize {
    syscall4(
        nr::FUTEX,
        uaddr as usize,
        FUTEX_WAKE_PRIVATE as usize,
        count as usize,
        0,
    )
}

#[inline(always)]
pub unsafe fn futex_wake_shared(uaddr: *const i32, count: i32) -> isize {
    syscall4(
        nr::FUTEX,
        uaddr as usize,
        FUTEX_WAKE as usize,
        count as usize,
        0,
    )
}

// ===========================================================================
// PthreadMutex / PthreadCond / PthreadRwLock 100% libres de glibc (sobre futex)
// ===========================================================================

#[repr(C)]
pub struct PthreadMutex {
    pub data: [u8; 40],
}

#[repr(C)]
pub struct PthreadCond {
    pub data: [u8; 48],
}

#[repr(C)]
pub struct PthreadRwLock {
    pub data: [u8; 56],
}

#[inline(always)]
fn mutex_state(m: *mut PthreadMutex) -> &'static AtomicI32 {
    unsafe { &*(m as *const AtomicI32) }
}

pub unsafe fn pthread_mutex_init<T>(m_raw: *mut T, _attr: *const c_void) -> i32 {
    let m = m_raw as *mut PthreadMutex;
    if !m.is_null() {
        core::ptr::write_bytes(m as *mut u8, 0, core::mem::size_of::<PthreadMutex>());
    }
    0
}

pub unsafe fn pthread_mutex_destroy<T>(_m: *mut T) -> i32 {
    0
}

pub unsafe fn pthread_mutex_lock<T>(m_raw: *mut T) -> i32 {
    let m = m_raw as *mut PthreadMutex;
    if m.is_null() {
        return 22;
    }
    let st = mutex_state(m);
    if st.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        return 0;
    }
    loop {
        let prev = st.swap(2, Ordering::Acquire);
        if prev == 0 {
            return 0;
        }
        let _ = futex_wait(st as *const AtomicI32, 2, core::ptr::null());
    }
}

pub unsafe fn pthread_mutex_trylock<T>(m_raw: *mut T) -> i32 {
    let m = m_raw as *mut PthreadMutex;
    if m.is_null() {
        return 22;
    }
    let st = mutex_state(m);
    if st.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        0
    } else {
        16 // EBUSY
    }
}

pub unsafe fn pthread_mutex_unlock<T>(m_raw: *mut T) -> i32 {
    let m = m_raw as *mut PthreadMutex;
    if m.is_null() {
        return 22;
    }
    let st = mutex_state(m);
    if st.swap(0, Ordering::Release) == 2 {
        let _ = futex_wake(st as *const AtomicI32, 1);
    }
    0
}

#[inline(always)]
fn cond_seq(c: *mut PthreadCond) -> &'static AtomicI32 {
    unsafe { &*(c as *const AtomicI32) }
}

pub unsafe fn pthread_cond_init<T>(c_raw: *mut T, _attr: *const c_void) -> i32 {
    let c = c_raw as *mut PthreadCond;
    if !c.is_null() {
        core::ptr::write_bytes(c as *mut u8, 0, core::mem::size_of::<PthreadCond>());
    }
    0
}

pub unsafe fn pthread_cond_destroy<T>(_c: *mut T) -> i32 {
    0
}

pub unsafe fn pthread_cond_wait<T1, T2>(c_raw: *mut T1, m_raw: *mut T2) -> i32 {
    let c = c_raw as *mut PthreadCond;
    let m = m_raw as *mut PthreadMutex;
    if c.is_null() || m.is_null() {
        return 22;
    }
    let seq = cond_seq(c);
    let val = seq.load(Ordering::Relaxed);
    let _ = pthread_mutex_unlock(m);
    let _ = futex_wait(seq as *const AtomicI32, val, core::ptr::null());
    let _ = pthread_mutex_lock(m);
    0
}

pub unsafe fn pthread_cond_timedwait<T1, T2, T3>(
    c_raw: *mut T1,
    m_raw: *mut T2,
    abstime_raw: *const T3,
) -> i32 {
    let c = c_raw as *mut PthreadCond;
    let m = m_raw as *mut PthreadMutex;
    let abstime = abstime_raw as *const Timespec;
    if c.is_null() || m.is_null() {
        return 22;
    }
    let seq = cond_seq(c);
    let val = seq.load(Ordering::Relaxed);
    let _ = pthread_mutex_unlock(m);

    let mut rel_ts = Timespec::default();
    let rel_ptr = if abstime.is_null() {
        core::ptr::null()
    } else {
        let mut now = Timespec::default();
        // Intentar CLOCK_REALTIME (0); si abstime es menor, usar CLOCK_MONOTONIC (1)
        let _ = crate::syscall::mem_proc::clock_gettime(0, (&mut now as *mut Timespec) as *mut c_void);
        if (*abstime).tv_sec < now.tv_sec - 86400 {
            let _ = crate::syscall::mem_proc::clock_gettime(1, (&mut now as *mut Timespec) as *mut c_void);
        }
        let mut d_sec = (*abstime).tv_sec - now.tv_sec;
        let mut d_nsec = (*abstime).tv_nsec - now.tv_nsec;
        if d_nsec < 0 {
            d_sec -= 1;
            d_nsec += 1_000_000_000;
        }
        if d_sec < 0 {
            let _ = pthread_mutex_lock(m);
            return 110; // ETIMEDOUT
        }
        rel_ts.tv_sec = d_sec;
        rel_ts.tv_nsec = d_nsec;
        &rel_ts as *const Timespec
    };

    let r = futex_wait(seq as *const AtomicI32, val, rel_ptr);
    let _ = pthread_mutex_lock(m);
    if r == -110 {
        110 // ETIMEDOUT
    } else {
        0
    }
}

pub unsafe fn pthread_cond_signal<T>(c_raw: *mut T) -> i32 {
    let c = c_raw as *mut PthreadCond;
    if !c.is_null() {
        let seq = cond_seq(c);
        seq.fetch_add(1, Ordering::Release);
        let _ = futex_wake(seq as *const AtomicI32, 1);
    }
    0
}

pub unsafe fn pthread_cond_broadcast<T>(c_raw: *mut T) -> i32 {
    let c = c_raw as *mut PthreadCond;
    if !c.is_null() {
        let seq = cond_seq(c);
        seq.fetch_add(1, Ordering::Release);
        let _ = futex_wake(seq as *const AtomicI32, i32::MAX);
    }
    0
}

#[inline(always)]
fn rwlock_state(rw: *mut PthreadRwLock) -> &'static AtomicI32 {
    unsafe { &*(rw as *const AtomicI32) }
}

pub unsafe fn pthread_rwlock_init<T>(rw_raw: *mut T, _attr: *const c_void) -> i32 {
    let rw = rw_raw as *mut PthreadRwLock;
    if !rw.is_null() {
        core::ptr::write_bytes(rw as *mut u8, 0, core::mem::size_of::<PthreadRwLock>());
    }
    0
}

pub unsafe fn pthread_rwlock_destroy<T>(_rw: *mut T) -> i32 {
    0
}

pub unsafe fn pthread_rwlock_rdlock<T>(rw_raw: *mut T) -> i32 {
    let rw = rw_raw as *mut PthreadRwLock;
    if rw.is_null() {
        return 22;
    }
    let st = rwlock_state(rw);
    loop {
        let cur = st.load(Ordering::Relaxed);
        if cur >= 0 {
            if st.compare_exchange_weak(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                return 0;
            }
        } else {
            let _ = futex_wait(st as *const AtomicI32, cur, core::ptr::null());
        }
    }
}

pub unsafe fn pthread_rwlock_tryrdlock<T>(rw_raw: *mut T) -> i32 {
    let rw = rw_raw as *mut PthreadRwLock;
    if rw.is_null() {
        return 22;
    }
    let st = rwlock_state(rw);
    let cur = st.load(Ordering::Relaxed);
    if cur >= 0 && st.compare_exchange(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        0
    } else {
        16
    }
}

pub unsafe fn pthread_rwlock_wrlock<T>(rw_raw: *mut T) -> i32 {
    let rw = rw_raw as *mut PthreadRwLock;
    if rw.is_null() {
        return 22;
    }
    let st = rwlock_state(rw);
    loop {
        let cur = st.load(Ordering::Relaxed);
        if cur == 0 {
            if st.compare_exchange_weak(0, -1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
                return 0;
            }
        } else {
            let _ = futex_wait(st as *const AtomicI32, cur, core::ptr::null());
        }
    }
}

pub unsafe fn pthread_rwlock_trywrlock<T>(rw_raw: *mut T) -> i32 {
    let rw = rw_raw as *mut PthreadRwLock;
    if rw.is_null() {
        return 22;
    }
    let st = rwlock_state(rw);
    if st.compare_exchange(0, -1, Ordering::Acquire, Ordering::Relaxed).is_ok() {
        0
    } else {
        16
    }
}

pub unsafe fn pthread_rwlock_unlock<T>(rw_raw: *mut T) -> i32 {
    let rw = rw_raw as *mut PthreadRwLock;
    if rw.is_null() {
        return 22;
    }
    let st = rwlock_state(rw);
    let cur = st.load(Ordering::Relaxed);
    if cur == -1 {
        st.store(0, Ordering::Release);
        let _ = futex_wake(st as *const AtomicI32, i32::MAX);
    } else if cur > 0 {
        if st.fetch_sub(1, Ordering::Release) == 1 {
            let _ = futex_wake(st as *const AtomicI32, i32::MAX);
        }
    }
    0
}

// ===========================================================================
// Implementación real de ColeCriticalSection (RTL_CRITICAL_SECTION)
// ===========================================================================

pub unsafe fn cs_initialize(cs: *mut ColeCriticalSection, spin_count: usize) {
    if !cs.is_null() {
        (*cs).DebugInfo = core::ptr::null_mut();
        (*cs).LockCount = -1;
        (*cs).RecursionCount = 0;
        (*cs).OwningThread = core::ptr::null_mut();
        (*cs).LockSemaphore = core::ptr::null_mut();
        (*cs).SpinCount = spin_count;
    }
}

#[inline(always)]
unsafe fn cs_lock_count_atomic(cs: *mut ColeCriticalSection) -> &'static AtomicI32 {
    &*(core::ptr::addr_of!((*cs).LockCount) as *const AtomicI32)
}

#[inline(always)]
unsafe fn cs_owning_thread_atomic(cs: *mut ColeCriticalSection) -> &'static core::sync::atomic::AtomicUsize {
    &*(core::ptr::addr_of!((*cs).OwningThread) as *const core::sync::atomic::AtomicUsize)
}

pub unsafe fn cs_enter(cs: *mut ColeCriticalSection) {
    if cs.is_null() {
        return;
    }
    let tid = current_tid() as usize;
    let owner = cs_owning_thread_atomic(cs);
    let lcnt = cs_lock_count_atomic(cs);
    // Reentrada del mismo hilo: 0 syscalls, 0 atomics pesados.
    if owner.load(Ordering::Relaxed) == tid {
        (*cs).RecursionCount += 1;
        return;
    }
    // Fast-path sin contencion: LockCount -1 (libre) -> 0 (tomado sin waiters).
    if lcnt
        .compare_exchange(-1, 0, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        owner.store(tid, Ordering::Release);
        (*cs).RecursionCount = 1;
        return;
    }
    // Spin corto adaptativo para contencion breve (<1 us).
    let spin_lim = (*cs).SpinCount.clamp(32, 256);
    for _ in 0..spin_lim {
        if lcnt.load(Ordering::Relaxed) == -1
            && lcnt
                .compare_exchange_weak(-1, 0, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            owner.store(tid, Ordering::Release);
            (*cs).RecursionCount = 1;
            return;
        }
        core::hint::spin_loop();
    }
    // Slow-path contencion real: dormir en futex privado del kernel Linux (LockCount = 1).
    loop {
        let prev = lcnt.swap(1, Ordering::Acquire);
        if prev == -1 {
            owner.store(tid, Ordering::Release);
            (*cs).RecursionCount = 1;
            return;
        }
        let _ = futex_wait(lcnt as *const AtomicI32, 1, core::ptr::null());
    }
}

pub unsafe fn cs_try_enter(cs: *mut ColeCriticalSection) -> i32 {
    if cs.is_null() {
        return 0;
    }
    let tid = current_tid() as usize;
    let owner = cs_owning_thread_atomic(cs);
    let lcnt = cs_lock_count_atomic(cs);
    if owner.load(Ordering::Relaxed) == tid {
        (*cs).RecursionCount += 1;
        return 1;
    }
    if lcnt
        .compare_exchange(-1, 0, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        owner.store(tid, Ordering::Release);
        (*cs).RecursionCount = 1;
        1
    } else {
        0
    }
}

pub unsafe fn cs_leave(cs: *mut ColeCriticalSection) {
    if cs.is_null() {
        return;
    }
    let tid = current_tid() as usize;
    let owner = cs_owning_thread_atomic(cs);
    let lcnt = cs_lock_count_atomic(cs);
    if owner.load(Ordering::Relaxed) == tid {
        (*cs).RecursionCount -= 1;
        if (*cs).RecursionCount <= 0 {
            (*cs).RecursionCount = 0;
            owner.store(0, Ordering::Relaxed);
            // Liberar (-1) y despertar 1 waiter SOLO si habia contencion (prev == 1).
            if lcnt.swap(-1, Ordering::Release) == 1 {
                let _ = futex_wake(lcnt as *const AtomicI32, 1);
            }
        }
    }
}

pub unsafe fn cs_delete(cs: *mut ColeCriticalSection) {
    if !cs.is_null() {
        cs_lock_count_atomic(cs).store(-1, Ordering::Release);
        (*cs).RecursionCount = 0;
        cs_owning_thread_atomic(cs).store(0, Ordering::Release);
    }
}
