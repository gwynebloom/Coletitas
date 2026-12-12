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
    crate::log::cole_trace_api("CreateSemaphoreExW");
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
    crate::log::cole_trace_api("OpenSemaphoreA");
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
    crate::log::cole_trace_api("OpenSemaphoreW");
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
    crate::log::cole_trace_api("ReleaseSemaphore");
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
            // join-like poll
            let start = {
                let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
                clock_gettime(1, &mut ts);
                ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000
            };
            loop {
                if (*obj_at(i)).state.load(Ordering::Acquire) != 0 {
                    return WAIT_OBJECT_0;
                }
                if ms != INFINITE {
                    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
                    clock_gettime(1, &mut ts);
                    let now = ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000;
                    if now - start >= ms as i64 {
                        return WAIT_TIMEOUT;
                    }
                }
                sched_yield();
            }
        }
        KIND_TIMER => {
            // signaled when state != 0
            wait_one_event_like(i, ms)
        }
        _ => WAIT_FAILED,
    }
}

unsafe fn wait_one_event_like(i: usize, ms: u32) -> u32 {
    // same as event auto
    let t = objs();
    pthread_mutex_lock(&mut (*obj_at(i)).mutex);
    loop {
        if (*obj_at(i)).state.load(Ordering::Acquire) != 0 {
            (*obj_at(i)).state.store(0, Ordering::Release);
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
    crate::log::cole_trace_api("WaitForSingleObject");
    WaitForSingleObjectEx(h, ms, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitForSingleObjectEx(h: ColeHandle, ms: u32, _alertable: i32) -> u32 {
    crate::log::cole_trace_api("WaitForSingleObjectEx");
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
    crate::log::cole_trace_api("WaitForMultipleObjects");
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
    crate::log::cole_trace_api("WaitForMultipleObjectsEx");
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
    loop {
        let seq_before = if !shm_tbl.is_null() {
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
        let mut step_ms = 5u32;
        if ms != INFINITE {
            let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
            clock_gettime(1, &mut ts);
            let now = ts.tv_sec * 1000 + ts.tv_nsec / 1_000_000;
            if now - start >= ms as i64 {
                return WAIT_TIMEOUT;
            }
            step_ms = ((ms as i64 - (now - start)) as u32).min(5);
        }
        if !shm_tbl.is_null() {
            let _ = crate::cole_ipc::futex_wait_shared(&(*shm_tbl).any_wake_seq, seq_before, step_ms);
        } else {
            sched_yield();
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
    crate::log::cole_trace_api("SignalObjectAndWait");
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

/// Inicializa un TEB propio + `arch_prctl(ARCH_SET_GS)` + array `.tls` para cada hilo creado con `pthread_create`
pub unsafe fn setup_child_thread_teb() {
    let teb = crate::gnu_bridge::gnu_ucrt_calloc(1, 0x2000) as *mut u8;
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
    let peb = crate::types::current_peb();

    // Obtener límites exactos de la pila del pthread vía pthread_getattr_np + pthread_attr_getstack
    let mut stack_base = (rsp_now + 0x1000) & !0xFFF;
    let mut stack_limit = rsp_now.saturating_sub(0x200000) & !0xFFF;
    unsafe extern "C" {
        fn pthread_getattr_np(thread: usize, attr: *mut u8) -> i32;
        fn pthread_attr_getstack(attr: *const u8, stackaddr: *mut *mut c_void, stacksize: *mut usize) -> i32;
        fn pthread_attr_destroy(attr: *mut u8) -> i32;
    }
    let mut attr = [0u8; 64];
    if pthread_getattr_np(pthread_self(), attr.as_mut_ptr()) == 0 {
        let mut saddr: *mut c_void = ptr::null_mut();
        let mut ssize: usize = 0;
        if pthread_attr_getstack(attr.as_ptr(), &mut saddr, &mut ssize) == 0
            && !saddr.is_null()
            && ssize >= 0x4000
        {
            stack_limit = saddr as usize;
            stack_base = (saddr as usize).wrapping_add(ssize);
        }
        let _ = pthread_attr_destroy(attr.as_mut_ptr());
    }

    *(teb.add(0x00) as *mut usize) = usize::MAX;
    *(teb.add(0x08) as *mut usize) = stack_base;
    *(teb.add(0x10) as *mut usize) = stack_limit;
    *(teb.add(0x18) as *mut usize) = teb as usize;
    *(teb.add(0x30) as *mut usize) = teb as usize;
    *(teb.add(0x40) as *mut usize) = pid;
    *(teb.add(0x48) as *mut usize) = tid;
    let tls_array = teb.add(0x1800) as *mut usize;
    *(teb.add(0x58) as *mut usize) = tls_array as usize;
    *(teb.add(0x60) as *mut usize) = peb as usize;

    crate::pe_loader::populate_thread_static_tls(tls_array);
    crate::pe_loader::register_thread_tls_array(tls_array);
    let _ = crate::gnu_bridge::arch_prctl(crate::gnu_bridge::ARCH_SET_GS, teb as usize);
    crate::pe_loader::run_pe_tls_thread_callbacks(2);
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadDescription(
    h_thread: ColeHandle,
    thread_description: *const u16,
) -> i32 {
    crate::log::cole_trace_api("SetThreadDescription");
    if thread_description.is_null() || !crate::types::is_valid_user_ptr(thread_description as usize) {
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
    unsafe extern "C" {
        fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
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
    crate::log::cole_trace_api("GetThreadDescription");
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
    let out = crate::cole_sys::LocalAlloc(0x40, (nlen + 1) * 2) as *mut u16;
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
    setup_child_thread_teb();
    let ts = &*(arg as *const ThreadStart);
    let idx = ts.obj_index;
    let start: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> usize) = core::mem::transmute(ts.start);
    let param = ts.param;
    // publish linux tid
    (*obj_at(idx)).linux_tid = gettid();
    (*obj_at(idx)).tid = pthread_self();
    bind_current_thread_obj(idx);
    // Si fue creado con CREATE_SUSPENDED, esperar a ResumeThread
    loop {
        let c = (*obj_at(idx)).suspend_count.load(Ordering::Acquire);
        if c <= 0 {
            break;
        }
        futex_wait(&(*obj_at(idx)).suspend_count as *const AtomicI32 as *const i32, c);
    }
    let rax = start(param);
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
    crate::log::cole_trace_api("CreateThread");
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
    if !tid_out.is_null() {
        *tid_out = pt as u32;
    }
    let _ = flags;
    h_of(i)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ExitThread(code: u32) -> ! {
    crate::log::cole_trace_api("ExitThread");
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
    crate::log::cole_trace_api("FreeLibraryAndExitThread");
    ExitThread(code)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SwitchToThread() -> i32 {
    crate::log::cole_trace_api("SwitchToThread");
    sched_yield();
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadPriority(h: ColeHandle, priority: i32) -> i32 {
    crate::log::cole_trace_api("SetThreadPriority");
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
    crate::log::cole_trace_api("GetThreadPriority");
    0 // THREAD_PRIORITY_NORMAL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadAffinityMask(h: ColeHandle, mask: usize) -> usize {
    crate::log::cole_trace_api("SetThreadAffinityMask");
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
    crate::log::cole_trace_api("OpenThread");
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
    syscall(SYS_FUTEX, addr, FUTEX_WAIT, val, 0, 0, 0);
}
unsafe fn futex_wake(addr: *const i32, n: i32) {
    syscall(SYS_FUTEX, addr, FUTEX_WAKE, n, 0, 0, 0);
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
        let mut sa = core::mem::zeroed::<SigAction>();
        sa.handler = suspend_sig_handler as *const () as usize;
        sa.flags = SA_SIGINFO | SA_RESTART;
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
    crate::log::cole_trace_api("SuspendThread");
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
    crate::log::cole_trace_api("ResumeThread");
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
    crate::log::cole_trace_api("GetThreadContext");
    if ctx.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let c = ctx as *mut crate::gnu_bridge::ContextX64;
    if let Some(r) = crate::cole_ipc::get_remote_thread_context(h, c) {
        return r;
    }
    let fill = |saved: &ThreadCtx| {
        ptr::write_bytes(c as *mut u8, 0, core::mem::size_of::<crate::gnu_bridge::ContextX64>());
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
                crate::gnu_bridge::gnu_rtl_capture_context(c);
                return 1;
            }
            // suspender, leer contexto real, resumir
            let prev = SuspendThread(h);
            if prev != 0xFFFF_FFFF {
                if (*o).saved_ctx.valid {
                    fill(&(*o).saved_ctx);
                } else {
                    crate::gnu_bridge::gnu_rtl_capture_context(c);
                }
                ResumeThread(h);
                return 1;
            }
        }
    }
    crate::gnu_bridge::gnu_rtl_capture_context(c);
    1
}
}
