
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetThreadTimes(
    _h: ColeHandle,
    creation: *mut u64,
    exit: *mut u64,
    kernel: *mut u64,
    user: *mut u64,
) -> i32 {
    crate::log::cole_trace_api("GetThreadTimes");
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
pub unsafe fn CreateWaitableTimerA(
    _sec: *mut c_void,
    _manual: i32,
    name: *const u8,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateWaitableTimerA");
    let Some(i) = alloc_obj(KIND_TIMER) else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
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
    _period: i32,
    _comp: usize,
    _arg: *mut c_void,
    _resume: i32,
) -> i32 {
    crate::log::cole_trace_api("SetWaitableTimer");
    let Some(i) = idx(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if (*obj_at(i)).kind != KIND_TIMER {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    // due is 100ns intervals; negative = relative
    let mut delay_ms = 0u32;
    if !due.is_null() {
        let d = *due;
        if d < 0 {
            delay_ms = ((-d) / 10_000) as u32; // 100ns → ms
        } else {
            delay_ms = 0;
        }
    }
    // signal after delay on a detached thread
    struct TArg {
        idx: usize,
        ms: u32,
    }
    unsafe extern "C" fn timer_fn(a: *mut c_void) -> *mut c_void {
        let ta = &*(a as *const TArg);
        if ta.ms > 0 {
            crate::cole_time::SleepEx(ta.ms, 0);
        }
        let o = obj_at(ta.idx);
        pthread_mutex_lock(&mut (*o).mutex);
        (*o).state.store(1, Ordering::Release);
        pthread_cond_broadcast(&mut (*o).cond);
        pthread_mutex_unlock(&mut (*o).mutex);
        free(a);
        ptr::null_mut()
    }
    let a = malloc(core::mem::size_of::<TArg>()) as *mut TArg;
    (*a).idx = i;
    (*a).ms = delay_ms;
    let mut pt = 0usize;
    pthread_create(&mut pt, ptr::null(), timer_fn, a as *mut c_void);
    pthread_detach(pt);
    1
}
}

// Timer queue: minimal
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateTimerQueue() -> ColeHandle {
    crate::log::cole_trace_api("CreateTimerQueue");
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
    crate::log::cole_trace_api("CreateTimerQueueTimer");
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
    crate::log::cole_trace_api("ChangeTimerQueueTimer");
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
    crate::log::cole_trace_api("DeleteTimerQueueTimer");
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
    crate::log::cole_trace_api("RegisterWaitForSingleObject");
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
    crate::log::cole_trace_api("UnregisterWait");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnregisterWaitEx(_h: ColeHandle, _completion: ColeHandle) -> i32 {
    crate::log::cole_trace_api("UnregisterWaitEx");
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
    crate::log::cole_trace_api("InitializeSListHead");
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
    crate::log::cole_trace_api("InterlockedPushEntrySList");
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
    crate::log::cole_trace_api("InterlockedPopEntrySList");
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
    crate::log::cole_trace_api("InterlockedFlushSList");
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
    crate::log::cole_trace_api("QueryDepthSList");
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
    crate::log::cole_trace_api("CreateToolhelp32Snapshot");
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
    crate::log::cole_trace_api("Thread32First");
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
    crate::log::cole_trace_api("Thread32Next");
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
    crate::log::cole_trace_api("CreateSemaphoreW");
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
    crate::log::cole_trace_api("CreateThreadpoolWork");
    let t = &mut *TP_WORK.get();
    for i in 1..MAX_TP {
        if !t[i].used {
            t[i].used = true;
            t[i].cb = cb;
            t[i].arg = arg;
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
    }
    core::ptr::null_mut()
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SubmitThreadpoolWork(work: *mut c_void) {
    crate::log::cole_trace_api("SubmitThreadpoolWork");
    let i = work as usize & 0xFFFF;
    if i == 0 || i >= MAX_TP { return; }
    let mut tid = 0usize;
    pthread_create(&mut tid, core::ptr::null(), tp_work_trampoline, i as *mut c_void);
    pthread_detach(tid);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CloseThreadpoolWork(work: *mut c_void) {
    crate::log::cole_trace_api("CloseThreadpoolWork");
    let i = work as usize & 0xFFFF;
    if i > 0 && i < MAX_TP {
        (*TP_WORK.get())[i].used = false;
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
    crate::log::cole_trace_api("CreateThreadpoolTimer");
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
        unsafe extern "C" { fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> i32; }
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
    crate::log::cole_trace_api("SetThreadpoolTimer");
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
    crate::log::cole_trace_api("WaitForThreadpoolTimerCallbacks");
    let i = timer as usize & 0xFFFF;
    if i == 0 || i >= MAX_TP { return; }
    for _ in 0..10_000 {
        if (*TP_TIMER.get())[i].active == 0 { break; }
        let req = Timespec { tv_sec: 0, tv_nsec: 1_000_000 };
        unsafe extern "C" { fn nanosleep(req: *const Timespec, rem: *mut Timespec) -> i32; }
        nanosleep(&req, core::ptr::null_mut());
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CloseThreadpoolTimer(timer: *mut c_void) {
    crate::log::cole_trace_api("CloseThreadpoolTimer");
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
    crate::log::cole_trace_api("CreateThreadpoolWait");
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
    crate::log::cole_trace_api("SetThreadpoolWait");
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
    crate::log::cole_trace_api("CloseThreadpoolWait");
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
    crate::log::cole_trace_api("QueueUserAPC");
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
    crate::log::cole_trace_api("GetExitCodeThread");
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
    crate::log::cole_trace_api("GetThreadId");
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
    crate::log::cole_trace_api("TerminateThread");
    if let Some(i) = idx(h_thread) {
        let o = obj_at(i);
        if !o.is_null() && (*o).kind == KIND_THREAD {
            (*o).exit_code = dw_exit_code;
            (*o).state.store(1, Ordering::Release);
            pthread_mutex_lock(&mut (*o).mutex);
            pthread_cond_broadcast(&mut (*o).cond);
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
    crate::log::cole_trace_api("CancelWaitableTimer");
    if let Some(i) = idx(h_timer) {
        let o = obj_at(i);
        if !o.is_null() && (*o).kind == KIND_TIMER {
            (*o).state.store(0, Ordering::Release);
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
