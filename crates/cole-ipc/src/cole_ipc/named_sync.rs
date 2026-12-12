pub unsafe fn wait_shm_sync_single(idx: usize, ms: u32) -> u32 {
    let t = shm();
    if t.is_null() || idx == 0 || idx >= MAX_SHM_SYNC {
        set_last_error(ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    }
    let start = monotonic_ms();
    let o = &(*t).sync_objs[idx];
    loop {
        if let Some(res) = try_acquire_shm_sync(idx) {
            return res;
        }
        if ms == 0 {
            return WAIT_TIMEOUT;
        }
        let rem = if ms == INFINITE {
            50u32
        } else {
            let elapsed = monotonic_ms().saturating_sub(start) as u32;
            if elapsed >= ms {
                return WAIT_TIMEOUT;
            }
            (ms - elapsed).min(50)
        };
        match o.kind.load(Ordering::Acquire) {
            SHM_SYNC_EVENT | SHM_SYNC_SEM => {
                let _ = futex_wait_shared(&o.state, 0, rem);
            }
            SHM_SYNC_MUTEX => {
                let cur = o.owner_tid.load(Ordering::Acquire);
                if cur != 0 {
                    let _ = futex_wait_shared(&o.owner_tid, cur, rem);
                }
            }
            _ => return WAIT_FAILED,
        }
    }
}

// ===========================================================================
// 2. File Mappings Compartidos en `/dev/shm` (`0x4800_0000 | slot`)
// ===========================================================================

#[inline]
pub fn shm_fmap_handle(idx: usize) -> ColeHandle {
    (HANDLE_TAG_FMAP | (idx & HANDLE_INDEX_MASK)) as ColeHandle
}

#[inline]
pub fn shm_fmap_index(h: ColeHandle) -> Option<usize> {
    let v = h as usize;
    if (v & HANDLE_TAG_MASK) != HANDLE_TAG_FMAP {
        return None;
    }
    let idx = v & HANDLE_INDEX_MASK;
    if idx == 0 || idx >= MAX_SHM_FMAPS {
        return None;
    }
    unsafe {
        let t = shm();
        if t.is_null() {
            return None;
        }
        if (*t).file_maps[idx].kind.load(Ordering::Acquire) == SHM_FMAP_USED {
            Some(idx)
        } else {
            None
        }
    }
}

fn format_shm_fmap_path(idx: usize, use_tmp: bool, out: &mut [u8; 512]) {
    out.fill(0);
    let prefix: &[u8] = if use_tmp {
        b"/tmp/coletitas_fmap_"
    } else {
        b"/dev/shm/coletitas_fmap_"
    };
    out[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut v = idx;
    let mut digs = [0u8; 16];
    let mut d = 0usize;
    loop {
        digs[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while d > 0 {
        d -= 1;
        out[pos] = digs[d];
        pos += 1;
    }
    out[pos] = 0;
}

fn format_proc_fd_path(pid: i32, fd: i32, out: &mut [u8; 64]) {
    out.fill(0);
    let pfx = b"/proc/";
    out[..pfx.len()].copy_from_slice(pfx);
    let mut pos = pfx.len();
    let write_num = |mut n: u32, dst: &mut [u8], mut p: usize| -> usize {
        let mut digs = [0u8; 16];
        let mut d = 0usize;
        loop {
            digs[d] = b'0' + (n % 10) as u8;
            d += 1;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        while d > 0 {
            d -= 1;
            dst[p] = digs[d];
            p += 1;
        }
        p
    };
    pos = write_num(pid.max(0) as u32, out, pos);
    let mid = b"/fd/";
    out[pos..pos + mid.len()].copy_from_slice(mid);
    pos += mid.len();
    pos = write_num(fd.max(0) as u32, out, pos);
    out[pos] = 0;
}

unsafe fn is_fmap_slot_stale(m: &ShmFileMap) -> bool {
    let cpid = m.creator_pid.load(Ordering::Acquire);
    let opid = m.last_opener_pid.load(Ordering::Acquire);
    cpid > 0 && !is_pid_alive(cpid) && (opid <= 0 || !is_pid_alive(opid))
}

pub unsafe fn create_file_mapping_ipc(
    file: ColeHandle,
    protect: u32,
    max_high: u32,
    max_low: u32,
    name: *const u16,
) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    let has_name = normalize_kernel_name_u16(name, &mut nbuf);
    let Some(guard) = ShmLockGuard::acquire() else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let t = guard.table;
    let my_pid = getpid();
    if has_name {
        for i in 1..MAX_SHM_FMAPS {
            let m = &mut (*t).file_maps[i];
            if m.kind.load(Ordering::Acquire) == SHM_FMAP_USED && names_equal_ci(&m.name, &nbuf) {
                if is_fmap_slot_stale(m) {
                    m.kind.store(SHM_FMAP_FREE, Ordering::Release);
                    m.name.fill(0);
                    continue;
                }
                m.last_opener_pid.store(my_pid, Ordering::Release);
                m.ref_count.fetch_add(1, Ordering::AcqRel);
                set_last_error(ERROR_ALREADY_EXISTS);
                return shm_fmap_handle(i);
            }
        }
    }

    let page = protect & 0xFF;
    let writable = page & (0x04 | 0x08 | 0x40 | 0x80) != 0;
    let executable = page & (0x10 | 0x20 | 0x40 | 0x80) != 0;
    let mut size = ((max_high as u64) << 32) | (max_low as u64);
    let anon = file.is_null() || (file as isize) == -1;

    let mut slot_idx = 0usize;
    for i in 1..MAX_SHM_FMAPS {
        let m = &mut (*t).file_maps[i];
        let k = m.kind.load(Ordering::Acquire);
        if k == SHM_FMAP_FREE || (k == SHM_FMAP_USED && is_fmap_slot_stale(m)) {
            m.kind.store(SHM_FMAP_RESERVED, Ordering::Release);
            slot_idx = i;
            break;
        }
    }
    if slot_idx == 0 {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    }

    let m = &mut (*t).file_maps[slot_idx];
    m.backing_path.fill(0);
    if has_name {
        m.name = nbuf;
    } else {
        m.name.fill(0);
    }

    if anon {
        if size == 0 {
            m.kind.store(SHM_FMAP_FREE, Ordering::Release);
            set_last_error(ERROR_INVALID_PARAMETER);
            return ptr::null_mut();
        }
        format_shm_fmap_path(slot_idx, false, &mut m.backing_path);
        let mut fd = open(
            m.backing_path.as_ptr(),
            O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC,
            0o666,
        );
        if fd < 0 {
            format_shm_fmap_path(slot_idx, true, &mut m.backing_path);
            fd = open(
                m.backing_path.as_ptr(),
                O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC,
                0o666,
            );
        }
        if fd < 0 || ftruncate(fd, size as i64) != 0 {
            if fd >= 0 {
                let _ = close(fd);
            }
            m.kind.store(SHM_FMAP_FREE, Ordering::Release);
            set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return ptr::null_mut();
        }
        let _ = close(fd);
        m.is_shm_backing.store(1, Ordering::Release);
        m.creator_pid.store(my_pid, Ordering::Release);
        m.last_opener_pid.store(my_pid, Ordering::Release);
        m.creator_fd.store(-1, Ordering::Release);
    } else {
        let Some(src_fd) = crate::cole_fs::handle_fd(file) else {
            m.kind.store(SHM_FMAP_FREE, Ordering::Release);
            set_last_error(ERROR_INVALID_HANDLE);
            return ptr::null_mut();
        };
        let mut st = [0u8; 144];
        if fstat(src_fd, st.as_mut_ptr()) != 0 {
            m.kind.store(SHM_FMAP_FREE, Ordering::Release);
            set_last_error(ERROR_INVALID_HANDLE);
            return ptr::null_mut();
        }
        let file_size = *(st.as_ptr().add(48) as *const i64) as u64;
        if size == 0 {
            if file_size == 0 {
                m.kind.store(SHM_FMAP_FREE, Ordering::Release);
                set_last_error(1006 /* ERROR_FILE_INVALID */);
                return ptr::null_mut();
            }
            size = file_size;
        } else if size > file_size {
            if !writable || ftruncate(src_fd, size as i64) != 0 {
                m.kind.store(SHM_FMAP_FREE, Ordering::Release);
                set_last_error(ERROR_INVALID_PARAMETER);
                return ptr::null_mut();
            }
        }
        let mut proc_link = [0u8; 64];
        format_proc_fd_path(my_pid, src_fd, &mut proc_link);
        let rl = readlink(proc_link.as_ptr(), m.backing_path.as_mut_ptr(), 510);
        if rl > 0 {
            m.backing_path[rl as usize] = 0;
        }
        m.is_shm_backing.store(0, Ordering::Release);
        m.creator_pid.store(my_pid, Ordering::Release);
        m.last_opener_pid.store(my_pid, Ordering::Release);
        m.creator_fd.store(src_fd, Ordering::Release);
    }

    let prot = PROT_READ
        | if writable { PROT_WRITE } else { 0 }
        | if executable { PROT_EXEC } else { 0 };
    m.size.store(size, Ordering::Release);
    m.map_prot.store(prot, Ordering::Release);
    m.ref_count.store(1, Ordering::Release);
    m.kind.store(SHM_FMAP_USED, Ordering::Release);
    set_last_error(ERROR_SUCCESS);
    shm_fmap_handle(slot_idx)
}

pub unsafe fn open_file_mapping_ipc(name: *const u16) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    if !normalize_kernel_name_u16(name, &mut nbuf) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    let Some(guard) = ShmLockGuard::acquire() else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let t = guard.table;
    for i in 1..MAX_SHM_FMAPS {
        let m = &(*t).file_maps[i];
        if m.kind.load(Ordering::Acquire) == SHM_FMAP_USED
            && !is_fmap_slot_stale(m)
            && names_equal_ci(&m.name, &nbuf)
        {
            m.last_opener_pid.store(getpid(), Ordering::Release);
            m.ref_count.fetch_add(1, Ordering::AcqRel);
            set_last_error(ERROR_SUCCESS);
            return shm_fmap_handle(i);
        }
    }
    set_last_error(ERROR_FILE_NOT_FOUND);
    ptr::null_mut()
}

pub unsafe fn map_view_of_file_ipc(
    mapping: ColeHandle,
    access: u32,
    off_high: u32,
    off_low: u32,
    n: usize,
    base_addr: *mut c_void,
) -> Option<*mut c_void> {
    let idx = shm_fmap_index(mapping)?;
    let t = shm();
    let m = &(*t).file_maps[idx];

    const FILE_MAP_WRITE: u32 = 0x0002;
    const FILE_MAP_COPY: u32 = 0x0001;
    const FILE_MAP_EXECUTE: u32 = 0x0020;

    let off = ((off_high as u64) << 32) | (off_low as u64);
    let total = m.size.load(Ordering::Acquire);
    if off % 4096 != 0 {
        set_last_error(ERROR_MAPPED_ALIGNMENT);
        return Some(ptr::null_mut());
    }
    if off >= total {
        set_last_error(ERROR_INVALID_PARAMETER);
        return Some(ptr::null_mut());
    }
    let len = if n == 0 { total - off } else { n as u64 };
    if off + len > total {
        set_last_error(ERROR_INVALID_PARAMETER);
        return Some(ptr::null_mut());
    }

    let map_prot = m.map_prot.load(Ordering::Acquire);
    let want_write = (access & (FILE_MAP_WRITE | FILE_MAP_COPY)) != 0;
    let want_exec = (access & FILE_MAP_EXECUTE) != 0;
    if (want_write && (map_prot & PROT_WRITE) == 0 && (access & FILE_MAP_COPY) == 0)
        || (want_exec && (map_prot & PROT_EXEC) == 0)
    {
        set_last_error(ERROR_ACCESS_DENIED);
        return Some(ptr::null_mut());
    }
    let mut prot = PROT_READ;
    if want_write {
        prot |= PROT_WRITE;
    }
    if want_exec {
        prot |= PROT_EXEC;
    }
    let flags = if (access & FILE_MAP_COPY) != 0 && (access & FILE_MAP_WRITE) == 0 {
        MAP_PRIVATE
    } else {
        MAP_SHARED
    };
    let open_flags = if want_write && flags == MAP_SHARED {
        O_RDWR | O_CLOEXEC
    } else {
        O_RDONLY | O_CLOEXEC
    };

    let mut fd = -1i32;
    if m.backing_path[0] != 0 {
        fd = open(m.backing_path.as_ptr(), open_flags, 0);
        if fd < 0 && open_flags != (O_RDONLY | O_CLOEXEC) {
            fd = open(m.backing_path.as_ptr(), O_RDONLY | O_CLOEXEC, 0);
        }
    }
    if fd < 0 && m.creator_pid.load(Ordering::Acquire) > 0 && m.creator_fd.load(Ordering::Acquire) >= 0 {
        let mut ppath = [0u8; 64];
        format_proc_fd_path(
            m.creator_pid.load(Ordering::Acquire),
            m.creator_fd.load(Ordering::Acquire),
            &mut ppath,
        );
        fd = open(ppath.as_ptr(), open_flags, 0);
    }
    if fd < 0 {
        set_last_error(ERROR_FILE_NOT_FOUND);
        return Some(ptr::null_mut());
    }
    let addr = mmap(base_addr, len as usize, prot, flags, fd, off as i64);
    let _ = close(fd);
    if addr as usize == MAP_FAILED || addr.is_null() {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return Some(ptr::null_mut());
    }
    crate::cole_fs::register_mapped_view(addr as usize, len as usize);
    set_last_error(ERROR_SUCCESS);
    Some(addr)
}

// ===========================================================================
// 3. Herencia de Handles de Archivos / Pipes por Valor (`0x4000_0000 | slot`)
// ===========================================================================

pub unsafe fn alloc_shared_fs_slot_index() -> Option<usize> {
    let t = shm();
    if t.is_null() {
        return None;
    }
    for _ in 0..MAX_SHM_FDS {
        let raw = (*t).next_fs_slot.fetch_add(1, Ordering::Relaxed) as usize;
        let idx = 1 + (raw % (MAX_SHM_FDS - 1));
        let opid = (*t).fd_slots[idx].owner_pid.load(Ordering::Acquire);
        if opid == 0 || !is_pid_alive(opid) {
            return Some(idx);
        }
    }
    None
}

pub unsafe fn register_shared_fd(slot: usize, fd: i32) {
    let t = shm();
    if !t.is_null() && slot > 0 && slot < MAX_SHM_FDS {
        (*t).fd_slots[slot].owner_pid.store(getpid(), Ordering::Release);
        (*t).fd_slots[slot].owner_fd.store(fd, Ordering::Release);
    }
}

pub unsafe fn unregister_shared_fd(slot: usize) {
    let t = shm();
    if !t.is_null() && slot > 0 && slot < MAX_SHM_FDS {
        if (*t).fd_slots[slot].owner_pid.load(Ordering::Acquire) == getpid() {
            (*t).fd_slots[slot].owner_pid.store(0, Ordering::Release);
            (*t).fd_slots[slot].owner_fd.store(-1, Ordering::Release);
        }
    }
}

pub unsafe fn resolve_inherited_fd(slot: usize) -> Option<i32> {
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_FDS {
        return None;
    }
    let owner_pid = (*t).fd_slots[slot].owner_pid.load(Ordering::Acquire);
    let owner_fd = (*t).fd_slots[slot].owner_fd.load(Ordering::Acquire);
    if owner_pid <= 0 || owner_fd < 0 {
        return None;
    }
    if owner_pid == getpid() {
        return Some(owner_fd);
    }
    let mut ppath = [0u8; 64];
    format_proc_fd_path(owner_pid, owner_fd, &mut ppath);
    let mut fd = open(ppath.as_ptr(), O_RDWR | O_CLOEXEC, 0);
    if fd < 0 {
        fd = open(ppath.as_ptr(), O_RDONLY | O_CLOEXEC, 0);
    }
    if fd < 0 {
        fd = open(ppath.as_ptr(), O_WRONLY | O_CLOEXEC, 0);
    }
    if fd >= 0 {
        Some(fd)
    } else if fcntl(owner_fd, F_GETFD) >= 0 {
        Some(owner_fd)
    } else {
        None
    }
}

// ===========================================================================
// 4. Gestión de Procesos, Hilo Agente Remoto e Inyección (`CreateProcessW`, `VirtualAllocEx`, `CreateRemoteThread`)
// ===========================================================================

#[inline]
pub fn proc_handle(slot: usize) -> ColeHandle {
    (HANDLE_TAG_PROC | (slot & HANDLE_INDEX_MASK)) as ColeHandle
}

#[inline]
pub fn mthread_handle(slot: usize) -> ColeHandle {
    (HANDLE_TAG_MTHREAD | (slot & HANDLE_INDEX_MASK)) as ColeHandle
}

#[inline]
pub fn rthread_handle(slot: usize) -> ColeHandle {
    (HANDLE_TAG_RTHREAD | (slot & HANDLE_INDEX_MASK)) as ColeHandle
}

unsafe fn detect_self_ld_so_bounds() -> (u64, u64) {
    let mut info = DlInfo {
        dli_fname: ptr::null(),
        dli_fbase: ptr::null_mut(),
        dli_sname: ptr::null(),
        dli_saddr: ptr::null_mut(),
    };
    if dladdr(init_process_ipc as *const c_void, &mut info) != 0 && !info.dli_fbase.is_null() {
        let base = info.dli_fbase as u64;
        return (base, base + 0x0080_0000);
    }
    (0, 0)
}

unsafe fn find_or_alloc_proc_slot_for_pid(pid: i32) -> Option<usize> {
    let guard = ShmLockGuard::acquire()?;
    let t = guard.table;
    if pid > 0 {
        for i in 1..MAX_SHM_PROCS {
            let p = &(*t).procs[i];
            if p.used.load(Ordering::Acquire) != 0 && p.pid.load(Ordering::Acquire) == pid {
                return Some(i);
            }
        }
    }
    for i in 1..MAX_SHM_PROCS {
        let p = &mut (*t).procs[i];
        let used = p.used.load(Ordering::Acquire);
        let old_pid = p.pid.load(Ordering::Acquire);
        if used == 0 || (old_pid > 0 && !is_pid_alive(old_pid)) {
            memset(p as *mut ShmProcSlot as *mut c_void, 0, core::mem::size_of::<ShmProcSlot>());
            p.used.store(1, Ordering::Release);
            p.pid.store(pid, Ordering::Release);
            return Some(i);
        }
    }
    None
}

pub unsafe fn current_proc_slot() -> usize {
    let s = MY_PROC_SLOT.load(Ordering::Acquire);
    if s != 0 {
        return s;
    }
    init_process_ipc();
    MY_PROC_SLOT.load(Ordering::Acquire)
}

pub unsafe fn resolve_proc_slot_from_handle(h: ColeHandle) -> Option<(usize, i32, bool)> {
    let hv = h as isize;
    if hv == -1 || h as usize == crate::gnu_bridge::gnu_k32_get_current_process() as usize {
        let s = current_proc_slot();
        return Some((s, getpid(), true));
    }
    let v = h as usize;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if (v & HANDLE_TAG_MASK) == HANDLE_TAG_PROC {
        let slot = v & HANDLE_INDEX_MASK;
        if slot > 0 && slot < MAX_SHM_PROCS && (*t).procs[slot].used.load(Ordering::Acquire) != 0 {
            let pid = (*t).procs[slot].pid.load(Ordering::Acquire);
            return Some((slot, pid, pid == getpid()));
        }
    }
    if (v & 0xFFFF_0000) == 0x7FFF_0000 {
        let pid = (v & 0xFFFF) as i32;
        if let Some(slot) = find_or_alloc_proc_slot_for_pid(pid) {
            return Some((slot, pid, pid == getpid()));
        }
        return Some((0, pid, pid == getpid()));
    }
    None
}

unsafe extern "C" fn remote_thread_trampoline(arg: *mut c_void) -> *mut c_void {
    crate::cole_sync::setup_child_thread_teb();
    let rslot = arg as usize;
    let t = shm();
    if t.is_null() || rslot == 0 || rslot >= MAX_SHM_RTHREADS {
        return ptr::null_mut();
    }
    let rt = &(*t).rthreads[rslot];
    rt.linux_tid.store(gettid(), Ordering::Release);
    loop {
        let sc = rt.suspend_count.load(Ordering::Acquire);
        if sc <= 0 {
            break;
        }
        let _ = futex_wait_shared(&rt.suspend_count, sc, 100);
    }
    let start_va = rt.start_addr.load(Ordering::Acquire) as usize;
    let param_va = rt.param.load(Ordering::Acquire) as *mut c_void;
    let mut exit_code = 0u32;
    if is_valid_user_ptr(start_va) {
        let func: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> usize) = core::mem::transmute(start_va);
        let rax = func(param_va);
        exit_code = if rax != 0 && (rax as u32) == 0 {
            (((rax as u64) >> 32) as u32).max(1)
        } else {
            rax as u32
        };
    }
    rt.exit_code.store(exit_code, Ordering::Release);
    rt.state.store(1, Ordering::Release);
    futex_wake_shared(&rt.state, i32::MAX);
    wake_all_multi_waiters(t);
    ptr::null_mut()
}

unsafe extern "C" fn cole_ipc_agent_thread(_arg: *mut c_void) -> *mut c_void {
    crate::cole_sync::setup_child_thread_teb();
    let slot = MY_PROC_SLOT.load(Ordering::Acquire);
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_PROCS {
        return ptr::null_mut();
    }
    let p = &mut (*t).procs[slot];
    loop {
        let st = p.rpc_state.load(Ordering::Acquire);
        if st != 1 {
            let _ = futex_wait_shared(&p.rpc_state, st, 250);
            continue;
        }
        let cmd = p.rpc_cmd.load(Ordering::Acquire);
        let a0 = p.rpc_arg0.load(Ordering::Acquire);
        let a1 = p.rpc_arg1.load(Ordering::Acquire);
        let a2 = p.rpc_arg2.load(Ordering::Acquire);
        let a3 = p.rpc_arg3.load(Ordering::Acquire);
        p.rpc_err.store(0, Ordering::Release);
        p.rpc_ret0.store(0, Ordering::Release);
        p.rpc_ret1.store(0, Ordering::Release);

        match cmd {
            CMD_VIRTUAL_ALLOC => {
                let res = crate::gnu_bridge::gnu_k32_virtual_alloc(
                    a0 as *mut c_void,
                    a1 as usize,
                    a2 as u32,
                    a3 as u32,
                );
                p.rpc_ret0.store(res as u64, Ordering::Release);
                if res.is_null() {
                    p.rpc_err.store(ERROR_NOT_ENOUGH_MEMORY, Ordering::Release);
                }
            }
            CMD_VIRTUAL_FREE => {
                let ok = crate::gnu_bridge::gnu_k32_virtual_free(a0 as *mut c_void, a1 as usize, a2 as u32);
                p.rpc_ret0.store(ok as u64, Ordering::Release);
            }
            CMD_VIRTUAL_PROTECT => {
                let mut old_prot = 0u32;
                let ok = crate::gnu_bridge::gnu_k32_virtual_protect(
                    a0 as ColePtr,
                    a1 as usize,
                    a2 as u32,
                    &mut old_prot,
                );
                p.rpc_ret0.store(ok as u64, Ordering::Release);
                p.rpc_ret1.store(old_prot as u64, Ordering::Release);
            }
            CMD_VIRTUAL_QUERY => {
                let mut mbi = core::mem::zeroed::<ColeMemoryBasicInformation>();
                let n = crate::gnu_bridge::gnu_k32_virtual_query(
                    a0 as ColePtr,
                    &mut mbi,
                    core::mem::size_of::<ColeMemoryBasicInformation>(),
                );
                if n > 0 {
                    memcpy(
                        p.rpc_data.as_mut_ptr() as *mut c_void,
                        &mbi as *const ColeMemoryBasicInformation as *const c_void,
                        core::mem::size_of::<ColeMemoryBasicInformation>(),
                    );
                }
                p.rpc_ret0.store(n as u64, Ordering::Release);
            }
            CMD_READ_MEM => {
                let addr = a0 as usize;
                let len = (a1 as usize).min(MAILBOX_DATA_SIZE);
                if is_valid_user_ptr(addr) && len > 0 {
                    memcpy(p.rpc_data.as_mut_ptr() as *mut c_void, addr as *const c_void, len);
                    p.rpc_ret0.store(len as u64, Ordering::Release);
                } else {
                    p.rpc_err.store(ERROR_PARTIAL_COPY, Ordering::Release);
                }
            }
            CMD_WRITE_MEM => {
                let addr = a0 as usize;
                let len = (a1 as usize).min(MAILBOX_DATA_SIZE);
                if is_valid_user_ptr(addr) && len > 0 {
                    let page_start = addr & !0xFFFusize;
                    let page_end = (addr + len + 0xFFF) & !0xFFFusize;
                    let _ = mprotect(
                        page_start as *mut c_void,
                        page_end - page_start,
                        PROT_READ | PROT_WRITE | PROT_EXEC,
                    );
                    memcpy(addr as *mut c_void, p.rpc_data.as_ptr() as *const c_void, len);
                    core::arch::asm!("mfence", options(nostack, preserves_flags));
                    p.rpc_ret0.store(len as u64, Ordering::Release);
                } else {
                    p.rpc_err.store(ERROR_ACCESS_DENIED, Ordering::Release);
                }
            }
            CMD_CREATE_REMOTE_THREAD => {
                let rslot = a2 as usize;
                let flags = a3 as u32;
                if rslot > 0 && rslot < MAX_SHM_RTHREADS {
                    let rt = &(*t).rthreads[rslot];
                    rt.start_addr.store(a0, Ordering::Release);
                    rt.param.store(a1, Ordering::Release);
                    rt.state.store(0, Ordering::Release);
                    rt.exit_code.store(STILL_ACTIVE, Ordering::Release);
                    rt.suspend_count
                        .store(if (flags & CREATE_SUSPENDED) != 0 { 1 } else { 0 }, Ordering::Release);
                    let mut pt = 0usize;
                    if pthread_create(&mut pt, ptr::null(), remote_thread_trampoline, rslot as *mut c_void) == 0 {
                        let _ = pthread_detach(pt);
                        for _ in 0..2000 {
                            if rt.linux_tid.load(Ordering::Acquire) != 0 {
                                break;
                            }
                            sched_yield();
                        }
                        let tid = rt.linux_tid.load(Ordering::Acquire).max(pt as i32);
                        p.rpc_ret0.store(rslot as u64, Ordering::Release);
                        p.rpc_ret1.store(tid as u32 as u64, Ordering::Release);
                    } else {
                        rt.used.store(0, Ordering::Release);
                        p.rpc_err.store(ERROR_NOT_ENOUGH_MEMORY, Ordering::Release);
                    }
                }
            }
            _ => {}
        }

        p.rpc_state.store(2, Ordering::Release);
        futex_wake_shared(&p.rpc_state, i32::MAX);
    }
}

pub unsafe fn init_process_ipc() {
    if MY_PROC_SLOT.load(Ordering::Acquire) != 0 {
        return;
    }
    let t = shm();
    if t.is_null() {
        return;
    }
    let my_pid = getpid();
    let mut slot = 0usize;

    let env_slot = getenv(b"COLE_PROC_SLOT\0".as_ptr());
    if !env_slot.is_null() && *env_slot != 0 {
        let mut v = 0usize;
        let mut k = 0usize;
        while *env_slot.add(k) >= b'0' && *env_slot.add(k) <= b'9' {
            v = v * 10 + (*env_slot.add(k) - b'0') as usize;
            k += 1;
        }
        if v > 0 && v < MAX_SHM_PROCS && (*t).procs[v].pid.load(Ordering::Acquire) == my_pid {
            slot = v;
        }
    }

    if slot == 0 {
        if let Some(guard) = ShmLockGuard::acquire() {
            let tbl = guard.table;
            let mut any_other_alive = false;
            for i in 1..MAX_SHM_PROCS {
                let p = &(*tbl).procs[i];
                if p.used.load(Ordering::Acquire) != 0 {
                    let opid = p.pid.load(Ordering::Acquire);
                    if opid > 0 && opid != my_pid && kill(opid, 0) == 0 {
                        any_other_alive = true;
                        break;
                    }
                }
            }
            if !any_other_alive {
                for i in 1..MAX_SHM_SYNC {
                    (*tbl).sync_objs[i].kind.store(SHM_SYNC_FREE, Ordering::Release);
                    (*tbl).sync_objs[i].name.fill(0);
                }
                for i in 1..MAX_SHM_FMAPS {
                    (*tbl).file_maps[i].kind.store(SHM_FMAP_FREE, Ordering::Release);
                    (*tbl).file_maps[i].name.fill(0);
                }
                for i in 1..MAX_SHM_FDS {
                    (*tbl).fd_slots[i].owner_pid.store(0, Ordering::Release);
                }
                for i in 1..MAX_SHM_RTHREADS {
                    (*tbl).rthreads[i].used.store(0, Ordering::Release);
                }
                for i in 1..MAX_SHM_PROCS {
                    (*tbl).procs[i].used.store(0, Ordering::Release);
                }
            }
        }
        if let Some(s) = find_or_alloc_proc_slot_for_pid(my_pid) {
            slot = s;
        }
    }
    if slot == 0 {
        return;
    }
    MY_PROC_SLOT.store(slot, Ordering::Release);
    {
        let tbl = &mut *t;
        let interp_b = crate::gnu_bridge::cole_interp_abs_path_bytes();
        if !interp_b.is_empty() && tbl.shared_interp_path[0] == 0 {
            let n = interp_b.len().min(510);
            tbl.shared_interp_path[..n].copy_from_slice(&interp_b[..n]);
            tbl.shared_interp_path[n] = 0;
        }
        let rt_b = crate::gnu_bridge::cole_runtime_dir_bytes();
        if !rt_b.is_empty() && tbl.shared_runtime_dir[0] == 0 {
            let n = rt_b.len().min(510);
            tbl.shared_runtime_dir[..n].copy_from_slice(&rt_b[..n]);
            tbl.shared_runtime_dir[n] = 0;
        }
    }
    let (ld_base, ld_end) = detect_self_ld_so_bounds();
    let p = &mut (*t).procs[slot];
    p.pid.store(my_pid, Ordering::Release);
    p.main_tid.store(gettid(), Ordering::Release);
    p.ld_so_base.store(ld_base, Ordering::Release);
    p.ld_so_end.store(ld_end, Ordering::Release);
    p.exited.store(0, Ordering::Release);
    p.exit_code.store(STILL_ACTIVE, Ordering::Release);

    let env_susp = getenv(b"COLE_START_SUSPENDED\0".as_ptr());
    if !env_susp.is_null() && *env_susp == b'1' {
        p.main_suspend_count.store(1, Ordering::Release);
        *env_susp = b'0';
    }

    if AGENT_STARTED
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let mut pt = 0usize;
        if pthread_create(&mut pt, ptr::null(), cole_ipc_agent_thread, ptr::null_mut()) == 0 {
            let _ = pthread_detach(pt);
        }
    }
}

pub unsafe fn on_process_ready_before_entry(peb_ptr: ColePtr, exe_base: usize, exe_ep: usize) -> usize {
    init_process_ipc();
    let slot = MY_PROC_SLOT.load(Ordering::Acquire);
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_PROCS {
        return exe_ep;
    }
    let p = &mut (*t).procs[slot];
    p.exe_base.store(exe_base as u64, Ordering::Release);
    if is_valid_user_ptr(exe_base) {
        let b = exe_base as *const u8;
        let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
        if e_lfanew > 0 && e_lfanew < 0x1000 {
            let soi = core::ptr::read_unaligned(b.add(e_lfanew + 24 + 56) as *const u32);
            p.exe_size.store(soi, Ordering::Release);
        }
    }
    p.peb_addr.store(peb_ptr as u64, Ordering::Release);
    let win_path = crate::gnu_bridge::exe_win_path_bytes();
    let n = win_path.len().min(p.exe_win_path.len() - 1);
    p.exe_win_path[..n].copy_from_slice(&win_path[..n]);
    p.exe_win_path[n] = 0;

    p.main_ctx.context_flags = 0x0010_001F;
    p.main_ctx.rcx = peb_ptr as u64;
    p.main_ctx.rip = exe_ep as u64;

    p.ready_state.store(1, Ordering::Release);
    futex_wake_shared(&p.ready_state, i32::MAX);

    loop {
        let sc = p.main_suspend_count.load(Ordering::Acquire);
        if sc <= 0 {
            break;
        }
        let _ = futex_wait_shared(&p.main_suspend_count, sc, 250);
    }

    if p.main_ctx_modified.load(Ordering::Acquire) != 0 && p.main_ctx.rip >= 0x10000 {
        p.main_ctx.rip as usize
    } else {
        exe_ep
    }
}

pub unsafe fn notify_process_exit(code: u32) {
    let slot = MY_PROC_SLOT.load(Ordering::Acquire);
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_PROCS {
        return;
    }
    let p = &(*t).procs[slot];
    p.exit_code.store(code, Ordering::Release);
    p.exited.store(1, Ordering::Release);
    p.ready_state.store(2, Ordering::Release);
    futex_wake_shared(&p.exited, i32::MAX);
    futex_wake_shared(&p.ready_state, i32::MAX);
    wake_all_multi_waiters(t);
}

unsafe fn refresh_proc_exit_status(slot: usize) -> bool {
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_PROCS {
        return true;
    }
    let p = &(*t).procs[slot];
    if p.exited.load(Ordering::Acquire) != 0 {
        return true;
    }
    let pid = p.pid.load(Ordering::Acquire);
    if pid <= 0 {
        return true;
    }
    let mut status = 0i32;
    let w = waitpid(pid, &mut status, WNOHANG);
    if w == pid {
        let code = if (status & 0x7F) == 0 {
            ((status >> 8) & 0xFF) as u32
        } else {
            (128 + (status & 0x7F)) as u32
        };
        p.exit_code.store(code, Ordering::Release);
        p.exited.store(1, Ordering::Release);
        futex_wake_shared(&p.exited, i32::MAX);
        wake_all_multi_waiters(t);
        return true;
    }
    if kill(pid, 0) != 0 {
        if p.exit_code.load(Ordering::Acquire) == STILL_ACTIVE {
            p.exit_code.store(0, Ordering::Release);
        }
        p.exited.store(1, Ordering::Release);
        futex_wake_shared(&p.exited, i32::MAX);
        wake_all_multi_waiters(t);
        return true;
    }
    false
}

