pub unsafe fn wait_process_or_remote_thread(h: ColeHandle, ms: u32) -> Option<u32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_PROC || (v & 0xFFFF_0000) == 0x7FFF_0000 {
        let (slot, pid, is_self) = resolve_proc_slot_from_handle(h)?;
        if is_self {
            return Some(WAIT_FAILED);
        }
        let start = monotonic_ms();
        loop {
            if slot > 0 && refresh_proc_exit_status(slot) {
                return Some(WAIT_OBJECT_0);
            }
            if slot == 0 && kill(pid, 0) != 0 {
                return Some(WAIT_OBJECT_0);
            }
            if ms == 0 {
                return Some(WAIT_TIMEOUT);
            }
            let rem = if ms == INFINITE {
                50u32
            } else {
                let elapsed = monotonic_ms().saturating_sub(start) as u32;
                if elapsed >= ms {
                    return Some(WAIT_TIMEOUT);
                }
                (ms - elapsed).min(50)
            };
            if slot > 0 {
                let _ = futex_wait_shared(&(*t).procs[slot].exited, 0, rem);
            } else {
                crate::cole_time::SleepEx(rem.min(10), 0);
            }
        }
    }
    if tag == HANDLE_TAG_RTHREAD {
        let rslot = v & HANDLE_INDEX_MASK;
        if rslot == 0 || rslot >= MAX_SHM_RTHREADS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(WAIT_FAILED);
        }
        let rt = &(*t).rthreads[rslot];
        let start = monotonic_ms();
        loop {
            if rt.state.load(Ordering::Acquire) != 0 {
                return Some(WAIT_OBJECT_0);
            }
            let pslot = rt.target_proc_slot.load(Ordering::Acquire) as usize;
            if pslot > 0 && pslot < MAX_SHM_PROCS && refresh_proc_exit_status(pslot) {
                rt.state.store(1, Ordering::Release);
                return Some(WAIT_OBJECT_0);
            }
            if ms == 0 {
                return Some(WAIT_TIMEOUT);
            }
            let rem = if ms == INFINITE {
                50u32
            } else {
                let elapsed = monotonic_ms().saturating_sub(start) as u32;
                if elapsed >= ms {
                    return Some(WAIT_TIMEOUT);
                }
                (ms - elapsed).min(50)
            };
            let _ = futex_wait_shared(&rt.state, 0, rem);
        }
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        return wait_process_or_remote_thread(proc_handle(slot), ms);
    }
    None
}

pub unsafe fn is_handle_signaled_nonblocking(h: ColeHandle) -> Option<bool> {
    if let Some(idx) = shm_sync_index(h) {
        let t = shm();
        let o = &(*t).sync_objs[idx];
        return Some(match o.kind.load(Ordering::Acquire) {
            SHM_SYNC_EVENT | SHM_SYNC_SEM => o.state.load(Ordering::Acquire) > 0,
            SHM_SYNC_MUTEX => {
                let cur = o.owner_tid.load(Ordering::Acquire);
                cur == 0 || cur == gettid()
            }
            _ => false,
        });
    }
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    if tag == HANDLE_TAG_PROC || (v & 0xFFFF_0000) == 0x7FFF_0000 || tag == HANDLE_TAG_MTHREAD || tag == HANDLE_TAG_RTHREAD {
        let r = wait_process_or_remote_thread(h, 0)?;
        return Some(r == WAIT_OBJECT_0);
    }
    None
}

// ===========================================================================
// Llamadas RPC Remotas hacia otro proceso Coletitas
// ===========================================================================

unsafe fn rpc_call(
    target_slot: usize,
    cmd: u32,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    in_data: Option<&[u8]>,
    out_data: Option<&mut [u8]>,
) -> Result<(u64, u64), u32> {
    let t = shm();
    if t.is_null() || target_slot == 0 || target_slot >= MAX_SHM_PROCS {
        return Err(ERROR_INVALID_HANDLE);
    }
    let p = &mut (*t).procs[target_slot];
    if refresh_proc_exit_status(target_slot) {
        return Err(ERROR_ACCESS_DENIED);
    }

    let wait_start = monotonic_ms();
    while p.ready_state.load(Ordering::Acquire) == 0 {
        if refresh_proc_exit_status(target_slot) || monotonic_ms().saturating_sub(wait_start) > 5000 {
            return Err(ERROR_ACCESS_DENIED);
        }
        let _ = futex_wait_shared(&p.ready_state, 0, 20);
    }

    while p
        .rpc_lock
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        let _ = futex_wait_shared(&p.rpc_lock, 1, 5);
    }

    p.rpc_cmd.store(cmd, Ordering::Release);
    p.rpc_caller_slot
        .store(current_proc_slot() as u32, Ordering::Release);
    p.rpc_arg0.store(arg0, Ordering::Release);
    p.rpc_arg1.store(arg1, Ordering::Release);
    p.rpc_arg2.store(arg2, Ordering::Release);
    p.rpc_arg3.store(arg3, Ordering::Release);
    if let Some(src) = in_data {
        let n = src.len().min(MAILBOX_DATA_SIZE);
        p.rpc_data[..n].copy_from_slice(&src[..n]);
    }
    p.rpc_state.store(1, Ordering::Release);
    futex_wake_shared(&p.rpc_state, 1);

    let call_start = monotonic_ms();
    loop {
        let st = p.rpc_state.load(Ordering::Acquire);
        if st == 2 {
            break;
        }
        if refresh_proc_exit_status(target_slot) || monotonic_ms().saturating_sub(call_start) > 5000 {
            p.rpc_state.store(0, Ordering::Release);
            p.rpc_lock.store(0, Ordering::Release);
            futex_wake_shared(&p.rpc_lock, 1);
            return Err(ERROR_ACCESS_DENIED);
        }
        let _ = futex_wait_shared(&p.rpc_state, 1, 20);
    }

    let err = p.rpc_err.load(Ordering::Acquire);
    let r0 = p.rpc_ret0.load(Ordering::Acquire);
    let r1 = p.rpc_ret1.load(Ordering::Acquire);
    if err == 0 {
        if let Some(dst) = out_data {
            let n = dst.len().min(MAILBOX_DATA_SIZE).min(r0 as usize);
            dst[..n].copy_from_slice(&p.rpc_data[..n]);
        }
    }
    p.rpc_state.store(0, Ordering::Release);
    p.rpc_lock.store(0, Ordering::Release);
    futex_wake_shared(&p.rpc_lock, 1);

    if err != 0 {
        Err(err)
    } else {
        Ok((r0, r1))
    }
}

unsafe fn rebase_fn_ptr_for_target(target_slot: usize, addr: u64) -> u64 {
    let t = shm();
    if t.is_null() || target_slot == 0 || target_slot >= MAX_SHM_PROCS {
        return addr;
    }
    let (my_base, my_end) = detect_self_ld_so_bounds();
    let target_base = (*t).procs[target_slot].ld_so_base.load(Ordering::Acquire);
    if my_base != 0 && target_base != 0 && addr >= my_base && addr < my_end {
        target_base + (addr - my_base)
    } else {
        addr
    }
}

pub unsafe fn remote_virtual_alloc(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> *mut c_void {
    let Some((slot, _pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return ptr::null_mut();
    };
    if is_self {
        return crate::gnu_bridge::gnu_k32_virtual_alloc(address, size, alloc_type, protect);
    }
    match rpc_call(
        slot,
        CMD_VIRTUAL_ALLOC,
        address as u64,
        size as u64,
        alloc_type as u64,
        protect as u64,
        None,
        None,
    ) {
        Ok((va, _)) => {
            set_last_error(ERROR_SUCCESS);
            va as *mut c_void
        }
        Err(e) => {
            set_last_error(e);
            ptr::null_mut()
        }
    }
}

pub unsafe fn remote_virtual_free(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    free_type: u32,
) -> i32 {
    let Some((slot, _pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        return crate::gnu_bridge::gnu_k32_virtual_free(address, size, free_type);
    }
    match rpc_call(
        slot,
        CMD_VIRTUAL_FREE,
        address as u64,
        size as u64,
        free_type as u64,
        0,
        None,
        None,
    ) {
        Ok((ok, _)) => {
            set_last_error(ERROR_SUCCESS);
            ok as i32
        }
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualFreeEx(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    free_type: u32,
) -> i32 {
    crate::log::cole_trace_api("VirtualFreeEx");
    remote_virtual_free(process, address, size, free_type)
}
}

pub unsafe fn remote_virtual_protect(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    let Some((slot, _pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        return crate::gnu_bridge::gnu_k32_virtual_protect(
            address as ColePtr,
            size,
            new_protect,
            old_protect,
        );
    }
    match rpc_call(
        slot,
        CMD_VIRTUAL_PROTECT,
        address as u64,
        size as u64,
        new_protect as u64,
        0,
        None,
        None,
    ) {
        Ok((ok, old)) => {
            if !old_protect.is_null() {
                *old_protect = old as u32;
            }
            set_last_error(ERROR_SUCCESS);
            ok as i32
        }
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

pub unsafe fn remote_virtual_query(
    process: ColeHandle,
    address: *const c_void,
    buffer: *mut c_void,
    length: usize,
) -> usize {
    let Some((slot, _pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        return crate::gnu_bridge::gnu_k32_virtual_query(
            address as ColePtr,
            buffer as *mut ColeMemoryBasicInformation,
            length,
        );
    }
    if buffer.is_null() || length < core::mem::size_of::<ColeMemoryBasicInformation>() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let out_slice = core::slice::from_raw_parts_mut(
        buffer as *mut u8,
        core::mem::size_of::<ColeMemoryBasicInformation>(),
    );
    match rpc_call(slot, CMD_VIRTUAL_QUERY, address as u64, 0, 0, 0, None, Some(out_slice)) {
        Ok((n, _)) => {
            set_last_error(ERROR_SUCCESS);
            n as usize
        }
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

pub unsafe fn remote_write_memory(
    process: ColeHandle,
    base: *mut c_void,
    buffer: *const c_void,
    size: usize,
    written_out: *mut usize,
) -> i32 {
    if buffer.is_null() || base.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if size == 0 {
        if !written_out.is_null() {
            *written_out = 0;
        }
        return 1;
    }
    let Some((slot, pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        let addr = base as usize;
        let page_start = addr & !0xFFFusize;
        let page_end = (addr + size + 0xFFF) & !0xFFFusize;
        let _ = mprotect(
            page_start as *mut c_void,
            page_end - page_start,
            PROT_READ | PROT_WRITE | PROT_EXEC,
        );
        memcpy(base, buffer, size);
        if !written_out.is_null() {
            *written_out = size;
        }
        set_last_error(ERROR_SUCCESS);
        return 1;
    }

    let mut done = 0usize;
    let src_bytes = core::slice::from_raw_parts(buffer as *const u8, size);
    let (my_base, my_end) = detect_self_ld_so_bounds();
    let target_base = if slot > 0 {
        (*shm()).procs[slot].ld_so_base.load(Ordering::Acquire)
    } else {
        0
    };

    while done < size {
        let chunk = (size - done).min(MAILBOX_DATA_SIZE);
        let mut temp = [0u8; 4096];
        let slice_to_send: &[u8] = if chunk <= 4096 && my_base != 0 && target_base != 0 && my_base != target_base {
            temp[..chunk].copy_from_slice(&src_bytes[done..done + chunk]);
            let mut off = 0usize;
            while off + 8 <= chunk {
                let v = u64::from_le_bytes([
                    temp[off],
                    temp[off + 1],
                    temp[off + 2],
                    temp[off + 3],
                    temp[off + 4],
                    temp[off + 5],
                    temp[off + 6],
                    temp[off + 7],
                ]);
                if v >= my_base && v < my_end {
                    let rebased = target_base + (v - my_base);
                    temp[off..off + 8].copy_from_slice(&rebased.to_le_bytes());
                }
                off += 8;
            }
            &temp[..chunk]
        } else {
            &src_bytes[done..done + chunk]
        };

        if slot > 0 {
            match rpc_call(
                slot,
                CMD_WRITE_MEM,
                (base as usize + done) as u64,
                chunk as u64,
                0,
                0,
                Some(slice_to_send),
                None,
            ) {
                Ok((w, _)) if w > 0 => {
                    done += w as usize;
                    continue;
                }
                _ => {}
            }
        }
        let local_iov = IoVec {
            iov_base: slice_to_send.as_ptr() as *mut c_void,
            iov_len: chunk,
        };
        let remote_iov = IoVec {
            iov_base: (base as usize + done) as *mut c_void,
            iov_len: chunk,
        };
        let n = syscall(
            SYS_PROCESS_VM_WRITEV,
            pid,
            &local_iov as *const IoVec,
            1usize,
            &remote_iov as *const IoVec,
            1usize,
            0usize,
        );
        if n <= 0 {
            set_last_error(ERROR_ACCESS_DENIED);
            return 0;
        }
        done += n as usize;
    }
    if !written_out.is_null() {
        *written_out = done;
    }
    set_last_error(ERROR_SUCCESS);
    1
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WriteProcessMemory(
    process: ColeHandle,
    base: *mut c_void,
    buffer: *const c_void,
    size: usize,
    written_out: *mut usize,
) -> i32 {
    crate::log::cole_trace_api("WriteProcessMemory");
    remote_write_memory(process, base, buffer, size, written_out)
}
}

pub unsafe fn remote_read_memory(
    process: ColeHandle,
    base: *const c_void,
    buffer: *mut c_void,
    size: usize,
    read_out: *mut usize,
) -> i32 {
    if buffer.is_null() || base.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if size == 0 {
        if !read_out.is_null() {
            *read_out = 0;
        }
        return 1;
    }
    let Some((slot, pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        memcpy(buffer, base, size);
        if !read_out.is_null() {
            *read_out = size;
        }
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    let mut done = 0usize;
    let dst_bytes = core::slice::from_raw_parts_mut(buffer as *mut u8, size);
    while done < size {
        let chunk = (size - done).min(MAILBOX_DATA_SIZE);
        if slot > 0 {
            if let Ok((r, _)) = rpc_call(
                slot,
                CMD_READ_MEM,
                (base as usize + done) as u64,
                chunk as u64,
                0,
                0,
                None,
                Some(&mut dst_bytes[done..done + chunk]),
            ) {
                if r > 0 {
                    done += r as usize;
                    continue;
                }
            }
        }
        let local_iov = IoVec {
            iov_base: dst_bytes[done..].as_mut_ptr() as *mut c_void,
            iov_len: chunk,
        };
        let remote_iov = IoVec {
            iov_base: (base as usize + done) as *mut c_void,
            iov_len: chunk,
        };
        let n = syscall(
            SYS_PROCESS_VM_READV,
            pid,
            &local_iov as *const IoVec,
            1usize,
            &remote_iov as *const IoVec,
            1usize,
            0usize,
        );
        if n <= 0 {
            set_last_error(ERROR_PARTIAL_COPY);
            return 0;
        }
        done += n as usize;
    }
    if !read_out.is_null() {
        *read_out = done;
    }
    set_last_error(ERROR_SUCCESS);
    1
}

pub unsafe fn create_remote_thread_ipc(
    process: ColeHandle,
    sec: *mut c_void,
    stack_size: usize,
    start_addr: usize,
    param: *mut c_void,
    flags: u32,
    tid_out: *mut u32,
) -> ColeHandle {
    let Some((slot, _pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return ptr::null_mut();
    };
    if is_self {
        return crate::cole_sync::CreateThread(sec, stack_size, start_addr, param, flags, tid_out);
    }
    let t = shm();
    if t.is_null() || slot == 0 {
        set_last_error(ERROR_ACCESS_DENIED);
        return ptr::null_mut();
    }
    let mut rslot = 0usize;
    {
        let Some(guard) = ShmLockGuard::acquire() else {
            set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return ptr::null_mut();
        };
        let tbl = guard.table;
        for i in 1..MAX_SHM_RTHREADS {
            if (*tbl).rthreads[i].used.load(Ordering::Acquire) == 0 {
                (*tbl).rthreads[i].used.store(1, Ordering::Release);
                (*tbl).rthreads[i]
                    .target_proc_slot
                    .store(slot as u32, Ordering::Release);
                (*tbl).rthreads[i].linux_tid.store(0, Ordering::Release);
                (*tbl).rthreads[i].state.store(0, Ordering::Release);
                (*tbl).rthreads[i]
                    .exit_code
                    .store(STILL_ACTIVE, Ordering::Release);
                rslot = i;
                break;
            }
        }
    }
    if rslot == 0 {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    }

    let rebased_start = rebase_fn_ptr_for_target(slot, start_addr as u64);
    let rebased_param = rebase_fn_ptr_for_target(slot, param as u64);

    match rpc_call(
        slot,
        CMD_CREATE_REMOTE_THREAD,
        rebased_start,
        rebased_param,
        rslot as u64,
        flags as u64,
        None,
        None,
    ) {
        Ok((_, tid)) => {
            if !tid_out.is_null() {
                *tid_out = tid as u32;
            }
            set_last_error(ERROR_SUCCESS);
            rthread_handle(rslot)
        }
        Err(e) => {
            (*t).rthreads[rslot].used.store(0, Ordering::Release);
            set_last_error(e);
            ptr::null_mut()
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateRemoteThread(
    process: ColeHandle,
    sec: *mut c_void,
    stack_size: usize,
    start_addr: usize,
    param: *mut c_void,
    flags: u32,
    tid_out: *mut u32,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateRemoteThread");
    create_remote_thread_ipc(process, sec, stack_size, start_addr, param, flags, tid_out)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateRemoteThreadEx(
    process: ColeHandle,
    sec: *mut c_void,
    stack_size: usize,
    start_addr: usize,
    param: *mut c_void,
    flags: u32,
    _attr_list: *mut c_void,
    tid_out: *mut u32,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateRemoteThreadEx");
    create_remote_thread_ipc(process, sec, stack_size, start_addr, param, flags, tid_out)
}
}

pub unsafe fn resume_remote_or_main_thread(h: ColeHandle) -> Option<u32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        if slot == 0 || slot >= MAX_SHM_PROCS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(0xFFFF_FFFF);
        }
        let p = &(*t).procs[slot];
        let prev = p.main_suspend_count.load(Ordering::Acquire);
        if prev <= 0 {
            return Some(0);
        }
        let left = p.main_suspend_count.fetch_sub(1, Ordering::AcqRel) - 1;
        if left <= 0 {
            p.main_suspend_count.store(0, Ordering::Release);
            futex_wake_shared(&p.main_suspend_count, i32::MAX);
        }
        return Some(prev as u32);
    }
    if tag == HANDLE_TAG_RTHREAD {
        let rslot = v & HANDLE_INDEX_MASK;
        if rslot == 0 || rslot >= MAX_SHM_RTHREADS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(0xFFFF_FFFF);
        }
        let rt = &(*t).rthreads[rslot];
        let prev = rt.suspend_count.load(Ordering::Acquire);
        if prev <= 0 {
            return Some(0);
        }
        let left = rt.suspend_count.fetch_sub(1, Ordering::AcqRel) - 1;
        if left <= 0 {
            rt.suspend_count.store(0, Ordering::Release);
            futex_wake_shared(&rt.suspend_count, i32::MAX);
        }
        return Some(prev as u32);
    }
    None
}

pub unsafe fn suspend_remote_or_main_thread(h: ColeHandle) -> Option<u32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        if slot == 0 || slot >= MAX_SHM_PROCS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(0xFFFF_FFFF);
        }
        let prev = (*t).procs[slot].main_suspend_count.fetch_add(1, Ordering::AcqRel);
        return Some(prev.max(0) as u32);
    }
    if tag == HANDLE_TAG_RTHREAD {
        let rslot = v & HANDLE_INDEX_MASK;
        if rslot == 0 || rslot >= MAX_SHM_RTHREADS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(0xFFFF_FFFF);
        }
        let prev = (*t).rthreads[rslot].suspend_count.fetch_add(1, Ordering::AcqRel);
        return Some(prev.max(0) as u32);
    }
    None
}

pub unsafe fn get_remote_thread_context(h: ColeHandle, ctx: *mut ContextX64) -> Option<i32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() || ctx.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        if slot > 0 && slot < MAX_SHM_PROCS {
            *ctx = (*t).procs[slot].main_ctx;
            return Some(1);
        }
    }
    None
}

pub unsafe fn set_remote_thread_context(h: ColeHandle, ctx: *const ContextX64) -> Option<i32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() || ctx.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        if slot > 0 && slot < MAX_SHM_PROCS {
            let p = &mut (*t).procs[slot];
            let mut copy = *ctx;
            copy.rip = rebase_fn_ptr_for_target(slot, copy.rip);
            p.main_ctx = copy;
            p.main_ctx_modified.store(1, Ordering::Release);
            return Some(1);
        }
    }
    None
}

pub unsafe fn get_exit_code_process_ipc(h: ColeHandle, code: *mut u32) -> i32 {
    if code.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some((slot, pid, is_self)) = resolve_proc_slot_from_handle(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        *code = STILL_ACTIVE;
        return 1;
    }
    if slot > 0 {
        if refresh_proc_exit_status(slot) {
            *code = (*shm()).procs[slot].exit_code.load(Ordering::Acquire);
        } else {
            *code = STILL_ACTIVE;
        }
        return 1;
    }
    if kill(pid, 0) == 0 {
        *code = STILL_ACTIVE;
    } else {
        *code = 0;
    }
    1
}

pub unsafe fn get_exit_code_thread_ipc(h: ColeHandle, code: *mut u32) -> Option<i32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_RTHREAD {
        let rslot = v & HANDLE_INDEX_MASK;
        if rslot == 0 || rslot >= MAX_SHM_RTHREADS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(0);
        }
        let rt = &(*t).rthreads[rslot];
        if rt.state.load(Ordering::Acquire) == 0 {
            *code = STILL_ACTIVE;
        } else {
            *code = rt.exit_code.load(Ordering::Acquire);
        }
        return Some(1);
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        return Some(get_exit_code_process_ipc(proc_handle(slot), code));
    }
    None
}

pub unsafe fn get_thread_id_ipc(h: ColeHandle) -> Option<u32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_RTHREAD {
        let rslot = v & HANDLE_INDEX_MASK;
        if rslot > 0 && rslot < MAX_SHM_RTHREADS {
            return Some((*t).rthreads[rslot].linux_tid.load(Ordering::Acquire) as u32);
        }
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        if slot > 0 && slot < MAX_SHM_PROCS {
            return Some((*t).procs[slot].main_tid.load(Ordering::Acquire) as u32);
        }
    }
    None
}

pub unsafe fn shared_runtime_dir_bytes() -> &'static [u8] {
    let t = shm();
    if t.is_null() {
        return b"";
    }
    let tbl = &*t;
    if tbl.shared_runtime_dir[0] == 0 {
        return b"";
    }
    let len = strlen(tbl.shared_runtime_dir.as_ptr()).min(511);
    &tbl.shared_runtime_dir[..len]
}

pub unsafe fn close_ipc_handle(h: ColeHandle) -> bool {
    if let Some(idx) = shm_sync_index(h) {
        let t = shm();
        let o = &mut (*t).sync_objs[idx];
        if o.ref_count.fetch_sub(1, Ordering::AcqRel) <= 1 {
            let _g = ShmLockGuard::acquire();
            o.kind.store(SHM_SYNC_FREE, Ordering::Release);
            o.name.fill(0);
        }
        return true;
    }
    if let Some(idx) = shm_fmap_index(h) {
        let t = shm();
        let m = &mut (*t).file_maps[idx];
        if m.ref_count.fetch_sub(1, Ordering::AcqRel) <= 1 {
            let _g = ShmLockGuard::acquire();
            if m.is_shm_backing.load(Ordering::Acquire) != 0 && m.backing_path[0] != 0 {
                let _ = unlink(m.backing_path.as_ptr());
            }
            m.kind.store(SHM_FMAP_FREE, Ordering::Release);
            m.name.fill(0);
        }
        return true;
    }
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    if tag == HANDLE_TAG_PROC || tag == HANDLE_TAG_MTHREAD || tag == HANDLE_TAG_RTHREAD {
        return true;
    }
    false
}

pub unsafe fn duplicate_ipc_handle(src: ColeHandle, close_source: bool) -> Option<ColeHandle> {
    if (src as isize) == -1 {
        return Some(proc_handle(current_proc_slot()));
    }
    if let Some(idx) = shm_sync_index(src) {
        let t = shm();
        (*t).sync_objs[idx].last_opener_pid.store(getpid(), Ordering::Release);
        (*t).sync_objs[idx].ref_count.fetch_add(1, Ordering::AcqRel);
        if close_source {
            let _ = close_ipc_handle(src);
        }
        return Some(src);
    }
    if let Some(idx) = shm_fmap_index(src) {
        let t = shm();
        (*t).file_maps[idx].last_opener_pid.store(getpid(), Ordering::Release);
        (*t).file_maps[idx].ref_count.fetch_add(1, Ordering::AcqRel);
        if close_source {
            let _ = close_ipc_handle(src);
        }
        return Some(src);
    }
    let v = src as usize;
    let tag = v & HANDLE_TAG_MASK;
    if tag == HANDLE_TAG_PROC || tag == HANDLE_TAG_MTHREAD || tag == HANDLE_TAG_RTHREAD {
        return Some(src);
    }
    None
}

// ===========================================================================
// 5. Implementación Real de `CreateProcessW` y `CreateProcessA`
// ===========================================================================

