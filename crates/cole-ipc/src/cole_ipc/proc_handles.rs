unsafe fn parse_command_line_tokens(
    cmd: &[u8],
    storage: &mut [[u8; 512]; 60],
) -> usize {
    let mut count = 0usize;
    let mut i = 0usize;
    let n = cmd.iter().position(|&b| b == 0).unwrap_or(cmd.len());
    while i < n && count < storage.len() {
        while i < n && (cmd[i] == b' ' || cmd[i] == b'\t' || cmd[i] == b'\r' || cmd[i] == b'\n') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let dst = &mut storage[count];
        dst.fill(0);
        let mut o = 0usize;
        let mut in_quotes = false;
        while i < n {
            let c = cmd[i];
            if c == b'"' {
                in_quotes = !in_quotes;
                i += 1;
                continue;
            }
            if !in_quotes && (c == b' ' || c == b'\t' || c == b'\r' || c == b'\n') {
                break;
            }
            if o + 1 < dst.len() {
                dst[o] = c;
                o += 1;
            }
            i += 1;
        }
        dst[o] = 0;
        count += 1;
    }
    count
}

unsafe fn find_sys_ld_and_interp(sys_ld_out: &mut [u8; 512], interp_out: &mut [u8; 512]) -> bool {
    sys_ld_out.fill(0);
    interp_out.fill(0);

    let mut info = DlInfo {
        dli_fname: ptr::null(),
        dli_fbase: ptr::null_mut(),
        dli_sname: ptr::null(),
        dli_saddr: ptr::null_mut(),
    };
    let abs_interp = crate::gnu_bridge::cole_interp_abs_path_bytes();
    if !abs_interp.is_empty() {
        let n = abs_interp.len().min(510);
        interp_out[..n].copy_from_slice(&abs_interp[..n]);
        interp_out[n] = 0;
    }
    if interp_out[0] == 0 {
        let t = shm();
        if !t.is_null() {
            let tbl = &*t;
            if tbl.shared_interp_path[0] != 0 {
                let n = strlen(tbl.shared_interp_path.as_ptr()).min(510);
                interp_out[..n].copy_from_slice(&tbl.shared_interp_path[..n]);
                interp_out[n] = 0;
            }
        }
    }
    if interp_out[0] == 0 && dladdr(create_process_w_ipc as *const c_void, &mut info) != 0 && !info.dli_fname.is_null() && *info.dli_fname != 0 {
        if realpath(info.dli_fname, interp_out.as_mut_ptr()).is_null() {
            let len = strlen(info.dli_fname).min(510);
            interp_out[..len].copy_from_slice(core::slice::from_raw_parts(info.dli_fname, len));
            interp_out[len] = 0;
        }
    }
    if interp_out[0] == 0 {
        for cand in [
            b"./dist/ld-gnu-coledll.so\0".as_slice(),
            b"./ld-gnu-coledll.so\0".as_slice(),
            b"/usr/lib/coletitas/ld-gnu-coledll.so\0".as_slice(),
        ] {
            let mut st = [0u8; 144];
            if stat(cand.as_ptr(), st.as_mut_ptr()) == 0 {
                if realpath(cand.as_ptr(), interp_out.as_mut_ptr()).is_null() {
                    interp_out[..cand.len()].copy_from_slice(cand);
                }
                break;
            }
        }
    }
    for ld in [
        b"/lib64/ld-linux-x86-64.so.2\0".as_slice(),
        b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2\0".as_slice(),
        b"/usr/lib64/ld-linux-x86-64.so.2\0".as_slice(),
    ] {
        let mut st = [0u8; 144];
        if stat(ld.as_ptr(), st.as_mut_ptr()) == 0 {
            sys_ld_out[..ld.len()].copy_from_slice(ld);
            break;
        }
    }
    interp_out[0] != 0
}

pub unsafe fn create_process_w_ipc(
    app: *const u16,
    cmd: *mut u16,
    _pa: *mut c_void,
    _ta: *mut c_void,
    inherit_handles: i32,
    flags: u32,
    _env: *mut c_void,
    cwd: *const u16,
    si: *mut crate::cole_sys::StartupInfoW,
    pi: *mut crate::cole_sys::ProcessInformation,
) -> i32 {
    init_process_ipc();
    if !pi.is_null() {
        ptr::write_bytes(pi as *mut u8, 0, core::mem::size_of::<crate::cole_sys::ProcessInformation>());
    }

    let mut cmd_utf8 = [0u8; 4096];
    if !cmd.is_null() {
        let mut i = 0usize;
        let mut o = 0usize;
        while o + 4 < cmd_utf8.len() {
            let w = *cmd.add(i);
            if w == 0 {
                break;
            }
            if w < 0x80 {
                cmd_utf8[o] = w as u8;
                o += 1;
            } else if w < 0x800 {
                cmd_utf8[o] = 0xC0 | (w >> 6) as u8;
                cmd_utf8[o + 1] = 0x80 | (w & 0x3F) as u8;
                o += 2;
            } else {
                cmd_utf8[o] = 0xE0 | (w >> 12) as u8;
                cmd_utf8[o + 1] = 0x80 | ((w >> 6) & 0x3F) as u8;
                cmd_utf8[o + 2] = 0x80 | (w & 0x3F) as u8;
                o += 3;
            }
            i += 1;
        }
        cmd_utf8[o] = 0;
    }

    let mut tokens = [[0u8; 512]; 60];
    let tok_count = parse_command_line_tokens(&cmd_utf8, &mut tokens);

    let mut unix_cwd = [0u8; 1024];
    let has_custom_cwd = !cwd.is_null() && *cwd != 0 && crate::cole_fs::utf16_to_unix(cwd, &mut unix_cwd);

    let mut raw_exe_unix = [0u8; 1024];
    if !app.is_null() && *app != 0 {
        let _ = crate::cole_fs::utf16_to_unix(app, &mut raw_exe_unix);
    } else if tok_count > 0 {
        let _ = crate::cole_fs::ansi_to_unix(tokens[0].as_ptr(), &mut raw_exe_unix);
    } else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    let mut resolved_exe = [0u8; 1024];
    let check_exe_candidate = |cand: *const u8, out: &mut [u8; 1024]| -> bool {
        let fd = open(cand, O_RDONLY | O_CLOEXEC, 0);
        if fd >= 0 {
            let mut mz = [0u8; 2];
            let r = read(fd, mz.as_mut_ptr(), 2);
            let _ = close(fd);
            if r == 2 && mz[0] == b'M' && mz[1] == b'Z' {
                if realpath(cand, out.as_mut_ptr()).is_null() {
                    let l = strlen(cand).min(1022);
                    out[..l].copy_from_slice(core::slice::from_raw_parts(cand, l));
                    out[l] = 0;
                }
                return true;
            }
        }
        false
    };

    let mut found_exe = check_exe_candidate(raw_exe_unix.as_ptr(), &mut resolved_exe);
    if !found_exe && has_custom_cwd && raw_exe_unix[0] != b'/' {
        let mut joined = [0u8; 1024];
        let clen = strlen(unix_cwd.as_ptr()).min(500);
        let rlen = strlen(raw_exe_unix.as_ptr()).min(500);
        joined[..clen].copy_from_slice(&unix_cwd[..clen]);
        let mut p = clen;
        if p > 0 && joined[p - 1] != b'/' {
            joined[p] = b'/';
            p += 1;
        }
        joined[p..p + rlen].copy_from_slice(&raw_exe_unix[..rlen]);
        joined[p + rlen] = 0;
        let _ = crate::cole_fs::ansi_to_unix(joined.as_ptr(), &mut raw_exe_unix);
        found_exe = check_exe_candidate(raw_exe_unix.as_ptr(), &mut resolved_exe);
    }

    if !found_exe {
        crate::log::cole_trace_path("CreateProcessW (no encontrado)", raw_exe_unix.as_ptr(), false, 2);
        set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    crate::log::cole_trace_path("CreateProcessW -> lanzando PE", resolved_exe.as_ptr(), true, 0);

    let mut sys_ld = [0u8; 512];
    let mut interp = [0u8; 512];
    if !find_sys_ld_and_interp(&mut sys_ld, &mut interp) {
        set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }

    let Some(child_slot) = find_or_alloc_proc_slot_for_pid(-1) else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    };
    let t = shm();
    let pslot = &mut (*t).procs[child_slot];
    pslot.parent_pid.store(getpid(), Ordering::Release);
    pslot.ready_state.store(0, Ordering::Release);
    pslot.exited.store(0, Ordering::Release);
    pslot.exit_code.store(STILL_ACTIVE, Ordering::Release);
    pslot
        .main_suspend_count
        .store(if (flags & CREATE_SUSPENDED) != 0 { 1 } else { 0 }, Ordering::Release);

    let arg_start = if !app.is_null() && *app != 0 && tok_count > 0 {
        let t0 = &tokens[0];
        let t0_len = strlen(t0.as_ptr());
        let t0_slice = &t0[..t0_len];
        let looks_like_exe = t0_slice.windows(4).any(|w| w.eq_ignore_ascii_case(b".exe"))
            || t0_slice.contains(&b'\\')
            || t0_slice.contains(&b'/');
        if looks_like_exe { 1 } else { 0 }
    } else {
        1
    };

    let pid = fork();
    if pid < 0 {
        pslot.used.store(0, Ordering::Release);
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }

    if pid == 0 {
        // --- PROCESO HIJO ---
        let cpid = getpid();
        pslot.pid.store(cpid, Ordering::Release);
        pslot.main_tid.store(cpid, Ordering::Release);

        if has_custom_cwd && unix_cwd[0] != 0 {
            let _ = chdir(unix_cwd.as_ptr());
        }

        if inherit_handles != 0 && !si.is_null() && ((*si).flags & STARTF_USESTDHANDLES) != 0 {
            if let Some(fd_in) = crate::cole_fs::handle_fd((*si).std_input) {
                if fd_in >= 0 && fd_in != 0 {
                    let _ = dup2(fd_in, 0);
                }
            }
            if let Some(fd_out) = crate::cole_fs::handle_fd((*si).std_output) {
                if fd_out >= 0 && fd_out != 1 {
                    let _ = dup2(fd_out, 1);
                }
            }
            if let Some(fd_err) = crate::cole_fs::handle_fd((*si).std_error) {
                if fd_err >= 0 && fd_err != 2 {
                    let _ = dup2(fd_err, 2);
                }
            }
        }

        let mut slot_env = [0u8; 32];
        let pfx = b"COLE_PROC_SLOT=";
        slot_env[..pfx.len()].copy_from_slice(pfx);
        let mut sp = pfx.len();
        let mut v = child_slot;
        let mut digs = [0u8; 12];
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
            slot_env[sp] = digs[d];
            sp += 1;
        }
        slot_env[sp] = 0;

        let susp_env: &[u8] = if (flags & CREATE_SUSPENDED) != 0 {
            b"COLE_START_SUSPENDED=1\0"
        } else {
            b"COLE_START_SUSPENDED=0\0"
        };

        let mut new_envp: [*const u8; 256] = [ptr::null(); 256];
        let mut ei = 0usize;
        let base_env = {
            let ce = crate::gnu_bridge::crt_environ();
            if !ce.is_null() { ce } else { environ }
        };
        if !base_env.is_null() {
            let mut cur = base_env;
            while !(*cur).is_null() && ei < 250 {
                let s = *cur;
                let is_cole_slot = strlen(s) >= 15
                    && core::slice::from_raw_parts(s, 15) == b"COLE_PROC_SLOT=";
                let is_cole_susp = strlen(s) >= 21
                    && core::slice::from_raw_parts(s, 21) == b"COLE_START_SUSPENDED=";
                if !is_cole_slot && !is_cole_susp {
                    new_envp[ei] = s;
                    ei += 1;
                }
                cur = cur.add(1);
            }
        }
        new_envp[ei] = slot_env.as_ptr();
        ei += 1;
        new_envp[ei] = susp_env.as_ptr();
        ei += 1;
        new_envp[ei] = ptr::null();

        let mut new_argv: [*const u8; 64] = [ptr::null(); 64];
        let mut ai = 0usize;
        if sys_ld[0] != 0 {
            new_argv[ai] = sys_ld.as_ptr();
            ai += 1;
        }
        new_argv[ai] = interp.as_ptr();
        ai += 1;
        new_argv[ai] = resolved_exe.as_ptr();
        ai += 1;
        for k in arg_start..tok_count {
            if ai + 1 >= new_argv.len() {
                break;
            }
            new_argv[ai] = tokens[k].as_ptr();
            ai += 1;
        }
        new_argv[ai] = ptr::null();

        if sys_ld[0] != 0 {
            let _ = execve(sys_ld.as_ptr(), new_argv.as_ptr(), new_envp.as_ptr());
        }
        let _ = execve(interp.as_ptr(), new_argv.as_ptr().add(1), new_envp.as_ptr());
        _exit(127);
    }

    // --- PROCESO PADRE ---
    pslot.pid.store(pid, Ordering::Release);
    pslot.main_tid.store(pid, Ordering::Release);

    let start_wait = monotonic_ms();
    while pslot.ready_state.load(Ordering::Acquire) == 0 {
        if refresh_proc_exit_status(child_slot) || monotonic_ms().saturating_sub(start_wait) > 5000 {
            break;
        }
        let _ = futex_wait_shared(&pslot.ready_state, 0, 20);
    }

    if !pi.is_null() {
        (*pi).process = proc_handle(child_slot);
        (*pi).thread = mthread_handle(child_slot);
        (*pi).process_id = pid as u32;
        (*pi).thread_id = pid as u32;
    }
    set_last_error(ERROR_SUCCESS);
    1
}

pub unsafe fn create_process_a_ipc(
    app: *const u8,
    cmd: *mut u8,
    pa: *mut c_void,
    ta: *mut c_void,
    inherit_handles: i32,
    flags: u32,
    env: *mut c_void,
    cwd: *const u8,
    si: *mut c_void,
    pi: *mut crate::cole_sys::ProcessInformation,
) -> i32 {
    let mut wapp = [0u16; 1024];
    let mut wcmd = [0u16; 4096];
    let mut wcwd = [0u16; 1024];

    if !app.is_null() {
        let mut i = 0usize;
        while i + 1 < wapp.len() && *app.add(i) != 0 {
            wapp[i] = *app.add(i) as u16;
            i += 1;
        }
        wapp[i] = 0;
    }
    if !cmd.is_null() {
        let mut i = 0usize;
        while i + 1 < wcmd.len() && *cmd.add(i) != 0 {
            wcmd[i] = *cmd.add(i) as u16;
            i += 1;
        }
        wcmd[i] = 0;
    }
    if !cwd.is_null() {
        let mut i = 0usize;
        while i + 1 < wcwd.len() && *cwd.add(i) != 0 {
            wcwd[i] = *cwd.add(i) as u16;
            i += 1;
        }
        wcwd[i] = 0;
    }

    create_process_w_ipc(
        if app.is_null() { ptr::null() } else { wapp.as_ptr() },
        if cmd.is_null() { ptr::null_mut() } else { wcmd.as_mut_ptr() },
        pa,
        ta,
        inherit_handles,
        flags,
        env,
        if cwd.is_null() { ptr::null() } else { wcwd.as_ptr() },
        si as *mut crate::cole_sys::StartupInfoW,
        pi,
    )
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateProcessA(
    app: *const u8,
    cmd: *mut u8,
    pa: *mut c_void,
    ta: *mut c_void,
    inherit: i32,
    flags: u32,
    env: *mut c_void,
    cwd: *const u8,
    si: *mut c_void,
    pi: *mut crate::cole_sys::ProcessInformation,
) -> i32 {
    crate::log::cole_trace_api("CreateProcessA");
    create_process_a_ipc(app, cmd, pa, ta, inherit, flags, env, cwd, si, pi)
}
}

// ===========================================================================
// 6. Toolhelp32: Enumeración de Procesos y Módulos (`Process32*` / `Module32*`)
// ===========================================================================

#[repr(C)]
pub struct ProcessEntry32W {
    pub dw_size: u32,
    pub cnt_usage: u32,
    pub th32_process_id: u32,
    pub th32_default_heap_id: usize,
    pub th32_module_id: u32,
    pub cnt_threads: u32,
    pub th32_parent_process_id: u32,
    pub pc_pri_class_base: i32,
    pub dw_flags: u32,
    pub sz_exe_file: [u16; 260],
}

#[repr(C)]
pub struct ProcessEntry32A {
    pub dw_size: u32,
    pub cnt_usage: u32,
    pub th32_process_id: u32,
    pub th32_default_heap_id: usize,
    pub th32_module_id: u32,
    pub cnt_threads: u32,
    pub th32_parent_process_id: u32,
    pub pc_pri_class_base: i32,
    pub dw_flags: u32,
    pub sz_exe_file: [u8; 260],
}

#[repr(C)]
pub struct ModuleEntry32W {
    pub dw_size: u32,
    pub th32_module_id: u32,
    pub th32_process_id: u32,
    pub glbl_cnt_usage: u32,
    pub proccnt_usage: u32,
    pub mod_base_addr: *mut u8,
    pub mod_base_size: u32,
    pub h_module: ColeHandle,
    pub sz_module: [u16; 256],
    pub sz_exe_path: [u16; 260],
}

#[repr(C)]
pub struct ModuleEntry32A {
    pub dw_size: u32,
    pub th32_module_id: u32,
    pub th32_process_id: u32,
    pub glbl_cnt_usage: u32,
    pub proccnt_usage: u32,
    pub mod_base_addr: *mut u8,
    pub mod_base_size: u32,
    pub h_module: ColeHandle,
    pub sz_module: [u8; 256],
    pub sz_exe_path: [u8; 260],
}

static SNAP_PROC_POS: AtomicUsize = AtomicUsize::new(0);
static SNAP_MOD_POS: AtomicUsize = AtomicUsize::new(0);

unsafe fn fill_proc_entry_from_slot(slot: usize, pe: *mut ProcessEntry32W) -> bool {
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_PROCS || pe.is_null() {
        return false;
    }
    let p = &(*t).procs[slot];
    let pid = p.pid.load(Ordering::Acquire);
    if p.used.load(Ordering::Acquire) == 0 || pid <= 0 || !is_pid_alive(pid) {
        return false;
    }
    ptr::write_bytes(pe as *mut u8, 0, core::mem::size_of::<ProcessEntry32W>());
    (*pe).dw_size = core::mem::size_of::<ProcessEntry32W>() as u32;
    (*pe).th32_process_id = pid as u32;
    (*pe).th32_parent_process_id = p.parent_pid.load(Ordering::Acquire).max(1) as u32;
    (*pe).cnt_threads = 1;
    (*pe).pc_pri_class_base = 8;

    let path = &p.exe_win_path;
    let plen = path.iter().position(|&b| b == 0).unwrap_or(0);
    let leaf_start = path[..plen]
        .iter()
        .rposition(|&c| c == b'\\' || c == b'/')
        .map(|i| i + 1)
        .unwrap_or(0);
    let leaf = if plen > leaf_start {
        &path[leaf_start..plen]
    } else {
        b"app.exe"
    };
    let n = leaf.len().min(259);
    for i in 0..n {
        (*pe).sz_exe_file[i] = leaf[i] as u16;
    }
    (*pe).sz_exe_file[n] = 0;
    true
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Process32FirstW(_snap: ColeHandle, pe: *mut ProcessEntry32W) -> i32 {
    crate::log::cole_trace_api("Process32FirstW");
    init_process_ipc();
    SNAP_PROC_POS.store(1, Ordering::Release);
    Process32NextW(_snap, pe)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Process32NextW(_snap: ColeHandle, pe: *mut ProcessEntry32W) -> i32 {
    crate::log::cole_trace_api("Process32NextW");
    if pe.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    loop {
        let cur = SNAP_PROC_POS.fetch_add(1, Ordering::AcqRel);
        if cur == 0 || cur >= MAX_SHM_PROCS {
            set_last_error(ERROR_NO_MORE_FILES);
            return 0;
        }
        if fill_proc_entry_from_slot(cur, pe) {
            return 1;
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Process32First(snap: ColeHandle, pe: *mut ProcessEntry32A) -> i32 {
    crate::log::cole_trace_api("Process32First");
    init_process_ipc();
    SNAP_PROC_POS.store(1, Ordering::Release);
    Process32Next(snap, pe)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Process32Next(snap: ColeHandle, pe: *mut ProcessEntry32A) -> i32 {
    crate::log::cole_trace_api("Process32Next");
    if pe.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut pew = core::mem::zeroed::<ProcessEntry32W>();
    if Process32NextW(snap, &mut pew) == 0 {
        return 0;
    }
    ptr::write_bytes(pe as *mut u8, 0, core::mem::size_of::<ProcessEntry32A>());
    (*pe).dw_size = core::mem::size_of::<ProcessEntry32A>() as u32;
    (*pe).th32_process_id = pew.th32_process_id;
    (*pe).th32_parent_process_id = pew.th32_parent_process_id;
    (*pe).cnt_threads = pew.cnt_threads;
    (*pe).pc_pri_class_base = pew.pc_pri_class_base;
    for i in 0..259 {
        let w = pew.sz_exe_file[i];
        if w == 0 {
            break;
        }
        (*pe).sz_exe_file[i] = w as u8;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Module32FirstW(_snap: ColeHandle, me: *mut ModuleEntry32W) -> i32 {
    crate::log::cole_trace_api("Module32FirstW");
    SNAP_MOD_POS.store(0, Ordering::Release);
    Module32NextW(_snap, me)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Module32NextW(_snap: ColeHandle, me: *mut ModuleEntry32W) -> i32 {
    crate::log::cole_trace_api("Module32NextW");
    if me.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let idx = SNAP_MOD_POS.fetch_add(1, Ordering::AcqRel);
    let count = *crate::pe_loader::LDR_POOL_USED.get();
    if idx >= count {
        set_last_error(ERROR_NO_MORE_FILES);
        return 0;
    }
    let entry = &(*crate::pe_loader::LDR_ENTRIES_POOL.get())[idx];
    if entry.DllBase.is_null() {
        set_last_error(ERROR_NO_MORE_FILES);
        return 0;
    }
    ptr::write_bytes(me as *mut u8, 0, core::mem::size_of::<ModuleEntry32W>());
    (*me).dw_size = core::mem::size_of::<ModuleEntry32W>() as u32;
    (*me).th32_module_id = 1;
    (*me).th32_process_id = getpid() as u32;
    (*me).glbl_cnt_usage = 1;
    (*me).proccnt_usage = 1;
    (*me).mod_base_addr = entry.DllBase as *mut u8;
    (*me).mod_base_size = entry.SizeOfImage.max(0x1000);
    (*me).h_module = entry.DllBase;

    let me_ref = &mut *me;
    let bslice = entry.BaseDllName.as_slice();
    let bn = bslice.len().min(255);
    me_ref.sz_module[..bn].copy_from_slice(&bslice[..bn]);
    me_ref.sz_module[bn] = 0;

    let fslice = entry.FullDllName.as_slice();
    let fn_len = fslice.len().min(259);
    me_ref.sz_exe_path[..fn_len].copy_from_slice(&fslice[..fn_len]);
    me_ref.sz_exe_path[fn_len] = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Module32First(snap: ColeHandle, me: *mut ModuleEntry32A) -> i32 {
    crate::log::cole_trace_api("Module32First");
    SNAP_MOD_POS.store(0, Ordering::Release);
    Module32Next(snap, me)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Module32Next(snap: ColeHandle, me: *mut ModuleEntry32A) -> i32 {
    crate::log::cole_trace_api("Module32Next");
    if me.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut mew = core::mem::zeroed::<ModuleEntry32W>();
    if Module32NextW(snap, &mut mew) == 0 {
        return 0;
    }
    ptr::write_bytes(me as *mut u8, 0, core::mem::size_of::<ModuleEntry32A>());
    (*me).dw_size = core::mem::size_of::<ModuleEntry32A>() as u32;
    (*me).th32_module_id = mew.th32_module_id;
    (*me).th32_process_id = mew.th32_process_id;
    (*me).glbl_cnt_usage = mew.glbl_cnt_usage;
    (*me).proccnt_usage = mew.proccnt_usage;
    (*me).mod_base_addr = mew.mod_base_addr;
    (*me).mod_base_size = mew.mod_base_size;
    (*me).h_module = mew.h_module;
    for i in 0..255 {
        let w = mew.sz_module[i];
        if w == 0 {
            break;
        }
        (*me).sz_module[i] = w as u8;
    }
    for i in 0..259 {
        let w = mew.sz_exe_path[i];
        if w == 0 {
            break;
        }
        (*me).sz_exe_path[i] = w as u8;
    }
    1
}
}

// ===========================================================================
// 7. NTDLL Low-Level Process/Thread/Memory/Sync APIs (Nt* / Zw*)
// ===========================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtAllocateVirtualMemory(
    process_handle: ColeHandle,
    base_address: *mut *mut c_void,
    _zero_bits: usize,
    region_size: *mut usize,
    allocation_type: u32,
    protect: u32,
) -> i32 {
    crate::log::cole_trace_api("NtAllocateVirtualMemory");
    if base_address.is_null() || region_size.is_null() {
        return 0xC000_000Du32 as i32; // STATUS_INVALID_PARAMETER
    }
    let req_addr = *base_address;
    let req_size = *region_size;
    let res = remote_virtual_alloc(process_handle, req_addr, req_size, allocation_type, protect);
    if res.is_null() {
        return 0xC000_0017u32 as i32; // STATUS_NO_MEMORY
    }
    *base_address = res;
    *region_size = (req_size.max(4096) + 0xFFF) & !0xFFF;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtFreeVirtualMemory(
    process_handle: ColeHandle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    free_type: u32,
) -> i32 {
    crate::log::cole_trace_api("NtFreeVirtualMemory");
    if base_address.is_null() || region_size.is_null() {
        return 0xC000_000Du32 as i32;
    }
    if remote_virtual_free(process_handle, *base_address, *region_size, free_type) != 0 {
        0
    } else {
        0xC000_000Du32 as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtProtectVirtualMemory(
    process_handle: ColeHandle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("NtProtectVirtualMemory");
    if base_address.is_null() || region_size.is_null() {
        return 0xC000_000Du32 as i32;
    }
    if remote_virtual_protect(process_handle, *base_address, *region_size, new_protect, old_protect) != 0 {
        0
    } else {
        0xC000_000Du32 as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtWriteVirtualMemory(
    process_handle: ColeHandle,
    base_address: *mut c_void,
    buffer: *const c_void,
    bytes_to_write: usize,
    bytes_written: *mut usize,
) -> i32 {
    crate::log::cole_trace_api("NtWriteVirtualMemory");
    if remote_write_memory(process_handle, base_address, buffer, bytes_to_write, bytes_written) != 0 {
        0
    } else {
        0xC000_0022u32 as i32 // STATUS_ACCESS_DENIED
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtReadVirtualMemory(
    process_handle: ColeHandle,
    base_address: *const c_void,
    buffer: *mut c_void,
    bytes_to_read: usize,
    bytes_read: *mut usize,
) -> i32 {
    crate::log::cole_trace_api("NtReadVirtualMemory");
    if remote_read_memory(process_handle, base_address, buffer, bytes_to_read, bytes_read) != 0 {
        0
    } else {
        0x8000_000Du32 as i32 // STATUS_PARTIAL_COPY
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtCreateThreadEx(
    thread_handle: *mut ColeHandle,
    _desired_access: u32,
    object_attributes: *mut c_void,
    process_handle: ColeHandle,
    start_routine: usize,
    argument: *mut c_void,
    create_flags: u32,
    _zero_bits: usize,
    stack_size: usize,
    _max_stack_size: usize,
    _attribute_list: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("NtCreateThreadEx");
    if thread_handle.is_null() {
        return 0xC000_000Du32 as i32;
    }
    let flags = if (create_flags & 0x5) != 0 { CREATE_SUSPENDED } else { 0 };
    let h = create_remote_thread_ipc(
        process_handle,
        object_attributes,
        stack_size,
        start_routine,
        argument,
        flags,
        ptr::null_mut(),
    );
    if h.is_null() {
        *thread_handle = ptr::null_mut();
        0xC000_0017u32 as i32
    } else {
        *thread_handle = h;
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtResumeThread(
    thread_handle: ColeHandle,
    suspend_count: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("NtResumeThread");
    let prev = crate::cole_sync::ResumeThread(thread_handle);
    if prev == 0xFFFF_FFFF {
        return 0xC000_0008u32 as i32; // STATUS_INVALID_HANDLE
    }
    if !suspend_count.is_null() {
        *suspend_count = prev;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtSuspendThread(
    thread_handle: ColeHandle,
    prev_suspend_count: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("NtSuspendThread");
    let prev = crate::cole_sync::SuspendThread(thread_handle);
    if prev == 0xFFFF_FFFF {
        return 0xC000_0008u32 as i32;
    }
    if !prev_suspend_count.is_null() {
        *prev_suspend_count = prev;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtGetContextThread(
    thread_handle: ColeHandle,
    context: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("NtGetContextThread");
    if crate::cole_sync::GetThreadContext(thread_handle, context) != 0 {
        0
    } else {
        0xC000_0008u32 as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtSetContextThread(
    thread_handle: ColeHandle,
    context: *const c_void,
) -> i32 {
    crate::log::cole_trace_api("NtSetContextThread");
    if crate::gnu_bridge::gnu_k32_set_thread_context(thread_handle, context) != 0 {
        0
    } else {
        0xC000_0008u32 as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtWaitForSingleObject(
    handle: ColeHandle,
    alertable: u8,
    timeout: *const i64,
) -> i32 {
    crate::log::cole_trace_api("NtWaitForSingleObject");
    let ms = if timeout.is_null() {
        INFINITE
    } else {
        let t = *timeout;
        if t < 0 {
            ((-t) / 10_000) as u32
        } else {
            0
        }
    };
    let r = crate::cole_sync::WaitForSingleObjectEx(handle, ms, alertable as i32);
    if r == WAIT_FAILED {
        0xC000_0008u32 as i32
    } else {
        r as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtDuplicateObject(
    src_process: ColeHandle,
    src_handle: ColeHandle,
    dst_process: ColeHandle,
    target_handle: *mut ColeHandle,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
) -> i32 {
    crate::log::cole_trace_api("NtDuplicateObject");
    if crate::cole_sys::DuplicateHandle(
        src_process,
        src_handle,
        dst_process,
        target_handle,
        desired_access,
        if (handle_attributes & 2) != 0 { 1 } else { 0 },
        options,
    ) != 0
    {
        0
    } else {
        0xC000_0008u32 as i32
    }
}
}
