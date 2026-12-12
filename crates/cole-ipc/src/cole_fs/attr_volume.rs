unsafe fn append_multisz_wide(item: &[u8], dst: *mut u16, pos: &mut usize, cap: usize, truncated: &mut bool) {
    if *truncated || cap < 2 {
        *truncated = true;
        return;
    }
    for &b in item {
        if *pos + 2 >= cap {
            *truncated = true;
            return;
        }
        *dst.add(*pos) = b as u16;
        *pos += 1;
    }
    *dst.add(*pos) = 0;
    *pos += 1;
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileSectionNamesW(
    return_buffer: *mut u16,
    size: u32,
    file_name: *const u16,
) -> u32 {
    crate::log::cole_trace_api("GetPrivateProfileSectionNamesW");
    GetPrivateProfileStringW(ptr::null(), ptr::null(), ptr::null(), return_buffer, size, file_name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileSectionNamesA(
    return_buffer: *mut u8,
    size: u32,
    file_name: *const u8,
) -> u32 {
    crate::log::cole_trace_api("GetPrivateProfileSectionNamesA");
    GetPrivateProfileStringA(ptr::null(), ptr::null(), ptr::null(), return_buffer, size, file_name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileStringW(
    app_name: *const u16,
    key_name: *const u16,
    default: *const u16,
    returned_string: *mut u16,
    size: u32,
    file_name: *const u16,
) -> u32 {
    unsafe extern "C" {
        fn free(ptr: *mut c_void);
    }
    crate::log::cole_trace_api("GetPrivateProfileStringW");
    if returned_string.is_null() || size == 0 {
        return 0;
    }
    if file_name.is_null() {
        if app_name.is_null() || key_name.is_null() {
            *returned_string = 0;
            if size >= 2 {
                *returned_string.add(1) = 0;
            }
            return 0;
        }
        return copy_wide_default(default, returned_string, size);
    }

    let mut upath = [0u8; 1024];
    utf16_to_unix(file_name, &mut upath);
    let Some((raw_ptr, raw_len)) = load_ini_bytes(&upath) else {
        if app_name.is_null() || key_name.is_null() {
            *returned_string = 0;
            if size >= 2 {
                *returned_string.add(1) = 0;
            }
            return 0;
        }
        return copy_wide_default(default, returned_string, size);
    };

    let mut data = core::slice::from_raw_parts(raw_ptr, raw_len);
    if data.len() >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
        data = &data[3..];
    }

    let mut app_u8 = [0u8; 256];
    let mut app_len = 0usize;
    if !app_name.is_null() {
        while app_len + 1 < app_u8.len() {
            let w = *app_name.add(app_len);
            if w == 0 {
                break;
            }
            app_u8[app_len] = if w < 0x80 { w as u8 } else { b'?' };
            app_len += 1;
        }
        app_u8[app_len] = 0;
    }
    let target_app = ini_trim(&app_u8[..app_len]);

    let mut key_u8 = [0u8; 256];
    let mut key_len = 0usize;
    if !key_name.is_null() {
        while key_len + 1 < key_u8.len() {
            let w = *key_name.add(key_len);
            if w == 0 {
                break;
            }
            key_u8[key_len] = if w < 0x80 { w as u8 } else { b'?' };
            key_len += 1;
        }
        key_u8[key_len] = 0;
    }
    let target_key = ini_trim(&key_u8[..key_len]);

    let mut cur_sec: &[u8] = b"";
    let mut pos = 0usize;
    let mut truncated = false;
    let cap = size as usize;

    for raw_line in data.split(|&b| b == b'\n') {
        let line = ini_trim(raw_line);
        if line.is_empty() || line[0] == b';' || line[0] == b'#' {
            continue;
        }
        if line[0] == b'[' {
            if let Some(end_b) = line.iter().position(|&b| b == b']') {
                cur_sec = ini_trim(&line[1..end_b]);
                if app_name.is_null() {
                    append_multisz_wide(cur_sec, returned_string, &mut pos, cap, &mut truncated);
                }
            }
            continue;
        }
        if !app_name.is_null() && cur_sec.eq_ignore_ascii_case(target_app) {
            if let Some(eq_pos) = line.iter().position(|&b| b == b'=') {
                let k = ini_trim(&line[..eq_pos]);
                let v = ini_strip_quotes_and_comments(&line[eq_pos + 1..]);
                if key_name.is_null() {
                    append_multisz_wide(k, returned_string, &mut pos, cap, &mut truncated);
                } else if k.eq_ignore_ascii_case(target_key) {
                    let written = copy_utf8_to_wide_single(v, returned_string, size);
                    free(raw_ptr as *mut c_void);
                    return written;
                }
            }
        }
    }

    free(raw_ptr as *mut c_void);

    if app_name.is_null() || key_name.is_null() {
        if pos < cap {
            *returned_string.add(pos) = 0;
        } else if cap >= 2 {
            *returned_string.add(cap - 2) = 0;
            *returned_string.add(cap - 1) = 0;
        }
        if truncated && size >= 2 {
            return size - 2;
        }
        return if pos > 0 { (pos - 1) as u32 } else { 0 };
    }

    copy_wide_default(default, returned_string, size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileStringA(
    app_name: *const u8,
    key_name: *const u8,
    default: *const u8,
    returned_string: *mut u8,
    size: u32,
    file_name: *const u8,
) -> u32 {
    crate::log::cole_trace_api("GetPrivateProfileStringA");
    if returned_string.is_null() || size == 0 {
        return 0;
    }
    let mut w_app = [0u16; 256];
    let mut w_key = [0u16; 256];
    let mut w_def = [0u16; 512];
    let mut w_file = [0u16; 512];
    let p_app = if app_name.is_null() {
        ptr::null()
    } else {
        let mut i = 0usize;
        while i < 255 && *app_name.add(i) != 0 {
            w_app[i] = *app_name.add(i) as u16;
            i += 1;
        }
        w_app.as_ptr()
    };
    let p_key = if key_name.is_null() {
        ptr::null()
    } else {
        let mut i = 0usize;
        while i < 255 && *key_name.add(i) != 0 {
            w_key[i] = *key_name.add(i) as u16;
            i += 1;
        }
        w_key.as_ptr()
    };
    let p_def = if default.is_null() {
        ptr::null()
    } else {
        let mut i = 0usize;
        while i < 511 && *default.add(i) != 0 {
            w_def[i] = *default.add(i) as u16;
            i += 1;
        }
        w_def.as_ptr()
    };
    let p_file = if file_name.is_null() {
        ptr::null()
    } else {
        let mut i = 0usize;
        while i < 511 && *file_name.add(i) != 0 {
            w_file[i] = *file_name.add(i) as u16;
            i += 1;
        }
        w_file.as_ptr()
    };

    unsafe extern "C" {
        fn malloc(size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
    }
    let cap = (size as usize).min(65536);
    let w_out = malloc(cap * 2 + 4) as *mut u16;
    if w_out.is_null() {
        *returned_string = 0;
        return 0;
    }
    let n = GetPrivateProfileStringW(p_app, p_key, p_def, w_out, cap as u32, p_file);
    let is_multisz = app_name.is_null() || key_name.is_null();
    let copy_len = if is_multisz {
        (n as usize + 2).min(cap)
    } else {
        (n as usize + 1).min(cap)
    };
    for i in 0..copy_len {
        *returned_string.add(i) = (*w_out.add(i) & 0xFF) as u8;
    }
    free(w_out as *mut c_void);
    n
}
}

fn parse_ini_int_wide(s: &[u16], default: i32) -> u32 {
    let mut i = 0usize;
    while i < s.len() && (s[i] == b' ' as u16 || s[i] == b'\t' as u16) {
        i += 1;
    }
    if i >= s.len() || s[i] == 0 {
        return default as u32;
    }
    let mut sign = 1i64;
    if s[i] == b'-' as u16 {
        sign = -1;
        i += 1;
    } else if s[i] == b'+' as u16 {
        i += 1;
    }
    if i + 1 < s.len() && s[i] == b'0' as u16 && (s[i + 1] == b'x' as u16 || s[i + 1] == b'X' as u16) {
        i += 2;
        let mut val = 0i64;
        let mut digits = 0usize;
        while i < s.len() && s[i] != 0 {
            let c = s[i];
            let d = if c >= b'0' as u16 && c <= b'9' as u16 {
                (c - b'0' as u16) as i64
            } else if c >= b'a' as u16 && c <= b'f' as u16 {
                (c - b'a' as u16 + 10) as i64
            } else if c >= b'A' as u16 && c <= b'F' as u16 {
                (c - b'A' as u16 + 10) as i64
            } else {
                break;
            };
            val = val.wrapping_mul(16).wrapping_add(d);
            digits += 1;
            i += 1;
        }
        return if digits > 0 { (val * sign) as u32 } else { default as u32 };
    }
    let mut val = 0i64;
    let mut digits = 0usize;
    while i < s.len() && s[i] >= b'0' as u16 && s[i] <= b'9' as u16 {
        val = val.wrapping_mul(10).wrapping_add((s[i] - b'0' as u16) as i64);
        digits += 1;
        i += 1;
    }
    if digits > 0 {
        (val * sign) as u32
    } else {
        default as u32
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileIntW(
    app_name: *const u16,
    key_name: *const u16,
    default: i32,
    file_name: *const u16,
) -> u32 {
    crate::log::cole_trace_api("GetPrivateProfileIntW");
    if app_name.is_null() || key_name.is_null() {
        return default as u32;
    }
    let mut buf = [0u16; 128];
    let n = GetPrivateProfileStringW(app_name, key_name, ptr::null(), buf.as_mut_ptr(), 128, file_name);
    if n == 0 {
        return default as u32;
    }
    parse_ini_int_wide(&buf[..n as usize], default)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileIntA(
    app_name: *const u8,
    key_name: *const u8,
    default: i32,
    file_name: *const u8,
) -> u32 {
    crate::log::cole_trace_api("GetPrivateProfileIntA");
    if app_name.is_null() || key_name.is_null() {
        return default as u32;
    }
    let mut buf = [0u8; 128];
    let n = GetPrivateProfileStringA(app_name, key_name, ptr::null(), buf.as_mut_ptr(), 128, file_name);
    if n == 0 {
        return default as u32;
    }
    let mut wbuf = [0u16; 128];
    for i in 0..n as usize {
        wbuf[i] = buf[i] as u16;
    }
    parse_ini_int_wide(&wbuf[..n as usize], default)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileSectionW(
    app_name: *const u16,
    returned_string: *mut u16,
    size: u32,
    file_name: *const u16,
) -> u32 {
    unsafe extern "C" {
        fn free(ptr: *mut c_void);
    }
    crate::log::cole_trace_api("GetPrivateProfileSectionW");
    if returned_string.is_null() || size == 0 || app_name.is_null() || file_name.is_null() {
        if !returned_string.is_null() && size > 0 {
            *returned_string = 0;
        }
        return 0;
    }
    let mut upath = [0u8; 1024];
    utf16_to_unix(file_name, &mut upath);
    let Some((raw_ptr, raw_len)) = load_ini_bytes(&upath) else {
        *returned_string = 0;
        return 0;
    };
    let mut data = core::slice::from_raw_parts(raw_ptr, raw_len);
    if data.len() >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
        data = &data[3..];
    }
    let mut app_u8 = [0u8; 256];
    utf16_to_unix(app_name, &mut app_u8);
    let app_len = app_u8.iter().position(|&b| b == 0).unwrap_or(0);
    let target_app = ini_trim(&app_u8[..app_len]);

    let mut cur_sec: &[u8] = b"";
    let mut pos = 0usize;
    let mut truncated = false;
    let cap = size as usize;

    for raw_line in data.split(|&b| b == b'\n') {
        let line = ini_trim(raw_line);
        if line.is_empty() || line[0] == b';' || line[0] == b'#' {
            continue;
        }
        if line[0] == b'[' {
            if let Some(end_b) = line.iter().position(|&b| b == b']') {
                cur_sec = ini_trim(&line[1..end_b]);
            }
            continue;
        }
        if cur_sec.eq_ignore_ascii_case(target_app) && line.contains(&b'=') {
            append_multisz_wide(line, returned_string, &mut pos, cap, &mut truncated);
        }
    }
    free(raw_ptr as *mut c_void);
    if pos < cap {
        *returned_string.add(pos) = 0;
    }
    if truncated && size >= 2 {
        size - 2
    } else if pos > 0 {
        (pos - 1) as u32
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileSectionA(
    _app_name: *const u8,
    returned_string: *mut u8,
    size: u32,
    _file_name: *const u8,
) -> u32 {
    if !returned_string.is_null() && size > 0 {
        *returned_string = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WritePrivateProfileStringW(
    _app_name: *const u16,
    _key_name: *const u16,
    _string: *const u16,
    _file_name: *const u16,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WritePrivateProfileStringA(
    _app_name: *const u8,
    _key_name: *const u8,
    _string: *const u8,
    _file_name: *const u8,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyFileExW(
    lp_existing_file_name: *const u16,
    lp_new_file_name: *const u16,
    _lp_progress_routine: usize,
    _lp_data: *mut u8,
    _pb_cancel: *mut i32,
    dw_copy_flags: u32,
) -> i32 {
    crate::log::cole_trace_api("CopyFileExW");
    let fail_if_exists = (dw_copy_flags & 0x1) != 0;
    CopyFileW(lp_existing_file_name, lp_new_file_name, if fail_if_exists { 1 } else { 0 })
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyFileExA(
    lp_existing_file_name: *const u8,
    lp_new_file_name: *const u8,
    _lp_progress_routine: usize,
    _lp_data: *mut u8,
    _pb_cancel: *mut i32,
    dw_copy_flags: u32,
) -> i32 {
    crate::log::cole_trace_api("CopyFileExA");
    if lp_existing_file_name.is_null() || lp_new_file_name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut w_src = [0u16; 1024];
    let mut w_dst = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < w_src.len() && *lp_existing_file_name.add(i) != 0 {
        w_src[i] = *lp_existing_file_name.add(i) as u16;
        i += 1;
    }
    w_src[i] = 0;
    let mut j = 0usize;
    while j + 1 < w_dst.len() && *lp_new_file_name.add(j) != 0 {
        w_dst[j] = *lp_new_file_name.add(j) as u16;
        j += 1;
    }
    w_dst[j] = 0;
    let fail_if_exists = (dw_copy_flags & 0x1) != 0;
    CopyFileW(w_src.as_ptr(), w_dst.as_ptr(), if fail_if_exists { 1 } else { 0 })
}
}

/// `COPYFILE2_EXTENDED_PARAMETERS` (winbase.h)
#[repr(C)]
pub struct Copyfile2ExtendedParameters {
    pub size: u32,
    pub copy_flags: u32,
    pub cancel: *mut i32,
    pub progress_routine: usize,
    pub callback_context: *mut c_void,
}

// `CopyFile2` devuelve un HRESULT (S_OK = 0), no un BOOL.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyFile2(
    existing: *const u16,
    new: *const u16,
    params: *const Copyfile2ExtendedParameters,
) -> i32 {
    crate::log::cole_trace_api("CopyFile2");
    const COPY_FILE_FAIL_IF_EXISTS: u32 = 0x1;
    const ERROR_REQUEST_ABORTED: u32 = 1235;
    let (flags, cancel) = if params.is_null() {
        (0u32, ptr::null_mut())
    } else {
        ((*params).copy_flags, (*params).cancel)
    };
    // Cancelación pedida antes de empezar.
    if !cancel.is_null() && core::ptr::read_volatile(cancel) != 0 {
        set_last_error(ERROR_REQUEST_ABORTED);
        return hresult_from_win32(ERROR_REQUEST_ABORTED);
    }
    let fail_if_exists = (flags & COPY_FILE_FAIL_IF_EXISTS) != 0;
    if CopyFileW(existing, new, if fail_if_exists { 1 } else { 0 }) != 0 {
        0
    } else {
        let e = get_last_error();
        hresult_from_win32(if e == 0 { 1 } else { e })
    }
}
}

#[inline(always)]
fn hresult_from_win32(err: u32) -> i32 {
    if err == 0 { 0 } else { ((err & 0xFFFF) | 0x8007_0000) as i32 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MoveFileA(old: *const u8, new: *const u8) -> i32 {
    crate::log::cole_trace_api("MoveFileA");
    let mut a = [0u8; 4096];
    let mut b = [0u8; 4096];
    if !ansi_to_unix(old, &mut a) || !ansi_to_unix(new, &mut b) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if rename(a.as_ptr(), b.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MoveFileExA(old: *const u8, new: *const u8, _flags: u32) -> i32 {
    crate::log::cole_trace_api("MoveFileExA");
    MoveFileA(old, new)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyFileA(src: *const u8, dst: *const u8, fail_if_exists: i32) -> i32 {
    crate::log::cole_trace_api("CopyFileA");
    CopyFileExA(
        src,
        dst,
        0,
        ptr::null_mut(),
        ptr::null_mut(),
        if fail_if_exists != 0 { 1 } else { 0 },
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTempPath2W(buf_len: u32, buffer: *mut u16) -> u32 {
    crate::log::cole_trace_api("GetTempPath2W");
    GetTempPathW(buf_len, buffer)
}
}

// ---------------------------------------------------------------------------
// Extended Win32 FS + PathCch (api-ms-win-core-path-l1-1-0.dll) + SHLWAPI
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFinalPathNameByHandleW(
    h_file: ColeHandle,
    lpsz_file_path: *mut u16,
    cch_file_path: u32,
    dw_flags: u32,
) -> u32 {
    crate::log::cole_trace_api("GetFinalPathNameByHandleW");
    unsafe extern "C" {
        fn readlink(path: *const u8, buf: *mut u8, bufsiz: usize) -> isize;
    }
    let Some(fd) = handle_fd(h_file) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let mut proc_fd = [0u8; 64];
    let prefix = b"/proc/self/fd/";
    proc_fd[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut n_fd = if fd < 0 { 0u32 } else { fd as u32 };
    if n_fd == 0 {
        proc_fd[pos] = b'0';
        pos += 1;
    } else {
        let mut tmp = [0u8; 16];
        let mut ti = 0usize;
        while n_fd > 0 {
            tmp[ti] = b'0' + (n_fd % 10) as u8;
            n_fd /= 10;
            ti += 1;
        }
        while ti > 0 {
            ti -= 1;
            proc_fd[pos] = tmp[ti];
            pos += 1;
        }
    }
    proc_fd[pos] = 0;

    let mut target = [0u8; 1024];
    let rl = readlink(proc_fd.as_ptr(), target.as_mut_ptr(), 1020);
    let unix_slice: &[u8] = if rl > 0 {
        &target[..rl as usize]
    } else {
        b"/tmp"
    };

    // VOLUME_NAME_NONE = 0x4, VOLUME_NAME_NT = 0x2, VOLUME_NAME_GUID = 0x1, VOLUME_NAME_DOS = 0x0
    let vol_mode = dw_flags & 0x7;
    let mut wout = [0u16; 1040];
    let mut wlen = 0usize;
    if vol_mode == 0x2 {
        // \Device\HarddiskVolume1\...
        for &b in b"\\Device\\HarddiskVolume1" {
            wout[wlen] = b as u16;
            wlen += 1;
        }
    } else if vol_mode == 0x4 {
        // Sin prefijo de unidad
    } else {
        // DOS: "\\?\C:" o "C:" (CPython y Win32 esperan "\\?\C:\..." o "C:\...")
        for &b in b"C:" {
            wout[wlen] = b as u16;
            wlen += 1;
        }
    }
    for &b in unix_slice {
        if wlen + 1 >= wout.len() {
            break;
        }
        wout[wlen] = if b == b'/' { b'\\' as u16 } else { b as u16 };
        wlen += 1;
    }
    wout[wlen] = 0;

    set_last_error(ERROR_SUCCESS);
    if lpsz_file_path.is_null() || (cch_file_path as usize) <= wlen {
        return (wlen + 1) as u32;
    }
    for i in 0..=wlen {
        *lpsz_file_path.add(i) = wout[i];
    }
    wlen as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFinalPathNameByHandleA(
    h_file: ColeHandle,
    lpsz_file_path: *mut u8,
    cch_file_path: u32,
    dw_flags: u32,
) -> u32 {
    crate::log::cole_trace_api("GetFinalPathNameByHandleA");
    let mut wbuf = [0u16; 1040];
    let n = GetFinalPathNameByHandleW(h_file, wbuf.as_mut_ptr(), 1040, dw_flags) as usize;
    if n == 0 {
        return 0;
    }
    if lpsz_file_path.is_null() || (cch_file_path as usize) <= n {
        return (n + 1) as u32;
    }
    for i in 0..n {
        *lpsz_file_path.add(i) = (wbuf[i] & 0xFF) as u8;
    }
    *lpsz_file_path.add(n) = 0;
    n as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLongPathNameW(
    lpsz_short_path: *const u16,
    lpsz_long_path: *mut u16,
    cch_buffer: u32,
) -> u32 {
    crate::log::cole_trace_api("GetLongPathNameW");
    if lpsz_short_path.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let len = utf16_zlen(lpsz_short_path);
    if lpsz_long_path.is_null() || (cch_buffer as usize) <= len {
        return (len + 1) as u32;
    }
    let mut tmp = [0u16; 1040];
    let copy = len.min(1039);
    for i in 0..copy {
        tmp[i] = *lpsz_short_path.add(i);
    }
    tmp[copy] = 0;
    for i in 0..=copy {
        *lpsz_long_path.add(i) = tmp[i];
    }
    set_last_error(ERROR_SUCCESS);
    copy as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLongPathNameA(
    lpsz_short_path: *const u8,
    lpsz_long_path: *mut u8,
    cch_buffer: u32,
) -> u32 {
    crate::log::cole_trace_api("GetLongPathNameA");
    if lpsz_short_path.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut len = 0usize;
    while len < 1039 && *lpsz_short_path.add(len) != 0 {
        len += 1;
    }
    if lpsz_long_path.is_null() || (cch_buffer as usize) <= len {
        return (len + 1) as u32;
    }
    let mut tmp = [0u8; 1040];
    for i in 0..len {
        tmp[i] = *lpsz_short_path.add(i);
    }
    tmp[len] = 0;
    for i in 0..=len {
        *lpsz_long_path.add(i) = tmp[i];
    }
    set_last_error(ERROR_SUCCESS);
    len as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetShortPathNameW(
    lpsz_long_path: *const u16,
    lpsz_short_path: *mut u16,
    cch_buffer: u32,
) -> u32 {
    GetLongPathNameW(lpsz_long_path, lpsz_short_path, cch_buffer)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetShortPathNameA(
    lpsz_long_path: *const u8,
    lpsz_short_path: *mut u8,
    cch_buffer: u32,
) -> u32 {
    GetLongPathNameA(lpsz_long_path, lpsz_short_path, cch_buffer)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDirectoryA(path: *const u8, _sec: *mut c_void) -> i32 {
    crate::log::cole_trace_api("CreateDirectoryA");
    let mut p = [0u8; 4096];
    if !ansi_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if mkdir(p.as_ptr(), 0o755) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDirectoryExW(
    _template_dir: *const u16,
    new_dir: *const u16,
    sec: *mut c_void,
) -> i32 {
    CreateDirectoryW(new_dir, sec)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDirectoryExA(
    _template_dir: *const u8,
    new_dir: *const u8,
    sec: *mut c_void,
) -> i32 {
    CreateDirectoryA(new_dir, sec)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveDirectoryA(path: *const u8) -> i32 {
    crate::log::cole_trace_api("RemoveDirectoryA");
    let mut p = [0u8; 4096];
    if !ansi_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if rmdir(p.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileAttributesExA(
    path: *const u8,
    level: u32,
    info: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("GetFileAttributesExA");
    if path.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wpath = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < wpath.len() && *path.add(i) != 0 {
        wpath[i] = *path.add(i) as u16;
        i += 1;
    }
    wpath[i] = 0;
    GetFileAttributesExW(wpath.as_ptr(), level, info)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFileAttributesA(path: *const u8, attrs: u32) -> i32 {
    crate::log::cole_trace_api("SetFileAttributesA");
    if path.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wpath = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < wpath.len() && *path.add(i) != 0 {
        wpath[i] = *path.add(i) as u16;
        i += 1;
    }
    wpath[i] = 0;
    SetFileAttributesW(wpath.as_ptr(), attrs)
}
}

#[repr(C, packed(4))]
pub struct Win32FindDataA {
    pub dw_file_attributes: u32,
    pub ft_creation_time: u64,
    pub ft_last_access_time: u64,
    pub ft_last_write_time: u64,
    pub n_file_size_high: u32,
    pub n_file_size_low: u32,
    pub dw_reserved0: u32,
    pub dw_reserved1: u32,
    pub c_file_name: [u8; MAX_PATH],
    pub c_alternate_file_name: [u8; 14],
}

unsafe fn find_data_w_to_a(src: &Win32FindDataW, dst: *mut Win32FindDataA) {
    (*dst).dw_file_attributes = src.attrs;
    (*dst).ft_creation_time = src.ctime;
    (*dst).ft_last_access_time = src.atime;
    (*dst).ft_last_write_time = src.mtime;
    (*dst).n_file_size_high = src.size_high;
    (*dst).n_file_size_low = src.size_low;
    (*dst).dw_reserved0 = src.reserved0;
    (*dst).dw_reserved1 = src.reserved1;
    (*dst).c_file_name = [0u8; MAX_PATH];
    (*dst).c_alternate_file_name = [0u8; 14];
    let fname = src.file_name;
    for i in 0..(MAX_PATH - 1) {
        let w = fname[i];
        if w == 0 {
            break;
        }
        (*dst).c_file_name[i] = (w & 0xFF) as u8;
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindFirstFileA(
    pattern: *const u8,
    data: *mut Win32FindDataA,
) -> ColeHandle {
    crate::log::cole_trace_api("FindFirstFileA");
    if pattern.is_null() || data.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    let mut wpat = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < wpat.len() && *pattern.add(i) != 0 {
        wpat[i] = *pattern.add(i) as u16;
        i += 1;
    }
    wpat[i] = 0;
    let mut wdata = core::mem::zeroed::<Win32FindDataW>();
    let h = FindFirstFileW(wpat.as_ptr(), &mut wdata);
    if (h as isize) != INVALID_HANDLE_VALUE {
        find_data_w_to_a(&wdata, data);
    }
    h
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindFirstFileExA(
    pattern: *const u8,
    _info_level: u32,
    data: *mut c_void,
    _search_op: u32,
    _filter: *mut c_void,
    _flags: u32,
) -> ColeHandle {
    FindFirstFileA(pattern, data as *mut Win32FindDataA)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindNextFileA(
    handle: ColeHandle,
    data: *mut Win32FindDataA,
) -> i32 {
    crate::log::cole_trace_api("FindNextFileA");
    if data.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wdata = core::mem::zeroed::<Win32FindDataW>();
    let ok = FindNextFileW(handle, &mut wdata);
    if ok != 0 {
        find_data_w_to_a(&wdata, data);
    }
    ok
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LockFile(
    _h_file: ColeHandle,
    _off_low: u32,
    _off_high: u32,
    _num_low: u32,
    _num_high: u32,
) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnlockFile(
    _h_file: ColeHandle,
    _off_low: u32,
    _off_high: u32,
    _num_low: u32,
    _num_high: u32,
) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LockFileEx(
    _h_file: ColeHandle,
    _flags: u32,
    _reserved: u32,
    _num_low: u32,
    _num_high: u32,
    _overlapped: *mut c_void,
) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnlockFileEx(
    _h_file: ColeHandle,
    _reserved: u32,
    _num_low: u32,
    _num_high: u32,
    _overlapped: *mut c_void,
) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDriveTypeA(_root: *const u8) -> u32 {
    3 // DRIVE_FIXED
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLogicalDrives() -> u32 {
    0x04 // C: drive (bit 2)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLogicalDriveStringsW(buf_len: u32, buf: *mut u16) -> u32 {
    let s: [u16; 5] = [b'C' as u16, b':' as u16, b'\\' as u16, 0, 0];
    if buf.is_null() || buf_len < 5 {
        return 5;
    }
    for i in 0..5 {
        *buf.add(i) = s[i];
    }
    4
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLogicalDriveStringsA(buf_len: u32, buf: *mut u8) -> u32 {
    let s: [u8; 5] = [b'C', b':', b'\\', 0, 0];
    if buf.is_null() || buf_len < 5 {
        return 5;
    }
    for i in 0..5 {
        *buf.add(i) = s[i];
    }
    4
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumeInformationW(
    _root_path: *const u16,
    vol_name_buf: *mut u16,
    vol_name_size: u32,
    vol_serial: *mut u32,
    max_comp_len: *mut u32,
    fs_flags: *mut u32,
    fs_name_buf: *mut u16,
    fs_name_size: u32,
) -> i32 {
    if !vol_name_buf.is_null() && vol_name_size > 0 {
        let vn = b"ColeDisk";
        let n = vn.len().min(vol_name_size as usize - 1);
        for i in 0..n {
            *vol_name_buf.add(i) = vn[i] as u16;
        }
        *vol_name_buf.add(n) = 0;
    }
    if !vol_serial.is_null() {
        *vol_serial = 0xC01E_0001;
    }
    if !max_comp_len.is_null() {
        *max_comp_len = 255;
    }
    if !fs_flags.is_null() {
        *fs_flags = 0x0007_00FF; // CASE_PRESERVED | UNICODE_ON_DISK
    }
    if !fs_name_buf.is_null() && fs_name_size > 0 {
        let fnm = b"NTFS";
        let n = fnm.len().min(fs_name_size as usize - 1);
        for i in 0..n {
            *fs_name_buf.add(i) = fnm[i] as u16;
        }
        *fs_name_buf.add(n) = 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumeInformationA(
    _root_path: *const u8,
    vol_name_buf: *mut u8,
    vol_name_size: u32,
    vol_serial: *mut u32,
    max_comp_len: *mut u32,
    fs_flags: *mut u32,
    fs_name_buf: *mut u8,
    fs_name_size: u32,
) -> i32 {
    if !vol_name_buf.is_null() && vol_name_size > 0 {
        let vn = b"ColeDisk";
        let n = vn.len().min(vol_name_size as usize - 1);
        for i in 0..n {
            *vol_name_buf.add(i) = vn[i];
        }
        *vol_name_buf.add(n) = 0;
    }
    if !vol_serial.is_null() {
        *vol_serial = 0xC01E_0001;
    }
    if !max_comp_len.is_null() {
        *max_comp_len = 255;
    }
    if !fs_flags.is_null() {
        *fs_flags = 0x0007_00FF;
    }
    if !fs_name_buf.is_null() && fs_name_size > 0 {
        let fnm = b"NTFS";
        let n = fnm.len().min(fs_name_size as usize - 1);
        for i in 0..n {
            *fs_name_buf.add(i) = fnm[i];
        }
        *fs_name_buf.add(n) = 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumePathNameW(
    _filename: *const u16,
    vol_path_name: *mut u16,
    cch: u32,
) -> i32 {
    if vol_path_name.is_null() || cch < 4 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *vol_path_name.add(0) = b'C' as u16;
    *vol_path_name.add(1) = b':' as u16;
    *vol_path_name.add(2) = b'\\' as u16;
    *vol_path_name.add(3) = 0;
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumePathNameA(
    _filename: *const u8,
    vol_path_name: *mut u8,
    cch: u32,
) -> i32 {
    if vol_path_name.is_null() || cch < 4 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *vol_path_name.add(0) = b'C';
    *vol_path_name.add(1) = b':';
    *vol_path_name.add(2) = b'\\';
    *vol_path_name.add(3) = 0;
    set_last_error(ERROR_SUCCESS);
    1
}
}
