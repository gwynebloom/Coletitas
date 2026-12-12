
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDiskFreeSpaceExA(
    _dir: *const u8,
    free_caller: *mut u64,
    total: *mut u64,
    free_total: *mut u64,
) -> i32 {
    GetDiskFreeSpaceExW(ptr::null(), free_caller, total, free_total)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDiskFreeSpaceW(
    _root: *const u16,
    sectors_per_cluster: *mut u32,
    bytes_per_sector: *mut u32,
    free_clusters: *mut u32,
    total_clusters: *mut u32,
) -> i32 {
    if !sectors_per_cluster.is_null() {
        *sectors_per_cluster = 8;
    }
    if !bytes_per_sector.is_null() {
        *bytes_per_sector = 512;
    }
    if !free_clusters.is_null() {
        *free_clusters = 16 * 1024 * 1024;
    }
    if !total_clusters.is_null() {
        *total_clusters = 32 * 1024 * 1024;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDiskFreeSpaceA(
    _root: *const u8,
    sectors_per_cluster: *mut u32,
    bytes_per_sector: *mut u32,
    free_clusters: *mut u32,
    total_clusters: *mut u32,
) -> i32 {
    GetDiskFreeSpaceW(ptr::null(), sectors_per_cluster, bytes_per_sector, free_clusters, total_clusters)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SearchPathW(
    lp_path: *const u16,
    lp_file_name: *const u16,
    _lp_extension: *const u16,
    n_buffer_length: u32,
    lp_buffer: *mut u16,
    lp_file_part: *mut *mut u16,
) -> u32 {
    crate::log::cole_trace_api("SearchPathW");
    if lp_file_name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut candidate = [0u16; 520];
    if !lp_path.is_null() && *lp_path != 0 {
        PathCombineW(candidate.as_mut_ptr(), lp_path, lp_file_name);
    } else {
        let _ = GetFullPathNameW(lp_file_name, 520, candidate.as_mut_ptr(), ptr::null_mut());
    }
    if GetFileAttributesW(candidate.as_ptr()) == INVALID_FILE_ATTRIBUTES {
        set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    GetFullPathNameW(candidate.as_ptr(), n_buffer_length, lp_buffer, lp_file_part)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SearchPathA(
    lp_path: *const u8,
    lp_file_name: *const u8,
    _lp_extension: *const u8,
    n_buffer_length: u32,
    lp_buffer: *mut u8,
    lp_file_part: *mut *mut u8,
) -> u32 {
    crate::log::cole_trace_api("SearchPathA");
    if lp_file_name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wpath = [0u16; 520];
    let mut wfile = [0u16; 520];
    if !lp_path.is_null() {
        let mut i = 0usize;
        while i < 519 && *lp_path.add(i) != 0 {
            wpath[i] = *lp_path.add(i) as u16;
            i += 1;
        }
    }
    let mut j = 0usize;
    while j < 519 && *lp_file_name.add(j) != 0 {
        wfile[j] = *lp_file_name.add(j) as u16;
        j += 1;
    }
    let mut wout = [0u16; 520];
    let n = SearchPathW(
        if lp_path.is_null() { ptr::null() } else { wpath.as_ptr() },
        wfile.as_ptr(),
        ptr::null(),
        520,
        wout.as_mut_ptr(),
        ptr::null_mut(),
    ) as usize;
    if n == 0 {
        return 0;
    }
    if lp_buffer.is_null() || (n_buffer_length as usize) <= n {
        return (n + 1) as u32;
    }
    let mut last_sep = None;
    for i in 0..n {
        let b = (wout[i] & 0xFF) as u8;
        *lp_buffer.add(i) = b;
        if b == b'\\' || b == b'/' {
            last_sep = Some(i);
        }
    }
    *lp_buffer.add(n) = 0;
    if !lp_file_part.is_null() {
        *lp_file_part = match last_sep {
            Some(idx) => lp_buffer.add(idx + 1),
            None => lp_buffer,
        };
    }
    n as u32
}
}

// --- api-ms-win-core-path-l1-1-0.dll (PathCch*) & SHLWAPI ---

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchCanonicalizeEx(
    psz_path_out: *mut u16,
    cch_path_out: usize,
    psz_path_in: *const u16,
    _dw_flags: u32,
) -> i32 {
    crate::log::cole_trace_api("PathCchCanonicalizeEx");
    if psz_path_out.is_null() || cch_path_out == 0 || psz_path_in.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let mut tmp = [0u16; 1040];
    if PathCanonicalizeW(tmp.as_mut_ptr(), psz_path_in) == 0 {
        return 0x8007_0057u32 as i32;
    }
    let len = utf16_zlen(tmp.as_ptr());
    if len + 1 > cch_path_out {
        return 0x8007_007Au32 as i32; // HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)
    }
    for i in 0..=len {
        *psz_path_out.add(i) = tmp[i];
    }
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchCanonicalize(
    psz_path_out: *mut u16,
    cch_path_out: usize,
    psz_path_in: *const u16,
) -> i32 {
    PathCchCanonicalizeEx(psz_path_out, cch_path_out, psz_path_in, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchCombineEx(
    psz_path_out: *mut u16,
    cch_path_out: usize,
    psz_path_in: *const u16,
    psz_more: *const u16,
    _dw_flags: u32,
) -> i32 {
    crate::log::cole_trace_api("PathCchCombineEx");
    if psz_path_out.is_null() || cch_path_out == 0 {
        return 0x8007_0057u32 as i32;
    }
    let mut tmp = [0u16; 1040];
    if PathCombineW(tmp.as_mut_ptr(), psz_path_in, psz_more).is_null() {
        return 0x8007_0057u32 as i32;
    }
    let len = utf16_zlen(tmp.as_ptr());
    if len + 1 > cch_path_out {
        return 0x8007_007Au32 as i32;
    }
    for i in 0..=len {
        *psz_path_out.add(i) = tmp[i];
    }
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchCombine(
    psz_path_out: *mut u16,
    cch_path_out: usize,
    psz_path_in: *const u16,
    psz_more: *const u16,
) -> i32 {
    PathCchCombineEx(psz_path_out, cch_path_out, psz_path_in, psz_more, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchSkipRoot(
    psz_path: *const u16,
    ppsz_root_end: *mut *const u16,
) -> i32 {
    crate::log::cole_trace_api("PathCchSkipRoot");
    if psz_path.is_null() || ppsz_root_end.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let mut i = 0usize;
    if *psz_path == b'\\' as u16
        && *psz_path.add(1) == b'\\' as u16
        && (*psz_path.add(2) == b'?' as u16 || *psz_path.add(2) == b'.' as u16)
        && *psz_path.add(3) == b'\\' as u16
    {
        i = 4;
    }
    let c0 = *psz_path.add(i);
    let c1 = *psz_path.add(i + 1);
    if ((c0 >= b'A' as u16 && c0 <= b'Z' as u16) || (c0 >= b'a' as u16 && c0 <= b'z' as u16))
        && c1 == b':' as u16
    {
        i += 2;
        if *psz_path.add(i) == b'\\' as u16 || *psz_path.add(i) == b'/' as u16 {
            i += 1;
        }
        *ppsz_root_end = psz_path.add(i);
        return 0;
    }
    if c0 == b'\\' as u16 || c0 == b'/' as u16 {
        *ppsz_root_end = psz_path.add(i + 1);
        return 0;
    }
    0x8007_0057u32 as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchIsRoot(psz_path: *const u16) -> i32 {
    if psz_path.is_null() || *psz_path == 0 {
        return 0;
    }
    let mut end: *const u16 = ptr::null();
    if PathCchSkipRoot(psz_path, &mut end) == 0 && !end.is_null() && *end == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchRemoveFileSpec(
    psz_path: *mut u16,
    cch_path: usize,
) -> i32 {
    crate::log::cole_trace_api("PathCchRemoveFileSpec");
    if psz_path.is_null() || cch_path == 0 {
        return 0x8007_0057u32 as i32;
    }
    let len = utf16_zlen(psz_path).min(cch_path - 1);
    if len == 0 {
        return 1; // S_FALSE
    }
    let mut root_end: *const u16 = ptr::null();
    let min_idx = if PathCchSkipRoot(psz_path, &mut root_end) == 0 && !root_end.is_null() {
        (root_end as usize).saturating_sub(psz_path as usize) / 2
    } else {
        0
    };
    let mut end = len;
    while end > min_idx && (*psz_path.add(end - 1) == b'\\' as u16 || *psz_path.add(end - 1) == b'/' as u16) {
        end -= 1;
    }
    let mut last_sep = None;
    for i in min_idx..end {
        let c = *psz_path.add(i);
        if c == b'\\' as u16 || c == b'/' as u16 {
            last_sep = Some(i);
        }
    }
    match last_sep {
        Some(idx) => {
            let cut = idx.max(min_idx);
            *psz_path.add(cut) = 0;
            0 // S_OK
        }
        None => {
            if len > min_idx {
                *psz_path.add(min_idx) = 0;
                0
            } else {
                1 // S_FALSE
            }
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchAddBackslashEx(
    psz_path: *mut u16,
    cch_path: usize,
    ppsz_end: *mut *mut u16,
    pcch_remaining: *mut usize,
) -> i32 {
    if psz_path.is_null() || cch_path == 0 {
        return 0x8007_0057u32 as i32;
    }
    let mut len = utf16_zlen(psz_path);
    if len == 0 {
        if !ppsz_end.is_null() {
            *ppsz_end = psz_path;
        }
        if !pcch_remaining.is_null() {
            *pcch_remaining = cch_path;
        }
        return 1; // S_FALSE
    }
    let last = *psz_path.add(len - 1);
    let rc = if last != b'\\' as u16 && last != b'/' as u16 {
        if len + 2 > cch_path {
            return 0x8007_007Au32 as i32;
        }
        *psz_path.add(len) = b'\\' as u16;
        len += 1;
        *psz_path.add(len) = 0;
        0 // S_OK
    } else {
        1 // S_FALSE
    };
    if !ppsz_end.is_null() {
        *ppsz_end = psz_path.add(len);
    }
    if !pcch_remaining.is_null() {
        *pcch_remaining = cch_path.saturating_sub(len);
    }
    rc
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchAddBackslash(psz_path: *mut u16, cch_path: usize) -> i32 {
    PathCchAddBackslashEx(psz_path, cch_path, ptr::null_mut(), ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchRemoveBackslashEx(
    psz_path: *mut u16,
    cch_path: usize,
    ppsz_end: *mut *mut u16,
    pcch_remaining: *mut usize,
) -> i32 {
    if psz_path.is_null() || cch_path == 0 {
        return 0x8007_0057u32 as i32;
    }
    let mut len = utf16_zlen(psz_path);
    let mut root_end: *const u16 = ptr::null();
    let min_idx = if PathCchSkipRoot(psz_path, &mut root_end) == 0 && !root_end.is_null() {
        (root_end as usize).saturating_sub(psz_path as usize) / 2
    } else {
        0
    };
    let rc = if len > min_idx && (*psz_path.add(len - 1) == b'\\' as u16 || *psz_path.add(len - 1) == b'/' as u16) {
        len -= 1;
        *psz_path.add(len) = 0;
        0 // S_OK
    } else {
        1 // S_FALSE
    };
    if !ppsz_end.is_null() {
        *ppsz_end = psz_path.add(len);
    }
    if !pcch_remaining.is_null() {
        *pcch_remaining = cch_path.saturating_sub(len);
    }
    rc
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchRemoveBackslash(psz_path: *mut u16, cch_path: usize) -> i32 {
    PathCchRemoveBackslashEx(psz_path, cch_path, ptr::null_mut(), ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchFindExtension(
    psz_path: *const u16,
    cch_path: usize,
    ppsz_ext: *mut *const u16,
) -> i32 {
    if psz_path.is_null() || cch_path == 0 || ppsz_ext.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let len = utf16_zlen(psz_path).min(cch_path);
    let mut last_dot: *const u16 = ptr::null();
    for i in 0..len {
        let c = *psz_path.add(i);
        if c == b'.' as u16 {
            last_dot = psz_path.add(i);
        } else if c == b'\\' as u16 || c == b'/' as u16 || c == b' ' as u16 {
            last_dot = ptr::null();
        }
    }
    *ppsz_ext = if last_dot.is_null() {
        psz_path.add(len)
    } else {
        last_dot
    };
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathAllocCanonicalize(
    psz_path_in: *const u16,
    dw_flags: u32,
    ppsz_path_out: *mut *mut u16,
) -> i32 {
    if ppsz_path_out.is_null() || psz_path_in.is_null() {
        return 0x8007_0057u32 as i32;
    }
    *ppsz_path_out = ptr::null_mut();
    let buf = crate::cole_sys::LocalAlloc(0x40, 2080) as *mut u16;
    if buf.is_null() {
        return 0x8007_000Eu32 as i32;
    }
    let hr = PathCchCanonicalizeEx(buf, 1040, psz_path_in, dw_flags);
    if hr < 0 {
        let _ = crate::gnu_bridge::gnu_k32_local_free(buf as *mut c_void);
        return hr;
    }
    *ppsz_path_out = buf;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathAllocCombine(
    psz_path_in: *const u16,
    psz_more: *const u16,
    dw_flags: u32,
    ppsz_path_out: *mut *mut u16,
) -> i32 {
    if ppsz_path_out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    *ppsz_path_out = ptr::null_mut();
    let buf = crate::cole_sys::LocalAlloc(0x40, 2080) as *mut u16;
    if buf.is_null() {
        return 0x8007_000Eu32 as i32;
    }
    let hr = PathCchCombineEx(buf, 1040, psz_path_in, psz_more, dw_flags);
    if hr < 0 {
        let _ = crate::gnu_bridge::gnu_k32_local_free(buf as *mut c_void);
        return hr;
    }
    *ppsz_path_out = buf;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathFileExistsA(psz_path: *const u8) -> i32 {
    if GetFileAttributesA(psz_path) != INVALID_FILE_ATTRIBUTES { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathFindFileNameA(psz_path: *const u8) -> *const u8 {
    if psz_path.is_null() {
        return ptr::null();
    }
    let mut last = psz_path;
    let mut p = psz_path;
    while *p != 0 {
        let ch = *p;
        if ch == b'\\' || ch == b'/' || ch == b':' {
            if *p.add(1) != 0 {
                last = p.add(1);
            }
        }
        p = p.add(1);
    }
    last
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCombineA(
    psz_dest: *mut u8,
    psz_dir: *const u8,
    psz_file: *const u8,
) -> *mut u8 {
    if psz_dest.is_null() {
        return ptr::null_mut();
    }
    let mut wdir = [0u16; MAX_PATH];
    let mut wfile = [0u16; MAX_PATH];
    let mut wdest = [0u16; MAX_PATH];
    if !psz_dir.is_null() {
        let mut i = 0usize;
        while i + 1 < MAX_PATH && *psz_dir.add(i) != 0 {
            wdir[i] = *psz_dir.add(i) as u16;
            i += 1;
        }
    }
    if !psz_file.is_null() {
        let mut i = 0usize;
        while i + 1 < MAX_PATH && *psz_file.add(i) != 0 {
            wfile[i] = *psz_file.add(i) as u16;
            i += 1;
        }
    }
    if PathCombineW(
        wdest.as_mut_ptr(),
        if psz_dir.is_null() { ptr::null() } else { wdir.as_ptr() },
        if psz_file.is_null() { ptr::null() } else { wfile.as_ptr() },
    )
    .is_null()
    {
        return ptr::null_mut();
    }
    let mut o = 0usize;
    while o + 1 < MAX_PATH && wdest[o] != 0 {
        *psz_dest.add(o) = (wdest[o] & 0xFF) as u8;
        o += 1;
    }
    *psz_dest.add(o) = 0;
    psz_dest
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathRemoveFileSpecW(psz_path: *mut u16) -> i32 {
    if PathCchRemoveFileSpec(psz_path, MAX_PATH) == 0 { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathRemoveFileSpecA(psz_path: *mut u8) -> i32 {
    if psz_path.is_null() {
        return 0;
    }
    let mut wbuf = [0u16; MAX_PATH];
    let mut i = 0usize;
    while i + 1 < MAX_PATH && *psz_path.add(i) != 0 {
        wbuf[i] = *psz_path.add(i) as u16;
        i += 1;
    }
    wbuf[i] = 0;
    if PathRemoveFileSpecW(wbuf.as_mut_ptr()) == 0 {
        return 0;
    }
    let mut o = 0usize;
    while o + 1 < MAX_PATH && wbuf[o] != 0 {
        *psz_path.add(o) = (wbuf[o] & 0xFF) as u8;
        o += 1;
    }
    *psz_path.add(o) = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathFindExtensionW(psz_path: *const u16) -> *const u16 {
    if psz_path.is_null() {
        return ptr::null();
    }
    let mut ext: *const u16 = ptr::null();
    let _ = PathCchFindExtension(psz_path, 32768, &mut ext);
    ext
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathFindExtensionA(psz_path: *const u8) -> *const u8 {
    if psz_path.is_null() {
        return ptr::null();
    }
    let mut last_dot: *const u8 = ptr::null();
    let mut p = psz_path;
    while *p != 0 {
        let c = *p;
        if c == b'.' {
            last_dot = p;
        } else if c == b'\\' || c == b'/' || c == b' ' {
            last_dot = ptr::null();
        }
        p = p.add(1);
    }
    if last_dot.is_null() { p } else { last_dot }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathAddBackslashW(psz_path: *mut u16) -> *mut u16 {
    if psz_path.is_null() {
        return ptr::null_mut();
    }
    let mut end: *mut u16 = ptr::null_mut();
    if PathCchAddBackslashEx(psz_path, MAX_PATH, &mut end, ptr::null_mut()) < 0 {
        ptr::null_mut()
    } else {
        end
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathAddBackslashA(psz_path: *mut u8) -> *mut u8 {
    if psz_path.is_null() {
        return ptr::null_mut();
    }
    let mut len = 0usize;
    while len < MAX_PATH && *psz_path.add(len) != 0 {
        len += 1;
    }
    if len > 0 && len + 1 < MAX_PATH {
        let last = *psz_path.add(len - 1);
        if last != b'\\' && last != b'/' {
            *psz_path.add(len) = b'\\';
            len += 1;
            *psz_path.add(len) = 0;
        }
    }
    psz_path.add(len)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathRemoveBackslashW(psz_path: *mut u16) -> *mut u16 {
    if psz_path.is_null() {
        return ptr::null_mut();
    }
    let mut end: *mut u16 = ptr::null_mut();
    let _ = PathCchRemoveBackslashEx(psz_path, MAX_PATH, &mut end, ptr::null_mut());
    end
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathRemoveBackslashA(psz_path: *mut u8) -> *mut u8 {
    if psz_path.is_null() {
        return ptr::null_mut();
    }
    let mut len = 0usize;
    while len < MAX_PATH && *psz_path.add(len) != 0 {
        len += 1;
    }
    if len > 1 && (*psz_path.add(len - 1) == b'\\' || *psz_path.add(len - 1) == b'/') {
        if !(len == 3 && *psz_path.add(1) == b':') {
            len -= 1;
            *psz_path.add(len) = 0;
        }
    }
    psz_path.add(len)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsRelativeW(psz_path: *const u16) -> i32 {
    if psz_path.is_null() || *psz_path == 0 {
        return 1;
    }
    let c0 = *psz_path;
    let c1 = *psz_path.add(1);
    if c0 == b'\\' as u16 || c0 == b'/' as u16 || c1 == b':' as u16 {
        0
    } else {
        1
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsRelativeA(psz_path: *const u8) -> i32 {
    if psz_path.is_null() || *psz_path == 0 {
        return 1;
    }
    let c0 = *psz_path;
    let c1 = *psz_path.add(1);
    if c0 == b'\\' || c0 == b'/' || c1 == b':' {
        0
    } else {
        1
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsDirectoryW(psz_path: *const u16) -> i32 {
    let attr = GetFileAttributesW(psz_path);
    if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        0x10
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsDirectoryA(psz_path: *const u8) -> i32 {
    let attr = GetFileAttributesA(psz_path);
    if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        0x10
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsFileSpecW(psz_path: *const u16) -> i32 {
    if psz_path.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while *psz_path.add(i) != 0 {
        let c = *psz_path.add(i);
        if c == b'\\' as u16 || c == b'/' as u16 || c == b':' as u16 {
            return 0;
        }
        i += 1;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsFileSpecA(psz_path: *const u8) -> i32 {
    if psz_path.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while *psz_path.add(i) != 0 {
        let c = *psz_path.add(i);
        if c == b'\\' || c == b'/' || c == b':' {
            return 0;
        }
        i += 1;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHStrDupW(psz: *const u16, ppwsz: *mut *mut u16) -> i32 {
    if ppwsz.is_null() {
        return 0x8007_0057u32 as i32;
    }
    *ppwsz = ptr::null_mut();
    if psz.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let len = utf16_zlen(psz);
    let dst = crate::cole_winrt::CoTaskMemAlloc((len + 1) * 2) as *mut u16;
    if dst.is_null() {
        return 0x8007_000Eu32 as i32;
    }
    for i in 0..=len {
        *dst.add(i) = *psz.add(i);
    }
    *ppwsz = dst;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHStrDupA(psz: *const u8, ppwsz: *mut *mut u16) -> i32 {
    if ppwsz.is_null() || psz.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let mut wbuf = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < wbuf.len() && *psz.add(i) != 0 {
        wbuf[i] = *psz.add(i) as u16;
        i += 1;
    }
    wbuf[i] = 0;
    SHStrDupW(wbuf.as_ptr(), ppwsz)
}
}

pub fn win_path_w_to_unix_buf(path: *const u16, out: &mut [u8]) -> usize {
    if !utf16_to_unix(path, out) {
        return 0;
    }
    let mut len = 0usize;
    while len < out.len() && out[len] != 0 {
        len += 1;
    }
    len
}

pub fn win_path_a_to_unix_buf(path: *const u8, out: &mut [u8]) -> usize {
    if !ansi_to_unix(path, out) {
        return 0;
    }
    let mut len = 0usize;
    while len < out.len() && out[len] != 0 {
        len += 1;
    }
    len
}

pub unsafe fn cole_register_host_fd(fd: i32, _append: bool) -> usize {
    alloc_pipe_handle(fd) as usize
}

pub unsafe fn cole_lookup_host_fd(handle: usize) -> Option<(i32, bool)> {
    handle_fd(handle as ColeHandle).map(|fd| (fd, false))
}

// ---------------------------------------------------------------------------
// Named Pipes, Hard Links, Volume Enumeration & GetFileInformationByName
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateNamedPipeW(
    _lp_name: *const u16,
    _dw_open_mode: u32,
    _dw_pipe_mode: u32,
    _n_max_instances: u32,
    _n_out_buffer_size: u32,
    _n_in_buffer_size: u32,
    _n_default_time_out: u32,
    _lp_security_attributes: *mut c_void,
) -> ColeHandle {
    let fd = memfd_create(b"cole_named_pipe\0".as_ptr(), 0);
    if fd < 0 {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    set_last_error(ERROR_SUCCESS);
    alloc_pipe_handle(fd)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateNamedPipeA(
    _lp_name: *const u8,
    dw_open_mode: u32,
    dw_pipe_mode: u32,
    n_max_instances: u32,
    n_out_buffer_size: u32,
    n_in_buffer_size: u32,
    n_default_time_out: u32,
    lp_security_attributes: *mut c_void,
) -> ColeHandle {
    CreateNamedPipeW(
        ptr::null(),
        dw_open_mode,
        dw_pipe_mode,
        n_max_instances,
        n_out_buffer_size,
        n_in_buffer_size,
        n_default_time_out,
        lp_security_attributes,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ConnectNamedPipe(
    _h_named_pipe: ColeHandle,
    lp_overlapped: *mut c_void,
) -> i32 {
    if !lp_overlapped.is_null() {
        set_last_error(535); // ERROR_PIPE_CONNECTED
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DisconnectNamedPipe(_h_named_pipe: ColeHandle) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNamedPipeHandleStateW(
    _h_named_pipe: ColeHandle,
    lp_state: *mut u32,
    lp_cur_instances: *mut u32,
    lp_max_collection_count: *mut u32,
    lp_collect_data_timeout: *mut u32,
    lp_user_name: *mut u16,
    n_max_user_name_size: u32,
) -> i32 {
    if !lp_state.is_null() { *lp_state = 0; }
    if !lp_cur_instances.is_null() { *lp_cur_instances = 1; }
    if !lp_max_collection_count.is_null() { *lp_max_collection_count = 0; }
    if !lp_collect_data_timeout.is_null() { *lp_collect_data_timeout = 0; }
    if !lp_user_name.is_null() && n_max_user_name_size > 0 {
        *lp_user_name = 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNamedPipeHandleStateA(
    h_named_pipe: ColeHandle,
    lp_state: *mut u32,
    lp_cur_instances: *mut u32,
    lp_max_collection_count: *mut u32,
    lp_collect_data_timeout: *mut u32,
    lp_user_name: *mut u8,
    n_max_user_name_size: u32,
) -> i32 {
    if !lp_user_name.is_null() && n_max_user_name_size > 0 {
        *lp_user_name = 0;
    }
    GetNamedPipeHandleStateW(
        h_named_pipe,
        lp_state,
        lp_cur_instances,
        lp_max_collection_count,
        lp_collect_data_timeout,
        ptr::null_mut(),
        0,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetNamedPipeHandleState(
    _h_named_pipe: ColeHandle,
    _lp_mode: *const u32,
    _lp_max_collection_count: *const u32,
    _lp_collect_data_timeout: *const u32,
) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitNamedPipeW(_lp_named_pipe_name: *const u16, _n_time_out: u32) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitNamedPipeA(_lp_named_pipe_name: *const u8, _n_time_out: u32) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TransactNamedPipe(
    _h_named_pipe: ColeHandle,
    _lp_in_buffer: *const c_void,
    _n_in_buffer_size: u32,
    _lp_out_buffer: *mut c_void,
    _n_out_buffer_size: u32,
    lp_bytes_read: *mut u32,
    _lp_overlapped: *mut c_void,
) -> i32 {
    if !lp_bytes_read.is_null() {
        *lp_bytes_read = 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CallNamedPipeW(
    _lp_named_pipe_name: *const u16,
    _lp_in_buffer: *const c_void,
    _n_in_buffer_size: u32,
    _lp_out_buffer: *mut c_void,
    _n_out_buffer_size: u32,
    lp_bytes_read: *mut u32,
    _n_time_out: u32,
) -> i32 {
    if !lp_bytes_read.is_null() {
        *lp_bytes_read = 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateHardLinkW(
    lp_file_name: *const u16,
    lp_existing_file_name: *const u16,
    _lp_security_attributes: *mut c_void,
) -> i32 {
    unsafe extern "C" {
        fn link(oldpath: *const u8, newpath: *const u8) -> i32;
    }
    let mut new_p = [0u8; 4096];
    let mut old_p = [0u8; 4096];
    if !utf16_to_unix(lp_file_name, &mut new_p) || !utf16_to_unix(lp_existing_file_name, &mut old_p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if link(old_p.as_ptr(), new_p.as_ptr()) == 0 {
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    CopyFileW(lp_existing_file_name, lp_file_name, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateHardLinkA(
    lp_file_name: *const u8,
    lp_existing_file_name: *const u8,
    _lp_security_attributes: *mut c_void,
) -> i32 {
    unsafe extern "C" {
        fn link(oldpath: *const u8, newpath: *const u8) -> i32;
    }
    let mut new_p = [0u8; 4096];
    let mut old_p = [0u8; 4096];
    if !ansi_to_unix(lp_file_name, &mut new_p) || !ansi_to_unix(lp_existing_file_name, &mut old_p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if link(old_p.as_ptr(), new_p.as_ptr()) == 0 {
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    CopyFileA(lp_existing_file_name, lp_file_name, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindFirstVolumeW(
    lpsz_volume_name: *mut u16,
    cch_buffer_length: u32,
) -> ColeHandle {
    let vol = b"\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\\0";
    if lpsz_volume_name.is_null() || (cch_buffer_length as usize) < vol.len() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    for (i, &b) in vol.iter().enumerate() {
        *lpsz_volume_name.add(i) = b as u16;
    }
    set_last_error(ERROR_SUCCESS);
    0x4FFF_0001usize as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindFirstVolumeA(
    lpsz_volume_name: *mut u8,
    cch_buffer_length: u32,
) -> ColeHandle {
    let vol = b"\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\\0";
    if lpsz_volume_name.is_null() || (cch_buffer_length as usize) < vol.len() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    core::ptr::copy_nonoverlapping(vol.as_ptr(), lpsz_volume_name, vol.len());
    set_last_error(ERROR_SUCCESS);
    0x4FFF_0001usize as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindNextVolumeW(
    _h_find_volume: ColeHandle,
    _lpsz_volume_name: *mut u16,
    _cch_buffer_length: u32,
) -> i32 {
    set_last_error(ERROR_NO_MORE_FILES);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindNextVolumeA(
    _h_find_volume: ColeHandle,
    _lpsz_volume_name: *mut u8,
    _cch_buffer_length: u32,
) -> i32 {
    set_last_error(ERROR_NO_MORE_FILES);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindVolumeClose(_h_find_volume: ColeHandle) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumePathNamesForVolumeNameW(
    _lpsz_volume_name: *const u16,
    lpsz_volume_path_names: *mut u16,
    cch_buffer_length: u32,
    lpcch_return_length: *mut u32,
) -> i32 {
    if !lpcch_return_length.is_null() {
        *lpcch_return_length = 5;
    }
    if lpsz_volume_path_names.is_null() || cch_buffer_length < 5 {
        set_last_error(234); // ERROR_MORE_DATA
        return 0;
    }
    *lpsz_volume_path_names.add(0) = b'C' as u16;
    *lpsz_volume_path_names.add(1) = b':' as u16;
    *lpsz_volume_path_names.add(2) = b'\\' as u16;
    *lpsz_volume_path_names.add(3) = 0;
    *lpsz_volume_path_names.add(4) = 0;
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumePathNamesForVolumeNameA(
    _lpsz_volume_name: *const u8,
    lpsz_volume_path_names: *mut u8,
    cch_buffer_length: u32,
    lpcch_return_length: *mut u32,
) -> i32 {
    if !lpcch_return_length.is_null() {
        *lpcch_return_length = 5;
    }
    if lpsz_volume_path_names.is_null() || cch_buffer_length < 5 {
        set_last_error(234); // ERROR_MORE_DATA
        return 0;
    }
    *lpsz_volume_path_names.add(0) = b'C';
    *lpsz_volume_path_names.add(1) = b':';
    *lpsz_volume_path_names.add(2) = b'\\';
    *lpsz_volume_path_names.add(3) = 0;
    *lpsz_volume_path_names.add(4) = 0;
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileInformationByName(
    _file_name: *const u16,
    _file_info_class: u32,
    _file_info_buf: *mut c_void,
    _file_info_buf_size: u32,
) -> i32 {
    // Indicar ERROR_NOT_SUPPORTED (50) para que Python 3.12 use el camino estándar GetFileAttributesExW / GetFileInformationByHandleEx
    set_last_error(50);
    0
}
}
