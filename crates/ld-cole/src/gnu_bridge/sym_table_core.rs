#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_controlfp(_new_control: u32, _mask: u32) -> u32 {
    0x0008_001F
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_invalid_parameter_noinfo() {}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_invalid_parameter_noinfo_noreturn() -> ! {
    gnu_ucrt_abort()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_invoke_watson(
    _expr: *const u16,
    _func: *const u16,
    _file: *const u16,
    _line: u32,
    _reserved: usize,
) -> ! {
    gnu_ucrt_abort()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wcscpy_s(dst: *mut u16, cap: usize, src: *const u16) -> i32 {
    if dst.is_null() || cap == 0 {
        return 22;
    }
    if src.is_null() {
        *dst = 0;
        return 22;
    }
    let mut i = 0usize;
    while i + 1 < cap && *src.add(i) != 0 {
        *dst.add(i) = *src.add(i);
        i += 1;
    }
    *dst.add(i) = 0;
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wcsncpy_s(
    dst: *mut u16,
    cap: usize,
    src: *const u16,
    count: usize,
) -> i32 {
    if dst.is_null() || cap == 0 {
        return 22;
    }
    if src.is_null() {
        *dst = 0;
        return 0;
    }
    let max_n = if count == usize::MAX { cap - 1 } else { count.min(cap - 1) };
    let mut i = 0usize;
    while i < max_n && *src.add(i) != 0 {
        *dst.add(i) = *src.add(i);
        i += 1;
    }
    *dst.add(i) = 0;
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wcscat_s(dst: *mut u16, cap: usize, src: *const u16) -> i32 {
    if dst.is_null() || cap == 0 || src.is_null() {
        return 22;
    }
    let mut dlen = 0usize;
    while dlen < cap && *dst.add(dlen) != 0 {
        dlen += 1;
    }
    if dlen >= cap {
        return 22;
    }
    gnu_msvcrt_wcscpy_s(dst.add(dlen), cap - dlen, src)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wcsncat_s(
    dst: *mut u16,
    cap: usize,
    src: *const u16,
    count: usize,
) -> i32 {
    if dst.is_null() || cap == 0 || src.is_null() {
        return 22;
    }
    let mut dlen = 0usize;
    while dlen < cap && *dst.add(dlen) != 0 {
        dlen += 1;
    }
    if dlen >= cap {
        return 22;
    }
    gnu_msvcrt_wcsncpy_s(dst.add(dlen), cap - dlen, src, count)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_strcpy_s(dst: *mut u8, cap: usize, src: *const u8) -> i32 {
    if dst.is_null() || cap == 0 {
        return 22;
    }
    if src.is_null() {
        *dst = 0;
        return 22;
    }
    let mut i = 0usize;
    while i + 1 < cap && *src.add(i) != 0 {
        *dst.add(i) = *src.add(i);
        i += 1;
    }
    *dst.add(i) = 0;
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_strncpy_s(
    dst: *mut u8,
    cap: usize,
    src: *const u8,
    count: usize,
) -> i32 {
    if dst.is_null() || cap == 0 {
        return 22;
    }
    if src.is_null() {
        *dst = 0;
        return 0;
    }
    let max_n = if count == usize::MAX { cap - 1 } else { count.min(cap - 1) };
    let mut i = 0usize;
    while i < max_n && *src.add(i) != 0 {
        *dst.add(i) = *src.add(i);
        i += 1;
    }
    *dst.add(i) = 0;
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_strcat_s(dst: *mut u8, cap: usize, src: *const u8) -> i32 {
    if dst.is_null() || cap == 0 || src.is_null() {
        return 22;
    }
    let mut dlen = 0usize;
    while dlen < cap && *dst.add(dlen) != 0 {
        dlen += 1;
    }
    if dlen >= cap {
        return 22;
    }
    gnu_msvcrt_strcpy_s(dst.add(dlen), cap - dlen, src)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_strncat_s(
    dst: *mut u8,
    cap: usize,
    src: *const u8,
    count: usize,
) -> i32 {
    if dst.is_null() || cap == 0 || src.is_null() {
        return 22;
    }
    let mut dlen = 0usize;
    while dlen < cap && *dst.add(dlen) != 0 {
        dlen += 1;
    }
    if dlen >= cap {
        return 22;
    }
    gnu_msvcrt_strncpy_s(dst.add(dlen), cap - dlen, src, count)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_memcpy_s(
    dst: *mut c_void,
    dst_size: usize,
    src: *const c_void,
    count: usize,
) -> i32 {
    if count == 0 {
        return 0;
    }
    if dst.is_null() || src.is_null() || count > dst_size {
        return 22;
    }
    let _ = memcpy(dst, src, count);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_memmove_s(
    dst: *mut c_void,
    dst_size: usize,
    src: *const c_void,
    count: usize,
) -> i32 {
    if count == 0 {
        return 0;
    }
    if dst.is_null() || src.is_null() || count > dst_size {
        return 22;
    }
    let _ = memmove(dst, src, count);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_lock(_locknum: i32) {}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_unlock(_locknum: i32) {}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_dllonexit(
    func: Option<unsafe extern "win64" fn()>,
    _pbegin: *mut *mut usize,
    _pend: *mut *mut usize,
) -> Option<unsafe extern "win64" fn()> {
    let _ = gnu_ucrt_crt_atexit(func);
    func
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_crt_debugger_hook(_reserved: i32) {}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_ismbblead(_c: u32) -> i32 {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_putenv(envstring: *const u8) -> i32 {
    if envstring.is_null() {
        return -1;
    }
    let mut name = [0u8; 256];
    let mut i = 0usize;
    while i < 255 && *envstring.add(i) != 0 && *envstring.add(i) != b'=' {
        name[i] = *envstring.add(i);
        i += 1;
    }
    if i == 0 || *envstring.add(i) != b'=' {
        return -1;
    }
    name[i] = 0;
    let val = envstring.add(i + 1);
    if crate::cole_env::SetEnvironmentVariableA(name.as_ptr(), val) != 0 {
        0
    } else {
        -1
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wputenv(envstring: *const u16) -> i32 {
    if envstring.is_null() {
        return -1;
    }
    let mut buf = [0u8; 1024];
    utf16_z_to_utf8(envstring, &mut buf);
    gnu_msvcrt_putenv(buf.as_ptr())
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_putenv_s(name: *const u8, val: *const u8) -> i32 {
    if name.is_null() || val.is_null() {
        return 22;
    }
    if crate::cole_env::SetEnvironmentVariableA(name, val) != 0 {
        0
    } else {
        22
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wputenv_s(name: *const u16, val: *const u16) -> i32 {
    if name.is_null() || val.is_null() {
        return 22;
    }
    if crate::cole_env::SetEnvironmentVariableW(name, val) != 0 {
        0
    } else {
        22
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fopen_s(
    pfile: *mut *mut c_void,
    filename: *const u8,
    mode: *const u8,
) -> i32 {
    if pfile.is_null() {
        return 22;
    }
    let f = gnu_ucrt_fopen(filename, mode);
    *pfile = f;
    if f.is_null() { 2 } else { 0 }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_wfopen_s(
    pfile: *mut *mut c_void,
    filename: *const u16,
    mode: *const u16,
) -> i32 {
    if pfile.is_null() {
        return 22;
    }
    let f = gnu_ucrt_wfopen(filename, mode);
    *pfile = f;
    if f.is_null() { 2 } else { 0 }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_tolower(c: i32) -> i32 {
    if c >= b'A' as i32 && c <= b'Z' as i32 {
        c + 32
    } else {
        c
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_toupper(c: i32) -> i32 {
    if c >= b'a' as i32 && c <= b'z' as i32 {
        c - 32
    } else {
        c
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_atoi(s: *const u8) -> i32 {
    gnu_ucrt_atoi64(s) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_atoi64(s: *const u8) -> i64 {
    if s.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while *s.add(i) == b' ' || *s.add(i) == b'\t' || *s.add(i) == b'\r' || *s.add(i) == b'\n' {
        i += 1;
    }
    let mut sign = 1i64;
    if *s.add(i) == b'-' {
        sign = -1;
        i += 1;
    } else if *s.add(i) == b'+' {
        i += 1;
    }
    let mut v = 0i64;
    loop {
        let c = *s.add(i);
        if c < b'0' || c > b'9' {
            break;
        }
        v = v.wrapping_mul(10).wrapping_add((c - b'0') as i64);
        i += 1;
    }
    v * sign
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wtoi64(s: *const u16) -> i64 {
    if s.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while *s.add(i) == b' ' as u16 || *s.add(i) == b'\t' as u16 {
        i += 1;
    }
    let mut sign = 1i64;
    if *s.add(i) == b'-' as u16 {
        sign = -1;
        i += 1;
    } else if *s.add(i) == b'+' as u16 {
        i += 1;
    }
    let mut v = 0i64;
    loop {
        let c = *s.add(i);
        if c < b'0' as u16 || c > b'9' as u16 {
            break;
        }
        v = v.wrapping_mul(10).wrapping_add((c - b'0' as u16) as i64);
        i += 1;
    }
    v * sign
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_advapi_initialize_security_descriptor(
    p_sd: *mut u8,
    revision: u32,
) -> i32 {
    if p_sd.is_null() || revision != 1 {
        set_last_error(87);
        return 0;
    }
    core::ptr::write_bytes(p_sd, 0, 40);
    *p_sd = 1; // SECURITY_DESCRIPTOR_REVISION
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_advapi_set_security_descriptor_dacl(
    p_sd: *mut u8,
    dacl_present: i32,
    _p_dacl: *const c_void,
    _dacl_defaulted: i32,
) -> i32 {
    if p_sd.is_null() {
        set_last_error(87);
        return 0;
    }
    let ctrl_ptr = p_sd.add(2) as *mut u16;
    let mut ctrl = core::ptr::read_unaligned(ctrl_ptr);
    if dacl_present != 0 {
        ctrl |= 0x0004; // SE_DACL_PRESENT
    } else {
        ctrl &= !0x0004;
    }
    core::ptr::write_unaligned(ctrl_ptr, ctrl);
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_advapi_set_security_descriptor_owner(
    p_sd: *mut u8,
    _owner: *const c_void,
    _defaulted: i32,
) -> i32 {
    if p_sd.is_null() {
        set_last_error(87);
        return 0;
    }
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_advapi_is_valid_security_descriptor(p_sd: *const u8) -> i32 {
    if p_sd.is_null() { 0 } else { 1 }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_psapi_get_module_file_name_ex_w(
    _hprocess: ColeHandle,
    hmodule: ColePtr,
    lp_filename: *mut u16,
    n_size: u32,
) -> u32 {
    GetModuleFileNameW(hmodule, lp_filename, n_size)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_psapi_get_module_file_name_ex_a(
    _hprocess: ColeHandle,
    hmodule: ColePtr,
    lp_filename: *mut u8,
    n_size: u32,
) -> u32 {
    GetModuleFileNameA(hmodule, lp_filename, n_size)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_psapi_get_module_base_name_w(
    _hprocess: ColeHandle,
    hmodule: ColePtr,
    lp_basename: *mut u16,
    n_size: u32,
) -> u32 {
    if lp_basename.is_null() || n_size == 0 {
        return 0;
    }
    let mut full = [0u16; 520];
    let len = GetModuleFileNameW(hmodule, full.as_mut_ptr(), 520) as usize;
    let mut start = 0usize;
    for i in 0..len {
        if full[i] == b'\\' as u16 || full[i] == b'/' as u16 {
            start = i + 1;
        }
    }
    let leaf = &full[start..len];
    let copy = leaf.len().min(n_size as usize - 1);
    for i in 0..copy {
        *lp_basename.add(i) = leaf[i];
    }
    *lp_basename.add(copy) = 0;
    copy as u32
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_psapi_get_module_base_name_a(
    _hprocess: ColeHandle,
    hmodule: ColePtr,
    lp_basename: *mut u8,
    n_size: u32,
) -> u32 {
    if lp_basename.is_null() || n_size == 0 {
        return 0;
    }
    let mut wbuf = [0u16; 260];
    let n = gnu_psapi_get_module_base_name_w(_hprocess, hmodule, wbuf.as_mut_ptr(), 260) as usize;
    let copy = n.min(n_size as usize - 1);
    for i in 0..copy {
        *lp_basename.add(i) = (wbuf[i] & 0xFF) as u8;
    }
    *lp_basename.add(copy) = 0;
    copy as u32
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_wintrust_win_verify_trust(
    _hwnd: ColePtr,
    _action_id: *const c_void,
    _data: *mut c_void,
) -> i32 {
    0 // ERROR_SUCCESS
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_disable_thread_library_calls(h_lib_module: ColePtr) -> i32 {
    let _ = crate::ldr_api::ColeLdrDisableThreadCallouts(h_lib_module);
    set_last_error(0);
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ntdll_nt_query_information_thread(
    thread_handle: ColeHandle,
    thread_info_class: u32,
    thread_info: *mut c_void,
    thread_info_length: u32,
    return_length: *mut u32,
) -> i32 {
    if thread_info.is_null() {
        return -1073741811; // STATUS_INVALID_PARAMETER
    }
    core::ptr::write_bytes(thread_info as *mut u8, 0, thread_info_length as usize);
    match thread_info_class {
        0 => {
            // ThreadBasicInformation (48 bytes on x64)
            if thread_info_length < 48 {
                return -1073741820; // STATUS_INFO_LENGTH_MISMATCH
            }
            let tid = crate::cole_sync::GetThreadId(thread_handle) as usize;
            let pid = unsafe { getpid() as usize };
            *(thread_info as *mut i32) = 259; // STILL_ACTIVE
            *((thread_info as *mut u8).add(8) as *mut usize) = current_teb() as usize;
            *((thread_info as *mut u8).add(16) as *mut usize) = pid;
            *((thread_info as *mut u8).add(24) as *mut usize) = tid;
            *((thread_info as *mut u8).add(32) as *mut usize) = !0usize;
            *((thread_info as *mut u8).add(40) as *mut i32) = 8;
            *((thread_info as *mut u8).add(44) as *mut i32) = 8;
            if !return_length.is_null() {
                *return_length = 48;
            }
            0
        }
        9 => {
            // ThreadQuerySetWin32StartAddress (8 bytes on x64)
            if thread_info_length < 8 {
                return -1073741820;
            }
            if !return_length.is_null() {
                *return_length = 8;
            }
            0
        }
        _ => {
            if !return_length.is_null() {
                *return_length = thread_info_length;
            }
            0
        }
    }
}

// ============================================================================
// MSVCRT / UCRT & MinGW-w64 / Python / Ren'Py Full Compatibility Extensions
// ============================================================================

#[repr(C)]
#[derive(Copy, Clone)]
pub struct MsvcrtIobuf {
    pub _ptr: *mut u8,
    pub _cnt: i32,
    pub _base: *mut u8,
    pub _flag: i32,
    pub _file: i32,
    pub _charbuf: i32,
    pub _bufsiz: i32,
    pub _tmpfname: *mut u8,
}
unsafe impl Sync for MsvcrtIobuf {}

static MSVCRT_IOB_TABLE: SyncCell<[MsvcrtIobuf; 3]> = SyncCell::new([
    MsvcrtIobuf { _ptr: core::ptr::null_mut(), _cnt: 0, _base: core::ptr::null_mut(), _flag: 1, _file: 0, _charbuf: 0, _bufsiz: 0, _tmpfname: core::ptr::null_mut() },
    MsvcrtIobuf { _ptr: core::ptr::null_mut(), _cnt: 0, _base: core::ptr::null_mut(), _flag: 2, _file: 1, _charbuf: 0, _bufsiz: 0, _tmpfname: core::ptr::null_mut() },
    MsvcrtIobuf { _ptr: core::ptr::null_mut(), _cnt: 0, _base: core::ptr::null_mut(), _flag: 2, _file: 2, _charbuf: 0, _bufsiz: 0, _tmpfname: core::ptr::null_mut() },
]);

unsafe extern "win64" fn gnu_msvcrt_iob_func() -> *mut MsvcrtIobuf {
    MSVCRT_IOB_TABLE.get() as *mut MsvcrtIobuf
}

#[inline]
pub unsafe fn norm_c_stream(stream: *mut c_void) -> *mut c_void {
    if stream.is_null() {
        return core::ptr::null_mut();
    }
    let addr = stream as usize;
    let iob_base = MSVCRT_IOB_TABLE.get() as usize;
    let elem_sz = core::mem::size_of::<MsvcrtIobuf>();
    if addr >= iob_base && addr < iob_base + elem_sz * 3 {
        let idx = (addr - iob_base) / elem_sz;
        return gnu_ucrt_acrt_iob_func(idx as u32);
    }
    if addr <= 2 {
        return gnu_ucrt_acrt_iob_func(addr as u32);
    }
    stream
}

unsafe extern "win64" fn gnu_ucrt_wcsdup(src: *const u16) -> *mut u16 {
    if src.is_null() {
        return core::ptr::null_mut();
    }
    let len = gnu_ucrt_wcslen(src);
    let bytes = (len + 1) * 2;
    let dst = malloc(bytes) as *mut u16;
    if !dst.is_null() {
        core::ptr::copy_nonoverlapping(src, dst, len + 1);
    }
    dst
}



#[inline]
fn towlower_ascii(c: u16) -> u16 {
    if c >= b'A' as u16 && c <= b'Z' as u16 {
        c + 32
    } else {
        c
    }
}

#[inline]
fn towupper_ascii(c: u16) -> u16 {
    if c >= b'a' as u16 && c <= b'z' as u16 {
        c - 32
    } else {
        c
    }
}

unsafe extern "win64" fn gnu_ucrt_wcsicmp(s1: *const u16, s2: *const u16) -> i32 {
    if s1.is_null() && s2.is_null() {
        return 0;
    }
    if s1.is_null() {
        return -1;
    }
    if s2.is_null() {
        return 1;
    }
    let mut i = 0usize;
    loop {
        let a = towlower_ascii(*s1.add(i));
        let b = towlower_ascii(*s2.add(i));
        if a != b {
            return if a < b { -1 } else { 1 };
        }
        if a == 0 {
            return 0;
        }
        i += 1;
    }
}

unsafe extern "win64" fn gnu_ucrt_wcsnicmp(s1: *const u16, s2: *const u16, n: usize) -> i32 {
    if n == 0 {
        return 0;
    }
    if s1.is_null() && s2.is_null() {
        return 0;
    }
    if s1.is_null() {
        return -1;
    }
    if s2.is_null() {
        return 1;
    }
    let mut i = 0usize;
    while i < n {
        let a = towlower_ascii(*s1.add(i));
        let b = towlower_ascii(*s2.add(i));
        if a != b {
            return if a < b { -1 } else { 1 };
        }
        if a == 0 {
            return 0;
        }
        i += 1;
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_wcschr(s: *const u16, ch: u16) -> *mut u16 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == ch {
            return s.add(i) as *mut u16;
        }
        if c == 0 {
            return core::ptr::null_mut();
        }
        i += 1;
    }
}

unsafe extern "win64" fn gnu_ucrt_wcsrchr(s: *const u16, ch: u16) -> *mut u16 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let mut last: *mut u16 = core::ptr::null_mut();
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == ch {
            last = s.add(i) as *mut u16;
        }
        if c == 0 {
            return last;
        }
        i += 1;
    }
}

unsafe extern "win64" fn gnu_ucrt_wcsstr(haystack: *const u16, needle: *const u16) -> *mut u16 {
    if haystack.is_null() || needle.is_null() {
        return core::ptr::null_mut();
    }
    let nlen = gnu_ucrt_wcslen(needle);
    if nlen == 0 {
        return haystack as *mut u16;
    }
    let hlen = gnu_ucrt_wcslen(haystack);
    if hlen < nlen {
        return core::ptr::null_mut();
    }
    let max_i = hlen - nlen;
    let mut i = 0usize;
    while i <= max_i {
        if gnu_ucrt_wcsncmp(haystack.add(i), needle, nlen) == 0 {
            return haystack.add(i) as *mut u16;
        }
        i += 1;
    }
    core::ptr::null_mut()
}

unsafe extern "win64" fn gnu_ucrt_wcspbrk(s: *const u16, accept: *const u16) -> *mut u16 {
    if s.is_null() || accept.is_null() {
        return core::ptr::null_mut();
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == 0 {
            return core::ptr::null_mut();
        }
        if !gnu_ucrt_wcschr(accept, c).is_null() {
            return s.add(i) as *mut u16;
        }
        i += 1;
    }
}

unsafe extern "win64" fn gnu_ucrt_wcsspn(s: *const u16, accept: *const u16) -> usize {
    if s.is_null() || accept.is_null() {
        return 0;
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == 0 || gnu_ucrt_wcschr(accept, c).is_null() {
            return i;
        }
        i += 1;
    }
}

unsafe extern "win64" fn gnu_ucrt_wcscspn(s: *const u16, reject: *const u16) -> usize {
    if s.is_null() {
        return 0;
    }
    if reject.is_null() {
        return gnu_ucrt_wcslen(s);
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == 0 || !gnu_ucrt_wcschr(reject, c).is_null() {
            return i;
        }
        i += 1;
    }
}

static WCSTOK_STATE: SyncCell<*mut u16> = SyncCell::new(core::ptr::null_mut());

unsafe extern "win64" fn gnu_ucrt_wcstok_s(
    s: *mut u16,
    delim: *const u16,
    ctx: *mut *mut u16,
) -> *mut u16 {
    if delim.is_null() || ctx.is_null() {
        return core::ptr::null_mut();
    }
    let mut cur = if !s.is_null() { s } else { *ctx };
    if cur.is_null() {
        return core::ptr::null_mut();
    }
    while *cur != 0 && !gnu_ucrt_wcschr(delim, *cur).is_null() {
        cur = cur.add(1);
    }
    if *cur == 0 {
        *ctx = cur;
        return core::ptr::null_mut();
    }
    let token = cur;
    while *cur != 0 && gnu_ucrt_wcschr(delim, *cur).is_null() {
        cur = cur.add(1);
    }
    if *cur != 0 {
        *cur = 0;
        *ctx = cur.add(1);
    } else {
        *ctx = cur;
    }
    token
}

unsafe extern "win64" fn gnu_ucrt_wcstok(
    s: *mut u16,
    delim: *const u16,
    ctx: *mut *mut u16,
) -> *mut u16 {
    let state_ptr = if !ctx.is_null() && (ctx as usize) > 0x10000 {
        ctx
    } else {
        WCSTOK_STATE.get()
    };
    gnu_ucrt_wcstok_s(s, delim, state_ptr)
}

unsafe extern "win64" fn gnu_ucrt_wcscpy(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let mut i = 0usize;
    loop {
        let c = *src.add(i);
        *dst.add(i) = c;
        if c == 0 {
            break;
        }
        i += 1;
    }
    dst
}

unsafe extern "win64" fn gnu_ucrt_wcsncpy(dst: *mut u16, src: *const u16, count: usize) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let mut i = 0usize;
    while i < count {
        let c = *src.add(i);
        *dst.add(i) = c;
        i += 1;
        if c == 0 {
            while i < count {
                *dst.add(i) = 0;
                i += 1;
            }
            break;
        }
    }
    dst
}

unsafe extern "win64" fn gnu_ucrt_wcscat(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let dlen = gnu_ucrt_wcslen(dst);
    gnu_ucrt_wcscpy(dst.add(dlen), src);
    dst
}

unsafe extern "win64" fn gnu_ucrt_wcsncat(dst: *mut u16, src: *const u16, count: usize) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let dlen = gnu_ucrt_wcslen(dst);
    let mut i = 0usize;
    while i < count {
        let c = *src.add(i);
        if c == 0 {
            break;
        }
        *dst.add(dlen + i) = c;
        i += 1;
    }
    *dst.add(dlen + i) = 0;
    dst
}

unsafe extern "win64" fn gnu_ucrt_wcsncat_s(
    dst: *mut u16,
    dst_sz: usize,
    src: *const u16,
    count: usize,
) -> i32 {
    if dst.is_null() || dst_sz == 0 {
        return 22;
    }
    if src.is_null() {
        return 0;
    }
    let dlen = gnu_ucrt_wcslen(dst);
    if dlen >= dst_sz {
        return 22;
    }
    let avail = dst_sz - dlen - 1;
    let lim = if count == usize::MAX { avail } else { count.min(avail) };
    let mut i = 0usize;
    while i < lim {
        let c = *src.add(i);
        if c == 0 {
            break;
        }
        *dst.add(dlen + i) = c;
        i += 1;
    }
    *dst.add(dlen + i) = 0;
    0
}

unsafe extern "win64" fn gnu_ucrt_wcslwr(s: *mut u16) -> *mut u16 {
    if s.is_null() {
        return s;
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == 0 {
            break;
        }
        *s.add(i) = towlower_ascii(c);
        i += 1;
    }
    s
}

unsafe extern "win64" fn gnu_ucrt_wcslwr_s(s: *mut u16, sz: usize) -> i32 {
    if s.is_null() || sz == 0 {
        return 22;
    }
    let mut i = 0usize;
    while i < sz {
        let c = *s.add(i);
        if c == 0 {
            return 0;
        }
        *s.add(i) = towlower_ascii(c);
        i += 1;
    }
    22
}

unsafe extern "win64" fn gnu_ucrt_wcsupr(s: *mut u16) -> *mut u16 {
    if s.is_null() {
        return s;
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == 0 {
            break;
        }
        *s.add(i) = towupper_ascii(c);
        i += 1;
    }
    s
}

unsafe extern "win64" fn gnu_ucrt_wcsupr_s(s: *mut u16, sz: usize) -> i32 {
    if s.is_null() || sz == 0 {
        return 22;
    }
    let mut i = 0usize;
    while i < sz {
        let c = *s.add(i);
        if c == 0 {
            return 0;
        }
        *s.add(i) = towupper_ascii(c);
        i += 1;
    }
    22
}

unsafe extern "win64" fn gnu_ucrt_wmemcpy(dst: *mut u16, src: *const u16, n: usize) -> *mut u16 {
    if !dst.is_null() && !src.is_null() && n > 0 {
        core::ptr::copy_nonoverlapping(src, dst, n);
    }
    dst
}

unsafe extern "win64" fn gnu_ucrt_wmemmove(dst: *mut u16, src: *const u16, n: usize) -> *mut u16 {
    if !dst.is_null() && !src.is_null() && n > 0 {
        core::ptr::copy(src, dst, n);
    }
    dst
}

unsafe extern "win64" fn gnu_ucrt_wmemset(dst: *mut u16, val: u16, n: usize) -> *mut u16 {
    if !dst.is_null() {
        let mut i = 0usize;
        while i < n {
            *dst.add(i) = val;
            i += 1;
        }
    }
    dst
}

unsafe extern "win64" fn gnu_ucrt_wmemchr(s: *const u16, val: u16, n: usize) -> *mut u16 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let mut i = 0usize;
    while i < n {
        if *s.add(i) == val {
            return s.add(i) as *mut u16;
        }
        i += 1;
    }
    core::ptr::null_mut()
}

unsafe extern "win64" fn gnu_ucrt_wmemcmp(s1: *const u16, s2: *const u16, n: usize) -> i32 {
    gnu_ucrt_wcsncmp(s1, s2, n)
}

unsafe fn wcs_to_ascii_stack(src: *const u16, buf: &mut [u8]) -> usize {
    if src.is_null() {
        buf[0] = 0;
        return 0;
    }
    let mut i = 0usize;
    while i + 1 < buf.len() {
        let c = *src.add(i);
        if c == 0 {
            break;
        }
        buf[i] = if c < 128 { c as u8 } else { b'?' };
        i += 1;
    }
    buf[i] = 0;
    i
}

unsafe extern "win64" fn gnu_ucrt_wcstoll(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
) -> i64 {
    let mut buf = [0u8; 256];
    wcs_to_ascii_stack(nptr, &mut buf);
    let mut c_end: *mut u8 = core::ptr::null_mut();
    let val = libc_strtoll(buf.as_ptr(), &mut c_end, base);
    if !endptr.is_null() && !nptr.is_null() {
        let off = if !c_end.is_null() {
            (c_end as usize).saturating_sub(buf.as_ptr() as usize)
        } else {
            0
        };
        *endptr = nptr.add(off) as *mut u16;
    }
    val
}

unsafe extern "win64" fn gnu_ucrt_wcstoull(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
) -> u64 {
    let mut buf = [0u8; 256];
    wcs_to_ascii_stack(nptr, &mut buf);
    let mut c_end: *mut u8 = core::ptr::null_mut();
    let val = libc_strtoull(buf.as_ptr(), &mut c_end, base);
    if !endptr.is_null() && !nptr.is_null() {
        let off = if !c_end.is_null() {
            (c_end as usize).saturating_sub(buf.as_ptr() as usize)
        } else {
            0
        };
        *endptr = nptr.add(off) as *mut u16;
    }
    val
}

unsafe extern "win64" fn gnu_ucrt_wcstol(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
) -> i32 {
    gnu_ucrt_wcstoll(nptr, endptr, base) as i32
}

unsafe extern "win64" fn gnu_ucrt_wcstoul(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
) -> u32 {
    gnu_ucrt_wcstoull(nptr, endptr, base) as u32
}

unsafe extern "win64" fn gnu_ucrt_wcstod(nptr: *const u16, endptr: *mut *mut u16) -> f64 {
    let mut buf = [0u8; 256];
    wcs_to_ascii_stack(nptr, &mut buf);
    let mut c_end: *mut u8 = core::ptr::null_mut();
    let val = strtod(buf.as_ptr(), &mut c_end);
    if !endptr.is_null() && !nptr.is_null() {
        let off = if !c_end.is_null() {
            (c_end as usize).saturating_sub(buf.as_ptr() as usize)
        } else {
            0
        };
        *endptr = nptr.add(off) as *mut u16;
    }
    val
}

unsafe extern "win64" fn gnu_ucrt_wcstof(nptr: *const u16, endptr: *mut *mut u16) -> f32 {
    gnu_ucrt_wcstod(nptr, endptr) as f32
}

unsafe extern "win64" fn gnu_ucrt_wtoi(nptr: *const u16) -> i32 {
    gnu_ucrt_wcstoll(nptr, core::ptr::null_mut(), 10) as i32
}

unsafe extern "win64" fn gnu_ucrt_wtoi64(nptr: *const u16) -> i64 {
    gnu_ucrt_wcstoll(nptr, core::ptr::null_mut(), 10)
}

unsafe extern "win64" fn gnu_ucrt_wtof(nptr: *const u16) -> f64 {
    gnu_ucrt_wcstod(nptr, core::ptr::null_mut())
}

unsafe extern "win64" fn gnu_ucrt_itow(val: i32, dst: *mut u16, radix: i32) -> *mut u16 {
    gnu_ucrt_i64tow(val as i64, dst, radix)
}

unsafe extern "win64" fn gnu_ucrt_i64tow(val: i64, dst: *mut u16, radix: i32) -> *mut u16 {
    if dst.is_null() {
        return dst;
    }
    let base = if radix >= 2 && radix <= 36 { radix as u64 } else { 10 };
    let neg = val < 0 && base == 10;
    let uval = if neg { (-(val as i128)) as u64 } else { val as u64 };
    gnu_ucrt_ui64tow_inner(uval, neg, dst, base)
}

unsafe extern "win64" fn gnu_ucrt_ui64tow(val: u64, dst: *mut u16, radix: i32) -> *mut u16 {
    if dst.is_null() {
        return dst;
    }
    let base = if radix >= 2 && radix <= 36 { radix as u64 } else { 10 };
    gnu_ucrt_ui64tow_inner(val, false, dst, base)
}

unsafe fn gnu_ucrt_ui64tow_inner(mut val: u64, neg: bool, dst: *mut u16, base: u64) -> *mut u16 {
    let mut tmp = [0u16; 68];
    let mut n = 0usize;
    if val == 0 {
        tmp[n] = b'0' as u16;
        n += 1;
    } else {
        while val > 0 {
            let d = (val % base) as u8;
            tmp[n] = if d < 10 { (b'0' + d) as u16 } else { (b'a' + (d - 10)) as u16 };
            n += 1;
            val /= base;
        }
    }
    let mut out = 0usize;
    if neg {
        *dst.add(out) = b'-' as u16;
        out += 1;
    }
    while n > 0 {
        n -= 1;
        *dst.add(out) = tmp[n];
        out += 1;
    }
    *dst.add(out) = 0;
    dst
}

unsafe extern "win64" fn gnu_ucrt_itow_s(val: i32, dst: *mut u16, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_itow(val, dst, radix);
    0
}

unsafe extern "win64" fn gnu_ucrt_ultow_s(val: u32, dst: *mut u16, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_ui64tow(val as u64, dst, radix);
    0
}

unsafe extern "win64" fn gnu_ucrt_i64tow_s(val: i64, dst: *mut u16, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_i64tow(val, dst, radix);
    0
}

unsafe extern "win64" fn gnu_ucrt_ui64tow_s(val: u64, dst: *mut u16, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_ui64tow(val, dst, radix);
    0
}

unsafe extern "win64" fn gnu_ucrt_itoa(val: i32, dst: *mut u8, radix: i32) -> *mut u8 {
    gnu_ucrt_i64toa(val as i64, dst, radix)
}

unsafe extern "win64" fn gnu_ucrt_i64toa(val: i64, dst: *mut u8, radix: i32) -> *mut u8 {
    if dst.is_null() {
        return dst;
    }
    let mut wbuf = [0u16; 68];
    gnu_ucrt_i64tow(val, wbuf.as_mut_ptr(), radix);
    let mut i = 0usize;
    loop {
        let c = wbuf[i] as u8;
        *dst.add(i) = c;
        if c == 0 {
            break;
        }
        i += 1;
    }
    dst
}

unsafe extern "win64" fn gnu_ucrt_ui64toa(val: u64, dst: *mut u8, radix: i32) -> *mut u8 {
    if dst.is_null() {
        return dst;
    }
    let mut wbuf = [0u16; 68];
    gnu_ucrt_ui64tow(val, wbuf.as_mut_ptr(), radix);
    let mut i = 0usize;
    loop {
        let c = wbuf[i] as u8;
        *dst.add(i) = c;
        if c == 0 {
            break;
        }
        i += 1;
    }
    dst
}

unsafe extern "win64" fn gnu_ucrt_itoa_s(val: i32, dst: *mut u8, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_itoa(val, dst, radix);
    0
}

unsafe extern "win64" fn gnu_ucrt_ultoa_s(val: u32, dst: *mut u8, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_ui64toa(val as u64, dst, radix);
    0
}

unsafe extern "win64" fn gnu_ucrt_i64toa_s(val: i64, dst: *mut u8, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_i64toa(val, dst, radix);
    0
}

unsafe extern "win64" fn gnu_ucrt_ui64toa_s(val: u64, dst: *mut u8, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_ui64toa(val, dst, radix);
    0
}

// Narrow String Functions (Win64 ABI)




unsafe extern "win64" fn gnu_ucrt_strcpy(dst: *mut u8, src: *const u8) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let mut i = 0usize;
    loop {
        let c = *src.add(i);
        *dst.add(i) = c;
        if c == 0 {
            break;
        }
        i += 1;
    }
    dst
}



unsafe extern "win64" fn gnu_ucrt_strcat(dst: *mut u8, src: *const u8) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let dlen = strlen((dst) as *const i8);
    gnu_ucrt_strcpy(dst.add(dlen), src);
    dst
}

unsafe extern "win64" fn gnu_ucrt_strncat(dst: *mut u8, src: *const u8, count: usize) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let dlen = strlen((dst) as *const i8);
    let mut i = 0usize;
    while i < count {
        let c = *src.add(i);
        if c == 0 {
            break;
        }
        *dst.add(dlen + i) = c;
        i += 1;
    }
    *dst.add(dlen + i) = 0;
    dst
}

unsafe extern "win64" fn gnu_ucrt_strcat_s(dst: *mut u8, dst_sz: usize, src: *const u8) -> i32 {
    gnu_ucrt_strncat_s(dst, dst_sz, src, usize::MAX)
}

unsafe extern "win64" fn gnu_ucrt_strncat_s(
    dst: *mut u8,
    dst_sz: usize,
    src: *const u8,
    count: usize,
) -> i32 {
    if dst.is_null() || dst_sz == 0 {
        return 22;
    }
    if src.is_null() {
        return 0;
    }
    let dlen = gnu_ucrt_strnlen(dst, dst_sz);
    if dlen >= dst_sz {
        return 22;
    }
    let avail = dst_sz - dlen - 1;
    let lim = if count == usize::MAX { avail } else { count.min(avail) };
    let mut i = 0usize;
    while i < lim {
        let c = *src.add(i);
        if c == 0 {
            break;
        }
        *dst.add(dlen + i) = c;
        i += 1;
    }
    *dst.add(dlen + i) = 0;
    0
}







unsafe extern "win64" fn gnu_ucrt_strpbrk(s: *const u8, accept: *const u8) -> *mut u8 {
    if s.is_null() || accept.is_null() {
        return core::ptr::null_mut();
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == 0 {
            return core::ptr::null_mut();
        }
        if !gnu_ucrt_strchr(accept, c as i32).is_null() {
            return s.add(i) as *mut u8;
        }
        i += 1;
    }
}

unsafe extern "win64" fn gnu_ucrt_strspn(s: *const u8, accept: *const u8) -> usize {
    if s.is_null() || accept.is_null() {
        return 0;
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == 0 || gnu_ucrt_strchr(accept, c as i32).is_null() {
            return i;
        }
        i += 1;
    }
}

unsafe extern "win64" fn gnu_ucrt_strcspn(s: *const u8, reject: *const u8) -> usize {
    if s.is_null() {
        return 0;
    }
    if reject.is_null() {
        return strlen((s) as *const i8);
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == 0 || !gnu_ucrt_strchr(reject, c as i32).is_null() {
            return i;
        }
        i += 1;
    }
}

static STRTOK_STATE: SyncCell<*mut u8> = SyncCell::new(core::ptr::null_mut());

unsafe extern "win64" fn gnu_ucrt_strtok_s(
    s: *mut u8,
    delim: *const u8,
    ctx: *mut *mut u8,
) -> *mut u8 {
    if delim.is_null() || ctx.is_null() {
        return core::ptr::null_mut();
    }
    let mut cur = if !s.is_null() { s } else { *ctx };
    if cur.is_null() {
        return core::ptr::null_mut();
    }
    while *cur != 0 && !gnu_ucrt_strchr(delim, *cur as i32).is_null() {
        cur = cur.add(1);
    }
    if *cur == 0 {
        *ctx = cur;
        return core::ptr::null_mut();
    }
    let token = cur;
    while *cur != 0 && gnu_ucrt_strchr(delim, *cur as i32).is_null() {
        cur = cur.add(1);
    }
    if *cur != 0 {
        *cur = 0;
        *ctx = cur.add(1);
    } else {
        *ctx = cur;
    }
    token
}

unsafe extern "win64" fn gnu_ucrt_strtok(s: *mut u8, delim: *const u8) -> *mut u8 {
    gnu_ucrt_strtok_s(s, delim, STRTOK_STATE.get())
}

#[inline]
fn tolower_ascii_u8(c: u8) -> u8 {
    if c >= b'A' && c <= b'Z' { c + 32 } else { c }
}

#[inline]
fn toupper_ascii_u8(c: u8) -> u8 {
    if c >= b'a' && c <= b'z' { c - 32 } else { c }
}

unsafe extern "win64" fn gnu_ucrt_stricmp(s1: *const u8, s2: *const u8) -> i32 {
    if s1.is_null() && s2.is_null() {
        return 0;
    }
    if s1.is_null() {
        return -1;
    }
    if s2.is_null() {
        return 1;
    }
    let mut i = 0usize;
    loop {
        let a = tolower_ascii_u8(*s1.add(i));
        let b = tolower_ascii_u8(*s2.add(i));
        if a != b {
            return (a as i32) - (b as i32);
        }
        if a == 0 {
            return 0;
        }
        i += 1;
    }
}

unsafe extern "win64" fn gnu_ucrt_strnicmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    if n == 0 {
        return 0;
    }
    if s1.is_null() && s2.is_null() {
        return 0;
    }
    if s1.is_null() {
        return -1;
    }
    if s2.is_null() {
        return 1;
    }
    let mut i = 0usize;
    while i < n {
        let a = tolower_ascii_u8(*s1.add(i));
        let b = tolower_ascii_u8(*s2.add(i));
        if a != b {
            return (a as i32) - (b as i32);
        }
        if a == 0 {
            return 0;
        }
        i += 1;
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_strlwr(s: *mut u8) -> *mut u8 {
    if s.is_null() {
        return s;
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == 0 {
            break;
        }
        *s.add(i) = tolower_ascii_u8(c);
        i += 1;
    }
    s
}

unsafe extern "win64" fn gnu_ucrt_strlwr_s(s: *mut u8, sz: usize) -> i32 {
    if s.is_null() || sz == 0 {
        return 22;
    }
    let mut i = 0usize;
    while i < sz {
        let c = *s.add(i);
        if c == 0 {
            return 0;
        }
        *s.add(i) = tolower_ascii_u8(c);
        i += 1;
    }
    22
}

unsafe extern "win64" fn gnu_ucrt_strupr(s: *mut u8) -> *mut u8 {
    if s.is_null() {
        return s;
    }
    let mut i = 0usize;
    loop {
        let c = *s.add(i);
        if c == 0 {
            break;
        }
        *s.add(i) = toupper_ascii_u8(c);
        i += 1;
    }
    s
}

unsafe extern "win64" fn gnu_ucrt_strupr_s(s: *mut u8, sz: usize) -> i32 {
    if s.is_null() || sz == 0 {
        return 22;
    }
    let mut i = 0usize;
    while i < sz {
        let c = *s.add(i);
        if c == 0 {
            return 0;
        }
        *s.add(i) = toupper_ascii_u8(c);
        i += 1;
    }
    22
}



unsafe extern "win64" fn gnu_ucrt_strerror_s(buf: *mut u8, sz: usize, errnum: i32) -> i32 {
    if buf.is_null() || sz == 0 {
        return 22;
    }
    let s = gnu_ucrt_strerror(errnum);
    let len = strlen((s) as *const i8);
    let n = len.min(sz - 1);
    core::ptr::copy_nonoverlapping(s, buf, n);
    *buf.add(n) = 0;
    0
}

unsafe extern "win64" fn gnu_ucrt_wcserror(errnum: i32) -> *mut u16 {
    static WERR_BUF: SyncCell<[u16; 64]> = SyncCell::new([0u16; 64]);
    let s = gnu_ucrt_strerror(errnum);
    let dst = WERR_BUF.get() as *mut u16;
    let mut i = 0usize;
    while i < 63 {
        let c = *s.add(i);
        *dst.add(i) = c as u16;
        if c == 0 {
            break;
        }
        i += 1;
    }
    *dst.add(63) = 0;
    dst
}

unsafe extern "win64" fn gnu_ucrt_wcserror_s(buf: *mut u16, sz: usize, errnum: i32) -> i32 {
    if buf.is_null() || sz == 0 {
        return 22;
    }
    let s = gnu_ucrt_wcserror(errnum);
    let len = gnu_ucrt_wcslen(s);
    let n = len.min(sz - 1);
    core::ptr::copy_nonoverlapping(s, buf, n);
    *buf.add(n) = 0;
    0
}









unsafe extern "win64" fn gnu_ucrt_strtod(nptr: *const u8, endptr: *mut *mut u8) -> f64 {
    if nptr.is_null() {
        return 0.0;
    }
    strtod(nptr, endptr)
}

unsafe extern "win64" fn gnu_ucrt_strtof(nptr: *const u8, endptr: *mut *mut u8) -> f32 {
    if nptr.is_null() {
        return 0.0;
    }
    strtof(nptr, endptr)
}





unsafe extern "win64" fn gnu_ucrt_atof(nptr: *const u8) -> f64 {
    if nptr.is_null() {
        return 0.0;
    }
    strtod(nptr, core::ptr::null_mut())
}

// Character Classification (Win64 ABI)
unsafe extern "win64" fn gnu_ucrt_isalpha(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if (u >= b'A' && u <= b'Z') || (u >= b'a' && u <= b'z') { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_isalnum(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if (u >= b'A' && u <= b'Z') || (u >= b'a' && u <= b'z') || (u >= b'0' && u <= b'9') { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_isdigit(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u >= b'0' && u <= b'9' { 1 } else { 0 }
}
