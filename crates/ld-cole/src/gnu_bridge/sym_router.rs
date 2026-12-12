unsafe extern "win64" fn gnu_ucrt_wmakepath_s(
    path: *mut u16,
    sz: usize,
    drive: *const u16,
    dir: *const u16,
    fname: *const u16,
    ext: *const u16,
) -> i32 {
    if path.is_null() || sz == 0 {
        return 22;
    }
    *path = 0;
    let colon: [u16; 2] = [b':' as u16, 0];
    let bslash: [u16; 2] = [b'\\' as u16, 0];
    let dot: [u16; 2] = [b'.' as u16, 0];
    if !drive.is_null() && *drive != 0 {
        let _ = gnu_ucrt_wcsncat_s(path, sz, drive, 2);
        if *drive.add(1) != b':' as u16 {
            let _ = gnu_msvcrt_wcscat_s(path, sz, colon.as_ptr());
        }
    }
    if !dir.is_null() && *dir != 0 {
        let _ = gnu_msvcrt_wcscat_s(path, sz, dir);
        let dlen = gnu_ucrt_wcslen(dir);
        if dlen > 0 {
            let last = *dir.add(dlen - 1);
            if last != b'\\' as u16 && last != b'/' as u16 {
                let _ = gnu_msvcrt_wcscat_s(path, sz, bslash.as_ptr());
            }
        }
    }
    if !fname.is_null() && *fname != 0 {
        let _ = gnu_msvcrt_wcscat_s(path, sz, fname);
    }
    if !ext.is_null() && *ext != 0 {
        if *ext != b'.' as u16 {
            let _ = gnu_msvcrt_wcscat_s(path, sz, dot.as_ptr());
        }
        let _ = gnu_msvcrt_wcscat_s(path, sz, ext);
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_wmakepath(
    path: *mut u16,
    drive: *const u16,
    dir: *const u16,
    fname: *const u16,
    ext: *const u16,
) {
    let _ = gnu_ucrt_wmakepath_s(path, 260, drive, dir, fname, ext);
}

// CRT Threading (_beginthreadex / _beginthread / _endthreadex / _endthread)


unsafe extern "win64" fn gnu_ucrt_beginthread(
    start_address: usize,
    stack_size: u32,
    arglist: *mut c_void,
) -> usize {
    if start_address == 0 {
        return usize::MAX;
    }
    let h = crate::cole_sync::CreateThread(
        core::ptr::null_mut(),
        stack_size as usize,
        start_address,
        arglist,
        0,
        core::ptr::null_mut(),
    ) as usize;
    if h == 0 { usize::MAX } else { h }
}



unsafe extern "win64" fn gnu_ucrt_endthread() {
    crate::cole_sync::ExitThread(0);
}

// CRT Environment / System / Spawn / Byteswap / Math / Multibyte Helpers
unsafe extern "win64" fn gnu_ucrt_putenv(envstring: *const u8) -> i32 {
    if envstring.is_null() {
        return -1;
    }
    let eq = gnu_ucrt_strchr(envstring, b'=' as i32);
    if eq.is_null() {
        return -1;
    }
    let klen = (eq as usize) - (envstring as usize);
    let mut kbuf = [0u8; 256];
    let n = klen.min(kbuf.len() - 1);
    core::ptr::copy_nonoverlapping(envstring, kbuf.as_mut_ptr(), n);
    kbuf[n] = 0;
    let _ = crate::cole_env::SetEnvironmentVariableA(kbuf.as_ptr(), eq.add(1));
    0
}

unsafe extern "win64" fn gnu_ucrt_wputenv(envstring: *const u16) -> i32 {
    if envstring.is_null() {
        return -1;
    }
    let eq = gnu_ucrt_wcschr(envstring, b'=' as u16);
    if eq.is_null() {
        return -1;
    }
    let klen = ((eq as usize) - (envstring as usize)) / 2;
    let mut kbuf = [0u16; 256];
    let n = klen.min(kbuf.len() - 1);
    core::ptr::copy_nonoverlapping(envstring, kbuf.as_mut_ptr(), n);
    kbuf[n] = 0;
    let _ = crate::cole_env::SetEnvironmentVariableW(kbuf.as_ptr(), eq.add(1));
    0
}

unsafe extern "win64" fn gnu_ucrt_putenv_s(name: *const u8, val: *const u8) -> i32 {
    if name.is_null() || val.is_null() {
        return 22;
    }
    let _ = crate::cole_env::SetEnvironmentVariableA(name, val);
    0
}

unsafe extern "win64" fn gnu_ucrt_wputenv_s(name: *const u16, val: *const u16) -> i32 {
    if name.is_null() || val.is_null() {
        return 22;
    }
    let _ = crate::cole_env::SetEnvironmentVariableW(name, val);
    0
}

unsafe extern "win64" fn gnu_ucrt_getenv_s(
    p_ret: *mut usize,
    dst: *mut u8,
    dst_sz: usize,
    varname: *const u8,
) -> i32 {
    if !p_ret.is_null() {
        *p_ret = 0;
    }
    if varname.is_null() {
        return 22;
    }
    let v = gnu_ucrt_getenv(varname);
    if v.is_null() {
        if !dst.is_null() && dst_sz > 0 {
            *dst = 0;
        }
        return 0;
    }
    let len = strlen((v) as *const i8) + 1;
    if !p_ret.is_null() {
        *p_ret = len;
    }
    if !dst.is_null() {
        if dst_sz < len {
            return 34;
        }
        core::ptr::copy_nonoverlapping(v, dst, len);
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_wgetenv_s(
    p_ret: *mut usize,
    dst: *mut u16,
    dst_sz: usize,
    varname: *const u16,
) -> i32 {
    if !p_ret.is_null() {
        *p_ret = 0;
    }
    if varname.is_null() {
        return 22;
    }
    let v = gnu_ucrt_wgetenv(varname);
    if v.is_null() {
        if !dst.is_null() && dst_sz > 0 {
            *dst = 0;
        }
        return 0;
    }
    let len = gnu_ucrt_wcslen(v) + 1;
    if !p_ret.is_null() {
        *p_ret = len;
    }
    if !dst.is_null() {
        if dst_sz < len {
            return 34;
        }
        core::ptr::copy_nonoverlapping(v, dst, len);
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_dupenv_s(
    pbuf: *mut *mut u8,
    plen: *mut usize,
    varname: *const u8,
) -> i32 {
    if pbuf.is_null() || varname.is_null() {
        return 22;
    }
    *pbuf = core::ptr::null_mut();
    if !plen.is_null() {
        *plen = 0;
    }
    let v = gnu_ucrt_getenv(varname);
    if v.is_null() {
        return 0;
    }
    let len = strlen((v) as *const i8) + 1;
    let d = gnu_ucrt_strdup(v);
    *pbuf = d;
    if !plen.is_null() && !d.is_null() {
        *plen = len;
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_wdupenv_s(
    pbuf: *mut *mut u16,
    plen: *mut usize,
    varname: *const u16,
) -> i32 {
    if pbuf.is_null() || varname.is_null() {
        return 22;
    }
    *pbuf = core::ptr::null_mut();
    if !plen.is_null() {
        *plen = 0;
    }
    let v = gnu_ucrt_wgetenv(varname);
    if v.is_null() {
        return 0;
    }
    let len = gnu_ucrt_wcslen(v) + 1;
    let d = gnu_ucrt_wcsdup(v);
    *pbuf = d;
    if !plen.is_null() && !d.is_null() {
        *plen = len;
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_searchenv_s(
    filename: *const u8,
    _varname: *const u8,
    pathname: *mut u8,
    sz: usize,
) -> i32 {
    if pathname.is_null() || sz == 0 {
        return 22;
    }
    *pathname = 0;
    if filename.is_null() {
        return 22;
    }
    if gnu_ucrt_access(filename, 0) == 0 {
        let _ = gnu_ucrt_fullpath(pathname, filename, sz);
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_searchenv(
    filename: *const u8,
    varname: *const u8,
    pathname: *mut u8,
) {
    let _ = gnu_ucrt_searchenv_s(filename, varname, pathname, 260);
}

unsafe extern "win64" fn gnu_ucrt_wsearchenv_s(
    filename: *const u16,
    _varname: *const u16,
    pathname: *mut u16,
    sz: usize,
) -> i32 {
    if pathname.is_null() || sz == 0 {
        return 22;
    }
    *pathname = 0;
    if filename.is_null() {
        return 22;
    }
    if gnu_ucrt_waccess(filename, 0) == 0 {
        let _ = gnu_ucrt_wfullpath(pathname, filename, sz);
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_wsearchenv(
    filename: *const u16,
    varname: *const u16,
    pathname: *mut u16,
) {
    let _ = gnu_ucrt_wsearchenv_s(filename, varname, pathname, 260);
}

unsafe extern "win64" fn gnu_ucrt_system(_cmd: *const u8) -> i32 {
    0
}

unsafe extern "win64" fn gnu_ucrt_wsystem(_cmd: *const u16) -> i32 {
    0
}

unsafe extern "win64" fn gnu_ucrt_spawn_stub(
    _mode: i32,
    _cmdname: *const c_void,
    _args: *const c_void,
    _envp: *const c_void,
) -> isize {
    -1
}

unsafe extern "win64" fn gnu_ucrt_exec_stub(
    _cmdname: *const c_void,
    _args: *const c_void,
    _envp: *const c_void,
) -> isize {
    -1
}

unsafe extern "win64" fn gnu_ucrt_cwait(
    termstat: *mut i32,
    proc_handle: isize,
    _action: i32,
) -> isize {
    if !termstat.is_null() {
        *termstat = 0;
    }
    proc_handle
}

unsafe extern "win64" fn gnu_ucrt_sleep(ms: u32) {
    crate::cole_time::Sleep(ms);
}

unsafe extern "win64" fn gnu_ucrt_beep(_freq: u32, _duration: u32) {}

unsafe extern "win64" fn gnu_ucrt_byteswap_ushort(val: u16) -> u16 {
    val.swap_bytes()
}

unsafe extern "win64" fn gnu_ucrt_byteswap_ulong(val: u32) -> u32 {
    val.swap_bytes()
}

unsafe extern "win64" fn gnu_ucrt_byteswap_uint64(val: u64) -> u64 {
    val.swap_bytes()
}

unsafe extern "win64" fn gnu_ucrt_rotl(val: u32, shift: i32) -> u32 {
    val.rotate_left((shift as u32) & 31)
}

unsafe extern "win64" fn gnu_ucrt_rotr(val: u32, shift: i32) -> u32 {
    val.rotate_right((shift as u32) & 31)
}

unsafe extern "win64" fn gnu_ucrt_rotl64(val: u64, shift: i32) -> u64 {
    val.rotate_left((shift as u32) & 63)
}

unsafe extern "win64" fn gnu_ucrt_rotr64(val: u64, shift: i32) -> u64 {
    val.rotate_right((shift as u32) & 63)
}

unsafe extern "win64" fn gnu_ucrt_swab(src: *mut u8, dst: *mut u8, n: i32) {
    if src.is_null() || dst.is_null() || n <= 1 {
        return;
    }
    let pairs = (n as usize) / 2;
    for i in 0..pairs {
        let a = *src.add(i * 2);
        let b = *src.add(i * 2 + 1);
        *dst.add(i * 2) = b;
        *dst.add(i * 2 + 1) = a;
    }
}

unsafe extern "win64" fn gnu_ucrt_memccpy(
    dst: *mut u8,
    src: *const u8,
    c: i32,
    count: usize,
) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return core::ptr::null_mut();
    }
    let target = (c & 0xFF) as u8;
    for i in 0..count {
        let b = *src.add(i);
        *dst.add(i) = b;
        if b == target {
            return dst.add(i + 1);
        }
    }
    core::ptr::null_mut()
}

unsafe extern "win64" fn gnu_ucrt_memicmp(b1: *const u8, b2: *const u8, count: usize) -> i32 {
    gnu_ucrt_strnicmp(b1, b2, count)
}

unsafe extern "win64" fn gnu_ucrt_abs(n: i32) -> i32 {
    n.wrapping_abs()
}

unsafe extern "win64" fn gnu_ucrt_abs64(n: i64) -> i64 {
    n.wrapping_abs()
}

#[repr(C)]
struct DivT {
    quot: i32,
    rem: i32,
}

#[repr(C)]
struct LldivT {
    quot: i64,
    rem: i64,
}

unsafe extern "win64" fn gnu_ucrt_div(numer: i32, denom: i32) -> u64 {
    if denom == 0 {
        return 0;
    }
    let d = DivT { quot: numer / denom, rem: numer % denom };
    core::mem::transmute(d)
}

unsafe extern "win64" fn gnu_ucrt_lldiv(out: *mut LldivT, numer: i64, denom: i64) -> *mut LldivT {
    if !out.is_null() {
        if denom == 0 {
            (*out).quot = 0;
            (*out).rem = 0;
        } else {
            (*out).quot = numer / denom;
            (*out).rem = numer % denom;
        }
    }
    out
}

unsafe extern "win64" fn gnu_ucrt_hypotf(x: f32, y: f32) -> f32 {
    libm_sqrtf(x * x + y * y)
}

unsafe extern "win64" fn gnu_ucrt_copysign(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & 0x7FFF_FFFF_FFFF_FFFF) | (y.to_bits() & 0x8000_0000_0000_0000))
}

unsafe extern "win64" fn gnu_ucrt_copysignf(x: f32, y: f32) -> f32 {
    f32::from_bits((x.to_bits() & 0x7FFF_FFFF) | (y.to_bits() & 0x8000_0000))
}

unsafe extern "win64" fn gnu_ucrt_isnan(x: f64) -> i32 {
    if x.is_nan() { 1 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_isnanf(x: f32) -> i32 {
    if x.is_nan() { 1 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_finite(x: f64) -> i32 {
    if x.is_finite() { 1 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_finitef(x: f32) -> i32 {
    if x.is_finite() { 1 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_fpclass(x: f64) -> i32 {
    if x.is_nan() {
        0x0002 // _FPCLASS_QNAN
    } else if x.is_infinite() {
        if x.is_sign_negative() { 0x0004 } else { 0x0200 }
    } else if x == 0.0 {
        if x.is_sign_negative() { 0x0020 } else { 0x0040 }
    } else if x.is_sign_negative() {
        0x0008 // _FPCLASS_NN
    } else {
        0x0100 // _FPCLASS_PN
    }
}

unsafe extern "win64" fn gnu_ucrt_fpclassf(x: f32) -> i32 {
    gnu_ucrt_fpclass(x as f64)
}

unsafe extern "win64" fn gnu_ucrt_statusfp() -> u32 {
    0
}

unsafe extern "win64" fn gnu_ucrt_mbstowcs(
    wcstr: *mut u16,
    mbstr: *const u8,
    count: usize,
) -> usize {
    if mbstr.is_null() {
        return 0;
    }
    let len = strlen((mbstr) as *const i8);
    if wcstr.is_null() {
        return len;
    }
    let n = len.min(count);
    for i in 0..n {
        *wcstr.add(i) = *mbstr.add(i) as u16;
    }
    if n < count {
        *wcstr.add(n) = 0;
    }
    n
}

unsafe extern "win64" fn gnu_ucrt_mbstowcs_s(
    p_ret: *mut usize,
    wcstr: *mut u16,
    size_in_words: usize,
    mbstr: *const u8,
    count: usize,
) -> i32 {
    if mbstr.is_null() {
        if !p_ret.is_null() { *p_ret = 0; }
        return 0;
    }
    let len = strlen((mbstr) as *const i8);
    if wcstr.is_null() {
        if !p_ret.is_null() { *p_ret = len + 1; }
        return 0;
    }
    if size_in_words == 0 {
        return 22;
    }
    let lim = if count == usize::MAX { size_in_words - 1 } else { count.min(size_in_words - 1) };
    let n = len.min(lim);
    for i in 0..n {
        *wcstr.add(i) = *mbstr.add(i) as u16;
    }
    *wcstr.add(n) = 0;
    if !p_ret.is_null() {
        *p_ret = n + 1;
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_wcstombs(
    mbstr: *mut u8,
    wcstr: *const u16,
    count: usize,
) -> usize {
    if wcstr.is_null() {
        return 0;
    }
    let len = gnu_ucrt_wcslen(wcstr);
    if mbstr.is_null() {
        return len;
    }
    let n = len.min(count);
    for i in 0..n {
        let c = *wcstr.add(i);
        *mbstr.add(i) = if c < 128 { c as u8 } else { b'?' };
    }
    if n < count {
        *mbstr.add(n) = 0;
    }
    n
}

unsafe extern "win64" fn gnu_ucrt_wcstombs_s(
    p_ret: *mut usize,
    mbstr: *mut u8,
    size_in_bytes: usize,
    wcstr: *const u16,
    count: usize,
) -> i32 {
    if wcstr.is_null() {
        if !p_ret.is_null() { *p_ret = 0; }
        return 0;
    }
    let len = gnu_ucrt_wcslen(wcstr);
    if mbstr.is_null() {
        if !p_ret.is_null() { *p_ret = len + 1; }
        return 0;
    }
    if size_in_bytes == 0 {
        return 22;
    }
    let lim = if count == usize::MAX { size_in_bytes - 1 } else { count.min(size_in_bytes - 1) };
    let n = len.min(lim);
    for i in 0..n {
        let c = *wcstr.add(i);
        *mbstr.add(i) = if c < 128 { c as u8 } else { b'?' };
    }
    *mbstr.add(n) = 0;
    if !p_ret.is_null() {
        *p_ret = n + 1;
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_mbtowc(pwc: *mut u16, s: *const u8, n: usize) -> i32 {
    if s.is_null() {
        return 0;
    }
    if n == 0 || *s == 0 {
        if !pwc.is_null() { *pwc = 0; }
        return 0;
    }
    if !pwc.is_null() {
        *pwc = *s as u16;
    }
    1
}

unsafe extern "win64" fn gnu_ucrt_wctomb(s: *mut u8, wc: u16) -> i32 {
    if s.is_null() {
        return 0;
    }
    *s = (wc & 0xFF) as u8;
    1
}

unsafe extern "win64" fn gnu_ucrt_wctomb_s(
    p_ret: *mut i32,
    s: *mut u8,
    sz: usize,
    wc: u16,
) -> i32 {
    if !p_ret.is_null() {
        *p_ret = 1;
    }
    if !s.is_null() && sz > 0 {
        *s = (wc & 0xFF) as u8;
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_mblen(s: *const u8, n: usize) -> i32 {
    if s.is_null() || n == 0 || *s == 0 { 0 } else { 1 }
}





unsafe extern "win64" fn gnu_ucrt_wcrtomb_s(
    p_ret: *mut usize,
    s: *mut u8,
    sz: usize,
    wc: u16,
    _ps: *mut c_void,
) -> i32 {
    if !p_ret.is_null() {
        *p_ret = 1;
    }
    if !s.is_null() && sz > 0 {
        *s = (wc & 0xFF) as u8;
    }
    0
}



unsafe extern "win64" fn gnu_ucrt_wcsrtombs(
    dst: *mut u8,
    src: *mut *const u16,
    len: usize,
    _ps: *mut c_void,
) -> usize {
    if src.is_null() || (*src).is_null() {
        return 0;
    }
    let r = gnu_ucrt_wcstombs(dst, *src, len);
    if !dst.is_null() {
        *src = core::ptr::null();
    }
    r
}

unsafe extern "win64" fn gnu_ucrt_btowc(c: i32) -> u16 {
    if c < 0 || c > 0xFF { 0xFFFF } else { c as u16 }
}

unsafe extern "win64" fn gnu_ucrt_wctob(wc: u16) -> i32 {
    if wc > 0xFF { -1 } else { wc as i32 }
}

#[repr(C)]
#[derive(Copy, Clone)]
struct WinTm {
    tm_sec: i32,
    tm_min: i32,
    tm_hour: i32,
    tm_mday: i32,
    tm_mon: i32,
    tm_year: i32,
    tm_wday: i32,
    tm_yday: i32,
    tm_isdst: i32,
}

unsafe extern "win64" fn gnu_ucrt_iswascii(c: u16) -> i32 {
    if c < 0x80 { 1 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_isascii(c: i32) -> i32 {
    if c >= 0 && c < 0x80 { 1 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_isctype(c: i32, mask: i32) -> i32 {
    if c < -1 || c > 255 {
        return 0;
    }
    gnu_ucrt_iswctype((c & 0xFF) as u16, mask as u16)
}

unsafe extern "win64" fn gnu_ucrt_strrev(s: *mut u8) -> *mut u8 {
    if s.is_null() {
        return s;
    }
    let len = strlen((s) as *const i8);
    if len > 1 {
        for i in 0..(len / 2) {
            let a = *s.add(i);
            let b = *s.add(len - 1 - i);
            *s.add(i) = b;
            *s.add(len - 1 - i) = a;
        }
    }
    s
}

unsafe extern "win64" fn gnu_ucrt_wcsrev(s: *mut u16) -> *mut u16 {
    if s.is_null() {
        return s;
    }
    let len = gnu_ucrt_wcslen(s);
    if len > 1 {
        for i in 0..(len / 2) {
            let a = *s.add(i);
            let b = *s.add(len - 1 - i);
            *s.add(i) = b;
            *s.add(len - 1 - i) = a;
        }
    }
    s
}

unsafe extern "win64" fn gnu_ucrt_ultow(val: u32, dst: *mut u16, radix: i32) -> *mut u16 {
    gnu_ucrt_ui64tow(val as u64, dst, radix)
}

unsafe extern "win64" fn gnu_ucrt_llabs(n: i64) -> i64 {
    n.wrapping_abs()
}

static UCRT_RAND_SEED: SyncCell<u64> = SyncCell::new(1);

unsafe extern "win64" fn gnu_ucrt_srand(seed: u32) {
    *UCRT_RAND_SEED.get() = if seed == 0 { 1 } else { seed as u64 };
}

unsafe extern "win64" fn gnu_ucrt_rand() -> i32 {
    let s = (*UCRT_RAND_SEED.get())
        .wrapping_mul(214013)
        .wrapping_add(2531011);
    *UCRT_RAND_SEED.get() = s;
    ((s >> 16) & 0x7FFF) as i32
}

unsafe extern "win64" fn gnu_ucrt_time64(tloc: *mut i64) -> i64 {
    let mut ts = CTimeSpec { tv_sec: 0, tv_nsec: 0 };
    let _ = clock_gettime(0, &mut ts);
    if !tloc.is_null() {
        *tloc = ts.tv_sec;
    }
    ts.tv_sec
}

unsafe extern "win64" fn gnu_ucrt_time32(tloc: *mut i32) -> i32 {
    let t = gnu_ucrt_time64(core::ptr::null_mut()) as i32;
    if !tloc.is_null() {
        *tloc = t;
    }
    t
}

fn unix_sec_to_wintm(sec: i64) -> WinTm {
    let days = sec.div_euclid(86400);
    let rem = sec.rem_euclid(86400);
    let tm_hour = (rem / 3600) as i32;
    let tm_min = ((rem % 3600) / 60) as i32;
    let tm_sec = (rem % 60) as i32;
    let tm_wday = ((days + 4).rem_euclid(7)) as i32;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let yday = if m >= 3 {
        doy as i32 + 59 + if is_leap { 1 } else { 0 }
    } else if m == 1 {
        (d - 1) as i32
    } else {
        31 + (d - 1) as i32
    };
    WinTm {
        tm_sec,
        tm_min,
        tm_hour,
        tm_mday: d as i32,
        tm_mon: (m as i32) - 1,
        tm_year: (year - 1900) as i32,
        tm_wday,
        tm_yday: yday,
        tm_isdst: 0,
    }
}

static STATIC_WIN_TM: SyncCell<WinTm> = SyncCell::new(WinTm {
    tm_sec: 0,
    tm_min: 0,
    tm_hour: 0,
    tm_mday: 1,
    tm_mon: 0,
    tm_year: 70,
    tm_wday: 4,
    tm_yday: 0,
    tm_isdst: 0,
});

unsafe extern "win64" fn gnu_ucrt_gmtime64(timer: *const i64) -> *mut WinTm {
    let t = if !timer.is_null() { *timer } else { gnu_ucrt_time64(core::ptr::null_mut()) };
    *STATIC_WIN_TM.get() = unix_sec_to_wintm(t);
    STATIC_WIN_TM.get()
}

unsafe extern "win64" fn gnu_ucrt_localtime64(timer: *const i64) -> *mut WinTm {
    gnu_ucrt_gmtime64(timer)
}

unsafe extern "win64" fn gnu_ucrt_gmtime64_s(tm_out: *mut WinTm, timer: *const i64) -> i32 {
    if tm_out.is_null() || timer.is_null() {
        return 22;
    }
    *tm_out = unix_sec_to_wintm(*timer);
    0
}

unsafe extern "win64" fn gnu_ucrt_localtime64_s(tm_out: *mut WinTm, timer: *const i64) -> i32 {
    gnu_ucrt_gmtime64_s(tm_out, timer)
}

unsafe extern "win64" fn gnu_ucrt_gmtime32_s(tm_out: *mut WinTm, timer: *const i32) -> i32 {
    if tm_out.is_null() || timer.is_null() {
        return 22;
    }
    *tm_out = unix_sec_to_wintm(*timer as i64);
    0
}

unsafe extern "win64" fn gnu_ucrt_localtime32_s(tm_out: *mut WinTm, timer: *const i32) -> i32 {
    gnu_ucrt_gmtime32_s(tm_out, timer)
}

#[repr(C)]
struct WinTimeb32 {
    time: i32,
    millitm: u16,
    timezone: i16,
    dstflag: i16,
}

unsafe extern "win64" fn gnu_ucrt_ftime32(tb: *mut WinTimeb32) -> i32 {
    if tb.is_null() {
        return 22;
    }
    let mut ts = CTimeSpec { tv_sec: 0, tv_nsec: 0 };
    let _ = clock_gettime(0, &mut ts);
    (*tb).time = ts.tv_sec as i32;
    (*tb).millitm = (ts.tv_nsec / 1_000_000) as u16;
    (*tb).timezone = 0;
    (*tb).dstflag = 0;
    0
}

unsafe extern "win64" fn gnu_ucrt_timespec_get(ts: *mut CTimeSpec, base: i32) -> i32 {
    if ts.is_null() {
        return 0;
    }
    let _ = clock_gettime(0, ts);
    if base == 0 { 1 } else { base }
}

unsafe extern "win64" fn gnu_ucrt_fgets(s: *mut u8, n: i32, stream: *mut c_void) -> *mut u8 {
    let st = norm_c_stream(stream);
    if s.is_null() || n <= 0 || st.is_null() {
        return core::ptr::null_mut();
    }
    fgets(s, n, st)
}

unsafe extern "win64" fn gnu_ucrt_putws(ws: *const u16) -> i32 {
    let out = norm_c_stream(gnu_ucrt_acrt_iob_func(1));
    let r = gnu_ucrt_fputws(ws, out);
    if r >= 0 && !out.is_null() {
        let _ = libc_fputc(b'\n' as i32, out);
    }
    r
}

unsafe extern "win64" fn gnu_ucrt_feof(stream: *mut c_void) -> i32 {
    let st = norm_c_stream(stream);
    if st.is_null() { 1 } else { feof(st) }
}

unsafe extern "win64" fn gnu_ucrt_ferror(stream: *mut c_void) -> i32 {
    let st = norm_c_stream(stream);
    if st.is_null() { 0 } else { ferror(st) }
}

unsafe extern "win64" fn gnu_ucrt_clearerr(stream: *mut c_void) {
    let st = norm_c_stream(stream);
    if !st.is_null() {
        clearerr(st);
    }
}

unsafe extern "win64" fn gnu_ucrt_fsopen(
    filename: *const u8,
    mode: *const u8,
    _shflag: i32,
) -> *mut c_void {
    gnu_ucrt_fopen(filename, mode)
}

unsafe extern "win64" fn gnu_ucrt_wfsopen(
    filename: *const u16,
    mode: *const u16,
    _shflag: i32,
) -> *mut c_void {
    gnu_ucrt_wfopen(filename, mode)
}

unsafe extern "win64" fn gnu_ucrt_wtempnam(_dir: *const u16, _prefix: *const u16) -> *mut u16 {
    let s = gnu_ucrt_wtmpnam(core::ptr::null_mut());
    gnu_ucrt_wcsdup(s)
}

unsafe extern "win64" fn gnu_ucrt_getchar() -> i32 {
    gnu_ucrt_fgetc(gnu_ucrt_acrt_iob_func(0))
}

unsafe extern "win64" fn gnu_ucrt_getwchar() -> u16 {
    gnu_ucrt_fgetwc(gnu_ucrt_acrt_iob_func(0))
}

unsafe extern "win64" fn gnu_ucrt_putwchar(wc: u16) -> u16 {
    gnu_ucrt_fputwc(wc, gnu_ucrt_acrt_iob_func(1))
}

unsafe extern "win64" fn gnu_ucrt_creat(path: *const u8, pmode: i32) -> i32 {
    gnu_ucrt_open(path, 0x0301, pmode)
}

unsafe extern "win64" fn gnu_ucrt_wcreat(path: *const u16, pmode: i32) -> i32 {
    gnu_ucrt_wopen(path, 0x0301, pmode)
}

unsafe extern "win64" fn gnu_ucrt_wremove(path: *const u16) -> i32 {
    gnu_ucrt_wunlink(path)
}

unsafe extern "win64" fn gnu_ucrt_wgetenv(varname: *const u16) -> *mut u16 {
    static WENV_RING: SyncCell<[[u16; 512]; 8]> = SyncCell::new([[0u16; 512]; 8]);
    static WENV_IDX: AtomicUsize = AtomicUsize::new(0);
    if varname.is_null() {
        return core::ptr::null_mut();
    }
    let idx = WENV_IDX.fetch_add(1, Ordering::Relaxed) & 7;
    let ring = &mut *WENV_RING.get();
    let dst = ring[idx].as_mut_ptr();
    let n = crate::cole_env::GetEnvironmentVariableW(varname, dst, 512);
    if n == 0 && *varname != 0 {
        return core::ptr::null_mut();
    }
    dst
}

// ============================================================================
// Extensiones completas UCRT / MSVCRT / KERNEL32 para CPython 3.12 + Ren'Py + SDL2
// ============================================================================

static CRT_DOSERRNO: SyncCell<u32> = SyncCell::new(0);
static CRT_SYS_NERR: SyncCell<i32> = SyncCell::new(43);
static CRT_SYS_ERRLIST: SyncCell<[*const u8; 44]> = SyncCell::new([b"Unknown error\0".as_ptr(); 44]);

unsafe extern "win64" fn gnu_ucrt_doserrno() -> *mut u32 {
    CRT_DOSERRNO.get()
}

unsafe extern "win64" fn gnu_ucrt_get_doserrno(out: *mut u32) -> i32 {
    if !out.is_null() {
        *out = *CRT_DOSERRNO.get();
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_set_doserrno(val: u32) -> i32 {
    *CRT_DOSERRNO.get() = val;
    0
}

unsafe extern "win64" fn gnu_ucrt_sys_nerr() -> *mut i32 {
    CRT_SYS_NERR.get()
}

unsafe extern "win64" fn gnu_ucrt_sys_errlist() -> *mut *const u8 {
    let list = &mut *CRT_SYS_ERRLIST.get();
    list[0] = b"No error\0".as_ptr();
    list[1] = b"Operation not permitted\0".as_ptr();
    list[2] = b"No such file or directory\0".as_ptr();
    list[9] = b"Bad file descriptor\0".as_ptr();
    list[11] = b"Resource temporarily unavailable\0".as_ptr();
    list[12] = b"Not enough space\0".as_ptr();
    list[13] = b"Permission denied\0".as_ptr();
    list[17] = b"File exists\0".as_ptr();
    list[22] = b"Invalid argument\0".as_ptr();
    list[24] = b"Too many open files\0".as_ptr();
    list[28] = b"No space left on device\0".as_ptr();
    list[34] = b"Result too large\0".as_ptr();
    list.as_mut_ptr()
}

unsafe extern "win64" fn gnu_ucrt_kbhit() -> i32 {
    0
}

unsafe extern "win64" fn gnu_ucrt_getch() -> i32 {
    -1
}

unsafe extern "win64" fn gnu_ucrt_getche() -> i32 {
    -1
}

unsafe extern "win64" fn gnu_ucrt_getwch() -> u16 {
    0xFFFF
}

unsafe extern "win64" fn gnu_ucrt_getwche() -> u16 {
    0xFFFF
}

unsafe extern "win64" fn gnu_ucrt_putch(c: i32) -> i32 {
    let b = (c & 0xFF) as u8;
    let _ = write(1, &b as *const u8, 1);
    c
}

unsafe extern "win64" fn gnu_ucrt_putwch(c: u16) -> u16 {
    let b = (c & 0xFF) as u8;
    let _ = write(1, &b as *const u8, 1);
    c
}

unsafe extern "win64" fn gnu_ucrt_ungetch(c: i32) -> i32 {
    c
}

unsafe extern "win64" fn gnu_ucrt_ungetwch(c: u16) -> u16 {
    c
}

unsafe extern "win64" fn gnu_ucrt_heapmin() -> i32 {
    0
}

unsafe extern "win64" fn gnu_ucrt_aligned_realloc(
    memblock: *mut c_void,
    size: usize,
    alignment: usize,
) -> *mut c_void {
    if memblock.is_null() {
        return gnu_ucrt_aligned_malloc(size, alignment);
    }
    if size == 0 {
        gnu_ucrt_aligned_free(memblock);
        return core::ptr::null_mut();
    }
    let new_ptr = gnu_ucrt_aligned_malloc(size, alignment);
    if !new_ptr.is_null() {
        let old_sz = malloc_usable_size(memblock);
        let copy_n = old_sz.min(size);
        if copy_n > 0 {
            memcpy(new_ptr, memblock, copy_n);
        }
        gnu_ucrt_aligned_free(memblock);
    }
    new_ptr
}

unsafe extern "win64" fn gnu_ucrt_aligned_recalloc(
    memblock: *mut c_void,
    num: usize,
    size: usize,
    alignment: usize,
) -> *mut c_void {
    let total = num.saturating_mul(size);
    let old_sz = if !memblock.is_null() { malloc_usable_size(memblock) } else { 0 };
    let new_ptr = gnu_ucrt_aligned_realloc(memblock, total, alignment);
    if !new_ptr.is_null() && total > old_sz {
        memset((new_ptr as *mut u8).add(old_sz) as *mut c_void, 0, total - old_sz);
    }
    new_ptr
}

unsafe extern "win64" fn gnu_ucrt_aligned_msize(
    memblock: *mut c_void,
    _alignment: usize,
    _offset: usize,
) -> usize {
    if memblock.is_null() { 0 } else { malloc_usable_size(memblock) }
}

unsafe extern "win64" fn gnu_ucrt_mbrlen(
    s: *const u8,
    n: usize,
    _ps: *mut c_void,
) -> usize {
    if s.is_null() || n == 0 || *s == 0 { 0 } else { 1 }
}

unsafe extern "win64" fn gnu_ucrt_isctype_l(c: i32, mask: i32, _loc: *mut c_void) -> i32 {
    gnu_ucrt_isctype(c, mask)
}
unsafe extern "win64" fn gnu_ucrt_iswalpha_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswalpha(c)
}
unsafe extern "win64" fn gnu_ucrt_iswalnum_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswalnum(c)
}
unsafe extern "win64" fn gnu_ucrt_iswblank_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswblank(c)
}
unsafe extern "win64" fn gnu_ucrt_iswcntrl_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswcntrl(c)
}
unsafe extern "win64" fn gnu_ucrt_iswctype_l(c: u16, mask: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswctype(c, mask)
}
unsafe extern "win64" fn gnu_ucrt_iswdigit_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswdigit(c)
}
unsafe extern "win64" fn gnu_ucrt_iswgraph_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswgraph(c)
}
unsafe extern "win64" fn gnu_ucrt_iswlower_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswlower(c)
}
unsafe extern "win64" fn gnu_ucrt_iswprint_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswprint(c)
}
unsafe extern "win64" fn gnu_ucrt_iswpunct_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswpunct(c)
}
unsafe extern "win64" fn gnu_ucrt_iswspace_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswspace(c)
}
unsafe extern "win64" fn gnu_ucrt_iswupper_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswupper(c)
}
unsafe extern "win64" fn gnu_ucrt_iswxdigit_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswxdigit(c)
}
unsafe extern "win64" fn gnu_ucrt_towlower_l(c: u16, _loc: *mut c_void) -> u16 {
    gnu_ucrt_towlower(c)
}
unsafe extern "win64" fn gnu_ucrt_towupper_l(c: u16, _loc: *mut c_void) -> u16 {
    gnu_ucrt_towupper(c)
}
unsafe extern "win64" fn gnu_ucrt_tolower_l(c: i32, _loc: *mut c_void) -> i32 {
    gnu_ucrt_tolower(c)
}
unsafe extern "win64" fn gnu_ucrt_toupper_l(c: i32, _loc: *mut c_void) -> i32 {
    gnu_ucrt_toupper(c)
}

unsafe extern "win64" fn gnu_ucrt_wcscoll_l(
    s1: *const u16,
    s2: *const u16,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcscmp(s1, s2)
}

unsafe extern "win64" fn gnu_ucrt_wcsicoll_l(
    s1: *const u16,
    s2: *const u16,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcsicmp(s1, s2)
}

unsafe extern "win64" fn gnu_ucrt_wcsncoll_l(
    s1: *const u16,
    s2: *const u16,
    n: usize,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcsncmp(s1, s2, n)
}

unsafe extern "win64" fn gnu_ucrt_wcsnicoll_l(
    s1: *const u16,
    s2: *const u16,
    n: usize,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcsnicmp(s1, s2, n)
}

unsafe extern "win64" fn gnu_ucrt_strcoll_l(
    s1: *const u8,
    s2: *const u8,
    _loc: *mut c_void,
) -> i32 {
    if s1.is_null() || s2.is_null() {
        return 0;
    }
    strcmp(s1, s2)
}

unsafe extern "win64" fn gnu_ucrt_stricoll_l(
    s1: *const u8,
    s2: *const u8,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_stricmp(s1, s2)
}

unsafe extern "win64" fn gnu_ucrt_wcsxfrm_l(
    dst: *mut u16,
    src: *const u16,
    n: usize,
    _loc: *mut c_void,
) -> usize {
    if src.is_null() {
        return 0;
    }
    let len = gnu_ucrt_wcslen(src);
    if !dst.is_null() && n > 0 {
        let copy = len.min(n - 1);
        core::ptr::copy_nonoverlapping(src, dst, copy);
        *dst.add(copy) = 0;
    }
    len
}

unsafe extern "win64" fn gnu_ucrt_strxfrm_l(
    dst: *mut u8,
    src: *const u8,
    n: usize,
    _loc: *mut c_void,
) -> usize {
    if src.is_null() {
        return 0;
    }
    let len = strlen(src as *const i8);
    if !dst.is_null() && n > 0 {
        let copy = len.min(n - 1);
        core::ptr::copy_nonoverlapping(src, dst, copy);
        *dst.add(copy) = 0;
    }
    len
}

unsafe extern "win64" fn gnu_ucrt_strtoi64_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
    _loc: *mut c_void,
) -> i64 {
    gnu_ucrt_strtoll(nptr, endptr, base)
}

unsafe extern "win64" fn gnu_ucrt_strtoui64_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
    _loc: *mut c_void,
) -> u64 {
    gnu_ucrt_strtoull(nptr, endptr, base)
}

unsafe extern "win64" fn gnu_ucrt_strtol_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_strtol(nptr, endptr, base)
}

unsafe extern "win64" fn gnu_ucrt_strtoul_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
    _loc: *mut c_void,
) -> u32 {
    gnu_ucrt_strtoul(nptr, endptr, base)
}

unsafe extern "win64" fn gnu_ucrt_strtod_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    _loc: *mut c_void,
) -> f64 {
    gnu_ucrt_strtod(nptr, endptr)
}

unsafe extern "win64" fn gnu_ucrt_strtof_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    _loc: *mut c_void,
) -> f32 {
    gnu_ucrt_strtof(nptr, endptr)
}

unsafe extern "win64" fn gnu_ucrt_wcstoi64_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
    _loc: *mut c_void,
) -> i64 {
    gnu_ucrt_wcstoll(nptr, endptr, base)
}

unsafe extern "win64" fn gnu_ucrt_wcstoui64_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
    _loc: *mut c_void,
) -> u64 {
    gnu_ucrt_wcstoull(nptr, endptr, base)
}

unsafe extern "win64" fn gnu_ucrt_wcstol_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcstol(nptr, endptr, base)
}

unsafe extern "win64" fn gnu_ucrt_wcstoul_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
    _loc: *mut c_void,
) -> u32 {
    gnu_ucrt_wcstoul(nptr, endptr, base)
}

unsafe extern "win64" fn gnu_ucrt_wcstod_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    _loc: *mut c_void,
) -> f64 {
    gnu_ucrt_wcstod(nptr, endptr)
}

unsafe extern "win64" fn gnu_ucrt_wcstof_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    _loc: *mut c_void,
) -> f32 {
    gnu_ucrt_wcstof(nptr, endptr)
}

unsafe extern "win64" fn gnu_ucrt_lc_codepage_func() -> u32 {
    65001 // CP_UTF8
}

const fn build_pctype_table() -> [u16; 257] {
    let mut tab = [0u16; 257];
    let mut c = 0usize;
    while c < 256 {
        let mut m = 0u16;
        if c >= b'A' as usize && c <= b'Z' as usize {
            m |= 0x0001 | 0x0100; // _UPPER | _ALPHA
        }
        if c >= b'a' as usize && c <= b'z' as usize {
            m |= 0x0002 | 0x0100; // _LOWER | _ALPHA
        }
        if c >= b'0' as usize && c <= b'9' as usize {
            m |= 0x0004 | 0x0080; // _DIGIT | _HEX
        }
        if (c >= b'A' as usize && c <= b'F' as usize) || (c >= b'a' as usize && c <= b'f' as usize) {
            m |= 0x0080; // _HEX
        }
        if c == b' ' as usize || (c >= 9 && c <= 13) {
            m |= 0x0008; // _SPACE
        }
        if c == b' ' as usize || c == b'\t' as usize {
            m |= 0x0040; // _BLANK
        }
        if c < 0x20 || c == 0x7F {
            m |= 0x0020; // _CONTROL
        }
        if c >= 0x21 && c <= 0x7E && (m & (0x0001 | 0x0002 | 0x0004)) == 0 {
            m |= 0x0010; // _PUNCT
        }
        tab[c + 1] = m;
        c += 1;
    }
    tab
}

static PCTYPE_TABLE: [u16; 257] = build_pctype_table();

unsafe extern "win64" fn gnu_ucrt_pctype_func() -> *const u16 {
    PCTYPE_TABLE.as_ptr().add(1)
}

unsafe extern "win64" fn gnu_ucrt_create_locale(_cat: i32, _locale: *const u8) -> *mut c_void {
    0x7FFF_0000_0001usize as *mut c_void
}

unsafe extern "win64" fn gnu_ucrt_wcreate_locale(_cat: i32, _locale: *const u16) -> *mut c_void {
    0x7FFF_0000_0001usize as *mut c_void
}

unsafe extern "win64" fn gnu_ucrt_free_locale(_loc: *mut c_void) {}

unsafe extern "win64" fn gnu_ucrt_get_current_locale() -> *mut c_void {
    0x7FFF_0000_0001usize as *mut c_void
}

unsafe extern "win64" fn gnu_ucrt_mbtowc_l(
    pwc: *mut u16,
    s: *const u8,
    n: usize,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_mbtowc(pwc, s, n)
}

unsafe extern "win64" fn gnu_ucrt_wctomb_l(
    s: *mut u8,
    wc: u16,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wctomb(s, wc)
}

unsafe extern "win64" fn gnu_ucrt_wctomb_s_l(
    p_ret: *mut i32,
    s: *mut u8,
    sz: usize,
    wc: u16,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wctomb_s(p_ret, s, sz, wc)
}

unsafe extern "win64" fn gnu_ucrt_mbstowcs_l(
    wcstr: *mut u16,
    mbstr: *const u8,
    count: usize,
    _loc: *mut c_void,
) -> usize {
    gnu_ucrt_mbstowcs(wcstr, mbstr, count)
}

unsafe extern "win64" fn gnu_ucrt_mbstowcs_s_l(
    p_ret: *mut usize,
    wcstr: *mut u16,
    size_in_words: usize,
    mbstr: *const u8,
    count: usize,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_mbstowcs_s(p_ret, wcstr, size_in_words, mbstr, count)
}

unsafe extern "win64" fn gnu_ucrt_wcstombs_l(
    mbstr: *mut u8,
    wcstr: *const u16,
    count: usize,
    _loc: *mut c_void,
) -> usize {
    gnu_ucrt_wcstombs(mbstr, wcstr, count)
}

unsafe extern "win64" fn gnu_ucrt_wcstombs_s_l(
    p_ret: *mut usize,
    mbstr: *mut u8,
    size_in_bytes: usize,
    wcstr: *const u16,
    count: usize,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcstombs_s(p_ret, mbstr, size_in_bytes, wcstr, count)
}

// KERNEL32 Fibers, ProcThreadAttributeList, Processor/Computer/Time/PSS/Misc
unsafe extern "win64" fn gnu_k32_convert_fiber_to_thread() -> i32 {
    set_last_error(0);
    1
}

unsafe extern "win64" fn gnu_k32_convert_thread_to_fiber_ex(
    lp_parameter: *mut c_void,
    _dw_flags: u32,
) -> *mut c_void {
    set_last_error(0);
    if lp_parameter.is_null() {
        0x7FFE_F000usize as *mut c_void
    } else {
        lp_parameter
    }
}

unsafe extern "win64" fn gnu_k32_create_fiber_ex(
    _dw_stack_commit_size: usize,
    _dw_stack_reserve_size: usize,
    _dw_flags: u32,
    _lp_start_address: usize,
    lp_parameter: *mut c_void,
) -> *mut c_void {
    set_last_error(0);
    if lp_parameter.is_null() {
        0x7FFE_F010usize as *mut c_void
    } else {
        lp_parameter
    }
}

unsafe extern "win64" fn gnu_k32_delete_fiber(_lp_fiber: *mut c_void) {}

unsafe extern "win64" fn gnu_k32_switch_to_fiber(_lp_fiber: *mut c_void) {}

unsafe extern "win64" fn gnu_k32_initialize_proc_thread_attribute_list(
    lp_attribute_list: *mut u8,
    dw_attribute_count: u32,
    _dw_flags: u32,
    lp_size: *mut usize,
) -> i32 {
    let needed = 64 + (dw_attribute_count as usize) * 32;
    if !lp_size.is_null() {
        let given = *lp_size;
        *lp_size = needed;
        if lp_attribute_list.is_null() || given < needed {
            set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
            return 0;
        }
    } else if lp_attribute_list.is_null() {
        set_last_error(87);
        return 0;
    }
    core::ptr::write_bytes(lp_attribute_list, 0, needed);
    set_last_error(0);
    1
}

unsafe extern "win64" fn gnu_k32_update_proc_thread_attribute(
    _lp_attribute_list: *mut c_void,
    _dw_flags: u32,
    _attribute: usize,
    _lp_value: *mut c_void,
    _cb_size: usize,
    _lp_previous_value: *mut c_void,
    _lp_return_size: *mut usize,
) -> i32 {
    set_last_error(0);
    1
}

unsafe extern "win64" fn gnu_k32_delete_proc_thread_attribute_list(_lp_attribute_list: *mut c_void) {}

unsafe extern "win64" fn gnu_k32_get_active_processor_count(_group_number: u16) -> u32 {
    8
}

unsafe extern "win64" fn gnu_k32_get_active_processor_group_count() -> u16 {
    1
}

unsafe extern "win64" fn gnu_k32_get_computer_name_ex_w(
    _name_type: u32,
    lp_buffer: *mut u16,
    n_size: *mut u32,
) -> i32 {
    let name = b"Coletita\0";
    if n_size.is_null() {
        set_last_error(87);
        return 0;
    }
    if lp_buffer.is_null() || (*n_size as usize) < name.len() {
        *n_size = name.len() as u32;
        set_last_error(234); // ERROR_MORE_DATA
        return 0;
    }
    for (i, &b) in name.iter().enumerate() {
        *lp_buffer.add(i) = b as u16;
    }
    *n_size = (name.len() - 1) as u32;
    set_last_error(0);
    1
}

unsafe extern "win64" fn gnu_k32_get_computer_name_ex_a(
    _name_type: u32,
    lp_buffer: *mut u8,
    n_size: *mut u32,
) -> i32 {
    let name = b"Coletita\0";
    if n_size.is_null() {
        set_last_error(87);
        return 0;
    }
    if lp_buffer.is_null() || (*n_size as usize) < name.len() {
        *n_size = name.len() as u32;
        set_last_error(234);
        return 0;
    }
    core::ptr::copy_nonoverlapping(name.as_ptr(), lp_buffer, name.len());
    *n_size = (name.len() - 1) as u32;
    set_last_error(0);
    1
}

unsafe extern "win64" fn gnu_k32_get_computer_name_w(
    lp_buffer: *mut u16,
    n_size: *mut u32,
) -> i32 {
    gnu_k32_get_computer_name_ex_w(0, lp_buffer, n_size)
}

unsafe extern "win64" fn gnu_k32_get_computer_name_a(
    lp_buffer: *mut u8,
    n_size: *mut u32,
) -> i32 {
    gnu_k32_get_computer_name_ex_a(0, lp_buffer, n_size)
}

unsafe extern "win64" fn gnu_k32_get_system_time_adjustment(
    lp_time_adjustment: *mut u32,
    lp_time_increment: *mut u32,
    lp_time_adjustment_disabled: *mut i32,
) -> i32 {
    if !lp_time_adjustment.is_null() {
        *lp_time_adjustment = 156250;
    }
    if !lp_time_increment.is_null() {
        *lp_time_increment = 156250;
    }
    if !lp_time_adjustment_disabled.is_null() {
        *lp_time_adjustment_disabled = 1;
    }
    set_last_error(0);
    1
}

unsafe extern "win64" fn gnu_k32_set_system_time(_lp_system_time: *const c_void) -> i32 {
    set_last_error(0);
    1
}

unsafe extern "win64" fn gnu_k32_need_current_directory_for_exe_path_w(_exe_name: *const u16) -> i32 {
    1
}

unsafe extern "win64" fn gnu_k32_need_current_directory_for_exe_path_a(_exe_name: *const u8) -> i32 {
    1
}

unsafe extern "win64" fn gnu_k32_pss_capture_snapshot(
    _process_handle: *mut c_void,
    _capture_flags: u32,
    _thread_context_flags: u32,
    snapshot_handle: *mut *mut c_void,
) -> u32 {
    if !snapshot_handle.is_null() {
        *snapshot_handle = 0x7FFF_0010usize as *mut c_void;
    }
    0 // ERROR_SUCCESS
}

unsafe extern "win64" fn gnu_k32_pss_free_snapshot(
    _process_handle: *mut c_void,
    _snapshot_handle: *mut c_void,
) -> u32 {
    0 // ERROR_SUCCESS
}

unsafe extern "win64" fn gnu_k32_pss_query_snapshot(
    _snapshot_handle: *mut c_void,
    _information_class: u32,
    buffer: *mut u8,
    buffer_length: u32,
) -> u32 {
    if !buffer.is_null() && buffer_length > 0 {
        core::ptr::write_bytes(buffer, 0, buffer_length as usize);
    }
    0 // ERROR_SUCCESS
}

unsafe extern "win64" fn gnu_k32_beep(_dw_freq: u32, _dw_duration: u32) -> i32 {
    1
}

unsafe extern "win64" fn gnu_k32_mul_div(
    n_number: i32,
    n_multiplicand: i32,
    n_divisor: i32,
) -> i32 {
    if n_divisor == 0 {
        return -1;
    }
    (((n_number as i64) * (n_multiplicand as i64)) / (n_divisor as i64)) as i32
}

unsafe extern "win64" fn gnu_k32_set_thread_execution_state(es_flags: u32) -> u32 {
    es_flags
}
