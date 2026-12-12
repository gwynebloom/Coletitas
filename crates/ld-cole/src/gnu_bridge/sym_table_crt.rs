unsafe extern "win64" fn gnu_ucrt_isxdigit(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if (u >= b'0' && u <= b'9') || (u >= b'a' && u <= b'f') || (u >= b'A' && u <= b'F') { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_isspace(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u == b' ' || (u >= 9 && u <= 13) { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_isupper(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u >= b'A' && u <= b'Z' { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_islower(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u >= b'a' && u <= b'z' { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_isprint(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u >= 0x20 && u <= 0x7E { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_ispunct(c: i32) -> i32 {
    if gnu_ucrt_isprint(c) != 0 && gnu_ucrt_isalnum(c) == 0 && (c & 0xFF) != 0x20 { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_iscntrl(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u < 0x20 || u == 0x7F { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_isgraph(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u > 0x20 && u <= 0x7E { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_isblank(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u == b' ' || u == b'\t' { 1 } else { 0 }
}



unsafe extern "win64" fn gnu_ucrt_iswalpha(c: u16) -> i32 {
    gnu_ucrt_isalpha(c as i32)
}
unsafe extern "win64" fn gnu_ucrt_iswalnum(c: u16) -> i32 {
    gnu_ucrt_isalnum(c as i32)
}
unsafe extern "win64" fn gnu_ucrt_iswdigit(c: u16) -> i32 {
    gnu_ucrt_isdigit(c as i32)
}
unsafe extern "win64" fn gnu_ucrt_iswxdigit(c: u16) -> i32 {
    gnu_ucrt_isxdigit(c as i32)
}
unsafe extern "win64" fn gnu_ucrt_iswspace(c: u16) -> i32 {
    gnu_ucrt_isspace(c as i32)
}
unsafe extern "win64" fn gnu_ucrt_iswupper(c: u16) -> i32 {
    gnu_ucrt_isupper(c as i32)
}
unsafe extern "win64" fn gnu_ucrt_iswlower(c: u16) -> i32 {
    gnu_ucrt_islower(c as i32)
}
unsafe extern "win64" fn gnu_ucrt_iswprint(c: u16) -> i32 {
    if c >= 0x20 && c != 0x7F { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_iswpunct(c: u16) -> i32 {
    gnu_ucrt_ispunct(c as i32)
}
unsafe extern "win64" fn gnu_ucrt_iswcntrl(c: u16) -> i32 {
    if c < 0x20 || c == 0x7F { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_iswgraph(c: u16) -> i32 {
    if c > 0x20 && c != 0x7F { 1 } else { 0 }
}
unsafe extern "win64" fn gnu_ucrt_iswblank(c: u16) -> i32 {
    if c == b' ' as u16 || c == b'\t' as u16 { 1 } else { 0 }
}




// Win64 qsort / qsort_s / bsearch / bsearch_s (comparator uses Win64 ABI!)
unsafe extern "win64" fn gnu_ucrt_qsort(
    base: *mut u8,
    num: usize,
    width: usize,
    compar: Option<unsafe extern "win64" fn(*const u8, *const u8) -> i32>,
) {
    let Some(cmp) = compar else { return };
    if base.is_null() || num < 2 || width == 0 {
        return;
    }
    // Shellsort with Ciura gaps — in-place, zero heap allocation, fast for N <= 100k
    let gaps: [usize; 16] = [701, 301, 132, 57, 23, 10, 4, 1, 1750, 4375, 10937, 27343, 68359, 170898, 427246, 1068115];
    let mut gap_idx = 0usize;
    // Standard Knuth gaps
    let mut gap = 1usize;
    while gap < num / 3 {
        gap = gap * 3 + 1;
    }
    let _ = (gaps, &mut gap_idx);
    while gap >= 1 {
        let mut i = gap;
        while i < num {
            let mut j = i;
            while j >= gap {
                let a = base.add((j - gap) * width);
                let b = base.add(j * width);
                if cmp(a, b) <= 0 {
                    break;
                }
                for k in 0..width {
                    let tmp = *a.add(k);
                    *a.add(k) = *b.add(k);
                    *b.add(k) = tmp;
                }
                j -= gap;
            }
            i += 1;
        }
        gap /= 3;
    }
}

unsafe extern "win64" fn gnu_ucrt_qsort_s(
    base: *mut u8,
    num: usize,
    width: usize,
    compar: Option<unsafe extern "win64" fn(*mut c_void, *const u8, *const u8) -> i32>,
    ctx: *mut c_void,
) {
    let Some(cmp) = compar else { return };
    if base.is_null() || num < 2 || width == 0 {
        return;
    }
    let mut gap = 1usize;
    while gap < num / 3 {
        gap = gap * 3 + 1;
    }
    while gap >= 1 {
        let mut i = gap;
        while i < num {
            let mut j = i;
            while j >= gap {
                let a = base.add((j - gap) * width);
                let b = base.add(j * width);
                if cmp(ctx, a, b) <= 0 {
                    break;
                }
                for k in 0..width {
                    let tmp = *a.add(k);
                    *a.add(k) = *b.add(k);
                    *b.add(k) = tmp;
                }
                j -= gap;
            }
            i += 1;
        }
        gap /= 3;
    }
}

unsafe extern "win64" fn gnu_ucrt_bsearch(
    key: *const u8,
    base: *const u8,
    num: usize,
    width: usize,
    compar: Option<unsafe extern "win64" fn(*const u8, *const u8) -> i32>,
) -> *mut u8 {
    let Some(cmp) = compar else { return core::ptr::null_mut() };
    if key.is_null() || base.is_null() || num == 0 || width == 0 {
        return core::ptr::null_mut();
    }
    let mut lo = 0usize;
    let mut hi = num;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let elem = base.add(mid * width);
        let c = cmp(key, elem);
        if c == 0 {
            return elem as *mut u8;
        } else if c < 0 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    core::ptr::null_mut()
}

unsafe extern "win64" fn gnu_ucrt_bsearch_s(
    key: *const u8,
    base: *const u8,
    num: usize,
    width: usize,
    compar: Option<unsafe extern "win64" fn(*mut c_void, *const u8, *const u8) -> i32>,
    ctx: *mut c_void,
) -> *mut u8 {
    let Some(cmp) = compar else { return core::ptr::null_mut() };
    if key.is_null() || base.is_null() || num == 0 || width == 0 {
        return core::ptr::null_mut();
    }
    let mut lo = 0usize;
    let mut hi = num;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let elem = base.add(mid * width);
        let c = cmp(ctx, key, elem);
        if c == 0 {
            return elem as *mut u8;
        } else if c < 0 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    core::ptr::null_mut()
}

// Time / Timezone Functions (UCRT / MSVCRT)
static UCRT_DAYLIGHT: SyncCell<i32> = SyncCell::new(0);
static UCRT_DSTBIAS: SyncCell<i32> = SyncCell::new(-3600);
static UCRT_TIMEZONE: SyncCell<i32> = SyncCell::new(0);
static UCRT_TZNAME_STD: SyncCell<[u8; 8]> = SyncCell::new(*b"UTC\0\0\0\0\0");
static UCRT_TZNAME_DST: SyncCell<[u8; 8]> = SyncCell::new(*b"UTC\0\0\0\0\0");
static UCRT_TZNAME_PTRS: SyncCell<[*mut u8; 2]> = SyncCell::new([core::ptr::null_mut(), core::ptr::null_mut()]);

unsafe extern "win64" fn gnu_ucrt_p_daylight() -> *mut i32 {
    UCRT_DAYLIGHT.get()
}
unsafe extern "win64" fn gnu_ucrt_p_dstbias() -> *mut i32 {
    UCRT_DSTBIAS.get()
}
unsafe extern "win64" fn gnu_ucrt_p_timezone() -> *mut i32 {
    UCRT_TIMEZONE.get()
}
unsafe extern "win64" fn gnu_ucrt_p_tzname() -> *mut *mut u8 {
    let ptrs = &mut *UCRT_TZNAME_PTRS.get();
    ptrs[0] = UCRT_TZNAME_STD.get() as *mut u8;
    ptrs[1] = UCRT_TZNAME_DST.get() as *mut u8;
    ptrs.as_mut_ptr()
}
unsafe extern "win64" fn gnu_ucrt_get_daylight(out: *mut i32) -> i32 {
    if !out.is_null() {
        *out = *UCRT_DAYLIGHT.get();
    }
    0
}
unsafe extern "win64" fn gnu_ucrt_get_dstbias(out: *mut i32) -> i32 {
    if !out.is_null() {
        *out = *UCRT_DSTBIAS.get();
    }
    0
}
unsafe extern "win64" fn gnu_ucrt_get_timezone(out: *mut i32) -> i32 {
    if !out.is_null() {
        *out = *UCRT_TIMEZONE.get();
    }
    0
}
unsafe extern "win64" fn gnu_ucrt_get_tzname(
    p_val: *mut usize,
    buf: *mut u8,
    sz: usize,
    _idx: i32,
) -> i32 {
    if !p_val.is_null() {
        *p_val = 4;
    }
    if !buf.is_null() && sz >= 4 {
        core::ptr::copy_nonoverlapping(b"UTC\0".as_ptr(), buf, 4);
    }
    0
}
unsafe extern "win64" fn gnu_ucrt_tzset() {
    let ptrs = &mut *UCRT_TZNAME_PTRS.get();
    ptrs[0] = UCRT_TZNAME_STD.get() as *mut u8;
    ptrs[1] = UCRT_TZNAME_DST.get() as *mut u8;
}

unsafe extern "win64" fn gnu_ucrt_clock() -> i32 {
    (gnu_k32_get_tick_count64() & 0x7FFF_FFFF) as i32
}

unsafe extern "win64" fn gnu_ucrt_difftime64(t1: i64, t0: i64) -> f64 {
    (t1 - t0) as f64
}

unsafe extern "win64" fn gnu_ucrt_difftime32(t1: i32, t0: i32) -> f64 {
    (t1 - t0) as f64
}

unsafe extern "win64" fn gnu_ucrt_mktime64(tm_ptr: *mut WinTm) -> i64 {
    if tm_ptr.is_null() {
        return -1;
    }
    let y = (*tm_ptr).tm_year as i64 + 1900;
    let m = (*tm_ptr).tm_mon as i64 + 1;
    let d = (*tm_ptr).tm_mday as i64;
    // Civil date to days since 1970-01-01
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = (if m > 2 { m - 3 } else { m + 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64).saturating_sub(1);
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + (doe as i64) - 719468;
    days * 86400
        + (*tm_ptr).tm_hour as i64 * 3600
        + (*tm_ptr).tm_min as i64 * 60
        + (*tm_ptr).tm_sec as i64
}

unsafe extern "win64" fn gnu_ucrt_mktime32(tm_ptr: *mut WinTm) -> i32 {
    gnu_ucrt_mktime64(tm_ptr) as i32
}

#[repr(C)]
struct WinTimeb64 {
    time: i64,
    millitm: u16,
    timezone: i16,
    dstflag: i16,
    _pad: i16,
}

unsafe extern "win64" fn gnu_ucrt_ftime64(tb: *mut WinTimeb64) {
    if tb.is_null() {
        return;
    }
    let mut ts = CTimeSpec { tv_sec: 0, tv_nsec: 0 };
    let _ = clock_gettime(0, &mut ts);
    (*tb).time = ts.tv_sec;
    (*tb).millitm = (ts.tv_nsec / 1_000_000) as u16;
    (*tb).timezone = 0;
    (*tb).dstflag = 0;
}

unsafe extern "win64" fn gnu_ucrt_ftime64_s(tb: *mut WinTimeb64) -> i32 {
    if tb.is_null() {
        return 22;
    }
    gnu_ucrt_ftime64(tb);
    0
}

unsafe extern "win64" fn gnu_ucrt_ctime64(timer: *const i64) -> *mut u8 {
    static CTIME_BUF: SyncCell<[u8; 32]> = SyncCell::new(*b"Thu Jan 01 00:00:00 1970\n\0\0\0\0\0\0\0");
    let _ = timer;
    CTIME_BUF.get() as *mut u8
}

unsafe extern "win64" fn gnu_ucrt_ctime64_s(buf: *mut u8, sz: usize, timer: *const i64) -> i32 {
    if buf.is_null() || sz < 26 {
        return 22;
    }
    let s = gnu_ucrt_ctime64(timer);
    core::ptr::copy_nonoverlapping(s, buf, 26);
    0
}

unsafe extern "win64" fn gnu_ucrt_asctime(tm_ptr: *const WinTm) -> *mut u8 {
    let _ = tm_ptr;
    gnu_ucrt_ctime64(core::ptr::null())
}

unsafe extern "win64" fn gnu_ucrt_asctime_s(buf: *mut u8, sz: usize, tm_ptr: *const WinTm) -> i32 {
    let _ = tm_ptr;
    gnu_ucrt_ctime64_s(buf, sz, core::ptr::null())
}





// Additional Stdio Functions (Win64 ABI)




unsafe extern "win64" fn gnu_ucrt_wfreopen(
    filename: *const u16,
    mode: *const u16,
    stream: *mut c_void,
) -> *mut c_void {
    let _ = stream;
    gnu_ucrt_wfopen(filename, mode)
}

unsafe extern "win64" fn gnu_ucrt_wfreopen_s(
    pfile: *mut *mut c_void,
    filename: *const u16,
    mode: *const u16,
    stream: *mut c_void,
) -> i32 {
    if pfile.is_null() {
        return 22;
    }
    let f = gnu_ucrt_wfreopen(filename, mode, stream);
    *pfile = f;
    if f.is_null() { 2 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_freopen(
    filename: *const u8,
    mode: *const u8,
    stream: *mut c_void,
) -> *mut c_void {
    let _ = stream;
    gnu_ucrt_fopen(filename, mode)
}

unsafe extern "win64" fn gnu_ucrt_freopen_s(
    pfile: *mut *mut c_void,
    filename: *const u8,
    mode: *const u8,
    stream: *mut c_void,
) -> i32 {
    if pfile.is_null() {
        return 22;
    }
    let f = gnu_ucrt_freopen(filename, mode, stream);
    *pfile = f;
    if f.is_null() { 2 } else { 0 }
}



unsafe extern "win64" fn gnu_ucrt_wfdopen(fd: i32, mode: *const u16) -> *mut c_void {
    let mut mbuf = [0u8; 16];
    let mut mi = 0usize;
    if !mode.is_null() {
        while mi + 1 < mbuf.len() {
            let c = *mode.add(mi);
            if c == 0 {
                break;
            }
            let b = (c & 0xFF) as u8;
            if b == b'r' || b == b'w' || b == b'a' || b == b'+' || b == b'b' {
                mbuf[mi] = b;
                mi += 1;
            } else {
                break;
            }
        }
    }
    mbuf[mi] = 0;
    gnu_ucrt_fdopen(fd, mbuf.as_ptr())
}





unsafe extern "win64" fn gnu_ucrt_setbuf(stream: *mut c_void, buf: *mut u8) {
    let mode = if buf.is_null() { 0x04 } else { 0x00 };
    let _ = gnu_ucrt_setvbuf(stream, buf, mode, 512);
}







unsafe extern "win64" fn gnu_ucrt_fgetws(
    ws: *mut u16,
    n: i32,
    stream: *mut c_void,
) -> *mut u16 {
    if ws.is_null() || n <= 0 {
        return core::ptr::null_mut();
    }
    let s = norm_c_stream(stream);
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let mut buf = [0u8; 1024];
    let lim = (n as usize).min(buf.len()) as i32;
    let r = fgets(buf.as_mut_ptr(), lim, s);
    if r.is_null() {
        return core::ptr::null_mut();
    }
    let mut i = 0usize;
    while i + 1 < n as usize {
        let b = buf[i];
        *ws.add(i) = b as u16;
        if b == 0 {
            return ws;
        }
        i += 1;
    }
    *ws.add(i) = 0;
    ws
}

unsafe extern "win64" fn gnu_ucrt_fputws(ws: *const u16, stream: *mut c_void) -> i32 {
    if ws.is_null() {
        return -1;
    }
    let s = norm_c_stream(stream);
    if s.is_null() {
        return -1;
    }
    let mut buf = [0u8; 1024];
    wcs_to_ascii_stack(ws, &mut buf);
    libc_fputs(buf.as_ptr(), s)
}

unsafe extern "win64" fn gnu_ucrt_fgetpos(stream: *mut c_void, pos: *mut i64) -> i32 {
    if pos.is_null() {
        return -1;
    }
    let p = gnu_ucrt_ftelli64(norm_c_stream(stream));
    if p < 0 {
        return -1;
    }
    *pos = p;
    0
}

unsafe extern "win64" fn gnu_ucrt_fsetpos(stream: *mut c_void, pos: *const i64) -> i32 {
    if pos.is_null() {
        return -1;
    }
    gnu_ucrt_fseeki64(norm_c_stream(stream), *pos, 0)
}

unsafe extern "win64" fn gnu_ucrt_rewind(stream: *mut c_void) {
    let s = norm_c_stream(stream);
    if !s.is_null() {
        let _ = libc_fseeko64(s, 0, 0);
        clearerr(s);
    }
}

unsafe extern "win64" fn gnu_ucrt_flockfile_noop(_stream: *mut c_void) {}

unsafe extern "win64" fn gnu_ucrt_tmpfile() -> *mut c_void {
    unsafe extern "C" {
        fn tmpfile() -> *mut c_void;
    }
    tmpfile()
}

unsafe extern "win64" fn gnu_ucrt_tmpfile_s(pfile: *mut *mut c_void) -> i32 {
    if pfile.is_null() {
        return 22;
    }
    let f = gnu_ucrt_tmpfile();
    *pfile = f;
    if f.is_null() { 13 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_tmpnam(s: *mut u8) -> *mut u8 {
    static TMPNAM_BUF: SyncCell<[u8; 32]> = SyncCell::new(*b"/tmp/cole_tmp_0001\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
    let src = TMPNAM_BUF.get() as *const u8;
    if !s.is_null() {
        core::ptr::copy_nonoverlapping(src, s, 19);
        s
    } else {
        TMPNAM_BUF.get() as *mut u8
    }
}

unsafe extern "win64" fn gnu_ucrt_wtmpnam(s: *mut u16) -> *mut u16 {
    static WTMPNAM_BUF: SyncCell<[u16; 32]> = SyncCell::new([0u16; 32]);
    let ascii = b"C:\\Temp\\cole_tmp_0001\0";
    let dst = if !s.is_null() {
        s
    } else {
        WTMPNAM_BUF.get() as *mut u16
    };
    for (i, &b) in ascii.iter().enumerate() {
        *dst.add(i) = b as u16;
    }
    dst
}

unsafe extern "win64" fn gnu_ucrt_perror(s: *const u8) {
    let err = norm_c_stream(gnu_ucrt_acrt_iob_func(2));
    if !err.is_null() {
        if !s.is_null() && *s != 0 {
            let _ = libc_fputs(s, err);
            let _ = libc_fputs(b": error\n\0".as_ptr(), err);
        }
    }
}

unsafe extern "win64" fn gnu_ucrt_wperror(s: *const u16) {
    let mut buf = [0u8; 256];
    wcs_to_ascii_stack(s, &mut buf);
    gnu_ucrt_perror(buf.as_ptr());
}

unsafe extern "win64" fn gnu_ucrt_popen(cmd: *const u8, mode: *const u8) -> *mut c_void {
    unsafe extern "C" {
        fn popen(command: *const u8, type_: *const u8) -> *mut c_void;
    }
    if cmd.is_null() || mode.is_null() {
        return core::ptr::null_mut();
    }
    let m = if *mode == b'w' { b"w\0".as_ptr() } else { b"r\0".as_ptr() };
    popen(cmd, m)
}

unsafe extern "win64" fn gnu_ucrt_wpopen(cmd: *const u16, mode: *const u16) -> *mut c_void {
    let mut cbuf = [0u8; 256];
    let mut mbuf = [0u8; 256];
    wcs_to_ascii_stack(cmd, &mut cbuf);
    wcs_to_ascii_stack(mode, &mut mbuf);
    gnu_ucrt_popen(cbuf.as_ptr(), mbuf.as_ptr())
}

unsafe extern "win64" fn gnu_ucrt_pclose(stream: *mut c_void) -> i32 {
    unsafe extern "C" {
        fn pclose(stream: *mut c_void) -> i32;
    }
    if stream.is_null() {
        return -1;
    }
    pclose(stream)
}

// Low-level POSIX / CRT I/O and Stat Functions (Win64 ABI)
unsafe extern "C" {
    fn dup(oldfd: i32) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn fsync(fd: i32) -> i32;
    fn pipe(pipefd: *mut i32) -> i32;
    fn isatty(fd: i32) -> i32;
    fn ftruncate64(fd: i32, length: i64) -> i32;
    fn access(pathname: *const u8, mode: i32) -> i32;
    fn chmod(pathname: *const u8, mode: u32) -> i32;
    fn rename(oldpath: *const u8, newpath: *const u8) -> i32;
    fn mkdir(pathname: *const u8, mode: u32) -> i32;
    fn rmdir(pathname: *const u8) -> i32;
    fn chdir(path: *const u8) -> i32;
    fn getcwd(buf: *mut u8, size: usize) -> *mut u8;
    fn fgets(s: *mut u8, size: i32, stream: *mut c_void) -> *mut u8;
    fn clearerr(stream: *mut c_void);
    fn feof(stream: *mut c_void) -> i32;
    fn ferror(stream: *mut c_void) -> i32;
    fn strtod(nptr: *const u8, endptr: *mut *mut u8) -> f64;
    fn strtof(nptr: *const u8, endptr: *mut *mut u8) -> f32;
}

fn win_oflags_to_linux(oflag: i32) -> i32 {
    // Windows: _O_RDONLY=0, _O_WRONLY=1, _O_RDWR=2, _O_APPEND=0x0008, _O_CREAT=0x0100, _O_TRUNC=0x0200, _O_EXCL=0x0400
    // Linux: O_RDONLY=0, O_WRONLY=1, O_RDWR=2, O_CREAT=0x40, O_EXCL=0x80, O_TRUNC=0x200, O_APPEND=0x400
    let mut lf = oflag & 3;
    if (oflag & 0x0100) != 0 { lf |= 0x40; }
    if (oflag & 0x0400) != 0 { lf |= 0x80; }
    if (oflag & 0x0200) != 0 { lf |= 0x200; }
    if (oflag & 0x0008) != 0 { lf |= 0x400; }
    lf
}

unsafe extern "win64" fn gnu_ucrt_open(path: *const u8, oflag: i32, _pmode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    let plen = crate::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf);
    if plen == 0 {
        return -1;
    }
    open(pbuf.as_ptr(), win_oflags_to_linux(oflag), 0o666)
}

unsafe extern "win64" fn gnu_ucrt_wopen(path: *const u16, oflag: i32, _pmode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    let plen = crate::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf);
    if plen == 0 {
        return -1;
    }
    open(pbuf.as_ptr(), win_oflags_to_linux(oflag), 0o666)
}

unsafe extern "win64" fn gnu_ucrt_sopen_s(
    pfd: *mut i32,
    path: *const u8,
    oflag: i32,
    _shflag: i32,
    pmode: i32,
) -> i32 {
    if pfd.is_null() {
        return 22;
    }
    let fd = gnu_ucrt_open(path, oflag, pmode);
    *pfd = fd;
    if fd < 0 { 2 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_wsopen_s(
    pfd: *mut i32,
    path: *const u16,
    oflag: i32,
    _shflag: i32,
    pmode: i32,
) -> i32 {
    if pfd.is_null() {
        return 22;
    }
    let fd = gnu_ucrt_wopen(path, oflag, pmode);
    *pfd = fd;
    if fd < 0 { 2 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_close(fd: i32) -> i32 {
    if fd < 0 {
        *gnu_msvcrt_errno() = 9; // EBADF
        return -1;
    }
    crate::cole_fs::on_close_host_fd(fd);
    close(fd)
}





unsafe extern "win64" fn gnu_ucrt_lseek(fd: i32, offset: i32, origin: i32) -> i32 {
    libc_lseek64(fd, offset as i64, origin) as i32
}



unsafe extern "win64" fn gnu_ucrt_tell(fd: i32) -> i32 {
    libc_lseek64(fd, 0, 1) as i32
}

unsafe extern "win64" fn gnu_ucrt_telli64(fd: i32) -> i64 {
    libc_lseek64(fd, 0, 1)
}

unsafe extern "win64" fn gnu_ucrt_commit(fd: i32) -> i32 {
    let _ = fsync(fd);
    0
}

unsafe extern "win64" fn gnu_ucrt_dup(fd: i32) -> i32 {
    dup(fd)
}

unsafe extern "win64" fn gnu_ucrt_dup2(fd1: i32, fd2: i32) -> i32 {
    if dup2(fd1, fd2) < 0 { -1 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_eof(fd: i32) -> i32 {
    let cur = libc_lseek64(fd, 0, 1);
    if cur < 0 {
        return -1;
    }
    let end = libc_lseek64(fd, 0, 2);
    let _ = libc_lseek64(fd, cur, 0);
    if cur >= end { 1 } else { 0 }
}

unsafe extern "win64" fn gnu_ucrt_filelength(fd: i32) -> i32 {
    gnu_ucrt_filelengthi64(fd) as i32
}

unsafe extern "win64" fn gnu_ucrt_filelengthi64(fd: i32) -> i64 {
    let cur = libc_lseek64(fd, 0, 1);
    if cur < 0 {
        return -1;
    }
    let end = libc_lseek64(fd, 0, 2);
    let _ = libc_lseek64(fd, cur, 0);
    end
}

unsafe extern "win64" fn gnu_ucrt_isatty(fd: i32) -> i32 {
    isatty(fd)
}

unsafe extern "win64" fn gnu_ucrt_setmode(_fd: i32, mode: i32) -> i32 {
    mode
}

unsafe extern "win64" fn gnu_ucrt_pipe(phandles: *mut i32, _psize: u32, _textmode: i32) -> i32 {
    if phandles.is_null() {
        return -1;
    }
    pipe(phandles)
}

unsafe extern "win64" fn gnu_ucrt_chsize(fd: i32, size: i32) -> i32 {
    ftruncate64(fd, size as i64)
}

unsafe extern "win64" fn gnu_ucrt_chsize_s(fd: i32, size: i64) -> i32 {
    if ftruncate64(fd, size) == 0 { 0 } else { 22 }
}

unsafe extern "win64" fn gnu_ucrt_locking(_fd: i32, _mode: i32, _nbytes: i32) -> i32 {
    0
}

unsafe extern "win64" fn gnu_ucrt_get_osfhandle(fd: i32) -> isize {
    if fd < 0 {
        *gnu_msvcrt_errno() = 9; // EBADF
        set_last_error(6); // ERROR_INVALID_HANDLE
        return -1;
    }
    let mut lst: LinuxStat64 = core::mem::zeroed();
    if linux_fstat_fd(fd, &mut lst) != 0 {
        if fd >= 0 && fd <= 2 {
            set_last_error(0);
            return (0x10000usize + (fd as usize)) as isize;
        }
        *gnu_msvcrt_errno() = 9; // EBADF
        set_last_error(6); // ERROR_INVALID_HANDLE
        return -1;
    }
    set_last_error(0);
    (0x10000usize + (fd as usize)) as isize
}

unsafe extern "win64" fn gnu_ucrt_open_osfhandle(osfhandle: isize, _flags: i32) -> i32 {
    if osfhandle == -1 || osfhandle == 0 {
        *gnu_msvcrt_errno() = 9;
        set_last_error(6);
        return -1;
    }
    if let Some(fd) = crate::cole_fs::handle_fd(osfhandle as ColeHandle) {
        set_last_error(0);
        return fd;
    }
    *gnu_msvcrt_errno() = 9;
    set_last_error(6);
    -1
}

unsafe extern "win64" fn gnu_ucrt_access(path: *const u8, mode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    access(pbuf.as_ptr(), mode & 6)
}

unsafe extern "win64" fn gnu_ucrt_access_s(path: *const u8, mode: i32) -> i32 {
    if gnu_ucrt_access(path, mode) == 0 { 0 } else { 2 }
}

unsafe extern "win64" fn gnu_ucrt_waccess(path: *const u16, mode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    access(pbuf.as_ptr(), mode & 6)
}

unsafe extern "win64" fn gnu_ucrt_waccess_s(path: *const u16, mode: i32) -> i32 {
    if gnu_ucrt_waccess(path, mode) == 0 { 0 } else { 2 }
}

unsafe extern "win64" fn gnu_ucrt_chmod(path: *const u8, mode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    let lmode = if (mode & 0o200) != 0 { 0o755 } else { 0o555 };
    let _ = chmod(pbuf.as_ptr(), lmode);
    0
}

unsafe extern "win64" fn gnu_ucrt_wchmod(path: *const u16, mode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    let lmode = if (mode & 0o200) != 0 { 0o755 } else { 0o555 };
    let _ = chmod(pbuf.as_ptr(), lmode);
    0
}

unsafe extern "win64" fn gnu_ucrt_unlink(path: *const u8) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    libc_unlink(pbuf.as_ptr())
}

unsafe extern "win64" fn gnu_ucrt_wunlink(path: *const u16) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    libc_unlink(pbuf.as_ptr())
}

unsafe extern "win64" fn gnu_ucrt_rename(oldp: *const u8, newp: *const u8) -> i32 {
    if oldp.is_null() || newp.is_null() {
        return -1;
    }
    let mut obuf = [0u8; 512];
    let mut nbuf = [0u8; 512];
    if crate::cole_fs::win_path_a_to_unix_buf(oldp, &mut obuf) == 0
        || crate::cole_fs::win_path_a_to_unix_buf(newp, &mut nbuf) == 0
    {
        return -1;
    }
    rename(obuf.as_ptr(), nbuf.as_ptr())
}

unsafe extern "win64" fn gnu_ucrt_wrename(oldp: *const u16, newp: *const u16) -> i32 {
    if oldp.is_null() || newp.is_null() {
        return -1;
    }
    let mut obuf = [0u8; 512];
    let mut nbuf = [0u8; 512];
    if crate::cole_fs::win_path_w_to_unix_buf(oldp, &mut obuf) == 0
        || crate::cole_fs::win_path_w_to_unix_buf(newp, &mut nbuf) == 0
    {
        return -1;
    }
    rename(obuf.as_ptr(), nbuf.as_ptr())
}

unsafe extern "win64" fn gnu_ucrt_mkdir(path: *const u8) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    mkdir(pbuf.as_ptr(), 0o777)
}

unsafe extern "win64" fn gnu_ucrt_wmkdir(path: *const u16) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    mkdir(pbuf.as_ptr(), 0o777)
}

unsafe extern "win64" fn gnu_ucrt_rmdir(path: *const u8) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    rmdir(pbuf.as_ptr())
}

unsafe extern "win64" fn gnu_ucrt_wrmdir(path: *const u16) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    rmdir(pbuf.as_ptr())
}

unsafe extern "win64" fn gnu_ucrt_chdir(path: *const u8) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    chdir(pbuf.as_ptr())
}

unsafe extern "win64" fn gnu_ucrt_wchdir(path: *const u16) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    chdir(pbuf.as_ptr())
}

unsafe extern "win64" fn gnu_ucrt_getcwd(buf: *mut u8, maxlen: i32) -> *mut u8 {
    let mut ubuf = [0u8; 512];
    if getcwd(ubuf.as_mut_ptr(), ubuf.len()).is_null() {
        return core::ptr::null_mut();
    }
    let ulen = strlen(ubuf.as_ptr() as *const i8);
    let need = ulen + 3; // "C:" + path + NUL
    let dst = if !buf.is_null() {
        if (maxlen as usize) < need {
            return core::ptr::null_mut();
        }
        buf
    } else {
        malloc(need.max(maxlen.max(0) as usize)) as *mut u8
    };
    if dst.is_null() {
        return core::ptr::null_mut();
    }
    *dst = b'C';
    *dst.add(1) = b':';
    for i in 0..ulen {
        let b = ubuf[i];
        *dst.add(2 + i) = if b == b'/' { b'\\' } else { b };
    }
    *dst.add(2 + ulen) = 0;
    dst
}

unsafe extern "win64" fn gnu_ucrt_wgetcwd(buf: *mut u16, maxlen: i32) -> *mut u16 {
    let mut abuf = [0u8; 512];
    if gnu_ucrt_getcwd(abuf.as_mut_ptr(), abuf.len() as i32).is_null() {
        return core::ptr::null_mut();
    }
    let alen = strlen(abuf.as_ptr() as *const i8);
    let need = alen + 1;
    let dst = if !buf.is_null() {
        if (maxlen as usize) < need {
            return core::ptr::null_mut();
        }
        buf
    } else {
        malloc(need.max(maxlen.max(0) as usize) * 2) as *mut u16
    };
    if dst.is_null() {
        return core::ptr::null_mut();
    }
    for i in 0..=alen {
        *dst.add(i) = abuf[i] as u16;
    }
    dst
}

unsafe extern "win64" fn gnu_ucrt_getdcwd(drive: i32, buf: *mut u8, maxlen: i32) -> *mut u8 {
    let _ = drive;
    gnu_ucrt_getcwd(buf, maxlen)
}

unsafe extern "win64" fn gnu_ucrt_wgetdcwd(drive: i32, buf: *mut u16, maxlen: i32) -> *mut u16 {
    let _ = drive;
    gnu_ucrt_wgetcwd(buf, maxlen)
}

unsafe extern "win64" fn gnu_ucrt_getdrive() -> i32 {
    3 // C:
}

unsafe extern "win64" fn gnu_ucrt_chdrive(_drive: i32) -> i32 {
    0
}

unsafe extern "win64" fn gnu_ucrt_getdrives() -> u32 {
    0x0C // C: and D:
}

unsafe extern "win64" fn gnu_ucrt_fullpath(
    abs_path: *mut u8,
    rel_path: *const u8,
    max_len: usize,
) -> *mut u8 {
    if rel_path.is_null() {
        return gnu_ucrt_getcwd(abs_path, max_len as i32);
    }
    let mut local = [0u8; 1024];
    let dst = if !abs_path.is_null() {
        abs_path
    } else {
        let p = malloc(1024) as *mut u8;
        if p.is_null() {
            return core::ptr::null_mut();
        }
        p
    };
    let cap = if !abs_path.is_null() { max_len } else { 1024 };
    let n = crate::cole_fs::GetFullPathNameA(rel_path, cap as u32, dst, core::ptr::null_mut());
    let _ = &mut local;
    if n == 0 {
        if abs_path.is_null() {
            free(dst as *mut c_void);
        }
        core::ptr::null_mut()
    } else {
        dst
    }
}

unsafe extern "win64" fn gnu_ucrt_wfullpath(
    abs_path: *mut u16,
    rel_path: *const u16,
    max_len: usize,
) -> *mut u16 {
    if rel_path.is_null() {
        return gnu_ucrt_wgetcwd(abs_path, max_len as i32);
    }
    let dst = if !abs_path.is_null() {
        abs_path
    } else {
        let p = malloc(2048) as *mut u16;
        if p.is_null() {
            return core::ptr::null_mut();
        }
        p
    };
    let cap = if !abs_path.is_null() { max_len } else { 1024 };
    let n = crate::cole_fs::GetFullPathNameW(rel_path, cap as u32, dst, core::ptr::null_mut());
    if n == 0 {
        if abs_path.is_null() {
            free(dst as *mut c_void);
        }
        core::ptr::null_mut()
    } else {
        dst
    }
}

// Windows CRT _stat64 / _stat64i32 / _stat32
#[repr(C)]
struct WinStat64 {
    st_dev: u32,
    st_ino: u16,
    st_mode: u16,
    st_nlink: i16,
    st_uid: i16,
    st_gid: i16,
    _pad0: i16,
    st_rdev: u32,
    _pad1: u32,
    st_size: i64,
    st_atime: i64,
    st_mtime: i64,
    st_ctime: i64,
}

#[repr(C)]
struct WinStat64i32 {
    st_dev: u32,
    st_ino: u16,
    st_mode: u16,
    st_nlink: i16,
    st_uid: i16,
    st_gid: i16,
    _pad0: i16,
    st_rdev: u32,
    st_size: i32,
    st_atime: i64,
    st_mtime: i64,
    st_ctime: i64,
}

#[repr(C)]
struct LinuxStat64 {
    st_dev: u64,
    st_ino: u64,
    st_nlink: u64,
    st_mode: u32,
    st_uid: u32,
    st_gid: u32,
    __pad0: i32,
    st_rdev: u64,
    st_size: i64,
    st_blksize: i64,
    st_blocks: i64,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    __unused: [i64; 3],
}

unsafe fn linux_stat_path(unix_path: *const u8, st: *mut LinuxStat64) -> i32 {
    // SYS_newfstatat = 262, AT_FDCWD = -100
    let ret: isize;
    core::arch::asm!(
        "syscall",
        in("rax") 262usize,
        in("rdi") -100isize as usize,
        in("rsi") unix_path as usize,
        in("rdx") st as usize,
        in("r10") 0usize,
        lateout("rax") ret,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    if ret < 0 {
        *gnu_msvcrt_errno() = (-ret) as i32;
        -1
    } else {
        0
    }
}

unsafe fn linux_fstat_fd(fd: i32, st: *mut LinuxStat64) -> i32 {
    // SYS_fstat = 5
    let ret: isize;
    core::arch::asm!(
        "syscall",
        in("rax") 5usize,
        in("rdi") fd as usize,
        in("rsi") st as usize,
        lateout("rax") ret,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    if ret < 0 {
        *gnu_msvcrt_errno() = (-ret) as i32;
        -1
    } else {
        0
    }
}

fn fill_win_stat64(lst: &LinuxStat64, wst: &mut WinStat64) {
    let is_dir = (lst.st_mode & 0o170000) == 0o040000;
    let mode: u16 = if is_dir { 0o040000 | 0o0777 } else { 0o100000 | 0o0666 };
    wst.st_dev = 2; // C:
    wst.st_ino = 0;
    wst.st_mode = mode;
    wst.st_nlink = 1;
    wst.st_uid = 0;
    wst.st_gid = 0;
    wst._pad0 = 0;
    wst.st_rdev = 2;
    wst._pad1 = 0;
    wst.st_size = lst.st_size;
    wst.st_atime = lst.st_atime;
    wst.st_mtime = lst.st_mtime;
    wst.st_ctime = lst.st_ctime;
}

unsafe extern "win64" fn gnu_ucrt_stat64(path: *const u8, buf: *mut WinStat64) -> i32 {
    if path.is_null() || buf.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    let mut lst: LinuxStat64 = core::mem::zeroed();
    if linux_stat_path(pbuf.as_ptr(), &mut lst) != 0 {
        return -1;
    }
    fill_win_stat64(&lst, &mut *buf);
    0
}

unsafe extern "win64" fn gnu_ucrt_wstat64(path: *const u16, buf: *mut WinStat64) -> i32 {
    if path.is_null() || buf.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    if crate::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    let mut lst: LinuxStat64 = core::mem::zeroed();
    if linux_stat_path(pbuf.as_ptr(), &mut lst) != 0 {
        return -1;
    }
    fill_win_stat64(&lst, &mut *buf);
    0
}

unsafe extern "win64" fn gnu_ucrt_stat64i32(path: *const u8, buf: *mut WinStat64i32) -> i32 {
    if buf.is_null() {
        return -1;
    }
    let mut st64: WinStat64 = core::mem::zeroed();
    if gnu_ucrt_stat64(path, &mut st64) != 0 {
        return -1;
    }
    (*buf).st_dev = st64.st_dev;
    (*buf).st_ino = st64.st_ino;
    (*buf).st_mode = st64.st_mode;
    (*buf).st_nlink = st64.st_nlink;
    (*buf).st_uid = st64.st_uid;
    (*buf).st_gid = st64.st_gid;
    (*buf)._pad0 = 0;
    (*buf).st_rdev = st64.st_rdev;
    (*buf).st_size = st64.st_size as i32;
    (*buf).st_atime = st64.st_atime;
    (*buf).st_mtime = st64.st_mtime;
    (*buf).st_ctime = st64.st_ctime;
    0
}

unsafe extern "win64" fn gnu_ucrt_wstat64i32(path: *const u16, buf: *mut WinStat64i32) -> i32 {
    if buf.is_null() {
        return -1;
    }
    let mut st64: WinStat64 = core::mem::zeroed();
    if gnu_ucrt_wstat64(path, &mut st64) != 0 {
        return -1;
    }
    (*buf).st_dev = st64.st_dev;
    (*buf).st_ino = st64.st_ino;
    (*buf).st_mode = st64.st_mode;
    (*buf).st_nlink = st64.st_nlink;
    (*buf).st_uid = st64.st_uid;
    (*buf).st_gid = st64.st_gid;
    (*buf)._pad0 = 0;
    (*buf).st_rdev = st64.st_rdev;
    (*buf).st_size = st64.st_size as i32;
    (*buf).st_atime = st64.st_atime;
    (*buf).st_mtime = st64.st_mtime;
    (*buf).st_ctime = st64.st_ctime;
    0
}



unsafe extern "win64" fn gnu_ucrt_fstat64i32(fd: i32, buf: *mut WinStat64i32) -> i32 {
    if buf.is_null() {
        return -1;
    }
    let mut st64: WinStat64 = core::mem::zeroed();
    if gnu_ucrt_fstat64(fd, &mut st64 as *mut WinStat64 as *mut u8) != 0 {
        return -1;
    }
    (*buf).st_dev = st64.st_dev;
    (*buf).st_ino = st64.st_ino;
    (*buf).st_mode = st64.st_mode;
    (*buf).st_nlink = st64.st_nlink;
    (*buf).st_uid = st64.st_uid;
    (*buf).st_gid = st64.st_gid;
    (*buf)._pad0 = 0;
    (*buf).st_rdev = st64.st_rdev;
    (*buf).st_size = st64.st_size as i32;
    (*buf).st_atime = st64.st_atime;
    (*buf).st_mtime = st64.st_mtime;
    (*buf).st_ctime = st64.st_ctime;
    0
}

// CRT _findfirst64 / _wfindfirst64 / _findnext64 / _wfindnext64 / _findclose
#[repr(C)]
struct WinFindData64A {
    attrib: u32,
    time_create: i64,
    time_access: i64,
    time_write: i64,
    size: u64,
    name: [u8; 260],
}

#[repr(C)]
struct WinFindData64W {
    attrib: u32,
    time_create: i64,
    time_access: i64,
    time_write: i64,
    size: u64,
    name: [u16; 260],
}

fn filetime_ticks_to_unix_sec(ticks: u64) -> i64 {
    if ticks <= 116444736000000000 {
        0
    } else {
        ((ticks - 116444736000000000) / 10_000_000) as i64
    }
}

unsafe fn wfd_to_finddata64w(wfd: &crate::cole_fs::Win32FindDataW, out: *mut WinFindData64W) {
    (*out).attrib = wfd.dwFileAttributes;
    (*out).time_create = filetime_ticks_to_unix_sec(((wfd.ftCreationTime.dwHighDateTime as u64) << 32) | (wfd.ftCreationTime.dwLowDateTime as u64));
    (*out).time_access = filetime_ticks_to_unix_sec(((wfd.ftLastAccessTime.dwHighDateTime as u64) << 32) | (wfd.ftLastAccessTime.dwLowDateTime as u64));
    (*out).time_write = filetime_ticks_to_unix_sec(((wfd.ftLastWriteTime.dwHighDateTime as u64) << 32) | (wfd.ftLastWriteTime.dwLowDateTime as u64));
    (*out).size = ((wfd.nFileSizeHigh as u64) << 32) | (wfd.nFileSizeLow as u64);
    (*out).name = wfd.cFileName;
}

unsafe fn wfd_to_finddata64a(wfd: &crate::cole_fs::Win32FindDataW, out: *mut WinFindData64A) {
    (*out).attrib = wfd.dwFileAttributes;
    (*out).time_create = filetime_ticks_to_unix_sec(((wfd.ftCreationTime.dwHighDateTime as u64) << 32) | (wfd.ftCreationTime.dwLowDateTime as u64));
    (*out).time_access = filetime_ticks_to_unix_sec(((wfd.ftLastAccessTime.dwHighDateTime as u64) << 32) | (wfd.ftLastAccessTime.dwLowDateTime as u64));
    (*out).time_write = filetime_ticks_to_unix_sec(((wfd.ftLastWriteTime.dwHighDateTime as u64) << 32) | (wfd.ftLastWriteTime.dwLowDateTime as u64));
    (*out).size = ((wfd.nFileSizeHigh as u64) << 32) | (wfd.nFileSizeLow as u64);
    (*out).name = [0u8; 260];
    let fname = wfd.cFileName;
    for i in 0..259 {
        let c = fname[i];
        if c == 0 {
            break;
        }
        (*out).name[i] = if c < 128 { c as u8 } else { b'?' };
    }
}

unsafe extern "win64" fn gnu_ucrt_wfindfirst64(
    filespec: *const u16,
    fileinfo: *mut WinFindData64W,
) -> isize {
    if filespec.is_null() || fileinfo.is_null() {
        return -1;
    }
    let mut wfd: crate::cole_fs::Win32FindDataW = core::mem::zeroed();
    let h = crate::cole_fs::FindFirstFileW(filespec, &mut wfd);
    let hv = h as usize;
    if hv == usize::MAX || hv == 0 {
        return -1;
    }
    wfd_to_finddata64w(&wfd, fileinfo);
    hv as isize
}

unsafe extern "win64" fn gnu_ucrt_wfindnext64(
    handle: isize,
    fileinfo: *mut WinFindData64W,
) -> i32 {
    if handle <= 0 || fileinfo.is_null() {
        return -1;
    }
    let mut wfd: crate::cole_fs::Win32FindDataW = core::mem::zeroed();
    if crate::cole_fs::FindNextFileW(handle as crate::types::ColeHandle, &mut wfd) == 0 {
        return -1;
    }
    wfd_to_finddata64w(&wfd, fileinfo);
    0
}

unsafe extern "win64" fn gnu_ucrt_findfirst64(
    filespec: *const u8,
    fileinfo: *mut WinFindData64A,
) -> isize {
    if filespec.is_null() || fileinfo.is_null() {
        return -1;
    }
    let mut wspec = [0u16; 520];
    let mut i = 0usize;
    while i < 519 {
        let b = *filespec.add(i);
        wspec[i] = b as u16;
        if b == 0 {
            break;
        }
        i += 1;
    }
    let mut wfd: crate::cole_fs::Win32FindDataW = core::mem::zeroed();
    let h = crate::cole_fs::FindFirstFileW(wspec.as_ptr(), &mut wfd);
    let hv = h as usize;
    if hv == usize::MAX || hv == 0 {
        return -1;
    }
    wfd_to_finddata64a(&wfd, fileinfo);
    hv as isize
}

unsafe extern "win64" fn gnu_ucrt_findnext64(
    handle: isize,
    fileinfo: *mut WinFindData64A,
) -> i32 {
    if handle <= 0 || fileinfo.is_null() {
        return -1;
    }
    let mut wfd: crate::cole_fs::Win32FindDataW = core::mem::zeroed();
    if crate::cole_fs::FindNextFileW(handle as crate::types::ColeHandle, &mut wfd) == 0 {
        return -1;
    }
    wfd_to_finddata64a(&wfd, fileinfo);
    0
}

unsafe extern "win64" fn gnu_ucrt_findclose(handle: isize) -> i32 {
    if handle <= 0 {
        return -1;
    }
    if crate::cole_fs::FindClose(handle as crate::types::ColeHandle) != 0 { 0 } else { -1 }
}

// Path Manipulation (_splitpath / _wsplitpath / _makepath / _wmakepath)
unsafe extern "win64" fn gnu_ucrt_splitpath_s(
    path: *const u8,
    drive: *mut u8,
    drive_sz: usize,
    dir: *mut u8,
    dir_sz: usize,
    fname: *mut u8,
    fname_sz: usize,
    ext: *mut u8,
    ext_sz: usize,
) -> i32 {
    if !drive.is_null() && drive_sz > 0 { *drive = 0; }
    if !dir.is_null() && dir_sz > 0 { *dir = 0; }
    if !fname.is_null() && fname_sz > 0 { *fname = 0; }
    if !ext.is_null() && ext_sz > 0 { *ext = 0; }
    if path.is_null() {
        return 0;
    }
    let len = strlen((path) as *const i8);
    let mut start = 0usize;
    if len >= 2 && *path.add(1) == b':' {
        if !drive.is_null() && drive_sz >= 3 {
            *drive = *path;
            *drive.add(1) = b':';
            *drive.add(2) = 0;
        }
        start = 2;
    }
    let mut last_sep: Option<usize> = None;
    for i in start..len {
        let c = *path.add(i);
        if c == b'\\' || c == b'/' {
            last_sep = Some(i);
        }
    }
    let base_start = if let Some(sep) = last_sep {
        let dlen = sep + 1 - start;
        if !dir.is_null() && dir_sz > 0 {
            let n = dlen.min(dir_sz - 1);
            core::ptr::copy_nonoverlapping(path.add(start), dir, n);
            *dir.add(n) = 0;
        }
        sep + 1
    } else {
        start
    };
    let mut last_dot: Option<usize> = None;
    for i in base_start..len {
        if *path.add(i) == b'.' {
            last_dot = Some(i);
        }
    }
    let fname_end = last_dot.unwrap_or(len);
    if !fname.is_null() && fname_sz > 0 {
        let n = (fname_end - base_start).min(fname_sz - 1);
        core::ptr::copy_nonoverlapping(path.add(base_start), fname, n);
        *fname.add(n) = 0;
    }
    if let Some(dot) = last_dot {
        if !ext.is_null() && ext_sz > 0 {
            let n = (len - dot).min(ext_sz - 1);
            core::ptr::copy_nonoverlapping(path.add(dot), ext, n);
            *ext.add(n) = 0;
        }
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_splitpath(
    path: *const u8,
    drive: *mut u8,
    dir: *mut u8,
    fname: *mut u8,
    ext: *mut u8,
) {
    let _ = gnu_ucrt_splitpath_s(path, drive, 4, dir, 256, fname, 256, ext, 256);
}

unsafe extern "win64" fn gnu_ucrt_wsplitpath_s(
    path: *const u16,
    drive: *mut u16,
    drive_sz: usize,
    dir: *mut u16,
    dir_sz: usize,
    fname: *mut u16,
    fname_sz: usize,
    ext: *mut u16,
    ext_sz: usize,
) -> i32 {
    if !drive.is_null() && drive_sz > 0 { *drive = 0; }
    if !dir.is_null() && dir_sz > 0 { *dir = 0; }
    if !fname.is_null() && fname_sz > 0 { *fname = 0; }
    if !ext.is_null() && ext_sz > 0 { *ext = 0; }
    if path.is_null() {
        return 0;
    }
    let len = gnu_ucrt_wcslen(path);
    let mut start = 0usize;
    if len >= 2 && *path.add(1) == b':' as u16 {
        if !drive.is_null() && drive_sz >= 3 {
            *drive = *path;
            *drive.add(1) = b':' as u16;
            *drive.add(2) = 0;
        }
        start = 2;
    }
    let mut last_sep: Option<usize> = None;
    for i in start..len {
        let c = *path.add(i);
        if c == b'\\' as u16 || c == b'/' as u16 {
            last_sep = Some(i);
        }
    }
    let base_start = if let Some(sep) = last_sep {
        let dlen = sep + 1 - start;
        if !dir.is_null() && dir_sz > 0 {
            let n = dlen.min(dir_sz - 1);
            core::ptr::copy_nonoverlapping(path.add(start), dir, n);
            *dir.add(n) = 0;
        }
        sep + 1
    } else {
        start
    };
    let mut last_dot: Option<usize> = None;
    for i in base_start..len {
        if *path.add(i) == b'.' as u16 {
            last_dot = Some(i);
        }
    }
    let fname_end = last_dot.unwrap_or(len);
    if !fname.is_null() && fname_sz > 0 {
        let n = (fname_end - base_start).min(fname_sz - 1);
        core::ptr::copy_nonoverlapping(path.add(base_start), fname, n);
        *fname.add(n) = 0;
    }
    if let Some(dot) = last_dot {
        if !ext.is_null() && ext_sz > 0 {
            let n = (len - dot).min(ext_sz - 1);
            core::ptr::copy_nonoverlapping(path.add(dot), ext, n);
            *ext.add(n) = 0;
        }
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_wsplitpath(
    path: *const u16,
    drive: *mut u16,
    dir: *mut u16,
    fname: *mut u16,
    ext: *mut u16,
) {
    let _ = gnu_ucrt_wsplitpath_s(path, drive, 4, dir, 256, fname, 256, ext, 256);
}

unsafe extern "win64" fn gnu_ucrt_makepath_s(
    path: *mut u8,
    sz: usize,
    drive: *const u8,
    dir: *const u8,
    fname: *const u8,
    ext: *const u8,
) -> i32 {
    if path.is_null() || sz == 0 {
        return 22;
    }
    *path = 0;
    if !drive.is_null() && *drive != 0 {
        let _ = gnu_ucrt_strncat_s(path, sz, drive, 2);
        if *drive.add(1) != b':' {
            let _ = gnu_ucrt_strcat_s(path, sz, b":\0".as_ptr());
        }
    }
    if !dir.is_null() && *dir != 0 {
        let _ = gnu_ucrt_strcat_s(path, sz, dir);
        let dlen = strlen((dir) as *const i8);
        if dlen > 0 {
            let last = *dir.add(dlen - 1);
            if last != b'\\' && last != b'/' {
                let _ = gnu_ucrt_strcat_s(path, sz, b"\\\0".as_ptr());
            }
        }
    }
    if !fname.is_null() && *fname != 0 {
        let _ = gnu_ucrt_strcat_s(path, sz, fname);
    }
    if !ext.is_null() && *ext != 0 {
        if *ext != b'.' {
            let _ = gnu_ucrt_strcat_s(path, sz, b".\0".as_ptr());
        }
        let _ = gnu_ucrt_strcat_s(path, sz, ext);
    }
    0
}

unsafe extern "win64" fn gnu_ucrt_makepath(
    path: *mut u8,
    drive: *const u8,
    dir: *const u8,
    fname: *const u8,
    ext: *const u8,
) {
    let _ = gnu_ucrt_makepath_s(path, 260, drive, dir, fname, ext);
}

