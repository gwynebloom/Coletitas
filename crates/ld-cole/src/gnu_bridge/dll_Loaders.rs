#[unsafe(naked)]
pub unsafe extern "win64" fn gnu_ucrt_intrinsic_setjmp() {
    core::arch::naked_asm!(
        "mov [rcx + 0x00], rdx",
        "mov [rcx + 0x08], rbx",
        "lea rax, [rsp + 0x08]",
        "mov [rcx + 0x10], rax",
        "mov [rcx + 0x18], rbp",
        "mov [rcx + 0x20], rsi",
        "mov [rcx + 0x28], rdi",
        "mov [rcx + 0x30], r12",
        "mov [rcx + 0x38], r13",
        "mov [rcx + 0x40], r14",
        "mov [rcx + 0x48], r15",
        "mov rax, [rsp]",
        "mov [rcx + 0x50], rax",
        "movups [rcx + 0x60], xmm6",
        "movups [rcx + 0x70], xmm7",
        "movups [rcx + 0x80], xmm8",
        "movups [rcx + 0x90], xmm9",
        "movups [rcx + 0xA0], xmm10",
        "movups [rcx + 0xB0], xmm11",
        "movups [rcx + 0xC0], xmm12",
        "movups [rcx + 0xD0], xmm13",
        "movups [rcx + 0xE0], xmm14",
        "movups [rcx + 0xF0], xmm15",
        "xor eax, eax",
        "ret",
    );
}

#[unsafe(naked)]
pub unsafe extern "win64" fn gnu_ucrt_longjmp() {
    core::arch::naked_asm!(
        "mov eax, edx",
        "test eax, eax",
        "jnz 2f",
        "inc eax",
        "2:",
        "mov rbx, [rcx + 0x08]",
        "mov rbp, [rcx + 0x18]",
        "mov rsi, [rcx + 0x20]",
        "mov rdi, [rcx + 0x28]",
        "mov r12, [rcx + 0x30]",
        "mov r13, [rcx + 0x38]",
        "mov r14, [rcx + 0x40]",
        "mov r15, [rcx + 0x48]",
        "movups xmm6, [rcx + 0x60]",
        "movups xmm7, [rcx + 0x70]",
        "movups xmm8, [rcx + 0x80]",
        "movups xmm9, [rcx + 0x90]",
        "movups xmm10, [rcx + 0xA0]",
        "movups xmm11, [rcx + 0xB0]",
        "movups xmm12, [rcx + 0xC0]",
        "movups xmm13, [rcx + 0xD0]",
        "movups xmm14, [rcx + 0xE0]",
        "movups xmm15, [rcx + 0xF0]",
        "mov rsp, [rcx + 0x10]",
        "jmp qword ptr [rcx + 0x50]",
    );
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_aligned_malloc(size: usize, alignment: usize) -> *mut c_void {
    let align = alignment.max(8).next_power_of_two();
    let sz = size.max(1);
    let mut out: *mut c_void = core::ptr::null_mut();
    if libc_posix_memalign(&mut out, align, sz) == 0 {
        out
    } else {
        core::ptr::null_mut()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_aligned_free(ptr: *mut c_void) {
    if !ptr.is_null() {
        gnu_ucrt_free(ptr);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_lock_file(_stream: *mut c_void) {}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_unlock_file(_stream: *mut c_void) {}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fstat64(fd: i32, stat_buf: *mut u8) -> i32 {
    if stat_buf.is_null() || fd < 0 {
        *gnu_msvcrt_errno() = 9; // EBADF
        return -1;
    }
    let mut lst: LinuxStat64 = core::mem::zeroed();
    if linux_fstat_fd(fd, &mut lst) != 0 {
        return -1;
    }
    fill_win_stat64(&lst, &mut *(stat_buf as *mut WinStat64));
    0
}

unsafe fn normalize_win_path_ascii(src: *const u8, out: &mut [u8; 512]) {
    if src.is_null() {
        out[0] = 0;
        return;
    }
    let _ = crate::cole_fs::ansi_to_unix(src, out);
}

unsafe fn sanitize_fopen_mode(mode: *const u8, out: &mut [u8; 16]) {
    if mode.is_null() {
        out[0] = b'r';
        out[1] = 0;
        return;
    }
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < 15 && *mode.add(i) != 0 {
        let c = *mode.add(i);
        if c == b'r' || c == b'w' || c == b'a' || c == b'+' || c == b'b' || c == b'x' {
            out[pos] = c;
            pos += 1;
        }
        i += 1;
    }
    if pos == 0 {
        out[0] = b'r';
        pos = 1;
    }
    out[pos] = 0;
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fopen(filename: *const u8, mode: *const u8) -> *mut c_void {
    if filename.is_null() {
        return core::ptr::null_mut();
    }
    let mut pbuf = [0u8; 512];
    let mut mbuf = [0u8; 16];
    normalize_win_path_ascii(filename, &mut pbuf);
    sanitize_fopen_mode(mode, &mut mbuf);
    let f = libc_fopen(pbuf.as_ptr(), mbuf.as_ptr());
    if !f.is_null() {
        return f;
    }
    // Si empezaba con / y era relativo al directorio actual sin C:, probar sin / inicial
    if pbuf[0] == b'/' {
        let f2 = libc_fopen(pbuf.as_ptr().add(1), mbuf.as_ptr());
        if !f2.is_null() {
            return f2;
        }
    }
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_wfopen(filename: *const u16, mode: *const u16) -> *mut c_void {
    if filename.is_null() {
        return core::ptr::null_mut();
    }
    let mut f_utf8 = [0u8; 512];
    let mut m_utf8 = [0u8; 32];
    utf16_z_to_utf8(filename, &mut f_utf8);
    if !mode.is_null() {
        utf16_z_to_utf8(mode, &mut m_utf8);
    } else {
        m_utf8[0] = b'r';
        m_utf8[1] = 0;
    }
    gnu_ucrt_fopen(f_utf8.as_ptr(), m_utf8.as_ptr())
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fdopen(fd: i32, mode: *const u8) -> *mut c_void {
    let mut mbuf = [0u8; 16];
    sanitize_fopen_mode(mode, &mut mbuf);
    libc_fdopen(fd, mbuf.as_ptr())
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fclose(stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    let s = norm_c_stream(stream);
    if s == stdin || s == stdout || s == stderr {
        return 0;
    }
    libc_fclose(s)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fread(
    ptr: *mut c_void,
    size: usize,
    nmemb: usize,
    stream: *mut c_void,
) -> usize {
    if ptr.is_null() || stream.is_null() || size == 0 || nmemb == 0 {
        return 0;
    }
    libc_fread(ptr, size, nmemb, norm_c_stream(stream))
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fwrite(
    ptr: *const c_void,
    size: usize,
    nmemb: usize,
    stream: *mut c_void,
) -> usize {
    if ptr.is_null() || stream.is_null() || size == 0 || nmemb == 0 {
        return 0;
    }
    libc_fwrite(ptr, size, nmemb, norm_c_stream(stream))
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fgetc(stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_fgetc(norm_c_stream(stream))
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fputc(c: i32, stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_fputc(c, norm_c_stream(stream))
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fputs(s: *const u8, stream: *mut c_void) -> i32 {
    if s.is_null() || stream.is_null() {
        return -1;
    }
    libc_fputs(s, norm_c_stream(stream))
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_ungetc(c: i32, stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_ungetc(c, norm_c_stream(stream))
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fgetwc(stream: *mut c_void) -> u16 {
    let c = gnu_ucrt_fgetc(stream);
    if c < 0 { 0xFFFF } else { c as u16 }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fputwc(wc: u16, stream: *mut c_void) -> u16 {
    let r = gnu_ucrt_fputc((wc & 0xFF) as i32, stream);
    if r < 0 { 0xFFFF } else { wc }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_ungetwc(wc: u16, stream: *mut c_void) -> u16 {
    if wc == 0xFFFF {
        return 0xFFFF;
    }
    let r = gnu_ucrt_ungetc((wc & 0xFF) as i32, stream);
    if r < 0 { 0xFFFF } else { wc }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_ftell(stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_ftello64(norm_c_stream(stream)) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_ftelli64(stream: *mut c_void) -> i64 {
    if stream.is_null() {
        return -1;
    }
    libc_ftello64(norm_c_stream(stream))
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fseek(stream: *mut c_void, offset: i32, whence: i32) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_fseeko64(norm_c_stream(stream), offset as i64, whence)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fseeki64(
    stream: *mut c_void,
    offset: i64,
    whence: i32,
) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_fseeko64(norm_c_stream(stream), offset, whence)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fileno(stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_fileno(norm_c_stream(stream))
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_lseeki64(fd: i32, offset: i64, origin: i32) -> i64 {
    libc_lseek64(fd, offset, origin)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_read(fd: i32, buf: *mut c_void, cnt: u32) -> i32 {
    if buf.is_null() {
        return -1;
    }
    read(fd, buf, cnt as usize) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_write(fd: i32, buf: *const u8, cnt: u32) -> i32 {
    if buf.is_null() {
        return -1;
    }
    write(fd, buf, cnt as usize) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_remove(path: *const u8) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    normalize_win_path_ascii(path, &mut pbuf);
    libc_unlink(pbuf.as_ptr())
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_getenv(name: *const u8) -> *mut u8 {
    if name.is_null() {
        return core::ptr::null_mut();
    }
    libc_getenv(name)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_mb_cur_max_func() -> i32 {
    1
}

#[repr(C)]
struct WinLconv {
    decimal_point: *const u8,
    thousands_sep: *const u8,
    grouping: *const u8,
    int_curr_symbol: *const u8,
    currency_symbol: *const u8,
    mon_decimal_point: *const u8,
    mon_thousands_sep: *const u8,
    mon_grouping: *const u8,
    positive_sign: *const u8,
    negative_sign: *const u8,
    int_frac_digits: u8,
    frac_digits: u8,
    p_cs_precedes: u8,
    p_sep_by_space: u8,
    n_cs_precedes: u8,
    n_sep_by_space: u8,
    p_sign_posn: u8,
    n_sign_posn: u8,
    _w_decimal_point: *const u16,
    _w_thousands_sep: *const u16,
    _w_int_curr_symbol: *const u16,
    _w_currency_symbol: *const u16,
    _w_mon_decimal_point: *const u16,
    _w_mon_thousands_sep: *const u16,
    _w_positive_sign: *const u16,
    _w_negative_sign: *const u16,
}

static W_DOT: [u16; 2] = [b'.' as u16, 0];
static W_EMPTY: [u16; 1] = [0];

static STATIC_LCONV: SyncCell<WinLconv> = SyncCell::new(WinLconv {
    decimal_point: b".\0".as_ptr(),
    thousands_sep: b"\0".as_ptr(),
    grouping: b"\0".as_ptr(),
    int_curr_symbol: b"\0".as_ptr(),
    currency_symbol: b"\0".as_ptr(),
    mon_decimal_point: b"\0".as_ptr(),
    mon_thousands_sep: b"\0".as_ptr(),
    mon_grouping: b"\0".as_ptr(),
    positive_sign: b"\0".as_ptr(),
    negative_sign: b"-\0".as_ptr(),
    int_frac_digits: 127,
    frac_digits: 127,
    p_cs_precedes: 127,
    p_sep_by_space: 127,
    n_cs_precedes: 127,
    n_sep_by_space: 127,
    p_sign_posn: 127,
    n_sign_posn: 127,
    _w_decimal_point: W_DOT.as_ptr(),
    _w_thousands_sep: W_EMPTY.as_ptr(),
    _w_int_curr_symbol: W_EMPTY.as_ptr(),
    _w_currency_symbol: W_EMPTY.as_ptr(),
    _w_mon_decimal_point: W_EMPTY.as_ptr(),
    _w_mon_thousands_sep: W_EMPTY.as_ptr(),
    _w_positive_sign: W_EMPTY.as_ptr(),
    _w_negative_sign: W_EMPTY.as_ptr(),
});

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_localeconv() -> *mut c_void {
    STATIC_LCONV.get() as *mut c_void
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_setlocale(_category: i32, _locale: *const u8) -> *const u8 {
    b"C\0".as_ptr()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fmaxf(x: f32, y: f32) -> f32 {
    if x.is_nan() {
        y
    } else if y.is_nan() {
        x
    } else if x > y {
        x
    } else {
        y
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fminf(x: f32, y: f32) -> f32 {
    if x.is_nan() {
        y
    } else if y.is_nan() {
        x
    } else if x < y {
        x
    } else {
        y
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_powf(x: f32, y: f32) -> f32 {
    libm_powf(x, y)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_cosf(x: f32) -> f32 {
    libm_cosf(x)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_sinf(x: f32) -> f32 {
    libm_sinf(x)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_sqrtf(x: f32) -> f32 {
    libm_sqrtf(x)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_memchr(s: *const u8, c: i32, n: usize) -> *mut u8 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let target = (c & 0xFF) as u8;
    for i in 0..n {
        if *s.add(i) == target {
            return s.add(i) as *mut u8;
        }
    }
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strchr(s: *const u8, c: i32) -> *mut u8 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let target = (c & 0xFF) as u8;
    let mut i = 0usize;
    loop {
        let b = *s.add(i);
        if b == target {
            return s.add(i) as *mut u8;
        }
        if b == 0 {
            return core::ptr::null_mut();
        }
        i += 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strrchr(s: *const u8, c: i32) -> *mut u8 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let target = (c & 0xFF) as u8;
    let mut last: *mut u8 = core::ptr::null_mut();
    let mut i = 0usize;
    loop {
        let b = *s.add(i);
        if b == target {
            last = s.add(i) as *mut u8;
        }
        if b == 0 {
            return last;
        }
        i += 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strstr(haystack: *const u8, needle: *const u8) -> *mut u8 {
    if haystack.is_null() || needle.is_null() {
        return core::ptr::null_mut();
    }
    let nlen = gnu_ucrt_strlen(needle);
    if nlen == 0 {
        return haystack as *mut u8;
    }
    let hlen = gnu_ucrt_strlen(haystack);
    if nlen > hlen {
        return core::ptr::null_mut();
    }
    for i in 0..=(hlen - nlen) {
        if gnu_ucrt_strncmp(haystack.add(i), needle, nlen) == 0 {
            return haystack.add(i) as *mut u8;
        }
    }
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strdup(s: *const u8) -> *mut u8 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let len = gnu_ucrt_strlen(s);
    let dst = gnu_ucrt_malloc(len + 1) as *mut u8;
    if !dst.is_null() {
        core::ptr::copy_nonoverlapping(s, dst, len + 1);
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strncpy(
    dst: *mut u8,
    src: *const u8,
    n: usize,
) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let mut i = 0usize;
    while i < n {
        let c = *src.add(i);
        *dst.add(i) = c;
        i += 1;
        if c == 0 {
            while i < n {
                *dst.add(i) = 0;
                i += 1;
            }
            break;
        }
    }
    dst
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strnlen(s: *const u8, maxlen: usize) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while i < maxlen && *s.add(i) != 0 {
        i += 1;
    }
    i
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strxfrm(dst: *mut u8, src: *const u8, n: usize) -> usize {
    if src.is_null() {
        return 0;
    }
    let len = gnu_ucrt_strlen(src);
    if !dst.is_null() && n > 0 {
        let copy = len.min(n - 1);
        core::ptr::copy_nonoverlapping(src, dst, copy);
        *dst.add(copy) = 0;
    }
    len
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strtoul(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
) -> u32 {
    libc_strtoul(nptr, endptr, base) as u32
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strtoull(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
) -> u64 {
    libc_strtoull(nptr, endptr, base)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strtol(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
) -> i32 {
    libc_strtol(nptr, endptr, base) as i32
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strtoll(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
) -> i64 {
    libc_strtoll(nptr, endptr, base)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_wcslen(s: *const u16) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while *s.add(n) != 0 {
        n += 1;
    }
    n
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_wcsnlen(s: *const u16, maxlen: usize) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while n < maxlen && *s.add(n) != 0 {
        n += 1;
    }
    n
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_wcscmp(s1: *const u16, s2: *const u16) -> i32 {
    if s1 == s2 {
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
        let a = *s1.add(i);
        let b = *s2.add(i);
        if a != b {
            return if a < b { -1 } else { 1 };
        }
        if a == 0 {
            return 0;
        }
        i += 1;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_wcsncmp(s1: *const u16, s2: *const u16, n: usize) -> i32 {
    if n == 0 || s1 == s2 {
        return 0;
    }
    if s1.is_null() {
        return -1;
    }
    if s2.is_null() {
        return 1;
    }
    for i in 0..n {
        let a = *s1.add(i);
        let b = *s2.add(i);
        if a != b {
            return if a < b { -1 } else { 1 };
        }
        if a == 0 {
            break;
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_wcsxfrm(dst: *mut u16, src: *const u16, n: usize) -> usize {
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

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_towlower(wc: u16) -> u16 {
    if wc >= b'A' as u16 && wc <= b'Z' as u16 {
        wc + 32
    } else {
        wc
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_towupper(wc: u16) -> u16 {
    if wc >= b'a' as u16 && wc <= b'z' as u16 {
        wc - 32
    } else {
        wc
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_wctype(prop: *const u8) -> u16 {
    if prop.is_null() {
        return 0;
    }
    let s = core::slice::from_raw_parts(prop, gnu_ucrt_strlen(prop));
    match s {
        b"upper" => 0x0001,
        b"lower" => 0x0002,
        b"digit" => 0x0004,
        b"space" => 0x0008,
        b"punct" => 0x0010,
        b"cntrl" => 0x0020,
        b"blank" => 0x0040,
        b"xdigit" => 0x0080,
        b"alpha" => 0x0103,
        b"alnum" => 0x0107,
        b"graph" => 0x0117,
        b"print" => 0x0157,
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_iswctype(wc: u16, desc: u16) -> i32 {
    if wc >= 128 {
        return 0;
    }
    let c = wc as u8;
    let mut mask = 0u16;
    if c >= b'A' && c <= b'Z' {
        mask |= 0x0001 | 0x0100;
    }
    if c >= b'a' && c <= b'z' {
        mask |= 0x0002 | 0x0100;
    }
    if c >= b'0' && c <= b'9' {
        mask |= 0x0004 | 0x0080;
    }
    if (c >= b'a' && c <= b'f') || (c >= b'A' && c <= b'F') {
        mask |= 0x0080;
    }
    if c == b' ' || (c >= 0x09 && c <= 0x0D) {
        mask |= 0x0008;
    }
    if c == b' ' || c == b'\t' {
        mask |= 0x0040;
    }
    if c < 0x20 || c == 0x7F {
        mask |= 0x0020;
    }
    if c > 0x20 && c < 0x7F && (mask & (0x0103 | 0x0004)) == 0 {
        mask |= 0x0010;
    }
    if (mask & desc) != 0 { 1 } else { 0 }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_mbrtowc(
    pwc: *mut u16,
    s: *const u8,
    n: usize,
    _ps: *mut c_void,
) -> usize {
    if s.is_null() {
        return 0;
    }
    if n == 0 {
        return usize::MAX - 1;
    }
    let b0 = *s;
    if b0 == 0 {
        if !pwc.is_null() {
            *pwc = 0;
        }
        return 0;
    }
    if b0 < 0x80 {
        if !pwc.is_null() {
            *pwc = b0 as u16;
        }
        return 1;
    }
    if (b0 & 0xE0) == 0xC0 && n >= 2 {
        let cp = (((b0 & 0x1F) as u16) << 6) | ((*s.add(1) & 0x3F) as u16);
        if !pwc.is_null() {
            *pwc = cp;
        }
        return 2;
    }
    if (b0 & 0xF0) == 0xE0 && n >= 3 {
        let cp = (((b0 & 0x0F) as u16) << 12)
            | (((*s.add(1) & 0x3F) as u16) << 6)
            | ((*s.add(2) & 0x3F) as u16);
        if !pwc.is_null() {
            *pwc = cp;
        }
        return 3;
    }
    if !pwc.is_null() {
        *pwc = b0 as u16;
    }
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_mbsrtowcs(
    dst: *mut u16,
    src: *mut *const u8,
    len: usize,
    ps: *mut c_void,
) -> usize {
    if src.is_null() || (*src).is_null() {
        return 0;
    }
    let mut p = *src;
    let mut count = 0usize;
    let max_out = if dst.is_null() { usize::MAX } else { len };
    while count < max_out {
        let mut wc = 0u16;
        let adv = gnu_ucrt_mbrtowc(&mut wc, p, 4, ps);
        if adv == 0 {
            if !dst.is_null() {
                *dst.add(count) = 0;
                *src = core::ptr::null();
            }
            break;
        }
        if adv >= usize::MAX - 1 {
            break;
        }
        if !dst.is_null() {
            *dst.add(count) = wc;
        }
        p = p.add(adv);
        count += 1;
        if !dst.is_null() && count == max_out {
            *src = p;
            break;
        }
    }
    count
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_wcrtomb(
    s: *mut u8,
    wc: u16,
    _ps: *mut c_void,
) -> usize {
    if s.is_null() {
        return 1;
    }
    if wc < 0x80 {
        *s = wc as u8;
        1
    } else if wc < 0x800 {
        *s.add(0) = 0xC0 | ((wc >> 6) as u8);
        *s.add(1) = 0x80 | ((wc & 0x3F) as u8);
        2
    } else {
        *s.add(0) = 0xE0 | ((wc >> 12) as u8);
        *s.add(1) = 0x80 | (((wc >> 6) & 0x3F) as u8);
        *s.add(2) = 0x80 | ((wc & 0x3F) as u8);
        3
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strftime(
    s: *mut u8,
    max: usize,
    format: *const u8,
    tm: *const c_void,
) -> usize {
    if s.is_null() || format.is_null() || tm.is_null() || max == 0 {
        return 0;
    }
    // Windows struct tm has 9 i32 fields (36 bytes); Linux struct tm has 9 i32 fields + tm_gmtoff + tm_zone (56 bytes)
    let mut linux_tm = [0u8; 64];
    core::ptr::copy_nonoverlapping(tm as *const u8, linux_tm.as_mut_ptr(), 36);
    libc_strftime(s, max, format, linux_tm.as_ptr() as *const c_void)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_wcsftime(
    wcs: *mut u16,
    maxsize: usize,
    format: *const u16,
    timeptr: *const c_void,
) -> usize {
    if wcs.is_null() || format.is_null() || timeptr.is_null() || maxsize == 0 {
        return 0;
    }
    let mut fmt_u8 = [0u8; 256];
    let mut out_u8 = [0u8; 256];
    utf16_z_to_utf8(format, &mut fmt_u8);
    let n = gnu_ucrt_strftime(out_u8.as_mut_ptr(), out_u8.len() - 1, fmt_u8.as_ptr(), timeptr);
    let copy = n.min(maxsize - 1);
    for i in 0..copy {
        *wcs.add(i) = out_u8[i] as u16;
    }
    *wcs.add(copy) = 0;
    copy
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_rand_s(random_value: *mut u32) -> i32 {
    if random_value.is_null() {
        return 22; // EINVAL
    }
    let mut s = RAND_S_STATE.load(Ordering::Relaxed);
    s ^= s >> 12;
    s ^= s << 25;
    s ^= s >> 27;
    RAND_S_STATE.store(s, Ordering::Relaxed);
    *random_value = (s.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32;
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_assert(
    expr: *const u8,
    file: *const u8,
    _line: u32,
) {
    if !expr.is_null() {
        let elen = gnu_ucrt_strlen(expr).min(256);
        let _ = write(2, b"[assert] ".as_ptr(), 9);
        let _ = write(2, expr, elen);
        if !file.is_null() {
            let flen = gnu_ucrt_strlen(file).min(256);
            let _ = write(2, b" at ".as_ptr(), 4);
            let _ = write(2, file, flen);
        }
        let _ = write(2, b"\n".as_ptr(), 1);
    }
    gnu_ucrt_abort();
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strerror(errnum: i32) -> *const u8 {
    let p = libc_strerror(errnum);
    if p.is_null() {
        b"Error\0".as_ptr()
    } else {
        p
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_handle_information(
    _hobject: ColeHandle,
    flags: *mut u32,
) -> i32 {
    if !flags.is_null() {
        *flags = 0;
    }
    1
}

// ============================================================================
// Implementaciones de MSVCR100 / MSVCP100 / ADVAPI32 / PSAPI / WINTRUST
// ============================================================================

static CRT_ACMDLN: SyncCell<*mut u8> = SyncCell::new(core::ptr::null_mut());
static CRT_WCMDLN: SyncCell<*mut u16> = SyncCell::new(core::ptr::null_mut());

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_p_acmdln() -> *mut *mut u8 {
    let p = CRT_ACMDLN.get();
    if (*p).is_null() {
        *p = crate::cole_env::GetCommandLineA();
    }
    p
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_p_wcmdln() -> *mut *mut u16 {
    let p = CRT_WCMDLN.get();
    if (*p).is_null() {
        *p = crate::cole_env::GetCommandLineW();
    }
    p
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wgetmainargs(
    argc: *mut i32,
    wargv: *mut *mut *mut u16,
    wenv: *mut *mut *mut u16,
    _do_wildcard: i32,
    _start_info: *mut i32,
) -> i32 {
    if !argc.is_null() {
        *argc = *CRT_ARGC.get();
    }
    if !wargv.is_null() {
        let pp = crate::cole_crt::cole_crt_p_wargv();
        *wargv = if pp.is_null() { core::ptr::null_mut() } else { *pp };
    }
    if !wenv.is_null() {
        let pp = crate::cole_crt::cole_crt_p_wenviron();
        *wenv = if pp.is_null() { core::ptr::null_mut() } else { *pp };
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_op_delete_sized(ptr: *mut c_void, _size: usize) {
    gnu_msvcrt_op_delete(ptr);
}

static STD_EXCEPTION_VTBL: SyncCell<[usize; 2]> = SyncCell::new([0, 0]);

unsafe fn ensure_std_exception_vtbl() -> usize {
    let v = &mut *STD_EXCEPTION_VTBL.get();
    if v[0] == 0 {
        v[0] = gnu_msvcrt_exception_scalar_dtor as *const () as usize;
        v[1] = gnu_msvcrt_exception_what as *const () as usize;
    }
    v.as_ptr() as usize
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_exception_scalar_dtor(
    this: *mut usize,
    flags: u32,
) -> *mut usize {
    gnu_msvcrt_exception_dtor(this);
    if (flags & 1) != 0 && !this.is_null() {
        gnu_msvcrt_op_delete(this as *mut c_void);
    }
    this
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_exception_ctor_default(this: *mut usize) -> *mut usize {
    if !this.is_null() {
        *this = ensure_std_exception_vtbl();
        *this.add(1) = 0;
        *(this.add(2) as *mut i32) = 0;
    }
    this
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_exception_ctor_cstr(
    this: *mut usize,
    msg_ptr: *const *const u8,
) -> *mut usize {
    if !this.is_null() {
        *this = ensure_std_exception_vtbl();
        let s = if !msg_ptr.is_null() { *msg_ptr } else { core::ptr::null() };
        if !s.is_null() {
            let dup = gnu_ucrt_strdup(s);
            *this.add(1) = dup as usize;
            *(this.add(2) as *mut i32) = if dup.is_null() { 0 } else { 1 };
        } else {
            *this.add(1) = 0;
            *(this.add(2) as *mut i32) = 0;
        }
    }
    this
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_exception_ctor_cstr_noalloc(
    this: *mut usize,
    msg_ptr: *const *const u8,
    _noalloc: i32,
) -> *mut usize {
    if !this.is_null() {
        *this = ensure_std_exception_vtbl();
        let s = if !msg_ptr.is_null() { *msg_ptr } else { core::ptr::null() };
        *this.add(1) = s as usize;
        *(this.add(2) as *mut i32) = 0;
    }
    this
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_exception_ctor_copy(
    this: *mut usize,
    other: *const usize,
) -> *mut usize {
    if !this.is_null() {
        *this = ensure_std_exception_vtbl();
        if !other.is_null() && *other.add(1) != 0 {
            let src = *other.add(1) as *const u8;
            let dup = gnu_ucrt_strdup(src);
            *this.add(1) = dup as usize;
            *(this.add(2) as *mut i32) = if dup.is_null() { 0 } else { 1 };
        } else {
            *this.add(1) = 0;
            *(this.add(2) as *mut i32) = 0;
        }
    }
    this
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_exception_dtor(this: *mut usize) {
    if !this.is_null() {
        let do_free = *(this.add(2) as *const i32);
        let p = *this.add(1) as *mut c_void;
        if do_free != 0 && !p.is_null() {
            gnu_ucrt_free(p);
        }
        *this.add(1) = 0;
        *(this.add(2) as *mut i32) = 0;
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_exception_what(this: *const usize) -> *const u8 {
    if !this.is_null() && *this.add(1) != 0 {
        *this.add(1) as *const u8
    } else {
        b"Unknown exception\0".as_ptr()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_type_info_dtor(_this: *mut c_void) {}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcp_xerror_cstr(msg: *const u8) -> ! {
    let ret_rip: usize;
    let fp: usize;
    core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags));
    if fp != 0 && (fp & 7) == 0 && is_valid_user_ptr(fp) {
        ret_rip = *((fp + 8) as *const usize);
    } else {
        ret_rip = 0;
    }
    if !msg.is_null() && is_valid_user_ptr(msg as usize) {
        let len = gnu_ucrt_strlen(msg).min(256);
        let _ = write(2, b"[std::_Xerror] ".as_ptr(), 15);
        let _ = write(2, msg, len);
        let _ = write(2, b"\n".as_ptr(), 1);
    }
    crate::log::cole_log_hex("[ld-gnu-coledll.so] std::_Xerror invocado desde RIP=", "", ret_rip as u64);
    gnu_ucrt_abort()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcp_xbad_alloc() -> ! {
    let _ = write(2, b"[std::bad_alloc]\n".as_ptr(), 17);
    gnu_ucrt_abort()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcp_syserror_map(_err: i32) -> *const u8 {
    b"unknown error\0".as_ptr()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn cole_cxx_throw_with_ctx(
    exception_object: *mut c_void,
    throw_info: *const c_void,
    caller_ctx: *mut ContextX64,
) {
    let caller_rip = if !caller_ctx.is_null() { (*caller_ctx).rip } else { 0 };
    let mut throw_img_base: *mut c_void = core::ptr::null_mut();
    if !throw_info.is_null() {
        let _ = crate::cole_console::RtlPcToFileHeader(throw_info as *mut c_void, &mut throw_img_base);
    }
    if throw_img_base.is_null() && caller_rip != 0 {
        let _ = crate::cole_console::RtlPcToFileHeader(caller_rip as *mut c_void, &mut throw_img_base);
    }
    let img_base = if !throw_img_base.is_null() {
        throw_img_base as usize
    } else {
        gnu_k32_get_module_handle_a(core::ptr::null()) as usize
    };

    // Loguear tipo de excepción C++ y mensaje what() si está disponible
    if !throw_info.is_null() && is_valid_user_ptr(throw_info as usize) && img_base != 0 {
        let cta_rva = *((throw_info as *const i32).add(3));
        if cta_rva > 0 {
            let cta_va = img_base.wrapping_add(cta_rva as usize);
            if is_valid_user_ptr(cta_va) {
                let n_types = *(cta_va as *const i32);
                if n_types > 0 && n_types <= 32 {
                    let ct0_rva = *((cta_va + 4) as *const i32);
                    if ct0_rva > 0 {
                        let ct0_va = img_base.wrapping_add(ct0_rva as usize);
                        if is_valid_user_ptr(ct0_va) {
                            let td_rva = *((ct0_va + 4) as *const i32);
                            if td_rva > 0 {
                                let td_name = img_base.wrapping_add(td_rva as usize).wrapping_add(16) as *const u8;
                                if is_valid_user_ptr(td_name as usize) {
                                    let tlen = gnu_ucrt_strnlen(td_name, 120);
                                    if let Ok(ts) = core::str::from_utf8(core::slice::from_raw_parts(td_name, tlen)) {
                                        cole_log("[ld-gnu-coledll.so] _CxxThrowException tipo=", ts);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if !exception_object.is_null() && is_valid_user_ptr(exception_object as usize) {
        let maybe_msg = *((exception_object as *const usize).add(1)) as *const u8;
        if !maybe_msg.is_null() && is_valid_user_ptr(maybe_msg as usize) {
            let mlen = gnu_ucrt_strnlen(maybe_msg, 160);
            if mlen > 0 && mlen < 160 {
                let slice = core::slice::from_raw_parts(maybe_msg, mlen);
                if slice.iter().all(|&b| b >= 0x20 && b < 0x7F) {
                    if let Ok(ms) = core::str::from_utf8(slice) {
                        cole_log("[ld-gnu-coledll.so]   what()=", ms);
                    }
                }
            }
        }
    }
    crate::log::cole_log_hex("[ld-gnu-coledll.so]   desde RIP=", "", caller_rip);

    let args: [usize; 4] = [
        0x1993_0520,
        exception_object as usize,
        throw_info as usize,
        img_base,
    ];
    crate::cole_console::cole_raise_exception_with_ctx(
        0xE06D_7363,
        1,
        4,
        args.as_ptr(),
        caller_ctx,
    );
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_cxx_throw_exception(
    exception_object: *mut c_void,
    throw_info: *const c_void,
) {
    core::arch::naked_asm!(
        "sub rsp, 0x518",
        "mov dword ptr [rsp + 0x30 + 0x30], 0x10000F",
        "stmxcsr dword ptr [rsp + 0x30 + 0x34]",
        "mov [rsp + 0x30 + 0x78], rax",
        "mov [rsp + 0x30 + 0x80], rcx",
        "mov [rsp + 0x30 + 0x88], rdx",
        "mov [rsp + 0x30 + 0x90], rbx",
        "lea rax, [rsp + 0x520]",
        "mov [rsp + 0x30 + 0x98], rax",
        "mov [rsp + 0x30 + 0xA0], rbp",
        "mov [rsp + 0x30 + 0xA8], rsi",
        "mov [rsp + 0x30 + 0xB0], rdi",
        "mov [rsp + 0x30 + 0xB8], r8",
        "mov [rsp + 0x30 + 0xC0], r9",
        "mov [rsp + 0x30 + 0xC8], r10",
        "mov [rsp + 0x30 + 0xD0], r11",
        "mov [rsp + 0x30 + 0xD8], r12",
        "mov [rsp + 0x30 + 0xE0], r13",
        "mov [rsp + 0x30 + 0xE8], r14",
        "mov [rsp + 0x30 + 0xF0], r15",
        "mov rax, [rsp + 0x518]",
        "mov [rsp + 0x30 + 0xF8], rax",
        "movups [rsp + 0x30 + 0x1A0], xmm0",
        "movups [rsp + 0x30 + 0x1B0], xmm1",
        "movups [rsp + 0x30 + 0x1C0], xmm2",
        "movups [rsp + 0x30 + 0x1D0], xmm3",
        "movups [rsp + 0x30 + 0x1E0], xmm4",
        "movups [rsp + 0x30 + 0x1F0], xmm5",
        "movups [rsp + 0x30 + 0x200], xmm6",
        "movups [rsp + 0x30 + 0x210], xmm7",
        "movups [rsp + 0x30 + 0x220], xmm8",
        "movups [rsp + 0x30 + 0x230], xmm9",
        "movups [rsp + 0x30 + 0x240], xmm10",
        "movups [rsp + 0x30 + 0x250], xmm11",
        "movups [rsp + 0x30 + 0x260], xmm12",
        "movups [rsp + 0x30 + 0x270], xmm13",
        "movups [rsp + 0x30 + 0x280], xmm14",
        "movups [rsp + 0x30 + 0x290], xmm15",
        "lea r8, [rsp + 0x30]",
        "call {impl_fn}",
        "add rsp, 0x518",
        "ret",
        impl_fn = sym cole_cxx_throw_with_ctx,
    );
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MsvcFuncInfo {
    magic_and_bbt: u32,
    max_state: i32,
    disp_unwind_map: i32,
    n_try_blocks: u32,
    disp_try_block_map: i32,
    n_ip_map_entries: u32,
    disp_ip_to_state_map: i32,
    disp_unwind_help: i32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MsvcUnwindMapEntry {
    to_state: i32,
    action: i32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MsvcTryBlockMapEntry {
    try_low: i32,
    try_high: i32,
    catch_high: i32,
    n_catches: i32,
    disp_handler_array: i32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MsvcHandlerType {
    adjectives: u32,
    disp_type: i32,
    disp_catch_obj: i32,
    disp_of_handler: i32,
    disp_frame: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MsvcIpToStateMapEntry {
    ip: u32,
    state: i32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MsvcCatchableType {
    properties: u32,
    p_type: i32,
    mdisp: i32,
    pdisp: i32,
    vdisp: i32,
    size_or_offset: i32,
    copy_function: i32,
}

unsafe fn cxx_unwind_local_state(
    image_base: usize,
    establisher_frame: u64,
    fi: &MsvcFuncInfo,
    mut state: i32,
    target_state: i32,
) {
    if fi.disp_unwind_map <= 0 || fi.max_state <= 0 || fi.max_state > 4096 {
        return;
    }
    let uw_map = image_base.wrapping_add(fi.disp_unwind_map as usize) as *const MsvcUnwindMapEntry;
    if !is_valid_user_ptr(uw_map as usize) {
        return;
    }
    let mut guard = 0usize;
    while state > target_state && state >= 0 && state < fi.max_state && guard < 256 {
        guard += 1;
        let entry = core::ptr::read_unaligned(uw_map.add(state as usize));
        let next_state = entry.to_state;
        if fi.disp_unwind_help != 0 {
            let help_ptr = (establisher_frame as isize + fi.disp_unwind_help as isize) as *mut i32;
            if is_valid_user_ptr(help_ptr as usize) {
                *help_ptr = next_state;
            }
        }
        if entry.action > 0 {
            let action_va = image_base.wrapping_add(entry.action as usize);
            if is_valid_user_ptr(action_va) {
                type UnwindFunclet = unsafe extern "win64" fn(u64, u64);
                let funclet: UnwindFunclet = core::mem::transmute(action_va);
                funclet(action_va as u64, establisher_frame);
            }
        }
        state = next_state;
    }
}

unsafe fn cxx_match_and_bind_catch(
    ht: &MsvcHandlerType,
    catch_image_base: usize,
    establisher_frame: u64,
    exc_rec: &crate::cole_console::ExceptionRecord,
) -> bool {
    // 1. catch(...) atrapa cualquier excepción
    if ht.disp_type == 0 {
        return true;
    }
    if exc_rec.code != 0xE06D_7363 || exc_rec.nparams < 3 {
        return false;
    }
    let exc_obj = exc_rec.info[1];
    let throw_info_va = exc_rec.info[2];
    let throw_img_base = if exc_rec.nparams >= 4 && exc_rec.info[3] != 0 {
        exc_rec.info[3]
    } else {
        catch_image_base
    };
    if exc_obj == 0 || throw_info_va == 0 || !is_valid_user_ptr(throw_info_va) {
        return false;
    }
    let catch_td_va = catch_image_base.wrapping_add(ht.disp_type as usize);
    if !is_valid_user_ptr(catch_td_va) {
        return false;
    }
    let catch_name = (catch_td_va + 16) as *const u8;
    let cta_rva = *((throw_info_va as *const i32).add(3));
    if cta_rva <= 0 {
        return false;
    }
    let cta_va = throw_img_base.wrapping_add(cta_rva as usize);
    if !is_valid_user_ptr(cta_va) {
        return false;
    }
    let n_types = (*(cta_va as *const i32)).clamp(0, 64) as usize;
    for idx in 0..n_types {
        let ct_rva = *((cta_va + 4 + idx * 4) as *const i32);
        if ct_rva <= 0 {
            continue;
        }
        let ct_va = throw_img_base.wrapping_add(ct_rva as usize) as *const MsvcCatchableType;
        if !is_valid_user_ptr(ct_va as usize) {
            continue;
        }
        let ct = core::ptr::read_unaligned(ct_va);
        if ct.p_type <= 0 {
            continue;
        }
        let throw_td_va = throw_img_base.wrapping_add(ct.p_type as usize);
        if !is_valid_user_ptr(throw_td_va) {
            continue;
        }
        let throw_name = (throw_td_va + 16) as *const u8;
        let matched = throw_td_va == catch_td_va
            || (is_valid_user_ptr(throw_name as usize)
                && is_valid_user_ptr(catch_name as usize)
                && gnu_ucrt_strcmp(throw_name, catch_name) == 0);
        if matched {
            if ht.disp_catch_obj != 0 {
                let catch_slot = (establisher_frame as isize + ht.disp_catch_obj as isize) as usize;
                if is_valid_user_ptr(catch_slot) {
                    let mut adj_obj = (exc_obj as isize + ct.mdisp as isize) as usize;
                    if ct.pdisp >= 0 {
                        let vptr_addr = (exc_obj as isize + ct.pdisp as isize) as *const usize;
                        if is_valid_user_ptr(vptr_addr as usize) {
                            let vtbl = *vptr_addr;
                            let voff_addr = (vtbl as isize + ct.vdisp as isize) as *const i32;
                            if is_valid_user_ptr(voff_addr as usize) {
                                adj_obj = (exc_obj as isize
                                    + ct.pdisp as isize
                                    + (*voff_addr) as isize
                                    + ct.mdisp as isize) as usize;
                            }
                        }
                    }
                    if (ht.adjectives & 0x08) != 0 {
                        *(catch_slot as *mut usize) = adj_obj;
                    } else if ct.copy_function > 0 {
                        let copy_va = throw_img_base.wrapping_add(ct.copy_function as usize);
                        if is_valid_user_ptr(copy_va) {
                            if (ct.properties & 4) != 0 {
                                type CopyCtorVbase = unsafe extern "win64" fn(usize, usize, i32) -> usize;
                                let cfn: CopyCtorVbase = core::mem::transmute(copy_va);
                                let _ = cfn(catch_slot, adj_obj, 1);
                            } else {
                                type CopyCtor = unsafe extern "win64" fn(usize, usize) -> usize;
                                let cfn: CopyCtor = core::mem::transmute(copy_va);
                                let _ = cfn(catch_slot, adj_obj);
                            }
                        }
                    } else if ct.size_or_offset > 0 && ct.size_or_offset <= 4096 && is_valid_user_ptr(adj_obj) {
                        core::ptr::copy_nonoverlapping(
                            adj_obj as *const u8,
                            catch_slot as *mut u8,
                            ct.size_or_offset as usize,
                        );
                    }
                }
            }
            return true;
        }
    }
    false
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_cxx_frame_handler3(
    exception_record: *mut crate::cole_console::ExceptionRecord,
    establisher_frame: u64,
    context_record: *mut ContextX64,
    dispatcher_context: *mut crate::cole_console::DispatcherContext,
) -> i32 {
    if exception_record.is_null() || dispatcher_context.is_null() || context_record.is_null() {
        return 1; // ExceptionContinueSearch
    }
    let handler_data = (*dispatcher_context).HandlerData as *const u32;
    if handler_data.is_null() || !is_valid_user_ptr(handler_data as usize) {
        return 1;
    }
    let image_base = (*dispatcher_context).ImageBase as usize;
    let fi_rva = core::ptr::read_unaligned(handler_data) as usize;
    if fi_rva == 0 || image_base == 0 {
        return gnu_ucrt_c_specific_handler(
            exception_record,
            establisher_frame,
            context_record,
            dispatcher_context,
        );
    }
    let fi_va = image_base.wrapping_add(fi_rva) as *const MsvcFuncInfo;
    if !is_valid_user_ptr(fi_va as usize) {
        return gnu_ucrt_c_specific_handler(
            exception_record,
            establisher_frame,
            context_record,
            dispatcher_context,
        );
    }
    let fi = core::ptr::read_unaligned(fi_va);
    let magic = fi.magic_and_bbt & 0x1FFF_FFFF;
    if magic != 0x1993_0520 && magic != 0x1993_0521 && magic != 0x1993_0522 {
        return gnu_ucrt_c_specific_handler(
            exception_record,
            establisher_frame,
            context_record,
            dispatcher_context,
        );
    }

    let control_rva = ((*dispatcher_context).ControlPc.wrapping_sub(image_base as u64)) as u32;
    let mut cur_state = -1i32;
    if fi.n_ip_map_entries > 0 && fi.n_ip_map_entries <= 16384 && fi.disp_ip_to_state_map > 0 {
        let ip_map = image_base.wrapping_add(fi.disp_ip_to_state_map as usize) as *const MsvcIpToStateMapEntry;
        if is_valid_user_ptr(ip_map as usize) {
            for k in 0..(fi.n_ip_map_entries as usize) {
                let ent = core::ptr::read_unaligned(ip_map.add(k));
                if control_rva >= ent.ip {
                    cur_state = ent.state;
                } else {
                    break;
                }
            }
        }
    }

    if ((*exception_record).flags & 0x6) != 0 {
        // Pasada de unwind
        cxx_unwind_local_state(image_base, establisher_frame, &fi, cur_state, -1);
        return 1;
    }

    if fi.n_try_blocks > 0 && fi.n_try_blocks <= 1024 && fi.disp_try_block_map > 0 {
        let tb_map = image_base.wrapping_add(fi.disp_try_block_map as usize) as *const MsvcTryBlockMapEntry;
        if is_valid_user_ptr(tb_map as usize) {
            for tb_idx in 0..(fi.n_try_blocks as usize) {
                let tb = core::ptr::read_unaligned(tb_map.add(tb_idx));
                if cur_state >= tb.try_low && cur_state <= tb.try_high && tb.n_catches > 0 && tb.disp_handler_array > 0 {
                    let h_arr = image_base.wrapping_add(tb.disp_handler_array as usize) as *const MsvcHandlerType;
                    if !is_valid_user_ptr(h_arr as usize) {
                        continue;
                    }
                    for c_idx in 0..(tb.n_catches.min(64) as usize) {
                        let ht = core::ptr::read_unaligned(h_arr.add(c_idx));
                        if ht.disp_of_handler <= 0 {
                            continue;
                        }
                        if cxx_match_and_bind_catch(&ht, image_base, establisher_frame, &*exception_record) {
                            cxx_unwind_local_state(
                                image_base,
                                establisher_frame,
                                &fi,
                                cur_state,
                                tb.try_low - 1,
                            );
                            if fi.disp_unwind_help != 0 {
                                let help_ptr = (establisher_frame as isize + fi.disp_unwind_help as isize) as *mut i32;
                                if is_valid_user_ptr(help_ptr as usize) {
                                    *help_ptr = -2;
                                }
                            }
                            let catch_va = image_base.wrapping_add(ht.disp_of_handler as usize);
                            if is_valid_user_ptr(catch_va) {
                                type CatchFunclet = unsafe extern "win64" fn(u64, u64) -> u64;
                                let catch_fn: CatchFunclet = core::mem::transmute(catch_va);
                                let resume_va = catch_fn(catch_va as u64, establisher_frame);
                                if is_valid_user_ptr(resume_va as usize) {
                                    (*context_record).rip = resume_va;
                                    return 0; // ExceptionContinueExecution
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    1 // ExceptionContinueSearch
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wcslwr_s(s: *mut u16, size_in_words: usize) -> i32 {
    if s.is_null() || size_in_words == 0 {
        return 22;
    }
    let _ = gnu_msvcrt_wcslwr(s);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wcsupr_s(s: *mut u16, size_in_words: usize) -> i32 {
    if s.is_null() || size_in_words == 0 {
        return 22;
    }
    let _ = gnu_msvcrt_wcsupr(s);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_strlwr_s(s: *mut u8, size: usize) -> i32 {
    if s.is_null() || size == 0 {
        return 22;
    }
    let mut i = 0usize;
    while i < size && *s.add(i) != 0 {
        let c = *s.add(i);
        if c >= b'A' && c <= b'Z' {
            *s.add(i) = c + 32;
        }
        i += 1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_strupr_s(s: *mut u8, size: usize) -> i32 {
    if s.is_null() || size == 0 {
        return 22;
    }
    let mut i = 0usize;
    while i < size && *s.add(i) != 0 {
        let c = *s.add(i);
        if c >= b'a' && c <= b'z' {
            *s.add(i) = c - 32;
        }
        i += 1;
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_controlfp_s(
    current_control: *mut u32,
    _new_control: u32,
    _mask: u32,
) -> i32 {
    if !current_control.is_null() {
        *current_control = 0x0008_001F;
    }
    0
}

