// Streams FILE (stdin/stdout/stderr/fopen/fread/fwrite/fseek/fclose) sobre syscalls Linux
// + Formateo numérico/punto flotante y parsing (strtol/strtod/ecvt/fcvt/gcvt) 100% en Rust puro
use core::ffi::c_void;
use crate::syscall::fs::{
    O_APPEND, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
    close, lseek, open, read, write,
};
use crate::types::SyncCell;

const FILE_MAGIC: u32 = 0x434F_4C46; // 'COLF'
const MAX_FILES: usize = 256;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ColeFile {
    pub magic: u32,
    pub fd: i32,
    pub eof: i32,
    pub err: i32,
    pub unget_char: i32,
    pub owned_fd: bool,
}

impl ColeFile {
    pub const fn empty() -> Self {
        Self {
            magic: 0,
            fd: -1,
            eof: 0,
            err: 0,
            unget_char: -1,
            owned_fd: false,
        }
    }
    pub const fn std_stream(fd: i32) -> Self {
        Self {
            magic: FILE_MAGIC,
            fd,
            eof: 0,
            err: 0,
            unget_char: -1,
            owned_fd: false,
        }
    }
}

pub static STD_IN_FILE: SyncCell<ColeFile> = SyncCell::new(ColeFile::std_stream(0));
pub static STD_OUT_FILE: SyncCell<ColeFile> = SyncCell::new(ColeFile::std_stream(1));
pub static STD_ERR_FILE: SyncCell<ColeFile> = SyncCell::new(ColeFile::std_stream(2));
static FILE_POOL: SyncCell<[ColeFile; MAX_FILES]> = SyncCell::new([ColeFile::empty(); MAX_FILES]);

#[inline(always)]
pub fn stdin_ptr() -> *mut c_void {
    STD_IN_FILE.get() as *mut c_void
}

#[inline(always)]
pub fn stdout_ptr() -> *mut c_void {
    STD_OUT_FILE.get() as *mut c_void
}

#[inline(always)]
pub fn stderr_ptr() -> *mut c_void {
    STD_ERR_FILE.get() as *mut c_void
}

unsafe fn resolve_file(stream: *mut c_void) -> Option<&'static mut ColeFile> {
    if stream.is_null() {
        return None;
    }
    let addr = stream as usize;
    if addr == 0 {
        return Some(&mut *STD_IN_FILE.get());
    }
    if addr == 1 {
        return Some(&mut *STD_OUT_FILE.get());
    }
    if addr == 2 {
        return Some(&mut *STD_ERR_FILE.get());
    }
    let f = &mut *(stream as *mut ColeFile);
    if f.magic == FILE_MAGIC {
        return Some(f);
    }
    // Si es un MsvcrtIobuf antiguo (48 bytes por slot: _file en offset 24)
    let file_fd = *((stream as *const u8).add(24) as *const i32);
    match file_fd {
        0 => Some(&mut *STD_IN_FILE.get()),
        1 => Some(&mut *STD_OUT_FILE.get()),
        2 => Some(&mut *STD_ERR_FILE.get()),
        _ => None,
    }
}

pub unsafe fn fopen(path: *const u8, mode: *const u8) -> *mut c_void {
    if path.is_null() || mode.is_null() {
        return core::ptr::null_mut();
    }
    let mut _has_r = false;
    let mut has_w = false;
    let mut has_a = false;
    let mut has_plus = false;
    let mut i = 0usize;
    while *mode.add(i) != 0 && i < 16 {
        match *mode.add(i) {
            b'r' => _has_r = true,
            b'w' => has_w = true,
            b'a' => has_a = true,
            b'+' => has_plus = true,
            _ => {}
        }
        i += 1;
    }
    let flags = if has_w {
        (if has_plus { O_RDWR } else { O_WRONLY }) | O_CREAT | O_TRUNC | O_CLOEXEC
    } else if has_a {
        (if has_plus { O_RDWR } else { O_WRONLY }) | O_CREAT | O_APPEND | O_CLOEXEC
    } else {
        (if has_plus { O_RDWR } else { O_RDONLY }) | O_CLOEXEC
    };
    let fd = open(path, flags, 0o666);
    if fd < 0 {
        return core::ptr::null_mut();
    }
    fdopen_owned(fd, true)
}

pub unsafe fn fdopen(fd: i32, _mode: *const u8) -> *mut c_void {
    if fd < 0 {
        return core::ptr::null_mut();
    }
    fdopen_owned(fd, false)
}

unsafe fn fdopen_owned(fd: i32, owned: bool) -> *mut c_void {
    let pool = &mut *FILE_POOL.get();
    for slot in pool.iter_mut() {
        if slot.magic == 0 {
            *slot = ColeFile {
                magic: FILE_MAGIC,
                fd,
                eof: 0,
                err: 0,
                unget_char: -1,
                owned_fd: owned,
            };
            return slot as *mut ColeFile as *mut c_void;
        }
    }
    if owned {
        let _ = close(fd);
    }
    core::ptr::null_mut()
}

pub unsafe fn fclose(stream: *mut c_void) -> i32 {
    let Some(f) = resolve_file(stream) else {
        return -1;
    };
    if f.fd <= 2 && !f.owned_fd {
        return 0;
    }
    let fd = f.fd;
    let owned = f.owned_fd;
    *f = ColeFile::empty();
    if owned && fd >= 0 {
        close(fd)
    } else {
        0
    }
}

pub unsafe fn fread(ptr: *mut c_void, size: usize, nmemb: usize, stream: *mut c_void) -> usize {
    let total = size.saturating_mul(nmemb);
    if ptr.is_null() || total == 0 {
        return 0;
    }
    let Some(f) = resolve_file(stream) else {
        return 0;
    };
    let dst = ptr as *mut u8;
    let mut done = 0usize;
    if f.unget_char >= 0 {
        *dst = f.unget_char as u8;
        f.unget_char = -1;
        done = 1;
    }
    while done < total {
        let n = read(f.fd, dst.add(done), total - done);
        if n < 0 {
            f.err = 1;
            break;
        }
        if n == 0 {
            f.eof = 1;
            break;
        }
        done += n as usize;
    }
    done / size.max(1)
}

pub unsafe fn fwrite(ptr: *const c_void, size: usize, nmemb: usize, stream: *mut c_void) -> usize {
    let total = size.saturating_mul(nmemb);
    if ptr.is_null() || total == 0 {
        return 0;
    }
    let Some(f) = resolve_file(stream) else {
        return 0;
    };
    let src = ptr as *const u8;
    let mut done = 0usize;
    while done < total {
        let n = write(f.fd, src.add(done), total - done);
        if n <= 0 {
            f.err = 1;
            break;
        }
        done += n as usize;
    }
    done / size.max(1)
}

pub unsafe fn fgetc(stream: *mut c_void) -> i32 {
    let mut b = 0u8;
    if fread(&mut b as *mut u8 as *mut c_void, 1, 1, stream) == 1 {
        b as i32
    } else {
        -1
    }
}

pub unsafe fn fputc(c: i32, stream: *mut c_void) -> i32 {
    let b = c as u8;
    if fwrite(&b as *const u8 as *const c_void, 1, 1, stream) == 1 {
        b as i32
    } else {
        -1
    }
}

pub unsafe fn fgets(s: *mut u8, size: i32, stream: *mut c_void) -> *mut u8 {
    if s.is_null() || size <= 0 {
        return core::ptr::null_mut();
    }
    let cap = (size as usize).saturating_sub(1);
    let mut i = 0usize;
    while i < cap {
        let c = fgetc(stream);
        if c < 0 {
            if i == 0 {
                return core::ptr::null_mut();
            }
            break;
        }
        *s.add(i) = c as u8;
        i += 1;
        if c == b'\n' as i32 {
            break;
        }
    }
    *s.add(i) = 0;
    s
}

pub unsafe fn fputs(s: *const u8, stream: *mut c_void) -> i32 {
    if s.is_null() {
        return -1;
    }
    let len = crate::alloc::strlen(s);
    if len == 0 {
        return 0;
    }
    if fwrite(s as *const c_void, 1, len, stream) == len {
        0
    } else {
        -1
    }
}

pub unsafe fn puts(s: *const u8) -> i32 {
    if fputs(s, stdout_ptr()) < 0 {
        return -1;
    }
    fputc(b'\n' as i32, stdout_ptr())
}

pub unsafe fn putchar(c: i32) -> i32 {
    fputc(c, stdout_ptr())
}

pub unsafe fn ungetc(c: i32, stream: *mut c_void) -> i32 {
    if c < 0 {
        return -1;
    }
    let Some(f) = resolve_file(stream) else {
        return -1;
    };
    f.unget_char = c & 0xFF;
    f.eof = 0;
    c & 0xFF
}

pub unsafe fn fseeko64(stream: *mut c_void, offset: i64, whence: i32) -> i32 {
    let Some(f) = resolve_file(stream) else {
        return -1;
    };
    f.unget_char = -1;
    f.eof = 0;
    if lseek(f.fd, offset, whence) < 0 {
        -1
    } else {
        0
    }
}

pub unsafe fn ftello64(stream: *mut c_void) -> i64 {
    let Some(f) = resolve_file(stream) else {
        return -1;
    };
    let pos = lseek(f.fd, 0, 1);
    if pos >= 0 && f.unget_char >= 0 {
        pos - 1
    } else {
        pos
    }
}

pub unsafe fn fflush(_stream: *mut c_void) -> i32 {
    0
}

pub unsafe fn setvbuf(_stream: *mut c_void, _buf: *mut u8, _mode: i32, _size: usize) -> i32 {
    0
}

pub unsafe fn feof(stream: *mut c_void) -> i32 {
    resolve_file(stream).map(|f| f.eof).unwrap_or(0)
}

pub unsafe fn ferror(stream: *mut c_void) -> i32 {
    resolve_file(stream).map(|f| f.err).unwrap_or(0)
}

pub unsafe fn clearerr(stream: *mut c_void) {
    if let Some(f) = resolve_file(stream) {
        f.eof = 0;
        f.err = 0;
    }
}

pub unsafe fn fileno(stream: *mut c_void) -> i32 {
    resolve_file(stream).map(|f| f.fd).unwrap_or(-1)
}

pub unsafe fn tmpfile() -> *mut c_void {
    let fd = crate::syscall::fs::memfd_create(b"cole-tmp\0".as_ptr(), 1);
    if fd < 0 {
        return core::ptr::null_mut();
    }
    fdopen_owned(fd, true)
}

pub unsafe fn popen(_cmd: *const u8, _mode: *const u8) -> *mut c_void {
    core::ptr::null_mut()
}

pub unsafe fn pclose(_stream: *mut c_void) -> i32 {
    0
}

// ===========================================================================
// Conversión de números y punto flotante en Rust puro (strtol/strtod/ecvt/fcvt/gcvt)
// ===========================================================================

#[inline]
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

pub unsafe fn strtoull(nptr: *const u8, endptr: *mut *mut u8, mut base: i32) -> u64 {
    if nptr.is_null() {
        return 0;
    }
    let mut p = nptr;
    while is_space(*p) {
        p = p.add(1);
    }
    let mut neg = false;
    if *p == b'-' {
        neg = true;
        p = p.add(1);
    } else if *p == b'+' {
        p = p.add(1);
    }
    if (base == 0 || base == 16) && *p == b'0' && (*p.add(1) == b'x' || *p.add(1) == b'X') {
        base = 16;
        p = p.add(2);
    } else if base == 0 {
        base = if *p == b'0' { 8 } else { 10 };
    }
    let b = (base.clamp(2, 36)) as u64;
    let mut acc = 0u64;
    let mut any = false;
    while *p != 0 {
        let c = *p;
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u64,
            b'a'..=b'z' => (c - b'a' + 10) as u64,
            b'A'..=b'Z' => (c - b'A' + 10) as u64,
            _ => break,
        };
        if d >= b {
            break;
        }
        any = true;
        acc = acc.wrapping_mul(b).wrapping_add(d);
        p = p.add(1);
    }
    if !endptr.is_null() {
        *endptr = (if any { p } else { nptr }) as *mut u8;
    }
    if neg { acc.wrapping_neg() } else { acc }
}

pub unsafe fn strtoul(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> u64 {
    strtoull(nptr, endptr, base)
}

pub unsafe fn strtoll(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> i64 {
    strtoull(nptr, endptr, base) as i64
}

pub unsafe fn strtol(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> i64 {
    strtoll(nptr, endptr, base)
}

pub unsafe fn strtod(nptr: *const u8, endptr: *mut *mut u8) -> f64 {
    if nptr.is_null() {
        return 0.0;
    }
    let mut p = nptr;
    while is_space(*p) {
        p = p.add(1);
    }
    let mut sign = 1.0f64;
    if *p == b'-' {
        sign = -1.0;
        p = p.add(1);
    } else if *p == b'+' {
        p = p.add(1);
    }
    let mut val = 0.0f64;
    let mut any = false;
    while (*p).is_ascii_digit() {
        any = true;
        val = val * 10.0 + ((*p - b'0') as f64);
        p = p.add(1);
    }
    if *p == b'.' {
        p = p.add(1);
        let mut factor = 0.1f64;
        while (*p).is_ascii_digit() {
            any = true;
            val += ((*p - b'0') as f64) * factor;
            factor *= 0.1;
            p = p.add(1);
        }
    }
    if any && (*p == b'e' || *p == b'E') {
        let exp_start = p;
        p = p.add(1);
        let mut esign = 1i32;
        if *p == b'-' {
            esign = -1;
            p = p.add(1);
        } else if *p == b'+' {
            p = p.add(1);
        }
        let mut exp = 0i32;
        let mut exp_any = false;
        while (*p).is_ascii_digit() {
            exp_any = true;
            exp = exp.saturating_mul(10).saturating_add((*p - b'0') as i32);
            p = p.add(1);
        }
        if exp_any {
            val *= crate::math::pow(10.0, (exp * esign) as f64);
        } else {
            p = exp_start;
        }
    }
    if !endptr.is_null() {
        *endptr = (if any { p } else { nptr }) as *mut u8;
    }
    sign * val
}

pub unsafe fn strtof(nptr: *const u8, endptr: *mut *mut u8) -> f32 {
    strtod(nptr, endptr) as f32
}

/// Formatea un f64 en un buffer ASCII (reemplaza el uso de snprintf de glibc en cole_crt)
pub fn format_f64_into(
    mut val: f64,
    spec: u8,
    prec: usize,
    alt: bool,
    out: &mut [u8],
) -> usize {
    if out.is_empty() {
        return 0;
    }
    let mut pos = 0usize;
    let push = |pos: &mut usize, b: u8, out: &mut [u8]| {
        if *pos + 1 < out.len() {
            out[*pos] = b;
            *pos += 1;
        }
    };
    if val.is_nan() {
        for &b in b"nan" { push(&mut pos, b, out); }
        out[pos] = 0;
        return pos;
    }
    if val.is_sign_negative() {
        push(&mut pos, b'-', out);
        val = -val;
    }
    if val.is_infinite() {
        for &b in b"inf" { push(&mut pos, b, out); }
        out[pos] = 0;
        return pos;
    }
    let p = prec.min(18);
    let use_exp = matches!(spec, b'e' | b'E')
        || (matches!(spec, b'g' | b'G') && (val != 0.0 && (val >= 1e6 || val < 1e-4)));

    if use_exp {
        let mut exp10 = 0i32;
        if val > 0.0 {
            while val >= 10.0 { val *= 0.1; exp10 += 1; }
            while val > 0.0 && val < 1.0 { val *= 10.0; exp10 -= 1; }
        }
        let scale = crate::math::pow(10.0, p as f64);
        let rounded = crate::math::round(val * scale);
        let int_part = (rounded / scale) as u64;
        let frac_part = (rounded - (int_part as f64) * scale) as u64;
        push(&mut pos, b'0' + (int_part % 10) as u8, out);
        if p > 0 || alt {
            push(&mut pos, b'.', out);
            let mut divs = 1u64;
            for _ in 1..p { divs = divs.saturating_mul(10); }
            let mut rem = frac_part;
            for _ in 0..p {
                let d = if divs > 0 { (rem / divs) % 10 } else { 0 };
                push(&mut pos, b'0' + (d as u8), out);
                if divs > 0 { rem %= divs; divs /= 10; }
            }
        }
        push(&mut pos, if spec.is_ascii_uppercase() { b'E' } else { b'e' }, out);
        push(&mut pos, if exp10 >= 0 { b'+' } else { b'-' }, out);
        let ea = exp10.unsigned_abs();
        if ea >= 100 {
            push(&mut pos, b'0' + ((ea / 100) % 10) as u8, out);
        }
        push(&mut pos, b'0' + ((ea / 10) % 10) as u8, out);
        push(&mut pos, b'0' + (ea % 10) as u8, out);
    } else {
        let scale = crate::math::pow(10.0, p as f64);
        let rounded = crate::math::round(val * scale);
        let int_part = crate::math::trunc(rounded / scale) as u64;
        let frac_part = crate::math::round(rounded - (int_part as f64) * scale) as u64;
        let mut digits = [0u8; 24];
        let mut nd = 0usize;
        let mut v = int_part;
        if v == 0 {
            digits[0] = b'0';
            nd = 1;
        } else {
            while v > 0 && nd < digits.len() {
                digits[nd] = b'0' + (v % 10) as u8;
                v /= 10;
                nd += 1;
            }
        }
        while nd > 0 {
            nd -= 1;
            push(&mut pos, digits[nd], out);
        }
        if p > 0 || alt {
            push(&mut pos, b'.', out);
            let mut fdigits = [b'0'; 20];
            let mut fv = frac_part;
            for k in (0..p).rev() {
                fdigits[k] = b'0' + (fv % 10) as u8;
                fv /= 10;
            }
            let mut end_p = p;
            if matches!(spec, b'g' | b'G') && !alt {
                while end_p > 0 && fdigits[end_p - 1] == b'0' {
                    end_p -= 1;
                }
            }
            for k in 0..end_p {
                push(&mut pos, fdigits[k], out);
            }
        }
    }
    out[pos] = 0;
    pos
}

static CVT_BUF: SyncCell<[u8; 64]> = SyncCell::new([0u8; 64]);

pub unsafe fn gcvt(value: f64, ndigit: i32, buf: *mut u8) -> *mut u8 {
    if buf.is_null() {
        return core::ptr::null_mut();
    }
    let mut tmp = [0u8; 64];
    let n = format_f64_into(value, b'g', ndigit.clamp(1, 17) as usize, false, &mut tmp);
    core::ptr::copy_nonoverlapping(tmp.as_ptr(), buf, n);
    *buf.add(n) = 0;
    buf
}

pub unsafe fn ecvt(value: f64, ndigit: i32, decpt: *mut i32, sign: *mut i32) -> *mut u8 {
    let out = &mut *CVT_BUF.get();
    if !sign.is_null() {
        *sign = if value.is_sign_negative() { 1 } else { 0 };
    }
    if !decpt.is_null() {
        *decpt = 1;
    }
    let n = format_f64_into(crate::math::fabs(value), b'f', ndigit.clamp(0, 17) as usize, false, out);
    out[n] = 0;
    out.as_mut_ptr()
}

pub unsafe fn fcvt(value: f64, ndigit: i32, decpt: *mut i32, sign: *mut i32) -> *mut u8 {
    ecvt(value, ndigit, decpt, sign)
}

// ============================================================================
// Escáner puro Rust no_std (vsscanf / vfscanf para ABI MS x64)
// ============================================================================

#[inline]
fn is_ascii_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C)
}

pub unsafe fn vsscanf_core(buffer: *const u8, format: *const u8, arglist: *const u64) -> i32 {
    if buffer.is_null() || format.is_null() {
        return -1;
    }
    let mut si = 0usize;
    let mut fi = 0usize;
    let mut ai = 0usize;
    let mut assigned = 0i32;
    let mut any_input = false;

    while *buffer.add(si) != 0 {
        any_input = true;
        break;
    }

    while *format.add(fi) != 0 {
        let fc = *format.add(fi);
        if is_ascii_ws(fc) {
            while is_ascii_ws(*format.add(fi)) {
                fi += 1;
            }
            while is_ascii_ws(*buffer.add(si)) {
                si += 1;
            }
            continue;
        }
        if fc != b'%' {
            if *buffer.add(si) != fc {
                break;
            }
            si += 1;
            fi += 1;
            continue;
        }
        fi += 1;
        if *format.add(fi) == b'%' {
            if *buffer.add(si) != b'%' {
                break;
            }
            si += 1;
            fi += 1;
            continue;
        }

        let suppress = if *format.add(fi) == b'*' {
            fi += 1;
            true
        } else {
            false
        };

        let mut width = 0usize;
        while (*format.add(fi)).is_ascii_digit() {
            width = width * 10 + (*format.add(fi) - b'0') as usize;
            fi += 1;
        }

        // Modificadores de longitud: hh, h, l, ll, I64, I32, z, j, t, L
        let mut len_mod = 0u8; // 0=default(32), 1=hh(8), 2=h(16), 3=l(64/f64), 4=ll(64)
        if *format.add(fi) == b'h' {
            fi += 1;
            if *format.add(fi) == b'h' {
                fi += 1;
                len_mod = 1;
            } else {
                len_mod = 2;
            }
        } else if *format.add(fi) == b'l' {
            fi += 1;
            if *format.add(fi) == b'l' {
                fi += 1;
                len_mod = 4;
            } else {
                len_mod = 3;
            }
        } else if *format.add(fi) == b'I' {
            fi += 1;
            if *format.add(fi) == b'6' && *format.add(fi + 1) == b'4' {
                fi += 2;
                len_mod = 4;
            } else if *format.add(fi) == b'3' && *format.add(fi + 1) == b'2' {
                fi += 2;
                len_mod = 0;
            } else {
                len_mod = 4;
            }
        } else if matches!(*format.add(fi), b'z' | b'j' | b't' | b'L') {
            fi += 1;
            len_mod = 4;
        }

        let conv = *format.add(fi);
        if conv == 0 {
            break;
        }
        fi += 1;

        if conv == b'n' {
            if !suppress && !arglist.is_null() {
                let dst = *arglist.add(ai) as *mut i32;
                ai += 1;
                if !dst.is_null() {
                    *dst = si as i32;
                }
            }
            continue;
        }

        if conv != b'c' && conv != b'[' {
            while is_ascii_ws(*buffer.add(si)) {
                si += 1;
            }
            if *buffer.add(si) == 0 {
                if assigned == 0 && !any_input {
                    return -1;
                }
                break;
            }
        }

        match conv {
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'p' => {
                let base = match conv {
                    b'd' | b'u' => 10,
                    b'i' => 0,
                    b'o' => 8,
                    b'x' | b'X' | b'p' => 16,
                    _ => 10,
                };
                let max_w = if width == 0 { 128 } else { width.min(128) };
                let mut tmp = [0u8; 130];
                let mut k = 0usize;
                while k < max_w {
                    let c = *buffer.add(si + k);
                    if c == 0 || is_ascii_ws(c) {
                        break;
                    }
                    tmp[k] = c;
                    k += 1;
                }
                tmp[k] = 0;
                if k == 0 {
                    break;
                }
                let mut endp: *mut u8 = core::ptr::null_mut();
                let val_u64 = if matches!(conv, b'd' | b'i') {
                    strtoll(tmp.as_ptr(), &mut endp, base) as u64
                } else {
                    strtoull(tmp.as_ptr(), &mut endp, base)
                };
                let consumed = (endp as usize).saturating_sub(tmp.as_ptr() as usize);
                if consumed == 0 {
                    break;
                }
                si += consumed;
                if !suppress && !arglist.is_null() {
                    let dst = *arglist.add(ai);
                    ai += 1;
                    if dst != 0 {
                        if conv == b'p' || len_mod >= 3 {
                            *(dst as *mut u64) = val_u64;
                        } else if len_mod == 1 {
                            *(dst as *mut u8) = val_u64 as u8;
                        } else if len_mod == 2 {
                            *(dst as *mut u16) = val_u64 as u16;
                        } else {
                            *(dst as *mut u32) = val_u64 as u32;
                        }
                    }
                    assigned += 1;
                }
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                let max_w = if width == 0 { 128 } else { width.min(128) };
                let mut tmp = [0u8; 130];
                let mut k = 0usize;
                while k < max_w {
                    let c = *buffer.add(si + k);
                    if c == 0 || is_ascii_ws(c) {
                        break;
                    }
                    tmp[k] = c;
                    k += 1;
                }
                tmp[k] = 0;
                if k == 0 {
                    break;
                }
                let mut endp: *mut u8 = core::ptr::null_mut();
                let v = strtod(tmp.as_ptr(), &mut endp);
                let consumed = (endp as usize).saturating_sub(tmp.as_ptr() as usize);
                if consumed == 0 {
                    break;
                }
                si += consumed;
                if !suppress && !arglist.is_null() {
                    let dst = *arglist.add(ai);
                    ai += 1;
                    if dst != 0 {
                        if len_mod >= 3 {
                            *(dst as *mut f64) = v;
                        } else {
                            *(dst as *mut f32) = v as f32;
                        }
                    }
                    assigned += 1;
                }
            }
            b's' => {
                let max_w = if width == 0 { usize::MAX } else { width };
                let dst = if !suppress && !arglist.is_null() {
                    let p = *arglist.add(ai) as *mut u8;
                    ai += 1;
                    p
                } else {
                    core::ptr::null_mut()
                };
                let mut k = 0usize;
                while k < max_w {
                    let c = *buffer.add(si);
                    if c == 0 || is_ascii_ws(c) {
                        break;
                    }
                    if !dst.is_null() {
                        *dst.add(k) = c;
                    }
                    si += 1;
                    k += 1;
                }
                if k == 0 {
                    break;
                }
                if !dst.is_null() {
                    *dst.add(k) = 0;
                    assigned += 1;
                }
            }
            b'c' => {
                let count = if width == 0 { 1 } else { width };
                if *buffer.add(si) == 0 {
                    break;
                }
                let dst = if !suppress && !arglist.is_null() {
                    let p = *arglist.add(ai) as *mut u8;
                    ai += 1;
                    p
                } else {
                    core::ptr::null_mut()
                };
                let mut k = 0usize;
                while k < count && *buffer.add(si) != 0 {
                    if !dst.is_null() {
                        *dst.add(k) = *buffer.add(si);
                    }
                    si += 1;
                    k += 1;
                }
                if !dst.is_null() && k > 0 {
                    assigned += 1;
                }
            }
            b'[' => {
                let invert = if *format.add(fi) == b'^' {
                    fi += 1;
                    true
                } else {
                    false
                };
                let set_start = fi;
                if *format.add(fi) == b']' {
                    fi += 1;
                }
                while *format.add(fi) != 0 && *format.add(fi) != b']' {
                    fi += 1;
                }
                let set_end = fi;
                if *format.add(fi) == b']' {
                    fi += 1;
                }
                let max_w = if width == 0 { usize::MAX } else { width };
                let dst = if !suppress && !arglist.is_null() {
                    let p = *arglist.add(ai) as *mut u8;
                    ai += 1;
                    p
                } else {
                    core::ptr::null_mut()
                };
                let mut k = 0usize;
                while k < max_w {
                    let c = *buffer.add(si);
                    if c == 0 {
                        break;
                    }
                    let mut in_set = false;
                    let mut p = set_start;
                    while p < set_end {
                        if p + 2 < set_end && *format.add(p + 1) == b'-' {
                            let lo = *format.add(p);
                            let hi = *format.add(p + 2);
                            if c >= lo && c <= hi {
                                in_set = true;
                            }
                            p += 3;
                        } else {
                            if c == *format.add(p) {
                                in_set = true;
                            }
                            p += 1;
                        }
                    }
                    if invert {
                        in_set = !in_set;
                    }
                    if !in_set {
                        break;
                    }
                    if !dst.is_null() {
                        *dst.add(k) = c;
                    }
                    si += 1;
                    k += 1;
                }
                if k == 0 {
                    break;
                }
                if !dst.is_null() {
                    *dst.add(k) = 0;
                    assigned += 1;
                }
            }
            _ => break,
        }
    }
    assigned
}

pub unsafe fn vfscanf_core(stream: *mut core::ffi::c_void, format: *const u8, arglist: *const u64) -> i32 {
    if stream.is_null() || format.is_null() {
        return -1;
    }
    let mut line = [0u8; 4096];
    let p = fgets(line.as_mut_ptr(), line.len() as i32, stream);
    if p.is_null() {
        return -1;
    }
    vsscanf_core(line.as_ptr(), format, arglist)
}
