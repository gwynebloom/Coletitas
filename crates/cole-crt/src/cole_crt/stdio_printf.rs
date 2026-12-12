// UCRT: argv/environ anchos + familia `__stdio_common_v*printf`.
//
// Cubre lo que el log marca como `SIMBOLO NO RESUELTO` para un `.exe` MSVC con `wmain`:
//   api-ms-win-crt-runtime-l1-1-0     : `__p___wargv`, `_configure_wide_argv`,
//                                       `_initialize_wide_environment`
//   api-ms-win-crt-environment-l1-1-0 : `__p__wenviron`
//   api-ms-win-crt-stdio-l1-1-0       : `__stdio_common_vswprintf` (+ el resto de la familia)
//
// Diseño:
// * `argv`/`environ` anchos se derivan (UTF-8 -> UTF-16) del MISMO estado CRT que ya usan
//   `__p___argv` / `__p__environ` (via `gnu_bridge::crt_argc/crt_argv/crt_environ`), asi las
//   dos vistas nunca divergen. Se construyen una sola vez y de forma perezosa, por lo que
//   `__p___wargv` funciona aunque el exe lo llame antes de `_configure_wide_argv`.
// * El formateador es propio (no depende de que glibc entienda el formato de MSVC): interpreta
//   la `va_list` de la ABI MS x64 (puntero a slots de 8 bytes, doubles como bits crudos), soporta
//   `hh h l ll L w I I32 I64 j z t`, `* .*`, flags `-+ #0`, `d i u o x X c C s S p e E f F g G a A`.
//   Los `double` se delegan a `snprintf` de glibc (correcto para todo el rango); el relleno
//   se aplica aqui para que `%08.3f`, `%-10e`, `%+a` etc. se comporten como en UCRT.
// * Sin alloc: todo va a buffers de stack / estaticos (el crate es `no_std`).
// * Se engancha con `crate::cole_crt::lookup(name)` al inicio de `resolve_gnu_coledll_symbol`.
//   Esto tambien reemplaza `__stdio_common_vfprintf`, que antes solo pasaba 6 registros a
//   `fprintf` (rompia con `double` y con mas de 6 argumentos).

use crate::SyncCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

unsafe extern "C" {
    static mut stdout: *mut c_void;
    static mut stderr: *mut c_void;
    fn fwrite(ptr: *const c_void, size: usize, nmemb: usize, stream: *mut c_void) -> usize;
    fn fflush(stream: *mut c_void) -> i32;
    fn cole_fmt_double_spec(out: *mut u8, cap: usize, spec: *const u8, v: f64) -> i32;
    fn cole_vsscanf_args(buf: *const u8, fmt: *const u8, arglist: *const u64) -> i32;
    fn cole_vfscanf_args(stream: *mut c_void, fmt: *const u8, arglist: *const u64) -> i32;
    fn __errno_location() -> *mut i32;
}

const EINVAL: i32 = 22;
const ERANGE: i32 = 34;

#[inline(always)]
unsafe fn set_errno(v: i32) {
    *__errno_location() = v;
}

// ============================================================================
// Unidades de caracter (u8 = narrow, u16 = wide) y sumideros de salida
// ============================================================================

trait Unit: Copy {
    /// `true` si la unidad es UTF-16 (`wchar_t` de Windows).
    const WIDE: bool;
    fn from_ascii(b: u8) -> Self;
    /// Byte crudo (solo tiene sentido si `!WIDE`; en wide se ensancha 1:1).
    fn from_u8(b: u8) -> Self;
    /// Unidad UTF-16 cruda (solo tiene sentido si `WIDE`).
    fn from_u16(u: u16) -> Self;
    fn to_u32(self) -> u32;
    /// Codifica un code point (UTF-8 para u8, UTF-16 para u16) llamando a `f` por unidad.
    fn encode_cp<F: FnMut(Self)>(cp: u32, f: F);
}

impl Unit for u8 {
    const WIDE: bool = false;
    #[inline(always)]
    fn from_ascii(b: u8) -> Self {
        b
    }
    #[inline(always)]
    fn from_u8(b: u8) -> Self {
        b
    }
    #[inline(always)]
    fn from_u16(u: u16) -> Self {
        u as u8
    }
    #[inline(always)]
    fn to_u32(self) -> u32 {
        self as u32
    }
    fn encode_cp<F: FnMut(Self)>(cp: u32, mut f: F) {
        let mut tmp = [0u8; 4];
        let n = encode_utf8(cp, &mut tmp);
        for k in 0..n {
            f(tmp[k]);
        }
    }
}

impl Unit for u16 {
    const WIDE: bool = true;
    #[inline(always)]
    fn from_ascii(b: u8) -> Self {
        b as u16
    }
    #[inline(always)]
    fn from_u8(b: u8) -> Self {
        b as u16
    }
    #[inline(always)]
    fn from_u16(u: u16) -> Self {
        u
    }
    #[inline(always)]
    fn to_u32(self) -> u32 {
        self as u32
    }
    fn encode_cp<F: FnMut(Self)>(cp: u32, mut f: F) {
        if cp < 0x1_0000 {
            f(cp as u16);
        } else if cp <= 0x10_FFFF {
            let v = cp - 0x1_0000;
            f(0xD800 | (v >> 10) as u16);
            f(0xDC00 | (v & 0x3FF) as u16);
        } else {
            f(0xFFFD);
        }
    }
}

/// UTF-8 de un code point. Surrogates sueltos / fuera de rango -> U+FFFD.
fn encode_utf8(cp: u32, out: &mut [u8; 4]) -> usize {
    let cp = if (0xD800..0xE000).contains(&cp) || cp > 0x10_FFFF { 0xFFFD } else { cp };
    if cp < 0x80 {
        out[0] = cp as u8;
        1
    } else if cp < 0x800 {
        out[0] = 0xC0 | (cp >> 6) as u8;
        out[1] = 0x80 | (cp & 0x3F) as u8;
        2
    } else if cp < 0x1_0000 {
        out[0] = 0xE0 | (cp >> 12) as u8;
        out[1] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        out[2] = 0x80 | (cp & 0x3F) as u8;
        3
    } else {
        out[0] = 0xF0 | (cp >> 18) as u8;
        out[1] = 0x80 | ((cp >> 12) & 0x3F) as u8;
        out[2] = 0x80 | ((cp >> 6) & 0x3F) as u8;
        out[3] = 0x80 | (cp & 0x3F) as u8;
        4
    }
}

/// Decodifica un code point UTF-8 desde `p` (terminado en NUL). Devuelve `(cp, bytes)`.
/// Secuencias invalidas / truncadas -> `(U+FFFD, 1)`. Nunca lee mas alla del NUL.
unsafe fn utf8_decode(p: *const u8) -> (u32, usize) {
    let b0 = *p as u32;
    if b0 < 0x80 {
        return (b0, 1);
    }
    let (need, min, init) = if (0xC2..=0xDF).contains(&b0) {
        (1usize, 0x80u32, b0 & 0x1F)
    } else if (0xE0..=0xEF).contains(&b0) {
        (2, 0x800, b0 & 0x0F)
    } else if (0xF0..=0xF4).contains(&b0) {
        (3, 0x1_0000, b0 & 0x07)
    } else {
        return (0xFFFD, 1);
    };
    let mut cp = init;
    for k in 1..=need {
        let b = *p.add(k) as u32;
        if b & 0xC0 != 0x80 {
            return (0xFFFD, 1);
        }
        cp = (cp << 6) | (b & 0x3F);
    }
    if cp < min || cp > 0x10_FFFF || (0xD800..0xE000).contains(&cp) {
        return (0xFFFD, 1);
    }
    (cp, need + 1)
}

trait Sink<C: Unit> {
    fn put(&mut self, c: C);
}

#[inline(always)]
fn put_cp<C: Unit, S: Sink<C>>(s: &mut S, cp: u32) {
    C::encode_cp(cp, |u| s.put(u));
}

/// Cuenta unidades sin escribir (para calcular el relleno de `%s`).
struct CountSink(usize);
impl<C: Unit> Sink<C> for CountSink {
    #[inline(always)]
    fn put(&mut self, _c: C) {
        self.0 = self.0.saturating_add(1);
    }
}

/// Escribe en memoria hasta `cap` unidades; sigue contando el total (semantica snprintf).
struct BufSink<C> {
    buf: *mut C,
    cap: usize,
    count: usize,
}
impl<C: Unit> Sink<C> for BufSink<C> {
    #[inline(always)]
    fn put(&mut self, c: C) {
        if self.count < self.cap {
            unsafe { *self.buf.add(self.count) = c };
        }
        self.count = self.count.saturating_add(1);
    }
}

/// Salida narrow a un `FILE*` de glibc, con buffer de stack.
struct FileSink8 {
    stream: *mut c_void,
    buf: [u8; 1024],
    len: usize,
    count: usize,
}
impl FileSink8 {
    fn new(stream: *mut c_void) -> Self {
        Self { stream, buf: [0u8; 1024], len: 0, count: 0 }
    }
    unsafe fn flush(&mut self) {
        if self.len > 0 {
            fwrite(self.buf.as_ptr() as *const c_void, 1, self.len, self.stream);
            self.len = 0;
        }
    }
}
impl Sink<u8> for FileSink8 {
    fn put(&mut self, c: u8) {
        if self.len == self.buf.len() {
            unsafe { self.flush() };
        }
        self.buf[self.len] = c;
        self.len += 1;
        self.count = self.count.saturating_add(1);
    }
}

/// Salida wide (UTF-16) a un `FILE*` de glibc: se convierte a UTF-8 al volcar.
struct FileSink16 {
    stream: *mut c_void,
    buf: [u16; 512],
    len: usize,
    count: usize,
}
impl FileSink16 {
    fn new(stream: *mut c_void) -> Self {
        Self { stream, buf: [0u16; 512], len: 0, count: 0 }
    }
    /// `fin = false`: si la ultima unidad es un high surrogate se conserva para el proximo volcado.
    unsafe fn flush(&mut self, fin: bool) {
        let mut n = self.len;
        let mut carry: Option<u16> = None;
        if !fin && n > 0 && (0xD800..0xDC00).contains(&self.buf[n - 1]) {
            carry = Some(self.buf[n - 1]);
            n -= 1;
        }
        let mut out = [0u8; 512 * 3 + 8];
        let mut o = 0usize;
        let mut i = 0usize;
        while i < n {
            let u = self.buf[i] as u32;
            i += 1;
            let cp = if (0xD800..0xDC00).contains(&u) {
                if i < n && (0xDC00..0xE000).contains(&(self.buf[i] as u32)) {
                    let lo = self.buf[i] as u32;
                    i += 1;
                    0x1_0000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
                } else {
                    0xFFFD
                }
            } else if (0xDC00..0xE000).contains(&u) {
                0xFFFD
            } else {
                u
            };
            let mut tmp = [0u8; 4];
            let k = encode_utf8(cp, &mut tmp);
            out[o..o + k].copy_from_slice(&tmp[..k]);
            o += k;
        }
        if o > 0 {
            fwrite(out.as_ptr() as *const c_void, 1, o, self.stream);
        }
        self.len = 0;
        if let Some(c) = carry {
            self.buf[0] = c;
            self.len = 1;
        }
    }
}
impl Sink<u16> for FileSink16 {
    fn put(&mut self, c: u16) {
        if self.len == self.buf.len() {
            unsafe { self.flush(false) };
        }
        self.buf[self.len] = c;
        self.len += 1;
        self.count = self.count.saturating_add(1);
    }
}

// ============================================================================
// va_list de la ABI MS x64: puntero a slots de 8 bytes
// ============================================================================

struct VaList(*const u64);
impl VaList {
    #[inline(always)]
    unsafe fn next(&mut self) -> u64 {
        if self.0.is_null() {
            return 0;
        }
        let v = *self.0;
        self.0 = self.0.add(1);
        v
    }
}

// ============================================================================
// Motor de formato
// ============================================================================

#[derive(Copy, Clone, PartialEq)]
enum Len {
    None,
    Hh,
    H,
    L,
    Ll,
    I32,
    I64,
    BigL,
    W,
}

struct Spec {
    left: bool,
    plus: bool,
    space: bool,
    alt: bool,
    zero: bool,
    width: usize,
    prec: Option<usize>,
}

const MAX_FIELD: usize = 0x7FFF_FFFF;

#[inline(always)]
fn pad_n<C: Unit, S: Sink<C>>(s: &mut S, n: usize, ch: u8) {
    for _ in 0..n {
        s.put(C::from_ascii(ch));
    }
}

/// Emite `prefijo + ceros_de_precision + digitos` aplicando ancho / `-` / `0`.
fn emit_num<C: Unit, S: Sink<C>>(
    s: &mut S,
    sp: &Spec,
    prefix: &[u8],
    zero_pad_ok: bool,
    prec_zeros: usize,
    digits: &[u8],
) {
    let total = prefix.len() + prec_zeros + digits.len();
    let pad = sp.width.saturating_sub(total);
    let zero = sp.zero && !sp.left && zero_pad_ok;
    if !sp.left && !zero {
        pad_n(s, pad, b' ');
    }
    for &b in prefix {
        s.put(C::from_ascii(b));
    }
    if zero {
        pad_n(s, pad, b'0');
    }
    pad_n(s, prec_zeros, b'0');
    for &b in digits {
        s.put(C::from_ascii(b));
    }
    if sp.left {
        pad_n(s, pad, b' ');
    }
}

fn fmt_uint(mut v: u64, base: u64, upper: bool, buf: &mut [u8; 72]) -> usize {
    let mut i = buf.len();
    if v == 0 {
        i -= 1;
        buf[i] = b'0';
        return i;
    }
    let alpha = if upper { b'A' } else { b'a' };
    while v > 0 {
        let d = (v % base) as u8;
        i -= 1;
        buf[i] = if d < 10 { b'0' + d } else { alpha + (d - 10) };
        v /= base;
    }
    i
}

fn emit_int<C: Unit, S: Sink<C>>(
    s: &mut S,
    sp: &Spec,
    is_signed: bool,
    neg: bool,
    mag: u64,
    base: u64,
    upper: bool,
) {
    let mut prefix = [0u8; 2];
    let mut plen = 0usize;
    if is_signed {
        if neg {
            prefix[0] = b'-';
            plen = 1;
        } else if sp.plus {
            prefix[0] = b'+';
            plen = 1;
        } else if sp.space {
            prefix[0] = b' ';
            plen = 1;
        }
    }
    if base == 16 && sp.alt && mag != 0 {
        prefix[0] = b'0';
        prefix[1] = if upper { b'X' } else { b'x' };
        plen = 2;
    }
    let mut buf = [0u8; 72];
    let start = fmt_uint(mag, base, upper, &mut buf);
    let mut digits: &[u8] = &buf[start..];
    // `%.0d` con 0 no imprime digitos
    if mag == 0 && sp.prec == Some(0) {
        digits = &[];
    }
    let mut zeros = match sp.prec {
        Some(p) => p.saturating_sub(digits.len()),
        None => 0,
    };
    if base == 8 && sp.alt {
        if digits.is_empty() {
            zeros = zeros.max(1);
        } else if zeros == 0 && digits[0] != b'0' {
            zeros = 1;
        }
    }
    emit_num(s, sp, &prefix[..plen], sp.prec.is_none(), zeros, digits);
}

fn emit_ptr<C: Unit, S: Sink<C>>(s: &mut S, sp: &Spec, v: u64) {
    let mut buf = [0u8; 72];
    let start = fmt_uint(v, 16, true, &mut buf);
    let digits = &buf[start..];
    // UCRT x64: 16 digitos hex en mayusculas, con ceros a la izquierda
    let zeros = 16usize.saturating_sub(digits.len());
    let prefix: &[u8] = if sp.alt { b"0X" } else { b"" };
    emit_num(s, sp, prefix, false, zeros, digits);
}

fn emit_char<C: Unit, S: Sink<C>>(s: &mut S, sp: &Spec, wide_arg: bool, v: u64) {
    let pad = sp.width.saturating_sub(1);
    if !sp.left {
        pad_n(s, pad, b' ');
    }
    if wide_arg {
        let u = v as u16;
        if C::WIDE {
            s.put(C::from_u16(u));
        } else {
            put_cp(s, u as u32);
        }
    } else {
        let b = v as u8;
        if C::WIDE {
            put_cp(s, b as u32); // byte suelto: Latin-1
        } else {
            s.put(C::from_u8(b));
        }
    }
    if sp.left {
        pad_n(s, pad, b' ');
    }
}

/// Recorre la cadena origen y emite hacia `s`. `prec` limita unidades de origen
/// (bytes para narrow->narrow, caracteres para narrow->wide, unidades UTF-16 para wide).
unsafe fn emit_str_pass<C: Unit, S: Sink<C>>(s: &mut S, p: *const u8, wide_src: bool, prec: usize) {
    if !wide_src {
        if C::WIDE {
            let mut i = 0usize;
            let mut chars = 0usize;
            while chars < prec {
                if *p.add(i) == 0 {
                    break;
                }
                let (cp, n) = utf8_decode(p.add(i));
                i += n;
                chars += 1;
                put_cp(s, cp);
            }
        } else {
            let mut i = 0usize;
            while i < prec {
                let b = *p.add(i);
                if b == 0 {
                    break;
                }
                s.put(C::from_u8(b));
                i += 1;
            }
        }
    } else {
        let w = p as *const u16;
        let mut i = 0usize;
        if C::WIDE {
            while i < prec {
                let u = *w.add(i);
                if u == 0 {
                    break;
                }
                s.put(C::from_u16(u));
                i += 1;
            }
        } else {
            while i < prec {
                let u = *w.add(i) as u32;
                if u == 0 {
                    break;
                }
                i += 1;
                let cp = if (0xD800..0xDC00).contains(&u) {
                    if i < prec && (0xDC00..0xE000).contains(&(*w.add(i) as u32)) {
                        let lo = *w.add(i) as u32;
                        i += 1;
                        0x1_0000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
                    } else {
                        0xFFFD
                    }
                } else if (0xDC00..0xE000).contains(&u) {
                    0xFFFD
                } else {
                    u
                };
                put_cp(s, cp);
            }
        }
    }
}

unsafe fn emit_str<C: Unit, S: Sink<C>>(s: &mut S, sp: &Spec, wide_src: bool, ptr: u64) {
    let (p, wide_src) = if ptr == 0 {
        (b"(null)\0".as_ptr(), false)
    } else {
        (ptr as usize as *const u8, wide_src)
    };
    let prec = sp.prec.unwrap_or(usize::MAX);
    let mut cnt = CountSink(0);
    emit_str_pass::<C, CountSink>(&mut cnt, p, wide_src, prec);
    let pad = sp.width.saturating_sub(cnt.0);
    if !sp.left {
        pad_n(s, pad, b' ');
    }
    emit_str_pass::<C, S>(s, p, wide_src, prec);
    if sp.left {
        pad_n(s, pad, b' ');
    }
}

fn emit_padded_ascii<C: Unit, S: Sink<C>>(s: &mut S, sp: &Spec, body: &[u8]) {
    let pad = sp.width.saturating_sub(body.len());
    if !sp.left {
        pad_n(s, pad, b' ');
    }
    for &b in body {
        s.put(C::from_ascii(b));
    }
    if sp.left {
        pad_n(s, pad, b' ');
    }
}

/// `%e %E %f %F %g %G %a %A`: el cuerpo lo produce `snprintf` de glibc; el relleno es nuestro.
unsafe fn emit_float<C: Unit, S: Sink<C>>(s: &mut S, sp: &Spec, conv: u8, v: f64) {
    let bits = v.to_bits();
    let neg = (bits >> 63) != 0;
    let upper = conv.is_ascii_uppercase();

    let sign_char = if neg {
        Some(b'-')
    } else if sp.plus {
        Some(b'+')
    } else if sp.space {
        Some(b' ')
    } else {
        None
    };

    if !v.is_finite() {
        // inf / nan estilo UCRT: "inf", "nan", "nan(snan)", "-nan(ind)"; nunca con ceros de relleno
        let mut body = [0u8; 16];
        let mut n = 0usize;
        if let Some(c) = sign_char {
            body[n] = c;
            n += 1;
        }
        let word: &[u8] = if v.is_nan() {
            let quiet = bits & (1u64 << 51) != 0;
            let payload = bits & ((1u64 << 51) - 1);
            if !quiet {
                b"nan(snan)"
            } else if neg && payload == 0 {
                b"nan(ind)"
            } else {
                b"nan"
            }
        } else {
            b"inf"
        };
        for &c in word {
            body[n] = if upper { c.to_ascii_uppercase() } else { c };
            n += 1;
        }
        emit_padded_ascii(s, sp, &body[..n]);
        return;
    }

    // Especificacion para glibc: %[+][ ][#][.prec]conv  (sin ancho, sin '-' ni '0')
    let mut spec = [0u8; 24];
    let mut n = 0usize;
    spec[n] = b'%';
    n += 1;
    if sp.plus {
        spec[n] = b'+';
        n += 1;
    }
    if sp.space {
        spec[n] = b' ';
        n += 1;
    }
    if sp.alt {
        spec[n] = b'#';
        n += 1;
    }
    if let Some(p) = sp.prec {
        let p = p.min(1000);
        spec[n] = b'.';
        n += 1;
        let mut tmp = [0u8; 4];
        let mut k = 0usize;
        let mut q = p;
        if q == 0 {
            tmp[0] = b'0';
            k = 1;
        } else {
            while q > 0 {
                tmp[k] = b'0' + (q % 10) as u8;
                q /= 10;
                k += 1;
            }
        }
        while k > 0 {
            k -= 1;
            spec[n] = tmp[k];
            n += 1;
        }
    }
    spec[n] = conv;
    n += 1;
    spec[n] = 0;

    let mut out = [0u8; 2200];
    let r = cole_fmt_double_spec(out.as_mut_ptr(), out.len(), spec.as_ptr(), v);
    let len = if r < 0 { 0 } else { (r as usize).min(out.len() - 1) };

    let mut plen = 0usize;
    if len > 0 && matches!(out[0], b'+' | b'-' | b' ') {
        plen = 1;
    }
    if (conv == b'a' || conv == b'A')
        && len >= plen + 2
        && out[plen] == b'0'
        && matches!(out[plen + 1], b'x' | b'X')
    {
        plen += 2;
    }

    let pad = sp.width.saturating_sub(len);
    if sp.left {
        for k in 0..len {
            s.put(C::from_ascii(out[k]));
        }
        pad_n(s, pad, b' ');
    } else if sp.zero {
        for k in 0..plen {
            s.put(C::from_ascii(out[k]));
        }
        pad_n(s, pad, b'0');
        for k in plen..len {
            s.put(C::from_ascii(out[k]));
        }
    } else {
        pad_n(s, pad, b' ');
        for k in 0..len {
            s.put(C::from_ascii(out[k]));
        }
    }
}
