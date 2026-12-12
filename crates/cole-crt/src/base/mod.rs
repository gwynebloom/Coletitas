//!   `fprintf` (rompia con `double` y con mas de 6 argumentos).
//!   Esto tambien reemplaza `__stdio_common_vfprintf`, que antes solo pasaba 6 registros a
//! * Se engancha con `crate::cole_crt::lookup(name)` al inicio de `resolve_gnu_coledll_symbol`.
//! * Sin alloc: todo va a buffers de stack / estaticos (el crate es `no_std`).
//!   se aplica aqui para que `%08.3f`, `%-10e`, `%+a` etc. se comporten como en UCRT.
//!   Los `double` se delegan a `snprintf` de glibc (correcto para todo el rango); el relleno
//!   `hh h l ll L w I I32 I64 j z t`, `* .*`, flags `-+ #0`, `d i u o x X c C s S p e E f F g G a A`.
//!   la `va_list` de la ABI MS x64 (puntero a slots de 8 bytes, doubles como bits crudos), soporta
//! * El formateador es propio (no depende de que glibc entienda el formato de MSVC): interpreta
//!   `__p___wargv` funciona aunque el exe lo llame antes de `_configure_wide_argv`.
//!   dos vistas nunca divergen. Se construyen una sola vez y de forma perezosa, por lo que
//!   `__p___argv` / `__p__environ` (via `gnu_bridge::crt_argc/crt_argv/crt_environ`), asi las
//! * `argv`/`environ` anchos se derivan (UTF-8 -> UTF-16) del MISMO estado CRT que ya usan
//! Diseño:
//!
//!   api-ms-win-crt-stdio-l1-1-0       : `__stdio_common_vswprintf` (+ el resto de la familia)
//!   api-ms-win-crt-environment-l1-1-0 : `__p__wenviron`
//!                                       `_initialize_wide_environment`
//!   api-ms-win-crt-runtime-l1-1-0     : `__p___wargv`, `_configure_wide_argv`,
//! Cubre lo que el log marca como `SIMBOLO NO RESUELTO` para un `.exe` MSVC con `wmain`:
//!
//! UCRT: argv/environ anchos + familia `__stdio_common_v*printf`.

use cole_sys::types::SyncCell;
use cole_sys::posix::*;
use cole_sys::math::*;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};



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
    let r = cole_sys::stdio_fmt::format_f64_into(v, conv, sp.prec.unwrap_or(6).min(17), sp.alt, &mut out) as i32;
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

#[inline(always)]
fn str_is_wide(upper_variant: bool, len: Len, wide_default: bool) -> bool {
    match len {
        Len::H => false,
        Len::L | Len::W => true,
        _ => {
            if upper_variant {
                !wide_default
            } else {
                wide_default
            }
        }
    }
}

/// Nucleo: formatea `fmt` consumiendo `va`. `wide_default` decide si `%s`/`%c` son anchos.
/// Devuelve `false` ante un formato invalido (equivale al "invalid parameter" de UCRT).
unsafe fn vformat<C: Unit, S: Sink<C>>(
    s: &mut S,
    fmt: *const C,
    va: &mut VaList,
    wide_default: bool,
) -> bool {
    let mut i = 0usize;
    loop {
        let c = *fmt.add(i);
        let cu = c.to_u32();
        if cu == 0 {
            return true;
        }
        i += 1;
        if cu != b'%' as u32 {
            s.put(c);
            continue;
        }

        let mut sp = Spec {
            left: false,
            plus: false,
            space: false,
            alt: false,
            zero: false,
            width: 0,
            prec: None,
        };

        // flags
        loop {
            match (*fmt.add(i)).to_u32() {
                0x2D => sp.left = true,
                0x2B => sp.plus = true,
                0x20 => sp.space = true,
                0x23 => sp.alt = true,
                0x30 => sp.zero = true,
                _ => break,
            }
            i += 1;
        }

        // ancho
        if (*fmt.add(i)).to_u32() == 0x2A {
            i += 1;
            let w = va.next() as i32;
            if w < 0 {
                sp.left = true;
            }
            sp.width = ((w as i64).unsigned_abs() as usize).min(MAX_FIELD);
        } else {
            loop {
                let d = (*fmt.add(i)).to_u32();
                if !(0x30..=0x39).contains(&d) {
                    break;
                }
                sp.width = sp.width.saturating_mul(10).saturating_add((d - 0x30) as usize).min(MAX_FIELD);
                i += 1;
            }
        }

        // precision
        if (*fmt.add(i)).to_u32() == 0x2E {
            i += 1;
            if (*fmt.add(i)).to_u32() == 0x2A {
                i += 1;
                let p = va.next() as i32;
                sp.prec = if p < 0 { None } else { Some(p as usize) };
            } else {
                let mut p = 0usize;
                loop {
                    let d = (*fmt.add(i)).to_u32();
                    if !(0x30..=0x39).contains(&d) {
                        break;
                    }
                    p = p.saturating_mul(10).saturating_add((d - 0x30) as usize).min(MAX_FIELD);
                    i += 1;
                }
                sp.prec = Some(p);
            }
        }

        // modificadores de tamaño
        let mut len = Len::None;
        loop {
            match (*fmt.add(i)).to_u32() {
                0x68 => {
                    i += 1;
                    if (*fmt.add(i)).to_u32() == 0x68 {
                        i += 1;
                        len = Len::Hh;
                    } else {
                        len = Len::H;
                    }
                }
                0x6C => {
                    i += 1;
                    if (*fmt.add(i)).to_u32() == 0x6C {
                        i += 1;
                        len = Len::Ll;
                    } else {
                        len = Len::L;
                    }
                }
                0x4C => {
                    i += 1;
                    len = Len::BigL;
                }
                0x77 => {
                    i += 1;
                    len = Len::W;
                }
                0x6A | 0x7A | 0x74 => {
                    i += 1;
                    len = Len::I64;
                }
                0x49 => {
                    i += 1;
                    if (*fmt.add(i)).to_u32() == 0x33 && (*fmt.add(i + 1)).to_u32() == 0x32 {
                        i += 2;
                        len = Len::I32;
                    } else if (*fmt.add(i)).to_u32() == 0x36 && (*fmt.add(i + 1)).to_u32() == 0x34 {
                        i += 2;
                        len = Len::I64;
                    } else {
                        len = Len::I64; // `%Id` = tamaño de puntero
                    }
                }
                _ => break,
            }
        }

        let tu = (*fmt.add(i)).to_u32();
        if tu == 0 || tu >= 128 {
            return false;
        }
        i += 1;
        let t = tu as u8;

        let int_bits = match len {
            Len::Hh => 8,
            Len::H => 16,
            Len::Ll | Len::I64 => 64,
            _ => 32,
        };

        match t {
            b'%' => s.put(C::from_ascii(b'%')),
            b'c' | b'C' => {
                let wide_arg = str_is_wide(t == b'C', len, wide_default);
                let v = va.next();
                emit_char(s, &sp, wide_arg, v);
            }
            b's' | b'S' => {
                let wide_arg = str_is_wide(t == b'S', len, wide_default);
                let p = va.next();
                emit_str(s, &sp, wide_arg, p);
            }
            b'd' | b'i' => {
                let raw = va.next();
                let v: i64 = match int_bits {
                    8 => raw as i8 as i64,
                    16 => raw as i16 as i64,
                    32 => raw as i32 as i64,
                    _ => raw as i64,
                };
                emit_int(s, &sp, true, v < 0, v.unsigned_abs(), 10, false);
            }
            b'u' | b'o' | b'x' | b'X' => {
                let raw = va.next();
                let v: u64 = match int_bits {
                    8 => raw as u8 as u64,
                    16 => raw as u16 as u64,
                    32 => raw as u32 as u64,
                    _ => raw,
                };
                let base = match t {
                    b'o' => 8,
                    b'x' | b'X' => 16,
                    _ => 10,
                };
                emit_int(s, &sp, false, false, v, base, t == b'X');
            }
            b'p' => {
                let v = va.next();
                emit_ptr(s, &sp, v);
            }
            b'e' | b'E' | b'f' | b'F' | b'g' | b'G' | b'a' | b'A' => {
                let v = f64::from_bits(va.next());
                emit_float(s, &sp, t, v);
            }
            // `%n` esta deshabilitado en UCRT; cualquier otra conversion es invalida
            _ => return false,
        }
    }
}

// ============================================================================
// Puntos de entrada `__stdio_common_v*printf` (ABI win64)
// ============================================================================

const OPT_LEGACY_VSPRINTF_NULL_TERMINATION: u64 = 0x1;
const OPT_STANDARD_SNPRINTF_BEHAVIOR: u64 = 0x2;
const OPT_LEGACY_WIDE_SPECIFIERS: u64 = 0x4;

#[inline(always)]
fn len_to_i32(n: usize) -> i32 {
    if n > i32::MAX as usize { -1 } else { n as i32 }
}

unsafe fn format_to_buf<C: Unit>(
    buffer: *mut C,
    cap: usize,
    fmt: *const C,
    args: *const u64,
    wide_default: bool,
) -> (bool, usize) {
    let mut sink = BufSink::<C> { buf: buffer, cap, count: 0 };
    let mut va = VaList(args);
    let ok = vformat::<C, BufSink<C>>(&mut sink, fmt, &mut va, wide_default);
    (ok, sink.count)
}

/// `vsprintf` / `vsnprintf` / `vswprintf` (variantes sin `_s`).
unsafe fn sprintf_core<C: Unit>(
    options: u64,
    buffer: *mut C,
    buffer_count: usize,
    fmt: *const C,
    args: *const u64,
    wide_default: bool,
) -> i32 {
    if fmt.is_null() || (buffer.is_null() && buffer_count != 0) {
        set_errno(EINVAL);
        return -1;
    }
    let unbounded = buffer_count == usize::MAX;
    let cap = if buffer.is_null() { 0 } else { buffer_count };
    let (ok, len) = format_to_buf::<C>(buffer, cap, fmt, args, wide_default);
    if !ok {
        if !buffer.is_null() && buffer_count > 0 {
            *buffer = C::from_ascii(0);
        }
        set_errno(EINVAL);
        return -1;
    }
    if buffer.is_null() {
        return len_to_i32(len);
    }
    let nul = C::from_ascii(0);
    if unbounded {
        *buffer.add(len) = nul;
        return len_to_i32(len);
    }
    if options & OPT_STANDARD_SNPRINTF_BEHAVIOR != 0 {
        if cap > 0 {
            *buffer.add(len.min(cap - 1)) = nul;
        }
        return len_to_i32(len);
    }
    // Comportamiento heredado de `_vsnprintf`
    if len < cap {
        *buffer.add(len) = nul;
        return len_to_i32(len);
    }
    if options & OPT_LEGACY_VSPRINTF_NULL_TERMINATION != 0 && cap > 0 {
        *buffer.add(cap - 1) = nul;
    }
    if len == cap { len_to_i32(len) } else { -1 }
}

/// `vsprintf_s` / `vswprintf_s`: error si no entra con el NUL final.
unsafe fn sprintf_s_core<C: Unit>(
    buffer: *mut C,
    buffer_count: usize,
    fmt: *const C,
    args: *const u64,
    wide_default: bool,
) -> i32 {
    if fmt.is_null() || buffer.is_null() || buffer_count == 0 {
        set_errno(EINVAL);
        return -1;
    }
    let (ok, len) = format_to_buf::<C>(buffer, buffer_count, fmt, args, wide_default);
    if !ok {
        *buffer = C::from_ascii(0);
        set_errno(EINVAL);
        return -1;
    }
    if len >= buffer_count {
        *buffer = C::from_ascii(0);
        set_errno(ERANGE);
        return -1;
    }
    *buffer.add(len) = C::from_ascii(0);
    len_to_i32(len)
}

/// `vsnprintf_s` / `vsnwprintf_s` con `_TRUNCATE` (= `usize::MAX`).
unsafe fn snprintf_s_core<C: Unit>(
    buffer: *mut C,
    buffer_count: usize,
    max_count: usize,
    fmt: *const C,
    args: *const u64,
    wide_default: bool,
) -> i32 {
    if fmt.is_null() || buffer.is_null() || buffer_count == 0 {
        set_errno(EINVAL);
        return -1;
    }
    let truncate = max_count == usize::MAX;
    let limit = if truncate { buffer_count - 1 } else { max_count };
    let eff = limit.min(buffer_count - 1);
    let (ok, len) = format_to_buf::<C>(buffer, eff, fmt, args, wide_default);
    if !ok {
        *buffer = C::from_ascii(0);
        set_errno(EINVAL);
        return -1;
    }
    if len <= eff {
        *buffer.add(len) = C::from_ascii(0);
        return len_to_i32(len);
    }
    if !truncate && max_count >= buffer_count {
        *buffer = C::from_ascii(0);
        set_errno(ERANGE);
        return -1;
    }
    *buffer.add(eff) = C::from_ascii(0);
    -1
}

#[inline(always)]
unsafe fn resolve_stream(stream: *mut c_void) -> *mut c_void {
    crate::ext::norm_c_stream(stream)
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vfprintf(
    _options: u64,
    stream: *mut c_void,
    format: *const u8,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    if format.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let target = resolve_stream(stream);
    let mut sink = FileSink8::new(target);
    let mut va = VaList(arglist);
    let ok = vformat::<u8, FileSink8>(&mut sink, format, &mut va, false);
    sink.flush();
    let _ = fflush(target);
    if !ok {
        set_errno(EINVAL);
        return -1;
    }
    len_to_i32(sink.count)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vfwprintf(
    options: u64,
    stream: *mut c_void,
    format: *const u16,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    if format.is_null() {
        set_errno(EINVAL);
        return -1;
    }
    let target = resolve_stream(stream);
    let mut sink = FileSink16::new(target);
    let mut va = VaList(arglist);
    let ok = vformat::<u16, FileSink16>(
        &mut sink,
        format,
        &mut va,
        options & OPT_LEGACY_WIDE_SPECIFIERS != 0,
    );
    sink.flush(true);
    let _ = fflush(target);
    if !ok {
        set_errno(EINVAL);
        return -1;
    }
    len_to_i32(sink.count)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vsprintf(
    options: u64,
    buffer: *mut u8,
    buffer_count: usize,
    format: *const u8,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    sprintf_core::<u8>(options, buffer, buffer_count, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vswprintf(
    options: u64,
    buffer: *mut u16,
    buffer_count: usize,
    format: *const u16,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    sprintf_core::<u16>(
        options,
        buffer,
        buffer_count,
        format,
        arglist,
        options & OPT_LEGACY_WIDE_SPECIFIERS != 0,
    )
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vsprintf_s(
    _options: u64,
    buffer: *mut u8,
    buffer_count: usize,
    format: *const u8,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    sprintf_s_core::<u8>(buffer, buffer_count, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vswprintf_s(
    options: u64,
    buffer: *mut u16,
    buffer_count: usize,
    format: *const u16,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    sprintf_s_core::<u16>(
        buffer,
        buffer_count,
        format,
        arglist,
        options & OPT_LEGACY_WIDE_SPECIFIERS != 0,
    )
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vsnprintf_s(
    _options: u64,
    buffer: *mut u8,
    buffer_count: usize,
    max_count: usize,
    format: *const u8,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    snprintf_s_core::<u8>(buffer, buffer_count, max_count, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vsnwprintf_s(
    options: u64,
    buffer: *mut u16,
    buffer_count: usize,
    max_count: usize,
    format: *const u16,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    snprintf_s_core::<u16>(
        buffer,
        buffer_count,
        max_count,
        format,
        arglist,
        options & OPT_LEGACY_WIDE_SPECIFIERS != 0,
    )
}
}

// ============================================================================
// argv / environ anchos (UTF-16), derivados del estado CRT narrow
// ============================================================================

const WARGV_MAX: usize = 64;
const WARG_BUF_UNITS: usize = 32 * 1024;
const WENV_MAX: usize = 256;
const WENV_BUF_UNITS: usize = 128 * 1024;

static WEMPTY: SyncCell<u16> = SyncCell::new(0);

static WARGV_PTRS: SyncCell<[*mut u16; WARGV_MAX + 1]> =
    SyncCell::new([core::ptr::null_mut(); WARGV_MAX + 1]);
static WARGV_PP: SyncCell<*mut *mut u16> = SyncCell::new(core::ptr::null_mut());
static WARG_BUF: SyncCell<[u16; WARG_BUF_UNITS]> = SyncCell::new([0u16; WARG_BUF_UNITS]);
static WARGV_STATE: AtomicU32 = AtomicU32::new(0);

static WENV_PTRS: SyncCell<[*mut u16; WENV_MAX + 1]> =
    SyncCell::new([core::ptr::null_mut(); WENV_MAX + 1]);
static WENV_PP: SyncCell<*mut *mut u16> = SyncCell::new(core::ptr::null_mut());
static WENV_BUF: SyncCell<[u16; WENV_BUF_UNITS]> = SyncCell::new([0u16; WENV_BUF_UNITS]);
static WENV_STATE: AtomicU32 = AtomicU32::new(0);

/// UTF-8 (NUL-terminado) -> UTF-16 en `dst[..cap]`, siempre NUL-terminado (requiere `cap >= 1`).
/// Devuelve `(unidades_escritas_sin_nul, entro_completo)`. Bytes invalidos -> U+FFFD.
unsafe fn utf8_to_utf16(src: *const u8, dst: *mut u16, cap: usize) -> (usize, bool) {
    let mut i = 0usize;
    let mut o = 0usize;
    let mut complete = true;
    while *src.add(i) != 0 {
        let (cp, n) = utf8_decode(src.add(i));
        let need = if cp >= 0x1_0000 { 2 } else { 1 };
        if o + need + 1 > cap {
            complete = false;
            break;
        }
        i += n;
        if need == 2 {
            let v = cp - 0x1_0000;
            *dst.add(o) = 0xD800 | (v >> 10) as u16;
            *dst.add(o + 1) = 0xDC00 | (v & 0x3FF) as u16;
        } else {
            *dst.add(o) = cp as u16;
        }
        o += need;
    }
    *dst.add(o) = 0;
    (o, complete)
}

unsafe fn build_wargv() {
    let argc = cole_sys::vtable::shared_runtime().crt_argc.max(0) as usize;
    let argv = cole_sys::vtable::shared_runtime().crt_argv;
    let ptrs = &mut *WARGV_PTRS.get();
    let buf = (*WARG_BUF.get()).as_mut_ptr();
    let n = if argv.is_null() { 0 } else { argc.min(WARGV_MAX) };
    let mut used = 0usize;
    for k in 0..n {
        let src = *argv.add(k);
        if src.is_null() || used + 1 > WARG_BUF_UNITS {
            ptrs[k] = WEMPTY.get();
            continue;
        }
        let dst = buf.add(used);
        let (w, _) = utf8_to_utf16(src, dst, WARG_BUF_UNITS - used);
        ptrs[k] = dst;
        used += w + 1;
    }
    ptrs[n] = core::ptr::null_mut();
    *WARGV_PP.get() = ptrs.as_mut_ptr();
}

unsafe fn build_wenv() {
    let envp = cole_sys::vtable::shared_runtime().crt_environ;
    let ptrs = &mut *WENV_PTRS.get();
    let buf = (*WENV_BUF.get()).as_mut_ptr();
    let mut used = 0usize;
    let mut n = 0usize;
    if !envp.is_null() {
        let mut k = 0usize;
        while n < WENV_MAX {
            let src = *envp.add(k);
            if src.is_null() {
                break;
            }
            k += 1;
            if used + 1 > WENV_BUF_UNITS {
                break;
            }
            let dst = buf.add(used);
            let (w, complete) = utf8_to_utf16(src, dst, WENV_BUF_UNITS - used);
            if !complete {
                // una variable truncada es peor que una ausente: se descarta
                continue;
            }
            ptrs[n] = dst;
            n += 1;
            used += w + 1;
        }
    }
    ptrs[n] = core::ptr::null_mut();
    *WENV_PP.get() = ptrs.as_mut_ptr();
}

#[inline(always)]
fn ensure_once(state: &AtomicU32, build: unsafe fn()) {
    loop {
        match state.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                unsafe { build() };
                state.store(2, Ordering::Release);
                return;
            }
            Err(2) => return,
            Err(_) => core::hint::spin_loop(),
        }
    }
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_p_wargv() -> *mut *mut *mut u16 {
    ensure_once(&WARGV_STATE, build_wargv);
    WARGV_PP.get()
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_p_wenviron() -> *mut *mut *mut u16 {
    ensure_once(&WENV_STATE, build_wenv);
    WENV_PP.get()
}
}

// `_configure_wide_argv(mode)`: 0 = sin argumentos, 1 = sin expandir, 2 = expandido.
// No se hace globbing (solo aplica si el exe enlaza `wsetargv.obj`); 2 se trata como 1.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_configure_wide_argv(mode: i32) -> i32 {
    match mode {
        0 => 0,
        1 | 2 => {
            ensure_once(&WARGV_STATE, build_wargv);
            0
        }
        _ => {
            set_errno(EINVAL);
            EINVAL
        }
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_initialize_wide_environment() -> i32 {
    ensure_once(&WENV_STATE, build_wenv);
    0
}
}

// ============================================================================
// Resolucion por nombre
// ============================================================================

#[inline(always)]
fn a(p: *const ()) -> usize {
    p as usize
}

pub unsafe fn lookup(name: &[u8]) -> usize {
    match name {
        b"__p___wargv" => a(cole_crt_p_wargv as *const ()),
        b"__p__wenviron" => a(cole_crt_p_wenviron as *const ()),
        b"_configure_wide_argv" => a(cole_crt_configure_wide_argv as *const ()),
        b"_initialize_wide_environment" => a(cole_crt_initialize_wide_environment as *const ()),

        b"__stdio_common_vfprintf" | b"__stdio_common_vfprintf_s" => {
            a(cole_crt_stdio_common_vfprintf as *const ())
        }
        b"__stdio_common_vfwprintf" | b"__stdio_common_vfwprintf_s" => {
            a(cole_crt_stdio_common_vfwprintf as *const ())
        }
        b"__stdio_common_vsprintf" => a(cole_crt_stdio_common_vsprintf as *const ()),
        b"__stdio_common_vswprintf" => a(cole_crt_stdio_common_vswprintf as *const ()),
        b"__stdio_common_vsprintf_s" => a(cole_crt_stdio_common_vsprintf_s as *const ()),
        b"__stdio_common_vswprintf_s" => a(cole_crt_stdio_common_vswprintf_s as *const ()),
        b"__stdio_common_vsnprintf_s" => a(cole_crt_stdio_common_vsnprintf_s as *const ()),
        b"__stdio_common_vsnwprintf_s" => a(cole_crt_stdio_common_vsnwprintf_s as *const ()),
        b"_vswprintf_c_l" | b"_vsnwprintf_l" => a(cole_crt_vswprintf_c_l as *const ()),
        b"_vsnwprintf" | b"vswprintf" | b"_vswprintf" => a(cole_crt_vsnwprintf as *const ()),
        b"vswprintf_s" => a(cole_crt_vswprintf_s as *const ()),
        b"vsprintf_s" => a(cole_crt_vsprintf_s as *const ()),
        b"sprintf_s" => a(cole_crt_sprintf_s as *const ()),
        b"swprintf_s" => a(cole_crt_swprintf_s as *const ()),
        b"sprintf" => a(cole_crt_sprintf as *const ()),
        b"snprintf" | b"_snprintf" => a(cole_crt_snprintf as *const ()),
        b"_snprintf_s" => a(cole_crt_snprintf_s as *const ()),
        b"_snwprintf" | b"swprintf" | b"_swprintf" => a(cole_crt_snwprintf as *const ()),
        b"_snwprintf_s" => a(cole_crt_snwprintf_s as *const ()),
        b"vsnprintf" | b"_vsnprintf" => a(cole_crt_vsnprintf as *const ()),
        b"_vsnprintf_s" => a(cole_crt_vsnprintf_s as *const ()),
        b"_vsnwprintf_s" => a(cole_crt_vsnwprintf_s as *const ()),
        b"vsprintf" => a(cole_crt_vsprintf as *const ()),
        b"vfprintf" | b"vfprintf_s" => a(cole_crt_vfprintf as *const ()),
        b"_vfprintf_l" => a(cole_crt_vfprintf_l as *const ()),
        b"fprintf" | b"fprintf_s" => a(cole_crt_fprintf as *const ()),
        b"vfwprintf" | b"vfwprintf_s" => a(cole_crt_vfwprintf as *const ()),
        b"fwprintf" | b"fwprintf_s" => a(cole_crt_fwprintf as *const ()),
        b"vprintf" | b"vprintf_s" => a(cole_crt_vprintf as *const ()),
        b"vwprintf" | b"vwprintf_s" => a(cole_crt_vwprintf as *const ()),
        b"wprintf" | b"wprintf_s" => a(cole_crt_wprintf as *const ()),
        b"__stdio_common_vsscanf" => a(cole_crt_stdio_common_vsscanf as *const ()),
        b"__stdio_common_vfscanf" => a(cole_crt_stdio_common_vfscanf as *const ()),
        b"__stdio_common_vswscanf" => a(cole_crt_stdio_common_vswscanf as *const ()),
        b"vsscanf" | b"vsscanf_s" => a(cole_crt_vsscanf as *const ()),
        b"sscanf" | b"sscanf_s" => a(cole_crt_sscanf as *const ()),
        b"vfscanf" | b"vfscanf_s" => a(cole_crt_vfscanf as *const ()),
        b"fscanf" | b"fscanf_s" => a(cole_crt_fscanf as *const ()),
        b"vswscanf" | b"vswscanf_s" => a(cole_crt_vswscanf as *const ()),
        b"swscanf" | b"swscanf_s" => a(cole_crt_swscanf as *const ()),

        // --- Math / Float / fenv (ABI win64 -> libm sysv64) ---
        b"frexp" | b"_frexp" => a(cole_crt_frexp as *const ()),
        b"frexpf" | b"_frexpf" => a(cole_crt_frexpf as *const ()),
        b"ldexp" | b"_ldexp" => a(cole_crt_ldexp as *const ()),
        b"ldexpf" | b"_ldexpf" => a(cole_crt_ldexpf as *const ()),
        b"modf" | b"_modf" => a(cole_crt_modf as *const ()),
        b"modff" | b"_modff" => a(cole_crt_modff as *const ()),
        b"scalbn" | b"_scalbn" | b"_scalb" | b"scalb" => a(cole_crt_scalbn as *const ()),
        b"scalbnf" | b"_scalbnf" | b"_scalbf" | b"scalbf" => a(cole_crt_scalbnf as *const ()),
        b"scalbln" | b"_scalbln" => a(cole_crt_scalbln as *const ()),
        b"scalblnf" | b"_scalblnf" => a(cole_crt_scalblnf as *const ()),
        b"remquo" | b"_remquo" => a(cole_crt_remquo as *const ()),
        b"remquof" | b"_remquof" => a(cole_crt_remquof as *const ()),
        b"sincos" | b"_sincos" => a(cole_crt_sincos as *const ()),
        b"sincosf" | b"_sincosf" => a(cole_crt_sincosf as *const ()),
        b"jn" | b"_jn" => a(cole_crt_jn as *const ()),
        b"jnf" | b"_jnf" => a(cole_crt_jnf as *const ()),
        b"yn" | b"_yn" => a(cole_crt_yn as *const ()),
        b"ynf" | b"_ynf" => a(cole_crt_ynf as *const ()),
        b"j0" | b"_j0" => a(cole_crt_j0 as *const ()),
        b"j0f" | b"_j0f" => a(cole_crt_j0f as *const ()),
        b"j1" | b"_j1" => a(cole_crt_j1 as *const ()),
        b"j1f" | b"_j1f" => a(cole_crt_j1f as *const ()),
        b"y0" | b"_y0" => a(cole_crt_y0 as *const ()),
        b"y0f" | b"_y0f" => a(cole_crt_y0f as *const ()),
        b"y1" | b"_y1" => a(cole_crt_y1 as *const ()),
        b"y1f" | b"_y1f" => a(cole_crt_y1f as *const ()),
        b"lgamma_r" => a(cole_crt_lgamma_r as *const ()),
        b"lgammaf_r" => a(cole_crt_lgammaf_r as *const ()),

        b"sin" => a(cole_crt_sin as *const ()),
        b"cos" => a(cole_crt_cos as *const ()),
        b"tan" => a(cole_crt_tan as *const ()),
        b"asin" => a(cole_crt_asin as *const ()),
        b"acos" => a(cole_crt_acos as *const ()),
        b"atan" => a(cole_crt_atan as *const ()),
        b"atan2" => a(cole_crt_atan2 as *const ()),
        b"sinh" => a(cole_crt_sinh as *const ()),
        b"cosh" => a(cole_crt_cosh as *const ()),
        b"tanh" => a(cole_crt_tanh as *const ()),
        b"asinh" => a(cole_crt_asinh as *const ()),
        b"acosh" => a(cole_crt_acosh as *const ()),
        b"atanh" => a(cole_crt_atanh as *const ()),
        b"exp" => a(cole_crt_exp as *const ()),
        b"exp2" => a(cole_crt_exp2 as *const ()),
        b"expm1" => a(cole_crt_expm1 as *const ()),
        b"log" => a(cole_crt_log as *const ()),
        b"log10" => a(cole_crt_log10 as *const ()),
        b"log2" => a(cole_crt_log2 as *const ()),
        b"log1p" => a(cole_crt_log1p as *const ()),
        b"logb" | b"_logb" => a(cole_crt_logb as *const ()),
        b"pow" => a(cole_crt_pow as *const ()),
        b"sqrt" => a(cole_crt_sqrt as *const ()),
        b"cbrt" => a(cole_crt_cbrt as *const ()),
        b"hypot" | b"_hypot" => a(cole_crt_hypot as *const ()),
        b"erf" => a(cole_crt_erf as *const ()),
        b"erfc" => a(cole_crt_erfc as *const ()),
        b"tgamma" => a(cole_crt_tgamma as *const ()),
        b"lgamma" => a(cole_crt_lgamma as *const ()),
        b"ceil" => a(cole_crt_ceil as *const ()),
        b"floor" => a(cole_crt_floor as *const ()),
        b"trunc" => a(cole_crt_trunc as *const ()),
        b"round" => a(cole_crt_round as *const ()),
        b"rint" => a(cole_crt_rint as *const ()),
        b"nearbyint" => a(cole_crt_nearbyint as *const ()),
        b"fabs" => a(cole_crt_fabs as *const ()),
        b"fmod" => a(cole_crt_fmod as *const ()),
        b"remainder" => a(cole_crt_remainder as *const ()),
        b"copysign" | b"_copysign" => a(cole_crt_copysign as *const ()),
        b"nextafter" | b"_nextafter" => a(cole_crt_nextafter as *const ()),
        b"nexttoward" => a(cole_crt_nexttoward as *const ()),
        b"fdim" => a(cole_crt_fdim as *const ()),
        b"fmax" => a(cole_crt_fmax as *const ()),
        b"fmin" => a(cole_crt_fmin as *const ()),
        b"fma" => a(cole_crt_fma as *const ()),

        b"sinf" => a(cole_crt_sinf as *const ()),
        b"cosf" => a(cole_crt_cosf as *const ()),
        b"tanf" => a(cole_crt_tanf as *const ()),
        b"asinf" => a(cole_crt_asinf as *const ()),
        b"acosf" => a(cole_crt_acosf as *const ()),
        b"atanf" => a(cole_crt_atanf as *const ()),
        b"atan2f" => a(cole_crt_atan2f as *const ()),
        b"sinhf" => a(cole_crt_sinhf as *const ()),
        b"coshf" => a(cole_crt_coshf as *const ()),
        b"tanhf" => a(cole_crt_tanhf as *const ()),
        b"asinhf" => a(cole_crt_asinhf as *const ()),
        b"acoshf" => a(cole_crt_acoshf as *const ()),
        b"atanhf" => a(cole_crt_atanhf as *const ()),
        b"expf" => a(cole_crt_expf as *const ()),
        b"exp2f" => a(cole_crt_exp2f as *const ()),
        b"expm1f" => a(cole_crt_expm1f as *const ()),
        b"logf" => a(cole_crt_logf as *const ()),
        b"log10f" => a(cole_crt_log10f as *const ()),
        b"log2f" => a(cole_crt_log2f as *const ()),
        b"log1pf" => a(cole_crt_log1pf as *const ()),
        b"logbf" | b"_logbf" => a(cole_crt_logbf as *const ()),
        b"powf" => a(cole_crt_powf as *const ()),
        b"sqrtf" => a(cole_crt_sqrtf as *const ()),
        b"cbrtf" => a(cole_crt_cbrtf as *const ()),
        b"hypotf" | b"_hypotf" => a(cole_crt_hypotf as *const ()),
        b"erff" => a(cole_crt_erff as *const ()),
        b"erfcf" => a(cole_crt_erfcf as *const ()),
        b"tgammaf" => a(cole_crt_tgammaf as *const ()),
        b"lgammaf" => a(cole_crt_lgammaf as *const ()),
        b"ceilf" => a(cole_crt_ceilf as *const ()),
        b"floorf" => a(cole_crt_floorf as *const ()),
        b"truncf" => a(cole_crt_truncf as *const ()),
        b"roundf" => a(cole_crt_roundf as *const ()),
        b"rintf" => a(cole_crt_rintf as *const ()),
        b"nearbyintf" => a(cole_crt_nearbyintf as *const ()),
        b"fabsf" => a(cole_crt_fabsf as *const ()),
        b"fmodf" => a(cole_crt_fmodf as *const ()),
        b"remainderf" => a(cole_crt_remainderf as *const ()),
        b"copysignf" | b"_copysignf" => a(cole_crt_copysignf as *const ()),
        b"nextafterf" | b"_nextafterf" => a(cole_crt_nextafterf as *const ()),
        b"nexttowardf" => a(cole_crt_nexttowardf as *const ()),
        b"fdimf" => a(cole_crt_fdimf as *const ()),
        b"fmaxf" => a(cole_crt_fmaxf as *const ()),
        b"fminf" => a(cole_crt_fminf as *const ()),
        b"fmaf" => a(cole_crt_fmaf as *const ()),

        b"ilogb" | b"_ilogb" => a(cole_crt_ilogb as *const ()),
        b"ilogbf" | b"_ilogbf" => a(cole_crt_ilogbf as *const ()),
        b"lrint" => a(cole_crt_lrint as *const ()),
        b"lrintf" => a(cole_crt_lrintf as *const ()),
        b"llrint" => a(cole_crt_llrint as *const ()),
        b"llrintf" => a(cole_crt_llrintf as *const ()),
        b"lround" => a(cole_crt_lround as *const ()),
        b"lroundf" => a(cole_crt_lroundf as *const ()),
        b"llround" => a(cole_crt_llround as *const ()),
        b"llroundf" => a(cole_crt_llroundf as *const ()),
        b"nan" => a(cole_crt_nan as *const ()),
        b"nanf" => a(cole_crt_nanf as *const ()),

        b"_dclass" | b"_ldclass" => a(cole_crt_dclass as *const ()),
        b"_fdclass" => a(cole_crt_fdclass as *const ()),
        b"_dtest" | b"_ldtest" => a(cole_crt_dtest as *const ()),
        b"_fdtest" => a(cole_crt_fdtest as *const ()),
        b"_dsign" | b"_ldsign" => a(cole_crt_dsign as *const ()),
        b"_fdsign" => a(cole_crt_fdsign as *const ()),
        b"_dpcomp" | b"_ldpcomp" => a(cole_crt_dpcomp as *const ()),
        b"_fdpcomp" => a(cole_crt_fdpcomp as *const ()),
        b"_chgsign" => a(cole_crt_chgsign as *const ()),
        b"_chgsignf" => a(cole_crt_chgsignf as *const ()),
        b"_cabs" => a(cole_crt_cabs as *const ()),

        b"ecvt" | b"_ecvt" => a(cole_crt_ecvt as *const ()),
        b"fcvt" | b"_fcvt" => a(cole_crt_fcvt as *const ()),
        b"gcvt" | b"_gcvt" => a(cole_crt_gcvt as *const ()),
        b"_ecvt_s" => a(cole_crt_ecvt_s as *const ()),
        b"_fcvt_s" => a(cole_crt_fcvt_s as *const ()),
        b"_gcvt_s" => a(cole_crt_gcvt_s as *const ()),

        b"fegetround" => a(cole_crt_fegetround as *const ()),
        b"fesetround" => a(cole_crt_fesetround as *const ()),
        b"feclearexcept" => a(cole_crt_feclearexcept as *const ()),
        b"fetestexcept" => a(cole_crt_fetestexcept as *const ()),
        b"feraiseexcept" => a(cole_crt_feraiseexcept as *const ()),
        b"fegetenv" => a(cole_crt_fegetenv as *const ()),
        b"fesetenv" => a(cole_crt_fesetenv as *const ()),
        b"feholdexcept" => a(cole_crt_feholdexcept as *const ()),
        b"feupdateenv" => a(cole_crt_feupdateenv as *const ()),
        b"fegetexceptflag" => a(cole_crt_fegetexceptflag as *const ()),
        b"fesetexceptflag" => a(cole_crt_fesetexceptflag as *const ()),
        b"_fpreset" => a(cole_crt_fpreset as *const ()),
        b"_clear87" | b"_status87" => a(cole_crt_status87 as *const ()),
        b"_control87" => a(cole_crt_control87 as *const ()),
        b"__control87_2" => a(cole_crt_control87_2 as *const ()),
        _ => 0,
    }
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vswprintf_c_l(
    buffer: *mut u16,
    count: usize,
    format: *const u16,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    sprintf_core::<u16>(OPT_LEGACY_WIDE_SPECIFIERS, buffer, count, format, arglist, true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsnwprintf(
    buffer: *mut u16,
    count: usize,
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    sprintf_core::<u16>(OPT_LEGACY_WIDE_SPECIFIERS, buffer, count, format, arglist, true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vswprintf_s(
    buffer: *mut u16,
    size_of_buffer: usize,
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    sprintf_s_core::<u16>(buffer, size_of_buffer, format, arglist, true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsprintf_s(
    buffer: *mut u8,
    size_of_buffer: usize,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    sprintf_s_core::<u8>(buffer, size_of_buffer, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsnprintf(
    buffer: *mut u8,
    count: usize,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    sprintf_core::<u8>(0, buffer, count, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsnprintf_s(
    buffer: *mut u8,
    size_of_buffer: usize,
    max_count: usize,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    snprintf_s_core::<u8>(buffer, size_of_buffer, max_count, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsnwprintf_s(
    buffer: *mut u16,
    size_of_buffer: usize,
    max_count: usize,
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    snprintf_s_core::<u16>(buffer, size_of_buffer, max_count, format, arglist, true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_sprintf_s(
    buffer: *mut u8,
    size_of_buffer: usize,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    sprintf_s_core::<u8>(buffer, size_of_buffer, format, args.as_ptr(), false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_swprintf_s(
    buffer: *mut u16,
    size_of_buffer: usize,
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    sprintf_s_core::<u16>(buffer, size_of_buffer, format, args.as_ptr(), true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_sprintf(
    buffer: *mut u8,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    sprintf_core::<u8>(0, buffer, usize::MAX / 2, format, args.as_ptr(), false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_snprintf(
    buffer: *mut u8,
    count: usize,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    sprintf_core::<u8>(0, buffer, count, format, args.as_ptr(), false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_snprintf_s(
    buffer: *mut u8,
    size_of_buffer: usize,
    max_count: usize,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    snprintf_s_core::<u8>(buffer, size_of_buffer, max_count, format, args.as_ptr(), false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_snwprintf(
    buffer: *mut u16,
    count: usize,
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    sprintf_core::<u16>(OPT_LEGACY_WIDE_SPECIFIERS, buffer, count, format, args.as_ptr(), true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_snwprintf_s(
    buffer: *mut u16,
    size_of_buffer: usize,
    max_count: usize,
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    snprintf_s_core::<u16>(buffer, size_of_buffer, max_count, format, args.as_ptr(), true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsprintf(
    buffer: *mut u8,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    sprintf_core::<u8>(0, buffer, usize::MAX / 2, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vfprintf(
    stream: *mut c_void,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    cole_crt_stdio_common_vfprintf(0, stream, format, core::ptr::null_mut(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vfprintf_l(
    stream: *mut c_void,
    format: *const u8,
    locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    cole_crt_stdio_common_vfprintf(0, stream, format, locale, arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fprintf(
    stream: *mut c_void,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_stdio_common_vfprintf(0, stream, format, core::ptr::null_mut(), args.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vfwprintf(
    stream: *mut c_void,
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    cole_crt_stdio_common_vfwprintf(OPT_LEGACY_WIDE_SPECIFIERS, stream, format, core::ptr::null_mut(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fwprintf(
    stream: *mut c_void,
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_stdio_common_vfwprintf(OPT_LEGACY_WIDE_SPECIFIERS, stream, format, core::ptr::null_mut(), args.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vprintf(
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    cole_crt_stdio_common_vfprintf(0, stdout_ptr(), format, core::ptr::null_mut(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vwprintf(
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    cole_crt_stdio_common_vfwprintf(OPT_LEGACY_WIDE_SPECIFIERS, stdout_ptr(), format, core::ptr::null_mut(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_wprintf(
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_stdio_common_vfwprintf(OPT_LEGACY_WIDE_SPECIFIERS, stdout_ptr(), format, core::ptr::null_mut(), args.as_ptr())
}
}

unsafe fn normalize_scanf_fmt(fmt: *const u8, out: &mut [u8; 512]) {
    if fmt.is_null() {
        out[0] = 0;
        return;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    while *fmt.add(i) != 0 && o + 4 < out.len() {
        if *fmt.add(i) == b'%'
            && *fmt.add(i + 1) == b'I'
            && *fmt.add(i + 2) == b'6'
            && *fmt.add(i + 3) == b'4'
        {
            out[o] = b'%';
            out[o + 1] = b'l';
            out[o + 2] = b'l';
            o += 3;
            i += 4;
            continue;
        }
        out[o] = *fmt.add(i);
        o += 1;
        i += 1;
    }
    out[o] = 0;
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsscanf(
    buffer: *const u8,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    if buffer.is_null() || format.is_null() || arglist.is_null() {
        return -1;
    }
    let mut fbuf = [0u8; 512];
    normalize_scanf_fmt(format, &mut fbuf);
    vsscanf_core(buffer, fbuf.as_ptr(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_sscanf(
    buffer: *const u8,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_vsscanf(buffer, format, args.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vfscanf(
    stream: *mut c_void,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    if stream.is_null() || format.is_null() || arglist.is_null() {
        return -1;
    }
    let mut fbuf = [0u8; 512];
    normalize_scanf_fmt(format, &mut fbuf);
    let target = resolve_stream(stream);
    vfscanf_core(target, fbuf.as_ptr(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fscanf(
    stream: *mut c_void,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_vfscanf(stream, format, args.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vswscanf(
    buffer: *const u16,
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    if buffer.is_null() || format.is_null() || arglist.is_null() {
        return -1;
    }
    let mut b_u8 = [0u8; 1024];
    let mut f_u8 = [0u8; 512];
    let mut i = 0usize;
    while i + 1 < b_u8.len() && *buffer.add(i) != 0 {
        b_u8[i] = (*buffer.add(i) & 0xFF) as u8;
        i += 1;
    }
    b_u8[i] = 0;
    let mut j = 0usize;
    while j + 1 < f_u8.len() && *format.add(j) != 0 {
        f_u8[j] = (*format.add(j) & 0xFF) as u8;
        j += 1;
    }
    f_u8[j] = 0;
    cole_crt_vsscanf(b_u8.as_ptr(), f_u8.as_ptr(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_swscanf(
    buffer: *const u16,
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_vswscanf(buffer, format, args.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vsscanf(
    _options: u64,
    buffer: *const u8,
    _buffer_count: usize,
    format: *const u8,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    cole_crt_vsscanf(buffer, format, arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vfscanf(
    _options: u64,
    stream: *mut c_void,
    format: *const u8,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    cole_crt_vfscanf(stream, format, arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vswscanf(
    _options: u64,
    buffer: *const u16,
    _buffer_count: usize,
    format: *const u16,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    cole_crt_vswscanf(buffer, format, arglist)
}
}

// ============================================================================
// Puente UCRT / MSVCRT / C99 Math & Floating-Point ( ->  )
// ============================================================================



cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_frexp(x: f64, exp: *mut i32) -> f64 {
    cole_sys::math::frexp(x, exp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_frexpf(x: f32, exp: *mut i32) -> f32 {
    cole_sys::math::frexpf(x, exp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_ldexp(x: f64, exp: i32) -> f64 {
    cole_sys::math::ldexp(x, exp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_ldexpf(x: f32, exp: i32) -> f32 {
    cole_sys::math::ldexpf(x, exp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_modf(x: f64, iptr: *mut f64) -> f64 {
    cole_sys::math::modf(x, iptr)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_modff(x: f32, iptr: *mut f32) -> f32 {
    cole_sys::math::modff(x, iptr)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_scalbn(x: f64, n: i32) -> f64 {
    cole_sys::math::scalbn(x, n)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_scalbnf(x: f32, n: i32) -> f32 {
    cole_sys::math::scalbnf(x, n)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_scalbln(x: f64, n: i32) -> f64 {
    cole_sys::math::scalbln(x, n as i64)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_scalblnf(x: f32, n: i32) -> f32 {
    cole_sys::math::scalblnf(x, n as i64)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_remquo(x: f64, y: f64, quo: *mut i32) -> f64 {
    cole_sys::math::remquo(x, y, quo)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_remquof(x: f32, y: f32, quo: *mut i32) -> f32 {
    cole_sys::math::remquof(x, y, quo)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_sincos(x: f64, sinp: *mut f64, cosp: *mut f64) {
    cole_sys::math::sincos(x, sinp, cosp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_sincosf(x: f32, sinp: *mut f32, cosp: *mut f32) {
    cole_sys::math::sincosf(x, sinp, cosp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_jn(n: i32, x: f64) -> f64 {
    cole_sys::math::jn(n, x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_jnf(n: i32, x: f32) -> f32 {
    cole_sys::math::jnf(n, x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_yn(n: i32, x: f64) -> f64 {
    cole_sys::math::yn(n, x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_ynf(n: i32, x: f32) -> f32 {
    cole_sys::math::ynf(n, x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_j0(x: f64) -> f64 {
    cole_sys::math::j0(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_j0f(x: f32) -> f32 {
    cole_sys::math::j0f(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_j1(x: f64) -> f64 {
    cole_sys::math::j1(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_j1f(x: f32) -> f32 {
    cole_sys::math::j1f(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_y0(x: f64) -> f64 {
    cole_sys::math::y0(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_y0f(x: f32) -> f32 {
    cole_sys::math::y0f(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_y1(x: f64) -> f64 {
    cole_sys::math::y1(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_y1f(x: f32) -> f32 {
    cole_sys::math::y1f(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_lgamma_r(x: f64, signgamp: *mut i32) -> f64 {
    cole_sys::math::lgamma_r(x, signgamp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_lgammaf_r(x: f32, signgamp: *mut i32) -> f32 {
    cole_sys::math::lgammaf_r(x, signgamp)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sin(x: f64) -> f64 { cole_sys::math::sin(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_cos(x: f64) -> f64 { cole_sys::math::cos(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tan(x: f64) -> f64 { cole_sys::math::tan(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_asin(x: f64) -> f64 { cole_sys::math::asin(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_acos(x: f64) -> f64 { cole_sys::math::acos(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atan(x: f64) -> f64 { cole_sys::math::atan(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atan2(y: f64, x: f64) -> f64 { cole_sys::math::atan2(y, x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sinh(x: f64) -> f64 { cole_sys::math::sinh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_cosh(x: f64) -> f64 { cole_sys::math::cosh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tanh(x: f64) -> f64 { cole_sys::math::tanh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_asinh(x: f64) -> f64 { cole_sys::math::asinh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_acosh(x: f64) -> f64 { cole_sys::math::acosh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atanh(x: f64) -> f64 { cole_sys::math::atanh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_exp(x: f64) -> f64 { cole_sys::math::exp(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_exp2(x: f64) -> f64 { cole_sys::math::exp2(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_expm1(x: f64) -> f64 { cole_sys::math::expm1(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log(x: f64) -> f64 { cole_sys::math::log(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log10(x: f64) -> f64 { cole_sys::math::log10(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log2(x: f64) -> f64 { cole_sys::math::log2(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log1p(x: f64) -> f64 { cole_sys::math::log1p(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_logb(x: f64) -> f64 { cole_sys::math::logb(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_pow(x: f64, y: f64) -> f64 { cole_sys::math::pow(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sqrt(x: f64) -> f64 { cole_sys::math::sqrt(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_cbrt(x: f64) -> f64 { cole_sys::math::cbrt(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_hypot(x: f64, y: f64) -> f64 { cole_sys::math::hypot(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_erf(x: f64) -> f64 { cole_sys::math::erf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_erfc(x: f64) -> f64 { cole_sys::math::erfc(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tgamma(x: f64) -> f64 { cole_sys::math::tgamma(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lgamma(x: f64) -> f64 { cole_sys::math::lgamma(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_ceil(x: f64) -> f64 { cole_sys::math::ceil(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_floor(x: f64) -> f64 { cole_sys::math::floor(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_trunc(x: f64) -> f64 { cole_sys::math::trunc(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_round(x: f64) -> f64 { cole_sys::math::round(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_rint(x: f64) -> f64 { cole_sys::math::rint(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nearbyint(x: f64) -> f64 { cole_sys::math::nearbyint(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fabs(x: f64) -> f64 { cole_sys::math::fabs(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmod(x: f64, y: f64) -> f64 { cole_sys::math::fmod(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_remainder(x: f64, y: f64) -> f64 { cole_sys::math::remainder(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_copysign(x: f64, y: f64) -> f64 { cole_sys::math::copysign(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nextafter(x: f64, y: f64) -> f64 { cole_sys::math::nextafter(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nexttoward(x: f64, y: f64) -> f64 { cole_sys::math::nexttoward(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fdim(x: f64, y: f64) -> f64 { cole_sys::math::fdim(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmax(x: f64, y: f64) -> f64 { cole_sys::math::fmax(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmin(x: f64, y: f64) -> f64 { cole_sys::math::fmin(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fma(x: f64, y: f64, z: f64) -> f64 { cole_sys::math::fma(x, y, z) }
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sinf(x: f32) -> f32 { cole_sys::math::sinf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_cosf(x: f32) -> f32 { cole_sys::math::cosf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tanf(x: f32) -> f32 { cole_sys::math::tanf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_asinf(x: f32) -> f32 { cole_sys::math::asinf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_acosf(x: f32) -> f32 { cole_sys::math::acosf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atanf(x: f32) -> f32 { cole_sys::math::atanf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atan2f(y: f32, x: f32) -> f32 { cole_sys::math::atan2f(y, x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sinhf(x: f32) -> f32 { cole_sys::math::sinhf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_coshf(x: f32) -> f32 { cole_sys::math::coshf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tanhf(x: f32) -> f32 { cole_sys::math::tanhf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_asinhf(x: f32) -> f32 { cole_sys::math::asinhf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_acoshf(x: f32) -> f32 { cole_sys::math::acoshf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atanhf(x: f32) -> f32 { cole_sys::math::atanhf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_expf(x: f32) -> f32 { cole_sys::math::expf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_exp2f(x: f32) -> f32 { cole_sys::math::exp2f(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_expm1f(x: f32) -> f32 { cole_sys::math::expm1f(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_logf(x: f32) -> f32 { cole_sys::math::logf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log10f(x: f32) -> f32 { cole_sys::math::log10f(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log2f(x: f32) -> f32 { cole_sys::math::log2f(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log1pf(x: f32) -> f32 { cole_sys::math::log1pf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_logbf(x: f32) -> f32 { cole_sys::math::logbf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_powf(x: f32, y: f32) -> f32 { cole_sys::math::powf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sqrtf(x: f32) -> f32 { cole_sys::math::sqrtf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_cbrtf(x: f32) -> f32 { cole_sys::math::cbrtf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_hypotf(x: f32, y: f32) -> f32 { cole_sys::math::hypotf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_erff(x: f32) -> f32 { cole_sys::math::erff(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_erfcf(x: f32) -> f32 { cole_sys::math::erfcf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tgammaf(x: f32) -> f32 { cole_sys::math::tgammaf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lgammaf(x: f32) -> f32 { cole_sys::math::lgammaf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_ceilf(x: f32) -> f32 { cole_sys::math::ceilf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_floorf(x: f32) -> f32 { cole_sys::math::floorf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_truncf(x: f32) -> f32 { cole_sys::math::truncf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_roundf(x: f32) -> f32 { cole_sys::math::roundf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_rintf(x: f32) -> f32 { cole_sys::math::rintf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nearbyintf(x: f32) -> f32 { cole_sys::math::nearbyintf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fabsf(x: f32) -> f32 { cole_sys::math::fabsf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmodf(x: f32, y: f32) -> f32 { cole_sys::math::fmodf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_remainderf(x: f32, y: f32) -> f32 { cole_sys::math::remainderf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_copysignf(x: f32, y: f32) -> f32 { cole_sys::math::copysignf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nextafterf(x: f32, y: f32) -> f32 { cole_sys::math::nextafterf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nexttowardf(x: f32, y: f64) -> f32 { cole_sys::math::nexttowardf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fdimf(x: f32, y: f32) -> f32 { cole_sys::math::fdimf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmaxf(x: f32, y: f32) -> f32 { cole_sys::math::fmaxf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fminf(x: f32, y: f32) -> f32 { cole_sys::math::fminf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmaf(x: f32, y: f32, z: f32) -> f32 { cole_sys::math::fmaf(x, y, z) }
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_ilogb(x: f64) -> i32 { cole_sys::math::ilogb(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_ilogbf(x: f32) -> i32 { cole_sys::math::ilogbf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lrint(x: f64) -> i32 { cole_sys::math::lrint(x) as i32 }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lrintf(x: f32) -> i32 { cole_sys::math::lrintf(x) as i32 }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_llrint(x: f64) -> i64 { cole_sys::math::llrint(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_llrintf(x: f32) -> i64 { cole_sys::math::llrintf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lround(x: f64) -> i32 { cole_sys::math::lround(x) as i32 }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lroundf(x: f32) -> i32 { cole_sys::math::lroundf(x) as i32 }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_llround(x: f64) -> i64 { cole_sys::math::llround(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_llroundf(x: f32) -> i64 { cole_sys::math::llroundf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nan(tagp: *const u8) -> f64 {
    if tagp.is_null() { cole_sys::math::nan(b"\0".as_ptr()) } else { cole_sys::math::nan(tagp) }
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nanf(tagp: *const u8) -> f32 {
    if tagp.is_null() { cole_sys::math::nanf(b"\0".as_ptr()) } else { cole_sys::math::nanf(tagp) }
}
}

// Clasificación e inspección flotante UCRT
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_dclass(x: f64) -> i16 {
    if x.is_nan() {
        2 // FP_NAN
    } else if x.is_infinite() {
        1 // FP_INFINITE
    } else if x == 0.0 {
        0 // FP_ZERO
    } else if x.is_subnormal() {
        -2 // FP_SUBNORMAL
    } else {
        -1 // FP_NORMAL
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fdclass(x: f32) -> i16 {
    if x.is_nan() {
        2
    } else if x.is_infinite() {
        1
    } else if x == 0.0 {
        0
    } else if x.is_subnormal() {
        -2
    } else {
        -1
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_dtest(px: *const f64) -> i16 {
    if px.is_null() { 0 } else { cole_crt_dclass(*px) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fdtest(px: *const f32) -> i16 {
    if px.is_null() { 0 } else { cole_crt_fdclass(*px) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_dsign(x: f64) -> i32 {
    if x.is_sign_negative() { 0x8000 } else { 0 }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fdsign(x: f32) -> i32 {
    if x.is_sign_negative() { 0x8000 } else { 0 }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_dpcomp(x: f64, y: f64) -> i32 {
    if x.is_nan() || y.is_nan() {
        0
    } else if x < y {
        1
    } else if x == y {
        2
    } else {
        4
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fdpcomp(x: f32, y: f32) -> i32 {
    if x.is_nan() || y.is_nan() {
        0
    } else if x < y {
        1
    } else if x == y {
        2
    } else {
        4
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_chgsign(x: f64) -> f64 {
    f64::from_bits(x.to_bits() ^ 0x8000_0000_0000_0000)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_chgsignf(x: f32) -> f32 {
    f32::from_bits(x.to_bits() ^ 0x8000_0000)
}
}

#[repr(C)]
pub struct WinComplex {
    pub x: f64,
    pub y: f64,
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_cabs(z: WinComplex) -> f64 {
    cole_sys::math::hypot(z.x, z.y)
}
}

// Conversiones de punto flotante a cadena (_ecvt, _fcvt, _gcvt)
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_ecvt(val: f64, ndigit: i32, decpt: *mut i32, sign: *mut i32) -> *mut u8 {
    cole_sys::posix::ecvt(val, ndigit, decpt, sign)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fcvt(val: f64, ndigit: i32, decpt: *mut i32, sign: *mut i32) -> *mut u8 {
    cole_sys::posix::fcvt(val, ndigit, decpt, sign)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_gcvt(val: f64, ndigit: i32, buf: *mut u8) -> *mut u8 {
    cole_sys::posix::gcvt(val, ndigit, buf)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_ecvt_s(
    buf: *mut u8,
    size: usize,
    val: f64,
    count: i32,
    dec: *mut i32,
    sign: *mut i32,
) -> i32 {
    if buf.is_null() || size == 0 {
        return EINVAL;
    }
    let s = cole_sys::posix::ecvt(val, count, dec, sign);
    if s.is_null() {
        *buf = 0;
        return EINVAL;
    }
    let mut i = 0usize;
    while i + 1 < size && *s.add(i) != 0 {
        *buf.add(i) = *s.add(i);
        i += 1;
    }
    *buf.add(i) = 0;
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fcvt_s(
    buf: *mut u8,
    size: usize,
    val: f64,
    count: i32,
    dec: *mut i32,
    sign: *mut i32,
) -> i32 {
    if buf.is_null() || size == 0 {
        return EINVAL;
    }
    let s = cole_sys::posix::fcvt(val, count, dec, sign);
    if s.is_null() {
        *buf = 0;
        return EINVAL;
    }
    let mut i = 0usize;
    while i + 1 < size && *s.add(i) != 0 {
        *buf.add(i) = *s.add(i);
        i += 1;
    }
    *buf.add(i) = 0;
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_gcvt_s(
    buf: *mut u8,
    size: usize,
    val: f64,
    digits: i32,
) -> i32 {
    if buf.is_null() || size == 0 {
        return EINVAL;
    }
    let _ = cole_sys::posix::gcvt(val, digits, buf);
    0
}
}

// fenv.h compatible con UCRT (sizeof(fenv_t) == 8 bytes en Windows)
static FE_ROUND_MODE: AtomicU32 = AtomicU32::new(0);
static FE_EXCEPT_FLAGS: AtomicU32 = AtomicU32::new(0);

#[repr(C)]
pub struct WinFenvT {
    pub ctl: u32,
    pub stat: u32,
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fegetround() -> i32 {
    FE_ROUND_MODE.load(Ordering::Relaxed) as i32
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fesetround(round: i32) -> i32 {
    FE_ROUND_MODE.store(round as u32, Ordering::Relaxed);
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_feclearexcept(excepts: i32) -> i32 {
    FE_EXCEPT_FLAGS.fetch_and(!(excepts as u32), Ordering::Relaxed);
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fetestexcept(excepts: i32) -> i32 {
    (FE_EXCEPT_FLAGS.load(Ordering::Relaxed) & (excepts as u32)) as i32
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_feraiseexcept(excepts: i32) -> i32 {
    FE_EXCEPT_FLAGS.fetch_or(excepts as u32, Ordering::Relaxed);
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fegetenv(envp: *mut WinFenvT) -> i32 {
    if !envp.is_null() {
        (*envp).ctl = FE_ROUND_MODE.load(Ordering::Relaxed);
        (*envp).stat = FE_EXCEPT_FLAGS.load(Ordering::Relaxed);
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fesetenv(envp: *const WinFenvT) -> i32 {
    if envp.is_null() || (envp as isize) == -1 {
        FE_ROUND_MODE.store(0, Ordering::Relaxed);
        FE_EXCEPT_FLAGS.store(0, Ordering::Relaxed);
    } else {
        FE_ROUND_MODE.store((*envp).ctl, Ordering::Relaxed);
        FE_EXCEPT_FLAGS.store((*envp).stat, Ordering::Relaxed);
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_feholdexcept(envp: *mut WinFenvT) -> i32 {
    if !envp.is_null() {
        (*envp).ctl = FE_ROUND_MODE.load(Ordering::Relaxed);
        (*envp).stat = FE_EXCEPT_FLAGS.swap(0, Ordering::Relaxed);
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_feupdateenv(envp: *const WinFenvT) -> i32 {
    if !envp.is_null() && (envp as isize) != -1 {
        FE_ROUND_MODE.store((*envp).ctl, Ordering::Relaxed);
        FE_EXCEPT_FLAGS.fetch_or((*envp).stat, Ordering::Relaxed);
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fegetexceptflag(flagp: *mut u32, excepts: i32) -> i32 {
    if !flagp.is_null() {
        *flagp = FE_EXCEPT_FLAGS.load(Ordering::Relaxed) & (excepts as u32);
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fesetexceptflag(flagp: *const u32, excepts: i32) -> i32 {
    let mask = excepts as u32;
    let val = if flagp.is_null() { 0 } else { *flagp & mask };
    let cur = FE_EXCEPT_FLAGS.load(Ordering::Relaxed);
    FE_EXCEPT_FLAGS.store((cur & !mask) | val, Ordering::Relaxed);
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fpreset() {
    FE_ROUND_MODE.store(0, Ordering::Relaxed);
    FE_EXCEPT_FLAGS.store(0, Ordering::Relaxed);
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_status87() -> u32 {
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_control87(_new_ctrl: u32, _mask: u32) -> u32 {
    0x0008_001F // _MCW_EM default
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_control87_2(
    _new_ctrl: u32,
    _mask: u32,
    x86_cw: *mut u32,
    sse2_cw: *mut u32,
) -> i32 {
    if !x86_cw.is_null() {
        *x86_cw = 0x0008_001F;
    }
    if !sse2_cw.is_null() {
        *sse2_cw = 0x0008_001F;
    }
    1
}
}
