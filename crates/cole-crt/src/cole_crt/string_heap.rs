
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
    crate::gnu_bridge::norm_c_stream(stream)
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
    let argc = crate::gnu_bridge::crt_argc().max(0) as usize;
    let argv = crate::gnu_bridge::crt_argv();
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
    let envp = crate::gnu_bridge::crt_environ();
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
