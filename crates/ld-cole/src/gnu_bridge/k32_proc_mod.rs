
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_initterm_e(
    first: *const Option<unsafe extern "win64" fn() -> i32>,
    last: *const Option<unsafe extern "win64" fn() -> i32>,
) -> i32 {
    unsafe {
        let mut p = first;
        while (p as usize) < (last as usize) {
            if let Some(f) = *p {
                let r = f();
                if r != 0 {
                    return r;
                }
            }
            p = p.add(1);
        }
        0
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_acrt_iob_func(ix: u32) -> *mut c_void {
    unsafe {
        match ix {
            0 => stdin,
            1 => stdout,
            2 => stderr,
            _ => stdout,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_setvbuf(
    stream: *mut c_void,
    buf: *mut u8,
    mode: i32,
    size: usize,
) -> i32 {
    unsafe {
        let s = norm_c_stream(stream);
        setvbuf(s, buf, mode, size)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_fflush(stream: *mut c_void) -> i32 {
    unsafe {
        if stream.is_null() {
            fflush(core::ptr::null_mut())
        } else {
            fflush(norm_c_stream(stream))
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_puts(s: *const u8) -> i32 {
    unsafe {
        if s.is_null() {
            return -1;
        }
        let r = puts(s);
        let _ = fflush(core::ptr::null_mut());
        r
    }
}

/// `__stdio_common_vfprintf(options, stream, format, locale, arglist)` de UCRT:
/// En la ABI MS x64 (`win64`), `va_list` (`arglist`) es un simple puntero `*const usize`
/// a los argumentos apilados en el shadow space del llamador (`printf` / `fprintf`).
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_stdio_common_vfprintf(
    options: u64,
    stream: *mut c_void,
    format: *const u8,
    locale: *mut c_void,
    arglist: *const usize,
) -> i32 {
    crate::cole_crt::cole_crt_stdio_common_vfprintf(options, stream, format, locale, arglist as *const u64)
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_printf(
    fmt: *const u8,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> i32 {
    let args = [a1 as u64, a2 as u64, a3 as u64, a4 as u64, a5 as u64, 0, 0, 0];
    crate::cole_crt::cole_crt_stdio_common_vfprintf(0, stdout, fmt, core::ptr::null_mut(), args.as_ptr())
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_putchar(c: i32) -> i32 {
    unsafe {
        let r = putchar(c);
        let _ = fflush(core::ptr::null_mut());
        r
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_malloc(size: usize) -> *mut c_void {
    unsafe { malloc(size.max(1)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_calloc(nmemb: usize, size: usize) -> *mut c_void {
    unsafe { calloc(nmemb.max(1), size.max(1)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    unsafe { realloc(ptr, size.max(1)) }
}

/// Devuelve true si `p` es seguro para pasarle a free(). Si no, loguea el culpable.
/// `inline(always)` para que `rbp` sea el frame de la función exportada y `[rbp+8]`
/// sea la dirección de retorno hacia el código PE (el crate usa force-frame-pointers=yes).
#[inline(always)]
pub unsafe fn cole_free_checked(tag: &str, p: *mut c_void) -> bool {
    if p.is_null() {
        return false;
    }
    let a = p as usize;
    if a & 0xF == 0 {
        return true;
    }
    let ret = unsafe {
        let fp: usize;
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags));
        if fp != 0 && fp & 7 == 0 {
            *((fp + 8) as *const usize)
        } else {
            0
        }
    };
    crate::log::cole_log("[free-guard] ", tag);
    crate::log::cole_log_hex("[free-guard] ", "ptr  = ", a as u64);
    crate::log::cole_log_hex("[free-guard] ", "ret  = ", ret as u64);
    false
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_free(ptr: *mut c_void) {
    if unsafe { cole_free_checked("gnu_ucrt_free", ptr) } {
        unsafe { free(ptr) }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_memcpy(
    dest: *mut c_void,
    src: *const c_void,
    n: usize,
) -> *mut c_void {
    unsafe { memcpy(dest, src, n) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_memmove(
    dest: *mut c_void,
    src: *const c_void,
    n: usize,
) -> *mut c_void {
    unsafe { memmove(dest, src, n) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_memset(
    s: *mut c_void,
    c: i32,
    n: usize,
) -> *mut c_void {
    unsafe { memset(s, c, n) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_memcmp(
    s1: *const c_void,
    s2: *const c_void,
    n: usize,
) -> i32 {
    unsafe { memcmp(s1, s2, n) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strlen(s: *const u8) -> usize {
    unsafe { strlen(s as *const i8) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strcmp(s1: *const u8, s2: *const u8) -> i32 {
    unsafe { strcmp(s1, s2) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_strncmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    unsafe { strncmp(s1, s2, n) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_register_frame_info(_begin: ColePtr, _ob: ColePtr) {}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_ucrt_deregister_frame_info(_begin: ColePtr) -> ColePtr {
    core::ptr::null_mut()
}

// ============================================================================
// MSVCRT — solo lo que mapea de forma real a glibc / estado CRT propio
// ============================================================================

/// `__getmainargs` — rellena argc/argv/env desde el estado CRT ya inicializado.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_getmainargs(
    argc: *mut i32,
    argv: *mut *mut *mut u8,
    env: *mut *mut *mut u8,
    _do_wildcard: i32,
    _start_info: *mut i32,
) -> i32 {
    unsafe {
        if !argc.is_null() {
            *argc = *CRT_ARGC.get();
        }
        if !argv.is_null() {
            *argv = *CRT_ARGV_PTR.get();
        }
        if !env.is_null() {
            *env = *CRT_ENV_PTR.get();
        }
        0
    }
}

/// `_errno` — puntero a almacenamiento thread-local simplificado (proceso).
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_errno() -> *mut i32 {
    unsafe extern "C" {
        fn __errno_location() -> *mut i32;
    }
    unsafe { __errno_location() }
}

/// `_amsg_exit` — mensaje de error fatal del CRT y salida (equivalente razonable).
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_amsg_exit(_rterrnum: i32) -> ! {
    unsafe { exit(255) }
}


// --- MSVCRT wide / util sobre UTF-16 (no wchar_t de glibc: en Linux es 32-bit) ---

/// `_wcslwr` — minúsculas ASCII/Latin in-place en buffer UTF-16.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wcslwr(s: *mut u16) -> *mut u16 {
    unsafe {
        if s.is_null() {
            return s;
        }
        let mut p = s;
        while *p != 0 {
            let c = *p;
            if c >= b'A' as u16 && c <= b'Z' as u16 {
                *p = c + 32;
            }
            p = p.add(1);
        }
        s
    }
}

/// `_wcsupr` — mayúsculas ASCII in-place.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wcsupr(s: *mut u16) -> *mut u16 {
    unsafe {
        if s.is_null() {
            return s;
        }
        let mut p = s;
        while *p != 0 {
            let c = *p;
            if c >= b'a' as u16 && c <= b'z' as u16 {
                *p = c - 32;
            }
            p = p.add(1);
        }
        s
    }
}

#[inline]
fn utf16_lower(c: u16) -> u16 {
    if c >= b'A' as u16 && c <= b'Z' as u16 {
        c + 32
    } else {
        c
    }
}

/// `_wcsicmp` — strcmp case-insensitive sobre UTF-16 (ASCII).
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wcsicmp(s1: *const u16, s2: *const u16) -> i32 {
    unsafe {
        if s1.is_null() || s2.is_null() {
            return 0;
        }
        let mut i = 0usize;
        loop {
            let a = utf16_lower(*s1.add(i));
            let b = utf16_lower(*s2.add(i));
            if a != b {
                return (a as i32) - (b as i32);
            }
            if a == 0 {
                return 0;
            }
            i += 1;
            if i > 1_000_000 {
                return 0;
            }
        }
    }
}

/// `_wcsnicmp`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wcsnicmp(s1: *const u16, s2: *const u16, n: usize) -> i32 {
    unsafe {
        if s1.is_null() || s2.is_null() || n == 0 {
            return 0;
        }
        for i in 0..n {
            let a = utf16_lower(*s1.add(i));
            let b = utf16_lower(*s2.add(i));
            if a != b {
                return (a as i32) - (b as i32);
            }
            if a == 0 {
                return 0;
            }
        }
        0
    }
}

/// `_wtol` — parseo decimal simple de UTF-16.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wtol(s: *const u16) -> i32 {
    unsafe {
        if s.is_null() {
            return 0;
        }
        let mut i = 0usize;
        let mut sign = 1i32;
        while *s.add(i) == b' ' as u16 || *s.add(i) == b'\t' as u16 {
            i += 1;
        }
        if *s.add(i) == b'-' as u16 {
            sign = -1;
            i += 1;
        } else if *s.add(i) == b'+' as u16 {
            i += 1;
        }
        let mut v = 0i32;
        loop {
            let c = *s.add(i);
            if c < b'0' as u16 || c > b'9' as u16 {
                break;
            }
            v = v.wrapping_mul(10).wrapping_add((c - b'0' as u16) as i32);
            i += 1;
        }
        v * sign
    }
}

/// `_ultoa`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_ultoa(value: u32, buf: *mut u8, radix: i32) -> *mut u8 {
    unsafe {
        if buf.is_null() || radix < 2 || radix > 36 {
            return buf;
        }
        if value == 0 {
            *buf = b'0';
            *buf.add(1) = 0;
            return buf;
        }
        let mut v = value;
        let mut tmp = [0u8; 34];
        let mut i = 0usize;
        while v > 0 {
            let d = (v % radix as u32) as u8;
            tmp[i] = if d < 10 { b'0' + d } else { b'a' + (d - 10) };
            i += 1;
            v /= radix as u32;
        }
        let mut j = 0usize;
        while i > 0 {
            i -= 1;
            *buf.add(j) = tmp[i];
            j += 1;
        }
        *buf.add(j) = 0;
        buf
    }
}

/// `_vsnwprintf` — implementación mínima: no interpreta formato complejo;
/// copia el formato literal si no hay '%', si no escribe cadena vacía y devuelve 0.
/// (vswprintf de glibc usa wchar_t 32-bit; no es compatible con UTF-16 de Windows.)
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_vsnwprintf(
    buf: *mut u16,
    count: usize,
    fmt: *const u16,
    args: *mut u8,
) -> i32 {
    unsafe {
        crate::cole_crt::cole_crt_vsnwprintf(buf, count, fmt, args as *const u64)
    }
}

/// `_tell` → lseek(fd, 0, SEEK_CUR)
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_tell(fd: i32) -> i64 {
    unsafe extern "C" {
        fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
    }
    unsafe { lseek(fd, 0, 1) }
}

/// `_setmode` — Linux no distingue text/binary en fds; devuelve el mode pedido.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_setmode(_fd: i32, mode: i32) -> i32 {
    mode
}

/// `_open_osfhandle` — convierte ColeHandle o pseudo-handle a fd de Linux.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_open_osfhandle(osfhandle: isize, flags: i32) -> i32 {
    gnu_ucrt_open_osfhandle(osfhandle, flags)
}

/// `_get_osfhandle` — devuelve handle compatible con `cole_fs::handle_fd` (`0x10000 + fd`).
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_get_osfhandle(fd: i32) -> isize {
    gnu_ucrt_get_osfhandle(fd)
}

/// `_getch` — un byte de stdin.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_getch() -> i32 {
    unsafe {
        let mut c = 0u8;
        let n = read(0, &mut c as *mut u8 as *mut c_void, 1);
        if n == 1 {
            c as i32
        } else {
            -1
        }
    }
}


/// `_wpopen` — convierte comando UTF-16 → UTF-8 y llama a `popen` de glibc.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_wpopen(command: *const u16, mode: *const u16) -> *mut c_void {
    unsafe extern "C" {
        fn popen(command: *const u8, mode: *const u8) -> *mut c_void;
    }
    unsafe {
        if command.is_null() {
            return core::ptr::null_mut();
        }
        let mut cmd = [0u8; 2048];
        let mut i = 0usize;
        while i + 1 < cmd.len() {
            let w = *command.add(i);
            if w == 0 {
                break;
            }
            // Solo BMP ASCII / latin1 simple
            cmd[i] = if w < 128 { w as u8 } else { b'?' };
            i += 1;
        }
        cmd[i] = 0;

        let mut mbuf = [0u8; 8];
        if mode.is_null() {
            mbuf[0] = b'r';
            mbuf[1] = 0;
        } else {
            let mut j = 0usize;
            while j + 1 < mbuf.len() {
                let w = *mode.add(j);
                if w == 0 {
                    break;
                }
                mbuf[j] = if w < 128 { w as u8 } else { b'?' };
                j += 1;
            }
            mbuf[j] = 0;
        }
        popen(cmd.as_ptr(), mbuf.as_ptr())
    }
}


// =============================================================================
// SEH / CRT exception bridge (msvcrt) — implementación nativa
// =============================================================================

/// Códigos de excepción Windows (NTSTATUS) que el CRT clasifica.
const STATUS_ACCESS_VIOLATION: u32 = 0xC0000005;
const STATUS_IN_PAGE_ERROR: u32 = 0xC0000006;
const STATUS_INVALID_HANDLE: u32 = 0xC0000008;
const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xC000001D;
const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC0000096;
const STATUS_INTEGER_DIVIDE_BY_ZERO: u32 = 0xC0000094;
const STATUS_INTEGER_OVERFLOW: u32 = 0xC0000095;
const STATUS_FLOAT_DENORMAL_OPERAND: u32 = 0xC000008D;
const STATUS_FLOAT_DIVIDE_BY_ZERO: u32 = 0xC000008E;
const STATUS_FLOAT_INEXACT_RESULT: u32 = 0xC000008F;
const STATUS_FLOAT_INVALID_OPERATION: u32 = 0xC0000090;
const STATUS_FLOAT_OVERFLOW: u32 = 0xC0000091;
const STATUS_FLOAT_STACK_CHECK: u32 = 0xC0000092;
const STATUS_FLOAT_UNDERFLOW: u32 = 0xC0000093;
const STATUS_STACK_OVERFLOW: u32 = 0xC00000FD;
const STATUS_BREAKPOINT: u32 = 0x80000003;

/// Valores de retorno del filtro de excepciones (mismo contrato que Windows).
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
const EXCEPTION_EXECUTE_HANDLER: i32 = 1;

/// PEXCEPTION_POINTERS mínimo (solo leemos ExceptionRecord->ExceptionCode).
#[repr(C)]
pub struct ExceptionRecord {
    exception_code: u32,
    exception_flags: u32,
    exception_record: *mut ExceptionRecord,
    exception_address: *mut c_void,
    number_parameters: u32,
    // ExceptionInformation[15] omitido
}

#[repr(C)]
pub struct ExceptionPointers {
    exception_record: *mut ExceptionRecord,
    context_record: *mut c_void,
}

/// Handlers de señal estilo CRT registrados vía `signal()` (subconjunto).
static CRT_SIG_SEGV: SyncCell<Option<unsafe extern "win64" fn(i32)>> = SyncCell::new(None);
static CRT_SIG_FPE: SyncCell<Option<unsafe extern "win64" fn(i32)>> = SyncCell::new(None);
static CRT_SIG_ILL: SyncCell<Option<unsafe extern "win64" fn(i32)>> = SyncCell::new(None);

fn is_fpe_code(code: u32) -> bool {
    matches!(
        code,
        STATUS_FLOAT_DENORMAL_OPERAND
            | STATUS_FLOAT_DIVIDE_BY_ZERO
            | STATUS_FLOAT_INEXACT_RESULT
            | STATUS_FLOAT_INVALID_OPERATION
            | STATUS_FLOAT_OVERFLOW
            | STATUS_FLOAT_STACK_CHECK
            | STATUS_FLOAT_UNDERFLOW
            | STATUS_INTEGER_DIVIDE_BY_ZERO
            | STATUS_INTEGER_OVERFLOW
    )
}

/// `_XcptFilter` — filtro de excepciones del CRT (msvcrt).
///
/// Contrato (igual que MSVCRT):
/// - Recibe el código NT y `EXCEPTION_POINTERS`.
/// - Si hay handler de `signal` aplicable, lo invoca.
/// - Devuelve:
///   - `EXCEPTION_EXECUTE_HANDLER` (1): el CRT debe ejecutar el handler C (`__except`).
///   - `EXCEPTION_CONTINUE_SEARCH` (0): seguir buscando filtros externos.
///   - `EXCEPTION_CONTINUE_EXECUTION` (-1): reanudar en el punto de fallo (raro aquí).
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_xcpt_filter(
    xcptnum: u32,
    pxcptinfoptrs: *mut ExceptionPointers,
) -> i32 {
    unsafe {
        // Preferir el código del EXCEPTION_RECORD si nos pasan punteros válidos
        let code = if !pxcptinfoptrs.is_null() {
            let rec = (*pxcptinfoptrs).exception_record;
            if !rec.is_null() {
                (*rec).exception_code
            } else {
                xcptnum
            }
        } else {
            xcptnum
        };

        // signal(SIGFPE) / SIGSEGV / SIGILL al estilo CRT
        if is_fpe_code(code) {
            if let Some(h) = *CRT_SIG_FPE.get() {
                h(8); // SIGFPE
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            return EXCEPTION_EXECUTE_HANDLER;
        }

        match code {
            STATUS_ACCESS_VIOLATION | STATUS_IN_PAGE_ERROR | STATUS_STACK_OVERFLOW => {
                if let Some(h) = *CRT_SIG_SEGV.get() {
                    h(11); // SIGSEGV
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
                EXCEPTION_EXECUTE_HANDLER
            }
            STATUS_ILLEGAL_INSTRUCTION | STATUS_PRIVILEGED_INSTRUCTION => {
                if let Some(h) = *CRT_SIG_ILL.get() {
                    h(4); // SIGILL
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
                EXCEPTION_EXECUTE_HANDLER
            }
            STATUS_BREAKPOINT => EXCEPTION_CONTINUE_SEARCH,
            STATUS_INVALID_HANDLE => EXCEPTION_CONTINUE_SEARCH,
            _ => EXCEPTION_CONTINUE_SEARCH,
        }
    }
}

/// Nodo de registro SEH estilo x86 (EXCEPTION_REGISTRATION_RECORD).
/// En x64 el SEH es por tablas, pero el CRT aún puede llamar `_local_unwind`
/// con un puntero de frame C (scopetables de `__try/__finally`).
#[repr(C)]
pub struct ExceptionRegistrationRecord {
    prev: *mut ExceptionRegistrationRecord,
    handler: *mut c_void,
}

/// Tabla de scope C del CRT (simplificada, compatible con el layout clásico).
#[repr(C)]
struct ScoletableEntry {
    enclosing_level: i32,
    filter_func: *mut c_void,
    handler_func: *mut c_void,
}

/// Frame C del CRT que `_local_unwind` recibe (campos usados por MSVCRT x86/x64 CRT).
#[repr(C)]
pub struct CrtExceptionFrame {
    registration: ExceptionRegistrationRecord,
    trylevel: i32,
    // resto del frame depende de la versión; no lo tocamos
}

/// `_local_unwind(frame, target)` — desenrolla el frame C del CRT hasta `target`.
///
/// Firma usada por msvcrt: `void _local_unwind(void *frame, void *target)`.
/// - `frame`: EXCEPTION_REGISTRATION_RECORD + trylevel del CRT.
/// - `target`: dirección objetivo del unwind, o trylevel embebido en valores pequeños.
///
/// Comportamiento:
/// 1. Si `frame` es NULL → return.
/// 2. Si el trylevel del frame está en rango CRT (0..256), se baja hasta el destino.
/// 3. Cuando no hay scopetable disponible (aún no montada por el CRT en este
///    proceso), no se inventan llamadas a `__finally`: solo se actualiza el
///    trylevel, que es exactamente lo que el CRT espera al no haber handlers.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_local_unwind(
    frame: *mut CrtExceptionFrame,
    target: *mut c_void,
) {
    unsafe {
        if frame.is_null() {
            return;
        }
        let level = (*frame).trylevel;
        if level < -1 || level > 256 {
            // No parece un frame CRT válido; no tocar memoria
            return;
        }
        // target como trylevel si es un entero pequeño; si no, unwind completo (-1)
        let target_level = {
            let t = target as isize;
            if t >= -1 && t <= 256 {
                t as i32
            } else {
                -1
            }
        };
        (*frame).trylevel = target_level;
    }
}


// =============================================================================
// MSVCRT C++ operators + KERNEL32 ColeHeap nativo (backend glibc malloc)
// =============================================================================

const HEAP_ZERO_MEMORY: u32 = 0x00000008;
const HEAP_NO_SERIALIZE: u32 = 0x00000001;
const HEAP_GENERATE_EXCEPTIONS: u32 = 0x00000004;
const HEAP_CREATE_ENABLE_EXECUTE: u32 = 0x00040000;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_DECOMMIT: u32 = 0x4000;

const GMEM_ZEROINIT: u32 = 0x0040;

const COLE_HEAP_MAGIC: u32 = 0xC01E_BEA1;

/// Heap Win32 de Coletitas. El HANDLE de las APIs es `*mut ColeHeap`.
#[repr(C)]
struct ColeHeap {
    magic: u32,
    flags: u32,
    lock: AtomicU32,
    lock_tid: AtomicU32,
    lock_depth: AtomicI32,
    alloc_count: AtomicUsize,
    alloc_bytes: AtomicUsize,
    terminate_on_corruption: AtomicU32,
    _pad: u32,
}

static PROCESS_HEAP: SyncCell<ColeHeap> = SyncCell::new(ColeHeap {
    magic: COLE_HEAP_MAGIC,
    flags: 0,
    lock: AtomicU32::new(0),
    lock_tid: AtomicU32::new(0),
    lock_depth: AtomicI32::new(0),
    alloc_count: AtomicUsize::new(0),
    alloc_bytes: AtomicUsize::new(0),
    terminate_on_corruption: AtomicU32::new(0),
    _pad: 0,
});

#[inline]
fn process_heap_ptr() -> *mut ColeHeap {
    PROCESS_HEAP.get()
}

#[inline]
unsafe fn heap_from_handle(h: ColeHandle) -> Option<*mut ColeHeap> {
    unsafe {
        if h.is_null() {
            return Some(process_heap_ptr());
        }
        let p = h as *mut ColeHeap;
        if (p as usize) < 0x1000 {
            return None;
        }
        if (*p).magic != COLE_HEAP_MAGIC {
            return None;
        }
        Some(p)
    }
}

unsafe fn heap_lock(h: *mut ColeHeap) {
    unsafe {
        if ((*h).flags & HEAP_NO_SERIALIZE) != 0 {
            return;
        }
        let tid = gettid() as u32;
        loop {
            let owner = (*h).lock_tid.load(Ordering::Acquire);
            if owner == tid {
                (*h).lock_depth.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if owner == 0
                && (*h)
                    .lock_tid
                    .compare_exchange_weak(0, tid, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                (*h).lock_depth.store(1, Ordering::Relaxed);
                return;
            }
            core::hint::spin_loop();
        }
    }
}

unsafe fn heap_unlock(h: *mut ColeHeap) {
    unsafe {
        if ((*h).flags & HEAP_NO_SERIALIZE) != 0 {
            return;
        }
        let tid = gettid() as u32;
        if (*h).lock_tid.load(Ordering::Acquire) != tid {
            return;
        }
        let d = (*h).lock_depth.fetch_sub(1, Ordering::AcqRel);
        if d <= 1 {
            (*h).lock_depth.store(0, Ordering::Release);
            (*h).lock_tid.store(0, Ordering::Release);
        }
    }
}

unsafe fn heap_corruption(h: *mut ColeHeap) {
    unsafe {
        if (*h).terminate_on_corruption.load(Ordering::Relaxed) != 0 {
            abort();
        }
    }
}

/// `operator new(size_t)` — mangled MSVC x64: `??2@YAPEAX_K@Z`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_op_new(size: usize) -> *mut c_void {
    unsafe {
        let p = malloc(size.max(1));
        if p.is_null() {
            set_last_error(8);
        }
        p
    }
}

/// `operator delete(void*)` — mangled MSVC x64: `??3@YAXPEAX@Z`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_msvcrt_op_delete(ptr: *mut c_void) {
    if unsafe { cole_free_checked("operator delete", ptr) } {
        unsafe { free(ptr) }
    }
}

/// `GetProcessHeap` — puntero al ColeHeap default del proceso.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_get_process_heap() -> ColeHandle {
    process_heap_ptr() as ColeHandle
}

/// `HeapCreate`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_heap_create(
    flags: u32,
    _initial_size: usize,
    _maximum_size: usize,
) -> ColeHandle {
    unsafe {
        let p = malloc(core::mem::size_of::<ColeHeap>()) as *mut ColeHeap;
        if p.is_null() {
            set_last_error(8);
            return core::ptr::null_mut();
        }
        core::ptr::write(
            p,
            ColeHeap {
                magic: COLE_HEAP_MAGIC,
                flags,
                lock: AtomicU32::new(0),
                lock_tid: AtomicU32::new(0),
                lock_depth: AtomicI32::new(0),
                alloc_count: AtomicUsize::new(0),
                alloc_bytes: AtomicUsize::new(0),
                terminate_on_corruption: AtomicU32::new(0),
                _pad: 0,
            },
        );
        p as ColeHandle
    }
}

/// `HeapDestroy`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_heap_destroy(heap: ColeHandle) -> i32 {
    unsafe {
        if heap.is_null() || heap as *mut ColeHeap == process_heap_ptr() {
            set_last_error(87); // no destruir el default
            return 0;
        }
        let Some(h) = heap_from_handle(heap) else {
            set_last_error(6);
            return 0;
        };
        (*h).magic = 0;
        free(h as *mut c_void);
        1
    }
}

unsafe extern "C" {
    fn malloc_usable_size(ptr: *mut c_void) -> usize;
}

const HEAP_REALLOC_IN_PLACE_ONLY: u32 = 0x0000_0010;

/// `HeapAlloc`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_heap_alloc(
    _heap: ColeHandle,
    flags: u32,
    size: usize,
) -> *mut c_void {
    let n = size.max(1);
    let p = unsafe {
        if (flags & HEAP_ZERO_MEMORY) != 0 {
            calloc(1, n)
        } else {
            malloc(n)
        }
    };
    if p.is_null() {
        set_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
    }
    p
}

/// `HeapFree`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_heap_free(
    _heap: ColeHandle,
    _flags: u32,
    mem: *mut c_void,
) -> i32 {
    if unsafe { cole_free_checked("HeapFree", mem) } {
        unsafe { free(mem) };
    }
    1
}

/// `HeapReAlloc`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_heap_realloc(
    heap: ColeHandle,
    flags: u32,
    mem: *mut c_void,
    size: usize,
) -> *mut c_void {
    if mem.is_null() {
        return unsafe { gnu_k32_heap_alloc(heap, flags, size) };
    }
    let old_usable = unsafe { malloc_usable_size(mem) };

    if (flags & HEAP_REALLOC_IN_PLACE_ONLY) != 0 {
        if size <= old_usable {
            return mem;
        }
        set_last_error(8);
        return core::ptr::null_mut();
    }

    let p = unsafe { realloc(mem, size.max(1)) };
    if p.is_null() {
        set_last_error(8);
        return core::ptr::null_mut();
    }
    if (flags & HEAP_ZERO_MEMORY) != 0 && size > old_usable {
        unsafe { core::ptr::write_bytes((p as *mut u8).add(old_usable), 0, size - old_usable) };
    }
    p
}

/// `HeapSize` — devuelve el tamaño utilizable (>= el pedido).
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_heap_size(
    _heap: ColeHandle,
    _flags: u32,
    mem: *mut c_void,
) -> usize {
    if mem.is_null() {
        return !0usize;
    }
    unsafe { malloc_usable_size(mem) }
}

/// `HeapSetInformation`
/// - `HeapCompatibilityInformation` (0): ignorado (no LFH).
/// - `HeapEnableTerminationOnCorruption` (1): activa abort en free corrupto.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_heap_set_information(
    heap: ColeHandle,
    info_class: u32,
    _info: *mut c_void,
    _info_length: usize,
) -> i32 {
    unsafe {
        // HeapEnableTerminationOnCorruption permite heap==NULL → proceso entero
        let h = if info_class == 1 && heap.is_null() {
            process_heap_ptr()
        } else {
            match heap_from_handle(heap) {
                Some(p) => p,
                None => {
                    set_last_error(6);
                    return 0;
                }
            }
        };
        match info_class {
            0 => 1, // Compatibility: aceptado, sin LFH
            1 => {
                (*h).terminate_on_corruption.store(1, Ordering::Release);
                1
            }
            _ => {
                set_last_error(87);
                0
            }
        }
    }
}

/// `HeapLock`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_heap_lock(heap: ColeHandle) -> i32 {
    unsafe {
        let Some(h) = heap_from_handle(heap) else {
            set_last_error(6);
            return 0;
        };
        heap_lock(h);
        1
    }
}

/// `HeapUnlock`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_heap_unlock(heap: ColeHandle) -> i32 {
    unsafe {
        let Some(h) = heap_from_handle(heap) else {
            set_last_error(6);
            return 0;
        };
        heap_unlock(h);
        1
    }
}

/// `VirtualAlloc` → mmap anónimo
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_virtual_alloc(
    addr: *mut c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> *mut c_void {
    unsafe {
        if size == 0 {
            set_last_error(87); // ERROR_INVALID_PARAMETER
            return core::ptr::null_mut();
        }
        // MEM_WRITE_WATCH (0x0020_0000): devolver NULL para que Boehm GC detect_GetWriteWatch() desactive GWW_VDB limpiamente
        if (alloc_type & 0x0020_0000) != 0 {
            set_last_error(87);
            return core::ptr::null_mut();
        }
        // MEM_RESET (0x80000) / MEM_RESET_UNDO (0x1000000)
        if (alloc_type & (MEM_COMMIT | MEM_RESERVE)) == 0 {
            if (alloc_type & 0x0008_0000) != 0 && !addr.is_null() {
                // MEM_RESET: el contenido deja de importar; devolver las paginas al kernel.
                let pa = (addr as usize) & !0xFFF;
                let ps = (((addr as usize) - pa) + size + 0xFFF) & !0xFFF;
                let _ = madvise(pa as *mut c_void, ps, MADV_FREE);
                return addr;
            }
            if (alloc_type & 0x0100_0000) != 0 && !addr.is_null() {
                return addr;
            }
            set_last_error(87);
            return core::ptr::null_mut();
        }

        let pflags = protect & 0xFF;
        let want_commit = (alloc_type & MEM_COMMIT) != 0;
        let want_reserve = (alloc_type & MEM_RESERVE) != 0;
        let prot = if !want_commit || pflags == PAGE_NOACCESS || (protect & PAGE_GUARD) != 0 {
            PROT_NONE
        } else if pflags == PAGE_READONLY {
            PROT_READ
        } else if pflags == PAGE_EXECUTE || pflags == PAGE_EXECUTE_READ {
            PROT_READ | PROT_EXEC
        } else if pflags == PAGE_EXECUTE_READWRITE || pflags == PAGE_EXECUTE_WRITECOPY {
            PROT_READ | PROT_WRITE | PROT_EXEC
        } else {
            PROT_READ | PROT_WRITE
        };

        // Si addr != NULL y solo pide MEM_COMMIT (sin MEM_RESERVE), commitear páginas existentes con mprotect
        if !addr.is_null() && !want_reserve && want_commit {
            let page_addr = (addr as usize) & !0xFFF;
            let page_sz = (((addr as usize) - page_addr) + size + 0xFFF) & !0xFFF;
            if mprotect(page_addr as *mut c_void, page_sz, prot) == 0 {
                return page_addr as *mut c_void;
            }
            let p = mmap(
                page_addr as *mut c_void,
                page_sz,
                prot,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            );
            if !is_mmap_error(p) && (p as usize) == page_addr {
                return p;
            }
            if !is_mmap_error(p) {
                let _ = munmap(p, page_sz);
            }
            set_last_error(487); // ERROR_INVALID_ADDRESS
            return core::ptr::null_mut();
        }

        // Si addr != NULL y pide MEM_RESERVE, usar MAP_FIXED_NOREPLACE para NUNCA pisar mapeos existentes
        if !addr.is_null() {
            let req_addr = (addr as usize) & !0xFFF;
            let aligned_sz = (((addr as usize) - req_addr) + size + 0xFFF) & !0xFFF;
            let p = mmap(
                req_addr as *mut c_void,
                aligned_sz,
                prot,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            );
            if is_mmap_error(p) || (p as usize) != req_addr {
                if !is_mmap_error(p) {
                    let _ = munmap(p, aligned_sz);
                }
                set_last_error(487); // ERROR_INVALID_ADDRESS
                return core::ptr::null_mut();
            }
            valloc_record(req_addr, aligned_sz, protect);
            return p;
        }

        // addr == NULL: garantizar alineación de 64 KB (dwAllocationGranularity = 0x10000 en Windows)
        let aligned_sz = (size + 0xFFF) & !0xFFF;
        let over_sz = aligned_sz + 0x10000;
        let raw = mmap(
            core::ptr::null_mut(),
            over_sz,
            prot,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if is_mmap_error(raw) {
            set_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
            return core::ptr::null_mut();
        }
        let raw_addr = raw as usize;
        let aligned_addr = (raw_addr + 0xFFFF) & !0xFFFF;
        let prefix = aligned_addr - raw_addr;
        if prefix > 0 {
            let _ = munmap(raw_addr as *mut c_void, prefix);
        }
        let suffix = over_sz - prefix - aligned_sz;
        if suffix > 0 {
            let _ = munmap((aligned_addr + aligned_sz) as *mut c_void, suffix);
        }
        valloc_record(aligned_addr, aligned_sz, protect);
        aligned_addr as *mut c_void
    }
}

/// `VirtualFree` → munmap (MEM_RELEASE) o mprotect(PROT_NONE) (MEM_DECOMMIT)
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_virtual_free(
    addr: *mut c_void,
    size: usize,
    free_type: u32,
) -> i32 {
    unsafe {
        if addr.is_null() {
            set_last_error(87);
            return 0;
        }
        if (free_type & MEM_RELEASE) != 0 {
            let (base, len) = if let Some(vr) = valloc_remove(addr as usize) {
                (vr.base, if size == 0 { vr.size } else { size })
            } else {
                (addr as usize & !0xFFF, if size == 0 { 0x10000 } else { (size + 0xFFF) & !0xFFF })
            };
            if munmap(base as *mut c_void, len) == 0 {
                1
            } else {
                set_last_error(87);
                0
            }
        } else if (free_type & MEM_DECOMMIT) != 0 {
            let (page_addr, page_sz) = if size > 0 {
                let pa = (addr as usize) & !0xFFF;
                (pa, ((addr as usize - pa) + size + 0xFFF) & !0xFFF)
            } else if let Some(vr) = valloc_find(addr as usize) {
                // Windows: dwSize == 0 decommite toda la region desde su base.
                (vr.base, vr.size)
            } else {
                (0, 0)
            };
            if page_sz > 0 {
                let _ = mprotect(page_addr as *mut c_void, page_sz, PROT_NONE);
                // Devolver de verdad las paginas fisicas y garantizar que un recommit
                // posterior vea memoria en cero (semantica de Windows). Sin esto la memoria
                // decomiteada seguia residente y reaparecia con datos viejos.
                let _ = madvise(page_addr as *mut c_void, page_sz, MADV_DONTNEED);
            }
            1
        } else {
            set_last_error(87);
            0
        }
    }
}

/// `GlobalAlloc` — heap de proceso (malloc), opcionalmente zero-init.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_global_alloc(flags: u32, size: usize) -> ColeHandle {
    unsafe {
        let p = if (flags & GMEM_ZEROINIT) != 0 {
            calloc(1, size.max(1))
        } else {
            malloc(size.max(1))
        };
        if p.is_null() {
            set_last_error(8);
        }
        p as ColeHandle
    }
}

/// `GlobalFree`
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_global_free(h: ColeHandle) -> ColeHandle {
    if unsafe { cole_free_checked("GlobalFree/LocalFree", h as *mut c_void) } {
        unsafe { free(h as *mut c_void) };
    }
    core::ptr::null_mut()
}

/// `LocalFree` — mismo backend que GlobalFree
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_k32_local_free(h: ColeHandle) -> ColeHandle {
    unsafe { gnu_k32_global_free(h) }
}


// =============================================================================
// ntdll / Cole* — conversiones Rtl* y puente Nt* → Cole*
// (tokens omitidos a propósito)
// =============================================================================

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_INVALID_PARAMETER: i32 = -1073741811; // 0xC000000D
pub const STATUS_BUFFER_TOO_SMALL: i32 = -1073741789; // 0xC0000023
pub const STATUS_OBJECT_NAME_INVALID: i32 = -1073741773; // 0xC0000033
pub const STATUS_NOT_IMPLEMENTED: i32 = -1073741822;
pub const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
pub const STATUS_INVALID_INFO_CLASS: i32 = -1073741821; // 0xC0000003
pub const STATUS_ACCESS_DENIED: i32 = -1073741790; // 0xC0000022

/// `RtlFindLeastSignificantBit` — índice del bit menos significativo (0..31), o 0xFFFFFFFF si value==0.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_find_least_significant_bit(value: u32) -> u32 {
    if value == 0 {
        0xFFFFFFFFu32
    } else {
        value.trailing_zeros()
    }
}

/// `RtlNtStatusToDosError` — NTSTATUS → Win32 error code (subconjunto útil).
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_nt_status_to_dos_error(status: i32) -> u32 {
    if status >= 0 {
        return 0;
    }
    let u = status as u32;
    match u {
        0xC0000001 => 1,    // ERROR_INVALID_FUNCTION
        0xC0000005 => 998,  // ERROR_NOACCESS
        0xC0000008 => 6,    // ERROR_INVALID_HANDLE
        0xC000000D => 87,   // ERROR_INVALID_PARAMETER
        0xC0000010 => 1,    // ERROR_INVALID_FUNCTION
        0xC0000022 => 5,    // ERROR_ACCESS_DENIED
        0xC0000023 => 122,  // ERROR_INSUFFICIENT_BUFFER
        0xC0000033 => 123,  // ERROR_INVALID_NAME
        0xC0000034 => 2,    // ERROR_FILE_NOT_FOUND
        0xC0000035 => 183,  // ERROR_ALREADY_EXISTS
        0xC000003A => 3,    // ERROR_PATH_NOT_FOUND
        0xC0000043 => 32,   // ERROR_SHARING_VIOLATION
        0xC000007B => 193,  // ERROR_BAD_EXE_FORMAT
        0xC00000BB => 50,   // ERROR_NOT_SUPPORTED
        0xC0000120 => 995,  // ERROR_OPERATION_ABORTED
        0xC0000135 => 126,  // ERROR_MOD_NOT_FOUND
        _ => {
            // HRESULT-style facility: muchos NTSTATUS usan el byte bajo
            let dos = u & 0xFFFF;
            if dos != 0 {
                dos
            } else {
                1
            }
        }
    }
}

/// `RtlDosToGlibcError` — Win32 error → errno glibc aproximado.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_dos_to_glibc_error(dos: u32) -> i32 {
    match dos {
        0 => 0,
        2 | 3 => 2,   // ENOENT
        5 => 13,      // EACCES
        6 => 9,       // EBADF
        8 => 12,      // ENOMEM
        17 => 17,     // EEXIST
        32 => 11,     // EAGAIN
        87 => 22,     // EINVAL
        122 => 75,    // EOVERFLOW / ENOBUFS-ish
        183 => 17,    // EEXIST
        _ => 22,      // EINVAL
    }
}

/// UNICODE_STRING layout Windows.
#[repr(C)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

/// `RtlNtPathNameToUnixPathName` — `\??\C:\foo` / `C:\foo` → `/foo` o ruta Unix en buffer UTF-8.
/// Devuelve longitud de bytes escritos (sin NUL) o 0 si falla.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_nt_path_to_unix(
    nt_utf16: *const u16,
    nt_chars: usize,
    out: *mut u8,
    out_max: usize,
) -> usize {
    unsafe {
        if nt_utf16.is_null() || out.is_null() || out_max == 0 {
            return 0;
        }
        // Saltar prefijos NT: \??\  \\?\  \DosDevices\
        let mut start = 0usize;
        if nt_chars >= 4 {
            let a = *nt_utf16.add(0);
            let b = *nt_utf16.add(1);
            let c = *nt_utf16.add(2);
            let d = *nt_utf16.add(3);
            if a == b'\\' as u16 && b == b'?' as u16 && c == b'?' as u16 && d == b'\\' as u16 {
                start = 4;
            } else if a == b'\\' as u16 && b == b'\\' as u16 && c == b'?' as u16 && d == b'\\' as u16
            {
                start = 4;
            }
        }
        // C:  →  omitir letra de drive
        if start + 1 < nt_chars {
            let L = *nt_utf16.add(start);
            let col = *nt_utf16.add(start + 1);
            if col == b':' as u16
                && ((L >= b'A' as u16 && L <= b'Z' as u16) || (L >= b'a' as u16 && L <= b'z' as u16))
            {
                start += 2;
                if start < nt_chars && *nt_utf16.add(start) == b'\\' as u16 {
                    // mantener como raíz /
                }
            }
        }
        // Escribir empezando por / si la ruta NT era absoluta
        let mut o = 0usize;
        if start < nt_chars {
            let first = *nt_utf16.add(start);
            if first == b'\\' as u16 || first == b'/' as u16 {
                if o + 1 < out_max {
                    *out.add(o) = b'/';
                    o += 1;
                }
                start += 1;
            }
        }
        while start < nt_chars && o + 1 < out_max {
            let w = *nt_utf16.add(start);
            if w == 0 {
                break;
            }
            let b = if w == b'\\' as u16 {
                b'/'
            } else if w < 128 {
                w as u8
            } else {
                b'?'
            };
            *out.add(o) = b;
            o += 1;
            start += 1;
        }
        *out.add(o) = 0;
        o
    }
}

/// `RtlDosPathNameToNtPathName_U` — DOS path UTF-16 → UNICODE_STRING estilo `\??\C:\...`
/// Implementación: normaliza a forma `\??\` + path; buffer debe vivir en `nt_name->Buffer`
/// o usamos un scratch estático (no reentrante) si Buffer es null.
static NT_PATH_SCRATCH: SyncCell<[u16; 520]> = SyncCell::new([0u16; 520]);

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_dos_path_name_to_nt_path_name_u(
    dos_path: *const u16,
    nt_name: *mut UnicodeString,
    part_name: *mut *mut u16,
    _relative_name: *mut c_void,
) -> i32 {
    unsafe {
        if dos_path.is_null() || nt_name.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        let scratch = &mut *NT_PATH_SCRATCH.get();
        let mut o = 0usize;
        // Prefijo \??\
        for &c in [b'\\' as u16, b'?' as u16, b'?' as u16, b'\\' as u16].iter() {
            scratch[o] = c;
            o += 1;
        }
        let mut i = 0usize;
        while i < 500 {
            let w = *dos_path.add(i);
            if w == 0 {
                break;
            }
            scratch[o] = if w == b'/' as u16 { b'\\' as u16 } else { w };
            o += 1;
            i += 1;
        }
        scratch[o] = 0;
        let byte_len = (o * 2) as u16;
        (*nt_name).length = byte_len;
        (*nt_name).maximum_length = byte_len + 2;
        (*nt_name).buffer = scratch.as_mut_ptr();
        if !part_name.is_null() {
            // última componente
            let mut last = 0usize;
            for j in 0..o {
                if scratch[j] == b'\\' as u16 {
                    last = j + 1;
                }
            }
            *part_name = scratch.as_mut_ptr().add(last);
        }
        STATUS_SUCCESS
    }
}

/// CONTEXT x64 Windows completo (0x4D0 = 1232 bytes, alineado a 16 bytes).
#[repr(C, align(16))]
#[derive(Copy, Clone)]
pub struct ContextX64 {
    pub p1: u64,
    pub p2: u64,
    pub p3: u64,
    pub p4: u64,
    pub p5: u64,
    pub p6: u64,
    pub context_flags: u32,
    pub mx_csr: u32,
    pub seg_cs: u16,
    pub seg_ds: u16,
    pub seg_es: u16,
    pub seg_fs: u16,
    pub seg_gs: u16,
    pub seg_ss: u16,
    pub eflags: u32,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub flt_header: [u8; 0xA0],
    pub xmm: [[u64; 2]; 16],
    pub reserved_and_vec: [u8; 0x230],
}

/// `RtlCaptureContext` — captura el CONTEXT exacto del llamador (`rip = [rsp]`, `rsp = rsp + 8`, GP + XMM0..15).
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_capture_context(ctx: *mut ContextX64) {
    core::arch::naked_asm!(
        "test rcx, rcx",
        "jz 2f",
        "mov [rcx + 0x78], rax",
        "pushfq",
        "pop rax",
        "mov dword ptr [rcx + 0x44], eax",
        "mov dword ptr [rcx + 0x30], 0x10000F",
        "stmxcsr dword ptr [rcx + 0x34]",
        "mov [rcx + 0x80], rcx",
        "mov [rcx + 0x88], rdx",
        "mov [rcx + 0x90], rbx",
        "lea rax, [rsp + 8]",
        "mov [rcx + 0x98], rax",
        "mov [rcx + 0xA0], rbp",
        "mov [rcx + 0xA8], rsi",
        "mov [rcx + 0xB0], rdi",
        "mov [rcx + 0xB8], r8",
        "mov [rcx + 0xC0], r9",
        "mov [rcx + 0xC8], r10",
        "mov [rcx + 0xD0], r11",
        "mov [rcx + 0xD8], r12",
        "mov [rcx + 0xE0], r13",
        "mov [rcx + 0xE8], r14",
        "mov [rcx + 0xF0], r15",
        "mov rax, [rsp]",
        "mov [rcx + 0xF8], rax",
        // Guardar estado x87 + MXCSR + XMM0..15 en FltSave ([rcx + 0x100..0x300])
        // para que fxrstor [ctx + 0x100] (CoreCLR SEH/restore) nunca dispare #GP.
        "test cl, 0xF",
        "jnz 3f",
        "fxsave [rcx + 0x100]",
        "jmp 4f",
        "3:",
        "mov qword ptr [rcx + 0x100], 0",
        "mov qword ptr [rcx + 0x108], 0",
        "mov qword ptr [rcx + 0x110], 0",
        "mov qword ptr [rcx + 0x118], 0",
        "mov word ptr [rcx + 0x100], 0x027F",
        "stmxcsr dword ptr [rcx + 0x118]",
        "mov dword ptr [rcx + 0x11C], 0xFFFF",
        "movups [rcx + 0x1A0], xmm0",
        "movups [rcx + 0x1B0], xmm1",
        "movups [rcx + 0x1C0], xmm2",
        "movups [rcx + 0x1D0], xmm3",
        "movups [rcx + 0x1E0], xmm4",
        "movups [rcx + 0x1F0], xmm5",
        "movups [rcx + 0x200], xmm6",
        "movups [rcx + 0x210], xmm7",
        "movups [rcx + 0x220], xmm8",
        "movups [rcx + 0x230], xmm9",
        "movups [rcx + 0x240], xmm10",
        "movups [rcx + 0x250], xmm11",
        "movups [rcx + 0x260], xmm12",
        "movups [rcx + 0x270], xmm13",
        "movups [rcx + 0x280], xmm14",
        "movups [rcx + 0x290], xmm15",
        "4:",
        "mov rax, [rcx + 0x78]",
        "2:",
        "ret",
    );
}

/// `RtlRestoreContext` — restaura todos los registros GP + XMM0..15 + RSP y salta a `ctx->rip`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_restore_context(
    ctx: *const ContextX64,
    _exception_record: *const c_void,
) -> ! {
    core::arch::naked_asm!(
        "ldmxcsr dword ptr [rcx + 0x34]",
        "movups xmm0,  [rcx + 0x1A0]",
        "movups xmm1,  [rcx + 0x1B0]",
        "movups xmm2,  [rcx + 0x1C0]",
        "movups xmm3,  [rcx + 0x1D0]",
        "movups xmm4,  [rcx + 0x1E0]",
        "movups xmm5,  [rcx + 0x1F0]",
        "movups xmm6,  [rcx + 0x200]",
        "movups xmm7,  [rcx + 0x210]",
        "movups xmm8,  [rcx + 0x220]",
        "movups xmm9,  [rcx + 0x230]",
        "movups xmm10, [rcx + 0x240]",
        "movups xmm11, [rcx + 0x250]",
        "movups xmm12, [rcx + 0x260]",
        "movups xmm13, [rcx + 0x270]",
        "movups xmm14, [rcx + 0x280]",
        "movups xmm15, [rcx + 0x290]",
        "mov rax, [rcx + 0x78]",
        "mov rdx, [rcx + 0x88]",
        "mov rbx, [rcx + 0x90]",
        "mov rbp, [rcx + 0xA0]",
        "mov rsi, [rcx + 0xA8]",
        "mov rdi, [rcx + 0xB0]",
        "mov r8,  [rcx + 0xB8]",
        "mov r9,  [rcx + 0xC0]",
        "mov r10, [rcx + 0xC8]",
        "mov r11, [rcx + 0xD0]",
        "mov r12, [rcx + 0xD8]",
        "mov r13, [rcx + 0xE0]",
        "mov r14, [rcx + 0xE8]",
        "mov r15, [rcx + 0xF0]",
        "mov rsp, [rcx + 0x98]",
        "push qword ptr [rcx + 0xF8]",
        "mov rcx, [rcx + 0x80]",
        "ret",
    );
}

/// `RtlLookupFunctionEntry` — busca RUNTIME_FUNCTION en .pdata de módulos PE reales del LDR.
#[repr(C)]
#[derive(Copy, Clone)]
struct RuntimeFunction {
    begin_rva: u32,
    end_rva: u32,
    unwind_rva: u32,
}

unsafe fn pe_exception_table(base: usize) -> Option<(*const RuntimeFunction, usize, usize)> {
    unsafe {
        if !is_valid_user_ptr(base)
            || base == crate::pe_loader::VIRTUAL_COLESYS_BASE
            || base == crate::pe_loader::VIRTUAL_COLEUI_BASE
            || base == crate::pe_loader::VIRTUAL_COLEGL_BASE
        {
            return None;
        }
        let dos = base as *const u8;
        if core::ptr::read_unaligned(dos as *const u16) != 0x5A4D {
            return None;
        }
        let e_lfanew = core::ptr::read_unaligned(dos.add(0x3C) as *const u32) as usize;
        if e_lfanew == 0 || e_lfanew > 0x1000 {
            return None;
        }
        let nt = base + e_lfanew;
        if core::ptr::read_unaligned(nt as *const u32) != 0x0000_4550 {
            return None;
        }
        let opt = nt + 0x18;
        let magic = core::ptr::read_unaligned(opt as *const u16);
        if magic != 0x20b {
            return None;
        }
        let size_of_image = core::ptr::read_unaligned((opt + 56) as *const u32) as usize;
        let dir = opt + 0x70 + 3 * 8;
        let rva = core::ptr::read_unaligned(dir as *const u32) as usize;
        let size = core::ptr::read_unaligned((dir + 4) as *const u32) as usize;
        if rva == 0 || size < 12 || rva + size > size_of_image {
            return None;
        }
        let ptr = (base + rva) as *const RuntimeFunction;
        let count = size / core::mem::size_of::<RuntimeFunction>();
        Some((ptr, count, size_of_image))
    }
}

unsafe fn find_runtime_function(base: usize, control_pc: u64) -> Option<*mut RuntimeFunction> {
    unsafe {
        let (table, count, size_of_image) = pe_exception_table(base)?;
        if control_pc < base as u64 || control_pc >= (base + size_of_image) as u64 {
            return None;
        }
        let pc_rva = (control_pc - base as u64) as u32;
        let mut lo = 0isize;
        let mut hi = count as isize - 1;
        while lo <= hi {
            let mid = (lo + hi) / 2;
            let rf = table.add(mid as usize);
            let b = (*rf).begin_rva;
            let e = (*rf).end_rva;
            if pc_rva < b {
                hi = mid - 1;
            } else if pc_rva >= e {
                lo = mid + 1;
            } else {
                // Si el bit bajo de unwind_rva es 1, es una referencia indirecta a otra RUNTIME_FUNCTION
                if ((*rf).unwind_rva & 1) != 0 {
                    let ind_rva = ((*rf).unwind_rva & !1) as usize;
                    if ind_rva + 12 <= size_of_image {
                        return Some((base + ind_rva) as *mut RuntimeFunction);
                    }
                }
                return Some(rf as *mut RuntimeFunction);
            }
        }
        None
    }
}

