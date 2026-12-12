//! Extensiones UCRT, MSVCRT, MSVCP140/100, SEH/C++ Exceptions y compatibilidad CPython 3.12 / Ren'Py / SDL2.

use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use cole_sys::log::{cole_log, cole_log_hex};
use cole_sys::posix::*;
use cole_sys::types::*;
use cole_sys::unwind::{
    gnu_rtl_capture_context, gnu_rtl_lookup_function_entry,
    gnu_rtl_restore_context, gnu_rtl_virtual_unwind,
};
use crate::nt_hooks::{gnu_k32_get_module_handle_a, gnu_k32_get_tick_count64};

pub type CTimeSpec = cole_sys::futex::Timespec;

pub static CRT_FMODE: SyncCell<i32> = SyncCell::new(0x8000); // _O_BINARY
pub static CRT_COMMODE: SyncCell<i32> = SyncCell::new(0);
pub static CRT_NEW_MODE: AtomicI32 = AtomicI32::new(0);

static ATEXIT_FUNCS: SyncCell<[Option<cole_sys::cole_cdecl_ty!(unsafe fn())>; 64]> = SyncCell::new([None; 64]);
static ATEXIT_COUNT: SyncCell<usize> = SyncCell::new(0);
static RAND_S_STATE: AtomicU64 = AtomicU64::new(0x853C_49E6_748F_EA9B);

#[inline(always)]
unsafe fn libc_fopen(path: *const u8, mode: *const u8) -> *mut c_void { fopen(path, mode) }
#[inline(always)]
unsafe fn libc_fdopen(fd: i32, mode: *const u8) -> *mut c_void { fdopen(fd, mode) }
#[inline(always)]
unsafe fn libc_fclose(stream: *mut c_void) -> i32 { fclose(stream) }
#[inline(always)]
unsafe fn libc_fread(ptr: *mut c_void, size: usize, nmemb: usize, stream: *mut c_void) -> usize { fread(ptr, size, nmemb, stream) }
#[inline(always)]
unsafe fn libc_fwrite(ptr: *const c_void, size: usize, nmemb: usize, stream: *mut c_void) -> usize { fwrite(ptr, size, nmemb, stream) }
#[inline(always)]
unsafe fn libc_fgetc(stream: *mut c_void) -> i32 { fgetc(stream) }
#[inline(always)]
unsafe fn libc_fputc(c: i32, stream: *mut c_void) -> i32 { fputc(c, stream) }
#[inline(always)]
unsafe fn libc_fputs(s: *const u8, stream: *mut c_void) -> i32 { fputs(s, stream) }
#[inline(always)]
unsafe fn libc_ungetc(c: i32, stream: *mut c_void) -> i32 { ungetc(c, stream) }
#[inline(always)]
unsafe fn libc_ftello64(stream: *mut c_void) -> i64 { ftello64(stream) }
#[inline(always)]
unsafe fn libc_fseeko64(stream: *mut c_void, offset: i64, whence: i32) -> i32 { fseeko64(stream, offset, whence) }
#[inline(always)]
unsafe fn libc_fileno(stream: *mut c_void) -> i32 { fileno(stream) }
#[inline(always)]
unsafe fn libc_lseek64(fd: i32, offset: i64, whence: i32) -> i64 { lseek64(fd, offset, whence) }
#[inline(always)]
unsafe fn libc_unlink(path: *const u8) -> i32 { unlink(path) }
#[inline(always)]
unsafe fn libc_getenv(name: *const u8) -> *mut u8 { getenv(name) }
#[inline(always)]
unsafe fn libc_strerror(errnum: i32) -> *const u8 { strerror(errnum) }
#[inline(always)]
unsafe fn libc_strftime(s: *mut u8, max: usize, format: *const u8, tm: *const c_void) -> usize {
    strftime(s, max, format, tm as *const Tm)
}
unsafe extern "C" {
    #[link_name = "posix_memalign"]
    fn host_libc_posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> i32;
    #[link_name = "malloc_usable_size"]
    fn host_libc_malloc_usable_size(ptr: *mut c_void) -> usize;
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_msize(ptr: *mut c_void) -> usize {
    if ptr.is_null() { 0 } else { host_libc_malloc_usable_size(ptr) }
}
}

#[inline(always)]
unsafe fn libc_posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> i32 {
    host_libc_posix_memalign(memptr, alignment, size)
}
#[inline(always)]
unsafe fn libc_strtoul(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> u64 { strtoul(nptr, endptr, base) }
#[inline(always)]
unsafe fn libc_strtoull(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> u64 { strtoull(nptr, endptr, base) }
#[inline(always)]
unsafe fn libc_strtol(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> i64 { strtol(nptr, endptr, base) }
#[inline(always)]
unsafe fn libc_strtoll(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> i64 { strtoll(nptr, endptr, base) }
#[inline(always)]
fn libm_powf(x: f32, y: f32) -> f32 { cole_sys::math::powf(x, y) }
#[inline(always)]
fn libm_cosf(x: f32) -> f32 { cole_sys::math::cosf(x) }
#[inline(always)]
fn libm_sinf(x: f32) -> f32 { cole_sys::math::sinf(x) }
#[inline(always)]
fn libm_sqrtf(x: f32) -> f32 { cole_sys::math::sqrtf(x) }

pub unsafe fn utf16_z_to_utf8(src: *const u16, out: &mut [u8]) -> usize {
    if src.is_null() || out.is_empty() {
        if !out.is_empty() { out[0] = 0; }
        return 0;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    while i < 4096 && o + 4 < out.len() {
        let w = *src.add(i);
        if w == 0 { break; }
        i += 1;
        if w < 0x80 {
            out[o] = w as u8;
            o += 1;
        } else if w < 0x800 {
            out[o] = 0xC0 | ((w >> 6) as u8);
            out[o + 1] = 0x80 | ((w & 0x3F) as u8);
            o += 2;
        } else {
            out[o] = 0xE0 | ((w >> 12) as u8);
            out[o + 1] = 0x80 | (((w >> 6) & 0x3F) as u8);
            out[o + 2] = 0x80 | ((w & 0x3F) as u8);
            o += 3;
        }
    }
    out[o] = 0;
    o
}


cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_p_environ() -> *mut *mut *mut u8 {
    (&mut cole_sys::vtable::shared_runtime().crt_environ as *mut *mut *mut u8)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_p_argc() -> *mut i32 {
    (&mut cole_sys::vtable::shared_runtime().crt_argc as *mut i32)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_p_argv() -> *mut *mut *mut u8 {
    (&mut cole_sys::vtable::shared_runtime().crt_argv as *mut *mut *mut u8)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_p_commode() -> *mut i32 {
    CRT_COMMODE.get()
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_p_fmode() -> *mut i32 {
    CRT_FMODE.get()
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_set_new_mode(new_mode: i32) -> i32 {
    CRT_NEW_MODE.swap(new_mode, Ordering::Relaxed)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_configthreadlocale(_flag: i32) -> i32 {
    -1
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_setusermatherr(_pf: ColePtr) {}
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CScopeRecord {
    begin_address: u32,
    end_address: u32,
    handler_address: u32,
    jump_target: u32,
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_c_specific_handler(
    exception_record: *mut crate::nt_hooks::cole_console::ExceptionRecord,
    establisher_frame: u64,
    context_record: *mut ContextX64,
    dispatcher_context: *mut crate::nt_hooks::cole_console::DispatcherContext,
) -> i32 {
    unsafe {
        if exception_record.is_null() || dispatcher_context.is_null() {
            return 1; // ExceptionContinueSearch
        }
        let handler_data = (*dispatcher_context).HandlerData as *const u32;
        if handler_data.is_null() || !is_valid_user_ptr(handler_data as usize) {
            return 1;
        }
        let image_base = (*dispatcher_context).ImageBase;
        let control_rva = ((*dispatcher_context).ControlPc.wrapping_sub(image_base)) as u32;
        let count = (*handler_data).min(1024) as usize;
        let records = handler_data.add(1) as *const CScopeRecord;
        let start_idx = ((*dispatcher_context).ScopeIndex as usize).min(count);

        if ((*exception_record).flags & 0x6) == 0 {
            // Pasada 1: búsqueda de manejador __except
            let mut ep = crate::nt_hooks::cole_console::ExceptionPointers {
                record: exception_record,
                context: context_record as *mut c_void,
            };
            for i in start_idx..count {
                let rec = *records.add(i);
                if control_rva >= rec.begin_address
                    && control_rva < rec.end_address
                    && rec.jump_target != 0
                {
                    let filter_res: i32 = if rec.handler_address == 1 {
                        1 // EXCEPTION_EXECUTE_HANDLER
                    } else {
                        let filter_va = (image_base + rec.handler_address as u64) as usize;
                        if is_valid_user_ptr(filter_va) {
                            type FilterFn = cole_sys::cole_cdecl_ty!(unsafe fn(
                                *mut crate::nt_hooks::cole_console::ExceptionPointers,
                                u64,
                            ) -> i32);
                            let f: FilterFn = core::mem::transmute(filter_va);
                            f(&mut ep, establisher_frame)
                        } else {
                            0
                        }
                    };
                    if filter_res < 0 {
                        return 0; // ExceptionContinueExecution
                    }
                    if filter_res > 0 {
                        let target_va = (image_base + rec.jump_target as u64) as *mut c_void;
                        (*dispatcher_context).ScopeIndex = (i + 1) as u32;
                        crate::nt_hooks::cole_console::RtlUnwindEx(
                            establisher_frame as *mut c_void,
                            target_va,
                            exception_record,
                            (*exception_record).code as usize as *mut c_void,
                            context_record as *mut ContextX64,
                            (*dispatcher_context).HistoryTable,
                        );
                    }
                }
            }
        } else {
            // Pasada 2: desenrollado y ejecución de bloques __finally (jump_target == 0)
            let target_rva = ((*dispatcher_context).TargetIp.wrapping_sub(image_base)) as u32;
            for i in start_idx..count {
                let rec = *records.add(i);
                if control_rva >= rec.begin_address && control_rva < rec.end_address {
                    if rec.jump_target == 0 {
                        if ((*exception_record).flags & 4) != 0
                            && target_rva >= rec.begin_address
                            && target_rva < rec.end_address
                        {
                            break;
                        }
                        let term_va = (image_base + rec.handler_address as u64) as usize;
                        if is_valid_user_ptr(term_va) {
                            type TermFn = cole_sys::cole_cdecl_ty!(unsafe fn(u8, u64));
                            let tf: TermFn = core::mem::transmute(term_va);
                            tf(1, establisher_frame);
                        }
                    } else if rec.jump_target == target_rva {
                        break;
                    }
                }
            }
        }
        1 // ExceptionContinueSearch
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_set_app_type(_app_type: i32) {}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_configure_narrow_argv(_mode: i32) -> i32 {
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_initialize_narrow_environment() -> i32 {
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_set_invalid_parameter_handler(handler: ColePtr) -> ColePtr {
    handler
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_signal(_sig: i32, handler: ColePtr) -> ColePtr {
    handler
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_crt_atexit(func: Option<cole_sys::cole_cdecl_ty!(unsafe fn())>) -> i32 {
    unsafe {
        if let Some(f) = func {
            let cnt = *ATEXIT_COUNT.get();
            if cnt < 64 {
                (&mut *ATEXIT_FUNCS.get())[cnt] = Some(f);
                *ATEXIT_COUNT.get() = cnt + 1;
            }
        }
        0
    }
}
}

/// Estructura mínima compatible con `_onexit_table_t` del UCRT.
/// Layout: { _first, _last, _end } (3 punteros).
#[repr(C)]
pub struct OnExitTable {
    first: *mut usize,
    last: *mut usize,
    end: *mut usize,
}

/// Tabla estática de respaldo cuando el CRT no aporta su propia tabla.
static ONEXIT_STORAGE: SyncCell<[usize; 64]> = SyncCell::new([0; 64]);
static ONEXIT_USED: SyncCell<usize> = SyncCell::new(0);

// `_initialize_onexit_table` — deja la tabla vacía y lista.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_initialize_onexit_table(table: *mut OnExitTable) -> i32 {
    unsafe {
        if table.is_null() {
            return -1;
        }
        let storage = ONEXIT_STORAGE.get() as *mut usize;
        (*table).first = storage;
        (*table).last = storage;
        (*table).end = storage.add(64);
        *ONEXIT_USED.get() = 0;
        0
    }
}
}

// `_register_onexit_function` — registra un callback de salida.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_register_onexit_function(
    table: *mut OnExitTable,
    func: Option<cole_sys::cole_cdecl_ty!(unsafe fn())>,
) -> i32 {
    unsafe {
        if table.is_null() || func.is_none() {
            return -1;
        }
        let f = func.unwrap();
        // Preferir la tabla que nos pasan; si está llena o inválida, usar la global de atexit
        if !(*table).last.is_null()
            && !(*table).end.is_null()
            && ((*table).last as usize) < ((*table).end as usize)
        {
            *(*table).last = f as usize;
            (*table).last = (*table).last.add(1);
            return 0;
        }
        // Fallback a la tabla global
        let cnt = *ATEXIT_COUNT.get();
        if cnt < 64 {
            (&mut *ATEXIT_FUNCS.get())[cnt] = Some(f);
            *ATEXIT_COUNT.get() = cnt + 1;
            0
        } else {
            -1
        }
    }
}
}

// `_execute_onexit_table` — ejecuta los callbacks en orden LIFO y vacía la tabla.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_execute_onexit_table(table: *mut OnExitTable) -> i32 {
    unsafe {
        if table.is_null() {
            return -1;
        }
        // Ejecutar desde last-1 hasta first (LIFO)
        let mut cur = (*table).last;
        let first = (*table).first;
        while !cur.is_null() && (cur as usize) > (first as usize) {
            cur = cur.sub(1);
            let addr = *cur;
            if addr != 0 {
                let f: cole_sys::cole_cdecl_ty!(unsafe fn()) = core::mem::transmute(addr);
                f();
            }
            *cur = 0;
        }
        (*table).last = first;
        0
    }
}
}

unsafe fn run_atexit_handlers() {
    unsafe {
        let mut cnt = *ATEXIT_COUNT.get();
        while cnt > 0 {
            cnt -= 1;
            if let Some(f) = (&mut *ATEXIT_FUNCS.get())[cnt].take() {
                f();
            }
        }
        *ATEXIT_COUNT.get() = 0;
        let _ = fflush(core::ptr::null_mut());
    }
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_cexit() {
    unsafe {
        run_atexit_handlers();
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_exit(status: i32) -> ! {
    unsafe {
        crate::nt_hooks::crash::report_exit("exit/ExitProcess", status as i64);
        crate::nt_hooks::cole_ipc::notify_process_exit(status as u32);
        run_atexit_handlers();
        exit(status)
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_quick_exit(status: i32) -> ! {
    unsafe {
        crate::nt_hooks::crash::report_exit("_exit/quick_exit", status as i64);
        crate::nt_hooks::cole_ipc::notify_process_exit(status as u32);
        let _ = fflush(core::ptr::null_mut());
        _exit(status)
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_abort() -> ! {
    unsafe {
        crate::nt_hooks::crash::report_exit("abort", 134);
        crate::nt_hooks::cole_ipc::notify_process_exit(134);
        abort()
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_initterm(
    first: *const Option<cole_sys::cole_cdecl_ty!(unsafe fn())>,
    last: *const Option<cole_sys::cole_cdecl_ty!(unsafe fn())>,
) {
    unsafe {
        let mut p = first;
        while (p as usize) < (last as usize) {
            if let Some(f) = *p {
                f();
            }
            p = p.add(1);
        }
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_initterm_e(
    first: *const Option<cole_sys::cole_cdecl_ty!(unsafe fn() -> i32)>,
    last: *const Option<cole_sys::cole_cdecl_ty!(unsafe fn() -> i32)>,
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_acrt_iob_func(ix: u32) -> *mut c_void {
    unsafe {
        match ix {
            0 => stdin_ptr(),
            1 => stdout_ptr(),
            2 => stderr_ptr(),
            _ => stdout_ptr(),
        }
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_setvbuf(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fflush(stream: *mut c_void) -> i32 {
    unsafe {
        if stream.is_null() {
            fflush(core::ptr::null_mut())
        } else {
            fflush(norm_c_stream(stream))
        }
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_puts(s: *const u8) -> i32 {
    unsafe {
        if s.is_null() {
            return -1;
        }
        let r = puts(s);
        let _ = fflush(core::ptr::null_mut());
        r
    }
}
}

// `__stdio_common_vfprintf(options, stream, format, locale, arglist)` de UCRT:
// En la ABI MS x64 (`win64`), `va_list` (`arglist`) es un simple puntero `*const usize`
// a los argumentos apilados en el shadow space del llamador (`printf` / `fprintf`).
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_stdio_common_vfprintf(
    options: u64,
    stream: *mut c_void,
    format: *const u8,
    locale: *mut c_void,
    arglist: *const usize,
) -> i32 {
    unsafe {
        if format.is_null() {
            return -1;
        }
        let target_stream = if stream.is_null() || (stream as usize) <= 2 {
            stdout_ptr()
        } else {
            stream
        };
        let (a0, a1, a2, a3, a4, a5) = if !arglist.is_null() && is_valid_user_ptr(arglist as usize) {
            (
                *arglist.add(0),
                *arglist.add(1),
                *arglist.add(2),
                *arglist.add(3),
                *arglist.add(4),
                *arglist.add(5),
            )
        } else {
            (0, 0, 0, 0, 0, 0)
        };
        let args = [a0 as u64, a1 as u64, a2 as u64, a3 as u64, a4 as u64, a5 as u64, 0, 0];
        let r = crate::base::cole_crt_stdio_common_vfprintf(options, target_stream, format, locale, args.as_ptr());
        let _ = fflush(target_stream);
        r
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_printf(
    fmt: *const u8,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> i32 {
    unsafe {
        if fmt.is_null() {
            return -1;
        }
        let args = [a1 as u64, a2 as u64, a3 as u64, a4 as u64, a5 as u64, 0, 0, 0];
        let r = crate::base::cole_crt_stdio_common_vfprintf(0, stdout_ptr(), fmt, core::ptr::null_mut(), args.as_ptr());
        let _ = fflush(core::ptr::null_mut());
        r
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_putchar(c: i32) -> i32 {
    unsafe {
        let r = putchar(c);
        let _ = fflush(core::ptr::null_mut());
        r
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_malloc(size: usize) -> *mut c_void {
    unsafe { malloc(size.max(1)) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_calloc(nmemb: usize, size: usize) -> *mut c_void {
    unsafe { calloc(nmemb.max(1), size.max(1)) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    unsafe { realloc(ptr, size.max(1)) }
}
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
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "x86")]
        core::arch::asm!("mov {}, ebp", out(reg) fp, options(nomem, nostack, preserves_flags));
        if fp != 0 && fp & 7 == 0 {
            *((fp + 8) as *const usize)
        } else {
            0
        }
    };
    cole_sys::log::cole_log("[free-guard] ", tag);
    cole_sys::log::cole_log_hex("[free-guard] ", "ptr  = ", a as u64);
    cole_sys::log::cole_log_hex("[free-guard] ", "ret  = ", ret as u64);
    false
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_free(ptr: *mut c_void) {
    if unsafe { cole_free_checked("gnu_ucrt_free", ptr) } {
        unsafe { free(ptr) }
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_memcpy(
    dest: *mut c_void,
    src: *const c_void,
    n: usize,
) -> *mut c_void {
    unsafe { memcpy(dest, src, n) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_memmove(
    dest: *mut c_void,
    src: *const c_void,
    n: usize,
) -> *mut c_void {
    unsafe { memmove(dest, src, n) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_memset(
    s: *mut c_void,
    c: i32,
    n: usize,
) -> *mut c_void {
    unsafe { memset(s, c, n) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_memcmp(
    s1: *const c_void,
    s2: *const c_void,
    n: usize,
) -> i32 {
    unsafe { memcmp(s1, s2, n) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strlen(s: *const u8) -> usize {
    unsafe { strlen(s as *const i8) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strcmp(s1: *const u8, s2: *const u8) -> i32 {
    unsafe { strcmp(s1, s2) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strncmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    unsafe { strncmp(s1, s2, n) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_register_frame_info(_begin: ColePtr, _ob: ColePtr) {}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_deregister_frame_info(_begin: ColePtr) -> ColePtr {
    core::ptr::null_mut()
}
}

// ============================================================================
// MSVCRT — solo lo que mapea de forma real a glibc / estado CRT propio
// ============================================================================

// `__getmainargs` — rellena argc/argv/env desde el estado CRT ya inicializado.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_getmainargs(
    argc: *mut i32,
    argv: *mut *mut *mut u8,
    env: *mut *mut *mut u8,
    _do_wildcard: i32,
    _start_info: *mut i32,
) -> i32 {
    unsafe {
        if !argc.is_null() {
            *argc = *(&mut cole_sys::vtable::shared_runtime().crt_argc as *mut i32);
        }
        if !argv.is_null() {
            *argv = *(&mut cole_sys::vtable::shared_runtime().crt_argv as *mut *mut *mut u8);
        }
        if !env.is_null() {
            *env = *(&mut cole_sys::vtable::shared_runtime().crt_environ as *mut *mut *mut u8);
        }
        0
    }
}
}

// `_errno` — puntero a almacenamiento thread-local simplificado (proceso).
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_errno() -> *mut i32 {
    
    unsafe { __errno_location() }
}
}

// `_amsg_exit` — mensaje de error fatal del CRT y salida (equivalente razonable).
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_amsg_exit(_rterrnum: i32) -> ! {
    unsafe { exit(255) }
}
}


// --- MSVCRT wide / util sobre UTF-16 (no wchar_t de glibc: en Linux es 32-bit) ---

// `_wcslwr` — minúsculas ASCII/Latin in-place en buffer UTF-16.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wcslwr(s: *mut u16) -> *mut u16 {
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
}

// `_wcsupr` — mayúsculas ASCII in-place.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wcsupr(s: *mut u16) -> *mut u16 {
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
}

#[inline]
fn utf16_lower(c: u16) -> u16 {
    if c >= b'A' as u16 && c <= b'Z' as u16 {
        c + 32
    } else {
        c
    }
}

// `_wcsicmp` — strcmp case-insensitive sobre UTF-16 (ASCII).
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wcsicmp(s1: *const u16, s2: *const u16) -> i32 {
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
}

// `_wcsnicmp`
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wcsnicmp(s1: *const u16, s2: *const u16, n: usize) -> i32 {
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
}

// `_wtol` — parseo decimal simple de UTF-16.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wtol(s: *const u16) -> i32 {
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
}

// `_ultoa`
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_ultoa(value: u32, buf: *mut u8, radix: i32) -> *mut u8 {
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
}

// `_vsnwprintf` — implementación mínima: no interpreta formato complejo;
// copia el formato literal si no hay '%', si no escribe cadena vacía y devuelve 0.
// (vswprintf de glibc usa wchar_t 32-bit; no es compatible con UTF-16 de Windows.)
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_vsnwprintf(
    buf: *mut u16,
    count: usize,
    fmt: *const u16,
    args: *mut u8,
) -> i32 {
    unsafe {
        crate::base::cole_crt_vsnwprintf(buf, count, fmt, args as *const u64)
    }
}
}

// `_tell` → lseek(fd, 0, SEEK_CUR)
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_tell(fd: i32) -> i64 {
    
    unsafe { lseek(fd, 0, 1) }
}
}

// `_setmode` — Linux no distingue text/binary en fds; devuelve el mode pedido.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_setmode(_fd: i32, mode: i32) -> i32 {
    mode
}
}

// `_open_osfhandle` — convierte ColeHandle o pseudo-handle a fd de Linux.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_open_osfhandle(osfhandle: isize, flags: i32) -> i32 {
    gnu_ucrt_open_osfhandle(osfhandle, flags)
}
}

// `_get_osfhandle` — devuelve handle compatible con `cole_fs::handle_fd` (`0x10000 + fd`).
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_get_osfhandle(fd: i32) -> isize {
    gnu_ucrt_get_osfhandle(fd)
}
}

// `_getch` — un byte de stdin.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_getch() -> i32 {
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
}


// `_wpopen` — convierte comando UTF-16 → UTF-8 y llama a `popen` de glibc.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wpopen(command: *const u16, mode: *const u16) -> *mut c_void {
    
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
static CRT_SIG_SEGV: SyncCell<Option<cole_sys::cole_cdecl_ty!(unsafe fn(i32))>> = SyncCell::new(None);
static CRT_SIG_FPE: SyncCell<Option<cole_sys::cole_cdecl_ty!(unsafe fn(i32))>> = SyncCell::new(None);
static CRT_SIG_ILL: SyncCell<Option<cole_sys::cole_cdecl_ty!(unsafe fn(i32))>> = SyncCell::new(None);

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

// `_XcptFilter` — filtro de excepciones del CRT (msvcrt).
//
// Contrato (igual que MSVCRT):
// - Recibe el código NT y `EXCEPTION_POINTERS`.
// - Si hay handler de `signal` aplicable, lo invoca.
// - Devuelve:
//   - `EXCEPTION_EXECUTE_HANDLER` (1): el CRT debe ejecutar el handler C (`__except`).
//   - `EXCEPTION_CONTINUE_SEARCH` (0): seguir buscando filtros externos.
//   - `EXCEPTION_CONTINUE_EXECUTION` (-1): reanudar en el punto de fallo (raro aquí).
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_xcpt_filter(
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

// `_local_unwind(frame, target)` — desenrolla el frame C del CRT hasta `target`.
//
// Firma usada por msvcrt: `void _local_unwind(void *frame, void *target)`.
// - `frame`: EXCEPTION_REGISTRATION_RECORD + trylevel del CRT.
// - `target`: dirección objetivo del unwind, o trylevel embebido en valores pequeños.
//
// Comportamiento:
// 1. Si `frame` es NULL → return.
// 2. Si el trylevel del frame está en rango CRT (0..256), se baja hasta el destino.
// 3. Cuando no hay scopetable disponible (aún no montada por el CRT en este
//    proceso), no se inventan llamadas a `__finally`: solo se actualiza el
//    trylevel, que es exactamente lo que el CRT espera al no haber handlers.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_local_unwind(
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

// `operator new(size_t)` — mangled MSVC x64: `??2@YAPEAX_K@Z`
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_op_new(size: usize) -> *mut c_void {
    unsafe {
        let p = malloc(size.max(1));
        if p.is_null() {
            set_last_error(8);
        }
        p
    }
}
}

// `operator delete(void*)` — mangled MSVC x64: `??3@YAXPEAX@Z`
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_op_delete(ptr: *mut c_void) {
    if unsafe { cole_free_checked("operator delete", ptr) } {
        unsafe { free(ptr) }
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_beginthreadex(
    security: *mut c_void,
    stack_size: u32,
    start_address: usize,
    arglist: *mut c_void,
    initflag: u32,
    thrdaddr: *mut u32,
) -> usize {
    crate::nt_hooks::cole_sync::CreateThread(
        security,
        stack_size as usize,
        start_address,
        arglist,
        initflag,
        thrdaddr,
    ) as usize
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_endthreadex(retval: u32) {
    crate::nt_hooks::cole_sync::ExitThread(retval);
}
}

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
pub unsafe extern "C" fn gnu_ucrt_intrinsic_setjmp() {
    core::arch::naked_asm!(
        "mov eax, [esp + 4]",
        "mov [eax + 0x00], ebp",
        "mov [eax + 0x04], ebx",
        "mov [eax + 0x08], edi",
        "mov [eax + 0x0C], esi",
        "lea edx, [esp + 4]",
        "mov [eax + 0x10], edx",
        "mov edx, [esp]",
        "mov [eax + 0x14], edx",
        "xor eax, eax",
        "ret",
    );
}

#[cfg(target_arch = "x86_64")]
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

#[cfg(target_arch = "x86")]
#[unsafe(naked)]
pub unsafe extern "C" fn gnu_ucrt_longjmp() {
    core::arch::naked_asm!(
        "mov edx, [esp + 4]",
        "mov eax, [esp + 8]",
        "test eax, eax",
        "jnz 2f",
        "inc eax",
        "2:",
        "mov ebp, [edx + 0x00]",
        "mov ebx, [edx + 0x04]",
        "mov edi, [edx + 0x08]",
        "mov esi, [edx + 0x0C]",
        "mov esp, [edx + 0x10]",
        "jmp dword ptr [edx + 0x14]",
    );
}

#[cfg(target_arch = "x86_64")]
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

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_aligned_malloc(size: usize, alignment: usize) -> *mut c_void {
    let align = alignment.max(8).next_power_of_two();
    let sz = size.max(1);
    let mut out: *mut c_void = core::ptr::null_mut();
    if libc_posix_memalign(&mut out, align, sz) == 0 {
        out
    } else {
        core::ptr::null_mut()
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_aligned_free(ptr: *mut c_void) {
    if !ptr.is_null() {
        gnu_ucrt_free(ptr);
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_lock_file(_stream: *mut c_void) {}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_unlock_file(_stream: *mut c_void) {}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fstat64(fd: i32, stat_buf: *mut u8) -> i32 {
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
}

unsafe fn normalize_win_path_ascii(src: *const u8, out: &mut [u8; 512]) {
    if src.is_null() {
        out[0] = 0;
        return;
    }
    let _ = crate::nt_hooks::cole_fs::ansi_to_unix(src, out);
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

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fopen(filename: *const u8, mode: *const u8) -> *mut c_void {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_wfopen(filename: *const u16, mode: *const u16) -> *mut c_void {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fdopen(fd: i32, mode: *const u8) -> *mut c_void {
    let mut mbuf = [0u8; 16];
    sanitize_fopen_mode(mode, &mut mbuf);
    libc_fdopen(fd, mbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fclose(stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    let s = norm_c_stream(stream);
    if s == stdin_ptr() || s == stdout_ptr() || s == stderr_ptr() {
        return 0;
    }
    libc_fclose(s)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fread(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fwrite(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fgetc(stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_fgetc(norm_c_stream(stream))
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fputc(c: i32, stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_fputc(c, norm_c_stream(stream))
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fputs(s: *const u8, stream: *mut c_void) -> i32 {
    if s.is_null() || stream.is_null() {
        return -1;
    }
    libc_fputs(s, norm_c_stream(stream))
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_ungetc(c: i32, stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_ungetc(c, norm_c_stream(stream))
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fgetwc(stream: *mut c_void) -> u16 {
    let c = gnu_ucrt_fgetc(stream);
    if c < 0 { 0xFFFF } else { c as u16 }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fputwc(wc: u16, stream: *mut c_void) -> u16 {
    let r = gnu_ucrt_fputc((wc & 0xFF) as i32, stream);
    if r < 0 { 0xFFFF } else { wc }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_ungetwc(wc: u16, stream: *mut c_void) -> u16 {
    if wc == 0xFFFF {
        return 0xFFFF;
    }
    let r = gnu_ucrt_ungetc((wc & 0xFF) as i32, stream);
    if r < 0 { 0xFFFF } else { wc }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_ftell(stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_ftello64(norm_c_stream(stream)) as i32
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_ftelli64(stream: *mut c_void) -> i64 {
    if stream.is_null() {
        return -1;
    }
    libc_ftello64(norm_c_stream(stream))
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fseek(stream: *mut c_void, offset: i32, whence: i32) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_fseeko64(norm_c_stream(stream), offset as i64, whence)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fseeki64(
    stream: *mut c_void,
    offset: i64,
    whence: i32,
) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_fseeko64(norm_c_stream(stream), offset, whence)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fileno(stream: *mut c_void) -> i32 {
    if stream.is_null() {
        return -1;
    }
    libc_fileno(norm_c_stream(stream))
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_lseeki64(fd: i32, offset: i64, origin: i32) -> i64 {
    libc_lseek64(fd, offset, origin)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_read(fd: i32, buf: *mut c_void, cnt: u32) -> i32 {
    if buf.is_null() {
        return -1;
    }
    read(fd, buf, cnt as usize) as i32
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_write(fd: i32, buf: *const u8, cnt: u32) -> i32 {
    if buf.is_null() {
        return -1;
    }
    write(fd, buf, cnt as usize) as i32
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_remove(path: *const u8) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 512];
    normalize_win_path_ascii(path, &mut pbuf);
    libc_unlink(pbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_getenv(name: *const u8) -> *mut u8 {
    if name.is_null() {
        return core::ptr::null_mut();
    }
    libc_getenv(name)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_mb_cur_max_func() -> i32 {
    1
}
}

#[repr(C)]
pub struct WinLconv {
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

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_localeconv() -> *mut c_void {
    STATIC_LCONV.get() as *mut c_void
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_setlocale(_category: i32, _locale: *const u8) -> *const u8 {
    b"C\0".as_ptr()
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fmaxf(x: f32, y: f32) -> f32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fminf(x: f32, y: f32) -> f32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_powf(x: f32, y: f32) -> f32 {
    libm_powf(x, y)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_cosf(x: f32) -> f32 {
    libm_cosf(x)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_sinf(x: f32) -> f32 {
    libm_sinf(x)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_sqrtf(x: f32) -> f32 {
    libm_sqrtf(x)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_memchr(s: *const u8, c: i32, n: usize) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strchr(s: *const u8, c: i32) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strrchr(s: *const u8, c: i32) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strstr(haystack: *const u8, needle: *const u8) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strdup(s: *const u8) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strncpy(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strnlen(s: *const u8, maxlen: usize) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while i < maxlen && *s.add(i) != 0 {
        i += 1;
    }
    i
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strxfrm(dst: *mut u8, src: *const u8, n: usize) -> usize {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strtoul(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
) -> u32 {
    libc_strtoul(nptr, endptr, base) as u32
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strtoull(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
) -> u64 {
    libc_strtoull(nptr, endptr, base)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strtol(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
) -> i32 {
    libc_strtol(nptr, endptr, base) as i32
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strtoll(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
) -> i64 {
    libc_strtoll(nptr, endptr, base)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_wcslen(s: *const u16) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while *s.add(n) != 0 {
        n += 1;
    }
    n
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_wcsnlen(s: *const u16, maxlen: usize) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while n < maxlen && *s.add(n) != 0 {
        n += 1;
    }
    n
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_wcscmp(s1: *const u16, s2: *const u16) -> i32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_wcsncmp(s1: *const u16, s2: *const u16, n: usize) -> i32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_wcsxfrm(dst: *mut u16, src: *const u16, n: usize) -> usize {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_towlower(wc: u16) -> u16 {
    if wc >= b'A' as u16 && wc <= b'Z' as u16 {
        wc + 32
    } else {
        wc
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_towupper(wc: u16) -> u16 {
    if wc >= b'a' as u16 && wc <= b'z' as u16 {
        wc - 32
    } else {
        wc
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_wctype(prop: *const u8) -> u16 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_iswctype(wc: u16, desc: u16) -> i32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_mbrtowc(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_mbsrtowcs(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_wcrtomb(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strftime(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_wcsftime(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_rand_s(random_value: *mut u32) -> i32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_assert(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_strerror(errnum: i32) -> *const u8 {
    let p = libc_strerror(errnum);
    if p.is_null() {
        b"Error\0".as_ptr()
    } else {
        p
    }
}
}

static CRT_ACMDLN: SyncCell<*mut u8> = SyncCell::new(core::ptr::null_mut());
static CRT_WCMDLN: SyncCell<*mut u16> = SyncCell::new(core::ptr::null_mut());

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_p_acmdln() -> *mut *mut u8 {
    let p = CRT_ACMDLN.get();
    if (*p).is_null() {
        *p = crate::nt_hooks::cole_env::GetCommandLineA();
    }
    p
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_p_wcmdln() -> *mut *mut u16 {
    let p = CRT_WCMDLN.get();
    if (*p).is_null() {
        *p = crate::nt_hooks::cole_env::GetCommandLineW();
    }
    p
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wgetmainargs(
    argc: *mut i32,
    wargv: *mut *mut *mut u16,
    wenv: *mut *mut *mut u16,
    _do_wildcard: i32,
    _start_info: *mut i32,
) -> i32 {
    if !argc.is_null() {
        *argc = *(&mut cole_sys::vtable::shared_runtime().crt_argc as *mut i32);
    }
    if !wargv.is_null() {
        let pp = crate::base::cole_crt_p_wargv();
        *wargv = if pp.is_null() { core::ptr::null_mut() } else { *pp };
    }
    if !wenv.is_null() {
        let pp = crate::base::cole_crt_p_wenviron();
        *wenv = if pp.is_null() { core::ptr::null_mut() } else { *pp };
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_op_delete_sized(ptr: *mut c_void, _size: usize) {
    gnu_msvcrt_op_delete(ptr);
}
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

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_exception_scalar_dtor(
    this: *mut usize,
    flags: u32,
) -> *mut usize {
    gnu_msvcrt_exception_dtor(this);
    if (flags & 1) != 0 && !this.is_null() {
        gnu_msvcrt_op_delete(this as *mut c_void);
    }
    this
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_exception_ctor_default(this: *mut usize) -> *mut usize {
    if !this.is_null() {
        *this = ensure_std_exception_vtbl();
        *this.add(1) = 0;
        *(this.add(2) as *mut i32) = 0;
    }
    this
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_exception_ctor_cstr(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_exception_ctor_cstr_noalloc(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_exception_ctor_copy(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_exception_dtor(this: *mut usize) {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_exception_what(this: *const usize) -> *const u8 {
    if !this.is_null() && *this.add(1) != 0 {
        *this.add(1) as *const u8
    } else {
        b"Unknown exception\0".as_ptr()
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_type_info_dtor(_this: *mut c_void) {}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcp_xerror_cstr(msg: *const u8) -> ! {
    let ret_rip: usize;
    let fp: usize;
    #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "x86")]
        core::arch::asm!("mov {}, ebp", out(reg) fp, options(nomem, nostack, preserves_flags));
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
    cole_sys::log::cole_log_hex("[ld-gnu-coledll.so] std::_Xerror invocado desde RIP=", "", ret_rip as u64);
    gnu_ucrt_abort()
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcp_xbad_alloc() -> ! {
    let _ = write(2, b"[std::bad_alloc]\n".as_ptr(), 17);
    gnu_ucrt_abort()
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcp_syserror_map(_err: i32) -> *const u8 {
    b"unknown error\0".as_ptr()
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_cxx_throw_with_ctx(
    exception_object: *mut c_void,
    throw_info: *const c_void,
    caller_ctx: *mut ContextX64,
) {
    let caller_rip = if !caller_ctx.is_null() { (*caller_ctx).rip } else { 0 };
    let mut throw_img_base: *mut c_void = core::ptr::null_mut();
    if !throw_info.is_null() {
        let _ = crate::nt_hooks::cole_console::RtlPcToFileHeader(throw_info as *mut c_void, &mut throw_img_base);
    }
    if throw_img_base.is_null() && caller_rip != 0 {
        let _ = crate::nt_hooks::cole_console::RtlPcToFileHeader(caller_rip as *mut c_void, &mut throw_img_base);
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
    cole_sys::log::cole_log_hex("[ld-gnu-coledll.so]   desde RIP=", "", caller_rip);

    let args: [usize; 4] = [
        0x1993_0520,
        exception_object as usize,
        throw_info as usize,
        img_base,
    ];
    crate::nt_hooks::cole_console::cole_raise_exception_with_ctx(
        0xE06D_7363,
        1,
        4,
        args.as_ptr(),
        &*caller_ctx,
    );
}
}

#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub unsafe extern "stdcall" fn gnu_msvcrt_cxx_throw_exception(
    exception_object: *mut c_void,
    throw_info: *const c_void,
) {
    let args: [usize; 3] = [
        0x1993_0520,
        exception_object as usize,
        throw_info as usize,
    ];
    let dummy_ctx: cole_sys::types::ContextX64 = core::mem::zeroed();
    crate::nt_hooks::cole_console::cole_raise_exception_with_ctx(
        0xE06D_7363,
        1,
        3,
        args.as_ptr(),
        &dummy_ctx,
    );
}

#[cfg(target_arch = "x86_64")]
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
                type UnwindFunclet = cole_sys::cole_cdecl_ty!(unsafe fn(u64, u64));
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
    exc_rec: &crate::nt_hooks::cole_console::ExceptionRecord,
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
                                type CopyCtorVbase = cole_sys::cole_cdecl_ty!(unsafe fn(usize, usize, i32) -> usize);
                                let cfn: CopyCtorVbase = core::mem::transmute(copy_va);
                                let _ = cfn(catch_slot, adj_obj, 1);
                            } else {
                                type CopyCtor = cole_sys::cole_cdecl_ty!(unsafe fn(usize, usize) -> usize);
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

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_cxx_frame_handler3(
    exception_record: *mut crate::nt_hooks::cole_console::ExceptionRecord,
    establisher_frame: u64,
    context_record: *mut ContextX64,
    dispatcher_context: *mut crate::nt_hooks::cole_console::DispatcherContext,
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
                                type CatchFunclet = cole_sys::cole_cdecl_ty!(unsafe fn(u64, u64) -> u64);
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wcslwr_s(s: *mut u16, size_in_words: usize) -> i32 {
    if s.is_null() || size_in_words == 0 {
        return 22;
    }
    let _ = gnu_msvcrt_wcslwr(s);
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wcsupr_s(s: *mut u16, size_in_words: usize) -> i32 {
    if s.is_null() || size_in_words == 0 {
        return 22;
    }
    let _ = gnu_msvcrt_wcsupr(s);
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_strlwr_s(s: *mut u8, size: usize) -> i32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_strupr_s(s: *mut u8, size: usize) -> i32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_controlfp_s(
    current_control: *mut u32,
    _new_control: u32,
    _mask: u32,
) -> i32 {
    if !current_control.is_null() {
        *current_control = 0x0008_001F;
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_controlfp(_new_control: u32, _mask: u32) -> u32 {
    0x0008_001F
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_invalid_parameter_noinfo() {}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_invalid_parameter_noinfo_noreturn() -> ! {
    gnu_ucrt_abort()
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_invoke_watson(
    _expr: *const u16,
    _func: *const u16,
    _file: *const u16,
    _line: u32,
    _reserved: usize,
) -> ! {
    gnu_ucrt_abort()
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wcscpy_s(dst: *mut u16, cap: usize, src: *const u16) -> i32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wcsncpy_s(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wcscat_s(dst: *mut u16, cap: usize, src: *const u16) -> i32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wcsncat_s(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_strcpy_s(dst: *mut u8, cap: usize, src: *const u8) -> i32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_strncpy_s(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_strcat_s(dst: *mut u8, cap: usize, src: *const u8) -> i32 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_strncat_s(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_memcpy_s(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_memmove_s(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_lock(_locknum: i32) {}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_unlock(_locknum: i32) {}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_dllonexit(
    func: Option<cole_sys::cole_cdecl_ty!(unsafe fn())>,
    _pbegin: *mut *mut usize,
    _pend: *mut *mut usize,
) -> Option<cole_sys::cole_cdecl_ty!(unsafe fn())> {
    let _ = gnu_ucrt_crt_atexit(func);
    func
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_crt_debugger_hook(_reserved: i32) {}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_ismbblead(_c: u32) -> i32 {
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_putenv(envstring: *const u8) -> i32 {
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
    if crate::nt_hooks::cole_env::SetEnvironmentVariableA(name.as_ptr(), val) != 0 {
        0
    } else {
        -1
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wputenv(envstring: *const u16) -> i32 {
    if envstring.is_null() {
        return -1;
    }
    let mut buf = [0u8; 1024];
    utf16_z_to_utf8(envstring, &mut buf);
    gnu_msvcrt_putenv(buf.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_putenv_s(name: *const u8, val: *const u8) -> i32 {
    if name.is_null() || val.is_null() {
        return 22;
    }
    if crate::nt_hooks::cole_env::SetEnvironmentVariableA(name, val) != 0 {
        0
    } else {
        22
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wputenv_s(name: *const u16, val: *const u16) -> i32 {
    if name.is_null() || val.is_null() {
        return 22;
    }
    if crate::nt_hooks::cole_env::SetEnvironmentVariableW(name, val) != 0 {
        0
    } else {
        22
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_fopen_s(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_wfopen_s(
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_tolower(c: i32) -> i32 {
    if c >= b'A' as i32 && c <= b'Z' as i32 {
        c + 32
    } else {
        c
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_toupper(c: i32) -> i32 {
    if c >= b'a' as i32 && c <= b'z' as i32 {
        c - 32
    } else {
        c
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_atoi(s: *const u8) -> i32 {
    gnu_ucrt_atoi64(s) as i32
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_atoi64(s: *const u8) -> i64 {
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
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_msvcrt_wtoi64(s: *const u16) -> i64 {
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
}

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

cole_sys::cole_cdecl! {
pub unsafe fn gnu_msvcrt_iob_func() -> *mut MsvcrtIobuf {
    MSVCRT_IOB_TABLE.get() as *mut MsvcrtIobuf
}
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

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsdup(src: *const u16) -> *mut u16 {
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

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsicmp(s1: *const u16, s2: *const u16) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsnicmp(s1: *const u16, s2: *const u16, n: usize) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcschr(s: *const u16, ch: u16) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsrchr(s: *const u16, ch: u16) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsstr(haystack: *const u16, needle: *const u16) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcspbrk(s: *const u16, accept: *const u16) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsspn(s: *const u16, accept: *const u16) -> usize {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcscspn(s: *const u16, reject: *const u16) -> usize {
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
}

static WCSTOK_STATE: SyncCell<*mut u16> = SyncCell::new(core::ptr::null_mut());

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstok_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstok(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcscpy(dst: *mut u16, src: *const u16) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsncpy(dst: *mut u16, src: *const u16, count: usize) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcscat(dst: *mut u16, src: *const u16) -> *mut u16 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let dlen = gnu_ucrt_wcslen(dst);
    gnu_ucrt_wcscpy(dst.add(dlen), src);
    dst
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsncat(dst: *mut u16, src: *const u16, count: usize) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsncat_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcslwr(s: *mut u16) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcslwr_s(s: *mut u16, sz: usize) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsupr(s: *mut u16) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsupr_s(s: *mut u16, sz: usize) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wmemcpy(dst: *mut u16, src: *const u16, n: usize) -> *mut u16 {
    if !dst.is_null() && !src.is_null() && n > 0 {
        core::ptr::copy_nonoverlapping(src, dst, n);
    }
    dst
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wmemmove(dst: *mut u16, src: *const u16, n: usize) -> *mut u16 {
    if !dst.is_null() && !src.is_null() && n > 0 {
        core::ptr::copy(src, dst, n);
    }
    dst
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wmemset(dst: *mut u16, val: u16, n: usize) -> *mut u16 {
    if !dst.is_null() {
        let mut i = 0usize;
        while i < n {
            *dst.add(i) = val;
            i += 1;
        }
    }
    dst
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wmemchr(s: *const u16, val: u16, n: usize) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wmemcmp(s1: *const u16, s2: *const u16, n: usize) -> i32 {
    gnu_ucrt_wcsncmp(s1, s2, n)
}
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

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstoll(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstoull(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstol(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
) -> i32 {
    gnu_ucrt_wcstoll(nptr, endptr, base) as i32
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstoul(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
) -> u32 {
    gnu_ucrt_wcstoull(nptr, endptr, base) as u32
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstod(nptr: *const u16, endptr: *mut *mut u16) -> f64 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstof(nptr: *const u16, endptr: *mut *mut u16) -> f32 {
    gnu_ucrt_wcstod(nptr, endptr) as f32
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wtoi(nptr: *const u16) -> i32 {
    gnu_ucrt_wcstoll(nptr, core::ptr::null_mut(), 10) as i32
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wtoi64(nptr: *const u16) -> i64 {
    gnu_ucrt_wcstoll(nptr, core::ptr::null_mut(), 10)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wtof(nptr: *const u16) -> f64 {
    gnu_ucrt_wcstod(nptr, core::ptr::null_mut())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_itow(val: i32, dst: *mut u16, radix: i32) -> *mut u16 {
    gnu_ucrt_i64tow(val as i64, dst, radix)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_i64tow(val: i64, dst: *mut u16, radix: i32) -> *mut u16 {
    if dst.is_null() {
        return dst;
    }
    let base = if radix >= 2 && radix <= 36 { radix as u64 } else { 10 };
    let neg = val < 0 && base == 10;
    let uval = if neg { (-(val as i128)) as u64 } else { val as u64 };
    gnu_ucrt_ui64tow_inner(uval, neg, dst, base)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ui64tow(val: u64, dst: *mut u16, radix: i32) -> *mut u16 {
    if dst.is_null() {
        return dst;
    }
    let base = if radix >= 2 && radix <= 36 { radix as u64 } else { 10 };
    gnu_ucrt_ui64tow_inner(val, false, dst, base)
}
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

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_itow_s(val: i32, dst: *mut u16, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_itow(val, dst, radix);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ultow_s(val: u32, dst: *mut u16, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_ui64tow(val as u64, dst, radix);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_i64tow_s(val: i64, dst: *mut u16, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_i64tow(val, dst, radix);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ui64tow_s(val: u64, dst: *mut u16, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_ui64tow(val, dst, radix);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_itoa(val: i32, dst: *mut u8, radix: i32) -> *mut u8 {
    gnu_ucrt_i64toa(val as i64, dst, radix)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_i64toa(val: i64, dst: *mut u8, radix: i32) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ui64toa(val: u64, dst: *mut u8, radix: i32) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_itoa_s(val: i32, dst: *mut u8, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_itoa(val, dst, radix);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ultoa_s(val: u32, dst: *mut u8, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_ui64toa(val as u64, dst, radix);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_i64toa_s(val: i64, dst: *mut u8, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_i64toa(val, dst, radix);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ui64toa_s(val: u64, dst: *mut u8, sz: usize, radix: i32) -> i32 {
    if dst.is_null() || sz == 0 {
        return 22;
    }
    gnu_ucrt_ui64toa(val, dst, radix);
    0
}
}

// Narrow String Functions (Win64 ABI)




cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strcpy(dst: *mut u8, src: *const u8) -> *mut u8 {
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
}



cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strcat(dst: *mut u8, src: *const u8) -> *mut u8 {
    if dst.is_null() || src.is_null() {
        return dst;
    }
    let dlen = strlen((dst) as *const i8);
    gnu_ucrt_strcpy(dst.add(dlen), src);
    dst
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strncat(dst: *mut u8, src: *const u8, count: usize) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strcat_s(dst: *mut u8, dst_sz: usize, src: *const u8) -> i32 {
    gnu_ucrt_strncat_s(dst, dst_sz, src, usize::MAX)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strncat_s(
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
}







cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strpbrk(s: *const u8, accept: *const u8) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strspn(s: *const u8, accept: *const u8) -> usize {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strcspn(s: *const u8, reject: *const u8) -> usize {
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
}

static STRTOK_STATE: SyncCell<*mut u8> = SyncCell::new(core::ptr::null_mut());

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strtok_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strtok(s: *mut u8, delim: *const u8) -> *mut u8 {
    gnu_ucrt_strtok_s(s, delim, STRTOK_STATE.get())
}
}

#[inline]
fn tolower_ascii_u8(c: u8) -> u8 {
    if c >= b'A' && c <= b'Z' { c + 32 } else { c }
}

#[inline]
fn toupper_ascii_u8(c: u8) -> u8 {
    if c >= b'a' && c <= b'z' { c - 32 } else { c }
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_stricmp(s1: *const u8, s2: *const u8) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strnicmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strlwr(s: *mut u8) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strlwr_s(s: *mut u8, sz: usize) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strupr(s: *mut u8) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strupr_s(s: *mut u8, sz: usize) -> i32 {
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
}



cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strerror_s(buf: *mut u8, sz: usize, errnum: i32) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcserror(errnum: i32) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcserror_s(buf: *mut u16, sz: usize, errnum: i32) -> i32 {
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
}









cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strtod(nptr: *const u8, endptr: *mut *mut u8) -> f64 {
    if nptr.is_null() {
        return 0.0;
    }
    strtod(nptr, endptr)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strtof(nptr: *const u8, endptr: *mut *mut u8) -> f32 {
    if nptr.is_null() {
        return 0.0;
    }
    strtof(nptr, endptr)
}
}





cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_atof(nptr: *const u8) -> f64 {
    if nptr.is_null() {
        return 0.0;
    }
    strtod(nptr, core::ptr::null_mut())
}
}

// Character Classification (Win64 ABI)
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isalpha(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if (u >= b'A' && u <= b'Z') || (u >= b'a' && u <= b'z') { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isalnum(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if (u >= b'A' && u <= b'Z') || (u >= b'a' && u <= b'z') || (u >= b'0' && u <= b'9') { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isdigit(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u >= b'0' && u <= b'9' { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isxdigit(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if (u >= b'0' && u <= b'9') || (u >= b'a' && u <= b'f') || (u >= b'A' && u <= b'F') { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isspace(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u == b' ' || (u >= 9 && u <= 13) { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isupper(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u >= b'A' && u <= b'Z' { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_islower(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u >= b'a' && u <= b'z' { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isprint(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u >= 0x20 && u <= 0x7E { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ispunct(c: i32) -> i32 {
    if gnu_ucrt_isprint(c) != 0 && gnu_ucrt_isalnum(c) == 0 && (c & 0xFF) != 0x20 { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iscntrl(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u < 0x20 || u == 0x7F { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isgraph(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u > 0x20 && u <= 0x7E { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isblank(c: i32) -> i32 {
    let u = (c & 0xFF) as u8;
    if u == b' ' || u == b'\t' { 1 } else { 0 }
}
}



cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswalpha(c: u16) -> i32 {
    gnu_ucrt_isalpha(c as i32)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswalnum(c: u16) -> i32 {
    gnu_ucrt_isalnum(c as i32)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswdigit(c: u16) -> i32 {
    gnu_ucrt_isdigit(c as i32)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswxdigit(c: u16) -> i32 {
    gnu_ucrt_isxdigit(c as i32)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswspace(c: u16) -> i32 {
    gnu_ucrt_isspace(c as i32)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswupper(c: u16) -> i32 {
    gnu_ucrt_isupper(c as i32)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswlower(c: u16) -> i32 {
    gnu_ucrt_islower(c as i32)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswprint(c: u16) -> i32 {
    if c >= 0x20 && c != 0x7F { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswpunct(c: u16) -> i32 {
    gnu_ucrt_ispunct(c as i32)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswcntrl(c: u16) -> i32 {
    if c < 0x20 || c == 0x7F { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswgraph(c: u16) -> i32 {
    if c > 0x20 && c != 0x7F { 1 } else { 0 }
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswblank(c: u16) -> i32 {
    if c == b' ' as u16 || c == b'\t' as u16 { 1 } else { 0 }
}
}




// Win64 qsort / qsort_s / bsearch / bsearch_s (comparator uses Win64 ABI!)
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_qsort(
    base: *mut u8,
    num: usize,
    width: usize,
    compar: Option<cole_sys::cole_cdecl_ty!(unsafe fn(*const u8, *const u8) -> i32)>,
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_qsort_s(
    base: *mut u8,
    num: usize,
    width: usize,
    compar: Option<cole_sys::cole_cdecl_ty!(unsafe fn(*mut c_void, *const u8, *const u8) -> i32)>,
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_bsearch(
    key: *const u8,
    base: *const u8,
    num: usize,
    width: usize,
    compar: Option<cole_sys::cole_cdecl_ty!(unsafe fn(*const u8, *const u8) -> i32)>,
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_bsearch_s(
    key: *const u8,
    base: *const u8,
    num: usize,
    width: usize,
    compar: Option<cole_sys::cole_cdecl_ty!(unsafe fn(*mut c_void, *const u8, *const u8) -> i32)>,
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
}

// Time / Timezone Functions (UCRT / MSVCRT)
static UCRT_DAYLIGHT: SyncCell<i32> = SyncCell::new(0);
static UCRT_DSTBIAS: SyncCell<i32> = SyncCell::new(-3600);
static UCRT_TIMEZONE: SyncCell<i32> = SyncCell::new(0);
static UCRT_TZNAME_STD: SyncCell<[u8; 8]> = SyncCell::new(*b"UTC\0\0\0\0\0");
static UCRT_TZNAME_DST: SyncCell<[u8; 8]> = SyncCell::new(*b"UTC\0\0\0\0\0");
static UCRT_TZNAME_PTRS: SyncCell<[*mut u8; 2]> = SyncCell::new([core::ptr::null_mut(), core::ptr::null_mut()]);

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_p_daylight() -> *mut i32 {
    UCRT_DAYLIGHT.get()
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_p_dstbias() -> *mut i32 {
    UCRT_DSTBIAS.get()
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_p_timezone() -> *mut i32 {
    UCRT_TIMEZONE.get()
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_p_tzname() -> *mut *mut u8 {
    let ptrs = &mut *UCRT_TZNAME_PTRS.get();
    ptrs[0] = UCRT_TZNAME_STD.get() as *mut u8;
    ptrs[1] = UCRT_TZNAME_DST.get() as *mut u8;
    ptrs.as_mut_ptr()
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_get_daylight(out: *mut i32) -> i32 {
    if !out.is_null() {
        *out = *UCRT_DAYLIGHT.get();
    }
    0
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_get_dstbias(out: *mut i32) -> i32 {
    if !out.is_null() {
        *out = *UCRT_DSTBIAS.get();
    }
    0
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_get_timezone(out: *mut i32) -> i32 {
    if !out.is_null() {
        *out = *UCRT_TIMEZONE.get();
    }
    0
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_get_tzname(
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
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_tzset() {
    let ptrs = &mut *UCRT_TZNAME_PTRS.get();
    ptrs[0] = UCRT_TZNAME_STD.get() as *mut u8;
    ptrs[1] = UCRT_TZNAME_DST.get() as *mut u8;
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_clock() -> i32 {
    (gnu_k32_get_tick_count64() & 0x7FFF_FFFF) as i32
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_difftime64(t1: i64, t0: i64) -> f64 {
    (t1 - t0) as f64
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_difftime32(t1: i32, t0: i32) -> f64 {
    (t1 - t0) as f64
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mktime64(tm_ptr: *mut WinTm) -> i64 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mktime32(tm_ptr: *mut WinTm) -> i32 {
    gnu_ucrt_mktime64(tm_ptr) as i32
}
}

#[repr(C)]
pub struct WinTimeb64 {
    time: i64,
    millitm: u16,
    timezone: i16,
    dstflag: i16,
    _pad: i16,
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ftime64(tb: *mut WinTimeb64) {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ftime64_s(tb: *mut WinTimeb64) -> i32 {
    if tb.is_null() {
        return 22;
    }
    gnu_ucrt_ftime64(tb);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ctime64(timer: *const i64) -> *mut u8 {
    static CTIME_BUF: SyncCell<[u8; 32]> = SyncCell::new(*b"Thu Jan 01 00:00:00 1970\n\0\0\0\0\0\0\0");
    let _ = timer;
    CTIME_BUF.get() as *mut u8
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ctime64_s(buf: *mut u8, sz: usize, timer: *const i64) -> i32 {
    if buf.is_null() || sz < 26 {
        return 22;
    }
    let s = gnu_ucrt_ctime64(timer);
    core::ptr::copy_nonoverlapping(s, buf, 26);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_asctime(tm_ptr: *const WinTm) -> *mut u8 {
    let _ = tm_ptr;
    gnu_ucrt_ctime64(core::ptr::null())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_asctime_s(buf: *mut u8, sz: usize, tm_ptr: *const WinTm) -> i32 {
    let _ = tm_ptr;
    gnu_ucrt_ctime64_s(buf, sz, core::ptr::null())
}
}





// Additional Stdio Functions (Win64 ABI)




cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wfreopen(
    filename: *const u16,
    mode: *const u16,
    stream: *mut c_void,
) -> *mut c_void {
    let _ = stream;
    gnu_ucrt_wfopen(filename, mode)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wfreopen_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_freopen(
    filename: *const u8,
    mode: *const u8,
    stream: *mut c_void,
) -> *mut c_void {
    let _ = stream;
    gnu_ucrt_fopen(filename, mode)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_freopen_s(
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
}



cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wfdopen(fd: i32, mode: *const u16) -> *mut c_void {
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
}





cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_setbuf(stream: *mut c_void, buf: *mut u8) {
    let mode = if buf.is_null() { 0x04 } else { 0x00 };
    let _ = gnu_ucrt_setvbuf(stream, buf, mode, 512);
}
}







cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_fgetws(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_fputws(ws: *const u16, stream: *mut c_void) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_fgetpos(stream: *mut c_void, pos: *mut i64) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_fsetpos(stream: *mut c_void, pos: *const i64) -> i32 {
    if pos.is_null() {
        return -1;
    }
    gnu_ucrt_fseeki64(norm_c_stream(stream), *pos, 0)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_rewind(stream: *mut c_void) {
    let s = norm_c_stream(stream);
    if !s.is_null() {
        let _ = libc_fseeko64(s, 0, 0);
        clearerr(s);
    }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_flockfile_noop(_stream: *mut c_void) {}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_tmpfile() -> *mut c_void {
    
    tmpfile()
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_tmpfile_s(pfile: *mut *mut c_void) -> i32 {
    if pfile.is_null() {
        return 22;
    }
    let f = gnu_ucrt_tmpfile();
    *pfile = f;
    if f.is_null() { 13 } else { 0 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_tmpnam(s: *mut u8) -> *mut u8 {
    static TMPNAM_BUF: SyncCell<[u8; 32]> = SyncCell::new(*b"/tmp/cole_tmp_0001\0\0\0\0\0\0\0\0\0\0\0\0\0\0");
    let src = TMPNAM_BUF.get() as *const u8;
    if !s.is_null() {
        core::ptr::copy_nonoverlapping(src, s, 19);
        s
    } else {
        TMPNAM_BUF.get() as *mut u8
    }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wtmpnam(s: *mut u16) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_perror(s: *const u8) {
    let err = norm_c_stream(gnu_ucrt_acrt_iob_func(2));
    if !err.is_null() {
        if !s.is_null() && *s != 0 {
            let _ = libc_fputs(s, err);
            let _ = libc_fputs(b": error\n\0".as_ptr(), err);
        }
    }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wperror(s: *const u16) {
    let mut buf = [0u8; 256];
    wcs_to_ascii_stack(s, &mut buf);
    gnu_ucrt_perror(buf.as_ptr());
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_popen(cmd: *const u8, mode: *const u8) -> *mut c_void {
    
    if cmd.is_null() || mode.is_null() {
        return core::ptr::null_mut();
    }
    let m = if *mode == b'w' { b"w\0".as_ptr() } else { b"r\0".as_ptr() };
    popen(cmd, m)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wpopen(cmd: *const u16, mode: *const u16) -> *mut c_void {
    let mut cbuf = [0u8; 256];
    let mut mbuf = [0u8; 256];
    wcs_to_ascii_stack(cmd, &mut cbuf);
    wcs_to_ascii_stack(mode, &mut mbuf);
    gnu_ucrt_popen(cbuf.as_ptr(), mbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_pclose(stream: *mut c_void) -> i32 {
    
    if stream.is_null() {
        return -1;
    }
    pclose(stream)
}
}

// Low-level POSIX / CRT I/O and Stat Functions (Win64 ABI)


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

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_open(path: *const u8, oflag: i32, _pmode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    let plen = crate::nt_hooks::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf);
    if plen == 0 {
        return -1;
    }
    open(pbuf.as_ptr(), win_oflags_to_linux(oflag), 0o666)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wopen(path: *const u16, oflag: i32, _pmode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    let plen = crate::nt_hooks::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf);
    if plen == 0 {
        return -1;
    }
    open(pbuf.as_ptr(), win_oflags_to_linux(oflag), 0o666)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_sopen_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wsopen_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_close(fd: i32) -> i32 {
    if fd < 0 {
        *gnu_msvcrt_errno() = 9; // EBADF
        return -1;
    }
    crate::nt_hooks::cole_fs::on_close_host_fd(fd);
    close(fd)
}
}





cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_lseek(fd: i32, offset: i32, origin: i32) -> i32 {
    libc_lseek64(fd, offset as i64, origin) as i32
}
}



cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_tell(fd: i32) -> i32 {
    libc_lseek64(fd, 0, 1) as i32
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_telli64(fd: i32) -> i64 {
    libc_lseek64(fd, 0, 1)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_commit(fd: i32) -> i32 {
    let _ = fsync(fd);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_dup(fd: i32) -> i32 {
    dup(fd)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_dup2(fd1: i32, fd2: i32) -> i32 {
    if dup2(fd1, fd2) < 0 { -1 } else { 0 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_eof(fd: i32) -> i32 {
    let cur = libc_lseek64(fd, 0, 1);
    if cur < 0 {
        return -1;
    }
    let end = libc_lseek64(fd, 0, 2);
    let _ = libc_lseek64(fd, cur, 0);
    if cur >= end { 1 } else { 0 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_filelength(fd: i32) -> i32 {
    gnu_ucrt_filelengthi64(fd) as i32
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_filelengthi64(fd: i32) -> i64 {
    let cur = libc_lseek64(fd, 0, 1);
    if cur < 0 {
        return -1;
    }
    let end = libc_lseek64(fd, 0, 2);
    let _ = libc_lseek64(fd, cur, 0);
    end
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isatty(fd: i32) -> i32 {
    isatty(fd)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_setmode(_fd: i32, mode: i32) -> i32 {
    mode
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_pipe(phandles: *mut i32, _psize: u32, _textmode: i32) -> i32 {
    if phandles.is_null() {
        return -1;
    }
    pipe(phandles)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_chsize(fd: i32, size: i32) -> i32 {
    ftruncate64(fd, size as i64)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_chsize_s(fd: i32, size: i64) -> i32 {
    if ftruncate64(fd, size) == 0 { 0 } else { 22 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_locking(_fd: i32, _mode: i32, _nbytes: i32) -> i32 {
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_get_osfhandle(fd: i32) -> isize {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_open_osfhandle(osfhandle: isize, _flags: i32) -> i32 {
    if osfhandle == -1 || osfhandle == 0 {
        *gnu_msvcrt_errno() = 9;
        set_last_error(6);
        return -1;
    }
    if let Some(fd) = crate::nt_hooks::cole_fs::handle_fd(osfhandle as ColeHandle) {
        set_last_error(0);
        return fd;
    }
    *gnu_msvcrt_errno() = 9;
    set_last_error(6);
    -1
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_access(path: *const u8, mode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    access(pbuf.as_ptr(), mode & 6)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_access_s(path: *const u8, mode: i32) -> i32 {
    if gnu_ucrt_access(path, mode) == 0 { 0 } else { 2 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_waccess(path: *const u16, mode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    access(pbuf.as_ptr(), mode & 6)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_waccess_s(path: *const u16, mode: i32) -> i32 {
    if gnu_ucrt_waccess(path, mode) == 0 { 0 } else { 2 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_chmod(path: *const u8, mode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    let lmode = if (mode & 0o200) != 0 { 0o755 } else { 0o555 };
    let _ = chmod(pbuf.as_ptr(), lmode);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wchmod(path: *const u16, mode: i32) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    let lmode = if (mode & 0o200) != 0 { 0o755 } else { 0o555 };
    let _ = chmod(pbuf.as_ptr(), lmode);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_unlink(path: *const u8) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    libc_unlink(pbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wunlink(path: *const u16) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    libc_unlink(pbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_rename(oldp: *const u8, newp: *const u8) -> i32 {
    if oldp.is_null() || newp.is_null() {
        return -1;
    }
    let mut obuf = [0u8; 1024];
    let mut nbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_a_to_unix_buf(oldp, &mut obuf) == 0
        || crate::nt_hooks::cole_fs::win_path_a_to_unix_buf(newp, &mut nbuf) == 0
    {
        return -1;
    }
    rename(obuf.as_ptr(), nbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wrename(oldp: *const u16, newp: *const u16) -> i32 {
    if oldp.is_null() || newp.is_null() {
        return -1;
    }
    let mut obuf = [0u8; 1024];
    let mut nbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_w_to_unix_buf(oldp, &mut obuf) == 0
        || crate::nt_hooks::cole_fs::win_path_w_to_unix_buf(newp, &mut nbuf) == 0
    {
        return -1;
    }
    rename(obuf.as_ptr(), nbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mkdir(path: *const u8) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    mkdir(pbuf.as_ptr(), 0o777)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wmkdir(path: *const u16) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    mkdir(pbuf.as_ptr(), 0o777)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_rmdir(path: *const u8) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    rmdir(pbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wrmdir(path: *const u16) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    rmdir(pbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_chdir(path: *const u8) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    chdir(pbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wchdir(path: *const u16) -> i32 {
    if path.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    chdir(pbuf.as_ptr())
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getcwd(buf: *mut u8, maxlen: i32) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wgetcwd(buf: *mut u16, maxlen: i32) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getdcwd(drive: i32, buf: *mut u8, maxlen: i32) -> *mut u8 {
    let _ = drive;
    gnu_ucrt_getcwd(buf, maxlen)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wgetdcwd(drive: i32, buf: *mut u16, maxlen: i32) -> *mut u16 {
    let _ = drive;
    gnu_ucrt_wgetcwd(buf, maxlen)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getdrive() -> i32 {
    3 // C:
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_chdrive(_drive: i32) -> i32 {
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getdrives() -> u32 {
    0x0C // C: and D:
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_fullpath(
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
    let n = crate::nt_hooks::cole_fs::GetFullPathNameA(rel_path, cap as u32, dst, core::ptr::null_mut());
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wfullpath(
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
    let n = crate::nt_hooks::cole_fs::GetFullPathNameW(rel_path, cap as u32, dst, core::ptr::null_mut());
    if n == 0 {
        if abs_path.is_null() {
            free(dst as *mut c_void);
        }
        core::ptr::null_mut()
    } else {
        dst
    }
}
}

// Windows CRT _stat64 / _stat64i32 / _stat32
#[repr(C)]
pub struct WinStat64 {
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
pub struct WinStat64i32 {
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
    #[cfg(target_arch = "x86_64")]
    let ret: isize = cole_sys::syscall::raw::syscall4(
        262,
        -100isize as usize,
        unix_path as usize,
        st as usize,
        0,
    );
    #[cfg(target_arch = "x86")]
    let ret: isize = {
        let mut raw = [0u8; 96];
        let r = cole_sys::syscall::raw::syscall2(195, unix_path as usize, raw.as_mut_ptr() as usize);
        if r == 0 {
            (*st).st_mode = u32::from_ne_bytes([raw[16], raw[17], raw[18], raw[19]]);
            (*st).st_size = i64::from_ne_bytes([raw[44], raw[45], raw[46], raw[47], raw[48], raw[49], raw[50], raw[51]]);
            (*st).st_atime = i32::from_ne_bytes([raw[56], raw[57], raw[58], raw[59]]) as i64;
            (*st).st_mtime = i32::from_ne_bytes([raw[64], raw[65], raw[66], raw[67]]) as i64;
            (*st).st_ctime = i32::from_ne_bytes([raw[72], raw[73], raw[74], raw[75]]) as i64;
        }
        r
    };
    if ret < 0 {
        *gnu_msvcrt_errno() = (-ret) as i32;
        -1
    } else {
        0
    }
}

unsafe fn linux_fstat_fd(fd: i32, st: *mut LinuxStat64) -> i32 {
    #[cfg(target_arch = "x86_64")]
    let ret: isize = cole_sys::syscall::raw::syscall2(5, fd as usize, st as usize);
    #[cfg(target_arch = "x86")]
    let ret: isize = {
        let mut raw = [0u8; 96];
        let r = cole_sys::syscall::raw::syscall2(197, fd as usize, raw.as_mut_ptr() as usize);
        if r == 0 {
            (*st).st_mode = u32::from_ne_bytes([raw[16], raw[17], raw[18], raw[19]]);
            (*st).st_size = i64::from_ne_bytes([raw[44], raw[45], raw[46], raw[47], raw[48], raw[49], raw[50], raw[51]]);
            (*st).st_atime = i32::from_ne_bytes([raw[56], raw[57], raw[58], raw[59]]) as i64;
            (*st).st_mtime = i32::from_ne_bytes([raw[64], raw[65], raw[66], raw[67]]) as i64;
            (*st).st_ctime = i32::from_ne_bytes([raw[72], raw[73], raw[74], raw[75]]) as i64;
        }
        r
    };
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

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_stat64(path: *const u8, buf: *mut WinStat64) -> i32 {
    if path.is_null() || buf.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_a_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    let mut lst: LinuxStat64 = core::mem::zeroed();
    if linux_stat_path(pbuf.as_ptr(), &mut lst) != 0 {
        return -1;
    }
    fill_win_stat64(&lst, &mut *buf);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wstat64(path: *const u16, buf: *mut WinStat64) -> i32 {
    if path.is_null() || buf.is_null() {
        return -1;
    }
    let mut pbuf = [0u8; 1024];
    if crate::nt_hooks::cole_fs::win_path_w_to_unix_buf(path, &mut pbuf) == 0 {
        return -1;
    }
    let mut lst: LinuxStat64 = core::mem::zeroed();
    if linux_stat_path(pbuf.as_ptr(), &mut lst) != 0 {
        return -1;
    }
    fill_win_stat64(&lst, &mut *buf);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_stat64i32(path: *const u8, buf: *mut WinStat64i32) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wstat64i32(path: *const u16, buf: *mut WinStat64i32) -> i32 {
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
}



cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_fstat64i32(fd: i32, buf: *mut WinStat64i32) -> i32 {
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
}

// CRT _findfirst64 / _wfindfirst64 / _findnext64 / _wfindnext64 / _findclose
#[repr(C)]
pub struct WinFindData64A {
    attrib: u32,
    time_create: i64,
    time_access: i64,
    time_write: i64,
    size: u64,
    name: [u8; 260],
}

#[repr(C)]
pub struct WinFindData64W {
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

unsafe fn wfd_to_finddata64w(wfd: &crate::nt_hooks::cole_fs::Win32FindDataW, out: *mut WinFindData64W) {
    (*out).attrib = wfd.attrs;
    (*out).time_create = filetime_ticks_to_unix_sec(wfd.ctime);
    (*out).time_access = filetime_ticks_to_unix_sec(wfd.atime);
    (*out).time_write = filetime_ticks_to_unix_sec(wfd.mtime);
    (*out).size = ((wfd.size_high as u64) << 32) | (wfd.size_low as u64);
    (*out).name = wfd.file_name;
}

unsafe fn wfd_to_finddata64a(wfd: &crate::nt_hooks::cole_fs::Win32FindDataW, out: *mut WinFindData64A) {
    (*out).attrib = wfd.attrs;
    (*out).time_create = filetime_ticks_to_unix_sec(wfd.ctime);
    (*out).time_access = filetime_ticks_to_unix_sec(wfd.atime);
    (*out).time_write = filetime_ticks_to_unix_sec(wfd.mtime);
    (*out).size = ((wfd.size_high as u64) << 32) | (wfd.size_low as u64);
    (*out).name = [0u8; 260];
    let fname = wfd.file_name;
    for i in 0..259 {
        let c = fname[i];
        if c == 0 {
            break;
        }
        (*out).name[i] = if c < 128 { c as u8 } else { b'?' };
    }
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wfindfirst64(
    filespec: *const u16,
    fileinfo: *mut WinFindData64W,
) -> isize {
    if filespec.is_null() || fileinfo.is_null() {
        return -1;
    }
    let mut wfd: crate::nt_hooks::cole_fs::Win32FindDataW = core::mem::zeroed();
    let h = crate::nt_hooks::cole_fs::FindFirstFileW(filespec, &mut wfd);
    let hv = h as usize;
    if hv == usize::MAX || hv == 0 {
        return -1;
    }
    wfd_to_finddata64w(&wfd, fileinfo);
    hv as isize
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wfindnext64(
    handle: isize,
    fileinfo: *mut WinFindData64W,
) -> i32 {
    if handle <= 0 || fileinfo.is_null() {
        return -1;
    }
    let mut wfd: crate::nt_hooks::cole_fs::Win32FindDataW = core::mem::zeroed();
    if crate::nt_hooks::cole_fs::FindNextFileW(handle as cole_sys::types::ColeHandle, &mut wfd) == 0 {
        return -1;
    }
    wfd_to_finddata64w(&wfd, fileinfo);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_findfirst64(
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
    let mut wfd: crate::nt_hooks::cole_fs::Win32FindDataW = core::mem::zeroed();
    let h = crate::nt_hooks::cole_fs::FindFirstFileW(wspec.as_ptr(), &mut wfd);
    let hv = h as usize;
    if hv == usize::MAX || hv == 0 {
        return -1;
    }
    wfd_to_finddata64a(&wfd, fileinfo);
    hv as isize
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_findnext64(
    handle: isize,
    fileinfo: *mut WinFindData64A,
) -> i32 {
    if handle <= 0 || fileinfo.is_null() {
        return -1;
    }
    let mut wfd: crate::nt_hooks::cole_fs::Win32FindDataW = core::mem::zeroed();
    if crate::nt_hooks::cole_fs::FindNextFileW(handle as cole_sys::types::ColeHandle, &mut wfd) == 0 {
        return -1;
    }
    wfd_to_finddata64a(&wfd, fileinfo);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_findclose(handle: isize) -> i32 {
    if handle <= 0 {
        return -1;
    }
    if crate::nt_hooks::cole_fs::FindClose(handle as cole_sys::types::ColeHandle) != 0 { 0 } else { -1 }
}
}

// Path Manipulation (_splitpath / _wsplitpath / _makepath / _wmakepath)
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_splitpath_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_splitpath(
    path: *const u8,
    drive: *mut u8,
    dir: *mut u8,
    fname: *mut u8,
    ext: *mut u8,
) {
    let _ = gnu_ucrt_splitpath_s(path, drive, 4, dir, 256, fname, 256, ext, 256);
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wsplitpath_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wsplitpath(
    path: *const u16,
    drive: *mut u16,
    dir: *mut u16,
    fname: *mut u16,
    ext: *mut u16,
) {
    let _ = gnu_ucrt_wsplitpath_s(path, drive, 4, dir, 256, fname, 256, ext, 256);
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_makepath_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_makepath(
    path: *mut u8,
    drive: *const u8,
    dir: *const u8,
    fname: *const u8,
    ext: *const u8,
) {
    let _ = gnu_ucrt_makepath_s(path, 260, drive, dir, fname, ext);
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wmakepath_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wmakepath(
    path: *mut u16,
    drive: *const u16,
    dir: *const u16,
    fname: *const u16,
    ext: *const u16,
) {
    let _ = gnu_ucrt_wmakepath_s(path, 260, drive, dir, fname, ext);
}
}

// CRT Threading (_beginthreadex / _beginthread / _endthreadex / _endthread)


cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_beginthread(
    start_address: usize,
    stack_size: u32,
    arglist: *mut c_void,
) -> usize {
    if start_address == 0 {
        return usize::MAX;
    }
    let h = crate::nt_hooks::cole_sync::CreateThread(
        core::ptr::null_mut(),
        stack_size as usize,
        start_address,
        arglist,
        0,
        core::ptr::null_mut(),
    ) as usize;
    if h == 0 { usize::MAX } else { h }
}
}



cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_endthread() {
    crate::nt_hooks::cole_sync::ExitThread(0);
}
}

// CRT Environment / System / Spawn / Byteswap / Math / Multibyte Helpers
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_putenv(envstring: *const u8) -> i32 {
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
    let _ = crate::nt_hooks::cole_env::SetEnvironmentVariableA(kbuf.as_ptr(), eq.add(1));
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wputenv(envstring: *const u16) -> i32 {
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
    let _ = crate::nt_hooks::cole_env::SetEnvironmentVariableW(kbuf.as_ptr(), eq.add(1));
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_putenv_s(name: *const u8, val: *const u8) -> i32 {
    if name.is_null() || val.is_null() {
        return 22;
    }
    let _ = crate::nt_hooks::cole_env::SetEnvironmentVariableA(name, val);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wputenv_s(name: *const u16, val: *const u16) -> i32 {
    if name.is_null() || val.is_null() {
        return 22;
    }
    let _ = crate::nt_hooks::cole_env::SetEnvironmentVariableW(name, val);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getenv_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wgetenv_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_dupenv_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wdupenv_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_searchenv_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_searchenv(
    filename: *const u8,
    varname: *const u8,
    pathname: *mut u8,
) {
    let _ = gnu_ucrt_searchenv_s(filename, varname, pathname, 260);
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wsearchenv_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wsearchenv(
    filename: *const u16,
    varname: *const u16,
    pathname: *mut u16,
) {
    let _ = gnu_ucrt_wsearchenv_s(filename, varname, pathname, 260);
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_system(_cmd: *const u8) -> i32 {
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wsystem(_cmd: *const u16) -> i32 {
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_spawn_stub(
    _mode: i32,
    _cmdname: *const c_void,
    _args: *const c_void,
    _envp: *const c_void,
) -> isize {
    -1
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_exec_stub(
    _cmdname: *const c_void,
    _args: *const c_void,
    _envp: *const c_void,
) -> isize {
    -1
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_cwait(
    termstat: *mut i32,
    proc_handle: isize,
    _action: i32,
) -> isize {
    if !termstat.is_null() {
        *termstat = 0;
    }
    proc_handle
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_sleep(ms: u32) {
    crate::nt_hooks::cole_time::Sleep(ms);
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_beep(_freq: u32, _duration: u32) {}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_byteswap_ushort(val: u16) -> u16 {
    val.swap_bytes()
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_byteswap_ulong(val: u32) -> u32 {
    val.swap_bytes()
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_byteswap_uint64(val: u64) -> u64 {
    val.swap_bytes()
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_rotl(val: u32, shift: i32) -> u32 {
    val.rotate_left((shift as u32) & 31)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_rotr(val: u32, shift: i32) -> u32 {
    val.rotate_right((shift as u32) & 31)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_rotl64(val: u64, shift: i32) -> u64 {
    val.rotate_left((shift as u32) & 63)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_rotr64(val: u64, shift: i32) -> u64 {
    val.rotate_right((shift as u32) & 63)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_swab(src: *mut u8, dst: *mut u8, n: i32) {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_memccpy(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_memicmp(b1: *const u8, b2: *const u8, count: usize) -> i32 {
    gnu_ucrt_strnicmp(b1, b2, count)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_abs(n: i32) -> i32 {
    n.wrapping_abs()
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_abs64(n: i64) -> i64 {
    n.wrapping_abs()
}
}

#[repr(C)]
pub struct DivT {
    quot: i32,
    rem: i32,
}

#[repr(C)]
pub struct LldivT {
    quot: i64,
    rem: i64,
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_div(numer: i32, denom: i32) -> u64 {
    if denom == 0 {
        return 0;
    }
    let d = DivT { quot: numer / denom, rem: numer % denom };
    core::mem::transmute(d)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_lldiv(out: *mut LldivT, numer: i64, denom: i64) -> *mut LldivT {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_hypotf(x: f32, y: f32) -> f32 {
    libm_sqrtf(x * x + y * y)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_copysign(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & 0x7FFF_FFFF_FFFF_FFFF) | (y.to_bits() & 0x8000_0000_0000_0000))
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_copysignf(x: f32, y: f32) -> f32 {
    f32::from_bits((x.to_bits() & 0x7FFF_FFFF) | (y.to_bits() & 0x8000_0000))
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isnan(x: f64) -> i32 {
    if x.is_nan() { 1 } else { 0 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isnanf(x: f32) -> i32 {
    if x.is_nan() { 1 } else { 0 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_finite(x: f64) -> i32 {
    if x.is_finite() { 1 } else { 0 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_finitef(x: f32) -> i32 {
    if x.is_finite() { 1 } else { 0 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_fpclass(x: f64) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_fpclassf(x: f32) -> i32 {
    gnu_ucrt_fpclass(x as f64)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_statusfp() -> u32 {
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mbstowcs(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mbstowcs_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstombs(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstombs_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mbtowc(pwc: *mut u16, s: *const u8, n: usize) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wctomb(s: *mut u8, wc: u16) -> i32 {
    if s.is_null() {
        return 0;
    }
    *s = (wc & 0xFF) as u8;
    1
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wctomb_s(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mblen(s: *const u8, n: usize) -> i32 {
    if s.is_null() || n == 0 || *s == 0 { 0 } else { 1 }
}
}





cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcrtomb_s(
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
}



cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsrtombs(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_btowc(c: i32) -> u16 {
    if c < 0 || c > 0xFF { 0xFFFF } else { c as u16 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wctob(wc: u16) -> i32 {
    if wc > 0xFF { -1 } else { wc as i32 }
}
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct WinTm {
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

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswascii(c: u16) -> i32 {
    if c < 0x80 { 1 } else { 0 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isascii(c: i32) -> i32 {
    if c >= 0 && c < 0x80 { 1 } else { 0 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isctype(c: i32, mask: i32) -> i32 {
    if c < -1 || c > 255 {
        return 0;
    }
    gnu_ucrt_iswctype((c & 0xFF) as u16, mask as u16)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strrev(s: *mut u8) -> *mut u8 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsrev(s: *mut u16) -> *mut u16 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ultow(val: u32, dst: *mut u16, radix: i32) -> *mut u16 {
    gnu_ucrt_ui64tow(val as u64, dst, radix)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_llabs(n: i64) -> i64 {
    n.wrapping_abs()
}
}

static UCRT_RAND_SEED: SyncCell<u64> = SyncCell::new(1);

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_srand(seed: u32) {
    *UCRT_RAND_SEED.get() = if seed == 0 { 1 } else { seed as u64 };
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_rand() -> i32 {
    let s = (*UCRT_RAND_SEED.get())
        .wrapping_mul(214013)
        .wrapping_add(2531011);
    *UCRT_RAND_SEED.get() = s;
    ((s >> 16) & 0x7FFF) as i32
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_time64(tloc: *mut i64) -> i64 {
    let mut ts = CTimeSpec { tv_sec: 0, tv_nsec: 0 };
    let _ = clock_gettime(0, &mut ts);
    if !tloc.is_null() {
        *tloc = ts.tv_sec;
    }
    ts.tv_sec
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_time32(tloc: *mut i32) -> i32 {
    let t = gnu_ucrt_time64(core::ptr::null_mut()) as i32;
    if !tloc.is_null() {
        *tloc = t;
    }
    t
}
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

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_gmtime64(timer: *const i64) -> *mut WinTm {
    let t = if !timer.is_null() { *timer } else { gnu_ucrt_time64(core::ptr::null_mut()) };
    *STATIC_WIN_TM.get() = unix_sec_to_wintm(t);
    STATIC_WIN_TM.get()
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_localtime64(timer: *const i64) -> *mut WinTm {
    gnu_ucrt_gmtime64(timer)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_gmtime64_s(tm_out: *mut WinTm, timer: *const i64) -> i32 {
    if tm_out.is_null() || timer.is_null() {
        return 22;
    }
    *tm_out = unix_sec_to_wintm(*timer);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_localtime64_s(tm_out: *mut WinTm, timer: *const i64) -> i32 {
    gnu_ucrt_gmtime64_s(tm_out, timer)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_gmtime32_s(tm_out: *mut WinTm, timer: *const i32) -> i32 {
    if tm_out.is_null() || timer.is_null() {
        return 22;
    }
    *tm_out = unix_sec_to_wintm(*timer as i64);
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_localtime32_s(tm_out: *mut WinTm, timer: *const i32) -> i32 {
    gnu_ucrt_gmtime32_s(tm_out, timer)
}
}

#[repr(C)]
pub struct WinTimeb32 {
    time: i32,
    millitm: u16,
    timezone: i16,
    dstflag: i16,
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ftime32(tb: *mut WinTimeb32) -> i32 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_timespec_get(ts: *mut CTimeSpec, base: i32) -> i32 {
    if ts.is_null() {
        return 0;
    }
    let _ = clock_gettime(0, ts);
    if base == 0 { 1 } else { base }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_fgets(s: *mut u8, n: i32, stream: *mut c_void) -> *mut u8 {
    let st = norm_c_stream(stream);
    if s.is_null() || n <= 0 || st.is_null() {
        return core::ptr::null_mut();
    }
    fgets(s, n, st)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_putws(ws: *const u16) -> i32 {
    let out = norm_c_stream(gnu_ucrt_acrt_iob_func(1));
    let r = gnu_ucrt_fputws(ws, out);
    if r >= 0 && !out.is_null() {
        let _ = libc_fputc(b'\n' as i32, out);
    }
    r
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_feof(stream: *mut c_void) -> i32 {
    let st = norm_c_stream(stream);
    if st.is_null() { 1 } else { feof(st) }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ferror(stream: *mut c_void) -> i32 {
    let st = norm_c_stream(stream);
    if st.is_null() { 0 } else { ferror(st) }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_clearerr(stream: *mut c_void) {
    let st = norm_c_stream(stream);
    if !st.is_null() {
        clearerr(st);
    }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_fsopen(
    filename: *const u8,
    mode: *const u8,
    _shflag: i32,
) -> *mut c_void {
    gnu_ucrt_fopen(filename, mode)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wfsopen(
    filename: *const u16,
    mode: *const u16,
    _shflag: i32,
) -> *mut c_void {
    gnu_ucrt_wfopen(filename, mode)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wtempnam(_dir: *const u16, _prefix: *const u16) -> *mut u16 {
    let s = gnu_ucrt_wtmpnam(core::ptr::null_mut());
    gnu_ucrt_wcsdup(s)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getchar() -> i32 {
    gnu_ucrt_fgetc(gnu_ucrt_acrt_iob_func(0))
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getwchar() -> u16 {
    gnu_ucrt_fgetwc(gnu_ucrt_acrt_iob_func(0))
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_putwchar(wc: u16) -> u16 {
    gnu_ucrt_fputwc(wc, gnu_ucrt_acrt_iob_func(1))
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_creat(path: *const u8, pmode: i32) -> i32 {
    gnu_ucrt_open(path, 0x0301, pmode)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcreat(path: *const u16, pmode: i32) -> i32 {
    gnu_ucrt_wopen(path, 0x0301, pmode)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wremove(path: *const u16) -> i32 {
    gnu_ucrt_wunlink(path)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wgetenv(varname: *const u16) -> *mut u16 {
    static WENV_RING: SyncCell<[[u16; 512]; 8]> = SyncCell::new([[0u16; 512]; 8]);
    static WENV_IDX: AtomicUsize = AtomicUsize::new(0);
    if varname.is_null() {
        return core::ptr::null_mut();
    }
    let idx = WENV_IDX.fetch_add(1, Ordering::Relaxed) & 7;
    let ring = &mut *WENV_RING.get();
    let dst = ring[idx].as_mut_ptr();
    let n = crate::nt_hooks::cole_env::GetEnvironmentVariableW(varname, dst, 512);
    if n == 0 && *varname != 0 {
        return core::ptr::null_mut();
    }
    dst
}
}

// ============================================================================
// Extensiones completas UCRT / MSVCRT / KERNEL32 para CPython 3.12 + Ren'Py + SDL2
// ============================================================================

static CRT_DOSERRNO: SyncCell<u32> = SyncCell::new(0);
static CRT_SYS_NERR: SyncCell<i32> = SyncCell::new(43);
static CRT_SYS_ERRLIST: SyncCell<[*const u8; 44]> = SyncCell::new([b"Unknown error\0".as_ptr(); 44]);

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_doserrno() -> *mut u32 {
    CRT_DOSERRNO.get()
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_get_doserrno(out: *mut u32) -> i32 {
    if !out.is_null() {
        *out = *CRT_DOSERRNO.get();
    }
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_set_doserrno(val: u32) -> i32 {
    *CRT_DOSERRNO.get() = val;
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_sys_nerr() -> *mut i32 {
    CRT_SYS_NERR.get()
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_sys_errlist() -> *mut *const u8 {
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_kbhit() -> i32 {
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getch() -> i32 {
    -1
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getche() -> i32 {
    -1
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getwch() -> u16 {
    0xFFFF
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_getwche() -> u16 {
    0xFFFF
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_putch(c: i32) -> i32 {
    let b = (c & 0xFF) as u8;
    let _ = write(1, &b as *const u8, 1);
    c
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_putwch(c: u16) -> u16 {
    let b = (c & 0xFF) as u8;
    let _ = write(1, &b as *const u8, 1);
    c
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ungetch(c: i32) -> i32 {
    c
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_ungetwch(c: u16) -> u16 {
    c
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_heapmin() -> i32 {
    0
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_aligned_realloc(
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
        let old_sz = host_libc_malloc_usable_size(memblock);
        let copy_n = old_sz.min(size);
        if copy_n > 0 {
            memcpy(new_ptr, memblock, copy_n);
        }
        gnu_ucrt_aligned_free(memblock);
    }
    new_ptr
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_aligned_recalloc(
    memblock: *mut c_void,
    num: usize,
    size: usize,
    alignment: usize,
) -> *mut c_void {
    let total = num.saturating_mul(size);
    let old_sz = if !memblock.is_null() { host_libc_malloc_usable_size(memblock) } else { 0 };
    let new_ptr = gnu_ucrt_aligned_realloc(memblock, total, alignment);
    if !new_ptr.is_null() && total > old_sz {
        memset((new_ptr as *mut u8).add(old_sz) as *mut c_void, 0, total - old_sz);
    }
    new_ptr
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_aligned_msize(
    memblock: *mut c_void,
    _alignment: usize,
    _offset: usize,
) -> usize {
    if memblock.is_null() { 0 } else { host_libc_malloc_usable_size(memblock) }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mbrlen(
    s: *const u8,
    n: usize,
    _ps: *mut c_void,
) -> usize {
    if s.is_null() || n == 0 || *s == 0 { 0 } else { 1 }
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_isctype_l(c: i32, mask: i32, _loc: *mut c_void) -> i32 {
    gnu_ucrt_isctype(c, mask)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswalpha_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswalpha(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswalnum_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswalnum(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswblank_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswblank(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswcntrl_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswcntrl(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswctype_l(c: u16, mask: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswctype(c, mask)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswdigit_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswdigit(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswgraph_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswgraph(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswlower_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswlower(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswprint_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswprint(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswpunct_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswpunct(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswspace_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswspace(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswupper_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswupper(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_iswxdigit_l(c: u16, _loc: *mut c_void) -> i32 {
    gnu_ucrt_iswxdigit(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_towlower_l(c: u16, _loc: *mut c_void) -> u16 {
    gnu_ucrt_towlower(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_towupper_l(c: u16, _loc: *mut c_void) -> u16 {
    gnu_ucrt_towupper(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_tolower_l(c: i32, _loc: *mut c_void) -> i32 {
    gnu_ucrt_tolower(c)
}
}
cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_toupper_l(c: i32, _loc: *mut c_void) -> i32 {
    gnu_ucrt_toupper(c)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcscoll_l(
    s1: *const u16,
    s2: *const u16,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcscmp(s1, s2)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsicoll_l(
    s1: *const u16,
    s2: *const u16,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcsicmp(s1, s2)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsncoll_l(
    s1: *const u16,
    s2: *const u16,
    n: usize,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcsncmp(s1, s2, n)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsnicoll_l(
    s1: *const u16,
    s2: *const u16,
    n: usize,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcsnicmp(s1, s2, n)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strcoll_l(
    s1: *const u8,
    s2: *const u8,
    _loc: *mut c_void,
) -> i32 {
    if s1.is_null() || s2.is_null() {
        return 0;
    }
    strcmp(s1, s2)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_stricoll_l(
    s1: *const u8,
    s2: *const u8,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_stricmp(s1, s2)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcsxfrm_l(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strxfrm_l(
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
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strtoi64_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
    _loc: *mut c_void,
) -> i64 {
    gnu_ucrt_strtoll(nptr, endptr, base)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strtoui64_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
    _loc: *mut c_void,
) -> u64 {
    gnu_ucrt_strtoull(nptr, endptr, base)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strtol_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_strtol(nptr, endptr, base)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strtoul_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    base: i32,
    _loc: *mut c_void,
) -> u32 {
    gnu_ucrt_strtoul(nptr, endptr, base)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strtod_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    _loc: *mut c_void,
) -> f64 {
    gnu_ucrt_strtod(nptr, endptr)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_strtof_l(
    nptr: *const u8,
    endptr: *mut *mut u8,
    _loc: *mut c_void,
) -> f32 {
    gnu_ucrt_strtof(nptr, endptr)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstoi64_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
    _loc: *mut c_void,
) -> i64 {
    gnu_ucrt_wcstoll(nptr, endptr, base)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstoui64_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
    _loc: *mut c_void,
) -> u64 {
    gnu_ucrt_wcstoull(nptr, endptr, base)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstol_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcstol(nptr, endptr, base)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstoul_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    base: i32,
    _loc: *mut c_void,
) -> u32 {
    gnu_ucrt_wcstoul(nptr, endptr, base)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstod_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    _loc: *mut c_void,
) -> f64 {
    gnu_ucrt_wcstod(nptr, endptr)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstof_l(
    nptr: *const u16,
    endptr: *mut *mut u16,
    _loc: *mut c_void,
) -> f32 {
    gnu_ucrt_wcstof(nptr, endptr)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_lc_codepage_func() -> u32 {
    65001 // CP_UTF8
}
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

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_pctype_func() -> *const u16 {
    PCTYPE_TABLE.as_ptr().add(1)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_create_locale(_cat: i32, _locale: *const u8) -> *mut c_void {
    0x7FFF_0001usize as *mut c_void
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcreate_locale(_cat: i32, _locale: *const u16) -> *mut c_void {
    0x7FFF_0001usize as *mut c_void
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_free_locale(_loc: *mut c_void) {}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_get_current_locale() -> *mut c_void {
    0x7FFF_0001usize as *mut c_void
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mbtowc_l(
    pwc: *mut u16,
    s: *const u8,
    n: usize,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_mbtowc(pwc, s, n)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wctomb_l(
    s: *mut u8,
    wc: u16,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wctomb(s, wc)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wctomb_s_l(
    p_ret: *mut i32,
    s: *mut u8,
    sz: usize,
    wc: u16,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wctomb_s(p_ret, s, sz, wc)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mbstowcs_l(
    wcstr: *mut u16,
    mbstr: *const u8,
    count: usize,
    _loc: *mut c_void,
) -> usize {
    gnu_ucrt_mbstowcs(wcstr, mbstr, count)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_mbstowcs_s_l(
    p_ret: *mut usize,
    wcstr: *mut u16,
    size_in_words: usize,
    mbstr: *const u8,
    count: usize,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_mbstowcs_s(p_ret, wcstr, size_in_words, mbstr, count)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstombs_l(
    mbstr: *mut u8,
    wcstr: *const u16,
    count: usize,
    _loc: *mut c_void,
) -> usize {
    gnu_ucrt_wcstombs(mbstr, wcstr, count)
}
}

cole_sys::cole_cdecl! {
pub unsafe fn gnu_ucrt_wcstombs_s_l(
    p_ret: *mut usize,
    mbstr: *mut u8,
    size_in_bytes: usize,
    wcstr: *const u16,
    count: usize,
    _loc: *mut c_void,
) -> i32 {
    gnu_ucrt_wcstombs_s(p_ret, mbstr, size_in_bytes, wcstr, count)
}
}

// ---------------------------------------------------------------------------
// MinGW / MSVCRT extras (Godot 4 / GoingFlat)
// ---------------------------------------------------------------------------

pub static mut CRT_INITENV: *mut *mut u8 = core::ptr::null_mut();
static CRT_MAXSTDIO: AtomicI32 = AtomicI32::new(2048);
static CRT_ERROR_MODE: AtomicI32 = AtomicI32::new(0);

pub unsafe fn gnu_ucrt_initenv_ptr() -> usize {
    if CRT_INITENV.is_null() {
        CRT_INITENV = cole_sys::vtable::shared_runtime().crt_environ;
    }
    (&raw mut CRT_INITENV) as usize
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_getpid() -> i32 {
    cole_sys::posix::getpid()
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_getmaxstdio() -> i32 {
    CRT_MAXSTDIO.load(Ordering::Relaxed)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_setmaxstdio(newmax: i32) -> i32 {
    if newmax < 20 || newmax > 8192 {
        return -1;
    }
    CRT_MAXSTDIO.store(newmax, Ordering::Relaxed);
    newmax
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_set_error_mode(mode: i32) -> i32 {
    if mode == 3 {
        return CRT_ERROR_MODE.load(Ordering::Relaxed);
    }
    CRT_ERROR_MODE.swap(mode, Ordering::Relaxed)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ucrt_vscprintf(
    fmt: *const u8,
    arglist: *const u64,
) -> i32 {
    if fmt.is_null() {
        return -1;
    }
    let mut tmp = [0u8; 4096];
    crate::base::cole_crt_vsnprintf(tmp.as_mut_ptr(), tmp.len(), fmt, arglist)
}
}
