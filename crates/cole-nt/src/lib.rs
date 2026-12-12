//! Cero dependencia de `glibc` (`NEEDED: ninguno`).
//! `libcole-nt.so` — Subsistema ejecutivo NT / KERNEL32 / NTDLL / PSAPI / Version 100% `no_std`.
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, suspicious_runtime_symbol_definitions, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

#[path = "ext_hooks.rs"]
pub mod ext_hooks;
#[path = "k32_ntdll/mod.rs"]
pub mod k32_ntdll;
#[path = "fs/mod.rs"]
pub mod cole_fs;
#[path = "sync/mod.rs"]
pub mod cole_sync;
#[path = "virt/mod.rs"]
pub mod cole_virt;
#[path = "time/mod.rs"]
pub mod cole_time;
#[path = "env/mod.rs"]
pub mod cole_env;
#[path = "locale/mod.rs"]
pub mod cole_locale;
#[path = "console/mod.rs"]
pub mod cole_console;
#[path = "rtl/mod.rs"]
pub mod cole_rtl;
#[path = "sys/mod.rs"]
pub mod nt_sys;
#[path = "iocp/mod.rs"]
pub mod cole_iocp;
#[path = "version/mod.rs"]
pub mod cole_version;
#[path = "ipc/mod.rs"]
pub mod cole_ipc;

pub use cole_sys::SyncCell;
use cole_sys::vtable::{ColeHostVtable, register_host_vtable};

static CRT_WCMDLN: SyncCell<*mut u16> = SyncCell::new(core::ptr::null_mut());

#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}


// ---------------------------------------------------------------------------
// Implementaciones reales de KERNEL32 sobre syscalls/APIs de Linux
// ---------------------------------------------------------------------------

struct ThreadStackSlot {
    tid: core::sync::atomic::AtomicI32,
    bytes: core::sync::atomic::AtomicU32,
}

impl ThreadStackSlot {
    const fn new() -> Self {
        Self {
            tid: core::sync::atomic::AtomicI32::new(0),
            bytes: core::sync::atomic::AtomicU32::new(0),
        }
    }
}

static THREAD_STACK_SLOTS: [ThreadStackSlot; 64] = [const { ThreadStackSlot::new() }; 64];
static WS_MIN_BYTES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static WS_MAX_BYTES: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[repr(C)]
struct LinuxStackT {
    ss_sp: *mut core::ffi::c_void,
    ss_flags: i32,
    _pad: i32,
    ss_size: usize,
}

#[repr(C)]
struct LinuxPollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
pub struct WinProcessorNumber {
    group: u16,
    number: u8,
    reserved: u8,
}

#[repr(C)]
pub struct WinKeyEventRecord {
    b_key_down: i32,
    w_repeat_count: u16,
    w_virtual_key_code: u16,
    w_virtual_scan_code: u16,
    ascii_char: u8,
    _pad_char: u8,
    dw_control_key_state: u32,
}

#[repr(C)]
pub struct WinInputRecord {
    event_type: u16,
    _pad: u16,
    key_event: WinKeyEventRecord,
}

unsafe fn ensure_ws_defaults() -> (usize, usize) {
    let cur_min = WS_MIN_BYTES.load(core::sync::atomic::Ordering::Acquire);
    let cur_max = WS_MAX_BYTES.load(core::sync::atomic::Ordering::Acquire);
    if cur_min != 0 && cur_max != 0 {
        return (cur_min, cur_max);
    }
    let pages = cole_sys::posix::sysconf(85); // _SC_PHYS_PAGES
    let psize = cole_sys::posix::sysconf(30); // _SC_PAGESIZE
    let total = if pages > 0 && psize > 0 {
        (pages as usize).saturating_mul(psize as usize)
    } else {
        512 * 1024 * 1024
    };
    let def_min = 200 * 1024;
    let def_max = (total / 2).max(64 * 1024 * 1024);
    let _ = WS_MIN_BYTES.compare_exchange(
        0,
        def_min,
        core::sync::atomic::Ordering::AcqRel,
        core::sync::atomic::Ordering::Acquire,
    );
    let _ = WS_MAX_BYTES.compare_exchange(
        0,
        def_max,
        core::sync::atomic::Ordering::AcqRel,
        core::sync::atomic::Ordering::Acquire,
    );
    (
        WS_MIN_BYTES.load(core::sync::atomic::Ordering::Acquire),
        WS_MAX_BYTES.load(core::sync::atomic::Ordering::Acquire),
    )
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadStackGuarantee(stack_size_in_bytes: *mut u32) -> i32 {
    if stack_size_in_bytes.is_null() {
        cole_sys::types::set_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let tid = cole_sys::posix::gettid();
    let req = *stack_size_in_bytes;

    // Buscar o asignar slot por hilo (tid)
    let mut slot_idx: Option<usize> = None;
    for i in 0..THREAD_STACK_SLOTS.len() {
        let t = THREAD_STACK_SLOTS[i].tid.load(core::sync::atomic::Ordering::Acquire);
        if t == tid {
            slot_idx = Some(i);
            break;
        }
        if t == 0 && slot_idx.is_none() {
            if THREAD_STACK_SLOTS[i]
                .tid
                .compare_exchange(
                    0,
                    tid,
                    core::sync::atomic::Ordering::AcqRel,
                    core::sync::atomic::Ordering::Acquire,
                )
                .is_ok()
            {
                slot_idx = Some(i);
                break;
            }
        }
    }

    let prev = match slot_idx {
        Some(idx) => THREAD_STACK_SLOTS[idx].bytes.load(core::sync::atomic::Ordering::Acquire),
        None => 0,
    };

    if req > 0 {
        // Validar contra el tamano real de pila del hilo en Linux
        let mut attr = [0u8; 64];
        let mut stack_addr: *mut core::ffi::c_void = core::ptr::null_mut();
        let mut stack_size: usize = 0;
        if cole_sys::posix::pthread_getattr_np(cole_sys::posix::pthread_self(), attr.as_mut_ptr()) == 0 {
            let ok = cole_sys::posix::pthread_attr_getstack(
                attr.as_ptr(),
                &mut stack_addr,
                &mut stack_size,
            );
            cole_sys::posix::pthread_attr_destroy(attr.as_mut_ptr());
            if ok == 0 && stack_size > 8192 && (req as usize) >= stack_size.saturating_sub(4096) {
                cole_sys::types::set_last_error(87); // ERROR_INVALID_PARAMETER
                return 0;
            }
        }

        let aligned = (req.saturating_add(0xFFF)) & !0xFFF;
        // Instalar sigaltstack real en Linux si el hilo pidio una garantia mayor
        if aligned > prev {
            let alt_sz = (aligned as usize).max(32768);
            let mem = cole_sys::posix::mmap(
                core::ptr::null_mut(),
                alt_sz,
                3,       // PROT_READ | PROT_WRITE
                0x22,    // MAP_PRIVATE | MAP_ANONYMOUS
                -1,
                0,
            );
            if !mem.is_null() && (mem as isize) != -1 {
                let ss = LinuxStackT {
                    ss_sp: mem,
                    ss_flags: 0,
                    _pad: 0,
                    ss_size: alt_sz,
                };
                #[cfg(target_arch = "x86_64")]
                let ret = cole_sys::syscall::raw::syscall2(131, &ss as *const LinuxStackT as usize, 0);
                #[cfg(target_arch = "x86")]
                let ret = cole_sys::syscall::raw::syscall2(186, &ss as *const LinuxStackT as usize, 0);
                let _ = ret;
            }
            if let Some(idx) = slot_idx {
                THREAD_STACK_SLOTS[idx]
                    .bytes
                    .store(aligned, core::sync::atomic::Ordering::Release);
            }
        }
    }

    *stack_size_in_bytes = prev;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCurrentProcessorNumberEx(proc_num: *mut WinProcessorNumber) {
    if proc_num.is_null() {
        return;
    }
    let c = cole_sys::posix::sched_getcpu();
    let cpu = if c < 0 { 0u32 } else { c as u32 };
    (*proc_num).group = (cpu / 64) as u16;
    (*proc_num).number = (cpu % 64) as u8;
    (*proc_num).reserved = 0;
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcessWorkingSetSize(
    _h: usize,
    min: *mut usize,
    max: *mut usize,
) -> i32 {
    if min.is_null() || max.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    let (cur_min, cur_max) = ensure_ws_defaults();
    *min = cur_min;
    *max = cur_max;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetProcessWorkingSetSize(_h: usize, min: usize, max: usize) -> i32 {
    let _ = ensure_ws_defaults();
    // (-1, -1) en Win32 solicita vaciar paginas inactivas del working set
    if min == usize::MAX && max == usize::MAX {
        return 1;
    }
    if min == 0 || max == 0 || min > max {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    WS_MIN_BYTES.store(min, core::sync::atomic::Ordering::Release);
    WS_MAX_BYTES.store(max, core::sync::atomic::Ordering::Release);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LocalReAlloc(
    hmem: *mut core::ffi::c_void,
    bytes: usize,
    flags: u32,
) -> *mut core::ffi::c_void {
    const LMEM_ZEROINIT: u32 = 0x0040;
    let sz = bytes.max(1);
    let p = if hmem.is_null() {
        if flags & LMEM_ZEROINIT != 0 {
            cole_sys::posix::calloc(1, sz)
        } else {
            cole_sys::posix::malloc(sz)
        }
    } else {
        cole_sys::posix::realloc(hmem, sz)
    };
    if p.is_null() {
        cole_sys::types::set_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
    }
    p
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GlobalReAlloc(
    hmem: *mut core::ffi::c_void,
    bytes: usize,
    flags: u32,
) -> *mut core::ffi::c_void {
    LocalReAlloc(hmem, bytes, flags)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PeekConsoleInputA(
    _h: usize,
    buf: *mut WinInputRecord,
    len: u32,
    read: *mut u32,
) -> i32 {
    if read.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    *read = 0;
    if buf.is_null() || len == 0 {
        return 1;
    }
    let mut pfd = LinuxPollFd {
        fd: 0, // STDIN_FILENO
        events: 1, // POLLIN
        revents: 0,
    };
    let pr = cole_sys::posix::poll(&mut pfd, 1, 0);
    if pr > 0 && (pfd.revents & 1) != 0 {
        let mut ch: u8 = 0;
        let nr = cole_sys::posix::read(0, &mut ch as *mut u8 as *mut core::ffi::c_void, 1);
        if nr == 1 {
            (*buf).event_type = 1; // KEY_EVENT
            (*buf)._pad = 0;
            (*buf).key_event = WinKeyEventRecord {
                b_key_down: 1,
                w_repeat_count: 1,
                w_virtual_key_code: ch as u16,
                w_virtual_scan_code: 0,
                ascii_char: ch,
                _pad_char: 0,
                dw_control_key_state: 0,
            };
            *read = 1;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VerLanguageNameW(lang: u32, buf: *mut u16, size: u32) -> u32 {
    if buf.is_null() || size == 0 {
        return 0;
    }
    let name: &[u8] = match lang & 0xFFFF {
        0x0409 => b"English (United States)",
        0x0809 => b"English (United Kingdom)",
        0x040A => b"Spanish (Spain)",
        0x080A => b"Spanish (Mexico)",
        0x2C0A => b"Spanish (Argentina)",
        0x0411 => b"Japanese (Japan)",
        0x0804 => b"Chinese (Simplified, PRC)",
        0x0404 => b"Chinese (Traditional, Taiwan)",
        0x0412 => b"Korean (Korea)",
        0x040C => b"French (France)",
        0x0407 => b"German (Germany)",
        0x0410 => b"Italian (Italy)",
        0x0416 => b"Portuguese (Brazil)",
        0x0419 => b"Russian (Russia)",
        other => match other & 0x03FF {
            0x09 => b"English",
            0x0A => b"Spanish",
            0x11 => b"Japanese",
            0x04 => b"Chinese",
            0x12 => b"Korean",
            0x0C => b"French",
            0x07 => b"German",
            0x10 => b"Italian",
            0x16 => b"Portuguese",
            0x19 => b"Russian",
            _ => b"Language Neutral",
        },
    };
    let n = name.len().min((size as usize).saturating_sub(1));
    for i in 0..n {
        *buf.add(i) = name[i] as u16;
    }
    *buf.add(n) = 0;
    n as u32
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCurrentThreadStackLimits(
    low_limit: *mut usize,
    high_limit: *mut usize,
) {
    let mut sb: usize;
    let mut sl: usize;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "mov {0}, gs:[0x08]",
        "mov {1}, gs:[0x10]",
        out(reg) sb,
        out(reg) sl,
        options(nostack, readonly, preserves_flags)
    );
    #[cfg(target_arch = "x86")]
    core::arch::asm!(
        "mov {0}, fs:[0x04]",
        "mov {1}, fs:[0x08]",
        out(reg) sb,
        out(reg) sl,
        options(nostack, readonly, preserves_flags)
    );
    if sb == 0 || sl == 0 || sb <= sl {
        unsafe extern "C" {
            fn pthread_self() -> usize;
            fn pthread_getattr_np(thread: usize, attr: *mut [u8; 64]) -> i32;
            fn pthread_attr_getstack(attr: *const [u8; 64], stackaddr: *mut *mut core::ffi::c_void, stacksize: *mut usize) -> i32;
            fn pthread_attr_destroy(attr: *mut [u8; 64]) -> i32;
        }
        let mut attr = [0u8; 64];
        if pthread_getattr_np(pthread_self(), &mut attr) == 0 {
            let mut addr: *mut core::ffi::c_void = core::ptr::null_mut();
            let mut sz: usize = 0;
            if pthread_attr_getstack(&attr, &mut addr, &mut sz) == 0 && !addr.is_null() && sz > 0 {
                sl = addr as usize;
                sb = sl.saturating_add(sz);
            }
            let _ = pthread_attr_destroy(&mut attr);
        }
    }
    if !low_limit.is_null() {
        *low_limit = sl;
    }
    if !high_limit.is_null() {
        *high_limit = sb;
    }
}
}

#[repr(C)]
pub struct CpInfoExW {
    pub max_char_size: u32,
    pub default_char: [u8; 2],
    pub lead_byte: [u8; 12],
    pub unicode_default_char: u16,
    pub code_page: u32,
    pub code_page_name: [u16; 260],
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCPInfoExW(
    code_page: u32,
    dw_flags: u32,
    lp_cp_info_ex: *mut CpInfoExW,
) -> i32 {
    if lp_cp_info_ex.is_null() || dw_flags != 0 {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    let resolved = match code_page {
        0 | 3 => 1252, // CP_ACP / CP_THREAD_ACP
        1 => 437,      // CP_OEMCP
        2 => 10000,    // CP_MACCP
        other => other,
    };
    let mut info = CpInfoExW {
        max_char_size: 1,
        default_char: [b'?', 0],
        lead_byte: [0u8; 12],
        unicode_default_char: b'?' as u16,
        code_page: resolved,
        code_page_name: [0u16; 260],
    };
    let name: &[u8] = match resolved {
        65001 => {
            info.max_char_size = 4;
            info.unicode_default_char = 0xFFFD;
            b"65001 (UTF-8)"
        }
        1252 => b"1252  (ANSI - Latin I)",
        437 => b"437   (OEM - United States)",
        932 => {
            info.max_char_size = 2;
            info.lead_byte[0] = 0x81;
            info.lead_byte[1] = 0x9F;
            info.lead_byte[2] = 0xE0;
            info.lead_byte[3] = 0xFC;
            b"932   (ANSI/OEM - Japanese Shift-JIS)"
        }
        936 => {
            info.max_char_size = 2;
            info.lead_byte[0] = 0x81;
            info.lead_byte[1] = 0xFE;
            b"936   (ANSI/OEM - Simplified Chinese GBK)"
        }
        949 => {
            info.max_char_size = 2;
            info.lead_byte[0] = 0x81;
            info.lead_byte[1] = 0xFE;
            b"949   (ANSI/OEM - Korean)"
        }
        950 => {
            info.max_char_size = 2;
            info.lead_byte[0] = 0x81;
            info.lead_byte[1] = 0xFE;
            b"950   (ANSI/OEM - Traditional Chinese Big5)"
        }
        1200 => {
            info.max_char_size = 2;
            b"1200  (Unicode UTF-16LE)"
        }
        1201 => {
            info.max_char_size = 2;
            b"1201  (Unicode UTF-16BE)"
        }
        _ => b"1252  (ANSI - Latin I)",
    };
    let n = name.len().min(259);
    for i in 0..n {
        info.code_page_name[i] = name[i] as u16;
    }
    *lp_cp_info_ex = info;
    1
}
}


// --- 32-bit KERNEL32 / MPR exports ---
cole_sys::cole_winapi! {
pub unsafe fn InterlockedIncrement(addend: *mut i32) -> i32 {
    if addend.is_null() { return 0; }
    let a = &*(addend as *const core::sync::atomic::AtomicI32);
    a.fetch_add(1, core::sync::atomic::Ordering::SeqCst).wrapping_add(1)
}
}
cole_sys::cole_winapi! {
pub unsafe fn InterlockedDecrement(addend: *mut i32) -> i32 {
    if addend.is_null() { return 0; }
    let a = &*(addend as *const core::sync::atomic::AtomicI32);
    a.fetch_sub(1, core::sync::atomic::Ordering::SeqCst).wrapping_sub(1)
}
}
cole_sys::cole_winapi! {
pub unsafe fn InterlockedCompareExchange(dest: *mut i32, exch: i32, cmp: i32) -> i32 {
    if dest.is_null() { return 0; }
    let a = &*(dest as *const core::sync::atomic::AtomicI32);
    match a.compare_exchange(cmp, exch, core::sync::atomic::Ordering::SeqCst, core::sync::atomic::Ordering::SeqCst) {
        Ok(v) => v,
        Err(v) => v,
    }
}
}
cole_sys::cole_winapi! {
pub unsafe fn InterlockedExchange(target: *mut i32, val: i32) -> i32 {
    if target.is_null() { return 0; }
    let a = &*(target as *const core::sync::atomic::AtomicI32);
    a.swap(val, core::sync::atomic::Ordering::SeqCst)
}
}
cole_sys::cole_winapi! {
pub unsafe fn InterlockedExchangeAdd(addend: *mut i32, val: i32) -> i32 {
    if addend.is_null() { return 0; }
    let a = &*(addend as *const core::sync::atomic::AtomicI32);
    a.fetch_add(val, core::sync::atomic::Ordering::SeqCst)
}
}

cole_sys::cole_winapi! {
pub unsafe fn IsBadReadPtr(lp: *const core::ffi::c_void, ucb: usize) -> i32 {
    if ucb == 0 { return 0; }
    if lp.is_null() { return 1; }
    let start = lp as usize;
    let end = match start.checked_add(ucb - 1) {
        Some(e) => e,
        None => return 1,
    };
    if !cole_sys::types::is_valid_user_ptr(start) || !cole_sys::types::is_valid_user_ptr(end) {
        return 1;
    }
    let page_start = start & !0xFFF;
    let page_end = (end & !0xFFF) + 0x1000;
    let ms = cole_sys::syscall::raw::syscall3(
        cole_sys::syscall::raw::nr::MSYNC,
        page_start,
        page_end - page_start,
        0,
    );
    if ms == 0 { 0 } else { 1 }
}
}

cole_sys::cole_winapi! {
pub unsafe fn IsBadWritePtr(lp: *mut core::ffi::c_void, ucb: usize) -> i32 {
    IsBadReadPtr(lp as *const core::ffi::c_void, ucb)
}
}

cole_sys::cole_winapi! {
pub unsafe fn IsBadCodePtr(lpfn: *const core::ffi::c_void) -> i32 {
    IsBadReadPtr(lpfn, 1)
}
}

cole_sys::cole_winapi! {
pub unsafe fn IsBadStringPtrA(lpsz: *const u8, ucch_max: usize) -> i32 {
    if ucch_max == 0 { return 0; }
    if lpsz.is_null() { return 1; }
    IsBadReadPtr(lpsz as *const core::ffi::c_void, 1)
}
}

cole_sys::cole_winapi! {
pub unsafe fn IsBadStringPtrW(lpsz: *const u16, ucch_max: usize) -> i32 {
    if ucch_max == 0 { return 0; }
    if lpsz.is_null() { return 1; }
    IsBadReadPtr(lpsz as *const core::ffi::c_void, 2)
}
}

cole_sys::cole_winapi! {
pub unsafe fn HeapWalk(_h_heap: cole_sys::types::ColeHandle, _lp_entry: *mut core::ffi::c_void) -> i32 {
    cole_sys::types::set_last_error(259); // ERROR_NO_MORE_ITEMS
    0
}
}

struct AtomSlot {
    used: bool,
    refs: u32,
    len: u16,
    name: [u16; 128],
}
const MAX_ATOMS: usize = 256;
static GLOBAL_ATOMS: cole_sys::SyncCell<[AtomSlot; MAX_ATOMS]> = cole_sys::SyncCell::new(
    [const { AtomSlot { used: false, refs: 0, len: 0, name: [0u16; 128] } }; MAX_ATOMS]
);

cole_sys::cole_winapi! {
pub unsafe fn GlobalAddAtomW(lp_string: *const u16) -> u16 {
    if lp_string.is_null() { return 0; }
    let addr = lp_string as usize;
    if addr < 0x10000 { return addr as u16; }
    let mut len = 0usize;
    while len < 127 && *lp_string.add(len) != 0 { len += 1; }
    let slice = core::slice::from_raw_parts(lp_string, len);
    let table = &mut *GLOBAL_ATOMS.get();
    for i in 0..MAX_ATOMS {
        if table[i].used && table[i].len as usize == len && &table[i].name[..len] == slice {
            table[i].refs += 1;
            return (0xC000 + i) as u16;
        }
    }
    for i in 0..MAX_ATOMS {
        if !table[i].used {
            table[i].used = true;
            table[i].refs = 1;
            table[i].len = len as u16;
            table[i].name[..len].copy_from_slice(slice);
            table[i].name[len] = 0;
            return (0xC000 + i) as u16;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn GlobalAddAtomA(lp_string: *const u8) -> u16 {
    if lp_string.is_null() { return 0; }
    let addr = lp_string as usize;
    if addr < 0x10000 { return addr as u16; }
    let mut w = [0u16; 128];
    let mut i = 0usize;
    while i < 127 && *lp_string.add(i) != 0 {
        w[i] = *lp_string.add(i) as u16;
        i += 1;
    }
    w[i] = 0;
    GlobalAddAtomW(w.as_ptr())
}
}

cole_sys::cole_winapi! {
pub unsafe fn GlobalDeleteAtom(n_atom: u16) -> u16 {
    if n_atom < 0xC000 { return 0; }
    let idx = (n_atom - 0xC000) as usize;
    if idx < MAX_ATOMS {
        let table = &mut *GLOBAL_ATOMS.get();
        if table[idx].used {
            if table[idx].refs > 1 {
                table[idx].refs -= 1;
            } else {
                table[idx].used = false;
                table[idx].refs = 0;
            }
        }
    }
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn GlobalFindAtomW(lp_string: *const u16) -> u16 {
    if lp_string.is_null() { return 0; }
    let mut len = 0usize;
    while len < 127 && *lp_string.add(len) != 0 { len += 1; }
    let slice = core::slice::from_raw_parts(lp_string, len);
    let table = &*GLOBAL_ATOMS.get();
    for i in 0..MAX_ATOMS {
        if table[i].used && table[i].len as usize == len && &table[i].name[..len] == slice {
            return (0xC000 + i) as u16;
        }
    }
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn GlobalGetAtomNameW(n_atom: u16, lp_buffer: *mut u16, n_size: i32) -> u32 {
    if lp_buffer.is_null() || n_size <= 0 || n_atom < 0xC000 { return 0; }
    let idx = (n_atom - 0xC000) as usize;
    if idx >= MAX_ATOMS { return 0; }
    let table = &*GLOBAL_ATOMS.get();
    if !table[idx].used { return 0; }
    let copy_n = (table[idx].len as usize).min((n_size - 1) as usize);
    core::ptr::copy_nonoverlapping(table[idx].name.as_ptr(), lp_buffer, copy_n);
    *lp_buffer.add(copy_n) = 0;
    copy_n as u32
}
}

cole_sys::cole_winapi! {
pub unsafe fn LocalSize(h_mem: cole_sys::types::ColeHandle) -> usize {
    if h_mem.is_null() { 0 } else { 4096 }
}
}
cole_sys::cole_winapi! {
pub unsafe fn LocalLock(h_mem: cole_sys::types::ColeHandle) -> *mut core::ffi::c_void {
    h_mem
}
}
cole_sys::cole_winapi! {
pub unsafe fn LocalUnlock(_h_mem: cole_sys::types::ColeHandle) -> i32 {
    1
}
}
cole_sys::cole_winapi! {
pub unsafe fn GlobalSize(h_mem: cole_sys::types::ColeHandle) -> usize {
    if h_mem.is_null() { 0 } else { 4096 }
}
}
cole_sys::cole_winapi! {
pub unsafe fn GlobalUnlock(_h_mem: cole_sys::types::ColeHandle) -> i32 {
    1
}
}
cole_sys::cole_winapi! {
pub unsafe fn WNetGetUniversalNameW(
    _lp_local_path: *const u16,
    _dw_info_level: u32,
    _lp_buffer: *mut core::ffi::c_void,
    _lp_buffer_size: *mut u32,
) -> u32 {
    2250 // ERROR_NOT_CONNECTED (unidad local C:\)
}
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_nt_resolve_symbol(name: *const u8, len: usize) -> usize {
    if name.is_null() || len == 0 {
        return 0;
    }
    let sym = core::slice::from_raw_parts(name, len);
    let p = crate::cole_locale::lookup(sym);
    if p != 0 {
        return p;
    }
    match sym {
        b"GetWriteWatch" => return fn_addr(crate::cole_virt::GetWriteWatch as *const ()),
        b"ResetWriteWatch" => return fn_addr(crate::cole_virt::ResetWriteWatch as *const ()),
        b"CreateMutexW" => return fn_addr(crate::cole_sync::CreateMutexW as *const ()),
        b"CreateMutexA" => return fn_addr(crate::cole_sync::CreateMutexA as *const ()),
        b"CreateMutexExW" => return fn_addr(crate::cole_sync::CreateMutexExW as *const ()),
        b"CreateMutexExA" => return fn_addr(crate::cole_sync::CreateMutexExA as *const ()),
        b"OpenMutexW" => return fn_addr(crate::cole_sync::OpenMutexW as *const ()),
        b"OpenMutexA" => return fn_addr(crate::cole_sync::OpenMutexA as *const ()),
        b"ReleaseMutex" => return fn_addr(crate::cole_sync::ReleaseMutex as *const ()),
        b"QueueUserAPC" => return fn_addr(crate::cole_sync::QueueUserAPC as *const ()),
        b"GetExitCodeThread" => return fn_addr(crate::cole_sync::GetExitCodeThread as *const ()),
        b"GetSystemTimes" => return fn_addr(crate::cole_time::GetSystemTimes as *const ()),
        b"GetProcessTimes" => return fn_addr(crate::cole_time::GetProcessTimes as *const ()),
        b"GetDynamicTimeZoneInformation" => return fn_addr(crate::cole_time::GetDynamicTimeZoneInformation as *const ()),
        b"GetTimeZoneInformationForYear" => return fn_addr(crate::cole_time::GetTimeZoneInformationForYear as *const ()),
        b"TzSpecificLocalTimeToSystemTime" => return fn_addr(crate::cole_time::TzSpecificLocalTimeToSystemTime as *const ()),
        b"CreateFileMappingW" => return fn_addr(crate::cole_fs::CreateFileMappingW as *const ()),
        b"CreateFileMappingA" => return fn_addr(crate::cole_fs::CreateFileMappingA as *const ()),
        b"OpenFileMappingW" => return fn_addr(crate::cole_fs::OpenFileMappingW as *const ()),
        b"OpenFileMappingA" => return fn_addr(crate::cole_fs::OpenFileMappingA as *const ()),
        b"MapViewOfFile" => return fn_addr(crate::cole_fs::MapViewOfFile as *const ()),
        b"MapViewOfFileEx" => return fn_addr(crate::cole_fs::MapViewOfFileEx as *const ()),
        b"UnmapViewOfFile" => return fn_addr(crate::cole_fs::UnmapViewOfFile as *const ()),
        b"FlushViewOfFile" => return fn_addr(crate::cole_fs::FlushViewOfFile as *const ()),
        b"GetThreadLocale" => return fn_addr(crate::cole_env::GetThreadLocale as *const ()),
        b"SetThreadLocale" => return fn_addr(crate::cole_env::SetThreadLocale as *const ()),
        b"GetSystemDefaultLCID" => return fn_addr(crate::cole_env::GetSystemDefaultLCID as *const ()),
        b"GetSystemDefaultLangID" => return fn_addr(crate::cole_env::GetSystemDefaultLangID as *const ()),
        b"GetUserDefaultLangID" => return fn_addr(crate::cole_env::GetUserDefaultLangID as *const ()),
        b"GetSystemDefaultUILanguage" => return fn_addr(crate::cole_env::GetSystemDefaultUILanguage as *const ()),
        b"GetUserDefaultUILanguage" => return fn_addr(crate::cole_env::GetUserDefaultUILanguage as *const ()),
        b"GetSystemDefaultLocaleName" => return fn_addr(crate::cole_env::GetSystemDefaultLocaleName as *const ()),
        b"AreFileApisANSI" => return fn_addr(crate::cole_env::AreFileApisANSI as *const ()),
        b"SetFileApisToANSI" => return fn_addr(crate::cole_env::SetFileApisToANSI as *const ()),
        b"SetFileApisToOEM" => return fn_addr(crate::cole_env::SetFileApisToOEM as *const ()),
        b"GetEnvironmentStrings" => return fn_addr(crate::cole_env::GetEnvironmentStrings as *const ()),
        b"GetEnvironmentStringsA" => return fn_addr(crate::cole_env::GetEnvironmentStringsA as *const ()),
        b"FreeEnvironmentStringsA" => return fn_addr(crate::cole_env::FreeEnvironmentStringsA as *const ()),
        b"K32GetProcessImageFileNameW" | b"GetProcessImageFileNameW" => { return fn_addr(crate::nt_sys::K32GetProcessImageFileNameW as *const ()) }
        b"K32GetProcessImageFileNameA" | b"GetProcessImageFileNameA" => { return fn_addr(crate::nt_sys::K32GetProcessImageFileNameA as *const ()) }
        b"QueryFullProcessImageNameW" => return fn_addr(crate::nt_sys::QueryFullProcessImageNameW as *const ()),
        b"QueryFullProcessImageNameA" => return fn_addr(crate::nt_sys::QueryFullProcessImageNameA as *const ()),
        b"K32GetProcessMemoryInfo" | b"GetProcessMemoryInfo" => { return fn_addr(crate::nt_sys::K32GetProcessMemoryInfo as *const ()) }
        b"RtlCaptureStackBackTrace" | b"CaptureStackBackTrace" => { return fn_addr(crate::cole_rtl::RtlCaptureStackBackTrace as *const ()) }
        b"PathCanonicalizeW" => return fn_addr(crate::cole_fs::PathCanonicalizeW as *const ()),
        b"PathCanonicalizeA" => return fn_addr(crate::cole_fs::PathCanonicalizeA as *const ()),
        b"PathFileExistsW" => return fn_addr(crate::cole_fs::PathFileExistsW as *const ()),
        b"PathFindFileNameW" => return fn_addr(crate::cole_fs::PathFindFileNameW as *const ()),
        b"PathCombineW" => return fn_addr(crate::cole_fs::PathCombineW as *const ()),
        b"timeGetTime" => return fn_addr(crate::cole_time::timeGetTime as *const ()),
        b"timeBeginPeriod" => return fn_addr(crate::cole_time::timeBeginPeriod as *const ()),
        b"timeEndPeriod" => return fn_addr(crate::cole_time::timeEndPeriod as *const ()),
        b"timeSetEvent" => return fn_addr(crate::cole_time::timeSetEvent as *const ()),
        b"timeKillEvent" => return fn_addr(crate::cole_time::timeKillEvent as *const ()),
        b"CreateSemaphoreW" => return fn_addr(crate::cole_sync::CreateSemaphoreW as *const ()),
        b"CreateThreadpoolWork" => return fn_addr(crate::cole_sync::CreateThreadpoolWork as *const ()),
        b"SubmitThreadpoolWork" => return fn_addr(crate::cole_sync::SubmitThreadpoolWork as *const ()),
        b"CloseThreadpoolWork" => return fn_addr(crate::cole_sync::CloseThreadpoolWork as *const ()),
        b"CreateThreadpoolTimer" => return fn_addr(crate::cole_sync::CreateThreadpoolTimer as *const ()),
        b"SetThreadpoolTimer" => return fn_addr(crate::cole_sync::SetThreadpoolTimer as *const ()),
        b"WaitForThreadpoolTimerCallbacks" => return fn_addr(crate::cole_sync::WaitForThreadpoolTimerCallbacks as *const ()),
        b"CloseThreadpoolTimer" => return fn_addr(crate::cole_sync::CloseThreadpoolTimer as *const ()),
        b"CreateThreadpoolWait" => return fn_addr(crate::cole_sync::CreateThreadpoolWait as *const ()),
        b"SetThreadpoolWait" => return fn_addr(crate::cole_sync::SetThreadpoolWait as *const ()),
        b"CloseThreadpoolWait" => return fn_addr(crate::cole_sync::CloseThreadpoolWait as *const ()),
        b"FreeLibraryWhenCallbackReturns" => return fn_addr(crate::cole_sync::FreeLibraryWhenCallbackReturns as *const ()),
        b"FlushProcessWriteBuffers" => return fn_addr(crate::nt_sys::FlushProcessWriteBuffers as *const ()),
        b"GetCurrentProcessorNumber" => return fn_addr(crate::nt_sys::GetCurrentProcessorNumber as *const ()),
        b"GetCurrentPackageId" => return fn_addr(crate::nt_sys::GetCurrentPackageId as *const ()),
        b"GetSystemTimePreciseAsFileTime" => return fn_addr(crate::cole_time::GetSystemTimePreciseAsFileTime as *const ()),
        b"CompareStringEx" => return fn_addr(crate::cole_env::CompareStringEx as *const ()),
        b"GetLocaleInfoEx" => return fn_addr(crate::cole_env::GetLocaleInfoEx as *const ()),
        b"LCMapStringEx" => return fn_addr(crate::cole_env::LCMapStringEx as *const ()),
        b"CreateSymbolicLinkW" => return fn_addr(crate::cole_fs::CreateSymbolicLinkW as *const ()),
        b"GetFileInformationByHandleEx" => return fn_addr(crate::cole_fs::GetFileInformationByHandleEx as *const ()),
        b"SetFileInformationByHandle" => return fn_addr(crate::cole_fs::SetFileInformationByHandle as *const ()),
        b"RtlInitUnicodeString" => return fn_addr(crate::cole_rtl::RtlInitUnicodeString as *const ()),
        b"RtlInitAnsiString" => return fn_addr(crate::cole_rtl::RtlInitAnsiString as *const ()),
        b"RtlFreeUnicodeString" => return fn_addr(crate::cole_rtl::RtlFreeUnicodeString as *const ()),
        b"RtlFreeAnsiString" => return fn_addr(crate::cole_rtl::RtlFreeAnsiString as *const ()),
        b"RtlUnicodeStringToAnsiString" => return fn_addr(crate::cole_rtl::RtlUnicodeStringToAnsiString as *const ()),
        b"RtlAnsiStringToUnicodeString" => return fn_addr(crate::cole_rtl::RtlAnsiStringToUnicodeString as *const ()),
        b"RtlAllocateHeap" => return fn_addr(crate::cole_rtl::RtlAllocateHeap as *const ()),
        b"RtlFreeHeap" => return fn_addr(crate::cole_rtl::RtlFreeHeap as *const ()),
        b"RtlReAllocateHeap" => return fn_addr(crate::cole_rtl::RtlReAllocateHeap as *const ()),
        b"RtlSizeHeap" => return fn_addr(crate::cole_rtl::RtlSizeHeap as *const ()),
        b"LdrResSearchResource" => return fn_addr(crate::cole_rtl::LdrResSearchResource as *const ()),
        b"NlsMbCodePageTag" => return &raw const crate::cole_rtl::NlsMbCodePageTag as *const u8 as usize,
        b"NlsMbOemCodePageTag" => return &raw const crate::cole_rtl::NlsMbOemCodePageTag as *const u8 as usize,
        b"DeleteCriticalSection" | b"RtlDeleteCriticalSection" => { return fn_addr(crate::k32_ntdll::gnu_k32_delete_critical_section as *const ()) }
        b"EnterCriticalSection" | b"RtlEnterCriticalSection" => { return fn_addr(crate::k32_ntdll::gnu_k32_enter_critical_section as *const ()) }
        b"LeaveCriticalSection" | b"RtlLeaveCriticalSection" => { return fn_addr(crate::k32_ntdll::gnu_k32_leave_critical_section as *const ()) }
        b"InitializeCriticalSection" | b"RtlInitializeCriticalSection" => { return fn_addr(crate::k32_ntdll::gnu_k32_initialize_critical_section as *const ()) }
        b"GetLastError" | b"RtlGetLastWin32Error" => { return fn_addr(crate::k32_ntdll::gnu_k32_get_last_error as *const ()) }
        b"SetLastError" | b"RtlSetLastWin32Error" => { return fn_addr(crate::k32_ntdll::gnu_k32_set_last_error as *const ()) }
        b"AddDllDirectory" => return fn_addr(crate::nt_sys::AddDllDirectory as *const ()),
        b"RemoveDllDirectory" => return fn_addr(crate::nt_sys::RemoveDllDirectory as *const ()),
        b"SetDefaultDllDirectories" => return fn_addr(crate::nt_sys::SetDefaultDllDirectories as *const ()),
        b"RtlVerifyVersionInfo" => return fn_addr(crate::cole_rtl::RtlVerifyVersionInfo as *const ()),
        b"SetProcessDpiAwareness" => return fn_addr(crate::nt_sys::SetProcessDpiAwareness as *const ()),
        b"GetDpiForMonitor" => return fn_addr(crate::nt_sys::GetDpiForMonitor as *const ()),
        b"GetScaleFactorForMonitor" => return fn_addr(crate::nt_sys::GetScaleFactorForMonitor as *const ()),
        b"Sleep" => return fn_addr(crate::k32_ntdll::gnu_k32_sleep as *const ()),
        b"TlsAlloc" => return fn_addr(crate::k32_ntdll::gnu_k32_tls_alloc as *const ()),
        b"TlsGetValue" => return fn_addr(crate::k32_ntdll::gnu_k32_tls_get_value as *const ()),
        b"TlsSetValue" => return fn_addr(crate::k32_ntdll::gnu_k32_tls_set_value as *const ()),
        b"TlsFree" => return fn_addr(crate::k32_ntdll::gnu_k32_tls_free as *const ()),
        b"VirtualProtect" => return fn_addr(crate::k32_ntdll::gnu_k32_virtual_protect as *const ()),
        b"VirtualQuery" => return fn_addr(crate::k32_ntdll::gnu_k32_virtual_query as *const ()),
        b"GetProcessHeap" => return fn_addr(crate::k32_ntdll::gnu_k32_get_process_heap as *const ()),
        b"HeapCreate" => return fn_addr(crate::k32_ntdll::gnu_k32_heap_create as *const ()),
        b"HeapDestroy" => return fn_addr(crate::k32_ntdll::gnu_k32_heap_destroy as *const ()),
        b"HeapLock" => return fn_addr(crate::k32_ntdll::gnu_k32_heap_lock as *const ()),
        b"HeapUnlock" => return fn_addr(crate::k32_ntdll::gnu_k32_heap_unlock as *const ()),
        b"HeapAlloc" => return fn_addr(crate::k32_ntdll::gnu_k32_heap_alloc as *const ()),
        b"HeapFree" => return fn_addr(crate::k32_ntdll::gnu_k32_heap_free as *const ()),
        b"HeapReAlloc" => return fn_addr(crate::k32_ntdll::gnu_k32_heap_realloc as *const ()),
        b"HeapSize" => return fn_addr(crate::k32_ntdll::gnu_k32_heap_size as *const ()),
        b"HeapSetInformation" => return fn_addr(crate::k32_ntdll::gnu_k32_heap_set_information as *const ()),
        b"VirtualAlloc" => return fn_addr(crate::k32_ntdll::gnu_k32_virtual_alloc as *const ()),
        b"VirtualFree" => return fn_addr(crate::k32_ntdll::gnu_k32_virtual_free as *const ()),
        b"GlobalAlloc" => return fn_addr(crate::k32_ntdll::gnu_k32_global_alloc as *const ()),
        b"GlobalFree" => return fn_addr(crate::k32_ntdll::gnu_k32_global_free as *const ()),
        b"LocalFree" => return fn_addr(crate::k32_ntdll::gnu_k32_local_free as *const ()),
        b"GetCurrentProcess" => return fn_addr(crate::k32_ntdll::gnu_k32_get_current_process as *const ()),
        b"GetCurrentThread" => return fn_addr(crate::k32_ntdll::gnu_k32_get_current_thread as *const ()),
        b"GetCurrentProcessId" => return fn_addr(crate::k32_ntdll::gnu_k32_get_current_process_id as *const ()),
        b"GetCurrentThreadId" => return fn_addr(crate::k32_ntdll::gnu_k32_get_current_thread_id as *const ()),
        b"GetTickCount" => return fn_addr(crate::k32_ntdll::gnu_k32_get_tick_count as *const ()),
        b"GetTickCount64" => return fn_addr(crate::k32_ntdll::gnu_k32_get_tick_count64 as *const ()),
        b"_wcmdln" => { let p = CRT_WCMDLN.get(); if (*p).is_null() { *p = crate::cole_env::GetCommandLineW(); } return p as usize; }
        b"RtlFindLeastSignificantBit" => { return fn_addr(crate::k32_ntdll::gnu_rtl_find_least_significant_bit as *const ()) }
        b"RtlNtStatusToDosError" => return fn_addr(crate::k32_ntdll::gnu_rtl_nt_status_to_dos_error as *const ()),
        b"RtlDosToGlibcError" => return fn_addr(crate::k32_ntdll::gnu_rtl_dos_to_glibc_error as *const ()),
        b"RtlDosPathNameToNtPathName_U" => { return fn_addr(crate::k32_ntdll::gnu_rtl_dos_path_name_to_nt_path_name_u as *const ()) }
        b"RtlNtPathNameToUnixPathName" => { return fn_addr(crate::k32_ntdll::gnu_rtl_nt_path_to_unix as *const ()) }
        b"RtlCaptureContext" => return fn_addr(crate::k32_ntdll::gnu_rtl_capture_context as *const ()),
        b"RtlLookupFunctionEntry" => { return fn_addr(crate::k32_ntdll::gnu_rtl_lookup_function_entry as *const ()) }
        b"RtlVirtualUnwind" => return fn_addr(crate::k32_ntdll::gnu_rtl_virtual_unwind as *const ()),
        b"crate::k32_ntdll::ColeClose" | b"crate::k32_ntdll::NtClose" => return fn_addr(crate::k32_ntdll::ColeClose as *const ()),
        b"crate::k32_ntdll::ColeQueryInformationProcess" | b"crate::k32_ntdll::NtQueryInformationProcess" => { return fn_addr(crate::k32_ntdll::ColeQueryInformationProcess as *const ()) }
        b"crate::k32_ntdll::ColeSetInformationProcess" | b"crate::k32_ntdll::NtSetInformationProcess" => { return fn_addr(crate::k32_ntdll::ColeSetInformationProcess as *const ()) }
        b"crate::k32_ntdll::ColeFsControlFile" | b"crate::k32_ntdll::NtFsControlFile" => { return fn_addr(crate::k32_ntdll::ColeFsControlFile as *const ()) }
        b"VirtualAllocEx" => return fn_addr(crate::cole_virt::VirtualAllocEx as *const ()),
        b"cole_nt_ipc_VirtualFreeEx" => return fn_addr(crate::cole_ipc::VirtualFreeEx as *const ()),
        b"VirtualProtectEx" => return fn_addr(crate::cole_virt::VirtualProtectEx as *const ()),
        b"VirtualQueryEx" => return fn_addr(crate::cole_virt::VirtualQueryEx as *const ()),
        b"VirtualLock" => return fn_addr(crate::cole_virt::VirtualLock as *const ()),
        b"VirtualUnlock" => return fn_addr(crate::cole_virt::VirtualUnlock as *const ()),
        b"FlushInstructionCache" => return fn_addr(crate::cole_virt::FlushInstructionCache as *const ()),
        b"FlsAlloc" => return fn_addr(crate::cole_virt::FlsAlloc as *const ()),
        b"FlsFree" => return fn_addr(crate::cole_virt::FlsFree as *const ()),
        b"FlsGetValue" => return fn_addr(crate::cole_virt::FlsGetValue as *const ()),
        b"FlsSetValue" => return fn_addr(crate::cole_virt::FlsSetValue as *const ()),
        b"InitializeSRWLock" => return fn_addr(crate::cole_virt::InitializeSRWLock as *const ()),
        b"AcquireSRWLockExclusive" => return fn_addr(crate::cole_virt::AcquireSRWLockExclusive as *const ()),
        b"AcquireSRWLockShared" => return fn_addr(crate::cole_virt::AcquireSRWLockShared as *const ()),
        b"ReleaseSRWLockExclusive" => return fn_addr(crate::cole_virt::ReleaseSRWLockExclusive as *const ()),
        b"ReleaseSRWLockShared" => return fn_addr(crate::cole_virt::ReleaseSRWLockShared as *const ()),
        b"TryAcquireSRWLockExclusive" => return fn_addr(crate::cole_virt::TryAcquireSRWLockExclusive as *const ()),
        b"TryAcquireSRWLockShared" => return fn_addr(crate::cole_virt::TryAcquireSRWLockShared as *const ()),
        b"InitializeConditionVariable" => return fn_addr(crate::cole_virt::InitializeConditionVariable as *const ()),
        b"WakeConditionVariable" => return fn_addr(crate::cole_virt::WakeConditionVariable as *const ()),
        b"WakeAllConditionVariable" => return fn_addr(crate::cole_virt::WakeAllConditionVariable as *const ()),
        b"SleepConditionVariableCS" => return fn_addr(crate::cole_virt::SleepConditionVariableCS as *const ()),
        b"SleepConditionVariableSRW" => return fn_addr(crate::cole_virt::SleepConditionVariableSRW as *const ()),
        b"InitOnceInitialize" => return fn_addr(crate::cole_virt::InitOnceInitialize as *const ()),
        b"InitOnceBeginInitialize" => return fn_addr(crate::cole_virt::InitOnceBeginInitialize as *const ()),
        b"InitOnceComplete" => return fn_addr(crate::cole_virt::InitOnceComplete as *const ()),
        b"InitOnceExecuteOnce" => return fn_addr(crate::cole_virt::InitOnceExecuteOnce as *const ()),
        b"WaitOnAddress" => return fn_addr(crate::cole_virt::WaitOnAddress as *const ()),
        b"WakeByAddressSingle" => return fn_addr(crate::cole_virt::WakeByAddressSingle as *const ()),
        b"WakeByAddressAll" => return fn_addr(crate::cole_virt::WakeByAddressAll as *const ()),
        b"CreateIoCompletionPort" => return fn_addr(crate::cole_iocp::CreateIoCompletionPort as *const ()),
        b"PostQueuedCompletionStatus" => return fn_addr(crate::cole_iocp::PostQueuedCompletionStatus as *const ()),
        b"GetQueuedCompletionStatus" => return fn_addr(crate::cole_iocp::GetQueuedCompletionStatus as *const ()),
        b"GetQueuedCompletionStatusEx" => return fn_addr(crate::cole_iocp::GetQueuedCompletionStatusEx as *const ()),
        b"GetOverlappedResult" => return fn_addr(crate::cole_iocp::GetOverlappedResult as *const ()),
        b"GetOverlappedResultEx" => return fn_addr(crate::cole_iocp::GetOverlappedResultEx as *const ()),
        b"CancelIo" => return fn_addr(crate::cole_iocp::CancelIo as *const ()),
        b"CancelIoEx" => return fn_addr(crate::cole_iocp::CancelIoEx as *const ()),
        b"ReadFileEx" => return fn_addr(crate::cole_iocp::ReadFileEx as *const ()),
        b"WriteFileEx" => return fn_addr(crate::cole_iocp::WriteFileEx as *const ()),
        b"GetConsoleCP" => return fn_addr(crate::cole_console::GetConsoleCP as *const ()),
        b"GetConsoleOutputCP" => return fn_addr(crate::cole_console::GetConsoleOutputCP as *const ()),
        b"SetConsoleCP" => return fn_addr(crate::cole_console::SetConsoleCP as *const ()),
        b"SetConsoleOutputCP" => return fn_addr(crate::cole_console::SetConsoleOutputCP as *const ()),
        b"GetConsoleMode" => return fn_addr(crate::cole_console::GetConsoleMode as *const ()),
        b"SetConsoleMode" => return fn_addr(crate::cole_console::SetConsoleMode as *const ()),
        b"GetConsoleWindow" => return fn_addr(crate::cole_console::GetConsoleWindow as *const ()),
        b"GetConsoleTitleW" => return fn_addr(crate::cole_console::GetConsoleTitleW as *const ()),
        b"SetConsoleTitleW" => return fn_addr(crate::cole_console::SetConsoleTitleW as *const ()),
        b"WriteConsoleW" => return fn_addr(crate::cole_console::WriteConsoleW as *const ()),
        b"WriteConsoleA" => return fn_addr(crate::cole_console::WriteConsoleA as *const ()),
        b"ReadConsoleW" => return fn_addr(crate::cole_console::ReadConsoleW as *const ()),
        b"FlushConsoleInputBuffer" => return fn_addr(crate::cole_console::FlushConsoleInputBuffer as *const ()),
        b"GetConsoleCursorInfo" => return fn_addr(crate::cole_console::GetConsoleCursorInfo as *const ()),
        b"SetConsoleCursorInfo" => return fn_addr(crate::cole_console::SetConsoleCursorInfo as *const ()),
        b"GetStdHandle" => return fn_addr(crate::cole_console::GetStdHandle as *const ()),
        b"SetStdHandle" => return fn_addr(crate::cole_console::SetStdHandle as *const ()),
        b"OutputDebugStringA" => return fn_addr(crate::cole_console::OutputDebugStringA as *const ()),
        b"OutputDebugStringW" => return fn_addr(crate::cole_console::OutputDebugStringW as *const ()),
        b"DebugBreak" => return fn_addr(crate::cole_console::DebugBreak as *const ()),
        b"IsDebuggerPresent" => return fn_addr(crate::cole_console::IsDebuggerPresent as *const ()),
        b"CheckRemoteDebuggerPresent" => return fn_addr(crate::cole_console::CheckRemoteDebuggerPresent as *const ()),
        b"SetErrorMode" => return fn_addr(crate::cole_console::SetErrorMode as *const ()),
        b"GetErrorMode" => return fn_addr(crate::cole_console::GetErrorMode as *const ()),
        b"SetThreadErrorMode" => return fn_addr(crate::k32_ntdll::SetThreadErrorMode as *const ()),
        b"GetThreadErrorMode" => return fn_addr(crate::k32_ntdll::GetThreadErrorMode as *const ()),
        b"DeleteVolumeMountPointW" => return fn_addr(crate::k32_ntdll::DeleteVolumeMountPointW as *const ()),
        b"DeleteVolumeMountPointA" => return fn_addr(crate::k32_ntdll::DeleteVolumeMountPointA as *const ()),
        b"GetVersion" => return fn_addr(crate::cole_console::GetVersion as *const ()),
        b"GetVersionExW" => return fn_addr(crate::cole_console::GetVersionExW as *const ()),
        b"GetVersionExA" => return fn_addr(crate::cole_console::GetVersionExA as *const ()),
        b"VerSetConditionMask" => return fn_addr(crate::cole_console::VerSetConditionMask as *const ()),
        b"VerifyVersionInfoW" => return fn_addr(crate::cole_console::VerifyVersionInfoW as *const ()),
        b"FormatMessageW" => return fn_addr(crate::cole_console::FormatMessageW as *const ()),
        b"FormatMessageA" => return fn_addr(crate::cole_console::FormatMessageA as *const ()),
        b"SetConsoleCtrlHandler" => return fn_addr(crate::cole_console::SetConsoleCtrlHandler as *const ()),
        b"AttachConsole" => return fn_addr(crate::cole_console::AttachConsole as *const ()),
        b"AllocConsole" => return fn_addr(crate::cole_console::AllocConsole as *const ()),
        b"FreeConsole" => return fn_addr(crate::cole_console::FreeConsole as *const ()),
        b"ReadConsoleInputW" => return fn_addr(crate::cole_console::ReadConsoleInputW as *const ()),
        b"PeekConsoleInputW" => return fn_addr(crate::cole_console::PeekConsoleInputW as *const ()),
        b"RaiseException" => return fn_addr(crate::cole_console::RaiseException as *const ()),
        b"UnhandledExceptionFilter" => return fn_addr(crate::cole_console::UnhandledExceptionFilter as *const ()),
        b"SetUnhandledExceptionFilter" => return fn_addr(crate::cole_console::SetUnhandledExceptionFilter as *const ()),
        b"RtlPcToFileHeader" => return fn_addr(crate::cole_console::RtlPcToFileHeader as *const ()),
        b"RtlUnwind" => return fn_addr(crate::cole_console::RtlUnwind as *const ()),
        b"RtlUnwindEx" => return fn_addr(crate::cole_console::RtlUnwindEx as *const ()),
        b"RtlRestoreContext" => return fn_addr(crate::k32_ntdll::gnu_rtl_restore_context as *const ()),
        b"AddVectoredExceptionHandler" | b"RtlAddVectoredExceptionHandler" => { return fn_addr(crate::cole_console::AddVectoredExceptionHandler as *const ()) }
        b"RemoveVectoredExceptionHandler" | b"RtlRemoveVectoredExceptionHandler" => { return fn_addr(crate::cole_console::RemoveVectoredExceptionHandler as *const ()) }
        b"AddVectoredContinueHandler" | b"RtlAddVectoredContinueHandler" => { return fn_addr(crate::cole_console::AddVectoredContinueHandler as *const ()) }
        b"RemoveVectoredContinueHandler" | b"RtlRemoveVectoredContinueHandler" => { return fn_addr(crate::cole_console::RemoveVectoredContinueHandler as *const ()) }
        b"SetThreadDescription" => return fn_addr(crate::cole_sync::SetThreadDescription as *const ()),
        b"GetThreadDescription" => return fn_addr(crate::cole_sync::GetThreadDescription as *const ()),
        b"OpenProcess" => return fn_addr(crate::nt_sys::OpenProcess as *const ()),
        b"GetProcessId" => return fn_addr(crate::nt_sys::GetProcessId as *const ()),
        b"TerminateProcess" => return fn_addr(crate::nt_sys::TerminateProcess as *const ()),
        b"GetExitCodeProcess" => return fn_addr(crate::nt_sys::GetExitCodeProcess as *const ()),
        b"CreateProcessW" | b"CreateProcessAsUserW" => return fn_addr(crate::nt_sys::CreateProcessW as *const ()),
        b"CreateProcessA" | b"CreateProcessAsUserA" | b"cole_nt_ipc_CreateProcessA" => return fn_addr(crate::cole_ipc::CreateProcessA as *const ()),
        b"WinExec" => return fn_addr(crate::cole_ipc::WinExec as *const ()),
        b"CompareFileTime" => return fn_addr(crate::k32_ntdll::CompareFileTime as *const ()),
        b"GetConsoleProcessList" => return fn_addr(crate::k32_ntdll::GetConsoleProcessList as *const ()),
        b"GetUserGeoID" => return fn_addr(crate::k32_ntdll::GetUserGeoID as *const ()),
        b"GetGeoInfoW" => return fn_addr(crate::k32_ntdll::GetGeoInfoW as *const ()),
        b"GetLargePageMinimum" => return fn_addr(crate::k32_ntdll::GetLargePageMinimum as *const ()),
        b"GlobalSize" => return fn_addr(crate::k32_ntdll::GlobalSize as *const ()),
        b"IsDBCSLeadByteEx" => return fn_addr(crate::k32_ntdll::IsDBCSLeadByteEx as *const ()),
        b"K32GetPerformanceInfo" | b"GetPerformanceInfo" => return fn_addr(crate::k32_ntdll::K32GetPerformanceInfo as *const ()),
        b"PowerCreateRequest" => return fn_addr(crate::k32_ntdll::PowerCreateRequest as *const ()),
        b"PowerSetRequest" => return fn_addr(crate::k32_ntdll::PowerSetRequest as *const ()),
        b"PowerClearRequest" => return fn_addr(crate::k32_ntdll::PowerClearRequest as *const ()),
        b"SetThreadIdealProcessor" => return fn_addr(crate::k32_ntdll::SetThreadIdealProcessor as *const ()),
        b"NtQueryInformationFile" | b"ZwQueryInformationFile" => return fn_addr(crate::k32_ntdll::NtQueryInformationFile as *const ()),
        b"AvSetMmThreadCharacteristicsW" => return fn_addr(crate::k32_ntdll::AvSetMmThreadCharacteristicsW as *const ()),
        b"AvSetMmThreadPriority" => return fn_addr(crate::k32_ntdll::AvSetMmThreadPriority as *const ()),
        b"AvRevertMmThreadCharacteristics" => return fn_addr(crate::k32_ntdll::AvRevertMmThreadCharacteristics as *const ()),
        b"timeGetDevCaps" => return fn_addr(crate::k32_ntdll::timeGetDevCaps as *const ()),
        b"midiInGetNumDevs" => return fn_addr(crate::k32_ntdll::midiInGetNumDevs as *const ()),
        b"midiInGetDevCapsA" => return fn_addr(crate::k32_ntdll::midiInGetDevCapsA as *const ()),
        b"midiInGetErrorTextA" => return fn_addr(crate::k32_ntdll::midiInGetErrorTextA as *const ()),
        b"midiInOpen" => return fn_addr(crate::k32_ntdll::midiInOpen as *const ()),
        b"midiInClose" => return fn_addr(crate::k32_ntdll::midiInClose as *const ()),
        b"midiInStart" => return fn_addr(crate::k32_ntdll::midiInStart as *const ()),
        b"midiInStop" => return fn_addr(crate::k32_ntdll::midiInStop as *const ()),
        b"OleInitialize" => return fn_addr(crate::k32_ntdll::OleInitialize as *const ()),
        b"OleUninitialize" => return fn_addr(crate::k32_ntdll::OleUninitialize as *const ()),
        b"RegisterDragDrop" => return fn_addr(crate::k32_ntdll::RegisterDragDrop as *const ()),
        b"RevokeDragDrop" => return fn_addr(crate::k32_ntdll::RevokeDragDrop as *const ()),
        b"ReleaseStgMedium" => return fn_addr(crate::k32_ntdll::ReleaseStgMedium as *const ()),
        b"QISearch" => return fn_addr(crate::k32_ntdll::QISearch as *const ()),
        b"DWriteCreateFactory" => return fn_addr(crate::k32_ntdll::DWriteCreateFactory as *const ()),
        b"GetStartupInfoW" => return fn_addr(crate::nt_sys::GetStartupInfoW as *const ()),
        b"GetStartupInfoA" => return fn_addr(crate::nt_sys::GetStartupInfoA as *const ()),
        b"CreatePipe" => return fn_addr(crate::nt_sys::CreatePipe as *const ()),
        b"PeekNamedPipe" => return fn_addr(crate::nt_sys::PeekNamedPipe as *const ()),
        b"SetHandleInformation" => return fn_addr(crate::nt_sys::SetHandleInformation as *const ()),
        b"GetHandleInformation" => return fn_addr(crate::k32_ntdll::gnu_k32_get_handle_information as *const ()),
        b"DuplicateHandle" => return fn_addr(crate::nt_sys::DuplicateHandle as *const ()),
        b"LocalAlloc" => return fn_addr(crate::nt_sys::LocalAlloc as *const ()),
        b"GlobalLock" => return fn_addr(crate::nt_sys::GlobalLock as *const ()),
        b"GlobalUnlock" => return fn_addr(crate::nt_sys::GlobalUnlock as *const ()),
        b"HeapQueryInformation" => return fn_addr(crate::nt_sys::HeapQueryInformation as *const ()),
        b"HeapValidate" => return fn_addr(crate::nt_sys::HeapValidate as *const ()),
        b"HeapCompact" => return fn_addr(crate::nt_sys::HeapCompact as *const ()),
        b"GetProcessHeaps" => return fn_addr(crate::nt_sys::GetProcessHeaps as *const ()),
        b"GetSystemInfo" => return fn_addr(crate::nt_sys::GetSystemInfo as *const ()),
        b"GetNativeSystemInfo" => return fn_addr(crate::nt_sys::GetNativeSystemInfo as *const ()),
        b"GlobalMemoryStatus" => return fn_addr(crate::nt_sys::GlobalMemoryStatus as *const ()),
        b"GlobalMemoryStatusEx" => return fn_addr(crate::nt_sys::GlobalMemoryStatusEx as *const ()),
        b"GetLogicalProcessorInformation" => return fn_addr(crate::nt_sys::GetLogicalProcessorInformation as *const ()),
        b"GetLogicalProcessorInformationEx" => return fn_addr(crate::nt_sys::GetLogicalProcessorInformationEx as *const ()),
        b"GetNumaHighestNodeNumber" => return fn_addr(crate::nt_sys::GetNumaHighestNodeNumber as *const ()),
        b"GetProcessAffinityMask" => return fn_addr(crate::nt_sys::GetProcessAffinityMask as *const ()),
        b"GetSystemPowerStatus" => return fn_addr(crate::nt_sys::GetSystemPowerStatus as *const ()),
        b"GetComputerNameW" => return fn_addr(crate::nt_sys::GetComputerNameW as *const ()),
        b"EncodePointer" => return fn_addr(crate::nt_sys::EncodePointer as *const ()),
        b"DecodePointer" => return fn_addr(crate::nt_sys::DecodePointer as *const ()),
        b"IsProcessorFeaturePresent" => return fn_addr(crate::nt_sys::IsProcessorFeaturePresent as *const ()),
        b"ReadProcessMemory" | b"Toolhelp32ReadProcessMemory" => return fn_addr(crate::nt_sys::ReadProcessMemory as *const ()),
        b"cole_nt_ipc_WriteProcessMemory" => return fn_addr(crate::cole_ipc::WriteProcessMemory as *const ()),
        b"cole_nt_ipc_CreateRemoteThread" => return fn_addr(crate::cole_ipc::CreateRemoteThread as *const ()),
        b"cole_nt_ipc_CreateRemoteThreadEx" => return fn_addr(crate::cole_ipc::CreateRemoteThreadEx as *const ()),
        b"cole_nt_ipc_NtAllocateVirtualMemory" => return fn_addr(crate::cole_ipc::NtAllocateVirtualMemory as *const ()),
        b"cole_nt_ipc_NtFreeVirtualMemory" => return fn_addr(crate::cole_ipc::NtFreeVirtualMemory as *const ()),
        b"cole_nt_ipc_NtProtectVirtualMemory" => return fn_addr(crate::cole_ipc::NtProtectVirtualMemory as *const ()),
        b"cole_nt_ipc_NtWriteVirtualMemory" => return fn_addr(crate::cole_ipc::NtWriteVirtualMemory as *const ()),
        b"cole_nt_ipc_NtReadVirtualMemory" => return fn_addr(crate::cole_ipc::NtReadVirtualMemory as *const ()),
        b"cole_nt_ipc_NtCreateThreadEx" => return fn_addr(crate::cole_ipc::NtCreateThreadEx as *const ()),
        b"cole_nt_ipc_NtResumeThread" => return fn_addr(crate::cole_ipc::NtResumeThread as *const ()),
        b"cole_nt_ipc_NtSuspendThread" => return fn_addr(crate::cole_ipc::NtSuspendThread as *const ()),
        b"cole_nt_ipc_NtGetContextThread" => return fn_addr(crate::cole_ipc::NtGetContextThread as *const ()),
        b"cole_nt_ipc_NtSetContextThread" => return fn_addr(crate::cole_ipc::NtSetContextThread as *const ()),
        b"cole_nt_ipc_NtWaitForSingleObject" => return fn_addr(crate::cole_ipc::NtWaitForSingleObject as *const ()),
        b"cole_nt_ipc_NtDuplicateObject" => return fn_addr(crate::cole_ipc::NtDuplicateObject as *const ()),
        b"InitializeCriticalSectionEx" => return fn_addr(crate::cole_sync::InitializeCriticalSectionEx as *const ()),
        b"InitializeCriticalSectionAndSpinCount" => return fn_addr(crate::cole_sync::InitializeCriticalSectionAndSpinCount as *const ()),
        b"TryEnterCriticalSection" => return fn_addr(crate::cole_sync::TryEnterCriticalSection as *const ()),
        b"CreateEventW" => return fn_addr(crate::cole_sync::CreateEventW as *const ()),
        b"CreateEventA" => return fn_addr(crate::cole_sync::CreateEventA as *const ()),
        b"CreateEventExW" => return fn_addr(crate::cole_sync::CreateEventExW as *const ()),
        b"CreateEventExA" => return fn_addr(crate::cole_sync::CreateEventExA as *const ()),
        b"SetEvent" => return fn_addr(crate::cole_sync::SetEvent as *const ()),
        b"ResetEvent" => return fn_addr(crate::cole_sync::ResetEvent as *const ()),
        b"PulseEvent" => return fn_addr(crate::cole_sync::PulseEvent as *const ()),
        b"OpenEventA" => return fn_addr(crate::cole_sync::OpenEventA as *const ()),
        b"OpenEventW" => return fn_addr(crate::cole_sync::OpenEventW as *const ()),
        b"CreateSemaphoreExW" => return fn_addr(crate::cole_sync::CreateSemaphoreExW as *const ()),
        b"OpenSemaphoreA" => return fn_addr(crate::cole_sync::OpenSemaphoreA as *const ()),
        b"OpenSemaphoreW" => return fn_addr(crate::cole_sync::OpenSemaphoreW as *const ()),
        b"ReleaseSemaphore" => return fn_addr(crate::cole_sync::ReleaseSemaphore as *const ()),
        b"WaitForSingleObject" => return fn_addr(crate::cole_sync::WaitForSingleObject as *const ()),
        b"WaitForSingleObjectEx" => return fn_addr(crate::cole_sync::WaitForSingleObjectEx as *const ()),
        b"WaitForMultipleObjects" => return fn_addr(crate::cole_sync::WaitForMultipleObjects as *const ()),
        b"WaitForMultipleObjectsEx" => return fn_addr(crate::cole_sync::WaitForMultipleObjectsEx as *const ()),
        b"SignalObjectAndWait" => return fn_addr(crate::cole_sync::SignalObjectAndWait as *const ()),
        b"CreateThread" => return fn_addr(crate::cole_sync::CreateThread as *const ()),
        b"ExitThread" => return fn_addr(crate::cole_sync::ExitThread as *const ()),
        b"FreeLibraryAndExitThread" => return fn_addr(crate::cole_sync::FreeLibraryAndExitThread as *const ()),
        b"SwitchToThread" => return fn_addr(crate::cole_sync::SwitchToThread as *const ()),
        b"SetThreadPriority" => return fn_addr(crate::cole_sync::SetThreadPriority as *const ()),
        b"GetThreadPriority" => return fn_addr(crate::cole_sync::GetThreadPriority as *const ()),
        b"SetThreadAffinityMask" => return fn_addr(crate::cole_sync::SetThreadAffinityMask as *const ()),
        b"OpenThread" => return fn_addr(crate::cole_sync::OpenThread as *const ()),
        b"SuspendThread" => return fn_addr(crate::cole_sync::SuspendThread as *const ()),
        b"ResumeThread" => return fn_addr(crate::cole_sync::ResumeThread as *const ()),
        b"GetThreadTimes" => return fn_addr(crate::cole_sync::GetThreadTimes as *const ()),
        b"GetThreadContext" => return fn_addr(crate::cole_sync::GetThreadContext as *const ()),
        b"CreateWaitableTimerA" => return fn_addr(crate::cole_sync::CreateWaitableTimerA as *const ()),
        b"SetWaitableTimer" => return fn_addr(crate::cole_sync::SetWaitableTimer as *const ()),
        b"CreateTimerQueue" => return fn_addr(crate::cole_sync::CreateTimerQueue as *const ()),
        b"CreateTimerQueueTimer" => return fn_addr(crate::cole_sync::CreateTimerQueueTimer as *const ()),
        b"ChangeTimerQueueTimer" => return fn_addr(crate::cole_sync::ChangeTimerQueueTimer as *const ()),
        b"DeleteTimerQueueTimer" => return fn_addr(crate::cole_sync::DeleteTimerQueueTimer as *const ()),
        b"RegisterWaitForSingleObject" => return fn_addr(crate::cole_sync::RegisterWaitForSingleObject as *const ()),
        b"UnregisterWait" => return fn_addr(crate::cole_sync::UnregisterWait as *const ()),
        b"UnregisterWaitEx" => return fn_addr(crate::cole_sync::UnregisterWaitEx as *const ()),
        b"InitializeSListHead" => return fn_addr(crate::cole_sync::InitializeSListHead as *const ()),
        b"InterlockedPushEntrySList" => return fn_addr(crate::cole_sync::InterlockedPushEntrySList as *const ()),
        b"InterlockedPopEntrySList" => return fn_addr(crate::cole_sync::InterlockedPopEntrySList as *const ()),
        b"InterlockedFlushSList" => return fn_addr(crate::cole_sync::InterlockedFlushSList as *const ()),
        b"QueryDepthSList" => return fn_addr(crate::cole_sync::QueryDepthSList as *const ()),
        b"CreateToolhelp32Snapshot" => return fn_addr(crate::cole_sync::CreateToolhelp32Snapshot as *const ()),
        b"Thread32First" => return fn_addr(crate::cole_sync::Thread32First as *const ()),
        b"Thread32Next" => return fn_addr(crate::cole_sync::Thread32Next as *const ()),
        b"cole_nt_ipc_Process32FirstW" => return fn_addr(crate::cole_ipc::Process32FirstW as *const ()),
        b"cole_nt_ipc_Process32NextW" => return fn_addr(crate::cole_ipc::Process32NextW as *const ()),
        b"cole_nt_ipc_Process32First" => return fn_addr(crate::cole_ipc::Process32First as *const ()),
        b"cole_nt_ipc_Process32Next" => return fn_addr(crate::cole_ipc::Process32Next as *const ()),
        b"cole_nt_ipc_Module32FirstW" => return fn_addr(crate::cole_ipc::Module32FirstW as *const ()),
        b"cole_nt_ipc_Module32NextW" => return fn_addr(crate::cole_ipc::Module32NextW as *const ()),
        b"cole_nt_ipc_Module32First" => return fn_addr(crate::cole_ipc::Module32First as *const ()),
        b"cole_nt_ipc_Module32Next" => return fn_addr(crate::cole_ipc::Module32Next as *const ()),
        b"QueryPerformanceCounter" => return fn_addr(crate::cole_time::QueryPerformanceCounter as *const ()),
        b"QueryPerformanceFrequency" => return fn_addr(crate::cole_time::QueryPerformanceFrequency as *const ()),
        b"GetSystemTime" => return fn_addr(crate::cole_time::GetSystemTime as *const ()),
        b"GetLocalTime" => return fn_addr(crate::cole_time::GetLocalTime as *const ()),
        b"GetSystemTimeAsFileTime" => return fn_addr(crate::cole_time::GetSystemTimeAsFileTime as *const ()),
        b"FileTimeToSystemTime" => return fn_addr(crate::cole_time::FileTimeToSystemTime as *const ()),
        b"SystemTimeToFileTime" => return fn_addr(crate::cole_time::SystemTimeToFileTime as *const ()),
        b"SystemTimeToTzSpecificLocalTime" => { return fn_addr(crate::cole_time::SystemTimeToTzSpecificLocalTime as *const ()) }
        b"GetTimeZoneInformation" => return fn_addr(crate::cole_time::GetTimeZoneInformation as *const ()),
        b"SleepEx" => return fn_addr(crate::cole_time::SleepEx as *const ()),
        b"GetEnvironmentVariableA" => return fn_addr(crate::cole_env::GetEnvironmentVariableA as *const ()),
        b"GetEnvironmentVariableW" => return fn_addr(crate::cole_env::GetEnvironmentVariableW as *const ()),
        b"SetEnvironmentVariableA" => return fn_addr(crate::cole_env::SetEnvironmentVariableA as *const ()),
        b"SetEnvironmentVariableW" => return fn_addr(crate::cole_env::SetEnvironmentVariableW as *const ()),
        b"GetEnvironmentStringsW" => return fn_addr(crate::cole_env::GetEnvironmentStringsW as *const ()),
        b"FreeEnvironmentStringsW" => return fn_addr(crate::cole_env::FreeEnvironmentStringsW as *const ()),
        b"ExpandEnvironmentStringsW" => return fn_addr(crate::cole_env::ExpandEnvironmentStringsW as *const ()),
        b"GetCommandLineA" => return fn_addr(crate::cole_env::GetCommandLineA as *const ()),
        b"GetCommandLineW" => return fn_addr(crate::cole_env::GetCommandLineW as *const ()),
        b"GetACP" => return fn_addr(crate::cole_env::GetACP as *const ()),
        b"GetOEMCP" => return fn_addr(crate::cole_env::GetOEMCP as *const ()),
        b"GetCPInfo" => return fn_addr(crate::cole_env::GetCPInfo as *const ()),
        b"IsValidCodePage" => return fn_addr(crate::cole_env::IsValidCodePage as *const ()),
        b"IsDBCSLeadByte" => return fn_addr(crate::cole_env::IsDBCSLeadByte as *const ()),
        b"MultiByteToWideChar" => return fn_addr(crate::cole_env::MultiByteToWideChar as *const ()),
        b"WideCharToMultiByte" => return fn_addr(crate::cole_env::WideCharToMultiByte as *const ()),
        b"lstrlenA" => return fn_addr(crate::cole_env::lstrlenA as *const ()),
        b"lstrlenW" => return fn_addr(crate::cole_env::lstrlenW as *const ()),
        b"lstrcmpiA" => return fn_addr(crate::cole_env::lstrcmpiA as *const ()),
        b"lstrcmpiW" => return fn_addr(crate::cole_env::lstrcmpiW as *const ()),
        b"CompareStringW" => return fn_addr(crate::cole_env::CompareStringW as *const ()),
        b"CompareStringA" => return fn_addr(crate::cole_env::CompareStringA as *const ()),
        b"GetStringTypeA" => return fn_addr(crate::cole_env::GetStringTypeA as *const ()),
        b"GetStringTypeW" => return fn_addr(crate::cole_env::GetStringTypeW as *const ()),
        b"LCMapStringA" => return fn_addr(crate::cole_env::LCMapStringA as *const ()),
        b"SetHandleCount" => return fn_addr(crate::cole_env::SetHandleCount as *const ()),
        b"FatalAppExitA" => return fn_addr(crate::cole_env::FatalAppExitA as *const ()),
        b"FatalAppExitW" => return fn_addr(crate::cole_env::FatalAppExitW as *const ()),
        b"CorExitProcess" => return fn_addr(crate::cole_env::CorExitProcess as *const ()),
        b"LCMapStringW" => return fn_addr(crate::cole_env::LCMapStringW as *const ()),
        b"GetUserDefaultLCID" => return fn_addr(crate::cole_env::GetUserDefaultLCID as *const ()),
        b"GetUserDefaultLocaleName" => return fn_addr(crate::cole_env::GetUserDefaultLocaleName as *const ()),
        b"IsValidLocale" => return fn_addr(crate::cole_env::IsValidLocale as *const ()),
        b"EnumSystemLocalesW" => return fn_addr(crate::cole_env::EnumSystemLocalesW as *const ()),
        b"GetLocaleInfoW" => return fn_addr(crate::cole_env::GetLocaleInfoW as *const ()),
        b"GetTimeFormatW" => return fn_addr(crate::cole_env::GetTimeFormatW as *const ()),
        b"GetDateFormatW" => return fn_addr(crate::cole_env::GetDateFormatW as *const ()),
        b"GetWindowsDirectoryW" => return fn_addr(crate::cole_env::GetWindowsDirectoryW as *const ()),
        b"GetSystemDirectoryW" => return fn_addr(crate::cole_env::GetSystemDirectoryW as *const ()),
        b"GetSystemDirectoryA" => return fn_addr(crate::cole_env::GetSystemDirectoryA as *const ()),
        b"SetDllDirectoryW" => return fn_addr(crate::cole_env::SetDllDirectoryW as *const ()),
        b"SetDllDirectoryA" => return fn_addr(crate::cole_env::SetDllDirectoryA as *const ()),
        b"CreateFileW" => return fn_addr(crate::cole_fs::CreateFileW as *const ()),
        b"CreateFileA" => return fn_addr(crate::cole_fs::CreateFileA as *const ()),
        b"ReadFile" => return fn_addr(crate::cole_fs::ReadFile as *const ()),
        b"WriteFile" => return fn_addr(crate::cole_fs::WriteFile as *const ()),
        b"CloseHandle" => return fn_addr(crate::cole_fs::CloseHandle as *const ()),
        b"SetFilePointer" => return fn_addr(crate::cole_fs::SetFilePointer as *const ()),
        b"SetFilePointerEx" => return fn_addr(crate::cole_fs::SetFilePointerEx as *const ()),
        b"SetEndOfFile" => return fn_addr(crate::cole_fs::SetEndOfFile as *const ()),
        b"GetFileSize" => return fn_addr(crate::cole_fs::GetFileSize as *const ()),
        b"GetFileSizeEx" => return fn_addr(crate::cole_fs::GetFileSizeEx as *const ()),
        b"GetFileType" => return fn_addr(crate::cole_fs::GetFileType as *const ()),
        b"GetFileInformationByHandle" => { return fn_addr(crate::cole_fs::GetFileInformationByHandle as *const ()) }
        b"FlushFileBuffers" => return fn_addr(crate::cole_fs::FlushFileBuffers as *const ()),
        b"DeleteFileW" => return fn_addr(crate::cole_fs::DeleteFileW as *const ()),
        b"DeleteFileA" => return fn_addr(crate::cole_fs::DeleteFileA as *const ()),
        b"RemoveDirectoryW" => return fn_addr(crate::cole_fs::RemoveDirectoryW as *const ()),
        b"CreateDirectoryW" => return fn_addr(crate::cole_fs::CreateDirectoryW as *const ()),
        b"MoveFileW" => return fn_addr(crate::cole_fs::MoveFileW as *const ()),
        b"MoveFileExW" => return fn_addr(crate::cole_fs::MoveFileExW as *const ()),
        b"CopyFileW" => return fn_addr(crate::cole_fs::CopyFileW as *const ()),
        b"CopyFileA" => return fn_addr(crate::cole_fs::CopyFileA as *const ()),
        b"MoveFileA" => return fn_addr(crate::cole_fs::MoveFileA as *const ()),
        b"MoveFileExA" => return fn_addr(crate::cole_fs::MoveFileExA as *const ()),
        b"GetTempPath2W" => return fn_addr(crate::cole_fs::GetTempPath2W as *const ()),
        b"GetTempPath2A" => return fn_addr(crate::k32_ntdll::gnu_k32_get_temp_path_a as *const ()),
        b"K32GetModuleInformation" | b"GetModuleInformation" => { return fn_addr(crate::nt_sys::K32GetModuleInformation as *const ()) }
        b"K32EnumProcessModules" | b"EnumProcessModules" => { return fn_addr(crate::nt_sys::K32EnumProcessModules as *const ()) }
        b"K32EnumProcessModulesEx" | b"EnumProcessModulesEx" => { return fn_addr(crate::nt_sys::K32EnumProcessModulesEx as *const ()) }
        b"K32EnumProcesses" | b"EnumProcesses" => { return fn_addr(crate::nt_sys::K32EnumProcesses as *const ()) }
        b"GetPriorityClass" => return fn_addr(crate::nt_sys::GetPriorityClass as *const ()),
        b"SetPriorityClass" => return fn_addr(crate::nt_sys::SetPriorityClass as *const ()),
        b"CancelSynchronousIo" => return fn_addr(crate::nt_sys::CancelSynchronousIo as *const ()),
        b"CancelWaitableTimer" => return fn_addr(crate::cole_sync::CancelWaitableTimer as *const ()),
        b"FlsGetValue2" => return fn_addr(crate::cole_virt::FlsGetValue2 as *const ()),
        b"GetConsoleScreenBufferInfo" => return fn_addr(crate::cole_console::GetConsoleScreenBufferInfo as *const ()),
        b"SetConsoleTextAttribute" => return fn_addr(crate::cole_console::SetConsoleTextAttribute as *const ()),
        b"SetConsoleCursorPosition" => return fn_addr(crate::cole_console::SetConsoleCursorPosition as *const ()),
        b"FillConsoleOutputCharacterW" => return fn_addr(crate::cole_console::FillConsoleOutputCharacterW as *const ()),
        b"FillConsoleOutputCharacterA" => return fn_addr(crate::cole_console::FillConsoleOutputCharacterA as *const ()),
        b"FillConsoleOutputAttribute" => return fn_addr(crate::cole_console::FillConsoleOutputAttribute as *const ()),
        b"GetLocaleInfoA" => return fn_addr(crate::cole_locale::GetLocaleInfoA as *const ()),
        b"NtQueryInformationThread" | b"ZwQueryInformationThread" => { return fn_addr(crate::k32_ntdll::gnu_ntdll_nt_query_information_thread as *const ()) }
        b"CopyFileExW" => return fn_addr(crate::cole_fs::CopyFileExW as *const ()),
        b"CopyFile2" => return fn_addr(crate::cole_fs::CopyFile2 as *const ()),
        b"CreateFile2" => return fn_addr(crate::cole_fs::CreateFile2 as *const ()),
        b"CopyFileExA" => return fn_addr(crate::cole_fs::CopyFileExA as *const ()),
        b"GetThreadId" => return fn_addr(crate::cole_sync::GetThreadId as *const ()),
        b"TerminateThread" => return fn_addr(crate::cole_sync::TerminateThread as *const ()),
        b"ReplaceFileW" => return fn_addr(crate::cole_fs::ReplaceFileW as *const ()),
        b"GetFileAttributesW" => return fn_addr(crate::cole_fs::GetFileAttributesW as *const ()),
        b"GetFileAttributesA" => return fn_addr(crate::cole_fs::GetFileAttributesA as *const ()),
        b"GetFileAttributesExW" => { return fn_addr(crate::cole_fs::GetFileAttributesExW as *const ()) }
        b"SetFileAttributesW" => return fn_addr(crate::cole_fs::SetFileAttributesW as *const ()),
        b"SetFileTime" => return fn_addr(crate::cole_fs::SetFileTime as *const ()),
        b"GetFileTime" => return fn_addr(crate::cole_fs::GetFileTime as *const ()),
        b"FindFirstFileW" => return fn_addr(crate::cole_fs::FindFirstFileW as *const ()),
        b"FindFirstFileExW" => return fn_addr(crate::cole_fs::FindFirstFileExW as *const ()),
        b"FindNextFileW" => return fn_addr(crate::cole_fs::FindNextFileW as *const ()),
        b"FindClose" => return fn_addr(crate::cole_fs::FindClose as *const ()),
        b"GetFullPathNameW" => return fn_addr(crate::cole_fs::GetFullPathNameW as *const ()),
        b"GetFullPathNameA" => return fn_addr(crate::cole_fs::GetFullPathNameA as *const ()),
        b"GetCurrentDirectoryW" => { return fn_addr(crate::cole_fs::GetCurrentDirectoryW as *const ()) }
        b"GetCurrentDirectoryA" => { return fn_addr(crate::cole_fs::GetCurrentDirectoryA as *const ()) }
        b"SetCurrentDirectoryW" => { return fn_addr(crate::cole_fs::SetCurrentDirectoryW as *const ()) }
        b"SetCurrentDirectoryA" => { return fn_addr(crate::cole_fs::SetCurrentDirectoryA as *const ()) }
        b"GetTempPathW" => return fn_addr(crate::cole_fs::GetTempPathW as *const ()),
        b"GetTempFileNameW" => return fn_addr(crate::cole_fs::GetTempFileNameW as *const ()),
        b"GetDiskFreeSpaceExW" => { return fn_addr(crate::cole_fs::GetDiskFreeSpaceExW as *const ()) }
        b"GetDriveTypeW" => return fn_addr(crate::cole_fs::GetDriveTypeW as *const ()),
        b"_lopen" => return fn_addr(crate::cole_fs::_lopen as *const ()),
        b"_lcreat" => return fn_addr(crate::cole_fs::_lcreat as *const ()),
        b"_lread" => return fn_addr(crate::cole_fs::_lread as *const ()),
        b"_lwrite" => return fn_addr(crate::cole_fs::_lwrite as *const ()),
        b"_llseek" => return fn_addr(crate::cole_fs::_llseek as *const ()),
        b"_lclose" => return fn_addr(crate::cole_fs::_lclose as *const ()),
        b"LZCreateFileW" => return fn_addr(crate::cole_fs::LZCreateFileW as *const ()),
        b"LZInit" => return fn_addr(crate::cole_fs::LZInit as *const ()),
        b"LZCopy" => return fn_addr(crate::cole_fs::LZCopy as *const ()),
        b"LZClose" => return fn_addr(crate::cole_fs::LZClose as *const ()),
        b"LZCloseFile" => return fn_addr(crate::cole_fs::LZCloseFile as *const ()),
        b"GetPrivateProfileIntW" => return fn_addr(crate::cole_fs::GetPrivateProfileIntW as *const ()),
        b"GetPrivateProfileIntA" => return fn_addr(crate::cole_fs::GetPrivateProfileIntA as *const ()),
        b"GetPrivateProfileStringW" => return fn_addr(crate::cole_fs::GetPrivateProfileStringW as *const ()),
        b"GetPrivateProfileStringA" => return fn_addr(crate::cole_fs::GetPrivateProfileStringA as *const ()),
        b"GetPrivateProfileSectionNamesW" => return fn_addr(crate::cole_fs::GetPrivateProfileSectionNamesW as *const ()),
        b"GetPrivateProfileSectionNamesA" => return fn_addr(crate::cole_fs::GetPrivateProfileSectionNamesA as *const ()),
        b"GetPrivateProfileSectionW" => return fn_addr(crate::cole_fs::GetPrivateProfileSectionW as *const ()),
        b"GetPrivateProfileSectionA" => return fn_addr(crate::cole_fs::GetPrivateProfileSectionA as *const ()),
        b"WritePrivateProfileStringW" => return fn_addr(crate::cole_fs::WritePrivateProfileStringW as *const ()),
        b"WritePrivateProfileStringA" => return fn_addr(crate::cole_fs::WritePrivateProfileStringA as *const ()),
        b"RtlDllShutdownInProgress" => return fn_addr(crate::k32_ntdll::gnu_ntdll_rtl_dll_shutdown_in_progress as *const ()),
        b"NtDelayExecution" | b"ZwDelayExecution" => return fn_addr(crate::k32_ntdll::gnu_ntdll_nt_delay_execution as *const ()),
        b"NtQueryTimerResolution" | b"ZwQueryTimerResolution" => { return fn_addr(crate::k32_ntdll::gnu_ntdll_nt_query_timer_resolution as *const ()) }
        b"NtSetTimerResolution" | b"ZwSetTimerResolution" => { return fn_addr(crate::k32_ntdll::gnu_ntdll_nt_set_timer_resolution as *const ()) }
        b"__wine_dbg_output" => return fn_addr(crate::k32_ntdll::gnu_ntdll_wine_dbg_output as *const ()),
        b"GetModuleFileNameExW" | b"K32GetModuleFileNameExW" => { return fn_addr(crate::k32_ntdll::gnu_psapi_get_module_file_name_ex_w as *const ()) }
        b"GetModuleFileNameExA" | b"K32GetModuleFileNameExA" => { return fn_addr(crate::k32_ntdll::gnu_psapi_get_module_file_name_ex_a as *const ()) }
        b"GetModuleBaseNameW" | b"K32GetModuleBaseNameW" => { return fn_addr(crate::k32_ntdll::gnu_psapi_get_module_base_name_w as *const ()) }
        b"GetModuleBaseNameA" | b"K32GetModuleBaseNameA" => { return fn_addr(crate::k32_ntdll::gnu_psapi_get_module_base_name_a as *const ()) }
        b"CreateSemaphoreA" => return fn_addr(crate::k32_ntdll::gnu_k32_create_semaphore_a as *const ()),
        b"DeviceIoControl" => return fn_addr(crate::k32_ntdll::gnu_k32_device_io_control as *const ()),
        b"GetTempPathA" => return fn_addr(crate::k32_ntdll::gnu_k32_get_temp_path_a as *const ()),
        b"GetTempFileNameA" => return fn_addr(crate::k32_ntdll::gnu_k32_get_temp_file_name_a as *const ()),
        b"ProcessIdToSessionId" => return fn_addr(crate::k32_ntdll::gnu_k32_process_id_to_session_id as *const ()),
        b"SetProcessAffinityMask" => return fn_addr(crate::k32_ntdll::gnu_k32_set_process_affinity_mask as *const ()),
        b"SetThreadContext" => return fn_addr(crate::k32_ntdll::gnu_k32_set_thread_context as *const ()),
        b"GetFileVersionInfoSizeA" => return fn_addr(crate::cole_version::gnu_ver_size_a as *const ()),
        b"GetFileVersionInfoSizeW" => return fn_addr(crate::cole_version::gnu_ver_size_w as *const ()),
        b"GetFileVersionInfoSizeExA" => return fn_addr(crate::cole_version::gnu_ver_size_ex_a as *const ()),
        b"GetFileVersionInfoSizeExW" => return fn_addr(crate::cole_version::gnu_ver_size_ex_w as *const ()),
        b"GetFileVersionInfoA" => return fn_addr(crate::cole_version::gnu_ver_info_a as *const ()),
        b"GetFileVersionInfoW" => return fn_addr(crate::cole_version::gnu_ver_info_w as *const ()),
        b"GetFileVersionInfoExA" => return fn_addr(crate::cole_version::gnu_ver_info_ex_a as *const ()),
        b"GetFileVersionInfoExW" => return fn_addr(crate::cole_version::gnu_ver_info_ex_w as *const ()),
        b"VerQueryValueA" => return fn_addr(crate::cole_version::gnu_ver_query_a as *const ()),
        b"VerQueryValueW" => return fn_addr(crate::cole_version::gnu_ver_query_w as *const ()),
        b"GetFinalPathNameByHandleW" => return fn_addr(crate::cole_fs::GetFinalPathNameByHandleW as *const ()),
        b"GetFinalPathNameByHandleA" => return fn_addr(crate::cole_fs::GetFinalPathNameByHandleA as *const ()),
        b"GetLongPathNameW" => return fn_addr(crate::cole_fs::GetLongPathNameW as *const ()),
        b"GetLongPathNameA" => return fn_addr(crate::cole_fs::GetLongPathNameA as *const ()),
        b"GetShortPathNameW" => return fn_addr(crate::cole_fs::GetShortPathNameW as *const ()),
        b"GetShortPathNameA" => return fn_addr(crate::cole_fs::GetShortPathNameA as *const ()),
        b"SearchPathW" => return fn_addr(crate::cole_fs::SearchPathW as *const ()),
        b"SearchPathA" => return fn_addr(crate::cole_fs::SearchPathA as *const ()),
        b"CreateDirectoryA" => return fn_addr(crate::cole_fs::CreateDirectoryA as *const ()),
        b"CreateDirectoryExW" => return fn_addr(crate::cole_fs::CreateDirectoryExW as *const ()),
        b"CreateDirectoryExA" => return fn_addr(crate::cole_fs::CreateDirectoryExA as *const ()),
        b"RemoveDirectoryA" => return fn_addr(crate::cole_fs::RemoveDirectoryA as *const ()),
        b"GetFileAttributesExA" => return fn_addr(crate::cole_fs::GetFileAttributesExA as *const ()),
        b"SetFileAttributesA" => return fn_addr(crate::cole_fs::SetFileAttributesA as *const ()),
        b"FindFirstFileA" => return fn_addr(crate::cole_fs::FindFirstFileA as *const ()),
        b"FindFirstFileExA" => return fn_addr(crate::cole_fs::FindFirstFileExA as *const ()),
        b"FindNextFileA" => return fn_addr(crate::cole_fs::FindNextFileA as *const ()),
        b"LockFile" => return fn_addr(crate::cole_fs::LockFile as *const ()),
        b"UnlockFile" => return fn_addr(crate::cole_fs::UnlockFile as *const ()),
        b"LockFileEx" => return fn_addr(crate::cole_fs::LockFileEx as *const ()),
        b"UnlockFileEx" => return fn_addr(crate::cole_fs::UnlockFileEx as *const ()),
        b"GetDriveTypeA" => return fn_addr(crate::cole_fs::GetDriveTypeA as *const ()),
        b"GetLogicalDrives" => return fn_addr(crate::cole_fs::GetLogicalDrives as *const ()),
        b"GetLogicalDriveStringsW" => return fn_addr(crate::cole_fs::GetLogicalDriveStringsW as *const ()),
        b"GetLogicalDriveStringsA" => return fn_addr(crate::cole_fs::GetLogicalDriveStringsA as *const ()),
        b"GetVolumeInformationW" => return fn_addr(crate::cole_fs::GetVolumeInformationW as *const ()),
        b"GetVolumeInformationA" => return fn_addr(crate::cole_fs::GetVolumeInformationA as *const ()),
        b"GetVolumePathNameW" => return fn_addr(crate::cole_fs::GetVolumePathNameW as *const ()),
        b"GetVolumePathNameA" => return fn_addr(crate::cole_fs::GetVolumePathNameA as *const ()),
        b"GetDiskFreeSpaceExA" => return fn_addr(crate::cole_fs::GetDiskFreeSpaceExA as *const ()),
        b"GetDiskFreeSpaceW" => return fn_addr(crate::cole_fs::GetDiskFreeSpaceW as *const ()),
        b"GetDiskFreeSpaceA" => return fn_addr(crate::cole_fs::GetDiskFreeSpaceA as *const ()),
        b"PathCchCanonicalizeEx" => return fn_addr(crate::cole_fs::PathCchCanonicalizeEx as *const ()),
        b"PathCchCanonicalize" => return fn_addr(crate::cole_fs::PathCchCanonicalize as *const ()),
        b"PathCchCombineEx" => return fn_addr(crate::cole_fs::PathCchCombineEx as *const ()),
        b"PathCchCombine" => return fn_addr(crate::cole_fs::PathCchCombine as *const ()),
        b"PathCchSkipRoot" => return fn_addr(crate::cole_fs::PathCchSkipRoot as *const ()),
        b"PathCchIsRoot" => return fn_addr(crate::cole_fs::PathCchIsRoot as *const ()),
        b"PathCchRemoveFileSpec" => return fn_addr(crate::cole_fs::PathCchRemoveFileSpec as *const ()),
        b"PathCchAddBackslashEx" => return fn_addr(crate::cole_fs::PathCchAddBackslashEx as *const ()),
        b"PathCchAddBackslash" => return fn_addr(crate::cole_fs::PathCchAddBackslash as *const ()),
        b"PathCchRemoveBackslashEx" => return fn_addr(crate::cole_fs::PathCchRemoveBackslashEx as *const ()),
        b"PathCchRemoveBackslash" => return fn_addr(crate::cole_fs::PathCchRemoveBackslash as *const ()),
        b"PathCchFindExtension" => return fn_addr(crate::cole_fs::PathCchFindExtension as *const ()),
        b"PathAllocCanonicalize" => return fn_addr(crate::cole_fs::PathAllocCanonicalize as *const ()),
        b"PathAllocCombine" => return fn_addr(crate::cole_fs::PathAllocCombine as *const ()),
        b"PathFileExistsA" => return fn_addr(crate::cole_fs::PathFileExistsA as *const ()),
        b"PathFindFileNameA" => return fn_addr(crate::cole_fs::PathFindFileNameA as *const ()),
        b"PathCombineA" => return fn_addr(crate::cole_fs::PathCombineA as *const ()),
        b"PathRemoveFileSpecW" => return fn_addr(crate::cole_fs::PathRemoveFileSpecW as *const ()),
        b"PathRemoveFileSpecA" => return fn_addr(crate::cole_fs::PathRemoveFileSpecA as *const ()),
        b"PathFindExtensionW" => return fn_addr(crate::cole_fs::PathFindExtensionW as *const ()),
        b"PathFindExtensionA" => return fn_addr(crate::cole_fs::PathFindExtensionA as *const ()),
        b"PathAddBackslashW" => return fn_addr(crate::cole_fs::PathAddBackslashW as *const ()),
        b"PathAddBackslashA" => return fn_addr(crate::cole_fs::PathAddBackslashA as *const ()),
        b"PathRemoveBackslashW" => return fn_addr(crate::cole_fs::PathRemoveBackslashW as *const ()),
        b"PathRemoveBackslashA" => return fn_addr(crate::cole_fs::PathRemoveBackslashA as *const ()),
        b"PathIsRelativeW" => return fn_addr(crate::cole_fs::PathIsRelativeW as *const ()),
        b"PathIsRelativeA" => return fn_addr(crate::cole_fs::PathIsRelativeA as *const ()),
        b"PathIsDirectoryW" => return fn_addr(crate::cole_fs::PathIsDirectoryW as *const ()),
        b"PathIsDirectoryA" => return fn_addr(crate::cole_fs::PathIsDirectoryA as *const ()),
        b"PathIsFileSpecW" => return fn_addr(crate::cole_fs::PathIsFileSpecW as *const ()),
        b"PathIsFileSpecA" => return fn_addr(crate::cole_fs::PathIsFileSpecA as *const ()),
        b"SHStrDupW" => return fn_addr(crate::cole_fs::SHStrDupW as *const ()),
        b"SHStrDupA" => return fn_addr(crate::cole_fs::SHStrDupA as *const ()),
        b"GenerateConsoleCtrlEvent" => return fn_addr(crate::cole_console::GenerateConsoleCtrlEvent as *const ()),
        b"GetNumberOfConsoleInputEvents" => return fn_addr(crate::cole_console::GetNumberOfConsoleInputEvents as *const ()),
        b"ReadConsoleA" => return fn_addr(crate::cole_console::ReadConsoleA as *const ()),
        b"VerifyVersionInfoA" => return fn_addr(crate::cole_console::VerifyVersionInfoA as *const ()),
        b"CreateWaitableTimerW" => return fn_addr(crate::cole_sync::CreateWaitableTimerW as *const ()),
        b"CreateWaitableTimerExW" => return fn_addr(crate::cole_sync::CreateWaitableTimerExW as *const ()),
        b"CreateWaitableTimerExA" => return fn_addr(crate::cole_sync::CreateWaitableTimerExA as *const ()),
        b"SetWaitableTimerEx" => return fn_addr(crate::cole_sync::SetWaitableTimerEx as *const ()),
        b"CreateNamedPipeW" => return fn_addr(crate::cole_fs::CreateNamedPipeW as *const ()),
        b"CreateNamedPipeA" => return fn_addr(crate::cole_fs::CreateNamedPipeA as *const ()),
        b"ConnectNamedPipe" => return fn_addr(crate::cole_fs::ConnectNamedPipe as *const ()),
        b"DisconnectNamedPipe" => return fn_addr(crate::cole_fs::DisconnectNamedPipe as *const ()),
        b"GetNamedPipeHandleStateW" => return fn_addr(crate::cole_fs::GetNamedPipeHandleStateW as *const ()),
        b"GetNamedPipeHandleStateA" => return fn_addr(crate::cole_fs::GetNamedPipeHandleStateA as *const ()),
        b"SetNamedPipeHandleState" => return fn_addr(crate::cole_fs::SetNamedPipeHandleState as *const ()),
        b"WaitNamedPipeW" => return fn_addr(crate::cole_fs::WaitNamedPipeW as *const ()),
        b"WaitNamedPipeA" => return fn_addr(crate::cole_fs::WaitNamedPipeA as *const ()),
        b"TransactNamedPipe" => return fn_addr(crate::cole_fs::TransactNamedPipe as *const ()),
        b"CallNamedPipeW" => return fn_addr(crate::cole_fs::CallNamedPipeW as *const ()),
        b"CreateHardLinkW" => return fn_addr(crate::cole_fs::CreateHardLinkW as *const ()),
        b"CreateHardLinkA" => return fn_addr(crate::cole_fs::CreateHardLinkA as *const ()),
        b"FindFirstVolumeW" => return fn_addr(crate::cole_fs::FindFirstVolumeW as *const ()),
        b"FindFirstVolumeA" => return fn_addr(crate::cole_fs::FindFirstVolumeA as *const ()),
        b"FindNextVolumeW" => return fn_addr(crate::cole_fs::FindNextVolumeW as *const ()),
        b"FindNextVolumeA" => return fn_addr(crate::cole_fs::FindNextVolumeA as *const ()),
        b"FindVolumeClose" => return fn_addr(crate::cole_fs::FindVolumeClose as *const ()),
        b"GetVolumePathNamesForVolumeNameW" => return fn_addr(crate::cole_fs::GetVolumePathNamesForVolumeNameW as *const ()),
        b"GetVolumePathNamesForVolumeNameA" => return fn_addr(crate::cole_fs::GetVolumePathNamesForVolumeNameA as *const ()),
        b"GetFileInformationByName" => return fn_addr(crate::cole_fs::GetFileInformationByName as *const ()),
        b"ConvertFiberToThread" => return fn_addr(crate::k32_ntdll::gnu_k32_convert_fiber_to_thread as *const ()),
        b"ConvertThreadToFiberEx" | b"ConvertThreadToFiber" => return fn_addr(crate::k32_ntdll::gnu_k32_convert_thread_to_fiber_ex as *const ()),
        b"CreateFiberEx" | b"CreateFiber" => return fn_addr(crate::k32_ntdll::gnu_k32_create_fiber_ex as *const ()),
        b"DeleteFiber" => return fn_addr(crate::k32_ntdll::gnu_k32_delete_fiber as *const ()),
        b"SwitchToFiber" => return fn_addr(crate::k32_ntdll::gnu_k32_switch_to_fiber as *const ()),
        b"InitializeProcThreadAttributeList" => return fn_addr(crate::k32_ntdll::gnu_k32_initialize_proc_thread_attribute_list as *const ()),
        b"UpdateProcThreadAttribute" => return fn_addr(crate::k32_ntdll::gnu_k32_update_proc_thread_attribute as *const ()),
        b"DeleteProcThreadAttributeList" => return fn_addr(crate::k32_ntdll::gnu_k32_delete_proc_thread_attribute_list as *const ()),
        b"GetActiveProcessorCount" | b"GetMaximumProcessorCount" => return fn_addr(crate::k32_ntdll::gnu_k32_get_active_processor_count as *const ()),
        b"GetActiveProcessorGroupCount" | b"GetMaximumProcessorGroupCount" => return fn_addr(crate::k32_ntdll::gnu_k32_get_active_processor_group_count as *const ()),
        b"GetComputerNameExW" => return fn_addr(crate::k32_ntdll::gnu_k32_get_computer_name_ex_w as *const ()),
        b"GetComputerNameExA" => return fn_addr(crate::k32_ntdll::gnu_k32_get_computer_name_ex_a as *const ()),
        b"DnsHostnameToComputerNameW" => return fn_addr(crate::k32_ntdll::gnu_k32_get_computer_name_w as *const ()),
        b"GetComputerNameA" | b"DnsHostnameToComputerNameA" => return fn_addr(crate::k32_ntdll::gnu_k32_get_computer_name_a as *const ()),
        b"GetSystemTimeAdjustment" => return fn_addr(crate::k32_ntdll::gnu_k32_get_system_time_adjustment as *const ()),
        b"SetSystemTime" | b"SetLocalTime" => return fn_addr(crate::k32_ntdll::gnu_k32_set_system_time as *const ()),
        b"NeedCurrentDirectoryForExePathW" => return fn_addr(crate::k32_ntdll::gnu_k32_need_current_directory_for_exe_path_w as *const ()),
        b"NeedCurrentDirectoryForExePathA" => return fn_addr(crate::k32_ntdll::gnu_k32_need_current_directory_for_exe_path_a as *const ()),
        b"PssCaptureSnapshot" => return fn_addr(crate::k32_ntdll::gnu_k32_pss_capture_snapshot as *const ()),
        b"PssFreeSnapshot" => return fn_addr(crate::k32_ntdll::gnu_k32_pss_free_snapshot as *const ()),
        b"PssQuerySnapshot" => return fn_addr(crate::k32_ntdll::gnu_k32_pss_query_snapshot as *const ()),
        b"Beep" => return fn_addr(crate::k32_ntdll::gnu_k32_beep as *const ()),
        b"MulDiv" => return fn_addr(crate::k32_ntdll::gnu_k32_mul_div as *const ()),
        b"SetThreadExecutionState" => return fn_addr(crate::k32_ntdll::gnu_k32_set_thread_execution_state as *const ()),
        b"SetThreadStackGuarantee" => return fn_addr(SetThreadStackGuarantee as *const ()),
        b"GetCurrentProcessorNumberEx" => return fn_addr(GetCurrentProcessorNumberEx as *const ()),
        b"SetProcessWorkingSetSize" => return fn_addr(SetProcessWorkingSetSize as *const ()),
        b"GetProcessWorkingSetSize" => return fn_addr(GetProcessWorkingSetSize as *const ()),
        b"LocalReAlloc" => return fn_addr(LocalReAlloc as *const ()),
        b"GlobalReAlloc" => return fn_addr(GlobalReAlloc as *const ()),
        b"PeekConsoleInputA" => return fn_addr(PeekConsoleInputA as *const ()),
        b"VerLanguageNameW" => return fn_addr(VerLanguageNameW as *const ()),
        b"GetCurrentThreadStackLimits" => return fn_addr(GetCurrentThreadStackLimits as *const ()),
        b"GetCPInfoExW" => return fn_addr(GetCPInfoExW as *const ()),
        b"RtlAddFunctionTable" => return fn_addr(cole_sys::unwind::gnu_rtl_add_function_table as *const ()),
        b"RtlInstallFunctionTableCallback" => return fn_addr(cole_sys::unwind::gnu_rtl_install_function_table_callback as *const ()),
        b"RtlDeleteFunctionTable" => return fn_addr(cole_sys::unwind::gnu_rtl_delete_function_table as *const ()),
        b"InterlockedIncrement" => return fn_addr(InterlockedIncrement as *const ()),
        b"InterlockedDecrement" => return fn_addr(InterlockedDecrement as *const ()),
        b"InterlockedCompareExchange" => return fn_addr(InterlockedCompareExchange as *const ()),
        b"InterlockedExchange" => return fn_addr(InterlockedExchange as *const ()),
        b"InterlockedExchangeAdd" => return fn_addr(InterlockedExchangeAdd as *const ()),
        b"IsBadReadPtr" => return fn_addr(IsBadReadPtr as *const ()),
        b"IsBadWritePtr" => return fn_addr(IsBadWritePtr as *const ()),
        b"IsBadCodePtr" => return fn_addr(IsBadCodePtr as *const ()),
        b"IsBadStringPtrA" => return fn_addr(IsBadStringPtrA as *const ()),
        b"IsBadStringPtrW" => return fn_addr(IsBadStringPtrW as *const ()),
        b"HeapWalk" => return fn_addr(HeapWalk as *const ()),
        b"GlobalAddAtomW" => return fn_addr(GlobalAddAtomW as *const ()),
        b"GlobalAddAtomA" => return fn_addr(GlobalAddAtomA as *const ()),
        b"GlobalDeleteAtom" => return fn_addr(GlobalDeleteAtom as *const ()),
        b"GlobalFindAtomW" => return fn_addr(GlobalFindAtomW as *const ()),
        b"GlobalGetAtomNameW" => return fn_addr(GlobalGetAtomNameW as *const ()),
        b"LocalSize" => return fn_addr(LocalSize as *const ()),
        b"LocalLock" => return fn_addr(LocalLock as *const ()),
        b"LocalUnlock" => return fn_addr(LocalUnlock as *const ()),
        b"GlobalSize" => return fn_addr(GlobalSize as *const ()),
        b"GlobalUnlock" => return fn_addr(GlobalUnlock as *const ()),
        b"WNetGetUniversalNameW" => return fn_addr(WNetGetUniversalNameW as *const ()),
        b"cole_nt_handle_fd" => return fn_addr(crate::ext_hooks::cole_nt_handle_fd as *const ()),
        b"cole_nt_on_close_host_fd" => return fn_addr(crate::ext_hooks::cole_nt_on_close_host_fd as *const ()),
        b"cole_nt_raise_exception_with_ctx" => return fn_addr(crate::ext_hooks::cole_nt_raise_exception_with_ctx as *const ()),
        b"cole_nt_ipc_notify_process_exit" => return fn_addr(crate::cole_ipc::notify_process_exit as *const ()),
        b"cole_nt_ipc_on_process_ready_before_entry" => return fn_addr(crate::cole_ipc::on_process_ready_before_entry as *const ()),
        _ => 0,
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}
