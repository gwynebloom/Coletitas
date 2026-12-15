//! Cero dependencia de `glibc` (`NEEDED: ninguno`).
//! `libcole-nt.so` — Subsistema ejecutivo NT / KERNEL32 / NTDLL / PSAPI / Version 100% `no_std`.
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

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
        b"WaitForThreadpoolWorkCallbacks" => return fn_addr(crate::cole_sync::WaitForThreadpoolWorkCallbacks as *const ()),
        b"CloseThreadpoolWork" => return fn_addr(crate::cole_sync::CloseThreadpoolWork as *const ()),
        b"CreateThreadpoolTimer" => return fn_addr(crate::cole_sync::CreateThreadpoolTimer as *const ()),
        b"SetThreadpoolTimer" => return fn_addr(crate::cole_sync::SetThreadpoolTimer as *const ()),
        b"WaitForThreadpoolTimerCallbacks" => return fn_addr(crate::cole_sync::WaitForThreadpoolTimerCallbacks as *const ()),
        b"CloseThreadpoolTimer" => return fn_addr(crate::cole_sync::CloseThreadpoolTimer as *const ()),
        b"CreateThreadpoolWait" => return fn_addr(crate::cole_sync::CreateThreadpoolWait as *const ()),
        b"SetThreadpoolWait" => return fn_addr(crate::cole_sync::SetThreadpoolWait as *const ()),
        b"WaitForThreadpoolWaitCallbacks" => return fn_addr(crate::cole_sync::WaitForThreadpoolWaitCallbacks as *const ()),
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
        b"QueryThreadCycleTime" => return fn_addr(crate::cole_sync::QueryThreadCycleTime as *const ()),
        b"QueryProcessCycleTime" => return fn_addr(crate::cole_sync::QueryProcessCycleTime as *const ()),
        b"NtQuerySystemInformation" | b"ZwQuerySystemInformation" => return fn_addr(NtQuerySystemInformation as *const ()),
        b"NtQuerySystemInformationEx" | b"ZwQuerySystemInformationEx" => return fn_addr(NtQuerySystemInformationEx as *const ()),
        b"RtlGetVersion" => return fn_addr(RtlGetVersion as *const ()),
        b"RtlGetNtVersionNumbers" => return fn_addr(RtlGetNtVersionNumbers as *const ()),
        b"NtQueryInformationProcess" | b"ZwQueryInformationProcess" => return fn_addr(NtQueryInformationProcess as *const ()),
        b"NtQueryPerformanceCounter" | b"ZwQueryPerformanceCounter" => return fn_addr(NtQueryPerformanceCounter as *const ()),
        b"NtYieldExecution" | b"ZwYieldExecution" => return fn_addr(NtYieldExecution as *const ()),
        b"NtClose" | b"ZwClose" => return fn_addr(NtClose as *const ()),
        b"NtQueryVirtualMemory" | b"ZwQueryVirtualMemory" => return fn_addr(NtQueryVirtualMemory as *const ()),
        b"QueryUnbiasedInterruptTime" => return fn_addr(QueryUnbiasedInterruptTime as *const ()),
        b"QueryUnbiasedInterruptTimePrecise" => return fn_addr(QueryUnbiasedInterruptTimePrecise as *const ()),
        b"QueryInterruptTime" => return fn_addr(QueryInterruptTime as *const ()),
        b"QueryInterruptTimePrecise" => return fn_addr(QueryInterruptTimePrecise as *const ()),
        b"GetPhysicallyInstalledSystemMemory" => return fn_addr(GetPhysicallyInstalledSystemMemory as *const ()),
        b"EnumSystemLocalesEx" => return fn_addr(EnumSystemLocalesEx as *const ()),
        b"ResolveLocaleName" => return fn_addr(ResolveLocaleName as *const ()),
        b"IsValidLocaleName" => return fn_addr(IsValidLocaleName as *const ()),
        b"LCIDToLocaleName" => return fn_addr(LCIDToLocaleName as *const ()),
        b"LocaleNameToLCID" => return fn_addr(LocaleNameToLCID as *const ()),
        b"GetProcessMitigationPolicy" => return fn_addr(GetProcessMitigationPolicy as *const ()),
        b"SetThreadInformation" => return fn_addr(SetThreadInformation as *const ()),
        b"GetThreadInformation" => return fn_addr(GetThreadInformation as *const ()),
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
        b"CreateActCtxW" => return fn_addr(CreateActCtxW as *const ()),
        b"ActivateActCtx" => return fn_addr(ActivateActCtx as *const ()),
        b"DeactivateActCtx" => return fn_addr(DeactivateActCtx as *const ()),
        b"ReleaseActCtx" => return fn_addr(ReleaseActCtx as *const ()),
        b"IsWow64Process" => return fn_addr(IsWow64Process as *const ()),
        b"InitializeContext" => return fn_addr(InitializeContext as *const ()),
        b"CopyContext" => return fn_addr(CopyContext as *const ()),
        b"GetEnabledXStateFeatures" => return fn_addr(GetEnabledXStateFeatures as *const ()),
        b"LocateXStateFeature" => return fn_addr(LocateXStateFeature as *const ()),
        b"SetXStateFeaturesMask" => return fn_addr(SetXStateFeaturesMask as *const ()),
        b"CreateMemoryResourceNotification" => return fn_addr(CreateMemoryResourceNotification as *const ()),
        b"GetNumaProcessorNodeEx" => return fn_addr(GetNumaProcessorNodeEx as *const ()),
        b"GetProcessGroupAffinity" => return fn_addr(GetProcessGroupAffinity as *const ()),
        b"GetThreadGroupAffinity" => return fn_addr(GetThreadGroupAffinity as *const ()),
        b"SetThreadGroupAffinity" => return fn_addr(SetThreadGroupAffinity as *const ()),
        b"GetThreadIdealProcessorEx" => return fn_addr(GetThreadIdealProcessorEx as *const ()),
        b"SetThreadIdealProcessorEx" => return fn_addr(SetThreadIdealProcessorEx as *const ()),
        b"VirtualAllocExNuma" => return fn_addr(VirtualAllocExNuma as *const ()),
        b"IsProcessInJob" => return fn_addr(IsProcessInJob as *const ()),
        b"QueryInformationJobObject" => return fn_addr(QueryInformationJobObject as *const ()),
        b"RaiseFailFastException" => return fn_addr(RaiseFailFastException as *const ()),
        b"WerRegisterRuntimeExceptionModule" => return fn_addr(WerRegisterRuntimeExceptionModule as *const ()),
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

static NEXT_ACTCTX_ID: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0x000A_0001);

cole_sys::cole_winapi! {
pub unsafe fn CreateActCtxW(p_act_ctx: *const core::ffi::c_void) -> cole_sys::types::ColeHandle {
    if p_act_ctx.is_null() {
        cole_sys::types::set_last_error(87);
        return (!0usize) as cole_sys::types::ColeHandle;
    }
    NEXT_ACTCTX_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed) as cole_sys::types::ColeHandle
}
}

cole_sys::cole_winapi! {
pub unsafe fn ActivateActCtx(h_act_ctx: cole_sys::types::ColeHandle, cookie: *mut usize) -> i32 {
    if !cookie.is_null() {
        *cookie = (h_act_ctx as usize).max(1);
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn DeactivateActCtx(_flags: u32, _cookie: usize) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn ReleaseActCtx(_h_act_ctx: cole_sys::types::ColeHandle) {}
}

cole_sys::cole_winapi! {
pub unsafe fn IsWow64Process(_h_proc: cole_sys::types::ColeHandle, wow64: *mut i32) -> i32 {
    if wow64.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    #[cfg(target_pointer_width = "64")]
    { *wow64 = 0; }
    #[cfg(target_pointer_width = "32")]
    { *wow64 = 1; }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn InitializeContext(
    buf: *mut core::ffi::c_void,
    flags: u32,
    ctx_out: *mut *mut core::ffi::c_void,
    ctx_len: *mut u32,
) -> i32 {
    if ctx_len.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    #[cfg(target_pointer_width = "64")]
    const NEED: u32 = 0x500;
    #[cfg(target_pointer_width = "32")]
    const NEED: u32 = 0x300;
    if buf.is_null() || *ctx_len < NEED {
        *ctx_len = NEED;
        cole_sys::types::set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    let aligned = ((buf as usize) + 15) & !15usize;
    let ctx_ptr = aligned as *mut u8;
    #[cfg(target_pointer_width = "64")]
    const CTX_SIZE: usize = 0x4D0;
    #[cfg(target_pointer_width = "32")]
    const CTX_SIZE: usize = 0x2CC;
    core::ptr::write_bytes(ctx_ptr, 0, CTX_SIZE);
    #[cfg(target_pointer_width = "64")]
    { *(ctx_ptr.add(0x30) as *mut u32) = flags & !0x0010_0040; }
    #[cfg(target_pointer_width = "32")]
    { *(ctx_ptr as *mut u32) = flags & !0x0001_0040; }
    if !ctx_out.is_null() {
        *ctx_out = ctx_ptr as *mut core::ffi::c_void;
    }
    *ctx_len = NEED;
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn CopyContext(dst: *mut core::ffi::c_void, _flags: u32, src: *mut core::ffi::c_void) -> i32 {
    if dst.is_null() || src.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    #[cfg(target_pointer_width = "64")]
    const CTX_SIZE: usize = 0x4D0;
    #[cfg(target_pointer_width = "32")]
    const CTX_SIZE: usize = 0x2CC;
    core::ptr::copy_nonoverlapping(src as *const u8, dst as *mut u8, CTX_SIZE);
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetEnabledXStateFeatures() -> u64 {
    0x3 // XSTATE_MASK_LEGACY_FLOATING_POINT | XSTATE_MASK_LEGACY_SSE
}
}

cole_sys::cole_winapi! {
pub unsafe fn SetXStateFeaturesMask(_ctx: *mut core::ffi::c_void, _mask: u64) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn LocateXStateFeature(
    ctx: *mut core::ffi::c_void,
    feature_id: u32,
    len: *mut u32,
) -> *mut core::ffi::c_void {
    if ctx.is_null() {
        return core::ptr::null_mut();
    }
    if feature_id == 0 || feature_id == 1 {
        if !len.is_null() {
            *len = 512;
        }
        #[cfg(target_pointer_width = "64")]
        return (ctx as *mut u8).add(0x100) as *mut core::ffi::c_void;
        #[cfg(target_pointer_width = "32")]
        return (ctx as *mut u8).add(0xCC) as *mut core::ffi::c_void;
    }
    if !len.is_null() {
        *len = 0;
    }
    core::ptr::null_mut()
}
}

cole_sys::cole_winapi! {
pub unsafe fn CreateMemoryResourceNotification(notif_type: u32) -> cole_sys::types::ColeHandle {
    // 0 = LowMemoryResourceNotification (non-signaled), 1 = HighMemoryResourceNotification (signaled)
    let initial = if notif_type == 1 { 1 } else { 0 };
    crate::cole_sync::CreateEventW(core::ptr::null_mut(), 1, initial, core::ptr::null())
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetNumaProcessorNodeEx(_proc_num: *const u16, node_num: *mut u16) -> i32 {
    if !node_num.is_null() {
        *node_num = 0;
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetProcessGroupAffinity(
    _h_proc: cole_sys::types::ColeHandle,
    group_count: *mut u16,
    group_array: *mut u16,
) -> i32 {
    if group_count.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    if *group_count < 1 || group_array.is_null() {
        *group_count = 1;
        cole_sys::types::set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    *group_count = 1;
    *group_array = 0;
    1
}
}

#[repr(C)]
struct WinGroupAffinity {
    mask: usize,
    group: u16,
    reserved: [u16; 3],
}

cole_sys::cole_winapi! {
pub unsafe fn GetThreadGroupAffinity(
    _h_thread: cole_sys::types::ColeHandle,
    aff: *mut core::ffi::c_void,
) -> i32 {
    if aff.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    let mut linux_mask: usize = 0;
    let r = cole_sys::posix::sched_getaffinity(
        0,
        core::mem::size_of::<usize>(),
        &mut linux_mask as *mut usize as *mut u8,
    );
    let mask = if r >= 0 && linux_mask != 0 { linux_mask } else { 1 };
    let out = aff as *mut WinGroupAffinity;
    (*out).mask = mask;
    (*out).group = 0;
    (*out).reserved = [0; 3];
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn SetThreadGroupAffinity(
    h_thread: cole_sys::types::ColeHandle,
    aff: *const core::ffi::c_void,
    prev: *mut core::ffi::c_void,
) -> i32 {
    if aff.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    if !prev.is_null() {
        let _ = GetThreadGroupAffinity(h_thread, prev);
    }
    let ga = &*(aff as *const WinGroupAffinity);
    if ga.mask != 0 {
        let m = ga.mask;
        let _ = cole_sys::posix::sched_setaffinity(
            0,
            core::mem::size_of::<usize>(),
            &m as *const usize as *const u8,
        );
    }
    1
}
}

#[repr(C)]
struct ColeWinProcNumber {
    group: u16,
    number: u8,
    reserved: u8,
}

cole_sys::cole_winapi! {
pub unsafe fn GetThreadIdealProcessorEx(
    _h_thread: cole_sys::types::ColeHandle,
    ideal: *mut core::ffi::c_void,
) -> i32 {
    if ideal.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    let cpu = cole_sys::posix::sched_getcpu();
    let out = ideal as *mut ColeWinProcNumber;
    (*out).group = 0;
    (*out).number = if cpu >= 0 { (cpu & 0xFF) as u8 } else { 0 };
    (*out).reserved = 0;
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn SetThreadIdealProcessorEx(
    h_thread: cole_sys::types::ColeHandle,
    ideal: *const core::ffi::c_void,
    prev: *mut core::ffi::c_void,
) -> i32 {
    if ideal.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    if !prev.is_null() {
        let _ = GetThreadIdealProcessorEx(h_thread, prev);
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn VirtualAllocExNuma(
    h_proc: cole_sys::types::ColeHandle,
    addr: *mut core::ffi::c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
    _nnd_preferred: u32,
) -> *mut core::ffi::c_void {
    crate::cole_virt::VirtualAllocEx(h_proc, addr, size, alloc_type, protect)
}
}

cole_sys::cole_winapi! {
pub unsafe fn IsProcessInJob(
    _h_proc: cole_sys::types::ColeHandle,
    _h_job: cole_sys::types::ColeHandle,
    result: *mut i32,
) -> i32 {
    if !result.is_null() {
        *result = 0;
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn QueryInformationJobObject(
    _h_job: cole_sys::types::ColeHandle,
    _info_class: u32,
    info: *mut core::ffi::c_void,
    info_len: u32,
    ret_len: *mut u32,
) -> i32 {
    if !info.is_null() && info_len > 0 {
        core::ptr::write_bytes(info as *mut u8, 0, info_len as usize);
    }
    if !ret_len.is_null() {
        *ret_len = info_len;
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn RaiseFailFastException(
    _ex_rec: *const core::ffi::c_void,
    _ctx_rec: *const core::ffi::c_void,
    _flags: u32,
) -> ! {
    cole_sys::log::cole_log("[cole-nt] ", "RaiseFailFastException invocado -> exit_group(1)");
    cole_sys::posix::exit_group(1);
    loop { core::hint::spin_loop(); }
}
}

cole_sys::cole_winapi! {
pub unsafe fn WerRegisterRuntimeExceptionModule(
    _dll_path: *const u16,
    _ctx: *mut core::ffi::c_void,
) -> i32 {
    0 // S_OK
}
}


// =============================================================================
// NtQuerySystemInformation / NtQuerySystemInformationEx (v78)
// =============================================================================

cole_sys::cole_winapi! {
pub unsafe fn NtQuerySystemInformation(
    system_information_class: u32,
    system_information: *mut core::ffi::c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32 {
    const STATUS_SUCCESS: i32 = 0;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820; // 0xC0000004
    const STATUS_INVALID_PARAMETER: i32 = -1073741811;    // 0xC000000D
    const STATUS_NOT_IMPLEMENTED: i32 = -1073741822;      // 0xC0000002

    let ncpu = {
        let n = cole_sys::posix::sysconf(84); // _SC_NPROCESSORS_ONLN
        if n > 0 && n <= 64 { n as u32 } else { 4 }
    };
    let phys_pages = {
        let p = cole_sys::posix::sysconf(85); // _SC_PHYS_PAGES
        if p > 0 { p as u32 } else { 1024 * 1024 }
    };

    match system_information_class {
        // SystemBasicInformation (0)
        0 => {
            #[repr(C)]
            struct SysBasicInfo {
                reserved: u32,
                timer_resolution: u32,
                page_size: u32,
                number_of_physical_pages: u32,
                lowest_physical_page_number: u32,
                highest_physical_page_number: u32,
                allocation_granularity: u32,
                minimum_user_mode_address: usize,
                maximum_user_mode_address: usize,
                active_processors_affinity_mask: usize,
                number_of_processors: u8,
            }
            let needed = core::mem::size_of::<SysBasicInfo>() as u32;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if system_information.is_null() || system_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mask: usize = if ncpu >= (core::mem::size_of::<usize>() as u32 * 8) {
                !0usize
            } else {
                (1usize << ncpu) - 1
            };
            #[cfg(target_arch = "x86_64")]
            let max_user: usize = 0x0000_7FFE_FFFF_0000;
            #[cfg(target_arch = "x86")]
            let max_user: usize = 0x7FFE_FFFF;
            let info = SysBasicInfo {
                reserved: 0,
                timer_resolution: 156250,
                page_size: 4096,
                number_of_physical_pages: phys_pages,
                lowest_physical_page_number: 1,
                highest_physical_page_number: phys_pages,
                allocation_granularity: 65536,
                minimum_user_mode_address: 0x10000,
                maximum_user_mode_address: max_user,
                active_processors_affinity_mask: mask,
                number_of_processors: ncpu as u8,
            };
            core::ptr::write_unaligned(system_information as *mut SysBasicInfo, info);
            STATUS_SUCCESS
        }
        // SystemProcessorInformation (1)
        1 => {
            #[repr(C)]
            struct SysProcInfo {
                processor_architecture: u16,
                processor_level: u16,
                processor_revision: u16,
                maximum_processors: u16,
                processor_feature_bits: u32,
            }
            let needed = core::mem::size_of::<SysProcInfo>() as u32;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if system_information.is_null() || system_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            #[cfg(target_arch = "x86_64")]
            let arch: u16 = 9; // PROCESSOR_ARCHITECTURE_AMD64
            #[cfg(target_arch = "x86")]
            let arch: u16 = 0; // PROCESSOR_ARCHITECTURE_INTEL
            let info = SysProcInfo {
                processor_architecture: arch,
                processor_level: 6,
                processor_revision: 0x3A09,
                maximum_processors: ncpu as u16,
                processor_feature_bits: 0,
            };
            core::ptr::write_unaligned(system_information as *mut SysProcInfo, info);
            STATUS_SUCCESS
        }
        // SystemPerformanceInformation (2)
        2 => {
            let needed: u32 = 312;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if system_information.is_null() || system_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            core::ptr::write_bytes(system_information as *mut u8, 0, needed as usize);
            STATUS_SUCCESS
        }
        // SystemTimeOfDayInformation (3)
        3 => {
            #[repr(C)]
            struct SysTodInfo {
                boot_time: i64,
                current_time: i64,
                time_zone_bias: i64,
                time_zone_id: u32,
                reserved: u32,
                boot_time_bias: u64,
                sleep_time_bias: u64,
            }
            let needed = core::mem::size_of::<SysTodInfo>() as u32;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if system_information.is_null() || system_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let mut rt = cole_sys::futex::Timespec { tv_sec: 0, tv_nsec: 0 };
            let mut mono = cole_sys::futex::Timespec { tv_sec: 0, tv_nsec: 0 };
            let _ = cole_sys::posix::clock_gettime(0, &mut rt);
            let _ = cole_sys::posix::clock_gettime(1, &mut mono);
            const EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;
            let cur_ft = EPOCH_DIFF_100NS
                + (rt.tv_sec as i64) * 10_000_000
                + (rt.tv_nsec as i64) / 100;
            let up_100ns = (mono.tv_sec as i64) * 10_000_000 + (mono.tv_nsec as i64) / 100;
            let info = SysTodInfo {
                boot_time: cur_ft - up_100ns,
                current_time: cur_ft,
                time_zone_bias: 0,
                time_zone_id: 0,
                reserved: 0,
                boot_time_bias: 0,
                sleep_time_bias: 0,
            };
            core::ptr::write_unaligned(system_information as *mut SysTodInfo, info);
            STATUS_SUCCESS
        }
        // SystemProcessInformation (5)
        5 => {
            // Estructura SYSTEM_PROCESS_INFORMATION (x64: 256 bytes, x86: 184 bytes) + 1 hilo (80/64 bytes) + ImageName UTF-16
            #[cfg(target_arch = "x86_64")]
            const PROC_HDR: usize = 256;
            #[cfg(target_arch = "x86")]
            const PROC_HDR: usize = 184;
            #[cfg(target_arch = "x86_64")]
            const THD_SZ: usize = 80;
            #[cfg(target_arch = "x86")]
            const THD_SZ: usize = 64;
            const IMG_NAME: &[u16] = &[
                b'p' as u16, b'r' as u16, b'o' as u16, b'c' as u16, b'e' as u16,
                b's' as u16, b's' as u16, b'.' as u16, b'e' as u16, b'x' as u16,
                b'e' as u16, 0,
            ];
            let name_bytes = IMG_NAME.len() * 2;
            let needed = (PROC_HDR + THD_SZ + name_bytes) as u32;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if system_information.is_null() || system_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let base = system_information as *mut u8;
            core::ptr::write_bytes(base, 0, needed as usize);
            // NextEntryOffset = 0 (offset 0), NumberOfThreads = 1 (offset 4)
            core::ptr::write_unaligned(base.add(4) as *mut u32, 1u32);
            // ImageName UNICODE_STRING (offset 0x38 en x64 y x86)
            let name_ptr = base.add(PROC_HDR + THD_SZ) as *mut u16;
            core::ptr::copy_nonoverlapping(IMG_NAME.as_ptr(), name_ptr, IMG_NAME.len());
            core::ptr::write_unaligned(base.add(0x38) as *mut u16, ((IMG_NAME.len() - 1) * 2) as u16);
            core::ptr::write_unaligned(base.add(0x3A) as *mut u16, name_bytes as u16);
            #[cfg(target_arch = "x86_64")]
            {
                core::ptr::write_unaligned(base.add(0x40) as *mut usize, name_ptr as usize);
                core::ptr::write_unaligned(base.add(0x48) as *mut i32, 8); // BasePriority
                core::ptr::write_unaligned(base.add(0x50) as *mut usize, cole_sys::posix::getpid() as usize); // UniqueProcessId
            }
            #[cfg(target_arch = "x86")]
            {
                core::ptr::write_unaligned(base.add(0x3C) as *mut usize, name_ptr as usize);
                core::ptr::write_unaligned(base.add(0x40) as *mut i32, 8); // BasePriority
                core::ptr::write_unaligned(base.add(0x44) as *mut usize, cole_sys::posix::getpid() as usize); // UniqueProcessId
            }
            STATUS_SUCCESS
        }
        // SystemProcessorPerformanceInformation (8)
        8 => {
            let entry_sz: u32 = 48;
            let needed = entry_sz * ncpu;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if system_information.is_null() || system_information_length < entry_sz {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let write_len = (system_information_length / entry_sz).min(ncpu) * entry_sz;
            core::ptr::write_bytes(system_information as *mut u8, 0, write_len as usize);
            let mut mono = cole_sys::futex::Timespec { tv_sec: 0, tv_nsec: 0 };
            let _ = cole_sys::posix::clock_gettime(1, &mut mono);
            let ticks = (mono.tv_sec as i64) * 10_000_000 + (mono.tv_nsec as i64) / 100;
            let count = (write_len / entry_sz) as usize;
            let base = system_information as *mut u8;
            for i in 0..count {
                core::ptr::write_unaligned(base.add(i * 48) as *mut i64, ticks); // IdleTime
            }
            if !return_length.is_null() {
                *return_length = write_len;
            }
            STATUS_SUCCESS
        }
        // SystemNumaProcessorMap (55)
        55 => {
            let needed = (8 + core::mem::size_of::<usize>()) as u32;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if system_information.is_null() || system_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            core::ptr::write_bytes(system_information as *mut u8, 0, system_information_length as usize);
            let mask: usize = if ncpu >= (core::mem::size_of::<usize>() as u32 * 8) {
                !0usize
            } else {
                (1usize << ncpu) - 1
            };
            core::ptr::write_unaligned((system_information as *mut u8).add(8) as *mut usize, mask);
            STATUS_SUCCESS
        }
        // SystemCodeIntegrityInformation (103)
        103 => {
            let needed: u32 = 8;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if system_information.is_null() || system_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let p = system_information as *mut u32;
            *p = 8;
            *p.add(1) = 1; // CODEINTEGRITY_OPTION_ENABLED
            STATUS_SUCCESS
        }
        _ => {
            if !return_length.is_null() {
                *return_length = 0;
            }
            let _ = STATUS_INVALID_PARAMETER;
            STATUS_NOT_IMPLEMENTED
        }
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn NtQuerySystemInformationEx(
    system_information_class: u32,
    _input_buffer: *mut core::ffi::c_void,
    _input_buffer_length: u32,
    system_information: *mut core::ffi::c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32 {
    NtQuerySystemInformation(
        system_information_class,
        system_information,
        system_information_length,
        return_length,
    )
}
}


// =============================================================================
// RtlGetVersion / RtlGetNtVersionNumbers / NtQueryInformationProcess / etc. (v79)
// =============================================================================

cole_sys::cole_winapi! {
pub unsafe fn RtlGetVersion(lp_version_info: *mut core::ffi::c_void) -> i32 {
    if lp_version_info.is_null() {
        return -1073741811; // STATUS_INVALID_PARAMETER
    }
    let p = lp_version_info as *mut u8;
    let sz = core::ptr::read_unaligned(p as *const u32);
    // RTL_OSVERSIONINFOW = 276 bytes, RTL_OSVERSIONINFOEXW = 284 bytes
    let clear_len = if sz >= 284 { 284 } else if sz >= 276 { 276 } else { 20 };
    core::ptr::write_bytes(p.add(4), 0, clear_len - 4);
    core::ptr::write_unaligned(p.add(4) as *mut u32, 10);    // dwMajorVersion = Windows 10
    core::ptr::write_unaligned(p.add(8) as *mut u32, 0);     // dwMinorVersion = 0
    core::ptr::write_unaligned(p.add(12) as *mut u32, 19045); // dwBuildNumber = 22H2
    core::ptr::write_unaligned(p.add(16) as *mut u32, 2);    // VER_PLATFORM_WIN32_NT
    if sz >= 284 {
        // wServicePackMajor (276), wServicePackMinor (278), wSuiteMask (280), wProductType (282)
        core::ptr::write_unaligned(p.add(280) as *mut u16, 0x0100); // VER_SUITE_SINGLEUSERTS
        *p.add(282) = 1; // VER_NT_WORKSTATION
    }
    0 // STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn RtlGetNtVersionNumbers(major: *mut u32, minor: *mut u32, build: *mut u32) {
    if !major.is_null() {
        *major = 10;
    }
    if !minor.is_null() {
        *minor = 0;
    }
    if !build.is_null() {
        *build = 0xF000_0000 | 19045;
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn NtQueryInformationProcess(
    _process_handle: cole_sys::types::ColeHandle,
    process_information_class: u32,
    process_information: *mut core::ffi::c_void,
    process_information_length: u32,
    return_length: *mut u32,
) -> i32 {
    const STATUS_SUCCESS: i32 = 0;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = -1073741820;
    match process_information_class {
        // ProcessBasicInformation (0)
        0 => {
            #[repr(C)]
            struct ProcBasicInfo {
                exit_status: i32,
                peb_base_address: usize,
                affinity_mask: usize,
                base_priority: i32,
                unique_process_id: usize,
                inherited_from_unique_process_id: usize,
            }
            let needed = core::mem::size_of::<ProcBasicInfo>() as u32;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if process_information.is_null() || process_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let info = ProcBasicInfo {
                exit_status: 259, // STILL_ACTIVE
                peb_base_address: 0,
                affinity_mask: 0xF,
                base_priority: 8,
                unique_process_id: cole_sys::posix::getpid() as usize,
                inherited_from_unique_process_id: 1,
            };
            core::ptr::write_unaligned(process_information as *mut ProcBasicInfo, info);
            STATUS_SUCCESS
        }
        // ProcessDebugPort (7) / ProcessWow64Information (26) -> 0 (not debugged / not WoW64)
        7 | 26 => {
            let needed = core::mem::size_of::<usize>() as u32;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if process_information.is_null() || process_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            core::ptr::write_unaligned(process_information as *mut usize, 0);
            STATUS_SUCCESS
        }
        // ProcessDebugFlags (31) -> 1 (PROCESS_DEBUG_INHERIT = not debugged)
        31 => {
            let needed = 4u32;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if process_information.is_null() || process_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            core::ptr::write_unaligned(process_information as *mut u32, 1);
            STATUS_SUCCESS
        }
        // ProcessHandleCount (20)
        20 => {
            let needed = 4u32;
            if !return_length.is_null() {
                *return_length = needed;
            }
            if process_information.is_null() || process_information_length < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            core::ptr::write_unaligned(process_information as *mut u32, 64);
            STATUS_SUCCESS
        }
        _ => {
            if !process_information.is_null() && process_information_length > 0 {
                core::ptr::write_bytes(process_information as *mut u8, 0, process_information_length as usize);
            }
            if !return_length.is_null() {
                *return_length = process_information_length;
            }
            STATUS_SUCCESS
        }
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn NtQueryPerformanceCounter(counter: *mut i64, freq: *mut i64) -> i32 {
    if !counter.is_null() {
        let _ = crate::cole_time::QueryPerformanceCounter(counter);
    }
    if !freq.is_null() {
        let _ = crate::cole_time::QueryPerformanceFrequency(freq);
    }
    0 // STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn NtYieldExecution() -> i32 {
    let _ = cole_sys::posix::sched_yield();
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn NtClose(handle: cole_sys::types::ColeHandle) -> i32 {
    let _ = crate::cole_fs::CloseHandle(handle);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn NtQueryVirtualMemory(
    _process_handle: cole_sys::types::ColeHandle,
    base_address: *const core::ffi::c_void,
    memory_information_class: u32,
    memory_information: *mut core::ffi::c_void,
    memory_information_length: usize,
    return_length: *mut usize,
) -> i32 {
    if memory_information_class == 0 {
        let n = crate::k32_ntdll::gnu_k32_virtual_query(
            base_address as cole_sys::types::ColePtr,
            memory_information as *mut cole_sys::types::ColeMemoryBasicInformation,
            memory_information_length,
        );
        if !return_length.is_null() {
            *return_length = n;
        }
        return if n > 0 { 0 } else { -1073741811 };
    }
    if !return_length.is_null() {
        *return_length = 0;
    }
    -1073741822 // STATUS_NOT_IMPLEMENTED
}
}


// =============================================================================
// InterruptTime + Memory + NLS Locale + Mitigation APIs para CoreCLR (v80)
// =============================================================================

#[inline]
unsafe fn mono_100ns() -> u64 {
    let mut ts = cole_sys::futex::Timespec { tv_sec: 0, tv_nsec: 0 };
    let _ = cole_sys::posix::clock_gettime(1, &mut ts); // CLOCK_MONOTONIC
    (ts.tv_sec as u64)
        .saturating_mul(10_000_000)
        .saturating_add((ts.tv_nsec as u64) / 100)
}

cole_sys::cole_winapi! {
pub unsafe fn QueryUnbiasedInterruptTime(unbiased_time: *mut u64) -> i32 {
    if unbiased_time.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    *unbiased_time = mono_100ns();
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn QueryUnbiasedInterruptTimePrecise(unbiased_time: *mut u64) {
    if !unbiased_time.is_null() {
        *unbiased_time = mono_100ns();
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn QueryInterruptTime(interrupt_time: *mut u64) {
    if !interrupt_time.is_null() {
        *interrupt_time = mono_100ns();
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn QueryInterruptTimePrecise(interrupt_time: *mut u64) {
    if !interrupt_time.is_null() {
        *interrupt_time = mono_100ns();
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetPhysicallyInstalledSystemMemory(total_memory_kb: *mut u64) -> i32 {
    if total_memory_kb.is_null() {
        cole_sys::types::set_last_error(87);
        return 0;
    }
    let pages = cole_sys::posix::sysconf(85); // _SC_PHYS_PAGES
    let pg_sz = cole_sys::posix::sysconf(30); // _SC_PAGESIZE
    let kb = if pages > 0 && pg_sz > 0 {
        ((pages as u64).saturating_mul(pg_sz as u64)) / 1024
    } else {
        16 * 1024 * 1024
    };
    *total_memory_kb = kb;
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn ResolveLocaleName(
    lp_name_to_resolve: *const u16,
    lp_locale_name: *mut u16,
    cch_locale_name: i32,
) -> i32 {
    const EN_US: &[u16] = &[b'e' as u16, b'n' as u16, b'-' as u16, b'U' as u16, b'S' as u16, 0];
    if lp_name_to_resolve.is_null() || *lp_name_to_resolve == 0 {
        if cch_locale_name == 0 {
            return EN_US.len() as i32;
        }
        if lp_locale_name.is_null() || (cch_locale_name as usize) < EN_US.len() {
            cole_sys::types::set_last_error(122);
            return 0;
        }
        core::ptr::copy_nonoverlapping(EN_US.as_ptr(), lp_locale_name, EN_US.len());
        return EN_US.len() as i32;
    }
    let mut len = 0usize;
    while len < 84 && *lp_name_to_resolve.add(len) != 0 {
        len += 1;
    }
    let needed = (len + 1) as i32;
    if cch_locale_name == 0 {
        return needed;
    }
    if lp_locale_name.is_null() || cch_locale_name < needed {
        cole_sys::types::set_last_error(122);
        return 0;
    }
    core::ptr::copy_nonoverlapping(lp_name_to_resolve, lp_locale_name, len);
    *lp_locale_name.add(len) = 0;
    needed
}
}

cole_sys::cole_winapi! {
pub unsafe fn IsValidLocaleName(lp_locale_name: *const u16) -> i32 {
    if lp_locale_name.is_null() {
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn LCIDToLocaleName(
    locale: u32,
    lp_name: *mut u16,
    cch_name: i32,
    _dw_flags: u32,
) -> i32 {
    // 0x007F = LOCALE_INVARIANT -> ""
    if locale == 0x007F {
        if cch_name == 0 {
            return 1;
        }
        if !lp_name.is_null() && cch_name >= 1 {
            *lp_name = 0;
            return 1;
        }
        cole_sys::types::set_last_error(122);
        return 0;
    }
    const EN_US: &[u16] = &[b'e' as u16, b'n' as u16, b'-' as u16, b'U' as u16, b'S' as u16, 0];
    if cch_name == 0 {
        return EN_US.len() as i32;
    }
    if lp_name.is_null() || (cch_name as usize) < EN_US.len() {
        cole_sys::types::set_last_error(122);
        return 0;
    }
    core::ptr::copy_nonoverlapping(EN_US.as_ptr(), lp_name, EN_US.len());
    EN_US.len() as i32
}
}

cole_sys::cole_winapi! {
pub unsafe fn LocaleNameToLCID(lp_name: *const u16, _dw_flags: u32) -> u32 {
    if lp_name.is_null() || *lp_name == 0 {
        return 0x007F; // LOCALE_INVARIANT
    }
    0x0409 // en-US
}
}

type PfnEnumLocalesEx = cole_sys::cole_winapi_ty!(unsafe fn(*const u16, u32, isize) -> i32);

cole_sys::cole_winapi! {
pub unsafe fn EnumSystemLocalesEx(
    lp_locale_enum_proc_ex: Option<PfnEnumLocalesEx>,
    _dw_flags: u32,
    lparam: isize,
    _lp_reserved: *mut core::ffi::c_void,
) -> i32 {
    if let Some(cb) = lp_locale_enum_proc_ex {
        const EN_US: &[u16] = &[b'e' as u16, b'n' as u16, b'-' as u16, b'U' as u16, b'S' as u16, 0];
        let _ = cb(EN_US.as_ptr(), 1, lparam);
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetProcessMitigationPolicy(
    _h_process: cole_sys::types::ColeHandle,
    _mitigation_policy: u32,
    lp_buffer: *mut core::ffi::c_void,
    dw_length: usize,
) -> i32 {
    if !lp_buffer.is_null() && dw_length > 0 {
        core::ptr::write_bytes(lp_buffer as *mut u8, 0, dw_length);
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn SetThreadInformation(
    _h_thread: cole_sys::types::ColeHandle,
    _thread_info_class: u32,
    _thread_info: *const core::ffi::c_void,
    _thread_info_size: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetThreadInformation(
    _h_thread: cole_sys::types::ColeHandle,
    _thread_info_class: u32,
    thread_info: *mut core::ffi::c_void,
    thread_info_size: u32,
) -> i32 {
    if !thread_info.is_null() && thread_info_size > 0 {
        core::ptr::write_bytes(thread_info as *mut u8, 0, thread_info_size as usize);
    }
    1
}
}
