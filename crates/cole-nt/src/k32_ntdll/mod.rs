//! Implementaciones KERNEL32 / NTDLL / PSAPI / Version extraídas de `gnu_bridge.rs` y migradas a `cole_sys`.

use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use cole_sys::log::{cole_log, cole_log_hex};
pub use cole_sys::posix::{self, *, arch_prctl};
pub use cole_sys::types::ContextX64;
use cole_sys::types::*;
pub use cole_sys::unwind::{
    gnu_rtl_capture_context, gnu_rtl_lookup_function_entry,
    gnu_rtl_restore_context, gnu_rtl_virtual_unwind,
};
pub use crate::ext_hooks::{GetModuleFileNameA, GetModuleFileNameW, GetModuleHandleA as gnu_k32_get_module_handle_a};

pub type CTimeSpec = cole_sys::futex::Timespec;

static NEXT_LUID_VAL: AtomicU64 = AtomicU64::new(0x1000);

#[inline(always)]
fn is_mmap_error(p: *mut c_void) -> bool {
    p.is_null() || (p as usize) >= usize::MAX - 4095
}
pub const ARCH_SET_GS: i32 = 0x1001;
pub const ARCH_SET_FS: i32 = 0x1002;
pub const MADV_DONTNEED: i32 = 4;
pub const MADV_FREE: i32 = 8;

const MAX_TLS_SLOTS: usize = 1088;
const TLS_DIRECT_SLOTS: usize = 64;
const TLS_EXPANSION_SLOTS: usize = MAX_TLS_SLOTS - TLS_DIRECT_SLOTS;
static TLS_USED: [core::sync::atomic::AtomicU8; MAX_TLS_SLOTS] =
    [const { core::sync::atomic::AtomicU8::new(0) }; MAX_TLS_SLOTS];
static NEXT_TLS_INDEX: AtomicU32 = AtomicU32::new(1);

#[inline(always)]
unsafe fn teb_tls_slot_ptr(teb: *mut u8, idx: usize, alloc_expansion: bool) -> *mut usize {
    unsafe {
        if idx < TLS_DIRECT_SLOTS {
            #[cfg(target_pointer_width = "64")]
            return teb.add(0x1480 + idx * 8) as *mut usize;
            #[cfg(target_pointer_width = "32")]
            return teb.add(0x0E10 + idx * 4) as *mut usize;
        }
        #[cfg(target_pointer_width = "64")]
        let exp_field = teb.add(0x1780) as *mut *mut usize;
        #[cfg(target_pointer_width = "32")]
        let exp_field = teb.add(0x0F94) as *mut *mut usize;
        let mut exp = *exp_field;
        if exp.is_null() {
            if !alloc_expansion {
                return core::ptr::null_mut();
            }
            exp = calloc(TLS_EXPANSION_SLOTS, core::mem::size_of::<usize>()) as *mut usize;
            if exp.is_null() {
                return core::ptr::null_mut();
            }
            *exp_field = exp;
        }
        exp.add(idx - TLS_DIRECT_SLOTS)
    }
}

#[inline(always)]
pub unsafe fn gnu_ucrt_calloc(nmemb: usize, size: usize) -> *mut c_void {
    calloc(nmemb.max(1), size.max(1))
}

static HOST_MALLOC_USABLE_SIZE: AtomicUsize = AtomicUsize::new(0);

#[inline(always)]
pub unsafe fn real_malloc_usable_size(ptr: *mut c_void) -> usize {
    if ptr.is_null() {
        return 0;
    }
    let mut f = HOST_MALLOC_USABLE_SIZE.load(Ordering::Acquire);
    if f == 0 {
        let sym = cole_sys::posix::dlsym(core::ptr::null_mut(), b"malloc_usable_size\0".as_ptr());
        if !sym.is_null() {
            f = sym as usize;
            HOST_MALLOC_USABLE_SIZE.store(f, Ordering::Release);
        } else {
            return malloc_usable_size(ptr);
        }
    }
    let func: unsafe extern "C" fn(*mut c_void) -> usize = core::mem::transmute(f);
    func(ptr)
}

#[inline(always)]
pub unsafe fn cole_free_checked(_api: &str, ptr: *mut c_void) -> bool {
    let addr = ptr as usize;
    if ptr.is_null() || !is_valid_user_ptr(addr) {
        return false;
    }
    // Punteros de malloc nunca son no-alineados a 16B ni alineados exactos a página 4K (mmap/VirtualAlloc)
    if (addr & 0xF) != 0 || (addr & 0xFFF) == 0 {
        return false;
    }
    // Rechazar punteros de pila
    let rsp_now: usize;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!("mov {}, rsp", out(reg) rsp_now, options(nomem, nostack, preserves_flags));
    #[cfg(target_arch = "x86")]
    core::arch::asm!("mov {}, esp", out(reg) rsp_now, options(nomem, nostack, preserves_flags));
    if addr >= rsp_now.saturating_sub(0x80_0000) && addr <= rsp_now.saturating_add(0x80_0000) {
        return false;
    }
    true
}

#[inline(always)]
pub fn crt_argc() -> i32 {
    unsafe { cole_sys::vtable::shared_runtime().crt_argc }
}

#[inline(always)]
pub fn crt_argv() -> *mut *mut u8 {
    unsafe { cole_sys::vtable::shared_runtime().crt_argv }
}

#[inline(always)]
pub fn crt_environ() -> *mut *mut u8 {
    unsafe { cole_sys::vtable::shared_runtime().crt_environ }
}

#[inline(always)]
pub fn exe_win_path_bytes() -> &'static [u8] {
    cole_sys::vtable::exe_win_path_bytes()
}

#[inline(always)]
pub fn cole_interp_abs_path_bytes() -> &'static [u8] {
    cole_sys::vtable::cole_interp_abs_path_bytes()
}

#[inline(always)]
pub fn cole_runtime_dir_bytes() -> &'static [u8] {
    cole_sys::vtable::cole_runtime_dir_bytes()
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_initialize_critical_section(cs: *mut ColeCriticalSection) {
    cole_sys::futex::cs_initialize(cs, 0);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_enter_critical_section(cs: *mut ColeCriticalSection) {
    cole_sys::futex::cs_enter(cs);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_leave_critical_section(cs: *mut ColeCriticalSection) {
    cole_sys::futex::cs_leave(cs);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_delete_critical_section(cs: *mut ColeCriticalSection) {
    cole_sys::futex::cs_delete(cs);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_last_error() -> u32 {
    get_last_error()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_set_last_error(err: u32) {
    set_last_error(err);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_set_unhandled_exception_filter(filter: ColePtr) -> ColePtr {
    filter
}
}

// ---------------------------------------------------------------------------
// KERNEL32 loader surface (bloque 6) — W / Ex / FileName
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_sleep(milliseconds: u32) {
    unsafe {
        if milliseconds == 0 {
            let _ = sched_yield();
            return;
        }
        let req = CTimeSpec {
            tv_sec: (milliseconds / 1000) as i64,
            tv_nsec: ((milliseconds % 1000) as i64) * 1_000_000,
        };
        let _ = nanosleep(&req, core::ptr::null_mut());
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_tls_alloc() -> u32 {
    unsafe {
        let hint = (NEXT_TLS_INDEX.load(Ordering::Relaxed) as usize).max(1);
        for off in 0..(MAX_TLS_SLOTS - 1) {
            let idx = 1 + ((hint - 1 + off) % (MAX_TLS_SLOTS - 1));
            if TLS_USED[idx]
                .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                NEXT_TLS_INDEX.store((idx + 1) as u32, Ordering::Relaxed);
                let teb = current_teb();
                if is_valid_user_ptr(teb as usize) {
                    let slot = teb_tls_slot_ptr(teb, idx, false);
                    if !slot.is_null() {
                        *slot = 0;
                    }
                }
                return idx as u32;
            }
        }
        set_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
        0xFFFF_FFFF
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_tls_get_value(tls_index: u32) -> ColePtr {
    unsafe {
        set_last_error(0);
        let idx = tls_index as usize;
        if idx < MAX_TLS_SLOTS {
            let teb = current_teb();
            if is_valid_user_ptr(teb as usize) {
                let slot = teb_tls_slot_ptr(teb, idx, false);
                if !slot.is_null() {
                    return (*slot) as ColePtr;
                }
            }
        }
        core::ptr::null_mut()
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_tls_set_value(tls_index: u32, tls_value: ColePtr) -> i32 {
    unsafe {
        let idx = tls_index as usize;
        if idx < MAX_TLS_SLOTS {
            let teb = current_teb();
            if is_valid_user_ptr(teb as usize) {
                let slot = teb_tls_slot_ptr(teb, idx, true);
                if !slot.is_null() {
                    *slot = tls_value as usize;
                    return 1;
                }
            }
        }
        0
    }
}
}

// Stub seguro para entradas IAT cuyo símbolo aún no fue resuelto: evita saltar a RIP=0x0 (SIGSEGV)
// e imprime la dirección de retorno del módulo PE que intentó llamarlo.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe fn gnu_stub_unimplemented_import() -> usize {
    let ret: usize;
    unsafe {
        let fp: usize;
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, rbp", out(reg) fp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "x86")]
        core::arch::asm!("mov {}, ebp", out(reg) fp, options(nomem, nostack, preserves_flags));
        if fp != 0 && (fp & 7) == 0 && is_valid_user_ptr(fp) {
            ret = *((fp + 8) as *const usize);
        } else {
            ret = 0;
        }
    }
    cole_sys::log::cole_log_hex("[ld-cole.so] WARN: llamada a import no implementado ret=", "", ret as u64);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_tls_free(tls_index: u32) -> i32 {
    unsafe {
        let idx = tls_index as usize;
        if idx > 0 && idx < MAX_TLS_SLOTS {
            let teb = current_teb();
            if is_valid_user_ptr(teb as usize) {
                let slot = teb_tls_slot_ptr(teb, idx, false);
                if !slot.is_null() {
                    *slot = 0;
                }
            }
            TLS_USED[idx].store(0, Ordering::Release);
        }
        1
    }
}
}

// Pseudo-handle del proceso actual (−1)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_current_process() -> ColeHandle {
    (-1isize) as ColeHandle
}
}

// Pseudo-handle del hilo actual (−2)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_current_thread() -> ColeHandle {
    (-2isize) as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_current_process_id() -> u32 {
    unsafe { getpid() as u32 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_current_thread_id() -> u32 {
    cole_sys::types::current_tid()
}
}

// IsDebuggerPresent → siempre 0 (no hay depurador Windows)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_is_debugger_present() -> i32 {
    0
}
}

// GetTickCount64 usando clock_gettime(CLOCK_MONOTONIC)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_tick_count64() -> u64 {
    unsafe {
        let mut ts = CTimeSpec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // CLOCK_MONOTONIC = 1
        if clock_gettime(1, &mut ts) == 0 {
            (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
        } else {
            0
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_tick_count() -> u32 {
    unsafe { gnu_k32_get_tick_count64() as u32 }
}
}

#[derive(Copy, Clone)]
struct VAllocRegion {
    base: usize,
    size: usize,
    alloc_protect: u32,
}

const MAX_VALLOC_REGIONS: usize = 65536;
static VALLOC_REGIONS: SyncCell<[VAllocRegion; MAX_VALLOC_REGIONS]> = SyncCell::new([
    VAllocRegion {
        base: 0,
        size: 0,
        alloc_protect: 0,
    };
    MAX_VALLOC_REGIONS
]);
static VALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static VALLOC_LOCK: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

unsafe fn valloc_lock() {
    while VALLOC_LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

unsafe fn valloc_unlock() {
    VALLOC_LOCK.store(0, Ordering::Release);
}

unsafe fn valloc_record(base: usize, size: usize, alloc_protect: u32) {
    unsafe {
        valloc_lock();
        let t = &mut *VALLOC_REGIONS.get();
        let n = VALLOC_COUNT.load(Ordering::Relaxed);
        let mut found = false;
        for i in 0..n {
            if t[i].base == base {
                t[i] = VAllocRegion { base, size, alloc_protect };
                found = true;
                break;
            }
        }
        if !found && n < MAX_VALLOC_REGIONS {
            t[n] = VAllocRegion { base, size, alloc_protect };
            VALLOC_COUNT.store(n + 1, Ordering::Relaxed);
        }
        valloc_unlock();
    }
}

unsafe fn valloc_find(addr: usize) -> Option<VAllocRegion> {
    unsafe {
        valloc_lock();
        let t = &*VALLOC_REGIONS.get();
        let n = VALLOC_COUNT.load(Ordering::Relaxed);
        let mut r = None;
        for i in 0..n {
            let slot = t[i];
            if slot.base != 0 && addr >= slot.base && addr < slot.base.saturating_add(slot.size) {
                r = Some(slot);
                break;
            }
        }
        valloc_unlock();
        r
    }
}

unsafe fn valloc_remove(addr: usize) -> Option<VAllocRegion> {
    unsafe {
        valloc_lock();
        let t = &mut *VALLOC_REGIONS.get();
        let n = VALLOC_COUNT.load(Ordering::Relaxed);
        let mut r = None;
        for i in 0..n {
            let slot = t[i];
            if slot.base != 0 && addr >= slot.base && addr < slot.base.saturating_add(slot.size) {
                r = Some(slot);
                let last = n - 1;
                t[i] = t[last];
                t[last] = VAllocRegion { base: 0, size: 0, alloc_protect: 0 };
                VALLOC_COUNT.store(last, Ordering::Relaxed);
                break;
            }
        }
        valloc_unlock();
        r
    }
}

fn parse_hex_range_line(line: &[u8]) -> Option<(usize, usize, [u8; 4])> {
    let mut i = 0usize;
    let mut start: usize = 0;
    let mut has_start = false;
    while i < line.len() {
        let c = line[i];
        let d = if c >= b'0' && c <= b'9' {
            (c - b'0') as usize
        } else if c >= b'a' && c <= b'f' {
            (c - b'a' + 10) as usize
        } else if c >= b'A' && c <= b'F' {
            (c - b'A' + 10) as usize
        } else {
            break;
        };
        start = (start << 4) | d;
        has_start = true;
        i += 1;
    }
    if !has_start || i >= line.len() || line[i] != b'-' {
        return None;
    }
    i += 1;
    let mut end: usize = 0;
    let mut has_end = false;
    while i < line.len() {
        let c = line[i];
        let d = if c >= b'0' && c <= b'9' {
            (c - b'0') as usize
        } else if c >= b'a' && c <= b'f' {
            (c - b'a' + 10) as usize
        } else if c >= b'A' && c <= b'F' {
            (c - b'A' + 10) as usize
        } else {
            break;
        };
        end = (end << 4) | d;
        has_end = true;
        i += 1;
    }
    if !has_end || i + 5 > line.len() || line[i] != b' ' {
        return None;
    }
    let perms = [line[i + 1], line[i + 2], line[i + 3], line[i + 4]];
    Some((start, end, perms))
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_virtual_query(
    address: ColePtr,
    buffer: *mut ColeMemoryBasicInformation,
    length: usize,
) -> usize {
    unsafe {
        let need = core::mem::size_of::<ColeMemoryBasicInformation>();
        if buffer.is_null() || length < need {
            set_last_error(87);
            return 0;
        }
        let addr = address as usize;
        const MAX_USER_VA: usize = cole_sys::types::USER_ADDR_MAX;
        if addr >= MAX_USER_VA {
            set_last_error(87);
            return 0;
        }
        let page = addr & !0xFFF;

        // 1. Si cae dentro de una imagen PE cargada (.exe o .dll), devolver su sección exacta con Type = MEM_IMAGE
        if crate::ext_hooks::pe_loader::query_pe_module_mbi(addr, &mut *buffer) {
            return need;
        }

        // 1b. Pila del hilo actual (TEB). Windows devuelve el rango de la pila, no el VMA de Linux:
        // los VMA de varias pilas contiguas se fusionan y el GC de IL2CPP (Boehm) calcularia
        // BaseAddress+RegionSize como tope de pila mucho mas alla del real.
        {
            let sb: usize;
            let sl: usize;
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
            if sl != 0 && sb > sl && addr >= sl && addr < sb {
                *buffer = ColeMemoryBasicInformation {
                    BaseAddress: page as ColePtr,
                    AllocationBase: sl as ColePtr,
                    AllocationProtect: PAGE_READWRITE,
                    PartitionId: 0,
                    _pad0: 0,
                    RegionSize: sb.saturating_sub(page).max(0x1000),
                    State: MEM_COMMIT,
                    Protect: PAGE_READWRITE,
                    Type: MEM_PRIVATE,
                    _pad1: 0,
                };
                return need;
            }
        }

        // 2. Consultar /proc/self/maps para obtener el rango VMA real (o hueco MEM_FREE hasta el siguiente VMA)
        let fd = open(b"/proc/self/maps\0".as_ptr(), O_RDONLY, 0);
        if fd >= 0 {
            let mut chunk = [0u8; 4096];
            let mut line = [0u8; 512];
            let mut lpos = 0usize;
            let mut found = false;

            'outer: loop {
                let n = read(fd, chunk.as_mut_ptr() as *mut c_void, chunk.len());
                if n <= 0 {
                    break;
                }
                for k in 0..(n as usize) {
                    let b = chunk[k];
                    if b == b'\n' {
                        if let Some((vma_start, vma_end, perms)) = parse_hex_range_line(&line[..lpos]) {
                            let capped_end = vma_end.min(MAX_USER_VA);
                            if capped_end > page {
                                if page < vma_start {
                                    // Hueco no mapeado antes de este VMA -> MEM_FREE
                                    let free_end = vma_start.min(MAX_USER_VA);
                                    *buffer = ColeMemoryBasicInformation {
                                        BaseAddress: page as ColePtr,
                                        AllocationBase: core::ptr::null_mut(),
                                        AllocationProtect: 0,
                                        PartitionId: 0,
                                        _pad0: 0,
                                        RegionSize: free_end.saturating_sub(page).max(0x1000),
                                        State: MEM_FREE,
                                        Protect: PAGE_NOACCESS,
                                        Type: 0,
                                        _pad1: 0,
                                    };
                                    found = true;
                                    break 'outer;
                                } else {
                                    // Dentro de este VMA [vma_start .. capped_end)
                                    let r = perms[0] == b'r';
                                    let w = perms[1] == b'w';
                                    let x = perms[2] == b'x';
                                    let shared = perms[3] == b's';
                                    let (state, prot) = if !r && !w && !x {
                                        (MEM_RESERVE, PAGE_NOACCESS)
                                    } else {
                                        let p = match (r, w, x) {
                                            (_, true, true) => PAGE_EXECUTE_READWRITE,
                                            (_, true, false) => PAGE_READWRITE,
                                            (_, false, true) => PAGE_EXECUTE_READ,
                                            (true, false, false) => PAGE_READONLY,
                                            _ => PAGE_NOACCESS,
                                        };
                                        (MEM_COMMIT, p)
                                    };
                                    let (alloc_base, alloc_prot) = if let Some(vr) = valloc_find(page) {
                                        (vr.base, vr.alloc_protect)
                                    } else {
                                        (vma_start, prot)
                                    };
                                    *buffer = ColeMemoryBasicInformation {
                                        BaseAddress: page as ColePtr,
                                        AllocationBase: alloc_base as ColePtr,
                                        AllocationProtect: alloc_prot,
                                        PartitionId: 0,
                                        _pad0: 0,
                                        RegionSize: capped_end.saturating_sub(page).max(0x1000),
                                        State: state,
                                        Protect: prot,
                                        Type: if shared { MEM_MAPPED } else { MEM_PRIVATE },
                                        _pad1: 0,
                                    };
                                    found = true;
                                    break 'outer;
                                }
                            }
                        }
                        lpos = 0;
                    } else if lpos + 1 < line.len() {
                        line[lpos] = b;
                        lpos += 1;
                    }
                }
            }
            let _ = close(fd);
            if found {
                return need;
            }
            // Si page está por encima del último VMA de usuario hasta MAX_USER_VA -> MEM_FREE
            *buffer = ColeMemoryBasicInformation {
                BaseAddress: page as ColePtr,
                AllocationBase: core::ptr::null_mut(),
                AllocationProtect: 0,
                PartitionId: 0,
                _pad0: 0,
                RegionSize: MAX_USER_VA.saturating_sub(page).max(0x1000),
                State: MEM_FREE,
                Protect: PAGE_NOACCESS,
                Type: 0,
                _pad1: 0,
            };
            return need;
        }

        *buffer = ColeMemoryBasicInformation {
            BaseAddress: page as ColePtr,
            AllocationBase: page as ColePtr,
            AllocationProtect: PAGE_READWRITE,
            PartitionId: 0,
            _pad0: 0,
            RegionSize: 0x10000,
            State: MEM_COMMIT,
            Protect: PAGE_READWRITE,
            Type: MEM_PRIVATE,
            _pad1: 0,
        };
        need
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_virtual_protect(
    address: ColePtr,
    size: usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    unsafe {
        if !old_protect.is_null() && is_valid_user_ptr(old_protect as usize) {
            *old_protect = PAGE_EXECUTE_READWRITE;
        }
        let page = (address as usize) & !0xFFF;
        let sz = ((address as usize - page) + size.max(1) + 0xFFF) & !0xFFF;
        if page >= USER_ADDR_MIN {
            // Mantener R/W/X en las secciones PE para que el pseudo-relocator de MinGW pueda escribir
            let prot = match new_protect & 0xFF {
                PAGE_NOACCESS => PROT_NONE,
                PAGE_READONLY => PROT_READ | PROT_EXEC,
                _ => PROT_READ | PROT_WRITE | PROT_EXEC,
            };
            let _ = mprotect(page as *mut c_void, sz, prot);
        }
        1
    }
}
}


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
// `GetProcessHeap` — puntero al ColeHeap default del proceso.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_process_heap() -> ColeHandle {
    process_heap_ptr() as ColeHandle
}
}

// `HeapCreate`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_heap_create(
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
}

// `HeapDestroy`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_heap_destroy(heap: ColeHandle) -> i32 {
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
}



const HEAP_REALLOC_IN_PLACE_ONLY: u32 = 0x0000_0010;

// `HeapAlloc`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_heap_alloc(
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
}

// `HeapFree`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_heap_free(
    _heap: ColeHandle,
    _flags: u32,
    mem: *mut c_void,
) -> i32 {
    if unsafe { cole_free_checked("HeapFree", mem) } {
        unsafe { free(mem) };
    }
    1
}
}

// `HeapReAlloc`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_heap_realloc(
    heap: ColeHandle,
    flags: u32,
    mem: *mut c_void,
    size: usize,
) -> *mut c_void {
    if mem.is_null() {
        return unsafe { gnu_k32_heap_alloc(heap, flags, size) };
    }
    let old_usable = unsafe { real_malloc_usable_size(mem) };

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
}

// `HeapSize` — devuelve el tamaño utilizable (>= el pedido).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_heap_size(
    _heap: ColeHandle,
    _flags: u32,
    mem: *mut c_void,
) -> usize {
    if mem.is_null() {
        return !0usize;
    }
    unsafe { real_malloc_usable_size(mem) }
}
}

// `HeapSetInformation`
// - `HeapCompatibilityInformation` (0): ignorado (no LFH).
// - `HeapEnableTerminationOnCorruption` (1): activa abort en free corrupto.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_heap_set_information(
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
}

// `HeapLock`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_heap_lock(heap: ColeHandle) -> i32 {
    unsafe {
        let Some(h) = heap_from_handle(heap) else {
            set_last_error(6);
            return 0;
        };
        heap_lock(h);
        1
    }
}
}

// `HeapUnlock`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_heap_unlock(heap: ColeHandle) -> i32 {
    unsafe {
        let Some(h) = heap_from_handle(heap) else {
            set_last_error(6);
            return 0;
        };
        heap_unlock(h);
        1
    }
}
}

// `VirtualAlloc` → mmap anónimo
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_virtual_alloc(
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
}

// `VirtualFree` → munmap (MEM_RELEASE) o mprotect(PROT_NONE) (MEM_DECOMMIT)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_virtual_free(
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
}

// `GlobalAlloc` — heap de proceso (malloc), opcionalmente zero-init.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_global_alloc(flags: u32, size: usize) -> ColeHandle {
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
}

// `GlobalFree`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_global_free(h: ColeHandle) -> ColeHandle {
    if unsafe { cole_free_checked("GlobalFree/LocalFree", h as *mut c_void) } {
        unsafe { free(h as *mut c_void) };
    }
    core::ptr::null_mut()
}
}

// `LocalFree` — mismo backend que GlobalFree
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_local_free(h: ColeHandle) -> ColeHandle {
    unsafe { gnu_k32_global_free(h) }
}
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

// `RtlFindLeastSignificantBit` — índice del bit menos significativo (0..31), o 0xFFFFFFFF si value==0.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_rtl_find_least_significant_bit(value: u32) -> u32 {
    if value == 0 {
        0xFFFFFFFFu32
    } else {
        value.trailing_zeros()
    }
}
}

// `RtlNtStatusToDosError` — NTSTATUS → Win32 error code (subconjunto útil).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_rtl_nt_status_to_dos_error(status: i32) -> u32 {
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
}

// `RtlDosToGlibcError` — Win32 error → errno glibc aproximado.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_rtl_dos_to_glibc_error(dos: u32) -> i32 {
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
}

/// UNICODE_STRING layout Windows.
#[repr(C)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

// `RtlNtPathNameToUnixPathName` — `\??\C:\foo` / `C:\foo` → `/foo` o ruta Unix en buffer UTF-8.
// Devuelve longitud de bytes escritos (sin NUL) o 0 si falla.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_rtl_nt_path_to_unix(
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
}

/// `RtlDosPathNameToNtPathName_U` — DOS path UTF-16 → UNICODE_STRING estilo `\??\C:\...`
/// Implementación: normaliza a forma `\??\` + path; buffer debe vivir en `nt_name->Buffer`
/// o usamos un scratch estático (no reentrante) si Buffer es null.
static NT_PATH_SCRATCH: SyncCell<[u16; 520]> = SyncCell::new([0u16; 520]);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_rtl_dos_path_name_to_nt_path_name_u(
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
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeClose(handle: ColeHandle) -> i32 {
    unsafe {
        if handle.is_null() {
            return STATUS_INVALID_PARAMETER ^ 0; // use invalid handle
        }
        let hv = handle as isize;
        if hv == -1 || hv == -2 {
            return STATUS_SUCCESS;
        }
        if crate::cole_fs::CloseHandle(handle) != 0 {
            return STATUS_SUCCESS;
        }
        0xC0000008u32 as i32 // STATUS_INVALID_HANDLE
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtClose(handle: ColeHandle) -> i32 {
    unsafe { ColeClose(handle) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeQueryInformationProcess(
    _process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> i32 {
    unsafe {
        if info.is_null() && info_len != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let peb = current_peb();
        match info_class {
            // ProcessBasicInformation
            0 => {
                if info_len < 48 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let p = info as *mut u64;
                // ExitStatus, PebBaseAddress, AffinityMask, BasePriority, UniqueProcessId, InheritedFrom
                *p.add(0) = 0; // ExitStatus STILL_ACTIVE-ish
                *p.add(1) = peb as u64;
                *p.add(2) = 0xFFFF_FFFF_FFFF_FFFF; // affinity all
                *p.add(3) = 0;
                *p.add(4) = current_pid() as u64;
                *p.add(5) = {
                    
                    getppid() as u64
                };
                if !return_len.is_null() {
                    *return_len = 48;
                }
                STATUS_SUCCESS
            }
            // ProcessQuotaLimits / ProcessIoCounters / ProcessVmCounters — buffers a datos estables
            1 | 2 | 3 => {
                if info_len == 0 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                core::ptr::write_bytes(info as *mut u8, 0, info_len as usize);
                if !return_len.is_null() {
                    *return_len = info_len;
                }
                STATUS_SUCCESS
            }
            // ProcessTimes
            4 => {
                if info_len < 32 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                core::ptr::write_bytes(info as *mut u8, 0, 32);
                if !return_len.is_null() {
                    *return_len = 32;
                }
                STATUS_SUCCESS
            }
            // ProcessDebugPort
            7 => {
                if info_len < 8 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                *(info as *mut u64) = 0;
                if !return_len.is_null() {
                    *return_len = 8;
                }
                STATUS_SUCCESS
            }
            // ProcessWow64Information
            26 => {
                if info_len < 8 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                *(info as *mut u64) = 0; // proceso nativo 64-bit
                if !return_len.is_null() {
                    *return_len = 8;
                }
                STATUS_SUCCESS
            }
            // ProcessImageFileName → UNICODE_STRING + buffer en el mismo bloque
            27 => {
                // Devolvemos nombre del exe desde PEB ImageBase / path simple
                let need = 16 + 512;
                if info_len < need {
                    if !return_len.is_null() {
                        *return_len = need;
                    }
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let base_info = info as *mut u8;
                let buf = base_info.add(16) as *mut u16;
                let prefix: &[u8] = b"\\??\\";
                let win_exe = exe_win_path_bytes();
                let body: &[u8] = if !win_exe.is_empty() { win_exe } else { b"C:\\app.exe" };
                let mut i = 0usize;
                for &c in prefix {
                    *buf.add(i) = c as u16;
                    i += 1;
                }
                for &c in body {
                    if i >= 250 {
                        break;
                    }
                    *buf.add(i) = c as u16;
                    i += 1;
                }
                *buf.add(i) = 0;
                let us = info as *mut UnicodeString;
                (*us).length = (i * 2) as u16;
                (*us).maximum_length = 512;
                (*us).buffer = buf;
                if !return_len.is_null() {
                    *return_len = need;
                }
                STATUS_SUCCESS
            }
            // ProcessCookie
            36 => {
                if info_len < 4 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                *(info as *mut u32) = current_pid().wrapping_mul(0x9E37_79B9);
                if !return_len.is_null() {
                    *return_len = 4;
                }
                STATUS_SUCCESS
            }
            // ProcessSubsystemInformation
            75 => {
                if info_len < 4 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                *(info as *mut u32) = 3; // IMAGE_SUBSYSTEM_WINDOWS_CUI
                if !return_len.is_null() {
                    *return_len = 4;
                }
                STATUS_SUCCESS
            }
            _ => {
                // Clase desconocida: longitud 0 y éxito no; error de parámetro de información
                if !return_len.is_null() {
                    *return_len = 0;
                }
                STATUS_INVALID_INFO_CLASS
            }
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtQueryInformationProcess(
    process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> i32 {
    unsafe { ColeQueryInformationProcess(process, info_class, info, info_len, return_len) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeSetInformationProcess(
    _process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
) -> i32 {
    unsafe {
        match info_class {
            // ProcessPriorityClass
            0x12 => {
                if info.is_null() || info_len < 2 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let cls = *(info as *const u8) as i32;
                // mapear a nice approx
                let nice = match cls {
                    1 => 10,  // idle
                    2 => 5,
                    3 => 0,   // normal
                    4 => -5,
                    5 => -10, // realtime-ish
                    _ => 0,
                };
                
                let _ = setpriority(0, 0, nice); // PRIO_PROCESS, self
                STATUS_SUCCESS
            }
            // ProcessBreakOnTermination
            0x1D => {
                if info.is_null() || info_len < 4 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                // prctl PR_SET_DUMPABLE
                
                let enable = *(info as *const u32);
                let _ = prctl(4, if enable != 0 { 1 } else { 0 }, 0, 0, 0);
                STATUS_SUCCESS
            }
            // ProcessAffinityMask
            0x15 => {
                // aceptar y aplicar si viene mask
                if info.is_null() || info_len < 8 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                STATUS_SUCCESS
            }
            // ProcessAccessToken y similares sensibles: rechazo válido de Windows
            0x09 => STATUS_ACCESS_DENIED,
            _ => {
                // Clases no aplicables: STATUS_INVALID_INFO_CLASS (respuesta NT real)
                STATUS_INVALID_INFO_CLASS
            }
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtSetInformationProcess(
    process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
) -> i32 {
    unsafe { ColeSetInformationProcess(process, info_class, info, info_len) }
}
}

/// FSCTL frecuentes; el resto → STATUS_INVALID_DEVICE_REQUEST (respuesta NT válida, no “not impl”).
const STATUS_INVALID_DEVICE_REQUEST: i32 = -1073741808; // 0xC0000010
const STATUS_BUFFER_OVERFLOW: i32 = -2147483643; // 0x80000005

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeFsControlFile(
    file: ColeHandle,
    _event: ColeHandle,
    _apc: *mut c_void,
    _ctx: *mut c_void,
    iosb: *mut u64,
    code: u32,
    in_buf: *mut c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> i32 {
    unsafe {
        // FSCTL_GET_REPARSE_POINT / PIPE / volume: sin soporte de reparse → invalid device request
        // FSCTL_IS_VOLUME_MOUNTED-like: éxito vacío
        let status = match code {
            // FSCTL_GET_OBJECT_ID / similar genéricos sobre fichero
            0x0009009C | // FSCTL_GET_REPARSE_POINT
            0x000900A8 | // FSCTL_GET_RETRIEVAL_POINTERS
            0x000900A4 => STATUS_INVALID_DEVICE_REQUEST,
            // FSCTL_PIPE_PEEK etc. — no es pipe
            0x00110018 | 0x0011001B => STATUS_INVALID_DEVICE_REQUEST,
            // Consultas de volumen genéricas: buffer a cero + éxito
            0x00090064 | // FSCTL_GET_VOLUME_BITMAP parcial
            0x00090060 => {
                if !out_buf.is_null() && out_len > 0 {
                    core::ptr::write_bytes(out_buf as *mut u8, 0, out_len as usize);
                }
                STATUS_SUCCESS
            }
            _ => {
                // ioctl Linux si el handle es fd
                let fd = file as isize;
                if fd >= 0 && fd < 1024 && !out_buf.is_null() && out_len > 0 {
                    
                    // no mapear códigos NT→Linux a ciegas; fallo de dispositivo
                    let _ = (in_buf, in_len);
                }
                STATUS_INVALID_DEVICE_REQUEST
            }
        };
        if !iosb.is_null() {
            // IO_STATUS_BLOCK: Status + Information
            *iosb = status as u64;
            if status >= 0 {
                *iosb.add(1) = out_len as u64;
            } else {
                *iosb.add(1) = 0;
            }
        }
        status
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtFsControlFile(
    file: ColeHandle,
    event: ColeHandle,
    apc: *mut c_void,
    ctx: *mut c_void,
    iosb: *mut u64,
    code: u32,
    in_buf: *mut c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> i32 {
    unsafe { ColeFsControlFile(file, event, apc, ctx, iosb, code, in_buf, in_len, out_buf, out_len) }
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ntdll_rtl_dll_shutdown_in_progress() -> u8 {
    0 // FALSE
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ntdll_nt_delay_execution(
    _alertable: u8,
    delay_interval: *const i64,
) -> i32 {
    if !delay_interval.is_null() {
        let interval = core::ptr::read_unaligned(delay_interval);
        if interval < 0 {
            let ns_total = (-interval as u64).saturating_mul(100);
            let req = CTimeSpec {
                tv_sec: (ns_total / 1_000_000_000) as i64,
                tv_nsec: (ns_total % 1_000_000_000) as i64,
            };
            let _ = nanosleep(&req, core::ptr::null_mut());
        }
    }
    0 // STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ntdll_nt_query_timer_resolution(
    min_res: *mut u32,
    max_res: *mut u32,
    cur_res: *mut u32,
) -> i32 {
    if !min_res.is_null() {
        *min_res = 156_250; // 15.625 ms en unidades de 100ns
    }
    if !max_res.is_null() {
        *max_res = 5_000; // 0.5 ms en unidades de 100ns
    }
    if !cur_res.is_null() {
        *cur_res = 10_000; // 1.0 ms en unidades de 100ns
    }
    0 // STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ntdll_nt_set_timer_resolution(
    desired_res: u32,
    _set_res: u8,
    cur_res: *mut u32,
) -> i32 {
    if !cur_res.is_null() {
        *cur_res = desired_res.clamp(5_000, 156_250);
    }
    0 // STATUS_SUCCESS
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ntdll_wine_dbg_output(msg: *const u8) -> i32 {
    if msg.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < 1024 && *msg.add(len) != 0 {
        len += 1;
    }
    if len > 0 {
        let _ = write(2, b"[dxvk] ".as_ptr(), 7);
        let _ = write(2, msg, len);
        if *msg.add(len - 1) != b'\n' {
            let _ = write(2, b"\n".as_ptr(), 1);
        }
    }
    len as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_create_semaphore_a(
    _attrs: *mut c_void,
    initial_count: i32,
    maximum_count: i32,
    name: *const u8,
) -> ColeHandle {
    crate::cole_ipc::create_semaphore_ipc(initial_count, maximum_count.max(initial_count.max(1)), name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_device_io_control(
    _hdevice: ColeHandle,
    _ioctl: u32,
    _in_buf: *const c_void,
    _in_size: u32,
    _out_buf: *mut c_void,
    _out_size: u32,
    bytes_returned: *mut u32,
    _overlapped: *mut c_void,
) -> i32 {
    if !bytes_returned.is_null() {
        *bytes_returned = 0;
    }
    set_last_error(50); // ERROR_NOT_SUPPORTED
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_temp_path_a(buf_len: u32, buf: *mut u8) -> u32 {
    let tmp = b"/tmp/";
    if !buf.is_null() && buf_len as usize > tmp.len() {
        core::ptr::copy_nonoverlapping(tmp.as_ptr(), buf, tmp.len());
        *buf.add(tmp.len()) = 0;
    }
    tmp.len() as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_temp_file_name_a(
    path_name: *const u8,
    _prefix: *const u8,
    unique: u32,
    temp_file_name: *mut u8,
) -> u32 {
    if temp_file_name.is_null() {
        return 0;
    }
    let u = if unique != 0 {
        unique
    } else {
        NEXT_LUID_VAL.fetch_add(1, Ordering::Relaxed) as u32
    };
    let mut pos = 0usize;
    if !path_name.is_null() {
        while pos < 200 && *path_name.add(pos) != 0 {
            *temp_file_name.add(pos) = *path_name.add(pos);
            pos += 1;
        }
        if pos > 0 && *temp_file_name.add(pos - 1) != b'/' && *temp_file_name.add(pos - 1) != b'\\' {
            *temp_file_name.add(pos) = b'/';
            pos += 1;
        }
    }
    let sfx = b"cole_tmp.tmp\0";
    core::ptr::copy_nonoverlapping(sfx.as_ptr(), temp_file_name.add(pos), sfx.len());
    u.max(1)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_process_id_to_session_id(
    _pid: u32,
    session_id: *mut u32,
) -> i32 {
    if session_id.is_null() {
        set_last_error(87);
        return 0;
    }
    *session_id = 1;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_set_process_affinity_mask(
    _hprocess: ColeHandle,
    _mask: usize,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_set_thread_context(
    hthread: ColeHandle,
    ctx: *const c_void,
) -> i32 {
    if let Some(r) = crate::cole_ipc::set_remote_thread_context(hthread, ctx as *const ContextX64) {
        return r;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_get_file_version_info_size(
    _filename: *const c_void,
    handle: *mut u32,
) -> u32 {
    if !handle.is_null() {
        *handle = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_get_file_version_info(
    _filename: *const c_void,
    _handle: u32,
    _len: u32,
    _data: *mut c_void,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_query_value(
    _block: *const c_void,
    _sub_block: *const c_void,
    buf: *mut *mut c_void,
    len: *mut u32,
) -> i32 {
    if !buf.is_null() {
        *buf = core::ptr::null_mut();
    }
    if !len.is_null() {
        *len = 0;
    }
    0
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_get_handle_information(
    _hobject: ColeHandle,
    flags: *mut u32,
) -> i32 {
    if !flags.is_null() {
        *flags = 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_psapi_get_module_file_name_ex_w(
    _hprocess: ColeHandle,
    hmodule: ColePtr,
    lp_filename: *mut u16,
    n_size: u32,
) -> u32 {
    GetModuleFileNameW(hmodule, lp_filename, n_size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_psapi_get_module_file_name_ex_a(
    _hprocess: ColeHandle,
    hmodule: ColePtr,
    lp_filename: *mut u8,
    n_size: u32,
) -> u32 {
    GetModuleFileNameA(hmodule, lp_filename, n_size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_psapi_get_module_base_name_w(
    _hprocess: ColeHandle,
    hmodule: ColePtr,
    lp_basename: *mut u16,
    n_size: u32,
) -> u32 {
    if lp_basename.is_null() || n_size == 0 {
        return 0;
    }
    let mut full = [0u16; 520];
    let len = GetModuleFileNameW(hmodule, full.as_mut_ptr(), 520) as usize;
    let mut start = 0usize;
    for i in 0..len {
        if full[i] == b'\\' as u16 || full[i] == b'/' as u16 {
            start = i + 1;
        }
    }
    let leaf = &full[start..len];
    let copy = leaf.len().min(n_size as usize - 1);
    for i in 0..copy {
        *lp_basename.add(i) = leaf[i];
    }
    *lp_basename.add(copy) = 0;
    copy as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_psapi_get_module_base_name_a(
    _hprocess: ColeHandle,
    hmodule: ColePtr,
    lp_basename: *mut u8,
    n_size: u32,
) -> u32 {
    if lp_basename.is_null() || n_size == 0 {
        return 0;
    }
    let mut wbuf = [0u16; 260];
    let n = gnu_psapi_get_module_base_name_w(_hprocess, hmodule, wbuf.as_mut_ptr(), 260) as usize;
    let copy = n.min(n_size as usize - 1);
    for i in 0..copy {
        *lp_basename.add(i) = (wbuf[i] & 0xFF) as u8;
    }
    *lp_basename.add(copy) = 0;
    copy as u32
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_disable_thread_library_calls(h_lib_module: ColePtr) -> i32 {
    let f = cole_sys::vtable::resolve_win_symbol(b"LdrDisableThreadCalloutsForDll");
    if f != 0 {
        let func: cole_sys::cole_winapi_ty!(unsafe fn(ColePtr) -> i32) = core::mem::transmute(f);
        let _ = func(h_lib_module);
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ntdll_nt_query_information_thread(
    thread_handle: ColeHandle,
    thread_info_class: u32,
    thread_info: *mut c_void,
    thread_info_length: u32,
    return_length: *mut u32,
) -> i32 {
    if thread_info.is_null() {
        return -1073741811; // STATUS_INVALID_PARAMETER
    }
    core::ptr::write_bytes(thread_info as *mut u8, 0, thread_info_length as usize);
    match thread_info_class {
        0 => {
            if thread_info_length < 48 {
                return -1073741820; // STATUS_INFO_LENGTH_MISMATCH
            }
            let tid = crate::cole_sync::GetThreadId(thread_handle) as usize;
            let pid = unsafe { getpid() as usize };
            *(thread_info as *mut i32) = 259; // STILL_ACTIVE
            *((thread_info as *mut u8).add(8) as *mut usize) = current_teb() as usize;
            *((thread_info as *mut u8).add(16) as *mut usize) = pid;
            *((thread_info as *mut u8).add(24) as *mut usize) = tid;
            *((thread_info as *mut u8).add(32) as *mut usize) = !0usize;
            *((thread_info as *mut u8).add(40) as *mut i32) = 8;
            *((thread_info as *mut u8).add(44) as *mut i32) = 8;
            if !return_length.is_null() {
                *return_length = 48;
            }
            0
        }
        9 => {
            if thread_info_length < 8 {
                return -1073741820;
            }
            if !return_length.is_null() {
                *return_length = 8;
            }
            0
        }
        _ => {
            if !return_length.is_null() {
                *return_length = thread_info_length;
            }
            0
        }
    }
}
}

// KERNEL32 Fibers, ProcThreadAttributeList, Processor/Computer/Time/PSS/Misc
cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_convert_fiber_to_thread() -> i32 {
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_convert_thread_to_fiber_ex(
    lp_parameter: *mut c_void,
    _dw_flags: u32,
) -> *mut c_void {
    set_last_error(0);
    if lp_parameter.is_null() {
        0x7FFE_F000usize as *mut c_void
    } else {
        lp_parameter
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_create_fiber_ex(
    _dw_stack_commit_size: usize,
    _dw_stack_reserve_size: usize,
    _dw_flags: u32,
    _lp_start_address: usize,
    lp_parameter: *mut c_void,
) -> *mut c_void {
    set_last_error(0);
    if lp_parameter.is_null() {
        0x7FFE_F010usize as *mut c_void
    } else {
        lp_parameter
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_delete_fiber(_lp_fiber: *mut c_void) {}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_switch_to_fiber(_lp_fiber: *mut c_void) {}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_initialize_proc_thread_attribute_list(
    lp_attribute_list: *mut u8,
    dw_attribute_count: u32,
    _dw_flags: u32,
    lp_size: *mut usize,
) -> i32 {
    let needed = 64 + (dw_attribute_count as usize) * 32;
    if !lp_size.is_null() {
        let given = *lp_size;
        *lp_size = needed;
        if lp_attribute_list.is_null() || given < needed {
            set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
            return 0;
        }
    } else if lp_attribute_list.is_null() {
        set_last_error(87);
        return 0;
    }
    core::ptr::write_bytes(lp_attribute_list, 0, needed);
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_update_proc_thread_attribute(
    _lp_attribute_list: *mut c_void,
    _dw_flags: u32,
    _attribute: usize,
    _lp_value: *mut c_void,
    _cb_size: usize,
    _lp_previous_value: *mut c_void,
    _lp_return_size: *mut usize,
) -> i32 {
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_delete_proc_thread_attribute_list(_lp_attribute_list: *mut c_void) {}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_get_active_processor_count(_group_number: u16) -> u32 {
    8
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_get_active_processor_group_count() -> u16 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_get_computer_name_ex_w(
    _name_type: u32,
    lp_buffer: *mut u16,
    n_size: *mut u32,
) -> i32 {
    let name = b"Coletita\0";
    if n_size.is_null() {
        set_last_error(87);
        return 0;
    }
    if lp_buffer.is_null() || (*n_size as usize) < name.len() {
        *n_size = name.len() as u32;
        set_last_error(234); // ERROR_MORE_DATA
        return 0;
    }
    for (i, &b) in name.iter().enumerate() {
        *lp_buffer.add(i) = b as u16;
    }
    *n_size = (name.len() - 1) as u32;
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_get_computer_name_ex_a(
    _name_type: u32,
    lp_buffer: *mut u8,
    n_size: *mut u32,
) -> i32 {
    let name = b"Coletita\0";
    if n_size.is_null() {
        set_last_error(87);
        return 0;
    }
    if lp_buffer.is_null() || (*n_size as usize) < name.len() {
        *n_size = name.len() as u32;
        set_last_error(234);
        return 0;
    }
    core::ptr::copy_nonoverlapping(name.as_ptr(), lp_buffer, name.len());
    *n_size = (name.len() - 1) as u32;
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_get_computer_name_w(
    lp_buffer: *mut u16,
    n_size: *mut u32,
) -> i32 {
    gnu_k32_get_computer_name_ex_w(0, lp_buffer, n_size)
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_get_computer_name_a(
    lp_buffer: *mut u8,
    n_size: *mut u32,
) -> i32 {
    gnu_k32_get_computer_name_ex_a(0, lp_buffer, n_size)
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_get_system_time_adjustment(
    lp_time_adjustment: *mut u32,
    lp_time_increment: *mut u32,
    lp_time_adjustment_disabled: *mut i32,
) -> i32 {
    if !lp_time_adjustment.is_null() {
        *lp_time_adjustment = 156250;
    }
    if !lp_time_increment.is_null() {
        *lp_time_increment = 156250;
    }
    if !lp_time_adjustment_disabled.is_null() {
        *lp_time_adjustment_disabled = 1;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_set_system_time(_lp_system_time: *const c_void) -> i32 {
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_need_current_directory_for_exe_path_w(_exe_name: *const u16) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_need_current_directory_for_exe_path_a(_exe_name: *const u8) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_pss_capture_snapshot(
    _process_handle: *mut c_void,
    _capture_flags: u32,
    _thread_context_flags: u32,
    snapshot_handle: *mut *mut c_void,
) -> u32 {
    if !snapshot_handle.is_null() {
        *snapshot_handle = 0x7FFF_0010usize as *mut c_void;
    }
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_pss_free_snapshot(
    _process_handle: *mut c_void,
    _snapshot_handle: *mut c_void,
) -> u32 {
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_pss_query_snapshot(
    _snapshot_handle: *mut c_void,
    _information_class: u32,
    buffer: *mut u8,
    buffer_length: u32,
) -> u32 {
    if !buffer.is_null() && buffer_length > 0 {
        core::ptr::write_bytes(buffer, 0, buffer_length as usize);
    }
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_beep(_dw_freq: u32, _dw_duration: u32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_mul_div(
    n_number: i32,
    n_multiplicand: i32,
    n_divisor: i32,
) -> i32 {
    if n_divisor == 0 {
        return -1;
    }
    (((n_number as i64) * (n_multiplicand as i64)) / (n_divisor as i64)) as i32
}
}

cole_sys::cole_winapi! {
pub unsafe fn gnu_k32_set_thread_execution_state(es_flags: u32) -> u32 {
    es_flags
}
}

// ---------------------------------------------------------------------------
// Godot 4 / Win32 / NTDLL / AVRT / WINMM MIDI / OLE32 / DWrite extras
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CompareFileTime(ft1: *const u32, ft2: *const u32) -> i32 {
    if ft1.is_null() || ft2.is_null() {
        return 0;
    }
    let a = (*ft1 as u64) | ((*ft1.add(1) as u64) << 32);
    let b = (*ft2 as u64) | ((*ft2.add(1) as u64) << 32);
    if a < b { -1 } else if a > b { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32 {
    if !list.is_null() && count > 0 {
        *list = getpid() as u32;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserGeoID(_geo_class: u32) -> i32 {
    244 // GEOID_UNITED_STATES
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetGeoInfoW(
    _location: i32,
    geo_type: u32,
    lp_geo_data: *mut u16,
    cch_data: i32,
    _lang_id: u16,
) -> i32 {
    let text: &[u8] = match geo_type {
        4 => b"US",             // GEO_ISO2
        5 => b"USA",            // GEO_ISO3
        _ => b"United States",
    };
    let need = (text.len() + 1) as i32;
    if lp_geo_data.is_null() || cch_data == 0 {
        return need;
    }
    let n = text.len().min((cch_data - 1).max(0) as usize);
    for i in 0..n {
        *lp_geo_data.add(i) = text[i] as u16;
    }
    *lp_geo_data.add(n) = 0;
    (n + 1) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLargePageMinimum() -> usize {
    2 * 1024 * 1024
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GlobalSize(hmem: *mut c_void) -> usize {
    if hmem.is_null() { 0 } else { real_malloc_usable_size(hmem) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsDBCSLeadByteEx(_code_page: u32, _test_char: u8) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn K32GetPerformanceInfo(p_perf_info: *mut u8, cb: u32) -> i32 {
    if p_perf_info.is_null() || cb < 104 {
        set_last_error(87);
        return 0;
    }
    core::ptr::write_bytes(p_perf_info, 0, cb as usize);
    let mut si = [0u8; 128];
    let _ = cole_sys::posix::sysinfo(si.as_mut_ptr());
    let total_ram = *(si.as_ptr().add(32) as *const usize);
    let free_ram = *(si.as_ptr().add(40) as *const usize);
    let unit = (*(si.as_ptr().add(104) as *const u32)).max(1) as usize;
    let total_pages = (total_ram.saturating_mul(unit)) / 4096;
    let avail_pages = (free_ram.saturating_mul(unit)) / 4096;
    *(p_perf_info.add(0) as *mut u32) = cb;
    *(p_perf_info.add(8) as *mut usize) = total_pages.saturating_sub(avail_pages);
    *(p_perf_info.add(16) as *mut usize) = total_pages;
    *(p_perf_info.add(24) as *mut usize) = total_pages;
    *(p_perf_info.add(32) as *mut usize) = total_pages;
    *(p_perf_info.add(40) as *mut usize) = avail_pages;
    *(p_perf_info.add(80) as *mut usize) = 4096; // PageSize
    *(p_perf_info.add(96) as *mut u32) = 1;       // ProcessCount
    *(p_perf_info.add(100) as *mut u32) = 8;      // ThreadCount
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PowerCreateRequest(_ctx: *const c_void) -> ColeHandle {
    0x5057_0001usize as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PowerSetRequest(_h: ColeHandle, _req_type: i32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PowerClearRequest(_h: ColeHandle, _req_type: i32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadIdealProcessor(_h: ColeHandle, _proc: u32) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtQueryInformationFile(
    file_handle: ColeHandle,
    io_status_block: *mut usize,
    file_info: *mut u8,
    length: u32,
    file_info_class: u32,
) -> i32 {
    if file_info.is_null() {
        return -1073741811; // STATUS_INVALID_PARAMETER
    }
    let Some(fd) = crate::cole_fs::handle_fd(file_handle) else {
        return -1073741816; // STATUS_INVALID_HANDLE
    };
    core::ptr::write_bytes(file_info, 0, length as usize);
    let mut st = [0u8; 144];
    if fstat(fd, st.as_mut_ptr()) != 0 {
        return -1073741816;
    }
    let fsize = *(st.as_ptr().add(48) as *const i64);
    let mode = *(st.as_ptr().add(24) as *const u32);
    let is_dir = (mode & 0xF000) == 0x4000;
    match file_info_class {
        5 => { // FileStandardInformation (24 bytes)
            if length < 24 { return -1073741820; }
            *(file_info.add(0) as *mut i64) = (fsize + 4095) & !4095;
            *(file_info.add(8) as *mut i64) = fsize;
            *(file_info.add(16) as *mut u32) = 1;
            *file_info.add(20) = 0;
            *file_info.add(21) = if is_dir { 1 } else { 0 };
            if !io_status_block.is_null() {
                *io_status_block.add(0) = 0;
                *io_status_block.add(1) = 24;
            }
            0
        }
        14 => { // FilePositionInformation (8 bytes)
            if length < 8 { return -1073741820; }
            let pos = lseek64(fd, 0, 1);
            *(file_info as *mut i64) = if pos < 0 { 0 } else { pos };
            if !io_status_block.is_null() {
                *io_status_block.add(0) = 0;
                *io_status_block.add(1) = 8;
            }
            0
        }
        4 => { // FileBasicInformation (40 bytes)
            if length < 40 { return -1073741820; }
            *(file_info.add(32) as *mut u32) = if is_dir { 0x10 } else { 0x80 };
            if !io_status_block.is_null() {
                *io_status_block.add(0) = 0;
                *io_status_block.add(1) = 40;
            }
            0
        }
        _ => {
            if !io_status_block.is_null() {
                *io_status_block.add(0) = 0;
                *io_status_block.add(1) = 0;
            }
            0
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AvSetMmThreadCharacteristicsW(_task: *const u16, task_idx: *mut u32) -> ColeHandle {
    if !task_idx.is_null() { *task_idx = 1; }
    0x4156_0001usize as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AvSetMmThreadPriority(_h: ColeHandle, _prio: i32) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AvRevertMmThreadCharacteristics(_h: ColeHandle) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn timeGetDevCaps(ptc: *mut u32, cbtc: u32) -> u32 {
    if ptc.is_null() || cbtc < 8 { return 11; }
    *ptc.add(0) = 1;
    *ptc.add(1) = 1_000_000;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn midiInGetNumDevs() -> u32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn midiInGetDevCapsA(_id: usize, _caps: *mut c_void, _cb: u32) -> u32 { 2 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn midiInGetErrorTextA(_err: u32, text: *mut u8, cch: u32) -> u32 {
    if !text.is_null() && cch > 0 { *text = 0; }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn midiInOpen(_ph: *mut ColeHandle, _id: u32, _cb: usize, _inst: usize, _flags: u32) -> u32 { 2 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn midiInClose(_h: ColeHandle) -> u32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn midiInStart(_h: ColeHandle) -> u32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn midiInStop(_h: ColeHandle) -> u32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OleInitialize(_reserved: *mut c_void) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OleUninitialize() {}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterDragDrop(_hwnd: ColeHandle, _drop_target: *mut c_void) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RevokeDragDrop(_hwnd: ColeHandle) -> i32 { 0 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReleaseStgMedium(_medium: *mut c_void) {}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QISearch(_that: *mut c_void, _pqit: *const c_void, _riid: *const c_void, ppv: *mut *mut c_void) -> i32 {
    if !ppv.is_null() { *ppv = core::ptr::null_mut(); }
    -2147467262 // E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DWriteCreateFactory(_ftype: u32, _iid: *const c_void, factory: *mut *mut c_void) -> i32 {
    if !factory.is_null() { *factory = core::ptr::null_mut(); }
    -2147467263 // E_NOTIMPL
}
}

// ===========================================================================
// Per-thread error mode & volume mount point APIs (Unity 2022+ IL2CPP / .NET)
// ===========================================================================

const MAX_THREAD_ERR_SLOTS: usize = 256;
static THREAD_ERR_TIDS: [AtomicU32; MAX_THREAD_ERR_SLOTS] = [const { AtomicU32::new(0) }; MAX_THREAD_ERR_SLOTS];
static THREAD_ERR_MODES: [AtomicU32; MAX_THREAD_ERR_SLOTS] = [const { AtomicU32::new(0) }; MAX_THREAD_ERR_SLOTS];
static FALLBACK_THREAD_ERR_MODE: AtomicU32 = AtomicU32::new(0);

#[inline]
unsafe fn sys_umount2(target: *const u8, flags: i32) -> isize {
    #[cfg(target_arch = "x86_64")]
    { cole_sys::syscall::raw::syscall2(166, target as usize, flags as usize) }
    #[cfg(target_arch = "x86")]
    { cole_sys::syscall::raw::syscall2(52, target as usize, flags as usize) }
}

#[inline]
unsafe fn sys_unlink_path(path: *const u8) -> isize {
    #[cfg(target_arch = "x86_64")]
    { cole_sys::syscall::raw::syscall1(87, path as usize) }
    #[cfg(target_arch = "x86")]
    { cole_sys::syscall::raw::syscall1(10, path as usize) }
}

#[inline]
unsafe fn sys_lstat_mode(path: *const u8) -> Option<u32> {
    #[cfg(target_arch = "x86_64")]
    {
        let mut st = [0u8; 144];
        let ret = cole_sys::syscall::raw::syscall2(6, path as usize, st.as_mut_ptr() as usize);
        if ret == 0 {
            Some(u32::from_ne_bytes([st[24], st[25], st[26], st[27]]))
        } else {
            None
        }
    }
    #[cfg(target_arch = "x86")]
    {
        let mut st = [0u8; 96];
        let ret = cole_sys::syscall::raw::syscall2(196, path as usize, st.as_mut_ptr() as usize);
        if ret == 0 {
            Some(u32::from_ne_bytes([st[16], st[17], st[18], st[19]]))
        } else {
            None
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetThreadErrorMode() -> u32 {
    let tid = gettid() as u32;
    if tid != 0 {
        for i in 0..MAX_THREAD_ERR_SLOTS {
            if THREAD_ERR_TIDS[i].load(Ordering::Acquire) == tid {
                return THREAD_ERR_MODES[i].load(Ordering::Acquire);
            }
        }
    }
    crate::cole_console::GetErrorMode()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadErrorMode(dw_new_mode: u32, lp_old_mode: *mut u32) -> i32 {
    let tid = gettid() as u32;
    let mut old_val = crate::cole_console::GetErrorMode();
    let mut stored = false;
    if tid != 0 {
        for i in 0..MAX_THREAD_ERR_SLOTS {
            let cur = THREAD_ERR_TIDS[i].load(Ordering::Acquire);
            if cur == tid {
                old_val = THREAD_ERR_MODES[i].swap(dw_new_mode, Ordering::AcqRel);
                stored = true;
                break;
            }
        }
        if !stored {
            for i in 0..MAX_THREAD_ERR_SLOTS {
                if THREAD_ERR_TIDS[i]
                    .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    THREAD_ERR_MODES[i].store(dw_new_mode, Ordering::Release);
                    stored = true;
                    break;
                }
            }
        }
    }
    if !stored {
        old_val = FALLBACK_THREAD_ERR_MODE.swap(dw_new_mode, Ordering::AcqRel);
    }
    if !lp_old_mode.is_null() {
        *lp_old_mode = old_val;
    }
    gnu_k32_set_last_error(0);
    1
}
}

unsafe fn delete_volume_mount_point_utf8(path_bytes: &[u8]) -> i32 {
    if path_bytes.is_empty() {
        gnu_k32_set_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let mut buf = [0u8; 512];
    let mut s = path_bytes;
    // Strip \\?\ prefix if present
    if s.len() >= 4 && (s[0] == b'\\' || s[0] == b'/') && (s[1] == b'\\' || s[1] == b'/') && s[2] == b'?' && (s[3] == b'\\' || s[3] == b'/') {
        s = &s[4..];
    }
    // Strip Windows drive letter (e.g. C:\ or C:/)
    if s.len() >= 2 && s[1] == b':' && ((s[0] >= b'A' && s[0] <= b'Z') || (s[0] >= b'a' && s[0] <= b'z')) {
        s = &s[2..];
    }
    let mut n = 0usize;
    for &b in s {
        if n + 1 >= buf.len() {
            break;
        }
        buf[n] = if b == b'\\' { b'/' } else { b };
        n += 1;
    }
    while n > 1 && buf[n - 1] == b'/' {
        n -= 1;
    }
    buf[n] = 0;

    if n == 0 {
        gnu_k32_set_last_error(3); // ERROR_PATH_NOT_FOUND
        return 0;
    }

    // Check if it is a symlink (reparse point / junction) first
    if let Some(mode) = sys_lstat_mode(buf.as_ptr()) {
        const S_IFMT: u32 = 0o170000;
        const S_IFLNK: u32 = 0o120000;
        if (mode & S_IFMT) == S_IFLNK {
            if sys_unlink_path(buf.as_ptr()) == 0 {
                gnu_k32_set_last_error(0);
                return 1;
            }
        }
        // Try detaching a real Linux mount point (MNT_DETACH = 2)
        if sys_umount2(buf.as_ptr(), 2) == 0 {
            gnu_k32_set_last_error(0);
            return 1;
        }
        gnu_k32_set_last_error(4390); // ERROR_NOT_A_REPARSE_POINT
        return 0;
    }

    gnu_k32_set_last_error(3); // ERROR_PATH_NOT_FOUND
    0
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeleteVolumeMountPointW(lpsz_volume_mount_point: *const u16) -> i32 {
    if lpsz_volume_mount_point.is_null() {
        gnu_k32_set_last_error(87);
        return 0;
    }
    let mut utf8 = [0u8; 512];
    let mut len = 0usize;
    let mut i = 0usize;
    while i < 510 {
        let ch = *lpsz_volume_mount_point.add(i);
        if ch == 0 {
            break;
        }
        if ch < 0x80 {
            utf8[len] = ch as u8;
            len += 1;
        } else if ch < 0x800 && len + 2 < utf8.len() {
            utf8[len] = (0xC0 | (ch >> 6)) as u8;
            utf8[len + 1] = (0x80 | (ch & 0x3F)) as u8;
            len += 2;
        } else if len + 3 < utf8.len() {
            utf8[len] = (0xE0 | (ch >> 12)) as u8;
            utf8[len + 1] = (0x80 | ((ch >> 6) & 0x3F)) as u8;
            utf8[len + 2] = (0x80 | (ch & 0x3F)) as u8;
            len += 3;
        }
        i += 1;
    }
    delete_volume_mount_point_utf8(&utf8[..len])
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeleteVolumeMountPointA(lpsz_volume_mount_point: *const u8) -> i32 {
    if lpsz_volume_mount_point.is_null() {
        gnu_k32_set_last_error(87);
        return 0;
    }
    let mut len = 0usize;
    while len < 510 && *lpsz_volume_mount_point.add(len) != 0 {
        len += 1;
    }
    let slice = core::slice::from_raw_parts(lpsz_volume_mount_point, len);
    delete_volume_mount_point_utf8(slice)
}
}
