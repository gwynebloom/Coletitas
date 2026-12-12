//! KERNEL32 — proceso, memoria de sistema, handles utilitarios (bloque 5).

use cole_sys::types::{ColeLdrData, ColeLdrEntry, ColeListEntry, current_peb};
use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use cole_sys::types::{set_last_error, ColeHandle};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};



const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_ACCESS_DENIED: u32 = 5;

const SIGTERM: i32 = 15;
const SIGKILL: i32 = 9;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const O_NONBLOCK: i32 = 0o4000;

// sysconf
const _SC_PAGESIZE: i32 = 30;
const _SC_NPROCESSORS_ONLN: i32 = 84;
const _SC_PHYS_PAGES: i32 = 85;
const _SC_AVPHYS_PAGES: i32 = 86;



// ---------------------------------------------------------------------------
// Process
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenProcess(
    _desired_access: u32,
    _inherit_handle: i32,
    process_id: u32,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("OpenProcess");
    if process_id == 0 || kill(process_id as i32, 0) != 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    set_last_error(0);
    let raw = (0x7FFF_0000usize | ((process_id as usize) & 0xFFFF).max(1)) as ColeHandle;
    if let Some((slot, _pid, _)) = crate::cole_ipc::resolve_proc_slot_from_handle(raw) {
        if slot > 0 {
            return crate::cole_ipc::proc_handle(slot);
        }
    }
    raw
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcessId(handle: ColeHandle) -> u32 {
    cole_sys::log::cole_trace_api("GetProcessId");
    if let Some((_slot, pid, _)) = crate::cole_ipc::resolve_proc_slot_from_handle(handle) {
        return pid as u32;
    }
    getpid() as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TerminateProcess(handle: ColeHandle, exit_code: u32) -> i32 {
    cole_sys::log::cole_trace_api("TerminateProcess");
    let pid = if let Some((_slot, p, _is_self)) = crate::cole_ipc::resolve_proc_slot_from_handle(handle) {
        p
    } else if handle as isize == -1 {
        getpid()
    } else {
        let h = handle as isize;
        if h > 0 && h < 1_000_000 { h as i32 } else { getpid() }
    };
    if pid == getpid() {
        crate::ext_hooks::crash::report_exit("TerminateProcess", exit_code as i64);
        crate::cole_ipc::notify_process_exit(exit_code);
        
        _exit(exit_code as i32);
    }
    if kill(pid, SIGTERM) != 0 {
        let _ = kill(pid, SIGKILL);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetExitCodeProcess(handle: ColeHandle, code: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("GetExitCodeProcess");
    crate::cole_ipc::get_exit_code_process_ipc(handle, code)
}
}

#[repr(C)]
pub struct StartupInfoW {
    pub cb: u32,
    pub reserved: *mut u16,
    pub desktop: *mut u16,
    pub title: *mut u16,
    pub x: u32,
    pub y: u32,
    pub x_size: u32,
    pub y_size: u32,
    pub x_count_chars: u32,
    pub y_count_chars: u32,
    pub fill_attribute: u32,
    pub flags: u32,
    pub show_window: u16,
    pub cb_reserved2: u16,
    pub lp_reserved2: *mut u8,
    pub std_input: ColeHandle,
    pub std_output: ColeHandle,
    pub std_error: ColeHandle,
}

#[repr(C)]
pub struct ProcessInformation {
    pub process: ColeHandle,
    pub thread: ColeHandle,
    pub process_id: u32,
    pub thread_id: u32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateProcessW(
    app: *const u16,
    cmd: *mut u16,
    pa: *mut c_void,
    ta: *mut c_void,
    inherit: i32,
    flags: u32,
    env: *mut c_void,
    cwd: *const u16,
    si: *mut StartupInfoW,
    pi: *mut ProcessInformation,
) -> i32 {
    cole_sys::log::cole_trace_api("CreateProcessW");
    crate::cole_ipc::create_process_w_ipc(app, cmd, pa, ta, inherit, flags, env, cwd, si, pi)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetStartupInfoW(si: *mut StartupInfoW) {
    cole_sys::log::cole_trace_api("GetStartupInfoW");
    if si.is_null() {
        return;
    }
    ptr::write_bytes(si as *mut u8, 0, core::mem::size_of::<StartupInfoW>());
    (*si).cb = core::mem::size_of::<StartupInfoW>() as u32;
    // std handles pseudo
    (*si).std_input = (-10isize) as ColeHandle;
    (*si).std_output = (-11isize) as ColeHandle;
    (*si).std_error = (-12isize) as ColeHandle;
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetStartupInfoA(si: *mut c_void) {
    cole_sys::log::cole_trace_api("GetStartupInfoA");
    // same layout for most fields at start
    GetStartupInfoW(si as *mut StartupInfoW);
}
}

// ---------------------------------------------------------------------------
// Pipes / handle ops
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreatePipe(
    read_pipe: *mut ColeHandle,
    write_pipe: *mut ColeHandle,
    _sa: *mut c_void,
    _size: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("CreatePipe");
    if read_pipe.is_null() || write_pipe.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut fds = [0i32; 2];
    if pipe(fds.as_mut_ptr()) != 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // register as FS file handles in cole_fs
    *read_pipe = crate::cole_fs::alloc_pipe_handle(fds[0]);
    *write_pipe = crate::cole_fs::alloc_pipe_handle(fds[1]);
    // Also keep raw fd mapping via high handles
    PIPE_MAP.lock_register(fds[0], fds[1], read_pipe, write_pipe);
    1
}
}

struct PipeMap {
    // simple: encode fd in handle as 0x10000|fd
}

impl PipeMap {
    fn lock_register(&self, _r: i32, _w: i32, rh: *mut ColeHandle, wh: *mut ColeHandle) {
        let _ = (rh, wh);
    }
}

static PIPE_MAP: PipeMap = PipeMap {};

fn handle_to_fd(h: ColeHandle) -> Option<i32> {
    unsafe { crate::cole_fs::handle_fd(h) }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PeekNamedPipe(
    h: ColeHandle,
    buf: *mut c_void,
    buf_size: u32,
    read: *mut u32,
    avail: *mut u32,
    left: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("PeekNamedPipe");
    let Some(fd) = handle_to_fd(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    // FIONREAD
    
    const FIONREAD: u64 = 0x541B;
    let mut nbytes: i32 = 0;
    if ioctl(fd, FIONREAD as u64, &mut nbytes as *mut i32 as *mut c_void) != 0 {
        nbytes = 0;
    }
    if !avail.is_null() {
        *avail = nbytes as u32;
    }
    if !left.is_null() {
        *left = 0;
    }
    if !buf.is_null() && buf_size > 0 && nbytes > 0 {
        // MSG_PEEK via recv if socket; for pipe use non-destructive best-effort skip
        if !read.is_null() {
            *read = 0;
        }
    } else if !read.is_null() {
        *read = 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetHandleInformation(h: ColeHandle, mask: u32, flags: u32) -> i32 {
    cole_sys::log::cole_trace_api("SetHandleInformation");
    let Some(fd) = handle_to_fd(h) else {
        // cole handles / pseudo: success no-op
        return 1;
    };
    // HANDLE_FLAG_INHERIT = 1 → FD_CLOEXEC inverse
    const HANDLE_FLAG_INHERIT: u32 = 1;
    if mask & HANDLE_FLAG_INHERIT != 0 {
        
        const F_GETFD: i32 = 1;
        const F_SETFD: i32 = 2;
        const FD_CLOEXEC: i32 = 1;
        let mut fdfl = fcntl(fd, F_GETFD, 0);
        if flags & HANDLE_FLAG_INHERIT != 0 {
            fdfl &= !FD_CLOEXEC;
        } else {
            fdfl |= FD_CLOEXEC;
        }
        let _ = fcntl(fd, F_SETFD, fdfl as usize);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DuplicateHandle(
    _src_proc: ColeHandle,
    src: ColeHandle,
    _dst_proc: ColeHandle,
    target: *mut ColeHandle,
    _access: u32,
    _inherit: i32,
    options: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("DuplicateHandle");
    if target.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if let Some(nh) = crate::cole_ipc::duplicate_ipc_handle(src, (options & 1) != 0) {
        *target = nh;
        return 1;
    }
    if let Some(nh) = crate::cole_sync::duplicate_sync_handle(src) {
        *target = nh;
        if (options & 1) != 0 && (src as isize) != -2 {
            let _ = crate::cole_sync::close_sync_handle(src);
        }
        return 1;
    }
    if let Some(nh) = crate::cole_fs::duplicate_fs_handle(src, (options & 1) != 0) {
        *target = nh;
        return 1;
    }
    if let Some(fd) = handle_to_fd(src) {
        let n = dup(fd);
        if n < 0 {
            set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
        *target = crate::cole_fs::alloc_pipe_handle(n);
        if options & 1 != 0 {
            close(fd);
        }
        return 1;
    }
    *target = src;
    1
}
}

// ---------------------------------------------------------------------------
// LocalAlloc / Global lock (compat)
// ---------------------------------------------------------------------------

const LMEM_ZEROINIT: u32 = 0x40;

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LocalAlloc(flags: u32, bytes: usize) -> *mut c_void {
    cole_sys::log::cole_trace_api("LocalAlloc");
    let p = if flags & LMEM_ZEROINIT != 0 {
        calloc(1, bytes.max(1))
    } else {
        malloc(bytes.max(1))
    };
    if p.is_null() {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    }
    p
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LocalFree(mem: *mut c_void) -> *mut c_void {
    cole_sys::log::cole_trace_api("LocalFree");
    if unsafe { crate::k32_ntdll::cole_free_checked("cole_sys::LocalFree", mem) } {
        unsafe { free(mem) };
    }
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GlobalLock(mem: *mut c_void) -> *mut c_void {
    cole_sys::log::cole_trace_api("GlobalLock");
    mem
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GlobalUnlock(_mem: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("GlobalUnlock");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HeapValidate(
    _heap: ColeHandle,
    _flags: u32,
    mem: *const c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("HeapValidate");
    if !mem.is_null() && !cole_sys::types::is_valid_user_ptr(mem as usize) {
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HeapCompact(_heap: ColeHandle, _flags: u32) -> usize {
    cole_sys::log::cole_trace_api("HeapCompact");
    0x10000
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HeapLock(_heap: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("HeapLock");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HeapUnlock(_heap: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("HeapUnlock");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcessHeaps(
    number_of_heaps: u32,
    process_heaps: *mut ColeHandle,
) -> u32 {
    cole_sys::log::cole_trace_api("GetProcessHeaps");
    if !process_heaps.is_null() && number_of_heaps >= 1 {
        *process_heaps = crate::k32_ntdll::gnu_k32_get_process_heap();
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HeapQueryInformation(
    _heap: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: usize,
    return_len: *mut usize,
) -> i32 {
    cole_sys::log::cole_trace_api("HeapQueryInformation");
    // HeapCompatibilityInformation = 0 → value 0 (standard)
    if info_class == 0 && !info.is_null() && info_len >= 4 {
        *(info as *mut u32) = 0;
        if !return_len.is_null() {
            *return_len = 4;
        }
        return 1;
    }
    set_last_error(ERROR_INVALID_PARAMETER);
    0
}
}

// ---------------------------------------------------------------------------
// Memory / CPU system info
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct SystemInfo {
    pub oem_id_or_arch: u32, // union: dwOemId / (wProcessorArchitecture, wReserved)
    pub page_size: u32,
    pub min_app_addr: *mut c_void,
    pub max_app_addr: *mut c_void,
    pub active_processor_mask: usize,
    pub number_of_processors: u32,
    pub processor_type: u32,
    pub allocation_granularity: u32,
    pub processor_level: u16,
    pub processor_revision: u16,
}

fn fill_system_info(si: *mut SystemInfo) {
    unsafe {
        ptr::write_bytes(si as *mut u8, 0, core::mem::size_of::<SystemInfo>());
        // PROCESSOR_ARCHITECTURE_AMD64 = 9 in low 16 of first dword when using arch form
        (*si).oem_id_or_arch = 9; // wProcessorArchitecture = 9
        let page = sysconf(_SC_PAGESIZE);
        (*si).page_size = if page > 0 { page as u32 } else { 4096 };
        (*si).min_app_addr = 0x10000 as *mut c_void;
        (*si).max_app_addr = cole_sys::types::USER_ADDR_MAX as *mut c_void;
        let n = sysconf(_SC_NPROCESSORS_ONLN);
        let n = if n > 0 { n as u32 } else { 1 };
        (*si).number_of_processors = n;
        (*si).active_processor_mask = if n >= usize::BITS {
            !0usize
        } else {
            (1usize << n) - 1
        };
        (*si).processor_type = 8664; // PROCESSOR_AMD_X8664
        (*si).allocation_granularity = 65536;
        (*si).processor_level = 6;
        (*si).processor_revision = 0x0000;
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemInfo(si: *mut SystemInfo) {
    cole_sys::log::cole_trace_api("GetSystemInfo");
    if !si.is_null() {
        fill_system_info(si);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNativeSystemInfo(si: *mut SystemInfo) {
    cole_sys::log::cole_trace_api("GetNativeSystemInfo");
    GetSystemInfo(si);
}
}

#[repr(C)]
pub struct MemoryStatus {
    pub length: u32,
    pub memory_load: u32,
    pub total_phys: usize,
    pub avail_phys: usize,
    pub total_page_file: usize,
    pub avail_page_file: usize,
    pub total_virtual: usize,
    pub avail_virtual: usize,
}

#[repr(C)]
pub struct MemoryStatusEx {
    pub length: u32,
    pub memory_load: u32,
    pub total_phys: u64,
    pub avail_phys: u64,
    pub total_page_file: u64,
    pub avail_page_file: u64,
    pub total_virtual: u64,
    pub avail_virtual: u64,
    pub avail_extended_virtual: u64,
}

fn read_meminfo() -> (u64, u64) {
    // total, available bytes from sysinfo
    unsafe {
        let mut si = core::mem::zeroed::<SysInfo>();
        if sysinfo(&mut si) == 0 {
            let unit = if si.mem_unit == 0 { 1u64 } else { si.mem_unit as u64 };
            return ((si.totalram as u64) * unit, (si.freeram as u64) * unit);
        }
        let page = sysconf(_SC_PAGESIZE).max(4096) as u64;
        let phys = sysconf(_SC_PHYS_PAGES).max(0) as u64 * page;
        let free = sysconf(_SC_AVPHYS_PAGES).max(0) as u64 * page;
        (phys, free)
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GlobalMemoryStatus(ms: *mut MemoryStatus) {
    cole_sys::log::cole_trace_api("GlobalMemoryStatus");
    if ms.is_null() {
        return;
    }
    let (total, avail) = read_meminfo();
    (*ms).length = core::mem::size_of::<MemoryStatus>() as u32;
    (*ms).memory_load = if total > 0 {
        (((total - avail) * 100) / total) as u32
    } else {
        0
    };
    let cap = usize::MAX as u64;
    (*ms).total_phys = total.min(cap) as usize;
    (*ms).avail_phys = avail.min(cap) as usize;
    (*ms).total_page_file = total.min(cap) as usize;
    (*ms).avail_page_file = avail.min(cap) as usize;
    (*ms).total_virtual = cole_sys::types::USER_ADDR_MAX;
    (*ms).avail_virtual = cole_sys::types::USER_ADDR_MAX;
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GlobalMemoryStatusEx(ms: *mut MemoryStatusEx) -> i32 {
    cole_sys::log::cole_trace_api("GlobalMemoryStatusEx");
    if ms.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let (total, avail) = read_meminfo();
    (*ms).length = core::mem::size_of::<MemoryStatusEx>() as u32;
    (*ms).memory_load = if total > 0 {
        (((total - avail) * 100) / total) as u32
    } else {
        0
    };
    (*ms).total_phys = total;
    (*ms).avail_phys = avail;
    (*ms).total_page_file = total;
    (*ms).avail_page_file = avail;
    (*ms).total_virtual = cole_sys::types::USER_ADDR_MAX as u64;
    (*ms).avail_virtual = cole_sys::types::USER_ADDR_MAX as u64;
    (*ms).avail_extended_virtual = 0;
    1
}
}

#[repr(C)]
pub struct SystemLogicalProcessorInformation {
    pub processor_mask: usize,
    pub relationship: u32, // RelationProcessorCore = 0
    pub payload: [u8; 16],
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLogicalProcessorInformation(
    buffer: *mut SystemLogicalProcessorInformation,
    returned_length: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetLogicalProcessorInformation");
    if returned_length.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let n = sysconf(_SC_NPROCESSORS_ONLN);
    let n = if n > 0 { n as u32 } else { 1 };
    let need = n * core::mem::size_of::<SystemLogicalProcessorInformation>() as u32;
    if buffer.is_null() || *returned_length < need {
        *returned_length = need;
        if cole_sys::log::trace_enabled() { cole_sys::log::cole_log_hex("[err122] ", "GetLogicalProcessorInformation need=", need as u64); }
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    for i in 0..n as usize {
        let e = buffer.add(i);
        (*e).processor_mask = 1usize << i;
        (*e).relationship = 0; // RelationProcessorCore
        (*e).payload = [0; 16];
        // EfficiencyClass etc. zero
    }
    *returned_length = need;
    1
}
}

const REL_PROCESSOR_CORE: u32 = 0;
const REL_NUMA_NODE: u32 = 1;
const REL_CACHE: u32 = 2;
const REL_PROCESSOR_PACKAGE: u32 = 3;
const REL_GROUP: u32 = 4;
const REL_ALL: u32 = 0xFFFF;

const LTP_PC_SMT: u8 = 1;
const CACHE_UNIFIED: u32 = 0;
const CACHE_INSTRUCTION: u32 = 1;
const CACHE_DATA: u32 = 2;

const MAX_LOGICAL_CPUS: usize = 64;

struct CpuTopo {
    n: usize,
    all_mask: u64,
    core_count: usize,
    core_mask: [u64; MAX_LOGICAL_CPUS],
    core_pkg: [u8; MAX_LOGICAL_CPUS],
    pkg_count: usize,
    pkg_mask: [u64; MAX_LOGICAL_CPUS],
}

fn sysfs_cpu_int(cpu: usize, leaf: &[u8]) -> Option<i32> {
    const PREFIX: &[u8] = b"/sys/devices/system/cpu/cpu";
    const MID: &[u8] = b"/topology/";
    let mut path = [0u8; 128];
    let mut len = 0usize;

    path[..PREFIX.len()].copy_from_slice(PREFIX);
    len += PREFIX.len();

    let mut digits = [0u8; 8];
    let mut d = 0usize;
    let mut v = cpu;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while d > 0 {
        d -= 1;
        path[len] = digits[d];
        len += 1;
    }

    path[len..len + MID.len()].copy_from_slice(MID);
    len += MID.len();
    path[len..len + leaf.len()].copy_from_slice(leaf);
    len += leaf.len();
    path[len] = 0;

    let fd = unsafe { open(path.as_ptr(), 0, 0) };
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 16];
    let n = unsafe { read(fd, buf.as_mut_ptr(), buf.len() - 1) };
    unsafe { close(fd) };
    if n <= 0 {
        return None;
    }

    let s = &buf[..n as usize];
    let (neg, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    let mut val: i32 = 0;
    let mut any = false;
    for &b in digits {
        if !b.is_ascii_digit() {
            break;
        }
        val = val.saturating_mul(10).saturating_add((b - b'0') as i32);
        any = true;
    }
    if !any {
        return None;
    }
    Some(if neg { -val } else { val })
}

fn read_cpu_topology() -> CpuTopo {
    let online = unsafe { sysconf(_SC_NPROCESSORS_ONLN) };
    let n = (online.max(1) as usize).min(MAX_LOGICAL_CPUS);
    let all_mask = if n >= 64 { !0u64 } else { (1u64 << n) - 1 };

    let mut t = CpuTopo {
        n,
        all_mask,
        core_count: 0,
        core_mask: [0; MAX_LOGICAL_CPUS],
        core_pkg: [0; MAX_LOGICAL_CPUS],
        pkg_count: 0,
        pkg_mask: [0; MAX_LOGICAL_CPUS],
    };
    let mut pkg_ids = [i32::MIN; MAX_LOGICAL_CPUS];
    let mut core_keys = [(i32::MIN, i32::MIN); MAX_LOGICAL_CPUS];

    for cpu in 0..n {
        let bit = 1u64 << cpu;
        let pkg_id = sysfs_cpu_int(cpu, b"physical_package_id")
            .filter(|&p| p >= 0)
            .unwrap_or(0);
        let core_id = sysfs_cpu_int(cpu, b"core_id").unwrap_or(cpu as i32);

        let pi = match pkg_ids[..t.pkg_count].iter().position(|&p| p == pkg_id) {
            Some(i) => i,
            None => {
                pkg_ids[t.pkg_count] = pkg_id;
                t.pkg_count += 1;
                t.pkg_count - 1
            }
        };
        t.pkg_mask[pi] |= bit;

        let key = (pkg_id, core_id);
        let ci = match core_keys[..t.core_count].iter().position(|&k| k == key) {
            Some(i) => i,
            None => {
                core_keys[t.core_count] = key;
                t.core_pkg[t.core_count] = pi as u8;
                t.core_count += 1;
                t.core_count - 1
            }
        };
        t.core_mask[ci] |= bit;
    }
    t
}

/// Escritor de entradas SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX.
/// Con `dst` nulo solo cuenta bytes (primera pasada para calcular el tamaño).
struct LpiExWriter {
    dst: *mut u8,
    off: usize,
}

impl LpiExWriter {
    /// Reserva una entrada de `size` bytes, la pone en cero y escribe Relationship/Size.
    fn begin(&mut self, rel: u32, size: usize) -> *mut u8 {
        let p = if self.dst.is_null() {
            ptr::null_mut()
        } else {
            unsafe {
                let p = self.dst.add(self.off);
                ptr::write_bytes(p, 0, size);
                (p as *mut u32).write_unaligned(rel);
                (p.add(4) as *mut u32).write_unaligned(size as u32);
                p
            }
        };
        self.off += size;
        p
    }
}

#[inline]
fn put_u8(p: *mut u8, off: usize, v: u8) {
    if !p.is_null() {
        unsafe { p.add(off).write(v) }
    }
}
#[inline]
fn put_u16(p: *mut u8, off: usize, v: u16) {
    if !p.is_null() {
        unsafe { (p.add(off) as *mut u16).write_unaligned(v) }
    }
}
#[inline]
fn put_u32(p: *mut u8, off: usize, v: u32) {
    if !p.is_null() {
        unsafe { (p.add(off) as *mut u32).write_unaligned(v) }
    }
}
#[inline]
fn put_u64(p: *mut u8, off: usize, v: u64) {
    if !p.is_null() {
        unsafe { (p.add(off) as *mut u64).write_unaligned(v) }
    }
}

/// GROUP_AFFINITY { Mask: usize, Group: u16, Reserved: [u16; 3] } = 16 bytes, grupo 0.
#[inline]
fn put_group_affinity(p: *mut u8, off: usize, mask: u64) {
    put_u64(p, off, mask);
    put_u16(p, off + 8, 0);
}

fn emit_lpi_ex(w: &mut LpiExWriter, rel: u32, t: &CpuTopo) {
    let want = |r: u32| rel == REL_ALL || rel == r;

    // RelationProcessorCore — 48 bytes: Flags@8, EfficiencyClass@9, GroupCount@30, GroupMask@32
    if want(REL_PROCESSOR_CORE) {
        for c in 0..t.core_count {
            let m = t.core_mask[c];
            let p = w.begin(REL_PROCESSOR_CORE, 48);
            put_u8(p, 8, if m.count_ones() > 1 { LTP_PC_SMT } else { 0 });
            put_u8(p, 9, 0);
            put_u16(p, 30, 1);
            put_group_affinity(p, 32, m);
        }
    }

    // RelationNumaNode — 48 bytes: NodeNumber@8, GroupCount@30, GroupMask@32 (un solo nodo)
    if want(REL_NUMA_NODE) {
        let p = w.begin(REL_NUMA_NODE, 48);
        put_u32(p, 8, 0);
        put_u16(p, 30, 1);
        put_group_affinity(p, 32, t.all_mask);
    }

    // RelationCache — 56 bytes: Level@8, Assoc@9, LineSize@10, CacheSize@12, Type@16, GroupCount@38, GroupMask@40
    // Valores aproximados (no se leen de sysfs): L1D/L1I 32K y L2 512K por core, L3 16M por package.
    if want(REL_CACHE) {
        let mut cache = |w: &mut LpiExWriter, level: u8, assoc: u8, size: u32, ty: u32, mask: u64| {
            let p = w.begin(REL_CACHE, 56);
            put_u8(p, 8, level);
            put_u8(p, 9, assoc);
            put_u16(p, 10, 64);
            put_u32(p, 12, size);
            put_u32(p, 16, ty);
            put_u16(p, 38, 1);
            put_group_affinity(p, 40, mask);
        };
        for c in 0..t.core_count {
            let m = t.core_mask[c];
            cache(w, 1, 8, 32 * 1024, CACHE_DATA, m);
            cache(w, 1, 8, 32 * 1024, CACHE_INSTRUCTION, m);
            cache(w, 2, 8, 512 * 1024, CACHE_UNIFIED, m);
        }
        for pk in 0..t.pkg_count {
            cache(w, 3, 16, 16 * 1024 * 1024, CACHE_UNIFIED, t.pkg_mask[pk]);
        }
    }

    // RelationProcessorPackage — 48 bytes, mismo layout que Core, Flags = 0
    if want(REL_PROCESSOR_PACKAGE) {
        for pk in 0..t.pkg_count {
            let p = w.begin(REL_PROCESSOR_PACKAGE, 48);
            put_u16(p, 30, 1);
            put_group_affinity(p, 32, t.pkg_mask[pk]);
        }
    }

    // RelationGroup — 80 bytes: Max@8, Active@10, GroupInfo@32 {MaxProcs@32, ActiveProcs@33, Mask@72}
    if want(REL_GROUP) {
        let p = w.begin(REL_GROUP, 80);
        put_u16(p, 8, 1);
        put_u16(p, 10, 1);
        put_u8(p, 32, t.n as u8);
        put_u8(p, 33, t.n as u8);
        put_u64(p, 72, t.all_mask);
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLogicalProcessorInformationEx(
    rel: u32,
    buffer: *mut c_void,
    returned_length: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetLogicalProcessorInformationEx");
    if returned_length.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if !matches!(
        rel,
        REL_PROCESSOR_CORE | REL_NUMA_NODE | REL_CACHE | REL_PROCESSOR_PACKAGE | REL_GROUP | REL_ALL
    ) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    let topo = read_cpu_topology();

    // Pasada 1: calcular tamaño necesario.
    let mut sizer = LpiExWriter { dst: ptr::null_mut(), off: 0 };
    emit_lpi_ex(&mut sizer, rel, &topo);
    let need = sizer.off as u32;

    let cap = unsafe { *returned_length };
    if buffer.is_null() || cap < need {
        unsafe { *returned_length = need };
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }

    // Pasada 2: escribir.
    let mut w = LpiExWriter { dst: buffer as *mut u8, off: 0 };
    emit_lpi_ex(&mut w, rel, &topo);
    unsafe { *returned_length = w.off as u32 };
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNumaHighestNodeNumber(node: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("GetNumaHighestNodeNumber");
    if node.is_null() {
        return 0;
    }
    *node = 0; // single node
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcessAffinityMask(
    _h: ColeHandle,
    process_mask: *mut usize,
    system_mask: *mut usize,
) -> i32 {
    cole_sys::log::cole_trace_api("GetProcessAffinityMask");
    let n = sysconf(_SC_NPROCESSORS_ONLN);
    let n = if n > 0 { n as u32 } else { 1 };
    let mask = if n >= usize::BITS as u32 {
        !0usize
    } else {
        (1usize << n) - 1
    };
    let mut affinity = [0u8; 128];
    let _ = sched_getaffinity(0, affinity.len(), affinity.as_mut_ptr());
    let mut pm = 0usize;
    for i in 0..core::cmp::min(64, n as usize) {
        if affinity[i / 8] & (1 << (i % 8)) != 0 {
            pm |= 1usize << i;
        }
    }
    if pm == 0 {
        pm = mask;
    }
    if !process_mask.is_null() {
        *process_mask = pm;
    }
    if !system_mask.is_null() {
        *system_mask = mask;
    }
    1
}
}

#[repr(C)]
pub struct SystemPowerStatus {
    pub ac_line_status: u8,
    pub battery_flag: u8,
    pub battery_life_percent: u8,
    pub system_status_flag: u8,
    pub battery_life_time: u32,
    pub battery_full_life_time: u32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32 {
    cole_sys::log::cole_trace_api("GetSystemPowerStatus");
    if status.is_null() {
        return 0;
    }
    ptr::write_bytes(status as *mut u8, 0, core::mem::size_of::<SystemPowerStatus>());
    // Default: AC online, no battery info
    (*status).ac_line_status = 1; // Online
    (*status).battery_flag = 128; // No system battery
    (*status).battery_life_percent = 255;
    (*status).battery_life_time = 0xFFFF_FFFF;
    (*status).battery_full_life_time = 0xFFFF_FFFF;
    // Try /sys
    let fd = open(b"/sys/class/power_supply/BAT0/status\0".as_ptr(), 0, 0);
    if fd >= 0 {
        let mut buf = [0u8; 32];
        let n = read(fd, buf.as_mut_ptr(), 31);
        close(fd);
        if n > 0 {
            (*status).battery_flag = 0;
            (*status).ac_line_status = if buf[0] == b'C' { 1 } else { 0 }; // Charging
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetComputerNameW(buf: *mut u16, size: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("GetComputerNameW");
    if size.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut name = [0u8; 256];
    if gethostname(name.as_mut_ptr(), name.len()) != 0 {
        name[..5].copy_from_slice(b"COLE\0");
    }
    let mut len = 0usize;
    while len < name.len() && name[len] != 0 {
        len += 1;
    }
    if buf.is_null() || (*size as usize) < len + 1 {
        *size = (len + 1) as u32;
        if cole_sys::log::trace_enabled() { cole_sys::log::cole_log_hex("[err122] ", "GetComputerNameW need=", (len + 1) as u64); }
        set_last_error(122);
        return 0;
    }
    for i in 0..len {
        *buf.add(i) = name[i] as u16;
    }
    *buf.add(len) = 0;
    *size = len as u32;
    1
}
}

// ---------------------------------------------------------------------------
// Encode/DecodePointer + CPU features
// ---------------------------------------------------------------------------

static PTR_COOKIE: AtomicUsize = AtomicUsize::new(0);

fn ptr_cookie() -> usize {
    let c = PTR_COOKIE.load(Ordering::Relaxed);
    if c != 0 {
        return c;
    }
    let ts_sec = unsafe {
        let pid = getpid() as usize;
        let tid = gettid() as usize;
        (pid.wrapping_mul(0x9E37_79B9) ^ tid.wrapping_mul(0x85EB_CA6B)) | 1
    };
    let _ = PTR_COOKIE.compare_exchange(0, ts_sec, Ordering::AcqRel, Ordering::Relaxed);
    PTR_COOKIE.load(Ordering::Relaxed) | 1
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EncodePointer(p: *mut c_void) -> *mut c_void {
    ((p as usize) ^ ptr_cookie()) as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DecodePointer(p: *mut c_void) -> *mut c_void {
    ((p as usize) ^ ptr_cookie()) as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsProcessorFeaturePresent(feature: u32) -> i32 {
    cole_sys::log::cole_trace_api("IsProcessorFeaturePresent");
    // Common FEATURE_* for x86_64
    match feature {
        0 => 0,  // FLOATING_POINT_PRECISION_ERRATA — no
        1 => 1,  // FLOATING_POINT_EMULATED — no, so 0? actually 0 means not emulated
        2 => 1,  // COMPARE_EXCHANGE
        3 => 1,  // MMX
        6 => 1,  // XMMI (SSE)
        7 => 1,  // 3DNOW — often 0 on Intel
        8 => 1,  // RDTSC
        9 => 1,  // PAE
        10 => 1, // XMMI64 (SSE2)
        12 => 1, // NX_ENABLED
        13 => 1, // SSE3
        14 => 1, // COMPARE_EXCHANGE128
        17 => 1, // RDWRFSGSBASE
        18 => 1, // FASTFAIL
        21 => 1, // SSE4_1 roughly
        _ => 0,
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReadProcessMemory(
    process: ColeHandle,
    base: *const c_void,
    buffer: *mut c_void,
    size: usize,
    read_out: *mut usize,
) -> i32 {
    cole_sys::log::cole_trace_api("ReadProcessMemory");
    crate::cole_ipc::remote_read_memory(process, base, buffer, size, read_out)
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlushProcessWriteBuffers() {
    cole_sys::log::cole_trace_api("FlushProcessWriteBuffers");
    core::arch::asm!("mfence", options(nostack, preserves_flags));
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCurrentProcessorNumber() -> u32 {
    cole_sys::log::cole_trace_api("GetCurrentProcessorNumber");
    
    let c = sched_getcpu();
    if c < 0 { 0 } else { c as u32 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCurrentPackageId(len: *mut u32, buffer: *mut u8) -> i32 {
    cole_sys::log::cole_trace_api("GetCurrentPackageId");
    // APPMODEL_ERROR_NO_PACKAGE = 15700
    if !len.is_null() {
        *len = 0;
    }
    let _ = buffer;
    set_last_error(15700);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn K32GetProcessImageFileNameW(
    _process: ColeHandle,
    image_file_name: *mut u16,
    size: u32,
) -> u32 {
    cole_sys::log::cole_trace_api("K32GetProcessImageFileNameW");
    crate::k32_ntdll::GetModuleFileNameW(ptr::null_mut(), image_file_name, size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcessImageFileNameW(
    process: ColeHandle,
    image_file_name: *mut u16,
    size: u32,
) -> u32 {
    K32GetProcessImageFileNameW(process, image_file_name, size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn K32GetProcessImageFileNameA(
    _process: ColeHandle,
    image_file_name: *mut u8,
    size: u32,
) -> u32 {
    cole_sys::log::cole_trace_api("K32GetProcessImageFileNameA");
    crate::k32_ntdll::GetModuleFileNameA(ptr::null_mut(), image_file_name, size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcessImageFileNameA(
    process: ColeHandle,
    image_file_name: *mut u8,
    size: u32,
) -> u32 {
    K32GetProcessImageFileNameA(process, image_file_name, size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryFullProcessImageNameW(
    _process: ColeHandle,
    _flags: u32,
    exe_name: *mut u16,
    size: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("QueryFullProcessImageNameW");
    if exe_name.is_null() || size.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let cap = *size;
    let n = crate::k32_ntdll::GetModuleFileNameW(ptr::null_mut(), exe_name, cap);
    *size = n;
    if n > 0 { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryFullProcessImageNameA(
    _process: ColeHandle,
    _flags: u32,
    exe_name: *mut u8,
    size: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("QueryFullProcessImageNameA");
    if exe_name.is_null() || size.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let cap = *size;
    let n = crate::k32_ntdll::GetModuleFileNameA(ptr::null_mut(), exe_name, cap);
    *size = n;
    if n > 0 { 1 } else { 0 }
}
}

#[repr(C)]
pub struct ProcessMemoryCounters {
    pub cb: u32,
    pub page_fault_count: u32,
    pub peak_working_set_size: usize,
    pub working_set_size: usize,
    pub quota_peak_paged_pool_usage: usize,
    pub quota_paged_pool_usage: usize,
    pub quota_peak_non_paged_pool_usage: usize,
    pub quota_non_paged_pool_usage: usize,
    pub pagefile_usage: usize,
    pub peak_pagefile_usage: usize,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn K32GetProcessMemoryInfo(
    _process: ColeHandle,
    ppsmem_counters: *mut ProcessMemoryCounters,
    cb: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("K32GetProcessMemoryInfo");
    if ppsmem_counters.is_null() || (cb as usize) < core::mem::size_of::<ProcessMemoryCounters>() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    ptr::write_bytes(ppsmem_counters as *mut u8, 0, cb as usize);
    (*ppsmem_counters).cb = cb;
    (*ppsmem_counters).working_set_size = 256 * 1024 * 1024;
    (*ppsmem_counters).peak_working_set_size = 256 * 1024 * 1024;
    (*ppsmem_counters).pagefile_usage = 256 * 1024 * 1024;
    (*ppsmem_counters).peak_pagefile_usage = 256 * 1024 * 1024;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcessMemoryInfo(
    process: ColeHandle,
    ppsmem_counters: *mut ProcessMemoryCounters,
    cb: u32,
) -> i32 {
    K32GetProcessMemoryInfo(process, ppsmem_counters, cb)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AddDllDirectory(new_directory: *const u16) -> *mut core::ffi::c_void {
    cole_sys::log::cole_trace_api("AddDllDirectory");
    crate::cole_env::cole_add_dll_directory_w(new_directory)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveDllDirectory(cookie: *mut core::ffi::c_void) -> i32 {
    cole_sys::log::cole_trace_api("RemoveDllDirectory");
    crate::cole_env::cole_remove_dll_directory(cookie)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDefaultDllDirectories(_directory_flags: u32) -> i32 {
    cole_sys::log::cole_trace_api("SetDefaultDllDirectories");
    1
}
}

// shcore.dll DPI (Unity / shell)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetProcessDpiAwareness(value: i32) -> i32 {
    cole_sys::log::cole_trace_api("SetProcessDpiAwareness");
    let _ = value;
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDpiForMonitor(
    _hmonitor: *mut core::ffi::c_void,
    _dpi_type: i32,
    dpi_x: *mut u32,
    dpi_y: *mut u32,
) -> i32 {
    if !dpi_x.is_null() {
        *dpi_x = 96;
    }
    if !dpi_y.is_null() {
        *dpi_y = 96;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetScaleFactorForMonitor(
    _hmonitor: *mut core::ffi::c_void,
    scale: *mut i32,
) -> i32 {
    if !scale.is_null() {
        *scale = 100; // DEVICE_SCALE_FACTOR 100%
    }
    0
}
}

#[repr(C)]
pub struct ModuleInfo {
    pub lp_base_of_dll: *mut c_void,
    pub size_of_image: u32,
    pub _pad: u32,
    pub entry_point: *mut c_void,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn K32GetModuleInformation(
    _h_process: ColeHandle,
    h_module: *mut c_void,
    lp_mod_info: *mut ModuleInfo,
    cb: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("K32GetModuleInformation");
    if lp_mod_info.is_null() || (cb as usize) < core::mem::size_of::<ModuleInfo>() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let exe_base = crate::k32_ntdll::gnu_k32_get_module_handle_a(ptr::null()) as usize;
    let base = if h_module.is_null() { exe_base } else { h_module as usize };
    if base == 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }

    let mut dll_base = base;
    let mut size_of_image: u32 = 0;
    let mut entry_point: usize = 0;

    let entry = crate::ext_hooks::pe_loader::find_loaded_module_by_base(base);
    if !entry.is_null() {
        dll_base = (*entry).DllBase as usize;
        size_of_image = (*entry).SizeOfImage;
        entry_point = (*entry).EntryPoint as usize;
    }

    if (size_of_image == 0 || entry_point == 0) && cole_sys::types::is_valid_user_ptr(dll_base) {
        let p = dll_base as *const u8;
        if core::ptr::read_unaligned(p as *const u16) == 0x5A4D {
            let e_lfanew = core::ptr::read_unaligned(p.add(0x3C) as *const u32) as usize;
            if e_lfanew > 0 && e_lfanew < 0x1000 {
                let nt = p.add(e_lfanew);
                if core::ptr::read_unaligned(nt as *const u32) == 0x0000_4550 {
                    let opt = nt.add(24);
                    let ep_rva = core::ptr::read_unaligned(opt.add(16) as *const u32) as usize;
                    let soi = core::ptr::read_unaligned(opt.add(56) as *const u32);
                    if size_of_image == 0 {
                        size_of_image = soi;
                    }
                    if entry_point == 0 && ep_rva != 0 {
                        entry_point = dll_base + ep_rva;
                    }
                }
            }
        }
    }

    if size_of_image == 0 {
        size_of_image = 0x0010_0000;
    }

    let mi = &mut *lp_mod_info;
    mi.lp_base_of_dll = dll_base as *mut c_void;
    mi.size_of_image = size_of_image;
    mi._pad = 0;
    mi.entry_point = entry_point as *mut c_void;
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetModuleInformation(
    h_process: ColeHandle,
    h_module: *mut c_void,
    lp_mod_info: *mut ModuleInfo,
    cb: u32,
) -> i32 {
    K32GetModuleInformation(h_process, h_module, lp_mod_info, cb)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn K32EnumProcessModules(
    _h_process: ColeHandle,
    lph_module: *mut *mut c_void,
    cb: u32,
    lpcb_needed: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("K32EnumProcessModules");
    let mut valid_count = 0usize;
    let max_out = (cb as usize) / core::mem::size_of::<*mut c_void>();
    let peb = current_peb();
    if !peb.is_null() {
        #[cfg(target_arch = "x86_64")]
        let ldr = *(peb.add(0x18) as *const *const ColeLdrData);
        #[cfg(target_arch = "x86")]
        let ldr = *(peb.add(0x0C) as *const *const ColeLdrData);
        if !ldr.is_null() {
            let head = &(*ldr).InLoadOrderModuleList as *const ColeListEntry;
            let mut cur = (*head).Flink as *const ColeListEntry;
            let mut guard = 0usize;
            while !cur.is_null() && cur != head && guard < 512 {
                guard += 1;
                let entry = cur as *const ColeLdrEntry;
                let base = (*entry).DllBase;
                if !base.is_null() {
                    if !lph_module.is_null() && valid_count < max_out {
                        *lph_module.add(valid_count) = base;
                    }
                    valid_count += 1;
                }
                cur = (*cur).Flink as *const ColeListEntry;
            }
        }
    }
    if !lpcb_needed.is_null() {
        *lpcb_needed = (valid_count * core::mem::size_of::<*mut c_void>()) as u32;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumProcessModules(
    h_process: ColeHandle,
    lph_module: *mut *mut c_void,
    cb: u32,
    lpcb_needed: *mut u32,
) -> i32 {
    K32EnumProcessModules(h_process, lph_module, cb, lpcb_needed)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn K32EnumProcessModulesEx(
    h_process: ColeHandle,
    lph_module: *mut *mut c_void,
    cb: u32,
    lpcb_needed: *mut u32,
    _dw_filter_flag: u32,
) -> i32 {
    K32EnumProcessModules(h_process, lph_module, cb, lpcb_needed)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumProcessModulesEx(
    h_process: ColeHandle,
    lph_module: *mut *mut c_void,
    cb: u32,
    lpcb_needed: *mut u32,
    dw_filter_flag: u32,
) -> i32 {
    K32EnumProcessModules(h_process, lph_module, cb, lpcb_needed)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn K32EnumProcesses(
    lpid_process: *mut u32,
    cb: u32,
    lpcb_needed: *mut u32,
) -> i32 {
    if !lpid_process.is_null() && cb >= 4 {
        *lpid_process = getpid() as u32;
    }
    if !lpcb_needed.is_null() {
        *lpcb_needed = 4;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumProcesses(
    lpid_process: *mut u32,
    cb: u32,
    lpcb_needed: *mut u32,
) -> i32 {
    K32EnumProcesses(lpid_process, cb, lpcb_needed)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPriorityClass(_h_process: ColeHandle) -> u32 {
    cole_sys::log::cole_trace_api("GetPriorityClass");
    0x0000_0020 // NORMAL_PRIORITY_CLASS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetPriorityClass(_h_process: ColeHandle, _dw_priority_class: u32) -> i32 {
    cole_sys::log::cole_trace_api("SetPriorityClass");
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CancelSynchronousIo(_h_thread: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("CancelSynchronousIo");
    set_last_error(1168); // ERROR_NOT_FOUND
    0
}
}
