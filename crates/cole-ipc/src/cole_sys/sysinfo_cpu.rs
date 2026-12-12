//! KERNEL32 — proceso, memoria de sistema, handles utilitarios (bloque 5).

use crate::types::{set_last_error, ColeHandle};
use crate::SyncCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};

unsafe extern "C" {
    fn getpid() -> i32;
    fn gettid() -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn gethostname(name: *mut u8, len: usize) -> i32;
    fn sysconf(name: i32) -> i64;
    fn sysinfo(info: *mut SysInfo) -> i32;
    fn pipe(pipefd: *mut i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
    fn dup(fd: i32) -> i32;
    fn dup2(old: i32, new: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn calloc(n: usize, s: usize) -> *mut c_void;
    fn memcpy(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void;
    fn open(path: *const u8, flags: i32, mode: u32) -> i32;
    fn sched_getaffinity(pid: i32, cpusetsize: usize, mask: *mut u8) -> i32;
}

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

#[repr(C)]
struct SysInfo {
    uptime: i64,
    loads: [u64; 3],
    totalram: u64,
    freeram: u64,
    sharedram: u64,
    bufferram: u64,
    totalswap: u64,
    freeswap: u64,
    procs: u16,
    pad: u16,
    totalhigh: u64,
    freehigh: u64,
    mem_unit: u32,
    _f: [u8; 20],
}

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
    crate::log::cole_trace_api("OpenProcess");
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
    crate::log::cole_trace_api("GetProcessId");
    if let Some((_slot, pid, _)) = crate::cole_ipc::resolve_proc_slot_from_handle(handle) {
        return pid as u32;
    }
    getpid() as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TerminateProcess(handle: ColeHandle, exit_code: u32) -> i32 {
    crate::log::cole_trace_api("TerminateProcess");
    let pid = if let Some((_slot, p, _is_self)) = crate::cole_ipc::resolve_proc_slot_from_handle(handle) {
        p
    } else if handle as isize == -1 {
        getpid()
    } else {
        let h = handle as isize;
        if h > 0 && h < 1_000_000 { h as i32 } else { getpid() }
    };
    if pid == getpid() {
        crate::crash::report_exit("TerminateProcess", exit_code as i64);
        crate::cole_ipc::notify_process_exit(exit_code);
        unsafe extern "C" {
            fn _exit(code: i32) -> !;
        }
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
    crate::log::cole_trace_api("GetExitCodeProcess");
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
    crate::log::cole_trace_api("CreateProcessW");
    crate::cole_ipc::create_process_w_ipc(app, cmd, pa, ta, inherit, flags, env, cwd, si, pi)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetStartupInfoW(si: *mut StartupInfoW) {
    crate::log::cole_trace_api("GetStartupInfoW");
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
    crate::log::cole_trace_api("GetStartupInfoA");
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
    crate::log::cole_trace_api("CreatePipe");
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
    crate::log::cole_trace_api("PeekNamedPipe");
    let Some(fd) = handle_to_fd(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    // FIONREAD
    unsafe extern "C" {
        fn ioctl(fd: i32, req: u64, arg: *mut c_void) -> i32;
    }
    const FIONREAD: u64 = 0x541B;
    let mut nbytes: i32 = 0;
    if ioctl(fd, FIONREAD, &mut nbytes as *mut i32 as *mut c_void) != 0 {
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
    crate::log::cole_trace_api("SetHandleInformation");
    let Some(fd) = handle_to_fd(h) else {
        // cole handles / pseudo: success no-op
        return 1;
    };
    // HANDLE_FLAG_INHERIT = 1 → FD_CLOEXEC inverse
    const HANDLE_FLAG_INHERIT: u32 = 1;
    if mask & HANDLE_FLAG_INHERIT != 0 {
        unsafe extern "C" {
            fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
        }
        const F_GETFD: i32 = 1;
        const F_SETFD: i32 = 2;
        const FD_CLOEXEC: i32 = 1;
        let mut fdfl = fcntl(fd, F_GETFD, 0);
        if flags & HANDLE_FLAG_INHERIT != 0 {
            fdfl &= !FD_CLOEXEC;
        } else {
            fdfl |= FD_CLOEXEC;
        }
        let _ = fcntl(fd, F_SETFD, fdfl);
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
    crate::log::cole_trace_api("DuplicateHandle");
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
    crate::log::cole_trace_api("LocalAlloc");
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
    crate::log::cole_trace_api("LocalFree");
    if unsafe { crate::gnu_bridge::cole_free_checked("cole_sys::LocalFree", mem) } {
        unsafe { free(mem) };
    }
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GlobalLock(mem: *mut c_void) -> *mut c_void {
    crate::log::cole_trace_api("GlobalLock");
    mem
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GlobalUnlock(_mem: *mut c_void) -> i32 {
    crate::log::cole_trace_api("GlobalUnlock");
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
    crate::log::cole_trace_api("HeapValidate");
    if !mem.is_null() && !crate::types::is_valid_user_ptr(mem as usize) {
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HeapCompact(_heap: ColeHandle, _flags: u32) -> usize {
    crate::log::cole_trace_api("HeapCompact");
    0x10000
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HeapLock(_heap: ColeHandle) -> i32 {
    crate::log::cole_trace_api("HeapLock");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HeapUnlock(_heap: ColeHandle) -> i32 {
    crate::log::cole_trace_api("HeapUnlock");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetProcessHeaps(
    number_of_heaps: u32,
    process_heaps: *mut ColeHandle,
) -> u32 {
    crate::log::cole_trace_api("GetProcessHeaps");
    if !process_heaps.is_null() && number_of_heaps >= 1 {
        *process_heaps = crate::gnu_bridge::gnu_k32_get_process_heap();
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
    crate::log::cole_trace_api("HeapQueryInformation");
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
        (*si).max_app_addr = 0x0000_7FFF_FFFE_FFFF as *mut c_void;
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
    crate::log::cole_trace_api("GetSystemInfo");
    if !si.is_null() {
        fill_system_info(si);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNativeSystemInfo(si: *mut SystemInfo) {
    crate::log::cole_trace_api("GetNativeSystemInfo");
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
            return (si.totalram * unit, si.freeram * unit);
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
    crate::log::cole_trace_api("GlobalMemoryStatus");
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
    (*ms).total_phys = total as usize;
    (*ms).avail_phys = avail as usize;
    (*ms).total_page_file = total as usize;
    (*ms).avail_page_file = avail as usize;
    (*ms).total_virtual = 0x0000_7FFE_FFFF_FFFF;
    (*ms).avail_virtual = 0x0000_7FFE_FFFF_FFFF;
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GlobalMemoryStatusEx(ms: *mut MemoryStatusEx) -> i32 {
    crate::log::cole_trace_api("GlobalMemoryStatusEx");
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
    (*ms).total_virtual = 0x0000_7FFE_FFFF_FFFF;
    (*ms).avail_virtual = 0x0000_7FFE_FFFF_FFFF;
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
    crate::log::cole_trace_api("GetLogicalProcessorInformation");
    if returned_length.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let n = sysconf(_SC_NPROCESSORS_ONLN);
    let n = if n > 0 { n as u32 } else { 1 };
    let need = n * core::mem::size_of::<SystemLogicalProcessorInformation>() as u32;
    if buffer.is_null() || *returned_length < need {
        *returned_length = need;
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

