// Subsistema IPC multiproceso de Coletitas sobre `/dev/shm` + `futex` compartido.
//
// Implementa:
// 1. Objetos de sincronización inter-proceso (`Event`, `Mutex`, `Semaphore`) con y sin nombre
//    en memoria compartida (`/dev/shm/coletitas_ipc_v2`), sincronizados con `futex` real
//    (`FUTEX_WAIT` / `FUTEX_WAKE` sin `FUTEX_PRIVATE_FLAG`).
// 2. File mappings compartidos (`CreateFileMappingW/A`, `OpenFileMappingW/A`, `MapViewOfFile*`)
//    respaldados por archivos en `/dev/shm/coletitas_fmap_<id>` o archivos reales en disco.
// 3. Herencia de handles por valor (pasados por línea de comandos como `--attach <pid> <handle>`
//    o duplicados con `DuplicateHandle` entre procesos) para eventos, mutex, semáforos,
//    file mappings, procesos, hilos y archivos/pipes (`/proc/<pid>/fd/<fd>`).
// 4. Gestión real de múltiples procesos (`CreateProcessW/A`, `OpenProcess`, `TerminateProcess`,
//    `GetExitCodeProcess`, `WaitForSingleObject`), soporte nativo de `CREATE_SUSPENDED`, y
//    operaciones de memoria/hilos remotos (`VirtualAllocEx`, `VirtualFreeEx`, `VirtualProtectEx`,
//    `VirtualQueryEx`, `ReadProcessMemory`, `WriteProcessMemory`, `CreateRemoteThread`,
//    `CreateRemoteThreadEx`, `ResumeThread`, `SuspendThread`, `GetThreadContext`, `SetThreadContext`)
//    mediante un hilo agente ligero en cada proceso Coletitas y traducción automática de ASLR.

use crate::gnu_bridge::ContextX64;
use crate::types::{ColeHandle, ColeMemoryBasicInformation, ColePtr, is_valid_user_ptr, set_last_error};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

unsafe extern "C" {
    fn open(path: *const u8, flags: i32, mode: u32) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    fn ftruncate(fd: i32, length: i64) -> i32;
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    fn unlink(path: *const u8) -> i32;
    fn stat(path: *const u8, buf: *mut u8) -> i32;
    fn fstat(fd: i32, buf: *mut u8) -> i32;
    fn readlink(path: *const u8, buf: *mut u8, bufsiz: usize) -> isize;
    fn realpath(path: *const u8, resolved: *mut u8) -> *mut u8;
    fn chdir(path: *const u8) -> i32;
    fn getpid() -> i32;
    fn gettid() -> i32;
    fn fork() -> i32;
    fn execve(filename: *const u8, argv: *const *const u8, envp: *const *const u8) -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn _exit(status: i32) -> !;
    fn syscall(num: i64, ...) -> i64;
    fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
    fn pthread_create(
        thread: *mut usize,
        attr: *const c_void,
        start_routine: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        arg: *mut c_void,
    ) -> i32;
    fn pthread_detach(thread: usize) -> i32;
    fn sched_yield() -> i32;
    fn getenv(name: *const u8) -> *mut u8;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn dladdr(addr: *const c_void, info: *mut DlInfo) -> i32;
    fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
    fn memset(dst: *mut c_void, c: i32, n: usize) -> *mut c_void;
    fn strlen(s: *const u8) -> usize;
    static environ: *mut *mut u8;
}

#[repr(C)]
#[derive(Copy, Clone)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
struct DlInfo {
    dli_fname: *const u8,
    dli_fbase: *mut c_void,
    dli_sname: *const u8,
    dli_saddr: *mut c_void,
}

#[repr(C)]
struct IoVec {
    iov_base: *mut c_void,
    iov_len: usize,
}

const O_RDONLY: i32 = 0;
const O_WRONLY: i32 = 1;
const O_RDWR: i32 = 2;
const O_CREAT: i32 = 0o100;
const O_TRUNC: i32 = 0o1000;
const O_CLOEXEC: i32 = 0o2000000;

const F_GETFD: i32 = 1;

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;
const MAP_SHARED: i32 = 0x01;
const MAP_PRIVATE: i32 = 0x02;
const MAP_FAILED: usize = !0usize;

const SYS_FUTEX: i64 = 202;
const SYS_PROCESS_VM_READV: i64 = 310;
const SYS_PROCESS_VM_WRITEV: i64 = 311;
/// Importante: SIN `FUTEX_PRIVATE_FLAG` (128) para sincronizar por página física en `/dev/shm` entre procesos distintos.
const FUTEX_WAIT: i32 = 0;
const FUTEX_WAKE: i32 = 1;

const WNOHANG: i32 = 1;

// Win32 constants
const ERROR_SUCCESS: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_NO_MORE_FILES: u32 = 18;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_NOT_OWNER: u32 = 288;
const ERROR_TOO_MANY_POSTS: u32 = 298;
const ERROR_PARTIAL_COPY: u32 = 299;
const ERROR_MAPPED_ALIGNMENT: u32 = 1132;

pub const WAIT_OBJECT_0: u32 = 0;
pub const WAIT_ABANDONED_0: u32 = 0x0000_0080;
pub const WAIT_TIMEOUT: u32 = 258;
pub const WAIT_FAILED: u32 = 0xFFFF_FFFF;
pub const INFINITE: u32 = 0xFFFF_FFFF;
pub const STILL_ACTIVE: u32 = 259;

pub const CREATE_SUSPENDED: u32 = 0x0000_0004;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;

// Prefijos de handles inter-proceso
pub const HANDLE_TAG_MASK: usize     = 0xFF00_0000;
pub const HANDLE_INDEX_MASK: usize   = 0x00FF_FFFF;
pub const HANDLE_TAG_PROC: usize     = 0x2000_0000; // Proceso en ShmProcSlot
pub const HANDLE_TAG_MTHREAD: usize  = 0x2800_0000; // Hilo principal de proceso en ShmProcSlot
pub const HANDLE_TAG_RTHREAD: usize  = 0x2C00_0000; // Hilo remoto creado por CreateRemoteThread
pub const HANDLE_TAG_FMAP: usize     = 0x4800_0000; // FileMapping compartido en ShmFileMap
pub const HANDLE_TAG_SHMSYNC: usize  = 0x5800_0000; // Event / Mutex / Semaphore compartido en ShmSyncObj

const SHM_MAGIC: u64 = 0x434F_4C45_4950_4334; // "COLEIPC4"
const MAX_SHM_SYNC: usize = 2048;
const MAX_SHM_FMAPS: usize = 512;
const MAX_SHM_PROCS: usize = 64;
const MAX_SHM_RTHREADS: usize = 256;
const MAX_SHM_FDS: usize = 4096;
const MAILBOX_DATA_SIZE: usize = 65536;

pub const SHM_SYNC_FREE: u32 = 0;
pub const SHM_SYNC_EVENT: u32 = 1;
pub const SHM_SYNC_MUTEX: u32 = 2;
pub const SHM_SYNC_SEM: u32 = 3;
pub const SHM_SYNC_RESERVED: u32 = 0xFFFF;

#[repr(C)]
pub struct ShmSyncObj {
    pub kind: AtomicU32,
    pub ref_count: AtomicI32,
    pub state: AtomicI32,
    pub manual_reset: AtomicU32,
    pub max_count: AtomicI32,
    pub owner_tid: AtomicI32,
    pub owner_pid: AtomicI32,
    pub recursion: AtomicI32,
    pub creator_pid: AtomicI32,
    pub last_opener_pid: AtomicI32,
    pub seq: AtomicI32,
    pub name: [u8; 128],
}

pub const SHM_FMAP_FREE: u32 = 0;
pub const SHM_FMAP_USED: u32 = 1;
pub const SHM_FMAP_RESERVED: u32 = 0xFFFF;

#[repr(C)]
pub struct ShmFileMap {
    pub kind: AtomicU32,
    pub ref_count: AtomicI32,
    pub size: AtomicU64,
    pub map_prot: AtomicI32,
    pub is_shm_backing: AtomicU32,
    pub creator_pid: AtomicI32,
    pub last_opener_pid: AtomicI32,
    pub creator_fd: AtomicI32,
    pub name: [u8; 128],
    pub backing_path: [u8; 512],
}

#[repr(C)]
pub struct ShmFdSlot {
    pub owner_pid: AtomicI32,
    pub owner_fd: AtomicI32,
    pub flags: AtomicU32,
}

pub const CMD_NONE: u32 = 0;
pub const CMD_VIRTUAL_ALLOC: u32 = 1;
pub const CMD_VIRTUAL_FREE: u32 = 2;
pub const CMD_VIRTUAL_PROTECT: u32 = 3;
pub const CMD_VIRTUAL_QUERY: u32 = 4;
pub const CMD_READ_MEM: u32 = 5;
pub const CMD_WRITE_MEM: u32 = 6;
pub const CMD_CREATE_REMOTE_THREAD: u32 = 7;

#[repr(C)]
pub struct ShmRemoteThreadSlot {
    pub used: AtomicU32,
    pub target_proc_slot: AtomicU32,
    pub linux_tid: AtomicI32,
    pub state: AtomicI32,
    pub exit_code: AtomicU32,
    pub suspend_count: AtomicI32,
    pub start_addr: AtomicU64,
    pub param: AtomicU64,
}

#[repr(C)]
pub struct ShmProcSlot {
    pub used: AtomicU32,
    pub pid: AtomicI32,
    pub parent_pid: AtomicI32,
    pub main_tid: AtomicI32,
    pub ready_state: AtomicI32,
    pub exited: AtomicI32,
    pub exit_code: AtomicU32,
    pub main_suspend_count: AtomicI32,
    pub ld_so_base: AtomicU64,
    pub ld_so_end: AtomicU64,
    pub exe_base: AtomicU64,
    pub exe_size: AtomicU32,
    pub peb_addr: AtomicU64,
    pub main_ctx_modified: AtomicU32,
    pub main_ctx: ContextX64,
    pub exe_win_path: [u8; 512],

    pub rpc_lock: AtomicI32,
    pub rpc_state: AtomicI32,
    pub rpc_cmd: AtomicU32,
    pub rpc_caller_slot: AtomicU32,
    pub rpc_arg0: AtomicU64,
    pub rpc_arg1: AtomicU64,
    pub rpc_arg2: AtomicU64,
    pub rpc_arg3: AtomicU64,
    pub rpc_ret0: AtomicU64,
    pub rpc_ret1: AtomicU64,
    pub rpc_err: AtomicU32,
    pub rpc_data: [u8; MAILBOX_DATA_SIZE],
}

#[repr(C)]
pub struct ColeShmTable {
    pub magic: AtomicU64,
    pub global_lock: AtomicI32,
    pub global_lock_pid: AtomicI32,
    pub any_wake_seq: AtomicI32,
    pub next_fs_slot: AtomicU32,
    pub shared_interp_path: [u8; 512],
    pub shared_runtime_dir: [u8; 512],
    pub sync_objs: [ShmSyncObj; MAX_SHM_SYNC],
    pub file_maps: [ShmFileMap; MAX_SHM_FMAPS],
    pub fd_slots: [ShmFdSlot; MAX_SHM_FDS],
    pub rthreads: [ShmRemoteThreadSlot; MAX_SHM_RTHREADS],
    pub procs: [ShmProcSlot; MAX_SHM_PROCS],
}

static SHM_PTR: AtomicUsize = AtomicUsize::new(0);
static MY_PROC_SLOT: AtomicUsize = AtomicUsize::new(0);
static AGENT_STARTED: AtomicU32 = AtomicU32::new(0);

#[inline]
pub unsafe fn futex_wait_shared(addr: *const AtomicI32, expected: i32, timeout_ms: u32) -> i32 {
    if timeout_ms == INFINITE {
        syscall(SYS_FUTEX, addr as *const i32, FUTEX_WAIT, expected, 0usize, 0usize, 0usize) as i32
    } else {
        let ts = Timespec {
            tv_sec: (timeout_ms / 1000) as i64,
            tv_nsec: ((timeout_ms % 1000) as i64) * 1_000_000,
        };
        syscall(
            SYS_FUTEX,
            addr as *const i32,
            FUTEX_WAIT,
            expected,
            &ts as *const Timespec as usize,
            0usize,
            0usize,
        ) as i32
    }
}

#[inline]
pub unsafe fn futex_wake_shared(addr: *const AtomicI32, count: i32) {
    let _ = syscall(SYS_FUTEX, addr as *const i32, FUTEX_WAKE, count, 0usize, 0usize, 0usize);
}

fn monotonic_ms() -> u64 {
    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe {
        let _ = clock_gettime(1 /* CLOCK_MONOTONIC */, &mut ts);
    }
    (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
}

pub unsafe fn shm() -> *mut ColeShmTable {
    let p = SHM_PTR.load(Ordering::Acquire);
    if p != 0 {
        return p as *mut ColeShmTable;
    }
    let sz = core::mem::size_of::<ColeShmTable>();
    let mut fd = open(b"/dev/shm/coletitas_ipc_v2\0".as_ptr(), O_RDWR | O_CREAT | O_CLOEXEC, 0o666);
    if fd < 0 {
        fd = open(b"/tmp/coletitas_ipc_v2\0".as_ptr(), O_RDWR | O_CREAT | O_CLOEXEC, 0o666);
    }
    if fd < 0 {
        return ptr::null_mut();
    }
    let _ = ftruncate(fd, sz as i64);
    let mapped = mmap(
        ptr::null_mut(),
        sz,
        PROT_READ | PROT_WRITE,
        MAP_SHARED,
        fd,
        0,
    );
    let _ = close(fd);
    if mapped as usize == MAP_FAILED || mapped.is_null() {
        return ptr::null_mut();
    }
    let table = mapped as *mut ColeShmTable;
    if (*table).magic.load(Ordering::Acquire) != SHM_MAGIC {
        (*table).magic.store(SHM_MAGIC, Ordering::Release);
    }
    match SHM_PTR.compare_exchange(0, mapped as usize, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => table,
        Err(existing) => {
            let _ = munmap(mapped, sz);
            existing as *mut ColeShmTable
        }
    }
}

struct ShmLockGuard {
    table: *mut ColeShmTable,
}

impl ShmLockGuard {
    unsafe fn acquire() -> Option<Self> {
        let t = shm();
        if t.is_null() {
            return None;
        }
        let my_pid = getpid();
        let mut spins = 0u32;
        loop {
            if (*t)
                .global_lock
                .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                (*t).global_lock_pid.store(my_pid, Ordering::Release);
                return Some(Self { table: t });
            }
            spins += 1;
            if spins > 2000 {
                let owner = (*t).global_lock_pid.load(Ordering::Acquire);
                if owner > 0 && owner != my_pid && kill(owner, 0) != 0 {
                    (*t).global_lock_pid.store(my_pid, Ordering::Release);
                    (*t).global_lock.store(1, Ordering::Release);
                    return Some(Self { table: t });
                }
                let _ = futex_wait_shared(&(*t).global_lock, 1, 5);
                spins = 0;
            } else {
                core::hint::spin_loop();
            }
        }
    }
}

impl Drop for ShmLockGuard {
    fn drop(&mut self) {
        unsafe {
            (*self.table).global_lock_pid.store(0, Ordering::Release);
            (*self.table).global_lock.store(0, Ordering::Release);
            futex_wake_shared(&(*self.table).global_lock, 1);
        }
    }
}

unsafe fn wake_all_multi_waiters(t: *mut ColeShmTable) {
    if !t.is_null() {
        (*t).any_wake_seq.fetch_add(1, Ordering::AcqRel);
        futex_wake_shared(&(*t).any_wake_seq, i32::MAX);
    }
}

#[inline]
unsafe fn is_pid_alive(pid: i32) -> bool {
    pid > 0 && (pid == getpid() || kill(pid, 0) == 0)
}

// ===========================================================================
// Normalización de nombres de objetos del kernel (Local\ / Global\)
// ===========================================================================

fn normalize_kernel_name_u8(src: *const u8, out: &mut [u8; 128]) -> bool {
    out.fill(0);
    if src.is_null() {
        return false;
    }
    unsafe {
        let mut s = src;
        let check_prefix = |p: *const u8, pref: &[u8]| -> bool {
            for (k, &b) in pref.iter().enumerate() {
                let c = *p.add(k);
                if !c.eq_ignore_ascii_case(&b) {
                    return false;
                }
            }
            true
        };
        if check_prefix(s, b"Global\\") {
            s = s.add(7);
        } else if check_prefix(s, b"Local\\") {
            s = s.add(6);
        }
        let mut i = 0usize;
        while i + 1 < out.len() {
            let c = *s.add(i);
            if c == 0 {
                break;
            }
            out[i] = c;
            i += 1;
        }
        i > 0
    }
}

fn normalize_kernel_name_u16(src: *const u16, out: &mut [u8; 128]) -> bool {
    out.fill(0);
    if src.is_null() {
        return false;
    }
    let mut tmp = [0u8; 128];
    let mut i = 0usize;
    unsafe {
        while i + 1 < tmp.len() {
            let w = *src.add(i);
            if w == 0 {
                break;
            }
            tmp[i] = if w < 128 { w as u8 } else { b'_' };
            i += 1;
        }
        tmp[i] = 0;
    }
    normalize_kernel_name_u8(tmp.as_ptr(), out)
}

fn names_equal_ci(a: &[u8; 128], b: &[u8; 128]) -> bool {
    if a[0] == 0 || b[0] == 0 {
        return false;
    }
    for i in 0..128 {
        if !a[i].eq_ignore_ascii_case(&b[i]) {
            return false;
        }
        if a[i] == 0 {
            return true;
        }
    }
    true
}

// ===========================================================================
// 1. Objetos de Sincronización Compartidos (Event, Mutex, Semaphore)
// ===========================================================================

#[inline]
pub fn shm_sync_handle(idx: usize) -> ColeHandle {
    (HANDLE_TAG_SHMSYNC | (idx & HANDLE_INDEX_MASK)) as ColeHandle
}

#[inline]
pub fn shm_sync_index(h: ColeHandle) -> Option<usize> {
    let v = h as usize;
    if (v & HANDLE_TAG_MASK) != HANDLE_TAG_SHMSYNC {
        return None;
    }
    let idx = v & HANDLE_INDEX_MASK;
    if idx == 0 || idx >= MAX_SHM_SYNC {
        return None;
    }
    unsafe {
        let t = shm();
        if t.is_null() {
            return None;
        }
        let k = (*t).sync_objs[idx].kind.load(Ordering::Acquire);
        if k == SHM_SYNC_FREE || k == SHM_SYNC_RESERVED {
            None
        } else {
            Some(idx)
        }
    }
}

unsafe fn is_sync_slot_stale(o: &ShmSyncObj) -> bool {
    let cpid = o.creator_pid.load(Ordering::Acquire);
    let opid = o.last_opener_pid.load(Ordering::Acquire);
    cpid > 0 && !is_pid_alive(cpid) && (opid <= 0 || !is_pid_alive(opid))
}

unsafe fn find_or_alloc_sync_obj(
    kind: u32,
    name: &[u8; 128],
    has_name: bool,
) -> Result<(usize, bool), u32> {
    let Some(guard) = ShmLockGuard::acquire() else {
        return Err(ERROR_NOT_ENOUGH_MEMORY);
    };
    let t = guard.table;
    let my_pid = getpid();
    if has_name {
        for i in 1..MAX_SHM_SYNC {
            let o = &mut (*t).sync_objs[i];
            let k = o.kind.load(Ordering::Acquire);
            if k != SHM_SYNC_FREE && k != SHM_SYNC_RESERVED && names_equal_ci(&o.name, name) {
                if is_sync_slot_stale(o) {
                    o.kind.store(SHM_SYNC_FREE, Ordering::Release);
                    o.name.fill(0);
                    continue;
                }
                if k != kind {
                    return Err(ERROR_INVALID_HANDLE);
                }
                o.last_opener_pid.store(my_pid, Ordering::Release);
                o.ref_count.fetch_add(1, Ordering::AcqRel);
                return Ok((i, true));
            }
        }
    }
    for i in 1..MAX_SHM_SYNC {
        let o = &mut (*t).sync_objs[i];
        let k = o.kind.load(Ordering::Acquire);
        if k == SHM_SYNC_FREE || (k != SHM_SYNC_RESERVED && is_sync_slot_stale(o)) {
            o.kind.store(SHM_SYNC_RESERVED, Ordering::Release);
            o.ref_count.store(1, Ordering::Release);
            o.state.store(0, Ordering::Release);
            o.manual_reset.store(0, Ordering::Release);
            o.max_count.store(0, Ordering::Release);
            o.owner_tid.store(0, Ordering::Release);
            o.owner_pid.store(0, Ordering::Release);
            o.recursion.store(0, Ordering::Release);
            o.creator_pid.store(my_pid, Ordering::Release);
            o.last_opener_pid.store(my_pid, Ordering::Release);
            o.seq.store(0, Ordering::Release);
            if has_name {
                o.name = *name;
            } else {
                o.name.fill(0);
            }
            return Ok((i, false));
        }
    }
    Err(ERROR_NOT_ENOUGH_MEMORY)
}

pub unsafe fn create_event_ipc(manual_reset: bool, initial_state: bool, name: *const u8) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    let has_name = normalize_kernel_name_u8(name, &mut nbuf);
    match find_or_alloc_sync_obj(SHM_SYNC_EVENT, &nbuf, has_name) {
        Ok((idx, existed)) => {
            let t = shm();
            let o = &(*t).sync_objs[idx];
            if !existed {
                o.manual_reset.store(if manual_reset { 1 } else { 0 }, Ordering::Release);
                o.state.store(if initial_state { 1 } else { 0 }, Ordering::Release);
                o.kind.store(SHM_SYNC_EVENT, Ordering::Release);
                set_last_error(ERROR_SUCCESS);
            } else {
                set_last_error(ERROR_ALREADY_EXISTS);
            }
            shm_sync_handle(idx)
        }
        Err(e) => {
            set_last_error(e);
            ptr::null_mut()
        }
    }
}

pub unsafe fn open_event_ipc_a(name: *const u8) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    if !normalize_kernel_name_u8(name, &mut nbuf) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    let Some(guard) = ShmLockGuard::acquire() else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let t = guard.table;
    for i in 1..MAX_SHM_SYNC {
        let o = &(*t).sync_objs[i];
        if o.kind.load(Ordering::Acquire) == SHM_SYNC_EVENT
            && !is_sync_slot_stale(o)
            && names_equal_ci(&o.name, &nbuf)
        {
            o.last_opener_pid.store(getpid(), Ordering::Release);
            o.ref_count.fetch_add(1, Ordering::AcqRel);
            set_last_error(ERROR_SUCCESS);
            return shm_sync_handle(i);
        }
    }
    set_last_error(ERROR_FILE_NOT_FOUND);
    ptr::null_mut()
}

pub unsafe fn open_event_ipc_w(name: *const u16) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    if !normalize_kernel_name_u16(name, &mut nbuf) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    open_event_ipc_a(nbuf.as_ptr())
}

pub unsafe fn set_event_ipc(h: ColeHandle) -> Option<i32> {
    let idx = shm_sync_index(h)?;
    let t = shm();
    let o = &(*t).sync_objs[idx];
    if o.kind.load(Ordering::Acquire) != SHM_SYNC_EVENT {
        set_last_error(ERROR_INVALID_HANDLE);
        return Some(0);
    }
    o.state.store(1, Ordering::Release);
    o.seq.fetch_add(1, Ordering::AcqRel);
    if o.manual_reset.load(Ordering::Acquire) != 0 {
        futex_wake_shared(&o.state, i32::MAX);
    } else {
        futex_wake_shared(&o.state, 1);
    }
    wake_all_multi_waiters(t);
    set_last_error(ERROR_SUCCESS);
    Some(1)
}

pub unsafe fn reset_event_ipc(h: ColeHandle) -> Option<i32> {
    let idx = shm_sync_index(h)?;
    let t = shm();
    let o = &(*t).sync_objs[idx];
    if o.kind.load(Ordering::Acquire) != SHM_SYNC_EVENT {
        set_last_error(ERROR_INVALID_HANDLE);
        return Some(0);
    }
    o.state.store(0, Ordering::Release);
    set_last_error(ERROR_SUCCESS);
    Some(1)
}

pub unsafe fn pulse_event_ipc(h: ColeHandle) -> Option<i32> {
    let idx = shm_sync_index(h)?;
    let t = shm();
    let o = &(*t).sync_objs[idx];
    if o.kind.load(Ordering::Acquire) != SHM_SYNC_EVENT {
        set_last_error(ERROR_INVALID_HANDLE);
        return Some(0);
    }
    o.state.store(1, Ordering::Release);
    o.seq.fetch_add(1, Ordering::AcqRel);
    futex_wake_shared(&o.state, i32::MAX);
    wake_all_multi_waiters(t);
    o.state.store(0, Ordering::Release);
    set_last_error(ERROR_SUCCESS);
    Some(1)
}

pub unsafe fn create_mutex_ipc(initial_owner: bool, name: *const u8) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    let has_name = normalize_kernel_name_u8(name, &mut nbuf);
    match find_or_alloc_sync_obj(SHM_SYNC_MUTEX, &nbuf, has_name) {
        Ok((idx, existed)) => {
            let t = shm();
            let o = &(*t).sync_objs[idx];
            if !existed {
                if initial_owner {
                    o.owner_tid.store(gettid(), Ordering::Release);
                    o.owner_pid.store(getpid(), Ordering::Release);
                    o.recursion.store(1, Ordering::Release);
                    o.state.store(1, Ordering::Release);
                }
                o.kind.store(SHM_SYNC_MUTEX, Ordering::Release);
                set_last_error(ERROR_SUCCESS);
            } else {
                set_last_error(ERROR_ALREADY_EXISTS);
            }
            shm_sync_handle(idx)
        }
        Err(e) => {
            set_last_error(e);
            ptr::null_mut()
        }
    }
}

pub unsafe fn open_mutex_ipc_a(name: *const u8) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    if !normalize_kernel_name_u8(name, &mut nbuf) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    let Some(guard) = ShmLockGuard::acquire() else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let t = guard.table;
    for i in 1..MAX_SHM_SYNC {
        let o = &(*t).sync_objs[i];
        if o.kind.load(Ordering::Acquire) == SHM_SYNC_MUTEX
            && !is_sync_slot_stale(o)
            && names_equal_ci(&o.name, &nbuf)
        {
            o.last_opener_pid.store(getpid(), Ordering::Release);
            o.ref_count.fetch_add(1, Ordering::AcqRel);
            set_last_error(ERROR_SUCCESS);
            return shm_sync_handle(i);
        }
    }
    set_last_error(ERROR_FILE_NOT_FOUND);
    ptr::null_mut()
}

pub unsafe fn release_mutex_ipc(h: ColeHandle) -> Option<i32> {
    let idx = shm_sync_index(h)?;
    let t = shm();
    let o = &(*t).sync_objs[idx];
    if o.kind.load(Ordering::Acquire) != SHM_SYNC_MUTEX {
        set_last_error(ERROR_INVALID_HANDLE);
        return Some(0);
    }
    let my_tid = gettid();
    if o.owner_tid.load(Ordering::Acquire) != my_tid {
        set_last_error(ERROR_NOT_OWNER);
        return Some(0);
    }
    let rec = o.recursion.fetch_sub(1, Ordering::AcqRel) - 1;
    if rec <= 0 {
        o.recursion.store(0, Ordering::Release);
        o.owner_pid.store(0, Ordering::Release);
        o.state.store(0, Ordering::Release);
        o.owner_tid.store(0, Ordering::Release);
        futex_wake_shared(&o.owner_tid, 1);
        wake_all_multi_waiters(t);
    }
    set_last_error(ERROR_SUCCESS);
    Some(1)
}

pub unsafe fn create_semaphore_ipc(initial: i32, max: i32, name: *const u8) -> ColeHandle {
    if initial < 0 || max <= 0 || initial > max {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    let mut nbuf = [0u8; 128];
    let has_name = normalize_kernel_name_u8(name, &mut nbuf);
    match find_or_alloc_sync_obj(SHM_SYNC_SEM, &nbuf, has_name) {
        Ok((idx, existed)) => {
            let t = shm();
            let o = &(*t).sync_objs[idx];
            if !existed {
                o.state.store(initial, Ordering::Release);
                o.max_count.store(max, Ordering::Release);
                o.kind.store(SHM_SYNC_SEM, Ordering::Release);
                set_last_error(ERROR_SUCCESS);
            } else {
                set_last_error(ERROR_ALREADY_EXISTS);
            }
            shm_sync_handle(idx)
        }
        Err(e) => {
            set_last_error(e);
            ptr::null_mut()
        }
    }
}

pub unsafe fn open_semaphore_ipc_a(name: *const u8) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    if !normalize_kernel_name_u8(name, &mut nbuf) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    let Some(guard) = ShmLockGuard::acquire() else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let t = guard.table;
    for i in 1..MAX_SHM_SYNC {
        let o = &(*t).sync_objs[i];
        if o.kind.load(Ordering::Acquire) == SHM_SYNC_SEM
            && !is_sync_slot_stale(o)
            && names_equal_ci(&o.name, &nbuf)
        {
            o.last_opener_pid.store(getpid(), Ordering::Release);
            o.ref_count.fetch_add(1, Ordering::AcqRel);
            set_last_error(ERROR_SUCCESS);
            return shm_sync_handle(i);
        }
    }
    set_last_error(ERROR_FILE_NOT_FOUND);
    ptr::null_mut()
}

pub unsafe fn open_semaphore_ipc_w(name: *const u16) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    if !normalize_kernel_name_u16(name, &mut nbuf) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    open_semaphore_ipc_a(nbuf.as_ptr())
}

pub unsafe fn release_semaphore_ipc(h: ColeHandle, release: i32, prev: *mut i32) -> Option<i32> {
    let idx = shm_sync_index(h)?;
    if release <= 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return Some(0);
    }
    let t = shm();
    let o = &(*t).sync_objs[idx];
    if o.kind.load(Ordering::Acquire) != SHM_SYNC_SEM {
        set_last_error(ERROR_INVALID_HANDLE);
        return Some(0);
    }
    let max = o.max_count.load(Ordering::Acquire).max(1);
    loop {
        let cur = o.state.load(Ordering::Acquire);
        if cur.saturating_add(release) > max {
            set_last_error(ERROR_TOO_MANY_POSTS);
            return Some(0);
        }
        if o.state
            .compare_exchange_weak(cur, cur + release, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            if !prev.is_null() {
                *prev = cur;
            }
            futex_wake_shared(&o.state, release);
            wake_all_multi_waiters(t);
            set_last_error(ERROR_SUCCESS);
            return Some(1);
        }
    }
}

pub unsafe fn try_acquire_shm_sync(idx: usize) -> Option<u32> {
    let t = shm();
    if t.is_null() || idx == 0 || idx >= MAX_SHM_SYNC {
        return None;
    }
    let o = &(*t).sync_objs[idx];
    match o.kind.load(Ordering::Acquire) {
        SHM_SYNC_EVENT => {
            if o.manual_reset.load(Ordering::Acquire) != 0 {
                if o.state.load(Ordering::Acquire) != 0 {
                    return Some(WAIT_OBJECT_0);
                }
            } else if o
                .state
                .compare_exchange(1, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(WAIT_OBJECT_0);
            }
            None
        }
        SHM_SYNC_MUTEX => {
            let my_tid = gettid();
            let my_pid = getpid();
            let cur = o.owner_tid.load(Ordering::Acquire);
            if cur == 0 {
                if o.owner_tid
                    .compare_exchange(0, my_tid, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    o.owner_pid.store(my_pid, Ordering::Release);
                    o.recursion.store(1, Ordering::Release);
                    o.state.store(1, Ordering::Release);
                    return Some(WAIT_OBJECT_0);
                }
            } else if cur == my_tid {
                o.recursion.fetch_add(1, Ordering::AcqRel);
                return Some(WAIT_OBJECT_0);
            } else {
                let opid = o.owner_pid.load(Ordering::Acquire);
                if opid > 0 && opid != my_pid && kill(opid, 0) != 0 {
                    if o.owner_tid
                        .compare_exchange(cur, my_tid, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                    {
                        o.owner_pid.store(my_pid, Ordering::Release);
                        o.recursion.store(1, Ordering::Release);
                        o.state.store(1, Ordering::Release);
                        return Some(WAIT_ABANDONED_0);
                    }
                }
            }
            None
        }
        SHM_SYNC_SEM => {
            loop {
                let c = o.state.load(Ordering::Acquire);
                if c <= 0 {
                    return None;
                }
                if o.state
                    .compare_exchange_weak(c, c - 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Some(WAIT_OBJECT_0);
                }
            }
        }
        _ => None,
    }
}

