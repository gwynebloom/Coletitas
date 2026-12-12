//!    mediante un hilo agente ligero en cada proceso Coletitas y traducción automática de ASLR.
//!    `CreateRemoteThreadEx`, `ResumeThread`, `SuspendThread`, `GetThreadContext`, `SetThreadContext`)
//!    `VirtualQueryEx`, `ReadProcessMemory`, `WriteProcessMemory`, `CreateRemoteThread`,
//!    operaciones de memoria/hilos remotos (`VirtualAllocEx`, `VirtualFreeEx`, `VirtualProtectEx`,
//!    `GetExitCodeProcess`, `WaitForSingleObject`), soporte nativo de `CREATE_SUSPENDED`, y
//! 4. Gestión real de múltiples procesos (`CreateProcessW/A`, `OpenProcess`, `TerminateProcess`,
//!    file mappings, procesos, hilos y archivos/pipes (`/proc/<pid>/fd/<fd>`).
//!    o duplicados con `DuplicateHandle` entre procesos) para eventos, mutex, semáforos,
//! 3. Herencia de handles por valor (pasados por línea de comandos como `--attach <pid> <handle>`
//!    respaldados por archivos en `/dev/shm/coletitas_fmap_<id>` o archivos reales en disco.
//! 2. File mappings compartidos (`CreateFileMappingW/A`, `OpenFileMappingW/A`, `MapViewOfFile*`)
//!    (`FUTEX_WAIT` / `FUTEX_WAKE` sin `FUTEX_PRIVATE_FLAG`).
//!    en memoria compartida (`/dev/shm/coletitas_ipc_v2`), sincronizados con `futex` real
//! 1. Objetos de sincronización inter-proceso (`Event`, `Mutex`, `Semaphore`) con y sin nombre
//! Implementa:
//!
//! Subsistema IPC multiproceso de Coletitas sobre `/dev/shm` + `futex` compartido.

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use crate::k32_ntdll::ContextX64;
use cole_sys::types::{ColeHandle, ColeMemoryBasicInformation, ColePtr, is_valid_user_ptr, set_last_error};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};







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
        cole_sys::syscall::raw::syscall6(SYS_FUTEX as usize, addr as usize, FUTEX_WAIT as usize, expected as usize, 0, 0, 0) as i32
    } else {
        let ts = Timespec {
            tv_sec: (timeout_ms / 1000) as i64,
            tv_nsec: ((timeout_ms % 1000) as i64) * 1_000_000,
        };
        cole_sys::syscall::raw::syscall6(
            SYS_FUTEX as usize,
            addr as usize,
            FUTEX_WAIT as usize,
            expected as usize,
            &ts as *const Timespec as usize,
            0,
            0,
        ) as i32
    }
}

#[inline]
pub unsafe fn futex_wake_shared(addr: *const AtomicI32, count: i32) {
    let _ = cole_sys::syscall::raw::syscall6(SYS_FUTEX as usize, addr as usize, FUTEX_WAKE as usize, count as usize, 0, 0, 0);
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

pub unsafe fn wait_shm_sync_single(idx: usize, ms: u32) -> u32 {
    let t = shm();
    if t.is_null() || idx == 0 || idx >= MAX_SHM_SYNC {
        set_last_error(ERROR_INVALID_HANDLE);
        return WAIT_FAILED;
    }
    let start = monotonic_ms();
    let o = &(*t).sync_objs[idx];
    loop {
        if let Some(res) = try_acquire_shm_sync(idx) {
            return res;
        }
        if ms == 0 {
            return WAIT_TIMEOUT;
        }
        let rem = if ms == INFINITE {
            50u32
        } else {
            let elapsed = monotonic_ms().saturating_sub(start) as u32;
            if elapsed >= ms {
                return WAIT_TIMEOUT;
            }
            (ms - elapsed).min(50)
        };
        match o.kind.load(Ordering::Acquire) {
            SHM_SYNC_EVENT | SHM_SYNC_SEM => {
                let _ = futex_wait_shared(&o.state, 0, rem);
            }
            SHM_SYNC_MUTEX => {
                let cur = o.owner_tid.load(Ordering::Acquire);
                if cur != 0 {
                    let _ = futex_wait_shared(&o.owner_tid, cur, rem);
                }
            }
            _ => return WAIT_FAILED,
        }
    }
}

// ===========================================================================
// 2. File Mappings Compartidos en `/dev/shm` (`0x4800_0000 | slot`)
// ===========================================================================

#[inline]
pub fn shm_fmap_handle(idx: usize) -> ColeHandle {
    (HANDLE_TAG_FMAP | (idx & HANDLE_INDEX_MASK)) as ColeHandle
}

#[inline]
pub fn shm_fmap_index(h: ColeHandle) -> Option<usize> {
    let v = h as usize;
    if (v & HANDLE_TAG_MASK) != HANDLE_TAG_FMAP {
        return None;
    }
    let idx = v & HANDLE_INDEX_MASK;
    if idx == 0 || idx >= MAX_SHM_FMAPS {
        return None;
    }
    unsafe {
        let t = shm();
        if t.is_null() {
            return None;
        }
        if (*t).file_maps[idx].kind.load(Ordering::Acquire) == SHM_FMAP_USED {
            Some(idx)
        } else {
            None
        }
    }
}

fn format_shm_fmap_path(idx: usize, use_tmp: bool, out: &mut [u8; 512]) {
    out.fill(0);
    let prefix: &[u8] = if use_tmp {
        b"/tmp/coletitas_fmap_"
    } else {
        b"/dev/shm/coletitas_fmap_"
    };
    out[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut v = idx;
    let mut digs = [0u8; 16];
    let mut d = 0usize;
    loop {
        digs[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while d > 0 {
        d -= 1;
        out[pos] = digs[d];
        pos += 1;
    }
    out[pos] = 0;
}

fn format_proc_fd_path(pid: i32, fd: i32, out: &mut [u8; 64]) {
    out.fill(0);
    let pfx = b"/proc/";
    out[..pfx.len()].copy_from_slice(pfx);
    let mut pos = pfx.len();
    let write_num = |mut n: u32, dst: &mut [u8], mut p: usize| -> usize {
        let mut digs = [0u8; 16];
        let mut d = 0usize;
        loop {
            digs[d] = b'0' + (n % 10) as u8;
            d += 1;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        while d > 0 {
            d -= 1;
            dst[p] = digs[d];
            p += 1;
        }
        p
    };
    pos = write_num(pid.max(0) as u32, out, pos);
    let mid = b"/fd/";
    out[pos..pos + mid.len()].copy_from_slice(mid);
    pos += mid.len();
    pos = write_num(fd.max(0) as u32, out, pos);
    out[pos] = 0;
}

unsafe fn is_fmap_slot_stale(m: &ShmFileMap) -> bool {
    let cpid = m.creator_pid.load(Ordering::Acquire);
    let opid = m.last_opener_pid.load(Ordering::Acquire);
    cpid > 0 && !is_pid_alive(cpid) && (opid <= 0 || !is_pid_alive(opid))
}

pub unsafe fn create_file_mapping_ipc(
    file: ColeHandle,
    protect: u32,
    max_high: u32,
    max_low: u32,
    name: *const u16,
) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    let has_name = normalize_kernel_name_u16(name, &mut nbuf);
    let Some(guard) = ShmLockGuard::acquire() else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let t = guard.table;
    let my_pid = getpid();
    if has_name {
        for i in 1..MAX_SHM_FMAPS {
            let m = &mut (*t).file_maps[i];
            if m.kind.load(Ordering::Acquire) == SHM_FMAP_USED && names_equal_ci(&m.name, &nbuf) {
                if is_fmap_slot_stale(m) {
                    m.kind.store(SHM_FMAP_FREE, Ordering::Release);
                    m.name.fill(0);
                    continue;
                }
                m.last_opener_pid.store(my_pid, Ordering::Release);
                m.ref_count.fetch_add(1, Ordering::AcqRel);
                set_last_error(ERROR_ALREADY_EXISTS);
                return shm_fmap_handle(i);
            }
        }
    }

    let page = protect & 0xFF;
    let writable = page & (0x04 | 0x08 | 0x40 | 0x80) != 0;
    let executable = page & (0x10 | 0x20 | 0x40 | 0x80) != 0;
    let mut size = ((max_high as u64) << 32) | (max_low as u64);
    let anon = file.is_null() || (file as isize) == -1;

    let mut slot_idx = 0usize;
    for i in 1..MAX_SHM_FMAPS {
        let m = &mut (*t).file_maps[i];
        let k = m.kind.load(Ordering::Acquire);
        if k == SHM_FMAP_FREE || (k == SHM_FMAP_USED && is_fmap_slot_stale(m)) {
            m.kind.store(SHM_FMAP_RESERVED, Ordering::Release);
            slot_idx = i;
            break;
        }
    }
    if slot_idx == 0 {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    }

    let m = &mut (*t).file_maps[slot_idx];
    m.backing_path.fill(0);
    if has_name {
        m.name = nbuf;
    } else {
        m.name.fill(0);
    }

    if anon {
        if size == 0 {
            m.kind.store(SHM_FMAP_FREE, Ordering::Release);
            set_last_error(ERROR_INVALID_PARAMETER);
            return ptr::null_mut();
        }
        format_shm_fmap_path(slot_idx, false, &mut m.backing_path);
        let mut fd = open(
            m.backing_path.as_ptr(),
            O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC,
            0o666,
        );
        if fd < 0 {
            format_shm_fmap_path(slot_idx, true, &mut m.backing_path);
            fd = open(
                m.backing_path.as_ptr(),
                O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC,
                0o666,
            );
        }
        if fd < 0 || ftruncate(fd, size as i64) != 0 {
            if fd >= 0 {
                let _ = close(fd);
            }
            m.kind.store(SHM_FMAP_FREE, Ordering::Release);
            set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return ptr::null_mut();
        }
        let _ = close(fd);
        m.is_shm_backing.store(1, Ordering::Release);
        m.creator_pid.store(my_pid, Ordering::Release);
        m.last_opener_pid.store(my_pid, Ordering::Release);
        m.creator_fd.store(-1, Ordering::Release);
    } else {
        let Some(src_fd) = crate::cole_fs::handle_fd(file) else {
            m.kind.store(SHM_FMAP_FREE, Ordering::Release);
            set_last_error(ERROR_INVALID_HANDLE);
            return ptr::null_mut();
        };
        let mut st = [0u8; 144];
        if fstat(src_fd, st.as_mut_ptr()) != 0 {
            m.kind.store(SHM_FMAP_FREE, Ordering::Release);
            set_last_error(ERROR_INVALID_HANDLE);
            return ptr::null_mut();
        }
        let file_size = *(st.as_ptr().add(48) as *const i64) as u64;
        if size == 0 {
            if file_size == 0 {
                m.kind.store(SHM_FMAP_FREE, Ordering::Release);
                set_last_error(1006 /* ERROR_FILE_INVALID */);
                return ptr::null_mut();
            }
            size = file_size;
        } else if size > file_size {
            if !writable || ftruncate(src_fd, size as i64) != 0 {
                m.kind.store(SHM_FMAP_FREE, Ordering::Release);
                set_last_error(ERROR_INVALID_PARAMETER);
                return ptr::null_mut();
            }
        }
        let mut proc_link = [0u8; 64];
        format_proc_fd_path(my_pid, src_fd, &mut proc_link);
        let rl = readlink(proc_link.as_ptr(), m.backing_path.as_mut_ptr(), 510);
        if rl > 0 {
            m.backing_path[rl as usize] = 0;
        }
        m.is_shm_backing.store(0, Ordering::Release);
        m.creator_pid.store(my_pid, Ordering::Release);
        m.last_opener_pid.store(my_pid, Ordering::Release);
        m.creator_fd.store(src_fd, Ordering::Release);
    }

    let prot = PROT_READ
        | if writable { PROT_WRITE } else { 0 }
        | if executable { PROT_EXEC } else { 0 };
    m.size.store(size, Ordering::Release);
    m.map_prot.store(prot, Ordering::Release);
    m.ref_count.store(1, Ordering::Release);
    m.kind.store(SHM_FMAP_USED, Ordering::Release);
    set_last_error(ERROR_SUCCESS);
    shm_fmap_handle(slot_idx)
}

pub unsafe fn open_file_mapping_ipc(name: *const u16) -> ColeHandle {
    let mut nbuf = [0u8; 128];
    if !normalize_kernel_name_u16(name, &mut nbuf) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    let Some(guard) = ShmLockGuard::acquire() else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    };
    let t = guard.table;
    for i in 1..MAX_SHM_FMAPS {
        let m = &(*t).file_maps[i];
        if m.kind.load(Ordering::Acquire) == SHM_FMAP_USED
            && !is_fmap_slot_stale(m)
            && names_equal_ci(&m.name, &nbuf)
        {
            m.last_opener_pid.store(getpid(), Ordering::Release);
            m.ref_count.fetch_add(1, Ordering::AcqRel);
            set_last_error(ERROR_SUCCESS);
            return shm_fmap_handle(i);
        }
    }
    set_last_error(ERROR_FILE_NOT_FOUND);
    ptr::null_mut()
}

pub unsafe fn map_view_of_file_ipc(
    mapping: ColeHandle,
    access: u32,
    off_high: u32,
    off_low: u32,
    n: usize,
    base_addr: *mut c_void,
) -> Option<*mut c_void> {
    let idx = shm_fmap_index(mapping)?;
    let t = shm();
    let m = &(*t).file_maps[idx];

    const FILE_MAP_WRITE: u32 = 0x0002;
    const FILE_MAP_COPY: u32 = 0x0001;
    const FILE_MAP_EXECUTE: u32 = 0x0020;

    let off = ((off_high as u64) << 32) | (off_low as u64);
    let total = m.size.load(Ordering::Acquire);
    if off % 4096 != 0 {
        set_last_error(ERROR_MAPPED_ALIGNMENT);
        return Some(ptr::null_mut());
    }
    if off >= total {
        set_last_error(ERROR_INVALID_PARAMETER);
        return Some(ptr::null_mut());
    }
    let len = if n == 0 { total - off } else { n as u64 };
    if off + len > total {
        set_last_error(ERROR_INVALID_PARAMETER);
        return Some(ptr::null_mut());
    }

    let map_prot = m.map_prot.load(Ordering::Acquire);
    let want_write = (access & (FILE_MAP_WRITE | FILE_MAP_COPY)) != 0;
    let want_exec = (access & FILE_MAP_EXECUTE) != 0;
    if (want_write && (map_prot & PROT_WRITE) == 0 && (access & FILE_MAP_COPY) == 0)
        || (want_exec && (map_prot & PROT_EXEC) == 0)
    {
        set_last_error(ERROR_ACCESS_DENIED);
        return Some(ptr::null_mut());
    }
    let mut prot = PROT_READ;
    if want_write {
        prot |= PROT_WRITE;
    }
    if want_exec {
        prot |= PROT_EXEC;
    }
    let flags = if (access & FILE_MAP_COPY) != 0 && (access & FILE_MAP_WRITE) == 0 {
        MAP_PRIVATE
    } else {
        MAP_SHARED
    };
    let open_flags = if want_write && flags == MAP_SHARED {
        O_RDWR | O_CLOEXEC
    } else {
        O_RDONLY | O_CLOEXEC
    };

    let mut fd = -1i32;
    if m.backing_path[0] != 0 {
        fd = open(m.backing_path.as_ptr(), open_flags, 0);
        if fd < 0 && open_flags != (O_RDONLY | O_CLOEXEC) {
            fd = open(m.backing_path.as_ptr(), O_RDONLY | O_CLOEXEC, 0);
        }
    }
    if fd < 0 && m.creator_pid.load(Ordering::Acquire) > 0 && m.creator_fd.load(Ordering::Acquire) >= 0 {
        let mut ppath = [0u8; 64];
        format_proc_fd_path(
            m.creator_pid.load(Ordering::Acquire),
            m.creator_fd.load(Ordering::Acquire),
            &mut ppath,
        );
        fd = open(ppath.as_ptr(), open_flags, 0);
    }
    if fd < 0 {
        set_last_error(ERROR_FILE_NOT_FOUND);
        return Some(ptr::null_mut());
    }
    let addr = mmap(base_addr, len as usize, prot, flags, fd, off as i64);
    let _ = close(fd);
    if addr as usize == MAP_FAILED || addr.is_null() {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return Some(ptr::null_mut());
    }
    crate::cole_fs::register_mapped_view(addr as usize, len as usize);
    set_last_error(ERROR_SUCCESS);
    Some(addr)
}

// ===========================================================================
// 3. Herencia de Handles de Archivos / Pipes por Valor (`0x4000_0000 | slot`)
// ===========================================================================

pub unsafe fn alloc_shared_fs_slot_index() -> Option<usize> {
    let t = shm();
    if t.is_null() {
        return None;
    }
    for _ in 0..MAX_SHM_FDS {
        let raw = (*t).next_fs_slot.fetch_add(1, Ordering::Relaxed) as usize;
        let idx = 1 + (raw % (MAX_SHM_FDS - 1));
        let opid = (*t).fd_slots[idx].owner_pid.load(Ordering::Acquire);
        if opid == 0 || !is_pid_alive(opid) {
            return Some(idx);
        }
    }
    None
}

pub unsafe fn register_shared_fd(slot: usize, fd: i32) {
    let t = shm();
    if !t.is_null() && slot > 0 && slot < MAX_SHM_FDS {
        (*t).fd_slots[slot].owner_pid.store(getpid(), Ordering::Release);
        (*t).fd_slots[slot].owner_fd.store(fd, Ordering::Release);
    }
}

pub unsafe fn unregister_shared_fd(slot: usize) {
    let t = shm();
    if !t.is_null() && slot > 0 && slot < MAX_SHM_FDS {
        if (*t).fd_slots[slot].owner_pid.load(Ordering::Acquire) == getpid() {
            (*t).fd_slots[slot].owner_pid.store(0, Ordering::Release);
            (*t).fd_slots[slot].owner_fd.store(-1, Ordering::Release);
        }
    }
}

pub unsafe fn resolve_inherited_fd(slot: usize) -> Option<i32> {
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_FDS {
        return None;
    }
    let owner_pid = (*t).fd_slots[slot].owner_pid.load(Ordering::Acquire);
    let owner_fd = (*t).fd_slots[slot].owner_fd.load(Ordering::Acquire);
    if owner_pid <= 0 || owner_fd < 0 {
        return None;
    }
    if owner_pid == getpid() {
        return Some(owner_fd);
    }
    let mut ppath = [0u8; 64];
    format_proc_fd_path(owner_pid, owner_fd, &mut ppath);
    let mut fd = open(ppath.as_ptr(), O_RDWR | O_CLOEXEC, 0);
    if fd < 0 {
        fd = open(ppath.as_ptr(), O_RDONLY | O_CLOEXEC, 0);
    }
    if fd < 0 {
        fd = open(ppath.as_ptr(), O_WRONLY | O_CLOEXEC, 0);
    }
    if fd >= 0 {
        Some(fd)
    } else if fcntl(owner_fd, F_GETFD, 0) >= 0 {
        Some(owner_fd)
    } else {
        None
    }
}

// ===========================================================================
// 4. Gestión de Procesos, Hilo Agente Remoto e Inyección (`CreateProcessW`, `VirtualAllocEx`, `CreateRemoteThread`)
// ===========================================================================

#[inline]
pub fn proc_handle(slot: usize) -> ColeHandle {
    (HANDLE_TAG_PROC | (slot & HANDLE_INDEX_MASK)) as ColeHandle
}

#[inline]
pub fn mthread_handle(slot: usize) -> ColeHandle {
    (HANDLE_TAG_MTHREAD | (slot & HANDLE_INDEX_MASK)) as ColeHandle
}

#[inline]
pub fn rthread_handle(slot: usize) -> ColeHandle {
    (HANDLE_TAG_RTHREAD | (slot & HANDLE_INDEX_MASK)) as ColeHandle
}

unsafe fn detect_self_ld_so_bounds() -> (u64, u64) {
    let mut info = DlInfo {
        dli_fname: ptr::null(),
        dli_fbase: ptr::null_mut(),
        dli_sname: ptr::null(),
        dli_saddr: ptr::null_mut(),
    };
    if dladdr(init_process_ipc as *const c_void, &mut info) != 0 && !info.dli_fbase.is_null() {
        let base = info.dli_fbase as u64;
        return (base, base + 0x0080_0000);
    }
    (0, 0)
}

unsafe fn find_or_alloc_proc_slot_for_pid(pid: i32) -> Option<usize> {
    let guard = ShmLockGuard::acquire()?;
    let t = guard.table;
    if pid > 0 {
        for i in 1..MAX_SHM_PROCS {
            let p = &(*t).procs[i];
            if p.used.load(Ordering::Acquire) != 0 && p.pid.load(Ordering::Acquire) == pid {
                return Some(i);
            }
        }
    }
    for i in 1..MAX_SHM_PROCS {
        let p = &mut (*t).procs[i];
        let used = p.used.load(Ordering::Acquire);
        let old_pid = p.pid.load(Ordering::Acquire);
        if used == 0 || (old_pid > 0 && !is_pid_alive(old_pid)) {
            memset(p as *mut ShmProcSlot as *mut c_void, 0, core::mem::size_of::<ShmProcSlot>());
            p.used.store(1, Ordering::Release);
            p.pid.store(pid, Ordering::Release);
            return Some(i);
        }
    }
    None
}

pub unsafe fn current_proc_slot() -> usize {
    let s = MY_PROC_SLOT.load(Ordering::Acquire);
    if s != 0 {
        return s;
    }
    init_process_ipc();
    MY_PROC_SLOT.load(Ordering::Acquire)
}

pub unsafe fn resolve_proc_slot_from_handle(h: ColeHandle) -> Option<(usize, i32, bool)> {
    let hv = h as isize;
    if hv == -1 || h as usize == crate::k32_ntdll::gnu_k32_get_current_process() as usize {
        let s = current_proc_slot();
        return Some((s, getpid(), true));
    }
    let v = h as usize;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if (v & HANDLE_TAG_MASK) == HANDLE_TAG_PROC {
        let slot = v & HANDLE_INDEX_MASK;
        if slot > 0 && slot < MAX_SHM_PROCS && (*t).procs[slot].used.load(Ordering::Acquire) != 0 {
            let pid = (*t).procs[slot].pid.load(Ordering::Acquire);
            return Some((slot, pid, pid == getpid()));
        }
    }
    if (v & 0xFFFF_0000) == 0x7FFF_0000 {
        let pid = (v & 0xFFFF) as i32;
        if let Some(slot) = find_or_alloc_proc_slot_for_pid(pid) {
            return Some((slot, pid, pid == getpid()));
        }
        return Some((0, pid, pid == getpid()));
    }
    None
}

unsafe extern "C" fn remote_thread_trampoline(arg: *mut c_void) -> *mut c_void {
    crate::cole_sync::setup_child_thread_teb();
    let rslot = arg as usize;
    let t = shm();
    if t.is_null() || rslot == 0 || rslot >= MAX_SHM_RTHREADS {
        return ptr::null_mut();
    }
    let rt = &(*t).rthreads[rslot];
    rt.linux_tid.store(gettid(), Ordering::Release);
    loop {
        let sc = rt.suspend_count.load(Ordering::Acquire);
        if sc <= 0 {
            break;
        }
        let _ = futex_wait_shared(&rt.suspend_count, sc, 100);
    }
    let start_va = rt.start_addr.load(Ordering::Acquire) as usize;
    let param_va = rt.param.load(Ordering::Acquire) as *mut c_void;
    let mut exit_code = 0u32;
    if is_valid_user_ptr(start_va) {
        let func: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> usize) = core::mem::transmute(start_va);
        let rax = func(param_va);
        exit_code = if rax != 0 && (rax as u32) == 0 {
            (((rax as u64) >> 32) as u32).max(1)
        } else {
            rax as u32
        };
    }
    rt.exit_code.store(exit_code, Ordering::Release);
    rt.state.store(1, Ordering::Release);
    futex_wake_shared(&rt.state, i32::MAX);
    wake_all_multi_waiters(t);
    ptr::null_mut()
}

unsafe extern "C" fn cole_ipc_agent_thread(_arg: *mut c_void) -> *mut c_void {
    crate::cole_sync::setup_child_thread_teb();
    let slot = MY_PROC_SLOT.load(Ordering::Acquire);
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_PROCS {
        return ptr::null_mut();
    }
    let p = &mut (*t).procs[slot];
    loop {
        let st = p.rpc_state.load(Ordering::Acquire);
        if st != 1 {
            let _ = futex_wait_shared(&p.rpc_state, st, 250);
            continue;
        }
        let cmd = p.rpc_cmd.load(Ordering::Acquire);
        let a0 = p.rpc_arg0.load(Ordering::Acquire);
        let a1 = p.rpc_arg1.load(Ordering::Acquire);
        let a2 = p.rpc_arg2.load(Ordering::Acquire);
        let a3 = p.rpc_arg3.load(Ordering::Acquire);
        p.rpc_err.store(0, Ordering::Release);
        p.rpc_ret0.store(0, Ordering::Release);
        p.rpc_ret1.store(0, Ordering::Release);

        match cmd {
            CMD_VIRTUAL_ALLOC => {
                let res = crate::k32_ntdll::gnu_k32_virtual_alloc(
                    a0 as *mut c_void,
                    a1 as usize,
                    a2 as u32,
                    a3 as u32,
                );
                p.rpc_ret0.store(res as u64, Ordering::Release);
                if res.is_null() {
                    p.rpc_err.store(ERROR_NOT_ENOUGH_MEMORY, Ordering::Release);
                }
            }
            CMD_VIRTUAL_FREE => {
                let ok = crate::k32_ntdll::gnu_k32_virtual_free(a0 as *mut c_void, a1 as usize, a2 as u32);
                p.rpc_ret0.store(ok as u64, Ordering::Release);
            }
            CMD_VIRTUAL_PROTECT => {
                let mut old_prot = 0u32;
                let ok = crate::k32_ntdll::gnu_k32_virtual_protect(
                    a0 as ColePtr,
                    a1 as usize,
                    a2 as u32,
                    &mut old_prot,
                );
                p.rpc_ret0.store(ok as u64, Ordering::Release);
                p.rpc_ret1.store(old_prot as u64, Ordering::Release);
            }
            CMD_VIRTUAL_QUERY => {
                let mut mbi = core::mem::zeroed::<ColeMemoryBasicInformation>();
                let n = crate::k32_ntdll::gnu_k32_virtual_query(
                    a0 as ColePtr,
                    &mut mbi,
                    core::mem::size_of::<ColeMemoryBasicInformation>(),
                );
                if n > 0 {
                    memcpy(
                        p.rpc_data.as_mut_ptr() as *mut c_void,
                        &mbi as *const ColeMemoryBasicInformation as *const c_void,
                        core::mem::size_of::<ColeMemoryBasicInformation>(),
                    );
                }
                p.rpc_ret0.store(n as u64, Ordering::Release);
            }
            CMD_READ_MEM => {
                let addr = a0 as usize;
                let len = (a1 as usize).min(MAILBOX_DATA_SIZE);
                if is_valid_user_ptr(addr) && len > 0 {
                    memcpy(p.rpc_data.as_mut_ptr() as *mut c_void, addr as *const c_void, len);
                    p.rpc_ret0.store(len as u64, Ordering::Release);
                } else {
                    p.rpc_err.store(ERROR_PARTIAL_COPY, Ordering::Release);
                }
            }
            CMD_WRITE_MEM => {
                let addr = a0 as usize;
                let len = (a1 as usize).min(MAILBOX_DATA_SIZE);
                if is_valid_user_ptr(addr) && len > 0 {
                    let page_start = addr & !0xFFFusize;
                    let page_end = (addr + len + 0xFFF) & !0xFFFusize;
                    let _ = mprotect(
                        page_start as *mut c_void,
                        page_end - page_start,
                        PROT_READ | PROT_WRITE | PROT_EXEC,
                    );
                    memcpy(addr as *mut c_void, p.rpc_data.as_ptr() as *const c_void, len);
                    core::arch::asm!("mfence", options(nostack, preserves_flags));
                    p.rpc_ret0.store(len as u64, Ordering::Release);
                } else {
                    p.rpc_err.store(ERROR_ACCESS_DENIED, Ordering::Release);
                }
            }
            CMD_CREATE_REMOTE_THREAD => {
                let rslot = a2 as usize;
                let flags = a3 as u32;
                if rslot > 0 && rslot < MAX_SHM_RTHREADS {
                    let rt = &(*t).rthreads[rslot];
                    rt.start_addr.store(a0, Ordering::Release);
                    rt.param.store(a1, Ordering::Release);
                    rt.state.store(0, Ordering::Release);
                    rt.exit_code.store(STILL_ACTIVE, Ordering::Release);
                    rt.suspend_count
                        .store(if (flags & CREATE_SUSPENDED) != 0 { 1 } else { 0 }, Ordering::Release);
                    let mut pt = 0usize;
                    if pthread_create(&mut pt, ptr::null(), remote_thread_trampoline, rslot as *mut c_void) == 0 {
                        let _ = pthread_detach(pt);
                        for _ in 0..2000 {
                            if rt.linux_tid.load(Ordering::Acquire) != 0 {
                                break;
                            }
                            sched_yield();
                        }
                        let tid = rt.linux_tid.load(Ordering::Acquire).max(pt as i32);
                        p.rpc_ret0.store(rslot as u64, Ordering::Release);
                        p.rpc_ret1.store(tid as u32 as u64, Ordering::Release);
                    } else {
                        rt.used.store(0, Ordering::Release);
                        p.rpc_err.store(ERROR_NOT_ENOUGH_MEMORY, Ordering::Release);
                    }
                }
            }
            _ => {}
        }

        p.rpc_state.store(2, Ordering::Release);
        futex_wake_shared(&p.rpc_state, i32::MAX);
    }
}

pub unsafe fn init_process_ipc() {
    if MY_PROC_SLOT.load(Ordering::Acquire) != 0 {
        return;
    }
    let t = shm();
    if t.is_null() {
        return;
    }
    let my_pid = getpid();
    let mut slot = 0usize;

    let env_slot = getenv(b"COLE_PROC_SLOT\0".as_ptr());
    if !env_slot.is_null() && *env_slot != 0 {
        let mut v = 0usize;
        let mut k = 0usize;
        while *env_slot.add(k) >= b'0' && *env_slot.add(k) <= b'9' {
            v = v * 10 + (*env_slot.add(k) - b'0') as usize;
            k += 1;
        }
        if v > 0 && v < MAX_SHM_PROCS && (*t).procs[v].pid.load(Ordering::Acquire) == my_pid {
            slot = v;
        }
    }

    if slot == 0 {
        if let Some(guard) = ShmLockGuard::acquire() {
            let tbl = guard.table;
            let mut any_other_alive = false;
            for i in 1..MAX_SHM_PROCS {
                let p = &(*tbl).procs[i];
                if p.used.load(Ordering::Acquire) != 0 {
                    let opid = p.pid.load(Ordering::Acquire);
                    if opid > 0 && opid != my_pid && kill(opid, 0) == 0 {
                        any_other_alive = true;
                        break;
                    }
                }
            }
            if !any_other_alive {
                for i in 1..MAX_SHM_SYNC {
                    (*tbl).sync_objs[i].kind.store(SHM_SYNC_FREE, Ordering::Release);
                    (*tbl).sync_objs[i].name.fill(0);
                }
                for i in 1..MAX_SHM_FMAPS {
                    (*tbl).file_maps[i].kind.store(SHM_FMAP_FREE, Ordering::Release);
                    (*tbl).file_maps[i].name.fill(0);
                }
                for i in 1..MAX_SHM_FDS {
                    (*tbl).fd_slots[i].owner_pid.store(0, Ordering::Release);
                }
                for i in 1..MAX_SHM_RTHREADS {
                    (*tbl).rthreads[i].used.store(0, Ordering::Release);
                }
                for i in 1..MAX_SHM_PROCS {
                    (*tbl).procs[i].used.store(0, Ordering::Release);
                }
            }
        }
        if let Some(s) = find_or_alloc_proc_slot_for_pid(my_pid) {
            slot = s;
        }
    }
    if slot == 0 {
        return;
    }
    MY_PROC_SLOT.store(slot, Ordering::Release);
    {
        let tbl = &mut *t;
        let interp_b = crate::k32_ntdll::cole_interp_abs_path_bytes();
        if !interp_b.is_empty() && tbl.shared_interp_path[0] == 0 {
            let n = interp_b.len().min(510);
            tbl.shared_interp_path[..n].copy_from_slice(&interp_b[..n]);
            tbl.shared_interp_path[n] = 0;
        }
        let rt_b = crate::k32_ntdll::cole_runtime_dir_bytes();
        if !rt_b.is_empty() && tbl.shared_runtime_dir[0] == 0 {
            let n = rt_b.len().min(510);
            tbl.shared_runtime_dir[..n].copy_from_slice(&rt_b[..n]);
            tbl.shared_runtime_dir[n] = 0;
        }
    }
    let (ld_base, ld_end) = detect_self_ld_so_bounds();
    let p = &mut (*t).procs[slot];
    p.pid.store(my_pid, Ordering::Release);
    p.main_tid.store(gettid(), Ordering::Release);
    p.ld_so_base.store(ld_base, Ordering::Release);
    p.ld_so_end.store(ld_end, Ordering::Release);
    p.exited.store(0, Ordering::Release);
    p.exit_code.store(STILL_ACTIVE, Ordering::Release);

    let env_susp = getenv(b"COLE_START_SUSPENDED\0".as_ptr());
    if !env_susp.is_null() && *env_susp == b'1' {
        p.main_suspend_count.store(1, Ordering::Release);
        *env_susp = b'0';
    }

    if AGENT_STARTED
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let mut pt = 0usize;
        if pthread_create(&mut pt, ptr::null(), cole_ipc_agent_thread, ptr::null_mut()) == 0 {
            let _ = pthread_detach(pt);
        }
    }
}

pub unsafe fn on_process_ready_before_entry(peb_ptr: ColePtr, exe_base: usize, exe_ep: usize) -> usize {
    init_process_ipc();
    let slot = MY_PROC_SLOT.load(Ordering::Acquire);
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_PROCS {
        return exe_ep;
    }
    let p = &mut (*t).procs[slot];
    p.exe_base.store(exe_base as u64, Ordering::Release);
    if is_valid_user_ptr(exe_base) {
        let b = exe_base as *const u8;
        let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
        if e_lfanew > 0 && e_lfanew < 0x1000 {
            let soi = core::ptr::read_unaligned(b.add(e_lfanew + 24 + 56) as *const u32);
            p.exe_size.store(soi, Ordering::Release);
        }
    }
    p.peb_addr.store(peb_ptr as u64, Ordering::Release);
    let win_path = crate::k32_ntdll::exe_win_path_bytes();
    let n = win_path.len().min(p.exe_win_path.len() - 1);
    p.exe_win_path[..n].copy_from_slice(&win_path[..n]);
    p.exe_win_path[n] = 0;

    p.main_ctx.context_flags = 0x0010_001F;
    p.main_ctx.rcx = peb_ptr as u64;
    p.main_ctx.rip = exe_ep as u64;

    p.ready_state.store(1, Ordering::Release);
    futex_wake_shared(&p.ready_state, i32::MAX);

    loop {
        let sc = p.main_suspend_count.load(Ordering::Acquire);
        if sc <= 0 {
            break;
        }
        let _ = futex_wait_shared(&p.main_suspend_count, sc, 250);
    }

    if p.main_ctx_modified.load(Ordering::Acquire) != 0 && p.main_ctx.rip >= 0x10000 {
        p.main_ctx.rip as usize
    } else {
        exe_ep
    }
}

pub unsafe fn notify_process_exit(code: u32) {
    let slot = MY_PROC_SLOT.load(Ordering::Acquire);
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_PROCS {
        return;
    }
    let p = &(*t).procs[slot];
    p.exit_code.store(code, Ordering::Release);
    p.exited.store(1, Ordering::Release);
    p.ready_state.store(2, Ordering::Release);
    futex_wake_shared(&p.exited, i32::MAX);
    futex_wake_shared(&p.ready_state, i32::MAX);
    wake_all_multi_waiters(t);
}

unsafe fn refresh_proc_exit_status(slot: usize) -> bool {
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_PROCS {
        return true;
    }
    let p = &(*t).procs[slot];
    if p.exited.load(Ordering::Acquire) != 0 {
        return true;
    }
    let pid = p.pid.load(Ordering::Acquire);
    if pid <= 0 {
        return true;
    }
    let mut status = 0i32;
    let w = waitpid(pid, &mut status, WNOHANG);
    if w == pid {
        let code = if (status & 0x7F) == 0 {
            ((status >> 8) & 0xFF) as u32
        } else {
            (128 + (status & 0x7F)) as u32
        };
        p.exit_code.store(code, Ordering::Release);
        p.exited.store(1, Ordering::Release);
        futex_wake_shared(&p.exited, i32::MAX);
        wake_all_multi_waiters(t);
        return true;
    }
    if kill(pid, 0) != 0 {
        if p.exit_code.load(Ordering::Acquire) == STILL_ACTIVE {
            p.exit_code.store(0, Ordering::Release);
        }
        p.exited.store(1, Ordering::Release);
        futex_wake_shared(&p.exited, i32::MAX);
        wake_all_multi_waiters(t);
        return true;
    }
    false
}

pub unsafe fn wait_process_or_remote_thread(h: ColeHandle, ms: u32) -> Option<u32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_PROC || (v & 0xFFFF_0000) == 0x7FFF_0000 {
        let (slot, pid, is_self) = resolve_proc_slot_from_handle(h)?;
        if is_self {
            return Some(WAIT_FAILED);
        }
        let start = monotonic_ms();
        loop {
            if slot > 0 && refresh_proc_exit_status(slot) {
                return Some(WAIT_OBJECT_0);
            }
            if slot == 0 && kill(pid, 0) != 0 {
                return Some(WAIT_OBJECT_0);
            }
            if ms == 0 {
                return Some(WAIT_TIMEOUT);
            }
            let rem = if ms == INFINITE {
                50u32
            } else {
                let elapsed = monotonic_ms().saturating_sub(start) as u32;
                if elapsed >= ms {
                    return Some(WAIT_TIMEOUT);
                }
                (ms - elapsed).min(50)
            };
            if slot > 0 {
                let _ = futex_wait_shared(&(*t).procs[slot].exited, 0, rem);
            } else {
                crate::cole_time::SleepEx(rem.min(10), 0);
            }
        }
    }
    if tag == HANDLE_TAG_RTHREAD {
        let rslot = v & HANDLE_INDEX_MASK;
        if rslot == 0 || rslot >= MAX_SHM_RTHREADS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(WAIT_FAILED);
        }
        let rt = &(*t).rthreads[rslot];
        let start = monotonic_ms();
        loop {
            if rt.state.load(Ordering::Acquire) != 0 {
                return Some(WAIT_OBJECT_0);
            }
            let pslot = rt.target_proc_slot.load(Ordering::Acquire) as usize;
            if pslot > 0 && pslot < MAX_SHM_PROCS && refresh_proc_exit_status(pslot) {
                rt.state.store(1, Ordering::Release);
                return Some(WAIT_OBJECT_0);
            }
            if ms == 0 {
                return Some(WAIT_TIMEOUT);
            }
            let rem = if ms == INFINITE {
                50u32
            } else {
                let elapsed = monotonic_ms().saturating_sub(start) as u32;
                if elapsed >= ms {
                    return Some(WAIT_TIMEOUT);
                }
                (ms - elapsed).min(50)
            };
            let _ = futex_wait_shared(&rt.state, 0, rem);
        }
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        return wait_process_or_remote_thread(proc_handle(slot), ms);
    }
    None
}

pub unsafe fn is_handle_signaled_nonblocking(h: ColeHandle) -> Option<bool> {
    if let Some(idx) = shm_sync_index(h) {
        let t = shm();
        let o = &(*t).sync_objs[idx];
        return Some(match o.kind.load(Ordering::Acquire) {
            SHM_SYNC_EVENT | SHM_SYNC_SEM => o.state.load(Ordering::Acquire) > 0,
            SHM_SYNC_MUTEX => {
                let cur = o.owner_tid.load(Ordering::Acquire);
                cur == 0 || cur == gettid()
            }
            _ => false,
        });
    }
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    if tag == HANDLE_TAG_PROC || (v & 0xFFFF_0000) == 0x7FFF_0000 || tag == HANDLE_TAG_MTHREAD || tag == HANDLE_TAG_RTHREAD {
        let r = wait_process_or_remote_thread(h, 0)?;
        return Some(r == WAIT_OBJECT_0);
    }
    None
}

// ===========================================================================
// Llamadas RPC Remotas hacia otro proceso Coletitas
// ===========================================================================

unsafe fn rpc_call(
    target_slot: usize,
    cmd: u32,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    in_data: Option<&[u8]>,
    out_data: Option<&mut [u8]>,
) -> Result<(u64, u64), u32> {
    let t = shm();
    if t.is_null() || target_slot == 0 || target_slot >= MAX_SHM_PROCS {
        return Err(ERROR_INVALID_HANDLE);
    }
    let p = &mut (*t).procs[target_slot];
    if refresh_proc_exit_status(target_slot) {
        return Err(ERROR_ACCESS_DENIED);
    }

    let wait_start = monotonic_ms();
    while p.ready_state.load(Ordering::Acquire) == 0 {
        if refresh_proc_exit_status(target_slot) || monotonic_ms().saturating_sub(wait_start) > 5000 {
            return Err(ERROR_ACCESS_DENIED);
        }
        let _ = futex_wait_shared(&p.ready_state, 0, 20);
    }

    while p
        .rpc_lock
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        let _ = futex_wait_shared(&p.rpc_lock, 1, 5);
    }

    p.rpc_cmd.store(cmd, Ordering::Release);
    p.rpc_caller_slot
        .store(current_proc_slot() as u32, Ordering::Release);
    p.rpc_arg0.store(arg0, Ordering::Release);
    p.rpc_arg1.store(arg1, Ordering::Release);
    p.rpc_arg2.store(arg2, Ordering::Release);
    p.rpc_arg3.store(arg3, Ordering::Release);
    if let Some(src) = in_data {
        let n = src.len().min(MAILBOX_DATA_SIZE);
        p.rpc_data[..n].copy_from_slice(&src[..n]);
    }
    p.rpc_state.store(1, Ordering::Release);
    futex_wake_shared(&p.rpc_state, 1);

    let call_start = monotonic_ms();
    loop {
        let st = p.rpc_state.load(Ordering::Acquire);
        if st == 2 {
            break;
        }
        if refresh_proc_exit_status(target_slot) || monotonic_ms().saturating_sub(call_start) > 5000 {
            p.rpc_state.store(0, Ordering::Release);
            p.rpc_lock.store(0, Ordering::Release);
            futex_wake_shared(&p.rpc_lock, 1);
            return Err(ERROR_ACCESS_DENIED);
        }
        let _ = futex_wait_shared(&p.rpc_state, 1, 20);
    }

    let err = p.rpc_err.load(Ordering::Acquire);
    let r0 = p.rpc_ret0.load(Ordering::Acquire);
    let r1 = p.rpc_ret1.load(Ordering::Acquire);
    if err == 0 {
        if let Some(dst) = out_data {
            let n = dst.len().min(MAILBOX_DATA_SIZE).min(r0 as usize);
            dst[..n].copy_from_slice(&p.rpc_data[..n]);
        }
    }
    p.rpc_state.store(0, Ordering::Release);
    p.rpc_lock.store(0, Ordering::Release);
    futex_wake_shared(&p.rpc_lock, 1);

    if err != 0 {
        Err(err)
    } else {
        Ok((r0, r1))
    }
}

unsafe fn rebase_fn_ptr_for_target(target_slot: usize, addr: u64) -> u64 {
    let t = shm();
    if t.is_null() || target_slot == 0 || target_slot >= MAX_SHM_PROCS {
        return addr;
    }
    let (my_base, my_end) = detect_self_ld_so_bounds();
    let target_base = (*t).procs[target_slot].ld_so_base.load(Ordering::Acquire);
    if my_base != 0 && target_base != 0 && addr >= my_base && addr < my_end {
        target_base + (addr - my_base)
    } else {
        addr
    }
}

pub unsafe fn remote_virtual_alloc(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    alloc_type: u32,
    protect: u32,
) -> *mut c_void {
    let Some((slot, _pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return ptr::null_mut();
    };
    if is_self {
        return crate::k32_ntdll::gnu_k32_virtual_alloc(address, size, alloc_type, protect);
    }
    match rpc_call(
        slot,
        CMD_VIRTUAL_ALLOC,
        address as u64,
        size as u64,
        alloc_type as u64,
        protect as u64,
        None,
        None,
    ) {
        Ok((va, _)) => {
            set_last_error(ERROR_SUCCESS);
            va as *mut c_void
        }
        Err(e) => {
            set_last_error(e);
            ptr::null_mut()
        }
    }
}

pub unsafe fn remote_virtual_free(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    free_type: u32,
) -> i32 {
    let Some((slot, _pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        return crate::k32_ntdll::gnu_k32_virtual_free(address, size, free_type);
    }
    match rpc_call(
        slot,
        CMD_VIRTUAL_FREE,
        address as u64,
        size as u64,
        free_type as u64,
        0,
        None,
        None,
    ) {
        Ok((ok, _)) => {
            set_last_error(ERROR_SUCCESS);
            ok as i32
        }
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VirtualFreeEx(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    free_type: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("VirtualFreeEx");
    remote_virtual_free(process, address, size, free_type)
}
}

pub unsafe fn remote_virtual_protect(
    process: ColeHandle,
    address: *mut c_void,
    size: usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    let Some((slot, _pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        return crate::k32_ntdll::gnu_k32_virtual_protect(
            address as ColePtr,
            size,
            new_protect,
            old_protect,
        );
    }
    match rpc_call(
        slot,
        CMD_VIRTUAL_PROTECT,
        address as u64,
        size as u64,
        new_protect as u64,
        0,
        None,
        None,
    ) {
        Ok((ok, old)) => {
            if !old_protect.is_null() {
                *old_protect = old as u32;
            }
            set_last_error(ERROR_SUCCESS);
            ok as i32
        }
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

pub unsafe fn remote_virtual_query(
    process: ColeHandle,
    address: *const c_void,
    buffer: *mut c_void,
    length: usize,
) -> usize {
    let Some((slot, _pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        return crate::k32_ntdll::gnu_k32_virtual_query(
            address as ColePtr,
            buffer as *mut ColeMemoryBasicInformation,
            length,
        );
    }
    if buffer.is_null() || length < core::mem::size_of::<ColeMemoryBasicInformation>() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let out_slice = core::slice::from_raw_parts_mut(
        buffer as *mut u8,
        core::mem::size_of::<ColeMemoryBasicInformation>(),
    );
    match rpc_call(slot, CMD_VIRTUAL_QUERY, address as u64, 0, 0, 0, None, Some(out_slice)) {
        Ok((n, _)) => {
            set_last_error(ERROR_SUCCESS);
            n as usize
        }
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

pub unsafe fn remote_write_memory(
    process: ColeHandle,
    base: *mut c_void,
    buffer: *const c_void,
    size: usize,
    written_out: *mut usize,
) -> i32 {
    if buffer.is_null() || base.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if size == 0 {
        if !written_out.is_null() {
            *written_out = 0;
        }
        return 1;
    }
    let Some((slot, pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        let addr = base as usize;
        let page_start = addr & !0xFFFusize;
        let page_end = (addr + size + 0xFFF) & !0xFFFusize;
        let _ = mprotect(
            page_start as *mut c_void,
            page_end - page_start,
            PROT_READ | PROT_WRITE | PROT_EXEC,
        );
        memcpy(base, buffer, size);
        if !written_out.is_null() {
            *written_out = size;
        }
        set_last_error(ERROR_SUCCESS);
        return 1;
    }

    let mut done = 0usize;
    let src_bytes = core::slice::from_raw_parts(buffer as *const u8, size);
    let (my_base, my_end) = detect_self_ld_so_bounds();
    let target_base = if slot > 0 {
        (*shm()).procs[slot].ld_so_base.load(Ordering::Acquire)
    } else {
        0
    };

    while done < size {
        let chunk = (size - done).min(MAILBOX_DATA_SIZE);
        let mut temp = [0u8; 4096];
        let slice_to_send: &[u8] = if chunk <= 4096 && my_base != 0 && target_base != 0 && my_base != target_base {
            temp[..chunk].copy_from_slice(&src_bytes[done..done + chunk]);
            let mut off = 0usize;
            while off + 8 <= chunk {
                let v = u64::from_le_bytes([
                    temp[off],
                    temp[off + 1],
                    temp[off + 2],
                    temp[off + 3],
                    temp[off + 4],
                    temp[off + 5],
                    temp[off + 6],
                    temp[off + 7],
                ]);
                if v >= my_base && v < my_end {
                    let rebased = target_base + (v - my_base);
                    temp[off..off + 8].copy_from_slice(&rebased.to_le_bytes());
                }
                off += 8;
            }
            &temp[..chunk]
        } else {
            &src_bytes[done..done + chunk]
        };

        if slot > 0 {
            match rpc_call(
                slot,
                CMD_WRITE_MEM,
                (base as usize + done) as u64,
                chunk as u64,
                0,
                0,
                Some(slice_to_send),
                None,
            ) {
                Ok((w, _)) if w > 0 => {
                    done += w as usize;
                    continue;
                }
                _ => {}
            }
        }
        let local_iov = IoVec {
            iov_base: slice_to_send.as_ptr() as *mut c_void,
            iov_len: chunk,
        };
        let remote_iov = IoVec {
            iov_base: (base as usize + done) as *mut c_void,
            iov_len: chunk,
        };
        let n = cole_sys::syscall::raw::syscall6(
            SYS_PROCESS_VM_WRITEV as usize,
            pid as usize,
            &local_iov as *const IoVec as usize,
            1usize,
            &remote_iov as *const IoVec as usize,
            1usize,
            0usize,
        );
        if n <= 0 {
            set_last_error(ERROR_ACCESS_DENIED);
            return 0;
        }
        done += n as usize;
    }
    if !written_out.is_null() {
        *written_out = done;
    }
    set_last_error(ERROR_SUCCESS);
    1
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WriteProcessMemory(
    process: ColeHandle,
    base: *mut c_void,
    buffer: *const c_void,
    size: usize,
    written_out: *mut usize,
) -> i32 {
    cole_sys::log::cole_trace_api("WriteProcessMemory");
    remote_write_memory(process, base, buffer, size, written_out)
}
}

pub unsafe fn remote_read_memory(
    process: ColeHandle,
    base: *const c_void,
    buffer: *mut c_void,
    size: usize,
    read_out: *mut usize,
) -> i32 {
    if buffer.is_null() || base.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if size == 0 {
        if !read_out.is_null() {
            *read_out = 0;
        }
        return 1;
    }
    let Some((slot, pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        memcpy(buffer, base, size);
        if !read_out.is_null() {
            *read_out = size;
        }
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    let mut done = 0usize;
    let dst_bytes = core::slice::from_raw_parts_mut(buffer as *mut u8, size);
    while done < size {
        let chunk = (size - done).min(MAILBOX_DATA_SIZE);
        if slot > 0 {
            if let Ok((r, _)) = rpc_call(
                slot,
                CMD_READ_MEM,
                (base as usize + done) as u64,
                chunk as u64,
                0,
                0,
                None,
                Some(&mut dst_bytes[done..done + chunk]),
            ) {
                if r > 0 {
                    done += r as usize;
                    continue;
                }
            }
        }
        let local_iov = IoVec {
            iov_base: dst_bytes[done..].as_mut_ptr() as *mut c_void,
            iov_len: chunk,
        };
        let remote_iov = IoVec {
            iov_base: (base as usize + done) as *mut c_void,
            iov_len: chunk,
        };
        let n = cole_sys::syscall::raw::syscall6(
            SYS_PROCESS_VM_READV as usize,
            pid as usize,
            &local_iov as *const IoVec as usize,
            1usize,
            &remote_iov as *const IoVec as usize,
            1usize,
            0usize,
        );
        if n <= 0 {
            set_last_error(ERROR_PARTIAL_COPY);
            return 0;
        }
        done += n as usize;
    }
    if !read_out.is_null() {
        *read_out = done;
    }
    set_last_error(ERROR_SUCCESS);
    1
}

pub unsafe fn create_remote_thread_ipc(
    process: ColeHandle,
    sec: *mut c_void,
    stack_size: usize,
    start_addr: usize,
    param: *mut c_void,
    flags: u32,
    tid_out: *mut u32,
) -> ColeHandle {
    let Some((slot, _pid, is_self)) = resolve_proc_slot_from_handle(process) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return ptr::null_mut();
    };
    if is_self {
        return crate::cole_sync::CreateThread(sec, stack_size, start_addr, param, flags, tid_out);
    }
    let t = shm();
    if t.is_null() || slot == 0 {
        set_last_error(ERROR_ACCESS_DENIED);
        return ptr::null_mut();
    }
    let mut rslot = 0usize;
    {
        let Some(guard) = ShmLockGuard::acquire() else {
            set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return ptr::null_mut();
        };
        let tbl = guard.table;
        for i in 1..MAX_SHM_RTHREADS {
            if (*tbl).rthreads[i].used.load(Ordering::Acquire) == 0 {
                (*tbl).rthreads[i].used.store(1, Ordering::Release);
                (*tbl).rthreads[i]
                    .target_proc_slot
                    .store(slot as u32, Ordering::Release);
                (*tbl).rthreads[i].linux_tid.store(0, Ordering::Release);
                (*tbl).rthreads[i].state.store(0, Ordering::Release);
                (*tbl).rthreads[i]
                    .exit_code
                    .store(STILL_ACTIVE, Ordering::Release);
                rslot = i;
                break;
            }
        }
    }
    if rslot == 0 {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    }

    let rebased_start = rebase_fn_ptr_for_target(slot, start_addr as u64);
    let rebased_param = rebase_fn_ptr_for_target(slot, param as u64);

    match rpc_call(
        slot,
        CMD_CREATE_REMOTE_THREAD,
        rebased_start,
        rebased_param,
        rslot as u64,
        flags as u64,
        None,
        None,
    ) {
        Ok((_, tid)) => {
            if !tid_out.is_null() {
                *tid_out = tid as u32;
            }
            set_last_error(ERROR_SUCCESS);
            rthread_handle(rslot)
        }
        Err(e) => {
            (*t).rthreads[rslot].used.store(0, Ordering::Release);
            set_last_error(e);
            ptr::null_mut()
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateRemoteThread(
    process: ColeHandle,
    sec: *mut c_void,
    stack_size: usize,
    start_addr: usize,
    param: *mut c_void,
    flags: u32,
    tid_out: *mut u32,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("CreateRemoteThread");
    create_remote_thread_ipc(process, sec, stack_size, start_addr, param, flags, tid_out)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateRemoteThreadEx(
    process: ColeHandle,
    sec: *mut c_void,
    stack_size: usize,
    start_addr: usize,
    param: *mut c_void,
    flags: u32,
    _attr_list: *mut c_void,
    tid_out: *mut u32,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("CreateRemoteThreadEx");
    create_remote_thread_ipc(process, sec, stack_size, start_addr, param, flags, tid_out)
}
}

pub unsafe fn resume_remote_or_main_thread(h: ColeHandle) -> Option<u32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        if slot == 0 || slot >= MAX_SHM_PROCS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(0xFFFF_FFFF);
        }
        let p = &(*t).procs[slot];
        let prev = p.main_suspend_count.load(Ordering::Acquire);
        if prev <= 0 {
            return Some(0);
        }
        let left = p.main_suspend_count.fetch_sub(1, Ordering::AcqRel) - 1;
        if left <= 0 {
            p.main_suspend_count.store(0, Ordering::Release);
            futex_wake_shared(&p.main_suspend_count, i32::MAX);
        }
        return Some(prev as u32);
    }
    if tag == HANDLE_TAG_RTHREAD {
        let rslot = v & HANDLE_INDEX_MASK;
        if rslot == 0 || rslot >= MAX_SHM_RTHREADS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(0xFFFF_FFFF);
        }
        let rt = &(*t).rthreads[rslot];
        let prev = rt.suspend_count.load(Ordering::Acquire);
        if prev <= 0 {
            return Some(0);
        }
        let left = rt.suspend_count.fetch_sub(1, Ordering::AcqRel) - 1;
        if left <= 0 {
            rt.suspend_count.store(0, Ordering::Release);
            futex_wake_shared(&rt.suspend_count, i32::MAX);
        }
        return Some(prev as u32);
    }
    None
}

pub unsafe fn suspend_remote_or_main_thread(h: ColeHandle) -> Option<u32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        if slot == 0 || slot >= MAX_SHM_PROCS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(0xFFFF_FFFF);
        }
        let prev = (*t).procs[slot].main_suspend_count.fetch_add(1, Ordering::AcqRel);
        return Some(prev.max(0) as u32);
    }
    if tag == HANDLE_TAG_RTHREAD {
        let rslot = v & HANDLE_INDEX_MASK;
        if rslot == 0 || rslot >= MAX_SHM_RTHREADS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(0xFFFF_FFFF);
        }
        let prev = (*t).rthreads[rslot].suspend_count.fetch_add(1, Ordering::AcqRel);
        return Some(prev.max(0) as u32);
    }
    None
}

pub unsafe fn get_remote_thread_context(h: ColeHandle, ctx: *mut ContextX64) -> Option<i32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() || ctx.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        if slot > 0 && slot < MAX_SHM_PROCS {
            *ctx = (*t).procs[slot].main_ctx;
            return Some(1);
        }
    }
    None
}

pub unsafe fn set_remote_thread_context(h: ColeHandle, ctx: *const ContextX64) -> Option<i32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() || ctx.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        if slot > 0 && slot < MAX_SHM_PROCS {
            let p = &mut (*t).procs[slot];
            let mut copy = *ctx;
            copy.rip = rebase_fn_ptr_for_target(slot, copy.rip);
            p.main_ctx = copy;
            p.main_ctx_modified.store(1, Ordering::Release);
            return Some(1);
        }
    }
    None
}

pub unsafe fn get_exit_code_process_ipc(h: ColeHandle, code: *mut u32) -> i32 {
    if code.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some((slot, pid, is_self)) = resolve_proc_slot_from_handle(h) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if is_self {
        *code = STILL_ACTIVE;
        return 1;
    }
    if slot > 0 {
        if refresh_proc_exit_status(slot) {
            *code = (*shm()).procs[slot].exit_code.load(Ordering::Acquire);
        } else {
            *code = STILL_ACTIVE;
        }
        return 1;
    }
    if kill(pid, 0) == 0 {
        *code = STILL_ACTIVE;
    } else {
        *code = 0;
    }
    1
}

pub unsafe fn get_exit_code_thread_ipc(h: ColeHandle, code: *mut u32) -> Option<i32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_RTHREAD {
        let rslot = v & HANDLE_INDEX_MASK;
        if rslot == 0 || rslot >= MAX_SHM_RTHREADS {
            set_last_error(ERROR_INVALID_HANDLE);
            return Some(0);
        }
        let rt = &(*t).rthreads[rslot];
        if rt.state.load(Ordering::Acquire) == 0 {
            *code = STILL_ACTIVE;
        } else {
            *code = rt.exit_code.load(Ordering::Acquire);
        }
        return Some(1);
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        return Some(get_exit_code_process_ipc(proc_handle(slot), code));
    }
    None
}

pub unsafe fn get_thread_id_ipc(h: ColeHandle) -> Option<u32> {
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    let t = shm();
    if t.is_null() {
        return None;
    }
    if tag == HANDLE_TAG_RTHREAD {
        let rslot = v & HANDLE_INDEX_MASK;
        if rslot > 0 && rslot < MAX_SHM_RTHREADS {
            return Some((*t).rthreads[rslot].linux_tid.load(Ordering::Acquire) as u32);
        }
    }
    if tag == HANDLE_TAG_MTHREAD {
        let slot = v & HANDLE_INDEX_MASK;
        if slot > 0 && slot < MAX_SHM_PROCS {
            return Some((*t).procs[slot].main_tid.load(Ordering::Acquire) as u32);
        }
    }
    None
}

pub unsafe fn shared_runtime_dir_bytes() -> &'static [u8] {
    let t = shm();
    if t.is_null() {
        return b"";
    }
    let tbl = &*t;
    if tbl.shared_runtime_dir[0] == 0 {
        return b"";
    }
    let len = strlen(tbl.shared_runtime_dir.as_ptr()).min(511);
    &tbl.shared_runtime_dir[..len]
}

pub unsafe fn close_ipc_handle(h: ColeHandle) -> bool {
    if let Some(idx) = shm_sync_index(h) {
        let t = shm();
        let o = &mut (*t).sync_objs[idx];
        if o.ref_count.fetch_sub(1, Ordering::AcqRel) <= 1 {
            let _g = ShmLockGuard::acquire();
            o.kind.store(SHM_SYNC_FREE, Ordering::Release);
            o.name.fill(0);
        }
        return true;
    }
    if let Some(idx) = shm_fmap_index(h) {
        let t = shm();
        let m = &mut (*t).file_maps[idx];
        if m.ref_count.fetch_sub(1, Ordering::AcqRel) <= 1 {
            let _g = ShmLockGuard::acquire();
            if m.is_shm_backing.load(Ordering::Acquire) != 0 && m.backing_path[0] != 0 {
                let _ = unlink(m.backing_path.as_ptr());
            }
            m.kind.store(SHM_FMAP_FREE, Ordering::Release);
            m.name.fill(0);
        }
        return true;
    }
    let v = h as usize;
    let tag = v & HANDLE_TAG_MASK;
    if tag == HANDLE_TAG_PROC || tag == HANDLE_TAG_MTHREAD || tag == HANDLE_TAG_RTHREAD {
        return true;
    }
    false
}

pub unsafe fn duplicate_ipc_handle(src: ColeHandle, close_source: bool) -> Option<ColeHandle> {
    if (src as isize) == -1 {
        return Some(proc_handle(current_proc_slot()));
    }
    if let Some(idx) = shm_sync_index(src) {
        let t = shm();
        (*t).sync_objs[idx].last_opener_pid.store(getpid(), Ordering::Release);
        (*t).sync_objs[idx].ref_count.fetch_add(1, Ordering::AcqRel);
        if close_source {
            let _ = close_ipc_handle(src);
        }
        return Some(src);
    }
    if let Some(idx) = shm_fmap_index(src) {
        let t = shm();
        (*t).file_maps[idx].last_opener_pid.store(getpid(), Ordering::Release);
        (*t).file_maps[idx].ref_count.fetch_add(1, Ordering::AcqRel);
        if close_source {
            let _ = close_ipc_handle(src);
        }
        return Some(src);
    }
    let v = src as usize;
    let tag = v & HANDLE_TAG_MASK;
    if tag == HANDLE_TAG_PROC || tag == HANDLE_TAG_MTHREAD || tag == HANDLE_TAG_RTHREAD {
        return Some(src);
    }
    None
}

// ===========================================================================
// 5. Implementación Real de `CreateProcessW` y `CreateProcessA`
// ===========================================================================

unsafe fn parse_command_line_tokens(
    cmd: &[u8],
    storage: &mut [[u8; 512]; 60],
) -> usize {
    let mut count = 0usize;
    let mut i = 0usize;
    let n = cmd.iter().position(|&b| b == 0).unwrap_or(cmd.len());
    while i < n && count < storage.len() {
        while i < n && (cmd[i] == b' ' || cmd[i] == b'\t' || cmd[i] == b'\r' || cmd[i] == b'\n') {
            i += 1;
        }
        if i >= n {
            break;
        }
        let dst = &mut storage[count];
        dst.fill(0);
        let mut o = 0usize;
        let mut in_quotes = false;
        while i < n {
            let c = cmd[i];
            if c == b'"' {
                in_quotes = !in_quotes;
                i += 1;
                continue;
            }
            if !in_quotes && (c == b' ' || c == b'\t' || c == b'\r' || c == b'\n') {
                break;
            }
            if o + 1 < dst.len() {
                dst[o] = c;
                o += 1;
            }
            i += 1;
        }
        dst[o] = 0;
        count += 1;
    }
    count
}

unsafe fn detect_pe_is_x64(path: *const u8) -> bool {
    let fd = open(path, O_RDONLY | O_CLOEXEC, 0);
    if fd < 0 {
        return true;
    }
    let mut hdr = [0u8; 512];
    let n = read(fd, hdr.as_mut_ptr(), hdr.len());
    let _ = close(fd);
    if n < 0x40 || hdr[0] != b'M' || hdr[1] != b'Z' {
        return true;
    }
    let e_lfanew = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]) as usize;
    if e_lfanew + 6 <= (n as usize)
        && hdr[e_lfanew] == b'P'
        && hdr[e_lfanew + 1] == b'E'
        && hdr[e_lfanew + 2] == 0
        && hdr[e_lfanew + 3] == 0
    {
        let machine = u16::from_le_bytes([hdr[e_lfanew + 4], hdr[e_lfanew + 5]]);
        if machine == 0x014C {
            return false;
        }
    }
    true
}

unsafe fn find_sys_ld_and_interp(is_x64: bool, sys_ld_out: &mut [u8; 512], interp_out: &mut [u8; 512]) -> bool {
    sys_ld_out.fill(0);
    interp_out.fill(0);

    let target_name: &[u8] = if is_x64 { b"ld-linux-cole-x64.so\0" } else { b"ld-linux-cole-x86.so\0" };
    let abs_interp = crate::k32_ntdll::cole_interp_abs_path_bytes();
    if !abs_interp.is_empty() {
        if is_x64 {
            let n = abs_interp.len().min(510);
            interp_out[..n].copy_from_slice(&abs_interp[..n]);
            interp_out[n] = 0;
        } else if let Some(slash) = abs_interp.iter().rposition(|&b| b == b'/') {
            let dir_len = slash + 1;
            if dir_len + target_name.len() < interp_out.len() {
                let mut cand = [0u8; 512];
                cand[..dir_len].copy_from_slice(&abs_interp[..dir_len]);
                cand[dir_len..dir_len + target_name.len()].copy_from_slice(target_name);
                let mut st = [0u8; 144];
                if stat(cand.as_ptr(), st.as_mut_ptr()) == 0 {
                    interp_out[..dir_len + target_name.len()].copy_from_slice(&cand[..dir_len + target_name.len()]);
                }
            }
        }
    }
    if interp_out[0] == 0 && is_x64 {
        let t = shm();
        if !t.is_null() {
            let tbl = &*t;
            if tbl.shared_interp_path[0] != 0 {
                let n = strlen(tbl.shared_interp_path.as_ptr()).min(510);
                interp_out[..n].copy_from_slice(&tbl.shared_interp_path[..n]);
                interp_out[n] = 0;
            }
        }
    }
    if interp_out[0] == 0 {
        let cands: [&[u8]; 3] = if is_x64 {
            [
                b"./dist/ld-linux-cole-x64.so\0",
                b"./ld-linux-cole-x64.so\0",
                b"/usr/lib/coletitas/ld-linux-cole-x64.so\0",
            ]
        } else {
            [
                b"./dist/ld-linux-cole-x86.so\0",
                b"./ld-linux-cole-x86.so\0",
                b"/usr/lib/coletitas/ld-linux-cole-x86.so\0",
            ]
        };
        for cand in cands {
            let mut st = [0u8; 144];
            if stat(cand.as_ptr(), st.as_mut_ptr()) == 0 {
                if realpath(cand.as_ptr(), interp_out.as_mut_ptr()).is_null() {
                    interp_out[..cand.len()].copy_from_slice(cand);
                }
                break;
            }
        }
    }
    let lds: [&[u8]; 3] = if is_x64 {
        [
            b"/lib64/ld-linux-x86-64.so.2\0",
            b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2\0",
            b"/usr/lib64/ld-linux-x86-64.so.2\0",
        ]
    } else {
        [
            b"/lib/ld-linux.so.2\0",
            b"/usr/lib32/ld-linux.so.2\0",
            b"/lib/i386-linux-gnu/ld-linux.so.2\0",
        ]
    };
    for ld in lds {
        let mut st = [0u8; 144];
        if stat(ld.as_ptr(), st.as_mut_ptr()) == 0 {
            sys_ld_out[..ld.len()].copy_from_slice(ld);
            break;
        }
    }
    interp_out[0] != 0
}

pub unsafe fn create_process_w_ipc(
    app: *const u16,
    cmd: *mut u16,
    _pa: *mut c_void,
    _ta: *mut c_void,
    inherit_handles: i32,
    flags: u32,
    _env: *mut c_void,
    cwd: *const u16,
    si: *mut crate::nt_sys::StartupInfoW,
    pi: *mut crate::nt_sys::ProcessInformation,
) -> i32 {
    init_process_ipc();
    if !pi.is_null() {
        ptr::write_bytes(pi as *mut u8, 0, core::mem::size_of::<crate::nt_sys::ProcessInformation>());
    }

    let mut cmd_utf8 = [0u8; 4096];
    if !cmd.is_null() {
        let mut i = 0usize;
        let mut o = 0usize;
        while o + 4 < cmd_utf8.len() {
            let w = *cmd.add(i);
            if w == 0 {
                break;
            }
            if w < 0x80 {
                cmd_utf8[o] = w as u8;
                o += 1;
            } else if w < 0x800 {
                cmd_utf8[o] = 0xC0 | (w >> 6) as u8;
                cmd_utf8[o + 1] = 0x80 | (w & 0x3F) as u8;
                o += 2;
            } else {
                cmd_utf8[o] = 0xE0 | (w >> 12) as u8;
                cmd_utf8[o + 1] = 0x80 | ((w >> 6) & 0x3F) as u8;
                cmd_utf8[o + 2] = 0x80 | (w & 0x3F) as u8;
                o += 3;
            }
            i += 1;
        }
        cmd_utf8[o] = 0;
    }

    let mut tokens = [[0u8; 512]; 60];
    let tok_count = parse_command_line_tokens(&cmd_utf8, &mut tokens);

    let mut unix_cwd = [0u8; 1024];
    let has_custom_cwd = !cwd.is_null() && *cwd != 0 && crate::cole_fs::utf16_to_unix(cwd, &mut unix_cwd);

    let mut raw_exe_unix = [0u8; 1024];
    if !app.is_null() && *app != 0 {
        let _ = crate::cole_fs::utf16_to_unix(app, &mut raw_exe_unix);
    } else if tok_count > 0 {
        let _ = crate::cole_fs::ansi_to_unix(tokens[0].as_ptr(), &mut raw_exe_unix);
    } else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    let mut resolved_exe = [0u8; 1024];
    let check_exe_candidate = |cand: *const u8, out: &mut [u8; 1024]| -> bool {
        let fd = open(cand, O_RDONLY | O_CLOEXEC, 0);
        if fd >= 0 {
            let mut mz = [0u8; 2];
            let r = read(fd, mz.as_mut_ptr(), 2);
            let _ = close(fd);
            if r == 2 && mz[0] == b'M' && mz[1] == b'Z' {
                if realpath(cand, out.as_mut_ptr()).is_null() {
                    let l = strlen(cand).min(1022);
                    out[..l].copy_from_slice(core::slice::from_raw_parts(cand, l));
                    out[l] = 0;
                }
                return true;
            }
        }
        false
    };

    let mut found_exe = check_exe_candidate(raw_exe_unix.as_ptr(), &mut resolved_exe);
    if !found_exe && has_custom_cwd && raw_exe_unix[0] != b'/' {
        let mut joined = [0u8; 1024];
        let clen = strlen(unix_cwd.as_ptr()).min(500);
        let rlen = strlen(raw_exe_unix.as_ptr()).min(500);
        joined[..clen].copy_from_slice(&unix_cwd[..clen]);
        let mut p = clen;
        if p > 0 && joined[p - 1] != b'/' {
            joined[p] = b'/';
            p += 1;
        }
        joined[p..p + rlen].copy_from_slice(&raw_exe_unix[..rlen]);
        joined[p + rlen] = 0;
        let _ = crate::cole_fs::ansi_to_unix(joined.as_ptr(), &mut raw_exe_unix);
        found_exe = check_exe_candidate(raw_exe_unix.as_ptr(), &mut resolved_exe);
    }

    // Si no se encontro por ruta directa ni por CWD, buscar relativo al directorio del .exe padre y con sufijo .exe
    if !found_exe && raw_exe_unix[0] != b'/' {
        let exe_win = crate::k32_ntdll::exe_win_path_bytes();
        if !exe_win.is_empty() {
            let mut parent_unix = [0u8; 1024];
            let mut p = 0usize;
            let start = if exe_win.len() >= 2 && exe_win[1] == b':' { 2 } else { 0 };
            for &b in &exe_win[start..] {
                if p + 1 >= parent_unix.len() { break; }
                parent_unix[p] = if b == b'\\' { b'/' } else { b };
                p += 1;
            }
            if let Some(slash) = parent_unix[..p].iter().rposition(|&b| b == b'/') {
                let dir_len = slash + 1;
                let rlen = strlen(raw_exe_unix.as_ptr()).min(480);
                if dir_len + rlen + 5 < parent_unix.len() {
                    parent_unix[dir_len..dir_len + rlen].copy_from_slice(&raw_exe_unix[..rlen]);
                    parent_unix[dir_len + rlen] = 0;
                    found_exe = check_exe_candidate(parent_unix.as_ptr(), &mut resolved_exe);
                    if !found_exe {
                        parent_unix[dir_len + rlen..dir_len + rlen + 5].copy_from_slice(b".exe\0");
                        found_exe = check_exe_candidate(parent_unix.as_ptr(), &mut resolved_exe);
                    }
                }
            }
        }
    }
    if !found_exe {
        let rlen = strlen(raw_exe_unix.as_ptr());
        if rlen > 0 && rlen + 5 < raw_exe_unix.len() {
            let mut with_ext = [0u8; 1024];
            with_ext[..rlen].copy_from_slice(&raw_exe_unix[..rlen]);
            with_ext[rlen..rlen + 5].copy_from_slice(b".exe\0");
            found_exe = check_exe_candidate(with_ext.as_ptr(), &mut resolved_exe);
        }
    }
    if !found_exe {
        cole_sys::log::cole_trace_path("CreateProcessW (no encontrado)", raw_exe_unix.as_ptr(), false, 2);
        set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    cole_sys::log::cole_trace_path("CreateProcessW -> lanzando PE", resolved_exe.as_ptr(), true, 0);

    let mut sys_ld = [0u8; 512];
    let mut interp = [0u8; 512];
    let child_is_x64 = detect_pe_is_x64(resolved_exe.as_ptr());
    if !find_sys_ld_and_interp(child_is_x64, &mut sys_ld, &mut interp) {
        set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }

    let Some(child_slot) = find_or_alloc_proc_slot_for_pid(-1) else {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    };
    let t = shm();
    let pslot = &mut (*t).procs[child_slot];
    pslot.parent_pid.store(getpid(), Ordering::Release);
    pslot.ready_state.store(0, Ordering::Release);
    pslot.exited.store(0, Ordering::Release);
    pslot.exit_code.store(STILL_ACTIVE, Ordering::Release);
    pslot
        .main_suspend_count
        .store(if (flags & CREATE_SUSPENDED) != 0 { 1 } else { 0 }, Ordering::Release);

    let arg_start = if !app.is_null() && *app != 0 && tok_count > 0 {
        let t0 = &tokens[0];
        let t0_len = strlen(t0.as_ptr());
        let t0_slice = &t0[..t0_len];
        let looks_like_exe = t0_slice.windows(4).any(|w| w.eq_ignore_ascii_case(b".exe"))
            || t0_slice.contains(&b'\\')
            || t0_slice.contains(&b'/');
        if looks_like_exe { 1 } else { 0 }
    } else {
        1
    };

    let pid = fork();
    if pid < 0 {
        pslot.used.store(0, Ordering::Release);
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }

    if pid == 0 {
        // --- PROCESO HIJO ---
        let cpid = getpid();
        pslot.pid.store(cpid, Ordering::Release);
        pslot.main_tid.store(cpid, Ordering::Release);

        if has_custom_cwd && unix_cwd[0] != 0 {
            let _ = chdir(unix_cwd.as_ptr());
        }

        if inherit_handles != 0 && !si.is_null() && ((*si).flags & STARTF_USESTDHANDLES) != 0 {
            if let Some(fd_in) = crate::cole_fs::handle_fd((*si).std_input) {
                if fd_in >= 0 && fd_in != 0 {
                    let _ = dup2(fd_in, 0);
                }
            }
            if let Some(fd_out) = crate::cole_fs::handle_fd((*si).std_output) {
                if fd_out >= 0 && fd_out != 1 {
                    let _ = dup2(fd_out, 1);
                }
            }
            if let Some(fd_err) = crate::cole_fs::handle_fd((*si).std_error) {
                if fd_err >= 0 && fd_err != 2 {
                    let _ = dup2(fd_err, 2);
                }
            }
        }

        let mut slot_env = [0u8; 32];
        let pfx = b"COLE_PROC_SLOT=";
        slot_env[..pfx.len()].copy_from_slice(pfx);
        let mut sp = pfx.len();
        let mut v = child_slot;
        let mut digs = [0u8; 12];
        let mut d = 0usize;
        loop {
            digs[d] = b'0' + (v % 10) as u8;
            d += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        while d > 0 {
            d -= 1;
            slot_env[sp] = digs[d];
            sp += 1;
        }
        slot_env[sp] = 0;

        let susp_env: &[u8] = if (flags & CREATE_SUSPENDED) != 0 {
            b"COLE_START_SUSPENDED=1\0"
        } else {
            b"COLE_START_SUSPENDED=0\0"
        };

        let mut new_envp: [*const u8; 256] = [ptr::null(); 256];
        let mut ei = 0usize;
        let base_env = {
            let ce = crate::k32_ntdll::crt_environ();
            if !ce.is_null() { ce } else { cole_sys::vtable::shared_runtime().crt_environ }
        };
        if !base_env.is_null() {
            let mut cur = base_env;
            while !(*cur).is_null() && ei < 250 {
                let s = *cur;
                let is_cole_slot = strlen(s) >= 15
                    && core::slice::from_raw_parts(s, 15) == b"COLE_PROC_SLOT=";
                let is_cole_susp = strlen(s) >= 21
                    && core::slice::from_raw_parts(s, 21) == b"COLE_START_SUSPENDED=";
                if !is_cole_slot && !is_cole_susp {
                    new_envp[ei] = s;
                    ei += 1;
                }
                cur = cur.add(1);
            }
        }
        new_envp[ei] = slot_env.as_ptr();
        ei += 1;
        new_envp[ei] = susp_env.as_ptr();
        ei += 1;
        new_envp[ei] = ptr::null();

        let mut new_argv: [*const u8; 64] = [ptr::null(); 64];
        let mut ai = 0usize;
        if sys_ld[0] != 0 {
            new_argv[ai] = sys_ld.as_ptr();
            ai += 1;
        }
        new_argv[ai] = interp.as_ptr();
        ai += 1;
        new_argv[ai] = resolved_exe.as_ptr();
        ai += 1;
        for k in arg_start..tok_count {
            if ai + 1 >= new_argv.len() {
                break;
            }
            new_argv[ai] = tokens[k].as_ptr();
            ai += 1;
        }
        new_argv[ai] = ptr::null();

        if sys_ld[0] != 0 {
            let _ = execve(sys_ld.as_ptr(), new_argv.as_ptr(), new_envp.as_ptr());
        }
        let _ = execve(interp.as_ptr(), new_argv.as_ptr().add(1), new_envp.as_ptr());
        _exit(127);
    }

    // --- PROCESO PADRE ---
    pslot.pid.store(pid, Ordering::Release);
    pslot.main_tid.store(pid, Ordering::Release);

    let start_wait = monotonic_ms();
    while pslot.ready_state.load(Ordering::Acquire) == 0 {
        if refresh_proc_exit_status(child_slot) || monotonic_ms().saturating_sub(start_wait) > 5000 {
            break;
        }
        let _ = futex_wait_shared(&pslot.ready_state, 0, 20);
    }

    if !pi.is_null() {
        (*pi).process = proc_handle(child_slot);
        (*pi).thread = mthread_handle(child_slot);
        (*pi).process_id = pid as u32;
        (*pi).thread_id = pid as u32;
    }
    set_last_error(ERROR_SUCCESS);
    1
}

pub unsafe fn create_process_a_ipc(
    app: *const u8,
    cmd: *mut u8,
    pa: *mut c_void,
    ta: *mut c_void,
    inherit_handles: i32,
    flags: u32,
    env: *mut c_void,
    cwd: *const u8,
    si: *mut c_void,
    pi: *mut crate::nt_sys::ProcessInformation,
) -> i32 {
    let mut wapp = [0u16; 1024];
    let mut wcmd = [0u16; 4096];
    let mut wcwd = [0u16; 1024];

    if !app.is_null() {
        let mut i = 0usize;
        while i + 1 < wapp.len() && *app.add(i) != 0 {
            wapp[i] = *app.add(i) as u16;
            i += 1;
        }
        wapp[i] = 0;
    }
    if !cmd.is_null() {
        let mut i = 0usize;
        while i + 1 < wcmd.len() && *cmd.add(i) != 0 {
            wcmd[i] = *cmd.add(i) as u16;
            i += 1;
        }
        wcmd[i] = 0;
    }
    if !cwd.is_null() {
        let mut i = 0usize;
        while i + 1 < wcwd.len() && *cwd.add(i) != 0 {
            wcwd[i] = *cwd.add(i) as u16;
            i += 1;
        }
        wcwd[i] = 0;
    }

    create_process_w_ipc(
        if app.is_null() { ptr::null() } else { wapp.as_ptr() },
        if cmd.is_null() { ptr::null_mut() } else { wcmd.as_mut_ptr() },
        pa,
        ta,
        inherit_handles,
        flags,
        env,
        if cwd.is_null() { ptr::null() } else { wcwd.as_ptr() },
        si as *mut crate::nt_sys::StartupInfoW,
        pi,
    )
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateProcessA(
    app: *const u8,
    cmd: *mut u8,
    pa: *mut c_void,
    ta: *mut c_void,
    inherit: i32,
    flags: u32,
    env: *mut c_void,
    cwd: *const u8,
    si: *mut c_void,
    pi: *mut crate::nt_sys::ProcessInformation,
) -> i32 {
    cole_sys::log::cole_trace_api("CreateProcessA");
    create_process_a_ipc(app, cmd, pa, ta, inherit, flags, env, cwd, si, pi)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinExec(cmd_line: *const u8, _cmd_show: u32) -> u32 {
    cole_sys::log::cole_trace_api("WinExec");
    if cmd_line.is_null() {
        return 2;
    }
    let mut cmd_buf = [0u8; 1024];
    let mut i = 0usize;
    while i + 1 < cmd_buf.len() && *cmd_line.add(i) != 0 {
        cmd_buf[i] = *cmd_line.add(i);
        i += 1;
    }
    let mut si = [0u8; 104];
    *(si.as_mut_ptr() as *mut u32) = 104;
    let mut pi: crate::nt_sys::ProcessInformation = core::mem::zeroed();
    let ok = create_process_a_ipc(
        ptr::null(),
        cmd_buf.as_mut_ptr(),
        ptr::null_mut(),
        ptr::null_mut(),
        0,
        0,
        ptr::null_mut(),
        ptr::null(),
        si.as_mut_ptr() as *mut c_void,
        &mut pi,
    );
    if ok != 0 { 33 } else { 2 }
}
}

// ===========================================================================
// 6. Toolhelp32: Enumeración de Procesos y Módulos (`Process32*` / `Module32*`)
// ===========================================================================

#[repr(C)]
pub struct ProcessEntry32W {
    pub dw_size: u32,
    pub cnt_usage: u32,
    pub th32_process_id: u32,
    pub th32_default_heap_id: usize,
    pub th32_module_id: u32,
    pub cnt_threads: u32,
    pub th32_parent_process_id: u32,
    pub pc_pri_class_base: i32,
    pub dw_flags: u32,
    pub sz_exe_file: [u16; 260],
}

#[repr(C)]
pub struct ProcessEntry32A {
    pub dw_size: u32,
    pub cnt_usage: u32,
    pub th32_process_id: u32,
    pub th32_default_heap_id: usize,
    pub th32_module_id: u32,
    pub cnt_threads: u32,
    pub th32_parent_process_id: u32,
    pub pc_pri_class_base: i32,
    pub dw_flags: u32,
    pub sz_exe_file: [u8; 260],
}

#[repr(C)]
pub struct ModuleEntry32W {
    pub dw_size: u32,
    pub th32_module_id: u32,
    pub th32_process_id: u32,
    pub glbl_cnt_usage: u32,
    pub proccnt_usage: u32,
    pub mod_base_addr: *mut u8,
    pub mod_base_size: u32,
    pub h_module: ColeHandle,
    pub sz_module: [u16; 256],
    pub sz_exe_path: [u16; 260],
}

#[repr(C)]
pub struct ModuleEntry32A {
    pub dw_size: u32,
    pub th32_module_id: u32,
    pub th32_process_id: u32,
    pub glbl_cnt_usage: u32,
    pub proccnt_usage: u32,
    pub mod_base_addr: *mut u8,
    pub mod_base_size: u32,
    pub h_module: ColeHandle,
    pub sz_module: [u8; 256],
    pub sz_exe_path: [u8; 260],
}

static SNAP_PROC_POS: AtomicUsize = AtomicUsize::new(0);
static SNAP_MOD_POS: AtomicUsize = AtomicUsize::new(0);

unsafe fn fill_proc_entry_from_slot(slot: usize, pe: *mut ProcessEntry32W) -> bool {
    let t = shm();
    if t.is_null() || slot == 0 || slot >= MAX_SHM_PROCS || pe.is_null() {
        return false;
    }
    let p = &(*t).procs[slot];
    let pid = p.pid.load(Ordering::Acquire);
    if p.used.load(Ordering::Acquire) == 0 || pid <= 0 || !is_pid_alive(pid) {
        return false;
    }
    ptr::write_bytes(pe as *mut u8, 0, core::mem::size_of::<ProcessEntry32W>());
    (*pe).dw_size = core::mem::size_of::<ProcessEntry32W>() as u32;
    (*pe).th32_process_id = pid as u32;
    (*pe).th32_parent_process_id = p.parent_pid.load(Ordering::Acquire).max(1) as u32;
    (*pe).cnt_threads = 1;
    (*pe).pc_pri_class_base = 8;

    let path = &p.exe_win_path;
    let plen = path.iter().position(|&b| b == 0).unwrap_or(0);
    let leaf_start = path[..plen]
        .iter()
        .rposition(|&c| c == b'\\' || c == b'/')
        .map(|i| i + 1)
        .unwrap_or(0);
    let leaf = if plen > leaf_start {
        &path[leaf_start..plen]
    } else {
        b"app.exe"
    };
    let n = leaf.len().min(259);
    for i in 0..n {
        (*pe).sz_exe_file[i] = leaf[i] as u16;
    }
    (*pe).sz_exe_file[n] = 0;
    true
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Process32FirstW(_snap: ColeHandle, pe: *mut ProcessEntry32W) -> i32 {
    cole_sys::log::cole_trace_api("Process32FirstW");
    init_process_ipc();
    SNAP_PROC_POS.store(1, Ordering::Release);
    Process32NextW(_snap, pe)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Process32NextW(_snap: ColeHandle, pe: *mut ProcessEntry32W) -> i32 {
    cole_sys::log::cole_trace_api("Process32NextW");
    if pe.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    loop {
        let cur = SNAP_PROC_POS.fetch_add(1, Ordering::AcqRel);
        if cur == 0 || cur >= MAX_SHM_PROCS {
            set_last_error(ERROR_NO_MORE_FILES);
            return 0;
        }
        if fill_proc_entry_from_slot(cur, pe) {
            return 1;
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Process32First(snap: ColeHandle, pe: *mut ProcessEntry32A) -> i32 {
    cole_sys::log::cole_trace_api("Process32First");
    init_process_ipc();
    SNAP_PROC_POS.store(1, Ordering::Release);
    Process32Next(snap, pe)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Process32Next(snap: ColeHandle, pe: *mut ProcessEntry32A) -> i32 {
    cole_sys::log::cole_trace_api("Process32Next");
    if pe.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut pew = core::mem::zeroed::<ProcessEntry32W>();
    if Process32NextW(snap, &mut pew) == 0 {
        return 0;
    }
    ptr::write_bytes(pe as *mut u8, 0, core::mem::size_of::<ProcessEntry32A>());
    (*pe).dw_size = core::mem::size_of::<ProcessEntry32A>() as u32;
    (*pe).th32_process_id = pew.th32_process_id;
    (*pe).th32_parent_process_id = pew.th32_parent_process_id;
    (*pe).cnt_threads = pew.cnt_threads;
    (*pe).pc_pri_class_base = pew.pc_pri_class_base;
    for i in 0..259 {
        let w = pew.sz_exe_file[i];
        if w == 0 {
            break;
        }
        (*pe).sz_exe_file[i] = w as u8;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Module32FirstW(_snap: ColeHandle, me: *mut ModuleEntry32W) -> i32 {
    cole_sys::log::cole_trace_api("Module32FirstW");
    SNAP_MOD_POS.store(0, Ordering::Release);
    Module32NextW(_snap, me)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Module32NextW(_snap: ColeHandle, me: *mut ModuleEntry32W) -> i32 {
    cole_sys::log::cole_trace_api("Module32NextW");
    if me.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let idx = SNAP_MOD_POS.fetch_add(1, Ordering::AcqRel);
    let pool = crate::ext_hooks::pe_loader::ldr_pool_slice();
    if idx >= pool.len() {
        set_last_error(ERROR_NO_MORE_FILES);
        return 0;
    }
    let entry = &pool[idx];
    if entry.DllBase.is_null() {
        set_last_error(ERROR_NO_MORE_FILES);
        return 0;
    }
    ptr::write_bytes(me as *mut u8, 0, core::mem::size_of::<ModuleEntry32W>());
    (*me).dw_size = core::mem::size_of::<ModuleEntry32W>() as u32;
    (*me).th32_module_id = 1;
    (*me).th32_process_id = getpid() as u32;
    (*me).glbl_cnt_usage = 1;
    (*me).proccnt_usage = 1;
    (*me).mod_base_addr = entry.DllBase as *mut u8;
    (*me).mod_base_size = entry.SizeOfImage.max(0x1000);
    (*me).h_module = entry.DllBase;

    let me_ref = &mut *me;
    let bslice = entry.BaseDllName.as_slice();
    let bn = bslice.len().min(255);
    me_ref.sz_module[..bn].copy_from_slice(&bslice[..bn]);
    me_ref.sz_module[bn] = 0;

    let fslice = entry.FullDllName.as_slice();
    let fn_len = fslice.len().min(259);
    me_ref.sz_exe_path[..fn_len].copy_from_slice(&fslice[..fn_len]);
    me_ref.sz_exe_path[fn_len] = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Module32First(snap: ColeHandle, me: *mut ModuleEntry32A) -> i32 {
    cole_sys::log::cole_trace_api("Module32First");
    SNAP_MOD_POS.store(0, Ordering::Release);
    Module32Next(snap, me)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn Module32Next(snap: ColeHandle, me: *mut ModuleEntry32A) -> i32 {
    cole_sys::log::cole_trace_api("Module32Next");
    if me.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut mew = core::mem::zeroed::<ModuleEntry32W>();
    if Module32NextW(snap, &mut mew) == 0 {
        return 0;
    }
    ptr::write_bytes(me as *mut u8, 0, core::mem::size_of::<ModuleEntry32A>());
    (*me).dw_size = core::mem::size_of::<ModuleEntry32A>() as u32;
    (*me).th32_module_id = mew.th32_module_id;
    (*me).th32_process_id = mew.th32_process_id;
    (*me).glbl_cnt_usage = mew.glbl_cnt_usage;
    (*me).proccnt_usage = mew.proccnt_usage;
    (*me).mod_base_addr = mew.mod_base_addr;
    (*me).mod_base_size = mew.mod_base_size;
    (*me).h_module = mew.h_module;
    for i in 0..255 {
        let w = mew.sz_module[i];
        if w == 0 {
            break;
        }
        (*me).sz_module[i] = w as u8;
    }
    for i in 0..259 {
        let w = mew.sz_exe_path[i];
        if w == 0 {
            break;
        }
        (*me).sz_exe_path[i] = w as u8;
    }
    1
}
}

// ===========================================================================
// 7. NTDLL Low-Level Process/Thread/Memory/Sync APIs (Nt* / Zw*)
// ===========================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtAllocateVirtualMemory(
    process_handle: ColeHandle,
    base_address: *mut *mut c_void,
    _zero_bits: usize,
    region_size: *mut usize,
    allocation_type: u32,
    protect: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("NtAllocateVirtualMemory");
    if base_address.is_null() || region_size.is_null() {
        return 0xC000_000Du32 as i32; // STATUS_INVALID_PARAMETER
    }
    let req_addr = *base_address;
    let req_size = *region_size;
    let res = remote_virtual_alloc(process_handle, req_addr, req_size, allocation_type, protect);
    if res.is_null() {
        return 0xC000_0017u32 as i32; // STATUS_NO_MEMORY
    }
    *base_address = res;
    *region_size = (req_size.max(4096) + 0xFFF) & !0xFFF;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtFreeVirtualMemory(
    process_handle: ColeHandle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    free_type: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("NtFreeVirtualMemory");
    if base_address.is_null() || region_size.is_null() {
        return 0xC000_000Du32 as i32;
    }
    if remote_virtual_free(process_handle, *base_address, *region_size, free_type) != 0 {
        0
    } else {
        0xC000_000Du32 as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtProtectVirtualMemory(
    process_handle: ColeHandle,
    base_address: *mut *mut c_void,
    region_size: *mut usize,
    new_protect: u32,
    old_protect: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("NtProtectVirtualMemory");
    if base_address.is_null() || region_size.is_null() {
        return 0xC000_000Du32 as i32;
    }
    if remote_virtual_protect(process_handle, *base_address, *region_size, new_protect, old_protect) != 0 {
        0
    } else {
        0xC000_000Du32 as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtWriteVirtualMemory(
    process_handle: ColeHandle,
    base_address: *mut c_void,
    buffer: *const c_void,
    bytes_to_write: usize,
    bytes_written: *mut usize,
) -> i32 {
    cole_sys::log::cole_trace_api("NtWriteVirtualMemory");
    if remote_write_memory(process_handle, base_address, buffer, bytes_to_write, bytes_written) != 0 {
        0
    } else {
        0xC000_0022u32 as i32 // STATUS_ACCESS_DENIED
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtReadVirtualMemory(
    process_handle: ColeHandle,
    base_address: *const c_void,
    buffer: *mut c_void,
    bytes_to_read: usize,
    bytes_read: *mut usize,
) -> i32 {
    cole_sys::log::cole_trace_api("NtReadVirtualMemory");
    if remote_read_memory(process_handle, base_address, buffer, bytes_to_read, bytes_read) != 0 {
        0
    } else {
        0x8000_000Du32 as i32 // STATUS_PARTIAL_COPY
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtCreateThreadEx(
    thread_handle: *mut ColeHandle,
    _desired_access: u32,
    object_attributes: *mut c_void,
    process_handle: ColeHandle,
    start_routine: usize,
    argument: *mut c_void,
    create_flags: u32,
    _zero_bits: usize,
    stack_size: usize,
    _max_stack_size: usize,
    _attribute_list: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("NtCreateThreadEx");
    if thread_handle.is_null() {
        return 0xC000_000Du32 as i32;
    }
    let flags = if (create_flags & 0x5) != 0 { CREATE_SUSPENDED } else { 0 };
    let h = create_remote_thread_ipc(
        process_handle,
        object_attributes,
        stack_size,
        start_routine,
        argument,
        flags,
        ptr::null_mut(),
    );
    if h.is_null() {
        *thread_handle = ptr::null_mut();
        0xC000_0017u32 as i32
    } else {
        *thread_handle = h;
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtResumeThread(
    thread_handle: ColeHandle,
    suspend_count: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("NtResumeThread");
    let prev = crate::cole_sync::ResumeThread(thread_handle);
    if prev == 0xFFFF_FFFF {
        return 0xC000_0008u32 as i32; // STATUS_INVALID_HANDLE
    }
    if !suspend_count.is_null() {
        *suspend_count = prev;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtSuspendThread(
    thread_handle: ColeHandle,
    prev_suspend_count: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("NtSuspendThread");
    let prev = crate::cole_sync::SuspendThread(thread_handle);
    if prev == 0xFFFF_FFFF {
        return 0xC000_0008u32 as i32;
    }
    if !prev_suspend_count.is_null() {
        *prev_suspend_count = prev;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtGetContextThread(
    thread_handle: ColeHandle,
    context: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("NtGetContextThread");
    if crate::cole_sync::GetThreadContext(thread_handle, context) != 0 {
        0
    } else {
        0xC000_0008u32 as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtSetContextThread(
    thread_handle: ColeHandle,
    context: *const c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("NtSetContextThread");
    if crate::k32_ntdll::gnu_k32_set_thread_context(thread_handle, context) != 0 {
        0
    } else {
        0xC000_0008u32 as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtWaitForSingleObject(
    handle: ColeHandle,
    alertable: u8,
    timeout: *const i64,
) -> i32 {
    cole_sys::log::cole_trace_api("NtWaitForSingleObject");
    let ms = if timeout.is_null() {
        INFINITE
    } else {
        let t = *timeout;
        if t < 0 {
            ((-t) / 10_000) as u32
        } else {
            0
        }
    };
    let r = crate::cole_sync::WaitForSingleObjectEx(handle, ms, alertable as i32);
    if r == WAIT_FAILED {
        0xC000_0008u32 as i32
    } else {
        r as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtDuplicateObject(
    src_process: ColeHandle,
    src_handle: ColeHandle,
    dst_process: ColeHandle,
    target_handle: *mut ColeHandle,
    desired_access: u32,
    handle_attributes: u32,
    options: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("NtDuplicateObject");
    if crate::nt_sys::DuplicateHandle(
        src_process,
        src_handle,
        dst_process,
        target_handle,
        desired_access,
        if (handle_attributes & 2) != 0 { 1 } else { 0 },
        options,
    ) != 0
    {
        0
    } else {
        0xC000_0008u32 as i32
    }
}
}
