// ColeHostVtable (~12-16 funciones de libc host según especificación PDF)
// + ColeSharedRuntime en 0x7FFE_0800 compartido entre todos los .so del proceso
use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use crate::types::{
    COLE_SHARED_RUNTIME_VA, COLE_SHARED_USER_DATA_VA, ColeLdrEntry, SyncCell,
};

pub const COLE_HOST_VTABLE_VERSION: usize = 4;
pub const COLE_SHARED_RUNTIME_MAGIC: u64 = 0x434F_4C45_5254_3034; // "COLERT04"

/// Las únicas funciones de la libc del host (glibc o musl) permitidas en toda la arquitectura:
/// 1-4: malloc, free, calloc, realloc
/// 5-8: dlopen, dlsym, dlclose, dladdr
/// 9-13: pthread_create, pthread_join, pthread_detach, pthread_self, pthread_exit
/// 14-16: getaddrinfo, freeaddrinfo, getnameinfo
#[repr(C)]
#[derive(Copy, Clone)]
pub struct ColeHostVtable {
    pub version: usize,
    pub malloc: unsafe extern "C" fn(usize) -> *mut c_void,
    pub free: unsafe extern "C" fn(*mut c_void),
    pub calloc: unsafe extern "C" fn(usize, usize) -> *mut c_void,
    pub realloc: unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void,
    pub dlopen: unsafe extern "C" fn(*const u8, i32) -> *mut c_void,
    pub dlsym: unsafe extern "C" fn(*mut c_void, *const u8) -> *mut c_void,
    pub dlclose: unsafe extern "C" fn(*mut c_void) -> i32,
    pub dladdr: unsafe extern "C" fn(*const c_void, *mut c_void) -> i32,
    pub pthread_create: unsafe extern "C" fn(
        *mut usize,
        *const c_void,
        unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        *mut c_void,
    ) -> i32,
    pub pthread_join: unsafe extern "C" fn(usize, *mut *mut c_void) -> i32,
    pub pthread_detach: unsafe extern "C" fn(usize) -> i32,
    pub pthread_self: unsafe extern "C" fn() -> usize,
    pub pthread_exit: unsafe extern "C" fn(*mut c_void) -> !,
    pub getaddrinfo: unsafe extern "C" fn(
        *const u8,
        *const u8,
        *const c_void,
        *mut *mut c_void,
    ) -> i32,
    pub freeaddrinfo: unsafe extern "C" fn(*mut c_void),
    pub getnameinfo: unsafe extern "C" fn(
        *const u8,
        u32,
        *mut u8,
        u32,
        *mut u8,
        u32,
        i32,
    ) -> i32,
}

unsafe impl Sync for ColeHostVtable {}

unsafe extern "C" fn fallback_malloc(size: usize) -> *mut c_void {
    crate::alloc::mmap_alloc(size)
}
unsafe extern "C" fn fallback_free(ptr: *mut c_void) {
    crate::alloc::mmap_free(ptr)
}
unsafe extern "C" fn fallback_calloc(nmemb: usize, size: usize) -> *mut c_void {
    crate::alloc::mmap_calloc(nmemb, size)
}
unsafe extern "C" fn fallback_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    crate::alloc::mmap_realloc(ptr, size)
}
unsafe extern "C" fn fallback_dlopen(_filename: *const u8, _flags: i32) -> *mut c_void {
    core::ptr::null_mut()
}
unsafe extern "C" fn fallback_dlsym(_handle: *mut c_void, _symbol: *const u8) -> *mut c_void {
    core::ptr::null_mut()
}
unsafe extern "C" fn fallback_dlclose(_handle: *mut c_void) -> i32 {
    0
}
unsafe extern "C" fn fallback_dladdr(_addr: *const c_void, _info: *mut c_void) -> i32 {
    0
}
unsafe extern "C" fn fallback_pthread_create(
    _thread: *mut usize,
    _attr: *const c_void,
    _start: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    _arg: *mut c_void,
) -> i32 {
    -1
}
unsafe extern "C" fn fallback_pthread_join(_thread: usize, _retval: *mut *mut c_void) -> i32 {
    -1
}
unsafe extern "C" fn fallback_pthread_detach(_thread: usize) -> i32 {
    0
}
unsafe extern "C" fn fallback_pthread_self() -> usize {
    crate::syscall::mem_proc::gettid() as usize
}
unsafe extern "C" fn fallback_pthread_exit(_retval: *mut c_void) -> ! {
    crate::syscall::mem_proc::exit_group(0)
}
unsafe extern "C" fn fallback_getaddrinfo(
    _node: *const u8,
    _service: *const u8,
    _hints: *const c_void,
    _res: *mut *mut c_void,
) -> i32 {
    -1
}
unsafe extern "C" fn fallback_freeaddrinfo(_res: *mut c_void) {}
unsafe extern "C" fn fallback_getnameinfo(
    _sa: *const u8,
    _salen: u32,
    _host: *mut u8,
    _hostlen: u32,
    _serv: *mut u8,
    _servlen: u32,
    _flags: i32,
) -> i32 {
    -1
}

pub static FALLBACK_HOST_VTABLE: ColeHostVtable = ColeHostVtable {
    version: COLE_HOST_VTABLE_VERSION,
    malloc: fallback_malloc,
    free: fallback_free,
    calloc: fallback_calloc,
    realloc: fallback_realloc,
    dlopen: fallback_dlopen,
    dlsym: fallback_dlsym,
    dlclose: fallback_dlclose,
    dladdr: fallback_dladdr,
    pthread_create: fallback_pthread_create,
    pthread_join: fallback_pthread_join,
    pthread_detach: fallback_pthread_detach,
    pthread_self: fallback_pthread_self,
    pthread_exit: fallback_pthread_exit,
    getaddrinfo: fallback_getaddrinfo,
    freeaddrinfo: fallback_freeaddrinfo,
    getnameinfo: fallback_getnameinfo,
};

/// Estructura compartida en la mitad superior de la página 0x7FFE_0000 (offset 0x800, 2048 bytes)
/// para que todos los `.so` cargados en el proceso compartan el mismo `ColeHostVtable`,
/// `argc/argv/environ`, rutas del `.exe` / intérprete y callbacks de resolución sin duplicar estado.
#[repr(C)]
pub struct ColeSharedRuntime {
    pub magic: u64,
    pub host_vtable: *const ColeHostVtable,
    pub resolve_win_symbol_fn: Option<unsafe extern "C" fn(*const u8, usize) -> usize>,
    pub resolve_win_ordinal_fn: Option<unsafe extern "C" fn(*const u8, usize, u16) -> usize>,
    pub crt_argc: i32,
    pub _pad0: i32,
    pub crt_argv: *mut *mut u8,
    pub crt_environ: *mut *mut u8,
    pub ldr_entries_ptr: *mut ColeLdrEntry,
    pub ldr_pool_used_ptr: *mut usize,
    pub exe_win_len: usize,
    pub interp_abs_len: usize,
    pub interp_dir_len: usize,
    pub runtime_dir_len: usize,
    pub exe_win_path: [u8; 512],
    pub interp_abs_path: [u8; 256],
    pub interp_dir: [u8; 256],
    pub runtime_dir: [u8; 256],
    pub argv_storage: [*mut u8; 32],
    pub env_storage: [*mut u8; 64],
}

static LOCAL_VTABLE_PTR: AtomicUsize = AtomicUsize::new(0);
static SHARED_PAGE_READY: AtomicUsize = AtomicUsize::new(0);
static FALLBACK_SHARED_RT: SyncCell<ColeSharedRuntime> = SyncCell::new(ColeSharedRuntime {
    magic: COLE_SHARED_RUNTIME_MAGIC,
    host_vtable: &raw const FALLBACK_HOST_VTABLE,
    resolve_win_symbol_fn: None,
    resolve_win_ordinal_fn: None,
    crt_argc: 1,
    _pad0: 0,
    crt_argv: core::ptr::null_mut(),
    crt_environ: core::ptr::null_mut(),
    ldr_entries_ptr: core::ptr::null_mut(),
    ldr_pool_used_ptr: core::ptr::null_mut(),
    exe_win_len: 0,
    interp_abs_len: 0,
    interp_dir_len: 0,
    runtime_dir_len: 0,
    exe_win_path: [0; 512],
    interp_abs_path: [0; 256],
    interp_dir: [0; 256],
    runtime_dir: [0; 256],
    argv_storage: [core::ptr::null_mut(); 32],
    env_storage: [core::ptr::null_mut(); 64],
});

#[inline]
pub unsafe fn shared_runtime() -> &'static mut ColeSharedRuntime {
    let state = SHARED_PAGE_READY.load(Ordering::Acquire);
    let rt_ptr = COLE_SHARED_RUNTIME_VA as *mut ColeSharedRuntime;
    if state == 1 {
        return &mut *rt_ptr;
    }
    if state == 0 {
        // Intentar mapear la página 0x7FFE_0000 si aún no fue mapeada por ld-cole ni hostc
        let _ = crate::syscall::mem_proc::mmap(
            COLE_SHARED_USER_DATA_VA as *mut c_void,
            8192,
            crate::syscall::mem_proc::PROT_READ | crate::syscall::mem_proc::PROT_WRITE,
            crate::syscall::mem_proc::MAP_PRIVATE
                | crate::syscall::mem_proc::MAP_ANONYMOUS
                | crate::syscall::mem_proc::MAP_FIXED_NOREPLACE,
            -1,
            0,
        );
        // Verificar con mincore/msync o lectura directa si 0x7FFE_0000 está mapeada y escribible
        let ms = crate::syscall::raw::syscall3(
            crate::syscall::raw::nr::MSYNC,
            COLE_SHARED_USER_DATA_VA,
            8192,
            0,
        );
        if ms == 0 {
            if (*rt_ptr).magic != COLE_SHARED_RUNTIME_MAGIC {
                core::ptr::write_bytes(rt_ptr as *mut u8, 0, core::mem::size_of::<ColeSharedRuntime>());
                (*rt_ptr).magic = COLE_SHARED_RUNTIME_MAGIC;
                (*rt_ptr).host_vtable = &raw const FALLBACK_HOST_VTABLE;
                (*rt_ptr).crt_argc = 1;
            }
            SHARED_PAGE_READY.store(1, Ordering::Release);
            return &mut *rt_ptr;
        } else {
            SHARED_PAGE_READY.store(2, Ordering::Release);
        }
    }
    &mut *FALLBACK_SHARED_RT.get()
}

#[inline(always)]
pub fn register_host_vtable(vt: *const ColeHostVtable) {
    if !vt.is_null() {
        LOCAL_VTABLE_PTR.store(vt as usize, Ordering::Release);
        unsafe {
            let rt = shared_runtime();
            rt.host_vtable = vt;
        }
    }
}

#[inline(always)]
pub fn host_vtable() -> &'static ColeHostVtable {
    let p = LOCAL_VTABLE_PTR.load(Ordering::Acquire);
    if p != 0 {
        return unsafe { &*(p as *const ColeHostVtable) };
    }
    unsafe {
        let rt = shared_runtime();
        if !rt.host_vtable.is_null()
            && rt.host_vtable != (&raw const FALLBACK_HOST_VTABLE)
        {
            LOCAL_VTABLE_PTR.store(rt.host_vtable as usize, Ordering::Release);
            return &*rt.host_vtable;
        }
        &FALLBACK_HOST_VTABLE
    }
}

/// Hook de inicialización invocado por `ld-cole` al cargar cada `.so` con `dlopen`.
pub unsafe fn default_backend_init(vtable: *const ColeHostVtable) -> i32 {
    if vtable.is_null() {
        return -1;
    }
    register_host_vtable(vtable);
    0
}

#[inline]
pub fn register_win_symbol_resolver(
    sym_fn: unsafe extern "C" fn(*const u8, usize) -> usize,
    ord_fn: unsafe extern "C" fn(*const u8, usize, u16) -> usize,
) {
    unsafe {
        let rt = shared_runtime();
        rt.resolve_win_symbol_fn = Some(sym_fn);
        rt.resolve_win_ordinal_fn = Some(ord_fn);
    }
}

#[inline]
pub unsafe fn resolve_win_symbol(name: &[u8]) -> usize {
    let rt = shared_runtime();
    if let Some(f) = rt.resolve_win_symbol_fn {
        f(name.as_ptr(), name.len())
    } else {
        0
    }
}

#[inline]
pub unsafe fn resolve_win_ordinal(dll: &str, ordinal: u16) -> usize {
    let rt = shared_runtime();
    if let Some(f) = rt.resolve_win_ordinal_fn {
        f(dll.as_ptr(), dll.len(), ordinal)
    } else {
        0
    }
}

#[inline]
pub unsafe fn crt_argc() -> i32 {
    shared_runtime().crt_argc
}

#[inline]
pub unsafe fn crt_argv() -> *mut *mut u8 {
    shared_runtime().crt_argv
}

#[inline]
pub unsafe fn crt_environ() -> *mut *mut u8 {
    shared_runtime().crt_environ
}

#[inline]
pub fn exe_win_path_bytes() -> &'static [u8] {
    unsafe {
        let rt = shared_runtime();
        let n = rt.exe_win_len.min(rt.exe_win_path.len().saturating_sub(1));
        &rt.exe_win_path[..n]
    }
}

#[inline]
pub fn cole_interp_abs_path_bytes() -> &'static [u8] {
    unsafe {
        let rt = shared_runtime();
        let n = rt.interp_abs_len.min(rt.interp_abs_path.len().saturating_sub(1));
        &rt.interp_abs_path[..n]
    }
}

#[inline]
pub fn cole_interp_dir_bytes() -> &'static [u8] {
    unsafe {
        let rt = shared_runtime();
        let n = rt.interp_dir_len.min(rt.interp_dir.len().saturating_sub(1));
        &rt.interp_dir[..n]
    }
}

#[inline]
pub fn cole_runtime_dir_bytes() -> &'static [u8] {
    unsafe {
        let rt = shared_runtime();
        let n = rt.runtime_dir_len.min(rt.runtime_dir.len().saturating_sub(1));
        &rt.runtime_dir[..n]
    }
}



static GS_ACTIVE: AtomicUsize = AtomicUsize::new(0);

#[inline(always)]
pub fn mark_gs_active() {
    GS_ACTIVE.store(1, Ordering::Release);
    unsafe {
        let rt = shared_runtime();
        rt._pad0 = 1;
    }
}

#[inline(always)]
pub fn is_gs_active() -> bool {
    if GS_ACTIVE.load(Ordering::Acquire) != 0 {
        return true;
    }
    if SHARED_PAGE_READY.load(Ordering::Acquire) == 1 {
        unsafe {
            let rt = &*(COLE_SHARED_RUNTIME_VA as *const ColeSharedRuntime);
            if rt._pad0 != 0 {
                GS_ACTIVE.store(1, Ordering::Release);
                return true;
            }
        }
    }
    false
}
