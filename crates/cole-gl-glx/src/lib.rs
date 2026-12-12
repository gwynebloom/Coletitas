//! no volátiles MS x64 (`rdi`, `rsi`, `xmm6`..`xmm15`).
//! Incluye traductor JIT de ABI `win64` -> `sysv64` con preservación completa de registros
//! sobre `libvulkan.so.1` de Linux para DXVK (`dxgi.dll`, `d3d11.dll`, `d3d10core.dll`, `d3d9.dll`, `d3d8.dll`).
//! puente `vulkan-1.dll` (`vk*` + `VK_KHR_win32_surface` -> `VK_KHR_wayland_surface`)
//! `libcole-gl.so` — Puente `OPENGL32.dll` (`wgl*` + `gl*`) sobre EGL/Wayland y
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, suspicious_runtime_symbol_definitions, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

use cole_sys::posix::*;
use cole_sys::vtable::{ColeHostVtable, register_host_vtable};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub struct SyncCell<T>(pub UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    pub const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }
    #[inline(always)]
    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

const RTLD_LAZY: i32 = 1;
const RTLD_NOW: i32 = 2;
const RTLD_GLOBAL: i32 = 0x100;

const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const PROT_EXEC: i32 = 0x4;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;



static GL_VERBOSE_LOG: AtomicI32 = AtomicI32::new(0);

#[inline]
fn gl_verbose_enabled() -> bool {
    let st = GL_VERBOSE_LOG.load(Ordering::Relaxed);
    if st != 0 {
        return st > 0;
    }
    let on = unsafe {
        let e1 = getenv(b"COLE_LOG\0".as_ptr());
        let e2 = getenv(b"COLE_TRACE\0".as_ptr());
        let e3 = getenv(b"COLE_VK_LOG\0".as_ptr());
        (!e1.is_null() && *e1 != 0 && *e1 != b'0')
            || (!e2.is_null() && *e2 != 0 && *e2 != b'0')
            || (!e3.is_null() && *e3 != 0 && *e3 != b'0')
    };
    GL_VERBOSE_LOG.store(if on { 1 } else { -1 }, Ordering::Relaxed);
    on
}

#[inline]
fn is_gl_error(msg: &str) -> bool {
    let mb = msg.as_bytes();
    let has = |n: &[u8]| -> bool {
        if mb.len() < n.len() { return false; }
        let mut i = 0usize;
        while i <= mb.len() - n.len() {
            if &mb[i..i + n.len()] == n { return true; }
            i += 1;
        }
        false
    };
    for pat in &[
        b"ERROR".as_slice(),
        b"FATAL",
        b"fallo",
        b"fall\xC3\xB3",
        b"no disponible",
        b"no encontrado",
        b"no devolvio",
        b"Causa probable",
        b"AVISO: WAYLAND_DISPLAY",
    ] {
        if has(pat) {
            return true;
        }
    }
    false
}

fn gl_log(msg: &str) {
    // Silenciar logs informativos de GL/Vulkan/vkmem por defecto (activar con COLE_LOG=1 o COLE_VK_LOG=1).
    if !gl_verbose_enabled() && !is_gl_error(msg) {
        return;
    }
    unsafe {
        let _ = write(2, b"[libcole-gl.so] ".as_ptr(), 16);
        let _ = write(2, msg.as_ptr(), msg.len());
        let _ = write(2, b"\n".as_ptr(), 1);
    }
}

/// Resuelve una vez el puntero `sysv64` real de `libvulkan.so` y lo cachea en `$cache`.
macro_rules! cached_raw {
    ($cache:ident, $dev:expr, $name:expr) => {{
        let mut r = $cache.load(Ordering::Relaxed);
        if r == 0 {
            r = lookup_raw_vk_device($dev, $name.as_ptr());
            if r != 0 {
                $cache.store(r, Ordering::Relaxed);
            }
        }
        r
    }};
}

// ===========================================================================
// Traductor JIT `win64` -> `sysv64` para funciones `vk*` y `gl*` de Linux
// ===========================================================================

#[unsafe(naked)]
unsafe extern "C" fn win64_to_sysv64_bridge() {
    core::arch::naked_asm!(
        // Al entrar desde el llamador MS x64 (`win64`), RSP % 16 == 8:
        //   [rsp + 0x00] = return address
        //   [rsp + 0x08] = shadow space slot 0 (preserva rdi)
        //   [rsp + 0x10] = shadow space slot 1 (preserva rsi)
        //   [rsp + 0x28] = arg5
        //   [rsp + 0x30] = arg6
        //   [rsp + 0x38..0x60] = arg7..arg12
        //   rax          = dirección de la función real sysv64 en libvulkan.so.1 / libGL.so.1
        // Reservamos 0xD8 bytes (216 = 13*16 + 8 -> RSP queda alineado a 16 bytes):
        //   [rsp + 0x00..0x28] = arg7..arg12 para el callee sysv64
        //   [rsp + 0x30..0xC0] = preservación de xmm6..xmm15 (no volátiles en win64, volátiles en sysv64)
        "mov [rsp + 0x08], rdi",
        "mov [rsp + 0x10], rsi",
        "mov rdi, rcx",
        "mov rsi, rdx",
        "mov rdx, r8",
        "mov rcx, r9",
        "mov r8, [rsp + 0x28]",
        "mov r9, [rsp + 0x30]",
        "sub rsp, 0xD8",
        "movaps [rsp + 0x30], xmm6",
        "movaps [rsp + 0x40], xmm7",
        "movaps [rsp + 0x50], xmm8",
        "movaps [rsp + 0x60], xmm9",
        "movaps [rsp + 0x70], xmm10",
        "movaps [rsp + 0x80], xmm11",
        "movaps [rsp + 0x90], xmm12",
        "movaps [rsp + 0xA0], xmm13",
        "movaps [rsp + 0xB0], xmm14",
        "movaps [rsp + 0xC0], xmm15",
        "mov r10, [rsp + 0x110]",
        "mov [rsp + 0x00], r10",
        "mov r10, [rsp + 0x118]",
        "mov [rsp + 0x08], r10",
        "mov r10, [rsp + 0x120]",
        "mov [rsp + 0x10], r10",
        "mov r10, [rsp + 0x128]",
        "mov [rsp + 0x18], r10",
        "mov r10, [rsp + 0x130]",
        "mov [rsp + 0x20], r10",
        "mov r10, [rsp + 0x138]",
        "mov [rsp + 0x28], r10",
        "call rax",
        "movaps xmm6, [rsp + 0x30]",
        "movaps xmm7, [rsp + 0x40]",
        "movaps xmm8, [rsp + 0x50]",
        "movaps xmm9, [rsp + 0x60]",
        "movaps xmm10, [rsp + 0x70]",
        "movaps xmm11, [rsp + 0x80]",
        "movaps xmm12, [rsp + 0x90]",
        "movaps xmm13, [rsp + 0xA0]",
        "movaps xmm14, [rsp + 0xB0]",
        "movaps xmm15, [rsp + 0xC0]",
        "add rsp, 0xD8",
        "mov rdi, [rsp + 0x08]",
        "mov rsi, [rsp + 0x10]",
        "ret",
    );
}

const MAX_THUNKS: usize = 8192;
const THUNK_SLOT_SIZE: usize = 32;

#[derive(Copy, Clone)]
struct ThunkEntry {
    sysv_target: usize,
    win64_thunk: usize,
}

static THUNK_PAGE: AtomicUsize = AtomicUsize::new(0);
static THUNK_COUNT: AtomicUsize = AtomicUsize::new(0);
static THUNK_TABLE: SyncCell<[ThunkEntry; MAX_THUNKS]> = SyncCell::new([
    ThunkEntry {
        sysv_target: 0,
        win64_thunk: 0,
    };
    MAX_THUNKS
]);

pub unsafe fn wrap_sysv64_to_win64(sysv_fn: usize) -> usize {
    if sysv_fn == 0 {
        return 0;
    }
    let used = THUNK_COUNT.load(Ordering::Acquire);
    let table = &mut *THUNK_TABLE.get();
    for i in 0..used {
        if table[i].sysv_target == sysv_fn {
            return table[i].win64_thunk;
        }
    }
    if used >= MAX_THUNKS {
        return sysv_fn;
    }

    let mut page = THUNK_PAGE.load(Ordering::Acquire);
    if page == 0 {
        let ptr = mmap(
            ptr::null_mut(),
            MAX_THUNKS * THUNK_SLOT_SIZE,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if ptr.is_null() || (ptr as usize) == usize::MAX {
            return sysv_fn;
        }
        page = ptr as usize;
        THUNK_PAGE.store(page, Ordering::Release);
    }

    let slot_addr = page + used * THUNK_SLOT_SIZE;
    let code = slot_addr as *mut u8;
    let bridge_addr = win64_to_sysv64_bridge as *const () as usize;

    // movabs rax, sysv_fn (48 B8 <u64>)
    *code.add(0) = 0x48;
    *code.add(1) = 0xB8;
    core::ptr::write_unaligned(code.add(2) as *mut u64, sysv_fn as u64);

    // movabs r11, bridge_addr (49 BB <u64>)
    *code.add(10) = 0x49;
    *code.add(11) = 0xBB;
    core::ptr::write_unaligned(code.add(12) as *mut u64, bridge_addr as u64);

    // jmp r11 (41 FF E3)
    *code.add(20) = 0x41;
    *code.add(21) = 0xFF;
    *code.add(22) = 0xE3;

    table[used] = ThunkEntry {
        sysv_target: sysv_fn,
        win64_thunk: slot_addr,
    };
    THUNK_COUNT.store(used + 1, Ordering::Release);
    slot_addr
}

// ===========================================================================
// Subsistema `vulkan-1.dll` -> `libvulkan.so.1` (para DXVK PE32+ x64)
// ===========================================================================

type PfnVkGetInstanceProcAddrSysv =
    unsafe extern "C" fn(instance: *mut c_void, p_name: *const u8) -> *mut c_void;
type PfnVkGetDeviceProcAddrSysv =
    unsafe extern "C" fn(device: *mut c_void, p_name: *const u8) -> *mut c_void;

static VK_BACKEND_INIT: AtomicI32 = AtomicI32::new(0);
static LIBVULKAN_HANDLE: AtomicUsize = AtomicUsize::new(0);
static LAST_VK_INSTANCE: AtomicUsize = AtomicUsize::new(0);
static LAST_VK_DEVICE: AtomicUsize = AtomicUsize::new(0);

static FN_VK_GET_INSTANCE_PROC_ADDR: SyncCell<Option<PfnVkGetInstanceProcAddrSysv>> =
    SyncCell::new(None);
static FN_VK_GET_DEVICE_PROC_ADDR: SyncCell<Option<PfnVkGetDeviceProcAddrSysv>> =
    SyncCell::new(None);

#[repr(C)]
#[derive(Copy, Clone)]
pub struct VkExtensionProperties {
    pub extension_name: [u8; 256],
    pub spec_version: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct VkInstanceCreateInfo {
    pub s_type: u32,
    pub p_next: *const c_void,
    pub flags: u32,
    pub p_application_info: *const c_void,
    pub enabled_layer_count: u32,
    pub pp_enabled_layer_names: *const *const u8,
    pub enabled_extension_count: u32,
    pub pp_enabled_extension_names: *const *const u8,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct VkDeviceCreateInfo {
    pub s_type: u32,
    pub p_next: *const c_void,
    pub flags: u32,
    pub queue_create_info_count: u32,
    pub p_queue_create_infos: *const c_void,
    pub enabled_layer_count: u32,
    pub pp_enabled_layer_names: *const *const u8,
    pub enabled_extension_count: u32,
    pub pp_enabled_extension_names: *const *const u8,
    pub p_enabled_features: *const c_void,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct VkWin32SurfaceCreateInfoKHR {
    pub s_type: u32,
    pub p_next: *const c_void,
    pub flags: u32,
    pub hinstance: usize,
    pub hwnd: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VkWaylandSurfaceCreateInfoKHR {
    s_type: u32,
    p_next: *const c_void,
    flags: u32,
    display: *mut c_void,
    surface: *mut c_void,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct VkPhysicalDeviceSurfaceInfo2KHR {
    pub s_type: u32,
    pub p_next: *const c_void,
    pub surface: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VkBaseHeader {
    s_type: u32,
    p_next: *mut VkBaseHeader,
}

unsafe fn ensure_vulkan_lib() -> bool {
    let st = VK_BACKEND_INIT.load(Ordering::Acquire);
    if st == 1 {
        return true;
    }
    if st == -1 {
        return false;
    }

    let mut h_vk = dlopen(b"libvulkan.so.1\0".as_ptr(), RTLD_NOW | RTLD_GLOBAL);
    if h_vk.is_null() {
        h_vk = dlopen(b"libvulkan.so\0".as_ptr(), RTLD_NOW | RTLD_GLOBAL);
    }
    if h_vk.is_null() {
        gl_log("ERROR: No se pudo cargar libvulkan.so.1 en el sistema Linux");
        VK_BACKEND_INIT.store(-1, Ordering::Release);
        return false;
    }

    LIBVULKAN_HANDLE.store(h_vk as usize, Ordering::Release);
    let gipa = dlsym(h_vk, b"vkGetInstanceProcAddr\0".as_ptr());
    let gdpa = dlsym(h_vk, b"vkGetDeviceProcAddr\0".as_ptr());
    if gipa.is_null() {
        gl_log("ERROR: libvulkan.so.1 no exporta vkGetInstanceProcAddr");
        VK_BACKEND_INIT.store(-1, Ordering::Release);
        return false;
    }
    *FN_VK_GET_INSTANCE_PROC_ADDR.get() = Some(core::mem::transmute(gipa));
    if !gdpa.is_null() {
        *FN_VK_GET_DEVICE_PROC_ADDR.get() = Some(core::mem::transmute(gdpa));
    }

    VK_BACKEND_INIT.store(1, Ordering::Release);
    gl_log("libvulkan.so.1 enlazada correctamente (puente vulkan-1.dll activo)");
    true
}

unsafe fn lookup_raw_vk_instance(instance: *mut c_void, name_cstr: *const u8) -> usize {
    if !ensure_vulkan_lib() {
        return 0;
    }
    let inst = if !instance.is_null() {
        instance
    } else {
        LAST_VK_INSTANCE.load(Ordering::Acquire) as *mut c_void
    };
    if let Some(gipa) = *FN_VK_GET_INSTANCE_PROC_ADDR.get() {
        let p = gipa(inst, name_cstr);
        if !p.is_null() {
            return p as usize;
        }
        if !inst.is_null() {
            let p0 = gipa(ptr::null_mut(), name_cstr);
            if !p0.is_null() {
                return p0 as usize;
            }
        }
    }
    let h_vk = LIBVULKAN_HANDLE.load(Ordering::Acquire) as *mut c_void;
    if !h_vk.is_null() {
        let p = dlsym(h_vk, name_cstr);
        if !p.is_null() {
            return p as usize;
        }
    }
    0
}

unsafe fn lookup_raw_vk_device(device: *mut c_void, name_cstr: *const u8) -> usize {
    if !ensure_vulkan_lib() {
        return 0;
    }
    let dev = if !device.is_null() {
        device
    } else {
        LAST_VK_DEVICE.load(Ordering::Acquire) as *mut c_void
    };
    if !dev.is_null() {
        if let Some(gdpa) = *FN_VK_GET_DEVICE_PROC_ADDR.get() {
            let p = gdpa(dev, name_cstr);
            if !p.is_null() {
                return p as usize;
            }
        }
    }
    lookup_raw_vk_instance(ptr::null_mut(), name_cstr)
}

unsafe fn cstr_slice<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return b"";
    }
    let mut len = 0usize;
    while len < 256 && *p.add(len) != 0 {
        len += 1;
    }
    core::slice::from_raw_parts(p, len)
}

fn is_win32_only_vk_extension(ext: &[u8]) -> bool {
    ext == b"VK_KHR_external_memory_win32"
        || ext == b"VK_KHR_external_semaphore_win32"
        || ext == b"VK_KHR_external_fence_win32"
        || ext == b"VK_KHR_win32_keyed_mutex"
        || ext == b"VK_EXT_full_screen_exclusive"
        || ext == b"VK_NV_acquire_winrt_display"
}

pub unsafe extern "win64" fn cole_vkEnumerateInstanceVersion(p_api_version: *mut u32) -> i32 {
    if p_api_version.is_null() {
        return -3;
    }
    let raw = lookup_raw_vk_instance(ptr::null_mut(), b"vkEnumerateInstanceVersion\0".as_ptr());
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut u32) -> i32 = core::mem::transmute(raw);
        return f(p_api_version);
    }
    *p_api_version = (1 << 22) | (3 << 12); // Vulkan 1.3.0
    0
}

pub unsafe extern "win64" fn cole_vkEnumerateInstanceLayerProperties(
    p_property_count: *mut u32,
    p_properties: *mut c_void,
) -> i32 {
    let raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkEnumerateInstanceLayerProperties\0".as_ptr(),
    );
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut u32, *mut c_void) -> i32 = core::mem::transmute(raw);
        return f(p_property_count, p_properties);
    }
    if !p_property_count.is_null() {
        *p_property_count = 0;
    }
    0
}

pub unsafe extern "win64" fn cole_vkEnumerateInstanceExtensionProperties(
    p_layer_name: *const u8,
    p_property_count: *mut u32,
    p_properties: *mut VkExtensionProperties,
) -> i32 {
    let raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkEnumerateInstanceExtensionProperties\0".as_ptr(),
    );
    if raw == 0 {
        if !p_property_count.is_null() {
            *p_property_count = 0;
        }
        return -3;
    }
    let f: unsafe extern "C" fn(*const u8, *mut u32, *mut VkExtensionProperties) -> i32 =
        core::mem::transmute(raw);
    let res = f(p_layer_name, p_property_count, p_properties);
    if res >= 0 && !p_properties.is_null() && !p_property_count.is_null() {
        let count = *p_property_count as usize;
        let mut wrote_win32 = false;
        for i in 0..count {
            let prop = &mut *p_properties.add(i);
            let name = cstr_slice(prop.extension_name.as_ptr());
            if name == b"VK_KHR_surface_maintenance1" || name == b"VK_EXT_surface_maintenance1" {
                prop.extension_name = [0u8; 256];
                let w = b"VK_KHR_surface";
                prop.extension_name[..w.len()].copy_from_slice(w);
                prop.spec_version = 25;
                continue;
            }
            if name == b"VK_KHR_wayland_surface" {
                prop.extension_name = [0u8; 256];
                let w = b"VK_KHR_win32_surface";
                prop.extension_name[..w.len()].copy_from_slice(w);
                prop.spec_version = 6;
                wrote_win32 = true;
            }
        }
        if !wrote_win32 {
            for i in 0..count {
                let prop = &mut *p_properties.add(i);
                let name = cstr_slice(prop.extension_name.as_ptr());
                if name == b"VK_KHR_xcb_surface" || name == b"VK_KHR_xlib_surface" {
                    prop.extension_name = [0u8; 256];
                    let w = b"VK_KHR_win32_surface";
                    prop.extension_name[..w.len()].copy_from_slice(w);
                    prop.spec_version = 6;
                    break;
                }
            }
        }
    }
    res
}

pub unsafe extern "win64" fn cole_vkCreateInstance(
    p_create_info: *const VkInstanceCreateInfo,
    _p_allocator: *const c_void,
    p_instance: *mut *mut c_void,
) -> i32 {
    if p_create_info.is_null() || p_instance.is_null() {
        return -3;
    }
    let raw = lookup_raw_vk_instance(ptr::null_mut(), b"vkCreateInstance\0".as_ptr());
    if raw == 0 {
        return -3;
    }

    // Consultar las extensiones de instancia realmente soportadas por libvulkan.so.1
    let mut avail_props = [VkExtensionProperties {
        extension_name: [0u8; 256],
        spec_version: 0,
    }; 64];
    let mut avail_count = 64u32;
    let raw_enum = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkEnumerateInstanceExtensionProperties\0".as_ptr(),
    );
    if raw_enum != 0 {
        let f_enum: unsafe extern "C" fn(*const u8, *mut u32, *mut VkExtensionProperties) -> i32 =
            core::mem::transmute(raw_enum);
        let _ = f_enum(ptr::null(), &mut avail_count, avail_props.as_mut_ptr());
    } else {
        avail_count = 0;
    }

    let is_avail = |target: &[u8]| -> bool {
        if avail_count == 0 {
            return !is_win32_only_vk_extension(target);
        }
        for i in 0..(avail_count as usize).min(64) {
            if cstr_slice(avail_props[i].extension_name.as_ptr()) == target {
                return true;
            }
        }
        false
    };

    let mut ci = *p_create_info;
    let mut ext_ptrs: [*const u8; 64] = [ptr::null(); 64];
    let mut out_ext_count = 0usize;

    let req_count = (ci.enabled_extension_count as usize).min(60);
    if !ci.pp_enabled_extension_names.is_null() {
        for i in 0..req_count {
            let p_ext = *ci.pp_enabled_extension_names.add(i);
            if p_ext.is_null() {
                continue;
            }
            let ext_s = cstr_slice(p_ext);
            if ext_s == b"VK_KHR_win32_surface" {
                if is_avail(b"VK_KHR_wayland_surface") {
                    ext_ptrs[out_ext_count] = b"VK_KHR_wayland_surface\0".as_ptr();
                    out_ext_count += 1;
                }
                continue;
            }
            if is_win32_only_vk_extension(ext_s)
                || ext_s == b"VK_EXT_debug_utils"
                || ext_s == b"VK_KHR_surface_maintenance1"
                || ext_s == b"VK_EXT_surface_maintenance1"
            {
                continue;
            }
            if is_avail(ext_s) {
                ext_ptrs[out_ext_count] = p_ext;
                out_ext_count += 1;
            }
        }
    }

    ci.enabled_extension_count = out_ext_count as u32;
    ci.pp_enabled_extension_names = if out_ext_count > 0 {
        ext_ptrs.as_ptr()
    } else {
        ptr::null()
    };

    // Si p_next es VkDebugUtilsMessengerCreateInfoEXT (sType = 1000128004), omitirlo para no
    // invocar un callback win64 desde libvulkan sysv64.
    while !ci.p_next.is_null() {
        let hdr = ci.p_next as *const VkBaseHeader;
        if (*hdr).s_type == 1000128004 {
            ci.p_next = (*hdr).p_next as *const c_void;
        } else {
            break;
        }
    }

    let f: unsafe extern "C" fn(*const VkInstanceCreateInfo, *const c_void, *mut *mut c_void) -> i32 =
        core::mem::transmute(raw);
    let res = f(&ci, ptr::null(), p_instance);
    if res == 0 && !p_instance.is_null() {
        LAST_VK_INSTANCE.store(*p_instance as usize, Ordering::Release);
        if let Some(gipa) = *FN_VK_GET_INSTANCE_PROC_ADDR.get() {
            let gdpa = gipa(*p_instance, b"vkGetDeviceProcAddr\0".as_ptr());
            if !gdpa.is_null() {
                *FN_VK_GET_DEVICE_PROC_ADDR.get() = Some(core::mem::transmute(gdpa));
            }
        }
        gl_log("vkCreateInstance -> OK (VK_KHR_wayland_surface activo)");
    } else {
        gl_log("vkCreateInstance -> fallo");
    }
    res
}

#[inline]
fn vk_gpu_tier(device_type: u32) -> u32 {
    match device_type {
        2 => 0, // VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU (dGPU dedicada: maxima prioridad)
        1 => 1, // VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU (iGPU / APU)
        3 => 2, // VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU (VirtIO-GPU Venus / VirGL en VM)
        0 => 3, // VK_PHYSICAL_DEVICE_TYPE_OTHER
        4 => 4, // VK_PHYSICAL_DEVICE_TYPE_CPU (Lavapipe / llvmpipe: solo fallback final)
        _ => 5,
    }
}

pub unsafe extern "win64" fn cole_vkEnumeratePhysicalDevices(
    instance: *mut c_void,
    p_physical_device_count: *mut u32,
    p_physical_devices: *mut *mut c_void,
) -> i32 {
    let raw = lookup_raw_vk_instance(instance, b"vkEnumeratePhysicalDevices\0".as_ptr());
    if raw == 0 {
        if !p_physical_device_count.is_null() {
            *p_physical_device_count = 0;
        }
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, *mut u32, *mut *mut c_void) -> i32 =
        core::mem::transmute(raw);
    let res = f(instance, p_physical_device_count, p_physical_devices);
    if res >= 0 && !p_physical_devices.is_null() && !p_physical_device_count.is_null() {
        let count = (*p_physical_device_count as usize).min(16);
        if count > 1 {
            let raw_props = lookup_raw_vk_instance(
                instance,
                b"vkGetPhysicalDeviceProperties\0".as_ptr(),
            );
            if raw_props != 0 {
                let get_props: unsafe extern "C" fn(*mut c_void, *mut u64) =
                    core::mem::transmute(raw_props);
                let mut scores = [(5u32, 0u32); 16]; // (tier asc, apiVersion desc)
                let mut buf = [0u64; 128];
                for i in 0..count {
                    let dev = *p_physical_devices.add(i);
                    if !dev.is_null() {
                        buf[0] = 0;
                        buf[1] = 0;
                        buf[2] = 0;
                        get_props(dev, buf.as_mut_ptr());
                        let pb = buf.as_ptr() as *const u8;
                        let api_ver = core::ptr::read_unaligned(pb as *const u32);
                        let dev_type = core::ptr::read_unaligned(pb.add(16) as *const u32);
                        scores[i] = (vk_gpu_tier(dev_type), api_ver);
                    }
                }
                // Ordenar por tier optimo (dGPU > iGPU > VirtualGPU > Other > CPU) y mayor apiVersion.
                for i in 1..count {
                    let mut j = i;
                    while j > 0 {
                        let better = scores[j].0 < scores[j - 1].0
                            || (scores[j].0 == scores[j - 1].0 && scores[j].1 > scores[j - 1].1);
                        if !better {
                            break;
                        }
                        let tmp_d = *p_physical_devices.add(j - 1);
                        *p_physical_devices.add(j - 1) = *p_physical_devices.add(j);
                        *p_physical_devices.add(j) = tmp_d;
                        let tmp_s = scores[j - 1];
                        scores[j - 1] = scores[j];
                        scores[j] = tmp_s;
                        j -= 1;
                    }
                }
            }
        }
    }
    res
}

pub unsafe extern "win64" fn cole_vkEnumerateDeviceExtensionProperties(
    physical_device: *mut c_void,
    p_layer_name: *const u8,
    p_property_count: *mut u32,
    p_properties: *mut VkExtensionProperties,
) -> i32 {
    let raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkEnumerateDeviceExtensionProperties\0".as_ptr(),
    );
    if raw == 0 {
        if !p_property_count.is_null() {
            *p_property_count = 0;
        }
        return -3;
    }
    let f: unsafe extern "C" fn(
        *mut c_void,
        *const u8,
        *mut u32,
        *mut VkExtensionProperties,
    ) -> i32 = core::mem::transmute(raw);
    let res = f(physical_device, p_layer_name, p_property_count, p_properties);
    if res >= 0 && !p_properties.is_null() && !p_property_count.is_null() {
        let force_legacy_desc = {
            let e = sysx::getenv(b"COLE_VK_LEGACY_DESC\0".as_ptr());
            !e.is_null() && *e == b'1'
        };
        let force_modern_desc = {
            let e = sysx::getenv(b"COLE_VK_DESCRIPTOR_HEAP\0".as_ptr());
            !e.is_null() && *e == b'1'
        };
        let dev_type = {
            let mut dt = 4u32;
            let raw_p = lookup_raw_vk_instance(ptr::null_mut(), b"vkGetPhysicalDeviceProperties\0".as_ptr());
            if raw_p != 0 && !physical_device.is_null() {
                let mut buf = [0u64; 128];
                let gp: unsafe extern "C" fn(*mut c_void, *mut u64) = core::mem::transmute(raw_p);
                gp(physical_device, buf.as_mut_ptr());
                dt = core::ptr::read_unaligned((buf.as_ptr() as *const u8).add(16) as *const u32);
            }
            dt
        };
        // En dGPU (2) y VirtIO-GPU (3) habilitar descriptor_buffer/heap si el driver los soporta;
        // en iGPU (1) / CPU (4) usar Legacy por estabilidad salvo COLE_VK_DESCRIPTOR_HEAP=1.
        let allow_desc_heap = !force_legacy_desc && (force_modern_desc || dev_type == 2 || dev_type == 3);
        let count = *p_property_count as usize;
        let mut w_idx = 0usize;
        for i in 0..count {
            let mut prop = *p_properties.add(i);
            let name = cstr_slice(prop.extension_name.as_ptr());
            if !allow_desc_heap
                && (name == b"VK_EXT_descriptor_heap" || name == b"VK_EXT_descriptor_buffer")
            {
                continue;
            }
            if name == b"VK_KHR_swapchain_maintenance1" || name == b"VK_EXT_swapchain_maintenance1" {
                continue;
            }
            // Anunciar como win32 (DXVK/Unity threaded=1 necesita shared resources).
            // En CreateDevice se traduce a _fd y los handle types WIN32->OPAQUE_FD.
            if name == b"VK_KHR_external_memory_fd" {
                prop.extension_name = [0u8; 256];
                let w = b"VK_KHR_external_memory_win32";
                prop.extension_name[..w.len()].copy_from_slice(w);
                prop.spec_version = 1;
            } else if name == b"VK_KHR_external_semaphore_fd" {
                prop.extension_name = [0u8; 256];
                let w = b"VK_KHR_external_semaphore_win32";
                prop.extension_name[..w.len()].copy_from_slice(w);
                prop.spec_version = 1;
            } else if name == b"VK_KHR_external_fence_fd" {
                continue; // no hace falta para Muse Dash
            }
            *p_properties.add(w_idx) = prop;
            w_idx += 1;
        }
        *p_property_count = w_idx as u32;
    }
    res
}

pub unsafe extern "win64" fn cole_vkCreateDevice(
    physical_device: *mut c_void,
    p_create_info: *const VkDeviceCreateInfo,
    _p_allocator: *const c_void,
    p_device: *mut *mut c_void,
) -> i32 {
    if p_create_info.is_null() || p_device.is_null() {
        return -3;
    }
    let raw = lookup_raw_vk_instance(ptr::null_mut(), b"vkCreateDevice\0".as_ptr());
    if raw == 0 {
        return -3;
    }

    let mut ci = *p_create_info;
    let mut ext_ptrs: [*const u8; 128] = [ptr::null(); 128];
    let mut out_ext_count = 0usize;

    let req_count = (ci.enabled_extension_count as usize).min(124);
    if !ci.pp_enabled_extension_names.is_null() {
        for i in 0..req_count {
            let p_ext = *ci.pp_enabled_extension_names.add(i);
            if p_ext.is_null() {
                continue;
            }
            let ext_s = cstr_slice(p_ext);
            if ext_s == b"VK_KHR_external_memory_win32"
                || ext_s == b"VK_KHR_external_semaphore_win32"
                || ext_s == b"VK_KHR_swapchain_maintenance1"
                || ext_s == b"VK_EXT_swapchain_maintenance1"
            {
                continue;
            }
            if is_win32_only_vk_extension(ext_s) {
                continue;
            }
            ext_ptrs[out_ext_count] = p_ext;
            out_ext_count += 1;
        }
    }

    ci.enabled_extension_count = out_ext_count as u32;
    ci.pp_enabled_extension_names = if out_ext_count > 0 {
        ext_ptrs.as_ptr()
    } else {
        ptr::null()
    };

    let f: unsafe extern "C" fn(
        *mut c_void,
        *const VkDeviceCreateInfo,
        *const c_void,
        *mut *mut c_void,
    ) -> i32 = core::mem::transmute(raw);
    let res = f(physical_device, &ci, ptr::null(), p_device);
    if res == 0 && !p_device.is_null() {
        LAST_VK_DEVICE.store(*p_device as usize, Ordering::Release);
        DEVICE_N.fetch_add(1, Ordering::AcqRel);
        ensure_cfg();
        ensure_topology(physical_device);
        gl_log("vkCreateDevice -> OK");
    } else {
        gl_log("vkCreateDevice -> fallo");
    }
    res
}

pub unsafe extern "win64" fn cole_vkGetPhysicalDeviceWin32PresentationSupportKHR(
    _physical_device: *mut c_void,
    _queue_family_index: u32,
) -> u32 {
    1 // VK_TRUE
}

pub unsafe extern "win64" fn cole_vkCreateWin32SurfaceKHR(
    instance: *mut c_void,
    p_create_info: *const VkWin32SurfaceCreateInfoKHR,
    _p_allocator: *const c_void,
    p_surface: *mut u64,
) -> i32 {
    if p_surface.is_null() {
        return -3;
    }
    let hwnd = if !p_create_info.is_null() {
        (*p_create_info).hwnd
    } else {
        0
    };

    let mut wl_display: *mut c_void = ptr::null_mut();
    let mut wl_surface: *mut c_void = ptr::null_mut();
    let sym = dlsym(ptr::null_mut(), b"cole_ui_get_wayland\0".as_ptr());
    if !sym.is_null() {
        let get_wl: unsafe extern "C" fn(usize, *mut *mut c_void, *mut *mut c_void) -> i32 =
            core::mem::transmute(sym);
        let rc = get_wl(hwnd, &mut wl_display, &mut wl_surface);
        if rc != 0 || wl_display.is_null() || wl_surface.is_null() {
            gl_log("vkCreateWin32SurfaceKHR: cole_ui_get_wayland no devolvio wl_surface valida");
            return -3;
        }
    } else {
        gl_log("vkCreateWin32SurfaceKHR: simbolo cole_ui_get_wayland no encontrado");
        return -3;
    }

    let raw = lookup_raw_vk_instance(instance, b"vkCreateWaylandSurfaceKHR\0".as_ptr());
    if raw == 0 {
        gl_log("vkCreateWin32SurfaceKHR: vkCreateWaylandSurfaceKHR no disponible en libvulkan.so.1");
        return -3;
    }

    let wayland_ci = VkWaylandSurfaceCreateInfoKHR {
        s_type: 1000006000, // VK_STRUCTURE_TYPE_WAYLAND_SURFACE_CREATE_INFO_KHR
        p_next: ptr::null(),
        flags: 0,
        display: wl_display,
        surface: wl_surface,
    };

    let f: unsafe extern "C" fn(
        *mut c_void,
        *const VkWaylandSurfaceCreateInfoKHR,
        *const c_void,
        *mut u64,
    ) -> i32 = core::mem::transmute(raw);
    let res = f(instance, &wayland_ci, ptr::null(), p_surface);
    if res == 0 {
        gl_log("vkCreateWin32SurfaceKHR -> VK_KHR_wayland_surface creada OK");
    }
    res
}

pub unsafe extern "win64" fn cole_vkAcquireFullScreenExclusiveModeEXT(
    _device: *mut c_void,
    _swapchain: u64,
) -> i32 {
    0 // VK_SUCCESS
}

pub unsafe extern "win64" fn cole_vkReleaseFullScreenExclusiveModeEXT(
    _device: *mut c_void,
    _swapchain: u64,
) -> i32 {
    0 // VK_SUCCESS
}

pub unsafe extern "win64" fn cole_vkGetDeviceGroupSurfacePresentModes2EXT(
    _device: *mut c_void,
    _p_surface_info: *const c_void,
    p_modes: *mut u32,
) -> i32 {
    if !p_modes.is_null() {
        *p_modes = 1; // VK_DEVICE_GROUP_PRESENT_MODE_LOCAL_BIT_KHR
    }
    0
}

pub unsafe extern "win64" fn cole_vkGetPhysicalDeviceSurfacePresentModes2EXT(
    physical_device: *mut c_void,
    p_surface_info: *const VkPhysicalDeviceSurfaceInfo2KHR,
    p_present_mode_count: *mut u32,
    p_present_modes: *mut u32,
) -> i32 {
    if p_surface_info.is_null() {
        return -3;
    }
    let raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkGetPhysicalDeviceSurfacePresentModesKHR\0".as_ptr(),
    );
    if raw == 0 {
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, u64, *mut u32, *mut u32) -> i32 =
        core::mem::transmute(raw);
    f(
        physical_device,
        (*p_surface_info).surface,
        p_present_mode_count,
        p_present_modes,
    )
}

struct PNextRestore {
    slots: [(*mut VkBaseHeader, *mut VkBaseHeader); 8],
    count: usize,
}

impl PNextRestore {
    const fn new() -> Self {
        Self {
            slots: [(ptr::null_mut(), ptr::null_mut()); 8],
            count: 0,
        }
    }
    unsafe fn record(&mut self, prev: *mut VkBaseHeader, orig_next: *mut VkBaseHeader) {
        if self.count < self.slots.len() {
            self.slots[self.count] = (prev, orig_next);
            self.count += 1;
        }
    }
    unsafe fn restore(&self) {
        let mut i = self.count;
        while i > 0 {
            i -= 1;
            let (prev, orig_next) = self.slots[i];
            if !prev.is_null() {
                (*prev).p_next = orig_next;
            }
        }
    }
}

unsafe fn strip_win32_fullscreen_pnext(head: *mut VkBaseHeader) -> PNextRestore {
    let mut rest = PNextRestore::new();
    let mut prev = head;
    let mut guard = 0usize;
    while !prev.is_null() && guard < 32 {
        guard += 1;
        let next = (*prev).p_next;
        if next.is_null() {
            break;
        }
        let st = (*next).s_type;
        // VK_STRUCTURE_TYPE_SURFACE_FULL_SCREEN_EXCLUSIVE_INFO_EXT = 1000255000
        // VK_STRUCTURE_TYPE_SURFACE_FULL_SCREEN_EXCLUSIVE_WIN32_INFO_EXT = 1000255001
        // VK_STRUCTURE_TYPE_SURFACE_CAPABILITIES_FULL_SCREEN_EXCLUSIVE_EXT = 1000255002
        if st == 1000255000 || st == 1000255001 || st == 1000255002 {
            rest.record(prev, next);
            (*prev).p_next = (*next).p_next;
        } else {
            prev = next;
        }
    }
    rest
}

unsafe fn query_current_window_extent() -> (u32, u32) {
    let mut w = 1920i32;
    let mut h = 1080i32;
    let _ = query_cole_ui_hdc_surface(ptr::null_mut(), &mut w, &mut h);
    let cw = (w.clamp(64, 3840)) as u32;
    let ch = (h.clamp(64, 2160)) as u32;
    (cw, ch)
}

unsafe fn patch_vk_surface_capabilities(caps: *mut u8) {
    if caps.is_null() {
        return;
    }
    let (win_w, win_h) = query_current_window_extent();
    // VkSurfaceCapabilitiesKHR:
    // +8: currentExtent.width, +12: currentExtent.height
    // +16: minImageExtent.width, +20: minImageExtent.height
    // +24: maxImageExtent.width, +28: maxImageExtent.height
    let cur_w = core::ptr::read_unaligned(caps.add(8) as *const u32);
    let cur_h = core::ptr::read_unaligned(caps.add(12) as *const u32);
    if cur_w == 0 || cur_w == 0xFFFF_FFFF || cur_w > 3840 {
        core::ptr::write_unaligned(caps.add(8) as *mut u32, win_w);
    }
    if cur_h == 0 || cur_h == 0xFFFF_FFFF || cur_h > 2160 {
        core::ptr::write_unaligned(caps.add(12) as *mut u32, win_h);
    }
    let max_w = core::ptr::read_unaligned(caps.add(24) as *const u32);
    let max_h = core::ptr::read_unaligned(caps.add(28) as *const u32);
    if max_w > 3840 {
        core::ptr::write_unaligned(caps.add(24) as *mut u32, 3840);
    }
    if max_h > 2160 {
        core::ptr::write_unaligned(caps.add(28) as *mut u32, 2160);
    }
}

pub unsafe extern "win64" fn cole_vkGetPhysicalDeviceSurfaceCapabilitiesKHR(
    physical_device: *mut c_void,
    surface: u64,
    p_surface_capabilities: *mut u8,
) -> i32 {
    let raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkGetPhysicalDeviceSurfaceCapabilitiesKHR\0".as_ptr(),
    );
    if raw == 0 {
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, u64, *mut u8) -> i32 = core::mem::transmute(raw);
    let r = f(physical_device, surface, p_surface_capabilities);
    if r >= 0 {
        patch_vk_surface_capabilities(p_surface_capabilities);
    }
    r
}

pub unsafe extern "win64" fn cole_vkGetPhysicalDeviceSurfaceCapabilities2KHR(
    physical_device: *mut c_void,
    p_surface_info: *mut c_void,
    p_surface_capabilities: *mut c_void,
) -> i32 {
    let r1 = strip_win32_fullscreen_pnext(p_surface_info as *mut VkBaseHeader);
    let r2 = strip_win32_fullscreen_pnext(p_surface_capabilities as *mut VkBaseHeader);
    let raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkGetPhysicalDeviceSurfaceCapabilities2KHR\0".as_ptr(),
    );
    if raw == 0 {
        r2.restore();
        r1.restore();
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void) -> i32 =
        core::mem::transmute(raw);
    let res = f(physical_device, p_surface_info, p_surface_capabilities);
    r2.restore();
    r1.restore();
    if res >= 0 && !p_surface_capabilities.is_null() {
        // VkSurfaceCapabilities2KHR tiene surfaceCapabilities en offset 16
        patch_vk_surface_capabilities((p_surface_capabilities as *mut u8).add(16));
    }
    res
}

pub unsafe extern "win64" fn cole_vkCreateSwapchainKHR(
    device: *mut c_void,
    p_create_info: *mut c_void,
    _p_allocator: *const c_void,
    p_swapchain: *mut u64,
) -> i32 {
    let r1 = strip_win32_fullscreen_pnext(p_create_info as *mut VkBaseHeader);
    let raw = lookup_raw_vk_device(device, b"vkCreateSwapchainKHR\0".as_ptr());
    if raw == 0 {
        r1.restore();
        return -3;
    }
    if !p_create_info.is_null() {
        let b = p_create_info as *mut u8;
        let (win_w, win_h) = query_current_window_extent();
        let mut w = core::ptr::read_unaligned(b.add(44) as *const u32);
        let mut h = core::ptr::read_unaligned(b.add(48) as *const u32);
        if w == 0 || w > 3840 {
            w = win_w;
            core::ptr::write_unaligned(b.add(44) as *mut u32, w);
        }
        if h == 0 || h > 2160 {
            h = win_h;
            core::ptr::write_unaligned(b.add(48) as *mut u32, h);
        }
        // En VkSwapchainCreateInfoKHR (x64):
        // +56 es imageUsage (NO tocar; requiere VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT = 0x10).
        // +88 es presentMode: usamos VK_PRESENT_MODE_IMMEDIATE_KHR (0) para que RADV no se bloquee
        // esperando callbacks wl_surface.frame sobre el wl_display compartido, y sincronizamos en
        // cole_vkQueuePresentKHR al período real de refresco del monitor reportado por Wayland (wl_output).
        core::ptr::write_unaligned(b.add(88) as *mut u32, 0u32);
        let min_img = core::ptr::read_unaligned(b.add(32) as *const u32);
        let usage = core::ptr::read_unaligned(b.add(56) as *const u32);
        let mut lb = LogBuf::new();
        lb.s(b"[vkmem] vkCreateSwapchainKHR ").u(w as u64).s(b"x").u(h as u64)
            .s(b" minImg=").u(min_img as u64).s(b" usage=").u(usage as u64).s(b" mode=IMMEDIATE+MonitorHz");
        lb.emit();
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut u64) -> i32 =
        core::mem::transmute(raw);
    let r = f(device, p_create_info, ptr::null(), p_swapchain);
    r1.restore();
    gl_log_result("vkCreateSwapchainKHR", r, &SW_LAST_CREATE);
    r
}

static SW_LAST_CREATE: AtomicI32 = AtomicI32::new(i32::MIN);
static SW_LAST_ACQUIRE: AtomicI32 = AtomicI32::new(i32::MIN);
static SW_LAST_PRESENT: AtomicI32 = AtomicI32::new(i32::MIN);
static SW_ACQUIRE_N: AtomicU64 = AtomicU64::new(0);
static SW_PRESENT_N: AtomicU64 = AtomicU64::new(0);

/// Loguea solo cuando el VkResult cambia (evita inundar), con numero de llamadas acumuladas.
fn gl_log_result(name: &str, r: i32, last: &AtomicI32) {
    if last.swap(r, Ordering::Relaxed) == r {
        return;
    }
    let mut buf = [0u8; 160];
    let mut n = 0usize;
    for &b in name.as_bytes().iter().chain(b" -> VkResult=".iter()) {
        buf[n] = b;
        n += 1;
    }
    let mut v = r as i64;
    if v < 0 {
        buf[n] = b'-';
        n += 1;
        v = -v;
    }
    let mut tmp = [0u8; 20];
    let mut t = 0;
    if v == 0 {
        tmp[0] = b'0';
        t = 1;
    }
    while v > 0 {
        tmp[t] = b'0' + (v % 10) as u8;
        v /= 10;
        t += 1;
    }
    while t > 0 {
        t -= 1;
        buf[n] = tmp[t];
        n += 1;
    }
    let s = unsafe { core::str::from_utf8_unchecked(&buf[..n]) };
    gl_log(s);
}

pub unsafe extern "win64" fn cole_vkAcquireNextImageKHR(
    device: *mut c_void,
    swapchain: u64,
    timeout: u64,
    semaphore: u64,
    fence: u64,
    p_index: *mut u32,
) -> i32 {
    let raw = cached_raw!(RAW_ACQUIRE, device, b"vkAcquireNextImageKHR\0");
    if raw == 0 {
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, u64, u64, u64, u64, *mut u32) -> i32 =
        core::mem::transmute(raw);
    SW_ACQUIRE_N.fetch_add(1, Ordering::Relaxed);
    let r = f(device, swapchain, timeout, semaphore, fence, p_index);
    gl_log_result("vkAcquireNextImageKHR", r, &SW_LAST_ACQUIRE);
    r
}

static LAST_PRESENT_US: AtomicU64 = AtomicU64::new(0);
static COLE_UI_PUMP_FN: AtomicUsize = AtomicUsize::new(0);
static COLE_UI_PERIOD_FN: AtomicUsize = AtomicUsize::new(0);

fn mono_us() -> u64 {
    let mut ts = [0i64; 2];
    unsafe {
        sysx::clock_gettime(1, &mut ts);
    }
    (ts[0] as u64) * 1_000_000 + (ts[1] as u64) / 1_000
}

pub unsafe extern "win64" fn cole_vkQueuePresentKHR(
    queue: *mut c_void,
    p_present_info: *const c_void,
) -> i32 {
    let raw = cached_raw!(RAW_PRESENT, ptr::null_mut(), b"vkQueuePresentKHR\0");
    if raw == 0 {
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void) -> i32 = core::mem::transmute(raw);
    SW_PRESENT_N.fetch_add(1, Ordering::Relaxed);
    let r = f(queue, p_present_info);
    gl_log_result("vkQueuePresentKHR", r, &SW_LAST_PRESENT);

    // Bombear eventos Wayland (no bloqueante gracias a WL_PUMP_LOCK en cole-ui)
    let mut pump = COLE_UI_PUMP_FN.load(Ordering::Relaxed);
    if pump == 0 {
        let s = dlsym(ptr::null_mut(), b"cole_ui_pump\0".as_ptr());
        if !s.is_null() {
            pump = s as usize;
            COLE_UI_PUMP_FN.store(pump, Ordering::Relaxed);
        }
    }
    if pump != 0 {
        let pump_fn: unsafe extern "C" fn() = core::mem::transmute(pump);
        pump_fn();
    }

    // Sincronizar al período de refresco real del monitor reportado por Wayland (wl_output.mode),
    // adaptándose automáticamente a 60Hz, 75Hz, 120Hz, 144Hz, 240Hz, etc. en cualquier PC Linux.
    
    let mut period_fn = COLE_UI_PERIOD_FN.load(Ordering::Relaxed);
    if period_fn == 0 {
        let s = dlsym(ptr::null_mut(), b"cole_ui_get_frame_period_us\0".as_ptr());
        if !s.is_null() {
            period_fn = s as usize;
            COLE_UI_PERIOD_FN.store(period_fn, Ordering::Relaxed);
        }
    }
    let target_us: u64 = if period_fn != 0 {
        let get_period: unsafe extern "C" fn() -> u32 = core::mem::transmute(period_fn);
        get_period() as u64
    } else {
        16_666
    };
    // Wayland/Vulkan ya sincroniza VSync de forma nativa; el sleep por software solo se activa con COLE_VK_PACE=1.
    static PACE_ENABLED: AtomicI32 = AtomicI32::new(0);
    let pace_on = {
        let st = PACE_ENABLED.load(Ordering::Relaxed);
        if st != 0 {
            st > 0
        } else {
            let e = getenv(b"COLE_VK_PACE\0".as_ptr());
            let on = !e.is_null() && *e != 0 && *e != b'0';
            PACE_ENABLED.store(if on { 1 } else { -1 }, Ordering::Relaxed);
            on
        }
    };
    if pace_on && target_us > 1_000 {
        let now = mono_us();
        let prev = LAST_PRESENT_US.load(Ordering::Relaxed);
        if prev != 0 && now > prev {
            let elapsed = now - prev;
            if elapsed < target_us {
                let _ = usleep((target_us - elapsed) as u32);
            }
        }
        LAST_PRESENT_US.store(mono_us(), Ordering::Relaxed);
    }

    r
}

// Wrappers explícitos `extern "win64"` para comandos Vulkan con parámetros `f32` por valor
pub unsafe extern "win64" fn cole_vkCmdSetLineWidth(cmd: *mut c_void, line_width: f32) {
    let raw = cached_raw!(RAW_CMD_LINEW, ptr::null_mut(), b"vkCmdSetLineWidth\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, f32) = core::mem::transmute(raw);
        f(cmd, line_width);
    }
}

pub unsafe extern "win64" fn cole_vkCmdSetDepthBias(
    cmd: *mut c_void,
    constant_factor: f32,
    clamp: f32,
    slope_factor: f32,
) {
    let raw = cached_raw!(RAW_CMD_DBIAS, ptr::null_mut(), b"vkCmdSetDepthBias\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, f32, f32, f32) = core::mem::transmute(raw);
        f(cmd, constant_factor, clamp, slope_factor);
    }
}

pub unsafe extern "win64" fn cole_vkCmdSetDepthBounds(
    cmd: *mut c_void,
    min_depth_bounds: f32,
    max_depth_bounds: f32,
) {
    let raw = cached_raw!(RAW_CMD_DBOUNDS, ptr::null_mut(), b"vkCmdSetDepthBounds\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, f32, f32) = core::mem::transmute(raw);
        f(cmd, min_depth_bounds, max_depth_bounds);
    }
}

pub unsafe extern "win64" fn cole_vkCmdSetExtraPrimitiveOverestimationSizeEXT(
    cmd: *mut c_void,
    extra_primitive_overestimation_size: f32,
) {
    let raw = cached_raw!(
        RAW_CMD_OVEREST,
        ptr::null_mut(),
        b"vkCmdSetExtraPrimitiveOverestimationSizeEXT\0"
    );
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, f32) = core::mem::transmute(raw);
        f(cmd, extra_primitive_overestimation_size);
    }
}

pub unsafe extern "win64" fn cole_vkSetDeviceMemoryPriorityEXT(
    device: *mut c_void,
    memory: u64,
    priority: f32,
) {
    let raw = cached_raw!(RAW_MEM_PRIO, device, b"vkSetDeviceMemoryPriorityEXT\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, u64, f32) = core::mem::transmute(raw);
        f(device, memory, priority);
    }
}

static NEXT_VK_SHARED_IDX: AtomicUsize = AtomicUsize::new(0x100);

// WIN32 handle type bits that must become OPAQUE_FD (bit 0x1) for RADV.
const VK_EXT_MEM_WIN32_BITS: u32 = 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40; // win32/kmt/d3d*

unsafe fn convert_external_handle_types_u32(flags: u32) -> u32 {
    if flags == 0 {
        return 0;
    }
    let mut out = flags & !VK_EXT_MEM_WIN32_BITS;
    if (flags & VK_EXT_MEM_WIN32_BITS) != 0 {
        out |= 0x1; // OPAQUE_FD_BIT
    }
    // Si solo pedian win32, queda OPAQUE_FD; si ya tenian FD, se conserva.
    if out == 0 {
        out = 0x1;
    }
    out
}

/// Traduce pNext external win32 -> fd en vez de tirarlo.
/// - Quita structs solo-win32 (ExportMemoryWin32HandleInfo, etc.)
/// - En ExternalMemory*CreateInfo / ExportMemoryAllocateInfo: WIN32* -> OPAQUE_FD
unsafe fn strip_win32_external_pnext(head: *mut VkBaseHeader) -> PNextRestore {
    let mut rest = PNextRestore::new();
    let mut prev = head;
    let mut guard = 0usize;
    while !prev.is_null() && guard < 32 {
        guard += 1;
        let next = (*prev).p_next;
        if next.is_null() {
            break;
        }
        let st = (*next).s_type;
        // Structs exclusivos win32 que Linux no tiene: eliminar del chain
        // IMPORT/EXPORT_MEMORY_WIN32_HANDLE_INFO (1000073000/1000073001)
        // y otros win32-only cercanos
        if st == 1000073000
            || st == 1000073001
            || st == 1000075000
            || st == 1000077000
            || st == 1000078000
            || st == 1000078001
            || (st >= 1000072000 && st < 1000073000)
        {
            rest.record(prev, next);
            (*prev).p_next = (*next).p_next;
            continue;
        }
        // EXTERNAL_MEMORY_BUFFER_CREATE_INFO = 1000071000
        // EXTERNAL_MEMORY_IMAGE_CREATE_INFO  = 1000071001
        // EXPORT_MEMORY_ALLOCATE_INFO        = 1000071002
        // layout: sType u32, pNext ptr, handleTypes u32 @ offset 16
        if st == 1000071000 || st == 1000071001 || st == 1000071002 {
            let ht_ptr = (next as *mut u8).add(16) as *mut u32;
            let ht = core::ptr::read_unaligned(ht_ptr);
            let converted = convert_external_handle_types_u32(ht);
            if converted != ht {
                core::ptr::write_unaligned(ht_ptr, converted);
            }
        }
        prev = next;
    }
    rest
}

pub unsafe extern "win64" fn cole_vkGetPhysicalDeviceImageFormatProperties2(
    physical_device: *mut c_void,
    p_image_format_info: *mut u8,
    p_image_format_properties: *mut u8,
) -> i32 {
    let mut rest = PNextRestore::new();
    let mut ext_handle_type = 0u32;
    if !p_image_format_info.is_null() {
        let mut prev = p_image_format_info as *mut VkBaseHeader;
        let mut guard = 0usize;
        while !prev.is_null() && guard < 32 {
            guard += 1;
            let next = (*prev).p_next;
            if next.is_null() {
                break;
            }
            // VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO = 1000071000
            if (*next).s_type == 1000071000 {
                ext_handle_type = core::ptr::read_unaligned((next as *const u8).add(16) as *const u32);
                rest.record(prev, next);
                (*prev).p_next = (*next).p_next;
            } else {
                prev = next;
            }
        }
    }

    let mut ext_props_ptr: *mut u8 = ptr::null_mut();
    if !p_image_format_properties.is_null() {
        let mut prev = p_image_format_properties as *mut VkBaseHeader;
        let mut guard = 0usize;
        while !prev.is_null() && guard < 32 {
            guard += 1;
            let next = (*prev).p_next;
            if next.is_null() {
                break;
            }
            // VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES = 1000071001
            if (*next).s_type == 1000071001 {
                ext_props_ptr = next as *mut u8;
                rest.record(prev, next);
                (*prev).p_next = (*next).p_next;
            } else {
                prev = next;
            }
        }
    }

    let mut raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkGetPhysicalDeviceImageFormatProperties2\0".as_ptr(),
    );
    if raw == 0 {
        raw = lookup_raw_vk_instance(
            ptr::null_mut(),
            b"vkGetPhysicalDeviceImageFormatProperties2KHR\0".as_ptr(),
        );
    }
    if raw == 0 {
        rest.restore();
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, *const u8, *mut u8) -> i32 =
        core::mem::transmute(raw);
    let res = f(physical_device, p_image_format_info, p_image_format_properties);
    rest.restore();
    if res >= 0 && !ext_props_ptr.is_null() {
        let ht = if ext_handle_type != 0 { ext_handle_type } else { 0x6 };
        core::ptr::write_unaligned(ext_props_ptr.add(16) as *mut u32, 0x6);
        core::ptr::write_unaligned(ext_props_ptr.add(20) as *mut u32, ht);
        core::ptr::write_unaligned(ext_props_ptr.add(24) as *mut u32, ht);
    }
    res
}

pub unsafe extern "win64" fn cole_vkGetPhysicalDeviceExternalBufferProperties(
    physical_device: *mut c_void,
    p_external_buffer_info: *const u8,
    p_external_buffer_properties: *mut u8,
) {
    // Consultar al driver con OPAQUE_FD y reportar como si fuera win32.
    if p_external_buffer_properties.is_null() {
        return;
    }
    let mut raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkGetPhysicalDeviceExternalBufferProperties\0".as_ptr(),
    );
    if raw == 0 {
        raw = lookup_raw_vk_instance(
            ptr::null_mut(),
            b"vkGetPhysicalDeviceExternalBufferPropertiesKHR\0".as_ptr(),
        );
    }
    if raw != 0 && !p_external_buffer_info.is_null() {
        // Copiar info y forzar handleType = OPAQUE_FD en offset 24
        let mut info = [0u8; 32];
        core::ptr::copy_nonoverlapping(p_external_buffer_info, info.as_mut_ptr(), 32);
        core::ptr::write_unaligned(info.as_mut_ptr().add(24) as *mut u32, 0x1);
        let f: unsafe extern "C" fn(*mut c_void, *const u8, *mut u8) =
            core::mem::transmute(raw);
        f(physical_device, info.as_ptr(), p_external_buffer_properties);
        return;
    }
    // Fallback: exportable + importable + dedicated opcional
    core::ptr::write_unaligned(p_external_buffer_properties.add(16) as *mut u32, 0x6);
    core::ptr::write_unaligned(p_external_buffer_properties.add(20) as *mut u32, 0x1);
    core::ptr::write_unaligned(p_external_buffer_properties.add(24) as *mut u32, 0x3);
}

pub unsafe extern "win64" fn cole_vkGetPhysicalDeviceExternalSemaphoreProperties(
    _physical_device: *mut c_void,
    _p_external_semaphore_info: *const u8,
    p_external_semaphore_properties: *mut u8,
) {
    if !p_external_semaphore_properties.is_null() {
        core::ptr::write_unaligned(p_external_semaphore_properties.add(16) as *mut u32, 0);
        core::ptr::write_unaligned(p_external_semaphore_properties.add(20) as *mut u32, 0);
        core::ptr::write_unaligned(p_external_semaphore_properties.add(24) as *mut u32, 0);
    }
}

// ===========================================================================
// Gobernador de memoria de GPU (VkDeviceMemory / imagenes / buffers)
// ===========================================================================
// En una APU la "VRAM" es RAM del sistema (GTT): si DXVK pide de mas, el kernel no puede
// paginarla y el equipo entero se congela. Este modulo garantiza que eso no pase:
//
//  * Reserva ATOMICA y sin locks (CAS) por heap y por "pool de RAM del sistema" ANTES de llamar
//    al driver; si el driver falla se revierte con RAII (`Reservation::drop`). Ningun hilo de
//    DXVK puede sobrepasar el tope aunque compitan 4+ hilos.
//  * Topologia real (heaps / tipos) leida del driver; deteccion de UMA (iGPU/APU) vs dGPU.
//  * Presupuesto REAL: mitad de MemTotal para el pool de RAM compartida (o COLE_VK_MAX_MB),
//    mas una reserva intocable para el SO (max(1 GiB, MemTotal/8), o COLE_VK_RESERVE_MB) que se
//    comprueba contra MemAvailable de /proc/meminfo en cada chunk grande.
//  * VK_EXT_memory_budget dinamico hacia DXVK: DXVK ve el margen real que queda y se frena el
//    solo (libera chunks / usa bloques chicos) antes de que tengamos que rechazar nada.
//  * Chunks grandes se rechazan antes (80% / 90% del tope) para que DXVK baje a bloques
//    menores en vez de apurar el ultimo MB.
//  * COLE_VK_GOVERNOR=0 lo desactiva por completo; COLE_VK_LOG=1 loguea cada segundo.

mod sysx {
    pub use cole_sys::posix::*;
}

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

const MAX_HEAPS: usize = 16;
const MAX_TYPES: usize = 32;
const HEAP_FLAG_DEVICE_LOCAL: u32 = 0x1;
const VK_ERROR_OUT_OF_DEVICE_MEMORY: i32 = -2;
const VK_ERROR_INITIALIZATION_FAILED: i32 = -3;

// Estadisticas
static VM_LIVE: AtomicU64 = AtomicU64::new(0);
static VM_PEAK: AtomicU64 = AtomicU64::new(0);
static VM_ALLOC_N: AtomicU64 = AtomicU64::new(0);
static VM_FREE_N: AtomicU64 = AtomicU64::new(0);
static VM_REJECTED: AtomicU64 = AtomicU64::new(0);
static VM_TABLE_FULL: AtomicU64 = AtomicU64::new(0);
static IMG_NEW: AtomicU64 = AtomicU64::new(0);
static IMG_DEL: AtomicU64 = AtomicU64::new(0);
static BUF_NEW: AtomicU64 = AtomicU64::new(0);
static BUF_DEL: AtomicU64 = AtomicU64::new(0);
static BUF_BYTES: AtomicU64 = AtomicU64::new(0);
static IMG_EST_BYTES: AtomicU64 = AtomicU64::new(0); // estimado (4 B/pixel, +1/3 si hay mips)
static IMG_BIG_N: AtomicU64 = AtomicU64::new(0); // imagenes >= 1 Mpixel
static IMG_MSAA_N: AtomicU64 = AtomicU64::new(0);
static DIAG_DUMPED: AtomicI32 = AtomicI32::new(0);
static SUBMIT_N: AtomicU64 = AtomicU64::new(0);
static WAITF_N: AtomicU64 = AtomicU64::new(0);
static WAITS_N: AtomicU64 = AtomicU64::new(0);
static BIG_LOGS: AtomicU64 = AtomicU64::new(0);
static VM_LAST_LOG_MS: AtomicU64 = AtomicU64::new(0);

// Contabilidad viva
static SYS_LIVE: AtomicU64 = AtomicU64::new(0); // bytes que salen de la RAM del sistema
static HEAP_LIVE: [AtomicU64; MAX_HEAPS] = [const { AtomicU64::new(0) }; MAX_HEAPS];
static DEVICE_N: AtomicI32 = AtomicI32::new(0);

// Topologia del driver (tamanos SIN recortar)
static TOPO_READY: AtomicI32 = AtomicI32::new(0);
static HEAP_COUNT: AtomicU32 = AtomicU32::new(0);
static TYPE_COUNT: AtomicU32 = AtomicU32::new(0);
static HEAP_RAW_SIZE: [AtomicU64; MAX_HEAPS] = [const { AtomicU64::new(0) }; MAX_HEAPS];
static HEAP_FLAGS: [AtomicU32; MAX_HEAPS] = [const { AtomicU32::new(0) }; MAX_HEAPS];
static TYPE_HEAP: [AtomicU32; MAX_TYPES] = [const { AtomicU32::new(0) }; MAX_TYPES];
static PHYS_DEV: AtomicUsize = AtomicUsize::new(0);
static IS_UMA: AtomicI32 = AtomicI32::new(0); // 0 = ?, 1 = UMA, -1 = dGPU

// Configuracion (se calcula una vez)
static CFG_READY: AtomicI32 = AtomicI32::new(0);
static CFG_ENABLED: AtomicI32 = AtomicI32::new(1);
static CFG_USER_CAP: AtomicU64 = AtomicU64::new(0); // COLE_VK_MAX_MB (0 = auto)
static CFG_RESERVE: AtomicU64 = AtomicU64::new(GIB);
static CFG_MEM_TOTAL: AtomicU64 = AtomicU64::new(0);
static CFG_SYS_CAP: AtomicU64 = AtomicU64::new(u64::MAX);

// Cache de MemAvailable
static AVAIL_BYTES: AtomicU64 = AtomicU64::new(u64::MAX);
static AVAIL_MS: AtomicU64 = AtomicU64::new(0);

struct LogBuf {
    b: [u8; 320],
    n: usize,
}
impl LogBuf {
    fn new() -> Self {
        LogBuf { b: [0; 320], n: 0 }
    }
    fn s(&mut self, t: &[u8]) -> &mut Self {
        for &c in t {
            if self.n < self.b.len() {
                self.b[self.n] = c;
                self.n += 1;
            }
        }
        self
    }
    fn u(&mut self, mut v: u64) -> &mut Self {
        let mut tmp = [0u8; 20];
        let mut t = 0;
        if v == 0 {
            tmp[0] = b'0';
            t = 1;
        }
        while v > 0 {
            tmp[t] = b'0' + (v % 10) as u8;
            v /= 10;
            t += 1;
        }
        while t > 0 {
            t -= 1;
            if self.n < self.b.len() {
                self.b[self.n] = tmp[t];
                self.n += 1;
            }
        }
        self
    }
    fn emit(&self) {
        let st = unsafe { core::str::from_utf8_unchecked(&self.b[..self.n]) };
        gl_log(st);
    }
}

fn mono_ms() -> u64 {
    let mut ts = [0i64; 2];
    unsafe {
        sysx::clock_gettime(1, &mut ts);
    }
    (ts[0] as u64) * 1000 + (ts[1] as u64) / 1_000_000
}

// ---------------------------------------------------------------------------
// Tabla hash lock-free handle -> (tamano | heap | flags). Clave 0 = vacio, MAX = tumba.
// ---------------------------------------------------------------------------
const VM_TAB: usize = 1 << 16;
const VM_TOMB: u64 = u64::MAX;
static VM_KEYS: [AtomicU64; VM_TAB] = [const { AtomicU64::new(0) }; VM_TAB];
static VM_VALS: [AtomicU64; VM_TAB] = [const { AtomicU64::new(0) }; VM_TAB];

const PK_SIZE_MASK: u64 = (1 << 56) - 1;
const PK_HEAP_SHIFT: u32 = 56;
const PK_SYS_BIT: u64 = 1 << 60;

#[inline]
fn pk_pack(size: u64, heap: usize, sys: bool) -> u64 {
    (size & PK_SIZE_MASK) | ((heap as u64 & 0xF) << PK_HEAP_SHIFT) | if sys { PK_SYS_BIT } else { 0 }
}

#[inline]
fn vm_hash(h: u64) -> usize {
    ((h.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40) as usize) & (VM_TAB - 1)
}

fn vm_insert(h: u64, packed: u64) -> bool {
    if h == 0 || h == VM_TOMB {
        return false;
    }
    let mut i = vm_hash(h);
    let mut steps = 0usize;
    while steps < VM_TAB {
        let k = VM_KEYS[i].load(Ordering::Acquire);
        if k == 0 || k == VM_TOMB {
            if VM_KEYS[i]
                .compare_exchange(k, h, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                VM_VALS[i].store(packed, Ordering::Release);
                return true;
            }
            steps += 1;
            continue; // otro hilo gano este slot: reintentar el mismo
        }
        if k == h {
            VM_VALS[i].store(packed, Ordering::Release);
            return true;
        }
        i = (i + 1) & (VM_TAB - 1);
        steps += 1;
    }
    false
}

fn vm_remove(h: u64) -> u64 {
    if h == 0 || h == VM_TOMB {
        return 0;
    }
    let mut i = vm_hash(h);
    for _ in 0..VM_TAB {
        let k = VM_KEYS[i].load(Ordering::Acquire);
        if k == 0 {
            return 0;
        }
        if k == h {
            let v = VM_VALS[i].swap(0, Ordering::AcqRel);
            VM_KEYS[i].store(VM_TOMB, Ordering::Release);
            return v;
        }
        i = (i + 1) & (VM_TAB - 1);
    }
    0
}

/// Vacia contabilidad y tabla (solo cuando ya no queda ningun VkDevice vivo).
fn gov_reset_accounting() {
    for i in 0..VM_TAB {
        VM_KEYS[i].store(0, Ordering::Relaxed);
        VM_VALS[i].store(0, Ordering::Relaxed);
    }
    for h in HEAP_LIVE.iter() {
        h.store(0, Ordering::Relaxed);
    }
    SYS_LIVE.store(0, Ordering::Relaxed);
    VM_LIVE.store(0, Ordering::Release);
}

// ---------------------------------------------------------------------------
// /proc/meminfo y entorno
// ---------------------------------------------------------------------------
unsafe fn parse_u64_at(p: *const u8) -> Option<u64> {
    let mut v: u64 = 0;
    let mut any = false;
    let mut i = 0usize;
    while i < 20 {
        let c = *p.add(i);
        if c >= b'0' && c <= b'9' {
            v = v.wrapping_mul(10).wrapping_add((c - b'0') as u64);
            any = true;
            i += 1;
        } else {
            break;
        }
    }
    if any { Some(v) } else { None }
}

unsafe fn env_u64(name: &[u8]) -> Option<u64> {
    let e = sysx::getenv(name.as_ptr());
    if e.is_null() { None } else { parse_u64_at(e) }
}

/// (MemTotal, MemAvailable) en bytes, leidos de /proc/meminfo.
unsafe fn read_meminfo() -> Option<(u64, u64)> {
    let fd = sysx::open(b"/proc/meminfo\0".as_ptr(), 0, 0);
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 1024];
    let n = sysx::read(fd, buf.as_mut_ptr(), buf.len() - 1);
    sysx::close(fd);
    if n <= 0 {
        return None;
    }
    let n = n as usize;
    let mut total = 0u64;
    let mut avail = u64::MAX;
    let mut i = 0usize;
    while i < n {
        let line_end = {
            let mut j = i;
            while j < n && buf[j] != b'\n' {
                j += 1;
            }
            j
        };
        let line = &buf[i..line_end];
        let field = |key: &[u8]| -> Option<u64> {
            if line.len() > key.len() && &line[..key.len()] == key {
                let mut k = key.len();
                while k < line.len() && line[k] == b' ' {
                    k += 1;
                }
                let mut v = 0u64;
                let mut any = false;
                while k < line.len() && line[k].is_ascii_digit() {
                    v = v.wrapping_mul(10).wrapping_add((line[k] - b'0') as u64);
                    any = true;
                    k += 1;
                }
                if any { Some(v * 1024) } else { None }
            } else {
                None
            }
        };
        if let Some(v) = field(b"MemTotal:") {
            total = v;
        } else if let Some(v) = field(b"MemAvailable:") {
            avail = v;
        }
        i = line_end + 1;
    }
    if total == 0 { None } else { Some((total, avail)) }
}

/// MemAvailable con cache corto (50 ms si `fresh`, 250 ms si no).
unsafe fn mem_available(fresh: bool) -> u64 {
    let now = mono_ms();
    let max_age = if fresh { 50 } else { 250 };
    let last = AVAIL_MS.load(Ordering::Relaxed);
    if last != 0 && now.wrapping_sub(last) < max_age {
        return AVAIL_BYTES.load(Ordering::Relaxed);
    }
    match read_meminfo() {
        Some((_, avail)) => {
            AVAIL_BYTES.store(avail, Ordering::Relaxed);
            AVAIL_MS.store(now.max(1), Ordering::Relaxed);
            avail
        }
        None => u64::MAX,
    }
}

unsafe fn ensure_cfg() {
    if CFG_READY.load(Ordering::Acquire) != 0 {
        return;
    }
    let user_cap = env_u64(b"COLE_VK_MAX_MB\0").unwrap_or(0) * MIB;
    // Desactivado por defecto para nunca rechazar texturas/chunks grandes de DXVK.
    // Activable bajo demanda con COLE_VK_GOVERNOR=1 o COLE_VK_MAX_MB=<MB>.
    let enabled = match env_u64(b"COLE_VK_GOVERNOR\0") {
        Some(1) => 1,
        Some(0) => 0,
        _ => if user_cap > 0 { 1 } else { 0 },
    };
    let total = read_meminfo().map(|t| t.0).unwrap_or(0);
    let reserve = match env_u64(b"COLE_VK_RESERVE_MB\0") {
        Some(mb) if mb > 0 => mb * MIB,
        _ => (total / 8).max(GIB),
    };
    // Pool de RAM del sistema que la GPU puede ocupar: 50% de MemTotal (minimo 1.5 GiB),
    // nunca mas de lo que deja la reserva del SO.
    let mut sys_cap = if user_cap > 0 {
        user_cap
    } else if total > 0 {
        (total / 2).max(GIB + GIB / 2).min(total.saturating_sub(reserve).max(256 * MIB))
    } else {
        4 * GIB
    };
    if sys_cap < 256 * MIB {
        sys_cap = 256 * MIB;
    }
    CFG_ENABLED.store(enabled, Ordering::Relaxed);
    CFG_USER_CAP.store(user_cap, Ordering::Relaxed);
    CFG_RESERVE.store(reserve, Ordering::Relaxed);
    CFG_MEM_TOTAL.store(total, Ordering::Relaxed);
    CFG_SYS_CAP.store(sys_cap, Ordering::Relaxed);
    CFG_READY.store(1, Ordering::Release);

    let mut lb = LogBuf::new();
    if enabled == 0 {
        lb.s(b"[vkmem] gobernador DESACTIVADO (COLE_VK_GOVERNOR=0)");
    } else {
        lb.s(b"[vkmem] gobernador activo: RAM=").u(total / MIB)
            .s(b" MB tope-sistema=").u(sys_cap / MIB)
            .s(b" MB reserva-SO=").u(reserve / MIB).s(b" MB");
        if user_cap > 0 {
            lb.s(b" (COLE_VK_MAX_MB)");
        }
    }
    lb.emit();
}

// ---------------------------------------------------------------------------
// Topologia de memoria del driver
// ---------------------------------------------------------------------------
// VkPhysicalDeviceMemoryProperties:
//   +0   memoryTypeCount u32
//   +4   memoryTypes[32] { propertyFlags u32, heapIndex u32 }   (8 bytes c/u)
//   +260 memoryHeapCount u32
//   +264 memoryHeaps[16] { size u64, flags u32, pad }           (16 bytes c/u)
unsafe fn record_topology(props: *const u8) {
    if props.is_null() {
        return;
    }
    let tc = (core::ptr::read_unaligned(props as *const u32) as usize).min(MAX_TYPES);
    let hc = (core::ptr::read_unaligned(props.add(260) as *const u32) as usize).min(MAX_HEAPS);
    for t in 0..tc {
        let heap = core::ptr::read_unaligned(props.add(4 + t * 8 + 4) as *const u32);
        TYPE_HEAP[t].store(heap.min(MAX_HEAPS as u32 - 1), Ordering::Relaxed);
    }
    for h in 0..hc {
        let hp = props.add(264 + h * 16);
        HEAP_RAW_SIZE[h].store(core::ptr::read_unaligned(hp as *const u64), Ordering::Relaxed);
        HEAP_FLAGS[h].store(core::ptr::read_unaligned(hp.add(8) as *const u32), Ordering::Relaxed);
    }
    TYPE_COUNT.store(tc as u32, Ordering::Relaxed);
    HEAP_COUNT.store(hc as u32, Ordering::Release);
    TOPO_READY.store(1, Ordering::Release);
}

/// Detecta iGPU/APU (memoria compartida con la RAM) via VkPhysicalDeviceProperties.deviceType.
unsafe fn detect_uma(phys: *mut c_void) {
    if phys.is_null() || IS_UMA.load(Ordering::Relaxed) != 0 {
        return;
    }
    let raw = lookup_raw_vk_instance(ptr::null_mut(), b"vkGetPhysicalDeviceProperties\0".as_ptr());
    if raw == 0 {
        return;
    }
    let mut buf = [0u64; 128]; // 1024 bytes >= sizeof(VkPhysicalDeviceProperties) = 824
    let f: unsafe extern "C" fn(*mut c_void, *mut u64) = core::mem::transmute(raw);
    f(phys, buf.as_mut_ptr());
    let device_type = core::ptr::read_unaligned((buf.as_ptr() as *const u8).add(16) as *const u32);
    // 1 = INTEGRATED_GPU, 4 = CPU
    let uma = device_type == 1 || device_type == 4;
    IS_UMA.store(if uma { 1 } else { -1 }, Ordering::Relaxed);
    let mut lb = LogBuf::new();
    lb.s(b"[vkmem] GPU tipo=").u(device_type as u64)
        .s(if uma { b" -> UMA (memoria compartida con la RAM)" as &[u8] } else { b" -> dGPU" as &[u8] });
    lb.emit();
}

/// Garantiza topologia + tipo de GPU aunque DXVK aun no haya consultado las propiedades.
unsafe fn ensure_topology(phys: *mut c_void) {
    if !phys.is_null() {
        PHYS_DEV.store(phys as usize, Ordering::Release);
    }
    let phys = PHYS_DEV.load(Ordering::Acquire) as *mut c_void;
    if phys.is_null() {
        return;
    }
    detect_uma(phys);
    if TOPO_READY.load(Ordering::Acquire) == 0 {
        let raw = lookup_raw_vk_instance(
            ptr::null_mut(),
            b"vkGetPhysicalDeviceMemoryProperties\0".as_ptr(),
        );
        if raw != 0 {
            let mut big = [0u64; 80]; // 640 bytes >= sizeof(VkPhysicalDeviceMemoryProperties) = 520
            let f: unsafe extern "C" fn(*mut c_void, *mut u64) = core::mem::transmute(raw);
            f(phys, big.as_mut_ptr());
            record_topology(big.as_ptr() as *const u8);
        }
    }
}

#[inline]
fn is_uma() -> bool {
    IS_UMA.load(Ordering::Relaxed) >= 0 // desconocido => asumir lo mas seguro (UMA)
}

#[inline]
fn heap_flags(heap: usize) -> u32 {
    HEAP_FLAGS[heap.min(MAX_HEAPS - 1)].load(Ordering::Relaxed)
}

/// La memoria de este heap sale de la RAM del sistema (UMA: todo; dGPU: solo heaps no locales).
#[inline]
fn heap_is_sys(heap: usize) -> bool {
    is_uma() || (heap_flags(heap) & HEAP_FLAG_DEVICE_LOCAL) == 0
}

#[inline]
fn type_to_heap(mtype: u32) -> usize {
    if TOPO_READY.load(Ordering::Acquire) == 0 || mtype as usize >= MAX_TYPES {
        return 0;
    }
    TYPE_HEAP[mtype as usize].load(Ordering::Relaxed) as usize
}

/// Tope del pool de RAM del sistema (UMA: todo; dGPU: heaps host).
fn sys_pool_cap() -> u64 {
    let cap = CFG_SYS_CAP.load(Ordering::Relaxed);
    let user = CFG_USER_CAP.load(Ordering::Relaxed);
    if user > 0 && !is_uma() {
        (user / 2).max(256 * MIB)
    } else {
        cap
    }
}

/// Tamano maximo que se le anuncia a DXVK para este heap.
fn heap_report_cap(heap: usize) -> u64 {
    let raw = HEAP_RAW_SIZE[heap.min(MAX_HEAPS - 1)].load(Ordering::Relaxed);
    let user = CFG_USER_CAP.load(Ordering::Relaxed);
    if is_uma() {
        let def_cap = if (heap_flags(heap) & HEAP_FLAG_DEVICE_LOCAL) != 0 {
            1536 * MIB
        } else {
            1024 * MIB
        };
        let cap = if user > 0 { user } else { def_cap.min(sys_pool_cap()) };
        raw.min(cap)
    } else if heap_is_sys(heap) {
        raw.min(sys_pool_cap())
    } else if user > 0 {
        raw.min(user)
    } else {
        raw
    }
}

/// Tope duro de admision para este heap (en UMA permitimos hasta sys_pool_cap para chunks chicos).
fn heap_admit_cap(heap: usize) -> u64 {
    let raw = HEAP_RAW_SIZE[heap.min(MAX_HEAPS - 1)].load(Ordering::Relaxed);
    if heap_is_sys(heap) {
        raw.min(sys_pool_cap())
    } else {
        heap_report_cap(heap) / 100 * 97
    }
}

// ---------------------------------------------------------------------------
// Reserva atomica con rollback (RAII)
// ---------------------------------------------------------------------------
struct Reservation {
    heap: usize,
    size: u64,
    sys: bool,
    armed: bool,
}

impl Reservation {
    /// La alocacion del driver salio bien: la reserva pasa a ser memoria viva.
    fn commit(mut self) -> (usize, u64, bool) {
        self.armed = false;
        (self.heap, self.size, self.sys)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.armed {
            release(self.heap, self.size, self.sys);
        }
    }
}

fn release(heap: usize, size: u64, sys: bool) {
    HEAP_LIVE[heap.min(MAX_HEAPS - 1)].fetch_sub(size, Ordering::AcqRel);
    if sys {
        SYS_LIVE.fetch_sub(size, Ordering::AcqRel);
    }
    VM_LIVE.fetch_sub(size, Ordering::AcqRel);
}

/// Suma `size` a `ctr` solo si el resultado no pasa de `limit`.
fn try_add(ctr: &AtomicU64, size: u64, limit: u64) -> bool {
    ctr.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        let n = cur.checked_add(size)?;
        if n > limit { None } else { Some(n) }
    })
    .is_ok()
}

#[derive(Copy, Clone)]
enum Deny {
    HeapFull,
    PoolFull,
    SystemRam,
}

impl Deny {
    fn text(self) -> &'static [u8] {
        match self {
            Deny::HeapFull => b"tope del heap",
            Deny::PoolFull => b"tope de RAM compartida",
            Deny::SystemRam => b"reserva de RAM del sistema",
        }
    }
}

/// Decide si una alocacion de `size` bytes en `heap` puede ir al driver y, si puede, la reserva.
unsafe fn admit(heap: usize, size: u64) -> Result<Reservation, Deny> {
    ensure_cfg();
    let heap = heap.min(MAX_HEAPS - 1);
    let sys = heap_is_sys(heap);
    let enabled = CFG_ENABLED.load(Ordering::Relaxed) != 0;
    // Consideramos <= 16 MiB como bloque pequeno para que el fallback minimo de DXVK (16 MiB)
    // nunca falle por tope artificial y provoque SIGSEGV en d3d11.dll.
    let tiny = size <= 16 * MIB;

    if enabled {
        // Sin cortes artificiales por tamano de chunk: permitir 100% del tope configurado para no romper texturas.
        let pct: u64 = 100;

        if sys {
            let avail = mem_available(!tiny);
            let reserve = CFG_RESERVE.load(Ordering::Relaxed);
            // Piso duro: los bloques <= 16 MiB solo se rechazan si el SO realmente se queda sin RAM.
            let need = if tiny { 256 * MIB } else { reserve.saturating_add(size) };
            if avail < need {
                return Err(Deny::SystemRam);
            }
        }
        if !tiny {
            let hcap = heap_admit_cap(heap);
            let heap_ok = if hcap == 0 {
                HEAP_LIVE[heap].fetch_add(size, Ordering::AcqRel);
                true
            } else {
                try_add(&HEAP_LIVE[heap], size, hcap / 100 * pct)
            };
            if !heap_ok {
                return Err(Deny::HeapFull);
            }
            if sys && !try_add(&SYS_LIVE, size, sys_pool_cap() / 100 * pct) {
                HEAP_LIVE[heap].fetch_sub(size, Ordering::AcqRel);
                return Err(Deny::PoolFull);
            }
            VM_LIVE.fetch_add(size, Ordering::AcqRel);
            return Ok(Reservation { heap, size, sys, armed: true });
        }
    }
    // Bloques <= 16 MiB (o gobernador apagado): se contabilizan siempre que haya RAM fisica.
    HEAP_LIVE[heap].fetch_add(size, Ordering::AcqRel);
    if sys {
        SYS_LIVE.fetch_add(size, Ordering::AcqRel);
    }
    VM_LIVE.fetch_add(size, Ordering::AcqRel);
    Ok(Reservation { heap, size, sys, armed: true })
}

// ---------------------------------------------------------------------------
// Log periodico
// ---------------------------------------------------------------------------
static VK_LOG_ENABLED: AtomicI32 = AtomicI32::new(0);

fn vk_periodic_log_enabled() -> bool {
    let st = VK_LOG_ENABLED.load(Ordering::Relaxed);
    if st != 0 {
        return st > 0;
    }
    let on = unsafe {
        let e1 = sysx::getenv(b"COLE_VK_LOG\0".as_ptr());
        let e2 = sysx::getenv(b"COLE_TRACE\0".as_ptr());
        (!e1.is_null() && *e1 != 0 && *e1 != b'0')
            || (!e2.is_null() && *e2 != 0 && *e2 != b'0')
    };
    VK_LOG_ENABLED.store(if on { 1 } else { -1 }, Ordering::Relaxed);
    on
}

fn vm_tick() {
    if !vk_periodic_log_enabled() {
        return;
    }
    let now = mono_ms();
    let last = VM_LAST_LOG_MS.load(Ordering::Relaxed);
    if now.wrapping_sub(last) < 1000 {
        return;
    }
    if VM_LAST_LOG_MS
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let live = VM_LIVE.load(Ordering::Relaxed);
    let avail = unsafe { mem_available(true) };
    let mut lb = LogBuf::new();
    lb.s(b"[vkmem] live=").u(live >> 20)
        .s(b"MB sys=").u(SYS_LIVE.load(Ordering::Relaxed) >> 20)
        .s(b"MB peak=").u(VM_PEAK.load(Ordering::Relaxed) >> 20)
        .s(b"MB ramLibre=").u(if avail == u64::MAX { 0 } else { avail >> 20 })
        .s(b"MB alloc=").u(VM_ALLOC_N.load(Ordering::Relaxed))
        .s(b" free=").u(VM_FREE_N.load(Ordering::Relaxed))
        .s(b" rechazadas=").u(VM_REJECTED.load(Ordering::Relaxed))
        .s(b" img=").u(IMG_NEW.load(Ordering::Relaxed))
        .s(b"/").u(IMG_DEL.load(Ordering::Relaxed))
        .s(b" buf=").u(BUF_NEW.load(Ordering::Relaxed))
        .s(b"/").u(BUF_DEL.load(Ordering::Relaxed))
        .s(b" bufMB=").u(BUF_BYTES.load(Ordering::Relaxed) >> 20)
        .s(b" submit=").u(SUBMIT_N.load(Ordering::Relaxed))
        .s(b" waitF=").u(WAITF_N.load(Ordering::Relaxed))
        .s(b" waitS=").u(WAITS_N.load(Ordering::Relaxed))
        .s(b" present=").u(SW_PRESENT_N.load(Ordering::Relaxed));
    lb.emit();
    let hc = HEAP_COUNT.load(Ordering::Relaxed) as usize;
    let mut lb2 = LogBuf::new();
    lb2.s(b"[vkmem] heaps:");
    for h in 0..hc.min(MAX_HEAPS) {
        lb2.s(b" h").u(h as u64).s(b"=").u(HEAP_LIVE[h].load(Ordering::Relaxed) >> 20)
            .s(b"/").u(heap_report_cap(h) >> 20).s(b"MB");
    }
    lb2.emit();
}

static RAW_SUBMIT: AtomicUsize = AtomicUsize::new(0);
static RAW_SUBMIT2: AtomicUsize = AtomicUsize::new(0);
static RAW_WAITF: AtomicUsize = AtomicUsize::new(0);
static RAW_WAITS: AtomicUsize = AtomicUsize::new(0);
static RAW_CREATE_IMAGE: AtomicUsize = AtomicUsize::new(0);
static RAW_DESTROY_IMAGE: AtomicUsize = AtomicUsize::new(0);
static RAW_CREATE_BUFFER: AtomicUsize = AtomicUsize::new(0);
static RAW_DESTROY_BUFFER: AtomicUsize = AtomicUsize::new(0);
static RAW_ALLOC_MEM: AtomicUsize = AtomicUsize::new(0);
static RAW_FREE_MEM: AtomicUsize = AtomicUsize::new(0);
static RAW_DESTROY_DEVICE: AtomicUsize = AtomicUsize::new(0);
static RAW_ACQUIRE: AtomicUsize = AtomicUsize::new(0);
static RAW_PRESENT: AtomicUsize = AtomicUsize::new(0);
static RAW_CREATE_SEM: AtomicUsize = AtomicUsize::new(0);
static RAW_CMD_LINEW: AtomicUsize = AtomicUsize::new(0);
static RAW_CMD_DBIAS: AtomicUsize = AtomicUsize::new(0);
static RAW_CMD_DBOUNDS: AtomicUsize = AtomicUsize::new(0);
static RAW_CMD_OVEREST: AtomicUsize = AtomicUsize::new(0);
static RAW_MEM_PRIO: AtomicUsize = AtomicUsize::new(0);

// ---------------------------------------------------------------------------
// VkPhysicalDeviceMemoryProperties(2): tamanos de heap recortados + presupuesto dinamico
// ---------------------------------------------------------------------------
unsafe fn cap_vk_memory_properties(
    phys: *mut c_void,
    props: *mut u8,
    p_next_head: *mut VkBaseHeader,
) {
    if props.is_null() {
        return;
    }
    // La topologia se registra con los tamanos ORIGINALES del driver (antes de recortar).
    record_topology(props);
    ensure_cfg();
    ensure_topology(phys);
    if CFG_ENABLED.load(Ordering::Relaxed) == 0 {
        return;
    }
    let heap_count = (core::ptr::read_unaligned(props.add(260) as *const u32) as usize).min(MAX_HEAPS);

    // Margen que queda en el pool de RAM compartida (acotado tambien por MemAvailable - reserva).
    let sys_cap = sys_pool_cap();
    let mut pool_room = sys_cap.saturating_sub(SYS_LIVE.load(Ordering::Relaxed));
    let avail = mem_available(true);
    if avail != u64::MAX {
        pool_room = pool_room.min(avail.saturating_sub(CFG_RESERVE.load(Ordering::Relaxed)));
    }

    let mut reported = [0u64; MAX_HEAPS];
    for i in 0..heap_count {
        let hp = props.add(264 + i * 16);
        let sz = core::ptr::read_unaligned(hp as *const u64);
        let new_sz = sz.min(heap_report_cap(i));
        core::ptr::write_unaligned(hp as *mut u64, new_sz);
        reported[i] = new_sz;
    }

    let mut cur = p_next_head;
    let mut guard = 0usize;
    while !cur.is_null() && guard < 32 {
        guard += 1;
        // VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_BUDGET_PROPERTIES_EXT = 1000237000
        // heapBudget[16] en +16, heapUsage[16] en +144
        if (*cur).s_type == 1000237000 {
            let bp = cur as *mut u8;
            for i in 0..heap_count {
                let live = HEAP_LIVE[i].load(Ordering::Relaxed);
                let heap_room = heap_admit_cap(i).saturating_sub(live);
                let room = if heap_is_sys(i) { heap_room.min(pool_room) } else { heap_room };
                let b_ptr = bp.add(16 + i * 8) as *mut u64;
                let u_ptr = bp.add(144 + i * 8) as *mut u64;
                let drv_budget = core::ptr::read_unaligned(b_ptr);
                let drv_usage = core::ptr::read_unaligned(u_ptr);
                // Presupuesto = lo que ya tenemos vivo + el margen real que queda (90%).
                let ours = live.saturating_add(room / 10 * 9);
                core::ptr::write_unaligned(b_ptr, drv_budget.min(ours).min(reported[i]));
                core::ptr::write_unaligned(u_ptr, drv_usage.max(live));
            }
        }
        cur = (*cur).p_next;
    }
}

pub unsafe extern "win64" fn cole_vkGetPhysicalDeviceMemoryProperties(
    physical_device: *mut c_void,
    p_memory_properties: *mut u8,
) {
    let raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkGetPhysicalDeviceMemoryProperties\0".as_ptr(),
    );
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, *mut u8) = core::mem::transmute(raw);
        f(physical_device, p_memory_properties);
        cap_vk_memory_properties(physical_device, p_memory_properties, ptr::null_mut());
    }
}

pub unsafe extern "win64" fn cole_vkGetPhysicalDeviceMemoryProperties2(
    physical_device: *mut c_void,
    p_memory_properties: *mut u8,
) {
    let mut raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkGetPhysicalDeviceMemoryProperties2\0".as_ptr(),
    );
    if raw == 0 {
        raw = lookup_raw_vk_instance(
            ptr::null_mut(),
            b"vkGetPhysicalDeviceMemoryProperties2KHR\0".as_ptr(),
        );
    }
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, *mut u8) = core::mem::transmute(raw);
        f(physical_device, p_memory_properties);
        if !p_memory_properties.is_null() {
            let p_next = (*(p_memory_properties as *mut VkBaseHeader)).p_next;
            cap_vk_memory_properties(physical_device, p_memory_properties.add(16), p_next);
        }
    }
}

// ---------------------------------------------------------------------------
// Imagenes / buffers
// ---------------------------------------------------------------------------
pub unsafe extern "win64" fn cole_vkCreateImage(
    device: *mut c_void,
    p_create_info: *mut c_void,
    _p_allocator: *const c_void,
    p_image: *mut u64,
) -> i32 {
    let r_ext = strip_win32_external_pnext(p_create_info as *mut VkBaseHeader);
    let raw = cached_raw!(RAW_CREATE_IMAGE, device, b"vkCreateImage\0");
    if raw == 0 {
        r_ext.restore();
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if vk_periodic_log_enabled() && !p_create_info.is_null() {
        let b = p_create_info as *const u8;
        let w = core::ptr::read_unaligned(b.add(28) as *const u32) as u64;
        let h = core::ptr::read_unaligned(b.add(32) as *const u32) as u64;
        let d = core::ptr::read_unaligned(b.add(36) as *const u32) as u64;
        let layers = core::ptr::read_unaligned(b.add(44) as *const u32) as u64;
        let fmt = core::ptr::read_unaligned(b.add(24) as *const u32) as u64;
        let mips = (core::ptr::read_unaligned(b.add(40) as *const u32) as u64).max(1);
        let samples = (core::ptr::read_unaligned(b.add(48) as *const u32) as u64).max(1);
        let px = w * h * d.max(1) * layers.max(1);
        let est = px * 4 * samples * if mips > 1 { 4 } else { 3 } / 3;
        IMG_EST_BYTES.fetch_add(est, Ordering::Relaxed);
        if px >= (1 << 20) {
            IMG_BIG_N.fetch_add(1, Ordering::Relaxed);
        }
        if samples > 1 {
            IMG_MSAA_N.fetch_add(1, Ordering::Relaxed);
        }
        // Diagnostico: toda imagen >= 4 Mpixel (o >= 32 MB estimados), hasta 160 lineas.
        if (px >= (1 << 22) || est >= 32 * MIB) && BIG_LOGS.fetch_add(1, Ordering::Relaxed) < 160 {
            let mut lb = LogBuf::new();
            lb.s(b"[vkmem] vkCreateImage GRANDE ").u(w).s(b"x").u(h).s(b"x").u(d)
                .s(b" capas=").u(layers).s(b" mips=").u(mips).s(b" msaa=").u(samples)
                .s(b" formato=").u(fmt).s(b" ~").u(est >> 20).s(b"MB");
            lb.emit();
        }
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut u64) -> i32 =
        core::mem::transmute(raw);
    let r = f(device, p_create_info, ptr::null(), p_image);
    r_ext.restore();
    if r == 0 {
        IMG_NEW.fetch_add(1, Ordering::Relaxed);
    }
    vm_tick();
    r
}

pub unsafe extern "win64" fn cole_vkDestroyImage(
    device: *mut c_void,
    image: u64,
    _p_allocator: *const c_void,
) {
    let raw = cached_raw!(RAW_DESTROY_IMAGE, device, b"vkDestroyImage\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, u64, *const c_void) = core::mem::transmute(raw);
        f(device, image, ptr::null());
        if image != 0 {
            IMG_DEL.fetch_add(1, Ordering::Relaxed);
        }
    }
}

pub unsafe extern "win64" fn cole_vkCreateBuffer(
    device: *mut c_void,
    p_create_info: *mut c_void,
    _p_allocator: *const c_void,
    p_buffer: *mut u64,
) -> i32 {
    let r_ext = strip_win32_external_pnext(p_create_info as *mut VkBaseHeader);
    let raw = cached_raw!(RAW_CREATE_BUFFER, device, b"vkCreateBuffer\0");
    if raw == 0 {
        r_ext.restore();
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let mut size = 0u64;
    if !p_create_info.is_null() {
        size = core::ptr::read_unaligned((p_create_info as *const u8).add(24) as *const u64);
        if size >= (16 << 20) && BIG_LOGS.fetch_add(1, Ordering::Relaxed) < 160 {
            let mut lb = LogBuf::new();
            lb.s(b"[vkmem] vkCreateBuffer GRANDE ").u(size >> 20).s(b" MB");
            lb.emit();
        }
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut u64) -> i32 =
        core::mem::transmute(raw);
    let r = f(device, p_create_info, ptr::null(), p_buffer);
    r_ext.restore();
    if r == 0 {
        BUF_NEW.fetch_add(1, Ordering::Relaxed);
        BUF_BYTES.fetch_add(size, Ordering::Relaxed);
    }
    vm_tick();
    r
}

pub unsafe extern "win64" fn cole_vkDestroyBuffer(
    device: *mut c_void,
    buffer: u64,
    _p_allocator: *const c_void,
) {
    let raw = cached_raw!(RAW_DESTROY_BUFFER, device, b"vkDestroyBuffer\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, u64, *const c_void) = core::mem::transmute(raw);
        f(device, buffer, ptr::null());
        if buffer != 0 {
            BUF_DEL.fetch_add(1, Ordering::Relaxed);
        }
    }
}

// ---------------------------------------------------------------------------
// vkAllocateMemory / vkFreeMemory
// ---------------------------------------------------------------------------
/// ¿El pNext trae una importacion (fd / host pointer)? Esas no consumen memoria nueva.
unsafe fn alloc_is_import(p_allocate_info: *const u8) -> bool {
    let mut cur = core::ptr::read_unaligned(p_allocate_info.add(8) as *const *const VkBaseHeader);
    let mut guard = 0usize;
    while !cur.is_null() && guard < 32 {
        guard += 1;
        match (*cur).s_type {
            // IMPORT_MEMORY_WIN32 (ya convertido a FD in-place), IMPORT_MEMORY_FD, HOST_POINTER
            1000073000 | 1000074000 | 1000178000 => return true,
            _ => {}
        }
        cur = (*cur).p_next;
    }
    false
}

pub unsafe extern "win64" fn cole_vkAllocateMemory(
    device: *mut c_void,
    p_allocate_info: *mut c_void,
    _p_allocator: *const c_void,
    p_memory: *mut u64,
) -> i32 {
    let r_ext = strip_win32_external_pnext(p_allocate_info as *mut VkBaseHeader);
    let raw = cached_raw!(RAW_ALLOC_MEM, device, b"vkAllocateMemory\0");
    if raw == 0 {
        r_ext.restore();
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut u64) -> i32 =
        core::mem::transmute(raw);

    if p_allocate_info.is_null() {
        let r = f(device, p_allocate_info, ptr::null(), p_memory);
        r_ext.restore();
        return r;
    }

    let b = p_allocate_info as *const u8;
    let size = core::ptr::read_unaligned(b.add(16) as *const u64);
    let mtype = core::ptr::read_unaligned(b.add(24) as *const u32);

    // Fast-path sin gobernador ni telemetria: directo al driver Vulkan sin /proc/meminfo ni tabla de tracking.
    ensure_cfg();
    if (CFG_ENABLED.load(Ordering::Relaxed) == 0 && !vk_periodic_log_enabled()) || alloc_is_import(b) {
        let r = f(device, p_allocate_info, ptr::null(), p_memory);
        r_ext.restore();
        return r;
    }

    ensure_topology(ptr::null_mut());
    let heap = type_to_heap(mtype);

    let resv = match admit(heap, size) {
        Ok(r) => r,
        Err(why) => {
            r_ext.restore();
            let n = VM_REJECTED.fetch_add(1, Ordering::Relaxed);
            if DIAG_DUMPED.swap(1, Ordering::Relaxed) == 0 {
                let mut d = LogBuf::new();
                d.s(b"[vkmem] DIAGNOSTICO 1er rechazo: imagenes=").u(IMG_NEW.load(Ordering::Relaxed))
                    .s(b" (>=1Mpx: ").u(IMG_BIG_N.load(Ordering::Relaxed))
                    .s(b", msaa: ").u(IMG_MSAA_N.load(Ordering::Relaxed))
                    .s(b") estimado=").u(IMG_EST_BYTES.load(Ordering::Relaxed) >> 20)
                    .s(b"MB buffers=").u(BUF_NEW.load(Ordering::Relaxed))
                    .s(b" (").u(BUF_BYTES.load(Ordering::Relaxed) >> 20).s(b"MB)")
                    .s(b" submit=").u(SUBMIT_N.load(Ordering::Relaxed))
                    .s(b" waitFence=").u(WAITF_N.load(Ordering::Relaxed))
                    .s(b" waitSem=").u(WAITS_N.load(Ordering::Relaxed))
                    .s(b" present=").u(SW_PRESENT_N.load(Ordering::Relaxed));
                d.emit();
            }
            // Los primeros 32 rechazos y luego 1 de cada 256: no inundar el log.
            if n < 32 || n % 256 == 0 {
                let mut lb = LogBuf::new();
                lb.s(b"[vkmem] RECHAZADA vkAllocateMemory ").u(size >> 20).s(b" MB tipo=").u(mtype as u64)
                    .s(b" heap=").u(heap as u64).s(b" motivo=").s(why.text())
                    .s(b" (vivo=").u(VM_LIVE.load(Ordering::Relaxed) >> 20)
                    .s(b" MB, sys=").u(SYS_LIVE.load(Ordering::Relaxed) >> 20)
                    .s(b" MB, tope=").u(sys_pool_cap() >> 20).s(b" MB)");
                lb.emit();
            }
            return VK_ERROR_OUT_OF_DEVICE_MEMORY;
        }
    };

    if size >= (64 << 20) && BIG_LOGS.fetch_add(1, Ordering::Relaxed) < 64 {
        let mut lb = LogBuf::new();
        lb.s(b"[vkmem] vkAllocateMemory GRANDE ").u(size >> 20).s(b" MB tipo=").u(mtype as u64);
        lb.emit();
    }

    let r = f(device, p_allocate_info, ptr::null(), p_memory);
    r_ext.restore();
    if r != 0 || p_memory.is_null() {
        drop(resv); // rollback automatico de la reserva
        vm_tick();
        return r;
    }
    let (h, sz, sys) = resv.commit();
    if !vm_insert(*p_memory, pk_pack(sz, h, sys)) {
        // Tabla llena: no podremos descontar en vkFreeMemory; se pierde precision pero no seguridad.
        VM_TABLE_FULL.fetch_add(1, Ordering::Relaxed);
    }
    let now = VM_LIVE.load(Ordering::Relaxed);
    VM_PEAK.fetch_max(now, Ordering::Relaxed);
    VM_ALLOC_N.fetch_add(1, Ordering::Relaxed);
    vm_tick();
    r
}

pub unsafe extern "win64" fn cole_vkFreeMemory(
    device: *mut c_void,
    memory: u64,
    _p_allocator: *const c_void,
) {
    if memory == 0 {
        return;
    }
    let raw = cached_raw!(RAW_FREE_MEM, device, b"vkFreeMemory\0");
    if raw == 0 {
        return;
    }
    let f: unsafe extern "C" fn(*mut c_void, u64, *const c_void) = core::mem::transmute(raw);
    if CFG_ENABLED.load(Ordering::Relaxed) == 0 && !vk_periodic_log_enabled() {
        f(device, memory, ptr::null());
        return;
    }
    let packed = vm_remove(memory);
    f(device, memory, ptr::null());
    if packed != 0 {
        let size = packed & PK_SIZE_MASK;
        let heap = ((packed >> PK_HEAP_SHIFT) & 0xF) as usize;
        release(heap, size, (packed & PK_SYS_BIT) != 0);
        VM_FREE_N.fetch_add(1, Ordering::Relaxed);
    }
}

/// vkDestroyDevice: cuando no queda ningun dispositivo vivo, cualquier memoria que DXVK no haya
/// liberado explicitamente ya no existe; se resetea la contabilidad para no rechazar de mas.
pub unsafe extern "win64" fn cole_vkDestroyDevice(device: *mut c_void, _p_allocator: *const c_void) {
    let raw = cached_raw!(RAW_DESTROY_DEVICE, device, b"vkDestroyDevice\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, *const c_void) = core::mem::transmute(raw);
        f(device, ptr::null());
    }
    let left = DEVICE_N.fetch_sub(1, Ordering::AcqRel) - 1;
    if left <= 0 {
        DEVICE_N.store(0, Ordering::Release);
        gov_reset_accounting();
        if LAST_VK_DEVICE.load(Ordering::Acquire) == device as usize {
            LAST_VK_DEVICE.store(0, Ordering::Release);
        }
    }
}

pub unsafe extern "win64" fn cole_vkQueueSubmit(
    queue: *mut c_void,
    submit_count: u32,
    p_submits: *const c_void,
    fence: u64,
) -> i32 {
    let raw = cached_raw!(RAW_SUBMIT, ptr::null_mut(), b"vkQueueSubmit\0");
    if raw == 0 {
        return -3;
    }
    SUBMIT_N.fetch_add(1, Ordering::Relaxed);
    vm_tick();
    let f: unsafe extern "C" fn(*mut c_void, u32, *const c_void, u64) -> i32 = core::mem::transmute(raw);
    f(queue, submit_count, p_submits, fence)
}

pub unsafe extern "win64" fn cole_vkQueueSubmit2(
    queue: *mut c_void,
    submit_count: u32,
    p_submits: *const c_void,
    fence: u64,
) -> i32 {
    let raw = cached_raw!(RAW_SUBMIT2, ptr::null_mut(), b"vkQueueSubmit2\0");
    if raw == 0 {
        return -3;
    }
    SUBMIT_N.fetch_add(1, Ordering::Relaxed);
    vm_tick();
    let f: unsafe extern "C" fn(*mut c_void, u32, *const c_void, u64) -> i32 = core::mem::transmute(raw);
    f(queue, submit_count, p_submits, fence)
}

pub unsafe extern "win64" fn cole_vkWaitForFences(
    device: *mut c_void,
    fence_count: u32,
    p_fences: *const u64,
    wait_all: u32,
    timeout: u64,
) -> i32 {
    let raw = cached_raw!(RAW_WAITF, device, b"vkWaitForFences\0");
    if raw == 0 {
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, u32, *const u64, u32, u64) -> i32 = core::mem::transmute(raw);
    let r = f(device, fence_count, p_fences, wait_all, timeout);
    if r == 0 {
        WAITF_N.fetch_add(1, Ordering::Relaxed);
    }
    r
}

pub unsafe extern "win64" fn cole_vkWaitSemaphores(
    device: *mut c_void,
    p_wait_info: *const c_void,
    timeout: u64,
) -> i32 {
    let raw = cached_raw!(RAW_WAITS, device, b"vkWaitSemaphores\0");
    if raw == 0 {
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, u64) -> i32 = core::mem::transmute(raw);
    let r = f(device, p_wait_info, timeout);
    if r == 0 {
        WAITS_N.fetch_add(1, Ordering::Relaxed);
    }
    r
}

pub unsafe extern "win64" fn cole_vkCreateSemaphore(
    device: *mut c_void,
    p_create_info: *mut c_void,
    _p_allocator: *const c_void,
    p_semaphore: *mut u64,
) -> i32 {
    let r_ext = strip_win32_external_pnext(p_create_info as *mut VkBaseHeader);
    let raw = cached_raw!(RAW_CREATE_SEM, device, b"vkCreateSemaphore\0");
    if raw == 0 {
        r_ext.restore();
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut u64) -> i32 =
        core::mem::transmute(raw);
    let r = f(device, p_create_info, ptr::null(), p_semaphore);
    r_ext.restore();
    r
}

pub unsafe extern "win64" fn cole_vkGetMemoryWin32HandleKHR(
    _device: *mut c_void,
    p_get_win32_handle_info: *const u8,
    p_handle: *mut usize,
) -> i32 {
    if p_get_win32_handle_info.is_null() || p_handle.is_null() {
        return -3;
    }
    let idx = NEXT_VK_SHARED_IDX.fetch_add(1, Ordering::Relaxed) & 0x0FFF_FFFF;
    *p_handle = 0x4000_0000 | idx;
    0
}

pub unsafe extern "win64" fn cole_vkGetMemoryWin32HandlePropertiesKHR(
    _device: *mut c_void,
    _handle_type: u32,
    _handle: usize,
    p_memory_win32_handle_properties: *mut u8,
) -> i32 {
    if !p_memory_win32_handle_properties.is_null() {
        // memoryTypeBits: todos los tipos (el driver filtrara al importar por fd)
        core::ptr::write_unaligned(
            p_memory_win32_handle_properties.add(16) as *mut u32,
            0xFFFF_FFFF,
        );
    }
    0 // VK_SUCCESS
}

pub unsafe extern "win64" fn cole_vkImportMemoryWin32HandleKHR(
    device: *mut c_void,
    p_import_memory_win32_handle_info: *const u8,
) -> i32 {
    // Traducir a vkAllocateMemory no: esto es pNext de AllocateMemory normalmente.
    // Algunos paths llaman Import como funcion suelta; construir ImportMemoryFdInfo.
    if p_import_memory_win32_handle_info.is_null() {
        return -3;
    }
    // Esta entrada es el pNext embebido; DXVK suele pasar AllocateMemory con pNext.
    // Si nos llaman directo, no hay memoria que llenar: devolver success no-op peligroso.
    // Registrar para AllocateMemory: el convert ya mapea handle types; el handle (fd)
    // viaja en ImportMemoryWin32HandleInfo. Convertir struct in-place a Fd.
    let st = core::ptr::read_unaligned(p_import_memory_win32_handle_info as *const u32);
    if st == 1000073000 {
        // Convertir in-place a VkImportMemoryFdInfoKHR (1000074000)
        let handle = core::ptr::read_unaligned(
            p_import_memory_win32_handle_info.add(24) as *const u64,
        );
        core::ptr::write_unaligned(p_import_memory_win32_handle_info as *mut u32, 1000074000);
        core::ptr::write_unaligned(p_import_memory_win32_handle_info.add(16) as *mut u32, 0x1);
        core::ptr::write_unaligned(
            p_import_memory_win32_handle_info.add(20) as *mut i32,
            handle as i32,
        );
    }
    0
}

pub unsafe extern "win64" fn cole_vkGetSemaphoreWin32HandleKHR(
    _device: *mut c_void,
    p_get_win32_handle_info: *const u8,
    p_handle: *mut usize,
) -> i32 {
    if !p_handle.is_null() {
        let handle_type = if !p_get_win32_handle_info.is_null() {
            core::ptr::read_unaligned(p_get_win32_handle_info.add(24) as *const u32)
        } else {
            0x4
        };
        let idx = NEXT_VK_SHARED_IDX.fetch_add(1, Ordering::Relaxed) & 0x0FFF_FFFF;
        if (handle_type & 0x4) != 0 {
            *p_handle = 0x4000_0000 | idx;
        } else {
            *p_handle = 0x0000_7000 | idx;
        }
    }
    0 // VK_SUCCESS
}

pub unsafe extern "win64" fn cole_vkImportSemaphoreWin32HandleKHR(
    _device: *mut c_void,
    _p_import_semaphore_win32_handle_info: *const c_void,
) -> i32 {
    0 // VK_SUCCESS
}

pub unsafe extern "win64" fn cole_vk_noop_stub() -> i32 {
    0 // VK_SUCCESS
}

unsafe fn lookup_vk_custom_interceptor(name: &[u8]) -> usize {
    match name {
        b"vkGetInstanceProcAddr" => fn_addr(cole_vkGetInstanceProcAddr as *const ()),
        b"vkGetDeviceProcAddr" => fn_addr(cole_vkGetDeviceProcAddr as *const ()),
        b"vkGetPhysicalDeviceMemoryProperties" => {
            fn_addr(cole_vkGetPhysicalDeviceMemoryProperties as *const ())
        }
        b"vkGetPhysicalDeviceMemoryProperties2"
        | b"vkGetPhysicalDeviceMemoryProperties2KHR" => {
            fn_addr(cole_vkGetPhysicalDeviceMemoryProperties2 as *const ())
        }
        b"vkGetPhysicalDeviceSurfaceCapabilitiesKHR" => {
            fn_addr(cole_vkGetPhysicalDeviceSurfaceCapabilitiesKHR as *const ())
        }
        b"vkEnumerateInstanceVersion" => fn_addr(cole_vkEnumerateInstanceVersion as *const ()),
        b"vkEnumerateInstanceLayerProperties" => {
            fn_addr(cole_vkEnumerateInstanceLayerProperties as *const ())
        }
        b"vkEnumerateInstanceExtensionProperties" => {
            fn_addr(cole_vkEnumerateInstanceExtensionProperties as *const ())
        }
        b"vkCreateInstance" => fn_addr(cole_vkCreateInstance as *const ()),
        b"vkEnumeratePhysicalDevices" => {
            fn_addr(cole_vkEnumeratePhysicalDevices as *const ())
        }
        b"vkEnumerateDeviceExtensionProperties" => {
            fn_addr(cole_vkEnumerateDeviceExtensionProperties as *const ())
        }
        b"vkCreateDevice" => fn_addr(cole_vkCreateDevice as *const ()),
        b"vkDestroyDevice" => fn_addr(cole_vkDestroyDevice as *const ()),
        b"vkGetPhysicalDeviceWin32PresentationSupportKHR" => {
            fn_addr(cole_vkGetPhysicalDeviceWin32PresentationSupportKHR as *const ())
        }
        b"vkCreateWin32SurfaceKHR" => fn_addr(cole_vkCreateWin32SurfaceKHR as *const ()),
        b"vkAcquireFullScreenExclusiveModeEXT" => {
            fn_addr(cole_vkAcquireFullScreenExclusiveModeEXT as *const ())
        }
        b"vkReleaseFullScreenExclusiveModeEXT" => {
            fn_addr(cole_vkReleaseFullScreenExclusiveModeEXT as *const ())
        }
        b"vkGetDeviceGroupSurfacePresentModes2EXT" => {
            fn_addr(cole_vkGetDeviceGroupSurfacePresentModes2EXT as *const ())
        }
        b"vkGetPhysicalDeviceSurfacePresentModes2EXT" => {
            fn_addr(cole_vkGetPhysicalDeviceSurfacePresentModes2EXT as *const ())
        }
        b"vkGetPhysicalDeviceSurfaceCapabilities2KHR"
        | b"vkGetPhysicalDeviceSurfaceCapabilities2EXT" => {
            fn_addr(cole_vkGetPhysicalDeviceSurfaceCapabilities2KHR as *const ())
        }
        b"vkCreateSwapchainKHR" => fn_addr(cole_vkCreateSwapchainKHR as *const ()),
        b"vkAcquireNextImageKHR" => fn_addr(cole_vkAcquireNextImageKHR as *const ()),
        b"vkQueuePresentKHR" => fn_addr(cole_vkQueuePresentKHR as *const ()),
        b"vkGetPhysicalDeviceImageFormatProperties2"
        | b"vkGetPhysicalDeviceImageFormatProperties2KHR" => {
            fn_addr(cole_vkGetPhysicalDeviceImageFormatProperties2 as *const ())
        }
        b"vkGetPhysicalDeviceExternalBufferProperties"
        | b"vkGetPhysicalDeviceExternalBufferPropertiesKHR" => {
            fn_addr(cole_vkGetPhysicalDeviceExternalBufferProperties as *const ())
        }
        b"vkGetPhysicalDeviceExternalSemaphoreProperties"
        | b"vkGetPhysicalDeviceExternalSemaphorePropertiesKHR" => {
            fn_addr(cole_vkGetPhysicalDeviceExternalSemaphoreProperties as *const ())
        }
        b"vkCreateImage" => fn_addr(cole_vkCreateImage as *const ()),
        b"vkDestroyImage" => fn_addr(cole_vkDestroyImage as *const ()),
        b"vkCreateBuffer" => fn_addr(cole_vkCreateBuffer as *const ()),
        b"vkDestroyBuffer" => fn_addr(cole_vkDestroyBuffer as *const ()),
        b"vkAllocateMemory" => fn_addr(cole_vkAllocateMemory as *const ()),
        b"vkFreeMemory" => fn_addr(cole_vkFreeMemory as *const ()),
        b"vkQueueSubmit" => fn_addr(cole_vkQueueSubmit as *const ()),
        b"vkQueueSubmit2" | b"vkQueueSubmit2KHR" => fn_addr(cole_vkQueueSubmit2 as *const ()),
        b"vkWaitForFences" => fn_addr(cole_vkWaitForFences as *const ()),
        b"vkWaitSemaphores" | b"vkWaitSemaphoresKHR" => fn_addr(cole_vkWaitSemaphores as *const ()),
        b"vkCreateSemaphore" => fn_addr(cole_vkCreateSemaphore as *const ()),
        b"vkCmdSetLineWidth" => fn_addr(cole_vkCmdSetLineWidth as *const ()),
        b"vkCmdSetDepthBias" => fn_addr(cole_vkCmdSetDepthBias as *const ()),
        b"vkCmdSetDepthBounds" => fn_addr(cole_vkCmdSetDepthBounds as *const ()),
        b"vkCmdSetExtraPrimitiveOverestimationSizeEXT" => {
            fn_addr(cole_vkCmdSetExtraPrimitiveOverestimationSizeEXT as *const ())
        }
        b"vkSetDeviceMemoryPriorityEXT" => fn_addr(cole_vkSetDeviceMemoryPriorityEXT as *const ()),
        b"vkGetMemoryWin32HandleKHR" => fn_addr(cole_vkGetMemoryWin32HandleKHR as *const ()),
        b"vkGetMemoryWin32HandlePropertiesKHR" => {
            fn_addr(cole_vkGetMemoryWin32HandlePropertiesKHR as *const ())
        }
        b"vkImportMemoryWin32HandleKHR" => {
            fn_addr(cole_vkImportMemoryWin32HandleKHR as *const ())
        }
        b"vkGetSemaphoreWin32HandleKHR" => fn_addr(cole_vkGetSemaphoreWin32HandleKHR as *const ()),
        b"vkImportSemaphoreWin32HandleKHR" => {
            fn_addr(cole_vkImportSemaphoreWin32HandleKHR as *const ())
        }
        b"vkSetDebugUtilsObjectNameEXT"
        | b"vkSetDebugUtilsObjectTagEXT"
        | b"vkCreateDebugUtilsMessengerEXT"
        | b"vkDestroyDebugUtilsMessengerEXT"
        | b"vkSubmitDebugUtilsMessageEXT"
        | b"vkQueueBeginDebugUtilsLabelEXT"
        | b"vkQueueEndDebugUtilsLabelEXT"
        | b"vkQueueInsertDebugUtilsLabelEXT"
        | b"vkCmdBeginDebugUtilsLabelEXT"
        | b"vkCmdEndDebugUtilsLabelEXT"
        | b"vkCmdInsertDebugUtilsLabelEXT"
        | b"vkAcquireKeyedMutex"
        | b"vkReleaseKeyedMutex" => fn_addr(cole_vk_noop_stub as *const ()),
        _ => 0,
    }
}

pub unsafe extern "win64" fn cole_vkGetInstanceProcAddr(
    instance: *mut c_void,
    p_name: *const u8,
) -> *mut c_void {
    if p_name.is_null() {
        return ptr::null_mut();
    }
    let name = cstr_slice(p_name);
    if name.is_empty() || name.len() >= 127 {
        return ptr::null_mut();
    }
    let custom = lookup_vk_custom_interceptor(name);
    if custom != 0 {
        return custom as *mut c_void;
    }
    let mut cbuf = [0u8; 128];
    cbuf[..name.len()].copy_from_slice(name);
    cbuf[name.len()] = 0;
    let sysv = lookup_raw_vk_instance(instance, cbuf.as_ptr());
    if sysv != 0 {
        return wrap_sysv64_to_win64(sysv) as *mut c_void;
    }
    ptr::null_mut()
}

pub unsafe extern "win64" fn cole_vkGetDeviceProcAddr(
    device: *mut c_void,
    p_name: *const u8,
) -> *mut c_void {
    if p_name.is_null() {
        return ptr::null_mut();
    }
    let name = cstr_slice(p_name);
    if name.is_empty() || name.len() >= 127 {
        return ptr::null_mut();
    }
    let custom = lookup_vk_custom_interceptor(name);
    if custom != 0 {
        return custom as *mut c_void;
    }
    let mut cbuf = [0u8; 128];
    cbuf[..name.len()].copy_from_slice(name);
    cbuf[name.len()] = 0;
    let sysv = lookup_raw_vk_device(device, cbuf.as_ptr());
    if sysv != 0 {
        return wrap_sysv64_to_win64(sysv) as *mut c_void;
    }
    ptr::null_mut()
}

// ===========================================================================
// Carga dinámica de `libEGL.so.1`, `libwayland-egl.so.1` y `libGL.so.1`
// ===========================================================================

type EglGetDisplayFn = unsafe extern "C" fn(native_display: *mut c_void) -> *mut c_void;
type EglGetPlatformDisplayFn = unsafe extern "C" fn(
    platform: u32,
    native_display: *mut c_void,
    attrib_list: *const isize,
) -> *mut c_void;
type EglInitializeFn =
    unsafe extern "C" fn(dpy: *mut c_void, major: *mut i32, minor: *mut i32) -> u32;
type EglBindApiFn = unsafe extern "C" fn(api: u32) -> u32;
type EglChooseConfigFn = unsafe extern "C" fn(
    dpy: *mut c_void,
    attribs: *const i32,
    configs: *mut *mut c_void,
    config_size: i32,
    num_config: *mut i32,
) -> u32;
type EglCreateContextFn = unsafe extern "C" fn(
    dpy: *mut c_void,
    config: *mut c_void,
    share_ctx: *mut c_void,
    attribs: *const i32,
) -> *mut c_void;
type EglDestroyContextFn = unsafe extern "C" fn(dpy: *mut c_void, ctx: *mut c_void) -> u32;
type EglCreateWindowSurfaceFn = unsafe extern "C" fn(
    dpy: *mut c_void,
    config: *mut c_void,
    win: *mut c_void,
    attribs: *const i32,
) -> *mut c_void;
type EglCreatePbufferSurfaceFn =
    unsafe extern "C" fn(dpy: *mut c_void, config: *mut c_void, attribs: *const i32) -> *mut c_void;
type EglDestroySurfaceFn = unsafe extern "C" fn(dpy: *mut c_void, surface: *mut c_void) -> u32;
type EglMakeCurrentFn = unsafe extern "C" fn(
    dpy: *mut c_void,
    draw: *mut c_void,
    read: *mut c_void,
    ctx: *mut c_void,
) -> u32;
type EglSwapBuffersFn = unsafe extern "C" fn(dpy: *mut c_void, surface: *mut c_void) -> u32;
type EglSwapIntervalFn = unsafe extern "C" fn(dpy: *mut c_void, interval: i32) -> u32;
type EglGetProcAddressFn = unsafe extern "C" fn(procname: *const u8) -> *mut c_void;

type WlEglWindowCreateFn =
    unsafe extern "C" fn(surface: *mut c_void, width: i32, height: i32) -> *mut c_void;
type WlEglWindowDestroyFn = unsafe extern "C" fn(egl_window: *mut c_void);
type WlEglWindowResizeFn =
    unsafe extern "C" fn(egl_window: *mut c_void, width: i32, height: i32, dx: i32, dy: i32);

static GL_BACKEND_INIT: AtomicI32 = AtomicI32::new(0);
static LIBGL_HANDLE: AtomicUsize = AtomicUsize::new(0);
static LIBEGL_HANDLE: AtomicUsize = AtomicUsize::new(0);

static FN_EGL_GET_DISPLAY: SyncCell<Option<EglGetDisplayFn>> = SyncCell::new(None);
static FN_EGL_GET_PLATFORM_DISPLAY: SyncCell<Option<EglGetPlatformDisplayFn>> = SyncCell::new(None);
static FN_EGL_INITIALIZE: SyncCell<Option<EglInitializeFn>> = SyncCell::new(None);
static FN_EGL_BIND_API: SyncCell<Option<EglBindApiFn>> = SyncCell::new(None);
static FN_EGL_CHOOSE_CONFIG: SyncCell<Option<EglChooseConfigFn>> = SyncCell::new(None);
static FN_EGL_CREATE_CONTEXT: SyncCell<Option<EglCreateContextFn>> = SyncCell::new(None);
static FN_EGL_DESTROY_CONTEXT: SyncCell<Option<EglDestroyContextFn>> = SyncCell::new(None);
static FN_EGL_CREATE_WINDOW_SURFACE: SyncCell<Option<EglCreateWindowSurfaceFn>> =
    SyncCell::new(None);
static FN_EGL_CREATE_PBUFFER_SURFACE: SyncCell<Option<EglCreatePbufferSurfaceFn>> =
    SyncCell::new(None);
static FN_EGL_DESTROY_SURFACE: SyncCell<Option<EglDestroySurfaceFn>> = SyncCell::new(None);
static FN_EGL_MAKE_CURRENT: SyncCell<Option<EglMakeCurrentFn>> = SyncCell::new(None);
static FN_EGL_SWAP_BUFFERS: SyncCell<Option<EglSwapBuffersFn>> = SyncCell::new(None);
static FN_EGL_SWAP_INTERVAL: SyncCell<Option<EglSwapIntervalFn>> = SyncCell::new(None);
static FN_EGL_GET_PROC_ADDRESS: SyncCell<Option<EglGetProcAddressFn>> = SyncCell::new(None);

static FN_WL_EGL_WINDOW_CREATE: SyncCell<Option<WlEglWindowCreateFn>> = SyncCell::new(None);
static FN_WL_EGL_WINDOW_DESTROY: SyncCell<Option<WlEglWindowDestroyFn>> = SyncCell::new(None);
static FN_WL_EGL_WINDOW_RESIZE: SyncCell<Option<WlEglWindowResizeFn>> = SyncCell::new(None);

unsafe fn ensure_gl_libs() -> bool {
    let st = GL_BACKEND_INIT.load(Ordering::Acquire);
    if st == 1 {
        return true;
    }
    if st == -1 {
        return false;
    }

    let mut h_gl = dlopen(b"libGL.so.1\0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL);
    if h_gl.is_null() {
        h_gl = dlopen(b"libGLX.so.0\0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL);
    }
    if !h_gl.is_null() {
        LIBGL_HANDLE.store(h_gl as usize, Ordering::Release);
    }

    let h_egl = dlopen(b"libEGL.so.1\0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL);
    let h_wlegl = dlopen(b"libwayland-egl.so.1\0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL);

    if !h_egl.is_null() {
        LIBEGL_HANDLE.store(h_egl as usize, Ordering::Release);
        let s_gd = dlsym(h_egl, b"eglGetDisplay\0".as_ptr());
        let s_gpd = dlsym(h_egl, b"eglGetPlatformDisplay\0".as_ptr());
        let s_init = dlsym(h_egl, b"eglInitialize\0".as_ptr());
        let s_bind = dlsym(h_egl, b"eglBindAPI\0".as_ptr());
        let s_cc = dlsym(h_egl, b"eglChooseConfig\0".as_ptr());
        let s_cctx = dlsym(h_egl, b"eglCreateContext\0".as_ptr());
        let s_dctx = dlsym(h_egl, b"eglDestroyContext\0".as_ptr());
        let s_cws = dlsym(h_egl, b"eglCreateWindowSurface\0".as_ptr());
        let s_cps = dlsym(h_egl, b"eglCreatePbufferSurface\0".as_ptr());
        let s_ds = dlsym(h_egl, b"eglDestroySurface\0".as_ptr());
        let s_mc = dlsym(h_egl, b"eglMakeCurrent\0".as_ptr());
        let s_sb = dlsym(h_egl, b"eglSwapBuffers\0".as_ptr());
        let s_si = dlsym(h_egl, b"eglSwapInterval\0".as_ptr());
        let s_gpa = dlsym(h_egl, b"eglGetProcAddress\0".as_ptr());

        if !s_gd.is_null() {
            *FN_EGL_GET_DISPLAY.get() = Some(core::mem::transmute(s_gd));
        }
        if !s_gpd.is_null() {
            *FN_EGL_GET_PLATFORM_DISPLAY.get() = Some(core::mem::transmute(s_gpd));
        }
        if !s_init.is_null() {
            *FN_EGL_INITIALIZE.get() = Some(core::mem::transmute(s_init));
        }
        if !s_bind.is_null() {
            *FN_EGL_BIND_API.get() = Some(core::mem::transmute(s_bind));
        }
        if !s_cc.is_null() {
            *FN_EGL_CHOOSE_CONFIG.get() = Some(core::mem::transmute(s_cc));
        }
        if !s_cctx.is_null() {
            *FN_EGL_CREATE_CONTEXT.get() = Some(core::mem::transmute(s_cctx));
        }
        if !s_dctx.is_null() {
            *FN_EGL_DESTROY_CONTEXT.get() = Some(core::mem::transmute(s_dctx));
        }
        if !s_cws.is_null() {
            *FN_EGL_CREATE_WINDOW_SURFACE.get() = Some(core::mem::transmute(s_cws));
        }
        if !s_cps.is_null() {
            *FN_EGL_CREATE_PBUFFER_SURFACE.get() = Some(core::mem::transmute(s_cps));
        }
        if !s_ds.is_null() {
            *FN_EGL_DESTROY_SURFACE.get() = Some(core::mem::transmute(s_ds));
        }
        if !s_mc.is_null() {
            *FN_EGL_MAKE_CURRENT.get() = Some(core::mem::transmute(s_mc));
        }
        if !s_sb.is_null() {
            *FN_EGL_SWAP_BUFFERS.get() = Some(core::mem::transmute(s_sb));
        }
        if !s_si.is_null() {
            *FN_EGL_SWAP_INTERVAL.get() = Some(core::mem::transmute(s_si));
        }
        if !s_gpa.is_null() {
            *FN_EGL_GET_PROC_ADDRESS.get() = Some(core::mem::transmute(s_gpa));
        }
    }

    if !h_wlegl.is_null() {
        let s_wc = dlsym(h_wlegl, b"wl_egl_window_create\0".as_ptr());
        let s_wd = dlsym(h_wlegl, b"wl_egl_window_destroy\0".as_ptr());
        let s_wr = dlsym(h_wlegl, b"wl_egl_window_resize\0".as_ptr());
        if !s_wc.is_null() {
            *FN_WL_EGL_WINDOW_CREATE.get() = Some(core::mem::transmute(s_wc));
        }
        if !s_wd.is_null() {
            *FN_WL_EGL_WINDOW_DESTROY.get() = Some(core::mem::transmute(s_wd));
        }
        if !s_wr.is_null() {
            *FN_WL_EGL_WINDOW_RESIZE.get() = Some(core::mem::transmute(s_wr));
        }
    }

    GL_BACKEND_INIT.store(1, Ordering::Release);
    true
}

/// Busca un símbolo crudo `sysv64` en `libGL.so.1` o vía `eglGetProcAddress`
unsafe fn lookup_raw_linux_gl(name_cstr: *const u8) -> usize {
    let _ = ensure_gl_libs();
    let h_gl = LIBGL_HANDLE.load(Ordering::Acquire) as *mut c_void;
    if !h_gl.is_null() {
        let p = dlsym(h_gl, name_cstr);
        if !p.is_null() {
            return p as usize;
        }
    }
    if let Some(gpa) = *FN_EGL_GET_PROC_ADDRESS.get() {
        let p = gpa(name_cstr);
        if !p.is_null() {
            return p as usize;
        }
    }
    let h_egl = LIBEGL_HANDLE.load(Ordering::Acquire) as *mut c_void;
    if !h_egl.is_null() {
        let p = dlsym(h_egl, name_cstr);
        if !p.is_null() {
            return p as usize;
        }
    }
    0
}

// ===========================================================================
// Gestión de contextos WGL (`HGLRC`) sobre EGL + Wayland
// ===========================================================================

const EGL_OPENGL_API: u32 = 0x30A2;
const EGL_OPENGL_ES_API: u32 = 0x30A0;
const EGL_PLATFORM_WAYLAND_KHR: u32 = 0x31D8;

const EGL_RED_SIZE: i32 = 0x3024;
const EGL_GREEN_SIZE: i32 = 0x3023;
const EGL_BLUE_SIZE: i32 = 0x3022;
const EGL_ALPHA_SIZE: i32 = 0x3021;
const EGL_DEPTH_SIZE: i32 = 0x3025;
const EGL_STENCIL_SIZE: i32 = 0x3026;
const EGL_SURFACE_TYPE: i32 = 0x3033;
const EGL_WINDOW_BIT: i32 = 0x0004;
const EGL_PBUFFER_BIT: i32 = 0x0001;
const EGL_RENDERABLE_TYPE: i32 = 0x3040;
const EGL_OPENGL_BIT: i32 = 0x0008;
const EGL_NONE: i32 = 0x3038;
const EGL_WIDTH: i32 = 0x3057;
const EGL_HEIGHT: i32 = 0x3056;

const WGL_CONTEXT_MAJOR_VERSION_ARB: i32 = 0x2091;
const WGL_CONTEXT_MINOR_VERSION_ARB: i32 = 0x2092;
const WGL_CONTEXT_PROFILE_MASK_ARB: i32 = 0x9126;
const WGL_CONTEXT_CORE_PROFILE_BIT_ARB: i32 = 0x0001;
const EGL_CONTEXT_MAJOR_VERSION: i32 = 0x3098;
const EGL_CONTEXT_MINOR_VERSION: i32 = 0x30FB;
const EGL_CONTEXT_OPENGL_PROFILE_MASK_KHR: i32 = 0x30FD;
const EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT_KHR: i32 = 0x0001;
const EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT_KHR: i32 = 0x0002;

static EGL_DPY: AtomicUsize = AtomicUsize::new(0);
static EGL_CFG: AtomicUsize = AtomicUsize::new(0);
static CURRENT_HDC: AtomicUsize = AtomicUsize::new(0);
static CURRENT_HGLRC: AtomicUsize = AtomicUsize::new(0);
static CURRENT_EGL_SURF: AtomicUsize = AtomicUsize::new(0);
static LAST_WINDOW_EGL_SURF: AtomicUsize = AtomicUsize::new(0);
static SWAP_INTERVAL: AtomicI32 = AtomicI32::new(1);
static SWAP_LOG_COUNT: AtomicU32 = AtomicU32::new(0);

const MAX_GLRC: usize = 32;
const MAX_WL_SURFS: usize = 16;

#[derive(Copy, Clone)]
struct GlrcSlot {
    used: bool,
    egl_ctx: *mut c_void,
    egl_surf: *mut c_void,
    is_pbuffer: bool,
}

static GLRCS: SyncCell<[GlrcSlot; MAX_GLRC]> = SyncCell::new([
    GlrcSlot {
        used: false,
        egl_ctx: ptr::null_mut(),
        egl_surf: ptr::null_mut(),
        is_pbuffer: false,
    };
    MAX_GLRC
]);

#[derive(Copy, Clone)]
struct WlSurfEglEntry {
    used: bool,
    wl_surf: *mut c_void,
    wl_egl_win: *mut c_void,
    egl_surf: *mut c_void,
    w: i32,
    h: i32,
}

static WL_SURFS: SyncCell<[WlSurfEglEntry; MAX_WL_SURFS]> = SyncCell::new([
    WlSurfEglEntry {
        used: false,
        wl_surf: ptr::null_mut(),
        wl_egl_win: ptr::null_mut(),
        egl_surf: ptr::null_mut(),
        w: 0,
        h: 0,
    };
    MAX_WL_SURFS
]);

fn hglrc_of(idx: usize) -> *mut c_void {
    (0x6100_0000usize | idx) as *mut c_void
}

fn hglrc_idx(h: *mut c_void) -> Option<usize> {
    let v = h as usize;
    if (v & 0xFFFF_0000) != 0x6100_0000 {
        return None;
    }
    let idx = v & 0xFFFF;
    if idx == 0 || idx >= MAX_GLRC {
        return None;
    }
    unsafe {
        if (*GLRCS.get())[idx].used {
            Some(idx)
        } else {
            None
        }
    }
}

unsafe fn query_cole_ui_wl_display() -> *mut c_void {
    let sym = dlsym(ptr::null_mut(), b"cole_ui_get_wl_display\0".as_ptr());
    if !sym.is_null() {
        let f: unsafe extern "C" fn() -> *mut c_void = core::mem::transmute(sym);
        return f();
    }
    ptr::null_mut()
}

unsafe fn query_cole_ui_hdc_surface(hdc: *mut c_void, w: *mut i32, h: *mut i32) -> *mut c_void {
    let sym = dlsym(ptr::null_mut(), b"cole_ui_get_hdc_wl_surface\0".as_ptr());
    if !sym.is_null() {
        let f: unsafe extern "C" fn(*mut c_void, *mut i32, *mut i32) -> *mut c_void =
            core::mem::transmute(sym);
        return f(hdc, w, h);
    }
    ptr::null_mut()
}

unsafe fn get_or_create_wl_egl_surface(
    dpy: *mut c_void,
    cfg: *mut c_void,
    wl_surf: *mut c_void,
    w: i32,
    h: i32,
) -> *mut c_void {
    if wl_surf.is_null() || dpy.is_null() {
        return ptr::null_mut();
    }
    let table = &mut *WL_SURFS.get();
    for i in 0..MAX_WL_SURFS {
        if table[i].used && table[i].wl_surf == wl_surf && !table[i].egl_surf.is_null() {
            if (w != table[i].w || h != table[i].h) && w > 0 && h > 0 && !table[i].wl_egl_win.is_null() {
                if let Some(resize) = *FN_WL_EGL_WINDOW_RESIZE.get() {
                    resize(table[i].wl_egl_win, w, h, 0, 0);
                }
                table[i].w = w;
                table[i].h = h;
            }
            LAST_WINDOW_EGL_SURF.store(table[i].egl_surf as usize, Ordering::Release);
            return table[i].egl_surf;
        }
    }
    let (Some(wc), Some(cws)) = (
        *FN_WL_EGL_WINDOW_CREATE.get(),
        *FN_EGL_CREATE_WINDOW_SURFACE.get(),
    ) else {
        return ptr::null_mut();
    };
    let egl_win = wc(wl_surf, w.max(1), h.max(1));
    if egl_win.is_null() {
        return ptr::null_mut();
    }
    let surf_attribs = [EGL_NONE];
    let egl_surf = cws(dpy, cfg, egl_win, surf_attribs.as_ptr());
    if egl_surf.is_null() {
        if let Some(destroy_win) = *FN_WL_EGL_WINDOW_DESTROY.get() {
            destroy_win(egl_win);
        }
        return ptr::null_mut();
    }
    for i in 0..MAX_WL_SURFS {
        if !table[i].used {
            table[i] = WlSurfEglEntry {
                used: true,
                wl_surf,
                wl_egl_win: egl_win,
                egl_surf,
                w: w.max(1),
                h: h.max(1),
            };
            break;
        }
    }
    LAST_WINDOW_EGL_SURF.store(egl_surf as usize, Ordering::Release);
    gl_log("EGLWindowSurface de Wayland asociada a la ventana del juego");
    egl_surf
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_gl_destroy_wl_surface(wl_surf: *mut c_void) {
    if wl_surf.is_null() {
        return;
    }
    let dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
    let table = &mut *WL_SURFS.get();
    for i in 0..MAX_WL_SURFS {
        if table[i].used && table[i].wl_surf == wl_surf {
            let surf = table[i].egl_surf;
            let egl_win = table[i].wl_egl_win;
            if CURRENT_EGL_SURF.load(Ordering::Acquire) == surf as usize {
                CURRENT_EGL_SURF.store(0, Ordering::Release);
                if !dpy.is_null() {
                    if let Some(mc) = *FN_EGL_MAKE_CURRENT.get() {
                        let _ = mc(dpy, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
                    }
                }
            }
            if LAST_WINDOW_EGL_SURF.load(Ordering::Acquire) == surf as usize {
                LAST_WINDOW_EGL_SURF.store(0, Ordering::Release);
            }
            if !dpy.is_null() && !surf.is_null() {
                if let Some(ds) = *FN_EGL_DESTROY_SURFACE.get() {
                    let _ = ds(dpy, surf);
                }
            }
            if !egl_win.is_null() {
                if let Some(dw) = *FN_WL_EGL_WINDOW_DESTROY.get() {
                    dw(egl_win);
                }
            }
            table[i] = WlSurfEglEntry {
                used: false,
                wl_surf: ptr::null_mut(),
                wl_egl_win: ptr::null_mut(),
                egl_surf: ptr::null_mut(),
                w: 0,
                h: 0,
            };
        }
    }
}

unsafe fn ensure_egl_display_and_config() -> (*mut c_void, *mut c_void) {
    let _ = ensure_gl_libs();
    let mut dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
    let mut cfg = EGL_CFG.load(Ordering::Acquire) as *mut c_void;
    if !dpy.is_null() {
        return (dpy, cfg);
    }

    let wl_dpy = query_cole_ui_wl_display();
    if !wl_dpy.is_null() {
        if let Some(gpd) = *FN_EGL_GET_PLATFORM_DISPLAY.get() {
            dpy = gpd(EGL_PLATFORM_WAYLAND_KHR, wl_dpy, ptr::null());
        }
        if dpy.is_null() {
            if let Some(gd) = *FN_EGL_GET_DISPLAY.get() {
                dpy = gd(wl_dpy);
            }
        }
    }
    if dpy.is_null() {
        if let Some(gd) = *FN_EGL_GET_DISPLAY.get() {
            dpy = gd(ptr::null_mut());
        }
    }
    if dpy.is_null() {
        return (ptr::null_mut(), ptr::null_mut());
    }

    if let Some(init) = *FN_EGL_INITIALIZE.get() {
        let mut maj = 0i32;
        let mut min = 0i32;
        if init(dpy, &mut maj, &mut min) == 0 {
            return (ptr::null_mut(), ptr::null_mut());
        }
    }

    if let Some(bind) = *FN_EGL_BIND_API.get() {
        if bind(EGL_OPENGL_API) == 0 {
            let _ = bind(EGL_OPENGL_ES_API);
        }
    }

    if let Some(choose) = *FN_EGL_CHOOSE_CONFIG.get() {
        let attribs = [
            EGL_SURFACE_TYPE,
            EGL_WINDOW_BIT | EGL_PBUFFER_BIT,
            EGL_RED_SIZE,
            8,
            EGL_GREEN_SIZE,
            8,
            EGL_BLUE_SIZE,
            8,
            EGL_ALPHA_SIZE,
            8,
            EGL_DEPTH_SIZE,
            24,
            EGL_STENCIL_SIZE,
            8,
            EGL_RENDERABLE_TYPE,
            EGL_OPENGL_BIT,
            EGL_NONE,
        ];
        let mut out_cfg: *mut c_void = ptr::null_mut();
        let mut num = 0i32;
        if choose(dpy, attribs.as_ptr(), &mut out_cfg, 1, &mut num) != 0 && num > 0 {
            cfg = out_cfg;
        } else {
            let win_attribs = [
                EGL_RED_SIZE,
                8,
                EGL_GREEN_SIZE,
                8,
                EGL_BLUE_SIZE,
                8,
                EGL_ALPHA_SIZE,
                8,
                EGL_DEPTH_SIZE,
                24,
                EGL_STENCIL_SIZE,
                8,
                EGL_RENDERABLE_TYPE,
                EGL_OPENGL_BIT,
                EGL_NONE,
            ];
            if choose(dpy, win_attribs.as_ptr(), &mut out_cfg, 1, &mut num) != 0 && num > 0 {
                cfg = out_cfg;
            } else {
                let simple_attribs = [EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_NONE];
                let _ = choose(dpy, simple_attribs.as_ptr(), &mut out_cfg, 1, &mut num);
                cfg = out_cfg;
            }
        }
    }

    EGL_DPY.store(dpy as usize, Ordering::Release);
    EGL_CFG.store(cfg as usize, Ordering::Release);
    gl_log("Contexto EGL inicializado sobre Wayland/Mesa");
    (dpy, cfg)
}

pub unsafe extern "win64" fn wglCreateContext(hdc: *mut c_void) -> *mut c_void {
    gl_log("-> wglCreateContext");
    wglCreateContextAttribsARB(hdc, ptr::null_mut(), ptr::null())
}

pub unsafe extern "win64" fn wglCreateContextAttribsARB(
    _hdc: *mut c_void,
    h_share_context: *mut c_void,
    attrib_list: *const i32,
) -> *mut c_void {
    gl_log("-> wglCreateContextAttribsARB");
    let (dpy, cfg) = ensure_egl_display_and_config();
    let slots = &mut *GLRCS.get();
    for i in 1..MAX_GLRC {
        if !slots[i].used {
            let mut egl_ctx: *mut c_void = ptr::null_mut();
            if !dpy.is_null() {
                if let Some(create_ctx) = *FN_EGL_CREATE_CONTEXT.get() {
                    let share = hglrc_idx(h_share_context)
                        .map(|si| slots[si].egl_ctx)
                        .unwrap_or(ptr::null_mut());

                    let mut maj = 0i32;
                    let mut min = 0i32;
                    let mut profile_mask = 0i32;
                    if !attrib_list.is_null() {
                        let mut k = 0usize;
                        while k < 32 {
                            let attr = *attrib_list.add(k);
                            if attr == 0 {
                                break;
                            }
                            let val = *attrib_list.add(k + 1);
                            if attr == WGL_CONTEXT_MAJOR_VERSION_ARB {
                                maj = val;
                            } else if attr == WGL_CONTEXT_MINOR_VERSION_ARB {
                                min = val;
                            } else if attr == WGL_CONTEXT_PROFILE_MASK_ARB {
                                profile_mask = val;
                            }
                            k += 2;
                        }
                    }
                    let want_core = (profile_mask & WGL_CONTEXT_CORE_PROFILE_BIT_ARB) != 0
                        && (maj > 3 || (maj == 3 && min >= 2));
                    if want_core {
                        let core_attribs = [
                            EGL_CONTEXT_MAJOR_VERSION,
                            maj,
                            EGL_CONTEXT_MINOR_VERSION,
                            min,
                            EGL_CONTEXT_OPENGL_PROFILE_MASK_KHR,
                            EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT_KHR,
                            EGL_NONE,
                        ];
                        egl_ctx = create_ctx(dpy, cfg, share, core_attribs.as_ptr());
                    } else {
                        let compat_attribs = [
                            EGL_CONTEXT_OPENGL_PROFILE_MASK_KHR,
                            EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT_KHR,
                            EGL_NONE,
                        ];
                        egl_ctx = create_ctx(dpy, cfg, share, compat_attribs.as_ptr());
                        if egl_ctx.is_null() && maj > 0 {
                            let ver_compat_attribs = [
                                EGL_CONTEXT_MAJOR_VERSION,
                                maj,
                                EGL_CONTEXT_MINOR_VERSION,
                                min,
                                EGL_CONTEXT_OPENGL_PROFILE_MASK_KHR,
                                EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT_KHR,
                                EGL_NONE,
                            ];
                            egl_ctx = create_ctx(dpy, cfg, share, ver_compat_attribs.as_ptr());
                        }
                    }
                    if egl_ctx.is_null() && maj > 0 {
                        let ver_attribs = [
                            EGL_CONTEXT_MAJOR_VERSION,
                            maj,
                            EGL_CONTEXT_MINOR_VERSION,
                            min,
                            EGL_NONE,
                        ];
                        egl_ctx = create_ctx(dpy, cfg, share, ver_attribs.as_ptr());
                    }
                    if egl_ctx.is_null() {
                        let fallback_attribs = [EGL_NONE];
                        egl_ctx = create_ctx(dpy, cfg, share, fallback_attribs.as_ptr());
                    }
                }
            }
            slots[i] = GlrcSlot {
                used: true,
                egl_ctx,
                egl_surf: ptr::null_mut(),
                is_pbuffer: false,
            };
            return hglrc_of(i);
        }
    }
    ptr::null_mut()
}

pub unsafe extern "win64" fn wglDeleteContext(hglrc: *mut c_void) -> i32 {
    let Some(idx) = hglrc_idx(hglrc) else {
        return 0;
    };
    let slot = &mut (&mut *GLRCS.get())[idx];
    let dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
    if CURRENT_HGLRC.load(Ordering::Acquire) == hglrc as usize {
        CURRENT_HGLRC.store(0, Ordering::Release);
        if !dpy.is_null() {
            if let Some(mc) = *FN_EGL_MAKE_CURRENT.get() {
                let _ = mc(dpy, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            }
        }
    }
    if !dpy.is_null() && !slot.egl_ctx.is_null() {
        if let Some(destroy) = *FN_EGL_DESTROY_CONTEXT.get() {
            let _ = destroy(dpy, slot.egl_ctx);
        }
    }
    if slot.is_pbuffer && !dpy.is_null() && !slot.egl_surf.is_null() {
        if let Some(ds) = *FN_EGL_DESTROY_SURFACE.get() {
            let _ = ds(dpy, slot.egl_surf);
        }
    }
    slot.used = false;
    slot.egl_ctx = ptr::null_mut();
    slot.egl_surf = ptr::null_mut();
    slot.is_pbuffer = false;
    1
}

pub unsafe extern "win64" fn wglMakeCurrent(hdc: *mut c_void, hglrc: *mut c_void) -> i32 {
    gl_log("-> wglMakeCurrent");
    if hglrc.is_null() {
        CURRENT_HDC.store(0, Ordering::Release);
        CURRENT_HGLRC.store(0, Ordering::Release);
        CURRENT_EGL_SURF.store(0, Ordering::Release);
        let dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
        if !dpy.is_null() {
            if let Some(mc) = *FN_EGL_MAKE_CURRENT.get() {
                let _ = mc(dpy, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
            }
        }
        return 1;
    }

    let Some(idx) = hglrc_idx(hglrc) else {
        return 0;
    };
    let (dpy, cfg) = ensure_egl_display_and_config();
    let slot = &mut (&mut *GLRCS.get())[idx];

    if !dpy.is_null() && !slot.egl_ctx.is_null() {
        let mut w = 1280i32;
        let mut h = 720i32;
        let wl_surf = query_cole_ui_hdc_surface(hdc, &mut w, &mut h);
        if !wl_surf.is_null() {
            let win_egl_surf = get_or_create_wl_egl_surface(dpy, cfg, wl_surf, w, h);
            if !win_egl_surf.is_null() {
                if slot.is_pbuffer && !slot.egl_surf.is_null() {
                    if let Some(ds) = *FN_EGL_DESTROY_SURFACE.get() {
                        let _ = ds(dpy, slot.egl_surf);
                    }
                }
                slot.egl_surf = win_egl_surf;
                slot.is_pbuffer = false;
            }
        }
        if slot.egl_surf.is_null() {
            let last_win_surf = LAST_WINDOW_EGL_SURF.load(Ordering::Acquire) as *mut c_void;
            if !last_win_surf.is_null() && wl_surf.is_null() && hdc.is_null() {
                slot.egl_surf = last_win_surf;
                slot.is_pbuffer = false;
            } else if let Some(cps) = *FN_EGL_CREATE_PBUFFER_SURFACE.get() {
                let pb_attribs = [EGL_WIDTH, w.max(1), EGL_HEIGHT, h.max(1), EGL_NONE];
                slot.egl_surf = cps(dpy, cfg, pb_attribs.as_ptr());
                slot.is_pbuffer = true;
            }
        }
        if let Some(mc) = *FN_EGL_MAKE_CURRENT.get() {
            let _ = mc(dpy, slot.egl_surf, slot.egl_surf, slot.egl_ctx);
        }
    }

    CURRENT_HDC.store(hdc as usize, Ordering::Release);
    CURRENT_HGLRC.store(hglrc as usize, Ordering::Release);
    CURRENT_EGL_SURF.store(slot.egl_surf as usize, Ordering::Release);
    1
}

pub unsafe extern "win64" fn wglGetCurrentContext() -> *mut c_void {
    CURRENT_HGLRC.load(Ordering::Acquire) as *mut c_void
}

pub unsafe extern "win64" fn wglGetCurrentDC() -> *mut c_void {
    CURRENT_HDC.load(Ordering::Acquire) as *mut c_void
}

pub unsafe extern "win64" fn wglShareLists(_hglrc1: *mut c_void, _hglrc2: *mut c_void) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn cole_gl_swap_buffers(_hdc: *mut c_void) -> i32 {
    let dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
    let mut surf = CURRENT_EGL_SURF.load(Ordering::Acquire) as *mut c_void;
    let last_win = LAST_WINDOW_EGL_SURF.load(Ordering::Acquire) as *mut c_void;
    if !last_win.is_null() && surf != last_win {
        surf = last_win;
    }
    if !dpy.is_null() && !surf.is_null() {
        let n = SWAP_LOG_COUNT.fetch_add(1, Ordering::Relaxed);
        if n < 3 {
            gl_log("-> eglSwapBuffers (presentando frame en Wayland)");
        }
        if let Some(sb) = *FN_EGL_SWAP_BUFFERS.get() {
            let _ = sb(dpy, surf);
        }
    }
    1
}

pub unsafe extern "win64" fn wglSwapBuffers(hdc: *mut c_void) -> i32 {
    cole_gl_swap_buffers(hdc)
}

pub unsafe extern "win64" fn wglSwapIntervalEXT(interval: i32) -> i32 {
    SWAP_INTERVAL.store(interval, Ordering::Release);
    let dpy = EGL_DPY.load(Ordering::Acquire) as *mut c_void;
    if !dpy.is_null() {
        if let Some(si) = *FN_EGL_SWAP_INTERVAL.get() {
            let _ = si(dpy, interval);
        }
    }
    1
}

pub unsafe extern "win64" fn wglGetSwapIntervalEXT() -> i32 {
    SWAP_INTERVAL.load(Ordering::Acquire)
}

static WGL_EXTENSIONS_STR: &[u8] = b"WGL_ARB_create_context WGL_ARB_create_context_profile WGL_ARB_pixel_format WGL_ARB_extensions_string WGL_EXT_extensions_string WGL_EXT_swap_control WGL_EXT_framebuffer_sRGB\0";

pub unsafe extern "win64" fn wglGetExtensionsStringARB(_hdc: *mut c_void) -> *const u8 {
    WGL_EXTENSIONS_STR.as_ptr()
}

pub unsafe extern "win64" fn wglGetExtensionsStringEXT() -> *const u8 {
    WGL_EXTENSIONS_STR.as_ptr()
}

pub unsafe extern "win64" fn wglChoosePixelFormatARB(
    _hdc: *mut c_void,
    _pi_attrib_i_list: *const i32,
    _pf_attrib_f_list: *const f32,
    n_max_formats: u32,
    pi_formats: *mut i32,
    n_num_formats: *mut u32,
) -> i32 {
    if !pi_formats.is_null() && n_max_formats >= 1 {
        *pi_formats = 1;
    }
    if !n_num_formats.is_null() {
        *n_num_formats = 1;
    }
    1
}

pub unsafe extern "win64" fn wglGetPixelFormatAttribivARB(
    _hdc: *mut c_void,
    _i_pixel_format: i32,
    _i_layer_plane: i32,
    n_attributes: u32,
    pi_attributes: *const i32,
    pi_values: *mut i32,
) -> i32 {
    if pi_attributes.is_null() || pi_values.is_null() {
        return 0;
    }
    for i in 0..n_attributes as usize {
        let attr = *pi_attributes.add(i);
        *pi_values.add(i) = match attr {
            0x2000 => 1,      // WGL_NUMBER_PIXEL_FORMATS_ARB
            0x2001 => 1,      // WGL_DRAW_TO_WINDOW_ARB
            0x2010 => 1,      // WGL_SUPPORT_OPENGL_ARB
            0x2011 => 1,      // WGL_DOUBLE_BUFFER_ARB
            0x2013 => 0x202B, // WGL_TYPE_RGBA_ARB
            0x2014 => 32,     // WGL_COLOR_BITS_ARB
            0x2022 => 24,     // WGL_DEPTH_BITS_ARB
            0x2023 => 8,      // WGL_STENCIL_BITS_ARB
            _ => 1,
        };
    }
    1
}

// ===========================================================================
// Wrappers explícitos `extern "win64"` para funciones OpenGL que mezclan
// argumentos enteros y flotantes (donde win64 pone floats en xmm1..xmm3 y
// sysv64 los espera en xmm0..xmm3).
// ===========================================================================

pub unsafe extern "win64" fn cole_glUniform1f(location: i32, v0: f32) {
    let p = lookup_raw_linux_gl(b"glUniform1f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f32) = core::mem::transmute(p);
        f(location, v0);
    }
}

pub unsafe extern "win64" fn cole_glUniform2f(location: i32, v0: f32, v1: f32) {
    let p = lookup_raw_linux_gl(b"glUniform2f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f32, f32) = core::mem::transmute(p);
        f(location, v0, v1);
    }
}

pub unsafe extern "win64" fn cole_glUniform3f(location: i32, v0: f32, v1: f32, v2: f32) {
    let p = lookup_raw_linux_gl(b"glUniform3f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f32, f32, f32) = core::mem::transmute(p);
        f(location, v0, v1, v2);
    }
}

pub unsafe extern "win64" fn cole_glUniform4f(location: i32, v0: f32, v1: f32, v2: f32, v3: f32) {
    let p = lookup_raw_linux_gl(b"glUniform4f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f32, f32, f32, f32) = core::mem::transmute(p);
        f(location, v0, v1, v2, v3);
    }
}

pub unsafe extern "win64" fn cole_glTexParameterf(target: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glTexParameterf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(target, pname, param);
    }
}

pub unsafe extern "win64" fn cole_glSamplerParameterf(sampler: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glSamplerParameterf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(sampler, pname, param);
    }
}

pub unsafe extern "win64" fn cole_glClearBufferfi(
    buffer: u32,
    drawbuffer: i32,
    depth: f32,
    stencil: i32,
) {
    let p = lookup_raw_linux_gl(b"glClearBufferfi\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, i32, f32, i32) = core::mem::transmute(p);
        f(buffer, drawbuffer, depth, stencil);
    }
}

pub unsafe extern "win64" fn cole_glVertexAttrib1f(index: u32, x: f32) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib1f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(index, x);
    }
}

pub unsafe extern "win64" fn cole_glVertexAttrib2f(index: u32, x: f32, y: f32) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib2f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32, f32) = core::mem::transmute(p);
        f(index, x, y);
    }
}

pub unsafe extern "win64" fn cole_glVertexAttrib3f(index: u32, x: f32, y: f32, z: f32) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib3f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32, f32, f32) = core::mem::transmute(p);
        f(index, x, y, z);
    }
}

pub unsafe extern "win64" fn cole_glVertexAttrib4f(index: u32, x: f32, y: f32, z: f32, w: f32) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib4f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32, f32, f32, f32) = core::mem::transmute(p);
        f(index, x, y, z, w);
    }
}

pub unsafe extern "win64" fn cole_glOrtho(
    left: f64,
    right: f64,
    bottom: f64,
    top: f64,
    near_val: f64,
    far_val: f64,
) {
    let p = lookup_raw_linux_gl(b"glOrtho\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(f64, f64, f64, f64, f64, f64) = core::mem::transmute(p);
        f(left, right, bottom, top, near_val, far_val);
    }
}

pub unsafe extern "win64" fn cole_glFrustum(
    left: f64,
    right: f64,
    bottom: f64,
    top: f64,
    near_val: f64,
    far_val: f64,
) {
    let p = lookup_raw_linux_gl(b"glFrustum\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(f64, f64, f64, f64, f64, f64) = core::mem::transmute(p);
        f(left, right, bottom, top, near_val, far_val);
    }
}

pub unsafe extern "win64" fn cole_glPixelStoref(pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glPixelStoref\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(pname, param);
    }
}

pub unsafe extern "win64" fn cole_glPointParameterf(pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glPointParameterf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(pname, param);
    }
}

pub unsafe extern "win64" fn cole_glLightf(light: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glLightf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(light, pname, param);
    }
}

pub unsafe extern "win64" fn cole_glLightModelf(pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glLightModelf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(pname, param);
    }
}

pub unsafe extern "win64" fn cole_glMaterialf(face: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glMaterialf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(face, pname, param);
    }
}

pub unsafe extern "win64" fn cole_glTexEnvf(target: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glTexEnvf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(target, pname, param);
    }
}

pub unsafe extern "win64" fn cole_glTexGenf(coord: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glTexGenf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(coord, pname, param);
    }
}

pub unsafe extern "win64" fn cole_glTexGend(coord: u32, pname: u32, param: f64) {
    let p = lookup_raw_linux_gl(b"glTexGend\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f64) = core::mem::transmute(p);
        f(coord, pname, param);
    }
}

pub unsafe extern "win64" fn cole_glFogf(pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glFogf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(pname, param);
    }
}

pub unsafe extern "win64" fn cole_glAlphaFunc(func: u32, ref_val: f32) {
    let p = lookup_raw_linux_gl(b"glAlphaFunc\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(func, ref_val);
    }
}

pub unsafe extern "win64" fn cole_glSampleCoverage(value: f32, invert: u8) {
    let p = lookup_raw_linux_gl(b"glSampleCoverage\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(f32, u8) = core::mem::transmute(p);
        f(value, invert);
    }
}

pub unsafe extern "win64" fn cole_glUniform1d(location: i32, x: f64) {
    let p = lookup_raw_linux_gl(b"glUniform1d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f64) = core::mem::transmute(p);
        f(location, x);
    }
}

pub unsafe extern "win64" fn cole_glUniform2d(location: i32, x: f64, y: f64) {
    let p = lookup_raw_linux_gl(b"glUniform2d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f64, f64) = core::mem::transmute(p);
        f(location, x, y);
    }
}

pub unsafe extern "win64" fn cole_glUniform3d(location: i32, x: f64, y: f64, z: f64) {
    let p = lookup_raw_linux_gl(b"glUniform3d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f64, f64, f64) = core::mem::transmute(p);
        f(location, x, y, z);
    }
}

pub unsafe extern "win64" fn cole_glUniform4d(location: i32, x: f64, y: f64, z: f64, w: f64) {
    let p = lookup_raw_linux_gl(b"glUniform4d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f64, f64, f64, f64) = core::mem::transmute(p);
        f(location, x, y, z, w);
    }
}

pub unsafe extern "win64" fn cole_glVertexAttrib1d(index: u32, x: f64) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib1d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f64) = core::mem::transmute(p);
        f(index, x);
    }
}

pub unsafe extern "win64" fn cole_glVertexAttrib2d(index: u32, x: f64, y: f64) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib2d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f64, f64) = core::mem::transmute(p);
        f(index, x, y);
    }
}

pub unsafe extern "win64" fn cole_glVertexAttrib3d(index: u32, x: f64, y: f64, z: f64) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib3d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f64, f64, f64) = core::mem::transmute(p);
        f(index, x, y, z);
    }
}

pub unsafe extern "win64" fn cole_glVertexAttrib4d(index: u32, x: f64, y: f64, z: f64, w: f64) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib4d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f64, f64, f64, f64) = core::mem::transmute(p);
        f(index, x, y, z, w);
    }
}

pub unsafe extern "win64" fn cole_glProgramUniform1f(program: u32, location: i32, v0: f32) {
    let p = lookup_raw_linux_gl(b"glProgramUniform1f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, i32, f32) = core::mem::transmute(p);
        f(program, location, v0);
    }
}

pub unsafe extern "win64" fn cole_glProgramUniform2f(program: u32, location: i32, v0: f32, v1: f32) {
    let p = lookup_raw_linux_gl(b"glProgramUniform2f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, i32, f32, f32) = core::mem::transmute(p);
        f(program, location, v0, v1);
    }
}

pub unsafe extern "win64" fn cole_glProgramUniform3f(
    program: u32,
    location: i32,
    v0: f32,
    v1: f32,
    v2: f32,
) {
    let p = lookup_raw_linux_gl(b"glProgramUniform3f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, i32, f32, f32, f32) = core::mem::transmute(p);
        f(program, location, v0, v1, v2);
    }
}

pub unsafe extern "win64" fn cole_glProgramUniform4f(
    program: u32,
    location: i32,
    v0: f32,
    v1: f32,
    v2: f32,
    v3: f32,
) {
    let p = lookup_raw_linux_gl(b"glProgramUniform4f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, i32, f32, f32, f32, f32) = core::mem::transmute(p);
        f(program, location, v0, v1, v2, v3);
    }
}

pub unsafe extern "win64" fn cole_glViewportIndexedf(
    index: u32,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
) {
    let p = lookup_raw_linux_gl(b"glViewportIndexedf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32, f32, f32, f32) = core::mem::transmute(p);
        f(index, x, y, w, h);
    }
}

pub unsafe extern "win64" fn cole_glDepthRangeIndexed(index: u32, n: f64, f_val: f64) {
    let p = lookup_raw_linux_gl(b"glDepthRangeIndexed\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f64, f64) = core::mem::transmute(p);
        f(index, n, f_val);
    }
}


#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

unsafe fn resolve_gl_or_wgl_slice(name: &[u8]) -> usize {
    // 1. Si es un símbolo Vulkan (`vk*`), resolver contra el subsistema `vulkan-1.dll`
    if name.starts_with(b"vk") {
        let custom = lookup_vk_custom_interceptor(name);
        if custom != 0 {
            return custom;
        }
        if name.len() < 127 {
            let mut cbuf = [0u8; 128];
            cbuf[..name.len()].copy_from_slice(name);
            cbuf[name.len()] = 0;
            let sysv = lookup_raw_vk_instance(ptr::null_mut(), cbuf.as_ptr());
            if sysv != 0 {
                return wrap_sysv64_to_win64(sysv);
            }
        }
        return 0;
    }

    match name {
        b"wglCreateContext" => return fn_addr(wglCreateContext as *const ()),
        b"wglCreateContextAttribsARB" => return fn_addr(wglCreateContextAttribsARB as *const ()),
        b"wglDeleteContext" => return fn_addr(wglDeleteContext as *const ()),
        b"wglMakeCurrent" => return fn_addr(wglMakeCurrent as *const ()),
        b"wglGetCurrentContext" => return fn_addr(wglGetCurrentContext as *const ()),
        b"wglGetCurrentDC" => return fn_addr(wglGetCurrentDC as *const ()),
        b"wglGetProcAddress" => return fn_addr(wglGetProcAddress as *const ()),
        b"wglShareLists" => return fn_addr(wglShareLists as *const ()),
        b"wglSwapBuffers" => return fn_addr(wglSwapBuffers as *const ()),
        b"wglSwapIntervalEXT" => return fn_addr(wglSwapIntervalEXT as *const ()),
        b"wglGetSwapIntervalEXT" => return fn_addr(wglGetSwapIntervalEXT as *const ()),
        b"wglGetExtensionsStringARB" => return fn_addr(wglGetExtensionsStringARB as *const ()),
        b"wglGetExtensionsStringEXT" => return fn_addr(wglGetExtensionsStringEXT as *const ()),
        b"wglChoosePixelFormatARB" => return fn_addr(wglChoosePixelFormatARB as *const ()),
        b"wglGetPixelFormatAttribivARB" => {
            return fn_addr(wglGetPixelFormatAttribivARB as *const ())
        }

        // Mixed int + float OpenGL functions
        b"glUniform1f" => return fn_addr(cole_glUniform1f as *const ()),
        b"glUniform2f" => return fn_addr(cole_glUniform2f as *const ()),
        b"glUniform3f" => return fn_addr(cole_glUniform3f as *const ()),
        b"glUniform4f" => return fn_addr(cole_glUniform4f as *const ()),
        b"glTexParameterf" => return fn_addr(cole_glTexParameterf as *const ()),
        b"glSamplerParameterf" => return fn_addr(cole_glSamplerParameterf as *const ()),
        b"glClearBufferfi" => return fn_addr(cole_glClearBufferfi as *const ()),
        b"glVertexAttrib1f" => return fn_addr(cole_glVertexAttrib1f as *const ()),
        b"glVertexAttrib2f" => return fn_addr(cole_glVertexAttrib2f as *const ()),
        b"glVertexAttrib3f" => return fn_addr(cole_glVertexAttrib3f as *const ()),
        b"glVertexAttrib4f" | b"glVertexAttrib4fARB" => return fn_addr(cole_glVertexAttrib4f as *const ()),
        b"glUniform1fARB" => return fn_addr(cole_glUniform1f as *const ()),
        b"glUniform2fARB" => return fn_addr(cole_glUniform2f as *const ()),
        b"glUniform3fARB" => return fn_addr(cole_glUniform3f as *const ()),
        b"glUniform4fARB" => return fn_addr(cole_glUniform4f as *const ()),
        b"glVertexAttrib1fARB" => return fn_addr(cole_glVertexAttrib1f as *const ()),
        b"glVertexAttrib2fARB" => return fn_addr(cole_glVertexAttrib2f as *const ()),
        b"glVertexAttrib3fARB" => return fn_addr(cole_glVertexAttrib3f as *const ()),
        b"glOrtho" => return fn_addr(cole_glOrtho as *const ()),
        b"glFrustum" => return fn_addr(cole_glFrustum as *const ()),
        b"glPixelStoref" => return fn_addr(cole_glPixelStoref as *const ()),
        b"glPointParameterf" | b"glPointParameterfARB" | b"glPointParameterfEXT" => {
            return fn_addr(cole_glPointParameterf as *const ())
        }
        b"glLightf" => return fn_addr(cole_glLightf as *const ()),
        b"glLightModelf" => return fn_addr(cole_glLightModelf as *const ()),
        b"glMaterialf" => return fn_addr(cole_glMaterialf as *const ()),
        b"glTexEnvf" => return fn_addr(cole_glTexEnvf as *const ()),
        b"glTexGenf" => return fn_addr(cole_glTexGenf as *const ()),
        b"glTexGend" => return fn_addr(cole_glTexGend as *const ()),
        b"glFogf" => return fn_addr(cole_glFogf as *const ()),
        b"glAlphaFunc" => return fn_addr(cole_glAlphaFunc as *const ()),
        b"glSampleCoverage" | b"glSampleCoverageARB" => {
            return fn_addr(cole_glSampleCoverage as *const ())
        }
        b"glUniform1d" => return fn_addr(cole_glUniform1d as *const ()),
        b"glUniform2d" => return fn_addr(cole_glUniform2d as *const ()),
        b"glUniform3d" => return fn_addr(cole_glUniform3d as *const ()),
        b"glUniform4d" => return fn_addr(cole_glUniform4d as *const ()),
        b"glVertexAttrib1d" => return fn_addr(cole_glVertexAttrib1d as *const ()),
        b"glVertexAttrib2d" => return fn_addr(cole_glVertexAttrib2d as *const ()),
        b"glVertexAttrib3d" => return fn_addr(cole_glVertexAttrib3d as *const ()),
        b"glVertexAttrib4d" => return fn_addr(cole_glVertexAttrib4d as *const ()),
        b"glProgramUniform1f" | b"glProgramUniform1fEXT" => {
            return fn_addr(cole_glProgramUniform1f as *const ())
        }
        b"glProgramUniform2f" | b"glProgramUniform2fEXT" => {
            return fn_addr(cole_glProgramUniform2f as *const ())
        }
        b"glProgramUniform3f" | b"glProgramUniform3fEXT" => {
            return fn_addr(cole_glProgramUniform3f as *const ())
        }
        b"glProgramUniform4f" | b"glProgramUniform4fEXT" => {
            return fn_addr(cole_glProgramUniform4f as *const ())
        }
        b"glViewportIndexedf" => return fn_addr(cole_glViewportIndexedf as *const ()),
        b"glDepthRangeIndexed" => return fn_addr(cole_glDepthRangeIndexed as *const ()),
        _ => {}
    }

    if name.len() >= 127 {
        return 0;
    }
    let mut cbuf = [0u8; 128];
    cbuf[..name.len()].copy_from_slice(name);
    cbuf[name.len()] = 0;

    let sysv = lookup_raw_linux_gl(cbuf.as_ptr());
    if sysv != 0 {
        return wrap_sysv64_to_win64(sysv);
    }
    0
}

pub unsafe extern "win64" fn wglGetProcAddress(lpsz_proc: *const u8) -> *mut c_void {
    gl_log("-> wglGetProcAddress");
    if lpsz_proc.is_null() {
        return ptr::null_mut();
    }
    let mut len = 0usize;
    while len < 127 && *lpsz_proc.add(len) != 0 {
        len += 1;
    }
    if len == 0 {
        return ptr::null_mut();
    }
    let slice = core::slice::from_raw_parts(lpsz_proc, len);
    resolve_gl_or_wgl_slice(slice) as *mut c_void
}

/// Punto de entrada exportado por `libcole-gl.so` para `ld-gnu-coledll.so`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_gl_resolve_symbol(name_ptr: *const u8, name_len: usize) -> usize {
    if name_ptr.is_null() || name_len == 0 {
        return 0;
    }
    let name = core::slice::from_raw_parts(name_ptr, name_len);
    resolve_gl_or_wgl_slice(name)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

