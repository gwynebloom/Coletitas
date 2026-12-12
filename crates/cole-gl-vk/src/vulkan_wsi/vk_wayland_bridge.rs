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

cole_sys::cole_winapi! {
pub unsafe fn cole_vkEnumerateInstanceVersion(p_api_version: *mut u32) -> i32 {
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkEnumerateInstanceLayerProperties(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkEnumerateInstanceExtensionProperties(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkCreateInstance(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkEnumerateDeviceExtensionProperties(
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
        let allow_desc_heap = {
            let e = sysx::getenv(b"COLE_VK_DESCRIPTOR_HEAP\0".as_ptr());
            !e.is_null() && *e == b'1'
        };
        let count = *p_property_count as usize;
        let mut w_idx = 0usize;
        for i in 0..count {
            let mut prop = *p_properties.add(i);
            let name = cstr_slice(prop.extension_name.as_ptr());
            // En APUs RADV (como Raven2 Vega 3), VK_EXT_descriptor_heap / VK_EXT_descriptor_buffer
            // son experimentales y reservan heaps grandes en GTT; usar el modelo Legacy estable por defecto.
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkCreateDevice(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetPhysicalDeviceWin32PresentationSupportKHR(
    _physical_device: *mut c_void,
    _queue_family_index: u32,
) -> u32 {
    1 // VK_TRUE
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkCreateWin32SurfaceKHR(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkAcquireFullScreenExclusiveModeEXT(
    _device: *mut c_void,
    _swapchain: u64,
) -> i32 {
    0 // VK_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkReleaseFullScreenExclusiveModeEXT(
    _device: *mut c_void,
    _swapchain: u64,
) -> i32 {
    0 // VK_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetDeviceGroupSurfacePresentModes2EXT(
    _device: *mut c_void,
    _p_surface_info: *const c_void,
    p_modes: *mut u32,
) -> i32 {
    if !p_modes.is_null() {
        *p_modes = 1; // VK_DEVICE_GROUP_PRESENT_MODE_LOCAL_BIT_KHR
    }
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetPhysicalDeviceSurfacePresentModes2EXT(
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

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetPhysicalDeviceSurfaceCapabilitiesKHR(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetPhysicalDeviceSurfaceCapabilities2KHR(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkCreateSwapchainKHR(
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

cole_sys::cole_winapi! {
pub unsafe fn cole_vkAcquireNextImageKHR(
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

cole_sys::cole_winapi! {
pub unsafe fn cole_vkQueuePresentKHR(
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
    unsafe extern "C" {
        fn usleep(us: u32) -> i32;
    }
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
    if target_us > 1_000 {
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
}

// Wrappers explícitos `extern "win64"` para comandos Vulkan con parámetros `f32` por valor
cole_sys::cole_winapi! {
pub unsafe fn cole_vkCmdSetLineWidth(cmd: *mut c_void, line_width: f32) {
    let raw = cached_raw!(RAW_CMD_LINEW, ptr::null_mut(), b"vkCmdSetLineWidth\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, f32) = core::mem::transmute(raw);
        f(cmd, line_width);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkCmdSetDepthBias(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkCmdSetDepthBounds(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkCmdSetExtraPrimitiveOverestimationSizeEXT(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkSetDeviceMemoryPriorityEXT(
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

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetPhysicalDeviceImageFormatProperties2(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetPhysicalDeviceExternalBufferProperties(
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
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetPhysicalDeviceExternalSemaphoreProperties(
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
}

