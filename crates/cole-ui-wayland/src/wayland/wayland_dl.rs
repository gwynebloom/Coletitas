// Carga dinámica de `libwayland-client.so.0` (y puente X11 opcional) vía `dlopen`/`dlsym` (`NEEDED: ninguno`).

const EMPTY_WL_INTERFACE: WlInterface = WlInterface {
    name: core::ptr::null(),
    version: 0,
    method_count: 0,
    methods: core::ptr::null(),
    event_count: 0,
    events: core::ptr::null(),
};

pub mod wayland_client_bridge {
    use super::{WlDisplay, WlInterface, EMPTY_WL_INTERFACE};
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicUsize, Ordering};

    #[unsafe(no_mangle)]
    pub static mut wl_registry_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_compositor_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_shm_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_shm_pool_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_buffer_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_surface_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_seat_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_pointer_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_keyboard_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_output_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_subcompositor_interface: WlInterface = EMPTY_WL_INTERFACE;
    #[unsafe(no_mangle)]
    pub static mut wl_subsurface_interface: WlInterface = EMPTY_WL_INTERFACE;

    static WL_LIB_HANDLE: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_DISPLAY_CONNECT: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_DISPLAY_DISCONNECT: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_DISPLAY_DISPATCH: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_DISPLAY_DISPATCH_PENDING: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_DISPLAY_FLUSH: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_DISPLAY_ROUNDTRIP: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_DISPLAY_GET_FD: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_DISPLAY_PREPARE_READ: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_DISPLAY_READ_EVENTS: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_DISPLAY_CANCEL_READ: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_PROXY_ADD_LISTENER: AtomicUsize = AtomicUsize::new(0);
    static FN_WL_PROXY_DESTROY: AtomicUsize = AtomicUsize::new(0);

    #[unsafe(no_mangle)]
    pub static mut COLE_WL_PROXY_MARSHAL_FN: usize = 0;
    #[unsafe(no_mangle)]
    pub static mut COLE_WL_PROXY_MARSHAL_CTOR_FN: usize = 0;
    #[unsafe(no_mangle)]
    pub static mut COLE_WL_PROXY_MARSHAL_CTOR_VER_FN: usize = 0;

    unsafe extern "C" fn stub_wl_marshal(_p: *mut c_void, _op: u32) {}
    unsafe extern "C" fn stub_wl_marshal_ctor(_p: *mut c_void, _op: u32, _iface: *const WlInterface) -> *mut c_void {
        core::ptr::null_mut()
    }
    unsafe extern "C" fn stub_wl_marshal_ctor_ver(_p: *mut c_void, _op: u32, _iface: *const WlInterface, _ver: u32) -> *mut c_void {
        core::ptr::null_mut()
    }

    unsafe fn copy_iface(h: *mut c_void, sym_name: &[u8], dst: *mut WlInterface) {
        let p = ::cole_sys::vtable::dlsym(h, sym_name.as_ptr()) as *const WlInterface;
        if !p.is_null() {
            core::ptr::copy_nonoverlapping(p, dst, 1);
        }
    }

    pub unsafe fn ensure_wl_client_loaded() -> bool {
        if WL_LIB_HANDLE.load(Ordering::Acquire) != 0 {
            return true;
        }
        COLE_WL_PROXY_MARSHAL_FN = stub_wl_marshal as *const () as usize;
        COLE_WL_PROXY_MARSHAL_CTOR_FN = stub_wl_marshal_ctor as *const () as usize;
        COLE_WL_PROXY_MARSHAL_CTOR_VER_FN = stub_wl_marshal_ctor_ver as *const () as usize;

        let mut h = ::cole_sys::vtable::dlopen(b"libwayland-client.so.0\0".as_ptr(), 2);
        if h.is_null() {
            h = ::cole_sys::vtable::dlopen(b"libwayland-client.so\0".as_ptr(), 2);
        }
        if h.is_null() {
            return false;
        }

        copy_iface(h, b"wl_registry_interface\0", &raw mut wl_registry_interface);
        copy_iface(h, b"wl_compositor_interface\0", &raw mut wl_compositor_interface);
        copy_iface(h, b"wl_shm_interface\0", &raw mut wl_shm_interface);
        copy_iface(h, b"wl_shm_pool_interface\0", &raw mut wl_shm_pool_interface);
        copy_iface(h, b"wl_buffer_interface\0", &raw mut wl_buffer_interface);
        copy_iface(h, b"wl_surface_interface\0", &raw mut wl_surface_interface);
        copy_iface(h, b"wl_seat_interface\0", &raw mut wl_seat_interface);
        copy_iface(h, b"wl_pointer_interface\0", &raw mut wl_pointer_interface);
        copy_iface(h, b"wl_keyboard_interface\0", &raw mut wl_keyboard_interface);
        copy_iface(h, b"wl_output_interface\0", &raw mut wl_output_interface);
        copy_iface(h, b"wl_subcompositor_interface\0", &raw mut wl_subcompositor_interface);
        copy_iface(h, b"wl_subsurface_interface\0", &raw mut wl_subsurface_interface);

        FN_WL_DISPLAY_CONNECT.store(::cole_sys::vtable::dlsym(h, b"wl_display_connect\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_DISPLAY_DISCONNECT.store(::cole_sys::vtable::dlsym(h, b"wl_display_disconnect\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_DISPLAY_DISPATCH.store(::cole_sys::vtable::dlsym(h, b"wl_display_dispatch\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_DISPLAY_DISPATCH_PENDING.store(::cole_sys::vtable::dlsym(h, b"wl_display_dispatch_pending\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_DISPLAY_FLUSH.store(::cole_sys::vtable::dlsym(h, b"wl_display_flush\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_DISPLAY_ROUNDTRIP.store(::cole_sys::vtable::dlsym(h, b"wl_display_roundtrip\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_DISPLAY_GET_FD.store(::cole_sys::vtable::dlsym(h, b"wl_display_get_fd\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_DISPLAY_PREPARE_READ.store(::cole_sys::vtable::dlsym(h, b"wl_display_prepare_read\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_DISPLAY_READ_EVENTS.store(::cole_sys::vtable::dlsym(h, b"wl_display_read_events\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_DISPLAY_CANCEL_READ.store(::cole_sys::vtable::dlsym(h, b"wl_display_cancel_read\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_PROXY_ADD_LISTENER.store(::cole_sys::vtable::dlsym(h, b"wl_proxy_add_listener\0".as_ptr()) as usize, Ordering::Release);
        FN_WL_PROXY_DESTROY.store(::cole_sys::vtable::dlsym(h, b"wl_proxy_destroy\0".as_ptr()) as usize, Ordering::Release);

        let m1 = ::cole_sys::vtable::dlsym(h, b"wl_proxy_marshal\0".as_ptr()) as usize;
        if m1 != 0 { COLE_WL_PROXY_MARSHAL_FN = m1; }
        let m2 = ::cole_sys::vtable::dlsym(h, b"wl_proxy_marshal_constructor\0".as_ptr()) as usize;
        if m2 != 0 { COLE_WL_PROXY_MARSHAL_CTOR_FN = m2; }
        let m3 = ::cole_sys::vtable::dlsym(h, b"wl_proxy_marshal_constructor_versioned\0".as_ptr()) as usize;
        if m3 != 0 { COLE_WL_PROXY_MARSHAL_CTOR_VER_FN = m3; }

        WL_LIB_HANDLE.store(h as usize, Ordering::Release);
        true
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_display_connect(name: *const u8) -> *mut WlDisplay {
        if !ensure_wl_client_loaded() {
            return core::ptr::null_mut();
        }
        let f = FN_WL_DISPLAY_CONNECT.load(Ordering::Acquire);
        if f == 0 { return core::ptr::null_mut(); }
        let func: unsafe extern "C" fn(*const u8) -> *mut WlDisplay = core::mem::transmute(f);
        func(name)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_display_disconnect(d: *mut WlDisplay) {
        let f = FN_WL_DISPLAY_DISCONNECT.load(Ordering::Acquire);
        if f != 0 {
            let func: unsafe extern "C" fn(*mut WlDisplay) = core::mem::transmute(f);
            func(d);
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_display_dispatch(d: *mut WlDisplay) -> i32 {
        let f = FN_WL_DISPLAY_DISPATCH.load(Ordering::Acquire);
        if f == 0 { return -1; }
        let func: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(f);
        func(d)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_display_dispatch_pending(d: *mut WlDisplay) -> i32 {
        let f = FN_WL_DISPLAY_DISPATCH_PENDING.load(Ordering::Acquire);
        if f == 0 { return -1; }
        let func: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(f);
        func(d)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_display_flush(d: *mut WlDisplay) -> i32 {
        let f = FN_WL_DISPLAY_FLUSH.load(Ordering::Acquire);
        if f == 0 { return -1; }
        let func: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(f);
        func(d)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_display_roundtrip(d: *mut WlDisplay) -> i32 {
        let f = FN_WL_DISPLAY_ROUNDTRIP.load(Ordering::Acquire);
        if f == 0 { return -1; }
        let func: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(f);
        func(d)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_display_get_fd(d: *mut WlDisplay) -> i32 {
        let f = FN_WL_DISPLAY_GET_FD.load(Ordering::Acquire);
        if f == 0 { return -1; }
        let func: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(f);
        func(d)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_display_prepare_read(d: *mut WlDisplay) -> i32 {
        let f = FN_WL_DISPLAY_PREPARE_READ.load(Ordering::Acquire);
        if f == 0 { return -1; }
        let func: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(f);
        func(d)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_display_read_events(d: *mut WlDisplay) -> i32 {
        let f = FN_WL_DISPLAY_READ_EVENTS.load(Ordering::Acquire);
        if f == 0 { return -1; }
        let func: unsafe extern "C" fn(*mut WlDisplay) -> i32 = core::mem::transmute(f);
        func(d)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_display_cancel_read(d: *mut WlDisplay) {
        let f = FN_WL_DISPLAY_CANCEL_READ.load(Ordering::Acquire);
        if f != 0 {
            let func: unsafe extern "C" fn(*mut WlDisplay) = core::mem::transmute(f);
            func(d);
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_proxy_add_listener(
        p: *mut c_void,
        impl_fn: *const *const c_void,
        data: *mut c_void,
    ) -> i32 {
        let f = FN_WL_PROXY_ADD_LISTENER.load(Ordering::Acquire);
        if f == 0 { return -1; }
        let func: unsafe extern "C" fn(*mut c_void, *const *const c_void, *mut c_void) -> i32 = core::mem::transmute(f);
        func(p, impl_fn, data)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wl_proxy_destroy(p: *mut c_void) {
        let f = FN_WL_PROXY_DESTROY.load(Ordering::Acquire);
        if f != 0 {
            let func: unsafe extern "C" fn(*mut c_void) = core::mem::transmute(f);
            func(p);
        }
    }

    #[cfg(target_arch = "x86_64")]
    core::arch::global_asm!(
        ".globl wl_proxy_marshal",
        ".type wl_proxy_marshal, @function",
        "wl_proxy_marshal:",
        "mov r11, qword ptr [rip + COLE_WL_PROXY_MARSHAL_FN]",
        "jmp r11",
        ".globl wl_proxy_marshal_constructor",
        ".type wl_proxy_marshal_constructor, @function",
        "wl_proxy_marshal_constructor:",
        "mov r11, qword ptr [rip + COLE_WL_PROXY_MARSHAL_CTOR_FN]",
        "jmp r11",
        ".globl wl_proxy_marshal_constructor_versioned",
        ".type wl_proxy_marshal_constructor_versioned, @function",
        "wl_proxy_marshal_constructor_versioned:",
        "mov r11, qword ptr [rip + COLE_WL_PROXY_MARSHAL_CTOR_VER_FN]",
        "jmp r11",
    );

    #[cfg(target_arch = "x86")]
    core::arch::global_asm!(
        ".globl wl_proxy_marshal",
        ".type wl_proxy_marshal, @function",
        "wl_proxy_marshal:",
        "jmp dword ptr [COLE_WL_PROXY_MARSHAL_FN]",
        ".globl wl_proxy_marshal_constructor",
        ".type wl_proxy_marshal_constructor, @function",
        "wl_proxy_marshal_constructor:",
        "jmp dword ptr [COLE_WL_PROXY_MARSHAL_CTOR_FN]",
        ".globl wl_proxy_marshal_constructor_versioned",
        ".type wl_proxy_marshal_constructor_versioned, @function",
        "wl_proxy_marshal_constructor_versioned:",
        "jmp dword ptr [COLE_WL_PROXY_MARSHAL_CTOR_VER_FN]",
    );
}
