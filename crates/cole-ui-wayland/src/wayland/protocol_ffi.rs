use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// libwayland-client (FFI mínimo)
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn wl_display_connect(name: *const u8) -> *mut WlDisplay;
    fn wl_display_disconnect(d: *mut WlDisplay);
    fn wl_display_dispatch(d: *mut WlDisplay) -> i32;
    fn wl_display_dispatch_pending(d: *mut WlDisplay) -> i32;
    fn wl_display_flush(d: *mut WlDisplay) -> i32;
    fn wl_display_roundtrip(d: *mut WlDisplay) -> i32;
    fn wl_display_get_fd(d: *mut WlDisplay) -> i32;
    fn wl_display_prepare_read(d: *mut WlDisplay) -> i32;
    fn wl_display_read_events(d: *mut WlDisplay) -> i32;
    fn wl_display_cancel_read(d: *mut WlDisplay);
    fn wl_proxy_marshal(p: *mut c_void, opcode: u32, ...);
    fn wl_proxy_marshal_constructor(
        p: *mut c_void,
        opcode: u32,
        interface: *const WlInterface,
        ...
    ) -> *mut c_void;
    fn wl_proxy_marshal_constructor_versioned(
        p: *mut c_void,
        opcode: u32,
        interface: *const WlInterface,
        version: u32,
        ...
    ) -> *mut c_void;
    fn wl_proxy_add_listener(
        p: *mut c_void,
        impl_fn: *const *const c_void,
        data: *mut c_void,
    ) -> i32;
    fn wl_proxy_destroy(p: *mut c_void);
}

// Opaque
#[repr(C)]
pub struct WlDisplay {
    _x: u8,
}
#[repr(C)]
struct WlRegistry {
    _x: u8,
}

#[repr(C)]
struct WlMessage {
    name: *const u8,
    signature: *const u8,
    types: *const *const WlInterface,
}
#[repr(C)]
pub struct WlInterface {
    name: *const u8,
    version: i32,
    method_count: i32,
    methods: *const WlMessage,
    event_count: i32,
    events: *const WlMessage,
}

// We use the system lib's interface symbols
unsafe impl Sync for WlMessage {}
unsafe impl Sync for WlInterface {}

#[repr(C)]
struct PtrArray<const N: usize>([*const WlInterface; N]);
unsafe impl<const N: usize> Sync for PtrArray<N> {}

#[repr(C)]
struct ListenerTable<const N: usize>([*const c_void; N]);
unsafe impl<const N: usize> Sync for ListenerTable<N> {}

unsafe extern "C" {
    static wl_registry_interface: WlInterface;
    static wl_compositor_interface: WlInterface;
    static wl_shm_interface: WlInterface;
    static wl_shm_pool_interface: WlInterface;
    static wl_buffer_interface: WlInterface;
    static wl_surface_interface: WlInterface;
    static wl_seat_interface: WlInterface;
    static wl_pointer_interface: WlInterface;
    static wl_keyboard_interface: WlInterface;
    static wl_output_interface: WlInterface;
    static wl_subcompositor_interface: WlInterface;
    static wl_subsurface_interface: WlInterface;
}

static NULL_IFACES_4: PtrArray<4> = PtrArray([ptr::null(); 4]);
static XDG_WM_BASE_GET_SURFACE_TYPES: PtrArray<2> = PtrArray([
    &raw const xdg_surface_interface,
    &raw const wl_surface_interface,
]);
static XDG_SURFACE_GET_TOPLEVEL_TYPES: PtrArray<1> = PtrArray([
    &raw const xdg_toplevel_interface,
]);

static XDG_WM_BASE_METHODS: [WlMessage; 4] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"create_positioner\0".as_ptr(), signature: b"n\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"get_xdg_surface\0".as_ptr(), signature: b"no\0".as_ptr(), types: XDG_WM_BASE_GET_SURFACE_TYPES.0.as_ptr() },
    WlMessage { name: b"pong\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static XDG_WM_BASE_EVENTS: [WlMessage; 1] = [
    WlMessage { name: b"ping\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static xdg_wm_base_interface: WlInterface = WlInterface {
    name: b"xdg_wm_base\0".as_ptr(),
    version: 1,
    method_count: 4,
    methods: XDG_WM_BASE_METHODS.as_ptr(),
    event_count: 1,
    events: XDG_WM_BASE_EVENTS.as_ptr(),
};

static XDG_SURFACE_METHODS: [WlMessage; 5] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"get_toplevel\0".as_ptr(), signature: b"n\0".as_ptr(), types: XDG_SURFACE_GET_TOPLEVEL_TYPES.0.as_ptr() },
    WlMessage { name: b"get_popup\0".as_ptr(), signature: b"n?oo\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_window_geometry\0".as_ptr(), signature: b"iiii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"ack_configure\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static XDG_SURFACE_EVENTS: [WlMessage; 1] = [
    WlMessage { name: b"configure\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static xdg_surface_interface: WlInterface = WlInterface {
    name: b"xdg_surface\0".as_ptr(),
    version: 1,
    method_count: 5,
    methods: XDG_SURFACE_METHODS.as_ptr(),
    event_count: 1,
    events: XDG_SURFACE_EVENTS.as_ptr(),
};

static XDG_TOPLEVEL_METHODS: [WlMessage; 14] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_parent\0".as_ptr(), signature: b"?o\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_title\0".as_ptr(), signature: b"s\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_app_id\0".as_ptr(), signature: b"s\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"show_window_menu\0".as_ptr(), signature: b"ouii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"move\0".as_ptr(), signature: b"ou\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"resize\0".as_ptr(), signature: b"ouu\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_max_size\0".as_ptr(), signature: b"ii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_min_size\0".as_ptr(), signature: b"ii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_maximized\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"unset_maximized\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_fullscreen\0".as_ptr(), signature: b"?o\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"unset_fullscreen\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_minimized\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static XDG_TOPLEVEL_EVENTS: [WlMessage; 2] = [
    WlMessage { name: b"configure\0".as_ptr(), signature: b"iia\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"close\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static xdg_toplevel_interface: WlInterface = WlInterface {
    name: b"xdg_toplevel\0".as_ptr(),
    version: 1,
    method_count: 14,
    methods: XDG_TOPLEVEL_METHODS.as_ptr(),
    event_count: 2,
    events: XDG_TOPLEVEL_EVENTS.as_ptr(),
};

static WP_VIEWPORTER_GET_VIEWPORT_TYPES: PtrArray<2> = PtrArray([
    &raw const wp_viewport_interface,
    &raw const wl_surface_interface,
]);
static WP_VIEWPORTER_METHODS: [WlMessage; 2] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"get_viewport\0".as_ptr(), signature: b"no\0".as_ptr(), types: WP_VIEWPORTER_GET_VIEWPORT_TYPES.0.as_ptr() },
];
static wp_viewporter_interface: WlInterface = WlInterface {
    name: b"wp_viewporter\0".as_ptr(),
    version: 1,
    method_count: 2,
    methods: WP_VIEWPORTER_METHODS.as_ptr(),
    event_count: 0,
    events: ptr::null(),
};

static WP_VIEWPORT_METHODS: [WlMessage; 3] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_source\0".as_ptr(), signature: b"ffff\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_destination\0".as_ptr(), signature: b"ii\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static wp_viewport_interface: WlInterface = WlInterface {
    name: b"wp_viewport\0".as_ptr(),
    version: 1,
    method_count: 3,
    methods: WP_VIEWPORT_METHODS.as_ptr(),
    event_count: 0,
    events: ptr::null(),
};

static ZXDG_DECORATION_MGR_GET_TYPES: PtrArray<2> = PtrArray([
    &raw const zxdg_toplevel_decoration_v1_interface,
    &raw const xdg_toplevel_interface,
]);
static ZXDG_DECORATION_MGR_METHODS: [WlMessage; 2] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"get_toplevel_decoration\0".as_ptr(), signature: b"no\0".as_ptr(), types: ZXDG_DECORATION_MGR_GET_TYPES.0.as_ptr() },
];
static zxdg_decoration_manager_v1_interface: WlInterface = WlInterface {
    name: b"zxdg_decoration_manager_v1\0".as_ptr(),
    version: 1,
    method_count: 2,
    methods: ZXDG_DECORATION_MGR_METHODS.as_ptr(),
    event_count: 0,
    events: ptr::null(),
};

static ZXDG_TOPLEVEL_DECORATION_METHODS: [WlMessage; 3] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_mode\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"unset_mode\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static ZXDG_TOPLEVEL_DECORATION_EVENTS: [WlMessage; 1] = [
    WlMessage { name: b"configure\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static zxdg_toplevel_decoration_v1_interface: WlInterface = WlInterface {
    name: b"zxdg_toplevel_decoration_v1\0".as_ptr(),
    version: 1,
    method_count: 3,
    methods: ZXDG_TOPLEVEL_DECORATION_METHODS.as_ptr(),
    event_count: 1,
    events: ZXDG_TOPLEVEL_DECORATION_EVENTS.as_ptr(),
};

static KDE_SERVER_DECORATION_MGR_CREATE_TYPES: PtrArray<2> = PtrArray([
    &raw const org_kde_kwin_server_decoration_interface,
    &raw const wl_surface_interface,
]);
static KDE_SERVER_DECORATION_MGR_METHODS: [WlMessage; 1] = [
    WlMessage { name: b"create\0".as_ptr(), signature: b"no\0".as_ptr(), types: KDE_SERVER_DECORATION_MGR_CREATE_TYPES.0.as_ptr() },
];
static KDE_SERVER_DECORATION_MGR_EVENTS: [WlMessage; 1] = [
    WlMessage { name: b"default_mode\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static org_kde_kwin_server_decoration_manager_interface: WlInterface = WlInterface {
    name: b"org_kde_kwin_server_decoration_manager\0".as_ptr(),
    version: 1,
    method_count: 1,
    methods: KDE_SERVER_DECORATION_MGR_METHODS.as_ptr(),
    event_count: 1,
    events: KDE_SERVER_DECORATION_MGR_EVENTS.as_ptr(),
};

static KDE_SERVER_DECORATION_METHODS: [WlMessage; 2] = [
    WlMessage { name: b"release\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"request_mode\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static KDE_SERVER_DECORATION_EVENTS: [WlMessage; 1] = [
    WlMessage { name: b"mode\0".as_ptr(), signature: b"u\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static org_kde_kwin_server_decoration_interface: WlInterface = WlInterface {
    name: b"org_kde_kwin_server_decoration\0".as_ptr(),
    version: 1,
    method_count: 2,
    methods: KDE_SERVER_DECORATION_METHODS.as_ptr(),
    event_count: 1,
    events: KDE_SERVER_DECORATION_EVENTS.as_ptr(),
};

static XDG_TOPLEVEL_ICON_MGR_CREATE_TYPES: PtrArray<1> = PtrArray([
    &raw const xdg_toplevel_icon_v1_interface,
]);
static XDG_TOPLEVEL_ICON_MGR_SET_TYPES: PtrArray<2> = PtrArray([
    &raw const xdg_toplevel_interface,
    &raw const xdg_toplevel_icon_v1_interface,
]);
static XDG_TOPLEVEL_ICON_MGR_METHODS: [WlMessage; 3] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"create_icon\0".as_ptr(), signature: b"n\0".as_ptr(), types: XDG_TOPLEVEL_ICON_MGR_CREATE_TYPES.0.as_ptr() },
    WlMessage { name: b"set_icon\0".as_ptr(), signature: b"o?o\0".as_ptr(), types: XDG_TOPLEVEL_ICON_MGR_SET_TYPES.0.as_ptr() },
];
static XDG_TOPLEVEL_ICON_MGR_EVENTS: [WlMessage; 2] = [
    WlMessage { name: b"icon_size\0".as_ptr(), signature: b"i\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"done\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
];
static xdg_toplevel_icon_manager_v1_interface: WlInterface = WlInterface {
    name: b"xdg_toplevel_icon_manager_v1\0".as_ptr(),
    version: 1,
    method_count: 3,
    methods: XDG_TOPLEVEL_ICON_MGR_METHODS.as_ptr(),
    event_count: 2,
    events: XDG_TOPLEVEL_ICON_MGR_EVENTS.as_ptr(),
};

static XDG_TOPLEVEL_ICON_ADD_BUF_TYPES: PtrArray<2> = PtrArray([
    &raw const wl_buffer_interface,
    ptr::null(),
]);
static XDG_TOPLEVEL_ICON_METHODS: [WlMessage; 3] = [
    WlMessage { name: b"destroy\0".as_ptr(), signature: b"\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"set_name\0".as_ptr(), signature: b"s\0".as_ptr(), types: NULL_IFACES_4.0.as_ptr() },
    WlMessage { name: b"add_buffer\0".as_ptr(), signature: b"oi\0".as_ptr(), types: XDG_TOPLEVEL_ICON_ADD_BUF_TYPES.0.as_ptr() },
];
static xdg_toplevel_icon_v1_interface: WlInterface = WlInterface {
    name: b"xdg_toplevel_icon_v1\0".as_ptr(),
    version: 1,
    method_count: 3,
    methods: XDG_TOPLEVEL_ICON_METHODS.as_ptr(),
    event_count: 0,
    events: ptr::null(),
};

// Without xdg-shell codegen, Phase A creates connection + surface via compositor only
// and uses a minimal message queue so the PE does not crash on USER32 imports.

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_CLASS_DOES_NOT_EXIST: u32 = 1411;
const ERROR_CANNOT_FIND_WND_CLASS: u32 = 1411;

// Window messages
const WM_NULL: u32 = 0x0000;
const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_MOVE: u32 = 0x0003;
const WM_SIZE: u32 = 0x0005;
const WM_CLOSE: u32 = 0x0010;
const WM_QUIT: u32 = 0x0012;
const WM_PAINT: u32 = 0x000F;
const WM_SETTEXT: u32 = 0x000C;
const WM_GETTEXT: u32 = 0x000D;
const WM_TIMER: u32 = 0x0113;

const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const SW_SHOWNORMAL: i32 = 1;

const GWLP_USERDATA: i32 = -21;
const GWLP_WNDPROC: i32 = -4;
const GWL_STYLE: i32 = -16;
const GWL_EXSTYLE: i32 = -20;

// ---------------------------------------------------------------------------
