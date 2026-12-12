// WinRT mínimo (`combase` / `api-ms-win-core-winrt-*`) + COM clásico (`ole32.dll`) + Automation (`OLEAUT32.dll`).
// Implementación completa en Linux sobre heap glibc (`malloc`/`realloc`/`free`) y `/dev/urandom`.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

// HRESULT
const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const E_INVALIDARG: i32 = -2147024809; // 0x80070057
const E_OUTOFMEMORY: i32 = -2147024882; // 0x8007000E
const E_NOTIMPL: i32 = -2147467263; // 0x80004001
const E_NOINTERFACE: i32 = -2147467262; // 0x80004002
const REGDB_E_CLASSNOTREG: i32 = -2147221164; // 0x80040154
const RPC_E_CHANGED_MODE: i32 = -2147417850; // 0x80010106
const DISP_E_BADVARTYPE: i32 = -2147352568; // 0x80020008
const DISP_E_TYPEMISMATCH: i32 = -2147352571; // 0x80020005

const RO_INIT_SINGLETHREADED: i32 = 0;
const RO_INIT_MULTITHREADED: i32 = 1;

static RO_INIT_COUNT: AtomicI32 = AtomicI32::new(0);
static RO_INIT_KIND: AtomicI32 = AtomicI32::new(-1);

const O_RDONLY: i32 = 0;
const O_CLOEXEC: i32 = 0o2000000;

unsafe extern "C" {
    fn malloc(n: usize) -> *mut c_void;
    fn realloc(p: *mut c_void, n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn memcpy(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void;
    fn memset(s: *mut c_void, c: i32, n: usize) -> *mut c_void;
    fn open(path: *const u8, flags: i32, ...) -> i32;
    fn read(fd: i32, buf: *mut c_void, count: usize) -> isize;
    fn close(fd: i32) -> i32;
}

/// Cabecera HSTRING_HEADER / string heap Cole
#[repr(C)]
struct HStringData {
    magic: u32,
    length: u32, // chars (sin NUL)
    flags: u32,  // 1 = referencia (no free buffer), 0 = owned
    _pad: u32,
    // seguido de UTF-16 length+1
}

const HS_MAGIC: u32 = 0x4853_5452; // 'HSTR'

fn hs_ptr(h: *mut c_void) -> *mut HStringData {
    h as *mut HStringData
}

fn hs_buf(h: *mut HStringData) -> *mut u16 {
    unsafe { (h as *mut u8).add(core::mem::size_of::<HStringData>()) as *mut u16 }
}

// ---------------------------------------------------------------------------
// RoInitialize / RoUninitialize
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RoInitialize(init_type: i32) -> i32 {
    crate::log::cole_trace_api("RoInitialize");
    let kind = if init_type == RO_INIT_SINGLETHREADED {
        RO_INIT_SINGLETHREADED
    } else {
        RO_INIT_MULTITHREADED
    };
    let prev = RO_INIT_KIND.load(Ordering::Acquire);
    if prev >= 0 && prev != kind && RO_INIT_COUNT.load(Ordering::Acquire) > 0 {
        return RPC_E_CHANGED_MODE;
    }
    RO_INIT_KIND.store(kind, Ordering::Release);
    let n = RO_INIT_COUNT.fetch_add(1, Ordering::AcqRel);
    if n == 0 {
        S_OK
    } else {
        S_FALSE // already initialized
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RoUninitialize() {
    crate::log::cole_trace_api("RoUninitialize");
    let n = RO_INIT_COUNT.load(Ordering::Acquire);
    if n > 0 {
        RO_INIT_COUNT.fetch_sub(1, Ordering::AcqRel);
    }
    if RO_INIT_COUNT.load(Ordering::Acquire) == 0 {
        RO_INIT_KIND.store(-1, Ordering::Release);
    }
}
}

// ---------------------------------------------------------------------------
// HSTRING
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowsCreateString(
    source: *const u16,
    length: u32,
    string: *mut *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("WindowsCreateString");
    if string.is_null() {
        return E_INVALIDARG;
    }
    *string = ptr::null_mut();
    let len = length as usize;
    let bytes = core::mem::size_of::<HStringData>() + (len + 1) * 2;
    let p = malloc(bytes) as *mut HStringData;
    if p.is_null() {
        return E_OUTOFMEMORY;
    }
    (*p).magic = HS_MAGIC;
    (*p).length = length;
    (*p).flags = 0;
    (*p)._pad = 0;
    let buf = hs_buf(p);
    if !source.is_null() && len > 0 {
        memcpy(buf as *mut c_void, source as *const c_void, len * 2);
    }
    *buf.add(len) = 0;
    *string = p as *mut c_void;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowsCreateStringReference(
    source: *const u16,
    length: u32,
    _header: *mut c_void,
    string: *mut *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("WindowsCreateStringReference");
    WindowsCreateString(source, length, string)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowsDeleteString(string: *mut c_void) -> i32 {
    crate::log::cole_trace_api("WindowsDeleteString");
    if string.is_null() {
        return S_OK;
    }
    let p = hs_ptr(string);
    if (*p).magic != HS_MAGIC {
        return E_INVALIDARG;
    }
    if (*p).flags & 1 == 0 {
        (*p).magic = 0;
        free(p as *mut c_void);
    }
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowsDuplicateString(
    string: *mut c_void,
    new_string: *mut *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("WindowsDuplicateString");
    if new_string.is_null() {
        return E_INVALIDARG;
    }
    *new_string = ptr::null_mut();
    if string.is_null() {
        return S_OK;
    }
    let p = hs_ptr(string);
    if (*p).magic != HS_MAGIC {
        return E_INVALIDARG;
    }
    WindowsCreateString(hs_buf(p), (*p).length, new_string)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowsGetStringRawBuffer(
    string: *mut c_void,
    length: *mut u32,
) -> *const u16 {
    crate::log::cole_trace_api("WindowsGetStringRawBuffer");
    static EMPTY: u16 = 0;
    if string.is_null() {
        if !length.is_null() {
            *length = 0;
        }
        return &EMPTY;
    }
    let p = hs_ptr(string);
    if (*p).magic != HS_MAGIC {
        if !length.is_null() {
            *length = 0;
        }
        return &EMPTY;
    }
    if !length.is_null() {
        *length = (*p).length;
    }
    hs_buf(p)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowsCompareStringOrdinal(
    string1: *mut c_void,
    string2: *mut c_void,
    result: *mut i32,
) -> i32 {
    crate::log::cole_trace_api("WindowsCompareStringOrdinal");
    if result.is_null() {
        return E_INVALIDARG;
    }
    let mut l1 = 0u32;
    let mut l2 = 0u32;
    let a = WindowsGetStringRawBuffer(string1, &mut l1);
    let b = WindowsGetStringRawBuffer(string2, &mut l2);
    let n = core::cmp::min(l1, l2) as usize;
    let mut cmp = 0i32;
    for i in 0..n {
        let ca = *a.add(i);
        let cb = *b.add(i);
        if ca < cb {
            cmp = -1;
            break;
        }
        if ca > cb {
            cmp = 1;
            break;
        }
    }
    if cmp == 0 {
        if l1 < l2 {
            cmp = -1;
        } else if l1 > l2 {
            cmp = 1;
        }
    }
    *result = cmp;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowsIsStringEmpty(string: *mut c_void) -> i8 {
    crate::log::cole_trace_api("WindowsIsStringEmpty");
    let mut l = 0u32;
    WindowsGetStringRawBuffer(string, &mut l);
    if l == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowsStringHasEmbeddedNull(
    string: *mut c_void,
    has_null: *mut i8,
) -> i32 {
    crate::log::cole_trace_api("WindowsStringHasEmbeddedNull");
    if has_null.is_null() {
        return E_INVALIDARG;
    }
    let mut l = 0u32;
    let p = WindowsGetStringRawBuffer(string, &mut l);
    for i in 0..l as usize {
        if *p.add(i) == 0 {
            *has_null = 1;
            return S_OK;
        }
    }
    *has_null = 0;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowsGetStringLen(string: *mut c_void) -> u32 {
    crate::log::cole_trace_api("WindowsGetStringLen");
    let mut l = 0u32;
    WindowsGetStringRawBuffer(string, &mut l);
    l
}
}

// ---------------------------------------------------------------------------
// Activation — no hay runtime WinRT: CLASSNOTREG limpio
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RoGetActivationFactory(
    _class_id: *mut c_void, // HSTRING
    _iid: *const c_void,
    factory: *mut *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("RoGetActivationFactory");
    if !factory.is_null() {
        *factory = ptr::null_mut();
    }
    REGDB_E_CLASSNOTREG
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RoActivateInstance(
    _class_id: *mut c_void,
    instance: *mut *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("RoActivateInstance");
    if !instance.is_null() {
        *instance = ptr::null_mut();
    }
    REGDB_E_CLASSNOTREG
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RoGetAgileReference(
    _options: i32,
    _iid: *const c_void,
    _unk: *mut c_void,
    reference: *mut *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("RoGetAgileReference");
    if !reference.is_null() {
        *reference = ptr::null_mut();
    }
    E_NOTIMPL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RoGetApartmentIdentifier(out: *mut u64) -> i32 {
    crate::log::cole_trace_api("RoGetApartmentIdentifier");
    if out.is_null() {
        return E_INVALIDARG;
    }
    *out = 1;
    S_OK
}
}

// ===========================================================================
// ole32.dll — COM clásico (CoInitialize*, CoTaskMem*, CoCreateGuid, StringFromGUID2, etc.)
// ===========================================================================

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoInitialize(_pv_reserved: *mut c_void) -> i32 {
    crate::log::cole_trace_api("CoInitialize");
    // COINIT_APARTMENTTHREADED = 0x2 -> mapeado a RO_INIT_SINGLETHREADED (0)
    RoInitialize(RO_INIT_SINGLETHREADED)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoInitializeEx(_pv_reserved: *mut c_void, coinit: u32) -> i32 {
    crate::log::cole_trace_api("CoInitializeEx");
    // COINIT_MULTITHREADED = 0x0, COINIT_APARTMENTTHREADED = 0x2
    let kind = if (coinit & 0x2) != 0 {
        RO_INIT_SINGLETHREADED
    } else {
        RO_INIT_MULTITHREADED
    };
    RoInitialize(kind)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoUninitialize() {
    crate::log::cole_trace_api("CoUninitialize");
    RoUninitialize();
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoInitializeSecurity(
    _sec_desc: *mut c_void,
    _c_auth_svc: i32,
    _as_auth_svc: *mut c_void,
    _reserved1: *mut c_void,
    _auth_level: u32,
    _imp_level: u32,
    _auth_list: *mut c_void,
    _capabilities: u32,
    _reserved3: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("CoInitializeSecurity");
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoSetProxyBlanket(
    _proxy: *mut c_void,
    _authn_svc: u32,
    _authz_svc: u32,
    _server_princ_name: *const u16,
    _authn_level: u32,
    _imp_level: u32,
    _auth_info: *mut c_void,
    _capabilities: u32,
) -> i32 {
    crate::log::cole_trace_api("CoSetProxyBlanket");
    S_OK
}
}

// Objeto COM dummy para CoCreateFreeThreadedMarshaler (evita crash cuando Unity/Mono pide marshaler)
#[repr(C)]
struct DummyComVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
}

cole_sys::cole_winapi! {
unsafe fn dummy_qi(
    this: *mut c_void,
    _riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = this;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn dummy_add_ref(_this: *mut c_void) -> u32 {
    1
}
}

cole_sys::cole_winapi! {
unsafe fn dummy_release(_this: *mut c_void) -> u32 {
    1
}
}

static DUMMY_FTM_VTBL: DummyComVtbl = DummyComVtbl {
    query_interface: dummy_qi,
    add_ref: dummy_add_ref,
    release: dummy_release,
};

#[repr(C)]
struct DummyComObj {
    lp_vtbl: *const DummyComVtbl,
}

static DUMMY_FTM_OBJ: DummyComObj = DummyComObj {
    lp_vtbl: &DUMMY_FTM_VTBL,
};

unsafe impl Sync for DummyComObj {}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoCreateFreeThreadedMarshaler(
    _punk_outer: *mut c_void,
    ppunk_marshal: *mut *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("CoCreateFreeThreadedMarshaler");
    if ppunk_marshal.is_null() {
        return E_INVALIDARG;
    }
    *ppunk_marshal = (&raw const DUMMY_FTM_OBJ) as *mut c_void;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoCreateInstance(
    rclsid: *const Guid,
    punk_outer: *mut c_void,
    _cls_context: u32,
    _riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("CoCreateInstance");
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = ptr::null_mut();
    if !rclsid.is_null() {
        let g = core::ptr::read_unaligned(rclsid);
        // CLSID_DirectSound ({47D4D946-62E8-11CF-93BC-444553540000}) /
        // CLSID_DirectSound8 ({3901CC3F-84B5-4FA4-BA35-AA8172B8A09B})
        if g.data1 == 0x47D4_D946 || g.data1 == 0x3901_CC3F {
            let fn_ptr = crate::gnu_bridge::lookup_cole_audio_symbol(b"DirectSoundCreate8");
            if fn_ptr != 0 {
                let dsc: cole_sys::cole_winapi_ty!(unsafe fn(*const c_void, *mut *mut c_void, *mut c_void) -> i32) =
                    core::mem::transmute(fn_ptr);
                return dsc(ptr::null(), ppv, punk_outer);
            }
        }
    }
    let _ = E_NOINTERFACE;
    REGDB_E_CLASSNOTREG
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoTaskMemAlloc(cb: usize) -> *mut c_void {
    crate::log::cole_trace_api("CoTaskMemAlloc");
    let sz = if cb == 0 { 1 } else { cb };
    malloc(sz)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoTaskMemRealloc(pv: *mut c_void, cb: usize) -> *mut c_void {
    crate::log::cole_trace_api("CoTaskMemRealloc");
    if cb == 0 {
        if !pv.is_null() {
            free(pv);
        }
        return ptr::null_mut();
    }
    if pv.is_null() {
        return malloc(cb);
    }
    realloc(pv, cb)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoTaskMemFree(pv: *mut c_void) {
    crate::log::cole_trace_api("CoTaskMemFree");
    if !pv.is_null() {
        free(pv);
    }
}
}

