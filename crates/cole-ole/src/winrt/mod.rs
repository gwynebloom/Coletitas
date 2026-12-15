//! Implementación completa en Linux sobre heap glibc (`malloc`/`realloc`/`free`) y `/dev/urandom`.
//! WinRT mínimo (`combase` / `api-ms-win-core-winrt-*`) + COM clásico (`ole32.dll`) + Automation (`OLEAUT32.dll`).

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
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
    cole_sys::log::cole_trace_api("RoInitialize");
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
    cole_sys::log::cole_trace_api("RoUninitialize");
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
    cole_sys::log::cole_trace_api("WindowsCreateString");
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
    cole_sys::log::cole_trace_api("WindowsCreateStringReference");
    WindowsCreateString(source, length, string)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WindowsDeleteString(string: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("WindowsDeleteString");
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
    cole_sys::log::cole_trace_api("WindowsDuplicateString");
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
    cole_sys::log::cole_trace_api("WindowsGetStringRawBuffer");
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
    cole_sys::log::cole_trace_api("WindowsCompareStringOrdinal");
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
    cole_sys::log::cole_trace_api("WindowsIsStringEmpty");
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
    cole_sys::log::cole_trace_api("WindowsStringHasEmbeddedNull");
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
    cole_sys::log::cole_trace_api("WindowsGetStringLen");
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
    cole_sys::log::cole_trace_api("RoGetActivationFactory");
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
    cole_sys::log::cole_trace_api("RoActivateInstance");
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
    cole_sys::log::cole_trace_api("RoGetAgileReference");
    if !reference.is_null() {
        *reference = ptr::null_mut();
    }
    E_NOTIMPL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RoGetApartmentIdentifier(out: *mut u64) -> i32 {
    cole_sys::log::cole_trace_api("RoGetApartmentIdentifier");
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
    cole_sys::log::cole_trace_api("CoInitialize");
    // COINIT_APARTMENTTHREADED = 0x2 -> mapeado a RO_INIT_SINGLETHREADED (0)
    RoInitialize(RO_INIT_SINGLETHREADED)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoInitializeEx(_pv_reserved: *mut c_void, coinit: u32) -> i32 {
    cole_sys::log::cole_trace_api("CoInitializeEx");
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
    cole_sys::log::cole_trace_api("CoUninitialize");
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
    cole_sys::log::cole_trace_api("CoInitializeSecurity");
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
    cole_sys::log::cole_trace_api("CoSetProxyBlanket");
    S_OK
}
}

const E_FAIL: i32 = -2147467259; // 0x80004005
const CONTEXT_E_NOTRANSACTION: i32 = -2147164158; // 0x8004E002

const IID_IUNKNOWN: Guid = Guid {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_IMARSHAL: Guid = Guid {
    data1: 0x0000_0003,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_ISTREAM: Guid = Guid {
    data1: 0x0000_000C,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_IAGILEOBJECT: Guid = Guid {
    data1: 0x94EA_2B94,
    data2: 0xE9CC,
    data3: 0x49E0,
    data4: [0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90],
};
const IID_ICOMTHREADINGINFO: Guid = Guid {
    data1: 0x0000_01CE,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_ICONTEXTCALLBACK: Guid = Guid {
    data1: 0x0000_01DA,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_IOBJECTCONTEXTINFO: Guid = Guid {
    data1: 0x75B5_2DDB,
    data2: 0xE8ED,
    data3: 0x11D1,
    data4: [0x93, 0xEA, 0x00, 0xC0, 0x4F, 0xB9, 0x60, 0x3F],
};
const IID_IOBJCONTEXT: Guid = Guid {
    data1: 0x0000_01C6,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const IID_ICONTEXT: Guid = Guid {
    data1: 0x0000_01C0,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};
const CLSID_INPROC_FREE_MARSHALER: Guid = Guid {
    data1: 0x0000_033A,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

#[inline]
unsafe fn guid_eq(riid: *const Guid, target: &Guid) -> bool {
    if riid.is_null() {
        return false;
    }
    let g = ptr::read_unaligned(riid);
    g.data1 == target.data1
        && g.data2 == target.data2
        && g.data3 == target.data3
        && g.data4 == target.data4
}

// Vtable base IUnknown (usada también por VariantClear/VariantCopy y ComMarshalStream)
#[repr(C)]
struct DummyComVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
}

cole_sys::cole_winapi! {
unsafe fn static_com_add_ref(_this: *mut c_void) -> u32 {
    1
}
}

cole_sys::cole_winapi! {
unsafe fn static_com_release(_this: *mut c_void) -> u32 {
    1
}
}

// ---------------------------------------------------------------------------
// Free-Threaded Marshaler (IMarshal + IAgileObject)
// ---------------------------------------------------------------------------

#[repr(C)]
struct IMarshalVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_unmarshal_class: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut c_void, u32, *mut c_void, u32, *mut Guid) -> i32),
    get_marshal_size_max: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut c_void, u32, *mut c_void, u32, *mut u32) -> i32),
    marshal_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void, *const Guid, *mut c_void, u32, *mut c_void, u32) -> i32),
    unmarshal_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void, *const Guid, *mut *mut c_void) -> i32),
    release_marshal_data: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void) -> i32),
    disconnect_object: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32) -> i32),
}

#[repr(C)]
struct FtmComObj {
    lp_vtbl: *const IMarshalVtbl,
}
unsafe impl Sync for FtmComObj {}

cole_sys::cole_winapi! {
unsafe fn ftm_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IMARSHAL) || guid_eq(riid, &IID_IAGILEOBJECT) {
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn ftm_get_unmarshal_class(
    _this: *mut c_void,
    _riid: *const Guid,
    _pv: *mut c_void,
    _dw_dest_ctx: u32,
    _pv_dest_ctx: *mut c_void,
    _mshlflags: u32,
    p_cid: *mut Guid,
) -> i32 {
    if p_cid.is_null() {
        return E_INVALIDARG;
    }
    ptr::write_unaligned(p_cid, CLSID_INPROC_FREE_MARSHALER);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ftm_get_marshal_size_max(
    _this: *mut c_void,
    _riid: *const Guid,
    _pv: *mut c_void,
    _dw_dest_ctx: u32,
    _pv_dest_ctx: *mut c_void,
    _mshlflags: u32,
    p_size: *mut u32,
) -> i32 {
    if p_size.is_null() {
        return E_INVALIDARG;
    }
    *p_size = (core::mem::size_of::<usize>() + 16) as u32;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ftm_marshal_interface(
    _this: *mut c_void,
    p_stm: *mut c_void,
    _riid: *const Guid,
    pv: *mut c_void,
    _dw_dest_ctx: u32,
    _pv_dest_ctx: *mut c_void,
    _mshlflags: u32,
) -> i32 {
    if p_stm.is_null() || pv.is_null() {
        return E_INVALIDARG;
    }
    // AddRef sobre pv (slot 1) y escribir puntero en p_stm (IStream::Write = slot 4)
    let pv_vtbl = *(pv as *const *const usize);
    if !pv_vtbl.is_null() {
        let addref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32) =
            core::mem::transmute(*pv_vtbl.add(1));
        let _ = addref(pv);
    }
    let stm_vtbl = *(p_stm as *const *const usize);
    if !stm_vtbl.is_null() {
        let write_fn: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const c_void, u32, *mut u32) -> i32) =
            core::mem::transmute(*stm_vtbl.add(4));
        let raw_ptr = pv as usize;
        let mut written = 0u32;
        return write_fn(
            p_stm,
            (&raw const raw_ptr) as *const c_void,
            core::mem::size_of::<usize>() as u32,
            &mut written,
        );
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ftm_unmarshal_interface(
    _this: *mut c_void,
    p_stm: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = ptr::null_mut();
    if p_stm.is_null() {
        return E_INVALIDARG;
    }
    let stm_vtbl = *(p_stm as *const *const usize);
    if stm_vtbl.is_null() {
        return E_FAIL;
    }
    let read_fn: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void, u32, *mut u32) -> i32) =
        core::mem::transmute(*stm_vtbl.add(3));
    let mut raw_ptr: usize = 0;
    let mut read_bytes = 0u32;
    let hr = read_fn(
        p_stm,
        (&raw mut raw_ptr) as *mut c_void,
        core::mem::size_of::<usize>() as u32,
        &mut read_bytes,
    );
    if hr < 0 || raw_ptr == 0 {
        return E_FAIL;
    }
    let punk = raw_ptr as *mut c_void;
    let pv_vtbl = *(punk as *const *const usize);
    if !pv_vtbl.is_null() && !riid.is_null() {
        let qi: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32) =
            core::mem::transmute(*pv_vtbl.add(0));
        let rel: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32) =
            core::mem::transmute(*pv_vtbl.add(2));
        let qhr = qi(punk, riid, ppv);
        let _ = rel(punk);
        return qhr;
    }
    *ppv = punk;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ftm_release_marshal_data(_this: *mut c_void, _p_stm: *mut c_void) -> i32 {
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ftm_disconnect_object(_this: *mut c_void, _dw_reserved: u32) -> i32 {
    S_OK
}
}

static COLE_FTM_VTBL: IMarshalVtbl = IMarshalVtbl {
    query_interface: ftm_qi,
    add_ref: static_com_add_ref,
    release: static_com_release,
    get_unmarshal_class: ftm_get_unmarshal_class,
    get_marshal_size_max: ftm_get_marshal_size_max,
    marshal_interface: ftm_marshal_interface,
    unmarshal_interface: ftm_unmarshal_interface,
    release_marshal_data: ftm_release_marshal_data,
    disconnect_object: ftm_disconnect_object,
};

static COLE_FTM_OBJ: FtmComObj = FtmComObj {
    lp_vtbl: &COLE_FTM_VTBL,
};

// ---------------------------------------------------------------------------
// Objeto de Contexto COM (CoGetObjectContext / CoGetContextToken):
//   - IComThreadingInfo ({000001CE-...})
//   - IContextCallback  ({000001DA-...})
//   - IObjectContextInfo({75B52DDB-...})
//   - IObjContext / IContext ({000001C6-...}, {000001C0-...})
// ---------------------------------------------------------------------------

#[repr(C)]
struct IComThreadingInfoVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_current_apartment_type: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut i32) -> i32),
    get_current_thread_type: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut i32) -> i32),
    get_current_logical_thread_id: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut Guid) -> i32),
    set_current_logical_thread_id: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid) -> i32),
}

#[repr(C)]
struct ComThreadingInfoObj {
    lp_vtbl: *const IComThreadingInfoVtbl,
}
unsafe impl Sync for ComThreadingInfoObj {}

type PfnContextCall = cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32);

#[repr(C)]
struct IContextCallbackVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    context_callback: cole_sys::cole_winapi_ty!(unsafe fn(
        *mut c_void,
        Option<PfnContextCall>,
        *mut c_void,
        *const Guid,
        i32,
        *mut c_void,
    ) -> i32),
}

#[repr(C)]
struct ContextCallbackObj {
    lp_vtbl: *const IContextCallbackVtbl,
}
unsafe impl Sync for ContextCallbackObj {}

#[repr(C)]
struct IObjectContextInfoVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    is_in_transaction: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    get_transaction: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut c_void) -> i32),
    get_transaction_id: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut Guid) -> i32),
    get_activity_id: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut Guid) -> i32),
    get_context_id: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut Guid) -> i32),
}

#[repr(C)]
struct ObjectContextInfoObj {
    lp_vtbl: *const IObjectContextInfoVtbl,
}
unsafe impl Sync for ObjectContextInfoObj {}

#[repr(C)]
struct IObjContextVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    set_property: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, u32, *mut c_void) -> i32),
    remove_property: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid) -> i32),
    get_property: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut u32, *mut *mut c_void) -> i32),
    enum_context_props: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut c_void) -> i32),
    reserved1: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    reserved2: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    reserved3: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    reserved4: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    reserved5: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    reserved6: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    reserved7: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
}

#[repr(C)]
struct ObjContextObj {
    lp_vtbl: *const IObjContextVtbl,
}
unsafe impl Sync for ObjContextObj {}

cole_sys::cole_winapi! {
unsafe fn cole_ctx_qi(_this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_ICOMTHREADINGINFO) || guid_eq(riid, &IID_IUNKNOWN) {
        *ppv = (&raw const COLE_THREADING_INFO_OBJ) as *mut c_void;
        return S_OK;
    }
    if guid_eq(riid, &IID_ICONTEXTCALLBACK) {
        *ppv = (&raw const COLE_CONTEXT_CALLBACK_OBJ) as *mut c_void;
        return S_OK;
    }
    if guid_eq(riid, &IID_IOBJECTCONTEXTINFO) {
        *ppv = (&raw const COLE_OBJECT_CONTEXT_INFO_OBJ) as *mut c_void;
        return S_OK;
    }
    if guid_eq(riid, &IID_IOBJCONTEXT) || guid_eq(riid, &IID_ICONTEXT) {
        *ppv = (&raw const COLE_IOBJ_CONTEXT_OBJ) as *mut c_void;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn ctx_get_apt_type(_this: *mut c_void, p_apt: *mut i32) -> i32 {
    if p_apt.is_null() {
        return E_INVALIDARG;
    }
    let kind = RO_INIT_KIND.load(Ordering::Acquire);
    *p_apt = if kind == RO_INIT_SINGLETHREADED { 0 } else { 1 }; // APTTYPE_STA=0, APTTYPE_MTA=1
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ctx_get_thd_type(_this: *mut c_void, p_thd: *mut i32) -> i32 {
    if p_thd.is_null() {
        return E_INVALIDARG;
    }
    let kind = RO_INIT_KIND.load(Ordering::Acquire);
    *p_thd = if kind == RO_INIT_SINGLETHREADED { 0 } else { 1 }; // THDTYPE_PROCESSMESSAGES=0, THDTYPE_BLOCKMESSAGES=1
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ctx_get_logical_tid(_this: *mut c_void, p_guid: *mut Guid) -> i32 {
    if p_guid.is_null() {
        return E_INVALIDARG;
    }
    let tid = pthread_self() as u64;
    let b = tid.to_le_bytes();
    ptr::write_unaligned(
        p_guid,
        Guid {
            data1: 0xC01E_717A,
            data2: 0x0002,
            data3: 0x4000,
            data4: b,
        },
    );
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ctx_set_logical_tid(_this: *mut c_void, _rguid: *const Guid) -> i32 {
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ctx_callback(
    _this: *mut c_void,
    pfn_callback: Option<PfnContextCall>,
    p_param: *mut c_void,
    _riid: *const Guid,
    _i_method: i32,
    _p_unk: *mut c_void,
) -> i32 {
    match pfn_callback {
        Some(cb) => cb(p_param),
        None => E_INVALIDARG,
    }
}
}

cole_sys::cole_winapi! {
unsafe fn ctx_is_in_tx(_this: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ctx_get_tx(_this: *mut c_void, pp_tx: *mut *mut c_void) -> i32 {
    if !pp_tx.is_null() {
        *pp_tx = ptr::null_mut();
    }
    CONTEXT_E_NOTRANSACTION
}
}

cole_sys::cole_winapi! {
unsafe fn ctx_get_tx_id(_this: *mut c_void, _p_guid: *mut Guid) -> i32 {
    CONTEXT_E_NOTRANSACTION
}
}

cole_sys::cole_winapi! {
unsafe fn ctx_get_activity_id(_this: *mut c_void, p_guid: *mut Guid) -> i32 {
    if p_guid.is_null() {
        return E_INVALIDARG;
    }
    ptr::write_unaligned(
        p_guid,
        Guid {
            data1: 0xC01E_717A,
            data2: 0x0003,
            data3: 0x4000,
            data4: [0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
        },
    );
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ctx_get_context_id(_this: *mut c_void, p_guid: *mut Guid) -> i32 {
    if p_guid.is_null() {
        return E_INVALIDARG;
    }
    ptr::write_unaligned(
        p_guid,
        Guid {
            data1: 0xC01E_717A,
            data2: 0x0001,
            data3: 0x4000,
            data4: [0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
        },
    );
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn objctx_set_prop(_this: *mut c_void, _rpolicy: *const Guid, _flags: u32, _punk: *mut c_void) -> i32 {
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn objctx_remove_prop(_this: *mut c_void, _rpolicy: *const Guid) -> i32 {
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn objctx_get_prop(
    _this: *mut c_void,
    _rpolicy: *const Guid,
    p_flags: *mut u32,
    pp_unk: *mut *mut c_void,
) -> i32 {
    if !p_flags.is_null() {
        *p_flags = 0;
    }
    if !pp_unk.is_null() {
        *pp_unk = ptr::null_mut();
    }
    E_FAIL
}
}

cole_sys::cole_winapi! {
unsafe fn objctx_enum_props(_this: *mut c_void, pp_enum: *mut *mut c_void) -> i32 {
    if !pp_enum.is_null() {
        *pp_enum = ptr::null_mut();
    }
    E_NOTIMPL
}
}

cole_sys::cole_winapi! {
unsafe fn objctx_reserved(_this: *mut c_void) -> i32 {
    E_NOTIMPL
}
}

static COLE_THREADING_INFO_VTBL: IComThreadingInfoVtbl = IComThreadingInfoVtbl {
    query_interface: cole_ctx_qi,
    add_ref: static_com_add_ref,
    release: static_com_release,
    get_current_apartment_type: ctx_get_apt_type,
    get_current_thread_type: ctx_get_thd_type,
    get_current_logical_thread_id: ctx_get_logical_tid,
    set_current_logical_thread_id: ctx_set_logical_tid,
};

static COLE_THREADING_INFO_OBJ: ComThreadingInfoObj = ComThreadingInfoObj {
    lp_vtbl: &COLE_THREADING_INFO_VTBL,
};

static COLE_CONTEXT_CALLBACK_VTBL: IContextCallbackVtbl = IContextCallbackVtbl {
    query_interface: cole_ctx_qi,
    add_ref: static_com_add_ref,
    release: static_com_release,
    context_callback: ctx_callback,
};

static COLE_CONTEXT_CALLBACK_OBJ: ContextCallbackObj = ContextCallbackObj {
    lp_vtbl: &COLE_CONTEXT_CALLBACK_VTBL,
};

static COLE_OBJECT_CONTEXT_INFO_VTBL: IObjectContextInfoVtbl = IObjectContextInfoVtbl {
    query_interface: cole_ctx_qi,
    add_ref: static_com_add_ref,
    release: static_com_release,
    is_in_transaction: ctx_is_in_tx,
    get_transaction: ctx_get_tx,
    get_transaction_id: ctx_get_tx_id,
    get_activity_id: ctx_get_activity_id,
    get_context_id: ctx_get_context_id,
};

static COLE_OBJECT_CONTEXT_INFO_OBJ: ObjectContextInfoObj = ObjectContextInfoObj {
    lp_vtbl: &COLE_OBJECT_CONTEXT_INFO_VTBL,
};

static COLE_IOBJ_CONTEXT_VTBL: IObjContextVtbl = IObjContextVtbl {
    query_interface: cole_ctx_qi,
    add_ref: static_com_add_ref,
    release: static_com_release,
    set_property: objctx_set_prop,
    remove_property: objctx_remove_prop,
    get_property: objctx_get_prop,
    enum_context_props: objctx_enum_props,
    reserved1: objctx_reserved,
    reserved2: objctx_reserved,
    reserved3: objctx_reserved,
    reserved4: objctx_reserved,
    reserved5: objctx_reserved,
    reserved6: objctx_reserved,
    reserved7: objctx_reserved,
};

static COLE_IOBJ_CONTEXT_OBJ: ObjContextObj = ObjContextObj {
    lp_vtbl: &COLE_IOBJ_CONTEXT_VTBL,
};

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoCreateFreeThreadedMarshaler(
    _punk_outer: *mut c_void,
    ppunk_marshal: *mut *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("CoCreateFreeThreadedMarshaler");
    if ppunk_marshal.is_null() {
        return E_INVALIDARG;
    }
    *ppunk_marshal = (&raw const COLE_FTM_OBJ) as *mut c_void;
    S_OK
}
}

#[repr(C)]
pub struct MultiQi {
    pub p_iid: *const Guid,
    pub p_itf: *mut c_void,
    pub hr: i32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoCreateInstance(
    rclsid: *const Guid,
    punk_outer: *mut c_void,
    _cls_context: u32,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("CoCreateInstance");
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = ptr::null_mut();
    if !rclsid.is_null() {
        let g = core::ptr::read_unaligned(rclsid);
        // CLSID_MMDeviceEnumerator ({BCDE0395-E52F-467C-8E3D-C4579291692E})
        if g.data1 == 0xBCDE_0395 && g.data2 == 0xE52F && g.data3 == 0x467C {
            let fn_ptr = cole_sys::vtable::resolve_win_symbol(b"ColeCreateMMDeviceEnumerator");
            if fn_ptr != 0 {
                let create_mm: cole_sys::cole_winapi_ty!(unsafe fn(*const Guid, *mut *mut c_void) -> i32) =
                    core::mem::transmute(fn_ptr);
                return create_mm(riid, ppv);
            }
        }
        // CLSID_DirectSound ({47D4D946-62E8-11CF-93BC-444553540000}) /
        // CLSID_DirectSound8 ({3901CC3F-84B5-4FA4-BA35-AA8172B8A09B})
        if g.data1 == 0x47D4_D946 || g.data1 == 0x3901_CC3F {
            let fn_ptr = cole_sys::vtable::resolve_win_symbol(b"DirectSoundCreate8");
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
pub unsafe fn CoCreateInstanceEx(
    rclsid: *const Guid,
    punk_outer: *mut c_void,
    cls_context: u32,
    _p_server_info: *const c_void,
    dw_count: u32,
    p_results: *mut MultiQi,
) -> i32 {
    cole_sys::log::cole_trace_api("CoCreateInstanceEx");
    if p_results.is_null() || dw_count == 0 {
        return E_INVALIDARG;
    }
    let mut ok_count = 0u32;
    let mut last_hr = REGDB_E_CLASSNOTREG;
    for i in 0..(dw_count as usize) {
        let mqi = p_results.add(i);
        (*mqi).p_itf = ptr::null_mut();
        let hr = CoCreateInstance(rclsid, punk_outer, cls_context, (*mqi).p_iid, &mut (*mqi).p_itf);
        (*mqi).hr = hr;
        if hr == S_OK {
            ok_count += 1;
        } else {
            last_hr = hr;
        }
    }
    if ok_count == dw_count {
        S_OK
    } else if ok_count > 0 {
        0x0008_0012u32 as i32 // CO_S_NOTALLINTERFACES
    } else {
        last_hr
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoTaskMemAlloc(cb: usize) -> *mut c_void {
    cole_sys::log::cole_trace_api("CoTaskMemAlloc");
    let sz = if cb == 0 { 1 } else { cb };
    malloc(sz)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoTaskMemRealloc(pv: *mut c_void, cb: usize) -> *mut c_void {
    cole_sys::log::cole_trace_api("CoTaskMemRealloc");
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
    cole_sys::log::cole_trace_api("CoTaskMemFree");
    if !pv.is_null() {
        free(pv);
    }
}
}

// Genera un UUID v4 RFC 4122 usando `/dev/urandom`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoCreateGuid(pguid: *mut Guid) -> i32 {
    cole_sys::log::cole_trace_api("CoCreateGuid");
    if pguid.is_null() {
        return E_INVALIDARG;
    }
    let mut raw = [0u8; 16];
    let fd = open(b"/dev/urandom\0".as_ptr(), O_RDONLY | O_CLOEXEC, 0);
    if fd >= 0 {
        let _ = read(fd, raw.as_mut_ptr() as *mut c_void, 16);
        close(fd);
    } else {
        // Fallback determinista si /dev/urandom no estuviera accesible
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (0xA5u8).wrapping_add((i as u8).wrapping_mul(17));
        }
    }
    let mut g: Guid = core::ptr::read_unaligned(raw.as_ptr() as *const Guid);
    // RFC 4122 v4
    g.data3 = (g.data3 & 0x0FFF) | 0x4000;
    g.data4[0] = (g.data4[0] & 0x3F) | 0x80;
    *pguid = g;
    S_OK
}
}

// Convierte un `GUID` a formato `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` en UTF-16 (39 chars incl. NUL).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn StringFromGUID2(
    rguid: *const Guid,
    lpsz: *mut u16,
    cch_max: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("StringFromGUID2");
    if rguid.is_null() || lpsz.is_null() || cch_max < 39 {
        return 0;
    }
    let g = *rguid;
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = [0u16; 39];
    let mut pos = 0usize;

    let emit_byte = |b: u8, buf: &mut [u16; 39], p: &mut usize| {
        buf[*p] = HEX[(b >> 4) as usize] as u16;
        buf[*p + 1] = HEX[(b & 0x0F) as usize] as u16;
        *p += 2;
    };

    out[pos] = b'{' as u16;
    pos += 1;

    emit_byte((g.data1 >> 24) as u8, &mut out, &mut pos);
    emit_byte((g.data1 >> 16) as u8, &mut out, &mut pos);
    emit_byte((g.data1 >> 8) as u8, &mut out, &mut pos);
    emit_byte(g.data1 as u8, &mut out, &mut pos);
    out[pos] = b'-' as u16;
    pos += 1;

    emit_byte((g.data2 >> 8) as u8, &mut out, &mut pos);
    emit_byte(g.data2 as u8, &mut out, &mut pos);
    out[pos] = b'-' as u16;
    pos += 1;

    emit_byte((g.data3 >> 8) as u8, &mut out, &mut pos);
    emit_byte(g.data3 as u8, &mut out, &mut pos);
    out[pos] = b'-' as u16;
    pos += 1;

    emit_byte(g.data4[0], &mut out, &mut pos);
    emit_byte(g.data4[1], &mut out, &mut pos);
    out[pos] = b'-' as u16;
    pos += 1;

    for i in 2..8 {
        emit_byte(g.data4[i], &mut out, &mut pos);
    }

    out[pos] = b'}' as u16;
    pos += 1;
    out[pos] = 0;

    memcpy(lpsz as *mut c_void, out.as_ptr() as *const c_void, 39 * 2);
    39
}
}

// ===========================================================================
// OLEAUT32.dll — BSTR (SysAllocString*, SysFreeString, SysStringLen) y VARIANT
// Layout real de BSTR en Windows x64:
//   [u32 byte_length (4 bytes antes del puntero)] [u16 chars...] [u16 0x0000]
// El puntero devuelto al caller apunta directamente al primer `u16`.
// ===========================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SysAllocString(psz: *const u16) -> *mut u16 {
    cole_sys::log::cole_trace_api("SysAllocString");
    if psz.is_null() {
        return ptr::null_mut();
    }
    let mut len = 0usize;
    while *psz.add(len) != 0 {
        len += 1;
    }
    SysAllocStringLen(psz, len as u32)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SysAllocStringLen(str_in: *const u16, ui: u32) -> *mut u16 {
    cole_sys::log::cole_trace_api("SysAllocStringLen");
    let byte_len = (ui as usize).saturating_mul(2);
    // 4 bytes de prefijo de longitud + byte_len + 2 bytes de NUL UTF-16
    let total = 4 + byte_len + 2;
    let raw = malloc(total) as *mut u8;
    if raw.is_null() {
        return ptr::null_mut();
    }
    *(raw as *mut u32) = byte_len as u32;
    let payload = raw.add(4) as *mut u16;
    if !str_in.is_null() && byte_len > 0 {
        memcpy(payload as *mut c_void, str_in as *const c_void, byte_len);
    } else if byte_len > 0 {
        memset(payload as *mut c_void, 0, byte_len);
    }
    *payload.add(ui as usize) = 0;
    payload
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SysAllocStringByteLen(psz: *const u8, len: u32) -> *mut u16 {
    cole_sys::log::cole_trace_api("SysAllocStringByteLen");
    let byte_len = len as usize;
    let total = 4 + byte_len + 2;
    let raw = malloc(total) as *mut u8;
    if raw.is_null() {
        return ptr::null_mut();
    }
    *(raw as *mut u32) = len;
    let payload = raw.add(4);
    if !psz.is_null() && byte_len > 0 {
        memcpy(payload as *mut c_void, psz as *const c_void, byte_len);
    } else if byte_len > 0 {
        memset(payload as *mut c_void, 0, byte_len);
    }
    *payload.add(byte_len) = 0;
    *payload.add(byte_len + 1) = 0;
    payload as *mut u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SysFreeString(bstr_string: *mut u16) {
    cole_sys::log::cole_trace_api("SysFreeString");
    if !bstr_string.is_null() {
        let raw = (bstr_string as *mut u8).sub(4);
        free(raw as *mut c_void);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SysStringLen(pbstr: *const u16) -> u32 {
    cole_sys::log::cole_trace_api("SysStringLen");
    if pbstr.is_null() {
        return 0;
    }
    let byte_len = *((pbstr as *const u8).sub(4) as *const u32);
    byte_len / 2
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SysStringByteLen(pbstr: *const u16) -> u32 {
    cole_sys::log::cole_trace_api("SysStringByteLen");
    if pbstr.is_null() {
        return 0;
    }
    *((pbstr as *const u8).sub(4) as *const u32)
}
}

// Constantes VARTYPE
const VT_EMPTY: u16 = 0;
const VT_NULL: u16 = 1;
const VT_I2: u16 = 2;
const VT_I4: u16 = 3;
const VT_R4: u16 = 4;
const VT_R8: u16 = 5;
const VT_BSTR: u16 = 8;
const VT_DISPATCH: u16 = 9;
const VT_BOOL: u16 = 11;
const VT_UNKNOWN: u16 = 13;
const VT_I1: u16 = 16;
const VT_UI1: u16 = 17;
const VT_UI2: u16 = 18;
const VT_UI4: u16 = 19;
const VT_I8: u16 = 20;
const VT_UI8: u16 = 21;
const VT_INT: u16 = 22;
const VT_UINT: u16 = 23;
const VT_LPSTR: u16 = 30;
const VT_LPWSTR: u16 = 31;

/// Layout de `VARIANT` / `PROPVARIANT` en x64 (24 bytes):
/// offset 0: `vt: u16`, `wReserved1: u16`, `wReserved2: u16`, `wReserved3: u16`
/// offset 8: unión de 16 bytes (`llVal`, `bstrVal`, `punkVal`, etc.)
#[repr(C)]
#[derive(Copy, Clone)]
pub struct VariantX64 {
    pub vt: u16,
    pub w_reserved1: u16,
    pub w_reserved2: u16,
    pub w_reserved3: u16,
    pub data0: u64,
    pub data1: u64,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VariantInit(pvarg: *mut VariantX64) {
    cole_sys::log::cole_trace_api("VariantInit");
    if !pvarg.is_null() {
        memset(pvarg as *mut c_void, 0, core::mem::size_of::<VariantX64>());
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VariantClear(pvarg: *mut VariantX64) -> i32 {
    cole_sys::log::cole_trace_api("VariantClear");
    if pvarg.is_null() {
        return E_INVALIDARG;
    }
    let vt = (*pvarg).vt;
    if vt == VT_BSTR {
        let bstr = (*pvarg).data0 as *mut u16;
        if !bstr.is_null() {
            SysFreeString(bstr);
        }
    } else if vt == VT_UNKNOWN || vt == VT_DISPATCH {
        let punk = (*pvarg).data0 as *mut *const DummyComVtbl;
        if !punk.is_null() {
            let vtbl = *punk;
            if !vtbl.is_null() {
                ((*vtbl).release)(punk as *mut c_void);
            }
        }
    }
    memset(pvarg as *mut c_void, 0, core::mem::size_of::<VariantX64>());
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VariantCopy(
    pvarg_dest: *mut VariantX64,
    pvarg_src: *const VariantX64,
) -> i32 {
    cole_sys::log::cole_trace_api("VariantCopy");
    if pvarg_dest.is_null() || pvarg_src.is_null() {
        return E_INVALIDARG;
    }
    if pvarg_dest as *const VariantX64 == pvarg_src {
        return S_OK;
    }
    let hr = VariantClear(pvarg_dest);
    if hr < 0 {
        return hr;
    }
    let src = *pvarg_src;
    if src.vt == VT_BSTR {
        let bstr = src.data0 as *const u16;
        let dup = if bstr.is_null() {
            ptr::null_mut()
        } else {
            SysAllocStringLen(bstr, SysStringLen(bstr))
        };
        (*pvarg_dest).vt = VT_BSTR;
        (*pvarg_dest).data0 = dup as u64;
        return S_OK;
    }
    if src.vt == VT_UNKNOWN || src.vt == VT_DISPATCH {
        let punk = src.data0 as *mut *const DummyComVtbl;
        if !punk.is_null() {
            let vtbl = *punk;
            if !vtbl.is_null() {
                ((*vtbl).add_ref)(punk as *mut c_void);
            }
        }
    }
    *pvarg_dest = src;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VariantCopyInd(
    pvar_dest: *mut VariantX64,
    pvarg_src: *const VariantX64,
) -> i32 {
    cole_sys::log::cole_trace_api("VariantCopyInd");
    VariantCopy(pvar_dest, pvarg_src)
}
}

fn variant_to_i64(v: &VariantX64) -> Option<i64> {
    match v.vt {
        VT_EMPTY | VT_NULL => Some(0),
        VT_I1 => Some((v.data0 as i8) as i64),
        VT_UI1 => Some((v.data0 as u8) as i64),
        VT_I2 => Some((v.data0 as i16) as i64),
        VT_UI2 => Some((v.data0 as u16) as i64),
        VT_I4 | VT_INT => Some((v.data0 as i32) as i64),
        VT_UI4 | VT_UINT => Some((v.data0 as u32) as i64),
        VT_I8 => Some(v.data0 as i64),
        VT_UI8 => Some(v.data0 as i64),
        VT_BOOL => Some(if (v.data0 as i16) != 0 { 1 } else { 0 }),
        VT_R4 => Some(f32::from_bits(v.data0 as u32) as i64),
        VT_R8 => Some(f64::from_bits(v.data0) as i64),
        _ => None,
    }
}

unsafe fn i64_to_bstr(mut val: i64) -> *mut u16 {
    let mut buf = [0u16; 32];
    let neg = val < 0;
    let mut u = if neg {
        (val as i128).unsigned_abs() as u64
    } else {
        val as u64
    };
    let mut tmp = [0u16; 24];
    let mut n = 0usize;
    if u == 0 {
        tmp[0] = b'0' as u16;
        n = 1;
    } else {
        while u > 0 {
            tmp[n] = (b'0' + (u % 10) as u8) as u16;
            u /= 10;
            n += 1;
        }
    }
    let mut pos = 0usize;
    if neg {
        buf[pos] = b'-' as u16;
        pos += 1;
    }
    while n > 0 {
        n -= 1;
        buf[pos] = tmp[n];
        pos += 1;
    }
    let _ = &mut val;
    SysAllocStringLen(buf.as_ptr(), pos as u32)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VariantChangeType(
    pvarg_dest: *mut VariantX64,
    pvar_src: *const VariantX64,
    _w_flags: u16,
    vt: u16,
) -> i32 {
    cole_sys::log::cole_trace_api("VariantChangeType");
    if pvarg_dest.is_null() || pvar_src.is_null() {
        return E_INVALIDARG;
    }
    let src = *pvar_src;
    if src.vt == vt {
        return VariantCopy(pvarg_dest, pvar_src);
    }
    let _ = VariantClear(pvarg_dest);

    if vt == VT_EMPTY || vt == VT_NULL {
        (*pvarg_dest).vt = vt;
        return S_OK;
    }

    if vt == VT_BSTR {
        if let Some(iv) = variant_to_i64(&src) {
            (*pvarg_dest).vt = VT_BSTR;
            (*pvarg_dest).data0 = i64_to_bstr(iv) as u64;
            return S_OK;
        }
        if src.vt == VT_LPWSTR {
            let p = src.data0 as *const u16;
            (*pvarg_dest).vt = VT_BSTR;
            (*pvarg_dest).data0 = SysAllocString(p) as u64;
            return S_OK;
        }
        return DISP_E_TYPEMISMATCH;
    }

    if let Some(iv) = variant_to_i64(&src) {
        (*pvarg_dest).vt = vt;
        match vt {
            VT_I1 => (*pvarg_dest).data0 = (iv as i8 as u8) as u64,
            VT_UI1 => (*pvarg_dest).data0 = (iv as u8) as u64,
            VT_I2 => (*pvarg_dest).data0 = (iv as i16 as u16) as u64,
            VT_UI2 => (*pvarg_dest).data0 = (iv as u16) as u64,
            VT_I4 | VT_INT => (*pvarg_dest).data0 = (iv as i32 as u32) as u64,
            VT_UI4 | VT_UINT => (*pvarg_dest).data0 = (iv as u32) as u64,
            VT_I8 | VT_UI8 => (*pvarg_dest).data0 = iv as u64,
            VT_BOOL => (*pvarg_dest).data0 = if iv != 0 { 0xFFFF } else { 0 },
            VT_R4 => (*pvarg_dest).data0 = (iv as f32).to_bits() as u64,
            VT_R8 => (*pvarg_dest).data0 = (iv as f64).to_bits(),
            _ => return DISP_E_BADVARTYPE,
        }
        return S_OK;
    }

    DISP_E_TYPEMISMATCH
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PropVariantClear(pvar: *mut VariantX64) -> i32 {
    cole_sys::log::cole_trace_api("PropVariantClear");
    if pvar.is_null() {
        return E_INVALIDARG;
    }
    let vt = (*pvar).vt;
    if vt == VT_LPSTR || vt == VT_LPWSTR {
        let p = (*pvar).data0 as *mut c_void;
        if !p.is_null() {
            CoTaskMemFree(p);
        }
        memset(pvar as *mut c_void, 0, core::mem::size_of::<VariantX64>());
        return S_OK;
    }
    if vt == 65 {
        // VT_BLOB: data0 = cbSize, data1 = pBlobData
        let p = (*pvar).data1 as *mut c_void;
        if !p.is_null() {
            CoTaskMemFree(p);
        }
        memset(pvar as *mut c_void, 0, core::mem::size_of::<VariantX64>());
        return S_OK;
    }
    VariantClear(pvar)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PropVariantCopy(
    pvar_dest: *mut VariantX64,
    pvar_src: *const VariantX64,
) -> i32 {
    cole_sys::log::cole_trace_api("PropVariantCopy");
    VariantCopy(pvar_dest, pvar_src)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoGetContextToken(p_token: *mut usize) -> i32 {
    cole_sys::log::cole_trace_api("CoGetContextToken");
    if p_token.is_null() {
        return E_INVALIDARG;
    }
    *p_token = (&raw const COLE_IOBJ_CONTEXT_OBJ) as usize;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoGetApartmentType(
    p_apt_type: *mut i32,
    p_apt_qualifier: *mut i32,
) -> i32 {
    cole_sys::log::cole_trace_api("CoGetApartmentType");
    if !p_apt_type.is_null() {
        *p_apt_type = 1; // APTTYPE_MTA
    }
    if !p_apt_qualifier.is_null() {
        *p_apt_qualifier = 0; // APTTYPEQUALIFIER_NONE
    }
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoGetObjectContext(
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("CoGetObjectContext");
    cole_ctx_qi((&raw const COLE_IOBJ_CONTEXT_OBJ) as *mut c_void, riid, ppv)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoDisconnectObject(_punk: *mut c_void, _dw_reserved: u32) -> i32 {
    cole_sys::log::cole_trace_api("CoDisconnectObject");
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SysReAllocString(pbstr: *mut *mut u16, psz: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("SysReAllocString");
    if pbstr.is_null() {
        return 0;
    }
    let new_b = SysAllocString(psz);
    if !(*pbstr).is_null() {
        SysFreeString(*pbstr);
    }
    *pbstr = new_b;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SysReAllocStringLen(
    pbstr: *mut *mut u16,
    pch: *const u16,
    cch: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("SysReAllocStringLen");
    if pbstr.is_null() {
        return 0;
    }
    let new_b = SysAllocStringLen(pch, cch);
    if !(*pbstr).is_null() {
        SysFreeString(*pbstr);
    }
    *pbstr = new_b;
    if new_b.is_null() { 0 } else { 1 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VariantChangeTypeEx(
    pvarg_dest: *mut VariantX64,
    pvar_src: *const VariantX64,
    _lcid: u32,
    w_flags: u16,
    vt: u16,
) -> i32 {
    cole_sys::log::cole_trace_api("VariantChangeTypeEx");
    VariantChangeType(pvarg_dest, pvar_src, w_flags, vt)
}
}

// ===========================================================================
// OLEAUT32.dll — SAFEARRAY (ordinales #15, #16, #17, #18, #19, #20, #21, #22, #23, #24, #25, #26, #37, #38, #40, #77, #411)
// ===========================================================================

const DISP_E_BADINDEX: i32 = -2147352565; // 0x8002000B
const FADF_HAVEVARTYPE: u16 = 0x0080;
const SAFEARRAY_PREFIX_MAGIC: u32 = 0x5341_4645; // 'SAFE'

#[repr(C)]
#[derive(Copy, Clone)]
pub struct SafeArrayBound {
    pub c_elements: u32,
    pub l_lbound: i32,
}

#[repr(C)]
pub struct SafeArray {
    pub c_dims: u16,
    pub f_features: u16,
    pub cb_elements: u32,
    pub c_locks: u32,
    pub _pad: u32,
    pub pv_data: *mut c_void,
    pub rgsabound: [SafeArrayBound; 1],
}

fn elem_size_for_vt(vt: u16) -> u32 {
    match vt & 0x0FFF {
        16 | 17 => 1,                      // VT_I1, VT_UI1
        2 | 18 | 11 => 2,                  // VT_I2, VT_UI2, VT_BOOL
        3 | 19 | 4 | 22 | 23 | 10 => 4,    // VT_I4, VT_UI4, VT_R4, VT_INT, VT_UINT, VT_ERROR
        20 | 21 | 5 | 6 | 7 | 8 | 9 | 13 => 8, // VT_I8, VT_UI8, VT_R8, VT_CY, VT_DATE, VT_BSTR, VT_DISPATCH, VT_UNKNOWN
        12 => 24,                          // VT_VARIANT (x64)
        14 => 16,                          // VT_DECIMAL
        36 => 8,                           // VT_RECORD
        _ => 8,
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayCreate(
    vt: u16,
    c_dims: u32,
    rgsabound: *const SafeArrayBound,
) -> *mut SafeArray {
    cole_sys::log::cole_trace_api("SafeArrayCreate");
    if c_dims == 0 || c_dims > 64 || rgsabound.is_null() {
        return ptr::null_mut();
    }
    let dims = c_dims as usize;
    let extra_bounds = dims.saturating_sub(1) * core::mem::size_of::<SafeArrayBound>();
    // 16 bytes de prefijo antes de SafeArray: [0..8] reservado, [8..12] magic, [12..16] vt
    let desc_bytes = 16 + core::mem::size_of::<SafeArray>() + extra_bounds;
    let raw = malloc(desc_bytes) as *mut u8;
    if raw.is_null() {
        return ptr::null_mut();
    }
    memset(raw as *mut c_void, 0, desc_bytes);
    *(raw.add(8) as *mut u32) = SAFEARRAY_PREFIX_MAGIC;
    *(raw.add(12) as *mut u32) = vt as u32;

    let psa = raw.add(16) as *mut SafeArray;
    let cb_elem = elem_size_for_vt(vt);
    (*psa).c_dims = c_dims as u16;
    (*psa).f_features = FADF_HAVEVARTYPE;
    (*psa).cb_elements = cb_elem;
    (*psa).c_locks = 0;

    let mut total_elems: usize = 1;
    let bounds_dst = (*psa).rgsabound.as_mut_ptr();
    for i in 0..dims {
        let b = *rgsabound.add(i);
        // En Windows SAFEARRAY, rgsabound[0] almacena la dimensión derecha (dims - 1 - i)
        *bounds_dst.add(dims - 1 - i) = b;
        total_elems = total_elems.saturating_mul(b.c_elements as usize);
    }

    let data_bytes = total_elems.saturating_mul(cb_elem as usize).max(16);
    let data = malloc(data_bytes);
    if data.is_null() {
        free(raw as *mut c_void);
        return ptr::null_mut();
    }
    memset(data, 0, data_bytes);
    (*psa).pv_data = data;
    psa
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayCreateVector(
    vt: u16,
    l_lbound: i32,
    c_elements: u32,
) -> *mut SafeArray {
    cole_sys::log::cole_trace_api("SafeArrayCreateVector");
    let bound = SafeArrayBound {
        c_elements,
        l_lbound,
    };
    SafeArrayCreate(vt, 1, &bound)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayDestroy(psa: *mut SafeArray) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayDestroy");
    if psa.is_null() {
        return S_OK;
    }
    if !(*psa).pv_data.is_null() {
        free((*psa).pv_data);
        (*psa).pv_data = ptr::null_mut();
    }
    let raw = (psa as *mut u8).sub(16);
    if *(raw.add(8) as *const u32) == SAFEARRAY_PREFIX_MAGIC {
        *(raw.add(8) as *mut u32) = 0;
        free(raw as *mut c_void);
    } else {
        free(psa as *mut c_void);
    }
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayDestroyData(psa: *mut SafeArray) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayDestroyData");
    if psa.is_null() {
        return E_INVALIDARG;
    }
    if !(*psa).pv_data.is_null() {
        free((*psa).pv_data);
        (*psa).pv_data = ptr::null_mut();
    }
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayDestroyDescriptor(psa: *mut SafeArray) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayDestroyDescriptor");
    if psa.is_null() {
        return E_INVALIDARG;
    }
    let raw = (psa as *mut u8).sub(16);
    if *(raw.add(8) as *const u32) == SAFEARRAY_PREFIX_MAGIC {
        *(raw.add(8) as *mut u32) = 0;
        free(raw as *mut c_void);
    } else {
        free(psa as *mut c_void);
    }
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayGetDim(psa: *const SafeArray) -> u32 {
    cole_sys::log::cole_trace_api("SafeArrayGetDim");
    if psa.is_null() {
        return 0;
    }
    (*psa).c_dims as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayGetElemsize(psa: *const SafeArray) -> u32 {
    cole_sys::log::cole_trace_api("SafeArrayGetElemsize");
    if psa.is_null() {
        return 0;
    }
    (*psa).cb_elements
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayGetLBound(
    psa: *const SafeArray,
    n_dim: u32,
    pl_lbound: *mut i32,
) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayGetLBound");
    if psa.is_null() || pl_lbound.is_null() {
        return E_INVALIDARG;
    }
    let dims = (*psa).c_dims as u32;
    if n_dim == 0 || n_dim > dims {
        return DISP_E_BADINDEX;
    }
    let idx = (dims - n_dim) as usize;
    let b = *(*psa).rgsabound.as_ptr().add(idx);
    *pl_lbound = b.l_lbound;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayGetUBound(
    psa: *const SafeArray,
    n_dim: u32,
    pl_ubound: *mut i32,
) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayGetUBound");
    if psa.is_null() || pl_ubound.is_null() {
        return E_INVALIDARG;
    }
    let dims = (*psa).c_dims as u32;
    if n_dim == 0 || n_dim > dims {
        return DISP_E_BADINDEX;
    }
    let idx = (dims - n_dim) as usize;
    let b = *(*psa).rgsabound.as_ptr().add(idx);
    *pl_ubound = b.l_lbound.wrapping_add(b.c_elements as i32).wrapping_sub(1);
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayLock(psa: *mut SafeArray) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayLock");
    if psa.is_null() {
        return E_INVALIDARG;
    }
    (*psa).c_locks = (*psa).c_locks.saturating_add(1);
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayUnlock(psa: *mut SafeArray) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayUnlock");
    if psa.is_null() {
        return E_INVALIDARG;
    }
    if (*psa).c_locks > 0 {
        (*psa).c_locks -= 1;
    }
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayAccessData(
    psa: *mut SafeArray,
    ppv_data: *mut *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayAccessData");
    if psa.is_null() || ppv_data.is_null() {
        return E_INVALIDARG;
    }
    (*psa).c_locks = (*psa).c_locks.saturating_add(1);
    *ppv_data = (*psa).pv_data;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayUnaccessData(psa: *mut SafeArray) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayUnaccessData");
    SafeArrayUnlock(psa)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayGetVartype(
    psa: *const SafeArray,
    pvt: *mut u16,
) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayGetVartype");
    if psa.is_null() || pvt.is_null() {
        return E_INVALIDARG;
    }
    let raw = (psa as *const u8).sub(16);
    if *(raw.add(8) as *const u32) == SAFEARRAY_PREFIX_MAGIC {
        *pvt = (*(raw.add(12) as *const u32)) as u16;
        return S_OK;
    }
    *pvt = match (*psa).cb_elements {
        1 => VT_UI1,
        2 => VT_I2,
        4 => VT_I4,
        24 => 12, // VT_VARIANT
        _ => VT_I8,
    };
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayPtrOfIndex(
    psa: *mut SafeArray,
    rg_indices: *const i32,
    ppv_data: *mut *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayPtrOfIndex");
    if psa.is_null() || rg_indices.is_null() || ppv_data.is_null() || (*psa).pv_data.is_null() {
        return E_INVALIDARG;
    }
    let dims = (*psa).c_dims as usize;
    if dims == 0 {
        return E_INVALIDARG;
    }
    let bounds = (*psa).rgsabound.as_ptr();
    let mut flat_idx: usize = 0;
    let mut stride: usize = 1;
    // En COM SAFEARRAY, rgsabound[0] corresponde a la ultima dimension;
    // rg_indices[0] es la dimension mas a la izquierda (column-major).
    for d in 0..dims {
        let b = *bounds.add(dims - 1 - d);
        let rel = *rg_indices.add(d) - b.l_lbound;
        if rel < 0 || (rel as u32) >= b.c_elements {
            return -2147352565i32; // DISP_E_BADINDEX (0x8002000B)
        }
        flat_idx = flat_idx.saturating_add((rel as usize).saturating_mul(stride));
        stride = stride.saturating_mul(b.c_elements as usize);
    }
    let cb = (*psa).cb_elements as usize;
    *ppv_data = ((*psa).pv_data as *mut u8).add(flat_idx.saturating_mul(cb)) as *mut c_void;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayGetElement(
    psa: *const SafeArray,
    rg_indices: *const i32,
    pv: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayGetElement");
    if psa.is_null() || rg_indices.is_null() || pv.is_null() || (*psa).pv_data.is_null() {
        return E_INVALIDARG;
    }
    let idx = (*rg_indices - (*(*psa).rgsabound.as_ptr()).l_lbound).max(0) as usize;
    let cb = (*psa).cb_elements as usize;
    let src = ((*psa).pv_data as *const u8).add(idx * cb);
    memcpy(pv, src as *const c_void, cb);
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayPutElement(
    psa: *mut SafeArray,
    rg_indices: *const i32,
    pv: *const c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayPutElement");
    if psa.is_null() || rg_indices.is_null() || pv.is_null() || (*psa).pv_data.is_null() {
        return E_INVALIDARG;
    }
    let idx = (*rg_indices - (*(*psa).rgsabound.as_ptr()).l_lbound).max(0) as usize;
    let cb = (*psa).cb_elements as usize;
    let dst = ((*psa).pv_data as *mut u8).add(idx * cb);
    memcpy(dst as *mut c_void, pv, cb);
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayCopy(
    psa: *const SafeArray,
    ppsa_out: *mut *mut SafeArray,
) -> i32 {
    cole_sys::log::cole_trace_api("SafeArrayCopy");
    if ppsa_out.is_null() {
        return E_INVALIDARG;
    }
    *ppsa_out = ptr::null_mut();
    if psa.is_null() {
        return S_OK;
    }
    let mut vt = VT_UI1;
    let _ = SafeArrayGetVartype(psa, &mut vt);
    let dims = (*psa).c_dims as usize;
    let mut bounds = [SafeArrayBound { c_elements: 0, l_lbound: 0 }; 64];
    let mut total_elems = 1usize;
    for i in 0..dims.min(64) {
        let b = *(*psa).rgsabound.as_ptr().add(dims - 1 - i);
        bounds[i] = b;
        total_elems = total_elems.saturating_mul(b.c_elements as usize);
    }
    let dup = SafeArrayCreate(vt, dims as u32, bounds.as_ptr());
    if dup.is_null() {
        return E_OUTOFMEMORY;
    }
    let bytes = total_elems.saturating_mul((*psa).cb_elements as usize);
    if bytes > 0 && !(*psa).pv_data.is_null() && !(*dup).pv_data.is_null() {
        memcpy((*dup).pv_data, (*psa).pv_data, bytes);
    }
    *ppsa_out = dup;
    S_OK
}
}

// ---------------------------------------------------------------------------
// CoMarshalInterThreadInterfaceInStream / CoGetInterfaceAndReleaseStream
// ---------------------------------------------------------------------------

#[repr(C)]
struct ComMarshalStream {
    vtbl: *const DummyComVtbl,
    ref_count: AtomicI32,
    punk: *mut c_void,
}

cole_sys::cole_winapi! {
unsafe fn mstream_qi(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_ISTREAM) {
        *ppv = this;
        let s = this as *mut ComMarshalStream;
        (*s).ref_count.fetch_add(1, Ordering::Relaxed);
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn mstream_addref(this: *mut c_void) -> u32 {
    let s = this as *mut ComMarshalStream;
    ((*s).ref_count.fetch_add(1, Ordering::Relaxed) + 1) as u32
}
}

cole_sys::cole_winapi! {
unsafe fn mstream_release(this: *mut c_void) -> u32 {
    if this.is_null() {
        return 0;
    }
    let s = this as *mut ComMarshalStream;
    let prev = (*s).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev <= 1 {
        free(this);
        return 0;
    }
    (prev - 1) as u32
}
}

static MSTREAM_VTBL: DummyComVtbl = DummyComVtbl {
    query_interface: mstream_qi,
    add_ref: mstream_addref,
    release: mstream_release,
};

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoMarshalInterThreadInterfaceInStream(
    _riid: *const Guid,
    p_unk: *mut c_void,
    pp_stm: *mut *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("CoMarshalInterThreadInterfaceInStream");
    if pp_stm.is_null() {
        return E_INVALIDARG;
    }
    *pp_stm = ptr::null_mut();
    if p_unk.is_null() {
        return E_INVALIDARG;
    }
    // Call IUnknown::AddRef (vtable slot 1) on p_unk if valid
    let vtbl_ptr = *(p_unk as *const *const usize);
    if !vtbl_ptr.is_null() {
        let addref_fn: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32) =
            core::mem::transmute(*vtbl_ptr.add(1));
        let _ = addref_fn(p_unk);
    }
    let stm = malloc(core::mem::size_of::<ComMarshalStream>()) as *mut ComMarshalStream;
    if stm.is_null() {
        return E_OUTOFMEMORY;
    }
    ptr::write(
        stm,
        ComMarshalStream {
            vtbl: &raw const MSTREAM_VTBL,
            ref_count: AtomicI32::new(1),
            punk: p_unk,
        },
    );
    *pp_stm = stm as *mut c_void;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoGetInterfaceAndReleaseStream(
    p_stm: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("CoGetInterfaceAndReleaseStream");
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = ptr::null_mut();
    if p_stm.is_null() {
        return E_INVALIDARG;
    }
    let stm = p_stm as *mut ComMarshalStream;
    let punk = (*stm).punk;
    (*stm).punk = ptr::null_mut();
    let _ = mstream_release(stm as *mut c_void);
    if punk.is_null() {
        return E_INVALIDARG;
    }
    if !riid.is_null() {
        let vtbl_ptr = *(punk as *const *const usize);
        if !vtbl_ptr.is_null() {
            let qi_fn: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32) =
                core::mem::transmute(*vtbl_ptr);
            let hr = qi_fn(punk, riid, ppv);
            let rel_fn: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32) =
                core::mem::transmute(*vtbl_ptr.add(2));
            let _ = rel_fn(punk);
            if hr >= 0 && !(*ppv).is_null() {
                return hr;
            }
        }
    }
    *ppv = punk;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetErrorInfo(
    _dw_reserved: u32,
    pperrinfo: *mut *mut c_void,
) -> i32 {
    if !pperrinfo.is_null() {
        *pperrinfo = ptr::null_mut();
    }
    S_FALSE
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetErrorInfo(
    _dw_reserved: u32,
    _perrinfo: *mut c_void,
) -> i32 {
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateErrorInfo(
    pperrinfo: *mut *mut c_void,
) -> i32 {
    if !pperrinfo.is_null() {
        *pperrinfo = ptr::null_mut();
    }
    E_NOTIMPL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ProgIDFromCLSID(
    _clsid: *const Guid,
    lplpsz_prog_id: *mut *mut u16,
) -> i32 {
    if !lplpsz_prog_id.is_null() {
        *lplpsz_prog_id = ptr::null_mut();
    }
    REGDB_E_CLASSNOTREG
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CLSIDFromProgID(
    _lpsz_prog_id: *const u16,
    lpclsid: *mut Guid,
) -> i32 {
    if !lpclsid.is_null() {
        *lpclsid = core::mem::zeroed();
    }
    REGDB_E_CLASSNOTREG
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CLSIDFromProgIDEx(
    lpsz_prog_id: *const u16,
    lpclsid: *mut Guid,
) -> i32 {
    CLSIDFromProgID(lpsz_prog_id, lpclsid)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn StringFromCLSID(
    rclsid: *const Guid,
    lplpsz: *mut *mut u16,
) -> i32 {
    if lplpsz.is_null() {
        return E_INVALIDARG;
    }
    let buf = CoTaskMemAlloc(80) as *mut u16;
    if buf.is_null() {
        *lplpsz = ptr::null_mut();
        return E_OUTOFMEMORY;
    }
    let _ = StringFromGUID2(rclsid, buf, 40);
    *lplpsz = buf;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CLSIDFromString(
    _lpsz: *const u16,
    pclsid: *mut Guid,
) -> i32 {
    if !pclsid.is_null() {
        *pclsid = core::mem::zeroed();
    }
    S_OK
}
}
