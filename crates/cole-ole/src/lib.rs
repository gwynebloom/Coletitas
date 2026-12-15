//! `libcole-ole.so` — Subsistemas COM, OLE32, OLEAUT32 (`BSTR`, `VARIANT`, `SAFEARRAY`), WinRT (`HSTRING`), Shell32, Shlwapi y Propsys 100% `no_std`.
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

#[path = "winrt/mod.rs"]
pub mod cole_winrt;

use cole_sys::vtable::{ColeHostVtable, register_host_vtable};

#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ole_resolve_symbol(name: *const u8, len: usize) -> usize {
    if name.is_null() || len == 0 {
        return 0;
    }
    let sym = core::slice::from_raw_parts(name, len);
    match sym {
        b"RoInitialize" => return fn_addr(crate::cole_winrt::RoInitialize as *const ()),
        b"RoUninitialize" => return fn_addr(crate::cole_winrt::RoUninitialize as *const ()),
        b"RoGetActivationFactory" => return fn_addr(crate::cole_winrt::RoGetActivationFactory as *const ()),
        b"RoActivateInstance" => return fn_addr(crate::cole_winrt::RoActivateInstance as *const ()),
        b"RoGetAgileReference" => return fn_addr(crate::cole_winrt::RoGetAgileReference as *const ()),
        b"RoGetApartmentIdentifier" => return fn_addr(crate::cole_winrt::RoGetApartmentIdentifier as *const ()),
        b"WindowsCreateString" => return fn_addr(crate::cole_winrt::WindowsCreateString as *const ()),
        b"WindowsCreateStringReference" => return fn_addr(crate::cole_winrt::WindowsCreateStringReference as *const ()),
        b"WindowsDeleteString" => return fn_addr(crate::cole_winrt::WindowsDeleteString as *const ()),
        b"WindowsDuplicateString" => return fn_addr(crate::cole_winrt::WindowsDuplicateString as *const ()),
        b"WindowsGetStringRawBuffer" => return fn_addr(crate::cole_winrt::WindowsGetStringRawBuffer as *const ()),
        b"WindowsCompareStringOrdinal" => return fn_addr(crate::cole_winrt::WindowsCompareStringOrdinal as *const ()),
        b"WindowsIsStringEmpty" => return fn_addr(crate::cole_winrt::WindowsIsStringEmpty as *const ()),
        b"WindowsStringHasEmbeddedNull" => return fn_addr(crate::cole_winrt::WindowsStringHasEmbeddedNull as *const ()),
        b"WindowsGetStringLen" => return fn_addr(crate::cole_winrt::WindowsGetStringLen as *const ()),
        b"CoInitialize" => return fn_addr(crate::cole_winrt::CoInitialize as *const ()),
        b"CoInitializeEx" => return fn_addr(crate::cole_winrt::CoInitializeEx as *const ()),
        b"CoUninitialize" => return fn_addr(crate::cole_winrt::CoUninitialize as *const ()),
        b"CoInitializeSecurity" => return fn_addr(crate::cole_winrt::CoInitializeSecurity as *const ()),
        b"CoSetProxyBlanket" => return fn_addr(crate::cole_winrt::CoSetProxyBlanket as *const ()),
        b"CoCreateFreeThreadedMarshaler" => return fn_addr(crate::cole_winrt::CoCreateFreeThreadedMarshaler as *const ()),
        b"CoCreateInstance" => return fn_addr(crate::cole_winrt::CoCreateInstance as *const ()),
        b"CoCreateInstanceEx" => return fn_addr(crate::cole_winrt::CoCreateInstanceEx as *const ()),
        b"CoTaskMemAlloc" => return fn_addr(crate::cole_winrt::CoTaskMemAlloc as *const ()),
        b"CreateStreamOnHGlobal" => return fn_addr(CreateStreamOnHGlobal as *const ()),
        b"GetHGlobalFromStream" => return fn_addr(GetHGlobalFromStream as *const ()),
        b"CoTaskMemRealloc" => return fn_addr(crate::cole_winrt::CoTaskMemRealloc as *const ()),
        b"CoTaskMemFree" => return fn_addr(crate::cole_winrt::CoTaskMemFree as *const ()),
        b"CoCreateGuid" => return fn_addr(crate::cole_winrt::CoCreateGuid as *const ()),
        b"StringFromGUID2" => return fn_addr(crate::cole_winrt::StringFromGUID2 as *const ()),
        b"PropVariantClear" => return fn_addr(crate::cole_winrt::PropVariantClear as *const ()),
        b"PropVariantCopy" => return fn_addr(crate::cole_winrt::PropVariantCopy as *const ()),
        b"CoGetContextToken" => return fn_addr(crate::cole_winrt::CoGetContextToken as *const ()),
        b"CoGetApartmentType" => return fn_addr(crate::cole_winrt::CoGetApartmentType as *const ()),
        b"CoGetObjectContext" => return fn_addr(crate::cole_winrt::CoGetObjectContext as *const ()),
        b"CoDisconnectObject" => return fn_addr(crate::cole_winrt::CoDisconnectObject as *const ()),
        b"SysAllocString" => return fn_addr(crate::cole_winrt::SysAllocString as *const ()),
        b"SysReAllocString" => return fn_addr(crate::cole_winrt::SysReAllocString as *const ()),
        b"SysAllocStringLen" => return fn_addr(crate::cole_winrt::SysAllocStringLen as *const ()),
        b"SysReAllocStringLen" => return fn_addr(crate::cole_winrt::SysReAllocStringLen as *const ()),
        b"SysAllocStringByteLen" => return fn_addr(crate::cole_winrt::SysAllocStringByteLen as *const ()),
        b"SysFreeString" => return fn_addr(crate::cole_winrt::SysFreeString as *const ()),
        b"SysStringLen" => return fn_addr(crate::cole_winrt::SysStringLen as *const ()),
        b"SysStringByteLen" => return fn_addr(crate::cole_winrt::SysStringByteLen as *const ()),
        b"VariantInit" => return fn_addr(crate::cole_winrt::VariantInit as *const ()),
        b"VariantClear" => return fn_addr(crate::cole_winrt::VariantClear as *const ()),
        b"VariantCopy" => return fn_addr(crate::cole_winrt::VariantCopy as *const ()),
        b"VariantCopyInd" => return fn_addr(crate::cole_winrt::VariantCopyInd as *const ()),
        b"VariantChangeType" => return fn_addr(crate::cole_winrt::VariantChangeType as *const ()),
        b"VariantChangeTypeEx" => return fn_addr(crate::cole_winrt::VariantChangeTypeEx as *const ()),
        b"SafeArrayCreate" => return fn_addr(crate::cole_winrt::SafeArrayCreate as *const ()),
        b"SafeArrayCreateVector" => return fn_addr(crate::cole_winrt::SafeArrayCreateVector as *const ()),
        b"SafeArrayDestroy" => return fn_addr(crate::cole_winrt::SafeArrayDestroy as *const ()),
        b"SafeArrayDestroyData" => return fn_addr(crate::cole_winrt::SafeArrayDestroyData as *const ()),
        b"SafeArrayDestroyDescriptor" => return fn_addr(crate::cole_winrt::SafeArrayDestroyDescriptor as *const ()),
        b"SafeArrayGetDim" => return fn_addr(crate::cole_winrt::SafeArrayGetDim as *const ()),
        b"SafeArrayGetElemsize" => return fn_addr(crate::cole_winrt::SafeArrayGetElemsize as *const ()),
        b"SafeArrayGetLBound" => return fn_addr(crate::cole_winrt::SafeArrayGetLBound as *const ()),
        b"SafeArrayGetUBound" => return fn_addr(crate::cole_winrt::SafeArrayGetUBound as *const ()),
        b"SafeArrayLock" => return fn_addr(crate::cole_winrt::SafeArrayLock as *const ()),
        b"SafeArrayUnlock" => return fn_addr(crate::cole_winrt::SafeArrayUnlock as *const ()),
        b"SafeArrayAccessData" => return fn_addr(crate::cole_winrt::SafeArrayAccessData as *const ()),
        b"SafeArrayUnaccessData" => return fn_addr(crate::cole_winrt::SafeArrayUnaccessData as *const ()),
        b"SafeArrayGetVartype" => return fn_addr(crate::cole_winrt::SafeArrayGetVartype as *const ()),
        b"SafeArrayGetElement" => return fn_addr(crate::cole_winrt::SafeArrayGetElement as *const ()),
        b"SafeArrayPtrOfIndex" => return fn_addr(crate::cole_winrt::SafeArrayPtrOfIndex as *const ()),
        b"SafeArrayPutElement" => return fn_addr(crate::cole_winrt::SafeArrayPutElement as *const ()),
        b"SafeArrayCopy" => return fn_addr(crate::cole_winrt::SafeArrayCopy as *const ()),
        b"CoMarshalInterThreadInterfaceInStream" => { return fn_addr(crate::cole_winrt::CoMarshalInterThreadInterfaceInStream as *const ()) }
        b"CoGetInterfaceAndReleaseStream" => { return fn_addr(crate::cole_winrt::CoGetInterfaceAndReleaseStream as *const ()) }
        b"GetErrorInfo" => return fn_addr(crate::cole_winrt::GetErrorInfo as *const ()),
        b"SetErrorInfo" => return fn_addr(crate::cole_winrt::SetErrorInfo as *const ()),
        b"CreateErrorInfo" => return fn_addr(crate::cole_winrt::CreateErrorInfo as *const ()),
        b"ProgIDFromCLSID" => return fn_addr(crate::cole_winrt::ProgIDFromCLSID as *const ()),
        b"CLSIDFromProgID" => return fn_addr(crate::cole_winrt::CLSIDFromProgID as *const ()),
        b"CLSIDFromProgIDEx" => return fn_addr(crate::cole_winrt::CLSIDFromProgIDEx as *const ()),
        b"StringFromCLSID" => return fn_addr(crate::cole_winrt::StringFromCLSID as *const ()),
        b"CLSIDFromString" => return fn_addr(crate::cole_winrt::CLSIDFromString as *const ()),
        b"CoGetClassObject" => return fn_addr(CoGetClassObject as *const ()),
        b"CoGetMarshalSizeMax" => return fn_addr(CoGetMarshalSizeMax as *const ()),
        b"CoMarshalInterface" => return fn_addr(CoMarshalInterface as *const ()),
        b"CoUnmarshalInterface" => return fn_addr(CoUnmarshalInterface as *const ()),
        b"CoReleaseMarshalData" => return fn_addr(CoReleaseMarshalData as *const ()),
        b"CoRegisterInitializeSpy" => return fn_addr(CoRegisterInitializeSpy as *const ()),
        b"CoRevokeInitializeSpy" => return fn_addr(CoRevokeInitializeSpy as *const ()),
        b"CoWaitForMultipleHandles" => return fn_addr(CoWaitForMultipleHandles as *const ()),
        b"SafeArrayAllocDescriptorEx" => return fn_addr(SafeArrayAllocDescriptorEx as *const ()),
        b"SafeArrayAllocDescriptor" => return fn_addr(SafeArrayAllocDescriptor as *const ()),
        b"SafeArrayAllocData" => return fn_addr(SafeArrayAllocData as *const ()),
        b"SafeArraySetRecordInfo" => return fn_addr(SafeArraySetRecordInfo as *const ()),
        b"LoadRegTypeLib" => return fn_addr(LoadRegTypeLib as *const ()),
        b"QueryPathOfRegTypeLib" => return fn_addr(QueryPathOfRegTypeLib as *const ()),
        b"LoadTypeLibEx" => return fn_addr(LoadTypeLibEx as *const ()),
        b"VarCyFromDec" => return fn_addr(VarCyFromDec as *const ()),
        b"GetRecordInfoFromTypeInfo" => return fn_addr(GetRecordInfoFromTypeInfo as *const ()),
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_ole_resolve_ordinal(ordinal: u16) -> usize {
    let name: &[u8] = match ordinal {
        2 => b"SysAllocString",
        3 => b"SysReAllocString",
        4 => b"SysAllocStringLen",
        5 => b"SysReAllocStringLen",
        6 => b"SysFreeString",
        7 => b"SysStringLen",
        8 => b"VariantInit",
        9 => b"VariantClear",
        10 => b"VariantCopy",
        11 => b"VariantCopyInd",
        12 => b"VariantChangeType",
        15 => b"SafeArrayCreate",
        16 => b"SafeArrayDestroy",
        17 => b"SafeArrayGetDim",
        18 => b"SafeArrayGetElemsize",
        19 => b"SafeArrayGetUBound",
        20 => b"SafeArrayGetLBound",
        21 => b"SafeArrayLock",
        22 => b"SafeArrayUnlock",
        23 => b"SafeArrayAccessData",
        24 => b"SafeArrayUnaccessData",
        25 => b"SafeArrayGetElement",
        26 => b"SafeArrayPutElement",
        27 => b"SafeArrayCopy",
        36 => b"SafeArrayAllocDescriptor",
        37 => b"SafeArrayAllocData",
        38 => b"SafeArrayDestroyDescriptor",
        39 => b"SafeArrayDestroyData",
        41 => b"SafeArrayAllocDescriptorEx",
        44 => b"SafeArraySetRecordInfo",
        77 => b"SafeArrayGetVartype",
        147 => b"VariantChangeTypeEx",
        148 => b"SafeArrayPtrOfIndex",
        149 => b"SysStringByteLen",
        150 => b"SysAllocStringByteLen",
        162 => b"LoadRegTypeLib",
        164 => b"QueryPathOfRegTypeLib",
        183 => b"LoadTypeLibEx",
        200 => b"GetErrorInfo",
        201 => b"SetErrorInfo",
        202 => b"CreateErrorInfo",
        228 => b"VarCyFromDec",
        323 => b"GetRecordInfoFromTypeInfo",
        411 => b"SafeArrayCreateVector",
        _ => return 0,
    };
    cole_ole_resolve_symbol(name.as_ptr(), name.len())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

// ============================================================================
// OLE32 CreateStreamOnHGlobal / GetHGlobalFromStream (IStream COM real)
// ============================================================================

#[repr(C)]
struct ColeIStreamVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *const core::ffi::c_void, *mut *mut core::ffi::c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void) -> u32),
    read: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *mut core::ffi::c_void, u32, *mut u32) -> i32),
    write: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *const core::ffi::c_void, u32, *mut u32) -> i32),
    seek: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, i64, u32, *mut u64) -> i32),
    set_size: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, u64) -> i32),
    copy_to: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *mut core::ffi::c_void, u64, *mut u64, *mut u64) -> i32),
    commit: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, u32) -> i32),
    revert: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void) -> i32),
    lock_region: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, u64, u64, u32) -> i32),
    unlock_region: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, u64, u64, u32) -> i32),
    stat: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *mut core::ffi::c_void, u32) -> i32),
    clone: cole_sys::cole_winapi_ty!(unsafe fn(*mut core::ffi::c_void, *mut *mut core::ffi::c_void) -> i32),
}

#[repr(C)]
struct ColeHGlobalStream {
    vtbl: *const ColeIStreamVtbl,
    ref_count: core::sync::atomic::AtomicU32,
    hglobal: *mut u8,
    delete_on_release: bool,
    owned_buf: bool,
    pos: usize,
    size: usize,
    cap: usize,
}

cole_sys::cole_winapi! {
unsafe fn istream_qi(this: *mut core::ffi::c_void, _riid: *const core::ffi::c_void, ppv: *mut *mut core::ffi::c_void) -> i32 {
    if ppv.is_null() { return -2147467261; } // E_POINTER
    *ppv = this;
    istream_addref(this);
    0
}
}
cole_sys::cole_winapi! {
unsafe fn istream_addref(this: *mut core::ffi::c_void) -> u32 {
    let s = &*(this as *const ColeHGlobalStream);
    s.ref_count.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1
}
}
cole_sys::cole_winapi! {
unsafe fn istream_release(this: *mut core::ffi::c_void) -> u32 {
    let s = this as *mut ColeHGlobalStream;
    let prev = (*s).ref_count.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
    if prev <= 1 {
        if (*s).delete_on_release && (*s).owned_buf && !(*s).hglobal.is_null() {
            (cole_sys::vtable::host_vtable().free)((*s).hglobal as *mut core::ffi::c_void);
        }
        (cole_sys::vtable::host_vtable().free)(this);
        return 0;
    }
    prev - 1
}
}
cole_sys::cole_winapi! {
unsafe fn istream_read(this: *mut core::ffi::c_void, pv: *mut core::ffi::c_void, cb: u32, pcb_read: *mut u32) -> i32 {
    let s = &mut *(this as *mut ColeHGlobalStream);
    let avail = s.size.saturating_sub(s.pos);
    let n = (cb as usize).min(avail);
    if n > 0 && !pv.is_null() && !s.hglobal.is_null() {
        core::ptr::copy_nonoverlapping(s.hglobal.add(s.pos), pv as *mut u8, n);
        s.pos += n;
    }
    if !pcb_read.is_null() { *pcb_read = n as u32; }
    if n < cb as usize { 1 } else { 0 } // S_FALSE : S_OK
}
}
cole_sys::cole_winapi! {
unsafe fn istream_write(this: *mut core::ffi::c_void, pv: *const core::ffi::c_void, cb: u32, pcb_written: *mut u32) -> i32 {
    let s = &mut *(this as *mut ColeHGlobalStream);
    let need = s.pos.saturating_add(cb as usize);
    if need > s.cap {
        let new_cap = need.next_power_of_two().max(256);
        let new_buf = if s.owned_buf && !s.hglobal.is_null() {
            (cole_sys::vtable::host_vtable().realloc)(s.hglobal as *mut core::ffi::c_void, new_cap) as *mut u8
        } else {
            let b = (cole_sys::vtable::host_vtable().calloc)(1, new_cap) as *mut u8;
            if !b.is_null() && !s.hglobal.is_null() && s.size > 0 {
                core::ptr::copy_nonoverlapping(s.hglobal, b, s.size);
            }
            b
        };
        if new_buf.is_null() { return -2147024882; } // E_OUTOFMEMORY
        s.hglobal = new_buf;
        s.cap = new_cap;
        s.owned_buf = true;
    }
    if cb > 0 && !pv.is_null() {
        core::ptr::copy_nonoverlapping(pv as *const u8, s.hglobal.add(s.pos), cb as usize);
        s.pos += cb as usize;
        if s.pos > s.size { s.size = s.pos; }
    }
    if !pcb_written.is_null() { *pcb_written = cb; }
    0
}
}
cole_sys::cole_winapi! {
unsafe fn istream_seek(this: *mut core::ffi::c_void, dlib_move: i64, origin: u32, plib_new_pos: *mut u64) -> i32 {
    let s = &mut *(this as *mut ColeHGlobalStream);
    let base: i64 = match origin {
        0 => 0,             // STREAM_SEEK_SET
        1 => s.pos as i64,  // STREAM_SEEK_CUR
        2 => s.size as i64, // STREAM_SEEK_END
        _ => return -2147287039, // STG_E_INVALIDFUNCTION
    };
    let np = (base + dlib_move).max(0) as usize;
    s.pos = np;
    if !plib_new_pos.is_null() { *plib_new_pos = np as u64; }
    0
}
}
cole_sys::cole_winapi! {
unsafe fn istream_set_size(this: *mut core::ffi::c_void, new_size: u64) -> i32 {
    let s = &mut *(this as *mut ColeHGlobalStream);
    let ns = new_size as usize;
    if ns > s.cap {
        let new_cap = ns.next_power_of_two().max(256);
        let new_buf = (cole_sys::vtable::host_vtable().calloc)(1, new_cap) as *mut u8;
        if new_buf.is_null() { return -2147024882; }
        if !s.hglobal.is_null() && s.size > 0 {
            core::ptr::copy_nonoverlapping(s.hglobal, new_buf, s.size);
        }
        if s.owned_buf && !s.hglobal.is_null() {
            (cole_sys::vtable::host_vtable().free)(s.hglobal as *mut core::ffi::c_void);
        }
        s.hglobal = new_buf;
        s.cap = new_cap;
        s.owned_buf = true;
    }
    s.size = ns;
    0
}
}
cole_sys::cole_winapi! {
unsafe fn istream_copy_to(
    _this: *mut core::ffi::c_void, _pstm: *mut core::ffi::c_void, _cb: u64,
    pcb_read: *mut u64, pcb_written: *mut u64,
) -> i32 {
    if !pcb_read.is_null() { *pcb_read = 0; }
    if !pcb_written.is_null() { *pcb_written = 0; }
    0
}
}
cole_sys::cole_winapi! { unsafe fn istream_commit(_this: *mut core::ffi::c_void, _flags: u32) -> i32 { 0 } }
cole_sys::cole_winapi! { unsafe fn istream_revert(_this: *mut core::ffi::c_void) -> i32 { 0 } }
cole_sys::cole_winapi! { unsafe fn istream_lock(_this: *mut core::ffi::c_void, _o: u64, _c: u64, _t: u32) -> i32 { 0 } }
cole_sys::cole_winapi! { unsafe fn istream_unlock(_this: *mut core::ffi::c_void, _o: u64, _c: u64, _t: u32) -> i32 { 0 } }
cole_sys::cole_winapi! {
unsafe fn istream_stat(this: *mut core::ffi::c_void, pstat: *mut core::ffi::c_void, _flags: u32) -> i32 {
    if pstat.is_null() { return -2147467261; }
    let s = &*(this as *const ColeHGlobalStream);
    // STATSTG: pwcsName(ptr), type(u32), cbSize(u64) ...
    core::ptr::write_bytes(pstat as *mut u8, 0, 80);
    let type_off = core::mem::size_of::<usize>();
    let size_off = if core::mem::size_of::<usize>() == 8 { 16 } else { 8 };
    *((pstat as *mut u8).add(type_off) as *mut u32) = 2; // STGTY_STREAM
    *((pstat as *mut u8).add(size_off) as *mut u64) = s.size as u64;
    0
}
}
cole_sys::cole_winapi! {
unsafe fn istream_clone(this: *mut core::ffi::c_void, ppstm: *mut *mut core::ffi::c_void) -> i32 {
    if ppstm.is_null() { return -2147467261; }
    let s = &*(this as *const ColeHGlobalStream);
    CreateStreamOnHGlobal(s.hglobal as *mut core::ffi::c_void, 0, ppstm)
}
}

static ISTREAM_VTBL: ColeIStreamVtbl = ColeIStreamVtbl {
    query_interface: istream_qi,
    add_ref: istream_addref,
    release: istream_release,
    read: istream_read,
    write: istream_write,
    seek: istream_seek,
    set_size: istream_set_size,
    copy_to: istream_copy_to,
    commit: istream_commit,
    revert: istream_revert,
    lock_region: istream_lock,
    unlock_region: istream_unlock,
    stat: istream_stat,
    clone: istream_clone,
};

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateStreamOnHGlobal(
    hglobal: *mut core::ffi::c_void,
    delete_on_release: i32,
    ppstm: *mut *mut core::ffi::c_void,
) -> i32 {
    if ppstm.is_null() {
        return -2147024809; // E_INVALIDARG
    }
    let obj = (cole_sys::vtable::host_vtable().calloc)(1, core::mem::size_of::<ColeHGlobalStream>()) as *mut ColeHGlobalStream;
    if obj.is_null() {
        return -2147024882; // E_OUTOFMEMORY
    }
    let (buf, cap, size, owned) = if hglobal.is_null() {
        let b = (cole_sys::vtable::host_vtable().calloc)(1, 256) as *mut u8;
        (b, 256usize, 0usize, true)
    } else {
        (hglobal as *mut u8, 0usize, 0usize, false)
    };
    core::ptr::write(obj, ColeHGlobalStream {
        vtbl: &ISTREAM_VTBL,
        ref_count: core::sync::atomic::AtomicU32::new(1),
        hglobal: buf,
        delete_on_release: delete_on_release != 0,
        owned_buf: owned,
        pos: 0,
        size,
        cap,
    });
    *ppstm = obj as *mut core::ffi::c_void;
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetHGlobalFromStream(pstm: *mut core::ffi::c_void, phglobal: *mut *mut core::ffi::c_void) -> i32 {
    if pstm.is_null() || phglobal.is_null() {
        return -2147024809;
    }
    let s = &*(pstm as *const ColeHGlobalStream);
    *phglobal = s.hglobal as *mut core::ffi::c_void;
    0
}
}

// ============================================================================
// OLE32 / OLEAUT32 adicionales (CoreCLR / Unity / RimWorld)
// ============================================================================

static NEXT_SPY_COOKIE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

cole_sys::cole_winapi! {
pub unsafe fn CoGetClassObject(
    _rclsid: *const core::ffi::c_void,
    _dw_cls_context: u32,
    _pv_reserved: *mut core::ffi::c_void,
    _riid: *const core::ffi::c_void,
    ppv: *mut *mut core::ffi::c_void,
) -> i32 {
    if !ppv.is_null() {
        *ppv = core::ptr::null_mut();
    }
    0x8004_0154u32 as i32 // REGDB_E_CLASSNOTREG
}
}

cole_sys::cole_winapi! {
pub unsafe fn CoGetMarshalSizeMax(
    pul_size: *mut u32,
    _riid: *const core::ffi::c_void,
    _punk: *mut core::ffi::c_void,
    _dw_dest_context: u32,
    _pv_dest_context: *mut core::ffi::c_void,
    _mshlflags: u32,
) -> i32 {
    if !pul_size.is_null() {
        *pul_size = core::mem::size_of::<usize>() as u32;
    }
    0 // S_OK
}
}

cole_sys::cole_winapi! {
pub unsafe fn CoMarshalInterface(
    pstm: *mut core::ffi::c_void,
    _riid: *const core::ffi::c_void,
    punk: *mut core::ffi::c_void,
    _dw_dest_context: u32,
    _pv_dest_context: *mut core::ffi::c_void,
    _mshlflags: u32,
) -> i32 {
    if pstm.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let vtbl = *(pstm as *const *const ColeIStreamVtbl);
    if vtbl.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let val = punk as usize;
    let mut written: u32 = 0;
    ((*vtbl).write)(
        pstm,
        &val as *const usize as *const core::ffi::c_void,
        core::mem::size_of::<usize>() as u32,
        &mut written,
    )
}
}

cole_sys::cole_winapi! {
pub unsafe fn CoUnmarshalInterface(
    pstm: *mut core::ffi::c_void,
    _riid: *const core::ffi::c_void,
    ppv: *mut *mut core::ffi::c_void,
) -> i32 {
    if ppv.is_null() || pstm.is_null() {
        return 0x8007_0057u32 as i32;
    }
    *ppv = core::ptr::null_mut();
    let vtbl = *(pstm as *const *const ColeIStreamVtbl);
    if vtbl.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let mut val: usize = 0;
    let mut read_n: u32 = 0;
    let hr = ((*vtbl).read)(
        pstm,
        &mut val as *mut usize as *mut core::ffi::c_void,
        core::mem::size_of::<usize>() as u32,
        &mut read_n,
    );
    if hr >= 0 && read_n as usize == core::mem::size_of::<usize>() {
        *ppv = val as *mut core::ffi::c_void;
        0
    } else {
        0x8000_4005u32 as i32 // E_FAIL
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn CoReleaseMarshalData(_pstm: *mut core::ffi::c_void) -> i32 {
    0 // S_OK
}
}

cole_sys::cole_winapi! {
pub unsafe fn CoRegisterInitializeSpy(
    _spy: *mut core::ffi::c_void,
    cookie: *mut u32,
) -> i32 {
    if !cookie.is_null() {
        *cookie = NEXT_SPY_COOKIE.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    0 // S_OK
}
}

cole_sys::cole_winapi! {
pub unsafe fn CoRevokeInitializeSpy(_cookie: u32) -> i32 {
    0 // S_OK
}
}

cole_sys::cole_winapi! {
pub unsafe fn CoWaitForMultipleHandles(
    flags: u32,
    timeout_ms: u32,
    count: u32,
    handles: *const *mut core::ffi::c_void,
    index_out: *mut u32,
) -> i32 {
    if !index_out.is_null() {
        *index_out = 0;
    }
    if count == 0 || handles.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    static WFMO_FN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    let mut f = WFMO_FN.load(core::sync::atomic::Ordering::Acquire);
    if f == 0 {
        let s = (cole_sys::vtable::host_vtable().dlsym)(
            core::ptr::null_mut(),
            b"WaitForMultipleObjectsEx\0".as_ptr(),
        );
        if !s.is_null() {
            f = s as usize;
            WFMO_FN.store(f, core::sync::atomic::Ordering::Release);
        }
    }
    if f == 0 {
        return 0x8001_0115u32 as i32; // RPC_S_CALLPENDING
    }
    type WfmoFn = cole_sys::cole_winapi_ty!(unsafe fn(u32, *const *mut core::ffi::c_void, i32, u32, i32) -> u32);
    let wfmo: WfmoFn = core::mem::transmute(f);
    let wait_all = if (flags & 1) != 0 { 1 } else { 0 }; // COWAIT_WAITALL = 1
    let alertable = if (flags & 2) != 0 { 1 } else { 0 }; // COWAIT_ALERTABLE = 2
    let r = wfmo(count, handles, wait_all, timeout_ms, alertable);
    if r < count {
        if !index_out.is_null() {
            *index_out = r;
        }
        0 // S_OK
    } else if r == 0x102 {
        0x8001_0115u32 as i32 // RPC_S_CALLPENDING (timeout)
    } else {
        0x8000_4005u32 as i32 // E_FAIL
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn SafeArrayAllocDescriptorEx(
    vt: u16,
    dims: u32,
    ppsa_out: *mut *mut core::ffi::c_void,
) -> i32 {
    if ppsa_out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    // SAFEARRAY header + dims*8 + 4-byte vartype prefix right before struct
    let extra = dims.saturating_sub(1) as usize * 8;
    let total = 16 + 32 + extra;
    let raw = (cole_sys::vtable::host_vtable().calloc)(1, total) as *mut u8;
    if raw.is_null() {
        *ppsa_out = core::ptr::null_mut();
        return 0x8007_000Eu32 as i32; // E_OUTOFMEMORY
    }
    *(raw.add(12) as *mut u32) = vt as u32;
    let psa = raw.add(16);
    *(psa as *mut u16) = dims as u16;
    *(psa.add(2) as *mut u16) = 0x0080; // FADF_HAVEVARTYPE
    *ppsa_out = psa as *mut core::ffi::c_void;
    0 // S_OK
}
}

cole_sys::cole_winapi! {
pub unsafe fn SafeArraySetRecordInfo(
    _psa: *mut core::ffi::c_void,
    _rec_info: *mut core::ffi::c_void,
) -> i32 {
    0 // S_OK
}
}

cole_sys::cole_winapi! {
pub unsafe fn LoadRegTypeLib(
    _rguid: *const core::ffi::c_void,
    _w_ver_major: u16,
    _w_ver_minor: u16,
    _lcid: u32,
    pptlib: *mut *mut core::ffi::c_void,
) -> i32 {
    if !pptlib.is_null() {
        *pptlib = core::ptr::null_mut();
    }
    0x8002_801Du32 as i32 // TYPE_E_LIBNOTREGISTERED
}
}

cole_sys::cole_winapi! {
pub unsafe fn QueryPathOfRegTypeLib(
    _guid: *const core::ffi::c_void,
    _w_maj: u16,
    _w_min: u16,
    _lcid: u32,
    pbstr: *mut *mut u16,
) -> i32 {
    if !pbstr.is_null() {
        *pbstr = core::ptr::null_mut();
    }
    0x8002_801Du32 as i32 // TYPE_E_LIBNOTREGISTERED
}
}

cole_sys::cole_winapi! {
pub unsafe fn LoadTypeLibEx(
    _sz_file: *const u16,
    _regkind: u32,
    pptlib: *mut *mut core::ffi::c_void,
) -> i32 {
    if !pptlib.is_null() {
        *pptlib = core::ptr::null_mut();
    }
    0x8002_9C4Au32 as i32 // TYPE_E_CANTLOADLIBRARY
}
}

cole_sys::cole_winapi! {
pub unsafe fn VarCyFromDec(pdec: *const u8, pcy: *mut i64) -> i32 {
    if pdec.is_null() || pcy.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    // DECIMAL layout: [0..2]=wReserved, [2]=scale, [3]=sign (0x80=neg), [4..8]=Hi32, [8..16]=Lo64
    let scale = *pdec.add(2);
    let sign = *pdec.add(3);
    let hi32 = core::ptr::read_unaligned(pdec.add(4) as *const u32) as u128;
    let lo64 = core::ptr::read_unaligned(pdec.add(8) as *const u64) as u128;
    let mut v: u128 = (hi32 << 64) | lo64;
    if scale <= 4 {
        let mut mul: u128 = 1;
        for _ in 0..(4 - scale) {
            mul *= 10;
        }
        v = v.saturating_mul(mul);
    } else {
        let mut div: u128 = 1;
        for _ in 0..(scale - 4).min(28) {
            div *= 10;
        }
        v /= div;
    }
    if v > i64::MAX as u128 {
        return 0x8002_000Au32 as i32; // DISP_E_OVERFLOW
    }
    let signed = if (sign & 0x80) != 0 { -(v as i64) } else { v as i64 };
    *pcy = signed;
    0 // S_OK
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetRecordInfoFromTypeInfo(
    _p_type_info: *mut core::ffi::c_void,
    pp_rec_info: *mut *mut core::ffi::c_void,
) -> i32 {
    if !pp_rec_info.is_null() {
        *pp_rec_info = core::ptr::null_mut();
    }
    0x8000_4001u32 as i32 // E_NOTIMPL
}
}

cole_sys::cole_winapi! {
pub unsafe fn SafeArrayAllocDescriptor(
    dims: u32,
    ppsa_out: *mut *mut core::ffi::c_void,
) -> i32 {
    SafeArrayAllocDescriptorEx(0, dims, ppsa_out)
}
}

cole_sys::cole_winapi! {
pub unsafe fn SafeArrayAllocData(psa: *mut core::ffi::c_void) -> i32 {
    if psa.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    // SAFEARRAY layout:
    // x64: cDims(0:u16), fFeatures(2:u16), cbElements(4:u32), cLocks(8:u32), pad(12:u32), pvData(16:*mut), rgsabound(24:[cElements:u32, lLbound:i32])
    // x86: cDims(0:u16), fFeatures(2:u16), cbElements(4:u32), cLocks(8:u32), pvData(12:*mut), rgsabound(16:[cElements:u32, lLbound:i32])
    let p = psa as *mut u8;
    let dims = *(p as *const u16) as usize;
    let cb_elem = (*(p.add(4) as *const u32) as usize).max(1);
    #[cfg(target_pointer_width = "64")]
    const PV_OFF: usize = 16;
    #[cfg(target_pointer_width = "32")]
    const PV_OFF: usize = 12;
    let bounds_off = PV_OFF + core::mem::size_of::<usize>();
    let mut total_elems: usize = if dims == 0 { 0 } else { 1 };
    for d in 0..dims {
        let ce = *(p.add(bounds_off + d * 8) as *const u32) as usize;
        total_elems = total_elems.saturating_mul(ce);
    }
    let bytes = total_elems.saturating_mul(cb_elem).max(1);
    let data = (cole_sys::vtable::host_vtable().calloc)(1, bytes);
    if data.is_null() {
        return 0x8007_000Eu32 as i32; // E_OUTOFMEMORY
    }
    *(p.add(PV_OFF) as *mut *mut core::ffi::c_void) = data;
    0 // S_OK
}
}
