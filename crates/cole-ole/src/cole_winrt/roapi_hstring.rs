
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
    crate::log::cole_trace_api("SafeArrayCreate");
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
    crate::log::cole_trace_api("SafeArrayCreateVector");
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
    crate::log::cole_trace_api("SafeArrayDestroy");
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
    crate::log::cole_trace_api("SafeArrayDestroyData");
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
    crate::log::cole_trace_api("SafeArrayDestroyDescriptor");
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
    crate::log::cole_trace_api("SafeArrayGetDim");
    if psa.is_null() {
        return 0;
    }
    (*psa).c_dims as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayGetElemsize(psa: *const SafeArray) -> u32 {
    crate::log::cole_trace_api("SafeArrayGetElemsize");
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
    crate::log::cole_trace_api("SafeArrayGetLBound");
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
    crate::log::cole_trace_api("SafeArrayGetUBound");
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
    crate::log::cole_trace_api("SafeArrayLock");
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
    crate::log::cole_trace_api("SafeArrayUnlock");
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
    crate::log::cole_trace_api("SafeArrayAccessData");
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
    crate::log::cole_trace_api("SafeArrayUnaccessData");
    SafeArrayUnlock(psa)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SafeArrayGetVartype(
    psa: *const SafeArray,
    pvt: *mut u16,
) -> i32 {
    crate::log::cole_trace_api("SafeArrayGetVartype");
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
pub unsafe fn SafeArrayGetElement(
    psa: *const SafeArray,
    rg_indices: *const i32,
    pv: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("SafeArrayGetElement");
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
    crate::log::cole_trace_api("SafeArrayPutElement");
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
    crate::log::cole_trace_api("SafeArrayCopy");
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
    _riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = this;
    let s = this as *mut ComMarshalStream;
    (*s).ref_count.fetch_add(1, Ordering::Relaxed);
    S_OK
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
    crate::log::cole_trace_api("CoMarshalInterThreadInterfaceInStream");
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
    crate::log::cole_trace_api("CoGetInterfaceAndReleaseStream");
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
