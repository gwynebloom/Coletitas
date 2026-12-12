// Genera un UUID v4 RFC 4122 usando `/dev/urandom`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoCreateGuid(pguid: *mut Guid) -> i32 {
    crate::log::cole_trace_api("CoCreateGuid");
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
    crate::log::cole_trace_api("StringFromGUID2");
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
    crate::log::cole_trace_api("SysAllocString");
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
    crate::log::cole_trace_api("SysAllocStringLen");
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
    crate::log::cole_trace_api("SysAllocStringByteLen");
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
    crate::log::cole_trace_api("SysFreeString");
    if !bstr_string.is_null() {
        let raw = (bstr_string as *mut u8).sub(4);
        free(raw as *mut c_void);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SysStringLen(pbstr: *const u16) -> u32 {
    crate::log::cole_trace_api("SysStringLen");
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
    crate::log::cole_trace_api("SysStringByteLen");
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
    crate::log::cole_trace_api("VariantInit");
    if !pvarg.is_null() {
        memset(pvarg as *mut c_void, 0, core::mem::size_of::<VariantX64>());
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VariantClear(pvarg: *mut VariantX64) -> i32 {
    crate::log::cole_trace_api("VariantClear");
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
    crate::log::cole_trace_api("VariantCopy");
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
    crate::log::cole_trace_api("VariantCopyInd");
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
    crate::log::cole_trace_api("VariantChangeType");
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
    crate::log::cole_trace_api("PropVariantClear");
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
    VariantClear(pvar)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PropVariantCopy(
    pvar_dest: *mut VariantX64,
    pvar_src: *const VariantX64,
) -> i32 {
    crate::log::cole_trace_api("PropVariantCopy");
    VariantCopy(pvar_dest, pvar_src)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoGetContextToken(p_token: *mut usize) -> i32 {
    crate::log::cole_trace_api("CoGetContextToken");
    if p_token.is_null() {
        return E_INVALIDARG;
    }
    *p_token = (&raw const DUMMY_FTM_OBJ) as usize;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoGetApartmentType(
    p_apt_type: *mut i32,
    p_apt_qualifier: *mut i32,
) -> i32 {
    crate::log::cole_trace_api("CoGetApartmentType");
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
    _riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("CoGetObjectContext");
    if ppv.is_null() {
        return E_INVALIDARG;
    }
    *ppv = (&raw const DUMMY_FTM_OBJ) as *mut c_void;
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CoDisconnectObject(_punk: *mut c_void, _dw_reserved: u32) -> i32 {
    crate::log::cole_trace_api("CoDisconnectObject");
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SysReAllocString(pbstr: *mut *mut u16, psz: *const u16) -> i32 {
    crate::log::cole_trace_api("SysReAllocString");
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
    crate::log::cole_trace_api("SysReAllocStringLen");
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
    crate::log::cole_trace_api("VariantChangeTypeEx");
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
