//! Funciones adicionales de ADVAPI32 / WINTRUST / ETW extraídas de `gnu_bridge.rs`.
use core::ffi::c_void;
use core::sync::atomic::{AtomicU64, Ordering};
use cole_sys::types::*;

static NEXT_LUID_VAL: AtomicU64 = AtomicU64::new(0x1000);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_stub_event_register(
    _provider: *const c_void,
    _enable_cb: *mut c_void,
    _cb_ctx: *mut c_void,
    reg_handle: *mut u64,
) -> u32 {
    if !reg_handle.is_null() {
        *reg_handle = 1;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_k32_stub_zero() -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_advapi_allocate_locally_unique_id(luid: *mut u64) -> i32 {
    if luid.is_null() {
        set_last_error(87);
        return 0;
    }
    let v = NEXT_LUID_VAL.fetch_add(1, Ordering::Relaxed);
    core::ptr::write_unaligned(luid, v);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_advapi_reg_notify_change_key_value(
    _hkey: usize,
    _watch_subtree: i32,
    _notify_filter: u32,
    _hevent: usize,
    _asynchronous: i32,
) -> i32 {
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_advapi_initialize_security_descriptor(
    p_sd: *mut u8,
    revision: u32,
) -> i32 {
    if p_sd.is_null() || revision != 1 {
        set_last_error(87);
        return 0;
    }
    core::ptr::write_bytes(p_sd, 0, 40);
    *p_sd = 1; // SECURITY_DESCRIPTOR_REVISION
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_advapi_set_security_descriptor_dacl(
    p_sd: *mut u8,
    dacl_present: i32,
    _p_dacl: *const c_void,
    _dacl_defaulted: i32,
) -> i32 {
    if p_sd.is_null() {
        set_last_error(87);
        return 0;
    }
    let ctrl_ptr = p_sd.add(2) as *mut u16;
    let mut ctrl = core::ptr::read_unaligned(ctrl_ptr);
    if dacl_present != 0 {
        ctrl |= 0x0004; // SE_DACL_PRESENT
    } else {
        ctrl &= !0x0004;
    }
    core::ptr::write_unaligned(ctrl_ptr, ctrl);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_advapi_set_security_descriptor_owner(
    p_sd: *mut u8,
    _owner: *const c_void,
    _defaulted: i32,
) -> i32 {
    if p_sd.is_null() {
        set_last_error(87);
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_advapi_is_valid_security_descriptor(p_sd: *const u8) -> i32 {
    if p_sd.is_null() { 0 } else { 1 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_wintrust_win_verify_trust(
    _hwnd: ColePtr,
    _action_id: *const c_void,
    _data: *mut c_void,
) -> i32 {
    0 // ERROR_SUCCESS
}
}


// ---------------------------------------------------------------------------
// Service Control Manager (SCM) — Servicios de red / sistema Windows
// ---------------------------------------------------------------------------

const SCM_HANDLE_MAGIC: usize = 0x5C00_0001;
const SVC_HANDLE_BASE: usize = 0x5C00_0100;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;

fn is_known_running_service(name_ascii: &[u8]) -> bool {
    const KNOWN: [&[u8]; 16] = [
        b"dhcp",
        b"dnscache",
        b"nlasvc",
        b"netprofm",
        b"nsi",
        b"winhttpautoproxysvc",
        b"audiosrv",
        b"audioendpointbuilder",
        b"eventlog",
        b"cryptsvc",
        b"bfe",
        b"mpssvc",
        b"w32time",
        b"lanmanworkstation",
        b"rpcss",
        b"steam client service",
    ];
    for &k in &KNOWN {
        if name_ascii.eq_ignore_ascii_case(k) {
            return true;
        }
    }
    false
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenSCManagerW(
    _machine: *const u16,
    _database: *const u16,
    _access: u32,
) -> ColeHandle {
    SCM_HANDLE_MAGIC as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenSCManagerA(
    _machine: *const u8,
    _database: *const u8,
    _access: u32,
) -> ColeHandle {
    SCM_HANDLE_MAGIC as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenServiceW(
    _h_sc_manager: ColeHandle,
    lp_service_name: *const u16,
    _dw_desired_access: u32,
) -> ColeHandle {
    if lp_service_name.is_null() {
        set_last_error(87);
        return core::ptr::null_mut();
    }
    let mut buf = [0u8; 64];
    let mut n = 0usize;
    while n < 63 {
        let w = *lp_service_name.add(n);
        if w == 0 { break; }
        buf[n] = if w < 128 { w as u8 } else { b'?' };
        n += 1;
    }
    if is_known_running_service(&buf[..n]) {
        SVC_HANDLE_BASE as ColeHandle
    } else {
        set_last_error(ERROR_SERVICE_DOES_NOT_EXIST);
        core::ptr::null_mut()
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenServiceA(
    _h_sc_manager: ColeHandle,
    lp_service_name: *const u8,
    _dw_desired_access: u32,
) -> ColeHandle {
    if lp_service_name.is_null() {
        set_last_error(87);
        return core::ptr::null_mut();
    }
    let mut n = 0usize;
    while n < 63 && *lp_service_name.add(n) != 0 {
        n += 1;
    }
    let slice = core::slice::from_raw_parts(lp_service_name, n);
    if is_known_running_service(slice) {
        SVC_HANDLE_BASE as ColeHandle
    } else {
        set_last_error(ERROR_SERVICE_DOES_NOT_EXIST);
        core::ptr::null_mut()
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CloseServiceHandle(_h: ColeHandle) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryServiceStatus(
    _h_service: ColeHandle,
    lp_service_status: *mut u32,
) -> i32 {
    if lp_service_status.is_null() {
        set_last_error(87);
        return 0;
    }
    *lp_service_status.add(0) = 0x20; // SERVICE_WIN32_SHARE_PROCESS
    *lp_service_status.add(1) = 4;    // SERVICE_RUNNING
    *lp_service_status.add(2) = 1;    // SERVICE_ACCEPT_STOP
    *lp_service_status.add(3) = 0;
    *lp_service_status.add(4) = 0;
    *lp_service_status.add(5) = 0;
    *lp_service_status.add(6) = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryServiceStatusEx(
    _h_service: ColeHandle,
    _info_level: u32,
    lp_buffer: *mut u8,
    cb_buf_size: u32,
    pcb_bytes_needed: *mut u32,
) -> i32 {
    const SSP_SZ: u32 = 36;
    if !pcb_bytes_needed.is_null() {
        *pcb_bytes_needed = SSP_SZ;
    }
    if lp_buffer.is_null() || cb_buf_size < SSP_SZ {
        set_last_error(122);
        return 0;
    }
    core::ptr::write_bytes(lp_buffer, 0, SSP_SZ as usize);
    let p = lp_buffer as *mut u32;
    *p.add(0) = 0x20;
    *p.add(1) = 4;
    *p.add(2) = 1;
    *p.add(7) = 4;
    *p.add(8) = 1;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn StartServiceW(
    _h_service: ColeHandle,
    _num_args: u32,
    _args: *const *const u16,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn StartServiceA(
    _h_service: ColeHandle,
    _num_args: u32,
    _args: *const *const u8,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ControlService(
    h_service: ColeHandle,
    _dw_control: u32,
    lp_service_status: *mut u32,
) -> i32 {
    if !lp_service_status.is_null() {
        let _ = QueryServiceStatus(h_service, lp_service_status);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumServicesStatusExW(
    _h_sc_manager: ColeHandle,
    _info_level: u32,
    _service_type: u32,
    _service_state: u32,
    _lp_services: *mut u8,
    _cb_buf_size: u32,
    pcb_bytes_needed: *mut u32,
    lp_services_returned: *mut u32,
    lp_resume_handle: *mut u32,
    _psz_group_name: *const u16,
) -> i32 {
    if !pcb_bytes_needed.is_null() { *pcb_bytes_needed = 0; }
    if !lp_services_returned.is_null() { *lp_services_returned = 0; }
    if !lp_resume_handle.is_null() { *lp_resume_handle = 0; }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumServicesStatusExA(
    _h_sc_manager: ColeHandle,
    _info_level: u32,
    _service_type: u32,
    _service_state: u32,
    _lp_services: *mut u8,
    _cb_buf_size: u32,
    pcb_bytes_needed: *mut u32,
    lp_services_returned: *mut u32,
    lp_resume_handle: *mut u32,
    _psz_group_name: *const u8,
) -> i32 {
    if !pcb_bytes_needed.is_null() { *pcb_bytes_needed = 0; }
    if !lp_services_returned.is_null() { *lp_services_returned = 0; }
    if !lp_resume_handle.is_null() { *lp_resume_handle = 0; }
    1
}
}

// ---------------------------------------------------------------------------
// ADVAPI32 / CRYPT32 extras (Godot 4)
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCurrentHwProfileA(lp_hw_profile_info: *mut u8) -> i32 {
    if lp_hw_profile_info.is_null() {
        set_last_error(87);
        return 0;
    }
    // HW_PROFILE_INFOA: dwDockInfo (u32 @0), szHwProfileGuid ([u8; 39] @4), szHwProfileName ([u8; 80] @43) = 124B
    core::ptr::write_bytes(lp_hw_profile_info, 0, 124);
    *(lp_hw_profile_info as *mut u32) = 1; // DOCKINFO_UNDOCKED
    let guid = b"{84000000-0000-0000-0000-000000000001}\0";
    for (i, &b) in guid.iter().enumerate() {
        *lp_hw_profile_info.add(4 + i) = b;
    }
    let name = b"Coletitas Profile\0";
    for (i, &b) in name.iter().enumerate() {
        *lp_hw_profile_info.add(43 + i) = b;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertEnumCertificatesInStore(
    _h_cert_store: ColeHandle,
    _p_prev_cert_context: *const c_void,
) -> *mut c_void {
    set_last_error(0x80092004u32); // CRYPT_E_NOT_FOUND
    core::ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertGetCertificateContextProperty(
    _p_cert_context: *const c_void,
    _dw_prop_id: u32,
    _pv_data: *mut c_void,
    pcb_data: *mut u32,
) -> i32 {
    if !pcb_data.is_null() { *pcb_data = 0; }
    set_last_error(0x80092004u32);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptBinaryToStringA(
    pb_binary: *const u8,
    cb_binary: u32,
    dw_flags: u32,
    psz_string: *mut u8,
    pcch_string: *mut u32,
) -> i32 {
    if pb_binary.is_null() || pcch_string.is_null() {
        set_last_error(87);
        return 0;
    }
    let src = core::slice::from_raw_parts(pb_binary, cb_binary as usize);
    let mode = dw_flags & 0x0FFF;
    let is_hex = mode == 4 || mode == 5 || mode == 10 || mode == 11 || mode == 12;
    let out_len = if is_hex {
        src.len() * 2
    } else {
        ((src.len() + 2) / 3) * 4
    };
    let need = (out_len + 1) as u32;
    if psz_string.is_null() {
        *pcch_string = need;
        return 1;
    }
    if *pcch_string < need {
        *pcch_string = need;
        set_last_error(234);
        return 0;
    }
    if is_hex {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (i, &b) in src.iter().enumerate() {
            *psz_string.add(i * 2) = HEX[(b >> 4) as usize];
            *psz_string.add(i * 2 + 1) = HEX[(b & 0xF) as usize];
        }
    } else {
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut i = 0usize;
        let mut o = 0usize;
        while i < src.len() {
            let b0 = src[i] as u32;
            let b1 = if i + 1 < src.len() { src[i + 1] as u32 } else { 0 };
            let b2 = if i + 2 < src.len() { src[i + 2] as u32 } else { 0 };
            let triple = (b0 << 16) | (b1 << 8) | b2;
            *psz_string.add(o) = B64[((triple >> 18) & 0x3F) as usize];
            *psz_string.add(o + 1) = B64[((triple >> 12) & 0x3F) as usize];
            *psz_string.add(o + 2) = if i + 1 < src.len() { B64[((triple >> 6) & 0x3F) as usize] } else { b'=' };
            *psz_string.add(o + 3) = if i + 2 < src.len() { B64[(triple & 0x3F) as usize] } else { b'=' };
            i += 3;
            o += 4;
        }
    }
    *psz_string.add(out_len) = 0;
    *pcch_string = out_len as u32;
    1
}
}
