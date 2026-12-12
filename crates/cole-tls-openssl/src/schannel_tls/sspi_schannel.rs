use core::ffi::c_void;

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AcquireCredentialsHandleW(
    _principal: *const u16,
    _package: *const u16,
    _cred_use: u32,
    _logon_id: *mut c_void,
    _auth_data: *mut c_void,
    _get_key_fn: *mut c_void,
    _get_key_arg: *mut c_void,
    pts_cred_handle: *mut usize,
    pts_expiry: *mut u64,
) -> i32 {
    let _ = crate::openssl_dl::ensure_openssl_loaded();
    if !pts_cred_handle.is_null() {
        *pts_cred_handle = 0x5353_4C01;
        *pts_cred_handle.add(1) = 0x5353_4C01;
    }
    if !pts_expiry.is_null() {
        *pts_expiry = u64::MAX;
    }
    0 // SEC_E_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeCredentialsHandle(_cred_handle: *mut usize) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitializeSecurityContextW(
    _cred: *mut usize,
    _ctx: *mut usize,
    _target_name: *const u16,
    _ctx_req: u32,
    _reserved1: u32,
    _target_data_rep: u32,
    _input: *mut c_void,
    _reserved2: u32,
    new_ctx: *mut usize,
    _output: *mut c_void,
    ctx_attr: *mut u32,
    expiry: *mut u64,
) -> i32 {
    if !new_ctx.is_null() {
        *new_ctx = 0x5353_4C02;
        *new_ctx.add(1) = 0x5353_4C02;
    }
    if !ctx_attr.is_null() {
        *ctx_attr = 0;
    }
    if !expiry.is_null() {
        *expiry = u64::MAX;
    }
    0 // SEC_E_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeleteSecurityContext(_ctx: *mut usize) -> i32 {
    0
}
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_tls_resolve_symbol(name_ptr: *const u8, name_len: usize) -> usize {
    if name_ptr.is_null() || name_len == 0 { return 0; }
    let s = core::slice::from_raw_parts(name_ptr, name_len);
    match s {
        b"AcquireCredentialsHandleW" | b"AcquireCredentialsHandleA" => AcquireCredentialsHandleW as *const () as usize,
        b"FreeCredentialsHandle" => FreeCredentialsHandle as *const () as usize,
        b"InitializeSecurityContextW" | b"InitializeSecurityContextA" => InitializeSecurityContextW as *const () as usize,
        b"DeleteSecurityContext" => DeleteSecurityContext as *const () as usize,
        _ => 0,
    }
}
