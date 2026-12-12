//! fallback criptográfico en Rust puro desde `cole_sys::crypto`.
//! Carga `libssl.so.3` / `libcrypto.so.3` bajo demanda vía `ColeHostVtable::dlopen` y provee
//! `libcole-tls-openssl.so` — Backend modular TLS/X509/EVP (`no_std`, `NEEDED: ninguno`).
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, suspicious_runtime_symbol_definitions, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

use core::ffi::c_void;
use cole_sys::posix::{dlopen, dlsym};
use cole_sys::types::SyncCell;
use cole_sys::vtable::{ColeHostVtable, register_host_vtable};
pub use cole_sys::crypto::*;

static LIBSSL: SyncCell<*mut c_void> = SyncCell::new(core::ptr::null_mut());

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}

unsafe fn ssl_sym(name: &[u8]) -> *mut c_void {
    let mut h = *LIBSSL.get();
    if h.is_null() {
        for cand in [b"libssl.so.3\0".as_slice(), b"libssl.so.1.1\0".as_slice(), b"libssl.so\0".as_slice()] {
            h = dlopen(cand.as_ptr(), 2);
            if !h.is_null() {
                *LIBSSL.get() = h;
                break;
            }
        }
    }
    if h.is_null() {
        return core::ptr::null_mut();
    }
    dlsym(h, name.as_ptr())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn OPENSSL_init_ssl(opts: u64, settings: *mut c_void) -> i32 {
    let p = ssl_sym(b"OPENSSL_init_ssl\0");
    if p.is_null() { return 0; }
    let f: unsafe extern "C" fn(u64, *mut c_void) -> i32 = core::mem::transmute(p);
    f(opts, settings)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn TLS_client_method() -> *mut c_void {
    let p = ssl_sym(b"TLS_client_method\0");
    if p.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn() -> *mut c_void = core::mem::transmute(p);
    f()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_CTX_new(method: *mut c_void) -> *mut c_void {
    let p = ssl_sym(b"SSL_CTX_new\0");
    if p.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn(*mut c_void) -> *mut c_void = core::mem::transmute(p);
    f(method)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_CTX_free(ctx: *mut c_void) {
    let p = ssl_sym(b"SSL_CTX_free\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut c_void) = core::mem::transmute(p);
        f(ctx);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_new(ctx: *mut c_void) -> *mut c_void {
    let p = ssl_sym(b"SSL_new\0");
    if p.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn(*mut c_void) -> *mut c_void = core::mem::transmute(p);
    f(ctx)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_free(ssl: *mut c_void) {
    let p = ssl_sym(b"SSL_free\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut c_void) = core::mem::transmute(p);
        f(ssl);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_set_fd(ssl: *mut c_void, fd: i32) -> i32 {
    let p = ssl_sym(b"SSL_set_fd\0");
    if p.is_null() { return 0; }
    let f: unsafe extern "C" fn(*mut c_void, i32) -> i32 = core::mem::transmute(p);
    f(ssl, fd)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_connect(ssl: *mut c_void) -> i32 {
    let p = ssl_sym(b"SSL_connect\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut c_void) -> i32 = core::mem::transmute(p);
    f(ssl)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_read(ssl: *mut c_void, buf: *mut u8, num: i32) -> i32 {
    let p = ssl_sym(b"SSL_read\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut c_void, *mut u8, i32) -> i32 = core::mem::transmute(p);
    f(ssl, buf, num)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_write(ssl: *mut c_void, buf: *const u8, num: i32) -> i32 {
    let p = ssl_sym(b"SSL_write\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut c_void, *const u8, i32) -> i32 = core::mem::transmute(p);
    f(ssl, buf, num)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_shutdown(ssl: *mut c_void) -> i32 {
    let p = ssl_sym(b"SSL_shutdown\0");
    if p.is_null() { return 0; }
    let f: unsafe extern "C" fn(*mut c_void) -> i32 = core::mem::transmute(p);
    f(ssl)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_CTX_set_verify(ctx: *mut c_void, mode: i32, cb: *mut c_void) {
    let p = ssl_sym(b"SSL_CTX_set_verify\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut c_void, i32, *mut c_void) = core::mem::transmute(p);
        f(ctx, mode, cb);
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_CTX_set_default_verify_paths(ctx: *mut c_void) -> i32 {
    let p = ssl_sym(b"SSL_CTX_set_default_verify_paths\0");
    if p.is_null() { return 0; }
    let f: unsafe extern "C" fn(*mut c_void) -> i32 = core::mem::transmute(p);
    f(ctx)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_ctrl(ssl: *mut c_void, cmd: i32, larg: i64, parg: *mut c_void) -> i64 {
    let p = ssl_sym(b"SSL_ctrl\0");
    if p.is_null() { return 0; }
    let f: unsafe extern "C" fn(*mut c_void, i32, i64, *mut c_void) -> i64 = core::mem::transmute(p);
    f(ssl, cmd, larg, parg)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn SSL_get_error(ssl: *mut c_void, ret: i32) -> i32 {
    let p = ssl_sym(b"SSL_get_error\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut c_void, i32) -> i32 = core::mem::transmute(p);
    f(ssl, ret)
}


// ============================================================================
// SSPI / Schannel real respaldado por OpenSSL (libssl.so.3 / libcrypto.so.3)
// Para libcurl (Unity), WinHTTP, aplicaciones Win64 que usan secur32/security.dll
// ============================================================================

static LIBCRYPTO: SyncCell<*mut c_void> = SyncCell::new(core::ptr::null_mut());

unsafe fn crypto_sym(name: &[u8]) -> *mut c_void {
    let p = ssl_sym(name);
    if !p.is_null() {
        return p;
    }
    let mut h = *LIBCRYPTO.get();
    if h.is_null() {
        for cand in [
            b"libcrypto.so.3\0".as_slice(),
            b"libcrypto.so.1.1\0".as_slice(),
            b"libcrypto.so\0".as_slice(),
        ] {
            h = dlopen(cand.as_ptr(), 2);
            if !h.is_null() {
                *LIBCRYPTO.get() = h;
                break;
            }
        }
    }
    if h.is_null() {
        return core::ptr::null_mut();
    }
    dlsym(h, name.as_ptr())
}

#[inline]
unsafe fn host_malloc(n: usize) -> *mut c_void {
    let vt = cole_sys::vtable::host_vtable();
    (vt.malloc)(n)
}

#[inline]
unsafe fn host_calloc(nmemb: usize, size: usize) -> *mut c_void {
    let vt = cole_sys::vtable::host_vtable();
    (vt.calloc)(nmemb, size)
}

#[inline]
unsafe fn host_free(p: *mut c_void) {
    if !p.is_null() {
        let vt = cole_sys::vtable::host_vtable();
        (vt.free)(p);
    }
}

unsafe fn bio_s_mem() -> *mut c_void {
    let p = crypto_sym(b"BIO_s_mem\0");
    if p.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn() -> *mut c_void = core::mem::transmute(p);
    f()
}

unsafe fn bio_new(method: *mut c_void) -> *mut c_void {
    let p = crypto_sym(b"BIO_new\0");
    if p.is_null() || method.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn(*mut c_void) -> *mut c_void = core::mem::transmute(p);
    f(method)
}

unsafe fn bio_write(bio: *mut c_void, data: *const c_void, len: i32) -> i32 {
    let p = crypto_sym(b"BIO_write\0");
    if p.is_null() || bio.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, i32) -> i32 = core::mem::transmute(p);
    f(bio, data, len)
}

unsafe fn bio_read(bio: *mut c_void, data: *mut c_void, len: i32) -> i32 {
    let p = crypto_sym(b"BIO_read\0");
    if p.is_null() || bio.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut c_void, *mut c_void, i32) -> i32 = core::mem::transmute(p);
    f(bio, data, len)
}

unsafe fn bio_ctrl_pending(bio: *mut c_void) -> usize {
    let p = crypto_sym(b"BIO_ctrl_pending\0");
    if p.is_null() || bio.is_null() { return 0; }
    let f: unsafe extern "C" fn(*mut c_void) -> usize = core::mem::transmute(p);
    f(bio)
}

unsafe fn ssl_set_bio(ssl: *mut c_void, rbio: *mut c_void, wbio: *mut c_void) {
    let p = ssl_sym(b"SSL_set_bio\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) = core::mem::transmute(p);
        f(ssl, rbio, wbio);
    }
}

unsafe fn ssl_set_connect_state(ssl: *mut c_void) {
    let p = ssl_sym(b"SSL_set_connect_state\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut c_void) = core::mem::transmute(p);
        f(ssl);
    }
}

unsafe fn ssl_do_handshake(ssl: *mut c_void) -> i32 {
    let p = ssl_sym(b"SSL_do_handshake\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut c_void) -> i32 = core::mem::transmute(p);
    f(ssl)
}

unsafe fn ssl_get_rbio(ssl: *mut c_void) -> *mut c_void {
    let p = ssl_sym(b"SSL_get_rbio\0");
    if p.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn(*mut c_void) -> *mut c_void = core::mem::transmute(p);
    f(ssl)
}

unsafe fn ssl_get_wbio(ssl: *mut c_void) -> *mut c_void {
    let p = ssl_sym(b"SSL_get_wbio\0");
    if p.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn(*mut c_void) -> *mut c_void = core::mem::transmute(p);
    f(ssl)
}

unsafe fn ssl_version(ssl: *mut c_void) -> i32 {
    let p = ssl_sym(b"SSL_version\0");
    if p.is_null() { return 0x0303; }
    let f: unsafe extern "C" fn(*mut c_void) -> i32 = core::mem::transmute(p);
    f(ssl)
}

// Constantes SSPI / Schannel
const SEC_E_OK: i32 = 0;
const SEC_I_CONTINUE_NEEDED: i32 = 0x0009_0312u32 as i32;
const SEC_I_CONTEXT_EXPIRED: i32 = 0x0009_0317u32 as i32;
const SEC_E_INVALID_HANDLE: i32 = 0x8009_0301u32 as i32;
const SEC_E_INVALID_TOKEN: i32 = 0x8009_0308u32 as i32;
const SEC_E_UNSUPPORTED_FUNCTION: i32 = 0x8009_0302u32 as i32;
const SEC_E_INCOMPLETE_MESSAGE: i32 = 0x8009_0318u32 as i32;
const SEC_E_INTERNAL_ERROR: i32 = 0x8009_0304u32 as i32;

const SECBUFFER_EMPTY: u32 = 0;
const SECBUFFER_DATA: u32 = 1;
const SECBUFFER_TOKEN: u32 = 2;
const SECBUFFER_EXTRA: u32 = 5;
const SECBUFFER_STREAM_TRAILER: u32 = 6;
const SECBUFFER_STREAM_HEADER: u32 = 7;

const ISC_REQ_ALLOCATE_MEMORY: u32 = 0x0000_0100;
const SECPKG_ATTR_STREAM_SIZES: u32 = 4;
const SECPKG_ATTR_CONNECTION_INFO: u32 = 0x5A;

const SSL_CTRL_SET_TLSEXT_HOSTNAME: i32 = 55;
const SSL_ERROR_WANT_READ: i32 = 2;
const SSL_ERROR_WANT_WRITE: i32 = 3;
const SSL_ERROR_ZERO_RETURN: i32 = 6;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct SecBuffer {
    pub cb_buffer: u32,
    pub buffer_type: u32,
    pub pv_buffer: *mut c_void,
}

#[repr(C)]
pub struct SecBufferDesc {
    pub ul_version: u32,
    pub c_buffers: u32,
    pub p_buffers: *mut SecBuffer,
}

#[repr(C)]
pub struct SecPkgContextStreamSizes {
    pub cb_header: u32,
    pub cb_trailer: u32,
    pub cb_maximum_message: u32,
    pub c_buffers: u32,
    pub cb_block_size: u32,
}

#[repr(C)]
pub struct SecPkgContextConnectionInfo {
    pub dw_protocol: u32,
    pub ai_cipher: u32,
    pub dw_cipher_strength: u32,
    pub ai_hash: u32,
    pub dw_hash_strength: u32,
    pub ai_exch: u32,
    pub dw_exch_strength: u32,
}

#[repr(C)]
pub struct SecPkgInfoA {
    pub f_capabilities: u32,
    pub w_version: u16,
    pub w_rpcid: u16,
    pub cb_max_token: u32,
    pub _pad: u32,
    pub name: *mut u8,
    pub comment: *mut u8,
}

#[repr(C)]
pub struct SecPkgInfoW {
    pub f_capabilities: u32,
    pub w_version: u16,
    pub w_rpcid: u16,
    pub cb_max_token: u32,
    pub _pad: u32,
    pub name: *mut u16,
    pub comment: *mut u16,
}

#[repr(C)]
pub struct SecurityFunctionTable {
    pub dw_version: u32,
    pub _pad: u32,
    pub enumerate_security_packages: usize,
    pub query_credentials_attributes: usize,
    pub acquire_credentials_handle: usize,
    pub free_credentials_handle: usize,
    pub reserved2: usize,
    pub initialize_security_context: usize,
    pub accept_security_context: usize,
    pub complete_auth_token: usize,
    pub delete_security_context: usize,
    pub apply_control_token: usize,
    pub query_context_attributes: usize,
    pub impersonate_security_context: usize,
    pub revert_security_context: usize,
    pub make_signature: usize,
    pub verify_signature: usize,
    pub free_context_buffer: usize,
    pub query_security_package_info: usize,
    pub reserved3: usize,
    pub reserved4: usize,
    pub export_security_context: usize,
    pub import_security_context: usize,
    pub add_credentials: usize,
    pub reserved8: usize,
    pub query_security_context_token: usize,
    pub encrypt_message: usize,
    pub decrypt_message: usize,
    pub set_context_attributes: usize,
    pub set_credentials_attributes: usize,
    pub change_account_password: usize,
    pub reserved9: usize,
    pub query_context_attributes_ex: usize,
    pub query_credentials_attributes_ex: usize,
}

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
    let _ = OPENSSL_init_ssl(0, core::ptr::null_mut());
    let method = TLS_client_method();
    let ctx = if !method.is_null() {
        let c = SSL_CTX_new(method);
        if !c.is_null() {
            let _ = SSL_CTX_set_default_verify_paths(c);
        }
        c
    } else {
        core::ptr::null_mut()
    };
    if ctx.is_null() {
        return SEC_E_INTERNAL_ERROR;
    }
    if !pts_cred_handle.is_null() {
        *pts_cred_handle = ctx as usize;
        *pts_cred_handle.add(1) = 0x5353_4C01;
    }
    if !pts_expiry.is_null() {
        *pts_expiry = i64::MAX as u64;
    }
    SEC_E_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AcquireCredentialsHandleA(
    principal: *const u8,
    package: *const u8,
    cred_use: u32,
    logon_id: *mut c_void,
    auth_data: *mut c_void,
    get_key_fn: *mut c_void,
    get_key_arg: *mut c_void,
    pts_cred_handle: *mut usize,
    pts_expiry: *mut u64,
) -> i32 {
    AcquireCredentialsHandleW(
        principal as *const u16,
        package as *const u16,
        cred_use,
        logon_id,
        auth_data,
        get_key_fn,
        get_key_arg,
        pts_cred_handle,
        pts_expiry,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeCredentialsHandle(cred_handle: *mut usize) -> i32 {
    if cred_handle.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let ctx = *cred_handle as *mut c_void;
    if !ctx.is_null() && *cred_handle.add(1) == 0x5353_4C01 {
        SSL_CTX_free(ctx);
        *cred_handle = 0;
        *cred_handle.add(1) = 0;
    }
    SEC_E_OK
}
}

unsafe fn sspi_init_ctx_common(
    cred: *mut usize,
    ctx_in: *mut usize,
    host_cstr: *const u8,
    ctx_req: u32,
    input: *mut SecBufferDesc,
    new_ctx: *mut usize,
    output: *mut SecBufferDesc,
    ctx_attr: *mut u32,
    expiry: *mut u64,
) -> i32 {
    let mut ssl: *mut c_void = if !ctx_in.is_null() && *ctx_in.add(1) == 0x5353_4C02 {
        *ctx_in as *mut c_void
    } else {
        core::ptr::null_mut()
    };

    if ssl.is_null() {
        if cred.is_null() || *cred == 0 {
            return SEC_E_INVALID_HANDLE;
        }
        let ssl_ctx = *cred as *mut c_void;
        ssl = SSL_new(ssl_ctx);
        if ssl.is_null() {
            return SEC_E_INTERNAL_ERROR;
        }
        let rbio = bio_new(bio_s_mem());
        let wbio = bio_new(bio_s_mem());
        if rbio.is_null() || wbio.is_null() {
            SSL_free(ssl);
            return SEC_E_INTERNAL_ERROR;
        }
        ssl_set_bio(ssl, rbio, wbio);
        ssl_set_connect_state(ssl);
        if !host_cstr.is_null() && *host_cstr != 0 {
            let _ = SSL_ctrl(ssl, SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, host_cstr as *mut c_void);
        }
        if !new_ctx.is_null() {
            *new_ctx = ssl as usize;
            *new_ctx.add(1) = 0x5353_4C02;
        }
    } else if !new_ctx.is_null() && new_ctx != ctx_in {
        *new_ctx = ssl as usize;
        *new_ctx.add(1) = 0x5353_4C02;
    }

    let rbio = ssl_get_rbio(ssl);
    let wbio = ssl_get_wbio(ssl);

    // Alimentar bytes entrantes (SECBUFFER_TOKEN) al rbio de OpenSSL
    if !input.is_null() && !(*input).p_buffers.is_null() {
        let n = (*input).c_buffers as usize;
        for i in 0..n {
            let b = &mut *(*input).p_buffers.add(i);
            if (b.buffer_type & 0x0FFF_FFFF) == SECBUFFER_TOKEN && !b.pv_buffer.is_null() && b.cb_buffer > 0 {
                let _ = bio_write(rbio, b.pv_buffer, b.cb_buffer as i32);
            }
        }
    }

    let hs = ssl_do_handshake(ssl);

    // Drenar bytes salientes del wbio de OpenSSL hacia output (SECBUFFER_TOKEN)
    let pending = bio_ctrl_pending(wbio);
    if pending > 0 && !output.is_null() && !(*output).p_buffers.is_null() {
        let n = (*output).c_buffers as usize;
        for i in 0..n {
            let b = &mut *(*output).p_buffers.add(i);
            let bt = b.buffer_type & 0x0FFF_FFFF;
            if bt == SECBUFFER_TOKEN || bt == SECBUFFER_EMPTY {
                if (ctx_req & ISC_REQ_ALLOCATE_MEMORY) != 0 || b.pv_buffer.is_null() {
                    let mem = host_malloc(pending);
                    if !mem.is_null() {
                        let got = bio_read(wbio, mem, pending as i32);
                        b.buffer_type = SECBUFFER_TOKEN;
                        b.pv_buffer = mem;
                        b.cb_buffer = if got > 0 { got as u32 } else { 0 };
                    }
                } else {
                    let cap = (b.cb_buffer as usize).min(pending);
                    let got = bio_read(wbio, b.pv_buffer, cap as i32);
                    b.buffer_type = SECBUFFER_TOKEN;
                    b.cb_buffer = if got > 0 { got as u32 } else { 0 };
                }
                break;
            }
        }
    }

    if !ctx_attr.is_null() {
        *ctx_attr = ctx_req;
    }
    if !expiry.is_null() {
        *expiry = i64::MAX as u64;
    }

    if hs == 1 {
        return SEC_E_OK;
    }
    let err = SSL_get_error(ssl, hs);
    if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
        if pending > 0 {
            SEC_I_CONTINUE_NEEDED
        } else {
            SEC_E_INCOMPLETE_MESSAGE
        }
    } else {
        SEC_E_INVALID_TOKEN
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitializeSecurityContextW(
    cred: *mut usize,
    ctx: *mut usize,
    target_name: *const u16,
    ctx_req: u32,
    _reserved1: u32,
    _target_data_rep: u32,
    input: *mut SecBufferDesc,
    _reserved2: u32,
    new_ctx: *mut usize,
    output: *mut SecBufferDesc,
    ctx_attr: *mut u32,
    expiry: *mut u64,
) -> i32 {
    let mut host = [0u8; 256];
    let mut hlen = 0usize;
    if !target_name.is_null() {
        while hlen < 255 {
            let c = *target_name.add(hlen);
            if c == 0 { break; }
            host[hlen] = if c < 128 { c as u8 } else { b'?' };
            hlen += 1;
        }
        host[hlen] = 0;
    }
    sspi_init_ctx_common(
        cred,
        ctx,
        if hlen > 0 { host.as_ptr() } else { core::ptr::null() },
        ctx_req,
        input,
        new_ctx,
        output,
        ctx_attr,
        expiry,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitializeSecurityContextA(
    cred: *mut usize,
    ctx: *mut usize,
    target_name: *const u8,
    ctx_req: u32,
    _reserved1: u32,
    _target_data_rep: u32,
    input: *mut SecBufferDesc,
    _reserved2: u32,
    new_ctx: *mut usize,
    output: *mut SecBufferDesc,
    ctx_attr: *mut u32,
    expiry: *mut u64,
) -> i32 {
    sspi_init_ctx_common(cred, ctx, target_name, ctx_req, input, new_ctx, output, ctx_attr, expiry)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeleteSecurityContext(ctx: *mut usize) -> i32 {
    if ctx.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let ssl = *ctx as *mut c_void;
    if !ssl.is_null() && *ctx.add(1) == 0x5353_4C02 {
        SSL_free(ssl);
        *ctx = 0;
        *ctx.add(1) = 0;
    }
    SEC_E_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EncryptMessage(
    ctx: *mut usize,
    _qop: u32,
    message: *mut SecBufferDesc,
    _seq_no: u32,
) -> i32 {
    if ctx.is_null() || *ctx == 0 || *ctx.add(1) != 0x5353_4C02 || message.is_null() || (*message).p_buffers.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let ssl = *ctx as *mut c_void;
    let wbio = ssl_get_wbio(ssl);
    let n = (*message).c_buffers as usize;
    let mut hdr_idx: Option<usize> = None;
    let mut data_idx: Option<usize> = None;
    let mut trl_idx: Option<usize> = None;
    for i in 0..n {
        let bt = (*(*message).p_buffers.add(i)).buffer_type & 0x0FFF_FFFF;
        match bt {
            SECBUFFER_STREAM_HEADER => hdr_idx = Some(i),
            SECBUFFER_DATA => data_idx = Some(i),
            SECBUFFER_STREAM_TRAILER => trl_idx = Some(i),
            _ => {}
        }
    }
    let Some(di) = data_idx else { return SEC_E_INVALID_TOKEN; };
    let db = &mut *(*message).p_buffers.add(di);
    let wr = SSL_write(ssl, db.pv_buffer as *const u8, db.cb_buffer as i32);
    if wr < 0 {
        return SEC_E_INTERNAL_ERROR;
    }
    let mut rem = bio_ctrl_pending(wbio);
    if let Some(hi) = hdr_idx {
        let hb = &mut *(*message).p_buffers.add(hi);
        let take = (hb.cb_buffer as usize).min(rem);
        let got = if take > 0 { bio_read(wbio, hb.pv_buffer, take as i32) } else { 0 };
        hb.cb_buffer = if got > 0 { got as u32 } else { 0 };
        rem = rem.saturating_sub(hb.cb_buffer as usize);
    }
    let take_d = (db.cb_buffer as usize).min(rem);
    let got_d = if take_d > 0 { bio_read(wbio, db.pv_buffer, take_d as i32) } else { 0 };
    db.cb_buffer = if got_d > 0 { got_d as u32 } else { 0 };
    rem = rem.saturating_sub(db.cb_buffer as usize);
    if let Some(ti) = trl_idx {
        let tb = &mut *(*message).p_buffers.add(ti);
        let take_t = (tb.cb_buffer as usize).min(rem);
        let got_t = if take_t > 0 { bio_read(wbio, tb.pv_buffer, take_t as i32) } else { 0 };
        tb.cb_buffer = if got_t > 0 { got_t as u32 } else { 0 };
    }
    SEC_E_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DecryptMessage(
    ctx: *mut usize,
    message: *mut SecBufferDesc,
    _seq_no: u32,
    _qop: *mut u32,
) -> i32 {
    if ctx.is_null() || *ctx == 0 || *ctx.add(1) != 0x5353_4C02 || message.is_null() || (*message).p_buffers.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let ssl = *ctx as *mut c_void;
    let rbio = ssl_get_rbio(ssl);
    let n = (*message).c_buffers as usize;
    let mut data_idx: Option<usize> = None;
    for i in 0..n {
        if ((*(*message).p_buffers.add(i)).buffer_type & 0x0FFF_FFFF) == SECBUFFER_DATA {
            data_idx = Some(i);
            break;
        }
    }
    let Some(di) = data_idx else { return SEC_E_INVALID_TOKEN; };
    let db = &mut *(*message).p_buffers.add(di);
    let orig_ptr = db.pv_buffer as *mut u8;
    let orig_len = db.cb_buffer as usize;
    if orig_ptr.is_null() || orig_len == 0 {
        return SEC_E_INCOMPLETE_MESSAGE;
    }
    let _ = bio_write(rbio, orig_ptr as *const c_void, orig_len as i32);
    let rd = SSL_read(ssl, orig_ptr, orig_len as i32);
    if rd > 0 {
        // Actualizar SecBuffers al estilo Schannel: HEADER=0, DATA=plaintext, TRAILER=0, EXTRA=restante
        if n >= 2 {
            let b0 = &mut *(*message).p_buffers.add(0);
            b0.buffer_type = SECBUFFER_STREAM_HEADER;
            b0.cb_buffer = 0;
            let b1 = &mut *(*message).p_buffers.add(1);
            b1.buffer_type = SECBUFFER_DATA;
            b1.pv_buffer = orig_ptr as *mut c_void;
            b1.cb_buffer = rd as u32;
            if n >= 3 {
                let b2 = &mut *(*message).p_buffers.add(2);
                b2.buffer_type = SECBUFFER_STREAM_TRAILER;
                b2.cb_buffer = 0;
            }
            if n >= 4 {
                let extra = bio_ctrl_pending(rbio);
                let b3 = &mut *(*message).p_buffers.add(3);
                if extra > 0 && extra <= orig_len.saturating_sub(rd as usize) {
                    let dst = orig_ptr.add(rd as usize);
                    let got = bio_read(rbio, dst as *mut c_void, extra as i32);
                    b3.buffer_type = SECBUFFER_EXTRA;
                    b3.pv_buffer = dst as *mut c_void;
                    b3.cb_buffer = if got > 0 { got as u32 } else { 0 };
                } else {
                    b3.buffer_type = SECBUFFER_EMPTY;
                    b3.cb_buffer = 0;
                }
            }
        } else {
            db.cb_buffer = rd as u32;
        }
        return SEC_E_OK;
    }
    let err = SSL_get_error(ssl, rd);
    if err == SSL_ERROR_ZERO_RETURN {
        SEC_I_CONTEXT_EXPIRED
    } else if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
        SEC_E_INCOMPLETE_MESSAGE
    } else {
        SEC_E_INVALID_TOKEN
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryContextAttributesW(
    ctx: *mut usize,
    ul_attribute: u32,
    p_buffer: *mut c_void,
) -> i32 {
    if ctx.is_null() || *ctx == 0 || p_buffer.is_null() {
        return SEC_E_INVALID_HANDLE;
    }
    let ssl = *ctx as *mut c_void;
    match ul_attribute {
        SECPKG_ATTR_STREAM_SIZES => {
            let s = p_buffer as *mut SecPkgContextStreamSizes;
            (*s).cb_header = 5;
            (*s).cb_trailer = 32;
            (*s).cb_maximum_message = 16384;
            (*s).c_buffers = 4;
            (*s).cb_block_size = 1;
            SEC_E_OK
        }
        SECPKG_ATTR_CONNECTION_INFO => {
            let ci = p_buffer as *mut SecPkgContextConnectionInfo;
            let ver = ssl_version(ssl);
            (*ci).dw_protocol = match ver {
                0x0304 => 0x0000_2000, // SP_PROT_TLS1_3_CLIENT
                0x0303 => 0x0000_0800, // SP_PROT_TLS1_2_CLIENT
                0x0302 => 0x0000_0200, // SP_PROT_TLS1_1_CLIENT
                _ => 0x0000_0080,      // SP_PROT_TLS1_0_CLIENT
            };
            (*ci).ai_cipher = 0x6610; // CALG_AES_256
            (*ci).dw_cipher_strength = 256;
            (*ci).ai_hash = 0x800C; // CALG_SHA_256
            (*ci).dw_hash_strength = 256;
            (*ci).ai_exch = 0xAE06; // CALG_ECDH_EPHEM
            (*ci).dw_exch_strength = 256;
            SEC_E_OK
        }
        _ => SEC_E_UNSUPPORTED_FUNCTION,
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryContextAttributesA(
    ctx: *mut usize,
    ul_attribute: u32,
    p_buffer: *mut c_void,
) -> i32 {
    QueryContextAttributesW(ctx, ul_attribute, p_buffer)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryContextAttributesExW(
    ctx: *mut usize,
    ul_attribute: u32,
    p_buffer: *mut c_void,
    _cb_buffer: u32,
) -> i32 {
    QueryContextAttributesW(ctx, ul_attribute, p_buffer)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QueryContextAttributesExA(
    ctx: *mut usize,
    ul_attribute: u32,
    p_buffer: *mut c_void,
    _cb_buffer: u32,
) -> i32 {
    QueryContextAttributesW(ctx, ul_attribute, p_buffer)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ApplyControlToken(
    ctx: *mut usize,
    p_input: *mut SecBufferDesc,
) -> i32 {
    if ctx.is_null() || *ctx == 0 || *ctx.add(1) != 0x5353_4C02 {
        return SEC_E_INVALID_HANDLE;
    }
    let ssl = *ctx as *mut c_void;
    if !p_input.is_null() && !(*p_input).p_buffers.is_null() && (*p_input).c_buffers > 0 {
        let b = &*(*p_input).p_buffers;
        if !b.pv_buffer.is_null() && b.cb_buffer >= 4 {
            let tok = *(b.pv_buffer as *const u32);
            if tok == 1 {
                // SCHANNEL_SHUTDOWN
                let _ = SSL_shutdown(ssl);
            }
        }
    }
    SEC_E_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeContextBuffer(pv_context_buffer: *mut c_void) -> i32 {
    host_free(pv_context_buffer);
    SEC_E_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CompleteAuthToken(_ctx: *mut usize, _token: *mut SecBufferDesc) -> i32 {
    SEC_E_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QuerySecurityPackageInfoA(
    _pkg_name: *const u8,
    pp_package_info: *mut *mut SecPkgInfoA,
) -> i32 {
    if pp_package_info.is_null() {
        return SEC_E_INVALID_TOKEN;
    }
    let name_bytes = b"Schannel\0";
    let comm_bytes = b"Microsoft Unified Security Protocol Provider\0";
    let base_sz = core::mem::size_of::<SecPkgInfoA>();
    let total = base_sz + name_bytes.len() + comm_bytes.len();
    let raw = host_calloc(1, total) as *mut u8;
    if raw.is_null() {
        return SEC_E_INTERNAL_ERROR;
    }
    let info = raw as *mut SecPkgInfoA;
    let np = raw.add(base_sz);
    let cp = np.add(name_bytes.len());
    core::ptr::copy_nonoverlapping(name_bytes.as_ptr(), np, name_bytes.len());
    core::ptr::copy_nonoverlapping(comm_bytes.as_ptr(), cp, comm_bytes.len());
    (*info).f_capabilities = 0x0001_07B3;
    (*info).w_version = 1;
    (*info).w_rpcid = 14;
    (*info).cb_max_token = 24576;
    (*info).name = np;
    (*info).comment = cp;
    *pp_package_info = info;
    SEC_E_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn QuerySecurityPackageInfoW(
    _pkg_name: *const u16,
    pp_package_info: *mut *mut SecPkgInfoW,
) -> i32 {
    if pp_package_info.is_null() {
        return SEC_E_INVALID_TOKEN;
    }
    let name_bytes = b"Schannel\0";
    let comm_bytes = b"Microsoft Unified Security Protocol Provider\0";
    let base_sz = core::mem::size_of::<SecPkgInfoW>();
    let total = base_sz + (name_bytes.len() + comm_bytes.len()) * 2;
    let raw = host_calloc(1, total) as *mut u8;
    if raw.is_null() {
        return SEC_E_INTERNAL_ERROR;
    }
    let info = raw as *mut SecPkgInfoW;
    let np = raw.add(base_sz) as *mut u16;
    for i in 0..name_bytes.len() {
        *np.add(i) = name_bytes[i] as u16;
    }
    let cp = np.add(name_bytes.len());
    for i in 0..comm_bytes.len() {
        *cp.add(i) = comm_bytes[i] as u16;
    }
    (*info).f_capabilities = 0x0001_07B3;
    (*info).w_version = 1;
    (*info).w_rpcid = 14;
    (*info).cb_max_token = 24576;
    (*info).name = np;
    (*info).comment = cp;
    *pp_package_info = info;
    SEC_E_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumerateSecurityPackagesA(
    pc_packages: *mut u32,
    pp_package_info: *mut *mut SecPkgInfoA,
) -> i32 {
    if !pc_packages.is_null() {
        *pc_packages = 1;
    }
    QuerySecurityPackageInfoA(core::ptr::null(), pp_package_info)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumerateSecurityPackagesW(
    pc_packages: *mut u32,
    pp_package_info: *mut *mut SecPkgInfoW,
) -> i32 {
    if !pc_packages.is_null() {
        *pc_packages = 1;
    }
    QuerySecurityPackageInfoW(core::ptr::null(), pp_package_info)
}
}

static SEC_FN_TABLE_A: SyncCell<SecurityFunctionTable> = SyncCell::new(SecurityFunctionTable {
    dw_version: 1,
    _pad: 0,
    enumerate_security_packages: 0,
    query_credentials_attributes: 0,
    acquire_credentials_handle: 0,
    free_credentials_handle: 0,
    reserved2: 0,
    initialize_security_context: 0,
    accept_security_context: 0,
    complete_auth_token: 0,
    delete_security_context: 0,
    apply_control_token: 0,
    query_context_attributes: 0,
    impersonate_security_context: 0,
    revert_security_context: 0,
    make_signature: 0,
    verify_signature: 0,
    free_context_buffer: 0,
    query_security_package_info: 0,
    reserved3: 0,
    reserved4: 0,
    export_security_context: 0,
    import_security_context: 0,
    add_credentials: 0,
    reserved8: 0,
    query_security_context_token: 0,
    encrypt_message: 0,
    decrypt_message: 0,
    set_context_attributes: 0,
    set_credentials_attributes: 0,
    change_account_password: 0,
    reserved9: 0,
    query_context_attributes_ex: 0,
    query_credentials_attributes_ex: 0,
});

static SEC_FN_TABLE_W: SyncCell<SecurityFunctionTable> = SyncCell::new(SecurityFunctionTable {
    dw_version: 1,
    _pad: 0,
    enumerate_security_packages: 0,
    query_credentials_attributes: 0,
    acquire_credentials_handle: 0,
    free_credentials_handle: 0,
    reserved2: 0,
    initialize_security_context: 0,
    accept_security_context: 0,
    complete_auth_token: 0,
    delete_security_context: 0,
    apply_control_token: 0,
    query_context_attributes: 0,
    impersonate_security_context: 0,
    revert_security_context: 0,
    make_signature: 0,
    verify_signature: 0,
    free_context_buffer: 0,
    query_security_package_info: 0,
    reserved3: 0,
    reserved4: 0,
    export_security_context: 0,
    import_security_context: 0,
    add_credentials: 0,
    reserved8: 0,
    query_security_context_token: 0,
    encrypt_message: 0,
    decrypt_message: 0,
    set_context_attributes: 0,
    set_credentials_attributes: 0,
    change_account_password: 0,
    reserved9: 0,
    query_context_attributes_ex: 0,
    query_credentials_attributes_ex: 0,
});

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitSecurityInterfaceA() -> *mut SecurityFunctionTable {
    let t = &mut *SEC_FN_TABLE_A.get();
    t.dw_version = 1;
    t.enumerate_security_packages = EnumerateSecurityPackagesA as *const () as usize;
    t.acquire_credentials_handle = AcquireCredentialsHandleA as *const () as usize;
    t.free_credentials_handle = FreeCredentialsHandle as *const () as usize;
    t.initialize_security_context = InitializeSecurityContextA as *const () as usize;
    t.complete_auth_token = CompleteAuthToken as *const () as usize;
    t.delete_security_context = DeleteSecurityContext as *const () as usize;
    t.apply_control_token = ApplyControlToken as *const () as usize;
    t.query_context_attributes = QueryContextAttributesA as *const () as usize;
    t.free_context_buffer = FreeContextBuffer as *const () as usize;
    t.query_security_package_info = QuerySecurityPackageInfoA as *const () as usize;
    t.encrypt_message = EncryptMessage as *const () as usize;
    t.decrypt_message = DecryptMessage as *const () as usize;
    t.query_context_attributes_ex = QueryContextAttributesExA as *const () as usize;
    t as *mut SecurityFunctionTable
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn InitSecurityInterfaceW() -> *mut SecurityFunctionTable {
    let t = &mut *SEC_FN_TABLE_W.get();
    t.dw_version = 1;
    t.enumerate_security_packages = EnumerateSecurityPackagesW as *const () as usize;
    t.acquire_credentials_handle = AcquireCredentialsHandleW as *const () as usize;
    t.free_credentials_handle = FreeCredentialsHandle as *const () as usize;
    t.initialize_security_context = InitializeSecurityContextW as *const () as usize;
    t.complete_auth_token = CompleteAuthToken as *const () as usize;
    t.delete_security_context = DeleteSecurityContext as *const () as usize;
    t.apply_control_token = ApplyControlToken as *const () as usize;
    t.query_context_attributes = QueryContextAttributesW as *const () as usize;
    t.free_context_buffer = FreeContextBuffer as *const () as usize;
    t.query_security_package_info = QuerySecurityPackageInfoW as *const () as usize;
    t.encrypt_message = EncryptMessage as *const () as usize;
    t.decrypt_message = DecryptMessage as *const () as usize;
    t.query_context_attributes_ex = QueryContextAttributesExW as *const () as usize;
    t as *mut SecurityFunctionTable
}
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_tls_resolve_symbol(name_ptr: *const u8, name_len: usize) -> usize {
    if name_ptr.is_null() || name_len == 0 {
        return 0;
    }
    let s = core::slice::from_raw_parts(name_ptr, name_len);
    match s {
        b"InitSecurityInterfaceA" => InitSecurityInterfaceA as *const () as usize,
        b"InitSecurityInterfaceW" => InitSecurityInterfaceW as *const () as usize,
        b"AcquireCredentialsHandleA" => AcquireCredentialsHandleA as *const () as usize,
        b"AcquireCredentialsHandleW" => AcquireCredentialsHandleW as *const () as usize,
        b"FreeCredentialsHandle" => FreeCredentialsHandle as *const () as usize,
        b"InitializeSecurityContextA" => InitializeSecurityContextA as *const () as usize,
        b"InitializeSecurityContextW" => InitializeSecurityContextW as *const () as usize,
        b"DeleteSecurityContext" => DeleteSecurityContext as *const () as usize,
        b"EncryptMessage" => EncryptMessage as *const () as usize,
        b"DecryptMessage" => DecryptMessage as *const () as usize,
        b"QueryContextAttributesA" => QueryContextAttributesA as *const () as usize,
        b"QueryContextAttributesW" => QueryContextAttributesW as *const () as usize,
        b"QueryContextAttributesExA" => QueryContextAttributesExA as *const () as usize,
        b"QueryContextAttributesExW" => QueryContextAttributesExW as *const () as usize,
        b"ApplyControlToken" => ApplyControlToken as *const () as usize,
        b"FreeContextBuffer" => FreeContextBuffer as *const () as usize,
        b"CompleteAuthToken" => CompleteAuthToken as *const () as usize,
        b"QuerySecurityPackageInfoA" => QuerySecurityPackageInfoA as *const () as usize,
        b"QuerySecurityPackageInfoW" => QuerySecurityPackageInfoW as *const () as usize,
        b"EnumerateSecurityPackagesA" => EnumerateSecurityPackagesA as *const () as usize,
        b"EnumerateSecurityPackagesW" => EnumerateSecurityPackagesW as *const () as usize,
        _ => 0,
    }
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
