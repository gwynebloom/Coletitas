//! Los PE importan `WinHttp*`; aquí la semántica es `ColeHttp*`.
//! ColeHttp — HTTP(S) nativo de Coletitas (backend sockets + OpenSSL).

use cole_sys::posix::*;
use cole_sys::types::SyncCell;

static SSL_LIB: SyncCell<*mut core::ffi::c_void> = SyncCell::new(core::ptr::null_mut());

unsafe fn get_ssl_sym(name: &[u8]) -> *mut core::ffi::c_void {
    let mut h = *SSL_LIB.get();
    if h.is_null() {
        for cand in [
            b"./dist/backends/libcole-tls-openssl.so\0".as_slice(),
            b"libssl.so.3\0".as_slice(),
            b"libssl.so.1.1\0".as_slice(),
            b"libssl.so\0".as_slice(),
        ] {
            h = dlopen(cand.as_ptr(), 2);
            if !h.is_null() {
                *SSL_LIB.get() = h;
                break;
            }
        }
    }
    if h.is_null() {
        return core::ptr::null_mut();
    }
    dlsym(h, name.as_ptr())
}

#[inline] unsafe fn OPENSSL_init_ssl(opts: u64, settings: *mut core::ffi::c_void) -> i32 {
    let p = get_ssl_sym(b"OPENSSL_init_ssl\0");
    if p.is_null() { return 0; }
    let f: unsafe extern "C" fn(u64, *mut core::ffi::c_void) -> i32 = core::mem::transmute(p);
    f(opts, settings)
}
#[inline] unsafe fn TLS_client_method() -> *mut core::ffi::c_void {
    let p = get_ssl_sym(b"TLS_client_method\0");
    if p.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn() -> *mut core::ffi::c_void = core::mem::transmute(p);
    f()
}
#[inline] unsafe fn SSL_CTX_new(method: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
    let p = get_ssl_sym(b"SSL_CTX_new\0");
    if p.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn(*mut core::ffi::c_void) -> *mut core::ffi::c_void = core::mem::transmute(p);
    f(method)
}
#[inline] unsafe fn SSL_CTX_free(ctx: *mut core::ffi::c_void) {
    let p = get_ssl_sym(b"SSL_CTX_free\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut core::ffi::c_void) = core::mem::transmute(p);
        f(ctx);
    }
}
#[inline] unsafe fn SSL_new(ctx: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
    let p = get_ssl_sym(b"SSL_new\0");
    if p.is_null() { return core::ptr::null_mut(); }
    let f: unsafe extern "C" fn(*mut core::ffi::c_void) -> *mut core::ffi::c_void = core::mem::transmute(p);
    f(ctx)
}
#[inline] unsafe fn SSL_free(ssl: *mut core::ffi::c_void) {
    let p = get_ssl_sym(b"SSL_free\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut core::ffi::c_void) = core::mem::transmute(p);
        f(ssl);
    }
}
#[inline] unsafe fn SSL_set_fd(ssl: *mut core::ffi::c_void, fd: i32) -> i32 {
    let p = get_ssl_sym(b"SSL_set_fd\0");
    if p.is_null() { return 0; }
    let f: unsafe extern "C" fn(*mut core::ffi::c_void, i32) -> i32 = core::mem::transmute(p);
    f(ssl, fd)
}
#[inline] unsafe fn SSL_connect(ssl: *mut core::ffi::c_void) -> i32 {
    let p = get_ssl_sym(b"SSL_connect\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut core::ffi::c_void) -> i32 = core::mem::transmute(p);
    f(ssl)
}
#[inline] unsafe fn SSL_read(ssl: *mut core::ffi::c_void, buf: *mut u8, num: i32) -> i32 {
    let p = get_ssl_sym(b"SSL_read\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut core::ffi::c_void, *mut u8, i32) -> i32 = core::mem::transmute(p);
    f(ssl, buf, num)
}
#[inline] unsafe fn SSL_write(ssl: *mut core::ffi::c_void, buf: *const u8, num: i32) -> i32 {
    let p = get_ssl_sym(b"SSL_write\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut core::ffi::c_void, *const u8, i32) -> i32 = core::mem::transmute(p);
    f(ssl, buf, num)
}
#[inline] unsafe fn SSL_shutdown(ssl: *mut core::ffi::c_void) -> i32 {
    let p = get_ssl_sym(b"SSL_shutdown\0");
    if p.is_null() { return 0; }
    let f: unsafe extern "C" fn(*mut core::ffi::c_void) -> i32 = core::mem::transmute(p);
    f(ssl)
}
#[inline] unsafe fn SSL_CTX_set_verify(ctx: *mut core::ffi::c_void, mode: i32, cb: *mut core::ffi::c_void) {
    let p = get_ssl_sym(b"SSL_CTX_set_verify\0");
    if !p.is_null() {
        let f: unsafe extern "C" fn(*mut core::ffi::c_void, i32, *mut core::ffi::c_void) = core::mem::transmute(p);
        f(ctx, mode, cb);
    }
}
#[inline] unsafe fn SSL_CTX_set_default_verify_paths(ctx: *mut core::ffi::c_void) -> i32 {
    let p = get_ssl_sym(b"SSL_CTX_set_default_verify_paths\0");
    if p.is_null() { return 0; }
    let f: unsafe extern "C" fn(*mut core::ffi::c_void) -> i32 = core::mem::transmute(p);
    f(ctx)
}
#[inline] unsafe fn SSL_ctrl(ssl: *mut core::ffi::c_void, cmd: i32, larg: i64, parg: *mut core::ffi::c_void) -> i64 {
    let p = get_ssl_sym(b"SSL_ctrl\0");
    if p.is_null() { return 0; }
    let f: unsafe extern "C" fn(*mut core::ffi::c_void, i32, i64, *mut core::ffi::c_void) -> i64 = core::mem::transmute(p);
    f(ssl, cmd, larg, parg)
}
#[inline] unsafe fn SSL_get_error(ssl: *mut core::ffi::c_void, ret: i32) -> i32 {
    let p = get_ssl_sym(b"SSL_get_error\0");
    if p.is_null() { return -1; }
    let f: unsafe extern "C" fn(*mut core::ffi::c_void, i32) -> i32 = core::mem::transmute(p);
    f(ssl, ret)
}

use cole_sys::types::{set_last_error, ColeHandle};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

// ---------------------------------------------------------------------------
// libc + OpenSSL (enlace dinámico al .so del sistema)
// ---------------------------------------------------------------------------



const SSL_VERIFY_PEER: i32 = 1;
const SSL_CTRL_SET_TLSEXT_HOSTNAME: i32 = 55;
const TLSEXT_NAMETYPE_HOST_NAME: i64 = 0;

#[inline]
unsafe fn ssl_set_sni(ssl: *mut c_void, host: *const u8) {
    // SSL_set_tlsext_host_name
    SSL_ctrl(
        ssl,
        SSL_CTRL_SET_TLSEXT_HOSTNAME,
        TLSEXT_NAMETYPE_HOST_NAME,
        host as *mut c_void,
    );
}


const AF_UNSPEC: i32 = 0;
const SOCK_STREAM: i32 = 1;
const SOL_SOCKET: i32 = 1;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const SSL_VERIFY_NONE: i32 = 0;



#[repr(C)]
struct TimeVal {
    tv_sec: i64,
    tv_usec: i64,
}

// ---------------------------------------------------------------------------
// Errores Win32 útiles
// ---------------------------------------------------------------------------

const ERROR_SUCCESS: u32 = 0;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_WINHTTP_CANNOT_CONNECT: u32 = 12029;
const ERROR_WINHTTP_CONNECTION_ERROR: u32 = 12030;
const ERROR_WINHTTP_INVALID_URL: u32 = 12005;
const ERROR_WINHTTP_NAME_NOT_RESOLVED: u32 = 12007;
const ERROR_WINHTTP_TIMEOUT: u32 = 12002;
const ERROR_WINHTTP_INTERNAL_ERROR: u32 = 12004;

// WinHttp flags
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
const WINHTTP_QUERY_RAW_HEADERS_CRLF: u32 = 22;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
const WINHTTP_QUERY_CUSTOM: u32 = 65535;

const WINHTTP_CALLBACK_STATUS_RESOLVING_NAME: u32 = 0x0000_0001;
const WINHTTP_CALLBACK_STATUS_NAME_RESOLVED: u32 = 0x0000_0002;
const WINHTTP_CALLBACK_STATUS_CONNECTING_TO_SERVER: u32 = 0x0000_0004;
const WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER: u32 = 0x0000_0008;
const WINHTTP_CALLBACK_STATUS_SENDING_REQUEST: u32 = 0x0000_0010;
const WINHTTP_CALLBACK_STATUS_REQUEST_SENT: u32 = 0x0000_0020;
const WINHTTP_CALLBACK_STATUS_RECEIVING_RESPONSE: u32 = 0x0000_0040;
const WINHTTP_CALLBACK_STATUS_RESPONSE_RECEIVED: u32 = 0x0000_0080;
const WINHTTP_CALLBACK_STATUS_CLOSING_CONNECTION: u32 = 0x0000_0100;
const WINHTTP_CALLBACK_STATUS_CONNECTION_CLOSED: u32 = 0x0000_0200;
const WINHTTP_CALLBACK_STATUS_REDIRECT: u32 = 0x0000_4000;
const WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS: u32 = 0xFFFF_FFFF;

type StatusCb = cole_sys::cole_winapi_ty!(unsafe fn(
    handle: ColeHandle,
    ctx: usize,
    status: u32,
    info: *mut c_void,
    info_len: u32,
));


// ---------------------------------------------------------------------------
// Objetos ColeHttp
// ---------------------------------------------------------------------------

const KIND_SESSION: u32 = 1;
const KIND_CONNECT: u32 = 2;
const KIND_REQUEST: u32 = 3;
const MAGIC: u32 = 0xC01E_1771;

struct ColeHttpSession {
    magic: u32,
    kind: u32,
    agent: [u8; 128],
    resolve_ms: u32,
    connect_ms: u32,
    send_ms: u32,
    recv_ms: u32,
    callback: usize, // WINHTTP_STATUS_CALLBACK
    callback_ctx: usize,
    notify_flags: u32,
}

struct ColeHttpConnect {
    magic: u32,
    kind: u32,
    session: *mut ColeHttpSession,
    host: [u8; 256],
    port: u16,
    secure_default: bool,
}

struct ColeHttpRequest {
    magic: u32,
    kind: u32,
    conn: *mut ColeHttpConnect,
    verb: [u8; 16],
    path: [u8; 1024],
    extra_headers: [u8; 2048],
    extra_headers_len: usize,
    flags: u32,
    fd: i32,
    ssl: *mut c_void,
    ssl_ctx: *mut c_void,
    resp: *mut u8,
    resp_len: usize,
    resp_cap: usize,
    body_off: usize,
    body_pos: usize,
    status_code: u32,
    sent: bool,
    received: bool,
    /// Headers ya enviados; body puede ir con WriteData
    headers_sent: bool,
    expect_body: u32,
    body_sent: u32,
    disable_redirect: bool,
    secure_ignore_cert: bool,
    redirect_count: u32,
}

static SSL_READY: AtomicU32 = AtomicU32::new(0);


unsafe fn fire_status(sess: *mut ColeHttpSession, handle: ColeHandle, status: u32, info: *mut c_void, info_len: u32) {
    if sess.is_null() {
        return;
    }
    let cb = (*sess).callback;
    if cb == 0 {
        return;
    }
    let flags = (*sess).notify_flags;
    if flags != 0
        && flags != WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS
        && (flags & status) == 0
    {
        return;
    }
    let f: StatusCb = core::mem::transmute(cb);
    f(handle, (*sess).callback_ctx, status, info, info_len);
}

fn header_value(resp: *const u8, hdr_end: usize, name: &[u8], out: &mut [u8]) -> usize {
    // busca "Name: value" case-insensitive hasta hdr_end
    let mut i = 0usize;
    unsafe {
        while i < hdr_end {
            let mut m = true;
            for (k, &nc) in name.iter().enumerate() {
                if i + k >= hdr_end {
                    m = false;
                    break;
                }
                let c = *resp.add(i + k);
                let cl = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
                let nl = if nc >= b'A' && nc <= b'Z' { nc + 32 } else { nc };
                if cl != nl {
                    m = false;
                    break;
                }
            }
            if m && i + name.len() < hdr_end {
                let mut j = i + name.len();
                while j < hdr_end && (*resp.add(j) == b':' || *resp.add(j) == b' ') {
                    if *resp.add(j) == b':' {
                        j += 1;
                        while j < hdr_end && *resp.add(j) == b' ' {
                            j += 1;
                        }
                        let mut o = 0usize;
                        while j < hdr_end && o + 1 < out.len() {
                            let c = *resp.add(j);
                            if c == b'\r' || c == b'\n' {
                                break;
                            }
                            out[o] = c;
                            o += 1;
                            j += 1;
                        }
                        out[o] = 0;
                        return o;
                    }
                    j += 1;
                }
            }
            // next line
            while i < hdr_end && *resp.add(i) != b'\n' {
                i += 1;
            }
            if i < hdr_end {
                i += 1;
            }
        }
    }
    0
}

fn ensure_ssl() {
    if SSL_READY.load(Ordering::Acquire) == 0 {
        unsafe {
            let _ = OPENSSL_init_ssl(0, ptr::null_mut());
        }
        SSL_READY.store(1, Ordering::Release);
    }
}

fn set_sock_timeouts(fd: i32, send_ms: u32, recv_ms: u32) {
    unsafe {
        let st = TimeVal {
            tv_sec: (send_ms / 1000) as i64,
            tv_usec: ((send_ms % 1000) * 1000) as i64,
        };
        let rt = TimeVal {
            tv_sec: (recv_ms / 1000) as i64,
            tv_usec: ((recv_ms % 1000) * 1000) as i64,
        };
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &st as *const _ as *const c_void,
            core::mem::size_of::<TimeVal>() as u32,
        );
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &rt as *const _ as *const c_void,
            core::mem::size_of::<TimeVal>() as u32,
        );
    }
}

fn copy_cstr(dst: &mut [u8], src: *const u16) {
    if src.is_null() {
        dst[0] = 0;
        return;
    }
    let mut i = 0usize;
    unsafe {
        while i + 1 < dst.len() {
            let w = *src.add(i);
            if w == 0 {
                break;
            }
            dst[i] = if w < 128 { w as u8 } else { b'?' };
            i += 1;
        }
    }
    dst[i] = 0;
}

fn copy_cstr_a(dst: &mut [u8], src: *const u8) {
    if src.is_null() {
        dst[0] = 0;
        return;
    }
    let mut i = 0usize;
    unsafe {
        while i + 1 < dst.len() {
            let c = *src.add(i);
            if c == 0 {
                break;
            }
            dst[i] = c;
            i += 1;
        }
    }
    dst[i] = 0;
}

fn utf16_to_utf8(dst: &mut [u8], src: *const u16, max_chars: usize) -> usize {
    if src.is_null() || dst.is_empty() {
        return 0;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    unsafe {
        while i < max_chars && o + 1 < dst.len() {
            let w = *src.add(i);
            if w == 0 {
                break;
            }
            if w < 128 {
                dst[o] = w as u8;
                o += 1;
            } else if w < 0x800 && o + 2 < dst.len() {
                dst[o] = 0xC0 | ((w >> 6) as u8);
                dst[o + 1] = 0x80 | ((w & 0x3F) as u8);
                o += 2;
            } else if o + 3 < dst.len() {
                dst[o] = 0xE0 | ((w >> 12) as u8);
                dst[o + 1] = 0x80 | (((w >> 6) & 0x3F) as u8);
                dst[o + 2] = 0x80 | ((w & 0x3F) as u8);
                o += 3;
            }
            i += 1;
        }
    }
    if o < dst.len() {
        dst[o] = 0;
    }
    o
}

fn cstr_len(s: &[u8]) -> usize {
    s.iter().position(|&c| c == 0).unwrap_or(s.len())
}


// ---------------------------------------------------------------------------
// Proxy del entorno Linux (http_proxy / https_proxy / no_proxy)
// ---------------------------------------------------------------------------

struct EnvProxy {
    host: [u8; 256],
    port: u16,
    user: [u8; 64],
    pass: [u8; 64],
    present: bool,
}


fn b64_encode(input: &[u8], out: &mut [u8]) -> usize {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut i = 0usize;
    let mut o = 0usize;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        if o + 4 > out.len() {
            break;
        }
        out[o] = T[((n >> 18) & 63) as usize];
        out[o + 1] = T[((n >> 12) & 63) as usize];
        out[o + 2] = if i + 1 < input.len() {
            T[((n >> 6) & 63) as usize]
        } else {
            b'='
        };
        out[o + 3] = if i + 2 < input.len() {
            T[(n & 63) as usize]
        } else {
            b'='
        };
        o += 4;
        i += 3;
    }
    o
}

fn decode_chunked_body(raw: *const u8, raw_len: usize, out_buf: *mut u8, out_cap: usize) -> usize {
    // returns decoded length
    let mut i = 0usize;
    let mut o = 0usize;
    unsafe {
        while i < raw_len {
            // read chunk size hex
            let mut size: usize = 0;
            while i < raw_len {
                let c = *raw.add(i);
                i += 1;
                if c == b'\n' {
                    break;
                }
                if c == b'\r' {
                    continue;
                }
                size *= 16;
                if c >= b'0' && c <= b'9' {
                    size += (c - b'0') as usize;
                } else if c >= b'a' && c <= b'f' {
                    size += (c - b'a' + 10) as usize;
                } else if c >= b'A' && c <= b'F' {
                    size += (c - b'A' + 10) as usize;
                }
            }
            if size == 0 {
                break;
            }
            if i + size > raw_len {
                size = raw_len - i;
            }
            if o + size <= out_cap {
                core::ptr::copy_nonoverlapping(raw.add(i), out_buf.add(o), size);
                o += size;
            }
            i += size;
            // skip trailing CRLF
            if i < raw_len && *raw.add(i) == b'\r' {
                i += 1;
            }
            if i < raw_len && *raw.add(i) == b'\n' {
                i += 1;
            }
        }
    }
    o
}

fn env_get(name: &[u8]) -> *mut u8 {
    unsafe { getenv(name.as_ptr()) }
}

fn parse_proxy_url(url: *const u8, out: &mut EnvProxy) {
    out.present = false;
    out.port = 8080;
    out.host = [0u8; 256];
    out.user = [0u8; 64];
    out.pass = [0u8; 64];
    if url.is_null() {
        return;
    }
    unsafe {
        let mut s = url;
        let mut j = 0usize;
        while *url.add(j) != 0 && j < 64 {
            if *url.add(j) == b':'
                && *url.add(j + 1) == b'/'
                && *url.add(j + 2) == b'/'
            {
                s = url.add(j + 3);
                break;
            }
            j += 1;
        }
        // user:pass@host
        let mut at = s;
        let mut k = 0usize;
        let mut found_at = false;
        while *s.add(k) != 0 && *s.add(k) != b'/' && k < 256 {
            if *s.add(k) == b'@' {
                found_at = true;
                at = s.add(k);
                break;
            }
            k += 1;
        }
        let mut host_start = s;
        if found_at {
            // parse user:pass
            let mut ui = 0usize;
            let mut pi = 0usize;
            let mut in_pass = false;
            let mut q = s;
            while q != at {
                let c = *q;
                if !in_pass && c == b':' {
                    in_pass = true;
                } else if !in_pass {
                    if ui + 1 < 64 {
                        out.user[ui] = c;
                        ui += 1;
                    }
                } else if pi + 1 < 64 {
                    out.pass[pi] = c;
                    pi += 1;
                }
                q = q.add(1);
            }
            out.user[ui] = 0;
            out.pass[pi] = 0;
            host_start = at.add(1);
        }
        let mut hi = 0usize;
        let mut port: u16 = 0;
        let mut saw_port = false;
        let mut q = host_start;
        while *q != 0 && *q != b'/' && hi + 1 < 256 {
            if *q == b':' {
                saw_port = true;
                q = q.add(1);
                while *q >= b'0' && *q <= b'9' {
                    port = port.wrapping_mul(10).wrapping_add((*q - b'0') as u16);
                    q = q.add(1);
                }
                break;
            }
            out.host[hi] = *q;
            hi += 1;
            q = q.add(1);
        }
        out.host[hi] = 0;
        out.port = if saw_port && port != 0 { port } else { 8080 };
        out.present = hi > 0;
    }
}

fn load_proxy_for(secure: bool) -> EnvProxy {
    let mut ep = EnvProxy {
        host: [0u8; 256],
        port: 8080,
        user: [0u8; 64],
        pass: [0u8; 64],
        present: false,
    };
    let p = if secure {
        let a = env_get(b"https_proxy\0");
        if !a.is_null() {
            a
        } else {
            env_get(b"HTTPS_PROXY\0")
        }
    } else {
        let a = env_get(b"http_proxy\0");
        if !a.is_null() {
            a
        } else {
            env_get(b"HTTP_PROXY\0")
        }
    };
    // fallback: http_proxy para ambos si no hay https_proxy
    let p = if p.is_null() && secure {
        let a = env_get(b"http_proxy\0");
        if !a.is_null() {
            a
        } else {
            env_get(b"HTTP_PROXY\0")
        }
    } else {
        p
    };
    if !p.is_null() {
        parse_proxy_url(p, &mut ep);
    }
    ep
}

fn host_in_no_proxy(host: &[u8]) -> bool {
    let np = {
        let a = env_get(b"no_proxy\0");
        if !a.is_null() {
            a
        } else {
            env_get(b"NO_PROXY\0")
        }
    };
    if np.is_null() {
        return false;
    }
    let host_len = cstr_len(host);
    unsafe {
        // lista separada por comas
        let mut start = np;
        loop {
            while *start == b' ' {
                start = start.add(1);
            }
            if *start == 0 {
                break;
            }
            if *start == b'*' {
                return true;
            }
            let mut end = start;
            while *end != 0 && *end != b',' {
                end = end.add(1);
            }
            let mut elen = end.offset_from(start) as usize;
            while elen > 0 && *start.add(elen - 1) == b' ' {
                elen -= 1;
            }
            // match exacto o sufijo (.domain)
            if elen > 0 && elen <= host_len {
                let mut ok = true;
                let off = host_len - elen;
                // si el patrón empieza por '.', o match completo
                for i in 0..elen {
                    let a = *start.add(i);
                    let b = host[off + i];
                    let al = if a >= b'A' && a <= b'Z' { a + 32 } else { a };
                    let bl = if b >= b'A' && b <= b'Z' { b + 32 } else { b };
                    if al != bl {
                        ok = false;
                        break;
                    }
                }
                if ok && (off == 0 || host[off - 1] == b'.' || *start == b'.') {
                    return true;
                }
            }
            if *end == 0 {
                break;
            }
            start = end.add(1);
        }
    }
    false
}

fn utf8_to_utf16_alloc(src: &[u8]) -> *mut u16 {
    
    let n = cstr_len(src);
    unsafe {
        let p = malloc((n + 1) * 2) as *mut u16;
        if p.is_null() {
            return core::ptr::null_mut();
        }
        for i in 0..n {
            *p.add(i) = src[i] as u16;
        }
        *p.add(n) = 0;
        p
    }
}

unsafe fn tcp_connect(host: *const u8, port: u16, send_ms: u32, recv_ms: u32) -> Result<i32, u32> {
    let mut port_s = [0u8; 8];
    let mut n = port;
    let mut i = 0usize;
    if n == 0 {
        port_s[0] = b'0';
        i = 1;
    } else {
        let mut tmp = [0u8; 8];
        let mut t = 0usize;
        while n > 0 {
            tmp[t] = b'0' + (n % 10) as u8;
            n /= 10;
            t += 1;
        }
        while t > 0 {
            t -= 1;
            port_s[i] = tmp[t];
            i += 1;
        }
    }
    port_s[i] = 0;

    let hints = AddrInfo {
        ai_flags: 0,
        ai_family: AF_UNSPEC,
        ai_socktype: SOCK_STREAM,
        ai_protocol: 0,
        ai_addrlen: 0,
        ai_addr: ptr::null_mut(),
        ai_canonname: ptr::null_mut(),
        ai_next: ptr::null_mut(),
    };
    let mut res: *mut AddrInfo = ptr::null_mut();
    let gai = getaddrinfo(host, port_s.as_ptr(), &hints, &mut res);
    if gai != 0 || res.is_null() {
        return Err(ERROR_WINHTTP_NAME_NOT_RESOLVED);
    }
    let mut fd = -1i32;
    let mut ai = res;
    while !ai.is_null() {
        fd = socket((*ai).ai_family, (*ai).ai_socktype, (*ai).ai_protocol);
        if fd >= 0 {
            set_sock_timeouts(fd, send_ms, recv_ms);
            if connect(fd, (*ai).ai_addr, (*ai).ai_addrlen) == 0 {
                break;
            }
            close(fd);
            fd = -1;
        }
        ai = (*ai).ai_next;
    }
    freeaddrinfo(res);
    if fd < 0 {
        Err(ERROR_WINHTTP_CANNOT_CONNECT)
    } else {
        Ok(fd)
    }
}

unsafe fn io_write(req: &ColeHttpRequest, buf: *const u8, len: usize) -> isize {
    if !req.ssl.is_null() {
        SSL_write(req.ssl, buf, len as i32) as isize
    } else {
        send(req.fd, buf, len, 0)
    }
}

unsafe fn io_read(req: &ColeHttpRequest, buf: *mut u8, len: usize) -> isize {
    if !req.ssl.is_null() {
        SSL_read(req.ssl, buf, len as i32) as isize
    } else {
        recv(req.fd, buf, len, 0)
    }
}

unsafe fn grow_resp(req: *mut ColeHttpRequest, need: usize) -> bool {
    let r = &mut *req;
    if r.resp_len + need <= r.resp_cap {
        return true;
    }
    let ncap = (r.resp_cap * 2 + need).max(4096).max(r.resp_len + need);
    
    let np = if r.resp.is_null() {
        malloc(ncap)
    } else {
        realloc(r.resp as *mut c_void, ncap)
    };
    if np.is_null() {
        return false;
    }
    r.resp = np as *mut u8;
    r.resp_cap = ncap;
    true
}

// ---------------------------------------------------------------------------
// API ColeHttp (exports WinHttp* con el mismo ABI)
// ---------------------------------------------------------------------------

// `ColeHttpOpen` / `WinHttpOpen`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpOpen(
    agent: *const u16,
    _access_type: u32,
    _proxy: *const u16,
    _proxy_bypass: *const u16,
    _flags: u32,
) -> ColeHandle {
    
    let p = malloc(core::mem::size_of::<ColeHttpSession>()) as *mut ColeHttpSession;
    if p.is_null() {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    }
    ptr::write_bytes(p as *mut u8, 0, core::mem::size_of::<ColeHttpSession>());
    (*p).magic = MAGIC;
    (*p).kind = KIND_SESSION;
    copy_cstr(&mut (*p).agent, agent);
    if (*p).agent[0] == 0 {
        let def = b"Coletitas-HTTP/1.0\0";
        (&mut (*p).agent)[..def.len()].copy_from_slice(def);
    }
    (*p).resolve_ms = 30_000;
    (*p).connect_ms = 30_000;
    (*p).send_ms = 30_000;
    (*p).recv_ms = 30_000;
    p as ColeHandle
}
}

// `ColeHttpConnect` / `WinHttpConnect`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpConnect(
    session: ColeHandle,
    server: *const u16,
    port: u16,
    _reserved: u32,
) -> ColeHandle {
    
    let s = session as *mut ColeHttpSession;
    if s.is_null() || (*s).magic != MAGIC || (*s).kind != KIND_SESSION {
        set_last_error(ERROR_INVALID_HANDLE);
        return ptr::null_mut();
    }
    if server.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    let p = malloc(core::mem::size_of::<ColeHttpConnect>()) as *mut ColeHttpConnect;
    if p.is_null() {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    }
    ptr::write_bytes(p as *mut u8, 0, core::mem::size_of::<ColeHttpConnect>());
    (*p).magic = MAGIC;
    (*p).kind = KIND_CONNECT;
    (*p).session = s;
    copy_cstr(&mut (*p).host, server);
    (*p).port = if port == 0 { 80 } else { port };
    (*p).secure_default = (*p).port == 443;
    p as ColeHandle
}
}

// `ColeHttpOpenRequest` / `WinHttpOpenRequest`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpOpenRequest(
    connect: ColeHandle,
    verb: *const u16,
    object_name: *const u16,
    _version: *const u16,
    _referrer: *const u16,
    _accept_types: *const *const u16,
    flags: u32,
) -> ColeHandle {
    
    let c = connect as *mut ColeHttpConnect;
    if c.is_null() || (*c).magic != MAGIC || (*c).kind != KIND_CONNECT {
        set_last_error(ERROR_INVALID_HANDLE);
        return ptr::null_mut();
    }
    let p = malloc(core::mem::size_of::<ColeHttpRequest>()) as *mut ColeHttpRequest;
    if p.is_null() {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return ptr::null_mut();
    }
    ptr::write_bytes(p as *mut u8, 0, core::mem::size_of::<ColeHttpRequest>());
    (*p).magic = MAGIC;
    (*p).kind = KIND_REQUEST;
    (*p).conn = c;
    (*p).flags = flags;
    (*p).fd = -1;
    if verb.is_null() {
        let g = b"GET\0";
        (&mut (*p).verb)[..g.len()].copy_from_slice(g);
    } else {
        copy_cstr(&mut (*p).verb, verb);
    }
    if object_name.is_null() {
        (*p).path[0] = b'/';
        (*p).path[1] = 0;
    } else {
        copy_cstr(&mut (*p).path, object_name);
        if (*p).path[0] == 0 {
            (*p).path[0] = b'/';
            (*p).path[1] = 0;
        }
    }
    p as ColeHandle
}
}

// `ColeHttpAddRequestHeaders` / `WinHttpAddRequestHeaders`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpAddRequestHeaders(
    request: ColeHandle,
    headers: *const u16,
    headers_len: u32,
    _modifiers: u32,
) -> i32 {
    let r = request as *mut ColeHttpRequest;
    if r.is_null() || (*r).magic != MAGIC || (*r).kind != KIND_REQUEST {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if headers.is_null() {
        return 1;
    }
    let max = if headers_len == 0xFFFF_FFFF {
        1024
    } else {
        headers_len as usize
    };
    let mut tmp = [0u8; 2048];
    let n = utf16_to_utf8(&mut tmp, headers, max);
    let r = &mut *r;
    if r.extra_headers_len + n + 2 >= r.extra_headers.len() {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    r.extra_headers[r.extra_headers_len..r.extra_headers_len + n]
        .copy_from_slice(&tmp[..n]);
    r.extra_headers_len += n;
    if n > 0 && tmp[n - 1] != b'\n' {
        r.extra_headers[r.extra_headers_len] = b'\r';
        r.extra_headers[r.extra_headers_len + 1] = b'\n';
        r.extra_headers_len += 2;
    }
    1
}
}

// `ColeHttpSendRequest` / `WinHttpSendRequest`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpSendRequest(
    request: ColeHandle,
    headers: *const u16,
    headers_len: u32,
    optional: *mut c_void,
    optional_len: u32,
    total_length: u32,
    _context: usize,
) -> i32 {
    let r = request as *mut ColeHttpRequest;
    if r.is_null() || (*r).magic != MAGIC || (*r).kind != KIND_REQUEST {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if !headers.is_null() {
        ColeHttpAddRequestHeaders(request, headers, headers_len, 0);
    }

    let conn = (*r).conn;
    let sess = (*conn).session;
    let secure = ((*r).flags & WINHTTP_FLAG_SECURE) != 0 || (*conn).secure_default;
    let port = if (*conn).port != 0 {
        (*conn).port
    } else if secure {
        443
    } else {
        80
    };

    let use_proxy = {
        let ep = load_proxy_for(secure);
        ep.present && !host_in_no_proxy(&(*conn).host)
    };
    let ep = load_proxy_for(secure);

    let (fd, via_proxy) = if use_proxy && ep.present {
        match tcp_connect(
            ep.host.as_ptr(),
            ep.port,
            (*sess).connect_ms,
            (*sess).recv_ms,
        ) {
            Ok(f) => (f, true),
            Err(e) => {
                set_last_error(e);
                return 0;
            }
        }
    } else {
        match tcp_connect(
            (*conn).host.as_ptr(),
            port,
            (*sess).connect_ms,
            (*sess).recv_ms,
        ) {
            Ok(f) => (f, false),
            Err(e) => {
                set_last_error(e);
                return 0;
            }
        }
    };
    (*r).fd = fd;
    set_sock_timeouts(fd, (*sess).send_ms, (*sess).recv_ms);
    fire_status(
        sess,
        request,
        WINHTTP_CALLBACK_STATUS_CONNECTED_TO_SERVER,
        core::ptr::null_mut(),
        0,
    );
    fire_status(
        sess,
        request,
        WINHTTP_CALLBACK_STATUS_SENDING_REQUEST,
        core::ptr::null_mut(),
        0,
    );

    if via_proxy && secure {
        let mut creq = [0u8; 512];
        let mut o = 0usize;
        let pushc = |dst: &mut [u8], o: &mut usize, src: &[u8]| {
            if *o + src.len() < dst.len() {
                dst[*o..*o + src.len()].copy_from_slice(src);
                *o += src.len();
            }
        };
        pushc(&mut creq, &mut o, b"CONNECT ");
        let hl = cstr_len(&(*conn).host);
        pushc(&mut creq, &mut o, &(&(*conn).host)[..hl]);
        pushc(&mut creq, &mut o, b":");
        let mut ps = [0u8; 8];
        let mut pn = port;
        let mut pi = 0usize;
        let mut tmp = [0u8; 8];
        let mut ti = 0usize;
        if pn == 0 {
            ps[0] = b'0';
            pi = 1;
        } else {
            while pn > 0 {
                tmp[ti] = b'0' + (pn % 10) as u8;
                pn /= 10;
                ti += 1;
            }
            while ti > 0 {
                ti -= 1;
                ps[pi] = tmp[ti];
                pi += 1;
            }
        }
        pushc(&mut creq, &mut o, &ps[..pi]);
        pushc(&mut creq, &mut o, b" HTTP/1.1
Host: ");
        pushc(&mut creq, &mut o, &(&(*conn).host)[..hl]);
        pushc(&mut creq, &mut o, b"

");
        if send(fd, creq.as_ptr(), o, 0) < 0 {
            set_last_error(ERROR_WINHTTP_CANNOT_CONNECT);
            return 0;
        }
        let mut resp = [0u8; 256];
        let n = recv(fd, resp.as_mut_ptr(), resp.len(), 0);
        if n < 12 || resp[9] != b'2' {
            set_last_error(ERROR_WINHTTP_CANNOT_CONNECT);
            return 0;
        }
    }

    let abs_path = via_proxy && !secure;

    if secure {
        ensure_ssl();
        let method = TLS_client_method();
        let ctx = SSL_CTX_new(method);
        if ctx.is_null() {
            close(fd);
            (*r).fd = -1;
            set_last_error(ERROR_WINHTTP_INTERNAL_ERROR);
            return 0;
        }
        let _ = SSL_CTX_set_default_verify_paths(ctx);
        if (*r).secure_ignore_cert {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, ptr::null_mut());
        } else {
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, ptr::null_mut());
        }
        let ssl = SSL_new(ctx);
        if ssl.is_null() {
            SSL_CTX_free(ctx);
            close(fd);
            (*r).fd = -1;
            set_last_error(ERROR_WINHTTP_INTERNAL_ERROR);
            return 0;
        }
        SSL_set_fd(ssl, fd);
        ssl_set_sni(ssl, (*conn).host.as_ptr());
        if SSL_connect(ssl) != 1 {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            close(fd);
            (*r).fd = -1;
            set_last_error(ERROR_WINHTTP_CANNOT_CONNECT);
            return 0;
        }
        (*r).ssl = ssl;
        (*r).ssl_ctx = ctx;
    }

    // Construir request HTTP/1.1
    let mut reqbuf = [0u8; 4096];
    let mut o = 0usize;
    let push = |dst: &mut [u8], o: &mut usize, src: &[u8]| {
        let n = src.len();
        if *o + n < dst.len() {
            dst[*o..*o + n].copy_from_slice(src);
            *o += n;
        }
    };
    let verb_len = cstr_len(&(*r).verb);
    let path_len = cstr_len(&(*r).path);
    let host_len = cstr_len(&(*conn).host);
    let agent_len = cstr_len(&(*sess).agent);

    push(&mut reqbuf, &mut o, &(&(*r).verb)[..verb_len]);
    push(&mut reqbuf, &mut o, b" ");
    if abs_path {
        push(&mut reqbuf, &mut o, b"http://");
        push(&mut reqbuf, &mut o, &(&(*conn).host)[..host_len]);
        if port != 80 {
            push(&mut reqbuf, &mut o, b":");
            // port digits
            let mut ps = [0u8; 8];
            let mut pn = port;
            let mut pi = 0usize;
            let mut tmp = [0u8; 8];
            let mut ti = 0usize;
            if pn == 0 {
                ps[0] = b'0';
                pi = 1;
            } else {
                while pn > 0 {
                    tmp[ti] = b'0' + (pn % 10) as u8;
                    pn /= 10;
                    ti += 1;
                }
                while ti > 0 {
                    ti -= 1;
                    ps[pi] = tmp[ti];
                    pi += 1;
                }
            }
            push(&mut reqbuf, &mut o, &ps[..pi]);
        }
    }
    push(&mut reqbuf, &mut o, &(&(*r).path)[..path_len]);
    push(&mut reqbuf, &mut o, b" HTTP/1.1\r\nHost: ");
    push(&mut reqbuf, &mut o, &(&(*conn).host)[..host_len]);
    if (secure && port != 443) || (!secure && port != 80) {
        push(&mut reqbuf, &mut o, b":");
        let mut ps = [0u8; 8];
        let mut pn = port;
        let mut pi = 0usize;
        let mut tmp = [0u8; 8];
        let mut t = 0usize;
        if pn == 0 {
            ps[0] = b'0';
            pi = 1;
        } else {
            while pn > 0 {
                tmp[t] = b'0' + (pn % 10) as u8;
                pn /= 10;
                t += 1;
            }
            while t > 0 {
                t -= 1;
                ps[pi] = tmp[t];
                pi += 1;
            }
        }
        push(&mut reqbuf, &mut o, &ps[..pi]);
    }
    push(&mut reqbuf, &mut o, b"\r\nUser-Agent: ");
    push(&mut reqbuf, &mut o, &(&(*sess).agent)[..agent_len]);
    push(&mut reqbuf, &mut o, b"\r\nConnection: close\r\n");

    if via_proxy && cstr_len(&ep.user) > 0 {
        let mut cred = [0u8; 128];
        let ul = cstr_len(&ep.user);
        let pl = cstr_len(&ep.pass);
        cred[..ul].copy_from_slice(&ep.user[..ul]);
        cred[ul] = b':';
        cred[ul + 1..ul + 1 + pl].copy_from_slice(&ep.pass[..pl]);
        let mut b64 = [0u8; 200];
        let bl = b64_encode(&cred[..ul + 1 + pl], &mut b64);
        push(&mut reqbuf, &mut o, b"Proxy-Authorization: Basic ");
        push(&mut reqbuf, &mut o, &b64[..bl]);
        push(&mut reqbuf, &mut o, b"\r\n");
    }
    if (*r).extra_headers_len > 0 {
        push(
            &mut reqbuf,
            &mut o,
            &(&(*r).extra_headers)[..(*r).extra_headers_len],
        );
    }
    let body_len = if total_length != 0 {
        total_length
    } else {
        optional_len
    };
    if body_len > 0 {
        push(&mut reqbuf, &mut o, b"Content-Length: ");
        let mut num = [0u8; 16];
        let mut v = body_len;
        let mut ti = 0usize;
        let mut tmp = [0u8; 16];
        if v == 0 {
            num[0] = b'0';
            ti = 1;
        } else {
            while v > 0 {
                tmp[ti] = b'0' + (v % 10) as u8;
                v /= 10;
                ti += 1;
            }
            let mut j = 0usize;
            while ti > 0 {
                ti -= 1;
                num[j] = tmp[ti];
                j += 1;
            }
            ti = j;
        }
        push(&mut reqbuf, &mut o, &num[..ti]);
        push(&mut reqbuf, &mut o, b"\r\n");
    }
    push(&mut reqbuf, &mut o, b"\r\n");

    if io_write(&*r, reqbuf.as_ptr(), o) < 0 {
        set_last_error(ERROR_WINHTTP_CONNECTION_ERROR);
        return 0;
    }
    if body_len > 0 && !optional.is_null() {
        let n = optional_len.min(body_len) as usize;
        if io_write(&*r, optional as *const u8, n) < 0 {
            set_last_error(ERROR_WINHTTP_CONNECTION_ERROR);
            return 0;
        }
    }
    (*r).sent = true;
    (*r).headers_sent = true;
    set_last_error(ERROR_SUCCESS);
    1
}
}

// `ColeHttpReceiveResponse` / `WinHttpReceiveResponse`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpReceiveResponse(
    request: ColeHandle,
    _reserved: *mut c_void,
) -> i32 {
    let r = request as *mut ColeHttpRequest;
    if r.is_null() || (*r).magic != MAGIC || (*r).kind != KIND_REQUEST {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if !(*r).sent {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // Leer toda la respuesta
    let mut chunk = [0u8; 8192];
    loop {
        let n = io_read(&*r, chunk.as_mut_ptr(), chunk.len());
        if n < 0 {
            set_last_error(ERROR_WINHTTP_TIMEOUT);
            return 0;
        }
        if n == 0 {
            break;
        }
        let n = n as usize;
        if !grow_resp(r, n) {
            set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return 0;
        }
        let rr = &mut *r;
        ptr::copy_nonoverlapping(chunk.as_ptr(), rr.resp.add(rr.resp_len), n);
        rr.resp_len += n;
        if rr.resp_len > 64 * 1024 * 1024 {
            break; // límite de seguridad 64 MiB
        }
    }

    // Separar headers / body
    let rr = &mut *r;
    let mut sep = 0usize;
    while sep + 3 < rr.resp_len {
        let a = *rr.resp.add(sep);
        let b = *rr.resp.add(sep + 1);
        let c = *rr.resp.add(sep + 2);
        let d = *rr.resp.add(sep + 3);
        if a == b'\r' && b == b'\n' && c == b'\r' && d == b'\n' {
            sep += 4;
            break;
        }
        sep += 1;
    }
    rr.body_off = sep.min(rr.resp_len);
    rr.body_pos = rr.body_off;

    // ¿chunked?
    let mut chunked = false;
    {
        let mut i = 0usize;
        while i + 18 < rr.body_off {
            // Transfer-Encoding: chunked
            let p = rr.resp.add(i);
            if (*p == b'T' || *p == b't')
                && i + 17 < rr.body_off
            {
                // naive scan
            }
            i += 1;
        }
        let hdr = core::slice::from_raw_parts(rr.resp, rr.body_off);
        let mut j = 0usize;
        while j + 8 < hdr.len() {
            if hdr[j..].len() >= 26 {
                let sl = &hdr[j..];
                // case-insensitive "transfer-encoding"
                // simplified: look for "chunked"
            }
            j += 1;
        }
        // buscar "chunked" en headers
        let mut j = 0usize;
        while j + 7 < rr.body_off {
            let a = *rr.resp.add(j) | 0x20;
            if a == b'c'
                && (*rr.resp.add(j + 1) | 0x20) == b'h'
                && (*rr.resp.add(j + 2) | 0x20) == b'u'
                && (*rr.resp.add(j + 3) | 0x20) == b'n'
                && (*rr.resp.add(j + 4) | 0x20) == b'k'
                && (*rr.resp.add(j + 5) | 0x20) == b'e'
                && (*rr.resp.add(j + 6) | 0x20) == b'd'
            {
                chunked = true;
                break;
            }
            j += 1;
        }
    }
    if chunked && rr.body_off < rr.resp_len {
        
        let body_len = rr.resp_len - rr.body_off;
        let tmp = malloc(body_len) as *mut u8;
        if !tmp.is_null() {
            let decoded = decode_chunked_body(rr.resp.add(rr.body_off), body_len, tmp, body_len);
            core::ptr::copy_nonoverlapping(tmp, rr.resp.add(rr.body_off), decoded);
            rr.resp_len = rr.body_off + decoded;
            free(tmp as *mut c_void);
        }
    }

    // Status code
    rr.status_code = 0;
    if rr.resp_len >= 12 {
        // HTTP/1.x NNN
        let mut i = 0usize;
        while i + 2 < rr.body_off && *rr.resp.add(i) != b' ' {
            i += 1;
        }
        if i + 3 < rr.body_off {
            let d0 = *rr.resp.add(i + 1);
            let d1 = *rr.resp.add(i + 2);
            let d2 = *rr.resp.add(i + 3);
            if d0 >= b'0' && d0 <= b'9' {
                rr.status_code =
                    ((d0 - b'0') as u32) * 100 + ((d1 - b'0') as u32) * 10 + ((d2 - b'0') as u32);
            }
        }
    }
    rr.received = true;

    // Follow redirects (301/302/303/307/308) salvo política disable
    let code = rr.status_code;
    let is_redir = matches!(code, 301 | 302 | 303 | 307 | 308);
    if is_redir && !rr.disable_redirect && rr.redirect_count < 8 {
        let mut loc = [0u8; 1024];
        let ln = header_value(rr.resp, rr.body_off, b"Location", &mut loc);
        if ln > 0 {
            fire_status(
                (*rr.conn).session,
                request,
                WINHTTP_CALLBACK_STATUS_REDIRECT,
                loc.as_mut_ptr() as *mut c_void,
                ln as u32,
            );
            // Cerrar conexión actual
            if !rr.ssl.is_null() {
                SSL_shutdown(rr.ssl);
                SSL_free(rr.ssl);
                rr.ssl = core::ptr::null_mut();
            }
            if !rr.ssl_ctx.is_null() {
                SSL_CTX_free(rr.ssl_ctx);
                rr.ssl_ctx = core::ptr::null_mut();
            }
            if rr.fd >= 0 {
                close(rr.fd);
                rr.fd = -1;
            }
            // Location absoluta o relativa
            let abs = (ln >= 7 && &loc[..7] == b"http://") || (ln >= 8 && &loc[..8] == b"https://");
            if abs {
                let secure = ln >= 8 && &loc[..8] == b"https://";
                let start = if secure { 8 } else { 7 };
                let mut host = [0u8; 256];
                let mut path = [0u8; 1024];
                let mut port: u16 = if secure { 443 } else { 80 };
                let mut i = start;
                let mut hi = 0usize;
                while i < ln && loc[i] != b'/' && loc[i] != b':' && hi + 1 < 256 {
                    host[hi] = loc[i];
                    hi += 1;
                    i += 1;
                }
                host[hi] = 0;
                if i < ln && loc[i] == b':' {
                    i += 1;
                    port = 0;
                    while i < ln && loc[i] >= b'0' && loc[i] <= b'9' {
                        port = port * 10 + (loc[i] - b'0') as u16;
                        i += 1;
                    }
                }
                let mut pi = 0usize;
                if i < ln && loc[i] == b'/' {
                    while i < ln && pi + 1 < 1024 {
                        path[pi] = loc[i];
                        pi += 1;
                        i += 1;
                    }
                } else {
                    path[0] = b'/';
                    pi = 1;
                }
                path[pi] = 0;
                let conn = rr.conn;
                (*conn).host = host;
                (*conn).port = port;
                (*conn).secure_default = secure;
                rr.path = path;
                if secure {
                    rr.flags |= WINHTTP_FLAG_SECURE;
                } else {
                    rr.flags &= !WINHTTP_FLAG_SECURE;
                }
            } else {
                // relativa
                let mut path = [0u8; 1024];
                if loc[0] == b'/' {
                    path[..ln].copy_from_slice(&loc[..ln]);
                    path[ln] = 0;
                } else {
                    path[0] = b'/';
                    path[1..1 + ln].copy_from_slice(&loc[..ln]);
                    path[1 + ln] = 0;
                }
                rr.path = path;
            }
            // GET en 302/303 habitual
            if code == 302 || code == 303 {
                let g = b"GET\0";
                rr.verb = [0u8; 16];
                rr.verb[..4].copy_from_slice(g);
            }
            rr.sent = false;
            rr.received = false;
            rr.headers_sent = false;
            rr.redirect_count += 1;
            if !rr.resp.is_null() {
                
                free(rr.resp as *mut c_void);
                rr.resp = core::ptr::null_mut();
                rr.resp_len = 0;
                rr.resp_cap = 0;
            }
            // Reenviar y recibir
            if ColeHttpSendRequest(request, core::ptr::null(), 0, core::ptr::null_mut(), 0, 0, 0) == 0 {
                return 0;
            }
            return ColeHttpReceiveResponse(request, core::ptr::null_mut());
        }
    }

    fire_status(
        (*rr.conn).session,
        request,
        WINHTTP_CALLBACK_STATUS_RESPONSE_RECEIVED,
        core::ptr::null_mut(),
        0,
    );
    set_last_error(ERROR_SUCCESS);
    1
}
}

// `ColeHttpQueryDataAvailable` / `WinHttpQueryDataAvailable`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpQueryDataAvailable(
    request: ColeHandle,
    available: *mut u32,
) -> i32 {
    let r = request as *mut ColeHttpRequest;
    if r.is_null() || (*r).magic != MAGIC || (*r).kind != KIND_REQUEST {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if !(*r).received {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let left = (*r).resp_len.saturating_sub((*r).body_pos) as u32;
    if !available.is_null() {
        *available = left;
    }
    1
}
}

// `ColeHttpReadData` / `WinHttpReadData`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpReadData(
    request: ColeHandle,
    buffer: *mut c_void,
    buffer_size: u32,
    bytes_read: *mut u32,
) -> i32 {
    let r = request as *mut ColeHttpRequest;
    if r.is_null() || (*r).magic != MAGIC || (*r).kind != KIND_REQUEST {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if buffer.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let rr = &mut *r;
    let left = rr.resp_len.saturating_sub(rr.body_pos);
    let n = left.min(buffer_size as usize);
    if n > 0 {
        ptr::copy_nonoverlapping(rr.resp.add(rr.body_pos), buffer as *mut u8, n);
        rr.body_pos += n;
    }
    if !bytes_read.is_null() {
        *bytes_read = n as u32;
    }
    1
}
}

// `ColeHttpQueryHeaders` / `WinHttpQueryHeaders`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpQueryHeaders(
    request: ColeHandle,
    info_level: u32,
    name: *const u16,
    buffer: *mut c_void,
    buffer_len: *mut u32,
    _index: *mut u32,
) -> i32 {
    let r = request as *mut ColeHttpRequest;
    if r.is_null() || (*r).magic != MAGIC || (*r).kind != KIND_REQUEST {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if !(*r).received || buffer_len.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let level = info_level & !WINHTTP_QUERY_FLAG_NUMBER;
    let as_number = (info_level & WINHTTP_QUERY_FLAG_NUMBER) != 0;

    if level == WINHTTP_QUERY_STATUS_CODE {
        if as_number {
            if *buffer_len < 4 {
                *buffer_len = 4;
                set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return 0;
            }
            if !buffer.is_null() {
                *(buffer as *mut u32) = (*r).status_code;
            }
            *buffer_len = 4;
            return 1;
        }
        // UTF-16 string "200"
        let mut tmp = [0u8; 16];
        let mut v = (*r).status_code;
        let mut ti = 0usize;
        let mut dig = [0u8; 8];
        if v == 0 {
            dig[0] = b'0';
            ti = 1;
        } else {
            while v > 0 {
                dig[ti] = b'0' + (v % 10) as u8;
                v /= 10;
                ti += 1;
            }
        }
        let mut o = 0usize;
        while ti > 0 {
            ti -= 1;
            tmp[o] = dig[ti];
            o += 1;
        }
        let need = (o + 1) * 2;
        if *buffer_len < need as u32 {
            *buffer_len = need as u32;
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        if !buffer.is_null() {
            let out = buffer as *mut u16;
            for i in 0..o {
                *out.add(i) = tmp[i] as u16;
            }
            *out.add(o) = 0;
        }
        *buffer_len = need as u32;
        return 1;
    }

    if level == WINHTTP_QUERY_RAW_HEADERS_CRLF || level == WINHTTP_QUERY_CONTENT_LENGTH {
        // Devolver headers raw como UTF-16
        let hdr_len = (*r).body_off;
        let need = (hdr_len + 1) * 2;
        if *buffer_len < need as u32 {
            *buffer_len = need as u32;
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        if !buffer.is_null() {
            let out = buffer as *mut u16;
            for i in 0..hdr_len {
                *out.add(i) = *(*r).resp.add(i) as u16;
            }
            *out.add(hdr_len) = 0;
        }
        *buffer_len = need as u32;
        return 1;
    }

    // Content-Length numérico
    if level == WINHTTP_QUERY_CONTENT_LENGTH && as_number {
        let mut tmp = [0u8; 32];
        let n = header_value((*r).resp, (*r).body_off, b"Content-Length", &mut tmp);
        let mut v = 0u32;
        for i in 0..n {
            if tmp[i] >= b'0' && tmp[i] <= b'9' {
                v = v * 10 + (tmp[i] - b'0') as u32;
            }
        }
        if *buffer_len < 4 {
            *buffer_len = 4;
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        if !buffer.is_null() {
            *(buffer as *mut u32) = v;
        }
        *buffer_len = 4;
        return 1;
    }

    // WINHTTP_QUERY_CUSTOM: name apunta al header
    if level == WINHTTP_QUERY_CUSTOM && !name.is_null() {
        let mut nbuf = [0u8; 64];
        let nl = utf16_to_utf8(&mut nbuf, name, 63);
        // quitar ':' final si viene
        let mut nlen = nl;
        while nlen > 0 && (nbuf[nlen - 1] == 0 || nbuf[nlen - 1] == b':' || nbuf[nlen - 1] == b' ') {
            nlen -= 1;
        }
        let mut val = [0u8; 1024];
        let vl = header_value((*r).resp, (*r).body_off, &nbuf[..nlen], &mut val);
        let need = (vl + 1) * 2;
        if *buffer_len < need as u32 {
            *buffer_len = need as u32;
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        if !buffer.is_null() {
            let out = buffer as *mut u16;
            for i in 0..vl {
                *out.add(i) = val[i] as u16;
            }
            *out.add(vl) = 0;
        }
        *buffer_len = need as u32;
        return 1;
    }

    set_last_error(ERROR_INVALID_PARAMETER);
    0
}
}

// `ColeHttpSetTimeouts` / `WinHttpSetTimeouts`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpSetTimeouts(
    handle: ColeHandle,
    resolve_ms: i32,
    connect_ms: i32,
    send_ms: i32,
    recv_ms: i32,
) -> i32 {
    let s = handle as *mut ColeHttpSession;
    if s.is_null() || (*s).magic != MAGIC || (*s).kind != KIND_SESSION {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if resolve_ms >= 0 {
        (*s).resolve_ms = resolve_ms as u32;
    }
    if connect_ms >= 0 {
        (*s).connect_ms = connect_ms as u32;
    }
    if send_ms >= 0 {
        (*s).send_ms = send_ms as u32;
    }
    if recv_ms >= 0 {
        (*s).recv_ms = recv_ms as u32;
    }
    1
}
}

// `ColeHttpSetOption` / `WinHttpSetOption` — acepta opciones conocidas sin fallar.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpSetOption(
    handle: ColeHandle,
    option: u32,
    buffer: *mut c_void,
    buffer_len: u32,
) -> i32 {
    // WINHTTP_OPTION_SECURE_PROTOCOLS = 84
    // WINHTTP_OPTION_REDIRECT_POLICY = 88
    // WINHTTP_OPTION_SECURITY_FLAGS = 31
    // WINHTTP_OPTION_CONNECT_TIMEOUT = 3
    // WINHTTP_OPTION_SEND_TIMEOUT = 5
    // WINHTTP_OPTION_RECEIVE_TIMEOUT = 6
    if handle.is_null() {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    let hdr = handle as *const u32;
    let magic = *hdr;
    let kind = *hdr.add(1);
    if magic != MAGIC {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    match option {
        3 | 5 | 6 | 2 => {
            // timeouts (ms) sobre sesión
            if kind == KIND_SESSION && !buffer.is_null() && buffer_len >= 4 {
                let ms = *(buffer as *const u32);
                let s = handle as *mut ColeHttpSession;
                match option {
                    2 => (*s).resolve_ms = ms,
                    3 => (*s).connect_ms = ms,
                    5 => (*s).send_ms = ms,
                    6 => (*s).recv_ms = ms,
                    _ => {}
                }
            }
            1
        }
        31 => {
            // SECURITY_FLAGS — si pide ignorar cert
            if kind == KIND_REQUEST && !buffer.is_null() && buffer_len >= 4 {
                let flags = *(buffer as *const u32);
                // SECURITY_FLAG_IGNORE_* 
                if flags != 0 {
                    (*(handle as *mut ColeHttpRequest)).secure_ignore_cert = true;
                }
            }
            1
        }
        88 => {
            if kind == KIND_REQUEST && !buffer.is_null() && buffer_len >= 4 {
                let pol = *(buffer as *const u32);
                // 0x0 never, 0x1 always, ...
                (*(handle as *mut ColeHttpRequest)).disable_redirect = pol == 0;
            }
            1
        }
        84 => 1, // SECURE_PROTOCOLS — OpenSSL negocia TLS moderno
        _ => 1,
    }
}
}

/// `ColeHttpCrackUrl` / `WinHttpCrackUrl`
#[repr(C)]
pub struct ColeUrlComponents {
    pub struct_size: u32,
    pub scheme: *mut u16,
    pub scheme_len: u32,
    pub scheme_type: u32,
    pub host: *mut u16,
    pub host_len: u32,
    pub port: u16,
    pub username: *mut u16,
    pub username_len: u32,
    pub password: *mut u16,
    pub password_len: u32,
    pub url_path: *mut u16,
    pub url_path_len: u32,
    pub extra_info: *mut u16,
    pub extra_info_len: u32,
}

const INTERNET_SCHEME_HTTP: u32 = 1;
const INTERNET_SCHEME_HTTPS: u32 = 2;

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpCrackUrl(
    url: *const u16,
    url_len: u32,
    _flags: u32,
    comp: *mut ColeUrlComponents,
) -> i32 {
    if url.is_null() || comp.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut utf8 = [0u8; 2048];
    let max = if url_len == 0 { 2047 } else { url_len as usize };
    let n = utf16_to_utf8(&mut utf8, url, max);
    if n == 0 {
        set_last_error(ERROR_WINHTTP_INVALID_URL);
        return 0;
    }

    // Parse scheme://host[:port]/path
    let s = &utf8[..n];
    let mut scheme_http = true;
    let rest: &[u8];
    if s.len() >= 8 && &s[..8] == b"https://" {
        scheme_http = false;
        rest = &s[8..];
    } else if s.len() >= 7 && &s[..7] == b"http://" {
        rest = &s[7..];
    } else {
        set_last_error(ERROR_WINHTTP_INVALID_URL);
        return 0;
    }

    let mut host_end = rest.len();
    for (i, &c) in rest.iter().enumerate() {
        if c == b'/' || c == b'?' || c == b'#' {
            host_end = i;
            break;
        }
    }
    let hostport = &rest[..host_end];
    let path = if host_end < rest.len() {
        &rest[host_end..]
    } else {
        b"/"
    };

    let (host, port) = if let Some(colon) = hostport.iter().rposition(|&c| c == b':') {
        let p = &hostport[colon + 1..];
        let mut v = 0u16;
        for &c in p {
            if c < b'0' || c > b'9' {
                break;
            }
            v = v * 10 + (c - b'0') as u16;
        }
        (&hostport[..colon], v)
    } else {
        (hostport, if scheme_http { 80 } else { 443 })
    };

    let c = &mut *comp;
    c.scheme_type = if scheme_http {
        INTERNET_SCHEME_HTTP
    } else {
        INTERNET_SCHEME_HTTPS
    };
    c.port = port;

    let write_u16 = |dst: *mut u16, len_field: *mut u32, src: &[u8]| {
        if dst.is_null() || len_field.is_null() {
            return;
        }
        let need = src.len() + 1;
        if (*len_field as usize) < need {
            *len_field = need as u32;
            return;
        }
        for (i, &b) in src.iter().enumerate() {
            *dst.add(i) = b as u16;
        }
        *dst.add(src.len()) = 0;
        *len_field = src.len() as u32;
    };

    if scheme_http {
        write_u16(c.scheme, &mut c.scheme_len, b"http");
    } else {
        write_u16(c.scheme, &mut c.scheme_len, b"https");
    }
    write_u16(c.host, &mut c.host_len, host);
    write_u16(c.url_path, &mut c.url_path_len, path);
    1
}
}



// `ColeHttpQueryOption` / `WinHttpQueryOption`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpQueryOption(
    handle: ColeHandle,
    option: u32,
    buffer: *mut c_void,
    buffer_len: *mut u32,
) -> i32 {
    if handle.is_null() || buffer_len.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    match option {
        // WINHTTP_OPTION_CONNECT_TIMEOUT = 3
        3 | 5 | 6 | 2 => {
            let s = handle as *mut ColeHttpSession;
            if (*s).magic != MAGIC || (*s).kind != KIND_SESSION {
                set_last_error(ERROR_INVALID_HANDLE);
                return 0;
            }
            if *buffer_len < 4 {
                *buffer_len = 4;
                set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return 0;
            }
            let v = match option {
                2 => (*s).resolve_ms,
                3 => (*s).connect_ms,
                5 => (*s).send_ms,
                6 => (*s).recv_ms,
                _ => 0,
            };
            if !buffer.is_null() {
                *(buffer as *mut u32) = v;
            }
            *buffer_len = 4;
            1
        }
        _ => {
            set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}
}

// `ColeHttpWriteData` / `WinHttpWriteData`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpWriteData(
    request: ColeHandle,
    buffer: *const c_void,
    buffer_size: u32,
    bytes_written: *mut u32,
) -> i32 {
    let r = request as *mut ColeHttpRequest;
    if r.is_null() || (*r).magic != MAGIC || (*r).kind != KIND_REQUEST {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if buffer.is_null() && buffer_size != 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if !(*r).headers_sent && !(*r).sent {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let n = if buffer_size == 0 {
        0
    } else {
        let w = io_write(&*r, buffer as *const u8, buffer_size as usize);
        if w < 0 {
            set_last_error(ERROR_WINHTTP_CONNECTION_ERROR);
            return 0;
        }
        w as u32
    };
    (*r).body_sent = (*r).body_sent.wrapping_add(n);
    if !bytes_written.is_null() {
        *bytes_written = n;
    }
    1
}
}

// `ColeHttpCloseHandle` / `WinHttpCloseHandle`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpCloseHandle(handle: ColeHandle) -> i32 {
    
    if handle.is_null() {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    let hdr = handle as *mut u32;
    // magic at offset 0, kind at offset 4
    let magic = *hdr;
    let kind = *hdr.add(1);
    if magic != MAGIC {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    match kind {
        KIND_SESSION => {
            free(handle as *mut c_void);
        }
        KIND_CONNECT => {
            free(handle as *mut c_void);
        }
        KIND_REQUEST => {
            let r = handle as *mut ColeHttpRequest;
            if !(*r).ssl.is_null() {
                SSL_shutdown((*r).ssl);
                SSL_free((*r).ssl);
            }
            if !(*r).ssl_ctx.is_null() {
                SSL_CTX_free((*r).ssl_ctx);
            }
            if (*r).fd >= 0 {
                close((*r).fd);
            }
            if !(*r).resp.is_null() {
                free((*r).resp as *mut c_void);
            }
            free(handle as *mut c_void);
        }
        _ => {
            set_last_error(ERROR_INVALID_HANDLE);
            return 0;
        }
    }
    1
}
}


/// Configuración de proxy estilo IE. En Linux no hay IE: acceso directo.
#[repr(C)]
pub struct ColeHttpIeProxyConfig {
    pub auto_detect: i32,       // BOOL
    pub auto_config_url: *mut u16,
    pub proxy: *mut u16,
    pub proxy_bypass: *mut u16,
}


// `ColeHttpSetStatusCallback` / `WinHttpSetStatusCallback`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpSetStatusCallback(
    handle: ColeHandle,
    callback: usize,
    notify_flags: u32,
    _reserved: usize,
) -> usize {
    if handle.is_null() {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    let magic = *(handle as *const u32);
    let kind = *((handle as *const u32).add(1));
    if magic != MAGIC {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    let sess = if kind == KIND_SESSION {
        handle as *mut ColeHttpSession
    } else if kind == KIND_CONNECT {
        (*(handle as *mut ColeHttpConnect)).session
    } else if kind == KIND_REQUEST {
        (*(*(handle as *mut ColeHttpRequest)).conn).session
    } else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let prev = (*sess).callback;
    (*sess).callback = callback;
    (*sess).notify_flags = if notify_flags == 0 {
        WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS
    } else {
        notify_flags
    };
    prev
}
}

/// WINHTTP_PROXY_INFO
#[repr(C)]
pub struct ColeHttpProxyInfo {
    pub access_type: u32,
    pub proxy: *mut u16,
    pub proxy_bypass: *mut u16,
}

const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
const WINHTTP_ACCESS_TYPE_NAMED_PROXY: u32 = 3;

// `ColeHttpGetProxyForUrl` — resuelve proxy para una URL (env Linux; sin motor PAC JS).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpGetProxyForUrl(
    session: ColeHandle,
    url: *const u16,
    _auto_proxy_options: *mut c_void,
    proxy_info: *mut ColeHttpProxyInfo,
) -> i32 {
    if session.is_null() || proxy_info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let s = session as *mut ColeHttpSession;
    if (*s).magic != MAGIC || (*s).kind != KIND_SESSION {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    (*proxy_info).access_type = WINHTTP_ACCESS_TYPE_NO_PROXY;
    (*proxy_info).proxy = core::ptr::null_mut();
    (*proxy_info).proxy_bypass = core::ptr::null_mut();

    // Parse host from URL for no_proxy check
    let mut utf8 = [0u8; 2048];
    let n = utf16_to_utf8(&mut utf8, url, 2047);
    let secure = n >= 8 && &utf8[..8] == b"https://";
    // extract host roughly
    let mut host = [0u8; 256];
    if n > 0 {
        let start = if secure {
            8
        } else if n >= 7 && &utf8[..7] == b"http://" {
            7
        } else {
            0
        };
        let mut hi = 0usize;
        let mut i = start;
        while i < n && utf8[i] != b'/' && utf8[i] != b':' && hi + 1 < 256 {
            host[hi] = utf8[i];
            hi += 1;
            i += 1;
        }
        host[hi] = 0;
    }
    let ep = load_proxy_for(secure);
    if ep.present && !host_in_no_proxy(&host) {
        (*proxy_info).access_type = WINHTTP_ACCESS_TYPE_NAMED_PROXY;
        let mut line = [0u8; 288];
        let hl = cstr_len(&ep.host);
        line[..hl].copy_from_slice(&ep.host[..hl]);
        line[hl] = b':';
        let mut port = ep.port;
        let mut dig = [0u8; 8];
        let mut di = 0usize;
        if port == 0 {
            dig[0] = b'0';
            di = 1;
        } else {
            while port > 0 {
                dig[di] = b'0' + (port % 10) as u8;
                port /= 10;
                di += 1;
            }
        }
        let mut o = hl + 1;
        while di > 0 {
            di -= 1;
            line[o] = dig[di];
            o += 1;
        }
        line[o] = 0;
        (*proxy_info).proxy = utf8_to_utf16_alloc(&line);
        let np = {
            let a = env_get(b"no_proxy\0");
            if !a.is_null() {
                a
            } else {
                env_get(b"NO_PROXY\0")
            }
        };
        if !np.is_null() {
            let mut buf = [0u8; 512];
            copy_cstr_a(&mut buf, np);
            (*proxy_info).proxy_bypass = utf8_to_utf16_alloc(&buf);
        }
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

// `ColeHttpGetIEProxyConfigForCurrentUser` / `WinHttpGetIEProxyConfigForCurrentUser`
// Devuelve “sin proxy” (fAutoDetect=FALSE, punteros NULL). El caller no debe GlobalFree NULL.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeHttpGetIEProxyConfigForCurrentUser(
    config: *mut ColeHttpIeProxyConfig,
) -> i32 {
    if config.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    (*config).auto_detect = 0;
    (*config).auto_config_url = core::ptr::null_mut();
    (*config).proxy = core::ptr::null_mut();
    (*config).proxy_bypass = core::ptr::null_mut();

    let ep = load_proxy_for(true);
    let ep = if ep.present { ep } else { load_proxy_for(false) };
    if ep.present {
        let mut line = [0u8; 288];
        let hl = cstr_len(&ep.host);
        line[..hl].copy_from_slice(&ep.host[..hl]);
        line[hl] = b':';
        let mut port = ep.port;
        let mut dig = [0u8; 8];
        let mut di = 0usize;
        if port == 0 {
            dig[0] = b'0';
            di = 1;
        } else {
            while port > 0 {
                dig[di] = b'0' + (port % 10) as u8;
                port /= 10;
                di += 1;
            }
        }
        let mut o = hl + 1;
        while di > 0 {
            di -= 1;
            line[o] = dig[di];
            o += 1;
        }
        line[o] = 0;
        (*config).proxy = utf8_to_utf16_alloc(&line);

        let np = {
            let a = env_get(b"no_proxy\0");
            if !a.is_null() {
                a
            } else {
                env_get(b"NO_PROXY\0")
            }
        };
        if !np.is_null() {
            let mut buf = [0u8; 512];
            copy_cstr_a(&mut buf, np);
            (*config).proxy_bypass = utf8_to_utf16_alloc(&buf);
        }
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

// Aliases WinHttp* (mismo entry point)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpOpen(
    a: *const u16,
    b: u32,
    c: *const u16,
    d: *const u16,
    e: u32,
) -> ColeHandle {
    ColeHttpOpen(a, b, c, d, e)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpConnect(
    a: ColeHandle,
    b: *const u16,
    c: u16,
    d: u32,
) -> ColeHandle {
    ColeHttpConnect(a, b, c, d)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpOpenRequest(
    a: ColeHandle,
    b: *const u16,
    c: *const u16,
    d: *const u16,
    e: *const u16,
    f: *const *const u16,
    g: u32,
) -> ColeHandle {
    ColeHttpOpenRequest(a, b, c, d, e, f, g)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpSendRequest(
    a: ColeHandle,
    b: *const u16,
    c: u32,
    d: *mut c_void,
    e: u32,
    f: u32,
    g: usize,
) -> i32 {
    ColeHttpSendRequest(a, b, c, d, e, f, g)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpReceiveResponse(a: ColeHandle, b: *mut c_void) -> i32 {
    ColeHttpReceiveResponse(a, b)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpQueryDataAvailable(a: ColeHandle, b: *mut u32) -> i32 {
    ColeHttpQueryDataAvailable(a, b)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpWriteData(
    a: ColeHandle,
    b: *const c_void,
    c: u32,
    d: *mut u32,
) -> i32 {
    ColeHttpWriteData(a, b, c, d)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpReadData(
    a: ColeHandle,
    b: *mut c_void,
    c: u32,
    d: *mut u32,
) -> i32 {
    ColeHttpReadData(a, b, c, d)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpCloseHandle(a: ColeHandle) -> i32 {
    ColeHttpCloseHandle(a)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpAddRequestHeaders(
    a: ColeHandle,
    b: *const u16,
    c: u32,
    d: u32,
) -> i32 {
    ColeHttpAddRequestHeaders(a, b, c, d)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpQueryHeaders(
    a: ColeHandle,
    b: u32,
    c: *const u16,
    d: *mut c_void,
    e: *mut u32,
    f: *mut u32,
) -> i32 {
    ColeHttpQueryHeaders(a, b, c, d, e, f)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpSetTimeouts(
    a: ColeHandle,
    b: i32,
    c: i32,
    d: i32,
    e: i32,
) -> i32 {
    ColeHttpSetTimeouts(a, b, c, d, e)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpSetOption(
    a: ColeHandle,
    b: u32,
    c: *mut c_void,
    d: u32,
) -> i32 {
    ColeHttpSetOption(a, b, c, d)
}
}
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpCrackUrl(
    a: *const u16,
    b: u32,
    c: u32,
    d: *mut ColeUrlComponents,
) -> i32 {
    ColeHttpCrackUrl(a, b, c, d)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpGetIEProxyConfigForCurrentUser(
    config: *mut ColeHttpIeProxyConfig,
) -> i32 {
    ColeHttpGetIEProxyConfigForCurrentUser(config)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WinHttpQueryOption(
    a: ColeHandle,
    b: u32,
    c: *mut c_void,
    d: *mut u32,
) -> i32 {
    ColeHttpQueryOption(a, b, c, d)
}
}

// ============================================================================
// WININET.dll Implementation (delegates to WinHTTP / socket engine)
// ============================================================================

#[repr(C)]
pub struct UrlComponentsA {
    pub dw_struct_size: u32,
    pub lpsz_scheme: *mut u8,
    pub dw_scheme_length: u32,
    pub n_scheme: i32,
    pub lpsz_host_name: *mut u8,
    pub dw_host_name_length: u32,
    pub n_port: u16,
    pub _pad_port: u16,
    pub lpsz_user_name: *mut u8,
    pub dw_user_name_length: u32,
    pub lpsz_password: *mut u8,
    pub dw_password_length: u32,
    pub lpsz_url_path: *mut u8,
    pub dw_url_path_length: u32,
    pub lpsz_extra_info: *mut u8,
    pub dw_extra_info_length: u32,
}

unsafe fn ascii_to_wbuf(src: *const u8, out: &mut [u16]) -> *const u16 {
    if src.is_null() {
        return core::ptr::null();
    }
    let mut i = 0usize;
    while i + 1 < out.len() {
        let b = *src.add(i);
        if b == 0 { break; }
        out[i] = b as u16;
        i += 1;
    }
    out[i] = 0;
    out.as_ptr()
}

cole_sys::cole_winapi! {
pub unsafe fn InternetOpenW(
    lpsz_agent: *const u16,
    dw_access_type: u32,
    lpsz_proxy: *const u16,
    lpsz_proxy_bypass: *const u16,
    dw_flags: u32,
) -> ColeHandle {
    WinHttpOpen(lpsz_agent, dw_access_type, lpsz_proxy, lpsz_proxy_bypass, dw_flags)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetOpenA(
    lpsz_agent: *const u8,
    dw_access_type: u32,
    lpsz_proxy: *const u8,
    lpsz_proxy_bypass: *const u8,
    dw_flags: u32,
) -> ColeHandle {
    let mut w_agent = [0u16; 256];
    let mut w_proxy = [0u16; 256];
    let mut w_bypass = [0u16; 256];
    WinHttpOpen(
        ascii_to_wbuf(lpsz_agent, &mut w_agent),
        dw_access_type,
        ascii_to_wbuf(lpsz_proxy, &mut w_proxy),
        ascii_to_wbuf(lpsz_proxy_bypass, &mut w_bypass),
        dw_flags,
    )
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetConnectW(
    h_internet: ColeHandle,
    lpsz_server_name: *const u16,
    n_server_port: u16,
    _lpsz_user_name: *const u16,
    _lpsz_password: *const u16,
    _dw_service: u32,
    _dw_flags: u32,
    _dw_context: usize,
) -> ColeHandle {
    WinHttpConnect(h_internet, lpsz_server_name, n_server_port, 0)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetConnectA(
    h_internet: ColeHandle,
    lpsz_server_name: *const u8,
    n_server_port: u16,
    _lpsz_user_name: *const u8,
    _lpsz_password: *const u8,
    _dw_service: u32,
    _dw_flags: u32,
    _dw_context: usize,
) -> ColeHandle {
    let mut w_srv = [0u16; 256];
    WinHttpConnect(h_internet, ascii_to_wbuf(lpsz_server_name, &mut w_srv), n_server_port, 0)
}
}

cole_sys::cole_winapi! {
pub unsafe fn HttpOpenRequestW(
    h_connect: ColeHandle,
    lpsz_verb: *const u16,
    lpsz_object_name: *const u16,
    lpsz_version: *const u16,
    lpsz_referer: *const u16,
    lplpsz_accept_types: *const *const u16,
    dw_flags: u32,
    _dw_context: usize,
) -> ColeHandle {
    WinHttpOpenRequest(h_connect, lpsz_verb, lpsz_object_name, lpsz_version, lpsz_referer, lplpsz_accept_types, dw_flags)
}
}

cole_sys::cole_winapi! {
pub unsafe fn HttpOpenRequestA(
    h_connect: ColeHandle,
    lpsz_verb: *const u8,
    lpsz_object_name: *const u8,
    lpsz_version: *const u8,
    lpsz_referer: *const u8,
    _lplpsz_accept_types: *const *const u8,
    dw_flags: u32,
    _dw_context: usize,
) -> ColeHandle {
    let mut w_verb = [0u16; 32];
    let mut w_obj = [0u16; 1024];
    let mut w_ver = [0u16; 32];
    let mut w_ref = [0u16; 512];
    WinHttpOpenRequest(
        h_connect,
        ascii_to_wbuf(lpsz_verb, &mut w_verb),
        ascii_to_wbuf(lpsz_object_name, &mut w_obj),
        ascii_to_wbuf(lpsz_version, &mut w_ver),
        ascii_to_wbuf(lpsz_referer, &mut w_ref),
        core::ptr::null(),
        dw_flags,
    )
}
}

cole_sys::cole_winapi! {
pub unsafe fn HttpSendRequestW(
    h_request: ColeHandle,
    lpsz_headers: *const u16,
    dw_headers_length: u32,
    lp_optional: *mut c_void,
    dw_optional_length: u32,
) -> i32 {
    let ok = WinHttpSendRequest(
        h_request,
        lpsz_headers,
        dw_headers_length,
        lp_optional,
        dw_optional_length,
        dw_optional_length,
        0,
    );
    if ok != 0 {
        let _ = WinHttpReceiveResponse(h_request, core::ptr::null_mut());
    }
    ok
}
}

cole_sys::cole_winapi! {
pub unsafe fn HttpSendRequestA(
    h_request: ColeHandle,
    lpsz_headers: *const u8,
    dw_headers_length: u32,
    lp_optional: *mut c_void,
    dw_optional_length: u32,
) -> i32 {
    let mut w_hdr = [0u16; 2048];
    let hdr_ptr = if lpsz_headers.is_null() {
        core::ptr::null()
    } else if dw_headers_length == u32::MAX {
        ascii_to_wbuf(lpsz_headers, &mut w_hdr)
    } else {
        let n = (dw_headers_length as usize).min(2047);
        for i in 0..n { w_hdr[i] = *lpsz_headers.add(i) as u16; }
        w_hdr[n] = 0;
        w_hdr.as_ptr()
    };
    HttpSendRequestW(h_request, hdr_ptr, u32::MAX, lp_optional, dw_optional_length)
}
}

cole_sys::cole_winapi! {
pub unsafe fn HttpQueryInfoW(
    h_request: ColeHandle,
    dw_info_level: u32,
    lp_buffer: *mut c_void,
    lpdw_buffer_length: *mut u32,
    lpdw_index: *mut u32,
) -> i32 {
    WinHttpQueryHeaders(h_request, dw_info_level, core::ptr::null(), lp_buffer, lpdw_buffer_length, lpdw_index)
}
}

cole_sys::cole_winapi! {
pub unsafe fn HttpQueryInfoA(
    h_request: ColeHandle,
    dw_info_level: u32,
    lp_buffer: *mut c_void,
    lpdw_buffer_length: *mut u32,
    lpdw_index: *mut u32,
) -> i32 {
    const HTTP_QUERY_FLAG_NUMBER: u32 = 0x20000000;
    if (dw_info_level & HTTP_QUERY_FLAG_NUMBER) != 0 {
        return WinHttpQueryHeaders(h_request, dw_info_level, core::ptr::null(), lp_buffer, lpdw_buffer_length, lpdw_index);
    }
    let mut wbuf = [0u16; 1024];
    let mut wbytes = (wbuf.len() * 2) as u32;
    let ok = WinHttpQueryHeaders(h_request, dw_info_level, core::ptr::null(), wbuf.as_mut_ptr() as *mut c_void, &mut wbytes, lpdw_index);
    if ok == 0 { return 0; }
    let chars = (wbytes as usize) / 2;
    let dst = lp_buffer as *mut u8;
    if !lpdw_buffer_length.is_null() {
        let cap = *lpdw_buffer_length as usize;
        if !dst.is_null() && cap > 0 {
            let n = chars.min(cap - 1);
            for i in 0..n { *dst.add(i) = (wbuf[i] & 0xFF) as u8; }
            *dst.add(n) = 0;
            *lpdw_buffer_length = n as u32;
        } else {
            *lpdw_buffer_length = (chars + 1) as u32;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetReadFile(
    h_file: ColeHandle,
    lp_buffer: *mut c_void,
    dw_number_of_bytes_to_read: u32,
    lpdw_number_of_bytes_read: *mut u32,
) -> i32 {
    WinHttpReadData(h_file, lp_buffer, dw_number_of_bytes_to_read, lpdw_number_of_bytes_read)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetCloseHandle(h_internet: ColeHandle) -> i32 {
    WinHttpCloseHandle(h_internet)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetSetOptionW(
    h_internet: ColeHandle,
    dw_option: u32,
    lp_buffer: *mut c_void,
    dw_buffer_length: u32,
) -> i32 {
    WinHttpSetOption(h_internet, dw_option, lp_buffer, dw_buffer_length)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetSetOptionA(
    h_internet: ColeHandle,
    dw_option: u32,
    lp_buffer: *mut c_void,
    dw_buffer_length: u32,
) -> i32 {
    WinHttpSetOption(h_internet, dw_option, lp_buffer, dw_buffer_length)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetQueryOptionW(
    h_internet: ColeHandle,
    dw_option: u32,
    lp_buffer: *mut c_void,
    lpdw_buffer_length: *mut u32,
) -> i32 {
    WinHttpQueryOption(h_internet, dw_option, lp_buffer, lpdw_buffer_length)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetQueryOptionA(
    h_internet: ColeHandle,
    dw_option: u32,
    lp_buffer: *mut c_void,
    lpdw_buffer_length: *mut u32,
) -> i32 {
    WinHttpQueryOption(h_internet, dw_option, lp_buffer, lpdw_buffer_length)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetCrackUrlW(
    lpsz_url: *const u16,
    dw_url_length: u32,
    dw_flags: u32,
    lp_url_components: *mut ColeUrlComponents,
) -> i32 {
    WinHttpCrackUrl(lpsz_url, dw_url_length, dw_flags, lp_url_components)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetCrackUrlA(
    lpsz_url: *const u8,
    dw_url_length: u32,
    _dw_flags: u32,
    lp_url_components: *mut UrlComponentsA,
) -> i32 {
    if lpsz_url.is_null() || lp_url_components.is_null() {
        return 0;
    }
    let len = if dw_url_length == 0 {
        let mut l = 0usize;
        while *lpsz_url.add(l) != 0 { l += 1; }
        l
    } else {
        dw_url_length as usize
    };
    let s = core::slice::from_raw_parts(lpsz_url, len);
    let comp = &mut *lp_url_components;

    let mut pos = 0usize;
    let mut scheme_end = 0usize;
    while pos + 2 < len {
        if s[pos] == b':' && s[pos + 1] == b'/' && s[pos + 2] == b'/' {
            scheme_end = pos;
            break;
        }
        pos += 1;
    }
    let host_start = if scheme_end > 0 {
        let is_https = scheme_end == 5 && (s[4] == b's' || s[4] == b'S');
        comp.n_scheme = if is_https { 4 } else { 3 };
        comp.n_port = if is_https { 443 } else { 80 };
        if !comp.lpsz_scheme.is_null() && comp.dw_scheme_length > 0 {
            let n = scheme_end.min((comp.dw_scheme_length as usize) - 1);
            core::ptr::copy_nonoverlapping(lpsz_url, comp.lpsz_scheme, n);
            *comp.lpsz_scheme.add(n) = 0;
            comp.dw_scheme_length = n as u32;
        } else if comp.dw_scheme_length != 0 {
            comp.lpsz_scheme = lpsz_url as *mut u8;
            comp.dw_scheme_length = scheme_end as u32;
        }
        scheme_end + 3
    } else {
        comp.n_scheme = 3;
        comp.n_port = 80;
        0
    };

    let mut path_start = len;
    let mut port_colon = None;
    for i in host_start..len {
        if s[i] == b'/' || s[i] == b'?' {
            path_start = i;
            break;
        }
        if s[i] == b':' && port_colon.is_none() {
            port_colon = Some(i);
        }
    }
    let host_end = port_colon.unwrap_or(path_start);
    if let Some(colon) = port_colon {
        let mut p: u32 = 0;
        for i in (colon + 1)..path_start {
            if s[i] >= b'0' && s[i] <= b'9' {
                p = p * 10 + (s[i] - b'0') as u32;
            }
        }
        if p > 0 && p <= 65535 { comp.n_port = p as u16; }
    }

    let host_len = host_end.saturating_sub(host_start);
    if !comp.lpsz_host_name.is_null() && comp.dw_host_name_length > 0 {
        let n = host_len.min((comp.dw_host_name_length as usize) - 1);
        core::ptr::copy_nonoverlapping(lpsz_url.add(host_start), comp.lpsz_host_name, n);
        *comp.lpsz_host_name.add(n) = 0;
        comp.dw_host_name_length = n as u32;
    } else if comp.dw_host_name_length != 0 {
        comp.lpsz_host_name = lpsz_url.add(host_start) as *mut u8;
        comp.dw_host_name_length = host_len as u32;
    }

    let path_len = len.saturating_sub(path_start);
    if !comp.lpsz_url_path.is_null() && comp.dw_url_path_length > 0 {
        if path_len > 0 {
            let n = path_len.min((comp.dw_url_path_length as usize) - 1);
            core::ptr::copy_nonoverlapping(lpsz_url.add(path_start), comp.lpsz_url_path, n);
            *comp.lpsz_url_path.add(n) = 0;
            comp.dw_url_path_length = n as u32;
        } else {
            *comp.lpsz_url_path = b'/';
            if comp.dw_url_path_length > 1 { *comp.lpsz_url_path.add(1) = 0; }
            comp.dw_url_path_length = 1;
        }
    } else if comp.dw_url_path_length != 0 {
        comp.lpsz_url_path = lpsz_url.add(path_start) as *mut u8;
        comp.dw_url_path_length = path_len as u32;
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetGetConnectedState(lpdw_flags: *mut u32, _dw_reserved: u32) -> i32 {
    if !lpdw_flags.is_null() {
        *lpdw_flags = 0x02 | 0x20;
    }
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn InternetAttemptConnect(_dw_reserved: u32) -> u32 {
    0
}
}
