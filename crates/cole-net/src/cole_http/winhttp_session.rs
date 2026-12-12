// ColeHttp — HTTP(S) nativo de Coletitas (backend sockets + OpenSSL).
// Los PE importan `WinHttp*`; aquí la semántica es `ColeHttp*`.

use crate::types::{set_last_error, ColeHandle};
use crate::SyncCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

// ---------------------------------------------------------------------------
// libc + OpenSSL (enlace dinámico al .so del sistema)
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn connect(fd: i32, addr: *const u8, len: u32) -> i32;
    fn close(fd: i32) -> i32;
    fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    fn getaddrinfo(
        node: *const u8,
        service: *const u8,
        hints: *const AddrInfo,
        res: *mut *mut AddrInfo,
    ) -> i32;
    fn freeaddrinfo(res: *mut AddrInfo);
    fn htons(h: u16) -> u16;
    fn setsockopt(fd: i32, level: i32, opt: i32, val: *const c_void, len: u32) -> i32;

    fn TLS_client_method() -> *mut c_void;
    fn SSL_CTX_new(method: *mut c_void) -> *mut c_void;
    fn SSL_CTX_free(ctx: *mut c_void);
    fn SSL_new(ctx: *mut c_void) -> *mut c_void;
    fn SSL_free(ssl: *mut c_void);
    fn SSL_set_fd(ssl: *mut c_void, fd: i32) -> i32;
    fn SSL_connect(ssl: *mut c_void) -> i32;
    fn SSL_read(ssl: *mut c_void, buf: *mut u8, num: i32) -> i32;
    fn SSL_write(ssl: *mut c_void, buf: *const u8, num: i32) -> i32;
    fn SSL_shutdown(ssl: *mut c_void) -> i32;
    fn SSL_CTX_set_verify(ctx: *mut c_void, mode: i32, cb: *mut c_void);
    fn SSL_CTX_set_default_verify_paths(ctx: *mut c_void) -> i32;
    fn SSL_ctrl(ssl: *mut c_void, cmd: i32, larg: i64, parg: *mut c_void) -> i64;
    fn SSL_get_error(ssl: *mut c_void, ret: i32) -> i32;
    fn OPENSSL_init_ssl(opts: u64, settings: *mut c_void) -> i32;
    fn getenv(name: *const u8) -> *mut u8;
}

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
struct AddrInfo {
    ai_flags: i32,
    ai_family: i32,
    ai_socktype: i32,
    ai_protocol: i32,
    ai_addrlen: u32,
    ai_addr: *mut u8,
    ai_canonname: *mut u8,
    ai_next: *mut AddrInfo,
}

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
    unsafe extern "C" {
        fn malloc(s: usize) -> *mut c_void;
    }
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
    unsafe extern "C" {
        fn realloc(p: *mut c_void, s: usize) -> *mut c_void;
        fn malloc(s: usize) -> *mut c_void;
    }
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
    unsafe extern "C" {
        fn malloc(s: usize) -> *mut c_void;
    }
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
    unsafe extern "C" {
        fn malloc(s: usize) -> *mut c_void;
    }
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
    unsafe extern "C" {
        fn malloc(s: usize) -> *mut c_void;
    }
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
