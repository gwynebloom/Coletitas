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
        unsafe extern "C" {
            fn malloc(s: usize) -> *mut c_void;
            fn free(p: *mut c_void);
        }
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
                unsafe extern "C" {
                    fn free(p: *mut c_void);
                }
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
    unsafe extern "C" {
        fn free(p: *mut c_void);
    }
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
