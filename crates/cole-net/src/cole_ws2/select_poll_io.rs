
#[repr(C)]
#[derive(Copy, Clone)]
pub struct WsaPollFd {
    pub fd: usize,
    pub events: i16,
    pub revents: i16,
}

cole_sys::cole_winapi! {
pub unsafe fn WSAPoll(fdarray: *mut WsaPollFd, nfds: u32, timeout: i32) -> i32 {
    crate::log::cole_trace_api("WSAPoll");
    let _ = need_wsa();
    if fdarray.is_null() || nfds == 0 {
        set_wsa(0);
        return 0;
    }
    const MAX: usize = 256;
    let n = (nfds as usize).min(MAX);
    let mut pf = [PollFd {
        fd: -1,
        events: 0,
        revents: 0,
    }; MAX];
    for i in 0..n {
        let w = *fdarray.add(i);
        pf[i].fd = as_fd(w.fd);
        // Traducir eventos WSAPoll (POLLRDNORM=0x0100, POLLWRNORM=0x0010) a Linux (POLLIN=1, POLLOUT=4)
        let mut lev: i16 = 0;
        if (w.events & 0x0301) != 0 {
            lev |= 1; // POLLIN
        }
        if (w.events & 0x0014) != 0 {
            lev |= 4; // POLLOUT
        }
        pf[i].events = if lev != 0 { lev } else { w.events };
    }
    let r = libc_poll(pf.as_mut_ptr(), n as u64, timeout);
    if r < 0 {
        set_wsa(map_errno(errno()));
        return SOCKET_ERROR;
    }
    for i in 0..n {
        let rev = pf[i].revents;
        let mut wrev: i16 = 0;
        if (rev & 1) != 0 {
            wrev |= 0x0100; // POLLRDNORM
        }
        if (rev & 4) != 0 {
            wrev |= 0x0010; // POLLWRNORM
        }
        if (rev & 8) != 0 {
            wrev |= 0x0001; // POLLERR
        }
        if (rev & 16) != 0 {
            wrev |= 0x0002; // POLLHUP
        }
        (*fdarray.add(i)).revents = wrev;
    }
    set_wsa(0);
    r
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_htons(hostshort: u16) -> u16 {
    libc_htons(hostshort)
}
}
cole_sys::cole_winapi! {
pub unsafe fn ws2_htonl(hostlong: u32) -> u32 {
    libc_htonl(hostlong)
}
}
cole_sys::cole_winapi! {
pub unsafe fn ws2_ntohs(netshort: u16) -> u16 {
    libc_ntohs(netshort)
}
}
cole_sys::cole_winapi! {
pub unsafe fn ws2_ntohl(netlong: u32) -> u32 {
    libc_ntohl(netlong)
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_getaddrinfo(
    node: *const u8,
    service: *const u8,
    hints: *const WinAddrInfoA,
    res: *mut *mut WinAddrInfoA,
) -> i32 {
    crate::log::cole_trace_api("ws2_getaddrinfo");
    let _ = need_wsa();
    if res.is_null() {
        set_wsa(WSAEINVAL);
        return WSAEINVAL;
    }
    *res = ptr::null_mut();
    let mut lhints = AddrInfo {
        ai_flags: 0,
        ai_family: 0,
        ai_socktype: 0,
        ai_protocol: 0,
        ai_addrlen: 0,
        ai_addr: ptr::null_mut(),
        ai_canonname: ptr::null_mut(),
        ai_next: ptr::null_mut(),
    };
    let hptr = if hints.is_null() {
        ptr::null()
    } else {
        lhints.ai_flags = (*hints).ai_flags;
        lhints.ai_family = map_af((*hints).ai_family);
        lhints.ai_socktype = (*hints).ai_socktype;
        lhints.ai_protocol = (*hints).ai_protocol;
        &lhints as *const AddrInfo
    };
    let mut lres: *mut AddrInfo = ptr::null_mut();
    let r = libc_getaddrinfo(node, service, hptr, &mut lres);
    if r != 0 || lres.is_null() {
        set_wsa(WSAHOST_NOT_FOUND);
        return WSAHOST_NOT_FOUND;
    }
    // Convertir cadena de AddrInfo de glibc al layout WinAddrInfoA (donde ai_canonname va antes de ai_addr)
    let mut head: *mut WinAddrInfoA = ptr::null_mut();
    let mut tail: *mut WinAddrInfoA = ptr::null_mut();
    let mut cur = lres;
    while !cur.is_null() {
        let alen = (*cur).ai_addrlen as usize;
        let node_mem = calloc(1, core::mem::size_of::<WinAddrInfoA>() + alen.max(32)) as *mut WinAddrInfoA;
        if node_mem.is_null() {
            break;
        }
        let addr_dst = (node_mem as *mut u8).add(core::mem::size_of::<WinAddrInfoA>());
        if !(*cur).ai_addr.is_null() && alen > 0 {
            ptr::copy_nonoverlapping((*cur).ai_addr, addr_dst, alen);
            fixup_linux_sockaddr_in_place(addr_dst, alen as u32);
        }
        (*node_mem).ai_flags = (*cur).ai_flags;
        (*node_mem).ai_family = unmap_af((*cur).ai_family);
        (*node_mem).ai_socktype = (*cur).ai_socktype;
        (*node_mem).ai_protocol = (*cur).ai_protocol;
        (*node_mem).ai_addrlen = alen;
        (*node_mem).ai_canonname = ptr::null_mut();
        (*node_mem).ai_addr = addr_dst;
        (*node_mem).ai_next = ptr::null_mut();
        if head.is_null() {
            head = node_mem;
        } else {
            (*tail).ai_next = node_mem;
        }
        tail = node_mem;
        cur = (*cur).ai_next;
    }
    libc_freeaddrinfo(lres);
    *res = head;
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_freeaddrinfo(res: *mut WinAddrInfoA) {
    crate::log::cole_trace_api("ws2_freeaddrinfo");
    let mut cur = res;
    while !cur.is_null() {
        let next = (*cur).ai_next;
        free(cur as *mut c_void);
        cur = next;
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetAddrInfoW(
    node: *const u16,
    service: *const u16,
    hints: *const WinAddrInfoW,
    res: *mut *mut WinAddrInfoW,
) -> i32 {
    crate::log::cole_trace_api("GetAddrInfoW");
    if res.is_null() {
        set_wsa(WSAEINVAL);
        return WSAEINVAL;
    }
    *res = ptr::null_mut();
    let mut nbuf = [0u8; 256];
    let mut sbuf = [0u8; 64];
    let nptr = if node.is_null() {
        ptr::null()
    } else {
        let mut i = 0usize;
        while i + 1 < nbuf.len() && *node.add(i) != 0 {
            let w = *node.add(i);
            nbuf[i] = if w < 128 { w as u8 } else { b'?' };
            i += 1;
        }
        nbuf[i] = 0;
        nbuf.as_ptr()
    };
    let sptr = if service.is_null() {
        ptr::null()
    } else {
        let mut i = 0usize;
        while i + 1 < sbuf.len() && *service.add(i) != 0 {
            let w = *service.add(i);
            sbuf[i] = if w < 128 { w as u8 } else { b'?' };
            i += 1;
        }
        sbuf[i] = 0;
        sbuf.as_ptr()
    };
    let ahints = if hints.is_null() {
        ptr::null()
    } else {
        hints as *const WinAddrInfoA
    };
    ws2_getaddrinfo(nptr, sptr, ahints, res as *mut *mut WinAddrInfoA)
}
}

cole_sys::cole_winapi! {
pub unsafe fn FreeAddrInfoW(res: *mut WinAddrInfoW) {
    crate::log::cole_trace_api("FreeAddrInfoW");
    ws2_freeaddrinfo(res as *mut WinAddrInfoA);
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetAddrInfoExW(
    name: *const u16,
    service: *const u16,
    _namespace: u32,
    _nsp_id: *mut c_void,
    hints: *const WinAddrInfoW,
    result: *mut *mut WinAddrInfoW,
    _timeout: *mut c_void,
    _overlapped: *mut c_void,
    _completion: *mut c_void,
    _handle: *mut *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("GetAddrInfoExW");
    GetAddrInfoW(name, service, hints, result)
}
}

cole_sys::cole_winapi! {
pub unsafe fn FreeAddrInfoExW(res: *mut WinAddrInfoW) {
    crate::log::cole_trace_api("FreeAddrInfoExW");
    FreeAddrInfoW(res);
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_getnameinfo(
    sa: *const u8,
    salen: i32,
    host: *mut u8,
    hostlen: u32,
    serv: *mut u8,
    servlen: u32,
    flags: i32,
) -> i32 {
    crate::log::cole_trace_api("ws2_getnameinfo");
    let _ = need_wsa();
    let mut sa_buf = [0u8; 128];
    let (sa_ptr, sa_len) = win_sockaddr_to_linux(sa, salen, &mut sa_buf);
    let r = libc_getnameinfo(sa_ptr, sa_len, host, hostlen, serv, servlen, flags);
    if r != 0 {
        set_wsa(WSAEINVAL);
    } else {
        set_wsa(0);
    }
    r
}
}

cole_sys::cole_winapi! {
pub unsafe fn GetNameInfoW(
    sa: *const u8,
    salen: i32,
    host: *mut u16,
    hostlen: u32,
    serv: *mut u16,
    servlen: u32,
    flags: i32,
) -> i32 {
    crate::log::cole_trace_api("GetNameInfoW");
    let mut hbuf = [0u8; 256];
    let mut sbuf = [0u8; 64];
    let r = ws2_getnameinfo(
        sa,
        salen,
        if host.is_null() { ptr::null_mut() } else { hbuf.as_mut_ptr() },
        if host.is_null() { 0 } else { 255 },
        if serv.is_null() { ptr::null_mut() } else { sbuf.as_mut_ptr() },
        if serv.is_null() { 0 } else { 63 },
        flags,
    );
    if r == 0 {
        if !host.is_null() && hostlen > 0 {
            let mut i = 0usize;
            while i + 1 < hostlen as usize && i < hbuf.len() && hbuf[i] != 0 {
                *host.add(i) = hbuf[i] as u16;
                i += 1;
            }
            *host.add(i) = 0;
        }
        if !serv.is_null() && servlen > 0 {
            let mut i = 0usize;
            while i + 1 < servlen as usize && i < sbuf.len() && sbuf[i] != 0 {
                *serv.add(i) = sbuf[i] as u16;
                i += 1;
            }
            *serv.add(i) = 0;
        }
    }
    r
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_gethostname(name: *mut u8, namelen: i32) -> i32 {
    crate::log::cole_trace_api("ws2_gethostname");
    if name.is_null() || namelen <= 0 {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    if libc_gethostname(name, namelen as usize) != 0 {
        let def = b"localhost\0";
        let n = def.len().min(namelen as usize);
        ptr::copy_nonoverlapping(def.as_ptr(), name, n);
        *name.add(n - 1) = 0;
    }
    set_wsa(0);
    0
}
}

// Estructuras estáticas para gethostbyname / gethostbyaddr / getprotobyname / getservbyname
#[repr(C)]
pub struct WinHostEnt {
    pub h_name: *mut u8,
    pub h_aliases: *mut *mut u8,
    pub h_addrtype: i16,
    pub h_length: i16,
    pub h_addr_list: *mut *mut u8,
}

static mut HOSTENT_NAME: [u8; 128] = [0; 128];
static mut HOSTENT_ALIASES: [*mut u8; 1] = [ptr::null_mut()];
static mut HOSTENT_ADDR: [u8; 4] = [127, 0, 0, 1];
static mut HOSTENT_ADDR_LIST: [*mut u8; 2] = [ptr::null_mut(), ptr::null_mut()];
static mut HOSTENT_STATIC: WinHostEnt = WinHostEnt {
    h_name: ptr::null_mut(),
    h_aliases: ptr::null_mut(),
    h_addrtype: 2, // AF_INET
    h_length: 4,
    h_addr_list: ptr::null_mut(),
};

cole_sys::cole_winapi! {
pub unsafe fn gethostbyname(name: *const u8) -> *mut WinHostEnt {
    crate::log::cole_trace_api("gethostbyname");
    let _ = need_wsa();
    let hname = core::ptr::addr_of_mut!(HOSTENT_NAME) as *mut u8;
    ptr::write_bytes(hname, 0, 128);
    let mut addr_bytes = [127u8, 0, 0, 1];
    if !name.is_null() && *name != 0 {
        let mut i = 0usize;
        while i < 127 && *name.add(i) != 0 {
            *hname.add(i) = *name.add(i);
            i += 1;
        }
        *hname.add(i) = 0;
        let mut res: *mut AddrInfo = ptr::null_mut();
        let mut hints: AddrInfo = core::mem::zeroed();
        hints.ai_family = 2; // AF_INET
        if libc_getaddrinfo(name, ptr::null(), &hints, &mut res) == 0 && !res.is_null() {
            if !(*res).ai_addr.is_null() && (*res).ai_addrlen >= 8 {
                let sin = (*res).ai_addr;
                addr_bytes = [*sin.add(4), *sin.add(5), *sin.add(6), *sin.add(7)];
            }
            libc_freeaddrinfo(res);
        }
    } else {
        for (i, &b) in b"localhost\0".iter().enumerate() {
            *hname.add(i) = b;
        }
    }
    HOSTENT_ADDR = addr_bytes;
    HOSTENT_ALIASES[0] = ptr::null_mut();
    HOSTENT_ADDR_LIST[0] = core::ptr::addr_of_mut!(HOSTENT_ADDR) as *mut u8;
    HOSTENT_ADDR_LIST[1] = ptr::null_mut();
    HOSTENT_STATIC.h_name = hname;
    HOSTENT_STATIC.h_aliases = core::ptr::addr_of_mut!(HOSTENT_ALIASES) as *mut *mut u8;
    HOSTENT_STATIC.h_addrtype = 2;
    HOSTENT_STATIC.h_length = 4;
    HOSTENT_STATIC.h_addr_list = core::ptr::addr_of_mut!(HOSTENT_ADDR_LIST) as *mut *mut u8;
    set_wsa(0);
    core::ptr::addr_of_mut!(HOSTENT_STATIC)
}
}

cole_sys::cole_winapi! {
pub unsafe fn gethostbyaddr(
    _addr: *const u8,
    _len: i32,
    _ty: i32,
) -> *mut WinHostEnt {
    crate::log::cole_trace_api("gethostbyaddr");
    gethostbyname(b"localhost\0".as_ptr())
}
}

#[repr(C)]
pub struct WinProtoEnt {
    pub p_name: *mut u8,
    pub p_aliases: *mut *mut u8,
    pub p_proto: i16,
}

static mut PROTO_NAME: [u8; 16] = *b"tcp\0\0\0\0\0\0\0\0\0\0\0\0\0";
static mut PROTO_ALIASES: [*mut u8; 1] = [ptr::null_mut()];
static mut PROTO_STATIC: WinProtoEnt = WinProtoEnt {
    p_name: ptr::null_mut(),
    p_aliases: ptr::null_mut(),
    p_proto: 6,
};

cole_sys::cole_winapi! {
pub unsafe fn getprotobyname(name: *const u8) -> *mut WinProtoEnt {
    crate::log::cole_trace_api("getprotobyname");
    let mut proto = 6i16;
    if !name.is_null() && (*name == b'u' || *name == b'U') {
        proto = 17;
        PROTO_NAME[0] = b'u';
        PROTO_NAME[1] = b'd';
        PROTO_NAME[2] = b'p';
        PROTO_NAME[3] = 0;
    } else if !name.is_null() && (*name == b'i' || *name == b'I') {
        proto = 1;
        PROTO_NAME[0] = b'i';
        PROTO_NAME[1] = b'c';
        PROTO_NAME[2] = b'm';
        PROTO_NAME[3] = b'p';
        PROTO_NAME[4] = 0;
    } else {
        PROTO_NAME[0] = b't';
        PROTO_NAME[1] = b'c';
        PROTO_NAME[2] = b'p';
        PROTO_NAME[3] = 0;
    }
    PROTO_STATIC.p_name = core::ptr::addr_of_mut!(PROTO_NAME) as *mut u8;
    PROTO_STATIC.p_aliases = core::ptr::addr_of_mut!(PROTO_ALIASES) as *mut *mut u8;
    PROTO_STATIC.p_proto = proto;
    set_wsa(0);
    core::ptr::addr_of_mut!(PROTO_STATIC)
}
}

cole_sys::cole_winapi! {
pub unsafe fn getprotobynumber(number: i32) -> *mut WinProtoEnt {
    crate::log::cole_trace_api("getprotobynumber");
    match number {
        17 => getprotobyname(b"udp\0".as_ptr()),
        1 => getprotobyname(b"icmp\0".as_ptr()),
        _ => getprotobyname(b"tcp\0".as_ptr()),
    }
}
}

#[repr(C)]
pub struct WinServEnt {
    pub s_name: *mut u8,
    pub s_aliases: *mut *mut u8,
    pub s_port: i16,
    pub s_proto: *mut u8,
}

static mut SERV_NAME: [u8; 16] = *b"http\0\0\0\0\0\0\0\0\0\0\0\0";
static mut SERV_PROTO: [u8; 8] = *b"tcp\0\0\0\0\0";
static mut SERV_ALIASES: [*mut u8; 1] = [ptr::null_mut()];
static mut SERV_STATIC: WinServEnt = WinServEnt {
    s_name: ptr::null_mut(),
    s_aliases: ptr::null_mut(),
    s_port: 0,
    s_proto: ptr::null_mut(),
};

cole_sys::cole_winapi! {
pub unsafe fn getservbyname(_name: *const u8, _proto: *const u8) -> *mut WinServEnt {
    crate::log::cole_trace_api("getservbyname");
    SERV_STATIC.s_name = core::ptr::addr_of_mut!(SERV_NAME) as *mut u8;
    SERV_STATIC.s_aliases = core::ptr::addr_of_mut!(SERV_ALIASES) as *mut *mut u8;
    SERV_STATIC.s_port = libc_htons(80) as i16;
    SERV_STATIC.s_proto = core::ptr::addr_of_mut!(SERV_PROTO) as *mut u8;
    set_wsa(0);
    core::ptr::addr_of_mut!(SERV_STATIC)
}
}

cole_sys::cole_winapi! {
pub unsafe fn getservbyport(port: i32, _proto: *const u8) -> *mut WinServEnt {
    crate::log::cole_trace_api("getservbyport");
    SERV_STATIC.s_name = core::ptr::addr_of_mut!(SERV_NAME) as *mut u8;
    SERV_STATIC.s_aliases = core::ptr::addr_of_mut!(SERV_ALIASES) as *mut *mut u8;
    SERV_STATIC.s_port = port as i16;
    SERV_STATIC.s_proto = core::ptr::addr_of_mut!(SERV_PROTO) as *mut u8;
    set_wsa(0);
    core::ptr::addr_of_mut!(SERV_STATIC)
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_inet_pton(af: i32, src: *const u8, dst: *mut c_void) -> i32 {
    crate::log::cole_trace_api("ws2_inet_pton");
    libc_inet_pton(map_af(af), src, dst)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InetPtonW(af: i32, src: *const u16, dst: *mut c_void) -> i32 {
    crate::log::cole_trace_api("InetPtonW");
    if src.is_null() || dst.is_null() {
        set_wsa(WSAEFAULT);
        return -1;
    }
    let mut abuf = [0u8; 128];
    let mut i = 0usize;
    while i + 1 < abuf.len() && *src.add(i) != 0 {
        let w = *src.add(i);
        abuf[i] = if w < 128 { w as u8 } else { b'?' };
        i += 1;
    }
    abuf[i] = 0;
    ws2_inet_pton(af, abuf.as_ptr(), dst)
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_inet_ntop(
    af: i32,
    src: *const c_void,
    dst: *mut u8,
    size: usize,
) -> *const u8 {
    crate::log::cole_trace_api("ws2_inet_ntop");
    libc_inet_ntop(map_af(af), src, dst, size as u32)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InetNtopW(
    af: i32,
    src: *const c_void,
    dst: *mut u16,
    size: usize,
) -> *const u16 {
    crate::log::cole_trace_api("InetNtopW");
    if src.is_null() || dst.is_null() || size == 0 {
        set_wsa(WSAEINVAL);
        return ptr::null();
    }
    let mut abuf = [0u8; 128];
    let r = libc_inet_ntop(map_af(af), src, abuf.as_mut_ptr(), 127);
    if r.is_null() {
        return ptr::null();
    }
    let mut i = 0usize;
    while i + 1 < size && i < abuf.len() && abuf[i] != 0 {
        *dst.add(i) = abuf[i] as u16;
        i += 1;
    }
    *dst.add(i) = 0;
    dst
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAAddressToStringA(
    sockaddr: *const u8,
    sockaddr_len: u32,
    _proto_info: *mut c_void,
    addr_str: *mut u8,
    addr_str_len: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("WSAAddressToStringA");
    if sockaddr.is_null() || addr_str_len.is_null() || sockaddr_len < 4 {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let mut host = [0u8; 128];
    let r = libc_inet_ntop(2, sockaddr.add(4) as *const c_void, host.as_mut_ptr(), 127);
    let slice: &[u8] = if r.is_null() {
        b"127.0.0.1"
    } else {
        let mut n = 0usize;
        while n < 127 && host[n] != 0 {
            n += 1;
        }
        &host[..n]
    };
    let need = (slice.len() + 1) as u32;
    if addr_str.is_null() || *addr_str_len < need {
        *addr_str_len = need;
        set_wsa(WSAEFAULT);
        return SOCKET_ERROR;
    }
    ptr::copy_nonoverlapping(slice.as_ptr(), addr_str, slice.len());
    *addr_str.add(slice.len()) = 0;
    *addr_str_len = need;
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAAddressToStringW(
    sockaddr: *const u8,
    sockaddr_len: u32,
    proto_info: *mut c_void,
    addr_str: *mut u16,
    addr_str_len: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("WSAAddressToStringW");
    if addr_str_len.is_null() {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let mut abuf = [0u8; 128];
    let mut alen = 128u32;
    if WSAAddressToStringA(sockaddr, sockaddr_len, proto_info, abuf.as_mut_ptr(), &mut alen) != 0 {
        return SOCKET_ERROR;
    }
    if addr_str.is_null() || *addr_str_len < alen {
        *addr_str_len = alen;
        set_wsa(WSAEFAULT);
        return SOCKET_ERROR;
    }
    for i in 0..alen as usize {
        *addr_str.add(i) = abuf[i] as u16;
    }
    *addr_str_len = alen;
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAStringToAddressA(
    addr_str: *const u8,
    af: i32,
    _proto_info: *mut c_void,
    sockaddr: *mut u8,
    sockaddr_len: *mut i32,
) -> i32 {
    crate::log::cole_trace_api("WSAStringToAddressA");
    if addr_str.is_null() || sockaddr.is_null() || sockaddr_len.is_null() || *sockaddr_len < 16 {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    ptr::write_bytes(sockaddr, 0, (*sockaddr_len as usize).min(28));
    core::ptr::write_unaligned(sockaddr as *mut u16, af as u16);
    if af == 2 {
        let _ = libc_inet_pton(2, addr_str, sockaddr.add(4) as *mut c_void);
        *sockaddr_len = 16;
    } else {
        let _ = libc_inet_pton(AF_INET6_LINUX, addr_str, sockaddr.add(8) as *mut c_void);
        *sockaddr_len = 28;
    }
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAStringToAddressW(
    addr_str: *const u16,
    af: i32,
    proto_info: *mut c_void,
    sockaddr: *mut u8,
    sockaddr_len: *mut i32,
) -> i32 {
    crate::log::cole_trace_api("WSAStringToAddressW");
    if addr_str.is_null() {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let mut abuf = [0u8; 128];
    let mut i = 0usize;
    while i + 1 < abuf.len() && *addr_str.add(i) != 0 {
        let w = *addr_str.add(i);
        abuf[i] = if w < 128 { w as u8 } else { b'?' };
        i += 1;
    }
    abuf[i] = 0;
    WSAStringToAddressA(abuf.as_ptr(), af, proto_info, sockaddr, sockaddr_len)
}
}

// Windows __WSAFDIsSet
cole_sys::cole_winapi! {
pub unsafe fn __WSAFDIsSet(s: usize, set: *mut FdSet) -> i32 {
    crate::log::cole_trace_api("__WSAFDIsSet");
    if set.is_null() {
        return 0;
    }
    let fd = as_fd(s);
    if fd < 0 || fd as usize >= FD_SETSIZE {
        return 0;
    }
    let idx = (fd as usize) / 64;
    let bit = (fd as usize) % 64;
    if ((*set).bits[idx] & (1u64 << bit)) != 0 {
        1
    } else {
        0
    }
}
}

// ---- WSA events / async I/O (unificados con cole_sync::CreateEventW) ----

cole_sys::cole_winapi! {
pub unsafe fn WSACreateEvent() -> *mut c_void {
    crate::log::cole_trace_api("WSACreateEvent");
    set_wsa(0);
    crate::cole_sync::CreateEventW(ptr::null_mut(), 1, 0, ptr::null())
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSACloseEvent(h: *mut c_void) -> i32 {
    crate::log::cole_trace_api("WSACloseEvent");
    set_wsa(0);
    crate::cole_fs::CloseHandle(h)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSASetEvent(h: *mut c_void) -> i32 {
    crate::log::cole_trace_api("WSASetEvent");
    set_wsa(0);
    crate::cole_sync::SetEvent(h)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAResetEvent(h: *mut c_void) -> i32 {
    crate::log::cole_trace_api("WSAResetEvent");
    set_wsa(0);
    crate::cole_sync::ResetEvent(h)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAWaitForMultipleEvents(
    count: u32,
    events: *const *mut c_void,
    wait_all: i32,
    timeout_ms: u32,
    alertable: i32,
) -> u32 {
    crate::log::cole_trace_api("WSAWaitForMultipleEvents");
    if events.is_null() || count == 0 || count > 64 {
        set_wsa(WSAEINVAL);
        return 0xFFFFFFFF;
    }
    // Antes de bloquear, refrescar eventos de sockets asociados en SOCK_EV con poll(..., 0)
    refresh_socket_events();
    set_wsa(0);
    crate::cole_sync::WaitForMultipleObjectsEx(count, events, wait_all, timeout_ms, alertable)
}
}

// Network events association — store flags per socket fd in a small table
const MAX_SOCK_EV: usize = 128;
#[derive(Copy, Clone)]
struct SockEv {
    fd: i32,
    event: usize, // HANDLE de CreateEventW
    mask: i32,    // FD_READ(1) | FD_WRITE(2) | FD_OOB(4) | FD_ACCEPT(8) | FD_CONNECT(16) | FD_CLOSE(32)
    active: i32,
}
static SOCK_EV: SyncCell<[SockEv; MAX_SOCK_EV]> = SyncCell::new([
    SockEv {
        fd: -1,
        event: 0,
        mask: 0,
        active: 0,
    };
    MAX_SOCK_EV
]);

unsafe fn refresh_socket_events() {
    let t = &mut *SOCK_EV.get();
    for slot in t.iter_mut() {
        if slot.fd >= 0 && slot.mask != 0 {
            let mut pfd = PollFd {
                fd: slot.fd,
                events: 1 | 4, // POLLIN | POLLOUT
                revents: 0,
            };
            if libc_poll(&mut pfd, 1, 0) > 0 {
                let mut ev = 0i32;
                if (pfd.revents & 1) != 0 {
                    ev |= slot.mask & (1 | 8); // FD_READ | FD_ACCEPT
                }
                if (pfd.revents & 4) != 0 {
                    ev |= slot.mask & (2 | 16); // FD_WRITE | FD_CONNECT
                }
                if (pfd.revents & (8 | 16)) != 0 {
                    ev |= slot.mask & 32; // FD_CLOSE
                }
                if ev != 0 {
                    slot.active |= ev;
                    if slot.event != 0 {
                        let _ = crate::cole_sync::SetEvent(slot.event as *mut c_void);
                    }
                }
            }
        }
    }
}

cole_sys::cole_winapi! {
pub unsafe fn WSAEventSelect(s: usize, h_event: *mut c_void, network_events: i32) -> i32 {
    crate::log::cole_trace_api("WSAEventSelect");
    let _ = need_wsa();
    let fd = as_fd(s);
    if fd < 0 {
        set_wsa(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    let fl = libc_fcntl(fd, F_GETFL, 0);
    if fl >= 0 {
        let _ = libc_fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    }
    let t = &mut *SOCK_EV.get();
    for i in 0..MAX_SOCK_EV {
        if t[i].fd == fd || t[i].fd == -1 {
            t[i].fd = fd;
            t[i].event = h_event as usize;
            t[i].mask = network_events;
            t[i].active = 0;
            refresh_socket_events();
            set_wsa(0);
            return 0;
        }
    }
    set_wsa(WSAEINVAL);
    SOCKET_ERROR
}
}

#[repr(C)]
pub struct WsaNetworkEvents {
    pub network_events: i32,
    pub error_code: [i32; 10],
}

cole_sys::cole_winapi! {
pub unsafe fn WSAEnumNetworkEvents(
    s: usize,
    h_event: *mut c_void,
    events: *mut WsaNetworkEvents,
) -> i32 {
    crate::log::cole_trace_api("WSAEnumNetworkEvents");
    let _ = need_wsa();
    refresh_socket_events();
    if !h_event.is_null() {
        let _ = crate::cole_sync::ResetEvent(h_event);
    }
    let fd = as_fd(s);
    let mut active_ev = 0i32;
    let t = &mut *SOCK_EV.get();
    for slot in t.iter_mut() {
        if slot.fd == fd {
            active_ev = slot.active;
            slot.active = 0;
            break;
        }
    }
    if !events.is_null() {
        (*events).network_events = active_ev;
        for e in (*events).error_code.iter_mut() {
            *e = 0;
        }
    }
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSASendDisconnect(s: usize, _outbound: *const c_void) -> i32 {
    crate::log::cole_trace_api("WSASendDisconnect");
    ws2_shutdown(s, 1) // SD_SEND
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSARecvDisconnect(s: usize, _inbound: *mut c_void) -> i32 {
    crate::log::cole_trace_api("WSARecvDisconnect");
    ws2_shutdown(s, 0) // SD_RECEIVE
}
}

// WSARecv / WSASend — soporta múltiples WSABUF
#[repr(C)]
#[derive(Copy, Clone)]
pub struct WsaBuf {
    pub len: u32,
    pub buf: *mut u8,
}

#[repr(C)]
pub struct WsaOverlapped {
    pub internal: usize,
    pub internal_high: usize,
    pub offset: u32,
    pub offset_high: u32,
    pub h_event: *mut c_void,
}

unsafe fn complete_wsa_overlapped(overlapped: *mut c_void, bytes: u32) {
    if !overlapped.is_null() {
        let ov = overlapped as *mut WsaOverlapped;
        (*ov).internal = 0; // STATUS_SUCCESS
        (*ov).internal_high = bytes as usize;
        if !(*ov).h_event.is_null() && ((*ov).h_event as usize & !1usize) != 0 {
            let ev = ((*ov).h_event as usize & !1usize) as *mut c_void;
            let _ = crate::cole_sync::SetEvent(ev);
        }
    }
}

cole_sys::cole_winapi! {
pub unsafe fn WSAGetOverlappedResult(
    _s: usize,
    overlapped: *mut c_void,
    transfer: *mut u32,
    _wait: i32,
    flags: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("WSAGetOverlappedResult");
    if overlapped.is_null() || transfer.is_null() {
        set_wsa(WSAEINVAL);
        return 0;
    }
    let ov = overlapped as *mut WsaOverlapped;
    *transfer = (*ov).internal_high as u32;
    if !flags.is_null() {
        *flags = 0;
    }
    set_wsa(0);
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSARecv(
    s: usize,
    buffers: *mut WsaBuf,
    buffer_count: u32,
    bytes_recvd: *mut u32,
    flags: *mut u32,
    overlapped: *mut c_void,
    _completion: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("WSARecv");
    let _ = need_wsa();
    if buffers.is_null() || buffer_count == 0 {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let b = *buffers;
    let fl = if flags.is_null() { 0 } else { *flags as i32 };
    let n = ws2_recv(s, b.buf, b.len as i32, fl);
    if n == SOCKET_ERROR {
        return SOCKET_ERROR;
    }
    if !bytes_recvd.is_null() {
        *bytes_recvd = n as u32;
    }
    complete_wsa_overlapped(overlapped, n as u32);
    set_wsa(0);
    0
}
}

