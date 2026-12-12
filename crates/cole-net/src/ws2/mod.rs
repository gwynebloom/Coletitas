//! WS2_32 / MSWSOCK / IPHLPAPI — Winsock2 completo sobre sockets BSD (glibc).

use cole_sys::posix::*;
use cole_sys::types::SyncCell;

#[inline(always)] unsafe fn libc_socket(d: i32, t: i32, p: i32) -> i32 { socket(d, t, p) }
#[inline(always)] unsafe fn libc_close(fd: i32) -> i32 { close(fd) }
#[inline(always)] unsafe fn libc_dup(fd: i32) -> i32 { dup(fd) }
#[inline(always)] unsafe fn libc_connect(fd: i32, a: *const u8, l: u32) -> i32 { connect(fd, a, l) }
#[inline(always)] unsafe fn libc_bind(fd: i32, a: *const u8, l: u32) -> i32 { bind(fd, a, l) }
#[inline(always)] unsafe fn libc_listen(fd: i32, b: i32) -> i32 { listen(fd, b) }
#[inline(always)] unsafe fn libc_accept(fd: i32, a: *mut u8, l: *mut u32) -> i32 { accept(fd, a, l) }
#[inline(always)] unsafe fn libc_shutdown(fd: i32, h: i32) -> i32 { shutdown(fd, h) }
#[inline(always)] unsafe fn libc_send(fd: i32, b: *const u8, n: usize, f: i32) -> isize { send(fd, b, n, f) }
#[inline(always)] unsafe fn libc_recv(fd: i32, b: *mut u8, n: usize, f: i32) -> isize { recv(fd, b, n, f) }
#[inline(always)] unsafe fn libc_sendto(fd: i32, b: *const u8, n: usize, f: i32, a: *const u8, l: u32) -> isize { sendto(fd, b, n, f, a, l) }
#[inline(always)] unsafe fn libc_recvfrom(fd: i32, b: *mut u8, n: usize, f: i32, a: *mut u8, l: *mut u32) -> isize { recvfrom(fd, b, n, f, a, l) }
#[inline(always)] unsafe fn libc_setsockopt(fd: i32, lv: i32, o: i32, v: *const core::ffi::c_void, l: u32) -> i32 { setsockopt(fd, lv, o, v, l) }
#[inline(always)] unsafe fn libc_getsockopt(fd: i32, lv: i32, o: i32, v: *mut core::ffi::c_void, l: *mut u32) -> i32 { getsockopt(fd, lv, o, v, l) }
#[inline(always)] unsafe fn libc_getsockname(fd: i32, a: *mut u8, l: *mut u32) -> i32 { getsockname(fd, a, l) }
#[inline(always)] unsafe fn libc_getpeername(fd: i32, a: *mut u8, l: *mut u32) -> i32 { getpeername(fd, a, l) }
#[inline(always)] unsafe fn libc_fcntl(fd: i32, cmd: i32, arg: i32) -> i32 { fcntl(fd, cmd, arg as usize) }
#[inline(always)] unsafe fn libc_ioctl(fd: i32, req: u64, arg: *mut core::ffi::c_void) -> i32 { ioctl(fd, req, arg) }
#[inline(always)] unsafe fn libc_select(n: i32, r: *mut FdSet, w: *mut FdSet, e: *mut FdSet, tv: *mut Timeval) -> i32 {
    select(n, r as *mut u8, w as *mut u8, e as *mut u8, tv as *mut u8)
}
#[inline(always)] unsafe fn libc_poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32 {
    poll(fds, nfds, timeout)
}
#[inline(always)] unsafe fn libc_getaddrinfo(n: *const u8, s: *const u8, h: *const AddrInfo, r: *mut *mut AddrInfo) -> i32 {
    getaddrinfo(n, s, h as *const cole_sys::posix::AddrInfo, r as *mut *mut cole_sys::posix::AddrInfo)
}
#[inline(always)] unsafe fn libc_freeaddrinfo(r: *mut AddrInfo) {
    freeaddrinfo(r as *mut cole_sys::posix::AddrInfo)
}
#[inline(always)] unsafe fn libc_getnameinfo(sa: *const u8, salen: u32, h: *mut u8, hlen: u32, s: *mut u8, slen: u32, f: i32) -> i32 {
    getnameinfo(sa, salen, h, hlen, s, slen, f)
}
#[inline(always)] unsafe fn libc_gethostname(name: *mut u8, len: usize) -> i32 { gethostname(name, len) }
#[inline(always)] fn libc_htons(v: u16) -> u16 { htons(v) }
#[inline(always)] fn libc_htonl(v: u32) -> u32 { htonl(v) }
#[inline(always)] fn libc_ntohs(v: u16) -> u16 { ntohs(v) }
#[inline(always)] fn libc_ntohl(v: u32) -> u32 { ntohl(v) }
#[inline(always)] unsafe fn libc_inet_pton(af: i32, src: *const u8, dst: *mut core::ffi::c_void) -> i32 { inet_pton(af, src, dst as *mut u8) }
#[inline(always)] unsafe fn libc_inet_ntop(af: i32, src: *const core::ffi::c_void, dst: *mut u8, size: u32) -> *const u8 { inet_ntop(af, src as *const u8, dst, size) }

use cole_sys::types::{get_last_error, set_last_error};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

const WSAEWOULDBLOCK: i32 = 10035;
const WSAEINPROGRESS: i32 = 10036;
const WSAEALREADY: i32 = 10037;
const WSAENOTSOCK: i32 = 10038;
const WSAEDESTADDRREQ: i32 = 10039;
const WSAEMSGSIZE: i32 = 10040;
const WSAENOPROTOOPT: i32 = 10042;
const WSAEAFNOSUPPORT: i32 = 10047;
const WSAEADDRINUSE: i32 = 10048;
const WSAEADDRNOTAVAIL: i32 = 10049;
const WSAENETDOWN: i32 = 10050;
const WSAENETUNREACH: i32 = 10051;
const WSAECONNABORTED: i32 = 10053;
const WSAECONNRESET: i32 = 10054;
const WSAENOBUFS: i32 = 10055;
const WSAEISCONN: i32 = 10056;
const WSAENOTCONN: i32 = 10057;
const WSAETIMEDOUT: i32 = 10060;
const WSAECONNREFUSED: i32 = 10061;
const WSAEHOSTUNREACH: i32 = 10065;
const WSANOTINITIALISED: i32 = 10093;
const WSAEINTR: i32 = 10004;
const WSAEACCES: i32 = 10013;
const WSAEFAULT: i32 = 10014;
const WSAEINVAL: i32 = 10022;
const WSAEMFILE: i32 = 10024;
const WSAHOST_NOT_FOUND: i32 = 11001;

const SOCKET_ERROR: i32 = -1;
const INVALID_SOCKET: usize = !0usize;

// Auto-inicializado a 1 para que llamadas previas o por ordinal a WS2_32 nunca fallen con WSANOTINITIALISED
static WSA_INIT: AtomicI32 = AtomicI32::new(1);
static WSA_LAST: AtomicI32 = AtomicI32::new(0);



#[repr(C)]
#[derive(Copy, Clone)]
pub struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}



const FD_SETSIZE: usize = 1024;
#[repr(C)]
pub struct FdSet {
    pub bits: [u64; FD_SETSIZE / 64],
}

/// Windows x64 `struct timeval` (long es 32-bit en Win64: 8 bytes totales)
#[repr(C)]
#[derive(Copy, Clone)]
pub struct WinTimeval {
    pub tv_sec: i32,
    pub tv_usec: i32,
}

/// Windows x64 `struct fd_set`: `u_int fd_count` (+4 pad) + `SOCKET fd_array[...]`
#[repr(C)]
pub struct WinFdSet {
    pub fd_count: u32,
    pub fd_array: [usize; 64],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct AddrInfo {
    pub ai_flags: i32,
    pub ai_family: i32,
    pub ai_socktype: i32,
    pub ai_protocol: i32,
    pub ai_addrlen: u32,
    pub ai_addr: *mut u8,
    pub ai_canonname: *mut u8,
    pub ai_next: *mut AddrInfo,
}

/// Layout Windows `ADDRINFOW` (en Windows `ai_canonname` va ANTES de `ai_addr`, al revés que glibc)
#[repr(C)]
#[derive(Copy, Clone)]
pub struct WinAddrInfoA {
    pub ai_flags: i32,
    pub ai_family: i32,
    pub ai_socktype: i32,
    pub ai_protocol: i32,
    pub ai_addrlen: usize,
    pub ai_canonname: *mut u8,
    pub ai_addr: *mut u8,
    pub ai_next: *mut WinAddrInfoA,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct WinAddrInfoW {
    pub ai_flags: i32,
    pub ai_family: i32,
    pub ai_socktype: i32,
    pub ai_protocol: i32,
    pub ai_addrlen: usize,
    pub ai_canonname: *mut u16,
    pub ai_addr: *mut u8,
    pub ai_next: *mut WinAddrInfoW,
}

const AF_INET6_WIN: i32 = 23;
const AF_INET6_LINUX: i32 = 10;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const O_NONBLOCK: i32 = 0x800;

fn errno() -> i32 {
    unsafe { *__errno_location() }
}

fn map_errno(e: i32) -> i32 {
    match e {
        11 | 115 => WSAEWOULDBLOCK,
        4 => WSAEINTR,
        9 | 88 => WSAENOTSOCK,
        12 => WSAENOBUFS,
        13 => WSAEACCES,
        14 => WSAEFAULT,
        22 => WSAEINVAL,
        24 => WSAEMFILE,
        89 => WSAEDESTADDRREQ,
        90 => WSAEMSGSIZE,
        92 => WSAENOPROTOOPT,
        97 => WSAEAFNOSUPPORT,
        98 => WSAEADDRINUSE,
        99 => WSAEADDRNOTAVAIL,
        100 => WSAENETDOWN,
        101 => WSAENETUNREACH,
        103 => WSAECONNABORTED,
        104 => WSAECONNRESET,
        105 => WSAENOBUFS,
        106 => WSAEISCONN,
        107 => WSAENOTCONN,
        110 => WSAETIMEDOUT,
        111 => WSAECONNREFUSED,
        113 => WSAEHOSTUNREACH,
        114 => WSAEALREADY,
        130 => WSAEINPROGRESS,
        _ => {
            if e > 0 {
                10000 + e
            } else {
                WSAEINVAL
            }
        }
    }
}

fn set_wsa(err: i32) {
    WSA_LAST.store(err, Ordering::Release);
    set_last_error(err as u32);
}

#[inline(always)]
fn need_wsa() -> bool {
    WSA_INIT.store(1, Ordering::Release);
    let _ = WSANOTINITIALISED;
    false
}

fn map_af(win_af: i32) -> i32 {
    if win_af == AF_INET6_WIN {
        AF_INET6_LINUX
    } else {
        win_af
    }
}

fn unmap_af(linux_af: i32) -> i32 {
    if linux_af == AF_INET6_LINUX {
        AF_INET6_WIN
    } else {
        linux_af
    }
}

fn as_fd(s: usize) -> i32 {
    if s == INVALID_SOCKET || s == 0 {
        -1
    } else {
        s as i32
    }
}

/// Convierte `sockaddr` de Windows (`sa_family == 23` para IPv6) a Linux (`sa_family == 10`) en un buffer local
unsafe fn win_sockaddr_to_linux(addr: *const u8, len: i32, out: &mut [u8; 128]) -> (*const u8, u32) {
    if addr.is_null() || len <= 0 {
        return (addr, 0);
    }
    let copy_len = (len as usize).min(128);
    ptr::copy_nonoverlapping(addr, out.as_mut_ptr(), copy_len);
    if copy_len >= 2 {
        let fam = u16::from_ne_bytes([out[0], out[1]]);
        if fam == AF_INET6_WIN as u16 {
            let lfam = (AF_INET6_LINUX as u16).to_ne_bytes();
            out[0] = lfam[0];
            out[1] = lfam[1];
        }
    }
    (out.as_ptr(), copy_len as u32)
}

/// Convierte `sockaddr` devuelto por Linux (`sa_family == 10` para IPv6) a Windows (`sa_family == 23`)
unsafe fn fixup_linux_sockaddr_in_place(addr: *mut u8, len: u32) {
    if !addr.is_null() && len >= 2 {
        let fam = core::ptr::read_unaligned(addr as *const u16);
        if fam == AF_INET6_LINUX as u16 {
            core::ptr::write_unaligned(addr as *mut u16, AF_INET6_WIN as u16);
        }
    }
}

#[repr(C)]
pub struct WsaData {
    pub version: u16,
    pub high_version: u16,
    pub max_sockets: u16,
    pub max_udp_dg: u16,
    pub vendor_info: *mut u8,
    pub description: [u8; 257],
    pub system_status: [u8; 129],
}

cole_sys::cole_winapi! {
pub unsafe fn WSAStartup(version: u16, data: *mut WsaData) -> i32 {
    cole_sys::log::cole_trace_api("WSAStartup");
    WSA_INIT.store(1, Ordering::Release);
    WSA_LAST.store(0, Ordering::Release);
    if !data.is_null() {
        ptr::write_bytes(data as *mut u8, 0, core::mem::size_of::<WsaData>());
        (*data).version = if version == 0 { 0x0202 } else { version };
        (*data).high_version = 0x0202;
        (*data).max_sockets = 32767;
        (*data).max_udp_dg = 65535;
        (*data).vendor_info = ptr::null_mut();
        let d = b"Cole Winsock 2.2";
        for i in 0..d.len() {
            (*data).description[i] = d[i];
        }
        (*data).description[d.len()] = 0;
        let s = b"Running";
        for i in 0..s.len() {
            (*data).system_status[i] = s[i];
        }
        (*data).system_status[s.len()] = 0;
    }
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSACleanup() -> i32 {
    cole_sys::log::cole_trace_api("WSACleanup");
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAGetLastError() -> i32 {
    cole_sys::log::cole_trace_api("WSAGetLastError");
    get_last_error() as i32
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSASetLastError(err: i32) {
    cole_sys::log::cole_trace_api("WSASetLastError");
    set_wsa(err);
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_socket(af: i32, ty: i32, protocol: i32) -> usize {
    cole_sys::log::cole_trace_api("ws2_socket");
    let _ = need_wsa();
    // Limpiar flags Windows en socktype (WSA_FLAG_OVERLAPPED / SOCK_CLOEXEC)
    let clean_ty = ty & 0xFF;
    let fd = libc_socket(map_af(af), clean_ty, protocol);
    if fd < 0 {
        set_wsa(map_errno(errno()));
        INVALID_SOCKET
    } else {
        set_wsa(0);
        fd as usize
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSASocketW(
    af: i32,
    ty: i32,
    protocol: i32,
    _info: *mut c_void,
    _group: u32,
    flags: u32,
) -> usize {
    cole_sys::log::cole_trace_api("WSASocketW");
    let _ = flags;
    ws2_socket(af, ty, protocol)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSASocketA(
    af: i32,
    ty: i32,
    protocol: i32,
    info: *mut c_void,
    group: u32,
    flags: u32,
) -> usize {
    cole_sys::log::cole_trace_api("WSASocketA");
    WSASocketW(af, ty, protocol, info, group, flags)
}
}

cole_sys::cole_winapi! {
pub unsafe fn closesocket(s: usize) -> i32 {
    cole_sys::log::cole_trace_api("closesocket");
    let _ = need_wsa();
    let fd = as_fd(s);
    if fd < 0 {
        set_wsa(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    let t = &mut *SOCK_EV.get();
    for slot in t.iter_mut() {
        if slot.fd == fd {
            slot.fd = -1;
            slot.event = 0;
            slot.mask = 0;
            slot.active = 0;
        }
    }
    if libc_close(fd) != 0 {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        set_wsa(0);
        0
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_connect(s: usize, name: *const u8, namelen: i32) -> i32 {
    cole_sys::log::cole_trace_api("ws2_connect");
    let _ = need_wsa();
    let fd = as_fd(s);
    if fd < 0 || name.is_null() {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let mut sa_buf = [0u8; 128];
    let (sa_ptr, sa_len) = win_sockaddr_to_linux(name, namelen, &mut sa_buf);
    if libc_connect(fd, sa_ptr, sa_len) != 0 {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        set_wsa(0);
        0
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_bind(s: usize, name: *const u8, namelen: i32) -> i32 {
    cole_sys::log::cole_trace_api("ws2_bind");
    let _ = need_wsa();
    let fd = as_fd(s);
    if fd < 0 || name.is_null() {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let mut sa_buf = [0u8; 128];
    let (sa_ptr, sa_len) = win_sockaddr_to_linux(name, namelen, &mut sa_buf);
    if libc_bind(fd, sa_ptr, sa_len) != 0 {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        set_wsa(0);
        0
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_listen(s: usize, backlog: i32) -> i32 {
    cole_sys::log::cole_trace_api("ws2_listen");
    let _ = need_wsa();
    if libc_listen(as_fd(s), backlog) != 0 {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        set_wsa(0);
        0
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_accept(s: usize, addr: *mut u8, addrlen: *mut i32) -> usize {
    cole_sys::log::cole_trace_api("ws2_accept");
    let _ = need_wsa();
    let mut len = if !addrlen.is_null() {
        *addrlen as u32
    } else {
        0
    };
    let nfd = libc_accept(
        as_fd(s),
        addr,
        if addrlen.is_null() {
            ptr::null_mut()
        } else {
            &mut len
        },
    );
    if nfd < 0 {
        set_wsa(map_errno(errno()));
        INVALID_SOCKET
    } else {
        fixup_linux_sockaddr_in_place(addr, len);
        if !addrlen.is_null() {
            *addrlen = len as i32;
        }
        set_wsa(0);
        nfd as usize
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_shutdown(s: usize, how: i32) -> i32 {
    cole_sys::log::cole_trace_api("ws2_shutdown");
    let _ = need_wsa();
    if libc_shutdown(as_fd(s), how) != 0 {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        set_wsa(0);
        0
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32 {
    cole_sys::log::cole_trace_api("ws2_send");
    let _ = need_wsa();
    if len <= 0 || buf.is_null() {
        set_wsa(0);
        return 0;
    }
    // MSG_NOSIGNAL = 0x4000 para evitar SIGPIPE en Linux
    let n = libc_send(as_fd(s), buf, len as usize, flags | 0x4000);
    if n < 0 {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        set_wsa(0);
        n as i32
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    cole_sys::log::cole_trace_api("ws2_recv");
    let _ = need_wsa();
    if len <= 0 || buf.is_null() {
        set_wsa(0);
        return 0;
    }
    let n = libc_recv(as_fd(s), buf, len as usize, flags);
    if n < 0 {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        set_wsa(0);
        n as i32
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_sendto(
    s: usize,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const u8,
    tolen: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("ws2_sendto");
    let _ = need_wsa();
    let mut sa_buf = [0u8; 128];
    let (sa_ptr, sa_len) = win_sockaddr_to_linux(to, tolen, &mut sa_buf);
    let n = libc_sendto(as_fd(s), buf, len.max(0) as usize, flags | 0x4000, sa_ptr, sa_len);
    if n < 0 {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        set_wsa(0);
        n as i32
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_recvfrom(
    s: usize,
    buf: *mut u8,
    len: i32,
    flags: i32,
    from: *mut u8,
    fromlen: *mut i32,
) -> i32 {
    cole_sys::log::cole_trace_api("ws2_recvfrom");
    let _ = need_wsa();
    let mut alen = if !fromlen.is_null() {
        *fromlen as u32
    } else {
        0
    };
    let n = libc_recvfrom(
        as_fd(s),
        buf,
        len.max(0) as usize,
        flags,
        from,
        if fromlen.is_null() {
            ptr::null_mut()
        } else {
            &mut alen
        },
    );
    if n < 0 {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        fixup_linux_sockaddr_in_place(from, alen);
        if !fromlen.is_null() {
            *fromlen = alen as i32;
        }
        set_wsa(0);
        n as i32
    }
}
}

/// Traduce `(level, optname)` de Windows Winsock2 a Linux `(level, optname)`
fn translate_sockopt(win_level: i32, win_opt: i32) -> Option<(i32, i32)> {
    // SOL_SOCKET en Windows = 0xFFFF (65535) o -1; en Linux = 1
    if win_level == 0xFFFF || win_level == -1 {
        let lopt = match win_opt {
            0x0001 => 1,      // SO_DEBUG -> SO_DEBUG (1)
            0x0004 => 2,      // SO_REUSEADDR -> SO_REUSEADDR (2)
            0x0008 => 9,      // SO_KEEPALIVE -> SO_KEEPALIVE (9)
            0x0010 => 5,      // SO_DONTROUTE -> SO_DONTROUTE (5)
            0x0020 => 6,      // SO_BROADCAST -> SO_BROADCAST (6)
            0x0080 => 13,     // SO_LINGER -> SO_LINGER (13)
            0x0100 => 10,     // SO_OOBINLINE -> SO_OOBINLINE (10)
            -5 | 0xFFFB => 2, // SO_EXCLUSIVEADDRUSE -> SO_REUSEADDR (2)
            0x1001 => 7,      // SO_SNDBUF -> SO_SNDBUF (7)
            0x1002 => 8,      // SO_RCVBUF -> SO_RCVBUF (8)
            0x1003 => 19,     // SO_SNDLOWAT -> SO_SNDLOWAT (19)
            0x1004 => 18,     // SO_RCVLOWAT -> SO_RCVLOWAT (18)
            0x1005 => 21,     // SO_SNDTIMEO -> SO_SNDTIMEO (21)
            0x1006 => 20,     // SO_RCVTIMEO -> SO_RCVTIMEO (20)
            0x1007 => 4,      // SO_ERROR -> SO_ERROR (4)
            0x1008 => 3,      // SO_TYPE -> SO_TYPE (3)
            _ => return None,
        };
        return Some((1, lopt));
    }
    // IPPROTO_IP = 0
    if win_level == 0 {
        let lopt = match win_opt {
            1 => 1,   // IP_OPTIONS
            2 => 3,   // IP_HDRINCL
            3 => 1,   // IP_TOS
            4 => 2,   // IP_TTL
            9 => 32,  // IP_MULTICAST_IF
            10 => 33, // IP_MULTICAST_TTL
            11 => 34, // IP_MULTICAST_LOOP
            12 => 35, // IP_ADD_MEMBERSHIP
            13 => 36, // IP_DROP_MEMBERSHIP
            14 => 10, // IP_DONTFRAGMENT -> IP_MTU_DISCOVER
            _ => return None,
        };
        return Some((0, lopt));
    }
    // IPPROTO_TCP = 6
    if win_level == 6 {
        let lopt = match win_opt {
            1 => 1, // TCP_NODELAY
            _ => return None,
        };
        return Some((6, lopt));
    }
    // IPPROTO_IPV6 = 41
    if win_level == 41 {
        let lopt = match win_opt {
            27 => 26, // IPV6_V6ONLY (Windows=27, Linux=26)
            _ => return None,
        };
        return Some((41, lopt));
    }
    None
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_setsockopt(
    s: usize,
    level: i32,
    optname: i32,
    optval: *const u8,
    optlen: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("ws2_setsockopt");
    let _ = need_wsa();
    let fd = as_fd(s);
    if fd < 0 {
        set_wsa(WSAENOTSOCK);
        return SOCKET_ERROR;
    }
    let Some((llevel, lopt)) = translate_sockopt(level, optname) else {
        // Opciones específicas de Windows (SO_UPDATE_ACCEPT_CONTEXT, SO_UPDATE_CONNECT_CONTEXT, etc.) -> éxito
        set_wsa(0);
        return 0;
    };
    // En Windows SO_SNDTIMEO (0x1005) y SO_RCVTIMEO (0x1006) reciben DWORD (ms), mientras Linux espera timeval
    if llevel == 1 && (lopt == 20 || lopt == 21) && !optval.is_null() && optlen >= 4 {
        let ms = core::ptr::read_unaligned(optval as *const u32) as i64;
        let tv = Timeval {
            tv_sec: ms / 1000,
            tv_usec: (ms % 1000) * 1000,
        };
        let _ = libc_setsockopt(
            fd,
            llevel,
            lopt,
            &tv as *const Timeval as *const c_void,
            core::mem::size_of::<Timeval>() as u32,
        );
        set_wsa(0);
        return 0;
    }
    // En Windows SO_LINGER usa u16 l_onoff, u16 l_linger; en Linux i32 l_onoff, i32 l_linger
    if llevel == 1 && lopt == 13 && !optval.is_null() && optlen >= 4 {
        let onoff = core::ptr::read_unaligned(optval as *const u16) as i32;
        let linger = core::ptr::read_unaligned(optval.add(2) as *const u16) as i32;
        let l_linux: [i32; 2] = [onoff, linger];
        let _ = libc_setsockopt(fd, llevel, lopt, l_linux.as_ptr() as *const c_void, 8);
        set_wsa(0);
        return 0;
    }
    let _ = libc_setsockopt(fd, llevel, lopt, optval as *const c_void, optlen.max(0) as u32);
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_getsockopt(
    s: usize,
    level: i32,
    optname: i32,
    optval: *mut u8,
    optlen: *mut i32,
) -> i32 {
    cole_sys::log::cole_trace_api("ws2_getsockopt");
    let _ = need_wsa();
    let fd = as_fd(s);
    if fd < 0 || optval.is_null() || optlen.is_null() {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let Some((llevel, lopt)) = translate_sockopt(level, optname) else {
        if *optlen >= 4 {
            core::ptr::write_unaligned(optval as *mut u32, 0);
            *optlen = 4;
        }
        set_wsa(0);
        return 0;
    };
    if llevel == 1 && (lopt == 20 || lopt == 21) && *optlen >= 4 {
        let mut tv = Timeval { tv_sec: 0, tv_usec: 0 };
        let mut tv_len = core::mem::size_of::<Timeval>() as u32;
        if libc_getsockopt(fd, llevel, lopt, &mut tv as *mut Timeval as *mut c_void, &mut tv_len) == 0 {
            let ms = (tv.tv_sec * 1000 + tv.tv_usec / 1000) as u32;
            core::ptr::write_unaligned(optval as *mut u32, ms);
        } else {
            core::ptr::write_unaligned(optval as *mut u32, 0);
        }
        *optlen = 4;
        set_wsa(0);
        return 0;
    }
    let mut len = *optlen as u32;
    if libc_getsockopt(fd, llevel, lopt, optval as *mut c_void, &mut len) != 0 {
        if *optlen >= 4 {
            core::ptr::write_unaligned(optval as *mut u32, 0);
            *optlen = 4;
        }
        set_wsa(0);
        return 0;
    }
    if llevel == 1 && lopt == 4 && len >= 4 {
        // SO_ERROR: traducir errno de Linux a código WSA*
        let raw_err = core::ptr::read_unaligned(optval as *const i32);
        let wsa_err = if raw_err == 0 { 0 } else { map_errno(raw_err) };
        core::ptr::write_unaligned(optval as *mut i32, wsa_err);
    }
    *optlen = len as i32;
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_getsockname(s: usize, name: *mut u8, namelen: *mut i32) -> i32 {
    cole_sys::log::cole_trace_api("ws2_getsockname");
    let _ = need_wsa();
    let mut len = if !namelen.is_null() {
        *namelen as u32
    } else {
        0
    };
    if libc_getsockname(
        as_fd(s),
        name,
        if namelen.is_null() {
            ptr::null_mut()
        } else {
            &mut len
        },
    ) != 0
    {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        fixup_linux_sockaddr_in_place(name, len);
        if !namelen.is_null() {
            *namelen = len as i32;
        }
        set_wsa(0);
        0
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_getpeername(s: usize, name: *mut u8, namelen: *mut i32) -> i32 {
    cole_sys::log::cole_trace_api("ws2_getpeername");
    let _ = need_wsa();
    let mut len = if !namelen.is_null() {
        *namelen as u32
    } else {
        0
    };
    if libc_getpeername(
        as_fd(s),
        name,
        if namelen.is_null() {
            ptr::null_mut()
        } else {
            &mut len
        },
    ) != 0
    {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        fixup_linux_sockaddr_in_place(name, len);
        if !namelen.is_null() {
            *namelen = len as i32;
        }
        set_wsa(0);
        0
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn ioctlsocket(s: usize, cmd: i32, argp: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("ioctlsocket");
    let _ = need_wsa();
    let fd = as_fd(s);
    let ucmd = cmd as u32;
    if ucmd == 0x8004667E {
        // FIONBIO
        if fd >= 0 {
            let nonblock = if argp.is_null() { 0 } else { *argp };
            let fl = libc_fcntl(fd, F_GETFL, 0);
            if fl >= 0 {
                let nfl = if nonblock != 0 {
                    fl | O_NONBLOCK
                } else {
                    fl & !O_NONBLOCK
                };
                let _ = libc_fcntl(fd, F_SETFL, nfl);
            }
        }
        set_wsa(0);
        return 0;
    }
    if ucmd == 0x4004667F {
        // FIONREAD -> Linux TIOCINQ / FIONREAD = 0x541B
        let mut avail: i32 = 0;
        if fd >= 0 {
            let _ = libc_ioctl(fd, 0x541B, &mut avail as *mut i32 as *mut c_void);
        }
        if !argp.is_null() {
            *argp = avail.max(0) as u32;
        }
        set_wsa(0);
        return 0;
    }
    if ucmd == 0x40047307 {
        // SIOCATMARK -> Linux SIOCATMARK = 0x8905
        let mut mark: i32 = 0;
        if fd >= 0 {
            let _ = libc_ioctl(fd, 0x8905, &mut mark as *mut i32 as *mut c_void);
        }
        if !argp.is_null() {
            *argp = mark.max(0) as u32;
        }
        set_wsa(0);
        return 0;
    }
    if !argp.is_null() {
        *argp = 0;
    }
    set_wsa(0);
    0
}
}

#[inline(always)]
unsafe fn win_fdset_slice(set: *mut WinFdSet) -> (usize, *mut usize) {
    if set.is_null() {
        return (0, ptr::null_mut());
    }
    let count = ((*set).fd_count as usize).min(512);
    let arr = (set as *mut u8).add(8) as *mut usize;
    (count, arr)
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_select(
    _nfds: i32,
    readfds: *mut WinFdSet,
    writefds: *mut WinFdSet,
    exceptfds: *mut WinFdSet,
    timeout: *mut WinTimeval,
) -> i32 {
    cole_sys::log::cole_trace_api("ws2_select");
    let _ = need_wsa();

    let timeout_ms: i32 = if timeout.is_null() {
        -1
    } else {
        let tv = *timeout;
        if tv.tv_sec < 0 || tv.tv_usec < 0 {
            set_wsa(WSAEINVAL);
            return SOCKET_ERROR;
        }
        let ms = (tv.tv_sec as i64)
            .saturating_mul(1000)
            .saturating_add(((tv.tv_usec as i64) + 999) / 1000);
        ms.min(i32::MAX as i64) as i32
    };

    const MAX_POLL: usize = 512;
    let mut pf = [PollFd { fd: -1, events: 0, revents: 0 }; MAX_POLL];
    let mut pf_len: usize = 0;

    let mut add_fd = |sock: usize, ev: i16| {
        let fd = as_fd(sock);
        if fd < 0 {
            return;
        }
        for i in 0..pf_len {
            if pf[i].fd == fd {
                pf[i].events |= ev;
                return;
            }
        }
        if pf_len < MAX_POLL {
            pf[pf_len] = PollFd { fd, events: ev, revents: 0 };
            pf_len += 1;
        }
    };

    let (rc, rarr) = win_fdset_slice(readfds);
    for i in 0..rc {
        add_fd(*rarr.add(i), 1); // POLLIN
    }
    let (wc, warr) = win_fdset_slice(writefds);
    for i in 0..wc {
        add_fd(*warr.add(i), 4); // POLLOUT
    }
    let (ec, earr) = win_fdset_slice(exceptfds);
    for i in 0..ec {
        add_fd(*earr.add(i), 2); // POLLPRI (POLLERR/POLLHUP siempre se reportan en revents)
    }

    if pf_len == 0 {
        if timeout.is_null() {
            set_wsa(WSAEINVAL);
            return SOCKET_ERROR;
        }
        let r = libc_poll(ptr::null_mut(), 0, timeout_ms);
        if r < 0 {
            set_wsa(map_errno(errno()));
            return SOCKET_ERROR;
        }
        set_wsa(0);
        return 0;
    }

    let r = libc_poll(pf.as_mut_ptr(), pf_len as u64, timeout_ms);
    if r < 0 {
        set_wsa(map_errno(errno()));
        return SOCKET_ERROR;
    }

    let find_revents = |sock: usize| -> i16 {
        let fd = as_fd(sock);
        if fd < 0 {
            return 0;
        }
        for i in 0..pf_len {
            if pf[i].fd == fd {
                return pf[i].revents;
            }
        }
        0
    };

    let mut total_ready: i32 = 0;

    if !readfds.is_null() {
        let mut out_n: usize = 0;
        for i in 0..rc {
            let s = *rarr.add(i);
            let rev = find_revents(s);
            if (rev & (1 | 8 | 16)) != 0 {
                // POLLIN | POLLERR | POLLHUP
                *rarr.add(out_n) = s;
                out_n += 1;
            }
        }
        (*readfds).fd_count = out_n as u32;
        total_ready += out_n as i32;
    }

    if !writefds.is_null() {
        let mut out_n: usize = 0;
        for i in 0..wc {
            let s = *warr.add(i);
            let rev = find_revents(s);
            if (rev & (4 | 8 | 16)) != 0 {
                // POLLOUT | POLLERR | POLLHUP
                *warr.add(out_n) = s;
                out_n += 1;
            }
        }
        (*writefds).fd_count = out_n as u32;
        total_ready += out_n as i32;
    }

    if !exceptfds.is_null() {
        let mut out_n: usize = 0;
        for i in 0..ec {
            let s = *earr.add(i);
            let rev = find_revents(s);
            if (rev & (2 | 8)) != 0 {
                // POLLPRI | POLLERR (ej. connect() no-bloqueante fallido)
                *earr.add(out_n) = s;
                out_n += 1;
            }
        }
        (*exceptfds).fd_count = out_n as u32;
        total_ready += out_n as i32;
    }

    set_wsa(0);
    total_ready
}
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct WsaPollFd {
    pub fd: usize,
    pub events: i16,
    pub revents: i16,
}

cole_sys::cole_winapi! {
pub unsafe fn WSAPoll(fdarray: *mut WsaPollFd, nfds: u32, timeout: i32) -> i32 {
    cole_sys::log::cole_trace_api("WSAPoll");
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
        if (rev & 32) != 0 {
            wrev |= 0x0004; // POLLNVAL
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
    cole_sys::log::cole_trace_api("ws2_getaddrinfo");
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
    cole_sys::log::cole_trace_api("ws2_freeaddrinfo");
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
    cole_sys::log::cole_trace_api("GetAddrInfoW");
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
    cole_sys::log::cole_trace_api("FreeAddrInfoW");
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
    cole_sys::log::cole_trace_api("GetAddrInfoExW");
    GetAddrInfoW(name, service, hints, result)
}
}

cole_sys::cole_winapi! {
pub unsafe fn FreeAddrInfoExW(res: *mut WinAddrInfoW) {
    cole_sys::log::cole_trace_api("FreeAddrInfoExW");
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
    cole_sys::log::cole_trace_api("ws2_getnameinfo");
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
    cole_sys::log::cole_trace_api("GetNameInfoW");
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
    cole_sys::log::cole_trace_api("ws2_gethostname");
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
    cole_sys::log::cole_trace_api("gethostbyname");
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
    cole_sys::log::cole_trace_api("gethostbyaddr");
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
    cole_sys::log::cole_trace_api("getprotobyname");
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
    cole_sys::log::cole_trace_api("getprotobynumber");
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
    cole_sys::log::cole_trace_api("getservbyname");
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
    cole_sys::log::cole_trace_api("getservbyport");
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
    cole_sys::log::cole_trace_api("ws2_inet_pton");
    libc_inet_pton(map_af(af), src, dst)
}
}

cole_sys::cole_winapi! {
pub unsafe fn InetPtonW(af: i32, src: *const u16, dst: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("InetPtonW");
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
    cole_sys::log::cole_trace_api("ws2_inet_ntop");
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
    cole_sys::log::cole_trace_api("InetNtopW");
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
    cole_sys::log::cole_trace_api("WSAAddressToStringA");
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
    cole_sys::log::cole_trace_api("WSAAddressToStringW");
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
    cole_sys::log::cole_trace_api("WSAStringToAddressA");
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
    cole_sys::log::cole_trace_api("WSAStringToAddressW");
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

// Windows __WSAFDIsSet (Win64 fd_set es array { fd_count, fd_array[...] }, NO bitmask)
cole_sys::cole_winapi! {
pub unsafe fn __WSAFDIsSet(s: usize, set: *mut WinFdSet) -> i32 {
    cole_sys::log::cole_trace_api("__WSAFDIsSet");
    if set.is_null() {
        return 0;
    }
    let count = ((*set).fd_count as usize).min(4096);
    let arr = (set as *const u8).add(8) as *const usize;
    for i in 0..count {
        if *arr.add(i) == s {
            return 1;
        }
    }
    0
}
}

// ---- WSA events / async I/O (unificados con cole_sync::CreateEventW) ----

cole_sys::cole_winapi! {
pub unsafe fn WSACreateEvent() -> *mut c_void {
    cole_sys::log::cole_trace_api("WSACreateEvent");
    set_wsa(0);
    crate::nt_hooks::CreateEventW(ptr::null_mut(), 1, 0, ptr::null())
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSACloseEvent(h: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("WSACloseEvent");
    set_wsa(0);
    crate::nt_hooks::CloseHandle(h)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSASetEvent(h: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("WSASetEvent");
    set_wsa(0);
    crate::nt_hooks::SetEvent(h)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAResetEvent(h: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("WSAResetEvent");
    set_wsa(0);
    crate::nt_hooks::ResetEvent(h)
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
    cole_sys::log::cole_trace_api("WSAWaitForMultipleEvents");
    if events.is_null() || count == 0 || count > 64 {
        set_wsa(WSAEINVAL);
        return 0xFFFFFFFF;
    }
    // Antes de bloquear, refrescar eventos de sockets asociados en SOCK_EV con poll(..., 0)
    refresh_socket_events();
    set_wsa(0);
    crate::nt_hooks::WaitForMultipleObjectsEx(count, events, wait_all, timeout_ms, alertable)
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
                        let _ = crate::nt_hooks::SetEvent(slot.event as *mut c_void);
                    }
                }
            }
        }
    }
}

cole_sys::cole_winapi! {
pub unsafe fn WSAEventSelect(s: usize, h_event: *mut c_void, network_events: i32) -> i32 {
    cole_sys::log::cole_trace_api("WSAEventSelect");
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
    cole_sys::log::cole_trace_api("WSAEnumNetworkEvents");
    let _ = need_wsa();
    refresh_socket_events();
    if !h_event.is_null() {
        let _ = crate::nt_hooks::ResetEvent(h_event);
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
    cole_sys::log::cole_trace_api("WSASendDisconnect");
    ws2_shutdown(s, 1) // SD_SEND
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSARecvDisconnect(s: usize, _inbound: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("WSARecvDisconnect");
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
            let _ = crate::nt_hooks::SetEvent(ev);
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
    cole_sys::log::cole_trace_api("WSAGetOverlappedResult");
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
    cole_sys::log::cole_trace_api("WSARecv");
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

cole_sys::cole_winapi! {
pub unsafe fn WSASend(
    s: usize,
    buffers: *mut WsaBuf,
    buffer_count: u32,
    bytes_sent: *mut u32,
    flags: u32,
    overlapped: *mut c_void,
    _completion: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("WSASend");
    let _ = need_wsa();
    if buffers.is_null() || buffer_count == 0 {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let mut total: u32 = 0;
    for i in 0..buffer_count as usize {
        let b = *buffers.add(i);
        if b.len == 0 || b.buf.is_null() {
            continue;
        }
        let n = ws2_send(s, b.buf, b.len as i32, flags as i32);
        if n == SOCKET_ERROR {
            if total > 0 {
                break;
            }
            return SOCKET_ERROR;
        }
        total = total.saturating_add(n as u32);
    }
    if !bytes_sent.is_null() {
        *bytes_sent = total;
    }
    complete_wsa_overlapped(overlapped, total);
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSARecvFrom(
    s: usize,
    buffers: *mut WsaBuf,
    buffer_count: u32,
    bytes_recvd: *mut u32,
    flags: *mut u32,
    from: *mut u8,
    fromlen: *mut i32,
    overlapped: *mut c_void,
    _completion: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("WSARecvFrom");
    let _ = need_wsa();
    if buffers.is_null() || buffer_count == 0 {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let b = *buffers;
    let fl = if flags.is_null() { 0 } else { *flags as i32 };
    let n = ws2_recvfrom(s, b.buf, b.len as i32, fl, from, fromlen);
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

// ===========================================================================
// MSWSOCK.dll / Extensiones de WSAIoctl (SIO_GET_EXTENSION_FUNCTION_POINTER)
// ===========================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ConnectEx(
    s: usize,
    name: *const u8,
    namelen: i32,
    send_buf: *const u8,
    send_data_len: u32,
    bytes_sent: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("ConnectEx");
    if ws2_connect(s, name, namelen) == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK {
        return 0;
    }
    let mut sent = 0u32;
    if !send_buf.is_null() && send_data_len > 0 {
        let n = ws2_send(s, send_buf, send_data_len as i32, 0);
        if n > 0 {
            sent = n as u32;
        }
    }
    if !bytes_sent.is_null() {
        *bytes_sent = sent;
    }
    complete_wsa_overlapped(overlapped, sent);
    set_wsa(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AcceptEx(
    listen_sock: usize,
    accept_sock: usize,
    output_buf: *mut u8,
    _recv_data_len: u32,
    local_addr_len: u32,
    remote_addr_len: u32,
    bytes_received: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("AcceptEx");
    let _ = (accept_sock, local_addr_len, remote_addr_len);
    if !bytes_received.is_null() {
        *bytes_received = 0;
    }
    let mut rlen: i32 = 28;
    let nfd = ws2_accept(listen_sock, output_buf, &mut rlen);
    if nfd == INVALID_SOCKET {
        return 0;
    }
    complete_wsa_overlapped(overlapped, 0);
    set_wsa(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetAcceptExSockaddrs(
    buffer: *const u8,
    _recv_data_len: u32,
    local_addr_len: u32,
    remote_addr_len: u32,
    local_sockaddr: *mut *const u8,
    local_sockaddr_len: *mut i32,
    remote_sockaddr: *mut *const u8,
    remote_sockaddr_len: *mut i32,
) {
    cole_sys::log::cole_trace_api("GetAcceptExSockaddrs");
    let _ = (local_addr_len, remote_addr_len);
    if !local_sockaddr.is_null() {
        *local_sockaddr = buffer;
    }
    if !local_sockaddr_len.is_null() {
        *local_sockaddr_len = 16;
    }
    if !remote_sockaddr.is_null() {
        *remote_sockaddr = buffer;
    }
    if !remote_sockaddr_len.is_null() {
        *remote_sockaddr_len = 16;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DisconnectEx(
    s: usize,
    overlapped: *mut c_void,
    _flags: u32,
    _reserved: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("DisconnectEx");
    let _ = ws2_shutdown(s, 2);
    complete_wsa_overlapped(overlapped, 0);
    set_wsa(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TransmitFile(
    s: usize,
    _file: *mut c_void,
    _bytes_to_write: u32,
    _bytes_per_send: u32,
    overlapped: *mut c_void,
    _transmit_buffers: *mut c_void,
    _flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("TransmitFile");
    let _ = s;
    complete_wsa_overlapped(overlapped, 0);
    set_wsa(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TransmitPackets(
    s: usize,
    _packet_array: *mut c_void,
    _element_count: u32,
    _send_size: u32,
    overlapped: *mut c_void,
    _flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("TransmitPackets");
    let _ = s;
    complete_wsa_overlapped(overlapped, 0);
    set_wsa(0);
    1
}
}

#[repr(C)]
pub struct WsaMsg {
    pub name: *mut u8,
    pub namelen: i32,
    pub _pad0: i32,
    pub lp_buffers: *mut WsaBuf,
    pub dw_buffer_count: u32,
    pub _pad1: u32,
    pub control: WsaBuf,
    pub dw_flags: u32,
    pub _pad2: u32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WSARecvMsg(
    s: usize,
    msg: *mut WsaMsg,
    bytes_recvd: *mut u32,
    overlapped: *mut c_void,
    completion: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("WSARecvMsg");
    if msg.is_null() {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let mut fl = (*msg).dw_flags;
    let mut nlen = (*msg).namelen;
    let rc = WSARecvFrom(
        s,
        (*msg).lp_buffers,
        (*msg).dw_buffer_count,
        bytes_recvd,
        &mut fl,
        (*msg).name,
        if (*msg).name.is_null() { ptr::null_mut() } else { &mut nlen },
        overlapped,
        completion,
    );
    (*msg).namelen = nlen;
    (*msg).dw_flags = fl;
    rc
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WSASendMsg(
    s: usize,
    msg: *mut WsaMsg,
    flags: u32,
    bytes_sent: *mut u32,
    overlapped: *mut c_void,
    completion: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("WSASendMsg");
    if msg.is_null() {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    WSASendTo(
        s,
        (*msg).lp_buffers,
        (*msg).dw_buffer_count,
        bytes_sent,
        flags,
        (*msg).name,
        (*msg).namelen,
        overlapped,
        completion,
    )
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAIoctl(
    s: usize,
    io_control_code: u32,
    in_buf: *mut c_void,
    in_bytes: u32,
    out_buf: *mut c_void,
    out_bytes: u32,
    bytes_returned: *mut u32,
    overlapped: *mut c_void,
    _completion: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("WSAIoctl");
    let _ = need_wsa();
    if !bytes_returned.is_null() {
        *bytes_returned = 0;
    }
    // FIONBIO / FIONREAD / SIOCATMARK
    if io_control_code == 0x8004667E {
        return ioctlsocket(s, io_control_code as i32, in_buf as *mut u32);
    }
    if io_control_code == 0x4004667F || io_control_code == 0x40047307 {
        let rc = ioctlsocket(s, io_control_code as i32, out_buf as *mut u32);
        if !bytes_returned.is_null() {
            *bytes_returned = 4;
        }
        return rc;
    }

    // SIO_GET_EXTENSION_FUNCTION_POINTER = 0xC8000006
    if io_control_code == 0xC800_0006 {
        if out_buf.is_null() || out_bytes < 8 {
            if !bytes_returned.is_null() {
                *bytes_returned = 8;
            }
            set_wsa(WSAEFAULT);
            return SOCKET_ERROR;
        }
        const GUID_CONNECTEX: [u8; 16] = [
            0xb9, 0x07, 0xa2, 0x25, 0xf3, 0xdd, 0x60, 0x46, 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74,
            0x06, 0x3e,
        ];
        const GUID_ACCEPTEX: [u8; 16] = [
            0xf1, 0x7d, 0x36, 0xb5, 0xac, 0xcb, 0xcf, 0x11, 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48,
            0xa1, 0x92,
        ];
        const GUID_GETACCEPTEXSOCKADDRS: [u8; 16] = [
            0xf2, 0x7d, 0x36, 0xb5, 0xac, 0xcb, 0xcf, 0x11, 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48,
            0xa1, 0x92,
        ];
        const GUID_DISCONNECTEX: [u8; 16] = [
            0x11, 0x2e, 0xda, 0x7f, 0x30, 0x86, 0x6f, 0x43, 0xa0, 0x31, 0xf5, 0x36, 0xa6, 0xee,
            0x4b, 0x57,
        ];
        const GUID_TRANSMITFILE: [u8; 16] = [
            0xf0, 0x7d, 0x36, 0xb5, 0xac, 0xcb, 0xcf, 0x11, 0x95, 0xca, 0x00, 0x80, 0x5f, 0x48,
            0xa1, 0x92,
        ];
        const GUID_TRANSMITPACKETS: [u8; 16] = [
            0xa0, 0x9d, 0x68, 0xd9, 0x90, 0x1f, 0xd3, 0x11, 0x99, 0x71, 0x00, 0xc0, 0x4f, 0x68,
            0xc8, 0x76,
        ];
        const GUID_WSARECVMSG: [u8; 16] = [
            0xc8, 0xd7, 0x89, 0xf6, 0x1f, 0x6f, 0x6b, 0x43, 0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51,
            0xc3, 0x22,
        ];
        const GUID_WSASENDMSG: [u8; 16] = [
            0x12, 0xe7, 0x41, 0xa4, 0x4f, 0x75, 0xca, 0x43, 0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf,
            0x60, 0x6d,
        ];

        let mut fn_ptr = ConnectEx as *const () as usize;
        if !in_buf.is_null() && in_bytes >= 16 {
            let g = core::slice::from_raw_parts(in_buf as *const u8, 16);
            if g == GUID_CONNECTEX {
                fn_ptr = ConnectEx as *const () as usize;
            } else if g == GUID_ACCEPTEX {
                fn_ptr = AcceptEx as *const () as usize;
            } else if g == GUID_GETACCEPTEXSOCKADDRS {
                fn_ptr = GetAcceptExSockaddrs as *const () as usize;
            } else if g == GUID_DISCONNECTEX {
                fn_ptr = DisconnectEx as *const () as usize;
            } else if g == GUID_TRANSMITFILE {
                fn_ptr = TransmitFile as *const () as usize;
            } else if g == GUID_TRANSMITPACKETS {
                fn_ptr = TransmitPackets as *const () as usize;
            } else if g == GUID_WSARECVMSG {
                fn_ptr = WSARecvMsg as *const () as usize;
            } else if g == GUID_WSASENDMSG {
                fn_ptr = WSASendMsg as *const () as usize;
            }
        }
        core::ptr::write_unaligned(out_buf as *mut usize, fn_ptr);
        if !bytes_returned.is_null() {
            *bytes_returned = 8;
        }
        complete_wsa_overlapped(overlapped, 8);
        set_wsa(0);
        return 0;
    }

    // SIO_GET_INTERFACE_LIST = 0x4004747F / SIO_GET_INTERFACE_LIST_EX = 0x4004747E
    if io_control_code == 0x4004_747F || io_control_code == 0x4004_747E {
        const IF_INFO_SZ: u32 = 76;
        if out_buf.is_null() || out_bytes < IF_INFO_SZ {
            if !bytes_returned.is_null() {
                *bytes_returned = IF_INFO_SZ;
            }
            set_wsa(WSAEFAULT);
            return SOCKET_ERROR;
        }
        let p = out_buf as *mut u8;
        ptr::write_bytes(p, 0, IF_INFO_SZ as usize);
        // iiFlags = IFF_UP(1) | IFF_BROADCAST(2) | IFF_LOOPBACK(4) | IFF_MULTICAST(16)
        core::ptr::write_unaligned(p as *mut u32, 0x17);
        // iiAddress (offset 4): AF_INET(2), 127.0.0.1
        core::ptr::write_unaligned(p.add(4) as *mut u16, 2);
        *p.add(8) = 127;
        *p.add(9) = 0;
        *p.add(10) = 0;
        *p.add(11) = 1;
        // iiBroadcastAddress (offset 28): AF_INET(2), 127.255.255.255
        core::ptr::write_unaligned(p.add(28) as *mut u16, 2);
        *p.add(32) = 127;
        *p.add(33) = 255;
        *p.add(34) = 255;
        *p.add(35) = 255;
        // iiNetmask (offset 52): AF_INET(2), 255.0.0.0
        core::ptr::write_unaligned(p.add(52) as *mut u16, 2);
        *p.add(56) = 255;
        if !bytes_returned.is_null() {
            *bytes_returned = IF_INFO_SZ;
        }
        complete_wsa_overlapped(overlapped, IF_INFO_SZ);
        set_wsa(0);
        return 0;
    }

    // SIO_ADDRESS_LIST_QUERY = 0x48000016
    if io_control_code == 0x4800_0016 {
        const ADDR_LIST_SZ: u32 = 40;
        if out_buf.is_null() || out_bytes < ADDR_LIST_SZ {
            if !bytes_returned.is_null() {
                *bytes_returned = ADDR_LIST_SZ;
            }
            set_wsa(WSAEFAULT);
            return SOCKET_ERROR;
        }
        let p = out_buf as *mut u8;
        ptr::write_bytes(p, 0, ADDR_LIST_SZ as usize);
        let sa = p.add(24);
        core::ptr::write_unaligned(p as *mut i32, 1); // iAddressCount = 1
        core::ptr::write_unaligned(p.add(8) as *mut *mut u8, sa); // Address[0].lpSockaddr
        core::ptr::write_unaligned(p.add(16) as *mut i32, 16); // Address[0].iSockaddrLength
        core::ptr::write_unaligned(sa as *mut u16, 2); // AF_INET
        *sa.add(4) = 127;
        *sa.add(5) = 0;
        *sa.add(6) = 0;
        *sa.add(7) = 1;
        if !bytes_returned.is_null() {
            *bytes_returned = ADDR_LIST_SZ;
        }
        complete_wsa_overlapped(overlapped, ADDR_LIST_SZ);
        set_wsa(0);
        return 0;
    }

    // SIO_BSP_HANDLE (0x4800001B) / SIO_BASE_HANDLE (0x48000022) / SIO_BSP_HANDLE_SELECT (0x4800001D) / SIO_BSP_HANDLE_POLL (0x4800001E)
    if io_control_code == 0x4800_001B
        || io_control_code == 0x4800_0022
        || io_control_code == 0x4800_001D
        || io_control_code == 0x4800_001E
    {
        if !out_buf.is_null() && out_bytes >= 8 {
            core::ptr::write_unaligned(out_buf as *mut usize, s);
            if !bytes_returned.is_null() {
                *bytes_returned = 8;
            }
        }
        complete_wsa_overlapped(overlapped, 8);
        set_wsa(0);
        return 0;
    }

    // Cualquier otro control code (SIO_KEEPALIVE_VALS, SIO_UDP_CONNRESET, SIO_ADDRESS_LIST_CHANGE, etc.): éxito
    if !out_buf.is_null() && out_bytes > 0 {
        ptr::write_bytes(out_buf as *mut u8, 0, out_bytes as usize);
        if !bytes_returned.is_null() {
            *bytes_returned = out_bytes;
        }
    }
    complete_wsa_overlapped(overlapped, 0);
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn inet_addr(cp: *const u8) -> u32 {
    cole_sys::log::cole_trace_api("inet_addr");
    if cp.is_null() {
        return 0xFFFFFFFF;
    }
    let mut b = [0u8; 4];
    if libc_inet_pton(2, cp, b.as_mut_ptr() as *mut c_void) != 1 {
        return 0xFFFFFFFF;
    }
    u32::from_ne_bytes(b)
}
}

static INET_NTOA_BUF: SyncCell<[u8; 16]> = SyncCell::new([0u8; 16]);

cole_sys::cole_winapi! {
pub unsafe fn inet_ntoa(in_addr: u32) -> *mut u8 {
    cole_sys::log::cole_trace_api("inet_ntoa");
    let ne = in_addr.to_ne_bytes();
    let dst = (*INET_NTOA_BUF.get()).as_mut_ptr();
    libc_inet_ntop(2, ne.as_ptr() as *const c_void, dst, 16);
    dst
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAAccept(
    s: usize,
    addr: *mut u8,
    addrlen: *mut i32,
    _condition: *mut c_void,
    _callback_data: usize,
) -> usize {
    cole_sys::log::cole_trace_api("WSAAccept");
    ws2_accept(s, addr, addrlen)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAConnect(
    s: usize,
    name: *const u8,
    namelen: i32,
    _caller: *const c_void,
    _callee: *mut c_void,
    _s_qos: *const c_void,
    _g_qos: *const c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("WSAConnect");
    ws2_connect(s, name, namelen)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSASendTo(
    s: usize,
    buffers: *mut WsaBuf,
    buffer_count: u32,
    bytes_sent: *mut u32,
    flags: u32,
    to: *const u8,
    tolen: i32,
    overlapped: *mut c_void,
    _completion: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("WSASendTo");
    let _ = need_wsa();
    if buffers.is_null() || buffer_count == 0 {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    let b = *buffers;
    let n = ws2_sendto(s, b.buf, b.len as i32, flags as i32, to, tolen);
    if n == SOCKET_ERROR {
        return SOCKET_ERROR;
    }
    if !bytes_sent.is_null() {
        *bytes_sent = n as u32;
    }
    complete_wsa_overlapped(overlapped, n as u32);
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSADuplicateSocketW(
    s: usize,
    _process_id: u32,
    protocol_info: *mut u8,
) -> i32 {
    cole_sys::log::cole_trace_api("WSADuplicateSocketW");
    let fd = as_fd(s);
    if fd < 0 || protocol_info.is_null() {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    // WSAPROTOCOL_INFOW mide 628 bytes; guardamos el fd duplicado al inicio del bloque reservado
    ptr::write_bytes(protocol_info, 0, 628);
    let dfd = libc_dup(fd);
    let use_fd = if dfd >= 0 { dfd } else { fd };
    core::ptr::write_unaligned(protocol_info as *mut i32, use_fd);
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSADuplicateSocketA(
    s: usize,
    process_id: u32,
    protocol_info: *mut u8,
) -> i32 {
    cole_sys::log::cole_trace_api("WSADuplicateSocketA");
    if protocol_info.is_null() {
        set_wsa(WSAEINVAL);
        return SOCKET_ERROR;
    }
    ptr::write_bytes(protocol_info, 0, 372);
    WSADuplicateSocketW(s, process_id, protocol_info)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAEnumProtocolsW(
    _protocols: *const i32,
    _protocol_buffer: *mut u8,
    buffer_length: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("WSAEnumProtocolsW");
    if !buffer_length.is_null() {
        *buffer_length = 0;
    }
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAEnumProtocolsA(
    protocols: *const i32,
    protocol_buffer: *mut u8,
    buffer_length: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("WSAEnumProtocolsA");
    WSAEnumProtocolsW(protocols, protocol_buffer, buffer_length)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAProviderConfigChange(
    handle: *mut *mut c_void,
    overlapped: *mut c_void,
    _completion: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("WSAProviderConfigChange");
    if !handle.is_null() && (*handle).is_null() {
        *handle = 0xE400_0001usize as *mut c_void;
    }
    if !overlapped.is_null() {
        set_wsa(997); // WSA_IO_PENDING
        return SOCKET_ERROR;
    }
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAAsyncSelect(
    s: usize,
    _hwnd: *mut c_void,
    _w_msg: u32,
    _l_event: i32,
) -> i32 {
    cole_sys::log::cole_trace_api("WSAAsyncSelect");
    let fd = as_fd(s);
    if fd >= 0 {
        let fl = libc_fcntl(fd, F_GETFL, 0);
        if fl >= 0 {
            let _ = libc_fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
    }
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSACancelAsyncRequest(_h_async_task: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("WSACancelAsyncRequest");
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSACancelBlockingCall() -> i32 {
    cole_sys::log::cole_trace_api("WSACancelBlockingCall");
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAIsBlocking() -> i32 {
    cole_sys::log::cole_trace_api("WSAIsBlocking");
    0
}
}

// ===========================================================================
// IPHLPAPI.DLL — GetIfEntry / GetAdaptersAddresses / GetNetworkParams / etc.
// ===========================================================================

const ERROR_SUCCESS: u32 = 0;
const ERROR_BUFFER_OVERFLOW: u32 = 111;
const ERROR_INVALID_PARAMETER: u32 = 87;

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetIfEntry(p_if_row: *mut u8) -> u32 {
    cole_sys::log::cole_trace_api("GetIfEntry");
    if p_if_row.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let name = b"lo\0";
    for i in 0..name.len() {
        *(p_if_row.add(i * 2) as *mut u16) = name[i] as u16;
    }
    if *(p_if_row.add(512) as *const u32) == 0 {
        *(p_if_row.add(512) as *mut u32) = 1;
    }
    *(p_if_row.add(516) as *mut u32) = 24;          // IF_TYPE_SOFTWARE_LOOPBACK
    *(p_if_row.add(520) as *mut u32) = 1500;        // MTU
    *(p_if_row.add(524) as *mut u32) = 100_000_000; // 100 Mbps
    *(p_if_row.add(528) as *mut u32) = 6;
    *(p_if_row.add(540) as *mut u32) = 1;           // AdminStatus = UP
    *(p_if_row.add(544) as *mut u32) = 5;           // MIB_IF_OPER_STATUS_OPERATIONAL
    ERROR_SUCCESS
}
}

#[repr(C)]
struct LinuxIfAddrs {
    ifa_next: *mut LinuxIfAddrs,
    ifa_name: *const u8,
    ifa_flags: u32,
    ifa_addr: *const u8,
    ifa_netmask: *const u8,
    ifa_ifu: *const u8,
    ifa_data: *mut c_void,
}

struct PrimaryNetIf {
    name: [u8; 32],
    name_len: usize,
    ip: [u8; 4],
    mask: [u8; 4],
    prefix_len: u8,
    if_type: u32,
    mac: [u8; 8],
    mac_len: u32,
    valid: bool,
}

fn parse_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

unsafe fn read_sysfs_mac(iface: &[u8]) -> ([u8; 8], u32) {
    let mut mac = [0u8; 8];
    if iface.is_empty() || iface.len() > 31 {
        return (mac, 0);
    }
    let mut path = [0u8; 96];
    let prefix = b"/sys/class/net/";
    let suffix = b"/address";
    let mut p = 0usize;
    for &b in prefix {
        path[p] = b;
        p += 1;
    }
    for &b in iface {
        if b == 0 || b == b'/' {
            return (mac, 0);
        }
        path[p] = b;
        p += 1;
    }
    for &b in suffix {
        path[p] = b;
        p += 1;
    }
    path[p] = 0;

    let fd = cole_sys::posix::open(path.as_ptr(), 0, 0);
    if fd < 0 {
        return (mac, 0);
    }
    let mut buf = [0u8; 32];
    let n = cole_sys::posix::read(fd, buf.as_mut_ptr(), buf.len());
    let _ = cole_sys::posix::close(fd);
    if n < 17 {
        return (mac, 0);
    }
    for i in 0..6 {
        let base = i * 3;
        let hi = match parse_hex_nibble(buf[base]) {
            Some(v) => v,
            None => return ([0u8; 8], 0),
        };
        let lo = match parse_hex_nibble(buf[base + 1]) {
            Some(v) => v,
            None => return ([0u8; 8], 0),
        };
        mac[i] = (hi << 4) | lo;
    }
    (mac, 6)
}

unsafe fn find_primary_ipv4_interface() -> PrimaryNetIf {
    let mut out = PrimaryNetIf {
        name: [0u8; 32],
        name_len: 0,
        ip: [127, 0, 0, 1],
        mask: [255, 0, 0, 0],
        prefix_len: 8,
        if_type: 24,
        mac: [0u8; 8],
        mac_len: 0,
        valid: false,
    };
    let fn_get = cole_sys::posix::dlsym(ptr::null_mut(), b"getifaddrs\0".as_ptr());
    let fn_free = cole_sys::posix::dlsym(ptr::null_mut(), b"freeifaddrs\0".as_ptr());
    if fn_get.is_null() || fn_free.is_null() {
        return out;
    }
    let getifaddrs: unsafe extern "C" fn(*mut *mut LinuxIfAddrs) -> i32 = core::mem::transmute(fn_get);
    let freeifaddrs: unsafe extern "C" fn(*mut LinuxIfAddrs) = core::mem::transmute(fn_free);
    let mut head: *mut LinuxIfAddrs = ptr::null_mut();
    if getifaddrs(&mut head) != 0 || head.is_null() {
        return out;
    }
    let mut cur = head;
    while !cur.is_null() {
        let flags = (*cur).ifa_flags;
        let is_up = (flags & 0x1) != 0;
        let is_lo = (flags & 0x8) != 0;
        if is_up && !is_lo && !(*cur).ifa_addr.is_null() {
            let fam = core::ptr::read_unaligned((*cur).ifa_addr as *const u16);
            if fam == 2 {
                let sa = (*cur).ifa_addr;
                let ip = [*sa.add(4), *sa.add(5), *sa.add(6), *sa.add(7)];
                if ip[0] != 0 && ip[0] != 127 {
                    out.ip = ip;
                    if !(*cur).ifa_netmask.is_null() {
                        let nm = (*cur).ifa_netmask;
                        out.mask = [*nm.add(4), *nm.add(5), *nm.add(6), *nm.add(7)];
                        let m32 = u32::from_be_bytes(out.mask);
                        out.prefix_len = m32.count_ones() as u8;
                    } else {
                        out.mask = [255, 255, 255, 0];
                        out.prefix_len = 24;
                    }
                    if !(*cur).ifa_name.is_null() {
                        let mut n = 0usize;
                        while n < 31 && *(*cur).ifa_name.add(n) != 0 {
                            out.name[n] = *(*cur).ifa_name.add(n);
                            n += 1;
                        }
                        out.name[n] = 0;
                        out.name_len = n;
                    }
                    out.if_type = if out.name_len >= 2 && out.name[0] == b'w' && out.name[1] == b'l' {
                        71
                    } else {
                        6
                    };
                    let (mac, mac_len) = read_sysfs_mac(&out.name[..out.name_len]);
                    out.mac = mac;
                    out.mac_len = mac_len;
                    out.valid = true;
                    break;
                }
            }
        }
        cur = (*cur).ifa_next;
    }
    freeifaddrs(head);
    out
}

fn parse_ipv4_ascii(s: &[u8]) -> Option<[u8; 4]> {
    let mut parts = [0u8; 4];
    let mut idx = 0usize;
    let mut acc = 0u32;
    let mut digits = 0usize;
    for &b in s {
        if b.is_ascii_digit() {
            acc = acc * 10 + (b - b'0') as u32;
            if acc > 255 { return None; }
            digits += 1;
        } else if b == b'.' {
            if digits == 0 || idx >= 3 { return None; }
            parts[idx] = acc as u8;
            idx += 1;
            acc = 0;
            digits = 0;
        } else {
            break;
        }
    }
    if digits == 0 || idx != 3 { return None; }
    parts[3] = acc as u8;
    Some(parts)
}

unsafe fn read_resolv_conf_dns() -> ([u8; 4], [u8; 16], usize) {
    let mut ip = [1u8, 1, 1, 1];
    let fd = cole_sys::posix::open(c"/etc/resolv.conf".as_ptr() as *const u8, 0, 0);
    if fd >= 0 {
        let mut buf = [0u8; 2048];
        let n = cole_sys::posix::read(fd, buf.as_mut_ptr(), buf.len());
        let _ = cole_sys::posix::close(fd);
        if n > 0 {
            for line in buf[..n as usize].split(|&b| b == b'\n') {
                let mut i = 0usize;
                while i < line.len() && (line[i] == b' ' || line[i] == b'\t') { i += 1; }
                let rest = &line[i..];
                if rest.starts_with(b"nameserver") {
                    let mut j = 10usize;
                    while j < rest.len() && (rest[j] == b' ' || rest[j] == b'\t') { j += 1; }
                    if let Some(parsed) = parse_ipv4_ascii(&rest[j..]) {
                        ip = parsed;
                        break;
                    }
                }
            }
        }
    }
    let mut txt = [0u8; 16];
    let len = format_ipv4_ascii(ip, &mut txt);
    (ip, txt, len)
}

fn format_ipv4_ascii(ip: [u8; 4], out: &mut [u8; 16]) -> usize {
    let mut pos = 0usize;
    for (idx, &oct) in ip.iter().enumerate() {
        if idx > 0 && pos < 15 {
            out[pos] = b'.';
            pos += 1;
        }
        let mut v = oct;
        let mut tmp = [0u8; 3];
        let mut d = 0usize;
        loop {
            tmp[d] = b'0' + (v % 10);
            d += 1;
            v /= 10;
            if v == 0 { break; }
        }
        while d > 0 && pos < 15 {
            d -= 1;
            out[pos] = tmp[d];
            pos += 1;
        }
    }
    out[pos] = 0;
    pos
}

unsafe fn write_adapter_entry(
    base: *mut u8,
    next_ptr: *mut u8,
    if_index: u32,
    name: &[u8],
    desc_ascii: &[u8],
    ip: [u8; 4],
    prefix_len: u8,
    if_type: u32,
    mac: [u8; 8],
    mac_len: u32,
    dns_ip: Option<[u8; 4]>,
) {
    let aname = base.add(448);
    let nlen = name.len().min(31);
    for i in 0..nlen { *aname.add(i) = name[i]; }
    *aname.add(nlen) = 0;

    let desc = base.add(480) as *mut u16;
    let dlen = desc_ascii.len().min(31);
    for i in 0..dlen { *desc.add(i) = desc_ascii[i] as u16; }
    *desc.add(dlen) = 0;

    let fname = base.add(544) as *mut u16;
    for i in 0..nlen { *fname.add(i) = name[i] as u16; }
    *fname.add(nlen) = 0;

    let unicast = base.add(608);
    let sa_in = base.add(672);
    core::ptr::write_unaligned(sa_in as *mut u16, 2);
    *sa_in.add(4) = ip[0];
    *sa_in.add(5) = ip[1];
    *sa_in.add(6) = ip[2];
    *sa_in.add(7) = ip[3];
    core::ptr::write_unaligned(unicast as *mut u32, 64);
    core::ptr::write_unaligned(unicast.add(16) as *mut *mut u8, sa_in);
    core::ptr::write_unaligned(unicast.add(24) as *mut i32, 16);
    core::ptr::write_unaligned(unicast.add(40) as *mut u32, 4); // IpDadStatePreferred
    *unicast.add(56) = prefix_len;

    let empty_w = base.add(720) as *mut u16;
    *empty_w = 0;

    let dns_ptr = if let Some(dip) = dns_ip {
        let dns = base.add(688);
        let dsa = base.add(736);
        core::ptr::write_unaligned(dsa as *mut u16, 2);
        *dsa.add(4) = dip[0];
        *dsa.add(5) = dip[1];
        *dsa.add(6) = dip[2];
        *dsa.add(7) = dip[3];
        core::ptr::write_unaligned(dns as *mut u32, 32);
        core::ptr::write_unaligned(dns.add(16) as *mut *mut u8, dsa);
        core::ptr::write_unaligned(dns.add(24) as *mut i32, 16);
        dns
    } else {
        ptr::null_mut()
    };

    // IP_ADAPTER_ADDRESSES_LH (x64) exact offsets:
    //  +0: Length (u32)
    //  +4: IfIndex (u32)
    //  +8: Next (*mut)
    // +16: AdapterName (*mut u8)
    // +24: FirstUnicastAddress (*mut)
    // +48: FirstDnsServerAddress (*mut)
    // +56: DnsSuffix (*mut u16)
    // +64: Description (*mut u16)
    // +72: FriendlyName (*mut u16)
    // +80: PhysicalAddress ([u8; 8])
    // +88: PhysicalAddressLength (u32)
    // +92: Flags (u32)
    // +96: Mtu (u32)
    // +100: IfType (u32)
    // +104: OperStatus (i32) -> 1 = IfOperStatusUp
    // +184: TransmitLinkSpeed (u64)
    // +192: ReceiveLinkSpeed (u64)
    *(base.add(0) as *mut u32) = 448;
    *(base.add(4) as *mut u32) = if_index;
    *(base.add(8) as *mut *mut u8) = next_ptr;
    *(base.add(16) as *mut *mut u8) = aname;
    *(base.add(24) as *mut *mut u8) = unicast;
    *(base.add(48) as *mut *mut u8) = dns_ptr;
    *(base.add(56) as *mut *mut u16) = empty_w;
    *(base.add(64) as *mut *mut u16) = desc;
    *(base.add(72) as *mut *mut u16) = fname;
    for i in 0..8 {
        *base.add(80 + i) = mac[i];
    }
    *(base.add(88) as *mut u32) = mac_len.min(8);
    *(base.add(92) as *mut u32) = 0x0084; // IP_ADAPTER_IPV4_ENABLED | IP_ADAPTER_DHCP_ENABLED
    *(base.add(96) as *mut u32) = if if_type == 24 { 65536 } else { 1500 };
    *(base.add(100) as *mut u32) = if_type;
    *(base.add(104) as *mut i32) = 1; // IfOperStatusUp
    *(base.add(184) as *mut u64) = 1_000_000_000;
    *(base.add(192) as *mut u64) = 1_000_000_000;
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetAdaptersAddresses(
    _family: u32,
    _flags: u32,
    _reserved: *mut c_void,
    adapter_addresses: *mut u8,
    size_pointer: *mut u32,
) -> u32 {
    cole_sys::log::cole_trace_api("GetAdaptersAddresses");
    if size_pointer.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let primary = find_primary_ipv4_interface();
    let need_sz: u32 = if primary.valid { 768 * 2 } else { 768 };
    let cap = *size_pointer;
    if adapter_addresses.is_null() || cap < need_sz {
        *size_pointer = need_sz;
        return ERROR_BUFFER_OVERFLOW;
    }
    ptr::write_bytes(adapter_addresses, 0, need_sz as usize);
    let (dns_ip, _, _) = read_resolv_conf_dns();

    if primary.valid {
        let lo_base = adapter_addresses.add(768);
        let desc: &[u8] = if primary.if_type == 71 { b"Wi-Fi" } else { b"Ethernet" };
        write_adapter_entry(
            adapter_addresses,
            lo_base,
            2,
            &primary.name[..primary.name_len],
            desc,
            primary.ip,
            primary.prefix_len,
            primary.if_type,
            primary.mac,
            primary.mac_len,
            Some(dns_ip),
        );
        write_adapter_entry(
            lo_base,
            ptr::null_mut(),
            1,
            b"lo",
            b"Loopback",
            [127, 0, 0, 1],
            8,
            24,
            [0u8; 8],
            0,
            None,
        );
    } else {
        write_adapter_entry(
            adapter_addresses,
            ptr::null_mut(),
            1,
            b"lo",
            b"Loopback",
            [127, 0, 0, 1],
            8,
            24,
            [0u8; 8],
            0,
            Some(dns_ip),
        );
    }

    *size_pointer = need_sz;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNetworkParams(
    p_fixed_info: *mut u8,
    p_out_buf_len: *mut u32,
) -> u32 {
    cole_sys::log::cole_trace_api("GetNetworkParams");
    if p_out_buf_len.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    const FIXED_INFO_SZ: u32 = 584;
    if p_fixed_info.is_null() || *p_out_buf_len < FIXED_INFO_SZ {
        *p_out_buf_len = FIXED_INFO_SZ;
        return ERROR_BUFFER_OVERFLOW;
    }
    ptr::write_bytes(p_fixed_info, 0, FIXED_INFO_SZ as usize);
    let _ = libc_gethostname(p_fixed_info, 128);
    if *p_fixed_info == 0 {
        for (i, &b) in b"localhost\0".iter().enumerate() {
            *p_fixed_info.add(i) = b;
        }
    }
    let (_, dns_txt, dns_len) = read_resolv_conf_dns();
    for i in 0..=dns_len {
        *p_fixed_info.add(280 + i) = dns_txt[i];
    }
    for (i, &b) in b"255.255.255.0\0".iter().enumerate() {
        *p_fixed_info.add(296 + i) = b;
    }
    *(p_fixed_info.add(320) as *mut u32) = 1;
    *(p_fixed_info.add(580) as *mut u32) = 1;
    *p_out_buf_len = FIXED_INFO_SZ;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetAdaptersInfo(
    p_adapter_info: *mut u8,
    p_out_buf_len: *mut u32,
) -> u32 {
    cole_sys::log::cole_trace_api("GetAdaptersInfo");
    if p_out_buf_len.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    const ADAPTER_INFO_SZ: u32 = 704;
    if p_adapter_info.is_null() || *p_out_buf_len < ADAPTER_INFO_SZ {
        *p_out_buf_len = ADAPTER_INFO_SZ;
        return ERROR_BUFFER_OVERFLOW;
    }
    ptr::write_bytes(p_adapter_info, 0, ADAPTER_INFO_SZ as usize);
    let primary = find_primary_ipv4_interface();
    let (name_slice, desc_slice, ip, mask, if_idx, if_type, mac, mac_len): (&[u8], &[u8], [u8; 4], [u8; 4], u32, u32, [u8; 8], u32) = if primary.valid {
        (
            &primary.name[..primary.name_len],
            if primary.if_type == 71 { b"Wi-Fi" } else { b"Ethernet" },
            primary.ip,
            primary.mask,
            2,
            primary.if_type,
            primary.mac,
            primary.mac_len,
        )
    } else {
        (b"lo", b"Loopback", [127, 0, 0, 1], [255, 0, 0, 0], 1, 6, [0u8; 8], 0)
    };
    // IP_ADAPTER_INFO (x64) exact offsets:
    //  +12: AdapterName[260]
    // +272: Description[132]
    // +404: AddressLength (u32)
    // +408: Address[8]
    // +416: Index (u32)
    // +420: Type (u32)
    // +424: DhcpEnabled (u32)
    // +440: IpAddressList (Next=440, IpAddress=448, IpMask=464)
    for (i, &b) in name_slice.iter().enumerate() {
        *p_adapter_info.add(12 + i) = b;
    }
    for (i, &b) in desc_slice.iter().enumerate() {
        *p_adapter_info.add(272 + i) = b;
    }
    *(p_adapter_info.add(404) as *mut u32) = mac_len.min(8);
    for i in 0..8 {
        *p_adapter_info.add(408 + i) = mac[i];
    }
    *(p_adapter_info.add(416) as *mut u32) = if_idx;
    *(p_adapter_info.add(420) as *mut u32) = if_type;
    *(p_adapter_info.add(424) as *mut u32) = 1;
    let mut ip_txt = [0u8; 16];
    let ip_len = format_ipv4_ascii(ip, &mut ip_txt);
    for i in 0..=ip_len {
        *p_adapter_info.add(448 + i) = ip_txt[i];
    }
    let mut mask_txt = [0u8; 16];
    let mask_len = format_ipv4_ascii(mask, &mut mask_txt);
    for i in 0..=mask_len {
        *p_adapter_info.add(464 + i) = mask_txt[i];
    }
    *p_out_buf_len = ADAPTER_INFO_SZ;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetBestInterface(_dest_ip: u32, best_if_index: *mut u32) -> u32 {
    cole_sys::log::cole_trace_api("GetBestInterface");
    if best_if_index.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    *best_if_index = 1;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetBestInterfaceEx(
    _dest_addr: *const u8,
    best_if_index: *mut u32,
) -> u32 {
    cole_sys::log::cole_trace_api("GetBestInterfaceEx");
    if best_if_index.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    *best_if_index = 1;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ConvertInterfaceIndexToLuid(
    if_index: u32,
    if_luid: *mut u64,
) -> u32 {
    cole_sys::log::cole_trace_api("ConvertInterfaceIndexToLuid");
    if if_luid.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    *if_luid = ((24u64) << 48) | (if_index as u64);
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ConvertInterfaceLuidToNameW(
    _if_luid: *const u64,
    if_name: *mut u16,
    length: usize,
) -> u32 {
    cole_sys::log::cole_trace_api("ConvertInterfaceLuidToNameW");
    if if_name.is_null() || length < 3 {
        return ERROR_INVALID_PARAMETER;
    }
    *if_name.add(0) = b'l' as u16;
    *if_name.add(1) = b'o' as u16;
    *if_name.add(2) = 0;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ConvertInterfaceLuidToNameA(
    _if_luid: *const u64,
    if_name: *mut u8,
    length: usize,
) -> u32 {
    cole_sys::log::cole_trace_api("ConvertInterfaceLuidToNameA");
    if if_name.is_null() || length < 3 {
        return ERROR_INVALID_PARAMETER;
    }
    *if_name.add(0) = b'l';
    *if_name.add(1) = b'o';
    *if_name.add(2) = 0;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NotifyAddrChange(
    handle: *mut *mut c_void,
    _overlapped: *mut c_void,
) -> u32 {
    cole_sys::log::cole_trace_api("NotifyAddrChange");
    if !handle.is_null() {
        *handle = ptr::null_mut();
    }
    997 // ERROR_IO_PENDING
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CancelIPChangeNotify(_overlapped: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("CancelIPChangeNotify");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeMibTable(memory: *mut c_void) {
    cole_sys::log::cole_trace_api("FreeMibTable");
    if !memory.is_null() {
        free(memory);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetIfTable2Ex(
    _level: u32,
    table: *mut *mut c_void,
) -> u32 {
    cole_sys::log::cole_trace_api("GetIfTable2Ex");
    if table.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // MIB_IF_TABLE2: NumEntries (u32) + padding (4) + Table[1] (1352 bytes per MIB_IF_ROW2)
    let total = 8 + 1352;
    let mem = malloc(total) as *mut u8;
    if mem.is_null() {
        *table = ptr::null_mut();
        return 8; // ERROR_NOT_ENOUGH_MEMORY
    }
    core::ptr::write_bytes(mem, 0, total);
    *(mem as *mut u32) = 0; // NumEntries = 0 (clean empty interface list, valid for FreeMibTable)
    *table = mem as *mut c_void;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetIfTable2(table: *mut *mut c_void) -> u32 {
    GetIfTable2Ex(0, table)
}
}

// ---------------------------------------------------------------------------
// IPHLPAPI.DLL — ICMP Echo real sobre sockets Linux (SOCK_DGRAM / SOCK_RAW IPPROTO_ICMP)
// ---------------------------------------------------------------------------

const MAX_ICMP_HANDLES: usize = 64;
const ICMP_HANDLE_TAG: usize = 0x6963_0000;
const IP_SUCCESS: u32 = 0;
const IP_BUF_TOO_SMALL: u32 = 11001;
const IP_REQ_TIMED_OUT: u32 = 11010;
const IP_GENERAL_FAILURE: u32 = 11050;

#[derive(Copy, Clone)]
struct IcmpSlot {
    used: bool,
    fd: i32,
    is_raw: bool,
    seq: u16,
}

static ICMP_SLOTS: SyncCell<[IcmpSlot; MAX_ICMP_HANDLES]> = SyncCell::new([IcmpSlot {
    used: false,
    fd: -1,
    is_raw: false,
    seq: 0,
}; MAX_ICMP_HANDLES]);

#[repr(C)]
#[derive(Copy, Clone)]
pub struct IpOptionInformation {
    pub ttl: u8,
    pub tos: u8,
    pub flags: u8,
    pub options_size: u8,
    pub options_data: *mut u8,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct IcmpEchoReply {
    pub address: u32,
    pub status: u32,
    pub round_trip_time: u32,
    pub data_size: u16,
    pub reserved: u16,
    pub data: *mut c_void,
    pub options: IpOptionInformation,
}

fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        let word = ((data[i] as u32) << 8) | (data[i + 1] as u32);
        sum = sum.wrapping_add(word);
        i += 2;
    }
    if i < data.len() {
        sum = sum.wrapping_add((data[i] as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
unsafe fn icmp_monotonic_ms() -> u64 {
    let mut ts = [0i64; 2];
    if cole_sys::posix::clock_gettime(1, ts.as_mut_ptr()) == 0 {
        (ts[0] as u64).wrapping_mul(1000).wrapping_add((ts[1] as u64) / 1_000_000)
    } else {
        0
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IcmpCreateFile() -> *mut c_void {
    cole_sys::log::cole_trace_api("IcmpCreateFile");
    // 1) Intentar socket ICMP datagram sin privilegios (Linux ping_group_range)
    let mut is_raw = false;
    let mut fd = libc_socket(2 /* AF_INET */, 2 /* SOCK_DGRAM */, 1 /* IPPROTO_ICMP */);
    if fd < 0 {
        // 2) Fallback: SOCK_RAW IPPROTO_ICMP (si hay CAP_NET_RAW / root)
        fd = libc_socket(2 /* AF_INET */, 3 /* SOCK_RAW */, 1 /* IPPROTO_ICMP */);
        if fd < 0 {
            set_last_error(5); // ERROR_ACCESS_DENIED
            return !0usize as *mut c_void; // INVALID_HANDLE_VALUE
        }
        is_raw = true;
    }
    let slots = &mut *ICMP_SLOTS.get();
    for i in 1..MAX_ICMP_HANDLES {
        if !slots[i].used {
            slots[i] = IcmpSlot {
                used: true,
                fd,
                is_raw,
                seq: 1,
            };
            return (ICMP_HANDLE_TAG | i) as *mut c_void;
        }
    }
    let _ = libc_close(fd);
    set_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
    !0usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IcmpCloseHandle(icmp_handle: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("IcmpCloseHandle");
    let h = icmp_handle as usize;
    if (h & !0xFFFF) != ICMP_HANDLE_TAG {
        set_last_error(6); // ERROR_INVALID_HANDLE
        return 0;
    }
    let idx = h & 0xFFFF;
    if idx == 0 || idx >= MAX_ICMP_HANDLES {
        set_last_error(6);
        return 0;
    }
    let slots = &mut *ICMP_SLOTS.get();
    if !slots[idx].used {
        set_last_error(6);
        return 0;
    }
    let fd = slots[idx].fd;
    slots[idx].used = false;
    slots[idx].fd = -1;
    if fd >= 0 {
        let _ = libc_close(fd);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IcmpSendEcho(
    icmp_handle: *mut c_void,
    destination_address: u32,
    request_data: *const c_void,
    request_size: u16,
    request_options: *const IpOptionInformation,
    reply_buffer: *mut c_void,
    reply_size: u32,
    timeout: u32,
) -> u32 {
    cole_sys::log::cole_trace_api("IcmpSendEcho");
    let h = icmp_handle as usize;
    if (h & !0xFFFF) != ICMP_HANDLE_TAG {
        set_last_error(6); // ERROR_INVALID_HANDLE
        return 0;
    }
    let idx = h & 0xFFFF;
    if idx == 0 || idx >= MAX_ICMP_HANDLES {
        set_last_error(6);
        return 0;
    }
    let slots = &mut *ICMP_SLOTS.get();
    if !slots[idx].used || slots[idx].fd < 0 {
        set_last_error(6);
        return 0;
    }
    let min_reply = core::mem::size_of::<IcmpEchoReply>() + (request_size as usize).min(1400);
    if reply_buffer.is_null() || (reply_size as usize) < core::mem::size_of::<IcmpEchoReply>() {
        set_last_error(IP_BUF_TOO_SMALL);
        return 0;
    }
    let fd = slots[idx].fd;
    let is_raw = slots[idx].is_raw;
    let seq = slots[idx].seq;
    slots[idx].seq = slots[idx].seq.wrapping_add(1);

    // Aplicar TTL si vino en request_options
    let mut ttl_val: i32 = 64;
    if !request_options.is_null() && (*request_options).ttl != 0 {
        ttl_val = (*request_options).ttl as i32;
        let _ = libc_setsockopt(
            fd,
            0,  // IPPROTO_IP / SOL_IP
            2,  // IP_TTL
            &ttl_val as *const i32 as *const c_void,
            4,
        );
    }

    // Construir paquete ICMP Echo Request (8 bytes header + payload)
    let payload_len = (request_size as usize).min(1400);
    let mut pkt = [0u8; 8 + 1400];
    let ident: u16 = ((idx as u16) ^ 0x434F) | 1;
    pkt[0] = 8; // ICMP_ECHO
    pkt[1] = 0; // code 0
    pkt[2] = 0;
    pkt[3] = 0;
    pkt[4] = (ident >> 8) as u8;
    pkt[5] = (ident & 0xFF) as u8;
    pkt[6] = (seq >> 8) as u8;
    pkt[7] = (seq & 0xFF) as u8;
    if payload_len > 0 && !request_data.is_null() {
        core::ptr::copy_nonoverlapping(request_data as *const u8, pkt.as_mut_ptr().add(8), payload_len);
    }
    let csum = icmp_checksum(&pkt[..8 + payload_len]);
    pkt[2] = (csum >> 8) as u8;
    pkt[3] = (csum & 0xFF) as u8;

    // sockaddr_in Linux (16 bytes)
    let mut dst_sa = [0u8; 16];
    dst_sa[0] = 2; // AF_INET (LE)
    dst_sa[1] = 0;
    dst_sa[4..8].copy_from_slice(&destination_address.to_ne_bytes());

    let t0 = icmp_monotonic_ms();
    let sent = libc_sendto(fd, pkt.as_ptr(), 8 + payload_len, 0, dst_sa.as_ptr(), 16);
    if sent < 0 {
        set_last_error(IP_GENERAL_FAILURE);
        return 0;
    }

    let timeout_ms = if timeout == 0 { 1000 } else { timeout.min(60_000) } as i32;
    let deadline = t0.saturating_add(timeout_ms as u64);
    let mut rx = [0u8; 1500];
    let mut src_sa = [0u8; 16];

    loop {
        let now = icmp_monotonic_ms();
        let rem = if now >= deadline { 0 } else { (deadline - now) as i32 };
        let mut pfd = PollFd {
            fd,
            events: 1, // POLLIN
            revents: 0,
        };
        let pr = libc_poll(&mut pfd, 1, rem);
        if pr <= 0 {
            set_last_error(IP_REQ_TIMED_OUT);
            return 0;
        }
        let mut slen: u32 = 16;
        let n = libc_recvfrom(fd, rx.as_mut_ptr(), rx.len(), 0, src_sa.as_mut_ptr(), &mut slen);
        if n <= 0 {
            set_last_error(IP_GENERAL_FAILURE);
            return 0;
        }
        let n = n as usize;
        // En SOCK_RAW viene el header IPv4 (IHL*4 bytes) delante del ICMP; en SOCK_DGRAM viene directo el ICMP.
        let (icmp_off, rx_ttl) = if is_raw && n >= 20 && (rx[0] >> 4) == 4 {
            let ihl = ((rx[0] & 0x0F) as usize) * 4;
            if ihl >= 20 && n >= ihl + 8 {
                (ihl, rx[8])
            } else {
                continue;
            }
        } else if n >= 8 {
            (0usize, ttl_val as u8)
        } else {
            continue;
        };

        let icmp = &rx[icmp_off..n];
        if icmp[0] != 0 {
            // No es ICMP_ECHOREPLY; seguir esperando si queda tiempo
            if icmp_monotonic_ms() >= deadline {
                set_last_error(IP_REQ_TIMED_OUT);
                return 0;
            }
            continue;
        }
        let rx_seq = ((icmp[6] as u16) << 8) | (icmp[7] as u16);
        if is_raw {
            let rx_id = ((icmp[4] as u16) << 8) | (icmp[5] as u16);
            if rx_id != ident || rx_seq != seq {
                if icmp_monotonic_ms() >= deadline {
                    set_last_error(IP_REQ_TIMED_OUT);
                    return 0;
                }
                continue;
            }
        } else if rx_seq != seq {
            if icmp_monotonic_ms() >= deadline {
                set_last_error(IP_REQ_TIMED_OUT);
                return 0;
            }
            continue;
        }

        let rtt = icmp_monotonic_ms().saturating_sub(t0) as u32;
        let rx_payload_len = icmp.len().saturating_sub(8);
        let hdr_sz = core::mem::size_of::<IcmpEchoReply>();
        let avail_data = (reply_size as usize).saturating_sub(hdr_sz);
        let copy_len = rx_payload_len.min(avail_data);
        let data_ptr = if copy_len > 0 {
            let p = (reply_buffer as *mut u8).add(hdr_sz);
            core::ptr::copy_nonoverlapping(icmp.as_ptr().add(8), p, copy_len);
            p as *mut c_void
        } else {
            ptr::null_mut()
        };
        let mut src_ip = destination_address;
        if slen >= 8 {
            src_ip = u32::from_ne_bytes([src_sa[4], src_sa[5], src_sa[6], src_sa[7]]);
        }
        let _ = min_reply;
        let rep = reply_buffer as *mut IcmpEchoReply;
        *rep = IcmpEchoReply {
            address: src_ip,
            status: IP_SUCCESS,
            round_trip_time: rtt,
            data_size: copy_len as u16,
            reserved: 0,
            data: data_ptr,
            options: IpOptionInformation {
                ttl: rx_ttl,
                tos: 0,
                flags: 0,
                options_size: 0,
                options_data: ptr::null_mut(),
            },
        };
        return 1;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IcmpSendEcho2(
    icmp_handle: *mut c_void,
    _event: *mut c_void,
    _apc_routine: *mut c_void,
    _apc_context: *mut c_void,
    destination_address: u32,
    request_data: *const c_void,
    request_size: u16,
    request_options: *const IpOptionInformation,
    reply_buffer: *mut c_void,
    reply_size: u32,
    timeout: u32,
) -> u32 {
    IcmpSendEcho(
        icmp_handle,
        destination_address,
        request_data,
        request_size,
        request_options,
        reply_buffer,
        reply_size,
        timeout,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetAddrInfoExCancel(lp_handle: *mut *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("GetAddrInfoExCancel");
    if lp_handle.is_null() {
        return 6; // WSA_INVALID_HANDLE
    }
    // Las consultas GetAddrInfoExW en Coletitas completan sincronicamente; limpiar handle.
    *lp_handle = ptr::null_mut();
    0 // NO_ERROR
}
}
