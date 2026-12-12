// WS2_32 / MSWSOCK / IPHLPAPI — Winsock2 completo sobre sockets BSD (glibc).

use crate::types::set_last_error;
use crate::SyncCell;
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

unsafe extern "C" {
    fn libc_socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn libc_close(fd: i32) -> i32;
    fn libc_dup(fd: i32) -> i32;
    fn libc_connect(fd: i32, addr: *const u8, len: u32) -> i32;
    fn libc_bind(fd: i32, addr: *const u8, len: u32) -> i32;
    fn libc_listen(fd: i32, backlog: i32) -> i32;
    fn libc_accept(fd: i32, addr: *mut u8, len: *mut u32) -> i32;
    fn libc_shutdown(fd: i32, how: i32) -> i32;
    fn libc_send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
    fn libc_recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
    fn libc_sendto(
        fd: i32,
        buf: *const u8,
        len: usize,
        flags: i32,
        addr: *const u8,
        alen: u32,
    ) -> isize;
    fn libc_recvfrom(
        fd: i32,
        buf: *mut u8,
        len: usize,
        flags: i32,
        addr: *mut u8,
        alen: *mut u32,
    ) -> isize;
    fn libc_setsockopt(fd: i32, level: i32, opt: i32, val: *const c_void, len: u32) -> i32;
    fn libc_getsockopt(fd: i32, level: i32, opt: i32, val: *mut c_void, len: *mut u32) -> i32;
    fn libc_getsockname(fd: i32, addr: *mut u8, len: *mut u32) -> i32;
    fn libc_getpeername(fd: i32, addr: *mut u8, len: *mut u32) -> i32;
    fn libc_fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
    fn libc_ioctl(fd: i32, req: u64, arg: *mut c_void) -> i32;
    fn libc_select(
        nfds: i32,
        r: *mut FdSet,
        w: *mut FdSet,
        e: *mut FdSet,
        tv: *mut Timeval,
    ) -> i32;
    fn libc_poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn libc_getaddrinfo(
        node: *const u8,
        service: *const u8,
        hints: *const AddrInfo,
        res: *mut *mut AddrInfo,
    ) -> i32;
    fn libc_freeaddrinfo(res: *mut AddrInfo);
    fn libc_getnameinfo(
        sa: *const u8,
        salen: u32,
        host: *mut u8,
        hostlen: u32,
        serv: *mut u8,
        servlen: u32,
        flags: i32,
    ) -> i32;
    fn libc_gethostname(name: *mut u8, len: usize) -> i32;
    fn libc_htons(h: u16) -> u16;
    fn libc_htonl(h: u32) -> u32;
    fn libc_ntohs(n: u16) -> u16;
    fn libc_ntohl(n: u32) -> u32;
    fn libc_inet_pton(af: i32, src: *const u8, dst: *mut c_void) -> i32;
    fn libc_inet_ntop(af: i32, src: *const c_void, dst: *mut u8, size: u32) -> *const u8;
    fn malloc(n: usize) -> *mut c_void;
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn __errno_location() -> *mut i32;
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Timeval {
    pub tv_sec: i64,
    pub tv_usec: i64,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const FD_SETSIZE: usize = 1024;
#[repr(C)]
pub struct FdSet {
    pub bits: [u64; FD_SETSIZE / 64],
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
    crate::log::cole_trace_api("WSAStartup");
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
    crate::log::cole_trace_api("WSACleanup");
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAGetLastError() -> i32 {
    crate::log::cole_trace_api("WSAGetLastError");
    WSA_LAST.load(Ordering::Acquire)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSASetLastError(err: i32) {
    crate::log::cole_trace_api("WSASetLastError");
    set_wsa(err);
}
}

cole_sys::cole_winapi! {
pub unsafe fn ws2_socket(af: i32, ty: i32, protocol: i32) -> usize {
    crate::log::cole_trace_api("ws2_socket");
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
    crate::log::cole_trace_api("WSASocketW");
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
    crate::log::cole_trace_api("WSASocketA");
    WSASocketW(af, ty, protocol, info, group, flags)
}
}

cole_sys::cole_winapi! {
pub unsafe fn closesocket(s: usize) -> i32 {
    crate::log::cole_trace_api("closesocket");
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
    crate::log::cole_trace_api("ws2_connect");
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
    crate::log::cole_trace_api("ws2_bind");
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
    crate::log::cole_trace_api("ws2_listen");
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
    crate::log::cole_trace_api("ws2_accept");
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
    crate::log::cole_trace_api("ws2_shutdown");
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
    crate::log::cole_trace_api("ws2_send");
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
    crate::log::cole_trace_api("ws2_recv");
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
    crate::log::cole_trace_api("ws2_sendto");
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
    crate::log::cole_trace_api("ws2_recvfrom");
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
    crate::log::cole_trace_api("ws2_setsockopt");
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
    crate::log::cole_trace_api("ws2_getsockopt");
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
    crate::log::cole_trace_api("ws2_getsockname");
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
    crate::log::cole_trace_api("ws2_getpeername");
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
    crate::log::cole_trace_api("ioctlsocket");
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

cole_sys::cole_winapi! {
pub unsafe fn ws2_select(
    nfds: i32,
    readfds: *mut FdSet,
    writefds: *mut FdSet,
    exceptfds: *mut FdSet,
    timeout: *mut Timeval,
) -> i32 {
    crate::log::cole_trace_api("ws2_select");
    let _ = need_wsa();
    let eff_nfds = if nfds <= 0 || nfds > FD_SETSIZE as i32 {
        256
    } else {
        nfds
    };
    let r = libc_select(eff_nfds, readfds, writefds, exceptfds, timeout);
    if r < 0 {
        set_wsa(map_errno(errno()));
        SOCKET_ERROR
    } else {
        set_wsa(0);
        r
    }
}
}
