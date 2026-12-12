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
    crate::log::cole_trace_api("WSASend");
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
    crate::log::cole_trace_api("WSARecvFrom");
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
    crate::log::cole_trace_api("ConnectEx");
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
    crate::log::cole_trace_api("AcceptEx");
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
    crate::log::cole_trace_api("GetAcceptExSockaddrs");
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
    crate::log::cole_trace_api("DisconnectEx");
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
    crate::log::cole_trace_api("TransmitFile");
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
    crate::log::cole_trace_api("TransmitPackets");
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
    crate::log::cole_trace_api("WSARecvMsg");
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
    crate::log::cole_trace_api("WSASendMsg");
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
    crate::log::cole_trace_api("WSAIoctl");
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
    crate::log::cole_trace_api("inet_addr");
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
    crate::log::cole_trace_api("inet_ntoa");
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
    crate::log::cole_trace_api("WSAAccept");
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
    crate::log::cole_trace_api("WSAConnect");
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
    crate::log::cole_trace_api("WSASendTo");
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
    crate::log::cole_trace_api("WSADuplicateSocketW");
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
    crate::log::cole_trace_api("WSADuplicateSocketA");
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
    crate::log::cole_trace_api("WSAEnumProtocolsW");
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
    crate::log::cole_trace_api("WSAEnumProtocolsA");
    WSAEnumProtocolsW(protocols, protocol_buffer, buffer_length)
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAProviderConfigChange(
    handle: *mut *mut c_void,
    overlapped: *mut c_void,
    _completion: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("WSAProviderConfigChange");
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
    crate::log::cole_trace_api("WSAAsyncSelect");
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
    crate::log::cole_trace_api("WSACancelAsyncRequest");
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSACancelBlockingCall() -> i32 {
    crate::log::cole_trace_api("WSACancelBlockingCall");
    set_wsa(0);
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn WSAIsBlocking() -> i32 {
    crate::log::cole_trace_api("WSAIsBlocking");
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
    crate::log::cole_trace_api("GetIfEntry");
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

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetAdaptersAddresses(
    _family: u32,
    _flags: u32,
    _reserved: *mut c_void,
    adapter_addresses: *mut u8,
    size_pointer: *mut u32,
) -> u32 {
    crate::log::cole_trace_api("GetAdaptersAddresses");
    if size_pointer.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    const NEED_SZ: u32 = 640;
    let cap = *size_pointer;
    if adapter_addresses.is_null() || cap < NEED_SZ {
        *size_pointer = NEED_SZ;
        return ERROR_BUFFER_OVERFLOW;
    }
    ptr::write_bytes(adapter_addresses, 0, NEED_SZ as usize);
    // IP_ADAPTER_ADDRESSES_LH layout en x64 (size = 448 bytes + unicast address + strings):
    let aname = adapter_addresses.add(448);
    *aname.add(0) = b'l';
    *aname.add(1) = b'o';
    *aname.add(2) = 0;

    let desc = adapter_addresses.add(456) as *mut u16;
    for (i, &c) in b"Loopback\0".iter().enumerate() {
        *desc.add(i) = c as u16;
    }
    let fname = adapter_addresses.add(480) as *mut u16;
    *fname.add(0) = b'l' as u16;
    *fname.add(1) = b'o' as u16;
    *fname.add(2) = 0;

    // Unicast IP_ADAPTER_UNICAST_ADDRESS_LH en offset 512 (64 bytes) + sockaddr_in en offset 584 (16 bytes)
    let unicast = adapter_addresses.add(512);
    let sa_in = adapter_addresses.add(584);
    core::ptr::write_unaligned(sa_in as *mut u16, 2); // AF_INET
    *sa_in.add(4) = 127;
    *sa_in.add(5) = 0;
    *sa_in.add(6) = 0;
    *sa_in.add(7) = 1;
    core::ptr::write_unaligned(unicast as *mut u32, 64); // Length = 64
    core::ptr::write_unaligned(unicast.add(16) as *mut *mut u8, sa_in); // Address.lpSockaddr
    core::ptr::write_unaligned(unicast.add(24) as *mut i32, 16); // Address.iSockaddrLength
    *unicast.add(56) = 8; // OnLinkPrefixLength = 8

    *(adapter_addresses.add(0) as *mut u32) = 448;
    *(adapter_addresses.add(4) as *mut u32) = 1;
    *(adapter_addresses.add(16) as *mut *mut u8) = aname;
    *(adapter_addresses.add(24) as *mut *mut u8) = unicast; // FirstUnicastAddress
    *(adapter_addresses.add(56) as *mut *mut u16) = desc;
    *(adapter_addresses.add(64) as *mut *mut u16) = fname;
    *(adapter_addresses.add(88) as *mut u32) = 1500;
    *(adapter_addresses.add(92) as *mut u32) = 24;
    *(adapter_addresses.add(96) as *mut i32) = 1;

    *size_pointer = NEED_SZ;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNetworkParams(
    p_fixed_info: *mut u8,
    p_out_buf_len: *mut u32,
) -> u32 {
    crate::log::cole_trace_api("GetNetworkParams");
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
    for (i, &b) in b"127.0.0.53\0".iter().enumerate() {
        *p_fixed_info.add(280 + i) = b;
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
    crate::log::cole_trace_api("GetAdaptersInfo");
    if p_out_buf_len.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // IP_ADAPTER_INFO en x64 mide 704 bytes
    const ADAPTER_INFO_SZ: u32 = 704;
    if p_adapter_info.is_null() || *p_out_buf_len < ADAPTER_INFO_SZ {
        *p_out_buf_len = ADAPTER_INFO_SZ;
        return ERROR_BUFFER_OVERFLOW;
    }
    ptr::write_bytes(p_adapter_info, 0, ADAPTER_INFO_SZ as usize);
    for (i, &b) in b"lo\0".iter().enumerate() {
        *p_adapter_info.add(16 + i) = b;
    }
    for (i, &b) in b"Loopback\0".iter().enumerate() {
        *p_adapter_info.add(280 + i) = b;
    }
    *(p_adapter_info.add(412) as *mut u32) = 6; // AddressLength
    *(p_adapter_info.add(424) as *mut u32) = 1; // Index = 1
    *(p_adapter_info.add(428) as *mut u32) = 6; // Type = MIB_IF_TYPE_ETHERNET
    // IpAddressList en offset 440 (Next@440, IpAddress@448, IpMask@464, Context@480)
    for (i, &b) in b"127.0.0.1\0".iter().enumerate() {
        *p_adapter_info.add(448 + i) = b;
    }
    for (i, &b) in b"255.0.0.0\0".iter().enumerate() {
        *p_adapter_info.add(464 + i) = b;
    }
    *p_out_buf_len = ADAPTER_INFO_SZ;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetBestInterface(_dest_ip: u32, best_if_index: *mut u32) -> u32 {
    crate::log::cole_trace_api("GetBestInterface");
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
    crate::log::cole_trace_api("GetBestInterfaceEx");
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
    crate::log::cole_trace_api("ConvertInterfaceIndexToLuid");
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
    crate::log::cole_trace_api("ConvertInterfaceLuidToNameW");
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
    crate::log::cole_trace_api("ConvertInterfaceLuidToNameA");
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
    crate::log::cole_trace_api("NotifyAddrChange");
    if !handle.is_null() {
        *handle = ptr::null_mut();
    }
    997 // ERROR_IO_PENDING
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CancelIPChangeNotify(_overlapped: *mut c_void) -> i32 {
    crate::log::cole_trace_api("CancelIPChangeNotify");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeMibTable(memory: *mut c_void) {
    crate::log::cole_trace_api("FreeMibTable");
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
    crate::log::cole_trace_api("GetIfTable2Ex");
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
    crate::log::cole_trace_api("IcmpCreateFile");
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
    crate::log::cole_trace_api("IcmpCloseHandle");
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
    crate::log::cole_trace_api("IcmpSendEcho");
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
