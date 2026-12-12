//! `libcole-net.so` — Winsock2 (`WS2_32.dll`, `WSOCK32.dll`, `MSWSOCK.dll`), WinHTTP, WinINet, IPHLPAPI, DNSAPI 100% `no_std`.
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, suspicious_runtime_symbol_definitions, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

pub mod nt_hooks {
    use core::ffi::c_void;
    use cole_sys::types::ColeHandle;
    use cole_sys::vtable::resolve_win_symbol;

    cole_sys::cole_winapi! {
    pub unsafe fn CreateEventW(
        sa: *mut c_void,
        manual: i32,
        initial: i32,
        name: *const u16,
    ) -> ColeHandle {
        let f = resolve_win_symbol(b"CreateEventW");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, i32, i32, *const u16) -> ColeHandle) =
                core::mem::transmute(f);
            return func(sa, manual, initial, name);
        }
        core::ptr::null_mut()
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn CloseHandle(h: ColeHandle) -> i32 {
        let f = resolve_win_symbol(b"CloseHandle");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(ColeHandle) -> i32) = core::mem::transmute(f);
            return func(h);
        }
        0
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn SetEvent(h: ColeHandle) -> i32 {
        let f = resolve_win_symbol(b"SetEvent");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(ColeHandle) -> i32) = core::mem::transmute(f);
            return func(h);
        }
        0
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn ResetEvent(h: ColeHandle) -> i32 {
        let f = resolve_win_symbol(b"ResetEvent");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(ColeHandle) -> i32) = core::mem::transmute(f);
            return func(h);
        }
        0
    }
    }

    cole_sys::cole_winapi! {
    pub unsafe fn WaitForMultipleObjectsEx(
        count: u32,
        handles: *const ColeHandle,
        wait_all: i32,
        ms: u32,
        alertable: i32,
    ) -> u32 {
        let f = resolve_win_symbol(b"WaitForMultipleObjectsEx");
        if f != 0 {
            let func: cole_sys::cole_winapi_ty!(unsafe fn(u32, *const ColeHandle, i32, u32, i32) -> u32) =
                core::mem::transmute(f);
            return func(count, handles, wait_all, ms, alertable);
        }
        0xFFFF_FFFF
    }
    }
}

#[path = "ws2/mod.rs"]
pub mod cole_ws2;
#[path = "http/mod.rs"]
pub mod cole_http;

use cole_sys::vtable::{ColeHostVtable, register_host_vtable};

#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_net_resolve_symbol(name: *const u8, len: usize) -> usize {
    if name.is_null() || len == 0 {
        return 0;
    }
    let sym = core::slice::from_raw_parts(name, len);
    match sym {
        b"WSAStartup" => return fn_addr(crate::cole_ws2::WSAStartup as *const ()),
        b"WSACleanup" => return fn_addr(crate::cole_ws2::WSACleanup as *const ()),
        b"WSAGetLastError" => return fn_addr(crate::cole_ws2::WSAGetLastError as *const ()),
        b"WSASetLastError" => return fn_addr(crate::cole_ws2::WSASetLastError as *const ()),
        b"socket" => return fn_addr(crate::cole_ws2::ws2_socket as *const ()),
        b"WSASocketW" => return fn_addr(crate::cole_ws2::WSASocketW as *const ()),
        b"WSASocketA" => return fn_addr(crate::cole_ws2::WSASocketA as *const ()),
        b"closesocket" => return fn_addr(crate::cole_ws2::closesocket as *const ()),
        b"connect" => return fn_addr(crate::cole_ws2::ws2_connect as *const ()),
        b"bind" => return fn_addr(crate::cole_ws2::ws2_bind as *const ()),
        b"listen" => return fn_addr(crate::cole_ws2::ws2_listen as *const ()),
        b"accept" => return fn_addr(crate::cole_ws2::ws2_accept as *const ()),
        b"shutdown" => return fn_addr(crate::cole_ws2::ws2_shutdown as *const ()),
        b"send" => return fn_addr(crate::cole_ws2::ws2_send as *const ()),
        b"recv" => return fn_addr(crate::cole_ws2::ws2_recv as *const ()),
        b"sendto" => return fn_addr(crate::cole_ws2::ws2_sendto as *const ()),
        b"recvfrom" => return fn_addr(crate::cole_ws2::ws2_recvfrom as *const ()),
        b"setsockopt" => return fn_addr(crate::cole_ws2::ws2_setsockopt as *const ()),
        b"getsockopt" => return fn_addr(crate::cole_ws2::ws2_getsockopt as *const ()),
        b"getsockname" => return fn_addr(crate::cole_ws2::ws2_getsockname as *const ()),
        b"getpeername" => return fn_addr(crate::cole_ws2::ws2_getpeername as *const ()),
        b"ioctlsocket" => return fn_addr(crate::cole_ws2::ioctlsocket as *const ()),
        b"select" => return fn_addr(crate::cole_ws2::ws2_select as *const ()),
        b"WSAPoll" => return fn_addr(crate::cole_ws2::WSAPoll as *const ()),
        b"htons" => return fn_addr(crate::cole_ws2::ws2_htons as *const ()),
        b"htonl" => return fn_addr(crate::cole_ws2::ws2_htonl as *const ()),
        b"ntohs" => return fn_addr(crate::cole_ws2::ws2_ntohs as *const ()),
        b"ntohl" => return fn_addr(crate::cole_ws2::ws2_ntohl as *const ()),
        b"getaddrinfo" => return fn_addr(crate::cole_ws2::ws2_getaddrinfo as *const ()),
        b"freeaddrinfo" => return fn_addr(crate::cole_ws2::ws2_freeaddrinfo as *const ()),
        b"getnameinfo" => return fn_addr(crate::cole_ws2::ws2_getnameinfo as *const ()),
        b"gethostname" => return fn_addr(crate::cole_ws2::ws2_gethostname as *const ()),
        b"inet_pton" => return fn_addr(crate::cole_ws2::ws2_inet_pton as *const ()),
        b"inet_ntop" => return fn_addr(crate::cole_ws2::ws2_inet_ntop as *const ()),
        b"__WSAFDIsSet" => return fn_addr(crate::cole_ws2::__WSAFDIsSet as *const ()),
        b"WSAAccept" => return fn_addr(crate::cole_ws2::WSAAccept as *const ()),
        b"WSAConnect" => return fn_addr(crate::cole_ws2::WSAConnect as *const ()),
        b"WSASendTo" => return fn_addr(crate::cole_ws2::WSASendTo as *const ()),
        b"WSACreateEvent" => return fn_addr(crate::cole_ws2::WSACreateEvent as *const ()),
        b"WSACloseEvent" => return fn_addr(crate::cole_ws2::WSACloseEvent as *const ()),
        b"WSASetEvent" => return fn_addr(crate::cole_ws2::WSASetEvent as *const ()),
        b"WSAResetEvent" => return fn_addr(crate::cole_ws2::WSAResetEvent as *const ()),
        b"WSAWaitForMultipleEvents" => return fn_addr(crate::cole_ws2::WSAWaitForMultipleEvents as *const ()),
        b"WSAEventSelect" => return fn_addr(crate::cole_ws2::WSAEventSelect as *const ()),
        b"WSAEnumNetworkEvents" => return fn_addr(crate::cole_ws2::WSAEnumNetworkEvents as *const ()),
        b"WSASendDisconnect" => return fn_addr(crate::cole_ws2::WSASendDisconnect as *const ()),
        b"WSARecv" => return fn_addr(crate::cole_ws2::WSARecv as *const ()),
        b"WSASend" => return fn_addr(crate::cole_ws2::WSASend as *const ()),
        b"WSARecvFrom" => return fn_addr(crate::cole_ws2::WSARecvFrom as *const ()),
        b"WSAIoctl" => return fn_addr(crate::cole_ws2::WSAIoctl as *const ()),
        b"inet_addr" => return fn_addr(crate::cole_ws2::inet_addr as *const ()),
        b"inet_ntoa" => return fn_addr(crate::cole_ws2::inet_ntoa as *const ()),
        b"gethostbyname" => return fn_addr(crate::cole_ws2::gethostbyname as *const ()),
        b"gethostbyaddr" => return fn_addr(crate::cole_ws2::gethostbyaddr as *const ()),
        b"getprotobyname" => return fn_addr(crate::cole_ws2::getprotobyname as *const ()),
        b"getprotobynumber" => return fn_addr(crate::cole_ws2::getprotobynumber as *const ()),
        b"getservbyname" => return fn_addr(crate::cole_ws2::getservbyname as *const ()),
        b"getservbyport" => return fn_addr(crate::cole_ws2::getservbyport as *const ()),
        b"GetAddrInfoW" => return fn_addr(crate::cole_ws2::GetAddrInfoW as *const ()),
        b"GetAddrInfoA" => return fn_addr(crate::cole_ws2::ws2_getaddrinfo as *const ()),
        b"GetAddrInfoExW" => return fn_addr(crate::cole_ws2::GetAddrInfoExW as *const ()),
        b"FreeAddrInfoW" => return fn_addr(crate::cole_ws2::FreeAddrInfoW as *const ()),
        b"FreeAddrInfoExW" => return fn_addr(crate::cole_ws2::FreeAddrInfoExW as *const ()),
        b"FreeAddrInfoEx" => return fn_addr(crate::cole_ws2::FreeAddrInfoExW as *const ()),
        b"GetNameInfoW" => return fn_addr(crate::cole_ws2::GetNameInfoW as *const ()),
        b"InetPtonW" => return fn_addr(crate::cole_ws2::InetPtonW as *const ()),
        b"InetNtopW" => return fn_addr(crate::cole_ws2::InetNtopW as *const ()),
        b"WSAAddressToStringA" => return fn_addr(crate::cole_ws2::WSAAddressToStringA as *const ()),
        b"WSAAddressToStringW" => return fn_addr(crate::cole_ws2::WSAAddressToStringW as *const ()),
        b"WSAStringToAddressA" => return fn_addr(crate::cole_ws2::WSAStringToAddressA as *const ()),
        b"WSAStringToAddressW" => return fn_addr(crate::cole_ws2::WSAStringToAddressW as *const ()),
        b"WSAGetOverlappedResult" => return fn_addr(crate::cole_ws2::WSAGetOverlappedResult as *const ()),
        b"WSARecvDisconnect" => return fn_addr(crate::cole_ws2::WSARecvDisconnect as *const ()),
        b"WSADuplicateSocketW" => return fn_addr(crate::cole_ws2::WSADuplicateSocketW as *const ()),
        b"WSADuplicateSocketA" => return fn_addr(crate::cole_ws2::WSADuplicateSocketA as *const ()),
        b"WSAEnumProtocolsW" => return fn_addr(crate::cole_ws2::WSAEnumProtocolsW as *const ()),
        b"WSAEnumProtocolsA" => return fn_addr(crate::cole_ws2::WSAEnumProtocolsA as *const ()),
        b"WSAProviderConfigChange" => return fn_addr(crate::cole_ws2::WSAProviderConfigChange as *const ()),
        b"WSAAsyncSelect" => return fn_addr(crate::cole_ws2::WSAAsyncSelect as *const ()),
        b"WSACancelAsyncRequest" => return fn_addr(crate::cole_ws2::WSACancelAsyncRequest as *const ()),
        b"WSACancelBlockingCall" => return fn_addr(crate::cole_ws2::WSACancelBlockingCall as *const ()),
        b"WSAIsBlocking" => return fn_addr(crate::cole_ws2::WSAIsBlocking as *const ()),
        b"ConnectEx" => return fn_addr(crate::cole_ws2::ConnectEx as *const ()),
        b"AcceptEx" => return fn_addr(crate::cole_ws2::AcceptEx as *const ()),
        b"GetAcceptExSockaddrs" => return fn_addr(crate::cole_ws2::GetAcceptExSockaddrs as *const ()),
        b"DisconnectEx" => return fn_addr(crate::cole_ws2::DisconnectEx as *const ()),
        b"TransmitFile" => return fn_addr(crate::cole_ws2::TransmitFile as *const ()),
        b"TransmitPackets" => return fn_addr(crate::cole_ws2::TransmitPackets as *const ()),
        b"WSARecvMsg" => return fn_addr(crate::cole_ws2::WSARecvMsg as *const ()),
        b"WSASendMsg" => return fn_addr(crate::cole_ws2::WSASendMsg as *const ()),
        b"GetIfEntry" => return fn_addr(crate::cole_ws2::GetIfEntry as *const ()),
        b"GetAdaptersAddresses" => return fn_addr(crate::cole_ws2::GetAdaptersAddresses as *const ()),
        b"GetNetworkParams" => return fn_addr(crate::cole_ws2::GetNetworkParams as *const ()),
        b"GetAdaptersInfo" => return fn_addr(crate::cole_ws2::GetAdaptersInfo as *const ()),
        b"GetBestInterface" => return fn_addr(crate::cole_ws2::GetBestInterface as *const ()),
        b"GetBestInterfaceEx" => return fn_addr(crate::cole_ws2::GetBestInterfaceEx as *const ()),
        b"ConvertInterfaceIndexToLuid" => return fn_addr(crate::cole_ws2::ConvertInterfaceIndexToLuid as *const ()),
        b"ConvertInterfaceLuidToNameW" => return fn_addr(crate::cole_ws2::ConvertInterfaceLuidToNameW as *const ()),
        b"ConvertInterfaceLuidToNameA" => return fn_addr(crate::cole_ws2::ConvertInterfaceLuidToNameA as *const ()),
        b"NotifyAddrChange" => return fn_addr(crate::cole_ws2::NotifyAddrChange as *const ()),
        b"CancelIPChangeNotify" => return fn_addr(crate::cole_ws2::CancelIPChangeNotify as *const ()),
        b"FreeMibTable" => return fn_addr(crate::cole_ws2::FreeMibTable as *const ()),
        b"GetIfTable2" => return fn_addr(crate::cole_ws2::GetIfTable2 as *const ()),
        b"GetIfTable2Ex" => return fn_addr(crate::cole_ws2::GetIfTable2Ex as *const ()),
        b"IcmpCreateFile" => return fn_addr(crate::cole_ws2::IcmpCreateFile as *const ()),
        b"IcmpCloseHandle" => return fn_addr(crate::cole_ws2::IcmpCloseHandle as *const ()),
        b"IcmpSendEcho" => return fn_addr(crate::cole_ws2::IcmpSendEcho as *const ()),
        b"IcmpSendEcho2" => return fn_addr(crate::cole_ws2::IcmpSendEcho2 as *const ()),
        b"GetAddrInfoExCancel" => return fn_addr(crate::cole_ws2::GetAddrInfoExCancel as *const ()),
        b"InternetOpenW" => return fn_addr(crate::cole_http::InternetOpenW as *const ()),
        b"InternetOpenA" => return fn_addr(crate::cole_http::InternetOpenA as *const ()),
        b"InternetConnectW" => return fn_addr(crate::cole_http::InternetConnectW as *const ()),
        b"InternetConnectA" => return fn_addr(crate::cole_http::InternetConnectA as *const ()),
        b"HttpOpenRequestW" => return fn_addr(crate::cole_http::HttpOpenRequestW as *const ()),
        b"HttpOpenRequestA" => return fn_addr(crate::cole_http::HttpOpenRequestA as *const ()),
        b"HttpSendRequestW" => return fn_addr(crate::cole_http::HttpSendRequestW as *const ()),
        b"HttpSendRequestA" => return fn_addr(crate::cole_http::HttpSendRequestA as *const ()),
        b"HttpQueryInfoW" => return fn_addr(crate::cole_http::HttpQueryInfoW as *const ()),
        b"HttpQueryInfoA" => return fn_addr(crate::cole_http::HttpQueryInfoA as *const ()),
        b"InternetReadFile" => return fn_addr(crate::cole_http::InternetReadFile as *const ()),
        b"InternetCloseHandle" => return fn_addr(crate::cole_http::InternetCloseHandle as *const ()),
        b"InternetSetOptionW" => return fn_addr(crate::cole_http::InternetSetOptionW as *const ()),
        b"InternetSetOptionA" => return fn_addr(crate::cole_http::InternetSetOptionA as *const ()),
        b"InternetQueryOptionW" => return fn_addr(crate::cole_http::InternetQueryOptionW as *const ()),
        b"InternetQueryOptionA" => return fn_addr(crate::cole_http::InternetQueryOptionA as *const ()),
        b"InternetCrackUrlW" => return fn_addr(crate::cole_http::InternetCrackUrlW as *const ()),
        b"InternetCrackUrlA" => return fn_addr(crate::cole_http::InternetCrackUrlA as *const ()),
        b"InternetGetConnectedState" => return fn_addr(crate::cole_http::InternetGetConnectedState as *const ()),
        b"InternetAttemptConnect" => return fn_addr(crate::cole_http::InternetAttemptConnect as *const ()),
        b"WinHttpOpen" | b"ColeHttpOpen" => { return fn_addr(crate::cole_http::ColeHttpOpen as *const ()) }
        b"WinHttpConnect" | b"ColeHttpConnect" => { return fn_addr(crate::cole_http::ColeHttpConnect as *const ()) }
        b"WinHttpOpenRequest" | b"ColeHttpOpenRequest" => { return fn_addr(crate::cole_http::ColeHttpOpenRequest as *const ()) }
        b"WinHttpSendRequest" | b"ColeHttpSendRequest" => { return fn_addr(crate::cole_http::ColeHttpSendRequest as *const ()) }
        b"WinHttpReceiveResponse" | b"ColeHttpReceiveResponse" => { return fn_addr(crate::cole_http::ColeHttpReceiveResponse as *const ()) }
        b"WinHttpQueryDataAvailable" | b"ColeHttpQueryDataAvailable" => { return fn_addr(crate::cole_http::ColeHttpQueryDataAvailable as *const ()) }
        b"WinHttpReadData" | b"ColeHttpReadData" => { return fn_addr(crate::cole_http::ColeHttpReadData as *const ()) }
        b"WinHttpWriteData" | b"ColeHttpWriteData" => { return fn_addr(crate::cole_http::ColeHttpWriteData as *const ()) }
        b"WinHttpCloseHandle" | b"ColeHttpCloseHandle" => { return fn_addr(crate::cole_http::ColeHttpCloseHandle as *const ()) }
        b"WinHttpAddRequestHeaders" | b"ColeHttpAddRequestHeaders" => { return fn_addr(crate::cole_http::ColeHttpAddRequestHeaders as *const ()) }
        b"WinHttpQueryHeaders" | b"ColeHttpQueryHeaders" => { return fn_addr(crate::cole_http::ColeHttpQueryHeaders as *const ()) }
        b"WinHttpSetTimeouts" | b"ColeHttpSetTimeouts" => { return fn_addr(crate::cole_http::ColeHttpSetTimeouts as *const ()) }
        b"WinHttpSetOption" | b"ColeHttpSetOption" => { return fn_addr(crate::cole_http::ColeHttpSetOption as *const ()) }
        b"WinHttpQueryOption" | b"ColeHttpQueryOption" => { return fn_addr(crate::cole_http::ColeHttpQueryOption as *const ()) }
        b"WinHttpCrackUrl" | b"ColeHttpCrackUrl" => { return fn_addr(crate::cole_http::ColeHttpCrackUrl as *const ()) }
        b"WinHttpGetIEProxyConfigForCurrentUser" | b"ColeHttpGetIEProxyConfigForCurrentUser" => { return fn_addr( crate::cole_http::ColeHttpGetIEProxyConfigForCurrentUser as *const (),
        ) } b"WinHttpSetStatusCallback" | b"ColeHttpSetStatusCallback" => { return fn_addr(crate::cole_http::ColeHttpSetStatusCallback as *const ()) }
        b"WinHttpGetProxyForUrl" | b"ColeHttpGetProxyForUrl" => { return fn_addr(crate::cole_http::ColeHttpGetProxyForUrl as *const ()) }
        b"GetIfTable2Ex" => return fn_addr(crate::cole_ws2::GetIfTable2Ex as *const ()),
        b"GetIfTable2" => return fn_addr(crate::cole_ws2::GetIfTable2 as *const ()),
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_net_resolve_ordinal(ordinal: u16) -> usize {
    let name: &[u8] = match ordinal {
        1 => b"accept",
        2 => b"bind",
        3 => b"closesocket",
        4 => b"connect",
        5 => b"getpeername",
        6 => b"getsockname",
        7 => b"getsockopt",
        8 => b"htonl",
        9 => b"htons",
        10 => b"ioctlsocket",
        11 => b"inet_addr",
        12 => b"inet_ntoa",
        13 => b"listen",
        14 => b"ntohl",
        15 => b"ntohs",
        16 => b"recv",
        17 => b"recvfrom",
        18 => b"select",
        19 => b"send",
        20 => b"sendto",
        21 => b"setsockopt",
        22 => b"shutdown",
        23 => b"socket",
        51 | 102 => b"gethostbyaddr",
        52 | 103 => b"gethostbyname",
        53 | 105 => b"getprotobyname",
        54 | 104 => b"getprotobynumber",
        55 | 107 => b"getservbyname",
        56 | 106 => b"getservbyport",
        57 => b"gethostname",
        101 => b"WSAAsyncSelect",
        108 => b"WSACancelAsyncRequest",
        111 => b"WSAGetLastError",
        112 => b"WSASetLastError",
        113 => b"WSACancelBlockingCall",
        114 => b"WSAIsBlocking",
        115 => b"WSAStartup",
        116 => b"WSACleanup",
        151 => b"__WSAFDIsSet",
        _ => return 0,
    };
    cole_net_resolve_symbol(name.as_ptr(), name.len())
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
