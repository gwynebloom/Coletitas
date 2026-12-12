use core::ffi::c_void;
use super::raw::*;

#[inline(always)]
pub unsafe fn socket(domain: i32, ty: i32, protocol: i32) -> i32 {
    check_ret(syscall3(nr::SOCKET, domain as usize, ty as usize, protocol as usize)) as i32
}

#[inline(always)]
pub unsafe fn connect(fd: i32, addr: *const u8, len: u32) -> i32 {
    check_ret(syscall3(nr::CONNECT, fd as usize, addr as usize, len as usize)) as i32
}

#[inline(always)]
pub unsafe fn bind(fd: i32, addr: *const u8, len: u32) -> i32 {
    check_ret(syscall3(nr::BIND, fd as usize, addr as usize, len as usize)) as i32
}

#[inline(always)]
pub unsafe fn listen(fd: i32, backlog: i32) -> i32 {
    check_ret(syscall2(nr::LISTEN, fd as usize, backlog as usize)) as i32
}

#[inline(always)]
pub unsafe fn accept(fd: i32, addr: *mut u8, len: *mut u32) -> i32 {
    check_ret(syscall3(nr::ACCEPT, fd as usize, addr as usize, len as usize)) as i32
}

#[inline(always)]
pub unsafe fn shutdown(fd: i32, how: i32) -> i32 {
    check_ret(syscall2(nr::SHUTDOWN, fd as usize, how as usize)) as i32
}

#[inline(always)]
pub unsafe fn sendto(fd: i32, buf: *const u8, len: usize, flags: i32, addr: *const u8, alen: u32) -> isize {
    check_ret(syscall6(nr::SENDTO, fd as usize, buf as usize, len, flags as usize, addr as usize, alen as usize))
}

#[inline(always)]
pub unsafe fn recvfrom(fd: i32, buf: *mut u8, len: usize, flags: i32, addr: *mut u8, alen: *mut u32) -> isize {
    check_ret(syscall6(nr::RECVFROM, fd as usize, buf as usize, len, flags as usize, addr as usize, alen as usize))
}

#[inline(always)]
pub unsafe fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize {
    sendto(fd, buf, len, flags, core::ptr::null(), 0)
}

#[inline(always)]
pub unsafe fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize {
    recvfrom(fd, buf, len, flags, core::ptr::null_mut(), core::ptr::null_mut())
}

#[inline(always)]
pub unsafe fn setsockopt(fd: i32, level: i32, opt: i32, val: *const c_void, len: u32) -> i32 {
    check_ret(syscall5(nr::SETSOCKOPT, fd as usize, level as usize, opt as usize, val as usize, len as usize)) as i32
}

#[inline(always)]
pub unsafe fn getsockopt(fd: i32, level: i32, opt: i32, val: *mut c_void, len: *mut u32) -> i32 {
    check_ret(syscall5(nr::GETSOCKOPT, fd as usize, level as usize, opt as usize, val as usize, len as usize)) as i32
}

#[inline(always)]
pub unsafe fn getsockname(fd: i32, addr: *mut u8, len: *mut u32) -> i32 {
    check_ret(syscall3(nr::GETSOCKNAME, fd as usize, addr as usize, len as usize)) as i32
}

#[inline(always)]
pub unsafe fn getpeername(fd: i32, addr: *mut u8, len: *mut u32) -> i32 {
    check_ret(syscall3(nr::GETPEERNAME, fd as usize, addr as usize, len as usize)) as i32
}

#[inline(always)]
pub unsafe fn poll<T>(fds: *mut T, nfds: u64, timeout: i32) -> i32 {
    check_ret(syscall3(nr::POLL, fds as usize, nfds as usize, timeout as isize as usize)) as i32
}

#[inline(always)]
pub unsafe fn select<T1, T2, T3, T4>(nfds: i32, readfds: *mut T1, writefds: *mut T2, exceptfds: *mut T3, timeout: *mut T4) -> i32 {
    check_ret(syscall5(nr::SELECT, nfds as usize, readfds as usize, writefds as usize, exceptfds as usize, timeout as usize)) as i32
}
