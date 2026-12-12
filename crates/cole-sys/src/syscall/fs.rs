// Wrappers de syscalls de sistema de archivos para Linux (sin libc)
use core::ffi::c_void;
use super::raw::*;

pub const O_RDONLY: i32 = 0;
pub const O_WRONLY: i32 = 1;
pub const O_RDWR: i32 = 2;
pub const O_CREAT: i32 = 0o100;
pub const O_EXCL: i32 = 0o200;
pub const O_TRUNC: i32 = 0o1000;
pub const O_APPEND: i32 = 0o2000;
pub const O_NONBLOCK: i32 = 0o4000;
pub const O_DIRECTORY: i32 = 0o200000;
pub const O_CLOEXEC: i32 = 0o2000000;
pub const AT_FDCWD: i32 = -100;

#[inline(always)]
pub unsafe fn read<T>(fd: i32, buf: *mut T, count: usize) -> isize {
    check_ret(syscall3(nr::READ, fd as usize, buf as usize, count))
}

#[inline(always)]
pub unsafe fn write<T>(fd: i32, buf: *const T, count: usize) -> isize {
    check_ret(syscall3(nr::WRITE, fd as usize, buf as usize, count))
}

#[inline(always)]
pub unsafe fn open(path: *const u8, flags: i32, mode: u32) -> i32 {
    #[cfg(target_arch = "x86_64")]
    let r = syscall4(nr::OPENAT, AT_FDCWD as isize as usize, path as usize, flags as usize, mode as usize);
    #[cfg(target_arch = "x86")]
    let r = syscall3(nr::OPEN, path as usize, flags as usize, mode as usize);
    check_ret(r) as i32
}

#[inline(always)]
pub unsafe fn openat(dirfd: i32, path: *const u8, flags: i32, mode: u32) -> i32 {
    let r = syscall4(nr::OPENAT, dirfd as isize as usize, path as usize, flags as usize, mode as usize);
    check_ret(r) as i32
}

#[inline(always)]
pub unsafe fn close(fd: i32) -> i32 {
    check_ret(syscall1(nr::CLOSE, fd as usize)) as i32
}

#[inline(always)]
pub unsafe fn stat<T>(path: *const u8, statbuf: *mut T) -> i32 {
    #[cfg(target_arch = "x86_64")]
    let r = syscall2(nr::STAT, path as usize, statbuf as usize);
    #[cfg(target_arch = "x86")]
    let r = syscall2(nr::STAT, path as usize, statbuf as usize);
    check_ret(r) as i32
}

#[inline(always)]
pub unsafe fn fstat<T>(fd: i32, statbuf: *mut T) -> i32 {
    let r = syscall2(nr::FSTAT, fd as usize, statbuf as usize);
    check_ret(r) as i32
}

#[inline(always)]
pub unsafe fn lstat<T>(path: *const u8, statbuf: *mut T) -> i32 {
    let r = syscall2(nr::LSTAT, path as usize, statbuf as usize);
    check_ret(r) as i32
}

#[inline(always)]
pub unsafe fn lseek(fd: i32, offset: i64, whence: i32) -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        check_ret(syscall3(nr::LSEEK, fd as usize, offset as usize, whence as usize)) as i64
    }
    #[cfg(target_arch = "x86")]
    {
        let mut res: i64 = 0;
        let hi = ((offset as u64) >> 32) as usize;
        let lo = (offset as u32) as usize;
        let r = check_ret(syscall5(
            nr::LLSEEK,
            fd as usize,
            hi,
            lo,
            (&mut res as *mut i64) as usize,
            whence as usize,
        ));
        if r < 0 { -1 } else { res }
    }
}

#[inline(always)]
pub unsafe fn pread<T>(fd: i32, buf: *mut T, count: usize, offset: i64) -> isize {
    #[cfg(target_arch = "x86_64")]
    {
        check_ret(syscall4(nr::PREAD64, fd as usize, buf as usize, count, offset as usize))
    }
    #[cfg(target_arch = "x86")]
    {
        let lo = (offset as u32) as usize;
        let hi = ((offset as u64) >> 32) as usize;
        check_ret(syscall5(nr::PREAD64, fd as usize, buf as usize, count, lo, hi))
    }
}

#[inline(always)]
pub unsafe fn pwrite<T>(fd: i32, buf: *const T, count: usize, offset: i64) -> isize {
    #[cfg(target_arch = "x86_64")]
    {
        check_ret(syscall4(nr::PWRITE64, fd as usize, buf as usize, count, offset as usize))
    }
    #[cfg(target_arch = "x86")]
    {
        let lo = (offset as u32) as usize;
        let hi = ((offset as u64) >> 32) as usize;
        check_ret(syscall5(nr::PWRITE64, fd as usize, buf as usize, count, lo, hi))
    }
}

#[inline(always)]
pub unsafe fn ioctl<T>(fd: i32, request: u64, arg: *mut T) -> i32 {
    check_ret(syscall3(nr::IOCTL, fd as usize, request as usize, arg as usize)) as i32
}

#[inline(always)]
pub unsafe fn access(path: *const u8, mode: i32) -> i32 {
    #[cfg(target_arch = "x86_64")]
    let r = syscall4(nr::FACCESSAT, AT_FDCWD as isize as usize, path as usize, mode as usize, 0);
    #[cfg(target_arch = "x86")]
    let r = syscall2(nr::ACCESS, path as usize, mode as usize);
    check_ret(r) as i32
}

#[inline(always)]
pub unsafe fn pipe(pipefd: *mut i32) -> i32 {
    #[cfg(target_arch = "x86_64")]
    let r = syscall2(nr::PIPE2, pipefd as usize, 0);
    #[cfg(target_arch = "x86")]
    let r = syscall1(nr::PIPE, pipefd as usize);
    check_ret(r) as i32
}

#[inline(always)]
pub unsafe fn dup(oldfd: i32) -> i32 {
    check_ret(syscall1(nr::DUP, oldfd as usize)) as i32
}

#[inline(always)]
pub unsafe fn dup2(oldfd: i32, newfd: i32) -> i32 {
    #[cfg(target_arch = "x86_64")]
    let r = if oldfd == newfd {
        let chk = syscall3(nr::FCNTL, oldfd as usize, 1, 0);
        if chk >= 0 {
            return newfd;
        }
        chk
    } else {
        syscall3(nr::DUP3, oldfd as usize, newfd as usize, 0)
    };
    #[cfg(target_arch = "x86")]
    let r = syscall2(nr::DUP2, oldfd as usize, newfd as usize);
    check_ret(r) as i32
}

#[inline(always)]
pub unsafe fn fcntl(fd: i32, cmd: i32, arg: usize) -> i32 {
    check_ret(syscall3(nr::FCNTL, fd as usize, cmd as usize, arg)) as i32
}

#[inline(always)]
pub unsafe fn flock(fd: i32, operation: i32) -> i32 {
    check_ret(syscall2(nr::FLOCK, fd as usize, operation as usize)) as i32
}

#[inline(always)]
pub unsafe fn fsync(fd: i32) -> i32 {
    check_ret(syscall1(nr::FSYNC, fd as usize)) as i32
}

#[inline(always)]
pub unsafe fn ftruncate(fd: i32, length: i64) -> i32 {
    #[cfg(target_arch = "x86_64")]
    {
        check_ret(syscall2(nr::FTRUNCATE, fd as usize, length as usize)) as i32
    }
    #[cfg(target_arch = "x86")]
    {
        let lo = (length as u32) as usize;
        let hi = ((length as u64) >> 32) as usize;
        check_ret(syscall3(nr::FTRUNCATE64, fd as usize, lo, hi)) as i32
    }
}

#[inline(always)]
pub unsafe fn getcwd(buf: *mut u8, size: usize) -> *mut u8 {
    let r = syscall2(nr::GETCWD, buf as usize, size);
    if r < 0 {
        set_errno((-r) as i32);
        core::ptr::null_mut()
    } else {
        buf
    }
}

#[inline(always)]
pub unsafe fn chdir(path: *const u8) -> i32 {
    check_ret(syscall1(nr::CHDIR, path as usize)) as i32
}

#[inline(always)]
pub unsafe fn rename(oldpath: *const u8, newpath: *const u8) -> i32 {
    check_ret(syscall2(nr::RENAME, oldpath as usize, newpath as usize)) as i32
}

#[inline(always)]
pub unsafe fn mkdir(path: *const u8, mode: u32) -> i32 {
    check_ret(syscall2(nr::MKDIR, path as usize, mode as usize)) as i32
}

#[inline(always)]
pub unsafe fn rmdir(path: *const u8) -> i32 {
    check_ret(syscall1(nr::RMDIR, path as usize)) as i32
}

#[inline(always)]
pub unsafe fn link(oldpath: *const u8, newpath: *const u8) -> i32 {
    check_ret(syscall2(nr::LINK, oldpath as usize, newpath as usize)) as i32
}

#[inline(always)]
pub unsafe fn unlink(path: *const u8) -> i32 {
    check_ret(syscall1(nr::UNLINK, path as usize)) as i32
}

#[inline(always)]
pub unsafe fn symlink(target: *const u8, linkpath: *const u8) -> i32 {
    check_ret(syscall2(nr::SYMLINK, target as usize, linkpath as usize)) as i32
}

#[inline(always)]
pub unsafe fn readlink(path: *const u8, buf: *mut u8, bufsiz: usize) -> isize {
    check_ret(syscall3(nr::READLINK, path as usize, buf as usize, bufsiz))
}

#[inline(always)]
pub unsafe fn chmod(path: *const u8, mode: u32) -> i32 {
    check_ret(syscall2(nr::CHMOD, path as usize, mode as usize)) as i32
}

#[inline(always)]
pub unsafe fn memfd_create(name: *const u8, flags: u32) -> i32 {
    check_ret(syscall2(nr::MEMFD_CREATE, name as usize, flags as usize)) as i32
}

#[inline(always)]
pub unsafe fn getdents64(fd: i32, dirp: *mut u8, count: usize) -> isize {
    check_ret(syscall3(nr::GETDENTS64, fd as usize, dirp as usize, count))
}

#[inline(always)]
pub unsafe fn utimensat<T>(dirfd: i32, path: *const u8, times: *const T, flags: i32) -> i32 {
    check_ret(syscall4(nr::UTIMENSAT, dirfd as isize as usize, path as usize, times as usize, flags as usize)) as i32
}

#[inline(always)]
pub unsafe fn futimens<T>(fd: i32, times: *const T) -> i32 {
    utimensat(fd, core::ptr::null(), times, 0)
}

#[inline(always)]
pub unsafe fn statfs(path: *const u8, buf: *mut c_void) -> i32 {
    check_ret(syscall2(nr::STATFS, path as usize, buf as usize)) as i32
}
