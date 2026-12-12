//! Todo el subsistema Coletitas habla directamente con el kernel Linux mediante la instrucción `syscall`.
//! Wrappers de llamadas al sistema (syscalls) de Linux x86_64 crudas sin depender de `libc`

pub const SYS_READ: i64 = 0;
pub const SYS_WRITE: i64 = 1;
pub const SYS_CLOSE: i64 = 3;
pub const SYS_FSTAT: i64 = 5;
pub const SYS_LSEEK: i64 = 8;
pub const SYS_MMAP: i64 = 9;
pub const SYS_MPROTECT: i64 = 10;
pub const SYS_MUNMAP: i64 = 11;
pub const SYS_BRK: i64 = 12;
pub const SYS_RT_SIGACTION: i64 = 13;
pub const SYS_RT_SIGPROCMASK: i64 = 14;
pub const SYS_IOCTL: i64 = 16;
pub const SYS_PREAD64: i64 = 17;
pub const SYS_PWRITE64: i64 = 18;
pub const SYS_PIPE: i64 = 22;
pub const SYS_SCHED_YIELD: i64 = 24;
pub const SYS_MREMAP: i64 = 25;
pub const SYS_MSYNC: i64 = 26;
pub const SYS_MADVISE: i64 = 28;
pub const SYS_DUP: i64 = 32;
pub const SYS_DUP2: i64 = 33;
pub const SYS_NANOSLEEP: i64 = 35;
pub const SYS_GETPID: i64 = 39;
pub const SYS_SOCKET: i64 = 41;
pub const SYS_CONNECT: i64 = 42;
pub const SYS_ACCEPT: i64 = 43;
pub const SYS_SENDTO: i64 = 44;
pub const SYS_RECVFROM: i64 = 45;
pub const SYS_BIND: i64 = 49;
pub const SYS_LISTEN: i64 = 50;
pub const SYS_CLONE: i64 = 56;
pub const SYS_FORK: i64 = 57;
pub const SYS_EXECVE: i64 = 59;
pub const SYS_EXIT: i64 = 60;
pub const SYS_WAIT4: i64 = 61;
pub const SYS_KILL: i64 = 62;
pub const SYS_UNAME: i64 = 63;
pub const SYS_FCNTL: i64 = 72;
pub const SYS_FLOCK: i64 = 73;
pub const SYS_FSYNC: i64 = 74;
pub const SYS_FTRUNCATE: i64 = 77;
pub const SYS_GETCWD: i64 = 79;
pub const SYS_CHDIR: i64 = 80;
pub const SYS_RENAME: i64 = 82;
pub const SYS_MKDIR: i64 = 83;
pub const SYS_RMDIR: i64 = 84;
pub const SYS_UNLINK: i64 = 87;
pub const SYS_READLINK: i64 = 89;
pub const SYS_GETTIMEOFDAY: i64 = 96;
pub const SYS_GETRLIMIT: i64 = 97;
pub const SYS_SYSINFO: i64 = 99;
pub const SYS_GETUID: i64 = 102;
pub const SYS_GETGID: i64 = 104;
pub const SYS_GETEUID: i64 = 107;
pub const SYS_GETEGID: i64 = 108;
pub const SYS_GETPPID: i64 = 110;
pub const SYS_ARCH_PRCTL: i64 = 158;
pub const SYS_GETTID: i64 = 186;
pub const SYS_TKILL: i64 = 200;
pub const SYS_FUTEX: i64 = 202;
pub const SYS_SCHED_GETAFFINITY: i64 = 204;
pub const SYS_GETDENTS64: i64 = 217;
pub const SYS_SET_TID_ADDRESS: i64 = 218;
pub const SYS_CLOCK_GETTIME: i64 = 228;
pub const SYS_CLOCK_NANOSLEEP: i64 = 230;
pub const SYS_EXIT_GROUP: i64 = 231;
pub const SYS_TGKILL: i64 = 234;
pub const SYS_OPENAT: i64 = 257;
pub const SYS_MKDIRAT: i64 = 258;
pub const SYS_NEWFSTATAT: i64 = 262;
pub const SYS_UNLINKAT: i64 = 263;
pub const SYS_RENAMEAT: i64 = 264;
pub const SYS_READLINKAT: i64 = 267;
pub const SYS_FACCESSAT: i64 = 269;
pub const SYS_EVENTFD2: i64 = 290;
pub const SYS_EPOLL_CREATE1: i64 = 291;
pub const SYS_DUP3: i64 = 292;
pub const SYS_PIPE2: i64 = 293;
pub const SYS_PRLIMIT64: i64 = 302;
pub const SYS_GETRANDOM: i64 = 318;
pub const SYS_MEMFD_CREATE: i64 = 319;

// Constantes de `mmap` / `mprotect`
pub const PROT_NONE: i64 = 0x0;
pub const PROT_READ: i64 = 0x1;
pub const PROT_WRITE: i64 = 0x2;
pub const PROT_EXEC: i64 = 0x4;

pub const MAP_SHARED: i64 = 0x01;
pub const MAP_PRIVATE: i64 = 0x02;
pub const MAP_FIXED: i64 = 0x10;
pub const MAP_ANONYMOUS: i64 = 0x20;
pub const MAP_32BIT: i64 = 0x40;
pub const MAP_FIXED_NOREPLACE: i64 = 0x100000;

// Constantes de `openat`
pub const AT_FDCWD: i64 = -100;
pub const O_RDONLY: i64 = 0;
pub const O_WRONLY: i64 = 1;
pub const O_RDWR: i64 = 2;
pub const O_CREAT: i64 = 0o100;
pub const O_EXCL: i64 = 0o200;
pub const O_TRUNC: i64 = 0o1000;
pub const O_APPEND: i64 = 0o2000;
pub const O_NONBLOCK: i64 = 0o4000;
pub const O_DIRECTORY: i64 = 0o200000;
pub const O_CLOEXEC: i64 = 0o2000000;

// Constantes de `arch_prctl`
pub const ARCH_SET_GS: i64 = 0x1001;
pub const ARCH_SET_FS: i64 = 0x1002;
pub const ARCH_GET_FS: i64 = 0x1003;
pub const ARCH_GET_GS: i64 = 0x1004;

// Constantes de `futex`
pub const FUTEX_WAIT: i64 = 0;
pub const FUTEX_WAKE: i64 = 1;
pub const FUTEX_PRIVATE_FLAG: i64 = 128;
pub const FUTEX_WAIT_PRIVATE: i64 = FUTEX_WAIT | FUTEX_PRIVATE_FLAG;
pub const FUTEX_WAKE_PRIVATE: i64 = FUTEX_WAKE | FUTEX_PRIVATE_FLAG;

// Constantes de `clock_gettime`
pub const CLOCK_REALTIME: i64 = 0;
pub const CLOCK_MONOTONIC: i64 = 1;
pub const CLOCK_BOOTTIME: i64 = 7;

// Constantes de Auxiliary Vector (`auxv`) estándar de Linux + extensiones `binfmt_pe` de Coletitas
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_RANDOM: u64 = 25;
pub const AT_EXECFN: u64 = 31;

// Claves `auxv` específicas de `binfmt_pe` / `cole-binfmt-stub` para comunicar la imagen PE a `ld-dll-linux.so`
pub const AT_COLE_EXE_BASE: u64 = 0xC01E_0001;
pub const AT_COLE_EXE_ENTRY: u64 = 0xC01E_0002;
pub const AT_COLE_EXE_SIZE: u64 = 0xC01E_0003;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct LinuxTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct LinuxStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub __pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    pub __unused: [i64; 3],
}

#[inline(always)]
pub unsafe fn syscall0(n: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") n => ret,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall1(n: i64, a1: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") n => ret,
            in("rdi") a1,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall2(n: i64, a1: i64, a2: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") n => ret,
            in("rdi") a1,
            in("rsi") a2,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall3(n: i64, a1: i64, a2: i64, a3: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") n => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall4(n: i64, a1: i64, a2: i64, a3: i64, a4: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") n => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall5(n: i64, a1: i64, a2: i64, a3: i64, a4: i64, a5: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") n => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[inline(always)]
pub unsafe fn syscall6(n: i64, a1: i64, a2: i64, a3: i64, a4: i64, a5: i64, a6: i64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") n => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[inline(always)]
pub fn is_syscall_error(ret: i64) -> bool {
    ret < 0 && ret >= -4095
}

#[inline(always)]
pub unsafe fn sys_write(fd: i32, buf: *const u8, len: usize) -> isize {
    unsafe { syscall3(SYS_WRITE, fd as i64, buf as i64, len as i64) as isize }
}

#[inline(always)]
pub unsafe fn sys_read(fd: i32, buf: *mut u8, len: usize) -> isize {
    unsafe { syscall3(SYS_READ, fd as i64, buf as i64, len as i64) as isize }
}

#[inline(always)]
pub unsafe fn sys_pread64(fd: i32, buf: *mut u8, len: usize, offset: u64) -> isize {
    unsafe { syscall4(SYS_PREAD64, fd as i64, buf as i64, len as i64, offset as i64) as isize }
}

#[inline(always)]
pub unsafe fn sys_openat(dirfd: i64, path: *const u8, flags: i64, mode: i64) -> i32 {
    unsafe { syscall4(SYS_OPENAT, dirfd, path as i64, flags, mode) as i32 }
}

#[inline(always)]
pub unsafe fn sys_close(fd: i32) -> i32 {
    unsafe { syscall1(SYS_CLOSE, fd as i64) as i32 }
}

#[inline(always)]
pub unsafe fn sys_fstat(fd: i32, st: *mut LinuxStat) -> i32 {
    unsafe { syscall2(SYS_FSTAT, fd as i64, st as i64) as i32 }
}

#[inline(always)]
pub unsafe fn sys_mmap(
    addr: usize,
    len: usize,
    prot: i64,
    flags: i64,
    fd: i32,
    offset: u64,
) -> isize {
    unsafe {
        syscall6(
            SYS_MMAP,
            addr as i64,
            len as i64,
            prot,
            flags,
            fd as i64,
            offset as i64,
        ) as isize
    }
}

#[inline(always)]
pub unsafe fn sys_mprotect(addr: usize, len: usize, prot: i64) -> i32 {
    unsafe { syscall3(SYS_MPROTECT, addr as i64, len as i64, prot) as i32 }
}

#[inline(always)]
pub unsafe fn sys_munmap(addr: usize, len: usize) -> i32 {
    unsafe { syscall2(SYS_MUNMAP, addr as i64, len as i64) as i32 }
}

#[inline(always)]
pub unsafe fn sys_arch_prctl(code: i64, addr: usize) -> i32 {
    unsafe { syscall2(SYS_ARCH_PRCTL, code, addr as i64) as i32 }
}

#[inline(always)]
pub unsafe fn sys_execve(filename: *const u8, argv: *const *const u8, envp: *const *const u8) -> i64 {
    unsafe { syscall3(SYS_EXECVE, filename as i64, argv as i64, envp as i64) }
}

#[inline(always)]
pub unsafe fn sys_getpid() -> u32 {
    unsafe { syscall0(SYS_GETPID) as u32 }
}

#[inline(always)]
pub unsafe fn sys_gettid() -> u32 {
    unsafe { syscall0(SYS_GETTID) as u32 }
}

#[inline(always)]
pub fn sys_exit_group(code: i32) -> ! {
    unsafe {
        let _ = syscall1(SYS_EXIT_GROUP, code as i64);
        let _ = syscall1(SYS_EXIT, code as i64);
        loop {
            core::arch::asm!("ud2", options(nomem, nostack));
        }
    }
}

#[inline(always)]
pub unsafe fn sys_lseek(fd: i32, offset: i64, whence: i32) -> i64 {
    unsafe { syscall3(SYS_LSEEK, fd as i64, offset, whence as i64) }
}

#[inline(always)]
pub unsafe fn sys_ftruncate(fd: i32, length: i64) -> i32 {
    unsafe { syscall2(SYS_FTRUNCATE, fd as i64, length) as i32 }
}

#[inline(always)]
pub unsafe fn sys_fsync(fd: i32) -> i32 {
    unsafe { syscall1(SYS_FSYNC, fd as i64) as i32 }
}

#[inline(always)]
pub unsafe fn sys_mkdirat(dirfd: i64, path: *const u8, mode: i64) -> i32 {
    unsafe { syscall3(SYS_MKDIRAT, dirfd, path as i64, mode) as i32 }
}

#[inline(always)]
pub unsafe fn sys_unlinkat(dirfd: i64, path: *const u8, flags: i64) -> i32 {
    unsafe { syscall3(SYS_UNLINKAT, dirfd, path as i64, flags) as i32 }
}

#[inline(always)]
pub unsafe fn sys_renameat(olddirfd: i64, oldpath: *const u8, newdirfd: i64, newpath: *const u8) -> i32 {
    unsafe { syscall4(SYS_RENAMEAT, olddirfd, oldpath as i64, newdirfd, newpath as i64) as i32 }
}

#[inline(always)]
pub unsafe fn sys_newfstatat(dirfd: i64, path: *const u8, st: *mut LinuxStat, flags: i64) -> i32 {
    unsafe { syscall4(SYS_NEWFSTATAT, dirfd, path as i64, st as i64, flags) as i32 }
}

#[inline(always)]
pub unsafe fn sys_getdents64(fd: i32, dirp: *mut u8, count: usize) -> isize {
    unsafe { syscall3(SYS_GETDENTS64, fd as i64, dirp as i64, count as i64) as isize }
}

#[inline(always)]
pub unsafe fn sys_pipe2(pipefd: *mut i32, flags: i32) -> i32 {
    unsafe { syscall2(SYS_PIPE2, pipefd as i64, flags as i64) as i32 }
}

#[inline(always)]
pub unsafe fn sys_futex(
    uaddr: *const u32,
    futex_op: i64,
    val: u32,
    timeout: *const LinuxTimespec,
    uaddr2: *const u32,
    val3: u32,
) -> i64 {
    unsafe {
        syscall6(
            SYS_FUTEX,
            uaddr as i64,
            futex_op,
            val as i64,
            timeout as i64,
            uaddr2 as i64,
            val3 as i64,
        )
    }
}

#[inline(always)]
pub unsafe fn sys_nanosleep(req: *const LinuxTimespec, rem: *mut LinuxTimespec) -> i32 {
    unsafe { syscall2(SYS_NANOSLEEP, req as i64, rem as i64) as i32 }
}

#[inline(always)]
pub unsafe fn sys_sched_yield() -> i32 {
    unsafe { syscall0(SYS_SCHED_YIELD) as i32 }
}

#[inline(always)]
pub unsafe fn sys_memfd_create(name: *const u8, flags: u32) -> i32 {
    unsafe { syscall2(SYS_MEMFD_CREATE, name as i64, flags as i64) as i32 }
}
