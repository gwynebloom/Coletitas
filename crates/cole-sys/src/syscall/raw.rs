// Invocación directa de syscalls del kernel Linux (x86_64: syscall, x86: int 0x80)
use core::arch::asm;
use core::sync::atomic::AtomicI32;

static GLOBAL_ERRNO: AtomicI32 = AtomicI32::new(0);

#[inline(always)]
pub fn errno_ptr() -> *mut i32 {
    let teb = crate::types::current_teb();
    if crate::types::is_valid_user_ptr(teb as usize) {
        // Offset 0x180 en TEB reservado para errno POSIX por hilo
        unsafe { (teb as *mut u8).add(0x180) as *mut i32 }
    } else {
        GLOBAL_ERRNO.as_ptr()
    }
}

#[inline(always)]
pub fn set_errno(e: i32) {
    unsafe { *errno_ptr() = e; }
}

#[inline(always)]
pub fn get_errno() -> i32 {
    unsafe { *errno_ptr() }
}

#[inline(always)]
pub fn check_ret(ret: isize) -> isize {
    if ret < 0 && ret >= -4095 {
        set_errno((-ret) as i32);
        -1
    } else {
        ret
    }
}

#[cfg(target_arch = "x86_64")]
pub mod nr {
    pub const READ: usize = 0;
    pub const WRITE: usize = 1;
    pub const OPEN: usize = 2;
    pub const CLOSE: usize = 3;
    pub const STAT: usize = 4;
    pub const FSTAT: usize = 5;
    pub const LSTAT: usize = 6;
    pub const POLL: usize = 7;
    pub const LSEEK: usize = 8;
    pub const MMAP: usize = 9;
    pub const MPROTECT: usize = 10;
    pub const MUNMAP: usize = 11;
    pub const BRK: usize = 12;
    pub const RT_SIGACTION: usize = 13;
    pub const RT_SIGPROCMASK: usize = 14;
    pub const IOCTL: usize = 16;
    pub const PREAD64: usize = 17;
    pub const PWRITE64: usize = 18;
    pub const ACCESS: usize = 21;
    pub const PIPE: usize = 22;
    pub const SELECT: usize = 23;
    pub const SCHED_YIELD: usize = 24;
    pub const MREMAP: usize = 25;
    pub const MSYNC: usize = 26;
    pub const MADVISE: usize = 28;
    pub const DUP: usize = 32;
    pub const DUP2: usize = 33;
    pub const NANOSLEEP: usize = 35;
    pub const GETPID: usize = 39;
    pub const SOCKET: usize = 41;
    pub const CONNECT: usize = 42;
    pub const ACCEPT: usize = 43;
    pub const SENDTO: usize = 44;
    pub const RECVFROM: usize = 45;
    pub const SENDMSG: usize = 46;
    pub const RECVMSG: usize = 47;
    pub const SHUTDOWN: usize = 48;
    pub const BIND: usize = 49;
    pub const LISTEN: usize = 50;
    pub const GETSOCKNAME: usize = 51;
    pub const GETPEERNAME: usize = 52;
    pub const SOCKETPAIR: usize = 53;
    pub const SETSOCKOPT: usize = 54;
    pub const GETSOCKOPT: usize = 55;
    pub const CLONE: usize = 56;
    pub const FORK: usize = 57;
    pub const EXECVE: usize = 59;
    pub const EXIT: usize = 60;
    pub const WAIT4: usize = 61;
    pub const KILL: usize = 62;
    pub const UNAME: usize = 63;
    pub const FCNTL: usize = 72;
    pub const FLOCK: usize = 73;
    pub const FSYNC: usize = 74;
    pub const FTRUNCATE: usize = 77;
    pub const GETCWD: usize = 79;
    pub const CHDIR: usize = 80;
    pub const RENAME: usize = 82;
    pub const MKDIR: usize = 83;
    pub const RMDIR: usize = 84;
    pub const LINK: usize = 86;
    pub const UNLINK: usize = 87;
    pub const SYMLINK: usize = 88;
    pub const READLINK: usize = 89;
    pub const CHMOD: usize = 90;
    pub const GETTIMEOFDAY: usize = 96;
    pub const SYSINFO: usize = 99;
    pub const GETUID: usize = 102;
    pub const GETGID: usize = 104;
    pub const GETEUID: usize = 107;
    pub const GETEGID: usize = 108;
    pub const GETPPID: usize = 110;
    pub const SIGALTSTACK: usize = 131;
    pub const STATFS: usize = 137;
    pub const GETPRIORITY: usize = 140;
    pub const SETPRIORITY: usize = 141;
    pub const MLOCK: usize = 149;
    pub const MUNLOCK: usize = 150;
    pub const PRCTL: usize = 157;
    pub const ARCH_PRCTL: usize = 158;
    pub const GETTID: usize = 186;
    pub const TKILL: usize = 200;
    pub const TIME: usize = 201;
    pub const FUTEX: usize = 202;
    pub const SCHED_SETAFFINITY: usize = 203;
    pub const SCHED_GETAFFINITY: usize = 204;
    pub const GETDENTS64: usize = 217;
    pub const CLOCK_GETTIME: usize = 228;
    pub const CLOCK_NANOSLEEP: usize = 230;
    pub const EXIT_GROUP: usize = 231;
    pub const TGKILL: usize = 234;
    pub const OPENAT: usize = 257;
    pub const MKDIRAT: usize = 258;
    pub const NEWFSTATAT: usize = 262;
    pub const UNLINKAT: usize = 263;
    pub const RENAMEAT: usize = 264;
    pub const READLINKAT: usize = 267;
    pub const FACCESSAT: usize = 269;
    pub const UTIMENSAT: usize = 280;
    pub const EPOLL_PWAIT: usize = 281;
    pub const EVENTFD2: usize = 290;
    pub const EPOLL_CREATE1: usize = 291;
    pub const DUP3: usize = 292;
    pub const PIPE2: usize = 293;
    pub const GETCPU: usize = 309;
    pub const GETRANDOM: usize = 318;
    pub const MEMFD_CREATE: usize = 319;
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall0(n: usize) -> isize {
    let ret: isize;
    asm!("syscall", inlateout("rax") n => ret, out("rcx") _, out("r11") _, options(nostack, preserves_flags));
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall1(n: usize, a1: usize) -> isize {
    let ret: isize;
    asm!("syscall", inlateout("rax") n => ret, in("rdi") a1, out("rcx") _, out("r11") _, options(nostack, preserves_flags));
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall2(n: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;
    asm!("syscall", inlateout("rax") n => ret, in("rdi") a1, in("rsi") a2, out("rcx") _, out("r11") _, options(nostack, preserves_flags));
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall3(n: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    asm!("syscall", inlateout("rax") n => ret, in("rdi") a1, in("rsi") a2, in("rdx") a3, out("rcx") _, out("r11") _, options(nostack, preserves_flags));
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall4(n: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let ret: isize;
    asm!("syscall", inlateout("rax") n => ret, in("rdi") a1, in("rsi") a2, in("rdx") a3, in("r10") a4, out("rcx") _, out("r11") _, options(nostack, preserves_flags));
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall5(n: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    let ret: isize;
    asm!("syscall", inlateout("rax") n => ret, in("rdi") a1, in("rsi") a2, in("rdx") a3, in("r10") a4, in("r8") a5, out("rcx") _, out("r11") _, options(nostack, preserves_flags));
    ret
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub unsafe fn syscall6(n: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize, a6: usize) -> isize {
    let ret: isize;
    asm!("syscall", inlateout("rax") n => ret, in("rdi") a1, in("rsi") a2, in("rdx") a3, in("r10") a4, in("r8") a5, in("r9") a6, out("rcx") _, out("r11") _, options(nostack, preserves_flags));
    ret
}

#[cfg(target_arch = "x86")]
pub mod nr {
    pub const EXIT: usize = 1;
    pub const FORK: usize = 2;
    pub const READ: usize = 3;
    pub const WRITE: usize = 4;
    pub const OPEN: usize = 5;
    pub const CLOSE: usize = 6;
    pub const LINK: usize = 9;
    pub const UNLINK: usize = 10;
    pub const EXECVE: usize = 11;
    pub const CHDIR: usize = 12;
    pub const TIME: usize = 13;
    pub const CHMOD: usize = 15;
    pub const LSEEK: usize = 19;
    pub const GETPID: usize = 20;
    pub const GETUID: usize = 24;
    pub const ACCESS: usize = 33;
    pub const KILL: usize = 37;
    pub const RENAME: usize = 38;
    pub const MKDIR: usize = 39;
    pub const RMDIR: usize = 40;
    pub const DUP: usize = 41;
    pub const PIPE: usize = 42;
    pub const BRK: usize = 45;
    pub const GETGID: usize = 47;
    pub const GETEUID: usize = 49;
    pub const GETEGID: usize = 50;
    pub const IOCTL: usize = 54;
    pub const FCNTL: usize = 55;
    pub const DUP2: usize = 63;
    pub const GETPPID: usize = 64;
    pub const GETTIMEOFDAY: usize = 78;
    pub const SYMLINK: usize = 83;
    pub const READLINK: usize = 85;
    pub const MUNMAP: usize = 91;
    pub const FTRUNCATE: usize = 93;
    pub const GETPRIORITY: usize = 96;
    pub const SETPRIORITY: usize = 97;
    pub const STATFS: usize = 99;
    pub const WAIT4: usize = 114;
    pub const SYSINFO: usize = 116;
    pub const FSYNC: usize = 118;
    pub const CLONE: usize = 120;
    pub const UNAME: usize = 122;
    pub const MPROTECT: usize = 125;
    pub const LLSEEK: usize = 140;
    pub const SELECT: usize = 142; // _newselect
    pub const FLOCK: usize = 143;
    pub const MSYNC: usize = 144;
    pub const MLOCK: usize = 150;
    pub const MUNLOCK: usize = 151;
    pub const SCHED_YIELD: usize = 158;
    pub const NANOSLEEP: usize = 162;
    pub const MREMAP: usize = 163;
    pub const POLL: usize = 168;
    pub const PRCTL: usize = 172;
    pub const RT_SIGACTION: usize = 174;
    pub const RT_SIGPROCMASK: usize = 175;
    pub const PREAD64: usize = 180;
    pub const PWRITE64: usize = 181;
    pub const GETCWD: usize = 183;
    pub const SIGALTSTACK: usize = 186;
    pub const MMAP: usize = 192; // mmap2
    pub const MMAP2: usize = 192;
    pub const FTRUNCATE64: usize = 194;
    pub const STAT: usize = 195;  // stat64
    pub const LSTAT: usize = 196; // lstat64
    pub const FSTAT: usize = 197; // fstat64
    pub const MADVISE: usize = 219;
    pub const GETDENTS64: usize = 220;
    pub const GETTID: usize = 224;
    pub const TKILL: usize = 238;
    pub const SCHED_SETAFFINITY: usize = 241;
    pub const SCHED_GETAFFINITY: usize = 242;
    pub const SET_THREAD_AREA: usize = 243;
    pub const GET_THREAD_AREA: usize = 244;
    pub const EXIT_GROUP: usize = 252;
    pub const TGKILL: usize = 270;
    pub const OPENAT: usize = 295;
    pub const MKDIRAT: usize = 296;
    pub const FSTATAT64: usize = 300;
    pub const UNLINKAT: usize = 301;
    pub const RENAMEAT: usize = 302;
    pub const READLINKAT: usize = 305;
    pub const FACCESSAT: usize = 307;
    pub const GETCPU: usize = 318;
    pub const EPOLL_PWAIT: usize = 319;
    pub const EVENTFD2: usize = 328;
    pub const EPOLL_CREATE1: usize = 329;
    pub const DUP3: usize = 330;
    pub const PIPE2: usize = 331;
    pub const GETRANDOM: usize = 355;
    pub const MEMFD_CREATE: usize = 356;
    // Direct socket syscalls on Linux i386 (>= 4.3)
    pub const SOCKET: usize = 359;
    pub const SOCKETPAIR: usize = 360;
    pub const BIND: usize = 361;
    pub const CONNECT: usize = 362;
    pub const LISTEN: usize = 363;
    pub const ACCEPT: usize = 364; // accept4 (or we pass 0 flags)
    pub const GETSOCKOPT: usize = 365;
    pub const SETSOCKOPT: usize = 366;
    pub const GETSOCKNAME: usize = 367;
    pub const GETPEERNAME: usize = 368;
    pub const SENDTO: usize = 369;
    pub const SENDMSG: usize = 370;
    pub const RECVFROM: usize = 371;
    pub const RECVMSG: usize = 372;
    pub const SHUTDOWN: usize = 373;
    // Time64 syscalls (Linux >= 5.1) — aceptan Timespec { i64, i64 } directamente!
    pub const CLOCK_GETTIME: usize = 403;    // clock_gettime64
    pub const CLOCK_NANOSLEEP: usize = 407;  // clock_nanosleep_time64
    pub const UTIMENSAT: usize = 412;        // utimensat_time64
    pub const FUTEX: usize = 422;            // futex_time64
    pub const ARCH_PRCTL: usize = 0;         // unused on x86
}

#[cfg(target_arch = "x86")]
#[inline(always)]
pub unsafe fn syscall0(n: usize) -> isize {
    let ret: isize;
    asm!(
        "int 0x80",
        inlateout("eax") n => ret,
        options(nostack, preserves_flags)
    );
    ret
}

#[cfg(target_arch = "x86")]
#[inline(always)]
pub unsafe fn syscall1(n: usize, a1: usize) -> isize {
    let ret: isize;
    asm!(
        "xchg ebx, {a1}",
        "int 0x80",
        "xchg ebx, {a1}",
        a1 = in(reg) a1,
        inlateout("eax") n => ret,
        options(nostack, preserves_flags)
    );
    ret
}

#[cfg(target_arch = "x86")]
#[inline(always)]
pub unsafe fn syscall2(n: usize, a1: usize, a2: usize) -> isize {
    let ret: isize;
    asm!(
        "xchg ebx, {a1}",
        "int 0x80",
        "xchg ebx, {a1}",
        a1 = in(reg) a1,
        inlateout("eax") n => ret,
        in("ecx") a2,
        options(nostack, preserves_flags)
    );
    ret
}

#[cfg(target_arch = "x86")]
#[inline(always)]
pub unsafe fn syscall3(n: usize, a1: usize, a2: usize, a3: usize) -> isize {
    let ret: isize;
    asm!(
        "xchg ebx, {a1}",
        "int 0x80",
        "xchg ebx, {a1}",
        a1 = in(reg) a1,
        inlateout("eax") n => ret,
        in("ecx") a2,
        in("edx") a3,
        options(nostack, preserves_flags)
    );
    ret
}

#[cfg(target_arch = "x86")]
#[inline(always)]
pub unsafe fn syscall4(n: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> isize {
    let args: [usize; 3] = [n, a1, a4];
    let ret: isize;
    asm!(
        "push ebx",
        "push esi",
        "mov ebx, [eax + 4]",
        "mov esi, [eax + 8]",
        "mov eax, [eax]",
        "int 0x80",
        "pop esi",
        "pop ebx",
        inlateout("eax") args.as_ptr() => ret,
        in("ecx") a2,
        in("edx") a3,
        options(preserves_flags)
    );
    ret
}

#[cfg(target_arch = "x86")]
#[inline(always)]
pub unsafe fn syscall5(n: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> isize {
    let args: [usize; 3] = [n, a1, a4];
    let ret: isize;
    asm!(
        "push ebx",
        "push esi",
        "mov ebx, [eax + 4]",
        "mov esi, [eax + 8]",
        "mov eax, [eax]",
        "int 0x80",
        "pop esi",
        "pop ebx",
        inlateout("eax") args.as_ptr() => ret,
        in("ecx") a2,
        in("edx") a3,
        in("edi") a5,
        options(preserves_flags)
    );
    ret
}

#[cfg(target_arch = "x86")]
#[inline(always)]
pub unsafe fn syscall6(
    n: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> isize {
    let args: [usize; 4] = [n, a1, a4, a6];
    let ret: isize;
    asm!(
        "push ebx",
        "push esi",
        "push ebp",
        "mov ebx, [eax + 4]",
        "mov esi, [eax + 8]",
        "mov ebp, [eax + 12]",
        "mov eax, [eax]",
        "int 0x80",
        "pop ebp",
        "pop esi",
        "pop ebx",
        inlateout("eax") args.as_ptr() => ret,
        in("ecx") a2,
        in("edx") a3,
        in("edi") a5,
        options(preserves_flags)
    );
    ret
}
