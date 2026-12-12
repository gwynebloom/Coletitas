// Wrappers de syscalls de memoria, procesos, hilos y tiempo para Linux (sin libc)
use core::ffi::c_void;
use super::raw::*;

pub const PROT_NONE: i32 = 0x0;
pub const PROT_READ: i32 = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const PROT_EXEC: i32 = 0x4;

pub const MAP_SHARED: i32 = 0x01;
pub const MAP_PRIVATE: i32 = 0x02;
pub const MAP_FIXED: i32 = 0x10;
pub const MAP_ANONYMOUS: i32 = 0x20;
pub const MAP_32BIT: i32 = 0x40;
pub const MAP_FIXED_NOREPLACE: i32 = 0x100000;

#[inline(always)]
pub unsafe fn mmap(
    addr: *mut c_void,
    length: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: i64,
) -> *mut c_void {
    #[cfg(target_arch = "x86_64")]
    let r = syscall6(
        nr::MMAP,
        addr as usize,
        length,
        prot as usize,
        flags as usize,
        fd as isize as usize,
        offset as usize,
    );
    #[cfg(target_arch = "x86")]
    let r = syscall6(
        nr::MMAP2,
        addr as usize,
        length,
        prot as usize,
        flags as usize,
        fd as isize as usize,
        (offset >> 12) as usize,
    );
    if r < 0 && r >= -4095 {
        set_errno((-r) as i32);
        usize::MAX as *mut c_void
    } else {
        r as usize as *mut c_void
    }
}

#[inline(always)]
pub unsafe fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32 {
    check_ret(syscall3(nr::MPROTECT, addr as usize, len, prot as usize)) as i32
}

#[inline(always)]
pub unsafe fn munmap(addr: *mut c_void, length: usize) -> i32 {
    check_ret(syscall2(nr::MUNMAP, addr as usize, length)) as i32
}

#[inline(always)]
pub unsafe fn madvise(addr: *mut c_void, length: usize, advice: i32) -> i32 {
    check_ret(syscall3(nr::MADVISE, addr as usize, length, advice as usize)) as i32
}

#[inline(always)]
pub unsafe fn mlock(addr: *const c_void, len: usize) -> i32 {
    check_ret(syscall2(nr::MLOCK, addr as usize, len)) as i32
}

#[inline(always)]
pub unsafe fn munlock(addr: *const c_void, len: usize) -> i32 {
    check_ret(syscall2(nr::MUNLOCK, addr as usize, len)) as i32
}

#[inline(always)]
pub unsafe fn getpid() -> i32 {
    syscall0(nr::GETPID) as i32
}

#[inline(always)]
pub unsafe fn gettid() -> i32 {
    syscall0(nr::GETTID) as i32
}

#[inline(always)]
pub unsafe fn getppid() -> i32 {
    syscall0(nr::GETPPID) as i32
}

#[inline(always)]
pub unsafe fn getuid() -> u32 {
    syscall0(nr::GETUID) as u32
}

#[inline(always)]
pub unsafe fn fork() -> i32 {
    check_ret(syscall0(nr::FORK)) as i32
}

#[inline(always)]
pub unsafe fn execve(
    filename: *const u8,
    argv: *const *const u8,
    envp: *const *const u8,
) -> i32 {
    check_ret(syscall3(nr::EXECVE, filename as usize, argv as usize, envp as usize)) as i32
}

#[inline(always)]
pub unsafe fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32 {
    check_ret(syscall4(nr::WAIT4, pid as isize as usize, status as usize, options as usize, 0)) as i32
}

#[inline(always)]
pub unsafe fn kill(pid: i32, sig: i32) -> i32 {
    check_ret(syscall2(nr::KILL, pid as isize as usize, sig as usize)) as i32
}

#[inline(always)]
pub unsafe fn tgkill(tgid: i32, tid: i32, sig: i32) -> i32 {
    check_ret(syscall3(nr::TGKILL, tgid as usize, tid as usize, sig as usize)) as i32
}

#[inline(always)]
pub unsafe fn exit_group(status: i32) -> ! {
    let _ = syscall1(nr::EXIT_GROUP, status as usize);
    loop {
        core::hint::spin_loop();
    }
}

#[inline(always)]
pub unsafe fn sched_yield() -> i32 {
    check_ret(syscall0(nr::SCHED_YIELD)) as i32
}

#[inline(always)]
pub unsafe fn sched_getaffinity(pid: i32, cpusetsize: usize, mask: *mut u8) -> i32 {
    check_ret(syscall3(nr::SCHED_GETAFFINITY, pid as usize, cpusetsize, mask as usize)) as i32
}

#[inline(always)]
pub unsafe fn sched_setaffinity(pid: i32, cpusetsize: usize, mask: *const u8) -> i32 {
    check_ret(syscall3(nr::SCHED_SETAFFINITY, pid as usize, cpusetsize, mask as usize)) as i32
}

#[inline(always)]
pub unsafe fn sched_getcpu() -> i32 {
    let mut cpu: u32 = 0;
    let r = syscall3(nr::GETCPU, (&mut cpu as *mut u32) as usize, 0, 0);
    if r < 0 { 0 } else { cpu as i32 }
}

#[inline(always)]
pub unsafe fn setpriority(which: i32, who: u32, prio: i32) -> i32 {
    check_ret(syscall3(nr::SETPRIORITY, which as usize, who as usize, prio as isize as usize)) as i32
}

#[inline(always)]
pub unsafe fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32 {
    check_ret(syscall5(nr::PRCTL, option as usize, arg2, arg3, arg4, arg5)) as i32
}

#[repr(C)]
pub struct UserDesc {
    pub entry_number: i32,
    pub base_addr: u32,
    pub limit: u32,
    pub flags: u32,
}

#[inline(always)]
pub unsafe fn install_teb_segment(teb_addr: usize) -> i32 {
    #[cfg(target_arch = "x86_64")]
    {
        arch_prctl(0x1001, teb_addr)
    }
    #[cfg(target_arch = "x86")]
    {
        let mut desc = UserDesc {
            entry_number: -1,
            base_addr: teb_addr as u32,
            limit: 0x000F_FFFF,
            flags: (1 << 0) | (1 << 4) | (1 << 6), // seg_32bit=1, contents=DATA(0), read_exec_only=0 (RW), limit_in_pages=1, useable=1
        };
        let r = syscall1(nr::SET_THREAD_AREA, (&mut desc as *mut UserDesc) as usize);
        if r < 0 {
            return check_ret(r) as i32;
        }
        let sel: u16 = ((desc.entry_number as u16) << 3) | 3;
        core::arch::asm!("mov fs, {0:x}", in(reg) sel, options(nostack, preserves_flags));
        0
    }
}

#[inline(always)]
pub unsafe fn arch_prctl(code: i32, addr: usize) -> i32 {
    #[cfg(target_arch = "x86_64")]
    let r = syscall2(nr::ARCH_PRCTL, code as usize, addr);
    #[cfg(target_arch = "x86")]
    let r = {
        if code == 0x1001 {
            return install_teb_segment(addr);
        }
        0isize
    };
    check_ret(r) as i32
}

static VDSO_CLOCK_GETTIME: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[inline(always)]
pub unsafe fn clock_gettime<T>(clk_id: i32, tp: *mut T) -> i32 {
    #[cfg(target_arch = "x86_64")]
    {
        // Ruta rapida por vDSO de glibc (~15 ns sin entrar al kernel) para QPC/GetTickCount64/wl_pump.
        let mut fp = VDSO_CLOCK_GETTIME.load(core::sync::atomic::Ordering::Relaxed);
        if fp == 0 {
            let sym = crate::posix::dlsym(core::ptr::null_mut(), b"clock_gettime\0".as_ptr());
            if !sym.is_null() {
                fp = sym as usize;
                VDSO_CLOCK_GETTIME.store(fp, core::sync::atomic::Ordering::Relaxed);
            }
        }
        if fp != 0 {
            let f: unsafe extern "C" fn(i32, *mut core::ffi::c_void) -> i32 =
                core::mem::transmute(fp);
            return f(clk_id, tp as *mut core::ffi::c_void);
        }
    }
    check_ret(syscall2(nr::CLOCK_GETTIME, clk_id as usize, tp as usize)) as i32
}

#[inline(always)]
pub unsafe fn clock_nanosleep<T>(
    clk_id: i32,
    flags: i32,
    req: *const T,
    rem: *mut T,
) -> i32 {
    let r = syscall4(nr::CLOCK_NANOSLEEP, clk_id as usize, flags as usize, req as usize, rem as usize);
    if r < 0 { (-r) as i32 } else { 0 }
}

#[inline(always)]
pub unsafe fn nanosleep<T>(req: *const T, rem: *mut T) -> i32 {
    #[cfg(target_arch = "x86_64")]
    {
        check_ret(syscall2(nr::NANOSLEEP, req as usize, rem as usize)) as i32
    }
    #[cfg(target_arch = "x86")]
    {
        let r = syscall4(nr::CLOCK_NANOSLEEP, 0, 0, req as usize, rem as usize);
        if r < 0 {
            set_errno((-r) as i32);
            -1
        } else {
            0
        }
    }
}

#[inline(always)]
pub unsafe fn time(tloc: *mut i64) -> i64 {
    let mut ts = [0i64; 2];
    let _ = clock_gettime(0, ts.as_mut_ptr());
    if !tloc.is_null() {
        *tloc = ts[0];
    }
    ts[0]
}

#[inline(always)]
pub unsafe fn getrandom<T>(buf: *mut T, buflen: usize, flags: u32) -> isize {
    check_ret(syscall3(nr::GETRANDOM, buf as usize, buflen, flags as usize))
}

#[inline(always)]
pub unsafe fn sysinfo<T>(info: *mut T) -> i32 {
    check_ret(syscall1(nr::SYSINFO, info as usize)) as i32
}

#[inline(always)]
pub unsafe fn uname<T>(buf: *mut T) -> i32 {
    check_ret(syscall1(nr::UNAME, buf as usize)) as i32
}

#[inline(always)]
pub unsafe fn sigaction<T>(sig: i32, act: *const T, oldact: *mut T) -> i32 {
    check_ret(syscall4(nr::RT_SIGACTION, sig as usize, act as usize, oldact as usize, 8)) as i32
}

#[inline(always)]
pub unsafe fn sigaltstack<T>(ss: *const T, old_ss: *mut T) -> i32 {
    check_ret(syscall2(nr::SIGALTSTACK, ss as usize, old_ss as usize)) as i32
}
