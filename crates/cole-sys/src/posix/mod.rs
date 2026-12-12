// Superficie POSIX / C unificada en Rust puro + syscalls Linux + ColeHostVtable (~12-16 funciones)
// Permite que NINGÚN crate (excepto cole-hostc-glibc/musl) enlace contra libc.so.6.
use core::ffi::c_void;
use crate::syscall::raw::errno_ptr;
use crate::types::SyncCell;

pub use crate::syscall::fs::{
    AT_FDCWD, O_APPEND, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_EXCL, O_NONBLOCK,
    O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY,
    access, chdir, chmod, close, dup, dup2, fcntl, flock, fstat, fsync,
    ftruncate, futimens, getcwd, ioctl, link, lseek, lstat, memfd_create, mkdir, open,
    openat, pipe, pread, pwrite, read, readlink, rename, rmdir, stat,
    symlink, unlink, utimensat, write,
};
pub use crate::syscall::mem_proc::{
    MAP_32BIT, MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED,
    PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
    arch_prctl, clock_gettime, clock_nanosleep, execve, exit_group, fork,
    getpid, getppid, getrandom, gettid, getuid, kill, madvise, mlock, mmap,
    mprotect, munlock, munmap, nanosleep, prctl, sched_getaffinity,
    sched_getcpu, sched_setaffinity, sched_yield, setpriority, sigaction,
    sigaltstack, sysinfo, tgkill, time, uname, waitpid,
};
pub use crate::syscall::net::{
    accept, bind, connect, getpeername, getsockname, getsockopt, listen,
    poll, recv, recvfrom, select, send, sendto, setsockopt, shutdown, socket,
};
pub use crate::futex::{
    PthreadCond, PthreadMutex, PthreadRwLock, Timespec,
    pthread_cond_broadcast, pthread_cond_destroy, pthread_cond_init,
    pthread_cond_signal, pthread_cond_timedwait, pthread_cond_wait,
    pthread_mutex_destroy, pthread_mutex_init, pthread_mutex_lock,
    pthread_mutex_trylock, pthread_mutex_unlock, pthread_rwlock_destroy,
    pthread_rwlock_init, pthread_rwlock_rdlock, pthread_rwlock_tryrdlock,
    pthread_rwlock_trywrlock, pthread_rwlock_unlock, pthread_rwlock_wrlock,
};
pub use crate::alloc::{
    bcmp, host_calloc as calloc, host_free as free, host_malloc as malloc,
    host_realloc as realloc, lookup_alloc_size as malloc_usable_size,
    memcmp, memcpy, memmove, memset,
};
pub use crate::time_fmt::{Tm, gmtime_r, localtime_r, mktime, strftime, timegm};
pub use crate::stdio_fmt::{
    clearerr, ecvt, fclose, fcvt, fdopen, feof, ferror, fflush, fgetc, fgets,
    fileno, fopen, fputc, fputs, fread, fseeko64, ftello64, fwrite, gcvt,
    pclose, popen, putchar, puts, setvbuf, stderr_ptr, stdin_ptr, stdout_ptr,
    format_f64_into, strtod, strtof, strtol, strtoll, strtoul, strtoull, tmpfile, ungetc, vfscanf_core, vsscanf_core,
};
pub use crate::crypto::{
    EVP_DecodeBlock, EVP_DigestFinal_ex, EVP_DigestInit_ex, EVP_DigestUpdate,
    EVP_EncodeBlock, EVP_MD_CTX_free, EVP_MD_CTX_new, EVP_MD_get_size,
    EVP_get_digestbyname, X509_STORE_CTX_free, X509_STORE_CTX_init,
    X509_STORE_CTX_new, X509_STORE_add_cert, X509_STORE_free, X509_STORE_new,
    X509_STORE_set_default_paths, X509_free, X509_verify_cert, d2i_X509,
};

#[inline(always)]
pub unsafe fn __errno_location() -> *mut i32 {
    errno_ptr()
}

#[inline(always)]
pub unsafe fn exit(status: i32) -> ! {
    exit_group(status)
}

#[inline(always)]
pub unsafe fn _exit(status: i32) -> ! {
    exit_group(status)
}

#[inline(always)]
pub unsafe fn abort() -> ! {
    exit_group(134)
}

#[inline(always)]
pub unsafe fn lseek64(fd: i32, offset: i64, whence: i32) -> i64 {
    lseek(fd, offset, whence)
}

#[inline(always)]
pub unsafe fn ftruncate64(fd: i32, length: i64) -> i32 {
    ftruncate(fd, length)
}

#[inline(always)]
pub unsafe fn usleep(usec: u32) -> i32 {
    let ts = Timespec {
        tv_sec: (usec / 1_000_000) as i64,
        tv_nsec: ((usec % 1_000_000) as i64) * 1000,
    };
    nanosleep(&ts, core::ptr::null_mut())
}

#[inline(always)]
pub unsafe fn isatty(fd: i32) -> i32 {
    let mut termios = [0u8; 64];
    if ioctl(fd, 0x5401, termios.as_mut_ptr() as *mut c_void) == 0 {
        1
    } else {
        0
    }
}

#[inline(always)]
pub unsafe fn tcgetattr<T>(fd: i32, termios_p: *mut T) -> i32 {
    ioctl(fd, 0x5401, termios_p)
}

#[inline(always)]
pub unsafe fn sysconf(name: i32) -> i64 {
    match name {
        30 => 4096, // _SC_PAGESIZE
        84 => {
            // _SC_NPROCESSORS_ONLN via sched_getaffinity
            let mut mask = [0u8; 128];
            if sched_getaffinity(0, mask.len(), mask.as_mut_ptr()) == 0 {
                let mut count = 0i64;
                for &b in &mask {
                    count += b.count_ones() as i64;
                }
                count.max(1)
            } else {
                4
            }
        }
        _ => 4096,
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Stat {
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
    pub st_atim: Timespec,
    pub st_mtim: Timespec,
    pub st_ctim: Timespec,
    pub __glibc_reserved: [i64; 3],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct DlInfo {
    pub dli_fname: *const u8,
    pub dli_fbase: *mut c_void,
    pub dli_sname: *const u8,
    pub dli_saddr: *mut c_void,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct SysInfo {
    pub uptime: isize,
    pub loads: [usize; 3],
    pub totalram: usize,
    pub freeram: usize,
    pub sharedram: usize,
    pub bufferram: usize,
    pub totalswap: usize,
    pub freeswap: usize,
    pub procs: u16,
    pub pad: u16,
    pub totalhigh: usize,
    pub freehigh: usize,
    pub mem_unit: u32,
    pub _f: [u8; 20],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct UtsName {
    pub sysname: [u8; 65],
    pub nodename: [u8; 65],
    pub release: [u8; 65],
    pub version: [u8; 65],
    pub machine: [u8; 65],
    pub domain: [u8; 65],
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

#[repr(C)]
#[derive(Copy, Clone)]
pub struct PollFd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
pub struct StatVfs {
    pub f_bsize: u64,
    pub f_frsize: u64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_favail: u64,
    pub f_fsid: u64,
    pub f_flag: u64,
    pub f_namemax: u64,
    pub __f_spare: [i32; 6],
}

pub unsafe fn statvfs(path: *const u8, buf: *mut StatVfs) -> i32 {
    if path.is_null() || buf.is_null() {
        return -1;
    }
    #[repr(C)]
    struct LinuxStatFs {
        f_type: i64,
        f_bsize: i64,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_fsid: u64,
        f_namelen: i64,
        f_frsize: i64,
        f_flags: i64,
        f_spare: [i64; 4],
    }
    let mut sfs: LinuxStatFs = core::mem::zeroed();
    if crate::syscall::fs::statfs(path, (&mut sfs as *mut LinuxStatFs) as *mut c_void) != 0 {
        return -1;
    }
    (*buf).f_bsize = (sfs.f_bsize.max(4096)) as u64;
    (*buf).f_frsize = (if sfs.f_frsize > 0 { sfs.f_frsize } else { sfs.f_bsize.max(4096) }) as u64;
    (*buf).f_blocks = sfs.f_blocks;
    (*buf).f_bfree = sfs.f_bfree;
    (*buf).f_bavail = sfs.f_bavail;
    (*buf).f_files = sfs.f_files;
    (*buf).f_ffree = sfs.f_ffree;
    (*buf).f_favail = sfs.f_ffree;
    (*buf).f_fsid = sfs.f_fsid;
    (*buf).f_flag = sfs.f_flags as u64;
    (*buf).f_namemax = (sfs.f_namelen.max(255)) as u64;
    0
}

// ===========================================================================
// opendir / readdir / closedir 100% sobre SYS_GETDENTS64 (sin glibc)
// ===========================================================================

#[repr(C)]
#[derive(Copy, Clone)]
pub struct DirEnt {
    pub d_ino: u64,
    pub d_off: i64,
    pub d_reclen: u16,
    pub d_type: u8,
    pub d_name: [u8; 256],
}

#[repr(C)]
struct ColeDirStream {
    fd: i32,
    pos: usize,
    len: usize,
    buf: [u8; 4096],
    cur: DirEnt,
}

pub unsafe fn opendir(name: *const u8) -> *mut c_void {
    if name.is_null() {
        return core::ptr::null_mut();
    }
    let fd = open(name, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if fd < 0 {
        return core::ptr::null_mut();
    }
    let p = calloc(1, core::mem::size_of::<ColeDirStream>()) as *mut ColeDirStream;
    if p.is_null() {
        let _ = close(fd);
        return core::ptr::null_mut();
    }
    (*p).fd = fd;
    p as *mut c_void
}

pub unsafe fn readdir(dirp: *mut c_void) -> *mut DirEnt {
    if dirp.is_null() {
        return core::ptr::null_mut();
    }
    let d = &mut *(dirp as *mut ColeDirStream);
    if d.pos >= d.len {
        let n = crate::syscall::fs::getdents64(d.fd, d.buf.as_mut_ptr(), d.buf.len());
        if n <= 0 {
            return core::ptr::null_mut();
        }
        d.pos = 0;
        d.len = n as usize;
    }
    let base = d.buf.as_ptr().add(d.pos);
    let ino = core::ptr::read_unaligned(base as *const u64);
    let off = core::ptr::read_unaligned(base.add(8) as *const i64);
    let reclen = core::ptr::read_unaligned(base.add(16) as *const u16) as usize;
    let dtype = *base.add(18);
    if reclen < 19 || d.pos + reclen > d.len {
        d.pos = d.len;
        return core::ptr::null_mut();
    }
    d.cur.d_ino = ino;
    d.cur.d_off = off;
    d.cur.d_reclen = reclen as u16;
    d.cur.d_type = dtype;
    d.cur.d_name = [0u8; 256];
    let name_ptr = base.add(19);
    let max_name = (reclen - 19).min(255);
    let mut k = 0usize;
    while k < max_name && *name_ptr.add(k) != 0 {
        d.cur.d_name[k] = *name_ptr.add(k);
        k += 1;
    }
    d.cur.d_name[k] = 0;
    d.pos += reclen;
    &mut d.cur as *mut DirEnt
}

pub unsafe fn closedir(dirp: *mut c_void) -> i32 {
    if dirp.is_null() {
        return -1;
    }
    let d = &mut *(dirp as *mut ColeDirStream);
    let fd = d.fd;
    free(dirp);
    close(fd)
}

// ===========================================================================
// realpath en Rust puro sobre getcwd + readlink + normalización de segmentos
// ===========================================================================

pub unsafe fn realpath(path: *const u8, resolved: *mut u8) -> *mut u8 {
    if path.is_null() || *path == 0 {
        return core::ptr::null_mut();
    }
    let out_buf = if resolved.is_null() {
        malloc(4096) as *mut u8
    } else {
        resolved
    };
    if out_buf.is_null() {
        return core::ptr::null_mut();
    }

    // Si es /proc/self/exe u otro symlink directo, intentar readlink primero
    let mut link_tmp = [0u8; 1024];
    let rl = readlink(path, link_tmp.as_mut_ptr(), link_tmp.len() - 1);
    if rl > 0 && link_tmp[0] == b'/' {
        let n = rl as usize;
        core::ptr::copy_nonoverlapping(link_tmp.as_ptr(), out_buf, n);
        *out_buf.add(n) = 0;
        return out_buf;
    }

    let plen = strlen(path);
    let pslice = core::slice::from_raw_parts(path, plen);
    let mut combined = [0u8; 1024];
    let mut clen = 0usize;
    if pslice[0] != b'/' {
        let mut cwd = [0u8; 512];
        if !getcwd(cwd.as_mut_ptr(), cwd.len()).is_null() {
            let cwlen = strlen(cwd.as_ptr());
            combined[..cwlen].copy_from_slice(&cwd[..cwlen]);
            clen = cwlen;
            if clen == 0 || combined[clen - 1] != b'/' {
                combined[clen] = b'/';
                clen += 1;
            }
        }
    }
    let copy_n = plen.min(combined.len().saturating_sub(clen + 1));
    combined[clen..clen + copy_n].copy_from_slice(&pslice[..copy_n]);
    clen += copy_n;
    combined[clen] = 0;

    // Normalizar '.' y '..'
    let mut stack = [0u8; 1024];
    let mut slen = 0usize;
    for seg in combined[..clen].split(|&b| b == b'/') {
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            while slen > 0 && stack[slen - 1] != b'/' {
                slen -= 1;
            }
            if slen > 0 {
                slen -= 1;
            }
            continue;
        }
        if slen + 1 + seg.len() < stack.len() {
            stack[slen] = b'/';
            slen += 1;
            stack[slen..slen + seg.len()].copy_from_slice(seg);
            slen += seg.len();
        }
    }
    if slen == 0 {
        stack[0] = b'/';
        slen = 1;
    }
    stack[slen] = 0;

    let mut st = [0u8; 144];
    if stat(stack.as_ptr(), st.as_mut_ptr()) != 0 {
        if resolved.is_null() {
            free(out_buf as *mut c_void);
        }
        return core::ptr::null_mut();
    }
    core::ptr::copy_nonoverlapping(stack.as_ptr(), out_buf, slen + 1);
    out_buf
}

// ===========================================================================
// Variables de entorno POSIX (getenv / setenv / unsetenv) sin glibc
// ===========================================================================

const MAX_DYN_ENV: usize = 128;
static DYN_ENV: SyncCell<[[u8; 256]; MAX_DYN_ENV]> = SyncCell::new([[0u8; 256]; MAX_DYN_ENV]);
static PROC_ENV_CACHE: SyncCell<[u8; 8192]> = SyncCell::new([0u8; 8192]);
static PROC_ENV_LEN: SyncCell<usize> = SyncCell::new(0);

unsafe fn ensure_proc_env_loaded() {
    if *PROC_ENV_LEN.get() > 0 {
        return;
    }
    let fd = open(b"/proc/self/environ\0".as_ptr(), O_RDONLY | O_CLOEXEC, 0);
    if fd >= 0 {
        let buf = &mut *PROC_ENV_CACHE.get();
        let n = read(fd, buf.as_mut_ptr(), buf.len() - 2);
        let _ = close(fd);
        if n > 0 {
            *PROC_ENV_LEN.get() = n as usize;
        }
    }
}

pub unsafe fn getenv(name: *const u8) -> *mut u8 {
    if name.is_null() || *name == 0 {
        return core::ptr::null_mut();
    }
    let nlen = strlen(name);
    let key = core::slice::from_raw_parts(name, nlen);

    // 1. Revisar variables modificadas dinámicamente con setenv/putenv
    let dyn_env = &mut *DYN_ENV.get();
    for slot in dyn_env.iter_mut() {
        if slot[0] == 0 {
            continue;
        }
        let slen = strlen(slot.as_ptr());
        if slen > nlen && &slot[..nlen] == key && slot[nlen] == b'=' {
            return slot.as_mut_ptr().add(nlen + 1);
        }
    }

    // 2. Revisar crt_environ compartido en ColeSharedRuntime
    let envp = crate::vtable::crt_environ();
    if !envp.is_null() {
        let mut i = 0usize;
        while i < 512 {
            let entry = *envp.add(i);
            if entry.is_null() {
                break;
            }
            let elen = strlen(entry);
            let eslice = core::slice::from_raw_parts(entry, elen);
            if elen > nlen && &eslice[..nlen] == key && eslice[nlen] == b'=' {
                return entry.add(nlen + 1);
            }
            i += 1;
        }
    }

    // 3. Respaldo contra /proc/self/environ
    ensure_proc_env_loaded();
    let plen = *PROC_ENV_LEN.get();
    let pbuf = &mut *PROC_ENV_CACHE.get();
    let mut pos = 0usize;
    while pos < plen {
        let start = pos;
        while pos < plen && pbuf[pos] != 0 {
            pos += 1;
        }
        let entry = &pbuf[start..pos];
        if entry.len() > nlen && &entry[..nlen] == key && entry[nlen] == b'=' {
            return pbuf.as_mut_ptr().add(start + nlen + 1);
        }
        pos += 1;
    }
    core::ptr::null_mut()
}

pub unsafe fn setenv(name: *const u8, value: *const u8, overwrite: i32) -> i32 {
    if name.is_null() || *name == 0 || value.is_null() {
        return -1;
    }
    let nlen = strlen(name);
    let vlen = strlen(value);
    if nlen + 1 + vlen >= 255 {
        return -1;
    }
    let key = core::slice::from_raw_parts(name, nlen);
    let dyn_env = &mut *DYN_ENV.get();
    let mut free_idx = MAX_DYN_ENV;
    for (idx, slot) in dyn_env.iter_mut().enumerate() {
        if slot[0] == 0 {
            if free_idx == MAX_DYN_ENV {
                free_idx = idx;
            }
            continue;
        }
        let slen = strlen(slot.as_ptr());
        if slen > nlen && &slot[..nlen] == key && slot[nlen] == b'=' {
            if overwrite == 0 {
                return 0;
            }
            slot[nlen + 1..nlen + 1 + vlen].copy_from_slice(core::slice::from_raw_parts(value, vlen));
            slot[nlen + 1 + vlen] = 0;
            return 0;
        }
    }
    if free_idx < MAX_DYN_ENV {
        let slot = &mut dyn_env[free_idx];
        slot[..nlen].copy_from_slice(key);
        slot[nlen] = b'=';
        slot[nlen + 1..nlen + 1 + vlen].copy_from_slice(core::slice::from_raw_parts(value, vlen));
        slot[nlen + 1 + vlen] = 0;
        return 0;
    }
    -1
}

pub unsafe fn unsetenv(name: *const u8) -> i32 {
    if name.is_null() || *name == 0 {
        return -1;
    }
    let nlen = strlen(name);
    let key = core::slice::from_raw_parts(name, nlen);
    let dyn_env = &mut *DYN_ENV.get();
    for slot in dyn_env.iter_mut() {
        if slot[0] != 0 {
            let slen = strlen(slot.as_ptr());
            if slen > nlen && &slot[..nlen] == key && slot[nlen] == b'=' {
                slot[0] = 0;
            }
        }
    }
    0
}

// ===========================================================================
// Funciones de red y orden de bytes en Rust puro
// ===========================================================================

#[inline(always)]
pub fn htons(h: u16) -> u16 { h.to_be() }
#[inline(always)]
pub fn htonl(h: u32) -> u32 { h.to_be() }
#[inline(always)]
pub fn ntohs(n: u16) -> u16 { u16::from_be(n) }
#[inline(always)]
pub fn ntohl(n: u32) -> u32 { u32::from_be(n) }

pub unsafe fn gethostname(name: *mut u8, len: usize) -> i32 {
    if name.is_null() || len == 0 {
        return -1;
    }
    let mut uts = [0u8; 390];
    if uname(uts.as_mut_ptr() as *mut c_void) == 0 {
        let node = &uts[65..130];
        let nlen = node.iter().position(|&b| b == 0).unwrap_or(64).min(len - 1);
        core::ptr::copy_nonoverlapping(node.as_ptr(), name, nlen);
        *name.add(nlen) = 0;
        0
    } else {
        let def = b"coletitas";
        let n = def.len().min(len - 1);
        core::ptr::copy_nonoverlapping(def.as_ptr(), name, n);
        *name.add(n) = 0;
        0
    }
}

pub unsafe fn inet_pton<T>(af: i32, src: *const u8, dst: *mut T) -> i32 {
    if src.is_null() || dst.is_null() {
        return 0;
    }
    let len = strlen(src);
    let s = core::slice::from_raw_parts(src, len);
    if af == 2 {
        // AF_INET
        let mut octets = [0u8; 4];
        let mut idx = 0usize;
        for part in s.split(|&b| b == b'.') {
            if idx >= 4 || part.is_empty() {
                return 0;
            }
            let mut val = 0u32;
            for &c in part {
                if !c.is_ascii_digit() { return 0; }
                val = val * 10 + (c - b'0') as u32;
                if val > 255 { return 0; }
            }
            octets[idx] = val as u8;
            idx += 1;
        }
        if idx != 4 { return 0; }
        core::ptr::copy_nonoverlapping(octets.as_ptr(), dst as *mut u8, 4);
        1
    } else {
        0
    }
}

pub unsafe fn inet_ntop<T>(af: i32, src: *const T, dst: *mut u8, size: u32) -> *const u8 {
    if src.is_null() || dst.is_null() || size < 16 {
        return core::ptr::null();
    }
    if af == 2 {
        let b = core::slice::from_raw_parts(src as *const u8, 4);
        let mut pos = 0usize;
        for i in 0..4 {
            if i > 0 {
                *dst.add(pos) = b'.';
                pos += 1;
            }
            let mut v = b[i];
            if v >= 100 {
                *dst.add(pos) = b'0' + (v / 100);
                pos += 1;
                v %= 100;
                *dst.add(pos) = b'0' + (v / 10);
                pos += 1;
                v %= 10;
            } else if v >= 10 {
                *dst.add(pos) = b'0' + (v / 10);
                pos += 1;
                v %= 10;
            }
            *dst.add(pos) = b'0' + v;
            pos += 1;
        }
        *dst.add(pos) = 0;
        dst
    } else {
        core::ptr::null()
    }
}

// ===========================================================================
// Las ~12-16 funciones de ColeHostVtable (dlfcn, pthread lifecycle, getaddrinfo)
// ===========================================================================

#[inline(always)]
pub unsafe fn dlopen(filename: *const u8, flags: i32) -> *mut c_void {
    (crate::vtable::host_vtable().dlopen)(filename, flags)
}

#[inline(always)]
pub unsafe fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void {
    (crate::vtable::host_vtable().dlsym)(handle, symbol)
}

#[inline(always)]
pub unsafe fn dlclose(handle: *mut c_void) -> i32 {
    (crate::vtable::host_vtable().dlclose)(handle)
}

#[inline(always)]
pub unsafe fn strlen<T>(s: *const T) -> usize {
    crate::alloc::strlen(s as *const u8)
}

#[inline(always)]
pub unsafe fn dladdr<T>(addr: *const c_void, info: *mut T) -> i32 {
    (crate::vtable::host_vtable().dladdr)(addr, info as *mut c_void)
}

#[inline(always)]
pub unsafe fn dlerror() -> *mut i8 {
    core::ptr::null_mut()
}

#[inline(always)]
pub unsafe fn pthread_create(
    thread: *mut usize,
    attr: *const c_void,
    start: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
    arg: *mut c_void,
) -> i32 {
    (crate::vtable::host_vtable().pthread_create)(thread, attr, start, arg)
}

#[inline(always)]
pub unsafe fn pthread_join(thread: usize, retval: *mut *mut c_void) -> i32 {
    (crate::vtable::host_vtable().pthread_join)(thread, retval)
}

#[inline(always)]
pub unsafe fn pthread_detach(thread: usize) -> i32 {
    (crate::vtable::host_vtable().pthread_detach)(thread)
}

#[inline(always)]
pub unsafe fn pthread_self() -> usize {
    (crate::vtable::host_vtable().pthread_self)()
}

#[inline(always)]
pub unsafe fn pthread_exit(retval: *mut c_void) -> ! {
    (crate::vtable::host_vtable().pthread_exit)(retval)
}

#[inline(always)]
pub unsafe fn pthread_getattr_np<T>(_thread: usize, _attr: *mut T) -> i32 {
    -1
}

#[inline(always)]
pub unsafe fn pthread_attr_getstack<T>(
    _attr: *const T,
    stackaddr: *mut *mut c_void,
    stacksize: *mut usize,
) -> i32 {
    if !stackaddr.is_null() { *stackaddr = core::ptr::null_mut(); }
    if !stacksize.is_null() { *stacksize = 0; }
    -1
}

#[inline(always)]
pub unsafe fn pthread_attr_destroy<T>(_attr: *mut T) -> i32 {
    0
}

#[inline(always)]
pub unsafe fn pthread_setschedparam<T>(_thread: usize, _policy: i32, _param: *const T) -> i32 {
    0
}

#[inline(always)]
pub unsafe fn pthread_getschedparam<T>(_thread: usize, policy: *mut i32, param: *mut T) -> i32 {
    if !policy.is_null() { *policy = 0; }
    if !param.is_null() { *(param as *mut i32) = 0; }
    0
}

#[inline(always)]
pub unsafe fn pthread_setaffinity_np(_thread: usize, cpusetsize: usize, cpuset: *const u8) -> i32 {
    sched_setaffinity(0, cpusetsize, cpuset)
}

#[inline(always)]
pub unsafe fn getaddrinfo<T>(
    node: *const u8,
    service: *const u8,
    hints: *const T,
    res: *mut *mut T,
) -> i32 {
    (crate::vtable::host_vtable().getaddrinfo)(node, service, hints as *const c_void, res as *mut *mut c_void)
}

#[inline(always)]
pub unsafe fn freeaddrinfo<T>(res: *mut T) {
    (crate::vtable::host_vtable().freeaddrinfo)(res as *mut c_void)
}

#[inline(always)]
pub unsafe fn getnameinfo(
    sa: *const u8,
    salen: u32,
    host: *mut u8,
    hostlen: u32,
    serv: *mut u8,
    servlen: u32,
    flags: i32,
) -> i32 {
    (crate::vtable::host_vtable().getnameinfo)(sa, salen, host, hostlen, serv, servlen, flags)
}

// Helpers C adicionales libres de glibc
pub unsafe fn strerror(errnum: i32) -> *const u8 {
    match errnum {
        0 => b"Success\0".as_ptr(),
        1 => b"Operation not permitted\0".as_ptr(),
        2 => b"No such file or directory\0".as_ptr(),
        5 => b"Input/output error\0".as_ptr(),
        9 => b"Bad file descriptor\0".as_ptr(),
        11 => b"Resource temporarily unavailable\0".as_ptr(),
        12 => b"Cannot allocate memory\0".as_ptr(),
        13 => b"Permission denied\0".as_ptr(),
        17 => b"File exists\0".as_ptr(),
        20 => b"Not a directory\0".as_ptr(),
        21 => b"Is a directory\0".as_ptr(),
        22 => b"Invalid argument\0".as_ptr(),
        28 => b"No space left on device\0".as_ptr(),
        34 => b"Numerical result out of range\0".as_ptr(),
        _ => b"Unknown error\0".as_ptr(),
    }
}

pub unsafe fn setlocale(_category: i32, _locale: *const u8) -> *mut u8 {
    b"C.UTF-8\0".as_ptr() as *mut u8
}

#[inline(always)]
pub fn tolower(c: i32) -> i32 {
    if (c as u8).is_ascii_uppercase() { c + 32 } else { c }
}

#[inline(always)]
pub fn toupper(c: i32) -> i32 {
    if (c as u8).is_ascii_lowercase() { c - 32 } else { c }
}

pub unsafe fn posix_memalign(memptr: *mut *mut c_void, alignment: usize, size: usize) -> i32 {
    if memptr.is_null() {
        return 22;
    }
    let align = alignment.max(16);
    let total = size.saturating_add(align + 16);
    let raw = malloc(total);
    if raw.is_null() {
        return 12;
    }
    let aligned = ((raw as usize) + 16 + (align - 1)) & !(align - 1);
    *((aligned - 8) as *mut usize) = raw as usize;
    *memptr = aligned as *mut c_void;
    0
}

pub unsafe fn strcpy(dest: *mut u8, src: *const u8) -> *mut u8 {
    if dest.is_null() || src.is_null() {
        return dest;
    }
    let mut i = 0usize;
    loop {
        let b = *src.add(i);
        *dest.add(i) = b;
        if b == 0 {
            break;
        }
        i += 1;
    }
    dest
}

pub unsafe fn strcmp(s1: *const u8, s2: *const u8) -> i32 {
    if s1.is_null() || s2.is_null() {
        return 0;
    }
    let mut i = 0usize;
    loop {
        let a = *s1.add(i);
        let b = *s2.add(i);
        if a != b || a == 0 {
            return (a as i32) - (b as i32);
        }
        i += 1;
    }
}

pub unsafe fn strncmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    if n == 0 || s1.is_null() || s2.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while i < n {
        let a = *s1.add(i);
        let b = *s2.add(i);
        if a != b || a == 0 {
            return (a as i32) - (b as i32);
        }
        i += 1;
    }
    0
}

pub unsafe fn strdup(s: *const u8) -> *mut u8 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let len = strlen(s);
    let p = malloc(len + 1) as *mut u8;
    if !p.is_null() {
        core::ptr::copy_nonoverlapping(s, p, len);
        *p.add(len) = 0;
    }
    p
}

pub unsafe fn getpwuid_r<T>(
    uid: u32,
    pwd: *mut T,
    buf: *mut u8,
    buflen: usize,
    result: *mut *mut T,
) -> i32 {
    if pwd.is_null() || buf.is_null() || buflen < 64 || result.is_null() {
        return -1;
    }
    #[repr(C)]
    struct Passwd {
        pw_name: *mut u8,
        pw_passwd: *mut u8,
        pw_uid: u32,
        pw_gid: u32,
        dir: *mut u8,
        shell: *mut u8,
    }
    let user_env = getenv(b"USER\0".as_ptr());
    let name_bytes: &[u8] = if !user_env.is_null() && *user_env != 0 {
        core::slice::from_raw_parts(user_env, strlen(user_env).min(30))
    } else {
        b"coletitas"
    };
    core::ptr::copy_nonoverlapping(name_bytes.as_ptr(), buf, name_bytes.len());
    *buf.add(name_bytes.len()) = 0;
    let p = &mut *(pwd as *mut Passwd);
    p.pw_name = buf;
    p.pw_passwd = buf.add(name_bytes.len());
    p.pw_uid = uid;
    p.pw_gid = uid;
    p.dir = buf.add(name_bytes.len());
    p.shell = buf.add(name_bytes.len());
    *result = pwd;
    0
}

pub unsafe fn raise(sig: i32) -> i32 {
    tgkill(getpid(), gettid(), sig)
}

pub unsafe fn signal(_sig: i32, handler: usize) -> usize {
    handler
}

// ============================================================================
// Conversión de rutas Windows (DOS/UTF-16/ANSI) -> Unix con resolución case-insensitive
// ============================================================================

pub fn utf16_zlen(p: *const u16) -> usize {
    if p.is_null() {
        return 0;
    }
    let mut i = 0usize;
    unsafe {
        while *p.add(i) != 0 {
            i += 1;
            if i > 32768 {
                break;
            }
        }
    }
    i
}

unsafe fn resolve_unix_path_case_inplace(out: &mut [u8], len: usize) {
    if len == 0 || len + 1 >= out.len() {
        return;
    }
    let mut st = [0u8; 144];
    if stat(out.as_ptr(), st.as_mut_ptr()) == 0 {
        return;
    }
    let mut i = if out[0] == b'/' { 1usize } else { 0usize };
    while i < len {
        while i < len && out[i] == b'/' {
            i += 1;
        }
        if i >= len {
            break;
        }
        let comp_start = i;
        while i < len && out[i] != b'/' {
            i += 1;
        }
        let comp_end = i;
        let comp_len = comp_end - comp_start;
        let saved_end = out[comp_end];
        out[comp_end] = 0;
        let exists = stat(out.as_ptr(), st.as_mut_ptr()) == 0;
        out[comp_end] = saved_end;
        if !exists {
            let mut dir_path = [0u8; 1024];
            if comp_start == 0 {
                dir_path[0] = b'.';
                dir_path[1] = 0;
            } else if comp_start == 1 && out[0] == b'/' {
                dir_path[0] = b'/';
                dir_path[1] = 0;
            } else {
                let dlen = (comp_start - 1).min(dir_path.len() - 1);
                dir_path[..dlen].copy_from_slice(&out[..dlen]);
                dir_path[dlen] = 0;
            }
            let d = opendir(dir_path.as_ptr());
            if !d.is_null() {
                loop {
                    let ent = readdir(d);
                    if ent.is_null() {
                        break;
                    }
                    let mut nlen = 0usize;
                    while nlen < 255 && (*ent).d_name[nlen] != 0 {
                        nlen += 1;
                    }
                    let name: &[u8] = core::slice::from_raw_parts(
                        core::ptr::addr_of!((*ent).d_name) as *const u8,
                        nlen,
                    );
                    if nlen == comp_len && name.eq_ignore_ascii_case(&out[comp_start..comp_end]) {
                        out[comp_start..comp_end].copy_from_slice(name);
                        break;
                    }
                }
                let _ = closedir(d);
            }
        }
    }
}

fn rewrite_special_dos_device(out: &mut [u8], len: usize) -> Option<usize> {
    if out.len() < 16 {
        return None;
    }
    let s = &out[..len];
    if s.eq_ignore_ascii_case(b"nul") || s.eq_ignore_ascii_case(b"/nul") {
        let dev = b"/dev/null\0";
        out[..dev.len()].copy_from_slice(dev);
        return Some(dev.len() - 1);
    }
    if s.eq_ignore_ascii_case(b"conin$") || s.eq_ignore_ascii_case(b"/conin$") {
        let dev = b"/dev/stdin\0";
        out[..dev.len()].copy_from_slice(dev);
        return Some(dev.len() - 1);
    }
    if s.eq_ignore_ascii_case(b"con")
        || s.eq_ignore_ascii_case(b"/con")
        || s.eq_ignore_ascii_case(b"conout$")
        || s.eq_ignore_ascii_case(b"/conout$")
    {
        let dev = b"/dev/stdout\0";
        out[..dev.len()].copy_from_slice(dev);
        return Some(dev.len() - 1);
    }
    None
}

pub fn utf16_to_unix(path: *const u16, out: &mut [u8]) -> bool {
    if path.is_null() || out.len() < 2 {
        return false;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    unsafe {
        if (*path == b'\\' as u16 || *path == b'/' as u16)
            && (*path.add(1) == b'\\' as u16 || *path.add(1) == b'/' as u16 || *path.add(1) == b'?' as u16)
            && (*path.add(2) == b'?' as u16 || *path.add(2) == b'.' as u16)
            && (*path.add(3) == b'\\' as u16 || *path.add(3) == b'/' as u16)
        {
            i = 4;
        }
        if *path.add(i) >= b'A' as u16
            && *path.add(i) <= b'z' as u16
            && *path.add(i + 1) == b':' as u16
        {
            i += 2;
            if *path.add(i) == b'\\' as u16 || *path.add(i) == b'/' as u16 {
                out[o] = b'/';
                o += 1;
                i += 1;
            } else {
                out[o] = b'.';
                o += 1;
            }
        }
        while o + 4 < out.len() {
            let w = *path.add(i);
            if w == 0 {
                break;
            }
            if w == b'\\' as u16 {
                out[o] = b'/';
                o += 1;
            } else if w < 128 {
                out[o] = w as u8;
                o += 1;
            } else if w < 0x800 {
                out[o] = 0xC0 | (w >> 6) as u8;
                out[o + 1] = 0x80 | (w & 0x3F) as u8;
                o += 2;
            } else if (0xD800..=0xDBFF).contains(&w) {
                let w2 = *path.add(i + 1);
                if (0xDC00..=0xDFFF).contains(&w2) {
                    let cp = 0x10000u32 + (((w as u32 - 0xD800) << 10) | (w2 as u32 - 0xDC00));
                    out[o] = 0xF0 | ((cp >> 18) & 0x07) as u8;
                    out[o + 1] = 0x80 | ((cp >> 12) & 0x3F) as u8;
                    out[o + 2] = 0x80 | ((cp >> 6) & 0x3F) as u8;
                    out[o + 3] = 0x80 | (cp & 0x3F) as u8;
                    o += 4;
                    i += 1;
                } else {
                    out[o] = b'?';
                    o += 1;
                }
            } else {
                out[o] = 0xE0 | (w >> 12) as u8;
                out[o + 1] = 0x80 | ((w >> 6) & 0x3F) as u8;
                out[o + 2] = 0x80 | (w & 0x3F) as u8;
                o += 3;
            }
            i += 1;
        }
        out[o] = 0;
        if rewrite_special_dos_device(out, o).is_some() {
            return true;
        }
        resolve_unix_path_case_inplace(out, o);
    }
    true
}

pub fn ansi_to_unix(path: *const u8, out: &mut [u8]) -> bool {
    if path.is_null() || out.len() < 2 {
        return false;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    unsafe {
        if (*path == b'\\' || *path == b'/')
            && (*path.add(1) == b'\\' || *path.add(1) == b'/' || *path.add(1) == b'?')
            && (*path.add(2) == b'?' || *path.add(2) == b'.')
            && (*path.add(3) == b'\\' || *path.add(3) == b'/')
        {
            i = 4;
        }
        if *path.add(i) != 0 && *path.add(i + 1) == b':' {
            i += 2;
            if *path.add(i) == b'\\' || *path.add(i) == b'/' {
                out[o] = b'/';
                o += 1;
                i += 1;
            } else {
                out[o] = b'.';
                o += 1;
            }
        }
        while o + 1 < out.len() {
            let c = *path.add(i);
            if c == 0 {
                break;
            }
            out[o] = if c == b'\\' { b'/' } else { c };
            o += 1;
            i += 1;
        }
        out[o] = 0;
        if rewrite_special_dos_device(out, o).is_some() {
            return true;
        }
        resolve_unix_path_case_inplace(out, o);
    }
    true
}

pub fn win_path_w_to_unix_buf(path: *const u16, out: &mut [u8]) -> usize {
    if !utf16_to_unix(path, out) {
        return 0;
    }
    let mut len = 0usize;
    while len < out.len() && out[len] != 0 {
        len += 1;
    }
    len
}

pub fn win_path_a_to_unix_buf(path: *const u8, out: &mut [u8]) -> usize {
    if !ansi_to_unix(path, out) {
        return 0;
    }
    let mut len = 0usize;
    while len < out.len() && out[len] != 0 {
        len += 1;
    }
    len
}

