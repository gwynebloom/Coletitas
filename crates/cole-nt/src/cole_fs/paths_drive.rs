// KERNEL32 filesystem — puentes glibc + paths DOS→Unix (Cole).

use crate::types::{get_last_error, set_last_error, ColeHandle};
use crate::SyncCell;
use core::ffi::c_void;
use core::ptr;

// ---------------------------------------------------------------------------
// libc
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn open(path: *const u8, flags: i32, mode: u32) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    fn lseek(fd: i32, off: i64, whence: i32) -> i64;
    fn ftruncate(fd: i32, len: i64) -> i32;
    fn fsync(fd: i32) -> i32;
    fn fstat(fd: i32, st: *mut Stat) -> i32;
    fn stat(path: *const u8, st: *mut Stat) -> i32;
    fn unlink(path: *const u8) -> i32;
    fn rmdir(path: *const u8) -> i32;
    fn mkdir(path: *const u8, mode: u32) -> i32;
    fn rename(old: *const u8, new: *const u8) -> i32;
    fn getcwd(buf: *mut u8, size: usize) -> *mut u8;
    fn chdir(path: *const u8) -> i32;
    fn realpath(path: *const u8, resolved: *mut u8) -> *mut u8;
    fn free(p: *mut c_void);
    fn getenv(name: *const u8) -> *mut u8;
    fn opendir(name: *const u8) -> *mut c_void;
    fn readdir(dir: *mut c_void) -> *mut DirEnt;
    fn closedir(dir: *mut c_void) -> i32;
    fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn memfd_create(name: *const u8, flags: u32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn utimensat(dirfd: i32, path: *const u8, times: *const Timespec, flags: i32) -> i32;
    fn statvfs(path: *const u8, buf: *mut StatVfs) -> i32;
    fn chmod(path: *const u8, mode: u32) -> i32;
    fn strerror(err: i32) -> *const u8;
    fn __errno_location() -> *mut i32;
}

const O_RDONLY: i32 = 0;
const O_WRONLY: i32 = 1;
const O_RDWR: i32 = 2;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_TRUNC: i32 = 0o1000;
const O_APPEND: i32 = 0o2000;
const O_CLOEXEC: i32 = 0o2000000;

const SEEK_SET: i32 = 0;
const SEEK_CUR: i32 = 1;
const SEEK_END: i32 = 2;

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_SHARED: i32 = 1;
const MAP_FAILED: usize = !0;

const AT_FDCWD: i32 = -100;

#[repr(C)]
#[derive(Copy, Clone)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
struct Stat {
    // glibc x86_64 layout (simplified fields we use)
    st_dev: u64,
    st_ino: u64,
    st_nlink: u64,
    st_mode: u32,
    st_uid: u32,
    st_gid: u32,
    __pad0: u32,
    st_rdev: u64,
    st_size: i64,
    st_blksize: i64,
    st_blocks: i64,
    st_atim: Timespec,
    st_mtim: Timespec,
    st_ctim: Timespec,
    __glibc_reserved: [i64; 3],
}

#[repr(C)]
struct StatVfs {
    f_bsize: u64,
    f_frsize: u64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: u64,
    f_files: u64,
    f_ffree: u64,
    f_favail: u64,
    f_fsid: u64,
    f_flag: u64,
    f_namemax: u64,
    __f_spare: [i32; 6],
}

#[repr(C)]
struct DirEnt {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
    d_name: [u8; 256],
}

// Win32
const INVALID_HANDLE_VALUE: isize = -1;
const INVALID_FILE_ATTRIBUTES: u32 = 0xFFFF_FFFF;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_ATTRIBUTE_READONLY: u32 = 0x1;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_NEW: u32 = 1;
const CREATE_ALWAYS: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const OPEN_ALWAYS: u32 = 4;
const TRUNCATE_EXISTING: u32 = 5;

const FILE_BEGIN: u32 = 0;
const FILE_CURRENT: u32 = 1;
const FILE_END: u32 = 2;

const FILE_TYPE_UNKNOWN: u32 = 0;
const FILE_TYPE_DISK: u32 = 1;
const FILE_TYPE_CHAR: u32 = 2;
const FILE_TYPE_PIPE: u32 = 3;

const ERROR_SUCCESS: u32 = 0;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_NO_MORE_FILES: u32 = 18;
const ERROR_DIRECTORY: u32 = 267;

const MAX_PATH: usize = 260;

// ---------------------------------------------------------------------------
// Handles FS
// ---------------------------------------------------------------------------

const SLOT_FREE: u32 = 0;
const SLOT_FILE: u32 = 1;
const SLOT_DIR: u32 = 2;
const SLOT_MAP: u32 = 3;
const MAX_SLOTS: usize = 4096;

#[derive(Copy, Clone)]
struct FsSlot {
    kind: u32,
    fd: i32,
    dir: *mut c_void,
    map_addr: *mut c_void,
    map_len: usize,
    /// protecciones máximas permitidas del mapping (PROT_*)
    map_prot: i32,
    /// referencias al mapping (CreateFileMapping/OpenFileMapping con nombre)
    map_refs: u32,
    /// patrón Find* (nombre de archivo, no path)
    pattern: [u8; 256],
}

static FS: SyncCell<[FsSlot; MAX_SLOTS]> = SyncCell::new(
    [FsSlot {
        kind: SLOT_FREE,
        fd: -1,
        dir: ptr::null_mut(),
        map_addr: ptr::null_mut(),
        map_len: 0,
        map_prot: 0,
        map_refs: 0,
        pattern: [0; 256],
    }; MAX_SLOTS],
);

fn errno_win() -> u32 {
    unsafe {
        let e = *__errno_location();
        match e {
            2 => ERROR_FILE_NOT_FOUND,
            13 => ERROR_ACCESS_DENIED,
            17 => ERROR_ALREADY_EXISTS,
            20 => ERROR_DIRECTORY,
            _ => ERROR_PATH_NOT_FOUND,
        }
    }
}

fn alloc_slot(kind: u32) -> Option<usize> {
    unsafe {
        let t = &mut *FS.get();
        if kind == SLOT_FILE {
            if let Some(i) = crate::cole_ipc::alloc_shared_fs_slot_index() {
                if i > 0 && i < MAX_SLOTS && t[i].kind == SLOT_FREE {
                    t[i].kind = kind;
                    t[i].fd = -1;
                    t[i].dir = ptr::null_mut();
                    t[i].map_addr = ptr::null_mut();
                    t[i].map_len = 0;
                    t[i].map_prot = 0;
                    t[i].map_refs = 0;
                    t[i].pattern = [0; 256];
                    return Some(i);
                }
            }
        }
        for i in 1..MAX_SLOTS {
            if t[i].kind == SLOT_FREE {
                t[i].kind = kind;
                t[i].fd = -1;
                t[i].dir = ptr::null_mut();
                t[i].map_addr = ptr::null_mut();
                t[i].map_len = 0;
                t[i].map_prot = 0;
                t[i].map_refs = 0;
                t[i].pattern = [0; 256];
                return Some(i);
            }
        }
    }
    None
}

fn handle_of(i: usize) -> ColeHandle {
    (0x4000_0000usize | i) as ColeHandle
}

fn index_of(h: ColeHandle) -> Option<usize> {
    let v = h as usize;
    let i = if (v & 0xFFFF_0000) == 0x4000_0000 {
        v & 0xFFFF
    } else {
        return None;
    };
    if i == 0 || i >= MAX_SLOTS {
        return None;
    }
    unsafe {
        if (*FS.get())[i].kind == SLOT_FREE {
            None
        } else {
            Some(i)
        }
    }
}

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

fn utf16_zlen(p: *const u16) -> usize {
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

const CASE_CACHE_SLOTS: usize = 128;
const CASE_CACHE_MAX_LEN: usize = 256;

#[derive(Copy, Clone)]
struct CaseCacheEntry {
    hash: u64,
    len: u16,
    resolved: [u8; CASE_CACHE_MAX_LEN],
}

static CASE_CACHE_LOCK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static CASE_CACHE: SyncCell<[CaseCacheEntry; CASE_CACHE_SLOTS]> = SyncCell::new(
    [CaseCacheEntry {
        hash: 0,
        len: 0,
        resolved: [0; CASE_CACHE_MAX_LEN],
    }; CASE_CACHE_SLOTS],
);

#[inline]
fn hash_path_ci(s: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s {
        let c = if b >= b'A' && b <= b'Z' { b + 32 } else { b };
        h = (h ^ c as u64).wrapping_mul(0x0100_0000_01b3);
    }
    if h == 0 { 1 } else { h }
}

unsafe fn resolve_unix_path_case_inplace(out: &mut [u8], len: usize) {
    if len == 0 || len + 1 >= out.len() {
        return;
    }
    let mut st = core::mem::zeroed::<Stat>();
    if stat(out.as_ptr(), &mut st) == 0 {
        return;
    }

    // 1) Consulta rapida en cache case-insensitive (evita opendir/readdir repetidos).
    let cacheable = len < CASE_CACHE_MAX_LEN;
    let h = if cacheable { hash_path_ci(&out[..len]) } else { 0 };
    if cacheable {
        let slot = (h as usize) & (CASE_CACHE_SLOTS - 1);
        if CASE_CACHE_LOCK
            .compare_exchange(
                0,
                1,
                core::sync::atomic::Ordering::Acquire,
                core::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
        {
            let e = &(*CASE_CACHE.get())[slot];
            let hit = e.hash == h && (e.len as usize) == len;
            if hit {
                out[..len].copy_from_slice(&e.resolved[..len]);
                out[len] = 0;
            }
            CASE_CACHE_LOCK.store(0, core::sync::atomic::Ordering::Release);
            if hit && stat(out.as_ptr(), &mut st) == 0 {
                return;
            }
        }
    }

    // 2) Resolucion componente por componente con corte temprano si un padre no existe.
    let mut i = if out[0] == b'/' { 1usize } else { 0usize };
    let mut all_ok = true;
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
        let exists = stat(out.as_ptr(), &mut st) == 0;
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
            let mut found = false;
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
                    if nlen == comp_len
                        && name.eq_ignore_ascii_case(&out[comp_start..comp_end])
                    {
                        out[comp_start..comp_end].copy_from_slice(name);
                        found = true;
                        break;
                    }
                }
                let _ = closedir(d);
            }
            if !found {
                all_ok = false;
                break;
            }
        }
    }

    // 3) Guardar en cache si resolvio completamente.
    if cacheable && all_ok && stat(out.as_ptr(), &mut st) == 0 {
        let slot = (h as usize) & (CASE_CACHE_SLOTS - 1);
        if CASE_CACHE_LOCK
            .compare_exchange(
                0,
                1,
                core::sync::atomic::Ordering::Acquire,
                core::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
        {
            let e = &mut (*CASE_CACHE.get())[slot];
            e.hash = h;
            e.len = len as u16;
            e.resolved[..len].copy_from_slice(&out[..len]);
            CASE_CACHE_LOCK.store(0, core::sync::atomic::Ordering::Release);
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
        // skip \\?\ o \\.\
        if (*path == b'\\' as u16 || *path == b'/' as u16)
            && (*path.add(1) == b'\\' as u16 || *path.add(1) == b'/' as u16 || *path.add(1) == b'?' as u16)
            && (*path.add(2) == b'?' as u16 || *path.add(2) == b'.' as u16)
            && (*path.add(3) == b'\\' as u16 || *path.add(3) == b'/' as u16)
        {
            i = 4;
        }
        // C:\... → /...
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
        if *path.add(i) != 0
            && *path.add(i + 1) == b':'
        {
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

fn utf8_slice_to_utf16(src: &[u8], out: *mut u16, max_chars: usize, slash_to_backslash: bool) -> usize {
    if out.is_null() || max_chars == 0 {
        return 0;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    let len = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    unsafe {
        while i < len && o + 1 < max_chars {
            let b0 = src[i];
            if b0 < 0x80 {
                *out.add(o) = if slash_to_backslash && b0 == b'/' {
                    b'\\' as u16
                } else {
                    b0 as u16
                };
                o += 1;
                i += 1;
            } else if (b0 & 0xE0) == 0xC0 && i + 1 < len {
                let cp = (((b0 & 0x1F) as u16) << 6) | ((src[i + 1] & 0x3F) as u16);
                *out.add(o) = cp;
                o += 1;
                i += 2;
            } else if (b0 & 0xF0) == 0xE0 && i + 2 < len {
                let cp = (((b0 & 0x0F) as u16) << 12)
                    | (((src[i + 1] & 0x3F) as u16) << 6)
                    | ((src[i + 2] & 0x3F) as u16);
                *out.add(o) = cp;
                o += 1;
                i += 3;
            } else if (b0 & 0xF8) == 0xF0 && i + 3 < len && o + 2 < max_chars {
                let cp = (((b0 & 0x07) as u32) << 18)
                    | (((src[i + 1] & 0x3F) as u32) << 12)
                    | (((src[i + 2] & 0x3F) as u32) << 6)
                    | ((src[i + 3] & 0x3F) as u32);
                let v = cp.saturating_sub(0x10000);
                *out.add(o) = (0xD800 | ((v >> 10) & 0x3FF)) as u16;
                *out.add(o + 1) = (0xDC00 | (v & 0x3FF)) as u16;
                o += 2;
                i += 4;
            } else {
                *out.add(o) = b0 as u16;
                o += 1;
                i += 1;
            }
        }
        *out.add(o) = 0;
    }
    o
}

fn unix_to_utf16(unix: &[u8], out: *mut u16, max_chars: usize) -> usize {
    if out.is_null() || max_chars == 0 {
        return 0;
    }
    let mut o = 0usize;
    unsafe {
        if !unix.is_empty() && unix[0] == b'/' {
            if o + 3 < max_chars {
                *out.add(o) = b'C' as u16;
                *out.add(o + 1) = b':' as u16;
                o += 2;
            }
        }
        let written = utf8_slice_to_utf16(unix, out.add(o), max_chars.saturating_sub(o), true);
        o + written
    }
}

fn mode_to_attrs(mode: u32) -> u32 {
    const S_IFMT: u32 = 0o170000;
    const S_IFDIR: u32 = 0o040000;
    const S_IWUSR: u32 = 0o200;
    let mut a = FILE_ATTRIBUTE_ARCHIVE;
    if mode & S_IFMT == S_IFDIR {
        a = FILE_ATTRIBUTE_DIRECTORY;
    } else {
        a |= FILE_ATTRIBUTE_NORMAL;
    }
    if mode & S_IWUSR == 0 {
        a |= FILE_ATTRIBUTE_READONLY;
    }
    a
}

fn unix_to_filetime(sec: i64, nsec: i64) -> u64 {
    // FILETIME: 100ns since 1601-01-01
    // Unix: sec since 1970-01-01
    let epochs = 11644473600i64;
    let t = (sec + epochs) * 10_000_000 + (nsec / 100);
    t as u64
}

fn filetime_to_unix(ft: u64) -> (i64, i64) {
    let epochs = 11644473600i64;
    let t = ft as i64;
    let sec = t / 10_000_000 - epochs;
    let nsec = (t % 10_000_000) * 100;
    (sec, nsec)
}

fn match_glob(name: &[u8], pat: &[u8]) -> bool {
    // * y ? simples + semántica Win32 (*.* coincide también con nombres sin extensión)
    let mut ni = 0usize;
    let mut pi = 0usize;
    let nlen = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    let mut plen = pat.iter().position(|&c| c == 0).unwrap_or(pat.len());
    if &pat[..plen] == b"*.*" || &pat[..plen] == b"*" {
        return true;
    }
    if plen >= 2 && &pat[plen - 2..plen] == b".*" && !name[..nlen].contains(&b'.') {
        plen -= 2;
    }
    let mut star_p = usize::MAX;
    let mut star_n = 0usize;
    while ni < nlen {
        if pi < plen && (pat[pi] == b'?' || {
            let a = name[ni] | 0x20;
            let b = pat[pi] | 0x20;
            a == b
        }) {
            ni += 1;
            pi += 1;
        } else if pi < plen && pat[pi] == b'*' {
            star_p = pi;
            star_n = ni;
            pi += 1;
        } else if star_p != usize::MAX {
            pi = star_p + 1;
            star_n += 1;
            ni = star_n;
        } else {
            return false;
        }
    }
    while pi < plen && pat[pi] == b'*' {
        pi += 1;
    }
    pi == plen
}

// ---------------------------------------------------------------------------
// CreateFile / Read / Write / Close
// ---------------------------------------------------------------------------

unsafe fn create_file_unix(
    upath: *const u8,
    access: u32,
    _share: u32,
    disposition: u32,
    _flags: u32,
) -> ColeHandle {
    let mut oflags = O_CLOEXEC;
    let want_r = access & GENERIC_READ != 0 || access == 0;
    let want_w = access & GENERIC_WRITE != 0;
    if want_r && want_w {
        oflags |= O_RDWR;
    } else if want_w {
        oflags |= O_WRONLY;
    } else {
        oflags |= O_RDONLY;
    }
    match disposition {
        CREATE_NEW => oflags |= O_CREAT | O_EXCL,
        CREATE_ALWAYS => oflags |= O_CREAT | O_TRUNC,
        OPEN_EXISTING => {}
        OPEN_ALWAYS => oflags |= O_CREAT,
        TRUNCATE_EXISTING => oflags |= O_TRUNC,
        _ => {}
    }
    let mut fd = open(upath, oflags, 0o666);
    if fd < 0 && *__errno_location() == 21 {
        // EISDIR (21): directorio abierto con FILE_FLAG_BACKUP_SEMANTICS / atributos
        fd = open(upath, O_RDONLY | O_CLOEXEC, 0);
    }
    if fd < 0 {
        crate::log::cole_trace_path("CreateFile", upath, false, *__errno_location());
        set_last_error(errno_win());
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    crate::log::cole_trace_path("CreateFile", upath, true, 0);
    let Some(i) = alloc_slot(SLOT_FILE) else {
        close(fd);
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE as ColeHandle;
    };
    (*FS.get())[i].fd = fd;
    crate::cole_ipc::register_shared_fd(i, fd);
    // Marcar si es un archivo .gc.log para volcar su contenido a stderr cuando se escriba en él
    let mut plen = 0usize;
    while plen < 1024 && *upath.add(plen) != 0 {
        plen += 1;
    }
    if plen >= 7 {
        let tail = core::slice::from_raw_parts(upath.add(plen - 7), 7);
        if tail == b".gc.log" {
            (*FS.get())[i].pattern[0] = 1;
        }
    }
    set_last_error(ERROR_SUCCESS);
    handle_of(i)
}

pub unsafe fn alloc_pipe_handle(fd: i32) -> ColeHandle {
    if let Some(i) = alloc_slot(SLOT_FILE) {
        (*FS.get())[i].fd = fd;
        crate::cole_ipc::register_shared_fd(i, fd);
        handle_of(i)
    } else {
        (fd as usize + 0x10000) as ColeHandle
    }
}

pub unsafe fn duplicate_fs_handle(src: ColeHandle, close_source: bool) -> Option<ColeHandle> {
    if let Some(i) = index_of(src) {
        let slot = (*FS.get())[i];
        if slot.kind == SLOT_FILE && slot.fd >= 0 {
            let nfd = fcntl(slot.fd, F_DUPFD_CLOEXEC, 0);
            if nfd < 0 {
                return None;
            }
            let ni = alloc_slot(SLOT_FILE)?;
            (*FS.get())[ni].fd = nfd;
            (*FS.get())[ni].pattern[0] = slot.pattern[0];
            crate::cole_ipc::register_shared_fd(ni, nfd);
            if close_source {
                let _ = CloseHandle(src);
            }
            return Some(handle_of(ni));
        }
        if slot.kind == SLOT_MAP {
            (*FS.get())[i].map_refs += 1;
            return Some(src);
        }
    }
    if let Some(fd) = handle_fd(src) {
        let nfd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        if nfd < 0 {
            return None;
        }
        let ni = alloc_slot(SLOT_FILE)?;
        (*FS.get())[ni].fd = nfd;
        crate::cole_ipc::register_shared_fd(ni, nfd);
        if close_source {
            let _ = CloseHandle(src);
        }
        return Some(handle_of(ni));
    }
    None
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateFileW(
    name: *const u16,
    access: u32,
    share: u32,
    _sec: *mut c_void,
    disposition: u32,
    flags: u32,
    _template: ColeHandle,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateFileW");
    let mut path = [0u8; 4096];
    if !utf16_to_unix(name, &mut path) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    create_file_unix(path.as_ptr(), access, share, disposition, flags)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateFileA(
    name: *const u8,
    access: u32,
    share: u32,
    _sec: *mut c_void,
    disposition: u32,
    flags: u32,
    _template: ColeHandle,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateFileA");
    let mut path = [0u8; 4096];
    if !ansi_to_unix(name, &mut path) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    create_file_unix(path.as_ptr(), access, share, disposition, flags)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateFile2(
    name: *const u16,
    access: u32,
    share: u32,
    disposition: u32,
    params: *const Createfile2ExtendedParameters,
) -> ColeHandle {
    crate::log::cole_trace_api("CreateFile2");
    // CREATEFILE2_EXTENDED_PARAMETERS es opcional: sin ella, atributos/flags = 0.
    let (flags, sec, template) = if params.is_null() {
        (0u32, ptr::null_mut(), 0 as ColeHandle)
    } else {
        let p = &*params;
        (
            p.file_attributes | p.file_flags | p.security_qos_flags,
            p.security_attributes,
            p.template_file,
        )
    };
    CreateFileW(name, access, share, sec, disposition, flags, template)
}
}

/// `CREATEFILE2_EXTENDED_PARAMETERS` (fileapi.h)
#[repr(C)]
pub struct Createfile2ExtendedParameters {
    pub size: u32,
    pub file_attributes: u32,
    pub file_flags: u32,
    pub security_qos_flags: u32,
    pub security_attributes: *mut c_void,
    pub template_file: ColeHandle,
}

pub unsafe fn on_close_host_fd(fd: i32) {
    if fd < 0 {
        return;
    }
    let t = &mut *FS.get();
    for i in 1..MAX_SLOTS {
        if t[i].kind == SLOT_FILE && t[i].fd == fd {
            crate::cole_ipc::unregister_shared_fd(i);
            t[i].kind = SLOT_FREE;
            t[i].fd = -1;
            t[i].dir = ptr::null_mut();
        }
    }
}

pub unsafe fn handle_fd(handle: ColeHandle) -> Option<i32> {
    if handle.is_null() || handle as isize == INVALID_HANDLE_VALUE {
        return None;
    }
    let hv = handle as isize;
    if hv == -10 {
        return Some(0);
    }
    if hv == -11 {
        return Some(1);
    }
    if hv == -12 {
        return Some(2);
    }
    let v = handle as usize;
    if v == 0x10 {
        return Some(0);
    }
    if v == 0x14 {
        return Some(1);
    }
    if v == 0x18 {
        return Some(2);
    }
    if v >= 0x10000 && v < 0x10000 + 65536 {
        return Some((v - 0x10000) as i32);
    }
    if let Some(i) = index_of(handle) {
        let slot = &(*FS.get())[i];
        if slot.kind == SLOT_FILE && slot.fd >= 0 {
            return Some(slot.fd);
        }
    }
    if (v & 0xFFFF_0000) == 0x4000_0000 {
        let raw_i = v & 0xFFFF;
        if raw_i > 0 && raw_i < MAX_SLOTS {
            if let Some(inh_fd) = crate::cole_ipc::resolve_inherited_fd(raw_i) {
                let t = &mut *FS.get();
                t[raw_i].kind = SLOT_FILE;
                t[raw_i].fd = inh_fd;
                return Some(inh_fd);
            }
        }
    }
    if v > 0 && v < 4096 {
        return Some(v as i32);
    }
    None
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReadFile(
    handle: ColeHandle,
    buffer: *mut c_void,
    to_read: u32,
    read_out: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("ReadFile");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if !overlapped.is_null() {
        let ov = overlapped as *mut crate::cole_iocp::Overlapped;
        if crate::cole_iocp::start_overlapped_io(
            handle,
            fd,
            buffer as *mut u8,
            to_read,
            ov,
            false,
        ) {
            if !read_out.is_null() {
                *read_out = (*ov).internal_high as u32;
            }
            set_last_error(ERROR_SUCCESS);
            return 1;
        }
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut total = 0usize;
    let target = to_read as usize;
    let dst = buffer as *mut u8;
    while total < target && !dst.is_null() {
        let n = read(fd, dst.add(total), target - total);
        if n < 0 {
            if *__errno_location() == 4 {
                continue;
            }
            if total > 0 {
                break;
            }
            set_last_error(errno_win());
            return 0;
        }
        if n == 0 {
            break;
        }
        total += n as usize;
    }
    if !read_out.is_null() {
        *read_out = total as u32;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WriteFile(
    handle: ColeHandle,
    buffer: *const c_void,
    to_write: u32,
    written: *mut u32,
    overlapped: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("WriteFile");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if let Some(i) = index_of(handle) {
        let slot = &(*FS.get())[i];
        if slot.pattern[0] == 1 && !buffer.is_null() && to_write > 0 {
            let _ = write(2, b"[gc.log] ".as_ptr(), 9);
            let _ = write(2, buffer as *const u8, (to_write as usize).min(1024));
        }
    }
    if !overlapped.is_null() {
        let ov = overlapped as *mut crate::cole_iocp::Overlapped;
        if crate::cole_iocp::start_overlapped_io(
            handle,
            fd,
            buffer as *mut u8,
            to_write,
            ov,
            true,
        ) {
            if !written.is_null() {
                *written = (*ov).internal_high as u32;
            }
            set_last_error(ERROR_SUCCESS);
            return 1;
        }
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let n = write(fd, buffer as *const u8, to_write as usize);
    if n < 0 {
        set_last_error(errno_win());
        return 0;
    }
    if !written.is_null() {
        *written = n as u32;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CloseHandle(handle: ColeHandle) -> i32 {
    crate::log::cole_trace_api("CloseHandle");
    if handle as isize == INVALID_HANDLE_VALUE || handle.is_null() {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    // std handles pseudo
    let hv = handle as isize;
    if hv == -10 || hv == -11 || hv == -12 {
        return 1;
    }
    if let Some(i) = index_of(handle) {
        let t = &mut *FS.get();
        match t[i].kind {
            SLOT_FILE => {
                crate::cole_ipc::unregister_shared_fd(i);
                if t[i].fd >= 0 {
                    close(t[i].fd);
                }
            }
            SLOT_DIR => {
                if !t[i].dir.is_null() {
                    closedir(t[i].dir);
                }
                if !t[i].map_addr.is_null() {
                    free(t[i].map_addr);
                    t[i].map_addr = ptr::null_mut();
                }
            }
            SLOT_MAP => {
                // Las vistas (MapViewOfFile) siguen vivas hasta UnmapViewOfFile.
                if t[i].map_refs > 1 {
                    t[i].map_refs -= 1;
                    set_last_error(ERROR_SUCCESS);
                    return 1;
                }
                if t[i].fd >= 0 {
                    close(t[i].fd);
                }
            }
            _ => {}
        }
        t[i].kind = SLOT_FREE;
        t[i].fd = -1;
        t[i].dir = ptr::null_mut();
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    if hv == -1 || hv == -2 {
        return 1;
    }
    let uv = handle as usize;
    if uv >= 0x10000 && uv < 0x10000 + 65536 {
        let fd = (uv - 0x10000) as i32;
        if fd > 2 {
            on_close_host_fd(fd);
            close(fd);
        }
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    if crate::cole_ipc::close_ipc_handle(handle) || crate::cole_sync::close_sync_handle(handle) {
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    // Handles sintéticos (tokens, IOCP, registry, etc.)
    if (handle as usize) >= 0x1000_0000 {
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    // NUNCA cerrar stdin/stdout/stderr (0, 1, 2)
    if hv > 2 && hv < 1024 {
        on_close_host_fd(hv as i32);
        close(hv as i32);
        return 1;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

// ---------------------------------------------------------------------------
// Pointer / size / flush
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFilePointer(
    handle: ColeHandle,
    dist: i32,
    dist_high: *mut i32,
    method: u32,
) -> u32 {
    crate::log::cole_trace_api("SetFilePointer");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0xFFFF_FFFF;
    };
    let off = if !dist_high.is_null() {
        (((*dist_high as u32 as u64) << 32) | (dist as u32 as u64)) as i64
    } else {
        dist as i64
    };
    let whence = match method {
        FILE_BEGIN => SEEK_SET,
        FILE_CURRENT => SEEK_CUR,
        FILE_END => SEEK_END,
        _ => SEEK_SET,
    };
    let r = lseek(fd, off, whence);
    if r < 0 {
        set_last_error(errno_win());
        return 0xFFFF_FFFF;
    }
    if !dist_high.is_null() {
        *dist_high = (r >> 32) as i32;
    }
    set_last_error(ERROR_SUCCESS);
    r as u32
}
}

#[repr(C)]
pub struct LargeInteger {
    pub quad: i64,
}

