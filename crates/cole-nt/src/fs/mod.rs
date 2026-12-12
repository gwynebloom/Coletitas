//! KERNEL32 filesystem — puentes glibc + paths DOS→Unix (Cole).

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use cole_sys::types::{get_last_error, set_last_error, ColeHandle};
use core::ffi::c_void;
use core::ptr;

// ---------------------------------------------------------------------------
// libc
// ---------------------------------------------------------------------------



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

#[repr(C)]
#[derive(Copy, Clone)]
struct CaseCacheEntry {
    hash: u64,
    len: u16,
    resolved: [u8; 256],
}

static CASE_CACHE_LOCK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static mut CASE_CACHE: [CaseCacheEntry; 128] = [CaseCacheEntry {
    hash: 0,
    len: 0,
    resolved: [0u8; 256],
}; 128];

#[inline]
fn hash_path_lower(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &c in bytes {
        let lc = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
        h = (h ^ lc as u64).wrapping_mul(0x0100_0000_01b3);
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

    // 1) Consulta rapida en cache de rutas case-insensitive (evita opendir/readdir repetidos).
    let cacheable = len <= 255;
    let h = if cacheable { hash_path_lower(&out[..len]) } else { 0 };
    let slot = (h as usize) & 127;
    if cacheable {
        if CASE_CACHE_LOCK
            .compare_exchange(0, 1, core::sync::atomic::Ordering::Acquire, core::sync::atomic::Ordering::Relaxed)
            .is_ok()
        {
            let e = &CASE_CACHE[slot];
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

    // 2) Resolucion componente por componente con corte temprano si el padre no existe.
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
            let mut matched = false;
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
                        matched = true;
                        break;
                    }
                }
                let _ = closedir(d);
            }
            if !matched {
                all_ok = false;
                break;
            }
        }
    }

    if all_ok && cacheable {
        if CASE_CACHE_LOCK
            .compare_exchange(0, 1, core::sync::atomic::Ordering::Acquire, core::sync::atomic::Ordering::Relaxed)
            .is_ok()
        {
            CASE_CACHE[slot].hash = h;
            CASE_CACHE[slot].len = len as u16;
            CASE_CACHE[slot].resolved[..len].copy_from_slice(&out[..len]);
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
    const FILE_READ_DATA: u32 = 0x0001;
    const FILE_WRITE_DATA: u32 = 0x0002;
    const FILE_APPEND_DATA: u32 = 0x0004;
    const GENERIC_ALL_MASK: u32 = 0x1000_0000;
    let mut oflags = O_CLOEXEC;
    let want_r = (access & (GENERIC_READ | GENERIC_ALL_MASK | FILE_READ_DATA)) != 0 || access == 0;
    let want_w = (access & (GENERIC_WRITE | GENERIC_ALL_MASK | FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;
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
        cole_sys::log::cole_trace_path("CreateFile", upath, false, *__errno_location());
        set_last_error(errno_win());
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    cole_sys::log::cole_trace_path("CreateFile", upath, true, 0);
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
    cole_sys::log::cole_trace_api("CreateFileW");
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
    cole_sys::log::cole_trace_api("CreateFileA");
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
    cole_sys::log::cole_trace_api("CreateFile2");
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
    cole_sys::log::cole_trace_api("ReadFile");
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
    cole_sys::log::cole_trace_api("WriteFile");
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
    cole_sys::log::cole_trace_api("CloseHandle");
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
    cole_sys::log::cole_trace_api("SetFilePointer");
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

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFilePointerEx(
    handle: ColeHandle,
    dist: LargeInteger,
    new_pos: *mut LargeInteger,
    method: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("SetFilePointerEx");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let whence = match method {
        FILE_BEGIN => SEEK_SET,
        FILE_CURRENT => SEEK_CUR,
        FILE_END => SEEK_END,
        _ => SEEK_SET,
    };
    let r = lseek(fd, dist.quad, whence);
    if r < 0 {
        set_last_error(errno_win());
        return 0;
    }
    if !new_pos.is_null() {
        (*new_pos).quad = r;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetEndOfFile(handle: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("SetEndOfFile");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let pos = lseek(fd, 0, SEEK_CUR);
    if pos < 0 || ftruncate(fd, pos) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileSize(handle: ColeHandle, high: *mut u32) -> u32 {
    cole_sys::log::cole_trace_api("GetFileSize");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0xFFFF_FFFF;
    };
    let mut st = core::mem::zeroed::<Stat>();
    if fstat(fd, &mut st) != 0 {
        set_last_error(errno_win());
        return 0xFFFF_FFFF;
    }
    if !high.is_null() {
        *high = (st.st_size >> 32) as u32;
    }
    set_last_error(ERROR_SUCCESS);
    st.st_size as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileSizeEx(handle: ColeHandle, size: *mut LargeInteger) -> i32 {
    cole_sys::log::cole_trace_api("GetFileSizeEx");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if size.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut st = core::mem::zeroed::<Stat>();
    if fstat(fd, &mut st) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    (*size).quad = st.st_size;
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileType(handle: ColeHandle) -> u32 {
    cole_sys::log::cole_trace_api("GetFileType");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return FILE_TYPE_UNKNOWN;
    };
    let mut st = core::mem::zeroed::<Stat>();
    if fstat(fd, &mut st) != 0 {
        if fd >= 0 && fd <= 2 {
            set_last_error(ERROR_SUCCESS);
            return FILE_TYPE_CHAR;
        }
        set_last_error(ERROR_INVALID_HANDLE);
        return FILE_TYPE_UNKNOWN;
    }
    set_last_error(ERROR_SUCCESS);
    const S_IFMT: u32 = 0o170000;
    const S_IFREG: u32 = 0o100000;
    const S_IFDIR: u32 = 0o040000;
    const S_IFBLK: u32 = 0o060000;
    const S_IFLNK: u32 = 0o120000;
    const S_IFCHR: u32 = 0o020000;
    const S_IFIFO: u32 = 0o010000;
    const S_IFSOCK: u32 = 0o140000;
    match st.st_mode & S_IFMT {
        S_IFREG | S_IFDIR | S_IFBLK | S_IFLNK => FILE_TYPE_DISK,
        S_IFCHR => FILE_TYPE_CHAR,
        S_IFIFO | S_IFSOCK => FILE_TYPE_PIPE,
        _ => FILE_TYPE_DISK,
    }
}
}

// BY_HANDLE_FILE_INFORMATION en Windows mide 52 bytes (FILETIME son 2 x DWORD con alineación 4)
#[repr(C, packed(4))]
pub struct ByHandleFileInformation {
    pub attrs: u32,
    pub ctime: u64,
    pub atime: u64,
    pub mtime: u64,
    pub volume: u32,
    pub size_high: u32,
    pub size_low: u32,
    pub links: u32,
    pub index_high: u32,
    pub index_low: u32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileInformationByHandle(
    handle: ColeHandle,
    info: *mut ByHandleFileInformation,
) -> i32 {
    cole_sys::log::cole_trace_api("GetFileInformationByHandle");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut st = core::mem::zeroed::<Stat>();
    if fstat(fd, &mut st) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    let inf = &mut *info;
    inf.attrs = mode_to_attrs(st.st_mode);
    inf.ctime = unix_to_filetime(st.st_ctim.tv_sec, st.st_ctim.tv_nsec);
    inf.atime = unix_to_filetime(st.st_atim.tv_sec, st.st_atim.tv_nsec);
    inf.mtime = unix_to_filetime(st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
    inf.volume = st.st_dev as u32;
    inf.size_high = (st.st_size >> 32) as u32;
    inf.size_low = st.st_size as u32;
    inf.links = (st.st_nlink as u32).max(1);
    inf.index_high = (st.st_ino >> 32) as u32;
    inf.index_low = st.st_ino as u32;
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlushFileBuffers(handle: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("FlushFileBuffers");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let _ = fsync(fd);
    set_last_error(ERROR_SUCCESS);
    1
}
}

// ---------------------------------------------------------------------------
// Delete / mkdir / copy / move
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeleteFileW(path: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("DeleteFileW");
    let mut p = [0u8; 4096];
    if !utf16_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if unlink(p.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeleteFileA(path: *const u8) -> i32 {
    cole_sys::log::cole_trace_api("DeleteFileA");
    let mut p = [0u8; 4096];
    if !ansi_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if unlink(p.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveDirectoryW(path: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("RemoveDirectoryW");
    let mut p = [0u8; 4096];
    if !utf16_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if rmdir(p.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDirectoryW(path: *const u16, _sec: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("CreateDirectoryW");
    let mut p = [0u8; 4096];
    if !utf16_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if mkdir(p.as_ptr(), 0o755) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MoveFileW(old: *const u16, new: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("MoveFileW");
    let mut a = [0u8; 4096];
    let mut b = [0u8; 4096];
    if !utf16_to_unix(old, &mut a) || !utf16_to_unix(new, &mut b) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if rename(a.as_ptr(), b.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MoveFileExW(old: *const u16, new: *const u16, _flags: u32) -> i32 {
    cole_sys::log::cole_trace_api("MoveFileExW");
    MoveFileW(old, new)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyFileW(src: *const u16, dst: *const u16, fail_if_exists: i32) -> i32 {
    cole_sys::log::cole_trace_api("CopyFileW");
    let mut a = [0u8; 4096];
    let mut b = [0u8; 4096];
    if !utf16_to_unix(src, &mut a) || !utf16_to_unix(dst, &mut b) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if fail_if_exists != 0 {
        let mut st = core::mem::zeroed::<Stat>();
        if stat(b.as_ptr(), &mut st) == 0 {
            set_last_error(ERROR_ALREADY_EXISTS);
            return 0;
        }
    }
    let sfd = open(a.as_ptr(), O_RDONLY, 0);
    if sfd < 0 {
        set_last_error(errno_win());
        return 0;
    }
    let dfd = open(b.as_ptr(), O_WRONLY | O_CREAT | O_TRUNC, 0o666);
    if dfd < 0 {
        close(sfd);
        set_last_error(errno_win());
        return 0;
    }
    let mut buf = [0u8; 65536];
    loop {
        let n = read(sfd, buf.as_mut_ptr(), buf.len());
        if n < 0 {
            close(sfd);
            close(dfd);
            set_last_error(errno_win());
            return 0;
        }
        if n == 0 {
            break;
        }
        let mut off = 0isize;
        while off < n {
            let w = write(dfd, buf.as_ptr().offset(off), (n - off) as usize);
            if w <= 0 {
                close(sfd);
                close(dfd);
                set_last_error(errno_win());
                return 0;
            }
            off += w;
        }
    }
    close(sfd);
    close(dfd);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReplaceFileW(
    replaced: *const u16,
    replacement: *const u16,
    _backup: *const u16,
    _flags: u32,
    _exclude: *mut c_void,
    _reserved: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("ReplaceFileW");
    // replace = move replacement over replaced
    MoveFileExW(replacement, replaced, 1)
}
}

// ---------------------------------------------------------------------------
// Attributes / times
// ---------------------------------------------------------------------------

unsafe fn get_attrs_unix(path: *const u8) -> u32 {
    let mut st = core::mem::zeroed::<Stat>();
    if stat(path, &mut st) != 0 {
        cole_sys::log::cole_trace_path("GetFileAttributes", path, false, *__errno_location());
        set_last_error(errno_win());
        return INVALID_FILE_ATTRIBUTES;
    }
    cole_sys::log::cole_trace_path("GetFileAttributes", path, true, 0);
    set_last_error(ERROR_SUCCESS);
    mode_to_attrs(st.st_mode)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileAttributesW(path: *const u16) -> u32 {
    cole_sys::log::cole_trace_api("GetFileAttributesW");
    let mut p = [0u8; 4096];
    if !utf16_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_FILE_ATTRIBUTES;
    }
    get_attrs_unix(p.as_ptr())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileAttributesA(path: *const u8) -> u32 {
    cole_sys::log::cole_trace_api("GetFileAttributesA");
    let mut p = [0u8; 4096];
    if !ansi_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_FILE_ATTRIBUTES;
    }
    get_attrs_unix(p.as_ptr())
}
}

// FILETIME en Windows son 2 x u32 (alineacion 4): con u64 normales el compilador metia 4 bytes de
// relleno y TODOS los campos posteriores (incluido cFileName) quedaban desplazados.
#[repr(C, packed(4))]
pub struct Win32FindDataW {
    pub attrs: u32,
    pub ctime: u64,
    pub atime: u64,
    pub mtime: u64,
    pub size_high: u32,
    pub size_low: u32,
    pub reserved0: u32,
    pub reserved1: u32,
    pub file_name: [u16; MAX_PATH],
    pub alt_name: [u16; 14],
}

// Igual que arriba: WIN32_FILE_ATTRIBUTE_DATA mide 36 bytes, no 40 (antes se escribian 4 bytes de mas).
#[repr(C, packed(4))]
pub struct Win32FileAttributeData {
    pub attrs: u32,
    pub ctime: u64,
    pub atime: u64,
    pub mtime: u64,
    pub size_high: u32,
    pub size_low: u32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileAttributesExW(
    path: *const u16,
    _info_level: u32,
    buffer: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("GetFileAttributesExW");
    if buffer.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut p = [0u8; 4096];
    if !utf16_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut st = core::mem::zeroed::<Stat>();
    if stat(p.as_ptr(), &mut st) != 0 {
        cole_sys::log::cole_trace_path("GetFileAttributesExW", p.as_ptr(), false, *__errno_location());
        set_last_error(errno_win());
        return 0;
    }
    cole_sys::log::cole_trace_path("GetFileAttributesExW", p.as_ptr(), true, 0);
    let d = buffer as *mut Win32FileAttributeData;
    (*d).attrs = mode_to_attrs(st.st_mode);
    (*d).ctime = unix_to_filetime(st.st_ctim.tv_sec, st.st_ctim.tv_nsec);
    (*d).atime = unix_to_filetime(st.st_atim.tv_sec, st.st_atim.tv_nsec);
    (*d).mtime = unix_to_filetime(st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
    (*d).size_high = (st.st_size >> 32) as u32;
    (*d).size_low = st.st_size as u32;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFileAttributesW(path: *const u16, attrs: u32) -> i32 {
    cole_sys::log::cole_trace_api("SetFileAttributesW");
    let mut p = [0u8; 4096];
    if !utf16_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut st = core::mem::zeroed::<Stat>();
    if stat(p.as_ptr(), &mut st) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    let mut mode = st.st_mode & 0o777;
    if attrs & FILE_ATTRIBUTE_READONLY != 0 {
        mode &= !0o222;
    } else {
        mode |= 0o200;
    }
    if chmod(p.as_ptr(), mode) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFileTime(
    handle: ColeHandle,
    _ctime: *const u64,
    atime: *const u64,
    mtime: *const u64,
) -> i32 {
    cole_sys::log::cole_trace_api("SetFileTime");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let mut ts = [Timespec { tv_sec: 0, tv_nsec: 0 }; 2];
    // UTIME_OMIT = 1073741822
    const UTIME_OMIT: i64 = 1073741822;
    ts[0].tv_nsec = UTIME_OMIT;
    ts[1].tv_nsec = UTIME_OMIT;
    if !atime.is_null() {
        let (s, n) = filetime_to_unix(*atime);
        ts[0].tv_sec = s;
        ts[0].tv_nsec = n;
    }
    if !mtime.is_null() {
        let (s, n) = filetime_to_unix(*mtime);
        ts[1].tv_sec = s;
        ts[1].tv_nsec = n;
    }
    // futimens
    
    if futimens(fd, ts.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    let _ = fd;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileTime(
    handle: ColeHandle,
    ctime: *mut u64,
    atime: *mut u64,
    mtime: *mut u64,
) -> i32 {
    cole_sys::log::cole_trace_api("GetFileTime");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let mut st = core::mem::zeroed::<Stat>();
    if fstat(fd, &mut st) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    if !ctime.is_null() {
        *ctime = unix_to_filetime(st.st_ctim.tv_sec, st.st_ctim.tv_nsec);
    }
    if !atime.is_null() {
        *atime = unix_to_filetime(st.st_atim.tv_sec, st.st_atim.tv_nsec);
    }
    if !mtime.is_null() {
        *mtime = unix_to_filetime(st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
    }
    1
}
}

// ---------------------------------------------------------------------------
// FindFirst / FindNext
// ---------------------------------------------------------------------------

unsafe fn fill_find_data(dir_path: *const u8, name: *const u8, out: *mut Win32FindDataW) -> bool {
    let mut full = [0u8; 4096];
    // join dir_path / name — we only have name from readdir; stat relative if dir is cwd
    // For simplicity stat name if no dir context — Find stores dir path in pattern area? 
    // We store directory path in pattern as "dir\0pat" is tight; use opendir on parent.
    let mut i = 0usize;
    // rebuild: if name is absolute-ish
    while i + 1 < full.len() && *name.add(i) != 0 {
        full[i] = *name.add(i);
        i += 1;
    }
    full[i] = 0;
    let _ = dir_path;
    let mut st = core::mem::zeroed::<Stat>();
    // try path as given; caller joins
    if stat(full.as_ptr(), &mut st) != 0 {
        // still fill name
        (*out).attrs = FILE_ATTRIBUTE_NORMAL;
        (*out).size_high = 0;
        (*out).size_low = 0;
    } else {
        (*out).attrs = mode_to_attrs(st.st_mode);
        (*out).ctime = unix_to_filetime(st.st_ctim.tv_sec, st.st_ctim.tv_nsec);
        (*out).atime = unix_to_filetime(st.st_atim.tv_sec, st.st_atim.tv_nsec);
        (*out).mtime = unix_to_filetime(st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
        (*out).size_high = (st.st_size >> 32) as u32;
        (*out).size_low = st.st_size as u32;
    }
    // file name UTF-16
    let mut o = 0usize;
    while o + 1 < MAX_PATH && *name.add(o) != 0 {
        (*out).file_name[o] = *name.add(o) as u16;
        o += 1;
    }
    (*out).file_name[o] = 0;
    (*out).alt_name[0] = 0;
    true
}

unsafe fn find_next_matching(i: usize, out: *mut Win32FindDataW) -> i32 {
    let t = &mut *FS.get();
    let dir = t[i].dir;
    let pat = t[i].pattern;
    // directory path stored after pattern? we encode: pattern is only filename pattern;
    // full dir path kept in map_addr as leaked path buffer — reuse map_addr for *const path
    let dirpath = t[i].map_addr as *const u8;
    loop {
        let ent = readdir(dir);
        if ent.is_null() {
            set_last_error(ERROR_NO_MORE_FILES);
            return 0;
        }
        let name = (*ent).d_name.as_ptr();
        // skip . and .. optionally still match
        if !match_glob(core::slice::from_raw_parts(name, 256), &pat) {
            continue;
        }
        // join dirpath / name
        let mut full = [0u8; 4096];
        let mut o = 0usize;
        if !dirpath.is_null() {
            while o + 1 < full.len() && *dirpath.add(o) != 0 {
                full[o] = *dirpath.add(o);
                o += 1;
            }
            if o > 0 && full[o - 1] != b'/' {
                full[o] = b'/';
                o += 1;
            }
        }
        let mut ni = 0usize;
        while o + 1 < full.len() && *name.add(ni) != 0 {
            full[o] = *name.add(ni);
            o += 1;
            ni += 1;
        }
        full[o] = 0;
        let mut st = core::mem::zeroed::<Stat>();
        if stat(full.as_ptr(), &mut st) == 0 {
            (*out).attrs = mode_to_attrs(st.st_mode);
            (*out).ctime = unix_to_filetime(st.st_ctim.tv_sec, st.st_ctim.tv_nsec);
            (*out).atime = unix_to_filetime(st.st_atim.tv_sec, st.st_atim.tv_nsec);
            (*out).mtime = unix_to_filetime(st.st_mtim.tv_sec, st.st_mtim.tv_nsec);
            (*out).size_high = (st.st_size >> 32) as u32;
            (*out).size_low = st.st_size as u32;
        } else {
            (*out).attrs = FILE_ATTRIBUTE_NORMAL;
        }
        let name_slice = core::slice::from_raw_parts(name, 256);
        let file_name_ptr = core::ptr::addr_of_mut!((*out).file_name) as *mut u16;
        let _ = utf8_slice_to_utf16(name_slice, file_name_ptr, MAX_PATH, false);
        (*out).alt_name[0] = 0;
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
}

unsafe fn find_first_impl(upath: *const u8, data: *mut Win32FindDataW) -> ColeHandle {
    // split dir / pattern
    let mut path = [0u8; 4096];
    let mut i = 0usize;
    while i + 1 < path.len() && *upath.add(i) != 0 {
        path[i] = *upath.add(i);
        i += 1;
    }
    path[i] = 0;
    // find last /
    let mut slash = None;
    for j in 0..i {
        if path[j] == b'/' {
            slash = Some(j);
        }
    }
    let (dir, pat) = if let Some(0) = slash {
        // ruta del estilo "/archivo": el directorio es la raiz, no la cadena vacia
        (b"/\0".as_ptr(), &path[1..])
    } else if let Some(s) = slash {
        path[s] = 0;
        (path.as_ptr(), &path[s + 1..])
    } else {
        (b".\0".as_ptr(), &path[..])
    };
    let d = opendir(dir);
    if d.is_null() {
        cole_sys::log::cole_trace_path("FindFirstFile(opendir)", dir, false, *__errno_location());
        set_last_error(errno_win());
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    cole_sys::log::cole_trace_path("FindFirstFile(opendir)", dir, true, 0);
    let Some(idx) = alloc_slot(SLOT_DIR) else {
        closedir(d);
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE as ColeHandle;
    };
    let t = &mut *FS.get();
    t[idx].dir = d;
    // copy pattern
    let mut pi = 0usize;
    while pi + 1 < 256 && pi < pat.len() && pat[pi] != 0 {
        t[idx].pattern[pi] = pat[pi];
        pi += 1;
    }
    t[idx].pattern[pi] = 0;
    if pi == 0 {
        t[idx].pattern[0] = b'*';
        t[idx].pattern[1] = 0;
    }
    // store dir path for joins
    
    t[idx].map_addr = strdup(dir) as *mut c_void;

    if find_next_matching(idx, data) == 0 {
        // no files
        closedir(d);
        if !t[idx].map_addr.is_null() {
            free(t[idx].map_addr);
        }
        t[idx].kind = SLOT_FREE;
        set_last_error(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    handle_of(idx)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindFirstFileW(
    name: *const u16,
    data: *mut Win32FindDataW,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("FindFirstFileW");
    let mut p = [0u8; 4096];
    if !utf16_to_unix(name, &mut p) || data.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    find_first_impl(p.as_ptr(), data)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindFirstFileExW(
    name: *const u16,
    _info_level: u32,
    data: *mut c_void,
    _search_op: u32,
    _filter: *mut c_void,
    _flags: u32,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("FindFirstFileExW");
    FindFirstFileW(name, data as *mut Win32FindDataW)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindNextFileW(handle: ColeHandle, data: *mut Win32FindDataW) -> i32 {
    cole_sys::log::cole_trace_api("FindNextFileW");
    let Some(i) = index_of(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if data.is_null() || (*FS.get())[i].kind != SLOT_DIR {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    find_next_matching(i, data)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindClose(handle: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("FindClose");
    CloseHandle(handle)
}
}

// ---------------------------------------------------------------------------
// Paths / temp / disk
// ---------------------------------------------------------------------------

unsafe fn normalize_unix_abs_path(rel_or_abs: &[u8], out: &mut [u8; 4096]) -> usize {
    let mut raw = [0u8; 4096];
    let mut rlen = 0usize;
    let in_len = rel_or_abs.iter().position(|&b| b == 0).unwrap_or(rel_or_abs.len());
    if in_len > 0 && rel_or_abs[0] == b'/' {
        let copy = in_len.min(raw.len() - 1);
        raw[..copy].copy_from_slice(&rel_or_abs[..copy]);
        rlen = copy;
    } else {
        if !getcwd(raw.as_mut_ptr(), 2048).is_null() {
            while rlen < 2048 && raw[rlen] != 0 {
                rlen += 1;
            }
        }
        if rlen == 0 {
            raw[0] = b'/';
            rlen = 1;
        }
        if rlen < raw.len() - 1 && raw[rlen - 1] != b'/' {
            raw[rlen] = b'/';
            rlen += 1;
        }
        let copy = in_len.min(raw.len() - 1 - rlen);
        raw[rlen..rlen + copy].copy_from_slice(&rel_or_abs[..copy]);
        rlen += copy;
    }
    raw[rlen] = 0;

    // Resolver '.' y '..' léxicamente
    let mut o = 0usize;
    out[o] = b'/';
    o += 1;
    let mut i = 0usize;
    while i < rlen {
        while i < rlen && raw[i] == b'/' {
            i += 1;
        }
        if i >= rlen {
            break;
        }
        let start = i;
        while i < rlen && raw[i] != b'/' {
            i += 1;
        }
        let seg = &raw[start..i];
        if seg == b"." {
            continue;
        }
        if seg == b".." {
            if o > 1 {
                if out[o - 1] == b'/' {
                    o -= 1;
                }
                while o > 1 && out[o - 1] != b'/' {
                    o -= 1;
                }
            }
            continue;
        }
        if o > 1 && out[o - 1] != b'/' && o + 1 < out.len() {
            out[o] = b'/';
            o += 1;
        }
        let copy = seg.len().min(out.len().saturating_sub(o + 1));
        out[o..o + copy].copy_from_slice(&seg[..copy]);
        o += copy;
    }
    if o == 0 {
        out[0] = b'/';
        o = 1;
    }
    out[o] = 0;
    resolve_unix_path_case_inplace(out, o);
    o
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFullPathNameW(
    file: *const u16,
    buf_len: u32,
    buffer: *mut u16,
    file_part: *mut *mut u16,
) -> u32 {
    cole_sys::log::cole_trace_api("GetFullPathNameW");
    let mut up = [0u8; 4096];
    if !utf16_to_unix(file, &mut up) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut norm = [0u8; 4096];
    let _ = normalize_unix_abs_path(&up, &mut norm);
    let mut wtmp = [0u16; 4096];
    let wlen = unix_to_utf16(&norm, wtmp.as_mut_ptr(), wtmp.len());
    set_last_error(ERROR_SUCCESS);
    if buffer.is_null() || (buf_len as usize) <= wlen {
        return (wlen + 1) as u32;
    }
    for k in 0..=wlen {
        *buffer.add(k) = wtmp[k];
    }
    if !file_part.is_null() {
        if wlen > 0 && wtmp[wlen - 1] == b'\\' as u16 {
            *file_part = ptr::null_mut();
        } else {
            let mut last = buffer;
            let mut p = buffer;
            while *p != 0 {
                if *p == b'\\' as u16 {
                    last = p.add(1);
                }
                p = p.add(1);
            }
            *file_part = last;
        }
    }
    wlen as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFullPathNameA(
    file: *const u8,
    buf_len: u32,
    buffer: *mut u8,
    file_part: *mut *mut u8,
) -> u32 {
    cole_sys::log::cole_trace_api("GetFullPathNameA");
    let mut up = [0u8; 4096];
    if !ansi_to_unix(file, &mut up) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut norm = [0u8; 4096];
    let nlen = normalize_unix_abs_path(&up, &mut norm);
    let total_len = 2 + nlen; // "C:" + norm
    set_last_error(ERROR_SUCCESS);
    if buffer.is_null() || (buf_len as usize) <= total_len {
        return (total_len + 1) as u32;
    }
    *buffer = b'C';
    *buffer.add(1) = b':';
    for k in 0..nlen {
        let c = norm[k];
        *buffer.add(2 + k) = if c == b'/' { b'\\' } else { c };
    }
    *buffer.add(total_len) = 0;
    if !file_part.is_null() {
        if total_len > 0 && *buffer.add(total_len - 1) == b'\\' {
            *file_part = ptr::null_mut();
        } else {
            let mut last = buffer;
            let mut p = buffer;
            while *p != 0 {
                if *p == b'\\' {
                    last = p.add(1);
                }
                p = p.add(1);
            }
            *file_part = last;
        }
    }
    total_len as u32
}
}

/// cwd en forma DOS (`C:\\ruta\\...`), sin terminador en la longitud devuelta.
/// Mismo mapeo que `unix_to_utf16` (prefijo `C:` para rutas absolutas).
unsafe fn cwd_dos(out: &mut [u8; 4100]) -> Option<usize> {
    let mut cwd = [0u8; 4096];
    if getcwd(cwd.as_mut_ptr(), cwd.len()).is_null() {
        set_last_error(errno_win());
        return None;
    }
    let mut o = 0usize;
    if cwd[0] == b'/' {
        out[0] = b'C';
        out[1] = b':';
        o = 2;
    }
    let mut i = 0usize;
    while i < cwd.len() && cwd[i] != 0 && o + 1 < out.len() {
        out[o] = if cwd[i] == b'/' { b'\\' } else { cwd[i] };
        o += 1;
        i += 1;
    }
    out[o] = 0;
    Some(o)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCurrentDirectoryW(buf_len: u32, buffer: *mut u16) -> u32 {
    cole_sys::log::cole_trace_api("GetCurrentDirectoryW");
    let mut d = [0u8; 4100];
    let Some(n) = cwd_dos(&mut d) else {
        return 0;
    };
    // Semantica Win32: si no cabe (n + NUL), devolver el tamano requerido incluyendo NUL.
    if buffer.is_null() || (buf_len as usize) < n + 1 {
        return (n + 1) as u32;
    }
    let mut k = 0usize;
    while k < n {
        *buffer.add(k) = d[k] as u16;
        k += 1;
    }
    *buffer.add(n) = 0;
    set_last_error(ERROR_SUCCESS);
    n as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetCurrentDirectoryA(buf_len: u32, buffer: *mut u8) -> u32 {
    cole_sys::log::cole_trace_api("GetCurrentDirectoryA");
    let mut d = [0u8; 4100];
    let Some(n) = cwd_dos(&mut d) else {
        return 0;
    };
    if buffer.is_null() || (buf_len as usize) < n + 1 {
        return (n + 1) as u32;
    }
    ptr::copy_nonoverlapping(d.as_ptr(), buffer, n + 1);
    set_last_error(ERROR_SUCCESS);
    n as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetCurrentDirectoryW(path: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("SetCurrentDirectoryW");
    let mut p = [0u8; 4096];
    if !utf16_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if chdir(p.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetCurrentDirectoryA(path: *const u8) -> i32 {
    cole_sys::log::cole_trace_api("SetCurrentDirectoryA");
    let mut p = [0u8; 4096];
    if !ansi_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if chdir(p.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTempPathW(buf_len: u32, buffer: *mut u16) -> u32 {
    cole_sys::log::cole_trace_api("GetTempPathW");
    let mut tmp = [0u8; 512];
    let e = getenv(b"TMPDIR\0".as_ptr());
    if !e.is_null() {
        let mut i = 0usize;
        while i + 1 < tmp.len() && *e.add(i) != 0 {
            tmp[i] = *e.add(i);
            i += 1;
        }
        if i > 0 && tmp[i - 1] != b'/' {
            tmp[i] = b'/';
            i += 1;
        }
        tmp[i] = 0;
    } else {
        let s = b"/tmp/\0";
        tmp[..s.len()].copy_from_slice(s);
    }
    let n = unix_to_utf16(&tmp, buffer, buf_len as usize);
    if buffer.is_null() || buf_len as usize <= n {
        return (n + 1) as u32;
    }
    n as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTempFileNameW(
    path: *const u16,
    prefix: *const u16,
    unique: u32,
    buffer: *mut u16,
) -> u32 {
    cole_sys::log::cole_trace_api("GetTempFileNameW");
    if buffer.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut dir = [0u8; 512];
    if path.is_null() || *path == 0 {
        GetTempPathW(512, dir.as_mut_ptr() as *mut u16);
        // dir currently wrong type — rebuild
        let e = getenv(b"TMPDIR\0".as_ptr());
        if !e.is_null() {
            let mut i = 0usize;
            while i + 1 < dir.len() && *e.add(i) != 0 {
                dir[i] = *e.add(i);
                i += 1;
            }
            dir[i] = 0;
        } else {
            dir[..5].copy_from_slice(b"/tmp\0");
        }
    } else {
        utf16_to_unix(path, &mut dir);
    }
    let mut pref = [0u8; 32];
    if !prefix.is_null() {
        let mut i = 0usize;
        while i + 1 < 4 && *prefix.add(i) != 0 {
            pref[i] = *prefix.add(i) as u8;
            i += 1;
        }
    } else {
        pref[0] = b't';
        pref[1] = b'm';
        pref[2] = b'p';
    }
    let id = if unique == 0 {
        gnu_tick()
    } else {
        unique
    };
    let mut full = [0u8; 600];
    // sprintf-ish
    let mut o = 0usize;
    while o + 1 < full.len() && dir[o] != 0 {
        full[o] = dir[o];
        o += 1;
    }
    if o > 0 && full[o - 1] != b'/' {
        full[o] = b'/';
        o += 1;
    }
    for k in 0..3 {
        if pref[k] == 0 {
            break;
        }
        full[o] = pref[k];
        o += 1;
    }
    // hex id
    let hex = b"0123456789ABCDEF";
    for s in (0..8).rev() {
        full[o] = hex[((id >> (s * 4)) & 0xF) as usize];
        o += 1;
    }
    full[o] = b'.';
    full[o + 1] = b't';
    full[o + 2] = b'm';
    full[o + 3] = b'p';
    full[o + 4] = 0;
    let fd = open(full.as_ptr(), O_CREAT | O_EXCL | O_WRONLY, 0o600);
    if fd >= 0 {
        close(fd);
    }
    unix_to_utf16(&full, buffer, MAX_PATH);
    id
}
}

fn gnu_tick() -> u32 {
    unsafe {
        
        let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
        clock_gettime(1, &mut ts); // MONOTONIC
        ts.tv_nsec as u32 ^ (ts.tv_sec as u32)
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDiskFreeSpaceExW(
    _root: *const u16,
    free_to_caller: *mut u64,
    total: *mut u64,
    free_total: *mut u64,
) -> i32 {
    cole_sys::log::cole_trace_api("GetDiskFreeSpaceExW");
    let mut sv = core::mem::zeroed::<StatVfs>();
    if statvfs(b"/\0".as_ptr(), &mut sv) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    let bsize = if sv.f_frsize != 0 { sv.f_frsize } else { sv.f_bsize };
    if !free_to_caller.is_null() {
        *free_to_caller = sv.f_bavail * bsize;
    }
    if !total.is_null() {
        *total = sv.f_blocks * bsize;
    }
    if !free_total.is_null() {
        *free_total = sv.f_bfree * bsize;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDriveTypeW(_root: *const u16) -> u32 {
    cole_sys::log::cole_trace_api("GetDriveTypeW");
    3 // DRIVE_FIXED
}
}

// ---------------------------------------------------------------------------
// File mapping
//
// Semántica Win32: el *mapping* (handle de CreateFileMapping) y las *vistas*
// (MapViewOfFile) son objetos distintos. Cerrar el handle del mapping NO desmapea
// las vistas: solo UnmapViewOfFile lo hace. IL2CPP, por ejemplo, hace
// CreateFileMapping -> MapViewOfFile -> CloseHandle(mapping) y sigue usando la vista
// (global-metadata.dat).
// ---------------------------------------------------------------------------

const FILE_MAP_COPY: u32 = 0x0001;
const FILE_MAP_WRITE: u32 = 0x0002;
const FILE_MAP_EXECUTE: u32 = 0x0020;

const ERROR_INVALID_ADDRESS: u32 = 487;
const ERROR_FILE_INVALID: u32 = 1006;
const ERROR_MAPPED_ALIGNMENT: u32 = 1132;

const PROT_EXEC: i32 = 4;
const MAP_PRIVATE: i32 = 2;
const MFD_CLOEXEC: u32 = 1;
const F_DUPFD_CLOEXEC: i32 = 1030;
const MAP_PAGE_SIZE: u64 = 4096;
const MAX_VIEWS: usize = 8192;

#[derive(Copy, Clone)]
struct MapView {
    addr: usize,
    len: usize,
}

static VIEWS: SyncCell<[MapView; MAX_VIEWS]> =
    SyncCell::new([MapView { addr: 0, len: 0 }; MAX_VIEWS]);
static VIEWS_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

struct ViewsGuard;

impl ViewsGuard {
    fn lock() -> Self {
        use core::sync::atomic::Ordering;
        while VIEWS_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for ViewsGuard {
    fn drop(&mut self) {
        VIEWS_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

unsafe fn mapping_name(name: *const u16) -> [u8; 256] {
    let mut out = [0u8; 256];
    if name.is_null() {
        return out;
    }
    let mut k = 0usize;
    while k + 1 < out.len() {
        let w = unsafe { *name.add(k) };
        if w == 0 {
            break;
        }
        out[k] = if w < 128 { w as u8 } else { b'_' };
        k += 1;
    }
    out
}

unsafe fn find_named_mapping(name: &[u8; 256]) -> Option<usize> {
    let t = unsafe { &*FS.get() };
    (1..MAX_SLOTS).find(|&i| t[i].kind == SLOT_MAP && t[i].pattern == *name)
}

pub unsafe fn register_mapped_view(addr: usize, len: usize) {
    let _guard = ViewsGuard::lock();
    let views = &mut *VIEWS.get();
    if let Some(view) = views.iter_mut().find(|v| v.addr == 0) {
        *view = MapView { addr, len };
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateFileMappingW(
    file: ColeHandle,
    _sec: *mut c_void,
    protect: u32,
    max_high: u32,
    max_low: u32,
    name: *const u16,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("CreateFileMappingW");
    let ipc_h = crate::cole_ipc::create_file_mapping_ipc(file, protect, max_high, max_low, name);
    if !ipc_h.is_null() {
        return ipc_h;
    }
    unsafe {
        let map_name = mapping_name(name);
        if map_name[0] != 0
            && let Some(idx) = find_named_mapping(&map_name)
        {
            (*FS.get())[idx].map_refs += 1;
            set_last_error(ERROR_ALREADY_EXISTS);
            return handle_of(idx);
        }

        let page = protect & 0xFF;
        let writable = page & (0x04 | 0x08 | 0x40 | 0x80) != 0;
        let executable = page & (0x10 | 0x20 | 0x40 | 0x80) != 0;

        let mut size = ((max_high as u64) << 32) | max_low as u64;
        let anon = file.is_null() || file as isize == INVALID_HANDLE_VALUE;

        // El mapping guarda su propio fd: las vistas se crean luego con mmap y el
        // handle del archivo original puede cerrarse antes.
        let fd = if anon {
            if size == 0 {
                set_last_error(ERROR_INVALID_PARAMETER);
                return ptr::null_mut();
            }
            let m = memfd_create(b"cole-map\0".as_ptr(), MFD_CLOEXEC);
            if m < 0 {
                set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return ptr::null_mut();
            }
            if ftruncate(m, size as i64) != 0 {
                close(m);
                set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return ptr::null_mut();
            }
            m
        } else {
            let Some(src) = handle_fd(file) else {
                set_last_error(ERROR_INVALID_HANDLE);
                return ptr::null_mut();
            };
            let mut st = core::mem::zeroed::<Stat>();
            if fstat(src, &mut st) != 0 {
                set_last_error(errno_win());
                return ptr::null_mut();
            }
            let file_size = st.st_size as u64;
            if size == 0 {
                if file_size == 0 {
                    set_last_error(ERROR_FILE_INVALID);
                    return ptr::null_mut();
                }
                size = file_size;
            } else if size > file_size {
                // Windows solo extiende el archivo si el mapping es escribible.
                if !writable {
                    set_last_error(ERROR_INVALID_PARAMETER);
                    return ptr::null_mut();
                }
                if ftruncate(src, size as i64) != 0 {
                    set_last_error(errno_win());
                    return ptr::null_mut();
                }
            }
            let d = fcntl(src, F_DUPFD_CLOEXEC, 0);
            if d < 0 {
                set_last_error(errno_win());
                return ptr::null_mut();
            }
            d
        };

        let Some(mi) = alloc_slot(SLOT_MAP) else {
            close(fd);
            set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return ptr::null_mut();
        };
        let slot = &mut (*FS.get())[mi];
        slot.fd = fd;
        slot.map_len = size as usize;
        slot.map_prot = PROT_READ
            | if writable { PROT_WRITE } else { 0 }
            | if executable { PROT_EXEC } else { 0 };
        slot.map_refs = 1;
        slot.pattern = map_name;
        set_last_error(ERROR_SUCCESS);
        handle_of(mi)
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateFileMappingA(
    file: ColeHandle,
    sec: *mut c_void,
    protect: u32,
    max_high: u32,
    max_low: u32,
    name: *const u8,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("CreateFileMappingA");
    let mut wname = [0u16; 256];
    if !name.is_null() {
        let mut i = 0usize;
        while i + 1 < wname.len() && unsafe { *name.add(i) } != 0 {
            wname[i] = unsafe { *name.add(i) } as u16;
            i += 1;
        }
        wname[i] = 0;
    }
    unsafe {
        CreateFileMappingW(
            file,
            sec,
            protect,
            max_high,
            max_low,
            if name.is_null() { ptr::null() } else { wname.as_ptr() },
        )
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenFileMappingW(
    _access: u32,
    _inherit: i32,
    name: *const u16,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("OpenFileMappingW");
    let ipc_h = crate::cole_ipc::open_file_mapping_ipc(name);
    if !ipc_h.is_null() {
        return ipc_h;
    }
    unsafe {
        if name.is_null() || *name == 0 {
            set_last_error(ERROR_INVALID_PARAMETER);
            return ptr::null_mut();
        }
        let map_name = mapping_name(name);
        match find_named_mapping(&map_name) {
            Some(idx) => {
                (*FS.get())[idx].map_refs += 1;
                set_last_error(ERROR_SUCCESS);
                handle_of(idx)
            }
            None => {
                set_last_error(ERROR_FILE_NOT_FOUND);
                ptr::null_mut()
            }
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenFileMappingA(
    access: u32,
    inherit: i32,
    name: *const u8,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("OpenFileMappingA");
    if name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }
    let mut wname = [0u16; 256];
    let mut i = 0usize;
    while i + 1 < wname.len() && unsafe { *name.add(i) } != 0 {
        wname[i] = unsafe { *name.add(i) } as u16;
        i += 1;
    }
    wname[i] = 0;
    unsafe { OpenFileMappingW(access, inherit, wname.as_ptr()) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MapViewOfFile(
    mapping: ColeHandle,
    access: u32,
    off_high: u32,
    off_low: u32,
    n: usize,
) -> *mut c_void {
    cole_sys::log::cole_trace_api("MapViewOfFile");
    if let Some(p) = crate::cole_ipc::map_view_of_file_ipc(mapping, access, off_high, off_low, n, ptr::null_mut()) {
        return p;
    }
    unsafe {
        let Some(i) = index_of(mapping) else {
            set_last_error(ERROR_INVALID_HANDLE);
            return ptr::null_mut();
        };
        let slot = (*FS.get())[i];
        if slot.kind != SLOT_MAP {
            set_last_error(ERROR_INVALID_HANDLE);
            return ptr::null_mut();
        }

        let off = ((off_high as u64) << 32) | off_low as u64;
        let total = slot.map_len as u64;
        if off % MAP_PAGE_SIZE != 0 {
            set_last_error(ERROR_MAPPED_ALIGNMENT);
            return ptr::null_mut();
        }
        if off >= total {
            set_last_error(ERROR_INVALID_PARAMETER);
            return ptr::null_mut();
        }
        let len = if n == 0 { total - off } else { n as u64 };
        if off + len > total {
            set_last_error(ERROR_INVALID_PARAMETER);
            return ptr::null_mut();
        }

        let want_write = access & (FILE_MAP_WRITE | FILE_MAP_COPY) != 0;
        let want_exec = access & FILE_MAP_EXECUTE != 0;
        if (want_write && slot.map_prot & PROT_WRITE == 0)
            || (want_exec && slot.map_prot & PROT_EXEC == 0)
        {
            set_last_error(ERROR_ACCESS_DENIED);
            return ptr::null_mut();
        }
        let mut prot = PROT_READ;
        if want_write {
            prot |= PROT_WRITE;
        }
        if want_exec {
            prot |= PROT_EXEC;
        }
        // FILE_MAP_COPY puro = copy-on-write privado; con FILE_MAP_WRITE = compartido.
        let flags = if access & FILE_MAP_COPY != 0 && access & FILE_MAP_WRITE == 0 {
            MAP_PRIVATE
        } else {
            MAP_SHARED
        };

        let _guard = ViewsGuard::lock();
        let views = &mut *VIEWS.get();
        let Some(view) = views.iter_mut().find(|v| v.addr == 0) else {
            set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return ptr::null_mut();
        };
        let addr = mmap(ptr::null_mut(), len as usize, prot, flags, slot.fd, off as i64);
        if addr as usize == MAP_FAILED {
            set_last_error(errno_win());
            return ptr::null_mut();
        }
        *view = MapView { addr: addr as usize, len: len as usize };
        set_last_error(ERROR_SUCCESS);
        addr
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MapViewOfFileEx(
    mapping: ColeHandle,
    access: u32,
    off_high: u32,
    off_low: u32,
    n: usize,
    base_addr: *mut c_void,
) -> *mut c_void {
    cole_sys::log::cole_trace_api("MapViewOfFileEx");
    if let Some(p) = crate::cole_ipc::map_view_of_file_ipc(mapping, access, off_high, off_low, n, base_addr) {
        return p;
    }
    unsafe { MapViewOfFile(mapping, access, off_high, off_low, n) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlushViewOfFile(_addr: *const c_void, _bytes: usize) -> i32 {
    cole_sys::log::cole_trace_api("FlushViewOfFile");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnmapViewOfFile(addr: *const c_void) -> i32 {
    cole_sys::log::cole_trace_api("UnmapViewOfFile");
    let base = addr as usize;
    if base != 0 {
        let _guard = ViewsGuard::lock();
        let views = unsafe { &mut *VIEWS.get() };
        if let Some(view) = views.iter_mut().find(|v| v.addr == base) {
            unsafe { munmap(view.addr as *mut c_void, view.len) };
            *view = MapView { addr: 0, len: 0 };
            set_last_error(ERROR_SUCCESS);
            return 1;
        }
    }
    set_last_error(ERROR_INVALID_ADDRESS);
    0
}
}

// ---------------------------------------------------------------------------
// Legacy _l* and LZ*
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn _lopen(path: *const u8, style: i32) -> i32 {
    cole_sys::log::cole_trace_api("_lopen");
    let mut p = [0u8; 4096];
    ansi_to_unix(path, &mut p);
    let mut flags = O_RDONLY;
    if style & 1 != 0 {
        flags = O_WRONLY;
    }
    if style & 2 != 0 {
        flags = O_RDWR;
    }
    open(p.as_ptr(), flags, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn _lcreat(path: *const u8, _attr: i32) -> i32 {
    cole_sys::log::cole_trace_api("_lcreat");
    let mut p = [0u8; 4096];
    ansi_to_unix(path, &mut p);
    open(p.as_ptr(), O_CREAT | O_WRONLY | O_TRUNC, 0o666)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn _lread(fd: i32, buf: *mut c_void, n: u32) -> u32 {
    cole_sys::log::cole_trace_api("_lread");
    let r = read(fd, buf as *mut u8, n as usize);
    if r < 0 {
        0
    } else {
        r as u32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn _lwrite(fd: i32, buf: *const c_void, n: u32) -> u32 {
    cole_sys::log::cole_trace_api("_lwrite");
    let r = write(fd, buf as *const u8, n as usize);
    if r < 0 {
        0
    } else {
        r as u32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn _llseek(fd: i32, off: i32, origin: i32) -> i32 {
    cole_sys::log::cole_trace_api("_llseek");
    lseek(fd, off as i64, origin) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn _lclose(fd: i32) -> i32 {
    cole_sys::log::cole_trace_api("_lclose");
    close(fd)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LZCreateFileW(
    name: *const u16,
    access: u32,
    share: u32,
    disposition: u32,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("LZCreateFileW");
    CreateFileW(name, access, share, ptr::null_mut(), disposition, 0, ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LZInit(fd: i32) -> i32 {
    cole_sys::log::cole_trace_api("LZInit");
    fd // no compression layer
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LZCopy(src: i32, dst: i32) -> i32 {
    cole_sys::log::cole_trace_api("LZCopy");
    let mut buf = [0u8; 65536];
    let mut total = 0i32;
    loop {
        let n = read(src, buf.as_mut_ptr(), buf.len());
        if n <= 0 {
            break;
        }
        let w = write(dst, buf.as_ptr(), n as usize);
        if w != n {
            return -1;
        }
        total += n as i32;
    }
    total
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LZClose(fd: i32) {
    cole_sys::log::cole_trace_api("LZClose");
    close(fd);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LZCloseFile(fd: i32) {
    cole_sys::log::cole_trace_api("LZCloseFile");
    close(fd);
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateSymbolicLinkW(
    link: *const u16,
    target: *const u16,
    flags: u32,
) -> u8 {
    cole_sys::log::cole_trace_api("CreateSymbolicLinkW");
    
    let mut lp = [0u8; 512];
    let mut tp = [0u8; 512];
    // reuse utf16 conversion if available
    let mut i = 0usize;
    if !link.is_null() {
        while i + 1 < 512 {
            let w = *link.add(i);
            if w == 0 { break; }
            lp[i] = if w < 128 { w as u8 } else { b'_' };
            i += 1;
        }
    }
    lp[i] = 0;
    i = 0;
    if !target.is_null() {
        while i + 1 < 512 {
            let w = *target.add(i);
            if w == 0 { break; }
            tp[i] = if w < 128 { w as u8 } else { b'_' };
            i += 1;
        }
    }
    tp[i] = 0;
    let _ = flags;
    if symlink(tp.as_ptr(), lp.as_ptr()) == 0 { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileInformationByHandleEx(
    handle: ColeHandle,
    class: u32,
    info: *mut c_void,
    buf_len: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetFileInformationByHandleEx");
    let Some(fd) = handle_fd(handle) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut st = core::mem::zeroed::<Stat>();
    if fstat(fd, &mut st) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    match class {
        0 => {
            // FileBasicInfo (40 bytes)
            if buf_len < 40 {
                set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            #[repr(C)]
            struct BasicInfo {
                creation_time: i64,
                last_access_time: i64,
                last_write_time: i64,
                change_time: i64,
                file_attributes: u32,
                _pad: u32,
            }
            let b = info as *mut BasicInfo;
            (*b).creation_time = unix_to_filetime(st.st_ctim.tv_sec, st.st_ctim.tv_nsec) as i64;
            (*b).last_access_time = unix_to_filetime(st.st_atim.tv_sec, st.st_atim.tv_nsec) as i64;
            (*b).last_write_time = unix_to_filetime(st.st_mtim.tv_sec, st.st_mtim.tv_nsec) as i64;
            (*b).change_time = (*b).last_write_time;
            (*b).file_attributes = mode_to_attrs(st.st_mode);
            (*b)._pad = 0;
            set_last_error(ERROR_SUCCESS);
            1
        }
        1 => {
            // FileStandardInfo (24 bytes)
            if buf_len < 24 {
                set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            #[repr(C)]
            struct Std {
                alloc: i64,
                size: i64,
                nlinks: u32,
                delete_pending: u8,
                directory: u8,
            }
            let s = info as *mut Std;
            (*s).alloc = st.st_size;
            (*s).size = st.st_size;
            (*s).nlinks = (st.st_nlink as u32).max(1);
            (*s).delete_pending = 0;
            (*s).directory = if (st.st_mode & 0o170000) == 0o040000 { 1 } else { 0 };
            set_last_error(ERROR_SUCCESS);
            1
        }
        2 => {
            // FileNameInfo
            if buf_len < 8 {
                set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            let mut wbuf = [0u16; 520];
            let n = GetFinalPathNameByHandleW(handle, wbuf.as_mut_ptr(), 520, 0) as usize;
            let start = if n >= 2 && wbuf[1] == b':' as u16 { 2 } else { 0 };
            let slice = &wbuf[start..n.max(start)];
            let max_chars = ((buf_len as usize).saturating_sub(4)) / 2;
            let copy = slice.len().min(max_chars);
            *(info as *mut u32) = (copy * 2) as u32;
            let dst = (info as *mut u8).add(4) as *mut u16;
            for i in 0..copy {
                *dst.add(i) = slice[i];
            }
            set_last_error(ERROR_SUCCESS);
            1
        }
        7 | 9 => {
            // FileAttributeTagInfo (class 9 en Windows SDK; 8 bytes)
            if buf_len < 8 {
                set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            *(info as *mut u32) = mode_to_attrs(st.st_mode);
            *((info as *mut u32).add(1)) = 0;
            set_last_error(ERROR_SUCCESS);
            1
        }
        18 => {
            // FileIdInfo (24 bytes)
            if buf_len < 24 {
                set_last_error(ERROR_INVALID_PARAMETER);
                return 0;
            }
            *(info as *mut u64) = st.st_dev;
            *((info as *mut u64).add(1)) = st.st_ino;
            *((info as *mut u64).add(2)) = 0;
            set_last_error(ERROR_SUCCESS);
            1
        }
        _ => {
            set_last_error(ERROR_INVALID_PARAMETER);
            0
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFileInformationByHandle(
    handle: ColeHandle,
    class: u32,
    info: *mut c_void,
    buf_len: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("SetFileInformationByHandle");
    let _ = (handle, class, info, buf_len);
    // FileDispositionInfo etc. — aceptar no-op success for now where safe
    1
}
}

// ---------------------------------------------------------------------------
// SHLWAPI.dll — PathCanonicalizeW / PathCanonicalizeA / PathFileExistsW / PathFindFileNameW / PathCombineW
// ---------------------------------------------------------------------------

// Normaliza segmentos `.` y `..` de una ruta Windows en `u16` (`MAX_PATH` = 260)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCanonicalizeW(dst: *mut u16, src: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("PathCanonicalizeW");
    if dst.is_null() || src.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    // Copiar entrada normalizando '/' -> '\\'
    let mut in_buf = [0u16; 520];
    let mut len = 0usize;
    while len < 519 {
        let ch = *src.add(len);
        if ch == 0 {
            break;
        }
        in_buf[len] = if ch == b'/' as u16 { b'\\' as u16 } else { ch };
        len += 1;
    }

    // Detectar prefijo de unidad ("C:\\" o "\\")
    let mut prefix = [0u16; 8];
    let mut plen = 0usize;
    let mut idx = 0usize;
    if len >= 2 && in_buf[1] == b':' as u16 {
        prefix[0] = in_buf[0];
        prefix[1] = b':' as u16;
        plen = 2;
        idx = 2;
        if idx < len && in_buf[idx] == b'\\' as u16 {
            prefix[2] = b'\\' as u16;
            plen = 3;
            idx += 1;
        }
    } else if len >= 1 && in_buf[0] == b'\\' as u16 {
        prefix[0] = b'\\' as u16;
        plen = 1;
        idx = 1;
    }

    // Pila de rangos (start, end) dentro de in_buf
    let mut seg_start = [0usize; 64];
    let mut seg_end = [0usize; 64];
    let mut depth = 0usize;

    while idx < len {
        while idx < len && in_buf[idx] == b'\\' as u16 {
            idx += 1;
        }
        if idx >= len {
            break;
        }
        let s = idx;
        while idx < len && in_buf[idx] != b'\\' as u16 {
            idx += 1;
        }
        let e = idx;
        let slen = e - s;
        if slen == 1 && in_buf[s] == b'.' as u16 {
            continue;
        }
        if slen == 2 && in_buf[s] == b'.' as u16 && in_buf[s + 1] == b'.' as u16 {
            if depth > 0 {
                depth -= 1;
            }
            continue;
        }
        if depth < 64 {
            seg_start[depth] = s;
            seg_end[depth] = e;
            depth += 1;
        }
    }

    let mut out_pos = 0usize;
    for k in 0..plen {
        if out_pos + 1 < MAX_PATH {
            *dst.add(out_pos) = prefix[k];
            out_pos += 1;
        }
    }
    for d in 0..depth {
        if d > 0 || (plen > 0 && prefix[plen - 1] != b'\\' as u16) {
            if out_pos + 1 < MAX_PATH {
                *dst.add(out_pos) = b'\\' as u16;
                out_pos += 1;
            }
        }
        for p in seg_start[d]..seg_end[d] {
            if out_pos + 1 < MAX_PATH {
                *dst.add(out_pos) = in_buf[p];
                out_pos += 1;
            }
        }
    }
    if out_pos == 0 {
        *dst.add(0) = b'.' as u16;
        out_pos = 1;
    }
    *dst.add(out_pos) = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCanonicalizeA(dst: *mut u8, src: *const u8) -> i32 {
    cole_sys::log::cole_trace_api("PathCanonicalizeA");
    if dst.is_null() || src.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wsrc = [0u16; MAX_PATH];
    let mut wdst = [0u16; MAX_PATH];
    let mut i = 0usize;
    while i + 1 < MAX_PATH {
        let c = *src.add(i);
        if c == 0 {
            break;
        }
        wsrc[i] = c as u16;
        i += 1;
    }
    wsrc[i] = 0;
    if PathCanonicalizeW(wdst.as_mut_ptr(), wsrc.as_ptr()) == 0 {
        return 0;
    }
    let mut o = 0usize;
    while o + 1 < MAX_PATH && wdst[o] != 0 {
        *dst.add(o) = wdst[o] as u8;
        o += 1;
    }
    *dst.add(o) = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathFileExistsW(psz_path: *const u16) -> i32 {
    cole_sys::log::cole_trace_api("PathFileExistsW");
    if GetFileAttributesW(psz_path) != INVALID_FILE_ATTRIBUTES {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathFindFileNameW(psz_path: *const u16) -> *const u16 {
    cole_sys::log::cole_trace_api("PathFindFileNameW");
    if psz_path.is_null() {
        return ptr::null();
    }
    let mut last = psz_path;
    let mut p = psz_path;
    while *p != 0 {
        let ch = *p;
        if ch == b'\\' as u16 || ch == b'/' as u16 || ch == b':' as u16 {
            if *p.add(1) != 0 {
                last = p.add(1);
            }
        }
        p = p.add(1);
    }
    last
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCombineW(
    psz_dest: *mut u16,
    psz_dir: *const u16,
    psz_file: *const u16,
) -> *mut u16 {
    cole_sys::log::cole_trace_api("PathCombineW");
    if psz_dest.is_null() {
        return ptr::null_mut();
    }
    let mut combined = [0u16; 520];
    let mut pos = 0usize;
    if !psz_dir.is_null() {
        let mut i = 0usize;
        while pos + 1 < combined.len() && *psz_dir.add(i) != 0 {
            combined[pos] = *psz_dir.add(i);
            pos += 1;
            i += 1;
        }
    }
    if !psz_file.is_null() && *psz_file != 0 {
        let f0 = *psz_file;
        let f1 = *psz_file.add(1);
        if f1 == b':' as u16 || ((f0 == b'\\' as u16 || f0 == b'/' as u16) && (f1 == b'\\' as u16 || f1 == b'/' as u16)) {
            pos = 0;
        } else if (f0 == b'\\' as u16 || f0 == b'/' as u16) && pos >= 2 && combined[1] == b':' as u16 {
            pos = 2;
        } else if pos > 0
            && combined[pos - 1] != b'\\' as u16
            && combined[pos - 1] != b'/' as u16
            && f0 != b'\\' as u16
            && f0 != b'/' as u16
            && pos + 1 < combined.len()
        {
            combined[pos] = b'\\' as u16;
            pos += 1;
        }
        let mut j = 0usize;
        while pos + 1 < combined.len() && *psz_file.add(j) != 0 {
            combined[pos] = *psz_file.add(j);
            pos += 1;
            j += 1;
        }
    }
    combined[pos] = 0;
    if PathCanonicalizeW(psz_dest, combined.as_ptr()) != 0 {
        psz_dest
    } else {
        ptr::null_mut()
    }
}
}

// ---------------------------------------------------------------------------
// KERNEL32.dll — Lector/Parser completo de archivos .INI (GetPrivateProfile*)
// ---------------------------------------------------------------------------

fn ini_trim(mut slice: &[u8]) -> &[u8] {
    while !slice.is_empty() && (slice[0] == b' ' || slice[0] == b'\t' || slice[0] == b'\r') {
        slice = &slice[1..];
    }
    while !slice.is_empty() {
        let last = slice[slice.len() - 1];
        if last == b' ' || last == b'\t' || last == b'\r' {
            slice = &slice[..slice.len() - 1];
        } else {
            break;
        }
    }
    slice
}

fn ini_strip_quotes_and_comments(raw: &[u8]) -> &[u8] {
    let s = ini_trim(raw);
    if s.len() >= 2 && ((s[0] == b'"' && s[s.len() - 1] == b'"') || (s[0] == b'\'' && s[s.len() - 1] == b'\'')) {
        return &s[1..s.len() - 1];
    }
    // Si no está entre comillas, cortar comentarios inline precedidos de espacio (p.ej. `123 ; comentario`)
    for i in 0..s.len() {
        if (s[i] == b';' || s[i] == b'#') && (i == 0 || s[i - 1] == b' ' || s[i - 1] == b'\t') {
            return ini_trim(&s[..i]);
        }
    }
    s
}

unsafe fn open_ini_file_unix(upath: &[u8]) -> i32 {
    let fd = open(upath.as_ptr(), O_RDONLY, 0);
    if fd >= 0 {
        return fd;
    }
    let len = upath.iter().position(|&b| b == 0).unwrap_or(upath.len());
    let slice = &upath[..len];
    let leaf = match slice.iter().rposition(|&b| b == b'/') {
        Some(pos) => &slice[pos + 1..],
        None => slice,
    };
    if leaf.is_empty() {
        return -1;
    }
    // Probar en el directorio actual (./<leaf>) y en los directorios de DLLs registrados
    let mut cand = [0u8; 512];
    if leaf.len() + 3 < cand.len() {
        cand[0] = b'.';
        cand[1] = b'/';
        cand[2..2 + leaf.len()].copy_from_slice(leaf);
        cand[2 + leaf.len()] = 0;
        let fd2 = open(cand.as_ptr(), O_RDONLY, 0);
        if fd2 >= 0 {
            return fd2;
        }
    }
    for idx in 0..crate::cole_env::MAX_ADDED_DLL_DIRS {
        let dir_ptr = crate::cole_env::cole_get_added_dll_dir(idx);
        if !dir_ptr.is_null() {
            let mut dlen = 0usize;
            while dlen < 380 && *dir_ptr.add(dlen) != 0 {
                cand[dlen] = *dir_ptr.add(dlen);
                dlen += 1;
            }
            if dlen > 0 && dlen + leaf.len() + 2 < cand.len() {
                if cand[dlen - 1] != b'/' {
                    cand[dlen] = b'/';
                    dlen += 1;
                }
                cand[dlen..dlen + leaf.len()].copy_from_slice(leaf);
                cand[dlen + leaf.len()] = 0;
                let fd3 = open(cand.as_ptr(), O_RDONLY, 0);
                if fd3 >= 0 {
                    return fd3;
                }
            }
        }
    }
    -1
}

unsafe fn load_ini_bytes(upath: &[u8]) -> Option<(*mut u8, usize)> {
    
    let fd = open_ini_file_unix(upath);
    if fd < 0 {
        return None;
    }
    let mut st = core::mem::zeroed::<Stat>();
    if fstat(fd, &mut st) != 0 || st.st_size <= 0 {
        close(fd);
        return None;
    }
    let fsize = (st.st_size as usize).min(4 * 1024 * 1024);
    let raw = malloc(fsize + 4) as *mut u8;
    if raw.is_null() {
        close(fd);
        return None;
    }
    let mut total = 0usize;
    while total < fsize {
        let n = read(fd, raw.add(total), fsize - total);
        if n <= 0 {
            break;
        }
        total += n as usize;
    }
    close(fd);

    // Detectar UTF-16LE BOM (0xFF 0xFE)
    if total >= 2 && *raw == 0xFF && *raw.add(1) == 0xFE {
        let u16_cnt = (total - 2) / 2;
        let out_cap = u16_cnt * 3 + 4;
        let utf8 = malloc(out_cap) as *mut u8;
        if utf8.is_null() {
            free(raw as *mut c_void);
            return None;
        }
        let mut o = 0usize;
        for i in 0..u16_cnt {
            let w = u16::from_le_bytes([*raw.add(2 + i * 2), *raw.add(2 + i * 2 + 1)]);
            if w == 0 {
                break;
            }
            if w < 0x80 {
                *utf8.add(o) = w as u8;
                o += 1;
            } else if w < 0x800 {
                *utf8.add(o) = 0xC0 | ((w >> 6) as u8);
                *utf8.add(o + 1) = 0x80 | ((w & 0x3F) as u8);
                o += 2;
            } else {
                *utf8.add(o) = 0xE0 | ((w >> 12) as u8);
                *utf8.add(o + 1) = 0x80 | (((w >> 6) & 0x3F) as u8);
                *utf8.add(o + 2) = 0x80 | ((w & 0x3F) as u8);
                o += 3;
            }
        }
        free(raw as *mut c_void);
        return Some((utf8, o));
    }

    Some((raw, total))
}

unsafe fn copy_utf8_to_wide_single(src: &[u8], dst: *mut u16, size: u32) -> u32 {
    if dst.is_null() || size == 0 {
        return 0;
    }
    let cap = (size as usize).saturating_sub(1);
    let mut i = 0usize;
    let mut o = 0usize;
    while i < src.len() && src[i] != 0 && o < cap {
        let b0 = src[i];
        let (cp, adv) = if b0 < 0x80 {
            (b0 as u16, 1)
        } else if (b0 & 0xE0) == 0xC0 && i + 1 < src.len() {
            ((((b0 & 0x1F) as u16) << 6) | ((src[i + 1] & 0x3F) as u16), 2)
        } else if (b0 & 0xF0) == 0xE0 && i + 2 < src.len() {
            (
                (((b0 & 0x0F) as u16) << 12)
                    | (((src[i + 1] & 0x3F) as u16) << 6)
                    | ((src[i + 2] & 0x3F) as u16),
                3,
            )
        } else {
            (b0 as u16, 1)
        };
        *dst.add(o) = cp;
        o += 1;
        i += adv;
    }
    *dst.add(o) = 0;
    o as u32
}

unsafe fn copy_wide_default(def: *const u16, dst: *mut u16, size: u32) -> u32 {
    if dst.is_null() || size == 0 {
        return 0;
    }
    let cap = (size as usize).saturating_sub(1);
    if def.is_null() {
        *dst = 0;
        return 0;
    }
    let mut o = 0usize;
    while o < cap && *def.add(o) != 0 {
        *dst.add(o) = *def.add(o);
        o += 1;
    }
    // Win32 GetPrivateProfileString corta espacios finales de lpDefault
    while o > 0 && (*dst.add(o - 1) == b' ' as u16 || *dst.add(o - 1) == b'\t' as u16) {
        o -= 1;
    }
    *dst.add(o) = 0;
    o as u32
}

unsafe fn append_multisz_wide(item: &[u8], dst: *mut u16, pos: &mut usize, cap: usize, truncated: &mut bool) {
    if *truncated || cap < 2 {
        *truncated = true;
        return;
    }
    for &b in item {
        if *pos + 2 >= cap {
            *truncated = true;
            return;
        }
        *dst.add(*pos) = b as u16;
        *pos += 1;
    }
    *dst.add(*pos) = 0;
    *pos += 1;
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileSectionNamesW(
    return_buffer: *mut u16,
    size: u32,
    file_name: *const u16,
) -> u32 {
    cole_sys::log::cole_trace_api("GetPrivateProfileSectionNamesW");
    GetPrivateProfileStringW(ptr::null(), ptr::null(), ptr::null(), return_buffer, size, file_name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileSectionNamesA(
    return_buffer: *mut u8,
    size: u32,
    file_name: *const u8,
) -> u32 {
    cole_sys::log::cole_trace_api("GetPrivateProfileSectionNamesA");
    GetPrivateProfileStringA(ptr::null(), ptr::null(), ptr::null(), return_buffer, size, file_name)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileStringW(
    app_name: *const u16,
    key_name: *const u16,
    default: *const u16,
    returned_string: *mut u16,
    size: u32,
    file_name: *const u16,
) -> u32 {
    
    cole_sys::log::cole_trace_api("GetPrivateProfileStringW");
    if returned_string.is_null() || size == 0 {
        return 0;
    }
    if file_name.is_null() {
        if app_name.is_null() || key_name.is_null() {
            *returned_string = 0;
            if size >= 2 {
                *returned_string.add(1) = 0;
            }
            return 0;
        }
        return copy_wide_default(default, returned_string, size);
    }

    let mut upath = [0u8; 1024];
    utf16_to_unix(file_name, &mut upath);
    let Some((raw_ptr, raw_len)) = load_ini_bytes(&upath) else {
        if app_name.is_null() || key_name.is_null() {
            *returned_string = 0;
            if size >= 2 {
                *returned_string.add(1) = 0;
            }
            return 0;
        }
        return copy_wide_default(default, returned_string, size);
    };

    let mut data = core::slice::from_raw_parts(raw_ptr, raw_len);
    if data.len() >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
        data = &data[3..];
    }

    let mut app_u8 = [0u8; 256];
    let mut app_len = 0usize;
    if !app_name.is_null() {
        while app_len + 1 < app_u8.len() {
            let w = *app_name.add(app_len);
            if w == 0 {
                break;
            }
            app_u8[app_len] = if w < 0x80 { w as u8 } else { b'?' };
            app_len += 1;
        }
        app_u8[app_len] = 0;
    }
    let target_app = ini_trim(&app_u8[..app_len]);

    let mut key_u8 = [0u8; 256];
    let mut key_len = 0usize;
    if !key_name.is_null() {
        while key_len + 1 < key_u8.len() {
            let w = *key_name.add(key_len);
            if w == 0 {
                break;
            }
            key_u8[key_len] = if w < 0x80 { w as u8 } else { b'?' };
            key_len += 1;
        }
        key_u8[key_len] = 0;
    }
    let target_key = ini_trim(&key_u8[..key_len]);

    let mut cur_sec: &[u8] = b"";
    let mut pos = 0usize;
    let mut truncated = false;
    let cap = size as usize;

    for raw_line in data.split(|&b| b == b'\n') {
        let line = ini_trim(raw_line);
        if line.is_empty() || line[0] == b';' || line[0] == b'#' {
            continue;
        }
        if line[0] == b'[' {
            if let Some(end_b) = line.iter().position(|&b| b == b']') {
                cur_sec = ini_trim(&line[1..end_b]);
                if app_name.is_null() {
                    append_multisz_wide(cur_sec, returned_string, &mut pos, cap, &mut truncated);
                }
            }
            continue;
        }
        if !app_name.is_null() && cur_sec.eq_ignore_ascii_case(target_app) {
            if let Some(eq_pos) = line.iter().position(|&b| b == b'=') {
                let k = ini_trim(&line[..eq_pos]);
                let v = ini_strip_quotes_and_comments(&line[eq_pos + 1..]);
                if key_name.is_null() {
                    append_multisz_wide(k, returned_string, &mut pos, cap, &mut truncated);
                } else if k.eq_ignore_ascii_case(target_key) {
                    let written = copy_utf8_to_wide_single(v, returned_string, size);
                    free(raw_ptr as *mut c_void);
                    return written;
                }
            }
        }
    }

    free(raw_ptr as *mut c_void);

    if app_name.is_null() || key_name.is_null() {
        if pos < cap {
            *returned_string.add(pos) = 0;
        } else if cap >= 2 {
            *returned_string.add(cap - 2) = 0;
            *returned_string.add(cap - 1) = 0;
        }
        if truncated && size >= 2 {
            return size - 2;
        }
        return if pos > 0 { (pos - 1) as u32 } else { 0 };
    }

    copy_wide_default(default, returned_string, size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileStringA(
    app_name: *const u8,
    key_name: *const u8,
    default: *const u8,
    returned_string: *mut u8,
    size: u32,
    file_name: *const u8,
) -> u32 {
    cole_sys::log::cole_trace_api("GetPrivateProfileStringA");
    if returned_string.is_null() || size == 0 {
        return 0;
    }
    let mut w_app = [0u16; 256];
    let mut w_key = [0u16; 256];
    let mut w_def = [0u16; 512];
    let mut w_file = [0u16; 512];
    let p_app = if app_name.is_null() {
        ptr::null()
    } else {
        let mut i = 0usize;
        while i < 255 && *app_name.add(i) != 0 {
            w_app[i] = *app_name.add(i) as u16;
            i += 1;
        }
        w_app.as_ptr()
    };
    let p_key = if key_name.is_null() {
        ptr::null()
    } else {
        let mut i = 0usize;
        while i < 255 && *key_name.add(i) != 0 {
            w_key[i] = *key_name.add(i) as u16;
            i += 1;
        }
        w_key.as_ptr()
    };
    let p_def = if default.is_null() {
        ptr::null()
    } else {
        let mut i = 0usize;
        while i < 511 && *default.add(i) != 0 {
            w_def[i] = *default.add(i) as u16;
            i += 1;
        }
        w_def.as_ptr()
    };
    let p_file = if file_name.is_null() {
        ptr::null()
    } else {
        let mut i = 0usize;
        while i < 511 && *file_name.add(i) != 0 {
            w_file[i] = *file_name.add(i) as u16;
            i += 1;
        }
        w_file.as_ptr()
    };

    
    let cap = (size as usize).min(65536);
    let w_out = malloc(cap * 2 + 4) as *mut u16;
    if w_out.is_null() {
        *returned_string = 0;
        return 0;
    }
    let n = GetPrivateProfileStringW(p_app, p_key, p_def, w_out, cap as u32, p_file);
    let is_multisz = app_name.is_null() || key_name.is_null();
    let copy_len = if is_multisz {
        (n as usize + 2).min(cap)
    } else {
        (n as usize + 1).min(cap)
    };
    for i in 0..copy_len {
        *returned_string.add(i) = (*w_out.add(i) & 0xFF) as u8;
    }
    free(w_out as *mut c_void);
    n
}
}

fn parse_ini_int_wide(s: &[u16], default: i32) -> u32 {
    let mut i = 0usize;
    while i < s.len() && (s[i] == b' ' as u16 || s[i] == b'\t' as u16) {
        i += 1;
    }
    if i >= s.len() || s[i] == 0 {
        return default as u32;
    }
    let mut sign = 1i64;
    if s[i] == b'-' as u16 {
        sign = -1;
        i += 1;
    } else if s[i] == b'+' as u16 {
        i += 1;
    }
    if i + 1 < s.len() && s[i] == b'0' as u16 && (s[i + 1] == b'x' as u16 || s[i + 1] == b'X' as u16) {
        i += 2;
        let mut val = 0i64;
        let mut digits = 0usize;
        while i < s.len() && s[i] != 0 {
            let c = s[i];
            let d = if c >= b'0' as u16 && c <= b'9' as u16 {
                (c - b'0' as u16) as i64
            } else if c >= b'a' as u16 && c <= b'f' as u16 {
                (c - b'a' as u16 + 10) as i64
            } else if c >= b'A' as u16 && c <= b'F' as u16 {
                (c - b'A' as u16 + 10) as i64
            } else {
                break;
            };
            val = val.wrapping_mul(16).wrapping_add(d);
            digits += 1;
            i += 1;
        }
        return if digits > 0 { (val * sign) as u32 } else { default as u32 };
    }
    let mut val = 0i64;
    let mut digits = 0usize;
    while i < s.len() && s[i] >= b'0' as u16 && s[i] <= b'9' as u16 {
        val = val.wrapping_mul(10).wrapping_add((s[i] - b'0' as u16) as i64);
        digits += 1;
        i += 1;
    }
    if digits > 0 {
        (val * sign) as u32
    } else {
        default as u32
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileIntW(
    app_name: *const u16,
    key_name: *const u16,
    default: i32,
    file_name: *const u16,
) -> u32 {
    cole_sys::log::cole_trace_api("GetPrivateProfileIntW");
    if app_name.is_null() || key_name.is_null() {
        return default as u32;
    }
    let mut buf = [0u16; 128];
    let n = GetPrivateProfileStringW(app_name, key_name, ptr::null(), buf.as_mut_ptr(), 128, file_name);
    if n == 0 {
        return default as u32;
    }
    parse_ini_int_wide(&buf[..n as usize], default)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileIntA(
    app_name: *const u8,
    key_name: *const u8,
    default: i32,
    file_name: *const u8,
) -> u32 {
    cole_sys::log::cole_trace_api("GetPrivateProfileIntA");
    if app_name.is_null() || key_name.is_null() {
        return default as u32;
    }
    let mut buf = [0u8; 128];
    let n = GetPrivateProfileStringA(app_name, key_name, ptr::null(), buf.as_mut_ptr(), 128, file_name);
    if n == 0 {
        return default as u32;
    }
    let mut wbuf = [0u16; 128];
    for i in 0..n as usize {
        wbuf[i] = buf[i] as u16;
    }
    parse_ini_int_wide(&wbuf[..n as usize], default)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileSectionW(
    app_name: *const u16,
    returned_string: *mut u16,
    size: u32,
    file_name: *const u16,
) -> u32 {
    
    cole_sys::log::cole_trace_api("GetPrivateProfileSectionW");
    if returned_string.is_null() || size == 0 || app_name.is_null() || file_name.is_null() {
        if !returned_string.is_null() && size > 0 {
            *returned_string = 0;
        }
        return 0;
    }
    let mut upath = [0u8; 1024];
    utf16_to_unix(file_name, &mut upath);
    let Some((raw_ptr, raw_len)) = load_ini_bytes(&upath) else {
        *returned_string = 0;
        return 0;
    };
    let mut data = core::slice::from_raw_parts(raw_ptr, raw_len);
    if data.len() >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
        data = &data[3..];
    }
    let mut app_u8 = [0u8; 256];
    utf16_to_unix(app_name, &mut app_u8);
    let app_len = app_u8.iter().position(|&b| b == 0).unwrap_or(0);
    let target_app = ini_trim(&app_u8[..app_len]);

    let mut cur_sec: &[u8] = b"";
    let mut pos = 0usize;
    let mut truncated = false;
    let cap = size as usize;

    for raw_line in data.split(|&b| b == b'\n') {
        let line = ini_trim(raw_line);
        if line.is_empty() || line[0] == b';' || line[0] == b'#' {
            continue;
        }
        if line[0] == b'[' {
            if let Some(end_b) = line.iter().position(|&b| b == b']') {
                cur_sec = ini_trim(&line[1..end_b]);
            }
            continue;
        }
        if cur_sec.eq_ignore_ascii_case(target_app) && line.contains(&b'=') {
            append_multisz_wide(line, returned_string, &mut pos, cap, &mut truncated);
        }
    }
    free(raw_ptr as *mut c_void);
    if pos < cap {
        *returned_string.add(pos) = 0;
    }
    if truncated && size >= 2 {
        size - 2
    } else if pos > 0 {
        (pos - 1) as u32
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetPrivateProfileSectionA(
    _app_name: *const u8,
    returned_string: *mut u8,
    size: u32,
    _file_name: *const u8,
) -> u32 {
    if !returned_string.is_null() && size > 0 {
        *returned_string = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WritePrivateProfileStringW(
    _app_name: *const u16,
    _key_name: *const u16,
    _string: *const u16,
    _file_name: *const u16,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WritePrivateProfileStringA(
    _app_name: *const u8,
    _key_name: *const u8,
    _string: *const u8,
    _file_name: *const u8,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyFileExW(
    lp_existing_file_name: *const u16,
    lp_new_file_name: *const u16,
    _lp_progress_routine: usize,
    _lp_data: *mut u8,
    _pb_cancel: *mut i32,
    dw_copy_flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("CopyFileExW");
    let fail_if_exists = (dw_copy_flags & 0x1) != 0;
    CopyFileW(lp_existing_file_name, lp_new_file_name, if fail_if_exists { 1 } else { 0 })
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyFileExA(
    lp_existing_file_name: *const u8,
    lp_new_file_name: *const u8,
    _lp_progress_routine: usize,
    _lp_data: *mut u8,
    _pb_cancel: *mut i32,
    dw_copy_flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("CopyFileExA");
    if lp_existing_file_name.is_null() || lp_new_file_name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut w_src = [0u16; 1024];
    let mut w_dst = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < w_src.len() && *lp_existing_file_name.add(i) != 0 {
        w_src[i] = *lp_existing_file_name.add(i) as u16;
        i += 1;
    }
    w_src[i] = 0;
    let mut j = 0usize;
    while j + 1 < w_dst.len() && *lp_new_file_name.add(j) != 0 {
        w_dst[j] = *lp_new_file_name.add(j) as u16;
        j += 1;
    }
    w_dst[j] = 0;
    let fail_if_exists = (dw_copy_flags & 0x1) != 0;
    CopyFileW(w_src.as_ptr(), w_dst.as_ptr(), if fail_if_exists { 1 } else { 0 })
}
}

/// `COPYFILE2_EXTENDED_PARAMETERS` (winbase.h)
#[repr(C)]
pub struct Copyfile2ExtendedParameters {
    pub size: u32,
    pub copy_flags: u32,
    pub cancel: *mut i32,
    pub progress_routine: usize,
    pub callback_context: *mut c_void,
}

// `CopyFile2` devuelve un HRESULT (S_OK = 0), no un BOOL.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyFile2(
    existing: *const u16,
    new: *const u16,
    params: *const Copyfile2ExtendedParameters,
) -> i32 {
    cole_sys::log::cole_trace_api("CopyFile2");
    const COPY_FILE_FAIL_IF_EXISTS: u32 = 0x1;
    const ERROR_REQUEST_ABORTED: u32 = 1235;
    let (flags, cancel) = if params.is_null() {
        (0u32, ptr::null_mut())
    } else {
        ((*params).copy_flags, (*params).cancel)
    };
    // Cancelación pedida antes de empezar.
    if !cancel.is_null() && core::ptr::read_volatile(cancel) != 0 {
        set_last_error(ERROR_REQUEST_ABORTED);
        return hresult_from_win32(ERROR_REQUEST_ABORTED);
    }
    let fail_if_exists = (flags & COPY_FILE_FAIL_IF_EXISTS) != 0;
    if CopyFileW(existing, new, if fail_if_exists { 1 } else { 0 }) != 0 {
        0
    } else {
        let e = get_last_error();
        hresult_from_win32(if e == 0 { 1 } else { e })
    }
}
}

#[inline(always)]
fn hresult_from_win32(err: u32) -> i32 {
    if err == 0 { 0 } else { ((err & 0xFFFF) | 0x8007_0000) as i32 }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MoveFileA(old: *const u8, new: *const u8) -> i32 {
    cole_sys::log::cole_trace_api("MoveFileA");
    let mut a = [0u8; 4096];
    let mut b = [0u8; 4096];
    if !ansi_to_unix(old, &mut a) || !ansi_to_unix(new, &mut b) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if rename(a.as_ptr(), b.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MoveFileExA(old: *const u8, new: *const u8, _flags: u32) -> i32 {
    cole_sys::log::cole_trace_api("MoveFileExA");
    MoveFileA(old, new)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyFileA(src: *const u8, dst: *const u8, fail_if_exists: i32) -> i32 {
    cole_sys::log::cole_trace_api("CopyFileA");
    CopyFileExA(
        src,
        dst,
        0,
        ptr::null_mut(),
        ptr::null_mut(),
        if fail_if_exists != 0 { 1 } else { 0 },
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTempPath2W(buf_len: u32, buffer: *mut u16) -> u32 {
    cole_sys::log::cole_trace_api("GetTempPath2W");
    GetTempPathW(buf_len, buffer)
}
}

// ---------------------------------------------------------------------------
// Extended Win32 FS + PathCch (api-ms-win-core-path-l1-1-0.dll) + SHLWAPI
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFinalPathNameByHandleW(
    h_file: ColeHandle,
    lpsz_file_path: *mut u16,
    cch_file_path: u32,
    dw_flags: u32,
) -> u32 {
    cole_sys::log::cole_trace_api("GetFinalPathNameByHandleW");
    
    let Some(fd) = handle_fd(h_file) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let mut proc_fd = [0u8; 64];
    let prefix = b"/proc/self/fd/";
    proc_fd[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut n_fd = if fd < 0 { 0u32 } else { fd as u32 };
    if n_fd == 0 {
        proc_fd[pos] = b'0';
        pos += 1;
    } else {
        let mut tmp = [0u8; 16];
        let mut ti = 0usize;
        while n_fd > 0 {
            tmp[ti] = b'0' + (n_fd % 10) as u8;
            n_fd /= 10;
            ti += 1;
        }
        while ti > 0 {
            ti -= 1;
            proc_fd[pos] = tmp[ti];
            pos += 1;
        }
    }
    proc_fd[pos] = 0;

    let mut target = [0u8; 1024];
    let rl = readlink(proc_fd.as_ptr(), target.as_mut_ptr(), 1020);
    let unix_slice: &[u8] = if rl > 0 {
        &target[..rl as usize]
    } else {
        b"/tmp"
    };

    // VOLUME_NAME_NONE = 0x4, VOLUME_NAME_NT = 0x2, VOLUME_NAME_GUID = 0x1, VOLUME_NAME_DOS = 0x0
    let vol_mode = dw_flags & 0x7;
    let mut wout = [0u16; 1040];
    let mut wlen = 0usize;
    if vol_mode == 0x2 {
        // \Device\HarddiskVolume1\...
        for &b in b"\\Device\\HarddiskVolume1" {
            wout[wlen] = b as u16;
            wlen += 1;
        }
    } else if vol_mode == 0x4 {
        // Sin prefijo de unidad
    } else {
        // DOS: "\\?\C:" o "C:" (CPython y Win32 esperan "\\?\C:\..." o "C:\...")
        for &b in b"C:" {
            wout[wlen] = b as u16;
            wlen += 1;
        }
    }
    for &b in unix_slice {
        if wlen + 1 >= wout.len() {
            break;
        }
        wout[wlen] = if b == b'/' { b'\\' as u16 } else { b as u16 };
        wlen += 1;
    }
    wout[wlen] = 0;

    set_last_error(ERROR_SUCCESS);
    if lpsz_file_path.is_null() || (cch_file_path as usize) <= wlen {
        return (wlen + 1) as u32;
    }
    for i in 0..=wlen {
        *lpsz_file_path.add(i) = wout[i];
    }
    wlen as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFinalPathNameByHandleA(
    h_file: ColeHandle,
    lpsz_file_path: *mut u8,
    cch_file_path: u32,
    dw_flags: u32,
) -> u32 {
    cole_sys::log::cole_trace_api("GetFinalPathNameByHandleA");
    let mut wbuf = [0u16; 1040];
    let n = GetFinalPathNameByHandleW(h_file, wbuf.as_mut_ptr(), 1040, dw_flags) as usize;
    if n == 0 {
        return 0;
    }
    if lpsz_file_path.is_null() || (cch_file_path as usize) <= n {
        return (n + 1) as u32;
    }
    for i in 0..n {
        *lpsz_file_path.add(i) = (wbuf[i] & 0xFF) as u8;
    }
    *lpsz_file_path.add(n) = 0;
    n as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLongPathNameW(
    lpsz_short_path: *const u16,
    lpsz_long_path: *mut u16,
    cch_buffer: u32,
) -> u32 {
    cole_sys::log::cole_trace_api("GetLongPathNameW");
    if lpsz_short_path.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let len = utf16_zlen(lpsz_short_path);
    if lpsz_long_path.is_null() || (cch_buffer as usize) <= len {
        return (len + 1) as u32;
    }
    let mut tmp = [0u16; 1040];
    let copy = len.min(1039);
    for i in 0..copy {
        tmp[i] = *lpsz_short_path.add(i);
    }
    tmp[copy] = 0;
    for i in 0..=copy {
        *lpsz_long_path.add(i) = tmp[i];
    }
    set_last_error(ERROR_SUCCESS);
    copy as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLongPathNameA(
    lpsz_short_path: *const u8,
    lpsz_long_path: *mut u8,
    cch_buffer: u32,
) -> u32 {
    cole_sys::log::cole_trace_api("GetLongPathNameA");
    if lpsz_short_path.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut len = 0usize;
    while len < 1039 && *lpsz_short_path.add(len) != 0 {
        len += 1;
    }
    if lpsz_long_path.is_null() || (cch_buffer as usize) <= len {
        return (len + 1) as u32;
    }
    let mut tmp = [0u8; 1040];
    for i in 0..len {
        tmp[i] = *lpsz_short_path.add(i);
    }
    tmp[len] = 0;
    for i in 0..=len {
        *lpsz_long_path.add(i) = tmp[i];
    }
    set_last_error(ERROR_SUCCESS);
    len as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetShortPathNameW(
    lpsz_long_path: *const u16,
    lpsz_short_path: *mut u16,
    cch_buffer: u32,
) -> u32 {
    GetLongPathNameW(lpsz_long_path, lpsz_short_path, cch_buffer)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetShortPathNameA(
    lpsz_long_path: *const u8,
    lpsz_short_path: *mut u8,
    cch_buffer: u32,
) -> u32 {
    GetLongPathNameA(lpsz_long_path, lpsz_short_path, cch_buffer)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDirectoryA(path: *const u8, _sec: *mut c_void) -> i32 {
    cole_sys::log::cole_trace_api("CreateDirectoryA");
    let mut p = [0u8; 4096];
    if !ansi_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if mkdir(p.as_ptr(), 0o755) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDirectoryExW(
    _template_dir: *const u16,
    new_dir: *const u16,
    sec: *mut c_void,
) -> i32 {
    CreateDirectoryW(new_dir, sec)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateDirectoryExA(
    _template_dir: *const u8,
    new_dir: *const u8,
    sec: *mut c_void,
) -> i32 {
    CreateDirectoryA(new_dir, sec)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveDirectoryA(path: *const u8) -> i32 {
    cole_sys::log::cole_trace_api("RemoveDirectoryA");
    let mut p = [0u8; 4096];
    if !ansi_to_unix(path, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if rmdir(p.as_ptr()) != 0 {
        set_last_error(errno_win());
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileAttributesExA(
    path: *const u8,
    level: u32,
    info: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("GetFileAttributesExA");
    if path.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wpath = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < wpath.len() && *path.add(i) != 0 {
        wpath[i] = *path.add(i) as u16;
        i += 1;
    }
    wpath[i] = 0;
    GetFileAttributesExW(wpath.as_ptr(), level, info)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFileAttributesA(path: *const u8, attrs: u32) -> i32 {
    cole_sys::log::cole_trace_api("SetFileAttributesA");
    if path.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wpath = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < wpath.len() && *path.add(i) != 0 {
        wpath[i] = *path.add(i) as u16;
        i += 1;
    }
    wpath[i] = 0;
    SetFileAttributesW(wpath.as_ptr(), attrs)
}
}

#[repr(C, packed(4))]
pub struct Win32FindDataA {
    pub dw_file_attributes: u32,
    pub ft_creation_time: u64,
    pub ft_last_access_time: u64,
    pub ft_last_write_time: u64,
    pub n_file_size_high: u32,
    pub n_file_size_low: u32,
    pub dw_reserved0: u32,
    pub dw_reserved1: u32,
    pub c_file_name: [u8; MAX_PATH],
    pub c_alternate_file_name: [u8; 14],
}

unsafe fn find_data_w_to_a(src: &Win32FindDataW, dst: *mut Win32FindDataA) {
    (*dst).dw_file_attributes = src.attrs;
    (*dst).ft_creation_time = src.ctime;
    (*dst).ft_last_access_time = src.atime;
    (*dst).ft_last_write_time = src.mtime;
    (*dst).n_file_size_high = src.size_high;
    (*dst).n_file_size_low = src.size_low;
    (*dst).dw_reserved0 = src.reserved0;
    (*dst).dw_reserved1 = src.reserved1;
    (*dst).c_file_name = [0u8; MAX_PATH];
    (*dst).c_alternate_file_name = [0u8; 14];
    let fname = src.file_name;
    for i in 0..(MAX_PATH - 1) {
        let w = fname[i];
        if w == 0 {
            break;
        }
        (*dst).c_file_name[i] = (w & 0xFF) as u8;
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindFirstFileA(
    pattern: *const u8,
    data: *mut Win32FindDataA,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("FindFirstFileA");
    if pattern.is_null() || data.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    let mut wpat = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < wpat.len() && *pattern.add(i) != 0 {
        wpat[i] = *pattern.add(i) as u16;
        i += 1;
    }
    wpat[i] = 0;
    let mut wdata = core::mem::zeroed::<Win32FindDataW>();
    let h = FindFirstFileW(wpat.as_ptr(), &mut wdata);
    if (h as isize) != INVALID_HANDLE_VALUE {
        find_data_w_to_a(&wdata, data);
    }
    h
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindFirstFileExA(
    pattern: *const u8,
    _info_level: u32,
    data: *mut c_void,
    _search_op: u32,
    _filter: *mut c_void,
    _flags: u32,
) -> ColeHandle {
    FindFirstFileA(pattern, data as *mut Win32FindDataA)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindNextFileA(
    handle: ColeHandle,
    data: *mut Win32FindDataA,
) -> i32 {
    cole_sys::log::cole_trace_api("FindNextFileA");
    if data.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wdata = core::mem::zeroed::<Win32FindDataW>();
    let ok = FindNextFileW(handle, &mut wdata);
    if ok != 0 {
        find_data_w_to_a(&wdata, data);
    }
    ok
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LockFile(
    _h_file: ColeHandle,
    _off_low: u32,
    _off_high: u32,
    _num_low: u32,
    _num_high: u32,
) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnlockFile(
    _h_file: ColeHandle,
    _off_low: u32,
    _off_high: u32,
    _num_low: u32,
    _num_high: u32,
) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LockFileEx(
    _h_file: ColeHandle,
    _flags: u32,
    _reserved: u32,
    _num_low: u32,
    _num_high: u32,
    _overlapped: *mut c_void,
) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnlockFileEx(
    _h_file: ColeHandle,
    _reserved: u32,
    _num_low: u32,
    _num_high: u32,
    _overlapped: *mut c_void,
) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDriveTypeA(_root: *const u8) -> u32 {
    3 // DRIVE_FIXED
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLogicalDrives() -> u32 {
    0x04 // C: drive (bit 2)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLogicalDriveStringsW(buf_len: u32, buf: *mut u16) -> u32 {
    let s: [u16; 5] = [b'C' as u16, b':' as u16, b'\\' as u16, 0, 0];
    if buf.is_null() || buf_len < 5 {
        return 5;
    }
    for i in 0..5 {
        *buf.add(i) = s[i];
    }
    4
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLogicalDriveStringsA(buf_len: u32, buf: *mut u8) -> u32 {
    let s: [u8; 5] = [b'C', b':', b'\\', 0, 0];
    if buf.is_null() || buf_len < 5 {
        return 5;
    }
    for i in 0..5 {
        *buf.add(i) = s[i];
    }
    4
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumeInformationW(
    _root_path: *const u16,
    vol_name_buf: *mut u16,
    vol_name_size: u32,
    vol_serial: *mut u32,
    max_comp_len: *mut u32,
    fs_flags: *mut u32,
    fs_name_buf: *mut u16,
    fs_name_size: u32,
) -> i32 {
    if !vol_name_buf.is_null() && vol_name_size > 0 {
        let vn = b"ColeDisk";
        let n = vn.len().min(vol_name_size as usize - 1);
        for i in 0..n {
            *vol_name_buf.add(i) = vn[i] as u16;
        }
        *vol_name_buf.add(n) = 0;
    }
    if !vol_serial.is_null() {
        *vol_serial = 0xC01E_0001;
    }
    if !max_comp_len.is_null() {
        *max_comp_len = 255;
    }
    if !fs_flags.is_null() {
        *fs_flags = 0x0007_00FF; // CASE_PRESERVED | UNICODE_ON_DISK
    }
    if !fs_name_buf.is_null() && fs_name_size > 0 {
        let fnm = b"NTFS";
        let n = fnm.len().min(fs_name_size as usize - 1);
        for i in 0..n {
            *fs_name_buf.add(i) = fnm[i] as u16;
        }
        *fs_name_buf.add(n) = 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumeInformationA(
    _root_path: *const u8,
    vol_name_buf: *mut u8,
    vol_name_size: u32,
    vol_serial: *mut u32,
    max_comp_len: *mut u32,
    fs_flags: *mut u32,
    fs_name_buf: *mut u8,
    fs_name_size: u32,
) -> i32 {
    if !vol_name_buf.is_null() && vol_name_size > 0 {
        let vn = b"ColeDisk";
        let n = vn.len().min(vol_name_size as usize - 1);
        for i in 0..n {
            *vol_name_buf.add(i) = vn[i];
        }
        *vol_name_buf.add(n) = 0;
    }
    if !vol_serial.is_null() {
        *vol_serial = 0xC01E_0001;
    }
    if !max_comp_len.is_null() {
        *max_comp_len = 255;
    }
    if !fs_flags.is_null() {
        *fs_flags = 0x0007_00FF;
    }
    if !fs_name_buf.is_null() && fs_name_size > 0 {
        let fnm = b"NTFS";
        let n = fnm.len().min(fs_name_size as usize - 1);
        for i in 0..n {
            *fs_name_buf.add(i) = fnm[i];
        }
        *fs_name_buf.add(n) = 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumePathNameW(
    _filename: *const u16,
    vol_path_name: *mut u16,
    cch: u32,
) -> i32 {
    if vol_path_name.is_null() || cch < 4 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *vol_path_name.add(0) = b'C' as u16;
    *vol_path_name.add(1) = b':' as u16;
    *vol_path_name.add(2) = b'\\' as u16;
    *vol_path_name.add(3) = 0;
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumePathNameA(
    _filename: *const u8,
    vol_path_name: *mut u8,
    cch: u32,
) -> i32 {
    if vol_path_name.is_null() || cch < 4 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *vol_path_name.add(0) = b'C';
    *vol_path_name.add(1) = b':';
    *vol_path_name.add(2) = b'\\';
    *vol_path_name.add(3) = 0;
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDiskFreeSpaceExA(
    _dir: *const u8,
    free_caller: *mut u64,
    total: *mut u64,
    free_total: *mut u64,
) -> i32 {
    GetDiskFreeSpaceExW(ptr::null(), free_caller, total, free_total)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDiskFreeSpaceW(
    _root: *const u16,
    sectors_per_cluster: *mut u32,
    bytes_per_sector: *mut u32,
    free_clusters: *mut u32,
    total_clusters: *mut u32,
) -> i32 {
    if !sectors_per_cluster.is_null() {
        *sectors_per_cluster = 8;
    }
    if !bytes_per_sector.is_null() {
        *bytes_per_sector = 512;
    }
    if !free_clusters.is_null() {
        *free_clusters = 16 * 1024 * 1024;
    }
    if !total_clusters.is_null() {
        *total_clusters = 32 * 1024 * 1024;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDiskFreeSpaceA(
    _root: *const u8,
    sectors_per_cluster: *mut u32,
    bytes_per_sector: *mut u32,
    free_clusters: *mut u32,
    total_clusters: *mut u32,
) -> i32 {
    GetDiskFreeSpaceW(ptr::null(), sectors_per_cluster, bytes_per_sector, free_clusters, total_clusters)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SearchPathW(
    lp_path: *const u16,
    lp_file_name: *const u16,
    _lp_extension: *const u16,
    n_buffer_length: u32,
    lp_buffer: *mut u16,
    lp_file_part: *mut *mut u16,
) -> u32 {
    cole_sys::log::cole_trace_api("SearchPathW");
    if lp_file_name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut candidate = [0u16; 520];
    if !lp_path.is_null() && *lp_path != 0 {
        PathCombineW(candidate.as_mut_ptr(), lp_path, lp_file_name);
    } else {
        let _ = GetFullPathNameW(lp_file_name, 520, candidate.as_mut_ptr(), ptr::null_mut());
    }
    if GetFileAttributesW(candidate.as_ptr()) == INVALID_FILE_ATTRIBUTES {
        set_last_error(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    GetFullPathNameW(candidate.as_ptr(), n_buffer_length, lp_buffer, lp_file_part)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SearchPathA(
    lp_path: *const u8,
    lp_file_name: *const u8,
    _lp_extension: *const u8,
    n_buffer_length: u32,
    lp_buffer: *mut u8,
    lp_file_part: *mut *mut u8,
) -> u32 {
    cole_sys::log::cole_trace_api("SearchPathA");
    if lp_file_name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut wpath = [0u16; 520];
    let mut wfile = [0u16; 520];
    if !lp_path.is_null() {
        let mut i = 0usize;
        while i < 519 && *lp_path.add(i) != 0 {
            wpath[i] = *lp_path.add(i) as u16;
            i += 1;
        }
    }
    let mut j = 0usize;
    while j < 519 && *lp_file_name.add(j) != 0 {
        wfile[j] = *lp_file_name.add(j) as u16;
        j += 1;
    }
    let mut wout = [0u16; 520];
    let n = SearchPathW(
        if lp_path.is_null() { ptr::null() } else { wpath.as_ptr() },
        wfile.as_ptr(),
        ptr::null(),
        520,
        wout.as_mut_ptr(),
        ptr::null_mut(),
    ) as usize;
    if n == 0 {
        return 0;
    }
    if lp_buffer.is_null() || (n_buffer_length as usize) <= n {
        return (n + 1) as u32;
    }
    let mut last_sep = None;
    for i in 0..n {
        let b = (wout[i] & 0xFF) as u8;
        *lp_buffer.add(i) = b;
        if b == b'\\' || b == b'/' {
            last_sep = Some(i);
        }
    }
    *lp_buffer.add(n) = 0;
    if !lp_file_part.is_null() {
        *lp_file_part = match last_sep {
            Some(idx) => lp_buffer.add(idx + 1),
            None => lp_buffer,
        };
    }
    n as u32
}
}

// --- api-ms-win-core-path-l1-1-0.dll (PathCch*) & SHLWAPI ---

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchCanonicalizeEx(
    psz_path_out: *mut u16,
    cch_path_out: usize,
    psz_path_in: *const u16,
    _dw_flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("PathCchCanonicalizeEx");
    if psz_path_out.is_null() || cch_path_out == 0 || psz_path_in.is_null() {
        return 0x8007_0057u32 as i32; // E_INVALIDARG
    }
    let mut tmp = [0u16; 1040];
    if PathCanonicalizeW(tmp.as_mut_ptr(), psz_path_in) == 0 {
        return 0x8007_0057u32 as i32;
    }
    let len = utf16_zlen(tmp.as_ptr());
    if len + 1 > cch_path_out {
        return 0x8007_007Au32 as i32; // HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)
    }
    for i in 0..=len {
        *psz_path_out.add(i) = tmp[i];
    }
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchCanonicalize(
    psz_path_out: *mut u16,
    cch_path_out: usize,
    psz_path_in: *const u16,
) -> i32 {
    PathCchCanonicalizeEx(psz_path_out, cch_path_out, psz_path_in, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchCombineEx(
    psz_path_out: *mut u16,
    cch_path_out: usize,
    psz_path_in: *const u16,
    psz_more: *const u16,
    _dw_flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("PathCchCombineEx");
    if psz_path_out.is_null() || cch_path_out == 0 {
        return 0x8007_0057u32 as i32;
    }
    let mut tmp = [0u16; 1040];
    if PathCombineW(tmp.as_mut_ptr(), psz_path_in, psz_more).is_null() {
        return 0x8007_0057u32 as i32;
    }
    let len = utf16_zlen(tmp.as_ptr());
    if len + 1 > cch_path_out {
        return 0x8007_007Au32 as i32;
    }
    for i in 0..=len {
        *psz_path_out.add(i) = tmp[i];
    }
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchCombine(
    psz_path_out: *mut u16,
    cch_path_out: usize,
    psz_path_in: *const u16,
    psz_more: *const u16,
) -> i32 {
    PathCchCombineEx(psz_path_out, cch_path_out, psz_path_in, psz_more, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchSkipRoot(
    psz_path: *const u16,
    ppsz_root_end: *mut *const u16,
) -> i32 {
    cole_sys::log::cole_trace_api("PathCchSkipRoot");
    if psz_path.is_null() || ppsz_root_end.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let mut i = 0usize;
    if *psz_path == b'\\' as u16
        && *psz_path.add(1) == b'\\' as u16
        && (*psz_path.add(2) == b'?' as u16 || *psz_path.add(2) == b'.' as u16)
        && *psz_path.add(3) == b'\\' as u16
    {
        i = 4;
    }
    let c0 = *psz_path.add(i);
    let c1 = *psz_path.add(i + 1);
    if ((c0 >= b'A' as u16 && c0 <= b'Z' as u16) || (c0 >= b'a' as u16 && c0 <= b'z' as u16))
        && c1 == b':' as u16
    {
        i += 2;
        if *psz_path.add(i) == b'\\' as u16 || *psz_path.add(i) == b'/' as u16 {
            i += 1;
        }
        *ppsz_root_end = psz_path.add(i);
        return 0;
    }
    if c0 == b'\\' as u16 || c0 == b'/' as u16 {
        *ppsz_root_end = psz_path.add(i + 1);
        return 0;
    }
    0x8007_0057u32 as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchIsRoot(psz_path: *const u16) -> i32 {
    if psz_path.is_null() || *psz_path == 0 {
        return 0;
    }
    let mut end: *const u16 = ptr::null();
    if PathCchSkipRoot(psz_path, &mut end) == 0 && !end.is_null() && *end == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchRemoveFileSpec(
    psz_path: *mut u16,
    cch_path: usize,
) -> i32 {
    cole_sys::log::cole_trace_api("PathCchRemoveFileSpec");
    if psz_path.is_null() || cch_path == 0 {
        return 0x8007_0057u32 as i32;
    }
    let len = utf16_zlen(psz_path).min(cch_path - 1);
    if len == 0 {
        return 1; // S_FALSE
    }
    let mut root_end: *const u16 = ptr::null();
    let min_idx = if PathCchSkipRoot(psz_path, &mut root_end) == 0 && !root_end.is_null() {
        (root_end as usize).saturating_sub(psz_path as usize) / 2
    } else {
        0
    };
    let mut end = len;
    while end > min_idx && (*psz_path.add(end - 1) == b'\\' as u16 || *psz_path.add(end - 1) == b'/' as u16) {
        end -= 1;
    }
    let mut last_sep = None;
    for i in min_idx..end {
        let c = *psz_path.add(i);
        if c == b'\\' as u16 || c == b'/' as u16 {
            last_sep = Some(i);
        }
    }
    match last_sep {
        Some(idx) => {
            let cut = idx.max(min_idx);
            *psz_path.add(cut) = 0;
            0 // S_OK
        }
        None => {
            if len > min_idx {
                *psz_path.add(min_idx) = 0;
                0
            } else {
                1 // S_FALSE
            }
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchAddBackslashEx(
    psz_path: *mut u16,
    cch_path: usize,
    ppsz_end: *mut *mut u16,
    pcch_remaining: *mut usize,
) -> i32 {
    if psz_path.is_null() || cch_path == 0 {
        return 0x8007_0057u32 as i32;
    }
    let mut len = utf16_zlen(psz_path);
    if len == 0 {
        if !ppsz_end.is_null() {
            *ppsz_end = psz_path;
        }
        if !pcch_remaining.is_null() {
            *pcch_remaining = cch_path;
        }
        return 1; // S_FALSE
    }
    let last = *psz_path.add(len - 1);
    let rc = if last != b'\\' as u16 && last != b'/' as u16 {
        if len + 2 > cch_path {
            return 0x8007_007Au32 as i32;
        }
        *psz_path.add(len) = b'\\' as u16;
        len += 1;
        *psz_path.add(len) = 0;
        0 // S_OK
    } else {
        1 // S_FALSE
    };
    if !ppsz_end.is_null() {
        *ppsz_end = psz_path.add(len);
    }
    if !pcch_remaining.is_null() {
        *pcch_remaining = cch_path.saturating_sub(len);
    }
    rc
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchAddBackslash(psz_path: *mut u16, cch_path: usize) -> i32 {
    PathCchAddBackslashEx(psz_path, cch_path, ptr::null_mut(), ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchRemoveBackslashEx(
    psz_path: *mut u16,
    cch_path: usize,
    ppsz_end: *mut *mut u16,
    pcch_remaining: *mut usize,
) -> i32 {
    if psz_path.is_null() || cch_path == 0 {
        return 0x8007_0057u32 as i32;
    }
    let mut len = utf16_zlen(psz_path);
    let mut root_end: *const u16 = ptr::null();
    let min_idx = if PathCchSkipRoot(psz_path, &mut root_end) == 0 && !root_end.is_null() {
        (root_end as usize).saturating_sub(psz_path as usize) / 2
    } else {
        0
    };
    let rc = if len > min_idx && (*psz_path.add(len - 1) == b'\\' as u16 || *psz_path.add(len - 1) == b'/' as u16) {
        len -= 1;
        *psz_path.add(len) = 0;
        0 // S_OK
    } else {
        1 // S_FALSE
    };
    if !ppsz_end.is_null() {
        *ppsz_end = psz_path.add(len);
    }
    if !pcch_remaining.is_null() {
        *pcch_remaining = cch_path.saturating_sub(len);
    }
    rc
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchRemoveBackslash(psz_path: *mut u16, cch_path: usize) -> i32 {
    PathCchRemoveBackslashEx(psz_path, cch_path, ptr::null_mut(), ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCchFindExtension(
    psz_path: *const u16,
    cch_path: usize,
    ppsz_ext: *mut *const u16,
) -> i32 {
    if psz_path.is_null() || cch_path == 0 || ppsz_ext.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let len = utf16_zlen(psz_path).min(cch_path);
    let mut last_dot: *const u16 = ptr::null();
    for i in 0..len {
        let c = *psz_path.add(i);
        if c == b'.' as u16 {
            last_dot = psz_path.add(i);
        } else if c == b'\\' as u16 || c == b'/' as u16 || c == b' ' as u16 {
            last_dot = ptr::null();
        }
    }
    *ppsz_ext = if last_dot.is_null() {
        psz_path.add(len)
    } else {
        last_dot
    };
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathAllocCanonicalize(
    psz_path_in: *const u16,
    dw_flags: u32,
    ppsz_path_out: *mut *mut u16,
) -> i32 {
    if ppsz_path_out.is_null() || psz_path_in.is_null() {
        return 0x8007_0057u32 as i32;
    }
    *ppsz_path_out = ptr::null_mut();
    let buf = crate::nt_sys::LocalAlloc(0x40, 2080) as *mut u16;
    if buf.is_null() {
        return 0x8007_000Eu32 as i32;
    }
    let hr = PathCchCanonicalizeEx(buf, 1040, psz_path_in, dw_flags);
    if hr < 0 {
        let _ = crate::k32_ntdll::gnu_k32_local_free(buf as *mut c_void);
        return hr;
    }
    *ppsz_path_out = buf;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathAllocCombine(
    psz_path_in: *const u16,
    psz_more: *const u16,
    dw_flags: u32,
    ppsz_path_out: *mut *mut u16,
) -> i32 {
    if ppsz_path_out.is_null() {
        return 0x8007_0057u32 as i32;
    }
    *ppsz_path_out = ptr::null_mut();
    let buf = crate::nt_sys::LocalAlloc(0x40, 2080) as *mut u16;
    if buf.is_null() {
        return 0x8007_000Eu32 as i32;
    }
    let hr = PathCchCombineEx(buf, 1040, psz_path_in, psz_more, dw_flags);
    if hr < 0 {
        let _ = crate::k32_ntdll::gnu_k32_local_free(buf as *mut c_void);
        return hr;
    }
    *ppsz_path_out = buf;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathFileExistsA(psz_path: *const u8) -> i32 {
    if GetFileAttributesA(psz_path) != INVALID_FILE_ATTRIBUTES { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathFindFileNameA(psz_path: *const u8) -> *const u8 {
    if psz_path.is_null() {
        return ptr::null();
    }
    let mut last = psz_path;
    let mut p = psz_path;
    while *p != 0 {
        let ch = *p;
        if ch == b'\\' || ch == b'/' || ch == b':' {
            if *p.add(1) != 0 {
                last = p.add(1);
            }
        }
        p = p.add(1);
    }
    last
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathCombineA(
    psz_dest: *mut u8,
    psz_dir: *const u8,
    psz_file: *const u8,
) -> *mut u8 {
    if psz_dest.is_null() {
        return ptr::null_mut();
    }
    let mut wdir = [0u16; MAX_PATH];
    let mut wfile = [0u16; MAX_PATH];
    let mut wdest = [0u16; MAX_PATH];
    if !psz_dir.is_null() {
        let mut i = 0usize;
        while i + 1 < MAX_PATH && *psz_dir.add(i) != 0 {
            wdir[i] = *psz_dir.add(i) as u16;
            i += 1;
        }
    }
    if !psz_file.is_null() {
        let mut i = 0usize;
        while i + 1 < MAX_PATH && *psz_file.add(i) != 0 {
            wfile[i] = *psz_file.add(i) as u16;
            i += 1;
        }
    }
    if PathCombineW(
        wdest.as_mut_ptr(),
        if psz_dir.is_null() { ptr::null() } else { wdir.as_ptr() },
        if psz_file.is_null() { ptr::null() } else { wfile.as_ptr() },
    )
    .is_null()
    {
        return ptr::null_mut();
    }
    let mut o = 0usize;
    while o + 1 < MAX_PATH && wdest[o] != 0 {
        *psz_dest.add(o) = (wdest[o] & 0xFF) as u8;
        o += 1;
    }
    *psz_dest.add(o) = 0;
    psz_dest
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathRemoveFileSpecW(psz_path: *mut u16) -> i32 {
    if PathCchRemoveFileSpec(psz_path, MAX_PATH) == 0 { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathRemoveFileSpecA(psz_path: *mut u8) -> i32 {
    if psz_path.is_null() {
        return 0;
    }
    let mut wbuf = [0u16; MAX_PATH];
    let mut i = 0usize;
    while i + 1 < MAX_PATH && *psz_path.add(i) != 0 {
        wbuf[i] = *psz_path.add(i) as u16;
        i += 1;
    }
    wbuf[i] = 0;
    if PathRemoveFileSpecW(wbuf.as_mut_ptr()) == 0 {
        return 0;
    }
    let mut o = 0usize;
    while o + 1 < MAX_PATH && wbuf[o] != 0 {
        *psz_path.add(o) = (wbuf[o] & 0xFF) as u8;
        o += 1;
    }
    *psz_path.add(o) = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathFindExtensionW(psz_path: *const u16) -> *const u16 {
    if psz_path.is_null() {
        return ptr::null();
    }
    let mut ext: *const u16 = ptr::null();
    let _ = PathCchFindExtension(psz_path, 32768, &mut ext);
    ext
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathFindExtensionA(psz_path: *const u8) -> *const u8 {
    if psz_path.is_null() {
        return ptr::null();
    }
    let mut last_dot: *const u8 = ptr::null();
    let mut p = psz_path;
    while *p != 0 {
        let c = *p;
        if c == b'.' {
            last_dot = p;
        } else if c == b'\\' || c == b'/' || c == b' ' {
            last_dot = ptr::null();
        }
        p = p.add(1);
    }
    if last_dot.is_null() { p } else { last_dot }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathAddBackslashW(psz_path: *mut u16) -> *mut u16 {
    if psz_path.is_null() {
        return ptr::null_mut();
    }
    let mut end: *mut u16 = ptr::null_mut();
    if PathCchAddBackslashEx(psz_path, MAX_PATH, &mut end, ptr::null_mut()) < 0 {
        ptr::null_mut()
    } else {
        end
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathAddBackslashA(psz_path: *mut u8) -> *mut u8 {
    if psz_path.is_null() {
        return ptr::null_mut();
    }
    let mut len = 0usize;
    while len < MAX_PATH && *psz_path.add(len) != 0 {
        len += 1;
    }
    if len > 0 && len + 1 < MAX_PATH {
        let last = *psz_path.add(len - 1);
        if last != b'\\' && last != b'/' {
            *psz_path.add(len) = b'\\';
            len += 1;
            *psz_path.add(len) = 0;
        }
    }
    psz_path.add(len)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathRemoveBackslashW(psz_path: *mut u16) -> *mut u16 {
    if psz_path.is_null() {
        return ptr::null_mut();
    }
    let mut end: *mut u16 = ptr::null_mut();
    let _ = PathCchRemoveBackslashEx(psz_path, MAX_PATH, &mut end, ptr::null_mut());
    end
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathRemoveBackslashA(psz_path: *mut u8) -> *mut u8 {
    if psz_path.is_null() {
        return ptr::null_mut();
    }
    let mut len = 0usize;
    while len < MAX_PATH && *psz_path.add(len) != 0 {
        len += 1;
    }
    if len > 1 && (*psz_path.add(len - 1) == b'\\' || *psz_path.add(len - 1) == b'/') {
        if !(len == 3 && *psz_path.add(1) == b':') {
            len -= 1;
            *psz_path.add(len) = 0;
        }
    }
    psz_path.add(len)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsRelativeW(psz_path: *const u16) -> i32 {
    if psz_path.is_null() || *psz_path == 0 {
        return 1;
    }
    let c0 = *psz_path;
    let c1 = *psz_path.add(1);
    if c0 == b'\\' as u16 || c0 == b'/' as u16 || c1 == b':' as u16 {
        0
    } else {
        1
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsRelativeA(psz_path: *const u8) -> i32 {
    if psz_path.is_null() || *psz_path == 0 {
        return 1;
    }
    let c0 = *psz_path;
    let c1 = *psz_path.add(1);
    if c0 == b'\\' || c0 == b'/' || c1 == b':' {
        0
    } else {
        1
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsDirectoryW(psz_path: *const u16) -> i32 {
    let attr = GetFileAttributesW(psz_path);
    if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        0x10
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsDirectoryA(psz_path: *const u8) -> i32 {
    let attr = GetFileAttributesA(psz_path);
    if attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        0x10
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsFileSpecW(psz_path: *const u16) -> i32 {
    if psz_path.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while *psz_path.add(i) != 0 {
        let c = *psz_path.add(i);
        if c == b'\\' as u16 || c == b'/' as u16 || c == b':' as u16 {
            return 0;
        }
        i += 1;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PathIsFileSpecA(psz_path: *const u8) -> i32 {
    if psz_path.is_null() {
        return 0;
    }
    let mut i = 0usize;
    while *psz_path.add(i) != 0 {
        let c = *psz_path.add(i);
        if c == b'\\' || c == b'/' || c == b':' {
            return 0;
        }
        i += 1;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHStrDupW(psz: *const u16, ppwsz: *mut *mut u16) -> i32 {
    if ppwsz.is_null() {
        return 0x8007_0057u32 as i32;
    }
    *ppwsz = ptr::null_mut();
    if psz.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let len = utf16_zlen(psz);
    let dst = crate::ext_hooks::cole_winrt::CoTaskMemAlloc((len + 1) * 2) as *mut u16;
    if dst.is_null() {
        return 0x8007_000Eu32 as i32;
    }
    for i in 0..=len {
        *dst.add(i) = *psz.add(i);
    }
    *ppwsz = dst;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHStrDupA(psz: *const u8, ppwsz: *mut *mut u16) -> i32 {
    if ppwsz.is_null() || psz.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let mut wbuf = [0u16; 1024];
    let mut i = 0usize;
    while i + 1 < wbuf.len() && *psz.add(i) != 0 {
        wbuf[i] = *psz.add(i) as u16;
        i += 1;
    }
    wbuf[i] = 0;
    SHStrDupW(wbuf.as_ptr(), ppwsz)
}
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

pub unsafe fn cole_register_host_fd(fd: i32, _append: bool) -> usize {
    alloc_pipe_handle(fd) as usize
}

pub unsafe fn cole_lookup_host_fd(handle: usize) -> Option<(i32, bool)> {
    handle_fd(handle as ColeHandle).map(|fd| (fd, false))
}

// ---------------------------------------------------------------------------
// Named Pipes, Hard Links, Volume Enumeration & GetFileInformationByName
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateNamedPipeW(
    _lp_name: *const u16,
    _dw_open_mode: u32,
    _dw_pipe_mode: u32,
    _n_max_instances: u32,
    _n_out_buffer_size: u32,
    _n_in_buffer_size: u32,
    _n_default_time_out: u32,
    _lp_security_attributes: *mut c_void,
) -> ColeHandle {
    let fd = memfd_create(b"cole_named_pipe\0".as_ptr(), 0);
    if fd < 0 {
        set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    set_last_error(ERROR_SUCCESS);
    alloc_pipe_handle(fd)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateNamedPipeA(
    _lp_name: *const u8,
    dw_open_mode: u32,
    dw_pipe_mode: u32,
    n_max_instances: u32,
    n_out_buffer_size: u32,
    n_in_buffer_size: u32,
    n_default_time_out: u32,
    lp_security_attributes: *mut c_void,
) -> ColeHandle {
    CreateNamedPipeW(
        ptr::null(),
        dw_open_mode,
        dw_pipe_mode,
        n_max_instances,
        n_out_buffer_size,
        n_in_buffer_size,
        n_default_time_out,
        lp_security_attributes,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ConnectNamedPipe(
    _h_named_pipe: ColeHandle,
    lp_overlapped: *mut c_void,
) -> i32 {
    if !lp_overlapped.is_null() {
        set_last_error(535); // ERROR_PIPE_CONNECTED
        return 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DisconnectNamedPipe(_h_named_pipe: ColeHandle) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNamedPipeHandleStateW(
    _h_named_pipe: ColeHandle,
    lp_state: *mut u32,
    lp_cur_instances: *mut u32,
    lp_max_collection_count: *mut u32,
    lp_collect_data_timeout: *mut u32,
    lp_user_name: *mut u16,
    n_max_user_name_size: u32,
) -> i32 {
    if !lp_state.is_null() { *lp_state = 0; }
    if !lp_cur_instances.is_null() { *lp_cur_instances = 1; }
    if !lp_max_collection_count.is_null() { *lp_max_collection_count = 0; }
    if !lp_collect_data_timeout.is_null() { *lp_collect_data_timeout = 0; }
    if !lp_user_name.is_null() && n_max_user_name_size > 0 {
        *lp_user_name = 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNamedPipeHandleStateA(
    h_named_pipe: ColeHandle,
    lp_state: *mut u32,
    lp_cur_instances: *mut u32,
    lp_max_collection_count: *mut u32,
    lp_collect_data_timeout: *mut u32,
    lp_user_name: *mut u8,
    n_max_user_name_size: u32,
) -> i32 {
    if !lp_user_name.is_null() && n_max_user_name_size > 0 {
        *lp_user_name = 0;
    }
    GetNamedPipeHandleStateW(
        h_named_pipe,
        lp_state,
        lp_cur_instances,
        lp_max_collection_count,
        lp_collect_data_timeout,
        ptr::null_mut(),
        0,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetNamedPipeHandleState(
    _h_named_pipe: ColeHandle,
    _lp_mode: *const u32,
    _lp_max_collection_count: *const u32,
    _lp_collect_data_timeout: *const u32,
) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitNamedPipeW(_lp_named_pipe_name: *const u16, _n_time_out: u32) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WaitNamedPipeA(_lp_named_pipe_name: *const u8, _n_time_out: u32) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn TransactNamedPipe(
    _h_named_pipe: ColeHandle,
    _lp_in_buffer: *const c_void,
    _n_in_buffer_size: u32,
    _lp_out_buffer: *mut c_void,
    _n_out_buffer_size: u32,
    lp_bytes_read: *mut u32,
    _lp_overlapped: *mut c_void,
) -> i32 {
    if !lp_bytes_read.is_null() {
        *lp_bytes_read = 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CallNamedPipeW(
    _lp_named_pipe_name: *const u16,
    _lp_in_buffer: *const c_void,
    _n_in_buffer_size: u32,
    _lp_out_buffer: *mut c_void,
    _n_out_buffer_size: u32,
    lp_bytes_read: *mut u32,
    _n_time_out: u32,
) -> i32 {
    if !lp_bytes_read.is_null() {
        *lp_bytes_read = 0;
    }
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateHardLinkW(
    lp_file_name: *const u16,
    lp_existing_file_name: *const u16,
    _lp_security_attributes: *mut c_void,
) -> i32 {
    
    let mut new_p = [0u8; 4096];
    let mut old_p = [0u8; 4096];
    if !utf16_to_unix(lp_file_name, &mut new_p) || !utf16_to_unix(lp_existing_file_name, &mut old_p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if link(old_p.as_ptr(), new_p.as_ptr()) == 0 {
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    CopyFileW(lp_existing_file_name, lp_file_name, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateHardLinkA(
    lp_file_name: *const u8,
    lp_existing_file_name: *const u8,
    _lp_security_attributes: *mut c_void,
) -> i32 {
    
    let mut new_p = [0u8; 4096];
    let mut old_p = [0u8; 4096];
    if !ansi_to_unix(lp_file_name, &mut new_p) || !ansi_to_unix(lp_existing_file_name, &mut old_p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if link(old_p.as_ptr(), new_p.as_ptr()) == 0 {
        set_last_error(ERROR_SUCCESS);
        return 1;
    }
    CopyFileA(lp_existing_file_name, lp_file_name, 0)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindFirstVolumeW(
    lpsz_volume_name: *mut u16,
    cch_buffer_length: u32,
) -> ColeHandle {
    let vol = b"\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\\0";
    if lpsz_volume_name.is_null() || (cch_buffer_length as usize) < vol.len() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    for (i, &b) in vol.iter().enumerate() {
        *lpsz_volume_name.add(i) = b as u16;
    }
    set_last_error(ERROR_SUCCESS);
    0x4FFF_0001usize as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindFirstVolumeA(
    lpsz_volume_name: *mut u8,
    cch_buffer_length: u32,
) -> ColeHandle {
    let vol = b"\\\\?\\Volume{00000000-0000-0000-0000-000000000001}\\\0";
    if lpsz_volume_name.is_null() || (cch_buffer_length as usize) < vol.len() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    core::ptr::copy_nonoverlapping(vol.as_ptr(), lpsz_volume_name, vol.len());
    set_last_error(ERROR_SUCCESS);
    0x4FFF_0001usize as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindNextVolumeW(
    _h_find_volume: ColeHandle,
    _lpsz_volume_name: *mut u16,
    _cch_buffer_length: u32,
) -> i32 {
    set_last_error(ERROR_NO_MORE_FILES);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindNextVolumeA(
    _h_find_volume: ColeHandle,
    _lpsz_volume_name: *mut u8,
    _cch_buffer_length: u32,
) -> i32 {
    set_last_error(ERROR_NO_MORE_FILES);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindVolumeClose(_h_find_volume: ColeHandle) -> i32 {
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumePathNamesForVolumeNameW(
    _lpsz_volume_name: *const u16,
    lpsz_volume_path_names: *mut u16,
    cch_buffer_length: u32,
    lpcch_return_length: *mut u32,
) -> i32 {
    if !lpcch_return_length.is_null() {
        *lpcch_return_length = 5;
    }
    if lpsz_volume_path_names.is_null() || cch_buffer_length < 5 {
        set_last_error(234); // ERROR_MORE_DATA
        return 0;
    }
    *lpsz_volume_path_names.add(0) = b'C' as u16;
    *lpsz_volume_path_names.add(1) = b':' as u16;
    *lpsz_volume_path_names.add(2) = b'\\' as u16;
    *lpsz_volume_path_names.add(3) = 0;
    *lpsz_volume_path_names.add(4) = 0;
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetVolumePathNamesForVolumeNameA(
    _lpsz_volume_name: *const u8,
    lpsz_volume_path_names: *mut u8,
    cch_buffer_length: u32,
    lpcch_return_length: *mut u32,
) -> i32 {
    if !lpcch_return_length.is_null() {
        *lpcch_return_length = 5;
    }
    if lpsz_volume_path_names.is_null() || cch_buffer_length < 5 {
        set_last_error(234); // ERROR_MORE_DATA
        return 0;
    }
    *lpsz_volume_path_names.add(0) = b'C';
    *lpsz_volume_path_names.add(1) = b':';
    *lpsz_volume_path_names.add(2) = b'\\';
    *lpsz_volume_path_names.add(3) = 0;
    *lpsz_volume_path_names.add(4) = 0;
    set_last_error(ERROR_SUCCESS);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileInformationByName(
    _file_name: *const u16,
    _file_info_class: u32,
    _file_info_buf: *mut c_void,
    _file_info_buf_size: u32,
) -> i32 {
    // Indicar ERROR_NOT_SUPPORTED (50) para que Python 3.12 use el camino estándar GetFileAttributesExW / GetFileInformationByHandleEx
    set_last_error(50);
    0
}
}
