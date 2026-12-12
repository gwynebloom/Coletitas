cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFilePointerEx(
    handle: ColeHandle,
    dist: LargeInteger,
    new_pos: *mut LargeInteger,
    method: u32,
) -> i32 {
    crate::log::cole_trace_api("SetFilePointerEx");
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
    crate::log::cole_trace_api("SetEndOfFile");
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
    crate::log::cole_trace_api("GetFileSize");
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
    crate::log::cole_trace_api("GetFileSizeEx");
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
    crate::log::cole_trace_api("GetFileType");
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
    crate::log::cole_trace_api("GetFileInformationByHandle");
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
    crate::log::cole_trace_api("FlushFileBuffers");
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
    crate::log::cole_trace_api("DeleteFileW");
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
    crate::log::cole_trace_api("DeleteFileA");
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
    crate::log::cole_trace_api("RemoveDirectoryW");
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
    crate::log::cole_trace_api("CreateDirectoryW");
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
    crate::log::cole_trace_api("MoveFileW");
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
    crate::log::cole_trace_api("MoveFileExW");
    MoveFileW(old, new)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopyFileW(src: *const u16, dst: *const u16, fail_if_exists: i32) -> i32 {
    crate::log::cole_trace_api("CopyFileW");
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
    crate::log::cole_trace_api("ReplaceFileW");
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
        crate::log::cole_trace_path("GetFileAttributes", path, false, *__errno_location());
        set_last_error(errno_win());
        return INVALID_FILE_ATTRIBUTES;
    }
    crate::log::cole_trace_path("GetFileAttributes", path, true, 0);
    set_last_error(ERROR_SUCCESS);
    mode_to_attrs(st.st_mode)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetFileAttributesW(path: *const u16) -> u32 {
    crate::log::cole_trace_api("GetFileAttributesW");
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
    crate::log::cole_trace_api("GetFileAttributesA");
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
    crate::log::cole_trace_api("GetFileAttributesExW");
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
        crate::log::cole_trace_path("GetFileAttributesExW", p.as_ptr(), false, *__errno_location());
        set_last_error(errno_win());
        return 0;
    }
    crate::log::cole_trace_path("GetFileAttributesExW", p.as_ptr(), true, 0);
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
    crate::log::cole_trace_api("SetFileAttributesW");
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
    crate::log::cole_trace_api("SetFileTime");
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
    unsafe extern "C" {
        fn futimens(fd: i32, times: *const Timespec) -> i32;
    }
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
    crate::log::cole_trace_api("GetFileTime");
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
        crate::log::cole_trace_path("FindFirstFile(opendir)", dir, false, *__errno_location());
        set_last_error(errno_win());
        return INVALID_HANDLE_VALUE as ColeHandle;
    }
    crate::log::cole_trace_path("FindFirstFile(opendir)", dir, true, 0);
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
    unsafe extern "C" {
        fn malloc(s: usize) -> *mut c_void;
        fn strdup(s: *const u8) -> *mut u8;
    }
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
    crate::log::cole_trace_api("FindFirstFileW");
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
    crate::log::cole_trace_api("FindFirstFileExW");
    FindFirstFileW(name, data as *mut Win32FindDataW)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FindNextFileW(handle: ColeHandle, data: *mut Win32FindDataW) -> i32 {
    crate::log::cole_trace_api("FindNextFileW");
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
    crate::log::cole_trace_api("FindClose");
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
    crate::log::cole_trace_api("GetFullPathNameW");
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
    crate::log::cole_trace_api("GetFullPathNameA");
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
    crate::log::cole_trace_api("GetCurrentDirectoryW");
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
    crate::log::cole_trace_api("GetCurrentDirectoryA");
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
    crate::log::cole_trace_api("SetCurrentDirectoryW");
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
    crate::log::cole_trace_api("SetCurrentDirectoryA");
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
    crate::log::cole_trace_api("GetTempPathW");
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
    crate::log::cole_trace_api("GetTempFileNameW");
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
        unsafe extern "C" {
            fn clock_gettime(clk: i32, ts: *mut Timespec) -> i32;
        }
        let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
        clock_gettime(1, &mut ts); // MONOTONIC
        ts.tv_nsec as u32 ^ (ts.tv_sec as u32)
    }
}

