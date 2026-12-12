cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDiskFreeSpaceExW(
    _root: *const u16,
    free_to_caller: *mut u64,
    total: *mut u64,
    free_total: *mut u64,
) -> i32 {
    crate::log::cole_trace_api("GetDiskFreeSpaceExW");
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
    crate::log::cole_trace_api("GetDriveTypeW");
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
    crate::log::cole_trace_api("CreateFileMappingW");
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
    crate::log::cole_trace_api("CreateFileMappingA");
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
    crate::log::cole_trace_api("OpenFileMappingW");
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
    crate::log::cole_trace_api("OpenFileMappingA");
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
    crate::log::cole_trace_api("MapViewOfFile");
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
    crate::log::cole_trace_api("MapViewOfFileEx");
    if let Some(p) = crate::cole_ipc::map_view_of_file_ipc(mapping, access, off_high, off_low, n, base_addr) {
        return p;
    }
    unsafe { MapViewOfFile(mapping, access, off_high, off_low, n) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FlushViewOfFile(_addr: *const c_void, _bytes: usize) -> i32 {
    crate::log::cole_trace_api("FlushViewOfFile");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnmapViewOfFile(addr: *const c_void) -> i32 {
    crate::log::cole_trace_api("UnmapViewOfFile");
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
    crate::log::cole_trace_api("_lopen");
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
    crate::log::cole_trace_api("_lcreat");
    let mut p = [0u8; 4096];
    ansi_to_unix(path, &mut p);
    open(p.as_ptr(), O_CREAT | O_WRONLY | O_TRUNC, 0o666)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn _lread(fd: i32, buf: *mut c_void, n: u32) -> u32 {
    crate::log::cole_trace_api("_lread");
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
    crate::log::cole_trace_api("_lwrite");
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
    crate::log::cole_trace_api("_llseek");
    lseek(fd, off as i64, origin) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn _lclose(fd: i32) -> i32 {
    crate::log::cole_trace_api("_lclose");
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
    crate::log::cole_trace_api("LZCreateFileW");
    CreateFileW(name, access, share, ptr::null_mut(), disposition, 0, ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LZInit(fd: i32) -> i32 {
    crate::log::cole_trace_api("LZInit");
    fd // no compression layer
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LZCopy(src: i32, dst: i32) -> i32 {
    crate::log::cole_trace_api("LZCopy");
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
    crate::log::cole_trace_api("LZClose");
    close(fd);
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LZCloseFile(fd: i32) {
    crate::log::cole_trace_api("LZCloseFile");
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
    crate::log::cole_trace_api("CreateSymbolicLinkW");
    unsafe extern "C" {
        fn symlink(target: *const u8, linkpath: *const u8) -> i32;
    }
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
    crate::log::cole_trace_api("GetFileInformationByHandleEx");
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
    crate::log::cole_trace_api("SetFileInformationByHandle");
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
    crate::log::cole_trace_api("PathCanonicalizeW");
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
    crate::log::cole_trace_api("PathCanonicalizeA");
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
    crate::log::cole_trace_api("PathFileExistsW");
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
    crate::log::cole_trace_api("PathFindFileNameW");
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
    crate::log::cole_trace_api("PathCombineW");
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
    unsafe extern "C" {
        fn fstat(fd: i32, st: *mut Stat) -> i32;
        fn malloc(size: usize) -> *mut c_void;
        fn free(ptr: *mut c_void);
    }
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

