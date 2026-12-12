cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn WideCharToMultiByte(
    cp: u32,
    _flags: u32,
    src: *const u16,
    cch: i32,
    dst: *mut u8,
    cb: i32,
    _def: *const u8,
    used_def: *mut i32,
) -> i32 {
    let _ = cp;
    if !used_def.is_null() {
        *used_def = 0;
    }
    if src.is_null() || cb < 0 || cch == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // cch < 0: cadena terminada en NUL, el NUL se convierte tambien.
    let len = if cch < 0 {
        let mut i = 0usize;
        while *src.add(i) != 0 {
            i += 1;
        }
        i + 1
    } else {
        cch as usize
    };
    let slice = core::slice::from_raw_parts(src, len);
    let need = utf16_to_utf8_each(slice, |_, _| {});
    if cb == 0 || dst.is_null() {
        return need as i32;
    }
    if need > cb as usize {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    utf16_to_utf8_each(slice, |k, b| *dst.add(k) = b);
    need as i32
}
}

// ---------------------------------------------------------------------------
// String APIs
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn lstrlenA(s: *const u8) -> i32 {
    crate::log::cole_trace_api("lstrlenA");
    if s.is_null() {
        0
    } else {
        strlen(s) as i32
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn lstrlenW(s: *const u16) -> i32 {
    crate::log::cole_trace_api("lstrlenW");
    if s.is_null() {
        return 0;
    }
    let mut i = 0i32;
    while *s.add(i as usize) != 0 {
        i += 1;
    }
    i
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn lstrcmpiA(a: *const u8, b: *const u8) -> i32 {
    crate::log::cole_trace_api("lstrcmpiA");
    if a.is_null() || b.is_null() {
        return 0;
    }
    let mut i = 0usize;
    loop {
        let ca = tolower(*a.add(i) as i32) as u8;
        let cb = tolower(*b.add(i) as i32) as u8;
        if ca != cb || ca == 0 {
            return ca as i32 - cb as i32;
        }
        i += 1;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn lstrcmpiW(a: *const u16, b: *const u16) -> i32 {
    crate::log::cole_trace_api("lstrcmpiW");
    if a.is_null() || b.is_null() {
        return 0;
    }
    let mut i = 0usize;
    loop {
        let mut ca = *a.add(i);
        let mut cb = *b.add(i);
        if ca >= b'A' as u16 && ca <= b'Z' as u16 {
            ca += 32;
        }
        if cb >= b'A' as u16 && cb <= b'Z' as u16 {
            cb += 32;
        }
        if ca != cb || ca == 0 {
            return ca as i32 - cb as i32;
        }
        i += 1;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CompareStringW(
    _locale: u32,
    cmp_flags: u32,
    a: *const u16,
    alen: i32,
    b: *const u16,
    blen: i32,
) -> i32 {
    crate::log::cole_trace_api("CompareStringW");
    // CSTR_LESS_THAN=1 EQUAL=2 GREATER=3
    const NORM_IGNORECASE: u32 = 1;
    let ignore = cmp_flags & NORM_IGNORECASE != 0;
    let mut i = 0usize;
    let al = if alen < 0 { 1_000_000 } else { alen as usize };
    let bl = if blen < 0 { 1_000_000 } else { blen as usize };
    loop {
        if i >= al && i >= bl {
            return 2;
        }
        if i >= al {
            return 1;
        }
        if i >= bl {
            return 3;
        }
        let mut ca = *a.add(i);
        let mut cb = *b.add(i);
        if alen < 0 && ca == 0 && cb == 0 {
            return 2;
        }
        if alen < 0 && ca == 0 {
            return 1;
        }
        if blen < 0 && cb == 0 {
            return 3;
        }
        if ignore {
            if ca >= b'A' as u16 && ca <= b'Z' as u16 {
                ca += 32;
            }
            if cb >= b'A' as u16 && cb <= b'Z' as u16 {
                cb += 32;
            }
        }
        if ca < cb {
            return 1;
        }
        if ca > cb {
            return 3;
        }
        i += 1;
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CompareStringA(
    locale: u32,
    flags: u32,
    a: *const u8,
    alen: i32,
    b: *const u8,
    blen: i32,
) -> i32 {
    crate::log::cole_trace_api("CompareStringA");
    // convert stack small
    let mut aw = [0u16; 2048];
    let mut bw = [0u16; 2048];
    let al = if alen < 0 {
        strlen(a)
    } else {
        alen as usize
    };
    let bl = if blen < 0 {
        strlen(b)
    } else {
        blen as usize
    };
    for i in 0..al.min(2047) {
        aw[i] = *a.add(i) as u16;
    }
    for i in 0..bl.min(2047) {
        bw[i] = *b.add(i) as u16;
    }
    CompareStringW(
        locale,
        flags,
        aw.as_ptr(),
        al as i32,
        bw.as_ptr(),
        bl as i32,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetStringTypeW(
    _info_type: u32,
    src: *const u16,
    cch: i32,
    char_type: *mut u16,
) -> i32 {
    crate::log::cole_trace_api("GetStringTypeW");
    if src.is_null() || char_type.is_null() {
        return 0;
    }
    let n = if cch < 0 {
        let mut i = 0usize;
        while *src.add(i) != 0 {
            i += 1;
        }
        i
    } else {
        cch as usize
    };
    for i in 0..n {
        let c = *src.add(i);
        let mut t = 0u16;
        // C1_* rough
        if c >= b'0' as u16 && c <= b'9' as u16 {
            t |= 0x4; // digit
        }
        if (c >= b'A' as u16 && c <= b'Z' as u16) || (c >= b'a' as u16 && c <= b'z' as u16) {
            t |= 0x1; // alpha
        }
        if c == b' ' as u16 || c == 9 {
            t |= 0x8; // space
        }
        if c < 32 {
            t |= 0x20;
        }
        *char_type.add(i) = t;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LCMapStringW(
    _locale: u32,
    map_flags: u32,
    src: *const u16,
    cch_src: i32,
    dest: *mut u16,
    cch_dest: i32,
) -> i32 {
    crate::log::cole_trace_api("LCMapStringW");
    const LCMAP_LOWERCASE: u32 = 0x100;
    const LCMAP_UPPERCASE: u32 = 0x200;
    if src.is_null() {
        return 0;
    }
    let n = if cch_src < 0 {
        let mut i = 0usize;
        while *src.add(i) != 0 {
            i += 1;
        }
        i + 1
    } else {
        cch_src as usize
    };
    if cch_dest == 0 {
        return n as i32;
    }
    if dest.is_null() {
        return 0;
    }
    let copy = n.min(cch_dest as usize);
    for i in 0..copy {
        let mut c = *src.add(i);
        if map_flags & LCMAP_LOWERCASE != 0 && c >= b'A' as u16 && c <= b'Z' as u16 {
            c += 32;
        }
        if map_flags & LCMAP_UPPERCASE != 0 && c >= b'a' as u16 && c <= b'z' as u16 {
            c -= 32;
        }
        *dest.add(i) = c;
    }
    copy as i32
}
}

// ---------------------------------------------------------------------------
// Locale info from system
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserDefaultLCID() -> u32 {
    crate::log::cole_trace_api("GetUserDefaultLCID");
    let mut raw = [0u8; 64];
    sys_locale_raw(&mut raw);
    locale_to_lcid(&raw)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserDefaultLocaleName(buf: *mut u16, cch: i32) -> i32 {
    crate::log::cole_trace_api("GetUserDefaultLocaleName");
    if buf.is_null() || cch <= 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut raw = [0u8; 64];
    sys_locale_raw(&mut raw);
    let mut name = [0u8; 64];
    locale_to_win_name(&raw, &mut name);
    let n = utf8_to_utf16(buf, cch as usize, &name);
    (n + 1) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsValidLocale(_lcid: u32, _flags: u32) -> i32 {
    crate::log::cole_trace_api("IsValidLocale");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnumSystemLocalesW(callback: usize, _flags: u32) -> i32 {
    crate::log::cole_trace_api("EnumSystemLocalesW");
    if callback == 0 {
        return 0;
    }
    // Una entrada: locale actual como string LCID hex
    let lcid = GetUserDefaultLCID();
    let mut s = [0u16; 16];
    // "%08x"
    let hex = b"0123456789ABCDEF";
    for i in 0..8 {
        let shift = (7 - i) * 4;
        s[i] = hex[((lcid >> shift) & 0xF) as usize] as u16;
    }
    s[8] = 0;
    type Cb = cole_sys::cole_winapi_ty!(unsafe fn(*mut u16) -> i32);
    let f: Cb = core::mem::transmute(callback);
    f(s.as_mut_ptr());
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLocaleInfoW(
    lcid: u32,
    lc_type: u32,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    crate::log::cole_trace_api("GetLocaleInfoW");
    let mut raw = [0u8; 64];
    sys_locale_raw(&mut raw);
    let mut name = [0u8; 64];
    locale_to_win_name(&raw, &mut name);
    // LOCALE_SNAME = 0x5c, LOCALE_SLANGUAGE rough
    let loc_str: &[u8] = &name;
    let _ = (lcid, lc_type);
    if cch == 0 {
        return (cstr_len_u8(loc_str.as_ptr()) + 1) as i32;
    }
    if buf.is_null() {
        return 0;
    }
    let n = utf8_to_utf16(buf, cch as usize, loc_str);
    (n + 1) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTimeFormatW(
    _lcid: u32,
    _flags: u32,
    st: *const SystemTime,
    _fmt: *const u16,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    crate::log::cole_trace_api("GetTimeFormatW");
    unsafe extern "C" {
        fn mktime(tm: *mut Tm) -> i64;
    }
    let mut tm = Tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 1,
        tm_mon: 0,
        tm_year: 70,
        tm_wday: 0,
        tm_yday: 0,
        tm_isdst: -1,
        tm_gmtoff: 0,
        tm_zone: ptr::null(),
    };
    if !st.is_null() {
        tm.tm_year = (*st).year as i32 - 1900;
        tm.tm_mon = (*st).month as i32 - 1;
        tm.tm_mday = (*st).day as i32;
        tm.tm_hour = (*st).hour as i32;
        tm.tm_min = (*st).minute as i32;
        tm.tm_sec = (*st).second as i32;
    } else {
        let mut t = 0i64;
        time(&mut t);
        localtime_r(&t, &mut tm);
    }
    setlocale(LC_TIME, b"\0".as_ptr());
    let mut out = [0u8; 64];
    strftime(out.as_mut_ptr(), out.len(), b"%H:%M:%S\0".as_ptr(), &tm);
    if cch == 0 {
        return (strlen(out.as_ptr()) + 1) as i32;
    }
    if buf.is_null() {
        return 0;
    }
    let n = utf8_to_utf16(buf, cch as usize, &out);
    (n + 1) as i32
}
}

#[repr(C)]
pub struct SystemTime {
    pub year: u16,
    pub month: u16,
    pub day_of_week: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDateFormatW(
    _lcid: u32,
    _flags: u32,
    st: *const SystemTime,
    _fmt: *const u16,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    crate::log::cole_trace_api("GetDateFormatW");
    let mut tm = Tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 1,
        tm_mon: 0,
        tm_year: 70,
        tm_wday: 0,
        tm_yday: 0,
        tm_isdst: -1,
        tm_gmtoff: 0,
        tm_zone: ptr::null(),
    };
    if !st.is_null() {
        tm.tm_year = (*st).year as i32 - 1900;
        tm.tm_mon = (*st).month as i32 - 1;
        tm.tm_mday = (*st).day as i32;
    } else {
        let mut t = 0i64;
        time(&mut t);
        localtime_r(&t, &mut tm);
    }
    setlocale(LC_TIME, b"\0".as_ptr());
    let mut out = [0u8; 64];
    strftime(out.as_mut_ptr(), out.len(), b"%x\0".as_ptr(), &tm);
    if cch == 0 {
        return (strlen(out.as_ptr()) + 1) as i32;
    }
    if buf.is_null() {
        return 0;
    }
    let n = utf8_to_utf16(buf, cch as usize, &out);
    (n + 1) as i32
}
}

// ---------------------------------------------------------------------------
// Windows / System directories (sintéticos) + SetDllDirectory
// ---------------------------------------------------------------------------

static DLL_DIR: SyncCell<[u8; 512]> = SyncCell::new([0u8; 512]);
pub const MAX_ADDED_DLL_DIRS: usize = 16;
static ADDED_DLL_DIRS: SyncCell<[[u8; 512]; MAX_ADDED_DLL_DIRS]> =
    SyncCell::new([[0u8; 512]; MAX_ADDED_DLL_DIRS]);

pub unsafe fn cole_add_dll_directory_utf8(raw_path: &[u8]) -> *mut c_void {
    let mut norm = [0u8; 512];
    let mut rlen = 0usize;
    while rlen < raw_path.len() && raw_path[rlen] != 0 {
        rlen += 1;
    }
    if rlen == 0 {
        return ptr::null_mut();
    }
    let mut start = 0usize;
    if rlen >= 4
        && (raw_path[0] == b'\\' || raw_path[0] == b'/')
        && (raw_path[1] == b'\\' || raw_path[1] == b'/' || raw_path[1] == b'?')
        && (raw_path[2] == b'?' || raw_path[2] == b'.')
        && (raw_path[3] == b'\\' || raw_path[3] == b'/')
    {
        start = 4;
    }
    if rlen >= start + 2 && raw_path[start + 1] == b':' {
        start += 2;
    }
    let mut nlen = 0usize;
    for &b in &raw_path[start..rlen] {
        if nlen < 509 {
            norm[nlen] = if b == b'\\' { b'/' } else { b };
            nlen += 1;
        }
    }
    if nlen == 0 {
        return ptr::null_mut();
    }
    if norm[nlen - 1] != b'/' {
        norm[nlen] = b'/';
        nlen += 1;
    }
    norm[nlen] = 0;

    let dirs = &mut *ADDED_DLL_DIRS.get();
    for i in 0..MAX_ADDED_DLL_DIRS {
        if dirs[i][0] != 0 && dirs[i][..=nlen] == norm[..=nlen] {
            return (0xADD1_0001usize + i) as *mut c_void;
        }
    }
    for i in 0..MAX_ADDED_DLL_DIRS {
        if dirs[i][0] == 0 {
            dirs[i][..=nlen].copy_from_slice(&norm[..=nlen]);
            return (0xADD1_0001usize + i) as *mut c_void;
        }
    }
    0xADD1_0001usize as *mut c_void
}

pub unsafe fn cole_add_dll_directory_w(new_directory: *const u16) -> *mut c_void {
    if new_directory.is_null() || *new_directory == 0 {
        return ptr::null_mut();
    }
    let mut buf = [0u8; 512];
    utf16_to_utf8(&mut buf, new_directory, 510);
    cole_add_dll_directory_utf8(&buf)
}

pub unsafe fn cole_remove_dll_directory(cookie: *mut c_void) -> i32 {
    let c = cookie as usize;
    if c >= 0xADD1_0001 && c < 0xADD1_0001 + MAX_ADDED_DLL_DIRS {
        let idx = c - 0xADD1_0001;
        (*ADDED_DLL_DIRS.get())[idx][0] = 0;
        return 1;
    }
    0
}

pub fn cole_get_added_dll_dir(idx: usize) -> *const u8 {
    if idx >= MAX_ADDED_DLL_DIRS {
        return ptr::null();
    }
    unsafe {
        let d = &(*ADDED_DLL_DIRS.get())[idx];
        if d[0] == 0 {
            ptr::null()
        } else {
            d.as_ptr()
        }
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowsDirectoryW(buf: *mut u16, size: u32) -> u32 {
    crate::log::cole_trace_api("GetWindowsDirectoryW");
    let s = b"C:\\Windows\0";
    if buf.is_null() || size < 11 {
        return 11;
    }
    utf8_to_utf16(buf, size as usize, s) as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDirectoryW(buf: *mut u16, size: u32) -> u32 {
    crate::log::cole_trace_api("GetSystemDirectoryW");
    let s = b"C:\\Windows\\System32\0";
    if buf.is_null() || size < 20 {
        return 20;
    }
    utf8_to_utf16(buf, size as usize, s) as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDirectoryA(buf: *mut u8, size: u32) -> u32 {
    crate::log::cole_trace_api("GetSystemDirectoryA");
    let s = b"C:\\Windows\\System32";
    if buf.is_null() || size < 20 {
        return 20;
    }
    let n = s.len().min(size as usize - 1);
    for i in 0..n {
        *buf.add(i) = s[i];
    }
    *buf.add(n) = 0;
    n as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDllDirectoryW(path: *const u16) -> i32 {
    crate::log::cole_trace_api("SetDllDirectoryW");
    let d = &mut *DLL_DIR.get();
    if path.is_null() {
        d[0] = 0;
        return 1;
    }
    if *path == 0 {
        return 1;
    }
    utf16_to_utf8(d, path, 511);
    let _ = cole_add_dll_directory_utf8(d);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetDllDirectoryA(path: *const u8) -> i32 {
    crate::log::cole_trace_api("SetDllDirectoryA");
    let d = &mut *DLL_DIR.get();
    if path.is_null() {
        d[0] = 0;
        return 1;
    }
    if *path == 0 {
        return 1;
    }
    let n = strlen(path).min(510);
    for i in 0..n {
        d[i] = *path.add(i);
    }
    d[n] = 0;
    let _ = cole_add_dll_directory_utf8(&d[..=n]);
    1
}
}

/// Para el loader: directorio extra de búsqueda de DLLs (UTF-8).
pub fn cole_dll_directory() -> *const u8 {
    unsafe {
        let d = &*DLL_DIR.get();
        if d[0] == 0 {
            ptr::null()
        } else {
            d.as_ptr()
        }
    }
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CompareStringEx(
    _locale: *const u16,
    flags: u32,
    s1: *const u16,
    c1: i32,
    s2: *const u16,
    c2: i32,
    _version: *mut c_void,
    _reserved: *mut c_void,
    _param: isize,
) -> i32 {
    crate::log::cole_trace_api("CompareStringEx");
    CompareStringW(0x400, flags, s1, c1, s2, c2)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLocaleInfoEx(
    _locale: *const u16,
    lc_type: u32,
    buf: *mut u16,
    cch: i32,
) -> i32 {
    crate::log::cole_trace_api("GetLocaleInfoEx");
    GetLocaleInfoW(0x400, lc_type, buf, cch)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LCMapStringEx(
    _locale: *const u16,
    flags: u32,
    src: *const u16,
    cch_src: i32,
    dest: *mut u16,
    cch_dest: i32,
    _version: *mut c_void,
    _reserved: *mut c_void,
    _param: isize,
) -> i32 {
    crate::log::cole_trace_api("LCMapStringEx");
    LCMapStringW(0x400, flags, src, cch_src, dest, cch_dest)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AreFileApisANSI() -> i32 {
    crate::log::cole_trace_api("AreFileApisANSI");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFileApisToANSI() {
    crate::log::cole_trace_api("SetFileApisToANSI");
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetFileApisToOEM() {
    crate::log::cole_trace_api("SetFileApisToOEM");
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetThreadLocale() -> u32 {
    crate::log::cole_trace_api("GetThreadLocale");
    GetUserDefaultLCID()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetThreadLocale(_lcid: u32) -> i32 {
    crate::log::cole_trace_api("SetThreadLocale");
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDefaultLCID() -> u32 {
    crate::log::cole_trace_api("GetSystemDefaultLCID");
    GetUserDefaultLCID()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDefaultLangID() -> u16 {
    crate::log::cole_trace_api("GetSystemDefaultLangID");
    (GetUserDefaultLCID() & 0xFFFF) as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserDefaultLangID() -> u16 {
    crate::log::cole_trace_api("GetUserDefaultLangID");
    (GetUserDefaultLCID() & 0xFFFF) as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDefaultUILanguage() -> u16 {
    crate::log::cole_trace_api("GetSystemDefaultUILanguage");
    (GetUserDefaultLCID() & 0xFFFF) as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserDefaultUILanguage() -> u16 {
    crate::log::cole_trace_api("GetUserDefaultUILanguage");
    (GetUserDefaultLCID() & 0xFFFF) as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSystemDefaultLocaleName(buf: *mut u16, cch: i32) -> i32 {
    crate::log::cole_trace_api("GetSystemDefaultLocaleName");
    GetUserDefaultLocaleName(buf, cch)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetEnvironmentStringsA() -> *mut u8 {
    crate::log::cole_trace_api("GetEnvironmentStringsA");
    let mut total_bytes = 2usize;
    let mut e = environ;
    if e.is_null() {
        let p = malloc(2) as *mut u8;
        if !p.is_null() {
            *p = 0;
            *p.add(1) = 0;
        }
        return p;
    }
    while !(*e).is_null() {
        let s = *e;
        total_bytes += strlen(s) + 1;
        e = e.add(1);
    }
    let p = malloc(total_bytes) as *mut u8;
    if p.is_null() {
        return ptr::null_mut();
    }
    let mut o = 0usize;
    e = environ;
    while !(*e).is_null() {
        let s = *e;
        let n = strlen(s);
        for i in 0..=n {
            *p.add(o + i) = *s.add(i);
        }
        o += n + 1;
        e = e.add(1);
    }
    *p.add(o) = 0;
    p
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetEnvironmentStrings() -> *mut u8 {
    GetEnvironmentStringsA()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeEnvironmentStringsA(s: *mut u8) -> i32 {
    crate::log::cole_trace_api("FreeEnvironmentStringsA");
    if !s.is_null() {
        free(s as *mut c_void);
    }
    1
}
}
