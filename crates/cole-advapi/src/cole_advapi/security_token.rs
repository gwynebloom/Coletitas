
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegQueryValueExW(
    hkey: ColeHandle,
    value_name: *const u16,
    _reserved: *mut u32,
    typ: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    crate::log::cole_trace_api("RegQueryValueExW");
    let mut name = [0u8; 256];
    if !value_name.is_null() {
        utf16_z_to_utf8(value_name, &mut name);
    }
    let ns =
        core::str::from_utf8(&name[..name.iter().position(|&c| c == 0).unwrap_or(0)]).unwrap_or("");
    let Some(i) = key_idx(hkey) else {
        if let Some(rc) = builtin_reg_fallback(ns, true, typ, data, cb_data) {
            return rc;
        }
        return ERROR_INVALID_HANDLE;
    };
    let mut path = [0u8; 900];
    value_path(i, ns, &mut path);
    let fd = open(path.as_ptr(), O_RDONLY | O_CLOEXEC, 0);
    if fd < 0 {
        if let Some(rc) = builtin_reg_fallback(ns, true, typ, data, cb_data) {
            return rc;
        }
        return ERROR_FILE_NOT_FOUND;
    }
    let mut hdr = [0u8; 4];
    if read(fd, hdr.as_mut_ptr() as *mut c_void, 4) != 4 {
        close(fd);
        return ERROR_FILE_NOT_FOUND;
    }
    let t = u32::from_le_bytes(hdr);
    let mut buf = [0u8; 65536];
    let n = read(fd, buf.as_mut_ptr() as *mut c_void, buf.len());
    close(fd);
    let n = if n > 0 { n as usize } else { 0 };
    write_reg_out(t, &buf[..n], typ, data, cb_data)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegQueryValueExA(
    hkey: ColeHandle,
    value_name: *const u8,
    _reserved: *mut u32,
    typ: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    crate::log::cole_trace_api("RegQueryValueExA");
    let ns = if value_name.is_null() {
        ""
    } else {
        core::str::from_utf8(cstr_to_slice(value_name)).unwrap_or("")
    };
    let Some(i) = key_idx(hkey) else {
        if let Some(rc) = builtin_reg_fallback(ns, false, typ, data, cb_data) {
            return rc;
        }
        return ERROR_INVALID_HANDLE;
    };
    let mut path = [0u8; 900];
    value_path(i, ns, &mut path);
    let fd = open(path.as_ptr(), O_RDONLY | O_CLOEXEC, 0);
    if fd < 0 {
        if let Some(rc) = builtin_reg_fallback(ns, false, typ, data, cb_data) {
            return rc;
        }
        return ERROR_FILE_NOT_FOUND;
    }
    let mut hdr = [0u8; 4];
    if read(fd, hdr.as_mut_ptr() as *mut c_void, 4) != 4 {
        close(fd);
        return ERROR_FILE_NOT_FOUND;
    }
    let t = u32::from_le_bytes(hdr);
    let mut buf = [0u8; 65536];
    let n = read(fd, buf.as_mut_ptr() as *mut c_void, buf.len());
    close(fd);
    let n = if n > 0 { n as usize } else { 0 };
    write_reg_out(t, &buf[..n], typ, data, cb_data)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegGetValueW(
    hkey: ColeHandle,
    sub_key: *const u16,
    value: *const u16,
    _flags: u32,
    pdw_type: *mut u32,
    pv_data: *mut u8,
    pcb_data: *mut u32,
) -> u32 {
    crate::log::cole_trace_api("RegGetValueW");
    if !sub_key.is_null() && *sub_key != 0 {
        let mut sub_h: ColeHandle = ptr::null_mut();
        let rc = RegOpenKeyExW(hkey, sub_key, 0, KEY_READ, &mut sub_h);
        if rc != ERROR_SUCCESS {
            return rc;
        }
        let r = RegQueryValueExW(sub_h, value, ptr::null_mut(), pdw_type, pv_data, pcb_data);
        RegCloseKey(sub_h);
        return r;
    }
    RegQueryValueExW(hkey, value, ptr::null_mut(), pdw_type, pv_data, pcb_data)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegGetValueA(
    hkey: ColeHandle,
    sub_key: *const u8,
    value: *const u8,
    _flags: u32,
    pdw_type: *mut u32,
    pv_data: *mut u8,
    pcb_data: *mut u32,
) -> u32 {
    crate::log::cole_trace_api("RegGetValueA");
    if !sub_key.is_null() && *sub_key != 0 {
        let mut sub_h: ColeHandle = ptr::null_mut();
        let rc = RegOpenKeyExA(hkey, sub_key, 0, KEY_READ, &mut sub_h);
        if rc != ERROR_SUCCESS {
            return rc;
        }
        let r = RegQueryValueExA(sub_h, value, ptr::null_mut(), pdw_type, pv_data, pcb_data);
        RegCloseKey(sub_h);
        return r;
    }
    RegQueryValueExA(hkey, value, ptr::null_mut(), pdw_type, pv_data, pcb_data)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegQueryInfoKeyW(
    hkey: ColeHandle,
    lp_class: *mut u16,
    lpcch_class: *mut u32,
    _lp_reserved: *mut u32,
    lpc_sub_keys: *mut u32,
    lpcb_max_sub_key_len: *mut u32,
    lpcb_max_class_len: *mut u32,
    lpc_values: *mut u32,
    lpcb_max_value_name_len: *mut u32,
    lpcb_max_value_len: *mut u32,
    lpcb_security_descriptor: *mut u32,
    lpft_last_write_time: *mut u64,
) -> u32 {
    crate::log::cole_trace_api("RegQueryInfoKeyW");
    if !lp_class.is_null() && !lpcch_class.is_null() && *lpcch_class > 0 {
        *lp_class = 0;
    }
    if !lpcch_class.is_null() {
        *lpcch_class = 0;
    }
    let mut subkeys = 0u32;
    let mut max_subkey_len = 0u32;
    let mut values = 0u32;
    let mut max_val_name_len = 0u32;
    let mut max_val_len = 0u32;

    if let Some(i) = key_idx(hkey) {
        let dir_path = &(*KEYS.get())[i].path;
        let dir = opendir(dir_path.as_ptr());
        if !dir.is_null() {
            loop {
                let ent = readdir(dir);
                if ent.is_null() {
                    break;
                }
                let np = (*ent).d_name.as_ptr();
                let nlen = strlen(np);
                if (nlen == 1 && *np == b'.')
                    || (nlen == 2 && *np == b'.' && *np.add(1) == b'.')
                {
                    continue;
                }
                let slice = core::slice::from_raw_parts(np, nlen);
                if nlen > 3 && &slice[nlen - 3..] == b".rv" {
                    values += 1;
                    let vlen = (nlen - 3) as u32;
                    if vlen > max_val_name_len {
                        max_val_name_len = vlen;
                    }
                    if max_val_len < 4096 {
                        max_val_len = 4096;
                    }
                } else {
                    subkeys += 1;
                    if (nlen as u32) > max_subkey_len {
                        max_subkey_len = nlen as u32;
                    }
                }
            }
            closedir(dir);
        }
    }

    if !lpc_sub_keys.is_null() {
        *lpc_sub_keys = subkeys;
    }
    if !lpcb_max_sub_key_len.is_null() {
        *lpcb_max_sub_key_len = max_subkey_len;
    }
    if !lpcb_max_class_len.is_null() {
        *lpcb_max_class_len = 0;
    }
    if !lpc_values.is_null() {
        *lpc_values = values;
    }
    if !lpcb_max_value_name_len.is_null() {
        *lpcb_max_value_name_len = max_val_name_len;
    }
    if !lpcb_max_value_len.is_null() {
        *lpcb_max_value_len = max_val_len;
    }
    if !lpcb_security_descriptor.is_null() {
        *lpcb_security_descriptor = 0;
    }
    if !lpft_last_write_time.is_null() {
        *lpft_last_write_time = 0;
    }
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegQueryInfoKeyA(
    hkey: ColeHandle,
    lp_class: *mut u8,
    lpcch_class: *mut u32,
    lp_reserved: *mut u32,
    lpc_sub_keys: *mut u32,
    lpcb_max_sub_key_len: *mut u32,
    lpcb_max_class_len: *mut u32,
    lpc_values: *mut u32,
    lpcb_max_value_name_len: *mut u32,
    lpcb_max_value_len: *mut u32,
    lpcb_security_descriptor: *mut u32,
    lpft_last_write_time: *mut u64,
) -> u32 {
    crate::log::cole_trace_api("RegQueryInfoKeyA");
    if !lp_class.is_null() && !lpcch_class.is_null() && *lpcch_class > 0 {
        *lp_class = 0;
    }
    RegQueryInfoKeyW(
        hkey,
        ptr::null_mut(),
        lpcch_class,
        lp_reserved,
        lpc_sub_keys,
        lpcb_max_sub_key_len,
        lpcb_max_class_len,
        lpc_values,
        lpcb_max_value_name_len,
        lpcb_max_value_len,
        lpcb_security_descriptor,
        lpft_last_write_time,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegEnumKeyExW(
    hkey: ColeHandle,
    dw_index: u32,
    lp_name: *mut u16,
    lpcch_name: *mut u32,
    _lp_reserved: *mut u32,
    lp_class: *mut u16,
    lpcch_class: *mut u32,
    lpft_last_write_time: *mut u64,
) -> u32 {
    crate::log::cole_trace_api("RegEnumKeyExW");
    if lp_name.is_null() || lpcch_name.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Some(i) = key_idx(hkey) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let dir_path = &(*KEYS.get())[i].path;
    let dir = opendir(dir_path.as_ptr());
    if dir.is_null() {
        return ERROR_NO_MORE_ITEMS;
    }
    let mut cur_idx = 0u32;
    let mut found_name = [0u8; 256];
    let mut found_len = 0usize;
    loop {
        let ent = readdir(dir);
        if ent.is_null() {
            break;
        }
        let np = (*ent).d_name.as_ptr();
        let nlen = strlen(np);
        if (nlen == 1 && *np == b'.')
            || (nlen == 2 && *np == b'.' && *np.add(1) == b'.')
        {
            continue;
        }
        let slice = core::slice::from_raw_parts(np, nlen);
        if nlen > 3 && &slice[nlen - 3..] == b".rv" {
            continue;
        }
        if cur_idx == dw_index {
            found_len = nlen.min(255);
            found_name[..found_len].copy_from_slice(&slice[..found_len]);
            break;
        }
        cur_idx += 1;
    }
    closedir(dir);

    if found_len == 0 {
        return ERROR_NO_MORE_ITEMS;
    }
    if (*lpcch_name as usize) <= found_len {
        *lpcch_name = (found_len + 1) as u32;
        return ERROR_MORE_DATA;
    }
    for k in 0..found_len {
        *lp_name.add(k) = found_name[k] as u16;
    }
    *lp_name.add(found_len) = 0;
    *lpcch_name = found_len as u32;
    if !lp_class.is_null() && !lpcch_class.is_null() && *lpcch_class > 0 {
        *lp_class = 0;
    }
    if !lpcch_class.is_null() {
        *lpcch_class = 0;
    }
    if !lpft_last_write_time.is_null() {
        *lpft_last_write_time = 0;
    }
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegEnumKeyExA(
    hkey: ColeHandle,
    dw_index: u32,
    lp_name: *mut u8,
    lpcch_name: *mut u32,
    lp_reserved: *mut u32,
    lp_class: *mut u8,
    lpcch_class: *mut u32,
    lpft_last_write_time: *mut u64,
) -> u32 {
    crate::log::cole_trace_api("RegEnumKeyExA");
    if lp_name.is_null() || lpcch_name.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut wbuf = [0u16; 256];
    let mut wlen = 256u32;
    let rc = RegEnumKeyExW(
        hkey,
        dw_index,
        wbuf.as_mut_ptr(),
        &mut wlen,
        lp_reserved,
        ptr::null_mut(),
        lpcch_class,
        lpft_last_write_time,
    );
    if rc != ERROR_SUCCESS {
        return rc;
    }
    if *lpcch_name <= wlen {
        *lpcch_name = wlen + 1;
        return ERROR_MORE_DATA;
    }
    for k in 0..(wlen as usize) {
        *lp_name.add(k) = wbuf[k] as u8;
    }
    *lp_name.add(wlen as usize) = 0;
    *lpcch_name = wlen;
    if !lp_class.is_null() && !lpcch_class.is_null() && *lpcch_class > 0 {
        *lp_class = 0;
    }
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegEnumKeyW(
    hkey: ColeHandle,
    dw_index: u32,
    lp_name: *mut u16,
    cch_name: u32,
) -> u32 {
    let mut len = cch_name;
    RegEnumKeyExW(
        hkey,
        dw_index,
        lp_name,
        &mut len,
        ptr::null_mut(),
        ptr::null_mut(),
        ptr::null_mut(),
        ptr::null_mut(),
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegEnumKeyA(
    hkey: ColeHandle,
    dw_index: u32,
    lp_name: *mut u8,
    cch_name: u32,
) -> u32 {
    let mut len = cch_name;
    RegEnumKeyExA(
        hkey,
        dw_index,
        lp_name,
        &mut len,
        ptr::null_mut(),
        ptr::null_mut(),
        ptr::null_mut(),
        ptr::null_mut(),
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegEnumValueW(
    hkey: ColeHandle,
    dw_index: u32,
    lp_value_name: *mut u16,
    lpcch_value_name: *mut u32,
    _lp_reserved: *mut u32,
    lp_type: *mut u32,
    lp_data: *mut u8,
    lpcb_data: *mut u32,
) -> u32 {
    crate::log::cole_trace_api("RegEnumValueW");
    if lp_value_name.is_null() || lpcch_value_name.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let Some(i) = key_idx(hkey) else {
        return ERROR_NO_MORE_ITEMS;
    };
    let dir_path = &(*KEYS.get())[i].path;
    let dir = opendir(dir_path.as_ptr());
    if dir.is_null() {
        return ERROR_NO_MORE_ITEMS;
    }
    let mut cur_idx = 0u32;
    let mut found_name = [0u8; 256];
    let mut found_len = 0usize;
    loop {
        let ent = readdir(dir);
        if ent.is_null() {
            break;
        }
        let np = (*ent).d_name.as_ptr();
        let nlen = strlen(np);
        let slice = core::slice::from_raw_parts(np, nlen);
        if nlen <= 3 || &slice[nlen - 3..] != b".rv" {
            continue;
        }
        if cur_idx == dw_index {
            let vslice = &slice[..nlen - 3];
            if vslice == b"@default" {
                found_len = 0;
            } else {
                found_len = vslice.len().min(255);
                found_name[..found_len].copy_from_slice(&vslice[..found_len]);
            }
            cur_idx = u32::MAX;
            break;
        }
        cur_idx += 1;
    }
    closedir(dir);

    if cur_idx != u32::MAX {
        return ERROR_NO_MORE_ITEMS;
    }
    if (*lpcch_value_name as usize) <= found_len {
        *lpcch_value_name = (found_len + 1) as u32;
        return ERROR_MORE_DATA;
    }
    for k in 0..found_len {
        *lp_value_name.add(k) = found_name[k] as u16;
    }
    *lp_value_name.add(found_len) = 0;
    *lpcch_value_name = found_len as u32;

    if !lp_type.is_null() || !lp_data.is_null() || !lpcb_data.is_null() {
        let mut wname = [0u16; 256];
        for k in 0..found_len {
            wname[k] = found_name[k] as u16;
        }
        let _ = RegQueryValueExW(hkey, wname.as_ptr(), ptr::null_mut(), lp_type, lp_data, lpcb_data);
    }
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegEnumValueA(
    hkey: ColeHandle,
    dw_index: u32,
    lp_value_name: *mut u8,
    lpcch_value_name: *mut u32,
    lp_reserved: *mut u32,
    lp_type: *mut u32,
    lp_data: *mut u8,
    lpcb_data: *mut u32,
) -> u32 {
    crate::log::cole_trace_api("RegEnumValueA");
    if lp_value_name.is_null() || lpcch_value_name.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut wbuf = [0u16; 256];
    let mut wlen = 256u32;
    let rc = RegEnumValueW(
        hkey,
        dw_index,
        wbuf.as_mut_ptr(),
        &mut wlen,
        lp_reserved,
        lp_type,
        lp_data,
        lpcb_data,
    );
    if rc != ERROR_SUCCESS {
        return rc;
    }
    if *lpcch_value_name <= wlen {
        *lpcch_value_name = wlen + 1;
        return ERROR_MORE_DATA;
    }
    for k in 0..(wlen as usize) {
        *lp_value_name.add(k) = wbuf[k] as u8;
    }
    *lp_value_name.add(wlen as usize) = 0;
    *lpcch_value_name = wlen;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteValueA(hkey: ColeHandle, value_name: *const u8) -> u32 {
    crate::log::cole_trace_api("RegDeleteValueA");
    let Some(i) = key_idx(hkey) else {
        return ERROR_INVALID_HANDLE;
    };
    let ns = if value_name.is_null() {
        ""
    } else {
        core::str::from_utf8(cstr_to_slice(value_name)).unwrap_or("")
    };
    let mut path = [0u8; 900];
    value_path(i, ns, &mut path);
    if unlink(path.as_ptr()) == 0 {
        ERROR_SUCCESS
    } else {
        ERROR_FILE_NOT_FOUND
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteValueW(hkey: ColeHandle, value_name: *const u16) -> u32 {
    crate::log::cole_trace_api("RegDeleteValueW");
    let mut name = [0u8; 256];
    if !value_name.is_null() {
        utf16_z_to_utf8(value_name, &mut name);
    }
    RegDeleteValueA(hkey, name.as_ptr())
}
}

// ---------------------------------------------------------------------------
// CryptoAPI (CSP) — contexto + hash OpenSSL + GenRandom urandom
// ---------------------------------------------------------------------------

const MAX_PROV: usize = 64;
const MAX_HASH: usize = 128;

#[derive(Copy, Clone)]
struct Prov {
    used: bool,
}

#[derive(Copy, Clone)]
struct Hash {
    used: bool,
    ctx: *mut c_void,
    md: *const c_void,
    size: u32,
}

static PROV: SyncCell<[Prov; MAX_PROV]> = SyncCell::new([Prov { used: false }; MAX_PROV]);
static HASH: SyncCell<[Hash; MAX_HASH]> = SyncCell::new(
    [Hash {
        used: false,
        ctx: ptr::null_mut(),
        md: ptr::null(),
        size: 0,
    }; MAX_HASH],
);

fn prov_handle(i: usize) -> ColeHandle {
    (0xB000_0000usize | i) as ColeHandle
}
fn hash_handle(i: usize) -> ColeHandle {
    (0xB100_0000usize | i) as ColeHandle
}
fn prov_idx(h: ColeHandle) -> Option<usize> {
    let v = h as usize;
    if (v & 0xFFFF_0000) == 0xB000_0000 {
        let i = v & 0xFFFF;
        if i > 0 && i < MAX_PROV {
            return Some(i);
        }
    }
    None
}
fn hash_idx(h: ColeHandle) -> Option<usize> {
    let v = h as usize;
    if (v & 0xFFFF_0000) == 0xB100_0000 {
        let i = v & 0xFFFF;
        if i > 0 && i < MAX_HASH {
            return Some(i);
        }
    }
    None
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptAcquireContextW(
    phprov: *mut ColeHandle,
    _container: *const u16,
    _provider: *const u16,
    _prov_type: u32,
    flags: u32,
) -> i32 {
    crate::log::cole_trace_api("CryptAcquireContextW");
    // CRYPT_VERIFYCONTEXT = 0xF0000000
    if phprov.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let t = &mut *PROV.get();
    for i in 1..MAX_PROV {
        if !t[i].used {
            t[i].used = true;
            *phprov = prov_handle(i);
            return 1;
        }
    }
    let _ = flags;
    set_last_error(ERROR_INVALID_HANDLE);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptAcquireContextA(
    phprov: *mut ColeHandle,
    _container: *const u8,
    _provider: *const u8,
    prov_type: u32,
    flags: u32,
) -> i32 {
    crate::log::cole_trace_api("CryptAcquireContextA");
    CryptAcquireContextW(phprov, ptr::null(), ptr::null(), prov_type, flags)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptReleaseContext(hprov: ColeHandle, _flags: u32) -> i32 {
    crate::log::cole_trace_api("CryptReleaseContext");
    if let Some(i) = prov_idx(hprov) {
        (*PROV.get())[i].used = false;
        return 1;
    }
    set_last_error(ERROR_INVALID_HANDLE);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptGenRandom(hprov: ColeHandle, len: u32, buf: *mut u8) -> i32 {
    crate::log::cole_trace_api("CryptGenRandom");
    if prov_idx(hprov).is_none() || buf.is_null() || len == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let fd = open(b"/dev/urandom\0".as_ptr(), O_RDONLY | O_CLOEXEC, 0);
    if fd < 0 {
        set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    let mut off = 0usize;
    let total = len as usize;
    while off < total {
        let n = read(fd, buf.add(off) as *mut c_void, total - off);
        if n <= 0 {
            close(fd);
            set_last_error(ERROR_ACCESS_DENIED);
            return 0;
        }
        off += n as usize;
    }
    close(fd);
    1
}
}

// CALG_MD5=0x8003, SHA1=0x8004, SHA_256=0x800c
fn alg_to_name(alg: u32) -> *const u8 {
    match alg {
        0x8003 => b"md5\0".as_ptr(),
        0x8004 => b"sha1\0".as_ptr(),
        0x800c => b"sha256\0".as_ptr(),
        0x800d => b"sha384\0".as_ptr(),
        0x800e => b"sha512\0".as_ptr(),
        _ => b"sha256\0".as_ptr(),
    }
}
