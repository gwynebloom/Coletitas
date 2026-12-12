//! Los PE importan nombres Windows; la implementación es Cole sobre Linux.
//! ADVAPI32 — registro virtual, CSP/crypto (OpenSSL + urandom), tokens e event log.

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use cole_sys::types::{set_last_error, ColeHandle};
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// libc + libcrypto
// ---------------------------------------------------------------------------




#[repr(C)]
struct Passwd {
    pw_name: *mut u8,
    pw_passwd: *mut u8,
    pw_uid: u32,
    pw_gid: u32,
    dir: *mut u8,
    shell: *mut u8,
}

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_SUCCESS: u32 = 0;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_NO_TOKEN: u32 = 1008;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

const O_RDONLY: i32 = 0;
const O_WRONLY: i32 = 1;
const O_RDWR: i32 = 2;
const O_CREAT: i32 = 0x40;
const O_TRUNC: i32 = 0x200;
const O_CLOEXEC: i32 = 0x80000;

// ---------------------------------------------------------------------------
// Paths registro: $XDG_DATA_HOME/coletitas/reg o ~/.local/share/coletitas/reg
// ---------------------------------------------------------------------------

fn reg_root(out: &mut [u8]) -> usize {
    unsafe {
        let mut base = [0u8; 512];
        let mut n: usize;
        let xdg = getenv(b"XDG_DATA_HOME\0".as_ptr());
        if !xdg.is_null() {
            n = strlen(xdg as *const u8).min(400);
            memcpy(base.as_mut_ptr() as *mut c_void, xdg as *const c_void, n);
        } else {
            let home = getenv(b"HOME\0".as_ptr());
            if !home.is_null() {
                n = strlen(home as *const u8).min(350);
                memcpy(base.as_mut_ptr() as *mut c_void, home as *const c_void, n);
                let suf = b"/.local/share";
                memcpy(
                    base.as_mut_ptr().add(n) as *mut c_void,
                    suf.as_ptr() as *const c_void,
                    suf.len(),
                );
                n += suf.len();
            } else {
                let t = b"/tmp";
                n = t.len();
                memcpy(base.as_mut_ptr() as *mut c_void, t.as_ptr() as *const c_void, n);
            }
        }
        let tail = b"/coletitas/reg";
        memcpy(
            base.as_mut_ptr().add(n) as *mut c_void,
            tail.as_ptr() as *const c_void,
            tail.len(),
        );
        n += tail.len();
        base[n] = 0;
        // mkdir -p estilo
        ensure_dir_tree(&base);
        let copy = n.min(out.len() - 1);
        memcpy(out.as_mut_ptr() as *mut c_void, base.as_ptr() as *const c_void, copy);
        out[copy] = 0;
        copy
    }
}

unsafe fn ensure_dir_tree(path: &[u8]) {
    let mut tmp = [0u8; 600];
    let mut i = 1usize;
    while path[i] != 0 && i < path.len() {
        if path[i] == b'/' {
            memcpy(tmp.as_mut_ptr() as *mut c_void, path.as_ptr() as *const c_void, i);
            tmp[i] = 0;
            mkdir(tmp.as_ptr(), 0o755);
        }
        i += 1;
    }
    mkdir(path.as_ptr(), 0o755);
}

fn utf16_z_to_utf8(src: *const u16, out: &mut [u8]) -> usize {
    if src.is_null() || out.is_empty() {
        return 0;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    unsafe {
        while o + 1 < out.len() {
            let w = *src.add(i);
            if w == 0 {
                break;
            }
            if w < 0x80 {
                out[o] = w as u8;
                o += 1;
            } else if w < 0x800 && o + 2 < out.len() {
                out[o] = 0xC0 | ((w >> 6) as u8);
                out[o + 1] = 0x80 | ((w & 0x3F) as u8);
                o += 2;
            } else if o + 3 < out.len() {
                out[o] = 0xE0 | ((w >> 12) as u8);
                out[o + 1] = 0x80 | (((w >> 6) & 0x3F) as u8);
                out[o + 2] = 0x80 | ((w & 0x3F) as u8);
                o += 3;
            }
            i += 1;
            if i > 32768 {
                break;
            }
        }
    }
    out[o] = 0;
    o
}

fn cstr_to_slice(p: *const u8) -> &'static [u8] {
    if p.is_null() {
        return b"";
    }
    unsafe {
        let n = strlen(p);
        core::slice::from_raw_parts(p, n)
    }
}

/// Normaliza clave de registro a ruta relativa segura (sin ..)
fn sanitize_key(key: &str, out: &mut [u8]) -> usize {
    let mut o = 0usize;
    for b in key.bytes() {
        if o + 1 >= out.len() {
            break;
        }
        let c = match b {
            b'\\' | b'/' => b'/',
            b':' => b'_',
            c if c < 32 => b'_',
            c => c,
        };
        // evitar //
        if c == b'/' && (o == 0 || out[o - 1] == b'/') {
            continue;
        }
        out[o] = c;
        o += 1;
    }
    while o > 0 && out[o - 1] == b'/' {
        o -= 1;
    }
    out[o] = 0;
    o
}

// ---------------------------------------------------------------------------
// Handles de clave de registro
// ---------------------------------------------------------------------------

const MAX_KEYS: usize = 256;
#[derive(Copy, Clone)]
struct RegKey {
    used: bool,
    path: [u8; 512], // ruta absoluta del directorio de la clave
}

static KEYS: SyncCell<[RegKey; MAX_KEYS]> = SyncCell::new(
    [RegKey {
        used: false,
        path: [0; 512],
    }; MAX_KEYS],
);

fn alloc_key(path: &[u8]) -> ColeHandle {
    let t = unsafe { &mut *KEYS.get() };
    for i in 1..MAX_KEYS {
        if !t[i].used {
            t[i].used = true;
            t[i].path = [0; 512];
            let n = path.iter().position(|&c| c == 0).unwrap_or(path.len()).min(511);
            t[i].path[..n].copy_from_slice(&path[..n]);
            return (0xA000_0000usize | i) as ColeHandle;
        }
    }
    ptr::null_mut()
}

fn key_idx(h: ColeHandle) -> Option<usize> {
    let v = h as usize;
    if v & 0xA000_0000 != 0xA000_0000 {
        return None;
    }
    let i = v & 0x0FFF_FFFF;
    if i == 0 || i >= MAX_KEYS {
        return None;
    }
    unsafe {
        if (*KEYS.get())[i].used {
            Some(i)
        } else {
            None
        }
    }
}

fn predefined_root(h: usize) -> Option<&'static str> {
    let hi = (h as u64) >> 32;
    if hi != 0 && hi != 0xFFFF_FFFF {
        return None;
    }
    match h as u32 {
        0x80000000 => Some("HKCR"), // HKEY_CLASSES_ROOT
        0x80000001 => Some("HKCU"), // HKEY_CURRENT_USER
        0x80000002 => Some("HKLM"), // HKEY_LOCAL_MACHINE
        0x80000003 => Some("HKU"),  // HKEY_USERS
        0x80000005 => Some("HKCC"), // HKEY_CURRENT_CONFIG
        _ => None,
    }
}

fn build_key_path(parent: ColeHandle, sub: &str, out: &mut [u8]) -> bool {
    let mut root = [0u8; 512];
    let rn = reg_root(&mut root);
    let mut rel = [0u8; 400];
    if let Some(i) = key_idx(parent) {
        unsafe {
            let p = &(*KEYS.get())[i].path;
            let plen = p.iter().position(|&c| c == 0).unwrap_or(0);
            if plen + 1 >= out.len() {
                return false;
            }
            out[..plen].copy_from_slice(&p[..plen]);
            if !sub.is_empty() {
                out[plen] = b'/';
                let sn = sanitize_key(sub, &mut rel);
                let total = plen + 1 + sn;
                if total >= out.len() {
                    return false;
                }
                out[plen + 1..plen + 1 + sn].copy_from_slice(&rel[..sn]);
                out[total] = 0;
            } else {
                out[plen] = 0;
            }
            return true;
        }
    }
    let ph = parent as usize;
    let pre = predefined_root(ph).unwrap_or("HKCU");
    // root/PRE/sub
    out[..rn].copy_from_slice(&root[..rn]);
    let mut o = rn;
    out[o] = b'/';
    o += 1;
    out[o..o + pre.len()].copy_from_slice(pre.as_bytes());
    o += pre.len();
    if !sub.is_empty() {
        out[o] = b'/';
        o += 1;
        let sn = sanitize_key(sub, &mut rel);
        out[o..o + sn].copy_from_slice(&rel[..sn]);
        o += sn;
    }
    out[o] = 0;
    true
}

// ---------------------------------------------------------------------------
// Registry API
// ---------------------------------------------------------------------------

const KEY_READ: u32 = 0x20019;
const KEY_WRITE: u32 = 0x20006;
const KEY_ALL: u32 = 0xF003F;

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegOpenKeyExW(
    hkey: ColeHandle,
    sub_key: *const u16,
    _options: u32,
    _sam: u32,
    result: *mut ColeHandle,
) -> u32 {
    cole_sys::log::cole_trace_api("RegOpenKeyExW");
    if result.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    *result = ptr::null_mut();
    let mut sub = [0u8; 512];
    if !sub_key.is_null() {
        utf16_z_to_utf8(sub_key, &mut sub);
    }
    let sub_s =
        core::str::from_utf8(&sub[..sub.iter().position(|&c| c == 0).unwrap_or(0)]).unwrap_or("");
    // No crear subclave "Dynamic DST" para zonas horarias para que TimeZoneInfo use el valor TZI directo.
    if sub_s.eq_ignore_ascii_case("Dynamic DST")
        || sub_s.ends_with("\\Dynamic DST")
        || sub_s.ends_with("/Dynamic DST")
    {
        return ERROR_FILE_NOT_FOUND;
    }
    let mut path = [0u8; 768];
    if !build_key_path(hkey, sub_s, &mut path) {
        return ERROR_INVALID_PARAMETER;
    }
    ensure_dir_tree(&path);
    // Si se abre la clave padre "Time Zones", pre-crear subclave "UTC" para enumeraciones
    let plen = path.iter().position(|&c| c == 0).unwrap_or(0);
    if plen >= 10 && path[plen - 10..plen].eq_ignore_ascii_case(b"Time Zones") && plen + 5 < path.len() {
        let mut utc_path = [0u8; 768];
        utc_path[..plen].copy_from_slice(&path[..plen]);
        utc_path[plen..plen + 4].copy_from_slice(b"/UTC");
        utc_path[plen + 4] = 0;
        ensure_dir_tree(&utc_path);
    }
    let h = alloc_key(&path);
    if h.is_null() {
        return ERROR_INVALID_HANDLE;
    }
    *result = h;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegOpenKeyExA(
    hkey: ColeHandle,
    sub_key: *const u8,
    options: u32,
    sam: u32,
    result: *mut ColeHandle,
) -> u32 {
    cole_sys::log::cole_trace_api("RegOpenKeyExA");
    let mut tmp = [0u16; 512];
    if !sub_key.is_null() {
        let s = cstr_to_slice(sub_key);
        for (i, &c) in s.iter().enumerate().take(511) {
            tmp[i] = c as u16;
        }
    }
    RegOpenKeyExW(hkey, tmp.as_ptr(), options, sam, result)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegOpenKeyW(
    hkey: ColeHandle,
    sub_key: *const u16,
    result: *mut ColeHandle,
) -> u32 {
    RegOpenKeyExW(hkey, sub_key, 0, KEY_READ, result)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegOpenKeyA(
    hkey: ColeHandle,
    sub_key: *const u8,
    result: *mut ColeHandle,
) -> u32 {
    RegOpenKeyExA(hkey, sub_key, 0, KEY_READ, result)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegCreateKeyExW(
    hkey: ColeHandle,
    sub_key: *const u16,
    _reserved: u32,
    _class: *const u16,
    _options: u32,
    _sam: u32,
    _sec: *mut c_void,
    result: *mut ColeHandle,
    disposition: *mut u32,
) -> u32 {
    cole_sys::log::cole_trace_api("RegCreateKeyExW");
    if result.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut sub = [0u8; 512];
    if !sub_key.is_null() {
        utf16_z_to_utf8(sub_key, &mut sub);
    }
    let sub_s =
        core::str::from_utf8(&sub[..sub.iter().position(|&c| c == 0).unwrap_or(0)]).unwrap_or("");
    let mut path = [0u8; 768];
    if !build_key_path(hkey, sub_s, &mut path) {
        return ERROR_INVALID_PARAMETER;
    }
    // existed?
    let existed = open(path.as_ptr(), O_RDONLY | O_CLOEXEC, 0);
    if existed >= 0 {
        close(existed);
        if !disposition.is_null() {
            *disposition = 2; // REG_OPENED_EXISTING_KEY
        }
    } else {
        ensure_dir_tree(&path);
        if !disposition.is_null() {
            *disposition = 1; // REG_CREATED_NEW_KEY
        }
    }
    let h = alloc_key(&path);
    if h.is_null() {
        return ERROR_INVALID_HANDLE;
    }
    *result = h;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegCreateKeyExA(
    hkey: ColeHandle,
    sub_key: *const u8,
    reserved: u32,
    _class: *const u8,
    options: u32,
    sam: u32,
    sec: *mut c_void,
    result: *mut ColeHandle,
    disposition: *mut u32,
) -> u32 {
    cole_sys::log::cole_trace_api("RegCreateKeyExA");
    let mut tmp = [0u16; 512];
    if !sub_key.is_null() {
        let s = cstr_to_slice(sub_key);
        for (i, &c) in s.iter().enumerate().take(511) {
            tmp[i] = c as u16;
        }
    }
    RegCreateKeyExW(
        hkey,
        tmp.as_ptr(),
        reserved,
        ptr::null(),
        options,
        sam,
        sec,
        result,
        disposition,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegCreateKeyW(
    hkey: ColeHandle,
    sub_key: *const u16,
    result: *mut ColeHandle,
) -> u32 {
    cole_sys::log::cole_trace_api("RegCreateKeyW");
    RegCreateKeyExW(
        hkey,
        sub_key,
        0,
        ptr::null(),
        0,
        KEY_ALL,
        ptr::null_mut(),
        result,
        ptr::null_mut(),
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegCreateKeyA(
    hkey: ColeHandle,
    sub_key: *const u8,
    result: *mut ColeHandle,
) -> u32 {
    RegCreateKeyExA(
        hkey,
        sub_key,
        0,
        ptr::null(),
        0,
        KEY_ALL,
        ptr::null_mut(),
        result,
        ptr::null_mut(),
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegCloseKey(hkey: ColeHandle) -> u32 {
    cole_sys::log::cole_trace_api("RegCloseKey");
    if predefined_root(hkey as usize).is_some() {
        return ERROR_SUCCESS;
    }
    if let Some(i) = key_idx(hkey) {
        let t = &mut *KEYS.get();
        t[i].used = false;
        t[i].path = [0; 512];
        return ERROR_SUCCESS;
    }
    ERROR_INVALID_HANDLE
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegFlushKey(_hkey: ColeHandle) -> u32 {
    cole_sys::log::cole_trace_api("RegFlushKey");
    ERROR_SUCCESS
}
}

fn value_path(key_i: usize, name: &str, out: &mut [u8]) -> usize {
    unsafe {
        let base = &(*KEYS.get())[key_i].path;
        let bl = base.iter().position(|&c| c == 0).unwrap_or(0);
        out[..bl].copy_from_slice(&base[..bl]);
        out[bl] = b'/';
        let mut vn = [0u8; 256];
        let nn = if name.is_empty() {
            let d = b"@default";
            vn[..d.len()].copy_from_slice(d);
            d.len()
        } else {
            sanitize_key(name, &mut vn)
        };
        out[bl + 1..bl + 1 + nn].copy_from_slice(&vn[..nn]);
        // extensión .rv (reg value): [u32 type][data]
        let ext = b".rv";
        let end = bl + 1 + nn;
        out[end..end + ext.len()].copy_from_slice(ext);
        out[end + ext.len()] = 0;
        end + ext.len()
    }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegSetValueExW(
    hkey: ColeHandle,
    value_name: *const u16,
    _reserved: u32,
    typ: u32,
    data: *const u8,
    cb_data: u32,
) -> u32 {
    cole_sys::log::cole_trace_api("RegSetValueExW");
    let Some(i) = key_idx(hkey) else {
        // permitir predefined: crear handle temporal no — requiere open previo
        return ERROR_INVALID_HANDLE;
    };
    let mut name = [0u8; 256];
    if !value_name.is_null() {
        utf16_z_to_utf8(value_name, &mut name);
    }
    let ns =
        core::str::from_utf8(&name[..name.iter().position(|&c| c == 0).unwrap_or(0)]).unwrap_or("");
    let mut path = [0u8; 900];
    value_path(i, ns, &mut path);
    let fd = open(path.as_ptr(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0o644);
    if fd < 0 {
        return ERROR_ACCESS_DENIED;
    }
    let hdr = typ.to_le_bytes();
    write(fd, hdr.as_ptr() as *const c_void, 4);
    if !data.is_null() && cb_data > 0 {
        write(fd, data as *const c_void, cb_data as usize);
    }
    close(fd);
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegSetValueExA(
    hkey: ColeHandle,
    value_name: *const u8,
    reserved: u32,
    typ: u32,
    data: *const u8,
    cb_data: u32,
) -> u32 {
    cole_sys::log::cole_trace_api("RegSetValueExA");
    let mut tmp = [0u16; 256];
    if !value_name.is_null() {
        let s = cstr_to_slice(value_name);
        for (i, &c) in s.iter().enumerate().take(255) {
            tmp[i] = c as u16;
        }
    }
    RegSetValueExW(hkey, tmp.as_ptr(), reserved, typ, data, cb_data)
}
}

unsafe fn write_reg_out(
    val_type: u32,
    raw: &[u8],
    typ: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> u32 {
    unsafe {
        if !typ.is_null() {
            *typ = val_type;
        }
        let n = raw.len();
        if cb_data.is_null() {
            return ERROR_SUCCESS;
        }
        if data.is_null() {
            *cb_data = n as u32;
            return ERROR_SUCCESS;
        }
        if (*cb_data as usize) < n {
            *cb_data = n as u32;
            return ERROR_MORE_DATA;
        }
        memcpy(data as *mut c_void, raw.as_ptr() as *const c_void, n);
        *cb_data = n as u32;
        ERROR_SUCCESS
    }
}

unsafe fn builtin_reg_fallback(
    ns: &str,
    wide: bool,
    typ: *mut u32,
    data: *mut u8,
    cb_data: *mut u32,
) -> Option<u32> {
    unsafe {
        // REG_TZI_FORMAT (44 bytes) para HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones\*
        if ns.eq_ignore_ascii_case("TZI") {
            let mut tzi = [0u8; 44];
            let bias = 0i32;
            tzi[0..4].copy_from_slice(&bias.to_le_bytes());
            tzi[4..8].copy_from_slice(&0i32.to_le_bytes());
            tzi[8..12].copy_from_slice(&(-60i32).to_le_bytes());
            return Some(write_reg_out(3 /* REG_BINARY */, &tzi, typ, data, cb_data));
        }
        if ns.eq_ignore_ascii_case("DynamicDaylightTimeDisabled") {
            let v = 1u32.to_le_bytes();
            return Some(write_reg_out(4 /* REG_DWORD */, &v, typ, data, cb_data));
        }

        let sz_val: Option<&[u8]> = if ns.eq_ignore_ascii_case("ProductName") {
            Some(b"Windows 10 Pro")
        } else if ns.eq_ignore_ascii_case("CurrentVersion") {
            Some(b"6.3")
        } else if ns.eq_ignore_ascii_case("CurrentBuild")
            || ns.eq_ignore_ascii_case("CurrentBuildNumber")
        {
            Some(b"19045")
        } else if ns.eq_ignore_ascii_case("Std")
            || ns.eq_ignore_ascii_case("Dlt")
            || ns.eq_ignore_ascii_case("StandardName")
            || ns.eq_ignore_ascii_case("DaylightName")
            || ns.eq_ignore_ascii_case("TimeZoneKeyName")
        {
            Some(b"UTC")
        } else if ns.eq_ignore_ascii_case("Display") {
            Some(b"(UTC) Coordinated Universal Time")
        } else {
            None
        };

        if let Some(ascii) = sz_val {
            if wide {
                let mut wbuf = [0u8; 256];
                let n = ascii.len().min(126);
                for k in 0..n {
                    wbuf[k * 2] = ascii[k];
                    wbuf[k * 2 + 1] = 0;
                }
                wbuf[n * 2] = 0;
                wbuf[n * 2 + 1] = 0;
                return Some(write_reg_out(1, &wbuf[..(n + 1) * 2], typ, data, cb_data));
            } else {
                let mut abuf = [0u8; 128];
                let n = ascii.len().min(126);
                abuf[..n].copy_from_slice(&ascii[..n]);
                abuf[n] = 0;
                return Some(write_reg_out(1, &abuf[..n + 1], typ, data, cb_data));
            }
        }
        None
    }
}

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
    cole_sys::log::cole_trace_api("RegQueryValueExW");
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
    cole_sys::log::cole_trace_api("RegQueryValueExA");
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
    cole_sys::log::cole_trace_api("RegGetValueW");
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
    cole_sys::log::cole_trace_api("RegGetValueA");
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
    cole_sys::log::cole_trace_api("RegQueryInfoKeyW");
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
    cole_sys::log::cole_trace_api("RegQueryInfoKeyA");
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
    cole_sys::log::cole_trace_api("RegEnumKeyExW");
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
    cole_sys::log::cole_trace_api("RegEnumKeyExA");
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
    cole_sys::log::cole_trace_api("RegEnumValueW");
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
    cole_sys::log::cole_trace_api("RegEnumValueA");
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
    cole_sys::log::cole_trace_api("RegDeleteValueA");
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
    cole_sys::log::cole_trace_api("RegDeleteValueW");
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
    cole_sys::log::cole_trace_api("CryptAcquireContextW");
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
    cole_sys::log::cole_trace_api("CryptAcquireContextA");
    CryptAcquireContextW(phprov, ptr::null(), ptr::null(), prov_type, flags)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptReleaseContext(hprov: ColeHandle, _flags: u32) -> i32 {
    cole_sys::log::cole_trace_api("CryptReleaseContext");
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
    cole_sys::log::cole_trace_api("CryptGenRandom");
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

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptCreateHash(
    hprov: ColeHandle,
    algid: u32,
    _hkey: ColeHandle,
    _flags: u32,
    phhash: *mut ColeHandle,
) -> i32 {
    cole_sys::log::cole_trace_api("CryptCreateHash");
    if prov_idx(hprov).is_none() || phhash.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let md = EVP_get_digestbyname(alg_to_name(algid));
    if md.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let ctx = EVP_MD_CTX_new();
    if ctx.is_null() {
        return 0;
    }
    if EVP_DigestInit_ex(ctx, md, ptr::null_mut()) != 1 {
        EVP_MD_CTX_free(ctx);
        return 0;
    }
    let t = &mut *HASH.get();
    for i in 1..MAX_HASH {
        if !t[i].used {
            t[i].used = true;
            t[i].ctx = ctx;
            t[i].md = md;
            t[i].size = EVP_MD_get_size(md) as u32;
            *phhash = hash_handle(i);
            return 1;
        }
    }
    EVP_MD_CTX_free(ctx);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptHashData(
    hhash: ColeHandle,
    data: *const u8,
    len: u32,
    _flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("CryptHashData");
    let Some(i) = hash_idx(hhash) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let h = &(*HASH.get())[i];
    if data.is_null() && len > 0 {
        return 0;
    }
    if EVP_DigestUpdate(h.ctx, data as *const c_void, len as usize) == 1 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptGetHashParam(
    hhash: ColeHandle,
    param: u32,
    data: *mut u8,
    len: *mut u32,
    _flags: u32,
) -> i32 {
    cole_sys::log::cole_trace_api("CryptGetHashParam");
    let Some(i) = hash_idx(hhash) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let h = &mut (*HASH.get())[i];
    // HP_HASHVAL = 2, HP_HASHSIZE = 4
    if param == 4 {
        if !len.is_null() {
            if data.is_null() {
                *len = 4;
                return 1;
            }
            if *len < 4 {
                *len = 4;
                set_last_error(ERROR_MORE_DATA);
                return 0;
            }
            let sz = h.size.to_le_bytes();
            memcpy(data as *mut c_void, sz.as_ptr() as *const c_void, 4);
            *len = 4;
        }
        return 1;
    }
    if param == 2 {
        let need = h.size;
        if len.is_null() {
            return 0;
        }
        if data.is_null() {
            *len = need;
            return 1;
        }
        if *len < need {
            *len = need;
            set_last_error(ERROR_MORE_DATA);
            return 0;
        }
        let mut outl = 0u32;
        if EVP_DigestFinal_ex(h.ctx, data, &mut outl) != 1 {
            return 0;
        }
        *len = outl;
        // reiniciar hash para posibles usos posteriores
        EVP_DigestInit_ex(h.ctx, h.md, ptr::null_mut());
        return 1;
    }
    set_last_error(ERROR_INVALID_PARAMETER);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptDestroyHash(hhash: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("CryptDestroyHash");
    if let Some(i) = hash_idx(hhash) {
        let h = &mut (*HASH.get())[i];
        if !h.ctx.is_null() {
            EVP_MD_CTX_free(h.ctx);
        }
        h.ctx = ptr::null_mut();
        h.md = ptr::null();
        h.used = false;
        return 1;
    }
    0
}
}

// ---------------------------------------------------------------------------
// Identity / tokens
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserNameA(buf: *mut u8, size: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("GetUserNameA");
    if buf.is_null() || size.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut pwd = core::mem::zeroed::<Passwd>();
    let mut pbuf = [0u8; 4096];
    let mut result: *mut Passwd = ptr::null_mut();
    let uid = getuid();
    if getpwuid_r(uid, &mut pwd, pbuf.as_mut_ptr(), pbuf.len(), &mut result) != 0 || result.is_null()
    {
        let fallback = b"user";
        if *size as usize <= fallback.len() {
            *size = (fallback.len() + 1) as u32;
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        memcpy(buf as *mut c_void, fallback.as_ptr() as *const c_void, fallback.len());
        *buf.add(fallback.len()) = 0;
        *size = (fallback.len() + 1) as u32;
        return 1;
    }
    let n = strlen(pwd.pw_name);
    if *size as usize <= n {
        *size = (n + 1) as u32;
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    memcpy(buf as *mut c_void, pwd.pw_name as *const c_void, n);
    *buf.add(n) = 0;
    *size = (n + 1) as u32;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserNameW(buf: *mut u16, size: *mut u32) -> i32 {
    cole_sys::log::cole_trace_api("GetUserNameW");
    let mut tmp = [0u8; 256];
    let mut sz = 256u32;
    if GetUserNameA(tmp.as_mut_ptr(), &mut sz) == 0 {
        return 0;
    }
    let n = (sz as usize).saturating_sub(1);
    if size.is_null() {
        return 0;
    }
    if buf.is_null() || (*size as usize) <= n {
        *size = (n + 1) as u32;
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for i in 0..n {
        *buf.add(i) = tmp[i] as u16;
    }
    *buf.add(n) = 0;
    *size = (n + 1) as u32;
    1
}
}

/// Token sintético: handle opaco con SID fijo de usuario.
#[repr(C)]
struct ColeToken {
    magic: u32,
    uid: u32,
    sid: [u8; 28], // SID version + subauthorities
}

const TOKEN_MAGIC: u32 = 0xC0_1E_70_1E;
static TOKEN_SLOT: SyncCell<ColeToken> = SyncCell::new(ColeToken {
    magic: 0,
    uid: 0,
    sid: [0; 28],
});

fn make_sid(uid: u32) -> [u8; 28] {
    // S-1-5-21-... simplified: S-1-5-88-uid (Unix mapping style)
    let mut s = [0u8; 28];
    s[0] = 1; // revision
    s[1] = 2; // subauth count
    // identifier authority NT: 0 0 0 0 0 5
    s[7] = 5;
    // subauth0 = 88
    s[8..12].copy_from_slice(&88u32.to_le_bytes());
    s[12..16].copy_from_slice(&uid.to_le_bytes());
    s
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenProcessToken(
    process: ColeHandle,
    _access: u32,
    token: *mut ColeHandle,
) -> i32 {
    cole_sys::log::cole_trace_api("OpenProcessToken");
    let _ = process; // current process only
    if token.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let uid = getuid();
    let t = &mut *TOKEN_SLOT.get();
    t.magic = TOKEN_MAGIC;
    t.uid = uid;
    t.sid = make_sid(uid);
    *token = t as *mut ColeToken as ColeHandle;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTokenInformation(
    token: ColeHandle,
    class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("GetTokenInformation");
    let t = token as *mut ColeToken;
    if t.is_null() || (*t).magic != TOKEN_MAGIC {
        set_last_error(ERROR_NO_TOKEN);
        return 0;
    }
    // TokenUser = 1 → TOKEN_USER { SID_AND_ATTRIBUTES { Sid, Attributes } }
    if class == 1 {
        #[repr(C)]
        struct SidAndAttr {
            sid: *mut c_void,
            attr: u32,
        }
        #[repr(C)]
        struct TokenUser {
            user: SidAndAttr,
        }
        let need = core::mem::size_of::<TokenUser>() as u32;
        if !return_len.is_null() {
            *return_len = need;
        }
        if info.is_null() || info_len < need {
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        let u = info as *mut TokenUser;
        (*u).user.sid = (*t).sid.as_mut_ptr() as *mut c_void;
        (*u).user.attr = 0;
        return 1;
    }
    // TokenElevation = 20 → elevated = 0
    if class == 20 {
        if !return_len.is_null() {
            *return_len = 4;
        }
        if info.is_null() || info_len < 4 {
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        *(info as *mut u32) = 0;
        return 1;
    }
    set_last_error(ERROR_INVALID_PARAMETER);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSidSubAuthority(sid: *mut c_void, sub: u32) -> *mut u32 {
    cole_sys::log::cole_trace_api("GetSidSubAuthority");
    if sid.is_null() {
        return ptr::null_mut();
    }
    // layout: rev(1) count(1) idauth(6) then subauth u32s
    let p = sid as *mut u8;
    let count = *p.add(1) as u32;
    if sub >= count {
        return ptr::null_mut();
    }
    (p.add(8 + (sub as usize) * 4)) as *mut u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSidSubAuthorityCount(sid: *mut c_void) -> *mut u8 {
    cole_sys::log::cole_trace_api("GetSidSubAuthorityCount");
    if sid.is_null() {
        return ptr::null_mut();
    }
    (sid as *mut u8).add(1)
}
}

// ---------------------------------------------------------------------------
// Event log — escribe a stderr (útil en depuración); no falla
// ---------------------------------------------------------------------------

static EVT: AtomicUsize = AtomicUsize::new(1);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterEventSourceW(
    _unc: *const u16,
    source: *const u16,
) -> ColeHandle {
    cole_sys::log::cole_trace_api("RegisterEventSourceW");
    let id = EVT.fetch_add(1, Ordering::AcqRel);
    let _ = source;
    (0xC000_0000usize | id) as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeregisterEventSource(h: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("DeregisterEventSource");
    let _ = h;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReportEventW(
    h: ColeHandle,
    typ: u16,
    category: u16,
    event_id: u32,
    _user_sid: *mut c_void,
    num_strings: u16,
    data_size: u32,
    strings: *const *const u16,
    _raw: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("ReportEventW");
    let _ = (h, typ, category, event_id, data_size);
    // opcional: volcar primera string a stderr
    if num_strings > 0 && !strings.is_null() {
        let s = *strings;
        if !s.is_null() {
            let mut utf8 = [0u8; 512];
            let n = utf16_z_to_utf8(s, &mut utf8);
            write(2, b"[ReportEvent] ".as_ptr() as *const c_void, 14);
            write(2, utf8.as_ptr() as *const c_void, n);
            write(2, b"\n".as_ptr() as *const c_void, 1);
        }
    }
    1
}
}

// ---------------------------------------------------------------------------
// SHLWAPI.dll / ADVAPI32 — SHDeleteKeyW / SHDeleteKeyA / RegDeleteKeyW / RegDeleteKeyA
// ---------------------------------------------------------------------------

#[repr(C)]
struct AdvDirEnt {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
    d_name: [u8; 256],
}



unsafe fn rm_rf_reg_dir(path: &[u8], depth: usize) -> i32 {
    if depth > 16 {
        return -1;
    }
    let dir = opendir(path.as_ptr());
    if dir.is_null() {
        return -1;
    }
    let plen = path.iter().position(|&c| c == 0).unwrap_or(0);
    loop {
        let ent = readdir(dir);
        if ent.is_null() {
            break;
        }
        let name_ptr = (*ent).d_name.as_ptr();
        let nlen = strlen(name_ptr);
        if (nlen == 1 && *name_ptr == b'.')
            || (nlen == 2 && *name_ptr == b'.' && *name_ptr.add(1) == b'.')
        {
            continue;
        }
        let mut child = [0u8; 900];
        if plen + 1 + nlen >= child.len() {
            continue;
        }
        memcpy(child.as_mut_ptr() as *mut c_void, path.as_ptr() as *const c_void, plen);
        child[plen] = b'/';
        memcpy(
            child.as_mut_ptr().add(plen + 1) as *mut c_void,
            name_ptr as *const c_void,
            nlen,
        );
        child[plen + 1 + nlen] = 0;
        // DT_DIR == 4; si no es archivo normal probamos unlink primero y luego recursión
        if unlink(child.as_ptr()) != 0 {
            let _ = rm_rf_reg_dir(&child, depth + 1);
        }
    }
    closedir(dir);
    rmdir(path.as_ptr())
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHDeleteKeyW(hkey: ColeHandle, psz_sub_key: *const u16) -> u32 {
    cole_sys::log::cole_trace_api("SHDeleteKeyW");
    let mut sub = [0u8; 512];
    if !psz_sub_key.is_null() {
        utf16_z_to_utf8(psz_sub_key, &mut sub);
    }
    let sub_s =
        core::str::from_utf8(&sub[..sub.iter().position(|&c| c == 0).unwrap_or(0)]).unwrap_or("");
    let mut path = [0u8; 768];
    if !build_key_path(hkey, sub_s, &mut path) {
        return ERROR_INVALID_PARAMETER;
    }
    let _ = rm_rf_reg_dir(&path, 0);
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHDeleteKeyA(hkey: ColeHandle, psz_sub_key: *const u8) -> u32 {
    cole_sys::log::cole_trace_api("SHDeleteKeyA");
    let mut tmp = [0u16; 512];
    if !psz_sub_key.is_null() {
        let s = cstr_to_slice(psz_sub_key);
        for (i, &c) in s.iter().enumerate().take(511) {
            tmp[i] = c as u16;
        }
    }
    SHDeleteKeyW(hkey, tmp.as_ptr())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteKeyW(hkey: ColeHandle, sub_key: *const u16) -> u32 {
    cole_sys::log::cole_trace_api("RegDeleteKeyW");
    SHDeleteKeyW(hkey, sub_key)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteKeyA(hkey: ColeHandle, sub_key: *const u8) -> u32 {
    cole_sys::log::cole_trace_api("RegDeleteKeyA");
    SHDeleteKeyA(hkey, sub_key)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteKeyExW(
    hkey: ColeHandle,
    sub_key: *const u16,
    _sam_desired: u32,
    _reserved: u32,
) -> u32 {
    SHDeleteKeyW(hkey, sub_key)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteKeyExA(
    hkey: ColeHandle,
    sub_key: *const u8,
    _sam_desired: u32,
    _reserved: u32,
) -> u32 {
    SHDeleteKeyA(hkey, sub_key)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteTreeW(hkey: ColeHandle, sub_key: *const u16) -> u32 {
    SHDeleteKeyW(hkey, sub_key)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteTreeA(hkey: ColeHandle, sub_key: *const u8) -> u32 {
    SHDeleteKeyA(hkey, sub_key)
}
}

// ---------------------------------------------------------------------------
// RtlGenRandom (advapi32!SystemFunction036)
// ---------------------------------------------------------------------------



// `BOOLEAN RtlGenRandom(PVOID RandomBuffer, ULONG RandomBufferLength)` — CSPRNG del sistema.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SystemFunction036(buf: *mut c_void, len: u32) -> u8 {
    cole_sys::log::cole_trace_api("SystemFunction036");
    if buf.is_null() {
        set_last_error(87);
        return 0;
    }
    let total = len as usize;
    let mut done = 0usize;
    let mut retries = 0u32;
    while done < total {
        // SAFETY: `buf` apunta a `len` bytes escribibles según el contrato de la API.
        let n = unsafe { getrandom(buf.cast::<u8>().add(done), total - done, 0) };
        if n > 0 {
            done += n as usize;
        } else {
            retries += 1;
            if retries > 8 {
                set_last_error(5);
                return 0;
            }
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AdjustTokenPrivileges(
    _token_handle: ColeHandle,
    _disable_all_privileges: i32,
    _new_state: *const c_void,
    _buffer_length: u32,
    _previous_state: *mut c_void,
    return_length: *mut u32,
) -> i32 {
    if !return_length.is_null() {
        *return_length = 0;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LookupPrivilegeValueA(
    _lp_system_name: *const u8,
    _lp_name: *const u8,
    lp_luid: *mut u64,
) -> i32 {
    if !lp_luid.is_null() {
        *lp_luid = 20;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LookupPrivilegeValueW(
    _lp_system_name: *const u16,
    _lp_name: *const u16,
    lp_luid: *mut u64,
) -> i32 {
    if !lp_luid.is_null() {
        *lp_luid = 20;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
    _string_security_descriptor: *const u16,
    _string_sd_revision: u32,
    security_descriptor: *mut *mut c_void,
    security_descriptor_size: *mut u32,
) -> i32 {
    if security_descriptor.is_null() {
        set_last_error(87);
        return 0;
    }
    let sd = (cole_sys::posix::calloc(1, 64) as cole_sys::types::ColeHandle);
    if sd.is_null() {
        set_last_error(8);
        return 0;
    }
    *(sd as *mut u8) = 1; // Revision = 1
    *((sd as *mut u8).add(2) as *mut u16) = 0x8004; // SE_SELF_RELATIVE | SE_DACL_PRESENT
    *security_descriptor = sd;
    if !security_descriptor_size.is_null() {
        *security_descriptor_size = 64;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ConvertStringSecurityDescriptorToSecurityDescriptorA(
    _string_security_descriptor: *const u8,
    string_sd_revision: u32,
    security_descriptor: *mut *mut c_void,
    security_descriptor_size: *mut u32,
) -> i32 {
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
        ptr::null(),
        string_sd_revision,
        security_descriptor,
        security_descriptor_size,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegConnectRegistryW(
    _lp_machine_name: *const u16,
    h_key: usize,
    phk_result: *mut usize,
) -> i32 {
    if !phk_result.is_null() {
        *phk_result = h_key;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegConnectRegistryA(
    _lp_machine_name: *const u8,
    h_key: usize,
    phk_result: *mut usize,
) -> i32 {
    if !phk_result.is_null() {
        *phk_result = h_key;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegLoadKeyW(
    _h_key: usize,
    _lp_sub_key: *const u16,
    _lp_file: *const u16,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegLoadKeyA(
    _h_key: usize,
    _lp_sub_key: *const u8,
    _lp_file: *const u8,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegSaveKeyW(
    _h_key: usize,
    _lp_file: *const u16,
    _lp_security_attributes: *mut c_void,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegSaveKeyA(
    _h_key: usize,
    _lp_file: *const u8,
    _lp_security_attributes: *mut c_void,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegSaveKeyExW(
    _h_key: usize,
    _lp_file: *const u16,
    _lp_security_attributes: *mut c_void,
    _flags: u32,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegSaveKeyExA(
    _h_key: usize,
    _lp_file: *const u8,
    _lp_security_attributes: *mut c_void,
    _flags: u32,
) -> i32 {
    0
}
}

// ---------------------------------------------------------------------------
// ADVAPI32 — SIDs, Tokens, ACL/SecurityInfo, ETW y CreateProcessWithLogonW
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct SidIdentifierAuthority {
    pub value: [u8; 6],
}

#[repr(C)]
pub struct TrusteeW {
    pub p_multiple_trustee: *mut TrusteeW,
    pub multiple_trustee_operation: u32,
    pub trustee_form: u32,
    pub trustee_type: u32,
    pub ptstr_name: *mut u16,
}

#[repr(C)]
pub struct AclHeader {
    pub acl_revision: u8,
    pub sbz1: u8,
    pub acl_size: u16,
    pub ace_count: u16,
    pub sbz2: u16,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetLengthSid(psid: *const c_void) -> u32 {
    cole_sys::log::cole_trace_api("GetLengthSid");
    if psid.is_null() {
        return 0;
    }
    let count = *(psid as *const u8).add(1) as u32;
    8 + count.saturating_mul(4)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AllocateAndInitializeSid(
    p_id_auth: *const SidIdentifierAuthority,
    n_sub_auth_count: u8,
    sub0: u32,
    sub1: u32,
    sub2: u32,
    sub3: u32,
    sub4: u32,
    sub5: u32,
    sub6: u32,
    sub7: u32,
    p_sid: *mut *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("AllocateAndInitializeSid");
    if p_id_auth.is_null() || p_sid.is_null() || n_sub_auth_count > 8 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let sz = 8 + (n_sub_auth_count as usize) * 4;
    let mem = malloc(sz) as *mut u8;
    if mem.is_null() {
        set_last_error(8);
        return 0;
    }
    *mem = 1; // SID_REVISION
    *mem.add(1) = n_sub_auth_count;
    core::ptr::copy_nonoverlapping((*p_id_auth).value.as_ptr(), mem.add(2), 6);
    let subs = [sub0, sub1, sub2, sub3, sub4, sub5, sub6, sub7];
    for i in 0..(n_sub_auth_count as usize) {
        *(mem.add(8 + i * 4) as *mut u32) = subs[i];
    }
    *p_sid = mem as *mut c_void;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FreeSid(psid: *mut c_void) -> *mut c_void {
    cole_sys::log::cole_trace_api("FreeSid");
    if !psid.is_null() {
        free(psid);
    }
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CopySid(
    n_dest_len: u32,
    p_dest_sid: *mut c_void,
    p_src_sid: *const c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("CopySid");
    if p_dest_sid.is_null() || p_src_sid.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let need = GetLengthSid(p_src_sid);
    if need == 0 || n_dest_len < need {
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    core::ptr::copy_nonoverlapping(p_src_sid as *const u8, p_dest_sid as *mut u8, need as usize);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn BuildTrusteeWithSidW(
    p_trustee: *mut TrusteeW,
    p_sid: *mut c_void,
) {
    cole_sys::log::cole_trace_api("BuildTrusteeWithSidW");
    if p_trustee.is_null() {
        return;
    }
    (*p_trustee).p_multiple_trustee = ptr::null_mut();
    (*p_trustee).multiple_trustee_operation = 0; // NO_MULTIPLE_TRUSTEE
    (*p_trustee).trustee_form = 0; // TRUSTEE_IS_SID
    (*p_trustee).trustee_type = 0; // TRUSTEE_IS_UNKNOWN
    (*p_trustee).ptstr_name = p_sid as *mut u16;
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LookupAccountSidW(
    _lp_system_name: *const u16,
    lp_sid: *const c_void,
    lp_name: *mut u16,
    cch_name: *mut u32,
    lp_referenced_domain_name: *mut u16,
    cch_referenced_domain_name: *mut u32,
    pe_use: *mut u32,
) -> i32 {
    cole_sys::log::cole_trace_api("LookupAccountSidW");
    if lp_sid.is_null() || cch_name.is_null() || cch_referenced_domain_name.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // Obtener usuario real de Linux via getpwuid_r(getuid())
    let mut pw = core::mem::zeroed::<Passwd>();
    let mut pw_res: *mut Passwd = ptr::null_mut();
    let mut strbuf = [0u8; 512];
    let mut uname_buf = [0u8; 128];
    let mut uname_len = 0usize;
    if getpwuid_r(getuid(), &mut pw, strbuf.as_mut_ptr(), strbuf.len(), &mut pw_res) == 0
        && !pw_res.is_null()
        && !(*pw_res).pw_name.is_null()
    {
        let p = (*pw_res).pw_name;
        while uname_len + 1 < uname_buf.len() && *p.add(uname_len) != 0 {
            uname_buf[uname_len] = *p.add(uname_len);
            uname_len += 1;
        }
    } else {
        let def = b"user";
        uname_buf[..def.len()].copy_from_slice(def);
        uname_len = def.len();
    }
    let dom = b"LOCAL";
    let need_name = (uname_len + 1) as u32;
    let need_dom = (dom.len() + 1) as u32;
    if *cch_name < need_name || *cch_referenced_domain_name < need_dom || lp_name.is_null() || lp_referenced_domain_name.is_null() {
        *cch_name = need_name;
        *cch_referenced_domain_name = need_dom;
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for i in 0..uname_len {
        *lp_name.add(i) = uname_buf[i] as u16;
    }
    *lp_name.add(uname_len) = 0;
    *cch_name = uname_len as u32;
    for i in 0..dom.len() {
        *lp_referenced_domain_name.add(i) = dom[i] as u16;
    }
    *lp_referenced_domain_name.add(dom.len()) = 0;
    *cch_referenced_domain_name = dom.len() as u32;
    if !pe_use.is_null() {
        *pe_use = 1; // SidTypeUser
    }
    1
}
}

static IMPERSONATED_TOKEN: AtomicUsize = AtomicUsize::new(0);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenThreadToken(
    _thread_handle: ColeHandle,
    _desired_access: u32,
    _open_as_self: i32,
    token_handle: *mut ColeHandle,
) -> i32 {
    cole_sys::log::cole_trace_api("OpenThreadToken");
    if token_handle.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let imp = IMPERSONATED_TOKEN.load(Ordering::Acquire);
    if imp != 0 {
        *token_handle = imp as ColeHandle;
        return 1;
    }
    // Comportamiento Windows real: si el hilo no esta suplantando, devuelve ERROR_NO_TOKEN
    set_last_error(ERROR_NO_TOKEN);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DuplicateToken(
    existing_token: ColeHandle,
    _impersonation_level: u32,
    dup_token: *mut ColeHandle,
) -> i32 {
    cole_sys::log::cole_trace_api("DuplicateToken");
    if dup_token.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if existing_token.is_null() {
        return OpenProcessToken((-1isize) as ColeHandle, 0xF01FF, dup_token);
    }
    *dup_token = existing_token;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImpersonateLoggedOnUser(h_token: ColeHandle) -> i32 {
    cole_sys::log::cole_trace_api("ImpersonateLoggedOnUser");
    if h_token.is_null() {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    IMPERSONATED_TOKEN.store(h_token as usize, Ordering::Release);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RevertToSelf() -> i32 {
    cole_sys::log::cole_trace_api("RevertToSelf");
    IMPERSONATED_TOKEN.store(0, Ordering::Release);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNamedSecurityInfoW(
    _p_object_name: *const u16,
    _object_type: u32,
    security_info: u32,
    ppsid_owner: *mut *mut c_void,
    ppsid_group: *mut *mut c_void,
    pp_dacl: *mut *mut c_void,
    pp_sacl: *mut *mut c_void,
    pp_security_descriptor: *mut *mut c_void,
) -> u32 {
    cole_sys::log::cole_trace_api("GetNamedSecurityInfoW");
    // Alocar un Security Descriptor autocontenido (compatible con LocalFree)
    // Layout: SD (40 bytes) + Owner SID (16 bytes) + DACL vacio valido (8 bytes) = 64 bytes
    let mem = malloc(64) as *mut u8;
    if mem.is_null() {
        return 8; // ERROR_NOT_ENOUGH_MEMORY
    }
    core::ptr::write_bytes(mem, 0, 64);
    *mem = 1; // SECURITY_DESCRIPTOR_REVISION
    let sid_ptr = mem.add(40);
    let uid = getuid();
    *sid_ptr = 1; // rev
    *sid_ptr.add(1) = 2; // 2 sub-authorities
    *sid_ptr.add(7) = 5; // SECURITY_NT_AUTHORITY
    *(sid_ptr.add(8) as *mut u32) = 21;
    *(sid_ptr.add(12) as *mut u32) = 1000 + uid;

    let dacl_ptr = mem.add(56) as *mut AclHeader;
    (*dacl_ptr).acl_revision = 2;
    (*dacl_ptr).acl_size = 8;
    (*dacl_ptr).ace_count = 0;

    if (security_info & 1) != 0 && !ppsid_owner.is_null() {
        *ppsid_owner = sid_ptr as *mut c_void;
    }
    if (security_info & 2) != 0 && !ppsid_group.is_null() {
        *ppsid_group = sid_ptr as *mut c_void;
    }
    if (security_info & 4) != 0 && !pp_dacl.is_null() {
        *pp_dacl = dacl_ptr as *mut c_void;
    }
    if (security_info & 8) != 0 && !pp_sacl.is_null() {
        *pp_sacl = ptr::null_mut();
    }
    if !pp_security_descriptor.is_null() {
        *pp_security_descriptor = mem as *mut c_void;
    } else {
        free(mem as *mut c_void);
    }
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetNamedSecurityInfoW(
    _p_object_name: *const u16,
    _object_type: u32,
    _security_info: u32,
    _psid_owner: *mut c_void,
    _psid_group: *mut c_void,
    _p_dacl: *mut c_void,
    _p_sacl: *mut c_void,
) -> u32 {
    cole_sys::log::cole_trace_api("SetNamedSecurityInfoW");
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetEntriesInAclW(
    _c_count_of_explicit_entries: u32,
    _p_list_of_explicit_entries: *const c_void,
    old_acl: *const c_void,
    new_acl: *mut *mut c_void,
) -> u32 {
    cole_sys::log::cole_trace_api("SetEntriesInAclW");
    if new_acl.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let sz = if !old_acl.is_null() {
        (*(old_acl as *const AclHeader)).acl_size.max(8) as usize
    } else {
        8usize
    };
    let mem = malloc(sz) as *mut u8;
    if mem.is_null() {
        return 8;
    }
    if !old_acl.is_null() {
        core::ptr::copy_nonoverlapping(old_acl as *const u8, mem, sz);
    } else {
        core::ptr::write_bytes(mem, 0, sz);
        let h = mem as *mut AclHeader;
        (*h).acl_revision = 2;
        (*h).acl_size = 8;
        (*h).ace_count = 0;
    }
    *new_acl = mem as *mut c_void;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetEffectiveRightsFromAclW(
    _pacl: *const c_void,
    _p_trustee: *const TrusteeW,
    p_access_rights: *mut u32,
) -> u32 {
    cole_sys::log::cole_trace_api("GetEffectiveRightsFromAclW");
    if p_access_rights.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // Derechos efectivos del usuario propietario sobre sus archivos Linux (FULL_ACCESS)
    *p_access_rights = 0x001F_01FF;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateProcessWithLogonW(
    _lp_username: *const u16,
    _lp_domain: *const u16,
    _lp_password: *const u16,
    _dw_logon_flags: u32,
    lp_application_name: *const u16,
    lp_command_line: *mut u16,
    dw_creation_flags: u32,
    lp_environment: *mut c_void,
    lp_current_directory: *const u16,
    lp_startup_info: *mut c_void,
    lp_process_information: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("CreateProcessWithLogonW");
    // Delegar al CreateProcessW real cargado en el proceso via dlsym
    let sym = dlsym(ptr::null_mut(), b"CreateProcessW ".as_ptr());
    if !sym.is_null() {
        let f: cole_sys::cole_winapi_ty!(unsafe fn(
            *const u16, *mut u16, *mut c_void, *mut c_void, i32, u32,
            *mut c_void, *const u16, *mut c_void, *mut c_void,
        ) -> i32) = core::mem::transmute(sym);
        return f(
            lp_application_name,
            lp_command_line,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            dw_creation_flags,
            lp_environment,
            lp_current_directory,
            lp_startup_info,
            lp_process_information,
        );
    }
    set_last_error(ERROR_ACCESS_DENIED);
    0
}
}

static ETW_NEXT_HANDLE: AtomicUsize = AtomicUsize::new(0xE700_0001);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EventRegister(
    _provider_id: *const c_void,
    _enable_callback: *const c_void,
    _callback_context: *mut c_void,
    reg_handle: *mut u64,
) -> u32 {
    cole_sys::log::cole_trace_api("EventRegister");
    if reg_handle.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    *reg_handle = ETW_NEXT_HANDLE.fetch_add(1, Ordering::Relaxed) as u64;
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EventUnregister(reg_handle: u64) -> u32 {
    cole_sys::log::cole_trace_api("EventUnregister");
    if reg_handle == 0 {
        return ERROR_INVALID_HANDLE;
    }
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EventWriteTransfer(
    reg_handle: u64,
    _event_descriptor: *const c_void,
    _activity_id: *const c_void,
    _related_activity_id: *const c_void,
    _user_data_count: u32,
    _user_data: *const c_void,
) -> u32 {
    if reg_handle == 0 {
        return ERROR_INVALID_HANDLE;
    }
    ERROR_SUCCESS
}
}
