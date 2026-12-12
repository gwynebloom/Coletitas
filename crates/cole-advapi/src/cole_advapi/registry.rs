// ADVAPI32 — registro virtual, CSP/crypto (OpenSSL + urandom), tokens e event log.
// Los PE importan nombres Windows; la implementación es Cole sobre Linux.

use crate::types::{set_last_error, ColeHandle};
use crate::SyncCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// libc + libcrypto
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn open(path: *const u8, flags: i32, mode: u32) -> i32;
    fn close(fd: i32) -> i32;
    fn read(fd: i32, buf: *mut c_void, n: usize) -> isize;
    fn write(fd: i32, buf: *const c_void, n: usize) -> isize;
    fn mkdir(path: *const u8, mode: u32) -> i32;
    fn unlink(path: *const u8) -> i32;
    fn rename(old: *const u8, new: *const u8) -> i32;
    fn getuid() -> u32;
    fn getpwuid_r(
        uid: u32,
        pwd: *mut Passwd,
        buf: *mut u8,
        buflen: usize,
        result: *mut *mut Passwd,
    ) -> i32;
    fn getenv(name: *const u8) -> *mut u8;
    fn strlen(s: *const u8) -> usize;
    fn memcpy(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void;
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);

    fn EVP_MD_CTX_new() -> *mut c_void;
    fn EVP_MD_CTX_free(ctx: *mut c_void);
    fn EVP_get_digestbyname(name: *const u8) -> *const c_void;
    fn EVP_DigestInit_ex(ctx: *mut c_void, ty: *const c_void, impl_: *mut c_void) -> i32;
    fn EVP_DigestUpdate(ctx: *mut c_void, d: *const c_void, cnt: usize) -> i32;
    fn EVP_DigestFinal_ex(ctx: *mut c_void, md: *mut u8, s: *mut u32) -> i32;
    fn EVP_MD_get_size(md: *const c_void) -> i32;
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
    let hi = h >> 32;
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
    crate::log::cole_trace_api("RegOpenKeyExW");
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
    crate::log::cole_trace_api("RegOpenKeyExA");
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
    crate::log::cole_trace_api("RegCreateKeyExW");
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
    crate::log::cole_trace_api("RegCreateKeyExA");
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
    crate::log::cole_trace_api("RegCreateKeyW");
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
    crate::log::cole_trace_api("RegCloseKey");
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
    crate::log::cole_trace_api("RegFlushKey");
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
    crate::log::cole_trace_api("RegSetValueExW");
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
    crate::log::cole_trace_api("RegSetValueExA");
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
            let bias = crate::cole_time::current_local_bias_minutes();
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
