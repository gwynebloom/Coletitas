// VERSION.dll nativo: GetFileVersionInfo{Size,}{A,W,ExA,ExW} y VerQueryValue{A,W}.
//
// Lee el recurso RT_VERSION (tipo 16) de un PE en disco con `pread`, sin cargarlo, y lo
// entrega tal cual (bloque VS_VERSIONINFO). `VerQueryValue` recorre ese bloque.
// Esto reemplaza depender de una `VERSION.dll` real copiada junto al juego.

use crate::cole_fs::{ansi_to_unix, utf16_to_unix};
use crate::types::set_last_error;
use core::ffi::c_void;

unsafe extern "C" {
    fn open(path: *const u8, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn pread(fd: i32, buf: *mut u8, n: usize, off: i64) -> isize;
}

fn vlog(op: &str, unix: &[u8], res: &str) {
    let n = unix.iter().position(|&c| c == 0).unwrap_or(unix.len());
    let path = core::str::from_utf8(&unix[..n]).unwrap_or("<ruta>");
    let mut buf = [0u8; 600];
    let mut pos = 0usize;
    for part in ["[version] ", op, " '", path, "' -> ", res] {
        let pb = part.as_bytes();
        let take = pb.len().min(595 - pos);
        buf[pos..pos + take].copy_from_slice(&pb[..take]);
        pos += take;
    }
    if let Ok(m) = core::str::from_utf8(&buf[..pos]) {
        crate::log::cole_log("", m);
    }
}

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_BAD_EXE_FORMAT: u32 = 193;
const ERROR_RESOURCE_DATA_NOT_FOUND: u32 = 1812;
const ERROR_RESOURCE_TYPE_NOT_FOUND: u32 = 1813;
const RT_VERSION: u32 = 16;
/// Tope defensivo para el tamaño de un bloque de versión.
const MAX_VERSION_BLOCK: u32 = 1 << 20;

fn rd(fd: i32, off: u64, buf: &mut [u8]) -> bool {
    let mut done = 0usize;
    while done < buf.len() {
        let n = unsafe { pread(fd, buf.as_mut_ptr().add(done), buf.len() - done, (off + done as u64) as i64) };
        if n <= 0 {
            return false;
        }
        done += n as usize;
    }
    true
}

fn u16le(b: &[u8], o: usize) -> u32 {
    u16::from_le_bytes([b[o], b[o + 1]]) as u32
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Ubicación (offset en archivo, tamaño) del recurso RT_VERSION. Err = código de error Win32.
fn find_version_resource(fd: i32) -> Result<(u64, u32), u32> {
    let mut dos = [0u8; 64];
    if !rd(fd, 0, &mut dos) || dos[0] != b'M' || dos[1] != b'Z' {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    let pe_off = u32le(&dos, 0x3C) as u64;
    let mut hdr = [0u8; 24];
    if !rd(fd, pe_off, &mut hdr) || &hdr[0..4] != b"PE\0\0" {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    let nsec = u16le(&hdr, 6) as usize;
    let opt_size = u16le(&hdr, 20) as u64;
    let mut opt = [0u8; 0x90];
    let take = (opt_size as usize).min(opt.len());
    if take < 0x74 || !rd(fd, pe_off + 24, &mut opt[..take]) {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    let magic = u16le(&opt, 0);
    // DataDirectory[2] (resource): PE32+ -> 0x70+16, PE32 -> 0x60+16
    let dd = if magic == 0x20B { 0x80 } else { 0x70 };
    if dd + 8 > take {
        return Err(ERROR_RESOURCE_DATA_NOT_FOUND);
    }
    let res_rva = u32le(&opt, dd);
    if res_rva == 0 {
        return Err(ERROR_RESOURCE_DATA_NOT_FOUND);
    }
    // Tabla de secciones
    let nsec = nsec.min(96);
    let mut secs = [0u8; 96 * 40];
    if !rd(fd, pe_off + 24 + opt_size, &mut secs[..nsec * 40]) {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    let rva_to_off = |rva: u32| -> Option<u64> {
        for i in 0..nsec {
            let s = &secs[i * 40..i * 40 + 40];
            let vsize = u32le(s, 8);
            let va = u32le(s, 12);
            let rsize = u32le(s, 16);
            let raw = u32le(s, 20);
            let span = vsize.max(rsize);
            if rva >= va && rva - va < span {
                return Some(raw as u64 + (rva - va) as u64);
            }
        }
        None
    };
    let root = rva_to_off(res_rva).ok_or(ERROR_BAD_EXE_FORMAT)?;

    // Busca en un directorio la entrada con `id` (ID numérico) o la primera si id == None.
    // Devuelve (offset_relativo_a_root, es_subdirectorio).
    let find_entry = |dir_rel: u32, id: Option<u32>| -> Option<(u32, bool)> {
        let mut h = [0u8; 16];
        if !rd(fd, root + dir_rel as u64, &mut h) {
            return None;
        }
        let named = u16le(&h, 12);
        let ids = u16le(&h, 14);
        let total = (named + ids).min(512);
        for i in 0..total {
            let mut e = [0u8; 8];
            if !rd(fd, root + dir_rel as u64 + 16 + (i as u64) * 8, &mut e) {
                return None;
            }
            let name = u32le(&e, 0);
            let off = u32le(&e, 4);
            let is_named = (name & 0x8000_0000) != 0;
            let ok = match id {
                Some(want) => !is_named && name == want,
                None => true,
            };
            if ok {
                return Some((off & 0x7FFF_FFFF, (off & 0x8000_0000) != 0));
            }
        }
        None
    };

    let (type_dir, is_dir) = find_entry(0, Some(RT_VERSION)).ok_or(ERROR_RESOURCE_TYPE_NOT_FOUND)?;
    if !is_dir {
        return Err(ERROR_RESOURCE_DATA_NOT_FOUND);
    }
    let (name_dir, is_dir) = find_entry(type_dir, None).ok_or(ERROR_RESOURCE_DATA_NOT_FOUND)?;
    if !is_dir {
        return Err(ERROR_RESOURCE_DATA_NOT_FOUND);
    }
    let (lang_ent, is_dir) = find_entry(name_dir, None).ok_or(ERROR_RESOURCE_DATA_NOT_FOUND)?;
    if is_dir {
        return Err(ERROR_RESOURCE_DATA_NOT_FOUND);
    }
    let mut de = [0u8; 16];
    if !rd(fd, root + lang_ent as u64, &mut de) {
        return Err(ERROR_BAD_EXE_FORMAT);
    }
    let data_rva = u32le(&de, 0);
    let size = u32le(&de, 4);
    if size == 0 || size > MAX_VERSION_BLOCK {
        return Err(ERROR_RESOURCE_DATA_NOT_FOUND);
    }
    let off = rva_to_off(data_rva).ok_or(ERROR_BAD_EXE_FORMAT)?;
    Ok((off, size))
}

fn open_pe(unix_path: &[u8]) -> Result<i32, u32> {
    let fd = unsafe { open(unix_path.as_ptr(), 0 /* O_RDONLY */) };
    if fd < 0 {
        Err(ERROR_FILE_NOT_FOUND)
    } else {
        Ok(fd)
    }
}

unsafe fn path_w(p: *const u16, out: &mut [u8; 1024]) -> bool {
    !p.is_null() && utf16_to_unix(p, out)
}
unsafe fn path_a(p: *const u8, out: &mut [u8; 1024]) -> bool {
    !p.is_null() && ansi_to_unix(p, out)
}

fn size_impl(unix: &[u8], handle: *mut u32) -> u32 {
    unsafe {
        if !handle.is_null() {
            *handle = 0;
        }
    }
    let fd = match open_pe(unix) {
        Ok(fd) => fd,
        Err(e) => {
            vlog("GetFileVersionInfoSize", unix, "archivo no existe (ERROR_FILE_NOT_FOUND)");
            set_last_error(e);
            return 0;
        }
    };
    let r = find_version_resource(fd);
    unsafe { close(fd) };
    match r {
        Ok((_, size)) => {
            vlog("GetFileVersionInfoSize", unix, "OK (recurso RT_VERSION encontrado)");
            set_last_error(0);
            size
        }
        Err(e) => {
            vlog("GetFileVersionInfoSize", unix, "sin recurso RT_VERSION / PE invalido");
            set_last_error(e);
            0
        }
    }
}

fn info_impl(unix: &[u8], len: u32, data: *mut c_void) -> i32 {
    if data.is_null() || len == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let fd = match open_pe(unix) {
        Ok(fd) => fd,
        Err(e) => {
            vlog("GetFileVersionInfo", unix, "archivo no existe (ERROR_FILE_NOT_FOUND)");
            set_last_error(e);
            return 0;
        }
    };
    let r = find_version_resource(fd);
    vlog("GetFileVersionInfo", unix, if r.is_ok() { "OK" } else { "sin recurso RT_VERSION" });
    let ok = match r {
        Ok((off, size)) => {
            let n = size.min(len) as usize;
            let buf = unsafe { core::slice::from_raw_parts_mut(data as *mut u8, n) };
            if rd(fd, off, buf) {
                set_last_error(0);
                true
            } else {
                set_last_error(ERROR_BAD_EXE_FORMAT);
                false
            }
        }
        Err(e) => {
            set_last_error(e);
            false
        }
    };
    unsafe { close(fd) };
    ok as i32
}

// ---------------------------------------------------------------------------
// GetFileVersionInfoSize*
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_size_w(filename: *const u16, handle: *mut u32) -> u32 {
    let mut p = [0u8; 1024];
    if !path_w(filename, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    size_impl(&p, handle)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_size_a(filename: *const u8, handle: *mut u32) -> u32 {
    let mut p = [0u8; 1024];
    if !path_a(filename, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    size_impl(&p, handle)
}
}

// GetFileVersionInfoSizeExW(dwFlags, lptstrFilename, lpdwHandle)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_size_ex_w(_flags: u32, filename: *const u16, handle: *mut u32) -> u32 {
    gnu_ver_size_w(filename, handle)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_size_ex_a(_flags: u32, filename: *const u8, handle: *mut u32) -> u32 {
    gnu_ver_size_a(filename, handle)
}
}

// ---------------------------------------------------------------------------
// GetFileVersionInfo*
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_info_w(filename: *const u16, _handle: u32, len: u32, data: *mut c_void) -> i32 {
    let mut p = [0u8; 1024];
    if !path_w(filename, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    info_impl(&p, len, data)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_info_a(filename: *const u8, _handle: u32, len: u32, data: *mut c_void) -> i32 {
    let mut p = [0u8; 1024];
    if !path_a(filename, &mut p) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    info_impl(&p, len, data)
}
}

// GetFileVersionInfoExW(dwFlags, lptstrFilename, dwHandle, dwLen, lpData)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_info_ex_w(
    _flags: u32,
    filename: *const u16,
    handle: u32,
    len: u32,
    data: *mut c_void,
) -> i32 {
    gnu_ver_info_w(filename, handle, len, data)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_info_ex_a(
    _flags: u32,
    filename: *const u8,
    handle: u32,
    len: u32,
    data: *mut c_void,
) -> i32 {
    gnu_ver_info_a(filename, handle, len, data)
}
}

// ---------------------------------------------------------------------------
// VerQueryValue*
// ---------------------------------------------------------------------------

#[inline]
fn align4(x: usize) -> usize {
    (x + 3) & !3
}

#[inline]
unsafe fn r16(p: *const u8, o: usize) -> usize {
    u16::from_le_bytes([*p.add(o), *p.add(o + 1)]) as usize
}

/// Compara la clave UTF-16 del nodo en `node+6` con `seg` (ASCII, sin distinguir mayúsculas).
unsafe fn key_eq(node: *const u8, node_len: usize, seg: &[u16]) -> bool {
    let max = node_len.saturating_sub(6) / 2;
    if seg.len() >= max {
        return false;
    }
    for (i, &c) in seg.iter().enumerate() {
        let k = u16::from_le_bytes([*node.add(6 + i * 2), *node.add(7 + i * 2)]);
        let lo = |v: u16| if (b'A' as u16..=b'Z' as u16).contains(&v) { v + 32 } else { v };
        if lo(k) != lo(c) {
            return false;
        }
    }
    u16::from_le_bytes([*node.add(6 + seg.len() * 2), *node.add(7 + seg.len() * 2)]) == 0
}

/// (offset_valor, offset_hijos, bytes_valor) de un nodo VS_VERSIONINFO/String/Var.
unsafe fn node_layout(node: *const u8, node_len: usize) -> (usize, usize, usize) {
    let vlen = r16(node, 2);
    let typ = r16(node, 4);
    let mut k = 6usize;
    while k + 1 < node_len && (*node.add(k) != 0 || *node.add(k + 1) != 0) {
        k += 2;
    }
    let value_off = align4(k + 2);
    let vbytes = if typ == 1 { vlen * 2 } else { vlen };
    (value_off, align4(value_off + vbytes), vbytes)
}

unsafe fn query_impl(block: *const u8, sub: &[u16], out: *mut *mut c_void, out_len: *mut u32) -> i32 {
    let fail = |code: u32| -> i32 {
        if !out.is_null() {
            *out = core::ptr::null_mut();
        }
        if !out_len.is_null() {
            *out_len = 0;
        }
        set_last_error(code);
        0
    };
    if block.is_null() {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let total = r16(block, 0);
    if total < 6 {
        return fail(ERROR_INVALID_PARAMETER);
    }
    let (root_val_off, root_children, _) = node_layout(block, total);
    let root_vlen = r16(block, 2);

    // Segmentos separados por '\'
    let mut segs: [&[u16]; 8] = [&[]; 8];
    let mut nseg = 0usize;
    for s in sub.split(|&c| c == b'\\' as u16) {
        if s.is_empty() {
            continue;
        }
        if nseg == segs.len() {
            return fail(ERROR_RESOURCE_TYPE_NOT_FOUND);
        }
        segs[nseg] = s;
        nseg += 1;
    }

    if nseg == 0 {
        // "\" o "": VS_FIXEDFILEINFO
        if root_vlen == 0 {
            return fail(ERROR_RESOURCE_TYPE_NOT_FOUND);
        }
        if !out.is_null() {
            *out = block.add(root_val_off) as *mut c_void;
        }
        if !out_len.is_null() {
            *out_len = root_vlen as u32;
        }
        return 1;
    }

    let mut node_end = total;
    let mut children_off = root_children;
    let mut cur = block;
    for (si, seg) in segs[..nseg].iter().enumerate() {
        let mut c_off = children_off;
        let mut found = false;
        while c_off + 6 <= node_end {
            let c = cur.add(c_off);
            let clen = r16(c, 0);
            if clen < 6 || c_off + clen > node_end {
                break;
            }
            if key_eq(c, clen, seg) {
                let (voff, choff, vbytes) = node_layout(c, clen);
                if si + 1 == nseg {
                    let typ = r16(c, 4);
                    let vlen = r16(c, 2);
                    if !out.is_null() {
                        *out = c.add(voff.min(clen)) as *mut c_void;
                    }
                    if !out_len.is_null() {
                        // texto: longitud en caracteres (incluye NUL); binario: bytes
                        *out_len = if typ == 1 { vlen as u32 } else { vbytes as u32 };
                    }
                    return 1;
                }
                cur = c;
                node_end = clen;
                children_off = choff;
                found = true;
                break;
            }
            c_off = align4(c_off + clen);
        }
        if !found {
            return fail(ERROR_RESOURCE_TYPE_NOT_FOUND);
        }
    }
    fail(ERROR_RESOURCE_TYPE_NOT_FOUND)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_query_w(
    block: *const c_void,
    sub_block: *const u16,
    buf: *mut *mut c_void,
    len: *mut u32,
) -> i32 {
    let mut n = 0usize;
    if !sub_block.is_null() {
        while n < 512 && *sub_block.add(n) != 0 {
            n += 1;
        }
    }
    let sub = if sub_block.is_null() { &[][..] } else { core::slice::from_raw_parts(sub_block, n) };
    query_impl(block as *const u8, sub, buf, len)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn gnu_ver_query_a(
    block: *const c_void,
    sub_block: *const u8,
    buf: *mut *mut c_void,
    len: *mut u32,
) -> i32 {
    let mut tmp = [0u16; 512];
    let mut n = 0usize;
    if !sub_block.is_null() {
        while n < 511 && *sub_block.add(n) != 0 {
            tmp[n] = *sub_block.add(n) as u16;
            n += 1;
        }
    }
    // Nota: los valores de texto se devuelven en UTF-16 tal cual están en el recurso.
    query_impl(block as *const u8, &tmp[..n], buf, len)
}
}
