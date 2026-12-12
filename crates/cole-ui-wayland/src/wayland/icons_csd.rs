// Almacén de Iconos (DIB / PNG / .rsrc de PE .exe) + xdg_toplevel_icon_v1
// ---------------------------------------------------------------------------
const MAX_ICONS: usize = 16;

#[derive(Copy, Clone)]
struct IconSlot {
    used: bool,
    handle: usize,
    pixels: [u32; 4096], // 64x64 ARGB8888 (straight alpha 0xAARRGGBB)
}

const EMPTY_ICON_SLOT: IconSlot = IconSlot {
    used: false,
    handle: 0,
    pixels: [0u32; 4096],
};

static ICONS: SyncCell<[IconSlot; MAX_ICONS]> = SyncCell::new([EMPTY_ICON_SLOT; MAX_ICONS]);
static NEXT_ICON_HANDLE: AtomicUsize = AtomicUsize::new(0x4943_0100);
static EXE_DEFAULT_HICON: AtomicUsize = AtomicUsize::new(0);
static EXE_ICON_TRIED: AtomicU32 = AtomicU32::new(0);

unsafe fn register_icon_pixels64(px64: &[u32; 4096]) -> usize {
    let h = NEXT_ICON_HANDLE.fetch_add(1, Ordering::Relaxed);
    let tab = &mut *ICONS.get();
    for slot in tab.iter_mut() {
        if !slot.used {
            slot.used = true;
            slot.handle = h;
            slot.pixels = *px64;
            return h;
        }
    }
    let idx = h % MAX_ICONS;
    tab[idx].used = true;
    tab[idx].handle = h;
    tab[idx].pixels = *px64;
    h
}

unsafe fn find_icon_slot(hicon: usize) -> Option<&'static IconSlot> {
    if hicon == 0 {
        return None;
    }
    let tab = &*ICONS.get();
    for slot in tab.iter() {
        if slot.used && slot.handle == hicon {
            return Some(slot);
        }
    }
    None
}

fn paeth_predictor(a: i32, b: i32, c: i32) -> u8 {
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

unsafe fn decode_png_to_argb64(data: &[u8], out_px: &mut [u32; 4096]) -> bool {
    unsafe extern "C" {
        fn dlopen(filename: *const u8, flags: i32) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void;
        fn calloc(nmemb: usize, size: usize) -> *mut u8;
        fn free(ptr: *mut u8);
    }
    if data.len() < 33 || &data[0..8] != b"\x89PNG\r\n\x1a\n" {
        return false;
    }
    let mut pos = 8usize;
    let mut w = 0usize;
    let mut h = 0usize;
    let mut bit_depth = 0u8;
    let mut color_type = 0u8;
    let mut interlace = 0u8;
    let mut palette = [[0u8; 4]; 256];
    for p in palette.iter_mut() { p[3] = 255; }
    let mut idat_total = 0usize;
    let mut scan_pos = 8usize;
    while scan_pos + 12 <= data.len() {
        let clen = u32::from_be_bytes([data[scan_pos], data[scan_pos + 1], data[scan_pos + 2], data[scan_pos + 3]]) as usize;
        if scan_pos + 12 + clen > data.len() { break; }
        if &data[scan_pos + 4..scan_pos + 8] == b"IDAT" {
            idat_total += clen;
        }
        scan_pos += 12 + clen;
    }
    if idat_total == 0 {
        return false;
    }
    let idat_buf = calloc(1, idat_total);
    if idat_buf.is_null() {
        return false;
    }
    let mut idat_off = 0usize;
    while pos + 12 <= data.len() {
        let clen = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
        let ctype = &data[pos + 4..pos + 8];
        let cdata_start = pos + 8;
        if cdata_start + clen + 4 > data.len() { break; }
        let cdata = &data[cdata_start..cdata_start + clen];
        if ctype == b"IHDR" && clen >= 13 {
            w = u32::from_be_bytes([cdata[0], cdata[1], cdata[2], cdata[3]]) as usize;
            h = u32::from_be_bytes([cdata[4], cdata[5], cdata[6], cdata[7]]) as usize;
            bit_depth = cdata[8];
            color_type = cdata[9];
            interlace = cdata[12];
        } else if ctype == b"PLTE" {
            let entries = (clen / 3).min(256);
            for i in 0..entries {
                palette[i][0] = cdata[i * 3];
                palette[i][1] = cdata[i * 3 + 1];
                palette[i][2] = cdata[i * 3 + 2];
            }
        } else if ctype == b"tRNS" && color_type == 3 {
            let entries = clen.min(256);
            for i in 0..entries {
                palette[i][3] = cdata[i];
            }
        } else if ctype == b"IDAT" {
            core::ptr::copy_nonoverlapping(cdata.as_ptr(), idat_buf.add(idat_off), clen);
            idat_off += clen;
        } else if ctype == b"IEND" {
            break;
        }
        pos += 12 + clen;
    }
    if w == 0 || h == 0 || w > 1024 || h > 1024 || bit_depth != 8 || interlace != 0 {
        free(idat_buf);
        return false;
    }
    let bpp = match color_type {
        6 => 4usize,
        2 => 3usize,
        4 => 2usize,
        0 | 3 => 1usize,
        _ => {
            free(idat_buf);
            return false;
        }
    };
    let mut zh = dlopen(b"libz.so.1\0".as_ptr(), 1);
    if zh.is_null() {
        zh = dlopen(b"libz.so\0".as_ptr(), 1);
    }
    if zh.is_null() {
        free(idat_buf);
        return false;
    }
    let unc_sym = dlsym(zh, b"uncompress\0".as_ptr());
    if unc_sym.is_null() {
        free(idat_buf);
        return false;
    }
    type UncompressFn = unsafe extern "C" fn(*mut u8, *mut usize, *const u8, usize) -> i32;
    let uncompress_fn: UncompressFn = core::mem::transmute(unc_sym);
    let stride = w * bpp;
    let raw_size = (stride + 1) * h;
    let raw_buf = calloc(1, raw_size + 64);
    if raw_buf.is_null() {
        free(idat_buf);
        return false;
    }
    let mut dest_len = raw_size + 64;
    let rc = uncompress_fn(raw_buf, &mut dest_len, idat_buf, idat_off);
    free(idat_buf);
    if rc != 0 || dest_len < raw_size {
        free(raw_buf);
        return false;
    }
    let recon = calloc(1, stride * h);
    if recon.is_null() {
        free(raw_buf);
        return false;
    }
    for y in 0..h {
        let ftype = *raw_buf.add(y * (stride + 1));
        let src_row = raw_buf.add(y * (stride + 1) + 1);
        let dst_row = recon.add(y * stride);
        for x in 0..stride {
            let raw_b = *src_row.add(x);
            let a = if x >= bpp { *dst_row.add(x - bpp) as i32 } else { 0 };
            let b = if y > 0 { *recon.add((y - 1) * stride + x) as i32 } else { 0 };
            let c = if y > 0 && x >= bpp { *recon.add((y - 1) * stride + x - bpp) as i32 } else { 0 };
            let val = match ftype {
                0 => raw_b,
                1 => raw_b.wrapping_add(a as u8),
                2 => raw_b.wrapping_add(b as u8),
                3 => raw_b.wrapping_add(((a + b) / 2) as u8),
                4 => raw_b.wrapping_add(paeth_predictor(a, b, c)),
                _ => raw_b,
            };
            *dst_row.add(x) = val;
        }
    }
    free(raw_buf);
    for oy in 0..64usize {
        let sy = (oy * h) / 64;
        for ox in 0..64usize {
            let sx = (ox * w) / 64;
            let p = recon.add(sy * stride + sx * bpp);
            let (r, g, b, a) = match color_type {
                6 => (*p, *p.add(1), *p.add(2), *p.add(3)),
                2 => (*p, *p.add(1), *p.add(2), 255u8),
                4 => (*p, *p, *p, *p.add(1)),
                0 => (*p, *p, *p, 255u8),
                3 => {
                    let idx = *p as usize;
                    (palette[idx][0], palette[idx][1], palette[idx][2], palette[idx][3])
                }
                _ => (0, 0, 0, 0),
            };
            out_px[oy * 64 + ox] = ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
        }
    }
    free(recon);
    true
}

unsafe fn decode_icon_bytes_to_argb64(mut data: &[u8], out_px: &mut [u32; 4096]) -> bool {
    if data.len() < 40 {
        return false;
    }
    // Si es un archivo .ico completo (00 00 01 00 count_lo count_hi), elegir la mejor entrada
    if data.len() >= 22 && data[0] == 0 && data[1] == 0 && (data[2] == 1 || data[2] == 2) && data[3] == 0 {
        let count = u16::from_le_bytes([data[4], data[5]]) as usize;
        if count > 0 && count <= 64 && data.len() >= 6 + count * 16 {
            let mut best_off = 0usize;
            let mut best_sz = 0usize;
            let mut best_score = 0u32;
            for i in 0..count {
                let ent = &data[6 + i * 16..6 + (i + 1) * 16];
                let ew = if ent[0] == 0 { 256u32 } else { ent[0] as u32 };
                let ebpp = u16::from_le_bytes([ent[6], ent[7]]) as u32;
                let esz = u32::from_le_bytes([ent[8], ent[9], ent[10], ent[11]]) as usize;
                let eoff = u32::from_le_bytes([ent[12], ent[13], ent[14], ent[15]]) as usize;
                if esz >= 40 && eoff + esz <= data.len() {
                    let size_score = if ew == 64 { 200 } else if ew == 48 { 180 } else if ew == 128 { 170 } else if ew == 32 { 160 } else if ew == 256 { 150 } else { ew.min(100) };
                    let sc = ebpp * 10 + size_score;
                    if sc >= best_score {
                        best_score = sc;
                        best_off = eoff;
                        best_sz = esz;
                    }
                }
            }
            if best_sz >= 40 {
                data = &data[best_off..best_off + best_sz];
            }
        }
    }
    if data.len() >= 8 && &data[0..8] == b"\x89PNG\r\n\x1a\n" {
        return decode_png_to_argb64(data, out_px);
    }
    if data.len() < 40 {
        return false;
    }
    let bi_size = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if bi_size < 40 || bi_size > data.len() {
        return false;
    }
    let raw_w = i32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let raw_h = i32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    let bpp = u16::from_le_bytes([data[14], data[15]]) as usize;
    let compression = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
    let clr_used = u32::from_le_bytes([data[32], data[33], data[34], data[35]]) as usize;
    let w = raw_w.unsigned_abs() as usize;
    let abs_h = raw_h.unsigned_abs() as usize;
    let h = if abs_h == w * 2 { w } else { abs_h };
    let top_down = raw_h < 0;
    if w == 0 || h == 0 || w > 512 || h > 512 || !matches!(bpp, 1 | 4 | 8 | 24 | 32) {
        return false;
    }
    let pal_offset = bi_size + if compression == 3 && bi_size == 40 { 12 } else { 0 };
    let pal_count = if bpp <= 8 {
        if clr_used > 0 && clr_used <= (1usize << bpp) { clr_used } else { 1usize << bpp }
    } else {
        0
    };
    let xor_offset = pal_offset + pal_count * 4;
    let xor_stride = ((w * bpp + 31) / 32) * 4;
    let xor_bytes = xor_stride * h;
    if xor_offset + xor_bytes > data.len() {
        return false;
    }
    let and_offset = xor_offset + xor_bytes;
    let and_stride = ((w + 31) / 32) * 4;
    let has_and_mask = and_offset + and_stride * h <= data.len();

    let mut has_alpha_32 = false;
    if bpp == 32 {
        for y in 0..h {
            let row = &data[xor_offset + y * xor_stride..xor_offset + (y + 1) * xor_stride];
            for x in 0..w {
                if row[x * 4 + 3] != 0 {
                    has_alpha_32 = true;
                    break;
                }
            }
            if has_alpha_32 {
                break;
            }
        }
    }

    let sample_src = |sx: usize, sy: usize| -> u32 {
        let row_idx = if top_down { sy } else { h - 1 - sy };
        let xor_row = &data[xor_offset + row_idx * xor_stride..xor_offset + (row_idx + 1) * xor_stride];
        let mask_transparent = if has_and_mask {
            let and_row = &data[and_offset + row_idx * and_stride..and_offset + (row_idx + 1) * and_stride];
            (and_row[sx >> 3] & (0x80 >> (sx & 7))) != 0
        } else {
            false
        };
        match bpp {
            32 => {
                let b = xor_row[sx * 4] as u32;
                let g = xor_row[sx * 4 + 1] as u32;
                let r = xor_row[sx * 4 + 2] as u32;
                let a = if has_alpha_32 {
                    xor_row[sx * 4 + 3] as u32
                } else if mask_transparent {
                    0
                } else {
                    255
                };
                (a << 24) | (r << 16) | (g << 8) | b
            }
            24 => {
                let b = xor_row[sx * 3] as u32;
                let g = xor_row[sx * 3 + 1] as u32;
                let r = xor_row[sx * 3 + 2] as u32;
                let a = if mask_transparent { 0u32 } else { 255u32 };
                (a << 24) | (r << 16) | (g << 8) | b
            }
            8 => {
                let idx = (xor_row[sx] as usize).min(pal_count.saturating_sub(1));
                let p = &data[pal_offset + idx * 4..pal_offset + idx * 4 + 4];
                let a = if mask_transparent { 0u32 } else { 255u32 };
                (a << 24) | ((p[2] as u32) << 16) | ((p[1] as u32) << 8) | (p[0] as u32)
            }
            4 => {
                let byte = xor_row[sx >> 1];
                let idx = (if (sx & 1) == 0 { byte >> 4 } else { byte & 0x0F } as usize).min(pal_count.saturating_sub(1));
                let p = &data[pal_offset + idx * 4..pal_offset + idx * 4 + 4];
                let a = if mask_transparent { 0u32 } else { 255u32 };
                (a << 24) | ((p[2] as u32) << 16) | ((p[1] as u32) << 8) | (p[0] as u32)
            }
            1 => {
                let bit = (xor_row[sx >> 3] >> (7 - (sx & 7))) & 1;
                let idx = (bit as usize).min(pal_count.saturating_sub(1));
                let p = &data[pal_offset + idx * 4..pal_offset + idx * 4 + 4];
                let a = if mask_transparent { 0u32 } else { 255u32 };
                (a << 24) | ((p[2] as u32) << 16) | ((p[1] as u32) << 8) | (p[0] as u32)
            }
            _ => 0,
        }
    };

    for oy in 0..64usize {
        let sy = (oy * h) / 64;
        for ox in 0..64usize {
            let sx = (ox * w) / 64;
            out_px[oy * 64 + ox] = sample_src(sx.min(w - 1), sy.min(h - 1));
        }
    }
    true
}

/// Busca el ícono embebido en la sección `.rsrc` (`RT_ICON` = 3) del `.exe` principal en memoria
unsafe fn ensure_exe_default_icon() -> usize {
    let cached = EXE_DEFAULT_HICON.load(Ordering::Acquire);
    if cached != 0 {
        return cached;
    }
    if EXE_ICON_TRIED.swap(1, Ordering::AcqRel) != 0 {
        return 0;
    }
    unsafe extern "C" {
        fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void;
    }
    let mut exe_base = 0usize;
    let gmh = dlsym(ptr::null_mut(), b"GetModuleHandleW\0".as_ptr());
    if !gmh.is_null() {
        let f: cole_sys::cole_winapi_ty!(unsafe fn(*const u16) -> usize) = core::mem::transmute(gmh);
        exe_base = f(ptr::null());
    }
    if exe_base < 0x10000 {
        exe_base = 0x0000_0001_4000_0000usize;
    }
    if core::ptr::read_unaligned(exe_base as *const u16) != 0x5A4D {
        return 0;
    }
    let lfanew = core::ptr::read_unaligned((exe_base + 0x3C) as *const i32) as usize;
    let nt = exe_base + lfanew;
    if core::ptr::read_unaligned(nt as *const u32) != 0x0000_4550 {
        return 0;
    }
    let opt_magic = core::ptr::read_unaligned((nt + 24) as *const u16);
    let dd_offset = if opt_magic == 0x20B { 24 + 112 } else { 24 + 96 };
    let rsrc_rva = core::ptr::read_unaligned((nt + dd_offset + 2 * 8) as *const u32) as usize;
    let rsrc_size = core::ptr::read_unaligned((nt + dd_offset + 2 * 8 + 4) as *const u32) as usize;
    if rsrc_rva == 0 || rsrc_size < 16 {
        return 0;
    }
    let rsrc_base = exe_base + rsrc_rva;
    let num_named1 = core::ptr::read_unaligned((rsrc_base + 12) as *const u16) as usize;
    let num_id1 = core::ptr::read_unaligned((rsrc_base + 14) as *const u16) as usize;
    let total1 = (num_named1 + num_id1).min(256);

    let mut best_slice: Option<&[u8]> = None;
    let mut best_score = 0u32;

    for i1 in 0..total1 {
        let e1_off = rsrc_base + 16 + i1 * 8;
        let name_or_id1 = core::ptr::read_unaligned(e1_off as *const u32);
        let off1 = core::ptr::read_unaligned((e1_off + 4) as *const u32);
        // RT_ICON = 3
        if name_or_id1 == 3 && (off1 & 0x8000_0000) != 0 {
            let dir2 = rsrc_base + ((off1 & 0x7FFF_FFFF) as usize);
            let num_named2 = core::ptr::read_unaligned((dir2 + 12) as *const u16) as usize;
            let num_id2 = core::ptr::read_unaligned((dir2 + 14) as *const u16) as usize;
            let total2 = (num_named2 + num_id2).min(256);
            for i2 in 0..total2 {
                let e2_off = dir2 + 16 + i2 * 8;
                let off2 = core::ptr::read_unaligned((e2_off + 4) as *const u32);
                if (off2 & 0x8000_0000) != 0 {
                    let dir3 = rsrc_base + ((off2 & 0x7FFF_FFFF) as usize);
                    let num_named3 = core::ptr::read_unaligned((dir3 + 12) as *const u16) as usize;
                    let num_id3 = core::ptr::read_unaligned((dir3 + 14) as *const u16) as usize;
                    if num_named3 + num_id3 > 0 {
                        let e3_off = dir3 + 16;
                        let off3 = core::ptr::read_unaligned((e3_off + 4) as *const u32);
                        if (off3 & 0x8000_0000) == 0 {
                            let data_entry = rsrc_base + (off3 as usize);
                            let data_rva = core::ptr::read_unaligned(data_entry as *const u32) as usize;
                            let data_sz = core::ptr::read_unaligned((data_entry + 4) as *const u32) as usize;
                            if data_rva != 0 && data_sz >= 40 && data_sz <= 1024 * 1024 {
                                let slice = core::slice::from_raw_parts((exe_base + data_rva) as *const u8, data_sz);
                                let mut sc = 10u32;
                                if slice.len() >= 24 && &slice[0..8] == b"\x89PNG\r\n\x1a\n" {
                                    let pw = u32::from_be_bytes([slice[16], slice[17], slice[18], slice[19]]);
                                    sc = 320 + if pw == 64 { 190 } else if pw == 48 { 175 } else if pw == 128 { 165 } else if pw == 256 { 155 } else { 100 };
                                } else {
                                    let bi_sz = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                                    if bi_sz == 40 {
                                        let iw = i32::from_le_bytes([slice[4], slice[5], slice[6], slice[7]]).unsigned_abs();
                                        let ibpp = u16::from_le_bytes([slice[14], slice[15]]) as u32;
                                        let sz_sc = if iw == 64 { 200 } else if iw == 48 { 185 } else if iw == 32 { 170 } else if iw == 128 { 160 } else if iw == 256 { 150 } else { iw.min(100) };
                                        sc = ibpp * 10 + sz_sc;
                                    }
                                }
                                if sc >= best_score {
                                    best_score = sc;
                                    best_slice = Some(slice);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(bytes) = best_slice {
        let mut px64 = [0u32; 4096];
        if decode_icon_bytes_to_argb64(bytes, &mut px64) {
            let h = register_icon_pixels64(&px64);
            EXE_DEFAULT_HICON.store(h, Ordering::Release);
            crate::log::cole_log("[cole_ui] ", "Icono PE (.rsrc) extraido del .exe");
            return h;
        }
    }
    0
}

unsafe fn get_window_icon_slot(win_idx: usize) -> Option<&'static IconSlot> {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return None;
    }
    let w = &(*WINDOWS.get())[win_idx];
    if let Some(s) = find_icon_slot(w.hicon_big) {
        return Some(s);
    }
    if let Some(s) = find_icon_slot(w.hicon_sm) {
        return Some(s);
    }
    let ci = w.class_i;
    if ci > 0 && ci < MAX_CLASS {
        let c = &(*CLASSES.get())[ci];
        if let Some(s) = find_icon_slot(c.hicon_big) {
            return Some(s);
        }
        if let Some(s) = find_icon_slot(c.hicon_sm) {
            return Some(s);
        }
    }
    let def_h = ensure_exe_default_icon();
    find_icon_slot(def_h)
}

unsafe fn destroy_window_icon_buffers(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let b64 = WIN_ICON_BUF64[win_idx].swap(0, Ordering::AcqRel) as *mut c_void;
    if !b64.is_null() {
        wl_proxy_marshal(b64, 0);
        wl_proxy_destroy(b64);
    }
    let b32 = WIN_ICON_BUF32[win_idx].swap(0, Ordering::AcqRel) as *mut c_void;
    if !b32.is_null() {
        wl_proxy_marshal(b32, 0);
        wl_proxy_destroy(b32);
    }
}

unsafe fn sync_window_icon_to_wayland(win_idx: usize) {
    unsafe extern "C" {
        fn memfd_create(name: *const u8, flags: u32) -> i32;
        fn ftruncate(fd: i32, len: i64) -> i32;
        fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn close(fd: i32) -> i32;
    }
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let Some(icon_slot) = get_window_icon_slot(win_idx) else {
        return;
    };
    let top = (*WINDOWS.get())[win_idx].xdg_toplevel;
    let icon_mgr = XDG_ICON_MGR.load(Ordering::Acquire) as *mut c_void;
    let shm = SHM.load(Ordering::Acquire) as *mut c_void;
    if !top.is_null() && !icon_mgr.is_null() && !shm.is_null() {
        let size64 = 64 * 64 * 4usize;
        let size32 = 32 * 32 * 4usize;
        let total_size = size64 + size32;
        let fd = memfd_create(b"cole-icon\0".as_ptr(), 1);
        if fd >= 0 {
            if ftruncate(fd, total_size as i64) == 0 {
                let map = mmap(ptr::null_mut(), total_size, 3, 1, fd, 0);
                if map as isize != -1 {
                    let px64 = map as *mut u32;
                    for i in 0..4096usize {
                        let c = icon_slot.pixels[i];
                        let a = (c >> 24) & 0xFF;
                        let r = (((c >> 16) & 0xFF) * a) / 255;
                        let g = (((c >> 8) & 0xFF) * a) / 255;
                        let b = ((c & 0xFF) * a) / 255;
                        *px64.add(i) = (a << 24) | (r << 16) | (g << 8) | b;
                    }
                    let px32 = (map as *mut u8).add(size64) as *mut u32;
                    for y in 0..32usize {
                        for x in 0..32usize {
                            let c = icon_slot.pixels[(y * 2) * 64 + (x * 2)];
                            let a = (c >> 24) & 0xFF;
                            let r = (((c >> 16) & 0xFF) * a) / 255;
                            let g = (((c >> 8) & 0xFF) * a) / 255;
                            let b = ((c & 0xFF) * a) / 255;
                            *px32.add(y * 32 + x) = (a << 24) | (r << 16) | (g << 8) | b;
                        }
                    }
                    munmap(map, total_size);
                    let pool = wl_proxy_marshal_constructor(
                        shm,
                        0,
                        &raw const wl_shm_pool_interface,
                        ptr::null::<c_void>(),
                        fd,
                        total_size as i32,
                    );
                    close(fd);
                    if !pool.is_null() {
                        // format 0 = WL_SHM_FORMAT_ARGB8888
                        let buf64 = wl_proxy_marshal_constructor(
                            pool,
                            0,
                            &raw const wl_buffer_interface,
                            ptr::null::<c_void>(),
                            0i32,
                            64i32,
                            64i32,
                            256i32,
                            0u32,
                        );
                        let buf32 = wl_proxy_marshal_constructor(
                            pool,
                            0,
                            &raw const wl_buffer_interface,
                            ptr::null::<c_void>(),
                            size64 as i32,
                            32i32,
                            32i32,
                            128i32,
                            0u32,
                        );
                        wl_proxy_marshal(pool, 1);
                        wl_proxy_destroy(pool);
                        if !buf64.is_null() && !buf32.is_null() {
                            let icon_obj = wl_proxy_marshal_constructor(
                                icon_mgr,
                                1, // create_icon(new_id)
                                &raw const xdg_toplevel_icon_v1_interface,
                                ptr::null::<c_void>(),
                            );
                            if !icon_obj.is_null() {
                                wl_proxy_marshal(icon_obj, 2, buf64, 1i32); // add_buffer 64x64
                                wl_proxy_marshal(icon_obj, 2, buf32, 1i32); // add_buffer 32x32
                                wl_proxy_marshal(icon_mgr, 2, top, icon_obj); // set_icon(toplevel, icon)
                                wl_proxy_marshal(icon_obj, 0); // destroy icon_obj
                                wl_proxy_destroy(icon_obj);
                            }
                            let old64 = WIN_ICON_BUF64[win_idx].swap(buf64 as usize, Ordering::AcqRel) as *mut c_void;
                            if !old64.is_null() {
                                wl_proxy_marshal(old64, 0);
                                wl_proxy_destroy(old64);
                            }
                            let old32 = WIN_ICON_BUF32[win_idx].swap(buf32 as usize, Ordering::AcqRel) as *mut c_void;
                            if !old32.is_null() {
                                wl_proxy_marshal(old32, 0);
                                wl_proxy_destroy(old32);
                            }
                        }
                    }
                } else {
                    close(fd);
                }
            } else {
                close(fd);
            }
        }
    }
    if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 {
        redraw_csd_titlebar(win_idx);
    }
    let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
    if !d.is_null() {
        let _ = wl_display_flush(d);
    }
}

unsafe fn destroy_csd_titlebar(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let sub = WIN_CSD_SUBSURF[win_idx].swap(0, Ordering::AcqRel) as *mut c_void;
    if !sub.is_null() {
        wl_proxy_marshal(sub, 0); // wl_subsurface.destroy
        wl_proxy_destroy(sub);
    }
    let surf = WIN_CSD_SURF[win_idx].swap(0, Ordering::AcqRel) as *mut c_void;
    if !surf.is_null() {
        wl_proxy_marshal(surf, 0); // wl_surface.destroy
        wl_proxy_destroy(surf);
    }
    let buf = WIN_CSD_BUF[win_idx].swap(0, Ordering::AcqRel) as *mut c_void;
    if !buf.is_null() {
        wl_proxy_marshal(buf, 0); // wl_buffer.destroy
        wl_proxy_destroy(buf);
    }
}

unsafe fn redraw_csd_titlebar(win_idx: usize) {
    unsafe extern "C" {
        fn memfd_create(name: *const u8, flags: u32) -> i32;
        fn ftruncate(fd: i32, len: i64) -> i32;
        fn mmap(addr: *mut c_void, len: usize, prot: i32, flags: i32, fd: i32, off: i64) -> *mut c_void;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        fn close(fd: i32) -> i32;
    }
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let csd_surf = WIN_CSD_SURF[win_idx].load(Ordering::Acquire) as *mut c_void;
    let shm = SHM.load(Ordering::Acquire) as *mut c_void;
    if csd_surf.is_null() || shm.is_null() {
        return;
    }
    let w_ref = &(*WINDOWS.get())[win_idx];
    let sw = WIN_SURF_W[win_idx].load(Ordering::Acquire).max(w_ref.w).clamp(128, 8192);
    let th = CSD_TITLE_H;
    let stride = sw * 4;
    let size = (stride * th) as usize;

    let fd = memfd_create(b"cole-csd\0".as_ptr(), 1);
    if fd < 0 {
        return;
    }
    if ftruncate(fd, size as i64) != 0 {
        close(fd);
        return;
    }
    let map = mmap(ptr::null_mut(), size, 3, 1, fd, 0);
    if map as isize == -1 {
        close(fd);
        return;
    }
    let px = map as *mut u32;
    // Fondo oscuro estilo Adwaita/Breeze (#242428) con borde superior (#3A3A40) e inferior (#161618)
    for y in 0..th {
        let bg = if y == 0 {
            0xFF3A_3A40u32
        } else if y == th - 1 {
            0xFF16_1618u32
        } else {
            0xFF24_2428u32
        };
        for x in 0..sw {
            *px.add((y * sw + x) as usize) = bg;
        }
    }
    // Botones a la derecha: Minimize [sw-108..sw-72], Maximize [sw-72..sw-36], Close [sw-36..sw]
    if sw >= 140 {
        for y in 6..24 {
            for x in (sw - 30)..(sw - 10) {
                let dx = x - (sw - 20);
                let dy = y - 15;
                if dx * dx + dy * dy <= 81 {
                    *px.add((y * sw + x) as usize) = 0xFFC8_3A3Au32;
                }
            }
        }
        for d in -4i32..=4i32 {
            let x1 = (sw - 20) + d;
            let y1 = 15 + d;
            let y2 = 15 - d;
            *px.add((y1 * sw + x1) as usize) = 0xFFFF_FFFFu32;
            *px.add((y2 * sw + x1) as usize) = 0xFFFF_FFFFu32;
        }
        for x in (sw - 61)..=(sw - 51) {
            *px.add((10 * sw + x) as usize) = 0xFFD8_D8E0u32;
            *px.add((11 * sw + x) as usize) = 0xFFD8_D8E0u32;
            *px.add((20 * sw + x) as usize) = 0xFFD8_D8E0u32;
        }
        for y in 10..=20 {
            *px.add((y * sw + (sw - 61)) as usize) = 0xFFD8_D8E0u32;
            *px.add((y * sw + (sw - 51)) as usize) = 0xFFD8_D8E0u32;
        }
        for x in (sw - 97)..=(sw - 87) {
            *px.add((18 * sw + x) as usize) = 0xFFD8_D8E0u32;
            *px.add((19 * sw + x) as usize) = 0xFFD8_D8E0u32;
        }
    }
    // Dibujar ícono de la ventana (20x20) en x=8..28, y=5..25 si existe
    let mut text_start_x = 12i32;
    if let Some(icon_slot) = get_window_icon_slot(win_idx) {
        if sw >= 160 {
            for iy in 0..20i32 {
                let sy = ((iy as usize) * 64) / 20;
                let dst_y = 5 + iy;
                for ix in 0..20i32 {
                    let sx = ((ix as usize) * 64) / 20;
                    let dst_x = 8 + ix;
                    let src_c = icon_slot.pixels[sy * 64 + sx];
                    let a = (src_c >> 24) & 0xFF;
                    if a > 0 {
                        let sr = (src_c >> 16) & 0xFF;
                        let sg = (src_c >> 8) & 0xFF;
                        let sb = src_c & 0xFF;
                        let bg_c = *px.add((dst_y * sw + dst_x) as usize);
                        let br = (bg_c >> 16) & 0xFF;
                        let bg = (bg_c >> 8) & 0xFF;
                        let bb = bg_c & 0xFF;
                        let out_r = (sr * a + br * (255 - a)) / 255;
                        let out_g = (sg * a + bg * (255 - a)) / 255;
                        let out_b = (sb * a + bb * (255 - a)) / 255;
                        *px.add((dst_y * sw + dst_x) as usize) = 0xFF00_0000 | (out_r << 16) | (out_g << 8) | out_b;
                    }
                }
            }
            text_start_x = 34;
        }
    }
    // Dibujar texto del título usando FONT8X16
    let mut title_ascii = [0u8; 128];
    let mut tlen = 0usize;
    while tlen < 120 && w_ref.title[tlen] != 0 {
        let ch = w_ref.title[tlen];
        title_ascii[tlen] = if ch >= 32 && ch < 127 { ch as u8 } else { b'?' };
        tlen += 1;
    }
    if tlen == 0 {
        let app = app_id_cstr();
        while tlen < 95 && app[tlen] != 0 {
            title_ascii[tlen] = app[tlen];
            tlen += 1;
        }
    }
    let max_x = (sw - 116).max(text_start_x + 8);
    let mut cx = text_start_x;
    for k in 0..tlen {
        if cx + 8 >= max_x {
            break;
        }
        let ch = title_ascii[k];
        if ch >= 32 && ch <= 126 {
            let glyph = &crate::font::FONT8X16[(ch - 32) as usize];
            for row in 0..16i32 {
                let bits = glyph[row as usize];
                let py = 7 + row;
                if py >= 0 && py < th {
                    for col in 0..8i32 {
                        if (bits & (0x80 >> col)) != 0 {
                            *px.add((py * sw + (cx + col)) as usize) = 0xFFF0_F0F5u32;
                        }
                    }
                }
            }
        }
        cx += 8;
    }
    munmap(map, size);

    let pool = wl_proxy_marshal_constructor(
        shm,
        0,
        &raw const wl_shm_pool_interface,
        ptr::null::<c_void>(),
        fd,
        size as i32,
    );
    close(fd);
    if pool.is_null() {
        return;
    }
    let buf = wl_proxy_marshal_constructor(
        pool,
        0,
        &raw const wl_buffer_interface,
        ptr::null::<c_void>(),
        0i32,
        sw,
        th,
        stride,
        1u32,
    );
    wl_proxy_marshal(pool, 1);
    wl_proxy_destroy(pool);
    if buf.is_null() {
        return;
    }
    wl_proxy_marshal(csd_surf, 1, buf, 0i32, 0i32); // attach
    wl_proxy_marshal(csd_surf, 2, 0i32, 0i32, sw, th); // damage
    wl_proxy_marshal(csd_surf, 6); // commit
    let old = WIN_CSD_BUF[win_idx].swap(buf as usize, Ordering::AcqRel);
    if old != 0 {
        wl_proxy_marshal(old as *mut c_void, 0);
        wl_proxy_destroy(old as *mut c_void);
    }
}

unsafe fn ensure_csd_titlebar(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    if dialog::DIALOG_IDX.load(Ordering::Acquire) == win_idx {
        return;
    }
    if WIN_SSD_MODE[win_idx].load(Ordering::Acquire) == 2 {
        return;
    }
    let w_ref = &(*WINDOWS.get())[win_idx];
    if w_ref.fullscreen || w_ref.wl_surface.is_null() {
        return;
    }
    // Solo para ventanas con barra de título o estilo normal (no popups puros sin WS_CAPTION)
    if (w_ref.style & 0x8000_0000) != 0 && (w_ref.style & 0x00C0_0000) == 0 {
        return;
    }
    if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) == 0 {
        let comp = COMPOSITOR.load(Ordering::Acquire) as *mut c_void;
        let subcomp = SUBCOMPOSITOR.load(Ordering::Acquire) as *mut c_void;
        if comp.is_null() || subcomp.is_null() {
            return;
        }
        let csd_surf = wl_proxy_marshal_constructor(
            comp,
            0,
            &raw const wl_surface_interface,
            ptr::null::<c_void>(),
        );
        if csd_surf.is_null() {
            return;
        }
        let subsurf = wl_proxy_marshal_constructor(
            subcomp,
            1, // get_subsurface(id, surface, parent)
            &raw const wl_subsurface_interface,
            ptr::null::<c_void>(),
            csd_surf,
            w_ref.wl_surface,
        );
        if subsurf.is_null() {
            wl_proxy_marshal(csd_surf, 0);
            wl_proxy_destroy(csd_surf);
            return;
        }
        // wl_subsurface opcode 5 = set_desync, opcode 1 = set_position(0, -CSD_TITLE_H)
        wl_proxy_marshal(subsurf, 5);
        wl_proxy_marshal(subsurf, 1, 0i32, -CSD_TITLE_H);
        WIN_CSD_SURF[win_idx].store(csd_surf as usize, Ordering::Release);
        WIN_CSD_SUBSURF[win_idx].store(subsurf as usize, Ordering::Release);
    }
    redraw_csd_titlebar(win_idx);
}

unsafe fn sync_window_title_to_wayland(win_idx: usize) {
    if win_idx == 0 || win_idx >= MAX_HWND {
        return;
    }
    let w = &(*WINDOWS.get())[win_idx];
    if !w.xdg_toplevel.is_null() {
        let mut utf8_title = [0u8; 256];
        let mut k = utf16_slice_to_utf8_cstr(&w.title, &mut utf8_title);
        if k == 0 {
            let app_fallback = app_id_cstr();
            while k + 1 < utf8_title.len() && k < app_fallback.len() && app_fallback[k] != 0 {
                utf8_title[k] = app_fallback[k];
                k += 1;
            }
            utf8_title[k] = 0;
        }
        wl_proxy_marshal(w.xdg_toplevel, 2, utf8_title.as_ptr());
        if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 {
            redraw_csd_titlebar(win_idx);
        }
        let d = DISPLAY.load(Ordering::Acquire) as *mut WlDisplay;
        if !d.is_null() {
            let _ = wl_display_flush(d);
        }
    }
}

unsafe extern "C" fn xdg_surface_handle_configure(
    data: *mut c_void,
    xdg_surface: *mut c_void,
    serial: u32,
) {
    let win_idx = data as usize;
    if win_idx > 0 && win_idx < MAX_HWND {
        let w_ref = &(*WINDOWS.get())[win_idx];
        let mut sw = WIN_SURF_W[win_idx].load(Ordering::Acquire);
        let mut sh = WIN_SURF_H[win_idx].load(Ordering::Acquire);
        if sw <= 0 {
            sw = w_ref.w.max(640);
            WIN_SURF_W[win_idx].store(sw, Ordering::Release);
        }
        if sh <= 0 {
            sh = w_ref.h.max(360);
            WIN_SURF_H[win_idx].store(sh, Ordering::Release);
        }
        if sw > 0 && sh > 0 {
            let is_dialog = dialog::DIALOG_IDX.load(Ordering::Acquire) == win_idx;
            if !is_dialog {
                let vp = WIN_VIEWPORT[win_idx].load(Ordering::Acquire) as *mut c_void;
                if !vp.is_null() {
                    // wp_viewport opcode 2 = set_destination(width, height)
                    wl_proxy_marshal(vp, 2, sw, sh);
                }
            }
            let has_csd = WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 && !w_ref.fullscreen;
            if has_csd {
                wl_proxy_marshal(xdg_surface, 3, 0i32, -CSD_TITLE_H, sw, sh + CSD_TITLE_H);
            } else {
                wl_proxy_marshal(xdg_surface, 3, 0i32, 0i32, sw, sh);
            }
        }
    }
    // opcode 4 = ack_configure(serial)
    wl_proxy_marshal(xdg_surface, 4, serial);
    if win_idx > 0 && win_idx < MAX_HWND {
        let surf = (*WINDOWS.get())[win_idx].wl_surface;
        if !surf.is_null() {
            if dialog::DIALOG_IDX.load(Ordering::Acquire) == win_idx && SHM.load(Ordering::Acquire) != 0 {
                dialog::redraw(win_idx);
            } else if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 {
                redraw_csd_titlebar(win_idx);
            }
        }
    }
}

static XDG_SURFACE_LISTENER: ListenerTable<1> = ListenerTable([xdg_surface_handle_configure as *const c_void]);

unsafe extern "C" fn xdg_toplevel_handle_configure(
    data: *mut c_void,
    _toplevel: *mut c_void,
    width: i32,
    height: i32,
    _states: *mut c_void,
) {
    let win_idx = data as usize;
    if win_idx > 0 && win_idx < MAX_HWND {
        let is_dialog = dialog::DIALOG_IDX.load(Ordering::Acquire) == win_idx;
        let w = &mut (*WINDOWS.get())[win_idx];
        let eff_w = if width > 0 { width } else { w.w.max(640) };
        let eff_h = if height > 0 { height } else { w.h.max(360) };
        WIN_SURF_W[win_idx].store(eff_w, Ordering::Release);
        WIN_SURF_H[win_idx].store(eff_h, Ordering::Release);
        if is_dialog {
            if width > 0 && height > 0 {
                w.w = width.min(2048);
                w.h = height.min(2048);
            }
        } else {
            let vp = WIN_VIEWPORT[win_idx].load(Ordering::Acquire) as *mut c_void;
            if !vp.is_null() {
                // wp_viewport opcode 2 = set_destination(width, height)
                wl_proxy_marshal(vp, 2, eff_w, eff_h);
            }
            if WIN_CSD_SURF[win_idx].load(Ordering::Acquire) != 0 {
                redraw_csd_titlebar(win_idx);
            }
            let mut lb = [0u8; 128];
            let mut lp = 0usize;
            lp = fmt_u64_to(&mut lb, lp, b"[cole_ui][xdg] configure width=", eff_w as u64);
            lp = fmt_u64_to(&mut lb, lp, b" height=", eff_h as u64);
            lb[lp] = b'\n';
            lp += 1;
            emit_raw_stderr(&lb[..lp]);
        }
    }
}

unsafe extern "C" fn xdg_toplevel_handle_close(data: *mut c_void, _toplevel: *mut c_void) {
    let win_idx = data as usize;
    if win_idx > 0 && win_idx < MAX_HWND {
        post_msg(Msg {
            hwnd: hwnd_of(win_idx),
            message: WM_CLOSE,
            wparam: 0,
            lparam: 0,
            time: now_ms() as u32,
            pt_x: 0,
            pt_y: 0,
        });
    }
}

static XDG_TOPLEVEL_LISTENER: ListenerTable<2> = ListenerTable([
    xdg_toplevel_handle_configure as *const c_void,
    xdg_toplevel_handle_close as *const c_void,
]);

/// Mapea keycode `evdev` de Linux a `(VK_*, set1_scancode, is_extended)`
fn evdev_to_vk_and_scancode(key: u32) -> (i32, u16, bool) {
    let (vk, sc, ext): (i32, u16, bool) = match key {
        1 => (0x1B, 0x01, false),  // KEY_ESC -> VK_ESCAPE
        2..=10 => ((0x31 + (key - 2)) as i32, key as u16, false), // '1'..'9'
        11 => (0x30, 0x0B, false), // '0'
        12 => (0xBD, 0x0C, false), // KEY_MINUS -> VK_OEM_MINUS
        13 => (0xBB, 0x0D, false), // KEY_EQUAL -> VK_OEM_PLUS
        14 => (0x08, 0x0E, false), // KEY_BACKSPACE -> VK_BACK
        15 => (0x09, 0x0F, false), // KEY_TAB -> VK_TAB
        16 => (b'Q' as i32, 0x10, false),
        17 => (b'W' as i32, 0x11, false),
        18 => (b'E' as i32, 0x12, false),
        19 => (b'R' as i32, 0x13, false),
        20 => (b'T' as i32, 0x14, false),
        21 => (b'Y' as i32, 0x15, false),
        22 => (b'U' as i32, 0x16, false),
        23 => (b'I' as i32, 0x17, false),
        24 => (b'O' as i32, 0x18, false),
        25 => (b'P' as i32, 0x19, false),
        26 => (0xDB, 0x1A, false), // KEY_LEFTBRACE '[' -> VK_OEM_4
        27 => (0xDD, 0x1B, false), // KEY_RIGHTBRACE ']' -> VK_OEM_6
        28 => (0x0D, 0x1C, false), // KEY_ENTER -> VK_RETURN
        29 => (0xA2, 0x1D, false), // KEY_LEFTCTRL -> VK_LCONTROL
        30 => (b'A' as i32, 0x1E, false),
        31 => (b'S' as i32, 0x1F, false),
        32 => (b'D' as i32, 0x20, false),
        33 => (b'F' as i32, 0x21, false),
        34 => (b'G' as i32, 0x22, false),
        35 => (b'H' as i32, 0x23, false),
        36 => (b'J' as i32, 0x24, false),
        37 => (b'K' as i32, 0x25, false),
        38 => (b'L' as i32, 0x26, false),
        39 => (0xBA, 0x27, false), // KEY_SEMICOLON ';' -> VK_OEM_1
        40 => (0xDE, 0x28, false), // KEY_APOSTROPHE ''' -> VK_OEM_7
        41 => (0xC0, 0x29, false), // KEY_GRAVE '`' -> VK_OEM_3
        42 => (0xA0, 0x2A, false), // KEY_LEFTSHIFT -> VK_LSHIFT
        43 => (0xDC, 0x2B, false), // KEY_BACKSLASH '\' -> VK_OEM_5
        44 => (b'Z' as i32, 0x2C, false),
        45 => (b'X' as i32, 0x2D, false),
        46 => (b'C' as i32, 0x2E, false),
        47 => (b'V' as i32, 0x2F, false),
        48 => (b'B' as i32, 0x30, false),
        49 => (b'N' as i32, 0x31, false),
        50 => (b'M' as i32, 0x32, false),
        51 => (0xBC, 0x33, false), // KEY_COMMA ',' -> VK_OEM_COMMA
        52 => (0xBE, 0x34, false), // KEY_DOT '.' -> VK_OEM_PERIOD
        53 => (0xBF, 0x35, false), // KEY_SLASH '/' -> VK_OEM_2
        54 => (0xA1, 0x36, false), // KEY_RIGHTSHIFT -> VK_RSHIFT
        55 => (0x6A, 0x37, false), // KEY_KPASTERISK -> VK_MULTIPLY
        56 => (0xA4, 0x38, false), // KEY_LEFTALT -> VK_LMENU
        57 => (0x20, 0x39, false), // KEY_SPACE -> VK_SPACE
        58 => (0x14, 0x3A, false), // KEY_CAPSLOCK -> VK_CAPITAL
        59..=68 => ((0x70 + (key - 59)) as i32, key as u16, false), // VK_F1..VK_F10
        69 => (0x90, 0x45, true),  // KEY_NUMLOCK -> VK_NUMLOCK
        70 => (0x91, 0x46, false), // KEY_SCROLLLOCK -> VK_SCROLL
        71 => (0x67, 0x47, false), // KEY_KP7 -> VK_NUMPAD7
        72 => (0x68, 0x48, false), // KEY_KP8 -> VK_NUMPAD8
        73 => (0x69, 0x49, false), // KEY_KP9 -> VK_NUMPAD9
        74 => (0x6D, 0x4A, false), // KEY_KPMINUS -> VK_SUBTRACT
        75 => (0x64, 0x4B, false), // KEY_KP4 -> VK_NUMPAD4
        76 => (0x65, 0x4C, false), // KEY_KP5 -> VK_NUMPAD5
        77 => (0x66, 0x4D, false), // KEY_KP6 -> VK_NUMPAD6
        78 => (0x6B, 0x4E, false), // KEY_KPPLUS -> VK_ADD
        79 => (0x61, 0x4F, false), // KEY_KP1 -> VK_NUMPAD1
        80 => (0x62, 0x50, false), // KEY_KP2 -> VK_NUMPAD2
        81 => (0x63, 0x51, false), // KEY_KP3 -> VK_NUMPAD3
        82 => (0x60, 0x52, false), // KEY_KP0 -> VK_NUMPAD0
        83 => (0x6E, 0x53, false), // KEY_KPDOT -> VK_DECIMAL
        87 => (0x7A, 0x57, false), // VK_F11
        88 => (0x7B, 0x58, false), // VK_F12
        96 => (0x0D, 0x1C, true),  // KEY_KPENTER -> VK_RETURN (extended)
        97 => (0xA3, 0x1D, true),  // KEY_RIGHTCTRL -> VK_RCONTROL (extended)
        98 => (0x6F, 0x35, true),  // KEY_KPSLASH -> VK_DIVIDE (extended)
        99 => (0x2C, 0x37, true),  // KEY_SYSRQ -> VK_SNAPSHOT
        100 => (0xA5, 0x38, true), // KEY_RIGHTALT -> VK_RMENU (extended)
        102 => (0x24, 0x47, true), // KEY_HOME -> VK_HOME (extended)
        103 => (0x26, 0x48, true), // KEY_UP -> VK_UP (extended)
        104 => (0x21, 0x49, true), // KEY_PAGEUP -> VK_PRIOR (extended)
        105 => (0x25, 0x4B, true), // KEY_LEFT -> VK_LEFT (extended)
        106 => (0x27, 0x4D, true), // KEY_RIGHT -> VK_RIGHT (extended)
        107 => (0x23, 0x4F, true), // KEY_END -> VK_END (extended)
        108 => (0x28, 0x50, true), // KEY_DOWN -> VK_DOWN (extended)
        109 => (0x22, 0x51, true), // KEY_PAGEDOWN -> VK_NEXT (extended)
        110 => (0x2D, 0x52, true), // KEY_INSERT -> VK_INSERT (extended)
        111 => (0x2E, 0x53, true), // KEY_DELETE -> VK_DELETE (extended)
        119 => (0x13, 0x45, false),// KEY_PAUSE -> VK_PAUSE
        125 => (0x5B, 0x5B, true), // KEY_LEFTMETA -> VK_LWIN
        126 => (0x5C, 0x5C, true), // KEY_RIGHTMETA -> VK_RWIN
        _ => (0, 0, false),
    };
    (vk, sc, ext)
}

fn vk_to_scancode(vk: u32) -> (u16, bool) {
    match vk {
        0x1B => (0x01, false),
        0x31..=0x39 => ((0x02 + (vk - 0x31)) as u16, false),
        0x30 => (0x0B, false),
        0xBD => (0x0C, false),
        0xBB => (0x0D, false),
        0x08 => (0x0E, false),
        0x09 => (0x0F, false),
        0x51 => (0x10, false), // Q
        0x57 => (0x11, false), // W
        0x45 => (0x12, false), // E
        0x52 => (0x13, false), // R
        0x54 => (0x14, false), // T
        0x59 => (0x15, false), // Y
        0x55 => (0x16, false), // U
        0x49 => (0x17, false), // I
        0x4F => (0x18, false), // O
        0x50 => (0x19, false), // P
        0xDB => (0x1A, false),
        0xDD => (0x1B, false),
        0x0D => (0x1C, false),
        0x11 | 0xA2 => (0x1D, false),
        0xA3 => (0x1D, true),
        0x41 => (0x1E, false), // A
        0x53 => (0x1F, false), // S
        0x44 => (0x20, false), // D
        0x46 => (0x21, false), // F
        0x47 => (0x22, false), // G
        0x48 => (0x23, false), // H
        0x4A => (0x24, false), // J
        0x4B => (0x25, false), // K
        0x4C => (0x26, false), // L
        0xBA => (0x27, false),
        0xDE => (0x28, false),
        0xC0 => (0x29, false),
        0x10 | 0xA0 => (0x2A, false),
        0xDC => (0x2B, false),
        0x5A => (0x2C, false), // Z
        0x58 => (0x2D, false), // X
        0x43 => (0x2E, false), // C
        0x56 => (0x2F, false), // V
        0x42 => (0x30, false), // B
        0x4E => (0x31, false), // N
        0x4D => (0x32, false), // M
        0xBC => (0x33, false),
        0xBE => (0x34, false),
        0xBF => (0x35, false),
        0xA1 => (0x36, false),
        0x6A => (0x37, false),
        0x12 | 0xA4 => (0x38, false),
        0xA5 => (0x38, true),
        0x20 => (0x39, false),
        0x14 => (0x3A, false),
        0x70..=0x79 => ((0x3B + (vk - 0x70)) as u16, false),
        0x7A => (0x57, false),
        0x7B => (0x58, false),
        0x24 => (0x47, true), // VK_HOME
        0x26 => (0x48, true), // VK_UP
        0x21 => (0x49, true), // VK_PRIOR
        0x25 => (0x4B, true), // VK_LEFT
        0x27 => (0x4D, true), // VK_RIGHT
        0x23 => (0x4F, true), // VK_END
        0x28 => (0x50, true), // VK_DOWN
        0x22 => (0x51, true), // VK_NEXT
        0x2D => (0x52, true), // VK_INSERT
        0x2E => (0x53, true), // VK_DELETE
        0x60 => (0x52, false),
        0x61 => (0x4F, false),
        0x62 => (0x50, false),
        0x63 => (0x51, false),
        0x64 => (0x4B, false),
        0x65 => (0x4C, false),
        0x66 => (0x4D, false),
        0x67 => (0x47, false),
        0x68 => (0x48, false),
        0x69 => (0x49, false),
        0x6B => (0x4E, false),
        0x6D => (0x4A, false),
        0x6E => (0x53, false),
        0x6F => (0x35, true),
        0x5B => (0x5B, true),
        0x5C => (0x5C, true),
        _ => (0, false),
    }
}

fn scancode_to_vk(sc_raw: u32, distinguish_lr: bool) -> u32 {
    let ext = (sc_raw & 0xE000) == 0xE000 || (sc_raw & 0x0100) != 0;
    let sc = sc_raw & 0xFF;
    match sc {
        0x01 => 0x1B,
        0x02..=0x0A => 0x31 + (sc - 0x02),
        0x0B => 0x30,
        0x0C => 0xBD,
        0x0D => 0xBB,
        0x0E => 0x08,
        0x0F => 0x09,
        0x10 => b'Q' as u32,
        0x11 => b'W' as u32,
        0x12 => b'E' as u32,
        0x13 => b'R' as u32,
        0x14 => b'T' as u32,
        0x15 => b'Y' as u32,
        0x16 => b'U' as u32,
        0x17 => b'I' as u32,
        0x18 => b'O' as u32,
        0x19 => b'P' as u32,
        0x1A => 0xDB,
        0x1B => 0xDD,
        0x1C => 0x0D,
        0x1D => if distinguish_lr { if ext { 0xA3 } else { 0xA2 } } else { 0x11 },
        0x1E => b'A' as u32,
        0x1F => b'S' as u32,
        0x20 => b'D' as u32,
        0x21 => b'F' as u32,
        0x22 => b'G' as u32,
        0x23 => b'H' as u32,
        0x24 => b'J' as u32,
        0x25 => b'K' as u32,
        0x26 => b'L' as u32,
        0x27 => 0xBA,
        0x28 => 0xDE,
        0x29 => 0xC0,
        0x2A => if distinguish_lr { 0xA0 } else { 0x10 },
        0x2B => 0xDC,
        0x2C => b'Z' as u32,
        0x2D => b'X' as u32,
        0x2E => b'C' as u32,
        0x2F => b'V' as u32,
        0x30 => b'B' as u32,
        0x31 => b'N' as u32,
        0x32 => b'M' as u32,
        0x33 => 0xBC,
        0x34 => 0xBE,
        0x35 => if ext { 0x6F } else { 0xBF },
        0x36 => if distinguish_lr { 0xA1 } else { 0x10 },
        0x37 => 0x6A,
        0x38 => if distinguish_lr { if ext { 0xA5 } else { 0xA4 } } else { 0x12 },
        0x39 => 0x20,
        0x3A => 0x14,
        0x3B..=0x44 => 0x70 + (sc - 0x3B),
        0x47 => 0x24, // VK_HOME
        0x48 => 0x26, // VK_UP
        0x49 => 0x21, // VK_PRIOR
        0x4A => 0x6D,
        0x4B => 0x25, // VK_LEFT
        0x4C => 0x65,
        0x4D => 0x27, // VK_RIGHT
        0x4E => 0x6B,
        0x4F => 0x23, // VK_END
        0x50 => 0x28, // VK_DOWN
        0x51 => 0x22, // VK_NEXT
        0x52 => 0x2D, // VK_INSERT
        0x53 => 0x2E, // VK_DELETE
        0x57 => 0x7A,
        0x58 => 0x7B,
        0x5B => 0x5B,
        0x5C => 0x5C,
        _ => 0,
    }
}

unsafe fn current_mouse_buttons_mask() -> u8 {
    let kd = &*KEY_DOWN.get();
    let mut b = 0u8;
    if (kd[VK_LBUTTON as usize] & 0x80) != 0 {
        b |= 1;
    }
    if (kd[VK_RBUTTON as usize] & 0x80) != 0 {
        b |= 2;
    }
    if (kd[VK_MBUTTON as usize] & 0x80) != 0 {
        b |= 4;
    }
    b
}

unsafe fn current_mk_flags() -> usize {
    let kd = &*KEY_DOWN.get();
    let mut f = 0usize;
    if (kd[VK_LBUTTON as usize] & 0x80) != 0 {
        f |= 0x0001; // MK_LBUTTON
    }
    if (kd[VK_RBUTTON as usize] & 0x80) != 0 {
        f |= 0x0002; // MK_RBUTTON
    }
    if (kd[VK_SHIFT as usize] & 0x80) != 0 {
        f |= 0x0004; // MK_SHIFT
    }
    if (kd[VK_CONTROL as usize] & 0x80) != 0 {
        f |= 0x0008; // MK_CONTROL
    }
    if (kd[VK_MBUTTON as usize] & 0x80) != 0 {
        f |= 0x0010; // MK_MBUTTON
    }
    f
}

// ---------------------------------------------------------------------------
