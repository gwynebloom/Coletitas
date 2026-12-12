
/// Consulta si `addr` pertenece a una imagen PE32+ mapeada y rellena `ColeMemoryBasicInformation`
/// con los permisos reales de la sección PE (`.text` = RX, `.rdata` = R, `.data`/`.bss` = RW)
/// y `Type = MEM_IMAGE`. Esto permite que Boehm GC (`GC_register_data_segments`) registre
/// únicamente las secciones de datos escribibles reales de cada DLL/EXE sin desbordar `MAX_ROOT_SETS`.
pub unsafe fn query_pe_module_mbi(addr: usize, mbi: &mut ColeMemoryBasicInformation) -> bool {
    unsafe {
        let used = (*LDR_POOL_USED.get()).min(MAX_LOADED_MODULES);
        for m_idx in 0..used {
            let entry = &(*LDR_ENTRIES_POOL.get())[m_idx];
            let base = entry.DllBase as usize;
            let size = ((entry.SizeOfImage as usize) + 0xFFF) & !0xFFF;
            if base == 0
                || size == 0
                || base == VIRTUAL_COLESYS_BASE
                || base == VIRTUAL_COLEUI_BASE
                || base == VIRTUAL_COLEGL_BASE
            {
                continue;
            }
            if addr < base || addr >= base + size {
                continue;
            }
            let page = addr & !0xFFF;
            let rva = page - base;
            let b = base as *const u8;
            if !is_valid_user_ptr(base) || core::ptr::read_unaligned(b as *const u16) != DOS_MAGIC {
                continue;
            }
            let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
            if e_lfanew < 0x40 || e_lfanew + 0x108 > size {
                continue;
            }
            let num_sections = (core::ptr::read_unaligned(b.add(e_lfanew + 6) as *const u16) as usize).min(96);
            let opt_hdr_sz = core::ptr::read_unaligned(b.add(e_lfanew + 20) as *const u16) as usize;
            let sec_base = b.add(e_lfanew + 24 + opt_hdr_sz);

            let first_va = if num_sections > 0 {
                let va0 = core::ptr::read_unaligned(sec_base.add(12) as *const u32) as usize;
                (va0 & !0xFFF).max(0x1000).min(size)
            } else {
                size
            };

            if rva < first_va {
                *mbi = ColeMemoryBasicInformation {
                    BaseAddress: page as ColePtr,
                    AllocationBase: base as ColePtr,
                    AllocationProtect: PAGE_EXECUTE_WRITECOPY,
                    PartitionId: 0,
                    _pad0: 0,
                    RegionSize: (base + first_va) - page,
                    State: MEM_COMMIT,
                    Protect: PAGE_READONLY,
                    Type: MEM_IMAGE,
                    _pad1: 0,
                };
                return true;
            }

            for i in 0..num_sections {
                let s = sec_base.add(i * 40);
                let va = (core::ptr::read_unaligned(s.add(12) as *const u32) as usize) & !0xFFF;
                let next_va = if i + 1 < num_sections {
                    let sn = sec_base.add((i + 1) * 40);
                    ((core::ptr::read_unaligned(sn.add(12) as *const u32) as usize) & !0xFFF)
                        .max(va + 0x1000)
                        .min(size)
                } else {
                    size
                };
                if rva >= va && rva < next_va {
                    let chars = core::ptr::read_unaligned(s.add(36) as *const u32);
                    let writable = (chars & 0x8000_0000) != 0;
                    let executable = (chars & 0x2000_0000) != 0;
                    let prot = match (writable, executable) {
                        (true, true) => PAGE_EXECUTE_READWRITE,
                        (true, false) => PAGE_READWRITE,
                        (false, true) => PAGE_EXECUTE_READ,
                        (false, false) => PAGE_READONLY,
                    };
                    *mbi = ColeMemoryBasicInformation {
                        BaseAddress: page as ColePtr,
                        AllocationBase: base as ColePtr,
                        AllocationProtect: PAGE_EXECUTE_WRITECOPY,
                        PartitionId: 0,
                        _pad0: 0,
                        RegionSize: (base + next_va) - page,
                        State: MEM_COMMIT,
                        Protect: prot,
                        Type: MEM_IMAGE,
                        _pad1: 0,
                    };
                    return true;
                }
            }

            *mbi = ColeMemoryBasicInformation {
                BaseAddress: page as ColePtr,
                AllocationBase: base as ColePtr,
                AllocationProtect: PAGE_EXECUTE_WRITECOPY,
                PartitionId: 0,
                _pad0: 0,
                RegionSize: (base + size) - page,
                State: MEM_COMMIT,
                Protect: PAGE_READONLY,
                Type: MEM_IMAGE,
                _pad1: 0,
            };
            return true;
        }
        false
    }
}

// ============================================================================
// PE Resource Directory (.rsrc) Lookup & Enumeration
// ============================================================================

#[repr(C)]
struct ImageResourceDirectory {
    characteristics: u32,
    time_date_stamp: u32,
    major_version: u16,
    minor_version: u16,
    number_of_named_entries: u16,
    number_of_id_entries: u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct ImageResourceDirectoryEntry {
    name_or_id: u32,
    offset_to_data_or_directory: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct ImageResourceDataEntry {
    offset_to_data: u32,
    size: u32,
    code_page: u32,
    reserved: u32,
}

unsafe fn get_module_rsrc_dir(hmodule: usize) -> (*mut u8, u32, u32) {
    let base = if hmodule == 0 {
        let count = *LDR_POOL_USED.get();
        if count > 0 { (*LDR_ENTRIES_POOL.get())[0].DllBase as *mut u8 } else { core::ptr::null_mut() }
    } else {
        hmodule as *mut u8
    };
    if base.is_null() || !is_valid_user_ptr(base as usize) {
        return (core::ptr::null_mut(), 0, 0);
    }
    if core::ptr::read_unaligned(base as *const u16) != 0x5A4D {
        return (core::ptr::null_mut(), 0, 0);
    }
    let lfanew = core::ptr::read_unaligned((base as usize + 0x3C) as *const i32) as usize;
    let nt = base as usize + lfanew;
    if core::ptr::read_unaligned(nt as *const u32) != 0x00004550 {
        return (core::ptr::null_mut(), 0, 0);
    }
    let opt_magic = core::ptr::read_unaligned((nt + 24) as *const u16);
    let dd_offset = if opt_magic == 0x20B { 24 + 112 } else { 24 + 96 };
    let rsrc_rva = core::ptr::read_unaligned((nt + dd_offset + 2 * 8) as *const u32);
    let rsrc_size = core::ptr::read_unaligned((nt + dd_offset + 2 * 8 + 4) as *const u32);
    if rsrc_rva == 0 || rsrc_size == 0 {
        return (core::ptr::null_mut(), 0, 0);
    }
    (base, rsrc_rva, rsrc_size)
}

enum ResId<'a> {
    Int(u16),
    StrW(&'a [u16]),
    StrA(&'a [u8]),
}

unsafe fn parse_res_id_w<'a>(lp: *const u16) -> ResId<'a> {
    let v = lp as usize;
    if v == 0 || (v >> 16) == 0 {
        return ResId::Int((v & 0xFFFF) as u16);
    }
    if *lp == b'#' as u16 {
        let mut num: u32 = 0;
        let mut i = 1usize;
        while *lp.add(i) >= b'0' as u16 && *lp.add(i) <= b'9' as u16 {
            num = num.wrapping_mul(10).wrapping_add((*lp.add(i) - b'0' as u16) as u32);
            i += 1;
        }
        return ResId::Int((num & 0xFFFF) as u16);
    }
    let mut len = 0usize;
    while len < 260 && *lp.add(len) != 0 {
        len += 1;
    }
    ResId::StrW(core::slice::from_raw_parts(lp, len))
}

unsafe fn parse_res_id_a<'a>(lp: *const u8) -> ResId<'a> {
    let v = lp as usize;
    if v == 0 || (v >> 16) == 0 {
        return ResId::Int((v & 0xFFFF) as u16);
    }
    if *lp == b'#' {
        let mut num: u32 = 0;
        let mut i = 1usize;
        while *lp.add(i) >= b'0' && *lp.add(i) <= b'9' {
            num = num.wrapping_mul(10).wrapping_add((*lp.add(i) - b'0') as u32);
            i += 1;
        }
        return ResId::Int((num & 0xFFFF) as u16);
    }
    let mut len = 0usize;
    while len < 260 && *lp.add(len) != 0 {
        len += 1;
    }
    ResId::StrA(core::slice::from_raw_parts(lp, len))
}

unsafe fn match_res_entry(rsrc_base: usize, entry: &ImageResourceDirectoryEntry, id: &ResId) -> bool {
    let is_named = (entry.name_or_id & 0x8000_0000) != 0;
    match id {
        ResId::Int(target_id) => {
            if is_named { return false; }
            (entry.name_or_id & 0xFFFF) as u16 == *target_id
        }
        ResId::StrW(s) => {
            if !is_named { return false; }
            let name_off = (entry.name_or_id & 0x7FFF_FFFF) as usize;
            let len = core::ptr::read_unaligned((rsrc_base + name_off) as *const u16) as usize;
            if len != s.len() { return false; }
            let chars = core::slice::from_raw_parts((rsrc_base + name_off + 2) as *const u16, len);
            for i in 0..len {
                let mut a = chars[i];
                let mut b = s[i];
                if a >= b'a' as u16 && a <= b'z' as u16 { a -= 32; }
                if b >= b'a' as u16 && b <= b'z' as u16 { b -= 32; }
                if a != b { return false; }
            }
            true
        }
        ResId::StrA(s) => {
            if !is_named { return false; }
            let name_off = (entry.name_or_id & 0x7FFF_FFFF) as usize;
            let len = core::ptr::read_unaligned((rsrc_base + name_off) as *const u16) as usize;
            if len != s.len() { return false; }
            let chars = core::slice::from_raw_parts((rsrc_base + name_off + 2) as *const u16, len);
            for i in 0..len {
                let mut a = chars[i];
                let mut b = s[i] as u16;
                if a >= b'a' as u16 && a <= b'z' as u16 { a -= 32; }
                if b >= b'a' as u16 && b <= b'z' as u16 { b -= 32; }
                if a != b { return false; }
            }
            true
        }
    }
}

unsafe fn find_resource_internal(hmodule: usize, res_type: &ResId, res_name: &ResId) -> *mut u8 {
    let (base, rsrc_rva, rsrc_size) = get_module_rsrc_dir(hmodule);
    if base.is_null() || rsrc_rva == 0 || rsrc_size < 16 {
        return core::ptr::null_mut();
    }
    let rsrc_base = base as usize + rsrc_rva as usize;
    let dir1 = &*(rsrc_base as *const ImageResourceDirectory);
    let total1 = (dir1.number_of_named_entries as usize) + (dir1.number_of_id_entries as usize);
    let entries1 = core::slice::from_raw_parts((rsrc_base + 16) as *const ImageResourceDirectoryEntry, total1);

    for e1 in entries1 {
        if match_res_entry(rsrc_base, e1, res_type) {
            if (e1.offset_to_data_or_directory & 0x8000_0000) == 0 {
                return (rsrc_base + e1.offset_to_data_or_directory as usize) as *mut u8;
            }
            let dir2_off = (e1.offset_to_data_or_directory & 0x7FFF_FFFF) as usize;
            let dir2 = &*((rsrc_base + dir2_off) as *const ImageResourceDirectory);
            let total2 = (dir2.number_of_named_entries as usize) + (dir2.number_of_id_entries as usize);
            let entries2 = core::slice::from_raw_parts((rsrc_base + dir2_off + 16) as *const ImageResourceDirectoryEntry, total2);
            for e2 in entries2 {
                if match_res_entry(rsrc_base, e2, res_name) {
                    if (e2.offset_to_data_or_directory & 0x8000_0000) == 0 {
                        return (rsrc_base + e2.offset_to_data_or_directory as usize) as *mut u8;
                    }
                    let dir3_off = (e2.offset_to_data_or_directory & 0x7FFF_FFFF) as usize;
                    let dir3 = &*((rsrc_base + dir3_off) as *const ImageResourceDirectory);
                    let total3 = (dir3.number_of_named_entries as usize) + (dir3.number_of_id_entries as usize);
                    if total3 > 0 {
                        let e3 = &*((rsrc_base + dir3_off + 16) as *const ImageResourceDirectoryEntry);
                        let data_off = (e3.offset_to_data_or_directory & 0x7FFF_FFFF) as usize;
                        return (rsrc_base + data_off) as *mut u8;
                    }
                }
            }
        }
    }
    core::ptr::null_mut()
}

pub unsafe extern "win64" fn FindResourceExW(hmodule: usize, lp_type: *const u16, lp_name: *const u16, _w_lang: u16) -> *mut u8 {
    let t = parse_res_id_w(lp_type);
    let n = parse_res_id_w(lp_name);
    find_resource_internal(hmodule, &t, &n)
}

pub unsafe extern "win64" fn FindResourceW(hmodule: usize, lp_name: *const u16, lp_type: *const u16) -> *mut u8 {
    FindResourceExW(hmodule, lp_type, lp_name, 0)
}

pub unsafe extern "win64" fn FindResourceExA(hmodule: usize, lp_type: *const u8, lp_name: *const u8, _w_lang: u16) -> *mut u8 {
    let t = parse_res_id_a(lp_type);
    let n = parse_res_id_a(lp_name);
    find_resource_internal(hmodule, &t, &n)
}

pub unsafe extern "win64" fn FindResourceA(hmodule: usize, lp_name: *const u8, lp_type: *const u8) -> *mut u8 {
    FindResourceExA(hmodule, lp_type, lp_name, 0)
}

pub unsafe extern "win64" fn SizeofResource(hmodule: usize, h_res_info: *mut u8) -> u32 {
    if h_res_info.is_null() { return 0; }
    let (base, _, _) = get_module_rsrc_dir(hmodule);
    if base.is_null() { return 0; }
    let data_entry = &*(h_res_info as *const ImageResourceDataEntry);
    data_entry.size
}

pub unsafe extern "win64" fn LoadResource(hmodule: usize, h_res_info: *mut u8) -> *mut u8 {
    if h_res_info.is_null() { return core::ptr::null_mut(); }
    let (base, _, _) = get_module_rsrc_dir(hmodule);
    if base.is_null() { return core::ptr::null_mut(); }
    let data_entry = &*(h_res_info as *const ImageResourceDataEntry);
    if data_entry.offset_to_data == 0 { return core::ptr::null_mut(); }
    (base as usize + data_entry.offset_to_data as usize) as *mut u8
}

pub unsafe extern "win64" fn LockResource(h_res_data: *mut u8) -> *mut u8 {
    h_res_data
}

pub unsafe extern "win64" fn FreeResource(_h_res_data: *mut u8) -> i32 {
    0
}

pub unsafe extern "win64" fn EnumResourceNamesA(
    hmodule: usize,
    lp_type: *const u8,
    lp_enum_func: usize,
    l_param: isize,
) -> i32 {
    if lp_enum_func == 0 { return 0; }
    let (base, rsrc_rva, rsrc_size) = get_module_rsrc_dir(hmodule);
    if base.is_null() || rsrc_rva == 0 || rsrc_size < 16 { return 0; }
    let rsrc_base = base as usize + rsrc_rva as usize;
    let res_type = parse_res_id_a(lp_type);
    let dir1 = &*(rsrc_base as *const ImageResourceDirectory);
    let total1 = (dir1.number_of_named_entries as usize) + (dir1.number_of_id_entries as usize);
    let entries1 = core::slice::from_raw_parts((rsrc_base + 16) as *const ImageResourceDirectoryEntry, total1);
    let cb: unsafe extern "win64" fn(usize, *const u8, *const u8, isize) -> i32 = core::mem::transmute(lp_enum_func);

    for e1 in entries1 {
        if match_res_entry(rsrc_base, e1, &res_type) {
            if (e1.offset_to_data_or_directory & 0x8000_0000) == 0 { return 0; }
            let dir2_off = (e1.offset_to_data_or_directory & 0x7FFF_FFFF) as usize;
            let dir2 = &*((rsrc_base + dir2_off) as *const ImageResourceDirectory);
            let total2 = (dir2.number_of_named_entries as usize) + (dir2.number_of_id_entries as usize);
            let entries2 = core::slice::from_raw_parts((rsrc_base + dir2_off + 16) as *const ImageResourceDirectoryEntry, total2);
            for e2 in entries2 {
                if (e2.name_or_id & 0x8000_0000) != 0 {
                    let name_off = (e2.name_or_id & 0x7FFF_FFFF) as usize;
                    let len = core::ptr::read_unaligned((rsrc_base + name_off) as *const u16) as usize;
                    let chars = core::slice::from_raw_parts((rsrc_base + name_off + 2) as *const u16, len);
                    let mut buf = [0u8; 260];
                    let n = len.min(259);
                    for i in 0..n { buf[i] = (chars[i] & 0xFF) as u8; }
                    if cb(hmodule, lp_type, buf.as_ptr(), l_param) == 0 { break; }
                } else {
                    let id_ptr = (e2.name_or_id & 0xFFFF) as usize as *const u8;
                    if cb(hmodule, lp_type, id_ptr, l_param) == 0 { break; }
                }
            }
            return 1;
        }
    }
    0
}

pub unsafe extern "win64" fn EnumResourceNamesW(
    hmodule: usize,
    lp_type: *const u16,
    lp_enum_func: usize,
    l_param: isize,
) -> i32 {
    if lp_enum_func == 0 { return 0; }
    let (base, rsrc_rva, rsrc_size) = get_module_rsrc_dir(hmodule);
    if base.is_null() || rsrc_rva == 0 || rsrc_size < 16 { return 0; }
    let rsrc_base = base as usize + rsrc_rva as usize;
    let res_type = parse_res_id_w(lp_type);
    let dir1 = &*(rsrc_base as *const ImageResourceDirectory);
    let total1 = (dir1.number_of_named_entries as usize) + (dir1.number_of_id_entries as usize);
    let entries1 = core::slice::from_raw_parts((rsrc_base + 16) as *const ImageResourceDirectoryEntry, total1);
    let cb: unsafe extern "win64" fn(usize, *const u16, *const u16, isize) -> i32 = core::mem::transmute(lp_enum_func);

    for e1 in entries1 {
        if match_res_entry(rsrc_base, e1, &res_type) {
            if (e1.offset_to_data_or_directory & 0x8000_0000) == 0 { return 0; }
            let dir2_off = (e1.offset_to_data_or_directory & 0x7FFF_FFFF) as usize;
            let dir2 = &*((rsrc_base + dir2_off) as *const ImageResourceDirectory);
            let total2 = (dir2.number_of_named_entries as usize) + (dir2.number_of_id_entries as usize);
            let entries2 = core::slice::from_raw_parts((rsrc_base + dir2_off + 16) as *const ImageResourceDirectoryEntry, total2);
            for e2 in entries2 {
                if (e2.name_or_id & 0x8000_0000) != 0 {
                    let name_off = (e2.name_or_id & 0x7FFF_FFFF) as usize;
                    let len = core::ptr::read_unaligned((rsrc_base + name_off) as *const u16) as usize;
                    let chars = core::slice::from_raw_parts((rsrc_base + name_off + 2) as *const u16, len);
                    let mut buf = [0u16; 260];
                    let n = len.min(259);
                    buf[..n].copy_from_slice(&chars[..n]);
                    if cb(hmodule, lp_type, buf.as_ptr(), l_param) == 0 { break; }
                } else {
                    let id_ptr = (e2.name_or_id & 0xFFFF) as usize as *const u16;
                    if cb(hmodule, lp_type, id_ptr, l_param) == 0 { break; }
                }
            }
            return 1;
        }
    }
    0
}
