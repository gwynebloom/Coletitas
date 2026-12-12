use rustix::mm::{mmap_anonymous, mprotect, MapFlags, MprotectFlags, ProtFlags};
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::path::Path;
use std::ptr;

const SYSTEM32_DIR: &str = "/windows/Windows/System32";

pub struct MappedPe {
    pub base: *mut u8,
    pub size_of_image: usize,
    pub entry_rva: u32,
    pub exports: HashMap<String, usize>,
    pub exports_by_ord: HashMap<u16, usize>,
    pub forwarders: HashMap<String, String>,
}

fn read_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(buf[off..off + 2].try_into().unwrap())
}

fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn read_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

pub fn load_pe64(path: &str) -> Result<MappedPe, String> {
    let data = fs::read(path).map_err(|e| format!("No se pudo leer {path}: {e}"))?;
    if data.len() < 0x100 || &data[0..2] != b"MZ" {
        return Err(format!("{path} no es un PE válido (falta MZ)"));
    }

    let pe_off = read_u32(&data, 0x3C) as usize;
    if &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(format!("{path} no tiene firma PE"));
    }

    let machine = read_u16(&data, pe_off + 4);
    if machine != 0x8664 {
        return Err(format!("{path} no es x86_64 (machine=0x{machine:04x})"));
    }

    let num_sections = read_u16(&data, pe_off + 6) as usize;
    let opt_size = read_u16(&data, pe_off + 20) as usize;
    let opt_off = pe_off + 24;

    let magic = read_u16(&data, opt_off);
    if magic != 0x20B {
        return Err(format!("{path} no es PE32+ (magic=0x{magic:04x})"));
    }

    let entry_rva = read_u32(&data, opt_off + 16);
    let preferred_base = read_u64(&data, opt_off + 24);
    let size_of_image = read_u32(&data, opt_off + 56) as usize;
    let size_of_headers = read_u32(&data, opt_off + 60) as usize;
    let num_rva_and_sizes = read_u32(&data, opt_off + 108) as usize;
    let data_dir_off = opt_off + 112;

    let base = unsafe {
        mmap_anonymous(
            preferred_base as *mut _,
            size_of_image,
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::PRIVATE,
        )
        .or_else(|_| {
            mmap_anonymous(
                ptr::null_mut(),
                size_of_image,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        })
        .map_err(|e| format!("mmap falló para {path}: {e}"))? as *mut u8
    };

    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), base, size_of_headers.min(data.len()));
    }

    let sec_table_off = opt_off + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = sec_table_off + i * 40;
        let vsize = read_u32(&data, s + 8) as usize;
        let vaddr = read_u32(&data, s + 12) as usize;
        let raw_size = read_u32(&data, s + 16) as usize;
        let raw_ptr = read_u32(&data, s + 20) as usize;
        let chars = read_u32(&data, s + 36);

        let copy_len = raw_size.min(data.len().saturating_sub(raw_ptr));
        if copy_len > 0 && vaddr + copy_len <= size_of_image {
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr().add(raw_ptr), base.add(vaddr), copy_len);
            }
        }
        sections.push((vaddr, vsize.max(raw_size), chars));
    }

    let delta = (base as u64).wrapping_sub(preferred_base);
    if delta != 0 && num_rva_and_sizes > 5 {
        let reloc_rva = read_u32(&data, data_dir_off + 5 * 8) as usize;
        let reloc_size = read_u32(&data, data_dir_off + 5 * 8 + 4) as usize;
        if reloc_rva != 0 && reloc_size != 0 {
            apply_relocations(base, reloc_rva, reloc_size, delta);
        }
    }

    let mut exports = HashMap::new();
    let mut exports_by_ord = HashMap::new();
    let mut forwarders = HashMap::new();
    if num_rva_and_sizes > 0 {
        let exp_rva = read_u32(&data, data_dir_off) as usize;
        let exp_size = read_u32(&data, data_dir_off + 4) as usize;
        if exp_rva != 0 && exp_size != 0 {
            parse_exports(base, exp_rva, exp_size, &mut exports, &mut exports_by_ord, &mut forwarders);
        }
    }

    for (vaddr, len, chars) in sections {
        let page_start = vaddr & !0xFFF;
        let page_end = (vaddr + len + 0xFFF) & !0xFFF;
        if page_end <= page_start || page_end > size_of_image {
            continue;
        }
        let mut prot = MprotectFlags::empty();
        if (chars & 0x4000_0000) != 0 {
            prot |= MprotectFlags::READ;
        }
        if (chars & 0x8000_0000) != 0 {
            prot |= MprotectFlags::WRITE;
        }
        if (chars & 0x2000_0000) != 0 {
            prot |= MprotectFlags::EXEC;
        }
        unsafe {
            let _ = mprotect(base.add(page_start) as *mut _, page_end - page_start, prot);
        }
    }

    Ok(MappedPe {
        base,
        size_of_image,
        entry_rva,
        exports,
        exports_by_ord,
        forwarders,
    })
}

fn apply_relocations(base: *mut u8, reloc_rva: usize, reloc_size: usize, delta: u64) {
    let mut off = 0usize;
    while off + 8 <= reloc_size {
        let block = unsafe { base.add(reloc_rva + off) };
        let page_rva = unsafe { ptr::read_unaligned(block as *const u32) } as usize;
        let block_size = unsafe { ptr::read_unaligned(block.add(4) as *const u32) } as usize;
        if block_size < 8 {
            break;
        }
        let count = (block_size - 8) / 2;
        for i in 0..count {
            let entry = unsafe { ptr::read_unaligned(block.add(8 + i * 2) as *const u16) };
            let typ = entry >> 12;
            let rva_off = (entry & 0x0FFF) as usize;
            if typ == 10 {
                unsafe {
                    let target = base.add(page_rva + rva_off) as *mut u64;
                    let val = ptr::read_unaligned(target);
                    ptr::write_unaligned(target, val.wrapping_add(delta));
                }
            }
        }
        off += block_size;
    }
}

fn parse_exports(
    base: *mut u8,
    exp_rva: usize,
    exp_size: usize,
    out: &mut HashMap<String, usize>,
    out_ord: &mut HashMap<u16, usize>,
    forwarders: &mut HashMap<String, String>,
) {
    unsafe {
        let dir = base.add(exp_rva);
        let ord_base = ptr::read_unaligned(dir.add(16) as *const u32) as u16;
        let num_funcs = ptr::read_unaligned(dir.add(20) as *const u32) as usize;
        let num_names = ptr::read_unaligned(dir.add(24) as *const u32) as usize;
        let addr_funcs_rva = ptr::read_unaligned(dir.add(28) as *const u32) as usize;
        let addr_names_rva = ptr::read_unaligned(dir.add(32) as *const u32) as usize;
        let addr_ords_rva = ptr::read_unaligned(dir.add(36) as *const u32) as usize;

        let funcs = base.add(addr_funcs_rva) as *const u32;
        let names = base.add(addr_names_rva) as *const u32;
        let ords = base.add(addr_ords_rva) as *const u16;

        for i in 0..num_funcs {
            let func_rva = ptr::read_unaligned(funcs.add(i)) as usize;
            if func_rva != 0 && !(func_rva >= exp_rva && func_rva < exp_rva + exp_size) {
                out_ord.insert(ord_base.wrapping_add(i as u16), base as usize + func_rva);
            }
        }

        for i in 0..num_names {
            let name_rva = ptr::read_unaligned(names.add(i)) as usize;
            let ord = ptr::read_unaligned(ords.add(i)) as usize;
            let func_rva = ptr::read_unaligned(funcs.add(ord)) as usize;
            let name_cstr = CStr::from_ptr(base.add(name_rva) as *const _);
            if let Ok(name) = name_cstr.to_str() {
                if func_rva >= exp_rva && func_rva < exp_rva + exp_size {
                    let fwd = CStr::from_ptr(base.add(func_rva) as *const _)
                        .to_string_lossy()
                        .into_owned();
                    forwarders.insert(name.to_owned(), fwd);
                } else {
                    out.insert(name.to_owned(), base as usize + func_rva);
                }
            }
        }
    }
}

use std::sync::OnceLock;

struct ApiSetEntry {
    default_host: String,
    aliases: Vec<(String, String)>, // (caller_lower, host_lower)
}

static APISET_MAP: OnceLock<HashMap<String, ApiSetEntry>> = OnceLock::new();

fn load_apiset_v2() -> HashMap<String, ApiSetEntry> {
    let mut map = HashMap::new();
    let Some(path) = (|| -> Option<String> {
        for entry in fs::read_dir(Path::new(SYSTEM32_DIR)).ok()?.flatten() {
            if let Some(n) = entry.file_name().to_str() {
                if n.eq_ignore_ascii_case("apisetschema.dll") {
                    return Some(entry.path().to_string_lossy().into_owned());
                }
            }
        }
        None
    })() else {
        return map;
    };
    let Ok(data) = fs::read(&path) else {
        return map;
    };
    if data.len() < 0x100 || &data[0..2] != b"MZ" {
        return map;
    }
    let pe_off = read_u32(&data, 0x3C) as usize;
    let num_sec = read_u16(&data, pe_off + 6) as usize;
    let opt_size = read_u16(&data, pe_off + 20) as usize;
    let sec_off = pe_off + 24 + opt_size;
    let mut apiset_slice: Option<&[u8]> = None;
    for i in 0..num_sec {
        let s = sec_off + i * 40;
        if s + 40 > data.len() {
            break;
        }
        if data[s..s + 8].starts_with(b".apiset") {
            let raw_size = read_u32(&data, s + 16) as usize;
            let raw_ptr = read_u32(&data, s + 20) as usize;
            let end = (raw_ptr + raw_size).min(data.len());
            if raw_ptr < end {
                apiset_slice = Some(&data[raw_ptr..end]);
            }
            break;
        }
    }
    let Some(buf) = apiset_slice else {
        return map;
    };
    if buf.len() < 8 {
        return map;
    }
    let version = read_u32(buf, 0);
    let count = read_u32(buf, 4) as usize;
    if version != 2 {
        return map;
    }
    let read_utf16_lower = |off: usize, byte_len: usize| -> String {
        if off + byte_len > buf.len() || byte_len == 0 {
            return String::new();
        }
        let words: Vec<u16> = buf[off..off + byte_len]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&words).to_ascii_lowercase()
    };
    for i in 0..count {
        let e = 8 + i * 12;
        if e + 12 > buf.len() {
            break;
        }
        let name_off = read_u32(buf, e) as usize;
        let name_len = read_u32(buf, e + 4) as usize;
        let data_off = read_u32(buf, e + 8) as usize;
        let mut api_name = read_utf16_lower(name_off, name_len);
        if !api_name.starts_with("api-ms-win-") {
            api_name = format!("api-ms-win-{api_name}");
        }
        if !api_name.ends_with(".dll") {
            api_name.push_str(".dll");
        }
        if data_off + 4 > buf.len() {
            continue;
        }
        let val_count = read_u32(buf, data_off) as usize;
        let mut default_host = String::new();
        let mut aliases = Vec::new();
        for j in 0..val_count {
            let ve = data_off + 4 + j * 16;
            if ve + 16 > buf.len() {
                break;
            }
            let a_off = read_u32(buf, ve) as usize;
            let a_len = read_u32(buf, ve + 4) as usize;
            let v_off = read_u32(buf, ve + 8) as usize;
            let v_len = read_u32(buf, ve + 12) as usize;
            let alias = read_utf16_lower(a_off, a_len);
            let mut host = read_utf16_lower(v_off, v_len);
            if !host.is_empty() && !host.ends_with(".dll") {
                host.push_str(".dll");
            }
            if alias.is_empty() {
                if default_host.is_empty() && !host.is_empty() {
                    default_host = host;
                }
            } else if !host.is_empty() {
                aliases.push((alias, host));
            }
        }
        if !default_host.is_empty() || !aliases.is_empty() {
            map.insert(api_name, ApiSetEntry { default_host, aliases });
        }
    }
    println!("[cole-nt-ld] ApiSetSchema v2 parseado: {} contratos", map.len());
    map
}

fn canonical_dll_name_for(dll_lower: &str, caller_lower: &str) -> String {
    let apiset = APISET_MAP.get_or_init(load_apiset_v2);
    let key = if dll_lower.ends_with(".dll") {
        dll_lower.to_string()
    } else {
        format!("{dll_lower}.dll")
    };
    if let Some(entry) = apiset.get(&key) {
        let caller_key = if caller_lower.ends_with(".dll") {
            caller_lower.to_string()
        } else {
            format!("{caller_lower}.dll")
        };
        for (alias, host) in &entry.aliases {
            if alias == &caller_key || alias.trim_end_matches(".dll") == caller_key.trim_end_matches(".dll") {
                return host.clone();
            }
        }
        if !entry.default_host.is_empty() {
            return entry.default_host.clone();
        }
    }
    if dll_lower.starts_with("api-ms-win-core-")
        || dll_lower.starts_with("api-ms-win-downlevel-")
        || dll_lower.starts_with("api-ms-win-security-base-")
    {
        "kernelbase.dll".to_string()
    } else if dll_lower.starts_with("api-ms-win-security-") || dll_lower.starts_with("api-ms-win-service-") {
        "sechost.dll".to_string()
    } else {
        key
    }
}

fn canonical_dll_name(dll_lower: &str) -> String {
    canonical_dll_name_for(dll_lower, "")
}

fn find_dll_ci(dll_lower: &str) -> Option<String> {
    let canon = canonical_dll_name(dll_lower);
    let target = canon.as_str();

    let entries = fs::read_dir(Path::new(SYSTEM32_DIR)).ok()?;
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name.to_ascii_lowercase() == target {
                return Some(entry.path().to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn collect_import_dll_names(pe: &MappedPe) -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let pe_off = ptr::read_unaligned(pe.base.add(0x3C) as *const u32) as usize;
        let data_dir_off = pe_off + 24 + 112;
        let imp_rva = ptr::read_unaligned(pe.base.add(data_dir_off + 8) as *const u32) as usize;
        if imp_rva == 0 {
            return out;
        }
        let mut desc_idx = 0usize;
        loop {
            let desc = pe.base.add(imp_rva + desc_idx * 20);
            let name_rva = ptr::read_unaligned(desc.add(12) as *const u32) as usize;
            let first_thunk = ptr::read_unaligned(desc.add(16) as *const u32) as usize;
            if name_rva == 0 && first_thunk == 0 {
                break;
            }
            let dll_name = CStr::from_ptr(pe.base.add(name_rva) as *const _)
                .to_string_lossy()
                .to_ascii_lowercase();
            out.push(dll_name);
            desc_idx += 1;
        }
    }
    out
}

fn ensure_dll_loaded(
    dll_lower: &str,
    ntdll: &MappedPe,
    extra: &mut HashMap<String, MappedPe>,
    order: &mut Vec<String>,
) -> Result<(), String> {
    let canon = canonical_dll_name(dll_lower);
    let dll_key = canon.as_str();
    if dll_key == "ntdll.dll" || extra.contains_key(dll_key) {
        return Ok(());
    }
    let path = find_dll_ci(dll_key)
        .ok_or_else(|| format!("No se encontró DLL requerida en System32: {dll_key}"))?;
    let mapped = load_pe64(&path)?;
    if matches!(dll_key, "user32.dll" | "gdi32.dll" | "imm32.dll" | "winsrv.dll") {
        let patched = crate::syscall::patch_win32k_syscalls(mapped.base as usize, mapped.size_of_image, &path);
        if patched > 0 {
            println!("[win32k] Parcheados {patched} stubs Shadow SSDT en {path} (preload)");
        }
    }
    println!(
        "[cole-nt-ld] DLL cargada: {dll_key} en {:p} ({} exports)",
        mapped.base,
        mapped.exports.len()
    );
    let deps = collect_import_dll_names(&mapped);
    extra.insert(dll_key.to_string(), mapped);
    order.push(dll_key.to_string());
    for dep in deps {
        ensure_dll_loaded(&dep, ntdll, extra, order)?;
    }
    Ok(())
}

fn resolve_symbol(
    dll_lower: &str,
    caller_lower: &str,
    sym_name: &str,
    ntdll: &MappedPe,
    extra: &mut HashMap<String, MappedPe>,
    order: &mut Vec<String>,
    depth: usize,
) -> Result<usize, String> {
    if depth > 8 {
        return Err(format!("Demasiados forwarders para {dll_lower}!{sym_name}"));
    }
    let canon = canonical_dll_name_for(dll_lower, caller_lower);
    let dll_key = canon.as_str();
    if dll_key != "ntdll.dll" && !extra.contains_key(dll_key) {
        ensure_dll_loaded(dll_key, ntdll, extra, order)?;
    }
    let pe = if dll_key == "ntdll.dll" {
        ntdll
    } else {
        extra
            .get(dll_key)
            .ok_or_else(|| format!("DLL no cargada: {dll_key}"))?
    };
    if let Some(&addr) = pe.exports.get(sym_name) {
        return Ok(addr);
    }
    if let Some(fwd) = pe.forwarders.get(sym_name).cloned() {
        if let Some((target_dll, target_sym)) = fwd.split_once('.') {
            let t_dll = if target_dll.to_ascii_lowercase().ends_with(".dll") {
                target_dll.to_ascii_lowercase()
            } else {
                format!("{}.dll", target_dll.to_ascii_lowercase())
            };
            return resolve_symbol(&t_dll, dll_key, target_sym, ntdll, extra, order, depth + 1);
        }
    }
    // Fallback multi-host para ApiSet de Win7 (excluyendo caller_lower para evitar recursión infinita)
    if dll_lower.starts_with("api-ms-win-") {
        if let Some(&addr) = ntdll.exports.get(sym_name) {
            return Ok(addr);
        }
        for host in ["kernelbase.dll", "kernel32.dll", "sechost.dll", "advapi32.dll"] {
            if host == dll_lower || host == caller_lower {
                continue;
            }
            if let Ok(()) = ensure_dll_loaded(host, ntdll, extra, order) {
                if let Ok(addr) = resolve_symbol(host, caller_lower, sym_name, ntdll, extra, order, depth + 1) {
                    return Ok(addr);
                }
            }
        }
    }
    Err(format!("Símbolo faltante en {dll_lower} (caller={caller_lower}): {sym_name}"))
}

fn bind_single_pe(
    caller_lower: &str,
    target_base: *mut u8,
    target_size: usize,
    ntdll: &MappedPe,
    extra: &mut HashMap<String, MappedPe>,
    order: &mut Vec<String>,
) -> Result<usize, String> {
    unsafe {
        let pe_off = ptr::read_unaligned(target_base.add(0x3C) as *const u32) as usize;
        let data_dir_off = pe_off + 24 + 112;
        let imp_rva = ptr::read_unaligned(target_base.add(data_dir_off + 8) as *const u32) as usize;
        if imp_rva == 0 {
            return Ok(0);
        }

        let _ = mprotect(
            target_base as *mut _,
            target_size,
            MprotectFlags::READ | MprotectFlags::WRITE | MprotectFlags::EXEC,
        );

        let mut bound = 0usize;
        let mut desc_idx = 0usize;
        loop {
            let desc = target_base.add(imp_rva + desc_idx * 20);
            let orig_first_thunk = ptr::read_unaligned(desc as *const u32) as usize;
            let name_rva = ptr::read_unaligned(desc.add(12) as *const u32) as usize;
            let first_thunk = ptr::read_unaligned(desc.add(16) as *const u32) as usize;
            if name_rva == 0 && first_thunk == 0 {
                break;
            }

            let dll_name = CStr::from_ptr(target_base.add(name_rva) as *const _)
                .to_string_lossy()
                .to_ascii_lowercase();

            ensure_dll_loaded(&dll_name, ntdll, extra, order)?;

            let lookup_rva = if orig_first_thunk != 0 {
                orig_first_thunk
            } else {
                first_thunk
            };

            let mut idx = 0usize;
            loop {
                let thunk_val =
                    ptr::read_unaligned(target_base.add(lookup_rva + idx * 8) as *const u64);
                if thunk_val == 0 {
                    break;
                }
                let addr = if (thunk_val & (1u64 << 63)) != 0 {
                    let ord = (thunk_val & 0xFFFF) as u16;
                    let canon_ord = canonical_dll_name_for(&dll_name, caller_lower);
                    let pe = if canon_ord == "ntdll.dll" {
                        ntdll
                    } else {
                        extra.get(&canon_ord).unwrap()
                    };
                    *pe.exports_by_ord
                        .get(&ord)
                        .ok_or_else(|| format!("Ordinal #{ord} faltante en {dll_name}"))?
                } else {
                    let hint_name = target_base.add(thunk_val as usize);
                    let sym_name = CStr::from_ptr(hint_name.add(2) as *const _)
                        .to_str()
                        .map_err(|_| "Nombre de símbolo no UTF-8")?;
                    resolve_symbol(&dll_name, caller_lower, sym_name, ntdll, extra, order, 0)?
                };

                let iat_slot = target_base.add(first_thunk + idx * 8) as *mut u64;
                ptr::write_unaligned(iat_slot, addr as u64);
                bound += 1;
                idx += 1;
            }

            desc_idx += 1;
        }
        Ok(bound)
    }
}

pub fn bind_imports(exe: &MappedPe, ntdll: &MappedPe) -> Result<(usize, Vec<(String, usize, usize, u32)>), String> {
    let mut extra: HashMap<String, MappedPe> = HashMap::new();
    let mut order: Vec<String> = Vec::new();

    for dep in collect_import_dll_names(exe) {
        ensure_dll_loaded(&dep, ntdll, &mut extra, &mut order)?;
    }

    let mut total_bound = 0usize;
    let mut idx = 0usize;
    while idx < order.len() {
        let dll_name = order[idx].clone();
        let (b, sz) = {
            let pe = extra.get(&dll_name).unwrap();
            (pe.base, pe.size_of_image)
        };
        let cname = order[idx].clone();
        total_bound += bind_single_pe(&cname, b, sz, ntdll, &mut extra, &mut order)?;
        idx += 1;
    }

    total_bound += bind_single_pe("", exe.base, exe.size_of_image, ntdll, &mut extra, &mut order)?;

    let init_priority = |name: &str| -> usize {
        match name {
            "kernelbase.dll" => 0,
            "kernel32.dll" => 1,
            "msvcrt.dll" => 2,
            "sechost.dll" => 3,
            "rpcrt4.dll" => 4,
            "advapi32.dll" => 5,
            "lpk.dll" => 6,
            "usp10.dll" => 7,
            "gdi32.dll" => 8,
            "user32.dll" => 9,
            "imm32.dll" => 10,
            _ => 50,
        }
    };
    let mut ordered_names: Vec<String> = order.iter().rev().cloned().collect();
    ordered_names.sort_by_key(|n| init_priority(n));
    let ranges: Vec<(String, usize, usize, u32)> = ordered_names
        .iter()
        .filter_map(|name| {
            extra.get(name).map(|pe| (name.clone(), pe.base as usize, pe.size_of_image, pe.entry_rva))
        })
        .collect();

    Ok((total_bound, ranges))
}
