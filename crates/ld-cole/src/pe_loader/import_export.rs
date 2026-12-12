/// Resuelve un export dentro de un módulo (si es el nodo virtual `colesys`/`ntdll`, usa el multiplexor `.so`;
/// si es un PE `.dll`/`.exe`, busca en su `IMAGE_EXPORT_DIRECTORY`).
pub unsafe fn find_export_in_module(
    mod_base: usize,
    is_elf_virtual: bool,
    func_name: Option<&[u8]>,
    ordinal: u16,
) -> usize {
    unsafe {
        if mod_base == VIRTUAL_COLEUI_BASE {
            if let Some(name) = func_name {
                return crate::gnu_bridge::resolve_cole_ui_symbol_logged(name);
            }
            if ordinal != 0 {
                let ord_name: &[u8] = match ordinal {
                    2 | 100 | 101 | 102 | 103 => b"XInputGetState",
                    3 => b"XInputSetState",
                    4 => b"XInputGetCapabilities",
                    5 => b"XInputEnable",
                    6 => b"XInputGetDSoundAudioDeviceGuids",
                    7 => b"XInputGetBatteryInformation",
                    8 => b"XInputGetKeystroke",
                    _ => b"",
                };
                if !ord_name.is_empty() {
                    return crate::gnu_bridge::resolve_cole_ui_symbol_logged(ord_name);
                }
            }
            return 0;
        }
        if mod_base == VIRTUAL_COLEGL_BASE {
            if let Some(name) = func_name {
                return crate::gnu_bridge::resolve_cole_gl_symbol_logged(name);
            }
            return 0;
        }
        if is_elf_virtual || mod_base == VIRTUAL_COLESYS_BASE {
            if let Some(name) = func_name {
                return resolve_gnu_coledll_symbol(name);
            }
            if ordinal != 0 {
                return crate::gnu_bridge::resolve_gnu_coledll_ordinal(ordinal);
            }
            return 0;
        }

        if !is_valid_user_ptr(mod_base) {
            return 0;
        }
        let b = mod_base as *const u8;
        if core::ptr::read_unaligned(b as *const u16) != DOS_MAGIC {
            // Si la base apunta a un ELF .so real cargado en memoria
            if let Some(name) = func_name {
                return resolve_gnu_coledll_symbol(name);
            }
            return 0;
        }

        let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
        let opt = b.add(e_lfanew + 24);
        let opt_magic = core::ptr::read_unaligned(opt as *const u16);
        let exp_dir_off = if opt_magic == crate::pe::PE32_OPT_MAGIC { 0x60 } else { 0x70 };
        let exp_rva = core::ptr::read_unaligned(opt.add(exp_dir_off) as *const u32) as usize;
        let exp_sz = core::ptr::read_unaligned(opt.add(exp_dir_off + 4) as *const u32) as usize;
        if exp_rva == 0 || exp_sz == 0 {
            return 0;
        }

        let exp = b.add(exp_rva);
        let base_ord = core::ptr::read_unaligned(exp.add(0x10) as *const u32);
        let num_funcs = core::ptr::read_unaligned(exp.add(0x14) as *const u32) as usize;
        let num_names = core::ptr::read_unaligned(exp.add(0x18) as *const u32) as usize;
        let funcs_rva = core::ptr::read_unaligned(exp.add(0x1C) as *const u32) as usize;
        let names_rva = core::ptr::read_unaligned(exp.add(0x20) as *const u32) as usize;
        let ords_rva = core::ptr::read_unaligned(exp.add(0x24) as *const u32) as usize;

        let funcs = b.add(funcs_rva) as *const u32;
        let names = b.add(names_rva) as *const u32;
        let ords = b.add(ords_rva) as *const u16;

        if let Some(target) = func_name {
            for i in 0..num_names {
                let n_rva = core::ptr::read_unaligned(names.add(i)) as usize;
                let n_ptr = b.add(n_rva);
                let mut matched = true;
                for (k, &tb) in target.iter().enumerate() {
                    if *n_ptr.add(k) != tb {
                        matched = false;
                        break;
                    }
                }
                if matched && *n_ptr.add(target.len()) == 0 {
                    let ord_idx = core::ptr::read_unaligned(ords.add(i)) as usize;
                    if ord_idx < num_funcs {
                        let f_rva = core::ptr::read_unaligned(funcs.add(ord_idx)) as usize;
                        if f_rva >= exp_rva && f_rva < exp_rva + exp_sz {
                            // Forwarder string ("MOD.Func") -> intentar resolver en Coletitas
                            let fwd = b.add(f_rva);
                            let mut dot = None;
                            let mut flen = 0usize;
                            while flen < 120 && *fwd.add(flen) != 0 {
                                if *fwd.add(flen) == b'.' {
                                    dot = Some(flen);
                                }
                                flen += 1;
                            }
                            if let Some(d_idx) = dot {
                                let fn_slice = core::slice::from_raw_parts(
                                    fwd.add(d_idx + 1),
                                    flen - (d_idx + 1),
                                );
                                return resolve_gnu_coledll_symbol(fn_slice);
                            }
                        }
                        return mod_base + f_rva;
                    }
                }
            }
        } else if ordinal != 0 {
            let idx = (ordinal as u32).wrapping_sub(base_ord) as usize;
            if idx < num_funcs {
                let f_rva = core::ptr::read_unaligned(funcs.add(idx)) as usize;
                if f_rva != 0 {
                    return mod_base + f_rva;
                }
            }
        }
        0
    }
}

/// Abre y mapea una DLL PE desde rutas Linux (`./`, `./sysroot/Windows/System32/`, `/usr/lib/coletitas/`).
/// Los módulos del sistema (kernel32, kernelbase, ntdll, msvcrt, ucrtbase, api-ms-*, etc.)
/// se fusionan siempre en el nodo virtual `colesys` (VIRTUAL_COLESYS_BASE).
pub unsafe fn load_or_map_dependency(dll_name: &str) -> Result<*mut ColeLdrEntry, ColeStatus> {
    unsafe {
        let leaf_str = dll_name.rsplit(['\\', '/']).next().unwrap_or(dll_name);

        // 1. ¿Ya está cargado?
        let existing = find_loaded_module(leaf_str);
        if !existing.is_null() {
            // Refcount simple: LoadCount == -1 significa "pinned" (sistema)
            if (*existing).LoadCount >= 0 {
                (*existing).LoadCount += 1;
            }
            return Ok(existing);
        }

        // 2. Módulos core del sistema → siempre el nodo virtual único `colesys`
        if is_coletitas_core_module_name(leaf_str) {
            let already = find_loaded_module("colesys.dll");
            if !already.is_null() {
                if (*already).LoadCount >= 0 {
                    (*already).LoadCount += 1;
                }
                return Ok(already);
            }
            let entry = allocate_and_insert_ldr_entry(
                VIRTUAL_COLESYS_BASE,
                0,
                0x100000,
                "colesys.dll",
                LDR_FLAG_IMAGE_DLL | LDR_FLAG_ENTRY_PROCESSED | LDR_FLAG_ELF_NATIVE_SO,
            );
            if !entry.is_null() {
                (*entry).LoadCount = -1;
            }
            return Ok(entry);
        }

        // 2b. Módulos de Display Server / Input (`user32.dll`, `gdi32.dll`) → `libcole-ui.so`
        if is_coletitas_ui_module_name(leaf_str) {
            if !crate::gnu_bridge::ensure_cole_ui_loaded() {
                cole_log("[ld-gnu-coledll.so] Modulo UI no encontrado en disco: ", dll_name);
                return Err(COLE_ERR_MOD_NOT_FOUND);
            }
            let already = find_loaded_module("cole-ui.dll");
            if !already.is_null() {
                if (*already).LoadCount >= 0 {
                    (*already).LoadCount += 1;
                }
                return Ok(already);
            }
            let entry = allocate_and_insert_ldr_entry(
                VIRTUAL_COLEUI_BASE,
                0,
                0x100000,
                "cole-ui.dll",
                LDR_FLAG_IMAGE_DLL | LDR_FLAG_ENTRY_PROCESSED | LDR_FLAG_ELF_NATIVE_SO,
            );
            if !entry.is_null() {
                (*entry).LoadCount = -1;
            }
            return Ok(entry);
        }

        // 2c. Módulos de OpenGL / WGL (`opengl32.dll`) → `libcole-gl.so`
        if is_coletitas_gl_module_name(leaf_str) {
            if !crate::gnu_bridge::ensure_cole_gl_loaded() {
                cole_log("[ld-gnu-coledll.so] Modulo GL no encontrado en disco: ", dll_name);
                return Err(COLE_ERR_MOD_NOT_FOUND);
            }
            let already = find_loaded_module("cole-gl.dll");
            if !already.is_null() {
                if (*already).LoadCount >= 0 {
                    (*already).LoadCount += 1;
                }
                return Ok(already);
            }
            let entry = allocate_and_insert_ldr_entry(
                VIRTUAL_COLEGL_BASE,
                0,
                0x100000,
                "cole-gl.dll",
                LDR_FLAG_IMAGE_DLL | LDR_FLAG_ENTRY_PROCESSED | LDR_FLAG_ELF_NATIVE_SO,
            );
            if !entry.is_null() {
                (*entry).LoadCount = -1;
            }
            return Ok(entry);
        }

        // 3. Construir directorios estándar de búsqueda de DLLs (SetDllDirectoryW, AddDllDirectory,
        //    directorio de la aplicación y directorios de runtime de Coletitas)
        let mut set_dll_dir = [0u8; 320];
        let mut set_dll_dir_len = 0usize;
        let dll_dir_ptr = crate::cole_env::cole_dll_directory();
        if !dll_dir_ptr.is_null() {
            let mut raw = [0u8; 300];
            let mut rl = 0usize;
            while rl < 299 && *dll_dir_ptr.add(rl) != 0 {
                let b = *dll_dir_ptr.add(rl);
                raw[rl] = if b == b'\\' { b'/' } else { b };
                rl += 1;
            }
            let mut start = 0usize;
            if rl >= 4 && raw[0] == b'/' && (raw[1] == b'/' || raw[1] == b'?') && (raw[2] == b'?' || raw[2] == b'.') && raw[3] == b'/' {
                start = 4;
            }
            if rl >= start + 2 && raw[start + 1] == b':' {
                start += 2;
            }
            for &b in &raw[start..rl] {
                if set_dll_dir_len < 300 {
                    set_dll_dir[set_dll_dir_len] = b;
                    set_dll_dir_len += 1;
                }
            }
            if set_dll_dir_len > 0 && set_dll_dir[set_dll_dir_len - 1] != b'/' {
                set_dll_dir[set_dll_dir_len] = b'/';
                set_dll_dir_len += 1;
            }
        }

        // Si dll_name incluye un directorio explícito, extraer ese directorio para buscar ahí primero
        let raw_name = dll_name.as_bytes();
        let raw_no_prefix = if raw_name.len() >= 4
            && (raw_name[0] == b'\\' || raw_name[0] == b'/')
            && (raw_name[1] == b'\\' || raw_name[1] == b'/' || raw_name[1] == b'?')
            && (raw_name[2] == b'?' || raw_name[2] == b'.')
            && (raw_name[3] == b'\\' || raw_name[3] == b'/')
        {
            &raw_name[4..]
        } else {
            raw_name
        };
        let name_no_drive = if raw_no_prefix.len() >= 2 && raw_no_prefix[1] == b':' {
            &raw_no_prefix[2..]
        } else {
            raw_no_prefix
        };
        let mut explicit_dir = [0u8; 384];
        let mut explicit_dir_len = 0usize;
        if let Some(sep_pos) = name_no_drive.iter().rposition(|&b| b == b'/' || b == b'\\') {
            for &b in &name_no_drive[..=sep_pos] {
                if explicit_dir_len < 380 {
                    explicit_dir[explicit_dir_len] = if b == b'\\' { b'/' } else { b };
                    explicit_dir_len += 1;
                }
            }
            explicit_dir[explicit_dir_len] = 0;
            let _ = crate::cole_env::cole_add_dll_directory_utf8(&explicit_dir[..=explicit_dir_len]);
        }

        let mut added_dirs = [[0u8; 320]; 16];
        let mut added_lens = [0usize; 16];
        for idx in 0..crate::cole_env::MAX_ADDED_DLL_DIRS {
            let p = crate::cole_env::cole_get_added_dll_dir(idx);
            if !p.is_null() {
                let mut l = 0usize;
                while l < 318 && *p.add(l) != 0 {
                    added_dirs[idx][l] = *p.add(l);
                    l += 1;
                }
                added_lens[idx] = l;
            }
        }

        // Descubrir la carpeta raíz del ejecutable ELF `coletitas` vía `/proc/self/exe`
        unsafe extern "C" {
            fn readlink(path: *const u8, buf: *mut u8, bufsiz: usize) -> isize;
        }
        let mut elf_dir = [0u8; 320];
        let mut elf_dir_len = 0usize;
        let mut elf_x64 = [0u8; 320];
        let mut elf_x64_len = 0usize;
        let mut elf_parent = [0u8; 320];
        let mut elf_parent_len = 0usize;
        let mut elf_parent_x64 = [0u8; 320];
        let mut elf_parent_x64_len = 0usize;
        let mut link_buf = [0u8; 300];
        let mut rl_n = readlink(b"/proc/self/exe\0".as_ptr(), link_buf.as_mut_ptr(), 295);
        let interp_abs = crate::gnu_bridge::cole_interp_abs_path_bytes();
        if !interp_abs.is_empty() && interp_abs.len() < 295 {
            link_buf[..interp_abs.len()].copy_from_slice(interp_abs);
            rl_n = interp_abs.len() as isize;
        }
        if rl_n > 0 {
            let un = rl_n as usize;
            if let Some(last_slash) = link_buf[..un].iter().rposition(|&b| b == b'/') {
                elf_dir_len = last_slash + 1;
                elf_dir[..elf_dir_len].copy_from_slice(&link_buf[..elf_dir_len]);
                if elf_dir_len + 4 < elf_x64.len() {
                    elf_x64[..elf_dir_len].copy_from_slice(&elf_dir[..elf_dir_len]);
                    elf_x64[elf_dir_len..elf_dir_len + 4].copy_from_slice(b"x64/");
                    elf_x64_len = elf_dir_len + 4;
                }
                if last_slash > 1 {
                    if let Some(prev_slash) = link_buf[..last_slash].iter().rposition(|&b| b == b'/') {
                        elf_parent_len = prev_slash + 1;
                        elf_parent[..elf_parent_len].copy_from_slice(&link_buf[..elf_parent_len]);
                        if elf_parent_len + 4 < elf_parent_x64.len() {
                            elf_parent_x64[..elf_parent_len].copy_from_slice(&elf_parent[..elf_parent_len]);
                            elf_parent_x64[elf_parent_len..elf_parent_len + 4].copy_from_slice(b"x64/");
                            elf_parent_x64_len = elf_parent_len + 4;
                        }
                    }
                }
            }
        }

        let prefixes: [&[u8]; 29] = [
            if explicit_dir_len > 0 { &explicit_dir[..explicit_dir_len] } else { b"./" },
            if set_dll_dir_len > 0 { &set_dll_dir[..set_dll_dir_len] } else { b"./" },
            if added_lens[0] > 0 { &added_dirs[0][..added_lens[0]] } else { b"./" },
            if added_lens[1] > 0 { &added_dirs[1][..added_lens[1]] } else { b"./" },
            if added_lens[2] > 0 { &added_dirs[2][..added_lens[2]] } else { b"./" },
            if added_lens[3] > 0 { &added_dirs[3][..added_lens[3]] } else { b"./" },
            if added_lens[4] > 0 { &added_dirs[4][..added_lens[4]] } else { b"./" },
            if added_lens[5] > 0 { &added_dirs[5][..added_lens[5]] } else { b"./" },
            if added_lens[6] > 0 { &added_dirs[6][..added_lens[6]] } else { b"./" },
            if added_lens[7] > 0 { &added_dirs[7][..added_lens[7]] } else { b"./" },
            if added_lens[8] > 0 { &added_dirs[8][..added_lens[8]] } else { b"./" },
            if added_lens[9] > 0 { &added_dirs[9][..added_lens[9]] } else { b"./" },
            if added_lens[10] > 0 { &added_dirs[10][..added_lens[10]] } else { b"./" },
            if added_lens[11] > 0 { &added_dirs[11][..added_lens[11]] } else { b"./" },
            if added_lens[12] > 0 { &added_dirs[12][..added_lens[12]] } else { b"./" },
            if added_lens[13] > 0 { &added_dirs[13][..added_lens[13]] } else { b"./" },
            if added_lens[14] > 0 { &added_dirs[14][..added_lens[14]] } else { b"./" },
            if added_lens[15] > 0 { &added_dirs[15][..added_lens[15]] } else { b"./" },
            b"./",
            if elf_dir_len > 0 { &elf_dir[..elf_dir_len] } else { b"./" },
            if elf_x64_len > 0 { &elf_x64[..elf_x64_len] } else { b"./x64/" },
            if elf_parent_len > 0 { &elf_parent[..elf_parent_len] } else { b"./" },
            if elf_parent_x64_len > 0 { &elf_parent_x64[..elf_parent_x64_len] } else { b"./x64/" },
            b"./x64/",
            b"./lib/py3-windows-x86_64/",
            b"./lib/py2-windows-x86_64/",
            b"./lib/windows-x86_64/",
            b"./dist/",
            b"/usr/lib/coletitas/",
            b"/coletitas/dxvk/",
            b"/coletitas/",
        ];

        let leaf_bytes = leaf_str.as_bytes();
        let needs_ext = !leaf_bytes.iter().any(|&c| c == b'.');

        // Variantes del nombre base de archivo: original / lower / upper
        let mut name_lower = [0u8; 256];
        let mut name_upper = [0u8; 256];
        let nlen = leaf_bytes.len().min(255);
        for i in 0..nlen {
            let c = leaf_bytes[i];
            name_lower[i] = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
            name_upper[i] = if c >= b'a' && c <= b'z' { c - 32 } else { c };
        }
        let variants: [&[u8]; 3] = [
            leaf_bytes,
            &name_lower[..nlen],
            &name_upper[..nlen],
        ];

        for pref in &prefixes {
            for variant in &variants {
                let mut path = [0u8; 512];
                let mut pos = 0usize;
                for &b in *pref {
                    if pos < 500 {
                        path[pos] = b;
                        pos += 1;
                    }
                }
                for &b in *variant {
                    if pos >= 500 {
                        break;
                    }
                    path[pos] = if b == b'\\' { b'/' } else { b };
                    pos += 1;
                }
                if needs_ext {
                    let ext = if variant.iter().any(|&c| c >= b'A' && c <= b'Z')
                        && !variant.iter().any(|&c| c >= b'a' && c <= b'z')
                    {
                        b".DLL"
                    } else {
                        b".dll"
                    };
                    path[pos..pos + 4].copy_from_slice(ext);
                    pos += 4;
                }
                path[pos] = 0;

                let fd = open(path.as_ptr(), O_RDONLY);
                if fd >= 0 {
                    let mapped = map_pe_image_from_fd(fd, false);
                    let _ = close(fd);
                    if let Ok(pe) = mapped {
                        if let Some(slash_pos) = path[..pos].iter().rposition(|&b| b == b'/') {
                            let mut dir_buf = [0u8; 512];
                            dir_buf[..=slash_pos].copy_from_slice(&path[..=slash_pos]);
                            let _ = crate::cole_env::cole_add_dll_directory_utf8(&dir_buf[..=slash_pos]);
                        }
                        cole_log("[ld-gnu-coledll.so] DLL PE mapeada desde disco: ", leaf_str);
                        let entry = allocate_and_insert_ldr_entry(
                            pe.base,
                            pe.entry_point,
                            pe.size_of_image as u32,
                            leaf_str,
                            LDR_FLAG_IMAGE_DLL | LDR_FLAG_LOAD_IN_PROGRESS,
                        );
                        if entry.is_null() {
                            return Err(COLE_ERR_NO_MEMORY);
                        }
                        (*entry).LoadCount = 1;
                        set_full_dll_path(entry, path.as_ptr());

                        let _ = walk_pe_imports(entry);
                        (*entry).Flags &= !LDR_FLAG_LOAD_IN_PROGRESS;
                        (*entry).Flags |= LDR_FLAG_ENTRY_PROCESSED;

                        init_pe_tls_directory(pe.base);

                        let peb = current_peb();
                        if is_valid_user_ptr(peb as usize) {
                            let ldr = *(peb.add(0x18) as *const *mut ColeLdrData);
                            if is_valid_user_ptr(ldr as usize) {
                                cole_list_insert_tail(
                                    &mut (*ldr).InInitializationOrderModuleList,
                                    &mut (*entry).InInitializationOrderLinks,
                                );
                            }
                        }
                        return Ok(entry);
                    }
                }
            }
        }

        cole_log("[ld-gnu-coledll.so] Modulo no encontrado en disco: ", dll_name);
        Err(COLE_ERR_MOD_NOT_FOUND)
    }
}
