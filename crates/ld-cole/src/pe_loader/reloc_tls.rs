
/// Recorre `IMAGE_IMPORT_DESCRIPTOR` de un PE (`.exe` o `.dll`) y enlaza su IAT
pub unsafe fn walk_pe_imports(ldr_entry: *mut ColeLdrEntry) -> ColeStatus {
    unsafe {
        if ldr_entry.is_null() || (*ldr_entry).DllBase.is_null() {
            return COLE_ERR_INVALID_PARAM;
        }
        let imp_base = (*ldr_entry).DllBase as usize;
        if !is_valid_user_ptr(imp_base) {
            return COLE_ERR_INVALID_PARAM;
        }
        let b = imp_base as *const u8;
        if core::ptr::read_unaligned(b as *const u16) != DOS_MAGIC {
            return COLE_OK;
        }
        let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
        let opt = b.add(e_lfanew + 24);
        let magic = core::ptr::read_unaligned(opt as *const u16);
        let import_dir_off = if magic == PE64_OPT_MAGIC { 0x78 } else { 0x68 };
        let import_rva = core::ptr::read_unaligned(opt.add(import_dir_off) as *const u32) as usize;
        let import_sz = core::ptr::read_unaligned(opt.add(import_dir_off + 4) as *const u32) as usize;

        if import_rva == 0 || import_sz == 0 {
            return COLE_OK;
        }

        let mut desc = b.add(import_rva);
        let desc_end = desc.add(import_sz);
        let mut count = 0usize;

        while (desc as usize + 20) <= (desc_end as usize) && count < 128 {
            count += 1;
            let oft = core::ptr::read_unaligned(desc as *const u32) as usize;
            let name_rva = core::ptr::read_unaligned(desc.add(12) as *const u32) as usize;
            let ft = core::ptr::read_unaligned(desc.add(16) as *const u32) as usize;
            if name_rva == 0 && ft == 0 {
                break;
            }

            let name_ptr = b.add(name_rva);
            let mut nbuf = [0u8; 64];
            let mut nl = 0usize;
            while nl < 63 && *name_ptr.add(nl) != 0 {
                nbuf[nl] = *name_ptr.add(nl);
                nl += 1;
            }
            let dll_name = core::str::from_utf8(&nbuf[..nl]).unwrap_or("");

            if let Ok(dep_entry) = load_or_map_dependency(dll_name) {
                let is_elf_virtual = ((*dep_entry).Flags & LDR_FLAG_ELF_NATIVE_SO) != 0;
                let exp_base = (*dep_entry).DllBase as usize;

                let thunk_rva = if oft != 0 { oft } else { ft };
                let is_pe32 = magic == crate::pe::PE32_OPT_MAGIC;
                let mut thunk_ptr = b.add(thunk_rva);
                let mut iat_ptr = b.add(ft) as *mut u8;
                let mut t_idx = 0usize;
                let mut unresolved_in_dll = 0usize;

                while t_idx < 2048 {
                    t_idx += 1;
                    let (val, is_ord): (u64, bool) = if is_pe32 {
                        let v32 = core::ptr::read_unaligned(thunk_ptr as *const u32);
                        (v32 as u64, (v32 & 0x8000_0000) != 0)
                    } else {
                        let v64 = core::ptr::read_unaligned(thunk_ptr as *const u64);
                        (v64, (v64 & 0x8000_0000_0000_0000) != 0)
                    };
                    if val == 0 {
                        break;
                    }
                    let resolved = if is_ord {
                        let ord = (val & 0xFFFF) as u16;
                        let addr = if is_elf_virtual || exp_base == VIRTUAL_COLESYS_BASE {
                            crate::gnu_bridge::resolve_gnu_coledll_ordinal_for_dll(dll_name, ord)
                        } else {
                            find_export_in_module(exp_base, is_elf_virtual, None, ord)
                        };
                        if addr == 0 {
                            unresolved_in_dll += 1;
                            // ordinal sin resolver: loguear número
                            let mut obuf = [0u8; 16];
                            let mut n = 0usize;
                            let mut o = ord as u32;
                            if o == 0 {
                                obuf[0] = b'0';
                                n = 1;
                            } else {
                                let mut tmp = [0u8; 10];
                                let mut ti = 0usize;
                                while o > 0 {
                                    tmp[ti] = b'0' + (o % 10) as u8;
                                    o /= 10;
                                    ti += 1;
                                }
                                while ti > 0 {
                                    ti -= 1;
                                    obuf[n] = tmp[ti];
                                    n += 1;
                                }
                            }
                            if let Ok(s) = core::str::from_utf8(&obuf[..n]) {
                                cole_log("[ld-gnu-coledll.so] FALTA ordinal en ", dll_name);
                                cole_log("  #", s);
                            }
                        }
                        addr
                    } else {
                        let ib_rva = (val & 0x7FFF_FFFF) as usize;
                        let fn_ptr = b.add(ib_rva + 2);
                        let mut flen = 0usize;
                        while flen < 128 && *fn_ptr.add(flen) != 0 {
                            flen += 1;
                        }
                        let fn_slice = core::slice::from_raw_parts(fn_ptr, flen);
                        let addr = find_export_in_module(exp_base, is_elf_virtual, Some(fn_slice), 0);
                        if addr == 0 {
                            unresolved_in_dll += 1;
                            if let Ok(s) = core::str::from_utf8(fn_slice) {
                                cole_log("[ld-gnu-coledll.so] FALTA ", dll_name);
                                cole_log("!", s);
                            }
                        }
                        addr
                    };
                    let final_va = if resolved != 0 {
                        resolved
                    } else {
                        crate::gnu_bridge::gnu_stub_unimplemented_import as *const () as usize
                    };
                    if is_pe32 {
                        core::ptr::write_unaligned(iat_ptr as *mut u32, final_va as u32);
                        thunk_ptr = thunk_ptr.add(4);
                        iat_ptr = iat_ptr.add(4);
                    } else {
                        core::ptr::write_unaligned(iat_ptr as *mut u64, final_va as u64);
                        thunk_ptr = thunk_ptr.add(8);
                        iat_ptr = iat_ptr.add(8);
                    }
                }
                if unresolved_in_dll > 0 {
                    cole_log("[ld-gnu-coledll.so] imports incompletos en ", dll_name);
                }
            } else {
                cole_log("[ld-gnu-coledll.so] DLL de import no encontrada: ", dll_name);
                // Recorrer la tabla de thunks (OriginalFirstThunk / FirstThunk) de la DLL faltante
                // para listar exactamente qué símbolos u ordinales requiere el ejecutable.
                let thunk_rva = if oft != 0 { oft } else { ft };
                if thunk_rva != 0 {
                    let mut thunk_ptr = b.add(thunk_rva) as *const u64;
                    let mut iat_ptr = b.add(ft) as *mut u64;
                    let mut t_idx = 0usize;
                    while t_idx < 2048 {
                        t_idx += 1;
                        let val = core::ptr::read_unaligned(thunk_ptr);
                        if val == 0 {
                            break;
                        }
                        if (val & 0x8000_0000_0000_0000) != 0 {
                            let ord = (val & 0xFFFF) as u16;
                            let mut obuf = [0u8; 16];
                            let mut n = 0usize;
                            let mut o = ord as u32;
                            if o == 0 {
                                obuf[0] = b'0';
                                n = 1;
                            } else {
                                let mut tmp = [0u8; 10];
                                let mut ti = 0usize;
                                while o > 0 {
                                    tmp[ti] = b'0' + (o % 10) as u8;
                                    o /= 10;
                                    ti += 1;
                                }
                                while ti > 0 {
                                    ti -= 1;
                                    obuf[n] = tmp[ti];
                                    n += 1;
                                }
                            }
                            if let Ok(s) = core::str::from_utf8(&obuf[..n]) {
                                cole_log("[ld-gnu-coledll.so] FALTA ordinal en ", dll_name);
                                cole_log("  #", s);
                            }
                        } else {
                            let ib_rva = (val & 0x7FFF_FFFF) as usize;
                            let fn_ptr = b.add(ib_rva + 2);
                            let mut flen = 0usize;
                            while flen < 128 && *fn_ptr.add(flen) != 0 {
                                flen += 1;
                            }
                            let fn_slice = core::slice::from_raw_parts(fn_ptr, flen);
                            if let Ok(s) = core::str::from_utf8(fn_slice) {
                                cole_log("[ld-gnu-coledll.so] FALTA ", dll_name);
                                cole_log("!", s);
                            }
                        }
                        if ft != 0 && oft != 0 {
                            let stub_va = crate::gnu_bridge::gnu_stub_unimplemented_import as *const () as usize;
                            core::ptr::write_unaligned(iat_ptr, stub_va as u64);
                        }
                        thunk_ptr = thunk_ptr.add(1);
                        iat_ptr = iat_ptr.add(1);
                    }
                }
            }
            desc = desc.add(20);
        }
        COLE_OK
    }
}

/// Ejecuta `DllMain(DLL_PROCESS_ATTACH)` de todas las DLLs PE cargadas
/// respetando el orden de `InInitializationOrderModuleList` (topológico aproximado).
/// Las dependencias se cargan e insertan antes que el módulo que las importa,
/// por lo que el recorrido de la lista es el orden correcto de inicialización.
pub unsafe fn run_pe_initializers() {
    unsafe {
        let peb = current_peb();
        if !is_valid_user_ptr(peb as usize) {
            return;
        }
        let exe_base = *(peb.add(0x10) as *const usize);
        let ldr = *(peb.add(0x18) as *const *mut ColeLdrData);
        if !is_valid_user_ptr(ldr as usize) {
            return;
        }

        // Recorrer InInitializationOrderModuleList
        let list_head = &mut (*ldr).InInitializationOrderModuleList as *mut ColeListEntry;
        let mut cur = (*list_head).Flink;
        let mut guard = 0usize;
        while !cur.is_null() && cur != list_head && guard < 256 {
            guard += 1;
            // ColeLdrEntry.InInitializationOrderLinks está en offset 0x20 (después de dos LIST_ENTRY)
            // Usamos el pool para evitar cálculos de offset frágiles
            let count = *LDR_POOL_USED.get();
            for i in 0..count {
                let entry = &mut (*LDR_ENTRIES_POOL.get())[i] as *mut ColeLdrEntry;
                if core::ptr::addr_of_mut!((*entry).InInitializationOrderLinks) as *mut ColeListEntry
                    == cur
                {
                    let base = (*entry).DllBase as usize;
                    let ep = (*entry).EntryPoint as usize;
                    let flags = (*entry).Flags;
                    if base != 0
                        && base != exe_base
                        && (flags & LDR_FLAG_ELF_NATIVE_SO) == 0
                        && (flags & LDR_FLAG_PROCESS_ATTACH_CALLED) == 0
                        && (flags & LDR_FLAG_DONT_CALL_FOR_THREADS) == 0
                    {
                        (*entry).Flags |= LDR_FLAG_PROCESS_ATTACH_CALLED;
                        if is_valid_user_ptr(ep) {
                            cole_log_hex("[ld-gnu-coledll.so] ", "Ejecutando DllMain(PROCESS_ATTACH) base=", base as u64);
                            let dll_main: unsafe extern "win64" fn(ColePtr, u32, ColePtr) -> ColeBool =
                                core::mem::transmute(ep);
                            let ok = dll_main(base as ColePtr, DLL_PROCESS_ATTACH, 1 as ColePtr);
                            if ok == 0 {
                                cole_log(
                                    "[ld-gnu-coledll.so] ",
                                    "DllMain devolvió FALSE (PROCESS_ATTACH)",
                                );
                            }
                        }
                    }
                    break;
                }
            }
            cur = (*cur).Flink;
        }
    }
}

/// Inicializa el directorio `.tls` (`IMAGE_TLS_DIRECTORY64`, Data Directory 9) de un PE:
/// - Escribe `0` en `*AddressOfIndex`.
/// - Reserva el bloque TLS del módulo, copia `[StartAddressOfRawData..EndAddressOfRawData]`
///   y lo instala en `TEB->ThreadLocalStoragePointer[0]` (`gs:[0x58]`).
/// - Ejecuta los `AddressOfCallBacks` con `DLL_PROCESS_ATTACH` (`1`).
#[derive(Copy, Clone)]
struct StaticTlsTemplate {
    used: bool,
    image_base: usize,
    callbacks_va: usize,
    raw_start: usize,
    raw_len: usize,
    total_bytes: usize,
}

const MAX_STATIC_TLS: usize = 64;
const MAX_TLS_THREADS: usize = 512;
static STATIC_TLS_COUNT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static STATIC_TLS_TEMPLATES: SyncCell<[StaticTlsTemplate; MAX_STATIC_TLS]> = SyncCell::new([
    StaticTlsTemplate {
        used: false,
        image_base: 0,
        callbacks_va: 0,
        raw_start: 0,
        raw_len: 0,
        total_bytes: 0,
    };
    MAX_STATIC_TLS
]);

/// Ejecuta los `AddressOfCallBacks` de todos los directorios `.tls` registrados cuando un hilo inicia (`DLL_THREAD_ATTACH = 2`) o termina (`DLL_THREAD_DETACH = 3`).
pub unsafe fn run_pe_tls_thread_callbacks(reason: u32) {
    let count = STATIC_TLS_COUNT.load(core::sync::atomic::Ordering::Acquire);
    let tpls = &*STATIC_TLS_TEMPLATES.get();
    for idx in 0..count.min(MAX_STATIC_TLS) {
        if tpls[idx].used && is_valid_user_ptr(tpls[idx].callbacks_va) {
            let mut cb_ptr = tpls[idx].callbacks_va as *const usize;
            let mut guard = 0usize;
            while guard < 32 {
                guard += 1;
                let fn_va = core::ptr::read_unaligned(cb_ptr);
                if fn_va == 0 || !is_valid_user_ptr(fn_va) {
                    break;
                }
                let cb: unsafe extern "win64" fn(ColePtr, u32, ColePtr) =
                    core::mem::transmute(fn_va);
                cb(tpls[idx].image_base as ColePtr, reason, core::ptr::null_mut());
                cb_ptr = cb_ptr.add(1);
            }
        }
    }
}
static REGISTERED_TLS_ARRAYS: SyncCell<[*mut usize; MAX_TLS_THREADS]> =
    SyncCell::new([core::ptr::null_mut(); MAX_TLS_THREADS]);
static REGISTERED_TLS_ARRAY_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

unsafe fn alloc_and_fill_tls_block(tpl: &StaticTlsTemplate) -> *mut u8 {
    let block = crate::gnu_bridge::gnu_ucrt_calloc(1, tpl.total_bytes.max(64)) as *mut u8;
    if !block.is_null() && tpl.raw_len > 0 && is_valid_user_ptr(tpl.raw_start) {
        core::ptr::copy_nonoverlapping(tpl.raw_start as *const u8, block, tpl.raw_len);
    }
    block
}

/// Registra el `tls_array` (`gs:[0x58]`) de un hilo para que futuras llamadas a `LoadLibraryW`
/// (como `GameAssembly.dll`) puedan poblar `tls_array[tls_idx]` en TODOS los hilos existentes.
pub unsafe fn register_thread_tls_array(tls_array: *mut usize) {
    if tls_array.is_null() {
        return;
    }
    let arr = &mut *REGISTERED_TLS_ARRAYS.get();
    let n = REGISTERED_TLS_ARRAY_COUNT.load(core::sync::atomic::Ordering::Acquire);
    for i in 0..n.min(MAX_TLS_THREADS) {
        if arr[i] == tls_array {
            return;
        }
    }
    let idx = REGISTERED_TLS_ARRAY_COUNT.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    if idx < MAX_TLS_THREADS {
        arr[idx] = tls_array;
    }
}

/// Clona todos los bloques `.tls` estáticos registrados en el `tls_array` (`gs:[0x58]`) de un nuevo hilo
pub unsafe fn populate_thread_static_tls(tls_array: *mut usize) {
    if tls_array.is_null() {
        return;
    }
    let count = STATIC_TLS_COUNT.load(core::sync::atomic::Ordering::Acquire);
    let tpls = &*STATIC_TLS_TEMPLATES.get();
    for idx in 0..count.min(MAX_STATIC_TLS) {
        if tpls[idx].used && (*tls_array.add(idx)) == 0 {
            let block = alloc_and_fill_tls_block(&tpls[idx]);
            if !block.is_null() {
                *tls_array.add(idx) = block as usize;
            }
        }
    }
}

pub unsafe fn init_pe_tls_directory(image_base: usize) {
    unsafe {
        if !is_valid_user_ptr(image_base) {
            return;
        }
        let b = image_base as *const u8;
        if core::ptr::read_unaligned(b as *const u16) != DOS_MAGIC {
            return;
        }
        let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
        let opt = b.add(e_lfanew + 24);
        let opt_magic = core::ptr::read_unaligned(opt as *const u16);
        if opt_magic != PE64_OPT_MAGIC && opt_magic != crate::pe::PE32_OPT_MAGIC {
            return;
        }
        let is_pe32 = opt_magic == crate::pe::PE32_OPT_MAGIC;
        let size_of_image = core::ptr::read_unaligned(opt.add(56) as *const u32) as usize;
        let dd_base = if is_pe32 { 0x60 } else { 0x70 };
        let min_tls_sz = if is_pe32 { 24 } else { 40 };
        let tls_rva = core::ptr::read_unaligned(opt.add(dd_base + 9 * 8) as *const u32) as usize;
        let tls_sz = core::ptr::read_unaligned(opt.add(dd_base + 9 * 8 + 4) as *const u32) as usize;
        if tls_rva == 0 || tls_sz < min_tls_sz || tls_rva + min_tls_sz > size_of_image {
            return;
        }

        let tls_dir = b.add(tls_rva);
        let (raw_start, raw_end, addr_of_index, addr_of_callbacks, zero_fill_sz) = if is_pe32 {
            (
                core::ptr::read_unaligned(tls_dir.add(0) as *const u32) as usize,
                core::ptr::read_unaligned(tls_dir.add(4) as *const u32) as usize,
                core::ptr::read_unaligned(tls_dir.add(8) as *const u32) as usize,
                core::ptr::read_unaligned(tls_dir.add(12) as *const u32) as usize,
                core::ptr::read_unaligned(tls_dir.add(16) as *const u32) as usize,
            )
        } else {
            (
                core::ptr::read_unaligned(tls_dir.add(0) as *const u64) as usize,
                core::ptr::read_unaligned(tls_dir.add(8) as *const u64) as usize,
                core::ptr::read_unaligned(tls_dir.add(16) as *const u64) as usize,
                core::ptr::read_unaligned(tls_dir.add(24) as *const u64) as usize,
                core::ptr::read_unaligned(tls_dir.add(32) as *const u32) as usize,
            )
        };

        let tls_idx = STATIC_TLS_COUNT
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel)
            .min(MAX_STATIC_TLS - 1);

        if is_valid_user_ptr(addr_of_index) {
            core::ptr::write_unaligned(addr_of_index as *mut u32, tls_idx as u32);
        }

        let raw_len = if raw_end >= raw_start && is_valid_user_ptr(raw_start) {
            (raw_end - raw_start).min(16 * 1024 * 1024)
        } else {
            0
        };
        let total_tls_bytes = (raw_len + zero_fill_sz).max(256);
        let tpl = StaticTlsTemplate {
            used: true,
            image_base,
            callbacks_va: addr_of_callbacks,
            raw_start,
            raw_len,
            total_bytes: total_tls_bytes,
        };
        (*STATIC_TLS_TEMPLATES.get())[tls_idx] = tpl;

        // Poblar tls_array[tls_idx] en el hilo actual
        let teb = current_teb();
        if is_valid_user_ptr(teb as usize) {
            let tls_array = *(teb.add(0x58) as *const *mut usize);
            if is_valid_user_ptr(tls_array as usize) {
                register_thread_tls_array(tls_array);
                let block = alloc_and_fill_tls_block(&tpl);
                if !block.is_null() {
                    *tls_array.add(tls_idx) = block as usize;
                }
            }
        }

        // Poblar tls_array[tls_idx] en TODOS los hilos existentes que ya se habían creado antes de este LoadLibrary
        let reg_count = REGISTERED_TLS_ARRAY_COUNT.load(core::sync::atomic::Ordering::Acquire);
        let arr = &*REGISTERED_TLS_ARRAYS.get();
        for i in 0..reg_count.min(MAX_TLS_THREADS) {
            let ta = arr[i];
            if is_valid_user_ptr(ta as usize) && (*ta.add(tls_idx)) == 0 {
                let block = alloc_and_fill_tls_block(&tpl);
                if !block.is_null() {
                    *ta.add(tls_idx) = block as usize;
                }
            }
        }

        if is_valid_user_ptr(addr_of_callbacks) {
            let mut cb_ptr = addr_of_callbacks as *const usize;
            let mut guard = 0usize;
            while guard < 32 {
                guard += 1;
                let fn_va = core::ptr::read_unaligned(cb_ptr);
                if fn_va == 0 || !is_valid_user_ptr(fn_va) {
                    break;
                }
                let cb: unsafe extern "win64" fn(ColePtr, u32, ColePtr) =
                    core::mem::transmute(fn_va);
                cb(image_base as ColePtr, DLL_PROCESS_ATTACH, core::ptr::null_mut());
                cb_ptr = cb_ptr.add(1);
            }
        }
    }
}
