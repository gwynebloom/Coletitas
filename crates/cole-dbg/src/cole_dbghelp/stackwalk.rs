
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetSymFromAddr64(
    _h_process: *mut c_void,
    qw_addr: u64,
    pdw_displacement: *mut u64,
    symbol: *mut ImagehlpSymbol64,
) -> i32 {
    crate::log::cole_trace_api("SymGetSymFromAddr64");
    if symbol.is_null() || !is_valid_user_ptr(symbol as usize) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut sym_buf = [0u8; 256];
    let mut mod_buf = [0u8; 128];
    let (sym_addr, disp, slen, _, _) = resolve_address_symbol(qw_addr, &mut sym_buf, &mut mod_buf);

    (*symbol).Address = sym_addr;
    (*symbol).Size = 64;
    (*symbol).Flags = 0;

    let max_len = ((*symbol).MaxNameLength as usize).max(1).min(512);
    let copy_len = slen.min(max_len - 1);
    let dst = (*symbol).Name.as_mut_ptr();
    memcpy(dst as *mut c_void, sym_buf.as_ptr() as *const c_void, copy_len);
    *dst.add(copy_len) = 0;

    if !pdw_displacement.is_null() {
        *pdw_displacement = disp;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymFromAddr(
    _h_process: *mut c_void,
    address: u64,
    displacement: *mut u64,
    symbol: *mut SymbolInfoA,
) -> i32 {
    crate::log::cole_trace_api("SymFromAddr");
    if symbol.is_null() || !is_valid_user_ptr(symbol as usize) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut sym_buf = [0u8; 256];
    let mut mod_buf = [0u8; 128];
    let (sym_addr, disp, slen, mod_base, _) =
        resolve_address_symbol(address, &mut sym_buf, &mut mod_buf);

    (*symbol).Address = sym_addr;
    (*symbol).ModBase = mod_base;
    (*symbol).Size = 64;
    (*symbol).Flags = 0;

    let max_len = ((*symbol).MaxNameLen as usize).max(1).min(512);
    let copy_len = slen.min(max_len - 1);
    (*symbol).NameLen = copy_len as u32;
    let dst = (*symbol).Name.as_mut_ptr();
    memcpy(dst as *mut c_void, sym_buf.as_ptr() as *const c_void, copy_len);
    *dst.add(copy_len) = 0;

    if !displacement.is_null() {
        *displacement = disp;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymFromAddrW(
    _h_process: *mut c_void,
    address: u64,
    displacement: *mut u64,
    symbol: *mut SymbolInfoW,
) -> i32 {
    crate::log::cole_trace_api("SymFromAddrW");
    if symbol.is_null() || !is_valid_user_ptr(symbol as usize) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut sym_buf = [0u8; 256];
    let mut mod_buf = [0u8; 128];
    let (sym_addr, disp, slen, mod_base, _) =
        resolve_address_symbol(address, &mut sym_buf, &mut mod_buf);

    (*symbol).Address = sym_addr;
    (*symbol).ModBase = mod_base;
    (*symbol).Size = 64;
    (*symbol).Flags = 0;

    let max_len = ((*symbol).MaxNameLen as usize).max(1).min(512);
    let copy_len = slen.min(max_len - 1);
    (*symbol).NameLen = copy_len as u32;
    let dst = (*symbol).Name.as_mut_ptr();
    for i in 0..copy_len {
        *dst.add(i) = sym_buf[i] as u16;
    }
    *dst.add(copy_len) = 0;

    if !displacement.is_null() {
        *displacement = disp;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetLineFromAddr64(
    _h_process: *mut c_void,
    dw_addr: u64,
    pdw_displacement: *mut u32,
    line: *mut ImagehlpLine64,
) -> i32 {
    crate::log::cole_trace_api("SymGetLineFromAddr64");
    if line.is_null() || !is_valid_user_ptr(line as usize) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut sym_buf = [0u8; 256];
    let mut mod_buf = [0u8; 128];
    let (sym_addr, disp, _, mod_base, mlen) =
        resolve_address_symbol(dw_addr, &mut sym_buf, &mut mod_buf);

    let fbuf = &mut *LINE_FILENAME_BUF.get();
    if mlen > 0 {
        let n = mlen.min(fbuf.len() - 1);
        fbuf[..n].copy_from_slice(&mod_buf[..n]);
        fbuf[n] = 0;
    } else {
        fbuf[..7].copy_from_slice(b"unknown");
        fbuf[7] = 0;
    }

    (*line).Key = sym_addr as *mut c_void;
    (*line).LineNumber = dw_addr.saturating_sub(mod_base) as u32;
    (*line).FileName = fbuf.as_ptr();
    (*line).Address = dw_addr;

    if !pdw_displacement.is_null() {
        *pdw_displacement = disp as u32;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetLineFromAddrW64(
    _h_process: *mut c_void,
    dw_addr: u64,
    pdw_displacement: *mut u32,
    line: *mut ImagehlpLineW64,
) -> i32 {
    crate::log::cole_trace_api("SymGetLineFromAddrW64");
    if line.is_null() || !is_valid_user_ptr(line as usize) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut sym_buf = [0u8; 256];
    let mut mod_buf = [0u8; 128];
    let (sym_addr, disp, _, mod_base, mlen) =
        resolve_address_symbol(dw_addr, &mut sym_buf, &mut mod_buf);

    let wfbuf = &mut *LINE_FILENAME_WBUF.get();
    let n = mlen.min(wfbuf.len() - 1);
    for i in 0..n {
        wfbuf[i] = mod_buf[i] as u16;
    }
    wfbuf[n] = 0;

    (*line).Key = sym_addr as *mut c_void;
    (*line).LineNumber = dw_addr.saturating_sub(mod_base) as u32;
    (*line).FileName = wfbuf.as_ptr();
    (*line).Address = dw_addr;

    if !pdw_displacement.is_null() {
        *pdw_displacement = disp as u32;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymLoadModule64(
    _h_process: *mut c_void,
    _h_file: *mut c_void,
    image_name: *const u8,
    module_name: *const u8,
    base_of_dll: u64,
    _size_of_dll: u32,
) -> u64 {
    crate::log::cole_trace_api("SymLoadModule64");
    if base_of_dll != 0 {
        set_last_error(0);
        return base_of_dll;
    }
    let name_ptr = if !image_name.is_null() {
        image_name
    } else {
        module_name
    };
    if !name_ptr.is_null() && is_valid_user_ptr(name_ptr as usize) {
        let h = crate::gnu_bridge::gnu_k32_get_module_handle_a(name_ptr);
        if !h.is_null() {
            set_last_error(0);
            return h as u64;
        }
    }
    let peb = current_peb();
    if is_valid_user_ptr(peb as usize) {
        return *(peb.add(0x10) as *const u64);
    }
    0x14000_0000
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymLoadModuleEx(
    h_process: *mut c_void,
    h_file: *mut c_void,
    image_name: *const u8,
    module_name: *const u8,
    base_of_dll: u64,
    dll_size: u32,
    _data: *mut c_void,
    _flags: u32,
) -> u64 {
    crate::log::cole_trace_api("SymLoadModuleEx");
    SymLoadModule64(h_process, h_file, image_name, module_name, base_of_dll, dll_size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymLoadModuleExW(
    _h_process: *mut c_void,
    _h_file: *mut c_void,
    image_name: *const u16,
    module_name: *const u16,
    base_of_dll: u64,
    _dll_size: u32,
    _data: *mut c_void,
    _flags: u32,
) -> u64 {
    crate::log::cole_trace_api("SymLoadModuleExW");
    if base_of_dll != 0 {
        set_last_error(0);
        return base_of_dll;
    }
    let name_ptr = if !image_name.is_null() {
        image_name
    } else {
        module_name
    };
    if !name_ptr.is_null() && is_valid_user_ptr(name_ptr as usize) {
        let h = crate::gnu_bridge::GetModuleHandleW(name_ptr);
        if !h.is_null() {
            set_last_error(0);
            return h as u64;
        }
    }
    0x14000_0000
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymUnloadModule64(_h_process: *mut c_void, _base_of_dll: u64) -> i32 {
    crate::log::cole_trace_api("SymUnloadModule64");
    1
}
}

/// Demangler nativo para símbolos decorados MSVC (`?method@Class@Ns@@...` -> `Ns::Class::method`)
/// y nombres C (`_func` / `@func@8`), copiando intacto si no está decorado.
unsafe fn undecorate_msvc_ascii(decorated: &[u8], out: &mut [u8]) -> usize {
    if decorated.is_empty() || out.is_empty() {
        return 0;
    }
    let cap = out.len() - 1;
    if decorated[0] == b'?' && decorated.len() > 2 {
        // Extraer componentes separados por '@' hasta "@@"
        let mut parts: [&[u8]; 16] = [&[]; 16];
        let mut pcount = 0usize;
        let mut i = 1usize;
        if decorated.get(1) == Some(&b'?') {
            i = 2;
        }
        while i < decorated.len() && pcount < 16 {
            if decorated[i] == b'@' {
                break;
            }
            let start = i;
            while i < decorated.len() && decorated[i] != b'@' {
                i += 1;
            }
            parts[pcount] = &decorated[start..i];
            pcount += 1;
            if i < decorated.len() && decorated[i] == b'@' {
                i += 1;
            }
        }
        if pcount > 0 {
            let mut pos = 0usize;
            for k in (0..pcount).rev() {
                let seg = parts[k];
                if k + 1 < pcount && pos + 2 <= cap {
                    out[pos] = b':';
                    out[pos + 1] = b':';
                    pos += 2;
                }
                let n = seg.len().min(cap.saturating_sub(pos));
                out[pos..pos + n].copy_from_slice(&seg[..n]);
                pos += n;
            }
            out[pos] = 0;
            return pos;
        }
    }

    let n = decorated.len().min(cap);
    out[..n].copy_from_slice(&decorated[..n]);
    out[n] = 0;
    n
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnDecorateSymbolName(
    name: *const u8,
    output_string: *mut u8,
    max_string_length: u32,
    _flags: u32,
) -> u32 {
    crate::log::cole_trace_api("UnDecorateSymbolName");
    if name.is_null() || output_string.is_null() || max_string_length == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let len = strlen(name).min(512);
    let src = core::slice::from_raw_parts(name, len);
    let dst = core::slice::from_raw_parts_mut(output_string, max_string_length as usize);
    let written = undecorate_msvc_ascii(src, dst);
    set_last_error(0);
    written as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnDecorateSymbolNameW(
    name: *const u16,
    output_string: *mut u16,
    max_string_length: u32,
    flags: u32,
) -> u32 {
    crate::log::cole_trace_api("UnDecorateSymbolNameW");
    if name.is_null() || output_string.is_null() || max_string_length == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut in_ascii = [0u8; 512];
    let mut out_ascii = [0u8; 512];
    let mut n = 0usize;
    while n < 510 {
        let w = *name.add(n);
        if w == 0 {
            break;
        }
        in_ascii[n] = if w < 128 { w as u8 } else { b'?' };
        n += 1;
    }
    in_ascii[n] = 0;
    let written = UnDecorateSymbolName(
        in_ascii.as_ptr(),
        out_ascii.as_mut_ptr(),
        512.min(max_string_length),
        flags,
    ) as usize;
    for i in 0..written {
        *output_string.add(i) = out_ascii[i] as u16;
    }
    *output_string.add(written) = 0;
    written as u32
}
}

// `StackWalk64` — Desenrollado nativo de frames x86_64 usando `.pdata` (`gnu_rtl_lookup_function_entry`
// + `gnu_rtl_virtual_unwind`), encadenamiento `RBP` y escaneo seguro de direcciones de retorno en la pila.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn StackWalk64(
    _machine_type: u32,
    _h_process: *mut c_void,
    _h_thread: *mut c_void,
    stack_frame: *mut StackFrame64,
    context_record: *mut c_void,
    _read_memory_routine: *mut c_void,
    _function_table_access_routine: *mut c_void,
    _get_module_base_routine: *mut c_void,
    _translate_address: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("StackWalk64");
    if stack_frame.is_null() || !is_valid_user_ptr(stack_frame as usize) {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    let sf = &mut *stack_frame;
    let ctx = if !context_record.is_null() && is_valid_user_ptr(context_record as usize) {
        context_record as *mut ContextX64
    } else {
        ptr::null_mut()
    };

    // Primera invocación: inicializar AddrPC / AddrFrame / AddrStack desde ContextRecord si hace falta
    if sf.Virtual == 0 {
        sf.Virtual = 1;
        sf.AddrPC.Mode = ADDR_MODE_FLAT;
        sf.AddrFrame.Mode = ADDR_MODE_FLAT;
        sf.AddrStack.Mode = ADDR_MODE_FLAT;
        sf.AddrReturn.Mode = ADDR_MODE_FLAT;

        if !ctx.is_null() {
            if sf.AddrPC.Offset == 0 {
                sf.AddrPC.Offset = (*ctx).rip;
            }
            if sf.AddrStack.Offset == 0 {
                sf.AddrStack.Offset = (*ctx).rsp;
            }
            if sf.AddrFrame.Offset == 0 {
                sf.AddrFrame.Offset = (*ctx).rbp;
            }
        }
        if sf.AddrPC.Offset < 0x10000 {
            return 0;
        }
        sf.FuncTableEntry = SymFunctionTableAccess64(_h_process, sf.AddrPC.Offset);
        return 1;
    }

    // Siguientes invocaciones: avanzar un frame hacia arriba
    let cur_pc = sf.AddrPC.Offset;
    let cur_sp = sf.AddrStack.Offset;
    let cur_fp = sf.AddrFrame.Offset;

    if cur_pc < 0x10000 || cur_sp < 0x10000 || !is_valid_user_ptr(cur_sp as usize) {
        return 0;
    }

    // 1. Intentar desenrollado exacto con `.pdata` (`gnu_rtl_lookup_function_entry` + `gnu_rtl_virtual_unwind`)
    if !ctx.is_null() {
        let mut img_base = 0u64;
        let rf = gnu_rtl_lookup_function_entry(cur_pc, &mut img_base, ptr::null_mut());
        if !rf.is_null() && img_base != 0 {
            (*ctx).rip = cur_pc;
            (*ctx).rsp = cur_sp;
            (*ctx).rbp = cur_fp;
            let mut handler_data: *mut c_void = ptr::null_mut();
            let mut establisher = 0u64;
            let _ = gnu_rtl_virtual_unwind(
                0,
                img_base,
                cur_pc,
                rf,
                ctx,
                &mut handler_data,
                &mut establisher,
                ptr::null_mut(),
            );
            let next_pc = (*ctx).rip;
            let next_sp = (*ctx).rsp;
            if next_pc >= 0x10000 && next_sp > cur_sp && SymGetModuleBase64(_h_process, next_pc) != 0 {
                sf.AddrPC.Offset = next_pc;
                sf.AddrStack.Offset = next_sp;
                sf.AddrFrame.Offset = (*ctx).rbp;
                sf.AddrReturn.Offset = 0;
                sf.FuncTableEntry = SymFunctionTableAccess64(_h_process, next_pc);
                return 1;
            }
        }
    }

    // 2. Fallback: escanear la pila desde `cur_sp` (máximo 64 slots = 512 bytes) buscando la siguiente
    // dirección de retorno válida dentro de un módulo PE o ELF cargado.
    for step in 0..64usize {
        let slot_addr = cur_sp.wrapping_add((step * 8) as u64);
        // No cruzar a una página diferente sin verificar que siga dentro de la ventana de pila
        if step > 0 && (slot_addr & 0xFFF) == 0 {
            break;
        }
        if !is_valid_user_ptr(slot_addr as usize) {
            break;
        }
        let candidate = *(slot_addr as *const u64);
        if candidate >= 0x10000 && candidate != cur_pc {
            let mbase = SymGetModuleBase64(_h_process, candidate);
            if mbase != 0 {
                sf.AddrPC.Offset = candidate;
                sf.AddrStack.Offset = slot_addr + 8;
                sf.AddrFrame.Offset = slot_addr;
                if !ctx.is_null() {
                    (*ctx).rip = candidate;
                    (*ctx).rsp = slot_addr + 8;
                }
                sf.FuncTableEntry = SymFunctionTableAccess64(_h_process, candidate);
                return 1;
            }
        }
    }

    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn StackWalk(
    machine_type: u32,
    h_process: *mut c_void,
    h_thread: *mut c_void,
    stack_frame: *mut StackFrame64,
    context_record: *mut c_void,
    read_memory_routine: *mut c_void,
    function_table_access_routine: *mut c_void,
    get_module_base_routine: *mut c_void,
    translate_address: *mut c_void,
) -> i32 {
    StackWalk64(
        machine_type,
        h_process,
        h_thread,
        stack_frame,
        context_record,
        read_memory_routine,
        function_table_access_routine,
        get_module_base_routine,
        translate_address,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImageNtHeader(base: *mut c_void) -> *mut c_void {
    crate::log::cole_trace_api("ImageNtHeader");
    let b = base as usize;
    if !is_valid_user_ptr(b) {
        return ptr::null_mut();
    }
    let ptr_u8 = b as *const u8;
    if core::ptr::read_unaligned(ptr_u8 as *const u16) != DOS_MAGIC {
        return ptr::null_mut();
    }
    let e_lfanew = core::ptr::read_unaligned(ptr_u8.add(0x3C) as *const u32) as usize;
    if e_lfanew == 0 || e_lfanew > 0x1000 {
        return ptr::null_mut();
    }
    let nt = ptr_u8.add(e_lfanew);
    if core::ptr::read_unaligned(nt as *const u32) != PE_SIGNATURE {
        return ptr::null_mut();
    }
    nt as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImageDirectoryEntryToDataEx(
    base: *mut c_void,
    _mapped_as_image: u8,
    directory_entry: u16,
    size: *mut u32,
    _found_header: *mut *mut c_void,
) -> *mut c_void {
    crate::log::cole_trace_api("ImageDirectoryEntryToDataEx");
    if !size.is_null() {
        *size = 0;
    }
    let nt = ImageNtHeader(base) as *const u8;
    if nt.is_null() || directory_entry >= 16 {
        return ptr::null_mut();
    }
    let opt = nt.add(24);
    if core::ptr::read_unaligned(opt as *const u16) != PE64_OPT_MAGIC {
        return ptr::null_mut();
    }
    let dir = opt.add(0x70 + (directory_entry as usize) * 8);
    let rva = core::ptr::read_unaligned(dir as *const u32) as usize;
    let sz = core::ptr::read_unaligned(dir.add(4) as *const u32);
    if rva == 0 || sz == 0 {
        return ptr::null_mut();
    }
    if !size.is_null() {
        *size = sz;
    }
    (base as *mut u8).add(rva) as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImageDirectoryEntryToData(
    base: *mut c_void,
    mapped_as_image: u8,
    directory_entry: u16,
    size: *mut u32,
) -> *mut c_void {
    ImageDirectoryEntryToDataEx(base, mapped_as_image, directory_entry, size, ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymRegisterFunctionEntryCallback64(
    _h_process: *mut c_void,
    _cb_proc: *mut c_void,
    _user_context: u64,
) -> i32 {
    crate::log::cole_trace_api("SymRegisterFunctionEntryCallback64");
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymRegisterCallback64(
    _h_process: *mut c_void,
    _cb_proc: *mut c_void,
    _user_context: u64,
) -> i32 {
    crate::log::cole_trace_api("SymRegisterCallback64");
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymRegisterCallbackW64(
    _h_process: *mut c_void,
    _cb_proc: *mut c_void,
    _user_context: u64,
) -> i32 {
    crate::log::cole_trace_api("SymRegisterCallbackW64");
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn MiniDumpWriteDump(
    _h_process: *mut c_void,
    _process_id: u32,
    _h_file: *mut c_void,
    _dump_type: u32,
    _exception_param: *mut c_void,
    _user_stream_param: *mut c_void,
    _callback_param: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("MiniDumpWriteDump");
    set_last_error(0);
    1
}
}
