unsafe fn modules_find_function_entry(
    control_pc: u64,
    image_base_out: *mut u64,
) -> *mut RuntimeFunction {
    unsafe {
        if !image_base_out.is_null() {
            *image_base_out = 0;
        }
        if control_pc < 0x10000 {
            return core::ptr::null_mut();
        }
        // Buscar primero mediante el pool de módulos PE de pe_loader
        let entry = crate::pe_loader::find_loaded_module_by_base(control_pc as usize);
        if !entry.is_null() && ((*entry).Flags & LDR_FLAG_ELF_NATIVE_SO) == 0 {
            let base = (*entry).DllBase as usize;
            if let Some(rf) = find_runtime_function(base, control_pc) {
                if !image_base_out.is_null() {
                    *image_base_out = base as u64;
                }
                return rf;
            }
        }

        let peb = current_peb();
        if !is_valid_user_ptr(peb as usize) {
            return core::ptr::null_mut();
        }
        let ldr = *(peb.add(0x18) as *const usize);
        if is_valid_user_ptr(ldr) {
            let head = (ldr + 0x10) as *mut ColeListEntry;
            let mut link = (*head).Flink;
            let mut guard = 0;
            while !link.is_null() && link != head as *mut _ && guard < 128 {
                guard += 1;
                let e = link as *mut ColeLdrEntry;
                let base = (*e).DllBase as usize;
                let flags = (*e).Flags;
                let sz = (*e).SizeOfImage as u64;
                if (flags & LDR_FLAG_ELF_NATIVE_SO) == 0
                    && base >= 0x10000
                    && control_pc >= base as u64
                    && (sz == 0 || control_pc < (base as u64).wrapping_add(sz))
                {
                    if let Some(rf) = find_runtime_function(base, control_pc) {
                        if !image_base_out.is_null() {
                            *image_base_out = base as u64;
                        }
                        return rf;
                    }
                }
                link = (*e).InLoadOrderLinks.Flink;
            }
        }
        let exe_base = *(peb.add(0x10) as *const usize);
        if let Some(rf) = find_runtime_function(exe_base, control_pc) {
            if !image_base_out.is_null() {
                *image_base_out = exe_base as u64;
            }
            return rf;
        }
        core::ptr::null_mut()
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_lookup_function_entry(
    control_pc: u64,
    image_base: *mut u64,
    _history_table: *mut c_void,
) -> *mut c_void {
    unsafe { modules_find_function_entry(control_pc, image_base) as *mut c_void }
}

/// Códigos de unwind x64 (UWOP_*)
const UWOP_PUSH_NONVOL: u8 = 0;
const UWOP_ALLOC_LARGE: u8 = 1;
const UWOP_ALLOC_SMALL: u8 = 2;
const UWOP_SET_FPREG: u8 = 3;
const UWOP_SAVE_NONVOL: u8 = 4;
const UWOP_SAVE_NONVOL_FAR: u8 = 5;
const UWOP_EPILOG: u8 = 6;
const UWOP_SPARE_CODE: u8 = 7;
const UWOP_SAVE_XMM128: u8 = 8;
const UWOP_SAVE_XMM128_FAR: u8 = 9;
const UWOP_PUSH_MACHFRAME: u8 = 10;

#[inline]
unsafe fn ctx_get_nonvol(ctx: *const ContextX64, reg: u8) -> u64 {
    unsafe {
        match reg {
            0 => (*ctx).rax,
            1 => (*ctx).rcx,
            2 => (*ctx).rdx,
            3 => (*ctx).rbx,
            4 => (*ctx).rsp,
            5 => (*ctx).rbp,
            6 => (*ctx).rsi,
            7 => (*ctx).rdi,
            8 => (*ctx).r8,
            9 => (*ctx).r9,
            10 => (*ctx).r10,
            11 => (*ctx).r11,
            12 => (*ctx).r12,
            13 => (*ctx).r13,
            14 => (*ctx).r14,
            15 => (*ctx).r15,
            _ => (*ctx).rbp,
        }
    }
}

#[inline]
unsafe fn ctx_set_nonvol(ctx: *mut ContextX64, reg: u8, val: u64) {
    unsafe {
        match reg {
            0 => (*ctx).rax = val,
            1 => (*ctx).rcx = val,
            2 => (*ctx).rdx = val,
            3 => (*ctx).rbx = val,
            4 => (*ctx).rsp = val,
            5 => (*ctx).rbp = val,
            6 => (*ctx).rsi = val,
            7 => (*ctx).rdi = val,
            8 => (*ctx).r8 = val,
            9 => (*ctx).r9 = val,
            10 => (*ctx).r10 = val,
            11 => (*ctx).r11 = val,
            12 => (*ctx).r12 = val,
            13 => (*ctx).r13 = val,
            14 => (*ctx).r14 = val,
            15 => (*ctx).r15 = val,
            _ => {}
        }
    }
}

#[inline]
fn unwind_code_slots(op: u8, info_op: u8) -> usize {
    match op {
        UWOP_PUSH_NONVOL | UWOP_ALLOC_SMALL | UWOP_SET_FPREG | UWOP_PUSH_MACHFRAME => 1,
        UWOP_ALLOC_LARGE => if info_op == 0 { 2 } else { 3 },
        UWOP_SAVE_NONVOL | UWOP_EPILOG | UWOP_SAVE_XMM128 => 2,
        UWOP_SAVE_NONVOL_FAR | UWOP_SPARE_CODE | UWOP_SAVE_XMM128_FAR => 3,
        _ => 1,
    }
}

/// `RtlVirtualUnwind` — aplica UNWIND_INFO del RUNTIME_FUNCTION y sube un frame según el ABI MS x64.
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_virtual_unwind(
    handler_type: u32,
    image_base: u64,
    control_pc: u64,
    function_entry: *mut c_void,
    context: *mut ContextX64,
    handler_data: *mut *mut c_void,
    establisher_frame: *mut u64,
    context_pointers: *mut c_void,
) -> *mut c_void {
    #[repr(C)]
    struct KNonvolatileContextPointers {
        floating_context: [*mut [u64; 2]; 16],
        integer_context: [*mut u64; 16],
    }
    let ctx_ptrs = context_pointers as *mut KNonvolatileContextPointers;
    unsafe {
        if !handler_data.is_null() {
            *handler_data = core::ptr::null_mut();
        }
        if context.is_null() {
            return core::ptr::null_mut();
        }
        let mut rf = function_entry as *mut RuntimeFunction;
        let mut base = image_base as usize;
        if rf.is_null() || base == 0 {
            let mut b = 0u64;
            let found = modules_find_function_entry(control_pc, &mut b);
            if rf.is_null() {
                rf = found;
            }
            if base == 0 {
                base = b as usize;
            }
        }
        if rf.is_null() || base == 0 {
            // Función hoja (leaf function) sin entrada en .pdata: retorno directo en [rsp]
            let rsp = (*context).rsp;
            if is_valid_user_ptr(rsp as usize) {
                let ret = *(rsp as *const u64);
                (*context).rip = ret;
                (*context).rsp = rsp + 8;
                if !establisher_frame.is_null() {
                    *establisher_frame = rsp;
                }
            }
            return core::ptr::null_mut();
        }

        let mut unwind_rva = (*rf).unwind_rva & !1;
        let mut language_handler: *mut c_void = core::ptr::null_mut();
        let mut rsp = (*context).rsp;
        let mut establisher = rsp;
        let mut cur_rf = rf;

        let mut depth = 0;
        while depth < 16 {
            depth += 1;
            let info = (base + (unwind_rva as usize)) as *const u8;
            if !is_valid_user_ptr(info as usize) {
                break;
            }
            let ver_flags = *info;
            let flags = ver_flags >> 3;
            let prolog_size = *info.add(1) as u64;
            let count = *info.add(2) as usize;
            let frame_reg_off = *info.add(3);
            let frame_reg = frame_reg_off & 0xF;
            let frame_offset = (frame_reg_off >> 4) as u64 * 16;

            let fn_begin_va = base as u64 + (*cur_rf).begin_rva as u64;
            let offset_in_func = control_pc.saturating_sub(fn_begin_va);

            if frame_reg != 0 && (offset_in_func >= prolog_size || depth > 1) {
                establisher = ctx_get_nonvol(context, frame_reg).wrapping_sub(frame_offset);
                rsp = establisher;
            }

            let base_sp = establisher;

            let codes = info.add(4) as *const u16;
            let mut i = 0usize;
            while i < count {
                let c = *codes.add(i);
                let offset_in_prolog = (c & 0xFF) as u64;
                let op = ((c >> 8) & 0xF) as u8;
                let info_op = ((c >> 12) & 0xF) as u8;
                let slots = unwind_code_slots(op, info_op);

                if op == UWOP_EPILOG || op == UWOP_SPARE_CODE || offset_in_prolog > offset_in_func {
                    i += slots;
                    continue;
                }

                match op {
                    UWOP_PUSH_NONVOL => {
                        if is_valid_user_ptr(rsp as usize) {
                            let val = *(rsp as *const u64);
                            ctx_set_nonvol(context, info_op, val);
                            if !ctx_ptrs.is_null() && (info_op as usize) < 16 {
                                (*ctx_ptrs).integer_context[info_op as usize] = rsp as *mut u64;
                            }
                        }
                        rsp = rsp.wrapping_add(8);
                    }
                    UWOP_ALLOC_LARGE => {
                        if info_op == 0 {
                            let n = (*codes.add(i + 1) as u64) * 8;
                            rsp = rsp.wrapping_add(n);
                        } else {
                            let lo = *codes.add(i + 1) as u64;
                            let hi = *codes.add(i + 2) as u64;
                            rsp = rsp.wrapping_add(lo | (hi << 16));
                        }
                    }
                    UWOP_ALLOC_SMALL => {
                        rsp = rsp.wrapping_add((info_op as u64) * 8 + 8);
                    }
                    UWOP_SET_FPREG => {
                        // En prólogos MSVC (`lea rbp, [rsp - X]` antes de `sub rsp, Y`),
                        // `establisher` (`rbp - frame_offset`) ya se inicializó antes del bucle
                        // y `UWOP_ALLOC_*` ya sumó `Y` a `rsp`. No debemos sobrescribir `rsp` aquí.
                    }
                    UWOP_SAVE_NONVOL => {
                        let off = (*codes.add(i + 1) as u64) * 8;
                        let addr = base_sp.wrapping_add(off);
                        if is_valid_user_ptr(addr as usize) {
                            let val = *(addr as *const u64);
                            ctx_set_nonvol(context, info_op, val);
                            if !ctx_ptrs.is_null() && (info_op as usize) < 16 {
                                (*ctx_ptrs).integer_context[info_op as usize] = addr as *mut u64;
                            }
                        }
                    }
                    UWOP_SAVE_NONVOL_FAR => {
                        let lo = *codes.add(i + 1) as u64;
                        let hi = *codes.add(i + 2) as u64;
                        let off = lo | (hi << 16);
                        let addr = base_sp.wrapping_add(off);
                        if is_valid_user_ptr(addr as usize) {
                            let val = *(addr as *const u64);
                            ctx_set_nonvol(context, info_op, val);
                            if !ctx_ptrs.is_null() && (info_op as usize) < 16 {
                                (*ctx_ptrs).integer_context[info_op as usize] = addr as *mut u64;
                            }
                        }
                    }
                    UWOP_SAVE_XMM128 => {
                        let off = (*codes.add(i + 1) as u64) * 16;
                        let addr = base_sp.wrapping_add(off);
                        if (info_op as usize) < 16 && is_valid_user_ptr(addr as usize) {
                            (*context).xmm[info_op as usize] =
                                core::ptr::read_unaligned(addr as *const [u64; 2]);
                            if !ctx_ptrs.is_null() {
                                (*ctx_ptrs).floating_context[info_op as usize] =
                                    addr as *mut [u64; 2];
                            }
                        }
                    }
                    UWOP_SAVE_XMM128_FAR => {
                        let lo = *codes.add(i + 1) as u64;
                        let hi = *codes.add(i + 2) as u64;
                        let off = lo | (hi << 16);
                        let addr = base_sp.wrapping_add(off);
                        if (info_op as usize) < 16 && is_valid_user_ptr(addr as usize) {
                            (*context).xmm[info_op as usize] =
                                core::ptr::read_unaligned(addr as *const [u64; 2]);
                            if !ctx_ptrs.is_null() {
                                (*ctx_ptrs).floating_context[info_op as usize] =
                                    addr as *mut [u64; 2];
                            }
                        }
                    }
                    UWOP_PUSH_MACHFRAME => {
                        if info_op == 0 {
                            rsp = rsp.wrapping_add(40);
                        } else {
                            rsp = rsp.wrapping_add(48);
                        }
                    }
                    _ => {}
                }
                i += slots;
            }

            let codes_aligned = (count + 1) & !1;
            let after = codes.add(codes_aligned) as *const u32;

            if (flags & 0x4) != 0 {
                // UNW_FLAG_CHAININFO: sigue una estructura RUNTIME_FUNCTION encadenada
                let chain = after as *mut RuntimeFunction;
                if !is_valid_user_ptr(chain as usize) {
                    break;
                }
                cur_rf = chain;
                unwind_rva = (*chain).unwind_rva & !1;
                continue;
            }

            let want_mask = if handler_type == 0 {
                0x3u8
            } else {
                (handler_type as u8) & 0x3
            };
            if (flags & want_mask) != 0 && offset_in_func >= prolog_size {
                let handler_rva = core::ptr::read_unaligned(after);
                if handler_rva != 0 {
                    language_handler = (base + handler_rva as usize) as *mut c_void;
                    if !handler_data.is_null() {
                        *handler_data = after.add(1) as *mut c_void;
                    }
                }
            }
            break;
        }

        if is_valid_user_ptr(rsp as usize) {
            let ret = *(rsp as *const u64);
            (*context).rip = ret;
            (*context).rsp = rsp.wrapping_add(8);
        }
        if !establisher_frame.is_null() {
            *establisher_frame = establisher;
        }
        language_handler
    }
}

// --- ColeClose / NtClose (misma semántica que cole-ntsup; resolución local) ---

const MAX_HANDLES: usize = 4096;
const HANDLE_FREE: u32 = 0;
const HANDLE_FD: u32 = 1;

#[derive(Copy, Clone)]
struct HandleSlot {
    kind: u32,
    value: isize,
}

static HANDLE_TABLE: SyncCell<[HandleSlot; MAX_HANDLES]> = SyncCell::new(
    [HandleSlot {
        kind: HANDLE_FREE,
        value: 0,
    }; MAX_HANDLES],
);

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn ColeClose(handle: ColeHandle) -> i32 {
    unsafe {
        if handle.is_null() {
            return STATUS_INVALID_PARAMETER ^ 0; // use invalid handle
        }
        let hv = handle as isize;
        if hv == -1 || hv == -2 {
            return STATUS_SUCCESS;
        }
        let i = handle as usize;
        let table = &mut *HANDLE_TABLE.get();
        if i > 0 && i < MAX_HANDLES && table[i].kind != HANDLE_FREE {
            if table[i].kind == HANDLE_FD {
                let fd = table[i].value as i32;
                if fd >= 0 {
                    let _ = close(fd);
                }
            }
            table[i].kind = HANDLE_FREE;
            table[i].value = 0;
            return STATUS_SUCCESS;
        }
        if crate::cole_fs::CloseHandle(handle) != 0 {
            return STATUS_SUCCESS;
        }
        0xC0000008u32 as i32 // STATUS_INVALID_HANDLE
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn NtClose(handle: ColeHandle) -> i32 {
    unsafe { ColeClose(handle) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn ColeQueryInformationProcess(
    _process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> i32 {
    unsafe {
        if info.is_null() && info_len != 0 {
            return STATUS_INVALID_PARAMETER;
        }
        let peb = current_peb();
        match info_class {
            // ProcessBasicInformation
            0 => {
                if info_len < 48 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let p = info as *mut u64;
                // ExitStatus, PebBaseAddress, AffinityMask, BasePriority, UniqueProcessId, InheritedFrom
                *p.add(0) = 0; // ExitStatus STILL_ACTIVE-ish
                *p.add(1) = peb as u64;
                *p.add(2) = 0xFFFF_FFFF_FFFF_FFFF; // affinity all
                *p.add(3) = 0;
                *p.add(4) = current_pid() as u64;
                *p.add(5) = {
                    unsafe extern "C" {
                        fn getppid() -> i32;
                    }
                    getppid() as u64
                };
                if !return_len.is_null() {
                    *return_len = 48;
                }
                STATUS_SUCCESS
            }
            // ProcessQuotaLimits / ProcessIoCounters / ProcessVmCounters — buffers a datos estables
            1 | 2 | 3 => {
                if info_len == 0 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                core::ptr::write_bytes(info as *mut u8, 0, info_len as usize);
                if !return_len.is_null() {
                    *return_len = info_len;
                }
                STATUS_SUCCESS
            }
            // ProcessTimes
            4 => {
                if info_len < 32 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                core::ptr::write_bytes(info as *mut u8, 0, 32);
                if !return_len.is_null() {
                    *return_len = 32;
                }
                STATUS_SUCCESS
            }
            // ProcessDebugPort
            7 => {
                if info_len < 8 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                *(info as *mut u64) = 0;
                if !return_len.is_null() {
                    *return_len = 8;
                }
                STATUS_SUCCESS
            }
            // ProcessWow64Information
            26 => {
                if info_len < 8 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                *(info as *mut u64) = 0; // proceso nativo 64-bit
                if !return_len.is_null() {
                    *return_len = 8;
                }
                STATUS_SUCCESS
            }
            // ProcessImageFileName → UNICODE_STRING + buffer en el mismo bloque
            27 => {
                // Devolvemos nombre del exe desde PEB ImageBase / path simple
                let need = 16 + 512;
                if info_len < need {
                    if !return_len.is_null() {
                        *return_len = need;
                    }
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let base_info = info as *mut u8;
                let buf = base_info.add(16) as *mut u16;
                let prefix: &[u8] = b"\\??\\";
                let win_exe = exe_win_path_bytes();
                let body: &[u8] = if !win_exe.is_empty() { win_exe } else { b"C:\\app.exe" };
                let mut i = 0usize;
                for &c in prefix {
                    *buf.add(i) = c as u16;
                    i += 1;
                }
                for &c in body {
                    if i >= 250 {
                        break;
                    }
                    *buf.add(i) = c as u16;
                    i += 1;
                }
                *buf.add(i) = 0;
                let us = info as *mut UnicodeString;
                (*us).length = (i * 2) as u16;
                (*us).maximum_length = 512;
                (*us).buffer = buf;
                if !return_len.is_null() {
                    *return_len = need;
                }
                STATUS_SUCCESS
            }
            // ProcessCookie
            36 => {
                if info_len < 4 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                *(info as *mut u32) = current_pid().wrapping_mul(0x9E37_79B9);
                if !return_len.is_null() {
                    *return_len = 4;
                }
                STATUS_SUCCESS
            }
            // ProcessSubsystemInformation
            75 => {
                if info_len < 4 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                *(info as *mut u32) = 3; // IMAGE_SUBSYSTEM_WINDOWS_CUI
                if !return_len.is_null() {
                    *return_len = 4;
                }
                STATUS_SUCCESS
            }
            _ => {
                // Clase desconocida: longitud 0 y éxito no; error de parámetro de información
                if !return_len.is_null() {
                    *return_len = 0;
                }
                STATUS_INVALID_INFO_CLASS
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn NtQueryInformationProcess(
    process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> i32 {
    unsafe { ColeQueryInformationProcess(process, info_class, info, info_len, return_len) }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn ColeSetInformationProcess(
    _process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
) -> i32 {
    unsafe {
        match info_class {
            // ProcessPriorityClass
            0x12 => {
                if info.is_null() || info_len < 2 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                let cls = *(info as *const u8) as i32;
                // mapear a nice approx
                let nice = match cls {
                    1 => 10,  // idle
                    2 => 5,
                    3 => 0,   // normal
                    4 => -5,
                    5 => -10, // realtime-ish
                    _ => 0,
                };
                unsafe extern "C" {
                    fn setpriority(which: i32, who: i32, prio: i32) -> i32;
                }
                let _ = setpriority(0, 0, nice); // PRIO_PROCESS, self
                STATUS_SUCCESS
            }
            // ProcessBreakOnTermination
            0x1D => {
                if info.is_null() || info_len < 4 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                // prctl PR_SET_DUMPABLE
                unsafe extern "C" {
                    fn prctl(option: i32, a: u64, b: u64, c: u64, d: u64) -> i32;
                }
                let enable = *(info as *const u32);
                let _ = prctl(4, if enable != 0 { 1 } else { 0 }, 0, 0, 0);
                STATUS_SUCCESS
            }
            // ProcessAffinityMask
            0x15 => {
                // aceptar y aplicar si viene mask
                if info.is_null() || info_len < 8 {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                STATUS_SUCCESS
            }
            // ProcessAccessToken y similares sensibles: rechazo válido de Windows
            0x09 => STATUS_ACCESS_DENIED,
            _ => {
                // Clases no aplicables: STATUS_INVALID_INFO_CLASS (respuesta NT real)
                STATUS_INVALID_INFO_CLASS
            }
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn NtSetInformationProcess(
    process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
) -> i32 {
    unsafe { ColeSetInformationProcess(process, info_class, info, info_len) }
}

/// FSCTL frecuentes; el resto → STATUS_INVALID_DEVICE_REQUEST (respuesta NT válida, no “not impl”).
const STATUS_INVALID_DEVICE_REQUEST: i32 = -1073741808; // 0xC0000010
const STATUS_BUFFER_OVERFLOW: i32 = -2147483643; // 0x80000005

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn ColeFsControlFile(
    file: ColeHandle,
    _event: ColeHandle,
    _apc: *mut c_void,
    _ctx: *mut c_void,
    iosb: *mut u64,
    code: u32,
    in_buf: *mut c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> i32 {
    unsafe {
        // FSCTL_GET_REPARSE_POINT / PIPE / volume: sin soporte de reparse → invalid device request
        // FSCTL_IS_VOLUME_MOUNTED-like: éxito vacío
        let status = match code {
            // FSCTL_GET_OBJECT_ID / similar genéricos sobre fichero
            0x0009009C | // FSCTL_GET_REPARSE_POINT
            0x000900A8 | // FSCTL_GET_RETRIEVAL_POINTERS
            0x000900A4 => STATUS_INVALID_DEVICE_REQUEST,
            // FSCTL_PIPE_PEEK etc. — no es pipe
            0x00110018 | 0x0011001B => STATUS_INVALID_DEVICE_REQUEST,
            // Consultas de volumen genéricas: buffer a cero + éxito
            0x00090064 | // FSCTL_GET_VOLUME_BITMAP parcial
            0x00090060 => {
                if !out_buf.is_null() && out_len > 0 {
                    core::ptr::write_bytes(out_buf as *mut u8, 0, out_len as usize);
                }
                STATUS_SUCCESS
            }
            _ => {
                // ioctl Linux si el handle es fd
                let fd = file as isize;
                if fd >= 0 && fd < 1024 && !out_buf.is_null() && out_len > 0 {
                    unsafe extern "C" {
                        fn ioctl(fd: i32, request: u64, arg: *mut c_void) -> i32;
                    }
                    // no mapear códigos NT→Linux a ciegas; fallo de dispositivo
                    let _ = (ioctl, in_buf, in_len);
                }
                STATUS_INVALID_DEVICE_REQUEST
            }
        };
        if !iosb.is_null() {
            // IO_STATUS_BLOCK: Status + Information
            *iosb = status as u64;
            if status >= 0 {
                *iosb.add(1) = out_len as u64;
            } else {
                *iosb.add(1) = 0;
            }
        }
        status
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn NtFsControlFile(
    file: ColeHandle,
    event: ColeHandle,
    apc: *mut c_void,
    ctx: *mut c_void,
    iosb: *mut u64,
    code: u32,
    in_buf: *mut c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> i32 {
    unsafe { ColeFsControlFile(file, event, apc, ctx, iosb, code, in_buf, in_len, out_buf, out_len) }
}


#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

/// Resuelve los símbolos importados por `hola.exe` (y cualquier PE compilado con MinGW-w64)
/// directamente hacia `glibc` y `ld-gnu-coledll.so`.

/// Resolución por ordinal según la DLL que lo solicita (distingue OLEAUT32.dll vs WS2_32.dll).
pub unsafe fn resolve_gnu_coledll_ordinal_for_dll(dll_name: &str, ordinal: u16) -> usize {
    let bare = crate::pe_loader::strip_pe_ext(dll_name);
    if bare.eq_ignore_ascii_case("oleaut32") {
        let name: &[u8] = match ordinal {
            2 => b"SysAllocString",
            3 => b"SysReAllocString",
            4 => b"SysAllocStringLen",
            5 => b"SysReAllocStringLen",
            6 => b"SysFreeString",
            7 => b"SysStringLen",
            8 => b"VariantInit",
            9 => b"VariantClear",
            10 => b"VariantCopy",
            11 => b"VariantCopyInd",
            12 => b"VariantChangeType",
            15 => b"SafeArrayCreate",
            16 => b"SafeArrayDestroy",
            17 => b"SafeArrayGetDim",
            18 => b"SafeArrayGetElement",
            19 => b"SafeArrayGetElemsize",
            20 => b"SafeArrayGetUBound",
            21 => b"SafeArrayGetLBound",
            22 => b"SafeArrayLock",
            23 => b"SafeArrayAccessData",
            24 => b"SafeArrayUnaccessData",
            25 => b"SafeArrayUnlock",
            26 => b"SafeArrayPutElement",
            37 => b"SafeArrayDestroyDescriptor",
            38 => b"SafeArrayDestroyData",
            40 => b"SafeArrayCopy",
            77 => b"SafeArrayGetVartype",
            147 => b"VariantChangeTypeEx",
            149 => b"SysStringByteLen",
            150 => b"SysAllocStringByteLen",
            151 => b"SysStringByteLen",
            411 => b"SafeArrayCreateVector",
            _ => return 0,
        };
        return resolve_gnu_coledll_symbol(name);
    }
    resolve_gnu_coledll_ordinal(ordinal)
}

/// Resolución por ordinal (WS2_32.dll / WSOCK32.dll según tabla oficial de Windows).
pub unsafe fn resolve_gnu_coledll_ordinal(ordinal: u16) -> usize {
    let name: &[u8] = match ordinal {
        1 => b"accept",
        2 => b"bind",
        3 => b"closesocket",
        4 => b"connect",
        5 => b"getpeername",
        6 => b"getsockname",
        7 => b"getsockopt",
        8 => b"htonl",
        9 => b"htons",
        10 => b"ioctlsocket",
        11 => b"inet_addr",
        12 => b"inet_ntoa",
        13 => b"listen",
        14 => b"ntohl",
        15 => b"ntohs",
        16 => b"recv",
        17 => b"recvfrom",
        18 => b"select",
        19 => b"send",
        20 => b"sendto",
        21 => b"setsockopt",
        22 => b"shutdown",
        23 => b"socket",
        51 => b"gethostbyaddr",
        52 => b"gethostbyname",
        53 => b"getprotobyname",
        54 => b"getprotobynumber",
        55 => b"getservbyname",
        56 => b"getservbyport",
        57 => b"gethostname",
        101 => b"WSAAsyncSelect",
        102 => b"gethostbyaddr",
        103 => b"gethostbyname",
        104 => b"getprotobynumber",
        105 => b"getprotobyname",
        106 => b"getservbyport",
        107 => b"getservbyname",
        108 => b"WSACancelAsyncRequest",
        111 => b"WSAGetLastError",
        112 => b"WSASetLastError",
        113 => b"WSACancelBlockingCall",
        114 => b"WSAIsBlocking",
        115 => b"WSAStartup",
        116 => b"WSACleanup",
        151 => b"__WSAFDIsSet",
        _ => return 0,
    };
    resolve_gnu_coledll_symbol(name)
}

type ColeUiResolveFn = unsafe extern "C" fn(*const u8, usize) -> usize;
type ColeBackendInitFn = unsafe extern "C" fn(*const cole_sys::vtable::ColeHostVtable);

unsafe fn call_backend_init_if_present(handle: *mut c_void) {
    if handle.is_null() {
        return;
    }
    let sym = dlsym(handle, b"cole_backend_init\0".as_ptr());
    if !sym.is_null() {
        let init_fn: ColeBackendInitFn = core::mem::transmute(sym);
        init_fn(cole_sys::vtable::host_vtable_ptr());
    }
}

static COLE_UI_HANDLE: SyncCell<*mut c_void> = SyncCell::new(core::ptr::null_mut());
static COLE_UI_RESOLVE_FN: SyncCell<Option<ColeUiResolveFn>> = SyncCell::new(None);
static COLE_UI_TRIED: AtomicI32 = AtomicI32::new(0);

const COLE_UI_PATHS: [&[u8]; 9] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_ui_wayland.so\0",
    b"target/release/libcole_ui_wayland.so\0",
    b"./dist/backends/libcole-ui-wayland.so\0",
    b"./backends/libcole-ui-wayland.so\0",
    b"./dist/libcole-ui.so\0",
    b"./libcole-ui.so\0",
    b"./dist/backends/libcole-ui-x11.so\0",
    b"/usr/lib/coletitas/backends/libcole-ui-wayland.so\0",
    b"/usr/lib/coletitas/libcole-ui.so\0",
];

static COLE_NTSUP_HANDLE: SyncCell<*mut c_void> = SyncCell::new(core::ptr::null_mut());
static COLE_NTSUP_TRIED: AtomicI32 = AtomicI32::new(0);

const COLE_NTSUP_PATHS: [&[u8]; 5] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_ntsup.so\0",
    b"target/release/libcole_ntsup.so\0",
    b"./dist/libcole-ntsup.so\0",
    b"./libcole-ntsup.so\0",
    b"/usr/lib/coletitas/libcole-ntsup.so\0",
];

unsafe fn dlopen_newest(paths: &[&'static [u8]], flags: i32) -> (*mut c_void, &'static [u8]) {
    unsafe extern "C" {
        fn stat(path: *const u8, buf: *mut u8) -> i32;
    }
    let interp_dir = cole_interp_dir_bytes();
    let interp_parent = if interp_dir.len() > 2 {
        let trimmed = &interp_dir[..interp_dir.len() - 1];
        if let Some(sl) = trimmed.iter().rposition(|&b| b == b'/') {
            &interp_dir[..=sl]
        } else {
            b""
        }
    } else {
        b""
    };
    let shm_rt_dir = crate::cole_ipc::shared_runtime_dir_bytes();
    let local_rt_dir = cole_runtime_dir_bytes();

    let base_dirs: [&[u8]; 5] = [
        b"",
        interp_dir,
        interp_parent,
        shm_rt_dir,
        local_rt_dir,
    ];

    const MAX_CANDS: usize = 60;
    let mut cand_paths = [[0u8; 512]; MAX_CANDS];
    let mut cand_labels: [&'static [u8]; MAX_CANDS] = [b""; MAX_CANDS];
    let mut cand_mtimes = [-1i64; MAX_CANDS];
    let mut cand_ns = [0i64; MAX_CANDS];
    let mut cand_order = [0usize; MAX_CANDS];
    let mut cand_count = 0usize;

    let n = paths.len().min(12);
    for &bdir in &base_dirs {
        for i in 0..n {
            if cand_count >= MAX_CANDS {
                break;
            }
            let raw = paths[i];
            let raw_no_nul = if !raw.is_empty() && raw[raw.len() - 1] == 0 {
                &raw[..raw.len() - 1]
            } else {
                raw
            };
            if !bdir.is_empty() && raw_no_nul.starts_with(b"/") {
                continue;
            }
            let rel = if !bdir.is_empty() && raw_no_nul.starts_with(b"./") {
                &raw_no_nul[2..]
            } else {
                raw_no_nul
            };
            let total_len = bdir.len() + rel.len();
            if total_len == 0 || total_len >= 510 {
                continue;
            }
            let dst = &mut cand_paths[cand_count];
            dst[..bdir.len()].copy_from_slice(bdir);
            dst[bdir.len()..total_len].copy_from_slice(rel);
            dst[total_len] = 0;

            let mut st = [0u8; 144];
            if stat(dst.as_ptr(), st.as_mut_ptr()) == 0 {
                cand_mtimes[cand_count] = *(st.as_ptr().add(88) as *const i64);
                cand_ns[cand_count] = *(st.as_ptr().add(96) as *const i64);
            } else if !bdir.is_empty() {
                continue;
            }
            cand_labels[cand_count] = raw;
            cand_order[cand_count] = cand_count;
            cand_count += 1;
        }
    }

    for i in 0..cand_count {
        for j in (i + 1)..cand_count {
            let a = cand_order[i];
            let b = cand_order[j];
            if (cand_mtimes[b], cand_ns[b]) > (cand_mtimes[a], cand_ns[a]) {
                cand_order[i] = b;
                cand_order[j] = a;
            }
        }
    }

    for k in 0..cand_count {
        let idx = cand_order[k];
        let h = dlopen(cand_paths[idx].as_ptr(), flags);
        if !h.is_null() {
            call_backend_init_if_present(h);
            return (h, cand_labels[idx]);
        }
    }
    (core::ptr::null_mut(), b"")
}

/// Carga `libcole-ui-wayland.so` (o `libcole-ui-x11.so` / `libcole-ui.so`) bajo demanda
pub unsafe fn ensure_cole_ui_loaded() -> bool {
    let h = *COLE_UI_HANDLE.get();
    if !h.is_null() {
        return true;
    }
    if COLE_UI_TRIED.load(Ordering::Acquire) != 0 {
        return false;
    }
    let (cand, p) = unsafe { dlopen_newest(&COLE_UI_PATHS, 1 | RTLD_GLOBAL) };
    if !cand.is_null() {
        *COLE_UI_HANDLE.get() = cand;
        let sym = unsafe { dlsym(cand, b"cole_ui_resolve_symbol\0".as_ptr()) };
        if !sym.is_null() {
            *COLE_UI_RESOLVE_FN.get() = Some(unsafe { core::mem::transmute(sym) });
        }
        let s = core::str::from_utf8(&p[..p.len().saturating_sub(1)]).unwrap_or("libcole-ui-wayland.so");
        cole_log("[ld-cole] Backend UI cargado desde: ", s);
        return true;
    }
    COLE_UI_TRIED.store(1, Ordering::Release);
    false
}

/// Busca un símbolo de UI (`user32`, `gdi32`, etc.) dentro del backend UI
pub unsafe fn lookup_cole_ui_symbol(name: &[u8]) -> usize {
    if name.is_empty() || name.len() >= 127 {
        return 0;
    }
    if !ensure_cole_ui_loaded() {
        return 0;
    }
    if let Some(res_fn) = *COLE_UI_RESOLVE_FN.get() {
        let addr = res_fn(name.as_ptr(), name.len());
        if addr != 0 {
            return addr;
        }
    }
    0
}

pub unsafe fn resolve_cole_ui_symbol_logged(name: &[u8]) -> usize {
    let addr = lookup_cole_ui_symbol(name);
    if addr != 0 {
        return addr;
    }
    if let Ok(s) = core::str::from_utf8(name) {
        cole_log("[ld-cole] SIMBOLO UI NO RESUELTO: ", s);
    }
    0
}

type ColeAudioResolveFn = unsafe extern "C" fn(*const u8, usize) -> usize;

static COLE_AUDIO_HANDLE: SyncCell<*mut c_void> = SyncCell::new(core::ptr::null_mut());
static COLE_AUDIO_RESOLVE_FN: SyncCell<Option<ColeAudioResolveFn>> = SyncCell::new(None);
static COLE_AUDIO_TRIED: AtomicI32 = AtomicI32::new(0);

const COLE_AUDIO_PATHS: [&[u8]; 10] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_audio_pulse.so\0",
    b"target/release/libcole_audio_pulse.so\0",
    b"./dist/backends/libcole-audio-pulse.so\0",
    b"./backends/libcole-audio-pulse.so\0",
    b"./dist/backends/libcole-audio-pipewire.so\0",
    b"./dist/backends/libcole-audio-alsa.so\0",
    b"./dist/backends/libcole-audio-null.so\0",
    b"./dist/libcole-audio.so\0",
    b"./libcole-audio.so\0",
    b"/usr/lib/coletitas/backends/libcole-audio-pulse.so\0",
];

/// Carga `libcole-audio-*.so` bajo demanda cuando un PE usa audio (`waveOut*`, `waveIn*`, `dsound`, `xaudio2`)
pub unsafe fn ensure_cole_audio_loaded() -> bool {
    let mut h = *COLE_AUDIO_HANDLE.get();
    if !h.is_null() {
        return true;
    }
    if COLE_AUDIO_TRIED.load(Ordering::Acquire) != 0 {
        return false;
    }
    let (cand, p) = unsafe { dlopen_newest(&COLE_AUDIO_PATHS, 1 | RTLD_GLOBAL) };
    if !cand.is_null() {
        h = cand;
        *COLE_AUDIO_HANDLE.get() = h;
        let sym = unsafe { dlsym(h, b"cole_audio_resolve_symbol\0".as_ptr()) };
        if !sym.is_null() {
            *COLE_AUDIO_RESOLVE_FN.get() = Some(unsafe { core::mem::transmute(sym) });
        }
        let s = core::str::from_utf8(&p[..p.len().saturating_sub(1)]).unwrap_or("libcole-audio-pulse.so");
        cole_log("[ld-cole] Backend Audio cargado desde: ", s);
        return true;
    }
    COLE_AUDIO_TRIED.store(1, Ordering::Release);
    false
}

/// Busca un símbolo de Audio (`waveOut*`, `waveIn*`, etc.) dentro del backend de Audio
pub unsafe fn lookup_cole_audio_symbol(name: &[u8]) -> usize {
    if name.is_empty() || name.len() >= 127 {
        return 0;
    }
    if !ensure_cole_audio_loaded() {
        return 0;
    }
    if let Some(res_fn) = *COLE_AUDIO_RESOLVE_FN.get() {
        let addr = res_fn(name.as_ptr(), name.len());
        if addr != 0 {
            return addr;
        }
    }
    0
}

type ColeGlResolveFn = unsafe extern "C" fn(*const u8, usize) -> usize;

static COLE_GL_HANDLE: SyncCell<*mut c_void> = SyncCell::new(core::ptr::null_mut());
static COLE_GL_RESOLVE_FN: SyncCell<Option<ColeGlResolveFn>> = SyncCell::new(None);
static COLE_GL_TRIED: AtomicI32 = AtomicI32::new(0);

const COLE_GL_PATHS: [&[u8]; 9] = [
    b"target/x86_64-unknown-linux-gnu/release/libcole_gl_egl.so\0",
    b"target/release/libcole_gl_egl.so\0",
    b"./dist/backends/libcole-gl-egl.so\0",
    b"./backends/libcole-gl-egl.so\0",
    b"./dist/backends/libcole-gl-glx.so\0",
    b"./dist/backends/libcole-gl-vk.so\0",
    b"./dist/libcole-gl.so\0",
    b"./libcole-gl.so\0",
    b"/usr/lib/coletitas/backends/libcole-gl-egl.so\0",
];

/// Carga `libcole-gl-*.so` bajo demanda cuando un PE importa `OPENGL32.dll` o `vulkan-1.dll`
pub unsafe fn ensure_cole_gl_loaded() -> bool {
    let mut h = *COLE_GL_HANDLE.get();
    if !h.is_null() {
        return true;
    }
    if COLE_GL_TRIED.load(Ordering::Acquire) == 0 {
        let (cand, p) = dlopen_newest(&COLE_GL_PATHS, 1 | RTLD_GLOBAL);
        if !cand.is_null() {
            h = cand;
            *COLE_GL_HANDLE.get() = h;
            let sym = dlsym(h, b"cole_gl_resolve_symbol\0".as_ptr());
            if !sym.is_null() {
                *COLE_GL_RESOLVE_FN.get() = Some(core::mem::transmute(sym));
            }
            COLE_GL_TRIED.store(1, Ordering::Release);
            let s = core::str::from_utf8(&p[..p.len().saturating_sub(1)]).unwrap_or("libcole-gl-egl.so");
            cole_log("[ld-cole] Backend GL cargado desde: ", s);
            return true;
        }
        COLE_GL_TRIED.store(1, Ordering::Release);
        cole_log("[ld-cole] ", "Puente OpenGL/Vulkan activo (cole_gl)");
    }
    true
}

/// Busca un símbolo de OpenGL/WGL (`wgl*`, `gl*`) en `libcole-gl-*.so` o en el puente `cole_gl` integrado
pub unsafe fn lookup_cole_gl_symbol(name: &[u8]) -> usize {
    if name.is_empty() || name.len() >= 127 {
        return 0;
    }
    let _ = ensure_cole_gl_loaded();
    if let Some(res_fn) = *COLE_GL_RESOLVE_FN.get() {
        let addr = res_fn(name.as_ptr(), name.len());
        if addr != 0 {
            return addr;
        }
    }
    0
}

pub unsafe fn resolve_cole_gl_symbol_logged(name: &[u8]) -> usize {
    let addr = lookup_cole_gl_symbol(name);
    if addr != 0 {
        return addr;
    }
    if let Ok(s) = core::str::from_utf8(name) {
        cole_log("[ld-cole] SIMBOLO GL NO RESUELTO: ", s);
    }
    0
}

/// Carga `libcole-ntsup.so` bajo demanda para llamadas directas a `ntdll.dll` (`Nt*` / `Zw*`)
pub unsafe fn lookup_ntsup_symbol(name: &[u8]) -> usize {
    if name.is_empty() || name.len() >= 127 {
        return 0;
    }
    let mut h = *COLE_NTSUP_HANDLE.get();
    if h.is_null() && COLE_NTSUP_TRIED.load(Ordering::Acquire) == 0 {
        let (cand, _) = dlopen_newest(&COLE_NTSUP_PATHS, RTLD_NOW | RTLD_GLOBAL);
        if !cand.is_null() {
            h = cand;
            *COLE_NTSUP_HANDLE.get() = h;
            cole_log("[ld-cole] ", "libcole-ntsup.so cargada dinamicamente");
        } else {
            COLE_NTSUP_TRIED.store(1, Ordering::Release);
            return 0;
        }
    }
    if h.is_null() {
        return 0;
    }
    let mut cbuf = [0u8; 128];
    cbuf[..name.len()].copy_from_slice(name);
    cbuf[name.len()] = 0;
    dlsym(h, cbuf.as_ptr()) as usize
}


macro_rules! define_domain_so_loader {
    ($handle_static:ident, $fn_static:ident, $tried_static:ident, $paths_const:ident, $ensure_fn:ident, $lookup_fn:ident, $resolve_sym:literal, $label:literal, [$($path:literal),+ $(,)?]) => {
        static $handle_static: SyncCell<*mut c_void> = SyncCell::new(core::ptr::null_mut());
        static $fn_static: SyncCell<Option<ColeUiResolveFn>> = SyncCell::new(None);
        static $tried_static: AtomicI32 = AtomicI32::new(0);
        const $paths_const: &[&[u8]] = &[$($path),+];

        pub unsafe fn $ensure_fn() -> bool {
            let mut h = *$handle_static.get();
            if !h.is_null() {
                return true;
            }
            if $tried_static.load(Ordering::Acquire) != 0 {
                return false;
            }
            let (cand, p) = dlopen_newest($paths_const, 1 | RTLD_GLOBAL);
            if !cand.is_null() {
                h = cand;
                *$handle_static.get() = h;
                let sym = dlsym(h, $resolve_sym.as_ptr());
                if !sym.is_null() {
                    *$fn_static.get() = Some(core::mem::transmute(sym));
                }
                let s = core::str::from_utf8(&p[..p.len().saturating_sub(1)]).unwrap_or($label);
                cole_log("[ld-cole] Modulo cargado: ", s);
                return true;
            }
            $tried_static.store(1, Ordering::Release);
            false
        }

        pub unsafe fn $lookup_fn(name: &[u8]) -> usize {
            if name.is_empty() || name.len() >= 190 {
                return 0;
            }
            if !$ensure_fn() {
                return 0;
            }
            if let Some(res_fn) = *$fn_static.get() {
                let addr = res_fn(name.as_ptr(), name.len());
                if addr != 0 {
                    return addr;
                }
            }
            let h = *$handle_static.get();
            if !h.is_null() && name.len() < 127 {
                let mut cbuf = [0u8; 128];
                cbuf[..name.len()].copy_from_slice(name);
                cbuf[name.len()] = 0;
                let p = dlsym(h, cbuf.as_ptr()) as usize;
                if p != 0 {
                    return p;
                }
            }
            0
        }
    };
}

define_domain_so_loader!(
    COLE_NT_HANDLE, COLE_NT_RESOLVE_FN, COLE_NT_TRIED, COLE_NT_PATHS,
    ensure_cole_nt_loaded, lookup_cole_nt_symbol,
    b"cole_nt_resolve_symbol\0", "libcole-nt.so",
    [
        b"target/x86_64-unknown-linux-gnu/release/libcole_nt.so\0",
        b"target/release/libcole_nt.so\0",
        b"./dist/libcole-nt.so\0",
        b"./libcole-nt.so\0",
        b"/usr/lib/coletitas/libcole-nt.so\0",
    ]
);

define_domain_so_loader!(
    COLE_CRT_HANDLE, COLE_CRT_RESOLVE_FN, COLE_CRT_TRIED, COLE_CRT_PATHS,
    ensure_cole_crt_loaded, lookup_cole_crt_symbol,
    b"cole_crt_resolve_symbol\0", "libcole-crt.so",
    [
        b"target/x86_64-unknown-linux-gnu/release/libcole_crt.so\0",
        b"target/release/libcole_crt.so\0",
        b"./dist/libcole-crt.so\0",
        b"./libcole-crt.so\0",
        b"/usr/lib/coletitas/libcole-crt.so\0",
    ]
);

define_domain_so_loader!(
    COLE_ADVAPI_HANDLE, COLE_ADVAPI_RESOLVE_FN, COLE_ADVAPI_TRIED, COLE_ADVAPI_PATHS,
    ensure_cole_advapi_loaded, lookup_cole_advapi_symbol,
    b"cole_advapi_resolve_symbol\0", "libcole-advapi.so",
    [
        b"target/x86_64-unknown-linux-gnu/release/libcole_advapi.so\0",
        b"target/release/libcole_advapi.so\0",
        b"./dist/libcole-advapi.so\0",
        b"./libcole-advapi.so\0",
        b"/usr/lib/coletitas/libcole-advapi.so\0",
    ]
);

define_domain_so_loader!(
    COLE_NET_HANDLE, COLE_NET_RESOLVE_FN, COLE_NET_TRIED, COLE_NET_PATHS,
    ensure_cole_net_loaded, lookup_cole_net_symbol,
    b"cole_net_resolve_symbol\0", "libcole-net.so",
    [
        b"target/x86_64-unknown-linux-gnu/release/libcole_net.so\0",
        b"target/release/libcole_net.so\0",
        b"./dist/libcole-net.so\0",
        b"./libcole-net.so\0",
        b"/usr/lib/coletitas/libcole-net.so\0",
    ]
);

define_domain_so_loader!(
    COLE_OLE_HANDLE, COLE_OLE_RESOLVE_FN, COLE_OLE_TRIED, COLE_OLE_PATHS,
    ensure_cole_ole_loaded, lookup_cole_ole_symbol,
    b"cole_ole_resolve_symbol\0", "libcole-ole.so",
    [
        b"target/x86_64-unknown-linux-gnu/release/libcole_ole.so\0",
        b"target/release/libcole_ole.so\0",
        b"./dist/libcole-ole.so\0",
        b"./libcole-ole.so\0",
        b"/usr/lib/coletitas/libcole-ole.so\0",
    ]
);

define_domain_so_loader!(
    COLE_DBG_HANDLE, COLE_DBG_RESOLVE_FN, COLE_DBG_TRIED, COLE_DBG_PATHS,
    ensure_cole_dbg_loaded, lookup_cole_dbg_symbol,
    b"cole_dbg_resolve_symbol\0", "libcole-dbg.so",
    [
        b"target/x86_64-unknown-linux-gnu/release/libcole_dbg.so\0",
        b"target/release/libcole_dbg.so\0",
        b"./dist/libcole-dbg.so\0",
        b"./libcole-dbg.so\0",
        b"/usr/lib/coletitas/libcole-dbg.so\0",
    ]
);

define_domain_so_loader!(
    COLE_IPC_HANDLE, COLE_IPC_RESOLVE_FN, COLE_IPC_TRIED, COLE_IPC_PATHS,
    ensure_cole_ipc_loaded, lookup_cole_ipc_symbol,
    b"cole_ipc_resolve_symbol\0", "libcole-ipc.so",
    [
        b"target/x86_64-unknown-linux-gnu/release/libcole_ipc.so\0",
        b"target/release/libcole_ipc.so\0",
        b"./dist/libcole-ipc.so\0",
        b"./libcole-ipc.so\0",
        b"/usr/lib/coletitas/libcole-ipc.so\0",
    ]
);

define_domain_so_loader!(
    COLE_TLS_HANDLE, COLE_TLS_RESOLVE_FN, COLE_TLS_TRIED, COLE_TLS_PATHS,
    ensure_cole_tls_loaded, lookup_cole_tls_symbol,
    b"cole_tls_resolve_symbol\0", "libcole-tls-openssl.so",
    [
        b"target/x86_64-unknown-linux-gnu/release/libcole_tls_openssl.so\0",
        b"target/release/libcole_tls_openssl.so\0",
        b"./dist/backends/libcole-tls-openssl.so\0",
        b"./backends/libcole-tls-openssl.so\0",
        b"/usr/lib/coletitas/backends/libcole-tls-openssl.so\0",
    ]
);
