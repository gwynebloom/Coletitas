
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveVectoredExceptionHandler(handle: *mut c_void) -> u32 {
    crate::log::cole_trace_api("RemoveVectoredExceptionHandler");
    let h = handle as usize;
    if h == 0 {
        return 0;
    }
    let arr = &mut *VEH_HANDLERS.get();
    for i in 0..MAX_VEH {
        if arr[i] == h {
            arr[i] = 0;
            return 1;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AddVectoredContinueHandler(
    first: u32,
    handler: usize,
) -> *mut c_void {
    crate::log::cole_trace_api("AddVectoredContinueHandler");
    if handler == 0 {
        return ptr::null_mut();
    }
    let arr = &mut *VCH_HANDLERS.get();
    if first != 0 {
        for i in (1..MAX_VEH).rev() {
            arr[i] = arr[i - 1];
        }
        arr[0] = handler;
        return handler as *mut c_void;
    }
    for i in 0..MAX_VEH {
        if arr[i] == 0 {
            arr[i] = handler;
            return handler as *mut c_void;
        }
    }
    handler as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RemoveVectoredContinueHandler(handle: *mut c_void) -> u32 {
    crate::log::cole_trace_api("RemoveVectoredContinueHandler");
    let h = handle as usize;
    if h == 0 {
        return 0;
    }
    let arr = &mut *VCH_HANDLERS.get();
    for i in 0..MAX_VEH {
        if arr[i] == h {
            arr[i] = 0;
            return 1;
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn UnhandledExceptionFilter(ptrs: *mut ExceptionPointers) -> i32 {
    crate::log::cole_trace_api("UnhandledExceptionFilter");
    // EXCEPTION_EXECUTE_HANDLER = 1, CONTINUE_SEARCH = 0, CONTINUE_EXECUTION = -1
    let f = UEF.load(Ordering::Acquire);
    if f != 0 {
        type Filter = cole_sys::cole_winapi_ty!(unsafe fn(*mut ExceptionPointers) -> i32);
        let filter: Filter = core::mem::transmute(f);
        return filter(ptrs);
    }
    1
}
}

/// Implementación real de `RaiseException` tras capturar el `ContextX64` exacto del llamador.
const MAX_RAISE_CTX_SLOTS: usize = 64;
static RAISE_CTX_KEYS: crate::SyncCell<[usize; MAX_RAISE_CTX_SLOTS]> =
    crate::SyncCell::new([0; MAX_RAISE_CTX_SLOTS]);
static RAISE_CTX_VALS: crate::SyncCell<[*mut crate::gnu_bridge::ContextX64; MAX_RAISE_CTX_SLOTS]> =
    crate::SyncCell::new([core::ptr::null_mut(); MAX_RAISE_CTX_SLOTS]);

unsafe fn save_thread_raise_ctx(teb_key: usize, ctx: *const crate::gnu_bridge::ContextX64) {
    if teb_key == 0 || ctx.is_null() {
        return;
    }
    let keys = &mut *RAISE_CTX_KEYS.get();
    let vals = &mut *RAISE_CTX_VALS.get();
    for i in 0..MAX_RAISE_CTX_SLOTS {
        if keys[i] == teb_key || keys[i] == 0 {
            keys[i] = teb_key;
            if vals[i].is_null() {
                vals[i] = crate::gnu_bridge::gnu_ucrt_calloc(
                    1,
                    core::mem::size_of::<crate::gnu_bridge::ContextX64>(),
                ) as *mut crate::gnu_bridge::ContextX64;
            }
            if !vals[i].is_null() {
                *vals[i] = *ctx;
            }
            return;
        }
    }
}

unsafe fn load_thread_raise_ctx(teb_key: usize) -> Option<crate::gnu_bridge::ContextX64> {
    if teb_key == 0 {
        return None;
    }
    let keys = &*RAISE_CTX_KEYS.get();
    let vals = &*RAISE_CTX_VALS.get();
    for i in 0..MAX_RAISE_CTX_SLOTS {
        if keys[i] == teb_key && !vals[i].is_null() {
            return Some(*vals[i]);
        }
    }
    None
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn cole_raise_exception_with_ctx(
    code: u32,
    flags: u32,
    nargs: u32,
    args: *const usize,
    caller_ctx: *mut crate::gnu_bridge::ContextX64,
) {
    crate::log::cole_trace_api("RaiseException");

    // 1. Excepción MSVC SetThreadName (0x406D1388): asignar nombre real al hilo en Linux y continuar
    if code == 0x406D_1388 {
        if !args.is_null() && nargs >= 2 && crate::types::is_valid_user_ptr(args as usize) {
            let dw_type = *args.add(0) as u32;
            let sz_name = *args.add(1) as *const u8;
            if dw_type == 0x1000 && crate::types::is_valid_user_ptr(sz_name as usize) {
                let mut comm = [0u8; 16];
                let mut i = 0usize;
                while i < 15 {
                    let b = *sz_name.add(i);
                    if b == 0 {
                        break;
                    }
                    comm[i] = b;
                    i += 1;
                }
                comm[i] = 0;
                unsafe extern "C" {
                    fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
                }
                let _ = prctl(15 /* PR_SET_NAME */, comm.as_ptr() as usize, 0, 0, 0);
            }
        }
        return;
    }

    // 2. Excepciones informativas / depurador benignas (OutputDebugString, Breakpoint, etc.)
    if code == 0x4001_0006
        || code == 0x4001_000A
        || code == 0x8000_0003
        || code == 0x8000_0004
        || code == 0x4000_0015
        || code == 0x406D_1389
    {
        return;
    }

    let caller_rip = if !caller_ctx.is_null() {
        (*caller_ctx).rip as *mut c_void
    } else {
        RaiseException as *mut c_void
    };

    let mut rec = ExceptionRecord {
        code,
        flags,
        record: ptr::null_mut(),
        address: caller_rip,
        nparams: nargs.min(15),
        _pad: 0,
        info: [0; 15],
    };
    if !args.is_null() && crate::types::is_valid_user_ptr(args as usize) {
        for i in 0..(nargs as usize).min(15) {
            rec.info[i] = *args.add(i);
        }
    }

    #[cfg(target_arch = "x86")]
    {
        let _ = caller_ctx;
        RaiseException(code, flags, nargs, args);
        return;
    }
    if caller_ctx.is_null() {
        return;
    }

    let mut ep = ExceptionPointers {
        record: &mut rec,
        context: caller_ctx as *mut c_void,
    };

    // 3. Vectored Exception Handlers (AddVectoredExceptionHandler)
    let veh = &*VEH_HANDLERS.get();
    for i in 0..MAX_VEH {
        let h = veh[i];
        if h != 0 {
            let f: VectoredHandler = core::mem::transmute(h);
            let r = f(&mut ep);
            if r == -1 {
                // EXCEPTION_CONTINUE_EXECUTION
                return;
            }
        }
    }

    // Guardar caller_ctx en tabla estática por TEB (¡NUNCA en teb+0x1700 porque ContextX64 mide 0x4D0 y pisa tls_array en teb+0x1800!)
    save_thread_raise_ctx(crate::types::current_teb() as usize, caller_ctx);

    // 4. Despacho estructurado x64 por frames (.pdata / UNWIND_INFO -> __CxxFrameHandler3 / __C_specific_handler)
    let mut cur_ctx = *caller_ctx;
    for _frame_idx in 0..64 {
        let control_pc = cur_ctx.rip;
        if control_pc < 0x10000 {
            break;
        }
        let mut image_base = 0u64;
        let rf = crate::gnu_bridge::gnu_rtl_lookup_function_entry(
            control_pc,
            &mut image_base,
            ptr::null_mut(),
        );
        if rf.is_null() || image_base == 0 {
            // Si estamos en una función hoja (leaf PE sin .pdata) o puente ELF, buscar dirección de retorno PE en la pila
            let mut stepped = false;
            for step in 0..16usize {
                let slot = cur_ctx.rsp.wrapping_add((step * 8) as u64);
                if step > 0 && (slot & 0xFFF) == 0 {
                    break;
                }
                if !crate::types::is_valid_user_ptr(slot as usize) {
                    break;
                }
                let cand = *(slot as *const u64);
                if cand >= 0x10000 && cand != control_pc {
                    let mut cand_base = 0u64;
                    let cand_rf = crate::gnu_bridge::gnu_rtl_lookup_function_entry(
                        cand,
                        &mut cand_base,
                        ptr::null_mut(),
                    );
                    if !cand_rf.is_null() && cand_base != 0 {
                        cur_ctx.rip = cand;
                        cur_ctx.rsp = slot + 8;
                        stepped = true;
                        break;
                    }
                }
            }
            if stepped {
                continue;
            }
            break;
        }
        let mut next_ctx = cur_ctx;
        let mut handler_data: *mut c_void = ptr::null_mut();
        let mut establisher = 0u64;
        let language_handler = crate::gnu_bridge::gnu_rtl_virtual_unwind(
            1, // UNW_FLAG_EHANDLER
            image_base,
            control_pc,
            rf,
            &mut next_ctx,
            &mut handler_data,
            &mut establisher,
            ptr::null_mut(),
        );
        if !language_handler.is_null() && crate::types::is_valid_user_ptr(language_handler as usize) {
            let mut disp_ctx = DispatcherContext {
                ControlPc: control_pc,
                ImageBase: image_base,
                FunctionEntry: rf,
                EstablisherFrame: establisher,
                TargetIp: 0,
                ContextRecord: &mut cur_ctx,
                LanguageHandler: language_handler,
                HandlerData: handler_data,
                HistoryTable: ptr::null_mut(),
                ScopeIndex: 0,
                Fill0: 0,
            };
            type ExceptionRoutine = cole_sys::cole_winapi_ty!(unsafe fn(
                *mut ExceptionRecord,
                u64,
                *mut crate::gnu_bridge::ContextX64,
                *mut DispatcherContext,
            ) -> u32);
            let routine: ExceptionRoutine = core::mem::transmute(language_handler);
            let disp = routine(&mut rec, establisher, &mut cur_ctx, &mut disp_ctx);
            if disp == 0 {
                // ExceptionContinueExecution (0 en enum EXCEPTION_DISPOSITION)
                crate::gnu_bridge::gnu_rtl_restore_context(&cur_ctx, &rec as *const _ as *const c_void);
            }
        }
        if next_ctx.rsp <= cur_ctx.rsp || next_ctx.rip < 0x10000 {
            break;
        }
        cur_ctx = next_ctx;
    }

    // 5. Si la excepción es continuable (flags & 1 == 0), continuar ejecución sin invocar crash handler
    if (flags & 1) == 0 {
        return;
    }

    // 6. Último recurso: UnhandledExceptionFilter
    let r = UnhandledExceptionFilter(&mut ep);
    if r == -1 {
        return;
    }
    crate::log::cole_log_hex(
        "[ld-gnu-coledll.so] ",
        "Excepcion no capturada code=",
        code as u64,
    );
    crate::log::cole_log_hex(
        "[ld-gnu-coledll.so] ",
        "  caller_rip=",
        caller_rip as usize as u64,
    );
    unsafe extern "C" {
        fn _exit(code: i32) -> !;
    }
    _exit(code as i32);
}
}

#[cfg(target_arch = "x86")]
#[repr(C)]
struct ExceptionRecord32 {
    code: u32,
    flags: u32,
    record: *mut ExceptionRecord32,
    address: *mut c_void,
    nparams: u32,
    info: [u32; 15],
}

#[cfg(target_arch = "x86")]
#[repr(C)]
struct ContextX86 {
    context_flags: u32,
    dr0: u32, dr1: u32, dr2: u32, dr3: u32, dr6: u32, dr7: u32,
    float_save: [u8; 112],
    seg_gs: u32,
    seg_fs: u32,
    seg_es: u32,
    seg_ds: u32,
    edi: u32,
    esi: u32,
    ebx: u32,
    edx: u32,
    ecx: u32,
    eax: u32,
    ebp: u32,
    eip: u32,
    seg_cs: u32,
    eflags: u32,
    esp: u32,
    seg_ss: u32,
    extended_registers: [u8; 512],
}

#[cfg(target_arch = "x86")]
#[repr(C)]
struct ExceptionRegistrationRecord32 {
    next: *mut ExceptionRegistrationRecord32,
    handler: unsafe extern "C" fn(
        record: *mut ExceptionRecord32,
        frame: *mut ExceptionRegistrationRecord32,
        context: *mut ContextX86,
        dispatcher_context: *mut *mut ExceptionRegistrationRecord32,
    ) -> u32,
}

#[cfg(target_arch = "x86")]
unsafe fn rtl_unwind_x86(
    target_frame: *mut c_void,
    _target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord32,
    return_value: *mut c_void,
) {
    let mut local_rec = ExceptionRecord32 {
        code: 0xC000_0027, // STATUS_UNWIND
        flags: 0x2,        // EXCEPTION_UNWINDING
        record: ptr::null_mut(),
        address: ptr::null_mut(),
        nparams: 0,
        info: [0u32; 15],
    };
    let rec = if exception_record.is_null() {
        &mut local_rec as *mut ExceptionRecord32
    } else {
        (*exception_record).flags |= 0x2; // EXCEPTION_UNWINDING
        if target_frame.is_null() {
            (*exception_record).flags |= 0x4; // EXCEPTION_EXIT_UNWIND
        }
        exception_record
    };
    let mut ctx: ContextX86 = core::mem::zeroed();
    ctx.context_flags = 0x0001_0007;
    ctx.eax = return_value as u32;

    let teb = crate::types::current_teb();
    if !crate::types::is_valid_user_ptr(teb as usize) {
        return;
    }
    let mut cur = *(teb as *const *mut ExceptionRegistrationRecord32);
    let mut guard = 0usize;
    while !cur.is_null()
        && (cur as usize) != 0xFFFF_FFFF
        && (cur as *mut c_void) != target_frame
        && crate::types::is_valid_user_ptr(cur as usize)
        && guard < 256
    {
        guard += 1;
        let next = (*cur).next;
        let handler = (*cur).handler;
        if (handler as usize) >= 0x10000 && crate::types::is_valid_user_ptr(handler as usize) {
            let mut disp: *mut ExceptionRegistrationRecord32 = ptr::null_mut();
            let res = handler(rec, cur, &mut ctx, &mut disp);
            if res == 3 && !disp.is_null() && crate::types::is_valid_user_ptr(disp as usize) {
                // ExceptionCollidedUnwind
                *(teb as *mut *mut ExceptionRegistrationRecord32) = disp;
                cur = disp;
                continue;
            }
        }
        *(teb as *mut *mut ExceptionRegistrationRecord32) = next;
        if next == cur {
            break;
        }
        cur = next;
    }
}

#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub unsafe extern "stdcall" fn RaiseException(
    code: u32,
    flags: u32,
    nargs: u32,
    args: *const usize,
) {
    #[repr(align(32))]
    struct _ColeStackAlign32([u8; 32]);
    let mut _cole_sa = core::mem::MaybeUninit::<_ColeStackAlign32>::uninit();
    core::hint::black_box(_cole_sa.as_mut_ptr());

    // 1. Notificación de nombre de hilo MSVC (0x406D1388)
    if code == 0x406D1388 {
        return;
    }

    let mut rec = ExceptionRecord32 {
        code,
        flags: flags & 1,
        record: ptr::null_mut(),
        address: RaiseException as *const () as *mut c_void,
        nparams: nargs.min(15),
        info: [0u32; 15],
    };
    if !args.is_null() {
        let n = rec.nparams as usize;
        for i in 0..n {
            rec.info[i] = *args.add(i) as u32;
        }
    }

    let mut ctx: ContextX86 = core::mem::zeroed();
    ctx.context_flags = 0x0001_0007;

    // 2. Vectored Exception Handlers (VEH)
    let mut ep = ExceptionPointers {
        record: (&mut rec as *mut ExceptionRecord32) as *mut ExceptionRecord,
        context: (&mut ctx as *mut ContextX86) as *mut c_void,
    };
    let veh = &*VEH_HANDLERS.get();
    for i in 0..MAX_VEH {
        let h = veh[i];
        if h != 0 {
            let f: VectoredHandler = core::mem::transmute(h);
            if f(&mut ep) == -1 {
                return;
            }
        }
    }

    crate::log::cole_log_hex("[crash] ", "RaiseException32 code=", code as u64);
    crate::log::cole_log_hex("[crash] ", "  flags=", flags as u64);
    crate::log::cole_log_hex("[crash] ", "  nargs=", nargs as u64);

    // 3. Despacho SEH 32-bit caminando la cadena FS:[0] (EXCEPTION_REGISTRATION_RECORD)
    let teb = crate::types::current_teb();
    crate::log::cole_log_hex("[crash] ", "  teb=", teb as usize as u64);
    if crate::types::is_valid_user_ptr(teb as usize) {
        let mut reg = *(teb as *const *mut ExceptionRegistrationRecord32);
        crate::log::cole_log_hex("[crash] ", "  fs0=", reg as usize as u64);
        let mut guard = 0usize;
        while !reg.is_null()
            && (reg as usize) != 0xFFFF_FFFF
            && crate::types::is_valid_user_ptr(reg as usize)
            && guard < 256
        {
            guard += 1;
            let next = (*reg).next;
            let handler = (*reg).handler;
            crate::log::cole_log_hex("[crash] ", "  seh reg=", reg as usize as u64);
            crate::log::cole_log_hex("[crash] ", "  seh handler=", handler as usize as u64);
            if (handler as usize) >= 0x10000 && crate::types::is_valid_user_ptr(handler as usize) {
                let mut disp: *mut ExceptionRegistrationRecord32 = ptr::null_mut();
                let res = handler(&mut rec, reg, &mut ctx, &mut disp);
                crate::log::cole_log_hex("[crash] ", "    res=", res as u64);
                if res == 0 {
                    // ExceptionContinueExecution
                    return;
                }
            }
            if next == reg {
                break;
            }
            reg = next;
        }
    }

    // 4. Si es continuable, volver
    if (flags & 1) == 0 {
        return;
    }

    // 5. UnhandledExceptionFilter
    let uef_r = UnhandledExceptionFilter(&mut ep);
    crate::log::cole_log_hex("[crash] ", "  uef_r=", uef_r as u32 as u64);
    if uef_r == -1 {
        return;
    }
    crate::log::cole_log_hex("[crash] ", "SEH32 no capturada code=", code as u64);
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn RaiseException(
    code: u32,
    flags: u32,
    nargs: u32,
    args: *const usize,
) {
    core::arch::naked_asm!(
        // Reservar 0x4D0 bytes para ContextX64 + 0x38 bytes para shadow space + 5to argumento (alineado a 16)
        "sub rsp, 0x518",
        "mov dword ptr [rsp + 0x30 + 0x30], 0x10000F",
        "stmxcsr dword ptr [rsp + 0x30 + 0x34]",
        "mov [rsp + 0x30 + 0x78], rax",
        "mov [rsp + 0x30 + 0x80], rcx",
        "mov [rsp + 0x30 + 0x88], rdx",
        "mov [rsp + 0x30 + 0x90], rbx",
        "lea rax, [rsp + 0x520]",
        "mov [rsp + 0x30 + 0x98], rax",
        "mov [rsp + 0x30 + 0xA0], rbp",
        "mov [rsp + 0x30 + 0xA8], rsi",
        "mov [rsp + 0x30 + 0xB0], rdi",
        "mov [rsp + 0x30 + 0xB8], r8",
        "mov [rsp + 0x30 + 0xC0], r9",
        "mov [rsp + 0x30 + 0xC8], r10",
        "mov [rsp + 0x30 + 0xD0], r11",
        "mov [rsp + 0x30 + 0xD8], r12",
        "mov [rsp + 0x30 + 0xE0], r13",
        "mov [rsp + 0x30 + 0xE8], r14",
        "mov [rsp + 0x30 + 0xF0], r15",
        "mov rax, [rsp + 0x518]",
        "mov [rsp + 0x30 + 0xF8], rax",
        "movups [rsp + 0x30 + 0x1A0], xmm0",
        "movups [rsp + 0x30 + 0x1B0], xmm1",
        "movups [rsp + 0x30 + 0x1C0], xmm2",
        "movups [rsp + 0x30 + 0x1D0], xmm3",
        "movups [rsp + 0x30 + 0x1E0], xmm4",
        "movups [rsp + 0x30 + 0x1F0], xmm5",
        "movups [rsp + 0x30 + 0x200], xmm6",
        "movups [rsp + 0x30 + 0x210], xmm7",
        "movups [rsp + 0x30 + 0x220], xmm8",
        "movups [rsp + 0x30 + 0x230], xmm9",
        "movups [rsp + 0x30 + 0x240], xmm10",
        "movups [rsp + 0x30 + 0x250], xmm11",
        "movups [rsp + 0x30 + 0x260], xmm12",
        "movups [rsp + 0x30 + 0x270], xmm13",
        "movups [rsp + 0x30 + 0x280], xmm14",
        "movups [rsp + 0x30 + 0x290], xmm15",
        "lea rax, [rsp + 0x30]",
        "mov [rsp + 0x20], rax",
        "call {impl_fn}",
        "add rsp, 0x518",
        "ret",
        impl_fn = sym cole_raise_exception_with_ctx,
    );
}

// RtlPcToFileHeader — base del módulo que contiene `pc`.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlPcToFileHeader(
    pc: *mut c_void,
    base_out: *mut *mut c_void,
) -> *mut c_void {
    crate::log::cole_trace_api("RtlPcToFileHeader");
    let entry = crate::pe_loader::find_loaded_module_by_base(pc as usize);
    if !entry.is_null() {
        let base = (*entry).DllBase as *mut c_void;
        if !base_out.is_null() {
            *base_out = base;
        }
        return base;
    }
    let mbase = crate::cole_dbghelp::SymGetModuleBase64(ptr::null_mut(), pc as u64);
    if mbase != 0 {
        if !base_out.is_null() {
            *base_out = mbase as *mut c_void;
        }
        return mbase as *mut c_void;
    }
    if !base_out.is_null() {
        *base_out = ptr::null_mut();
    }
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn cole_rtl_unwind_ex_impl(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
    return_value: *mut c_void,
    original_ctx: *mut crate::gnu_bridge::ContextX64,
    history_table: *mut c_void,
    caller_ctx: *mut crate::gnu_bridge::ContextX64,
) {
    crate::log::cole_trace_api("RtlUnwindEx");
    if target_ip.is_null() {
        return;
    }

    let mut local_rec = ExceptionRecord {
        code: 0xC000_0027, // STATUS_UNWIND
        flags: 2,          // EXCEPTION_UNWINDING
        record: ptr::null_mut(),
        address: target_ip,
        nparams: 0,
        _pad: 0,
        info: [0; 15],
    };
    let rec = if exception_record.is_null() {
        &mut local_rec as *mut ExceptionRecord
    } else {
        (*exception_record).flags |= 2; // EXCEPTION_UNWINDING
        exception_record
    };

    let mut local_ctx = *caller_ctx;
    let ctx = if !original_ctx.is_null() && crate::types::is_valid_user_ptr(original_ctx as usize) {
        *original_ctx = *caller_ctx;
        original_ctx
    } else {
        &mut local_ctx as *mut crate::gnu_bridge::ContextX64
    };

    let target_f = target_frame as u64;
    if target_f == 0 {
        (*ctx).rax = return_value as u64;
        (*ctx).rip = target_ip as u64;
        crate::gnu_bridge::gnu_rtl_restore_context(ctx, rec as *const _ as *const c_void);
    }

    // Almacenar DispatcherContext en una región por-hilo dentro del TEB (+0x1680)
    // para que siga siendo válida después de restaurar RSP al frame destino.
    let teb = crate::types::current_teb();
    let mut stack_disp = core::mem::zeroed::<DispatcherContext>();
    let disp_ptr = if crate::types::is_valid_user_ptr(teb as usize) {
        teb.add(0x1680) as *mut DispatcherContext
    } else {
        &mut stack_disp as *mut DispatcherContext
    };

    for _step in 0..64 {
        let control_pc = (*ctx).rip;
        if control_pc < 0x10000 {
            break;
        }
        let mut image_base = 0u64;
        let rf = crate::gnu_bridge::gnu_rtl_lookup_function_entry(
            control_pc,
            &mut image_base,
            history_table,
        );
        if rf.is_null() || image_base == 0 {
            // Si llegamos al frame ELF de `cole_raise_exception_with_ctx` / `RaiseException`
            // y `target_f` está por encima en la pila PE, saltar al `caller_ctx` guardado para este hilo.
            if let Some(saved_ctx) = load_thread_raise_ctx(teb as usize) {
                if saved_ctx.rsp > (*ctx).rsp && saved_ctx.rsp <= target_f {
                    *ctx = saved_ctx;
                    if (*ctx).rsp == target_f {
                        (*ctx).rax = return_value as u64;
                        (*ctx).rcx = disp_ptr as u64;
                        (*ctx).rip = target_ip as u64;
                        crate::gnu_bridge::gnu_rtl_restore_context(ctx, rec as *const _ as *const c_void);
                    }
                    continue;
                }
            }
            break;
        }
        let mut next_ctx = *ctx;
        let mut handler_data: *mut c_void = ptr::null_mut();
        let mut cur_establisher = 0u64;
        let language_handler = crate::gnu_bridge::gnu_rtl_virtual_unwind(
            2, // UNW_FLAG_UHANDLER
            image_base,
            control_pc,
            rf,
            &mut next_ctx,
            &mut handler_data,
            &mut cur_establisher,
            ptr::null_mut(),
        );

        let is_target = cur_establisher == target_f || (*ctx).rsp == target_f;
        if is_target {
            (*rec).flags |= 4; // EXCEPTION_TARGET_UNWIND
        }

        *disp_ptr = DispatcherContext {
            ControlPc: control_pc,
            ImageBase: image_base,
            FunctionEntry: rf,
            EstablisherFrame: cur_establisher,
            TargetIp: target_ip as u64,
            ContextRecord: ctx,
            LanguageHandler: language_handler,
            HandlerData: handler_data,
            HistoryTable: history_table,
            ScopeIndex: 0,
            Fill0: 0,
        };

        if !language_handler.is_null() && crate::types::is_valid_user_ptr(language_handler as usize) {
            type ExceptionRoutine = cole_sys::cole_winapi_ty!(unsafe fn(
                *mut ExceptionRecord,
                u64,
                *mut crate::gnu_bridge::ContextX64,
                *mut DispatcherContext,
            ) -> u32);
            let routine: ExceptionRoutine = core::mem::transmute(language_handler);
            let _ = routine(rec, cur_establisher, ctx, disp_ptr);
        }

        if is_target {
            (*ctx).rax = return_value as u64;
            (*ctx).rcx = disp_ptr as u64;
            (*ctx).rip = target_ip as u64;
            crate::gnu_bridge::gnu_rtl_restore_context(ctx, rec as *const _ as *const c_void);
        }

        if next_ctx.rsp <= (*ctx).rsp || next_ctx.rip < 0x10000 {
            break;
        }
        *ctx = next_ctx;
    }

    // Fallback directo si no se alcanzó por .pdata
    (*ctx).rsp = target_f;
    (*ctx).rax = return_value as u64;
    (*ctx).rcx = disp_ptr as u64;
    (*ctx).rip = target_ip as u64;
    crate::gnu_bridge::gnu_rtl_restore_context(ctx, rec as *const _ as *const c_void);
}
}

#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub unsafe extern "stdcall" fn RtlUnwindEx(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
    return_value: *mut c_void,
    _original_ctx: *mut c_void,
    _history_table: *mut c_void,
) {
    rtl_unwind_x86(
        target_frame,
        target_ip,
        exception_record as *mut ExceptionRecord32,
        return_value,
    );
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn RtlUnwindEx(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
    return_value: *mut c_void,
    original_ctx: *mut c_void,
    history_table: *mut c_void,
) {
    core::arch::naked_asm!(
        // En la entrada:
        // [rsp]      = return_rip
        // [rsp+0x28] = original_ctx (5to arg)
        // [rsp+0x30] = history_table (6to arg)
        "sub rsp, 0x528",
        "mov dword ptr [rsp + 0x40 + 0x30], 0x10000F",
        "stmxcsr dword ptr [rsp + 0x40 + 0x34]",
        "mov [rsp + 0x40 + 0x78], rax",
        "mov [rsp + 0x40 + 0x80], rcx",
        "mov [rsp + 0x40 + 0x88], rdx",
        "mov [rsp + 0x40 + 0x90], rbx",
        "lea rax, [rsp + 0x530]",
        "mov [rsp + 0x40 + 0x98], rax",
        "mov [rsp + 0x40 + 0xA0], rbp",
        "mov [rsp + 0x40 + 0xA8], rsi",
        "mov [rsp + 0x40 + 0xB0], rdi",
        "mov [rsp + 0x40 + 0xB8], r8",
        "mov [rsp + 0x40 + 0xC0], r9",
        "mov [rsp + 0x40 + 0xC8], r10",
        "mov [rsp + 0x40 + 0xD0], r11",
        "mov [rsp + 0x40 + 0xD8], r12",
        "mov [rsp + 0x40 + 0xE0], r13",
        "mov [rsp + 0x40 + 0xE8], r14",
        "mov [rsp + 0x40 + 0xF0], r15",
        "mov rax, [rsp + 0x528]",
        "mov [rsp + 0x40 + 0xF8], rax",
        "movups [rsp + 0x40 + 0x1A0], xmm0",
        "movups [rsp + 0x40 + 0x1B0], xmm1",
        "movups [rsp + 0x40 + 0x1C0], xmm2",
        "movups [rsp + 0x40 + 0x1D0], xmm3",
        "movups [rsp + 0x40 + 0x1E0], xmm4",
        "movups [rsp + 0x40 + 0x1F0], xmm5",
        "movups [rsp + 0x40 + 0x200], xmm6",
        "movups [rsp + 0x40 + 0x210], xmm7",
        "movups [rsp + 0x40 + 0x220], xmm8",
        "movups [rsp + 0x40 + 0x230], xmm9",
        "movups [rsp + 0x40 + 0x240], xmm10",
        "movups [rsp + 0x40 + 0x250], xmm11",
        "movups [rsp + 0x40 + 0x260], xmm12",
        "movups [rsp + 0x40 + 0x270], xmm13",
        "movups [rsp + 0x40 + 0x280], xmm14",
        "movups [rsp + 0x40 + 0x290], xmm15",
        // Pasar 5to arg (original_ctx), 6to arg (history_table) y 7mo arg (&caller_ctx)
        "mov rax, [rsp + 0x528 + 0x28]",
        "mov [rsp + 0x20], rax",
        "mov rax, [rsp + 0x528 + 0x30]",
        "mov [rsp + 0x28], rax",
        "lea rax, [rsp + 0x40]",
        "mov [rsp + 0x30], rax",
        "call {impl_fn}",
        "add rsp, 0x528",
        "ret",
        impl_fn = sym cole_rtl_unwind_ex_impl,
    );
}

#[cfg(target_arch = "x86")]
#[unsafe(no_mangle)]
pub unsafe extern "stdcall" fn RtlUnwind(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
    return_value: *mut c_void,
) {
    rtl_unwind_x86(
        target_frame,
        target_ip,
        exception_record as *mut ExceptionRecord32,
        return_value,
    );
}

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn RtlUnwind(
    target_frame: *mut c_void,
    target_ip: *mut c_void,
    exception_record: *mut ExceptionRecord,
    return_value: *mut c_void,
) {
    core::arch::naked_asm!(
        "sub rsp, 0x38",
        "mov qword ptr [rsp + 0x20], 0",
        "mov qword ptr [rsp + 0x28], 0",
        "call {unwind_ex}",
        "add rsp, 0x38",
        "ret",
        unwind_ex = sym RtlUnwindEx,
    );
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ConsoleCoord {
    pub x: i16,
    pub y: i16,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ConsoleSmallRect {
    pub left: i16,
    pub top: i16,
    pub right: i16,
    pub bottom: i16,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ConsoleScreenBufferInfo {
    pub dw_size: ConsoleCoord,
    pub dw_cursor_position: ConsoleCoord,
    pub w_attributes: u16,
    pub sr_window: ConsoleSmallRect,
    pub dw_maximum_window_size: ConsoleCoord,
}

static CONSOLE_ATTR: AtomicU32 = AtomicU32::new(0x0007); // FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleScreenBufferInfo(
    h_console_output: *mut c_void,
    lp_console_screen_buffer_info: *mut ConsoleScreenBufferInfo,
) -> i32 {
    crate::log::cole_trace_api("GetConsoleScreenBufferInfo");
    if lp_console_screen_buffer_info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(fd) = std_fd_from_handle(h_console_output) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd == 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    #[repr(C)]
    struct WinSize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }
    unsafe extern "C" {
        fn ioctl(fd: i32, request: usize, ...) -> i32;
    }
    let mut ws = WinSize {
        ws_row: 30,
        ws_col: 120,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    const TIOCGWINSZ: usize = 0x5413;
    let _ = ioctl(1, TIOCGWINSZ, &mut ws as *mut WinSize);
    let cols = if ws.ws_col > 0 { ws.ws_col as i16 } else { 120 };
    let rows = if ws.ws_row > 0 { ws.ws_row as i16 } else { 30 };

    let info = &mut *lp_console_screen_buffer_info;
    info.dw_size = ConsoleCoord { x: cols, y: rows.max(300) };
    info.dw_cursor_position = ConsoleCoord { x: 0, y: 0 };
    info.w_attributes = CONSOLE_ATTR.load(Ordering::Relaxed) as u16;
    info.sr_window = ConsoleSmallRect {
        left: 0,
        top: 0,
        right: cols.saturating_sub(1),
        bottom: rows.saturating_sub(1),
    };
    info.dw_maximum_window_size = ConsoleCoord { x: cols, y: rows };
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleTextAttribute(
    _h_console_output: *mut c_void,
    w_attributes: u16,
) -> i32 {
    crate::log::cole_trace_api("SetConsoleTextAttribute");
    CONSOLE_ATTR.store(w_attributes as u32, Ordering::Relaxed);
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleCursorPosition(
    _h_console_output: *mut c_void,
    _dw_cursor_position: u32,
) -> i32 {
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FillConsoleOutputCharacterW(
    _h_console_output: *mut c_void,
    _c_character: u16,
    n_length: u32,
    _dw_write_coord: u32,
    lp_number_of_chars_written: *mut u32,
) -> i32 {
    if !lp_number_of_chars_written.is_null() {
        *lp_number_of_chars_written = n_length;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FillConsoleOutputCharacterA(
    _h_console_output: *mut c_void,
    _c_character: u8,
    n_length: u32,
    _dw_write_coord: u32,
    lp_number_of_chars_written: *mut u32,
) -> i32 {
    if !lp_number_of_chars_written.is_null() {
        *lp_number_of_chars_written = n_length;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn FillConsoleOutputAttribute(
    _h_console_output: *mut c_void,
    _w_attribute: u16,
    n_length: u32,
    _dw_write_coord: u32,
    lp_number_of_attrs_written: *mut u32,
) -> i32 {
    if !lp_number_of_attrs_written.is_null() {
        *lp_number_of_attrs_written = n_length;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GenerateConsoleCtrlEvent(
    _dw_ctrl_event: u32,
    _dw_process_group_id: u32,
) -> i32 {
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetNumberOfConsoleInputEvents(
    h_console_input: *mut c_void,
    lpc_number_of_events: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("GetNumberOfConsoleInputEvents");
    let Some(fd) = std_fd_from_handle(h_console_input) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd != 0 || isatty(fd) == 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if !lpc_number_of_events.is_null() {
        *lpc_number_of_events = 0;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReadConsoleA(
    h_console_input: *mut c_void,
    lp_buffer: *mut u8,
    n_number_of_chars_to_read: u32,
    lp_number_of_chars_read: *mut u32,
    _p_input_control: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("ReadConsoleA");
    let Some(fd) = std_fd_from_handle(h_console_input) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd != 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if lp_buffer.is_null() || n_number_of_chars_to_read == 0 {
        return 0;
    }
    let r = read(fd, lp_buffer, n_number_of_chars_to_read as usize);
    if r < 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    if !lp_number_of_chars_read.is_null() {
        *lp_number_of_chars_read = r as u32;
    }
    set_last_error(0);
    1
}
}

#[repr(C)]
pub struct ConsoleCursorInfo {
    pub dw_size: u32,
    pub b_visible: i32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetConsoleCursorInfo(
    h_console_output: *mut c_void,
    lp_console_cursor_info: *mut ConsoleCursorInfo,
) -> i32 {
    crate::log::cole_trace_api("GetConsoleCursorInfo");
    if lp_console_cursor_info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(fd) = std_fd_from_handle(h_console_output) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    if fd == 0 {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    }
    (*lp_console_cursor_info).dw_size = 25;
    (*lp_console_cursor_info).b_visible = 1;
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetConsoleCursorInfo(
    _h_console_output: *mut c_void,
    _lp_console_cursor_info: *const ConsoleCursorInfo,
) -> i32 {
    crate::log::cole_trace_api("SetConsoleCursorInfo");
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn VerifyVersionInfoA(
    _lp_version_info: *mut c_void,
    _dw_type_mask: u32,
    _dwl_condition_mask: u64,
) -> i32 {
    set_last_error(0);
    1
}
}
