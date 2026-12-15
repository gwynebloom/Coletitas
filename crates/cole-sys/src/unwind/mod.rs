#[cfg(target_arch = "x86_64")]
mod imp {
// Motor de desenrollado SEH / x64 (.pdata) compartido en cole-sys
use core::ffi::c_void;
use crate::types::{
    ColeLdrEntry, ColeListEntry, ContextX64, LDR_FLAG_ELF_NATIVE_SO,
    RuntimeFunction, current_peb, is_valid_user_ptr,
};

/// `RtlCaptureContext` — captura el CONTEXT exacto del llamador (`rip = [rsp]`, `rsp = rsp + 8`, GP + XMM0..15).
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_capture_context(ctx: *mut ContextX64) {
    core::arch::naked_asm!(
        "test rcx, rcx",
        "jz 2f",
        "mov [rcx + 0x78], rax",
        "pushfq",
        "pop rax",
        "mov dword ptr [rcx + 0x44], eax",
        "mov dword ptr [rcx + 0x30], 0x10000F",
        "stmxcsr dword ptr [rcx + 0x34]",
        "mov [rcx + 0x80], rcx",
        "mov [rcx + 0x88], rdx",
        "mov [rcx + 0x90], rbx",
        "lea rax, [rsp + 8]",
        "mov [rcx + 0x98], rax",
        "mov [rcx + 0xA0], rbp",
        "mov [rcx + 0xA8], rsi",
        "mov [rcx + 0xB0], rdi",
        "mov [rcx + 0xB8], r8",
        "mov [rcx + 0xC0], r9",
        "mov [rcx + 0xC8], r10",
        "mov [rcx + 0xD0], r11",
        "mov [rcx + 0xD8], r12",
        "mov [rcx + 0xE0], r13",
        "mov [rcx + 0xE8], r14",
        "mov [rcx + 0xF0], r15",
        "mov rax, [rsp]",
        "mov [rcx + 0xF8], rax",
        // Guardar estado x87 + MXCSR + XMM0..15 en FltSave ([rcx + 0x100..0x300])
        // para que fxrstor [ctx + 0x100] (CoreCLR SEH/restore) nunca dispare #GP.
        "test cl, 0xF",
        "jnz 3f",
        "fxsave [rcx + 0x100]",
        "jmp 4f",
        "3:",
        "mov qword ptr [rcx + 0x100], 0",
        "mov qword ptr [rcx + 0x108], 0",
        "mov qword ptr [rcx + 0x110], 0",
        "mov qword ptr [rcx + 0x118], 0",
        "mov word ptr [rcx + 0x100], 0x027F",
        "stmxcsr dword ptr [rcx + 0x118]",
        "mov dword ptr [rcx + 0x11C], 0xFFFF",
        "movups [rcx + 0x1A0], xmm0",
        "movups [rcx + 0x1B0], xmm1",
        "movups [rcx + 0x1C0], xmm2",
        "movups [rcx + 0x1D0], xmm3",
        "movups [rcx + 0x1E0], xmm4",
        "movups [rcx + 0x1F0], xmm5",
        "movups [rcx + 0x200], xmm6",
        "movups [rcx + 0x210], xmm7",
        "movups [rcx + 0x220], xmm8",
        "movups [rcx + 0x230], xmm9",
        "movups [rcx + 0x240], xmm10",
        "movups [rcx + 0x250], xmm11",
        "movups [rcx + 0x260], xmm12",
        "movups [rcx + 0x270], xmm13",
        "movups [rcx + 0x280], xmm14",
        "movups [rcx + 0x290], xmm15",
        "4:",
        "mov rax, [rcx + 0x78]",
        "2:",
        "ret",
    );
}

/// `RtlRestoreContext` — restaura todos los registros GP + XMM0..15 + RSP y salta a `ctx->rip`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_restore_context(
    ctx: *const ContextX64,
    _exception_record: *const c_void,
) -> ! {
    core::arch::naked_asm!(
        // Windows x64: si exception_record->ExceptionCode == STATUS_LONGJUMP (0x80000026),
        // restaurar registros no volátiles, RSP y RIP desde _JUMP_BUFFER (ExceptionInformation[0])
        // preservando el valor de retorno en ctx->Rax.
        "test rdx, rdx",
        "jz 2f",
        "cmp dword ptr [rdx], 0x80000026",
        "jne 2f",
        "mov r8, [rdx + 0x20]",
        "test r8, r8",
        "jz 2f",
        "mov rax, [rcx + 0x78]",
        "mov r9d, dword ptr [r8 + 0x58]",
        "test r9d, r9d",
        "jz 3f",
        "ldmxcsr dword ptr [r8 + 0x58]",
        "3:",
        "movups xmm6,  [r8 + 0x60]",
        "movups xmm7,  [r8 + 0x70]",
        "movups xmm8,  [r8 + 0x80]",
        "movups xmm9,  [r8 + 0x90]",
        "movups xmm10, [r8 + 0xA0]",
        "movups xmm11, [r8 + 0xB0]",
        "movups xmm12, [r8 + 0xC0]",
        "movups xmm13, [r8 + 0xD0]",
        "movups xmm14, [r8 + 0xE0]",
        "movups xmm15, [r8 + 0xF0]",
        "mov rbx, [r8 + 0x08]",
        "mov rbp, [r8 + 0x18]",
        "mov rsi, [r8 + 0x20]",
        "mov rdi, [r8 + 0x28]",
        "mov r12, [r8 + 0x30]",
        "mov r13, [r8 + 0x38]",
        "mov r14, [r8 + 0x40]",
        "mov r15, [r8 + 0x48]",
        "mov rsp, [r8 + 0x10]",
        "jmp qword ptr [r8 + 0x50]",
        "2:",
        "ldmxcsr dword ptr [rcx + 0x34]",
        "movups xmm0,  [rcx + 0x1A0]",
        "movups xmm1,  [rcx + 0x1B0]",
        "movups xmm2,  [rcx + 0x1C0]",
        "movups xmm3,  [rcx + 0x1D0]",
        "movups xmm4,  [rcx + 0x1E0]",
        "movups xmm5,  [rcx + 0x1F0]",
        "movups xmm6,  [rcx + 0x200]",
        "movups xmm7,  [rcx + 0x210]",
        "movups xmm8,  [rcx + 0x220]",
        "movups xmm9,  [rcx + 0x230]",
        "movups xmm10, [rcx + 0x240]",
        "movups xmm11, [rcx + 0x250]",
        "movups xmm12, [rcx + 0x260]",
        "movups xmm13, [rcx + 0x270]",
        "movups xmm14, [rcx + 0x280]",
        "movups xmm15, [rcx + 0x290]",
        "mov rax, [rcx + 0x78]",
        "mov rdx, [rcx + 0x88]",
        "mov rbx, [rcx + 0x90]",
        "mov rbp, [rcx + 0xA0]",
        "mov rsi, [rcx + 0xA8]",
        "mov rdi, [rcx + 0xB0]",
        "mov r8,  [rcx + 0xB8]",
        "mov r9,  [rcx + 0xC0]",
        "mov r10, [rcx + 0xC8]",
        "mov r11, [rcx + 0xD0]",
        "mov r12, [rcx + 0xD8]",
        "mov r13, [rcx + 0xE0]",
        "mov r14, [rcx + 0xE8]",
        "mov r15, [rcx + 0xF0]",
        "mov rsp, [rcx + 0x98]",
        "push qword ptr [rcx + 0xF8]",
        "mov rcx, [rcx + 0x80]",
        "ret",
    );
}

/// `RtlLookupFunctionEntry` — busca RUNTIME_FUNCTION en .pdata de módulos PE reales del LDR.
#[repr(C)]
#[derive(Copy, Clone)]
// RuntimeFunction imported from crate::types
struct _UnusedRuntimeFunction {
    begin_rva: u32,
    end_rva: u32,
    unwind_rva: u32,
}

unsafe fn pe_exception_table(base: usize) -> Option<(*const RuntimeFunction, usize, usize)> {
    unsafe {
        if !is_valid_user_ptr(base)
            || base == crate::types::VIRTUAL_COLESYS_BASE
            || base == crate::types::VIRTUAL_COLEUI_BASE
            || base == crate::types::VIRTUAL_COLEGL_BASE
        {
            return None;
        }
        let dos = base as *const u8;
        if core::ptr::read_unaligned(dos as *const u16) != 0x5A4D {
            return None;
        }
        let e_lfanew = core::ptr::read_unaligned(dos.add(0x3C) as *const u32) as usize;
        if e_lfanew == 0 || e_lfanew > 0x1000 {
            return None;
        }
        let nt = base + e_lfanew;
        if core::ptr::read_unaligned(nt as *const u32) != 0x0000_4550 {
            return None;
        }
        let opt = nt + 0x18;
        let magic = core::ptr::read_unaligned(opt as *const u16);
        if magic != 0x20b {
            return None;
        }
        let size_of_image = core::ptr::read_unaligned((opt + 56) as *const u32) as usize;
        let dir = opt + 0x70 + 3 * 8;
        let rva = core::ptr::read_unaligned(dir as *const u32) as usize;
        let size = core::ptr::read_unaligned((dir + 4) as *const u32) as usize;
        if rva == 0 || size < 12 || rva + size > size_of_image {
            return None;
        }
        let ptr = (base + rva) as *const RuntimeFunction;
        let count = size / core::mem::size_of::<RuntimeFunction>();
        Some((ptr, count, size_of_image))
    }
}

unsafe fn find_runtime_function(base: usize, control_pc: u64) -> Option<*mut RuntimeFunction> {
    unsafe {
        let (table, count, size_of_image) = pe_exception_table(base)?;
        if control_pc < base as u64 || control_pc >= (base + size_of_image) as u64 {
            return None;
        }
        let pc_rva = (control_pc - base as u64) as u32;
        let mut lo = 0isize;
        let mut hi = count as isize - 1;
        while lo <= hi {
            let mid = (lo + hi) / 2;
            let rf = table.add(mid as usize);
            let b = (*rf).begin_rva;
            let e = (*rf).end_rva;
            if pc_rva < b {
                hi = mid - 1;
            } else if pc_rva >= e {
                lo = mid + 1;
            } else {
                // Si el bit bajo de unwind_rva es 1, es una referencia indirecta a otra RUNTIME_FUNCTION
                if ((*rf).unwind_rva & 1) != 0 {
                    let ind_rva = ((*rf).unwind_rva & !1) as usize;
                    if ind_rva + 12 <= size_of_image {
                        return Some((base + ind_rva) as *mut RuntimeFunction);
                    }
                }
                return Some(rf as *mut RuntimeFunction);
            }
        }
        None
    }
}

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
        let entry = {
            let rt = crate::vtable::shared_runtime();
            let mut found: *mut crate::types::ColeLdrDataTableEntry = core::ptr::null_mut();
            if !rt.ldr_entries_ptr.is_null() && !rt.ldr_pool_used_ptr.is_null() {
                let used = (*rt.ldr_pool_used_ptr).min(64);
                let pc = control_pc as usize;
                for i in 0..used {
                    let e = rt.ldr_entries_ptr.add(i);
                    let b = (*e).DllBase as usize;
                    let sz = (*e).SizeOfImage as usize;
                    if b != 0 && (pc == b || (sz > 0 && pc >= b && pc < b + sz)) {
                        found = e;
                        break;
                    }
                }
            }
            found
        };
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


// ---------------------------------------------------------------------------
// Tablas dinámicas de desenrollado x64 (RtlAddFunctionTable /
// RtlInstallFunctionTableCallback / RtlDeleteFunctionTable) para JITs (Mono, .NET, V8)
// ---------------------------------------------------------------------------

use core::sync::atomic::{AtomicBool, Ordering};
use crate::types::SyncCell;

const MAX_DYN_FT: usize = 512;

#[derive(Copy, Clone)]
struct DynFunctionTable {
    active: bool,
    is_callback: bool,
    table_id: u64,
    base_address: u64,
    length: u32,
    entry_count: u32,
    function_table: *mut RuntimeFunction,
    callback: usize,
    context: *mut c_void,
}

impl DynFunctionTable {
    const fn empty() -> Self {
        Self {
            active: false,
            is_callback: false,
            table_id: 0,
            base_address: 0,
            length: 0,
            entry_count: 0,
            function_table: core::ptr::null_mut(),
            callback: 0,
            context: core::ptr::null_mut(),
        }
    }
}

static DYN_FT_LOCK: AtomicBool = AtomicBool::new(false);
static DYN_FT_TABLE: SyncCell<[DynFunctionTable; MAX_DYN_FT]> =
    SyncCell::new([DynFunctionTable::empty(); MAX_DYN_FT]);

#[inline]
fn dyn_ft_lock() {
    while DYN_FT_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline]
fn dyn_ft_unlock() {
    DYN_FT_LOCK.store(false, Ordering::Release);
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_add_function_table(
    function_table: *mut RuntimeFunction,
    entry_count: u32,
    base_address: u64,
) -> u8 {
    if function_table.is_null() || entry_count == 0 || base_address == 0 {
        return 0;
    }
    dyn_ft_lock();
    let tbl = &mut *DYN_FT_TABLE.get();
    let tid = function_table as u64;
    let mut slot_idx = None;
    for i in 0..MAX_DYN_FT {
        if tbl[i].active && tbl[i].table_id == tid {
            slot_idx = Some(i);
            break;
        }
        if !tbl[i].active && slot_idx.is_none() {
            slot_idx = Some(i);
        }
    }
    let ok = if let Some(idx) = slot_idx {
        tbl[idx] = DynFunctionTable {
            active: true,
            is_callback: false,
            table_id: tid,
            base_address,
            length: 0,
            entry_count,
            function_table,
            callback: 0,
            context: core::ptr::null_mut(),
        };
        1
    } else {
        0
    };
    dyn_ft_unlock();
    ok
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_install_function_table_callback(
    table_identifier: u64,
    base_address: u64,
    length: u32,
    callback: usize,
    context: *mut c_void,
    _out_of_process_callback_dll: *const u16,
) -> u8 {
    // Win64 requiere los 2 bits bajos del table_identifier en 0x3
    if (table_identifier & 0x3) != 0x3 || base_address == 0 || length == 0 || callback == 0 {
        return 0;
    }
    dyn_ft_lock();
    let tbl = &mut *DYN_FT_TABLE.get();
    let mut slot_idx = None;
    for i in 0..MAX_DYN_FT {
        if tbl[i].active && tbl[i].table_id == table_identifier {
            slot_idx = Some(i);
            break;
        }
        if !tbl[i].active && slot_idx.is_none() {
            slot_idx = Some(i);
        }
    }
    let ok = if let Some(idx) = slot_idx {
        tbl[idx] = DynFunctionTable {
            active: true,
            is_callback: true,
            table_id: table_identifier,
            base_address,
            length,
            entry_count: 0,
            function_table: core::ptr::null_mut(),
            callback,
            context,
        };
        1
    } else {
        0
    };
    dyn_ft_unlock();
    ok
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_delete_function_table(
    function_table: *mut RuntimeFunction,
) -> u8 {
    if function_table.is_null() {
        return 0;
    }
    let tid = function_table as u64;
    dyn_ft_lock();
    let tbl = &mut *DYN_FT_TABLE.get();
    let mut found = 0u8;
    for i in 0..MAX_DYN_FT {
        if tbl[i].active && tbl[i].table_id == tid {
            tbl[i] = DynFunctionTable::empty();
            found = 1;
            break;
        }
    }
    dyn_ft_unlock();
    found
}

unsafe fn dyn_find_function_entry(
    control_pc: u64,
    image_base_out: *mut u64,
) -> *mut RuntimeFunction {
    type GetRuntimeFnCb = unsafe extern "win64" fn(u64, *mut c_void) -> *mut RuntimeFunction;

    // Primero buscar en tablas estáticas dinámicas (RtlAddFunctionTable) y recoger posibles callbacks
    let mut matched_cb: Option<(usize, *mut c_void, u64)> = None;

    dyn_ft_lock();
    let tbl = &*DYN_FT_TABLE.get();
    for i in 0..MAX_DYN_FT {
        let e = tbl[i];
        if !e.active {
            continue;
        }
        if !e.is_callback {
            if control_pc >= e.base_address && !e.function_table.is_null() {
                let delta = control_pc - e.base_address;
                if delta <= u32::MAX as u64 {
                    let rva = delta as u32;
                    for j in 0..(e.entry_count as usize) {
                        let rf = e.function_table.add(j);
                        let begin = (*rf).begin_rva;
                        let end = (*rf).end_rva;
                        if rva >= begin && rva < end {
                            if !image_base_out.is_null() {
                                *image_base_out = e.base_address;
                            }
                            dyn_ft_unlock();
                            return rf;
                        }
                    }
                }
            }
        } else {
            let end_addr = e.base_address.saturating_add(e.length as u64);
            if control_pc >= e.base_address && control_pc < end_addr {
                matched_cb = Some((e.callback, e.context, e.base_address));
                break;
            }
        }
    }
    dyn_ft_unlock();

    if let Some((cb_addr, ctx, base_addr)) = matched_cb {
        let cb: GetRuntimeFnCb = core::mem::transmute(cb_addr);
        let rf = cb(control_pc, ctx);
        if !rf.is_null() {
            if !image_base_out.is_null() {
                *image_base_out = base_addr;
            }
            return rf;
        }
    }
    core::ptr::null_mut()
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn gnu_rtl_lookup_function_entry(
    control_pc: u64,
    image_base: *mut u64,
    _history_table: *mut c_void,
) -> *mut c_void {
    unsafe {
        let rf = modules_find_function_entry(control_pc, image_base);
        if !rf.is_null() {
            return rf as *mut c_void;
        }
        dyn_find_function_entry(control_pc, image_base) as *mut c_void
    }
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


}
#[cfg(target_arch = "x86_64")]
pub use imp::*;

#[cfg(target_arch = "x86")]
use crate::types::{ContextX64, RuntimeFunction};
#[cfg(target_arch = "x86")]
use core::ffi::c_void;

#[cfg(target_arch = "x86")]
pub unsafe extern "stdcall" fn gnu_rtl_capture_context(ctx: *mut ContextX64) {
    if !ctx.is_null() {
        core::ptr::write_bytes(ctx as *mut u8, 0, core::mem::size_of::<ContextX64>());
    }
}

#[cfg(target_arch = "x86")]
pub unsafe extern "stdcall" fn gnu_rtl_restore_context(
    _ctx: *const ContextX64,
    _exception_record: *const c_void,
) -> ! {
    crate::syscall::mem_proc::exit_group(1)
}

#[cfg(target_arch = "x86")]
pub unsafe extern "stdcall" fn gnu_rtl_add_function_table(
    _function_table: *mut RuntimeFunction,
    _entry_count: u32,
    _base_address: u64,
) -> u8 {
    1
}

#[cfg(target_arch = "x86")]
pub unsafe extern "stdcall" fn gnu_rtl_install_function_table_callback(
    _table_identifier: u64,
    _base_address: u64,
    _length: u32,
    _callback: usize,
    _context: *mut c_void,
    _out_of_process_callback_dll: *const u16,
) -> u8 {
    1
}

#[cfg(target_arch = "x86")]
pub unsafe extern "stdcall" fn gnu_rtl_delete_function_table(
    _function_table: *mut RuntimeFunction,
) -> u8 {
    1
}

#[cfg(target_arch = "x86")]
pub unsafe extern "stdcall" fn gnu_rtl_lookup_function_entry(
    _control_pc: u64,
    image_base: *mut u64,
    _history_table: *mut c_void,
) -> *mut c_void {
    if !image_base.is_null() {
        *image_base = 0;
    }
    core::ptr::null_mut()
}

#[cfg(target_arch = "x86")]
pub unsafe extern "stdcall" fn gnu_rtl_virtual_unwind(
    _handler_type: u32,
    _image_base: u64,
    _control_pc: u64,
    _function_entry: *mut c_void,
    _context: *mut ContextX64,
    handler_data: *mut *mut c_void,
    establisher_frame: *mut u64,
    _context_pointers: *mut c_void,
) -> *mut c_void {
    if !handler_data.is_null() {
        *handler_data = core::ptr::null_mut();
    }
    if !establisher_frame.is_null() {
        *establisher_frame = 0;
    }
    core::ptr::null_mut()
}
