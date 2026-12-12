// Implementación nativa de `dbghelp.dll` (`SymInitialize`, `StackWalk64`, `SymGetSymFromAddr64`,
// `SymFromAddr`, `SymFunctionTableAccess64`, `SymGetModuleBase64`, `SymGetModuleInfo64`,
// `SymGetLineFromAddr64`, `UnDecorateSymbolName`, `SymLoadModule64`, `SymGetSearchPath`,
// `ImageNtHeader`, `ImageDirectoryEntryToData`, `MiniDumpWriteDump`, etc.) sobre las tablas PE
// (`.pdata` / `IMAGE_EXPORT_DIRECTORY` / `PEB->Ldr`) y `dladdr` de glibc.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use crate::gnu_bridge::{ContextX64, gnu_rtl_lookup_function_entry, gnu_rtl_virtual_unwind};
use crate::pe::{DOS_MAGIC, PE_SIGNATURE, PE64_OPT_MAGIC};
use crate::pe_loader::{
    VIRTUAL_COLEGL_BASE, VIRTUAL_COLESYS_BASE, VIRTUAL_COLEUI_BASE, find_loaded_module_by_base,
};
use crate::types::{
    ColeLdrData, ColeLdrEntry, ColeListEntry, LDR_FLAG_ELF_NATIVE_SO, current_peb,
    is_valid_user_ptr, set_last_error,
};
use crate::SyncCell;

#[repr(C)]
struct DlInfo {
    dli_fname: *const u8,
    dli_fbase: *mut c_void,
    dli_sname: *const u8,
    dli_saddr: *mut c_void,
}

unsafe extern "C" {
    fn dladdr(addr: *const c_void, info: *mut DlInfo) -> i32;
    fn strlen(s: *const u8) -> usize;
    fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void;
    fn memset(dst: *mut c_void, c: i32, n: usize) -> *mut c_void;
}

const SYMOPT_CASE_INSENSITIVE: u32 = 0x0000_0001;
const SYMOPT_UNDNAME: u32          = 0x0000_0002;
const SYMOPT_DEFERRED_LOADS: u32   = 0x0000_0004;
const SYMOPT_LOAD_LINES: u32       = 0x0000_0010;

const ADDR_MODE_FLAT: u32 = 3;
const SYM_EXPORT: u32 = 3;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_MOD_NOT_FOUND: u32 = 126;

static SYM_INITIALIZED: AtomicBool = AtomicBool::new(false);
static SYM_OPTIONS: AtomicU32 = AtomicU32::new(
    SYMOPT_CASE_INSENSITIVE | SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES,
);

static SYM_SEARCH_PATH: SyncCell<[u8; 512]> = SyncCell::new([0u8; 512]);
static LINE_FILENAME_BUF: SyncCell<[u8; 256]> = SyncCell::new([0u8; 256]);
static LINE_FILENAME_WBUF: SyncCell<[u16; 256]> = SyncCell::new([0u16; 256]);

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Address64 {
    pub Offset: u64,
    pub Segment: u16,
    pub _pad: u16,
    pub Mode: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct KdHelp64 {
    pub Thread: u64,
    pub ThCallbackStack: u32,
    pub ThCallbackBStore: u32,
    pub NextCallback: u32,
    pub FramePointer: u32,
    pub KiCallUserMode: u64,
    pub KeUserCallbackDispatcher: u64,
    pub SystemRangeStart: u64,
    pub KiUserExceptionDispatcher: u64,
    pub StackBase: u64,
    pub StackLimit: u64,
    pub Reserved: [u64; 5],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct StackFrame64 {
    pub AddrPC: Address64,
    pub AddrReturn: Address64,
    pub AddrFrame: Address64,
    pub AddrStack: Address64,
    pub AddrBStore: Address64,
    pub FuncTableEntry: *mut c_void,
    pub Params: [u64; 4],
    pub Far: i32,
    pub Virtual: i32,
    pub Reserved: [u64; 3],
    pub KdHelp: KdHelp64,
}

#[repr(C)]
pub struct ImagehlpSymbol64 {
    pub SizeOfStruct: u32,
    pub _pad0: u32,
    pub Address: u64,
    pub Size: u32,
    pub Flags: u32,
    pub MaxNameLength: u32,
    pub Name: [u8; 1],
}

#[repr(C)]
pub struct SymbolInfoA {
    pub SizeOfStruct: u32,
    pub TypeIndex: u32,
    pub Reserved: [u64; 2],
    pub Index: u32,
    pub Size: u32,
    pub ModBase: u64,
    pub Flags: u32,
    pub _pad0: u32,
    pub Value: u64,
    pub Address: u64,
    pub Register: u32,
    pub Scope: u32,
    pub Tag: u32,
    pub NameLen: u32,
    pub MaxNameLen: u32,
    pub Name: [u8; 1],
}

#[repr(C)]
pub struct SymbolInfoW {
    pub SizeOfStruct: u32,
    pub TypeIndex: u32,
    pub Reserved: [u64; 2],
    pub Index: u32,
    pub Size: u32,
    pub ModBase: u64,
    pub Flags: u32,
    pub _pad0: u32,
    pub Value: u64,
    pub Address: u64,
    pub Register: u32,
    pub Scope: u32,
    pub Tag: u32,
    pub NameLen: u32,
    pub MaxNameLen: u32,
    pub Name: [u16; 1],
}

#[repr(C)]
pub struct ImagehlpLine64 {
    pub SizeOfStruct: u32,
    pub _pad0: u32,
    pub Key: *mut c_void,
    pub LineNumber: u32,
    pub _pad1: u32,
    pub FileName: *const u8,
    pub Address: u64,
}

#[repr(C)]
pub struct ImagehlpLineW64 {
    pub SizeOfStruct: u32,
    pub _pad0: u32,
    pub Key: *mut c_void,
    pub LineNumber: u32,
    pub _pad1: u32,
    pub FileName: *const u16,
    pub Address: u64,
}

unsafe fn set_search_path_bytes(src: &[u8]) {
    let dst = &mut *SYM_SEARCH_PATH.get();
    let n = src.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&src[..n]);
    dst[n] = 0;
}

unsafe fn format_hex_u64(mut v: u64, out: &mut [u8]) -> usize {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if out.len() < 18 {
        return 0;
    }
    out[0] = b'0';
    out[1] = b'x';
    let mut tmp = [0u8; 16];
    let mut n = 0usize;
    if v == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while v > 0 && n < 16 {
            tmp[n] = HEX[(v & 0xF) as usize];
            v >>= 4;
            n += 1;
        }
    }
    for i in 0..n {
        out[2 + i] = tmp[n - 1 - i];
    }
    2 + n
}

/// Busca el símbolo exportado más cercano (`fn_va <= target_va`) en el `IMAGE_EXPORT_DIRECTORY` de un PE
unsafe fn find_closest_pe_export(
    mod_base: usize,
    target_va: u64,
    sym_name_out: &mut [u8; 256],
) -> Option<(u64, usize)> {
    if !is_valid_user_ptr(mod_base)
        || mod_base == VIRTUAL_COLESYS_BASE
        || mod_base == VIRTUAL_COLEUI_BASE
        || mod_base == VIRTUAL_COLEGL_BASE
    {
        return None;
    }
    let b = mod_base as *const u8;
    if core::ptr::read_unaligned(b as *const u16) != DOS_MAGIC {
        return None;
    }
    let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
    if e_lfanew == 0 || e_lfanew > 0x1000 {
        return None;
    }
    let nt = b.add(e_lfanew);
    if core::ptr::read_unaligned(nt as *const u32) != PE_SIGNATURE {
        return None;
    }
    let opt = nt.add(24);
    if core::ptr::read_unaligned(opt as *const u16) != PE64_OPT_MAGIC {
        return None;
    }
    let size_of_image = core::ptr::read_unaligned(opt.add(56) as *const u32) as usize;
    if target_va < mod_base as u64 || target_va >= (mod_base + size_of_image) as u64 {
        return None;
    }
    let exp_rva = core::ptr::read_unaligned(opt.add(112) as *const u32) as usize;
    let exp_sz = core::ptr::read_unaligned(opt.add(116) as *const u32) as usize;
    if exp_rva == 0 || exp_sz < 40 || exp_rva + 40 > size_of_image {
        return None;
    }

    let exp = b.add(exp_rva);
    let num_funcs = core::ptr::read_unaligned(exp.add(20) as *const u32) as usize;
    let num_names = core::ptr::read_unaligned(exp.add(24) as *const u32) as usize;
    let addr_funcs = core::ptr::read_unaligned(exp.add(28) as *const u32) as usize;
    let addr_names = core::ptr::read_unaligned(exp.add(32) as *const u32) as usize;
    let addr_ords = core::ptr::read_unaligned(exp.add(36) as *const u32) as usize;

    if addr_funcs == 0 || addr_names == 0 || addr_ords == 0 {
        return None;
    }

    let funcs = b.add(addr_funcs) as *const u32;
    let names = b.add(addr_names) as *const u32;
    let ords = b.add(addr_ords) as *const u16;

    let target_rva = (target_va - mod_base as u64) as u32;
    let mut best_rva = 0u32;
    let mut best_name_rva = 0u32;

    let limit = num_names.min(16384);
    for i in 0..limit {
        let ord_idx = core::ptr::read_unaligned(ords.add(i)) as usize;
        if ord_idx >= num_funcs {
            continue;
        }
        let fn_rva = core::ptr::read_unaligned(funcs.add(ord_idx));
        if fn_rva == 0 || (fn_rva as usize) >= size_of_image {
            continue;
        }
        // Ignorar forwarders dentro del directorio de exportaciones
        if (fn_rva as usize) >= exp_rva && (fn_rva as usize) < exp_rva + exp_sz {
            continue;
        }
        if fn_rva <= target_rva && fn_rva >= best_rva {
            best_rva = fn_rva;
            best_name_rva = core::ptr::read_unaligned(names.add(i));
        }
    }

    if best_rva != 0 && best_name_rva != 0 && (best_name_rva as usize) < size_of_image {
        // Si está a más de 2 MB del último export conocido (ej. métodos internos de IL2CPP),
        // preferimos devolver None para formatear `Module!+0xRVA` con precisión.
        if target_rva - best_rva > 0x20_0000 {
            return None;
        }
        let s = b.add(best_name_rva as usize);
        let mut len = 0usize;
        while len < 254 && (best_name_rva as usize + len) < size_of_image {
            let c = *s.add(len);
            if c == 0 {
                break;
            }
            sym_name_out[len] = c;
            len += 1;
        }
        sym_name_out[len] = 0;
        if len > 0 {
            return Some((mod_base as u64 + best_rva as u64, len));
        }
    }
    None
}

/// Resuelve cualquier dirección `addr` a `(sym_addr, displacement, sym_name_bytes, mod_base, mod_name_bytes)`
unsafe fn resolve_address_symbol(
    addr: u64,
    sym_buf: &mut [u8; 256],
    mod_buf: &mut [u8; 128],
) -> (u64, u64, usize, u64, usize) {
    sym_buf[0] = 0;
    mod_buf[0] = 0;

    // 1. Buscar en módulos PE del PEB->Ldr
    let entry = find_loaded_module_by_base(addr as usize);
    if !entry.is_null() {
        let base = (*entry).DllBase as usize;
        let slice = (*entry).BaseDllName.as_slice();
        let mlen = slice.len().min(126);
        for i in 0..mlen {
            mod_buf[i] = if slice[i] < 128 { slice[i] as u8 } else { b'?' };
        }
        mod_buf[mlen] = 0;

        if let Some((fn_va, slen)) = find_closest_pe_export(base, addr, sym_buf) {
            return (fn_va, addr.saturating_sub(fn_va), slen, base as u64, mlen);
        }

        // Si el PE tiene `.pdata`, obtener el inicio real de la función con `gnu_rtl_lookup_function_entry`
        let mut img_base = 0u64;
        let rf = gnu_rtl_lookup_function_entry(addr, &mut img_base, ptr::null_mut()) as *const u32;
        let fn_start = if !rf.is_null() && img_base != 0 {
            let begin_rva = *rf;
            img_base + begin_rva as u64
        } else {
            addr
        };
        let rva = fn_start.saturating_sub(base as u64);

        let mut pos = 0usize;
        let copy_n = mlen.min(180);
        sym_buf[..copy_n].copy_from_slice(&mod_buf[..copy_n]);
        pos += copy_n;
        sym_buf[pos] = b'!';
        pos += 1;
        pos += format_hex_u64(rva, &mut sym_buf[pos..]);
        sym_buf[pos] = 0;
        return (fn_start, addr.saturating_sub(fn_start), pos, base as u64, mlen);
    }

    // 2. Buscar en objetos compartidos ELF (.so) vía `dladdr`
    let mut info = DlInfo {
        dli_fname: ptr::null(),
        dli_fbase: ptr::null_mut(),
        dli_sname: ptr::null(),
        dli_saddr: ptr::null_mut(),
    };
    if dladdr(addr as *const c_void, &mut info) != 0 && !info.dli_fbase.is_null() {
        let fbase = info.dli_fbase as u64;
        let mut mlen = 0usize;
        if !info.dli_fname.is_null() {
            let flen = strlen(info.dli_fname);
            let mut start = 0usize;
            for i in 0..flen {
                if *info.dli_fname.add(i) == b'/' {
                    start = i + 1;
                }
            }
            mlen = (flen - start).min(126);
            for i in 0..mlen {
                mod_buf[i] = *info.dli_fname.add(start + i);
            }
            mod_buf[mlen] = 0;
        }
        if !info.dli_sname.is_null() {
            let slen = strlen(info.dli_sname).min(254);
            for i in 0..slen {
                sym_buf[i] = *info.dli_sname.add(i);
            }
            sym_buf[slen] = 0;
            let saddr = if !info.dli_saddr.is_null() {
                info.dli_saddr as u64
            } else {
                addr
            };
            return (saddr, addr.saturating_sub(saddr), slen, fbase, mlen);
        } else {
            let rva = addr.saturating_sub(fbase);
            let mut pos = 0usize;
            let copy_n = mlen.min(180);
            sym_buf[..copy_n].copy_from_slice(&mod_buf[..copy_n]);
            pos += copy_n;
            sym_buf[pos] = b'!';
            pos += 1;
            pos += format_hex_u64(rva, &mut sym_buf[pos..]);
            sym_buf[pos] = 0;
            return (addr, 0, pos, fbase, mlen);
        }
    }

    // 3. Fallback si la dirección no pertenece a ningún módulo conocido
    let mut pos = 0usize;
    sym_buf[..4].copy_from_slice(b"sub_");
    pos += 4;
    pos += format_hex_u64(addr, &mut sym_buf[pos..]);
    sym_buf[pos] = 0;
    (addr, 0, pos, 0, 0)
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymInitialize(
    _h_process: *mut c_void,
    user_search_path: *const u8,
    _invade_process: i32,
) -> i32 {
    crate::log::cole_trace_api("SymInitialize");
    if !user_search_path.is_null() && is_valid_user_ptr(user_search_path as usize) {
        let len = strlen(user_search_path).min(510);
        let slice = core::slice::from_raw_parts(user_search_path, len);
        set_search_path_bytes(slice);
    } else {
        set_search_path_bytes(b".");
    }
    SYM_INITIALIZED.store(true, Ordering::Release);
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymInitializeW(
    _h_process: *mut c_void,
    user_search_path: *const u16,
    _invade_process: i32,
) -> i32 {
    crate::log::cole_trace_api("SymInitializeW");
    if !user_search_path.is_null() && is_valid_user_ptr(user_search_path as usize) {
        let mut tmp = [0u8; 512];
        let mut n = 0usize;
        while n < 510 {
            let w = *user_search_path.add(n);
            if w == 0 {
                break;
            }
            tmp[n] = if w < 128 { w as u8 } else { b'?' };
            n += 1;
        }
        set_search_path_bytes(&tmp[..n]);
    } else {
        set_search_path_bytes(b".");
    }
    SYM_INITIALIZED.store(true, Ordering::Release);
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymCleanup(_h_process: *mut c_void) -> i32 {
    crate::log::cole_trace_api("SymCleanup");
    SYM_INITIALIZED.store(false, Ordering::Release);
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetOptions() -> u32 {
    crate::log::cole_trace_api("SymGetOptions");
    SYM_OPTIONS.load(Ordering::Acquire)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymSetOptions(sym_options: u32) -> u32 {
    crate::log::cole_trace_api("SymSetOptions");
    SYM_OPTIONS.store(sym_options, Ordering::Release);
    sym_options
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetSearchPath(
    _h_process: *mut c_void,
    search_path: *mut u8,
    search_path_length: u32,
) -> i32 {
    crate::log::cole_trace_api("SymGetSearchPath");
    if search_path.is_null() || search_path_length == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let src = &*SYM_SEARCH_PATH.get();
    let mut len = 0usize;
    while len < src.len() && src[len] != 0 {
        len += 1;
    }
    if len == 0 {
        let def = b".";
        let n = def.len().min(search_path_length as usize - 1);
        memcpy(search_path as *mut c_void, def.as_ptr() as *const c_void, n);
        *search_path.add(n) = 0;
        return 1;
    }
    let n = len.min(search_path_length as usize - 1);
    memcpy(search_path as *mut c_void, src.as_ptr() as *const c_void, n);
    *search_path.add(n) = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetSearchPathW(
    _h_process: *mut c_void,
    search_path: *mut u16,
    search_path_length: u32,
) -> i32 {
    crate::log::cole_trace_api("SymGetSearchPathW");
    if search_path.is_null() || search_path_length == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut tmp = [0u8; 512];
    if SymGetSearchPath(_h_process, tmp.as_mut_ptr(), 512) == 0 {
        return 0;
    }
    let mut i = 0usize;
    let cap = (search_path_length as usize).saturating_sub(1);
    while i < cap && tmp[i] != 0 {
        *search_path.add(i) = tmp[i] as u16;
        i += 1;
    }
    *search_path.add(i) = 0;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymSetSearchPath(
    _h_process: *mut c_void,
    search_path: *const u8,
) -> i32 {
    crate::log::cole_trace_api("SymSetSearchPath");
    if !search_path.is_null() && is_valid_user_ptr(search_path as usize) {
        let len = strlen(search_path).min(510);
        set_search_path_bytes(core::slice::from_raw_parts(search_path, len));
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymSetSearchPathW(
    _h_process: *mut c_void,
    search_path: *const u16,
) -> i32 {
    crate::log::cole_trace_api("SymSetSearchPathW");
    if !search_path.is_null() && is_valid_user_ptr(search_path as usize) {
        let mut tmp = [0u8; 512];
        let mut n = 0usize;
        while n < 510 {
            let w = *search_path.add(n);
            if w == 0 {
                break;
            }
            tmp[n] = if w < 128 { w as u8 } else { b'?' };
            n += 1;
        }
        set_search_path_bytes(&tmp[..n]);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymFunctionTableAccess64(
    _h_process: *mut c_void,
    addr_base: u64,
) -> *mut c_void {
    crate::log::cole_trace_api("SymFunctionTableAccess64");
    let mut img_base = 0u64;
    gnu_rtl_lookup_function_entry(addr_base, &mut img_base, ptr::null_mut())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymFunctionTableAccess(
    h_process: *mut c_void,
    addr_base: u64,
) -> *mut c_void {
    SymFunctionTableAccess64(h_process, addr_base)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetModuleBase64(
    _h_process: *mut c_void,
    qw_addr: u64,
) -> u64 {
    crate::log::cole_trace_api("SymGetModuleBase64");
    if qw_addr < 0x10000 {
        return 0;
    }
    let entry = find_loaded_module_by_base(qw_addr as usize);
    if !entry.is_null() {
        return (*entry).DllBase as u64;
    }
    let mut info = DlInfo {
        dli_fname: ptr::null(),
        dli_fbase: ptr::null_mut(),
        dli_sname: ptr::null(),
        dli_saddr: ptr::null_mut(),
    };
    if dladdr(qw_addr as *const c_void, &mut info) != 0 && !info.dli_fbase.is_null() {
        return info.dli_fbase as u64;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetModuleBase(
    h_process: *mut c_void,
    dw_addr: u64,
) -> u64 {
    SymGetModuleBase64(h_process, dw_addr)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetModuleInfo64(
    _h_process: *mut c_void,
    qw_addr: u64,
    module_info: *mut u8,
) -> i32 {
    crate::log::cole_trace_api("SymGetModuleInfo64");
    if module_info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let size_of_struct = *(module_info as *const u32) as usize;
    if size_of_struct < 0x48 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }

    let mut sym_buf = [0u8; 256];
    let mut mod_buf = [0u8; 128];
    let (_, _, _, mod_base, mlen) = resolve_address_symbol(qw_addr, &mut sym_buf, &mut mod_buf);
    if mod_base == 0 {
        set_last_error(ERROR_MOD_NOT_FOUND);
        return 0;
    }

    memset(module_info as *mut c_void, 0, size_of_struct);
    *(module_info as *mut u32) = size_of_struct as u32;
    *(module_info.add(0x08) as *mut u64) = mod_base;

    let mut img_size = 0x10_0000u32;
    let entry = find_loaded_module_by_base(mod_base as usize);
    if !entry.is_null() && (*entry).SizeOfImage != 0 {
        img_size = (*entry).SizeOfImage;
    }
    *(module_info.add(0x10) as *mut u32) = img_size;
    *(module_info.add(0x1C) as *mut u32) = 1; // NumSyms
    *(module_info.add(0x20) as *mut u32) = SYM_EXPORT;

    // ModuleName en +0x24 (32 bytes)
    let mod_name_cap = 31.min(mlen);
    if size_of_struct >= 0x44 {
        memcpy(
            module_info.add(0x24) as *mut c_void,
            mod_buf.as_ptr() as *const c_void,
            mod_name_cap,
        );
    }
    // ImageName en +0x44 (256 bytes)
    if size_of_struct >= 0x144 {
        memcpy(
            module_info.add(0x44) as *mut c_void,
            mod_buf.as_ptr() as *const c_void,
            mlen.min(255),
        );
    }
    // LoadedImageName en +0x144 (256 bytes)
    if size_of_struct >= 0x244 {
        memcpy(
            module_info.add(0x144) as *mut c_void,
            mod_buf.as_ptr() as *const c_void,
            mlen.min(255),
        );
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetModuleInfoW64(
    _h_process: *mut c_void,
    qw_addr: u64,
    module_info: *mut u8,
) -> i32 {
    crate::log::cole_trace_api("SymGetModuleInfoW64");
    if module_info.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let size_of_struct = *(module_info as *const u32) as usize;
    if size_of_struct < 0x64 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut sym_buf = [0u8; 256];
    let mut mod_buf = [0u8; 128];
    let (_, _, _, mod_base, mlen) = resolve_address_symbol(qw_addr, &mut sym_buf, &mut mod_buf);
    if mod_base == 0 {
        set_last_error(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    memset(module_info as *mut c_void, 0, size_of_struct);
    *(module_info as *mut u32) = size_of_struct as u32;
    *(module_info.add(0x08) as *mut u64) = mod_base;
    let entry = find_loaded_module_by_base(mod_base as usize);
    let img_size = if !entry.is_null() && (*entry).SizeOfImage != 0 {
        (*entry).SizeOfImage
    } else {
        0x10_0000
    };
    *(module_info.add(0x10) as *mut u32) = img_size;
    *(module_info.add(0x1C) as *mut u32) = 1;
    *(module_info.add(0x20) as *mut u32) = SYM_EXPORT;

    // ModuleName[32] (WCHAR) en +0x24
    let wmod = module_info.add(0x24) as *mut u16;
    for i in 0..mlen.min(31) {
        *wmod.add(i) = mod_buf[i] as u16;
    }
    if size_of_struct >= 0x264 {
        let wimg = module_info.add(0x64) as *mut u16;
        for i in 0..mlen.min(255) {
            *wimg.add(i) = mod_buf[i] as u16;
        }
    }
    set_last_error(0);
    1
}
}
