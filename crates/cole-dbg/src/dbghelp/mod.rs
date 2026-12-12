//! (`.pdata` / `IMAGE_EXPORT_DIRECTORY` / `PEB->Ldr`) y `dladdr` de glibc.
//! `ImageNtHeader`, `ImageDirectoryEntryToData`, `MiniDumpWriteDump`, etc.) sobre las tablas PE
//! `SymGetLineFromAddr64`, `UnDecorateSymbolName`, `SymLoadModule64`, `SymGetSearchPath`,
//! `SymFromAddr`, `SymFunctionTableAccess64`, `SymGetModuleBase64`, `SymGetModuleInfo64`,
//! Implementación nativa de `dbghelp.dll` (`SymInitialize`, `StackWalk64`, `SymGetSymFromAddr64`,

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use cole_sys::types::ContextX64;
use cole_sys::unwind::{gnu_rtl_lookup_function_entry, gnu_rtl_virtual_unwind};
const DOS_MAGIC: u16 = 0x5A4D;
const PE_SIGNATURE: u32 = 0x0000_4550;
const PE64_OPT_MAGIC: u16 = 0x020B;
use crate::ldr_hooks::{VIRTUAL_COLEGL_BASE, VIRTUAL_COLESYS_BASE, VIRTUAL_COLEUI_BASE, find_loaded_module_by_base};
use cole_sys::types::{
    ColeLdrData, ColeLdrEntry, ColeListEntry, LDR_FLAG_ELF_NATIVE_SO, current_peb,
    is_valid_user_ptr, set_last_error,
};
use cole_sys::types::SyncCell;
use cole_sys::posix::*;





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
    cole_sys::log::cole_trace_api("SymInitialize");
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
    cole_sys::log::cole_trace_api("SymInitializeW");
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
    cole_sys::log::cole_trace_api("SymCleanup");
    SYM_INITIALIZED.store(false, Ordering::Release);
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetOptions() -> u32 {
    cole_sys::log::cole_trace_api("SymGetOptions");
    SYM_OPTIONS.load(Ordering::Acquire)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymSetOptions(sym_options: u32) -> u32 {
    cole_sys::log::cole_trace_api("SymSetOptions");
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
    cole_sys::log::cole_trace_api("SymGetSearchPath");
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
    cole_sys::log::cole_trace_api("SymGetSearchPathW");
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
    cole_sys::log::cole_trace_api("SymSetSearchPath");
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
    cole_sys::log::cole_trace_api("SymSetSearchPathW");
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
    cole_sys::log::cole_trace_api("SymFunctionTableAccess64");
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
    cole_sys::log::cole_trace_api("SymGetModuleBase64");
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
    cole_sys::log::cole_trace_api("SymGetModuleInfo64");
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
    cole_sys::log::cole_trace_api("SymGetModuleInfoW64");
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

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymGetSymFromAddr64(
    _h_process: *mut c_void,
    qw_addr: u64,
    pdw_displacement: *mut u64,
    symbol: *mut ImagehlpSymbol64,
) -> i32 {
    cole_sys::log::cole_trace_api("SymGetSymFromAddr64");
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
    cole_sys::log::cole_trace_api("SymFromAddr");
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
    cole_sys::log::cole_trace_api("SymFromAddrW");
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
    cole_sys::log::cole_trace_api("SymGetLineFromAddr64");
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
    cole_sys::log::cole_trace_api("SymGetLineFromAddrW64");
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
    cole_sys::log::cole_trace_api("SymLoadModule64");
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
        let h = crate::ldr_hooks::GetModuleHandleA(name_ptr);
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
    cole_sys::log::cole_trace_api("SymLoadModuleEx");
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
    cole_sys::log::cole_trace_api("SymLoadModuleExW");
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
        let h = crate::ldr_hooks::GetModuleHandleW(name_ptr);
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
    cole_sys::log::cole_trace_api("SymUnloadModule64");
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
    cole_sys::log::cole_trace_api("UnDecorateSymbolName");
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
    cole_sys::log::cole_trace_api("UnDecorateSymbolNameW");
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
    cole_sys::log::cole_trace_api("StackWalk64");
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
    cole_sys::log::cole_trace_api("ImageNtHeader");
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
    cole_sys::log::cole_trace_api("ImageDirectoryEntryToDataEx");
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
pub unsafe fn MiniDumpWriteDump(
    _h_process: *mut c_void,
    _process_id: u32,
    _h_file: *mut c_void,
    _dump_type: u32,
    _exception_param: *mut c_void,
    _user_stream_param: *mut c_void,
    _callback_param: *mut c_void,
) -> i32 {
    cole_sys::log::cole_trace_api("MiniDumpWriteDump");
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SymRegisterFunctionEntryCallback64(
    _h_process: *mut c_void,
    _cb_proc: *mut c_void,
    _user_context: u64,
) -> i32 {
    cole_sys::log::cole_trace_api("SymRegisterFunctionEntryCallback64");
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
    cole_sys::log::cole_trace_api("SymRegisterCallback64");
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
    cole_sys::log::cole_trace_api("SymRegisterCallbackW64");
    set_last_error(0);
    1
}
}

