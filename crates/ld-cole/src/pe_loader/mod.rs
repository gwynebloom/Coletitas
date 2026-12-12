//! (PE ↔ `.so` de Coletitas) y ejecución en orden topológico de `DllMain` en `ld-dll-linux.so`.
//! Cargador de módulos PE (`.exe` y `.dll`), resolución de `ApiSet`, snapping de IAT híbrido

use cole_sys::posix::{open, close, readlink, realpath, mmap, mprotect, calloc, O_RDONLY, MAP_ANONYMOUS, MAP_FIXED_NOREPLACE, MAP_PRIVATE, PROT_READ, PROT_WRITE};
use crate::log::{cole_log, cole_log_hex};
use crate::pe::*;
use crate::types::*;
use crate::SyncCell;
use crate::sym_router::{resolve_cole_symbol, resolve_cole_ordinal, resolve_cole_ordinal_for_dll, resolve_cole_ui_symbol_logged, resolve_cole_gl_symbol_logged, ensure_cole_ui_loaded, ensure_cole_gl_loaded, cole_stub_unimplemented_import};

pub use cole_sys::types::{VIRTUAL_COLESYS_BASE, VIRTUAL_COLEUI_BASE, VIRTUAL_COLEGL_BASE};

#[inline(always)]
fn is_mmap_error(p: *mut core::ffi::c_void) -> bool {
    p.is_null() || (p as usize) >= usize::MAX - 4095
}

const MAX_LOADED_MODULES: usize = 128;
pub static LDR_ENTRIES_POOL: SyncCell<[ColeLdrEntry; MAX_LOADED_MODULES]> = SyncCell::new([
    ColeLdrEntry {
        InLoadOrderLinks: ColeListEntry::null(),
        InMemoryOrderLinks: ColeListEntry::null(),
        InInitializationOrderLinks: ColeListEntry::null(),
        DllBase: core::ptr::null_mut(),
        EntryPoint: core::ptr::null_mut(),
        SizeOfImage: 0,
        _pad0: 0,
        FullDllName: ColeUnicodeString::empty(),
        BaseDllName: ColeUnicodeString::empty(),
        Flags: 0,
        LoadCount: 0,
        TlsIndex: 0,
        HashLinks: ColeListEntry::null(),
        TimeDateStamp: 0,
        _pad1: 0,
        EntryPointActivationContext: core::ptr::null_mut(),
        PatchInformation: core::ptr::null_mut(),
    };
    MAX_LOADED_MODULES
]);
static LDR_NAME_BUFS: SyncCell<[[u16; 64]; MAX_LOADED_MODULES]> = SyncCell::new([[0u16; 64]; MAX_LOADED_MODULES]);
/// Rutas completas estilo Windows (`C:\\...`) de las DLL PE mapeadas desde disco.
const FULL_PATH_UNITS: usize = 520;
static LDR_FULL_BUFS: SyncCell<[[u16; FULL_PATH_UNITS]; MAX_LOADED_MODULES]> =
    SyncCell::new([[0u16; FULL_PATH_UNITS]; MAX_LOADED_MODULES]);
pub static LDR_POOL_USED: SyncCell<usize> = SyncCell::new(0);

/// Módulos del sistema Windows que Coletitas fusiona en el nodo virtual `colesys`
/// (kernel32 + kernelbase + ntdll + CRT + ApiSets). No se distinguen entre sí:
/// todas las importaciones se resuelven contra el mismo multiplexor ELF.
#[inline]
pub fn is_coletitas_core_module_name(name: &str) -> bool {
    let bare = strip_pe_ext(name);
    bare.eq_ignore_ascii_case("ld-cole")
        || bare.eq_ignore_ascii_case("ld-linux-cole-x64")
        || bare.eq_ignore_ascii_case("ld-linux-cole-x86")
        || bare.eq_ignore_ascii_case("msvcrt")
        || bare.eq_ignore_ascii_case("ucrtbase")
        || bare.eq_ignore_ascii_case("kernel32")
        || bare.eq_ignore_ascii_case("kernelbase")
        || bare.eq_ignore_ascii_case("ntdll")
        || bare.eq_ignore_ascii_case("coletitas")
        || bare.eq_ignore_ascii_case("colesys")
        || bare.eq_ignore_ascii_case("advapi32")
        || bare.eq_ignore_ascii_case("combase")
        || bare.eq_ignore_ascii_case("ws2_32")
        || bare.eq_ignore_ascii_case("bcrypt")
        || bare.eq_ignore_ascii_case("wsock32")
        || bare.eq_ignore_ascii_case("dwrite")
        || bare.eq_ignore_ascii_case("winrt")
        || bare.eq_ignore_ascii_case("sechost")
        || bare.eq_ignore_ascii_case("rpcrt4")
        || bare.eq_ignore_ascii_case("winhttp")
        || bare.eq_ignore_ascii_case("wininet")
        || bare.eq_ignore_ascii_case("ole32")
        || bare.eq_ignore_ascii_case("oleaut32")
        || bare.eq_ignore_ascii_case("shlwapi")
        || bare.eq_ignore_ascii_case("crypt32")
        || bare.eq_ignore_ascii_case("winmm")
        || bare.eq_ignore_ascii_case("iphlpapi")
        || bare.eq_ignore_ascii_case("psapi")
        || bare.eq_ignore_ascii_case("userenv")
        || bare.eq_ignore_ascii_case("powrprof")
        || bare.eq_ignore_ascii_case("avrt")
        || bare.eq_ignore_ascii_case("mmdevapi")
        || bare.eq_ignore_ascii_case("dsound")
        || bare.eq_ignore_ascii_case("xaudio2_7")
        || bare.eq_ignore_ascii_case("xaudio2_8")
        || bare.eq_ignore_ascii_case("xaudio2_9")
        || bare.eq_ignore_ascii_case("propsys")
        || bare.eq_ignore_ascii_case("dnsapi")
        || bare.eq_ignore_ascii_case("mswsock")
        || bare.eq_ignore_ascii_case("secur32")
        || bare.eq_ignore_ascii_case("security")
        || bare.eq_ignore_ascii_case("sspicli")
        || bare.eq_ignore_ascii_case("netapi32")
        || bare.eq_ignore_ascii_case("wtsapi32")
        || bare.eq_ignore_ascii_case("dbghelp")
        || bare.eq_ignore_ascii_case("wintrust")
        || bare.eq_ignore_ascii_case("version")
        || bare.eq_ignore_ascii_case("pathcch")
        || bare.eq_ignore_ascii_case("cfgmgr32")
        || bare.eq_ignore_ascii_case("normaliz")
        || bare.eq_ignore_ascii_case("cryptsp")
        || bare.eq_ignore_ascii_case("cryptbase")
        || bare.eq_ignore_ascii_case("ncrypt")
        || bare.eq_ignore_ascii_case("profapi")
        || bare.eq_ignore_ascii_case("mpr")
        || bare.eq_ignore_ascii_case("cabinet")
        || bare.eq_ignore_ascii_case("winnsi")
        || bare.eq_ignore_ascii_case("dhcpcsvc")
        || bare.eq_ignore_ascii_case("dhcpcsvc6")
        || bare.eq_ignore_ascii_case("wevtapi")
        || bare.eq_ignore_ascii_case("pdh")
        || bare.eq_ignore_ascii_case("ktmw32")
        || bare.eq_ignore_ascii_case("vcomp")
        || bare.eq_ignore_ascii_case("vcomp140")
        || (bare.len() >= 5 && bare[..5].eq_ignore_ascii_case("msvcr"))
        || (bare.len() >= 5 && bare[..5].eq_ignore_ascii_case("msvcp"))
        || (bare.len() >= 9 && bare[..9].eq_ignore_ascii_case("vcruntime"))
        || (bare.len() >= 6 && bare[..6].eq_ignore_ascii_case("concrt"))
        // user32 / gdi32 viven en `libcole-ui.so` (ver `is_coletitas_ui_module_name`)
        || bare.len() >= 7 && bare[..7].eq_ignore_ascii_case("api-ms-")
        || bare.len() >= 7 && bare[..7].eq_ignore_ascii_case("ext-ms-")
}

/// Módulos de Display Server / Input / UI resueltos contra `libcole-ui.so`
#[inline]
pub fn is_coletitas_ui_module_name(name: &str) -> bool {
    let bare = strip_pe_ext(name);
    bare.eq_ignore_ascii_case("user32")
        || bare.eq_ignore_ascii_case("gdi32")
        || bare.eq_ignore_ascii_case("gdiplus")
        || (bare.len() >= 5 && bare[..5].eq_ignore_ascii_case("d3dx9"))
        || bare.eq_ignore_ascii_case("shell32")
        || bare.eq_ignore_ascii_case("imm32")
        || bare.eq_ignore_ascii_case("shcore")
        || bare.eq_ignore_ascii_case("setupapi")
        || bare.eq_ignore_ascii_case("hid")
        || bare.eq_ignore_ascii_case("xinput1_4")
        || bare.eq_ignore_ascii_case("xinput1_3")
        || bare.eq_ignore_ascii_case("xinput1_2")
        || bare.eq_ignore_ascii_case("xinput1_1")
        || bare.eq_ignore_ascii_case("xinput9_1_0")
        || bare.eq_ignore_ascii_case("dinput8")
        || bare.eq_ignore_ascii_case("dwmapi")
        || bare.eq_ignore_ascii_case("uxtheme")
        || bare.eq_ignore_ascii_case("comdlg32")
        || bare.eq_ignore_ascii_case("comctl32")
        || bare.eq_ignore_ascii_case("msimg32")
        || bare.eq_ignore_ascii_case("oleacc")
        || bare.eq_ignore_ascii_case("winspool")
        || bare.eq_ignore_ascii_case("cole-ui")
        || bare.eq_ignore_ascii_case("libcole-ui")
}

/// Módulos de OpenGL / WGL (`opengl32.dll`) y Vulkan (`vulkan-1.dll`) resueltos contra `libcole-gl.so`
#[inline]
pub fn is_coletitas_gl_module_name(name: &str) -> bool {
    let bare = strip_pe_ext(name);
    bare.eq_ignore_ascii_case("opengl32")
        || bare.eq_ignore_ascii_case("vulkan-1")
        || bare.eq_ignore_ascii_case("cole-gl")
        || bare.eq_ignore_ascii_case("libcole-gl")
}


#[inline(always)]
unsafe fn peb_image_base(peb: *const u8) -> usize {
    #[cfg(target_pointer_width = "64")]
    { *(peb.add(0x10) as *const usize) }
    #[cfg(target_pointer_width = "32")]
    { *(peb.add(0x08) as *const usize) }
}

#[inline(always)]
unsafe fn peb_ldr_mut(peb: *const u8) -> *mut ColeLdrData {
    #[cfg(target_pointer_width = "64")]
    { *(peb.add(0x18) as *const *mut ColeLdrData) }
    #[cfg(target_pointer_width = "32")]
    { *(peb.add(0x0C) as *const *mut ColeLdrData) }
}

pub fn strip_pe_ext(s: &str) -> &str {
    let mut base = s;
    for (idx, b) in s.bytes().enumerate() {
        if b == b'\\' || b == b'/' {
            if idx + 1 < s.len() {
                base = &s[idx + 1..];
            }
        }
    }
    for ext in &[".dll", ".pyd", ".exe", ".so", ".drv", ".sys", ".ocx", ".cpl", ".mui"] {
        if base.len() > ext.len() && base[base.len() - ext.len()..].eq_ignore_ascii_case(ext) {
            return &base[..base.len() - ext.len()];
        }
    }
    base
}

/// Mapea una cabecera PE32+ sintética válida en solo-lectura para nodos virtuales (`0x180000000`, `0x190000000`, `0x1A0000000`)
/// de modo que cualquier recorrido de `PEB->Ldr` que lea `DllBase` encuentre un `IMAGE_DOS_HEADER` + `IMAGE_NT_HEADERS64` válido sin `SIGSEGV`.
unsafe fn ensure_virtual_pe_header_mapped(base: usize, size_of_image: u32) {
    if base < 0x10000 {
        return;
    }
    let map_sz = (size_of_image as usize).max(0x10000);
    let m = cole_sys::posix::mmap(
        base as *mut core::ffi::c_void,
        map_sz,
        cole_sys::posix::PROT_READ | cole_sys::posix::PROT_WRITE,
        cole_sys::posix::MAP_PRIVATE
            | cole_sys::posix::MAP_ANONYMOUS
            | cole_sys::posix::MAP_FIXED_NOREPLACE,
        -1,
        0,
    );
    if is_mmap_error(m) || (m as usize) != base {
        return;
    }
    let p = base as *mut u8;
    // DOS Header
    core::ptr::write_unaligned(p as *mut u16, DOS_MAGIC); // "MZ"
    core::ptr::write_unaligned(p.add(0x3C) as *mut u32, 0x40); // e_lfanew = 0x40
    // NT Headers64 en +0x40
    let nt = p.add(0x40);
    core::ptr::write_unaligned(nt as *mut u32, PE_SIGNATURE); // "PE\0\0"
    #[cfg(target_pointer_width = "64")]
    {
        core::ptr::write_unaligned(nt.add(4) as *mut u16, 0x8664); // IMAGE_FILE_MACHINE_AMD64
        core::ptr::write_unaligned(nt.add(6) as *mut u16, 1);
        core::ptr::write_unaligned(nt.add(20) as *mut u16, 0xF0);
        core::ptr::write_unaligned(nt.add(22) as *mut u16, 0x2022);
    }
    #[cfg(target_pointer_width = "32")]
    {
        core::ptr::write_unaligned(nt.add(4) as *mut u16, 0x014C); // IMAGE_FILE_MACHINE_I386
        core::ptr::write_unaligned(nt.add(6) as *mut u16, 1);
        core::ptr::write_unaligned(nt.add(20) as *mut u16, 0xE0);
        core::ptr::write_unaligned(nt.add(22) as *mut u16, 0x2102);
    }
    let opt = nt.add(24);
    #[cfg(target_pointer_width = "64")]
    core::ptr::write_unaligned(opt as *mut u16, PE64_OPT_MAGIC);
    #[cfg(target_pointer_width = "32")]
    core::ptr::write_unaligned(opt as *mut u16, 0x010B);
    core::ptr::write_unaligned(opt.add(16) as *mut u32, 0); // AddressOfEntryPoint = 0
    core::ptr::write_unaligned(opt.add(20) as *mut u32, 0x1000); // BaseOfCode
    #[cfg(target_pointer_width = "64")]
    core::ptr::write_unaligned(opt.add(24) as *mut u64, base as u64); // ImageBase
    #[cfg(target_pointer_width = "32")]
    core::ptr::write_unaligned(opt.add(28) as *mut u32, base as u32); // ImageBase (PE32)
    core::ptr::write_unaligned(opt.add(32) as *mut u32, 0x1000); // SectionAlignment
    core::ptr::write_unaligned(opt.add(36) as *mut u32, 0x200); // FileAlignment
    core::ptr::write_unaligned(opt.add(40) as *mut u16, 6); // MajorOperatingSystemVersion
    core::ptr::write_unaligned(opt.add(48) as *mut u16, 6); // MajorSubsystemVersion
    core::ptr::write_unaligned(opt.add(56) as *mut u32, map_sz as u32); // SizeOfImage
    core::ptr::write_unaligned(opt.add(60) as *mut u32, 0x400); // SizeOfHeaders
    core::ptr::write_unaligned(opt.add(68) as *mut u16, 3); // Subsystem = WINDOWS_CUI
    #[cfg(target_pointer_width = "64")]
    core::ptr::write_unaligned(opt.add(108) as *mut u32, 16); // NumberOfRvaAndSizes = 16
    #[cfg(target_pointer_width = "32")]
    core::ptr::write_unaligned(opt.add(92) as *mut u32, 16); // NumberOfRvaAndSizes = 16 (PE32)
    #[cfg(target_pointer_width = "64")]
    let sec = opt.add(0xF0);
    #[cfg(target_pointer_width = "32")]
    let sec = opt.add(0xE0);
    core::ptr::copy_nonoverlapping(b".text\0\0\0".as_ptr(), sec, 8);
    core::ptr::write_unaligned(sec.add(8) as *mut u32, (map_sz - 0x1000) as u32); // VirtualSize
    core::ptr::write_unaligned(sec.add(12) as *mut u32, 0x1000); // VirtualAddress
    core::ptr::write_unaligned(sec.add(16) as *mut u32, (map_sz - 0x1000) as u32); // SizeOfRawData
    core::ptr::write_unaligned(sec.add(20) as *mut u32, 0x400); // PointerToRawData
    core::ptr::write_unaligned(sec.add(36) as *mut u32, 0x6000_0020); // CNT_CODE | MEM_EXECUTE | MEM_READ

    let _ = cole_sys::posix::mprotect(
        base as *mut core::ffi::c_void,
        map_sz,
        cole_sys::posix::PROT_READ,
    );
}

/// Aloca e inserta un `ColeLdrEntry` en las listas del `PEB->Ldr`
pub unsafe fn allocate_and_insert_ldr_entry(
    base: usize,
    entry_point: usize,
    size_of_image: u32,
    base_name_ascii: &str,
    flags: u32,
) -> *mut ColeLdrEntry {
    unsafe {
        let idx = *LDR_POOL_USED.get();
        if idx >= MAX_LOADED_MODULES {
            return core::ptr::null_mut();
        }
        *LDR_POOL_USED.get() = idx + 1;

        let entry = &mut (*LDR_ENTRIES_POOL.get())[idx] as *mut ColeLdrEntry;
        let nbuf = &mut (*LDR_NAME_BUFS.get())[idx];
        let bytes = base_name_ascii.as_bytes();
        let n = bytes.len().min(62);
        for i in 0..n {
            nbuf[i] = bytes[i] as u16;
        }
        nbuf[n] = 0;

        if (flags & LDR_FLAG_ELF_NATIVE_SO) != 0 {
            ensure_virtual_pe_header_mapped(base, size_of_image);
        }
        (*entry).DllBase = base as ColePtr;
        (*entry).EntryPoint = entry_point as ColePtr;
        (*entry).SizeOfImage = size_of_image;
        (*entry).Flags = flags | LDR_FLAG_ENTRY_INSERTED;
        (*entry).LoadCount = -1;
        (*entry).BaseDllName = ColeUnicodeString {
            Length: (n * 2) as u16,
            MaximumLength: ((n + 1) * 2) as u16,
            Buffer: nbuf.as_mut_ptr(),
        };
        (*entry).FullDllName = (*entry).BaseDllName;

        let peb = current_peb();
        if is_valid_user_ptr(peb as usize) {
            let ldr = peb_ldr_mut(peb);
            if is_valid_user_ptr(ldr as usize) {
                cole_list_insert_tail(&mut (*ldr).InLoadOrderModuleList, &mut (*entry).InLoadOrderLinks);
                cole_list_insert_tail(&mut (*ldr).InMemoryOrderModuleList, &mut (*entry).InMemoryOrderLinks);
            }
        }
        entry
    }
}

/// Fija `FullDllName` con la ruta absoluta real del archivo (`C:\\home\\...\\x.dll`).
/// Sin esto `GetModuleFileNameW(hModule)` devolvía solo el nombre base y cualquier DLL que
/// derive su directorio de ahí (rutas de configuración, archivos junto a la DLL) fallaba.
pub unsafe fn set_full_dll_path_from_win_bytes(entry: *mut ColeLdrEntry, win_bytes: &[u8]) {
    unsafe {
        let idx = entry.offset_from((*LDR_ENTRIES_POOL.get()).as_ptr());
        if idx < 0 || idx as usize >= MAX_LOADED_MODULES || win_bytes.is_empty() {
            return;
        }
        let buf = &mut (*LDR_FULL_BUFS.get())[idx as usize];
        let n = win_bytes.len().min(FULL_PATH_UNITS - 1);
        for i in 0..n {
            buf[i] = win_bytes[i] as u16;
        }
        buf[n] = 0;
        (*entry).FullDllName = ColeUnicodeString {
            Length: (n * 2) as u16,
            MaximumLength: ((n + 1) * 2) as u16,
            Buffer: buf.as_mut_ptr(),
        };
    }
}

pub unsafe fn set_full_dll_path(entry: *mut ColeLdrEntry, unix_path: *const u8) {
    
    unsafe {
        let idx = entry.offset_from((*LDR_ENTRIES_POOL.get()).as_ptr());
        if idx < 0 || idx as usize >= MAX_LOADED_MODULES {
            return;
        }
        let mut abs = [0u8; 4096];
        if realpath(unix_path, abs.as_mut_ptr()).is_null() {
            return;
        }
        let len = abs.iter().position(|&b| b == 0).unwrap_or(abs.len());
        let Ok(text) = core::str::from_utf8(&abs[..len]) else {
            return;
        };
        let buf = &mut (*LDR_FULL_BUFS.get())[idx as usize];
        buf[0] = b'C' as u16;
        buf[1] = b':' as u16;
        let mut n = 2usize;
        for ch in text.chars() {
            let mut tmp = [0u16; 2];
            let units: &[u16] = if ch == '/' {
                tmp[0] = b'\\' as u16;
                &tmp[..1]
            } else {
                ch.encode_utf16(&mut tmp)
            };
            if n + units.len() >= FULL_PATH_UNITS {
                break;
            }
            buf[n..n + units.len()].copy_from_slice(units);
            n += units.len();
        }
        buf[n] = 0;
        (*entry).FullDllName = ColeUnicodeString {
            Length: (n * 2) as u16,
            MaximumLength: ((n + 1) * 2) as u16,
            Buffer: buf.as_mut_ptr(),
        };
    }
}

/// Busca un módulo ya cargado. Todos los nombres core (kernel32, kernelbase,
/// ntdll, msvcrt, api-ms-*, etc.) se consideran el mismo nodo virtual `colesys`.
pub unsafe fn find_loaded_module(name: &str) -> *mut ColeLdrEntry {
    unsafe {
        let target_bare = if is_coletitas_core_module_name(name) {
            "colesys"
        } else if is_coletitas_ui_module_name(name) {
            "cole-ui"
        } else if is_coletitas_gl_module_name(name) {
            "cole-gl"

        } else {
            strip_pe_ext(name)
        };

        let count = *LDR_POOL_USED.get();
        for i in 0..count {
            let entry = &mut (*LDR_ENTRIES_POOL.get())[i] as *mut ColeLdrEntry;
            if (*entry).DllBase.is_null() {
                continue;
            }
            let slice = (*entry).BaseDllName.as_slice();
            let mut ascii = [0u8; 64];
            let n = slice.len().min(63);
            for k in 0..n {
                ascii[k] = if slice[k] < 128 { slice[k] as u8 } else { b'?' };
            }
            if let Ok(s) = core::str::from_utf8(&ascii[..n]) {
                let s_bare = strip_pe_ext(s);
                if s_bare.eq_ignore_ascii_case(target_bare) {
                    return entry;
                }
                if target_bare == "colesys" && is_coletitas_core_module_name(s) {
                    return entry;
                }
                if target_bare == "cole-ui" && is_coletitas_ui_module_name(s) {
                    return entry;
                }
                if target_bare == "cole-gl" && is_coletitas_gl_module_name(s) {
                    return entry;
                }
            }
        }
        core::ptr::null_mut()
    }
}

/// Busca un módulo por su dirección base (o que contenga la dirección si es interior al módulo)
pub unsafe fn find_loaded_module_by_base(base: usize) -> *mut ColeLdrEntry {
    unsafe {
        let count = *LDR_POOL_USED.get();
        for i in 0..count {
            let entry = &mut (*LDR_ENTRIES_POOL.get())[i] as *mut ColeLdrEntry;
            if ((*entry).DllBase as usize) == base {
                return entry;
            }
        }
        for i in 0..count {
            let entry = &mut (*LDR_ENTRIES_POOL.get())[i] as *mut ColeLdrEntry;
            let b = (*entry).DllBase as usize;
            let sz = (*entry).SizeOfImage as usize;
            if b != 0 && sz != 0 && base >= b && base < b.saturating_add(sz) {
                return entry;
            }
        }
        core::ptr::null_mut()
    }
}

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
                return crate::sym_router::resolve_cole_ui_symbol_logged(name);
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
                    return crate::sym_router::resolve_cole_ui_symbol_logged(ord_name);
                }
            }
            return 0;
        }
        if mod_base == VIRTUAL_COLEGL_BASE {
            if let Some(name) = func_name {
                return crate::sym_router::resolve_cole_gl_symbol_logged(name);
            }
            return 0;
        }
        if is_elf_virtual || mod_base == VIRTUAL_COLESYS_BASE {
            if let Some(name) = func_name {
                return resolve_cole_symbol(name);
            }
            if ordinal != 0 {
                return crate::sym_router::resolve_cole_ordinal(ordinal);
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
                return resolve_cole_symbol(name);
            }
            return 0;
        }

        let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
        let opt = b.add(e_lfanew + 24);
        let exp_magic = core::ptr::read_unaligned(opt as *const u16);
        let exp_dd_off = if exp_magic == PE64_OPT_MAGIC { 0x70 } else { 0x60 };
        let exp_rva = core::ptr::read_unaligned(opt.add(exp_dd_off) as *const u32) as usize;
        let exp_sz = core::ptr::read_unaligned(opt.add(exp_dd_off + 4) as *const u32) as usize;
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
            // Busqueda binaria O(log N) sobre AddressOfNames (ordenado lexicograficamente segun spec PE/COFF).
            let mut lo = 0usize;
            let mut hi = num_names;
            let mut found_idx: Option<usize> = None;
            while lo < hi {
                let mid = lo + ((hi - lo) >> 1);
                let n_rva = core::ptr::read_unaligned(names.add(mid)) as usize;
                let n_ptr = b.add(n_rva);
                let mut cmp: i32 = 0;
                for (k, &tb) in target.iter().enumerate() {
                    let nb = *n_ptr.add(k);
                    if nb != tb {
                        cmp = (nb as i32) - (tb as i32);
                        break;
                    }
                }
                if cmp == 0 {
                    let end_b = *n_ptr.add(target.len());
                    if end_b == 0 {
                        found_idx = Some(mid);
                        break;
                    } else {
                        cmp = end_b as i32;
                    }
                }
                if cmp < 0 {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if let Some(i) = found_idx {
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
                            return resolve_cole_symbol(fn_slice);
                        }
                    }
                    return mod_base + f_rva;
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
            if !crate::sym_router::ensure_cole_ui_loaded() {
                cole_log("[ld-cole.so] Modulo UI no encontrado en disco: ", dll_name);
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
            if !crate::sym_router::ensure_cole_gl_loaded() {
                cole_log("[ld-cole.so] Modulo GL no encontrado en disco: ", dll_name);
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
        let nt_dd_raw = crate::sym_router::cole_nt_dll_directory();
        let dll_dir_ptr: &[u8] = if !nt_dd_raw.is_null() {
            let mut n = 0usize;
            while n < 300 && *nt_dd_raw.add(n) != 0 { n += 1; }
            core::slice::from_raw_parts(nt_dd_raw, n)
        } else {
            crate::module_api::cole_dll_directory()
        };
        if !dll_dir_ptr.is_empty() {
            let mut raw = [0u8; 300];
            let mut rl = 0usize;
            while rl < 299 && rl < dll_dir_ptr.len() && dll_dir_ptr[rl] != 0 {
                let b = dll_dir_ptr[rl];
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
            let _ = crate::module_api::cole_add_dll_directory_utf8(&explicit_dir[..=explicit_dir_len]);
        }

        let mut added_dirs = [[0u8; 320]; 16];
        let mut added_lens = [0usize; 16];
        let mut out_idx = 0usize;
        // Primero directorios registrados por la app via AddDllDirectory / SetDllDirectoryW en libcole-nt.so
        for idx in 0..crate::module_api::MAX_ADDED_DLL_DIRS {
            if out_idx >= 16 { break; }
            let nt_p = crate::sym_router::cole_nt_added_dll_dir(idx);
            if !nt_p.is_null() {
                let mut raw = [0u8; 318];
                let mut rl = 0usize;
                while rl < 316 && *nt_p.add(rl) != 0 {
                    let b = *nt_p.add(rl);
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
                let mut l = 0usize;
                for &b in &raw[start..rl] {
                    if l < 316 {
                        added_dirs[out_idx][l] = b;
                        l += 1;
                    }
                }
                if l > 0 && added_dirs[out_idx][l - 1] != b'/' {
                    added_dirs[out_idx][l] = b'/';
                    l += 1;
                }
                if l > 0 {
                    added_lens[out_idx] = l;
                    out_idx += 1;
                }
            }
        }
        // Luego directorios agregados internamente en ld-cole
        for idx in 0..crate::module_api::MAX_ADDED_DLL_DIRS {
            if out_idx >= 16 { break; }
            let p = crate::module_api::cole_get_added_dll_dir(idx);
            if !p.is_empty() {
                let mut l = 0usize;
                while l < 318 && l < p.len() && p[l] != 0 {
                    added_dirs[out_idx][l] = p[l];
                    l += 1;
                }
                if l > 0 {
                    added_lens[out_idx] = l;
                    out_idx += 1;
                }
            }
        }

        // Descubrir la carpeta raíz del ejecutable ELF `coletitas` vía `/proc/self/exe`
        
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
        let interp_abs = cole_sys::vtable::cole_interp_abs_path_bytes();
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

        let prefixes: [&[u8]; 32] = [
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
            #[cfg(target_arch = "x86_64")] b"./x64/",
            #[cfg(target_arch = "x86")]    b"./x32/",
            #[cfg(target_arch = "x86_64")] b"./lib/py3-windows-x86_64/",
            #[cfg(target_arch = "x86")]    b"./x86/",
            #[cfg(target_arch = "x86_64")] b"./lib/py2-windows-x86_64/",
            #[cfg(target_arch = "x86")]    b"/usr/lib32/coletitas/dxvk/",
            #[cfg(target_arch = "x86_64")] b"./lib/windows-x86_64/",
            #[cfg(target_arch = "x86")]    b"/usr/share/dxvk/x32/",
            b"./dist/",
            #[cfg(target_arch = "x86_64")] b"/usr/lib/coletitas/",
            #[cfg(target_arch = "x86")]    b"/usr/lib32/coletitas/",
            #[cfg(target_arch = "x86_64")] b"/coletitas/dxvk/x64/",
            #[cfg(target_arch = "x86")]    b"/coletitas/dxvk/x32/",
            #[cfg(target_arch = "x86_64")] b"/coletitas/dxvk/",
            #[cfg(target_arch = "x86")]    b"/coletitas/dxvk32/",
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

        // Cache negativa O(1) para DLLs inexistentes (evita miles de open() repetidos de Mono/Unity).
        static MISSING_DLL_HASH: [core::sync::atomic::AtomicU64; 256] =
            [const { core::sync::atomic::AtomicU64::new(0) }; 256];
        let miss_key: u64 = {
            let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ ((out_idx as u64) << 40) ^ ((set_dll_dir_len as u64) << 24);
            for &c in dll_name.as_bytes() {
                let lc = if c >= b'A' && c <= b'Z' { c + 32 } else { c };
                h = (h ^ lc as u64).wrapping_mul(0x0100_0000_01b3);
            }
            if h == 0 { 1 } else { h }
        };
        let miss_slot = (miss_key as usize) & 255;
        if MISSING_DLL_HASH[miss_slot].load(core::sync::atomic::Ordering::Relaxed) == miss_key {
            return Err(COLE_ERR_MOD_NOT_FOUND);
        }

        for (pi, pref) in prefixes.iter().enumerate() {
            // Saltar prefijos duplicados (p.ej. multiples "./" cuando added_dirs estan vacios).
            let mut dup_pref = false;
            for prev in &prefixes[..pi] {
                if *prev == *pref {
                    dup_pref = true;
                    break;
                }
            }
            if dup_pref {
                continue;
            }
            for (vi, variant) in variants.iter().enumerate() {
                // Saltar variantes de capitalizacion identicas a una anterior.
                let mut dup_var = false;
                for prev_v in &variants[..vi] {
                    if *prev_v == *variant {
                        dup_var = true;
                        break;
                    }
                }
                if dup_var {
                    continue;
                }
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

                let fd = open(path.as_ptr(), O_RDONLY, 0);
                if fd >= 0 {
                    let mapped = map_pe_image_from_fd(fd, false);
                    let _ = close(fd);
                    if let Ok(pe) = mapped {
                        if let Some(slash_pos) = path[..pos].iter().rposition(|&b| b == b'/') {
                            let mut dir_buf = [0u8; 512];
                            dir_buf[..=slash_pos].copy_from_slice(&path[..=slash_pos]);
                            let _ = crate::module_api::cole_add_dll_directory_utf8(&dir_buf[..=slash_pos]);
                        }
                        cole_log("[ld-cole.so] DLL PE mapeada desde disco: ", leaf_str);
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
                            let ldr = peb_ldr_mut(peb);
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

        MISSING_DLL_HASH[miss_slot].store(miss_key, core::sync::atomic::Ordering::Relaxed);
        if !dll_name.ends_with(".dll.dll") { cole_log("[ld-cole.so] Modulo no encontrado en disco: ", dll_name); }
        Err(COLE_ERR_MOD_NOT_FOUND)
    }
}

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
                let mut thunk_ptr = b.add(thunk_rva) as *const usize;
                let mut iat_ptr = b.add(ft) as *mut usize;
                let mut t_idx = 0usize;
                let mut unresolved_in_dll = 0usize;

                while t_idx < 2048 {
                    t_idx += 1;
                    let val = core::ptr::read_unaligned(thunk_ptr);
                    if val == 0 {
                        break;
                    }
                    let resolved = if (val & (1usize << (usize::BITS - 1))) != 0 {
                        let ord = (val & 0xFFFF) as u16;
                        let addr = if is_elf_virtual || exp_base == VIRTUAL_COLESYS_BASE {
                            crate::sym_router::resolve_cole_ordinal_for_dll(dll_name, ord)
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
                                let mut lbuf = [0u8; 256];
                                let mut lp = 0usize;
                                for part in [dll_name.as_bytes(), b"#", s.as_bytes()] {
                                    let take = part.len().min(lbuf.len() - lp);
                                    lbuf[lp..lp + take].copy_from_slice(&part[..take]);
                                    lp += take;
                                }
                                if let Ok(full) = core::str::from_utf8(&lbuf[..lp]) {
                                    cole_log("[ld-cole.so] FALTA ", full);
                                }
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
                                let mut lbuf = [0u8; 256];
                                let mut lp = 0usize;
                                for part in [dll_name.as_bytes(), b"!", s.as_bytes()] {
                                    let take = part.len().min(lbuf.len() - lp);
                                    lbuf[lp..lp + take].copy_from_slice(&part[..take]);
                                    lp += take;
                                }
                                if let Ok(full) = core::str::from_utf8(&lbuf[..lp]) {
                                    cole_log("[ld-cole.so] FALTA ", full);
                                }
                            }
                        }
                        addr
                    };
                    let final_va = if resolved != 0 {
                        resolved
                    } else {
                        crate::sym_router::cole_stub_unimplemented_import as *const () as usize
                    };
                    core::ptr::write_unaligned(iat_ptr, final_va);
                    thunk_ptr = thunk_ptr.add(1);
                    iat_ptr = iat_ptr.add(1);
                }
                if unresolved_in_dll > 0 {
                    cole_log("[ld-cole.so] imports incompletos en ", dll_name);
                }
            } else {
                cole_log("[ld-cole.so] DLL de import no encontrada: ", dll_name);
                // Recorrer la tabla de thunks (OriginalFirstThunk / FirstThunk) de la DLL faltante
                // para listar exactamente qué símbolos u ordinales requiere el ejecutable.
                let thunk_rva = if oft != 0 { oft } else { ft };
                if thunk_rva != 0 {
                    let mut thunk_ptr = b.add(thunk_rva) as *const usize;
                    let mut iat_ptr = b.add(ft) as *mut usize;
                    let mut t_idx = 0usize;
                    while t_idx < 2048 {
                        t_idx += 1;
                        let val = core::ptr::read_unaligned(thunk_ptr);
                        if val == 0 {
                            break;
                        }
                        if (val & (1usize << (usize::BITS - 1))) != 0 {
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
                                let mut lbuf = [0u8; 256];
                                let mut lp = 0usize;
                                for part in [dll_name.as_bytes(), b"#", s.as_bytes()] {
                                    let take = part.len().min(lbuf.len() - lp);
                                    lbuf[lp..lp + take].copy_from_slice(&part[..take]);
                                    lp += take;
                                }
                                if let Ok(full) = core::str::from_utf8(&lbuf[..lp]) {
                                    cole_log("[ld-cole.so] FALTA ", full);
                                }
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
                                let mut lbuf = [0u8; 256];
                                let mut lp = 0usize;
                                for part in [dll_name.as_bytes(), b"!", s.as_bytes()] {
                                    let take = part.len().min(lbuf.len() - lp);
                                    lbuf[lp..lp + take].copy_from_slice(&part[..take]);
                                    lp += take;
                                }
                                if let Ok(full) = core::str::from_utf8(&lbuf[..lp]) {
                                    cole_log("[ld-cole.so] FALTA ", full);
                                }
                            }
                        }
                        if ft != 0 && oft != 0 {
                            let stub_va = crate::sym_router::cole_stub_unimplemented_import as *const () as usize;
                            core::ptr::write_unaligned(iat_ptr, stub_va);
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
        let exe_base = peb_image_base(peb);
        let ldr = peb_ldr_mut(peb);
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
                            cole_log_hex("[ld-cole.so] ", "Ejecutando DllMain(PROCESS_ATTACH) base=", base as u64);
                            let dll_main: cole_sys::cole_winapi_ty!(unsafe fn(ColePtr, u32, ColePtr) -> ColeBool)=
                                core::mem::transmute(ep);
                            let ok = dll_main(base as ColePtr, DLL_PROCESS_ATTACH, 1 as ColePtr);
                            if ok == 0 {
                                cole_log(
                                    "[ld-cole.so] ",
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
unsafe fn notify_pe_dllmains_for_thread(reason: u32) {
    let peb = current_peb();
    if !is_valid_user_ptr(peb as usize) {
        return;
    }
    let exe_base = peb_image_base(peb);
    let ldr = peb_ldr_mut(peb);
    if !is_valid_user_ptr(ldr as usize) {
        return;
    }
    let mut targets = [(0usize, 0usize); 64];
    let mut n = 0usize;
    let head = &(*ldr).InLoadOrderModuleList as *const ColeListEntry;
    let mut cur = (*head).Flink;
    let mut guard = 0usize;
    while !cur.is_null() && cur != head as *mut _ && guard < 128 && n < 64 {
        guard += 1;
        if !is_valid_user_ptr(cur as usize) {
            break;
        }
        let entry = cur as *const ColeLdrEntry;
        let base = (*entry).DllBase as usize;
        let ep = (*entry).EntryPoint as usize;
        let flags = (*entry).Flags;
        if base != 0
            && base != exe_base
            && (flags & LDR_FLAG_ELF_NATIVE_SO) == 0
            && (flags & LDR_FLAG_PROCESS_ATTACH_CALLED) != 0
            && (flags & LDR_FLAG_DONT_CALL_FOR_THREADS) == 0
            && is_valid_user_ptr(ep)
        {
            targets[n] = (base, ep);
            n += 1;
        }
        cur = (*cur).Flink;
    }
    if reason == 3 {
        // DLL_THREAD_DETACH en orden inverso (como Windows)
        let mut i = n;
        while i > 0 {
            i -= 1;
            let (base, ep) = targets[i];
            let dll_main: cole_sys::cole_winapi_ty!(unsafe fn(ColePtr, u32, ColePtr) -> ColeBool)=
                core::mem::transmute(ep);
            let _ = dll_main(base as ColePtr, reason, core::ptr::null_mut());
        }
    } else {
        for i in 0..n {
            let (base, ep) = targets[i];
            let dll_main: cole_sys::cole_winapi_ty!(unsafe fn(ColePtr, u32, ColePtr) -> ColeBool)=
                core::mem::transmute(ep);
            let _ = dll_main(base as ColePtr, reason, core::ptr::null_mut());
        }
    }
}

pub unsafe fn run_pe_tls_thread_callbacks(reason: u32) {
    if reason == 3 {
        notify_pe_dllmains_for_thread(reason);
    }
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
                let cb: cole_sys::cole_winapi_ty!(unsafe fn(ColePtr, u32, ColePtr)) =
                    core::mem::transmute(fn_va);
                cb(tpls[idx].image_base as ColePtr, reason, core::ptr::null_mut());
                cb_ptr = cb_ptr.add(1);
            }
        }
    }
    if reason == 2 {
        notify_pe_dllmains_for_thread(reason);
    }
}
static REGISTERED_TLS_ARRAYS: SyncCell<[*mut usize; MAX_TLS_THREADS]> =
    SyncCell::new([core::ptr::null_mut(); MAX_TLS_THREADS]);
static REGISTERED_TLS_ARRAY_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

unsafe fn alloc_and_fill_tls_block(tpl: &StaticTlsTemplate) -> *mut u8 {
    let block = cole_sys::posix::calloc(1, tpl.total_bytes.max(64)) as *mut u8;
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
        let tls_magic = core::ptr::read_unaligned(opt as *const u16);
        let is_pe64 = tls_magic == PE64_OPT_MAGIC;
        if !is_pe64 && tls_magic != 0x010B {
            return;
        }
        let size_of_image = core::ptr::read_unaligned(opt.add(56) as *const u32) as usize;
        let dd_base = if is_pe64 { 0x70 } else { 0x60 };
        let min_tls_sz = if is_pe64 { 40 } else { 24 };
        let tls_rva = core::ptr::read_unaligned(opt.add(dd_base + 9 * 8) as *const u32) as usize;
        let tls_sz = core::ptr::read_unaligned(opt.add(dd_base + 9 * 8 + 4) as *const u32) as usize;
        if tls_rva == 0 || tls_sz < min_tls_sz || tls_rva + min_tls_sz > size_of_image {
            return;
        }

        let tls_dir = b.add(tls_rva);
        let (raw_start, raw_end, addr_of_index, addr_of_callbacks, zero_fill_sz) = if is_pe64 {
            (
                core::ptr::read_unaligned(tls_dir.add(0) as *const u64) as usize,
                core::ptr::read_unaligned(tls_dir.add(8) as *const u64) as usize,
                core::ptr::read_unaligned(tls_dir.add(16) as *const u64) as usize,
                core::ptr::read_unaligned(tls_dir.add(24) as *const u64) as usize,
                core::ptr::read_unaligned(tls_dir.add(32) as *const u32) as usize,
            )
        } else {
            (
                core::ptr::read_unaligned(tls_dir.add(0) as *const u32) as usize,
                core::ptr::read_unaligned(tls_dir.add(4) as *const u32) as usize,
                core::ptr::read_unaligned(tls_dir.add(8) as *const u32) as usize,
                core::ptr::read_unaligned(tls_dir.add(12) as *const u32) as usize,
                core::ptr::read_unaligned(tls_dir.add(16) as *const u32) as usize,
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
            #[cfg(target_pointer_width = "64")]
            let tls_array = *(teb.add(0x58) as *const *mut usize);
            #[cfg(target_pointer_width = "32")]
            let tls_array = *(teb.add(0x2C) as *const *mut usize);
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
                let cb: cole_sys::cole_winapi_ty!(unsafe fn(ColePtr, u32, ColePtr)) =
                    core::mem::transmute(fn_va);
                cb(image_base as ColePtr, DLL_PROCESS_ATTACH, core::ptr::null_mut());
                cb_ptr = cb_ptr.add(1);
            }
        }
    }
}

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

cole_sys::cole_winapi! {
pub unsafe fn FindResourceExW(hmodule: usize, lp_type: *const u16, lp_name: *const u16, _w_lang: u16) -> *mut u8 {
    let t = parse_res_id_w(lp_type);
    let n = parse_res_id_w(lp_name);
    find_resource_internal(hmodule, &t, &n)
}
}

cole_sys::cole_winapi! {
pub unsafe fn FindResourceW(hmodule: usize, lp_name: *const u16, lp_type: *const u16) -> *mut u8 {
    FindResourceExW(hmodule, lp_type, lp_name, 0)
}
}

cole_sys::cole_winapi! {
pub unsafe fn FindResourceExA(hmodule: usize, lp_type: *const u8, lp_name: *const u8, _w_lang: u16) -> *mut u8 {
    let t = parse_res_id_a(lp_type);
    let n = parse_res_id_a(lp_name);
    find_resource_internal(hmodule, &t, &n)
}
}

cole_sys::cole_winapi! {
pub unsafe fn FindResourceA(hmodule: usize, lp_name: *const u8, lp_type: *const u8) -> *mut u8 {
    FindResourceExA(hmodule, lp_type, lp_name, 0)
}
}

cole_sys::cole_winapi! {
pub unsafe fn SizeofResource(hmodule: usize, h_res_info: *mut u8) -> u32 {
    if h_res_info.is_null() { return 0; }
    let (base, _, _) = get_module_rsrc_dir(hmodule);
    if base.is_null() { return 0; }
    let data_entry = &*(h_res_info as *const ImageResourceDataEntry);
    data_entry.size
}
}

cole_sys::cole_winapi! {
pub unsafe fn LoadResource(hmodule: usize, h_res_info: *mut u8) -> *mut u8 {
    if h_res_info.is_null() { return core::ptr::null_mut(); }
    let (base, _, _) = get_module_rsrc_dir(hmodule);
    if base.is_null() { return core::ptr::null_mut(); }
    let data_entry = &*(h_res_info as *const ImageResourceDataEntry);
    if data_entry.offset_to_data == 0 { return core::ptr::null_mut(); }
    (base as usize + data_entry.offset_to_data as usize) as *mut u8
}
}

cole_sys::cole_winapi! {
pub unsafe fn LockResource(h_res_data: *mut u8) -> *mut u8 {
    h_res_data
}
}

cole_sys::cole_winapi! {
pub unsafe fn FreeResource(_h_res_data: *mut u8) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn EnumResourceNamesA(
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
    let cb: cole_sys::cole_winapi_ty!(unsafe fn(usize, *const u8, *const u8, isize) -> i32)= core::mem::transmute(lp_enum_func);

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
}

cole_sys::cole_winapi! {
pub unsafe fn EnumResourceNamesW(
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
    let cb: cole_sys::cole_winapi_ty!(unsafe fn(usize, *const u16, *const u16, isize) -> i32)= core::mem::transmute(lp_enum_func);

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
}
