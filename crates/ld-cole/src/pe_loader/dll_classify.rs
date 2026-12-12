// Cargador de módulos PE (`.exe` y `.dll`), resolución de `ApiSet`, snapping de IAT híbrido
// (PE ↔ `.so` de Coletitas) y ejecución en orden topológico de `DllMain` en `ld-dll-linux.so`.

use crate::gnu_bridge::{open, close, O_RDONLY};
use crate::log::{cole_log, cole_log_hex};
use crate::pe::*;
use crate::types::*;
use crate::SyncCell;
use crate::gnu_bridge::resolve_gnu_coledll_symbol;

pub const VIRTUAL_COLESYS_BASE: usize = 0x0000_0001_8000_0000;
pub const VIRTUAL_COLEUI_BASE: usize  = 0x0000_0001_9000_0000;
pub const VIRTUAL_COLEGL_BASE: usize  = 0x0000_0001_A000_0000;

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
    bare.eq_ignore_ascii_case("ld-gnu-coledll")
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
        || bare.eq_ignore_ascii_case("ws2_32_32")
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
    let m = crate::gnu_bridge::mmap(
        base as *mut core::ffi::c_void,
        map_sz,
        crate::gnu_bridge::PROT_READ | crate::gnu_bridge::PROT_WRITE,
        crate::gnu_bridge::MAP_PRIVATE
            | crate::gnu_bridge::MAP_ANONYMOUS
            | crate::gnu_bridge::MAP_FIXED_NOREPLACE,
        -1,
        0,
    );
    if crate::gnu_bridge::is_mmap_error(m) || (m as usize) != base {
        return;
    }
    let p = base as *mut u8;
    // DOS Header
    core::ptr::write_unaligned(p as *mut u16, DOS_MAGIC); // "MZ"
    core::ptr::write_unaligned(p.add(0x3C) as *mut u32, 0x40); // e_lfanew = 0x40
    // NT Headers64 en +0x40
    let nt = p.add(0x40);
    core::ptr::write_unaligned(nt as *mut u32, PE_SIGNATURE); // "PE\0\0"
    core::ptr::write_unaligned(nt.add(4) as *mut u16, 0x8664); // IMAGE_FILE_MACHINE_AMD64
    core::ptr::write_unaligned(nt.add(6) as *mut u16, 1); // NumberOfSections = 1
    core::ptr::write_unaligned(nt.add(20) as *mut u16, 0x00F0); // SizeOfOptionalHeader
    core::ptr::write_unaligned(nt.add(22) as *mut u16, 0x2022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL
    // OptionalHeader64 en +0x58
    let opt = nt.add(24);
    core::ptr::write_unaligned(opt as *mut u16, PE64_OPT_MAGIC); // 0x20B (PE32+)
    core::ptr::write_unaligned(opt.add(16) as *mut u32, 0); // AddressOfEntryPoint = 0
    core::ptr::write_unaligned(opt.add(20) as *mut u32, 0x1000); // BaseOfCode
    core::ptr::write_unaligned(opt.add(24) as *mut u64, base as u64); // ImageBase
    core::ptr::write_unaligned(opt.add(32) as *mut u32, 0x1000); // SectionAlignment
    core::ptr::write_unaligned(opt.add(36) as *mut u32, 0x200); // FileAlignment
    core::ptr::write_unaligned(opt.add(40) as *mut u16, 6); // MajorOperatingSystemVersion
    core::ptr::write_unaligned(opt.add(48) as *mut u16, 6); // MajorSubsystemVersion
    core::ptr::write_unaligned(opt.add(56) as *mut u32, map_sz as u32); // SizeOfImage
    core::ptr::write_unaligned(opt.add(60) as *mut u32, 0x400); // SizeOfHeaders
    core::ptr::write_unaligned(opt.add(68) as *mut u16, 3); // Subsystem = WINDOWS_CUI
    core::ptr::write_unaligned(opt.add(108) as *mut u32, 16); // NumberOfRvaAndSizes = 16
    // SectionHeader[0] (".text") en opt + 0xF0
    let sec = opt.add(0xF0);
    core::ptr::copy_nonoverlapping(b".text\0\0\0".as_ptr(), sec, 8);
    core::ptr::write_unaligned(sec.add(8) as *mut u32, (map_sz - 0x1000) as u32); // VirtualSize
    core::ptr::write_unaligned(sec.add(12) as *mut u32, 0x1000); // VirtualAddress
    core::ptr::write_unaligned(sec.add(16) as *mut u32, (map_sz - 0x1000) as u32); // SizeOfRawData
    core::ptr::write_unaligned(sec.add(20) as *mut u32, 0x400); // PointerToRawData
    core::ptr::write_unaligned(sec.add(36) as *mut u32, 0x6000_0020); // CNT_CODE | MEM_EXECUTE | MEM_READ

    let _ = crate::gnu_bridge::mprotect(
        base as *mut core::ffi::c_void,
        map_sz,
        crate::gnu_bridge::PROT_READ,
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
            let ldr = *(peb.add(0x18) as *const *mut ColeLdrData);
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
    unsafe extern "C" {
        fn realpath(path: *const u8, resolved: *mut u8) -> *mut u8;
    }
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

