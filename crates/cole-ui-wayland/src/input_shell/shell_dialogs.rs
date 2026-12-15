// SHELL32.dll — SHGetFolderPathW, SHFileOperationW, ShellExecuteW, CommandLineToArgvW
// =============================================================================

unsafe extern "C" {
    fn getenv(name: *const u8) -> *mut u8;
    fn mkdir(path: *const u8, mode: u32) -> i32;
    fn unlink(path: *const u8) -> i32;
    fn rmdir(path: *const u8) -> i32;
    fn rename(old: *const u8, new: *const u8) -> i32;
    fn malloc(n: usize) -> *mut c_void;
}

unsafe fn ensure_unix_dir_tree(path: &[u8]) {
    let mut tmp = [0u8; 512];
    let mut i = 1usize;
    while i < path.len() && path[i] != 0 {
        if path[i] == b'/' {
            core::ptr::copy_nonoverlapping(path.as_ptr(), tmp.as_mut_ptr(), i);
            tmp[i] = 0;
            let _ = mkdir(tmp.as_ptr(), 0o755);
        }
        i += 1;
    }
    let _ = mkdir(path.as_ptr(), 0o755);
}

// `SHGetFolderPathW`: mapea `CSIDL_*` (`CSIDL_APPDATA=0x1a`, `CSIDL_LOCAL_APPDATA=0x1c`,
// `CSIDL_PERSONAL=0x05`, `CSIDL_COMMON_APPDATA=0x23`) a rutas reales en `$HOME/.local/share/coletitas/...`
// formateadas como ruta Windows `C:\...` para que `CreateFileW` las traduzca directamente a `/...`.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetFolderPathW(
    _hwnd: *mut c_void,
    csidl: i32,
    _htoken: *mut c_void,
    _flags: u32,
    psz_path: *mut u16,
) -> i32 {
    crate::log::cole_log("[trace-ui] -> ", "SHGetFolderPathW");
    if psz_path.is_null() {
        return -2147024809; // E_INVALIDARG
    }
    let mut base = [0u8; 384];
    let mut blen = 0usize;
    let home = getenv(b"HOME\0".as_ptr());
    if !home.is_null() {
        while blen < 240 && *home.add(blen) != 0 {
            base[blen] = *home.add(blen);
            blen += 1;
        }
    } else {
        let tmp = b"/tmp";
        base[..tmp.len()].copy_from_slice(tmp);
        blen = tmp.len();
    }

    let folder_id = csidl & 0x00FF;
    let suffix: &[u8] = match folder_id {
        0x1a => b"/.local/share/coletitas/AppData/Roaming", // CSIDL_APPDATA
        0x1c => b"/.local/share/coletitas/AppData/Local",   // CSIDL_LOCAL_APPDATA
        0x05 => b"/.local/share/coletitas/Documents",       // CSIDL_PERSONAL
        0x23 => b"/.local/share/coletitas/ProgramData",     // CSIDL_COMMON_APPDATA
        0x00 | 0x10 => b"/.local/share/coletitas/Desktop",  // CSIDL_DESKTOP
        0x26 => b"/.local/share/coletitas/ProgramFiles",    // CSIDL_PROGRAM_FILES
        0x24 => b"/.local/share/coletitas/Windows",         // CSIDL_WINDOWS
        0x25 => b"/.local/share/coletitas/Windows/System32",// CSIDL_SYSTEM
        _ => b"/.local/share/coletitas/AppData/LocalLow",
    };
    if blen + suffix.len() < base.len() - 1 {
        base[blen..blen + suffix.len()].copy_from_slice(suffix);
        blen += suffix.len();
    }
    base[blen] = 0;
    ensure_unix_dir_tree(&base);

    // Escribir como C:\home\... (el traductor DOS->Unix de cole_fs quita "C:" y convierte '\' -> '/')
    let mut out_pos = 0usize;
    *psz_path.add(0) = b'C' as u16;
    *psz_path.add(1) = b':' as u16;
    out_pos = 2;
    for i in 0..blen {
        if out_pos >= 259 {
            break;
        }
        let ch = base[i];
        *psz_path.add(out_pos) = if ch == b'/' { b'\\' as u16 } else { ch as u16 };
        out_pos += 1;
    }
    *psz_path.add(out_pos) = 0;
    0 // S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetFolderPathA(
    hwnd: *mut c_void,
    csidl: i32,
    htoken: *mut c_void,
    flags: u32,
    psz_path: *mut u8,
) -> i32 {
    if psz_path.is_null() {
        return -2147024809;
    }
    let mut wbuf = [0u16; 260];
    let hr = SHGetFolderPathW(hwnd, csidl, htoken, flags, wbuf.as_mut_ptr());
    if hr < 0 {
        return hr;
    }
    let mut i = 0usize;
    while i < 259 && wbuf[i] != 0 {
        *psz_path.add(i) = wbuf[i] as u8;
        i += 1;
    }
    *psz_path.add(i) = 0;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetSpecialFolderPathW(
    hwnd: *mut c_void,
    psz_path: *mut u16,
    csidl: i32,
    _f_create: i32,
) -> i32 {
    if SHGetFolderPathW(hwnd, csidl, ptr::null_mut(), 0, psz_path) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetKnownFolderPath(
    _rfid: *const c_void,
    _dw_flags: u32,
    h_token: *mut c_void,
    ppsz_path: *mut *mut u16,
) -> i32 {
    if ppsz_path.is_null() {
        return -2147024809;
    }
    let buf = malloc(260 * 2) as *mut u16;
    if buf.is_null() {
        *ppsz_path = ptr::null_mut();
        return -2147024882;
    }
    // CSIDL_LOCAL_APPDATA (0x1c) / LocalLow para Unity
    let _ = SHGetFolderPathW(ptr::null_mut(), 0x1c, h_token, 0, buf);
    *ppsz_path = buf;
    0
}
}

#[repr(C)]
pub struct ShFileOpStructW {
    pub hwnd: *mut c_void,
    pub w_func: u32,
    pub p_from: *const u16,
    pub p_to: *const u16,
    pub f_flags: u16,
    pub f_any_operations_aborted: i32,
    pub h_name_mappings: *mut c_void,
    pub lpsz_progress_title: *const u16,
}

unsafe fn wpath_to_unix_simple(src: *const u16, out: &mut [u8; 512]) -> usize {
    if src.is_null() {
        out[0] = 0;
        return 0;
    }
    let mut start = 0usize;
    if *src.add(0) != 0 && *src.add(1) == b':' as u16 {
        start = 2;
    }
    let mut pos = 0usize;
    let mut i = start;
    while pos + 1 < out.len() {
        let w = *src.add(i);
        if w == 0 {
            break;
        }
        out[pos] = if w == b'\\' as u16 {
            b'/'
        } else if w < 128 {
            w as u8
        } else {
            b'_'
        };
        pos += 1;
        i += 1;
    }
    out[pos] = 0;
    pos
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHFileOperationW(lp_file_op: *mut ShFileOpStructW) -> i32 {
    if lp_file_op.is_null() {
        return 87;
    }
    (*lp_file_op).f_any_operations_aborted = 0;
    let func = (*lp_file_op).w_func;
    let from = (*lp_file_op).p_from;
    let to = (*lp_file_op).p_to;
    // FO_MOVE = 1, FO_COPY = 2, FO_DELETE = 3, FO_RENAME = 4
    if !from.is_null() {
        let mut up_from = [0u8; 512];
        let flen = wpath_to_unix_simple(from, &mut up_from);
        if flen > 0 {
            if func == 3 {
                // FO_DELETE
                if unlink(up_from.as_ptr()) != 0 {
                    let _ = rmdir(up_from.as_ptr());
                }
            } else if (func == 1 || func == 4) && !to.is_null() {
                let mut up_to = [0u8; 512];
                if wpath_to_unix_simple(to, &mut up_to) > 0 {
                    let _ = rename(up_from.as_ptr(), up_to.as_ptr());
                }
            }
        }
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHFileOperationA(_lp_file_op: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShellExecuteW(
    _hwnd: *mut c_void,
    _lp_operation: *const u16,
    _lp_file: *const u16,
    _lp_parameters: *const u16,
    _lp_directory: *const u16,
    _n_show_cmd: i32,
) -> *mut c_void {
    //En Win32 un valor de retorno > 32 indica éxito
    42usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShellExecuteA(
    _hwnd: *mut c_void,
    _lp_operation: *const u8,
    _lp_file: *const u8,
    _lp_parameters: *const u8,
    _lp_directory: *const u8,
    _n_show_cmd: i32,
) -> *mut c_void {
    42usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShellExecuteExW(_p_exec_info: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ShellExecuteExA(_p_exec_info: *mut c_void) -> i32 {
    1
}
}

// `CommandLineToArgvW`: parsea una línea de comandos UTF-16 en un único bloque contiguo
// `[LPWSTR; argc + 1]` seguido de los caracteres UTF-16, liberable con un solo `LocalFree`.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CommandLineToArgvW(
    lp_cmd_line: *const u16,
    p_num_args: *mut i32,
) -> *mut *mut u16 {
    crate::log::cole_log("[trace-ui] -> ", "CommandLineToArgvW");
    if p_num_args.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return ptr::null_mut();
    }

    // Extraer tokens (máximo 128 argumentos)
    let mut tok_start = [0usize; 128];
    let mut tok_len = [0usize; 128];
    let mut argc = 0usize;
    let mut total_chars = 0usize;

    if !lp_cmd_line.is_null() && *lp_cmd_line != 0 {
        let mut i = 0usize;
        while *lp_cmd_line.add(i) != 0 && argc < 128 {
            while *lp_cmd_line.add(i) == b' ' as u16 || *lp_cmd_line.add(i) == b'\t' as u16 {
                i += 1;
            }
            if *lp_cmd_line.add(i) == 0 {
                break;
            }
            let in_quotes = *lp_cmd_line.add(i) == b'"' as u16;
            if in_quotes {
                i += 1;
            }
            let s = i;
            while *lp_cmd_line.add(i) != 0 {
                let c = *lp_cmd_line.add(i);
                if in_quotes {
                    if c == b'"' as u16 {
                        break;
                    }
                } else if c == b' ' as u16 || c == b'\t' as u16 {
                    break;
                }
                i += 1;
            }
            let l = i - s;
            tok_start[argc] = s;
            tok_len[argc] = l;
            total_chars += l + 1;
            argc += 1;
            if in_quotes && *lp_cmd_line.add(i) == b'"' as u16 {
                i += 1;
            }
        }
    }

    if argc == 0 {
        // Fallback: 1 argumento con nombre por defecto "main.exe"
        let def = b"main.exe";
        let ptrs_bytes = 2 * core::mem::size_of::<*mut u16>();
        let str_bytes = (def.len() + 1) * 2;
        let block = malloc(ptrs_bytes + str_bytes) as *mut u8;
        if block.is_null() {
            return ptr::null_mut();
        }
        let argv = block as *mut *mut u16;
        let str_dst = block.add(ptrs_bytes) as *mut u16;
        for (k, &b) in def.iter().enumerate() {
            *str_dst.add(k) = b as u16;
        }
        *str_dst.add(def.len()) = 0;
        *argv.add(0) = str_dst;
        *argv.add(1) = ptr::null_mut();
        *p_num_args = 1;
        return argv;
    }

    let ptrs_bytes = (argc + 1) * core::mem::size_of::<*mut u16>();
    let str_bytes = total_chars * 2;
    let block = malloc(ptrs_bytes + str_bytes) as *mut u8;
    if block.is_null() {
        return ptr::null_mut();
    }
    let argv = block as *mut *mut u16;
    let mut str_cursor = block.add(ptrs_bytes) as *mut u16;

    for a in 0..argc {
        *argv.add(a) = str_cursor;
        let s = tok_start[a];
        let l = tok_len[a];
        for k in 0..l {
            *str_cursor.add(k) = *lp_cmd_line.add(s + k);
        }
        *str_cursor.add(l) = 0;
        str_cursor = str_cursor.add(l + 1);
    }
    *argv.add(argc) = ptr::null_mut();
    *p_num_args = argc as i32;
    argv
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DragAcceptFiles(_hwnd: *mut c_void, _accept: i32) {}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DragQueryFileW(
    _hdrop: *mut c_void,
    _ifile: u32,
    _lpsz_file: *mut u16,
    _cch: u32,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DragFinish(_hdrop: *mut c_void) {}
}

// =============================================================================
// IMM32.dll — Input Method Manager (contexto IME sintético para Unity/Juegos)
// =============================================================================

const SYNTH_HIMC: usize = 0x1EE0_0001;
static IME_CONVERSION: AtomicU32 = AtomicU32::new(0);
static IME_SENTENCE: AtomicU32 = AtomicU32::new(0);
static IME_OPEN: AtomicI32 = AtomicI32::new(0);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetContext(_hwnd: *mut c_void) -> *mut c_void {
    crate::log::stat_tick(2);
    crate::log::cole_log("[trace-ui] -> ", "ImmGetContext");
    SYNTH_HIMC as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmReleaseContext(_hwnd: *mut c_void, _himc: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmAssociateContext(
    _hwnd: *mut c_void,
    himc: *mut c_void,
) -> *mut c_void {
    if himc.is_null() {
        SYNTH_HIMC as *mut c_void
    } else {
        himc
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmAssociateContextEx(
    _hwnd: *mut c_void,
    _himc: *mut c_void,
    _dw_flags: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCompositionStringW(
    _himc: *mut c_void,
    _dw_index: u32,
    _lp_buf: *mut c_void,
    _dw_buf_len: u32,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetCompositionStringA(
    _himc: *mut c_void,
    _dw_index: u32,
    _lp_buf: *mut c_void,
    _dw_buf_len: u32,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetCompositionStringW(
    _himc: *mut c_void,
    _dw_index: u32,
    _lp_comp: *const c_void,
    _dw_comp_len: u32,
    _lp_read: *const c_void,
    _dw_read_len: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetCompositionStringA(
    _himc: *mut c_void,
    _dw_index: u32,
    _lp_comp: *const c_void,
    _dw_comp_len: u32,
    _lp_read: *const c_void,
    _dw_read_len: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetConversionStatus(
    _himc: *mut c_void,
    lpfdw_conversion: *mut u32,
    lpfdw_sentence: *mut u32,
) -> i32 {
    if !lpfdw_conversion.is_null() {
        *lpfdw_conversion = IME_CONVERSION.load(Ordering::Relaxed);
    }
    if !lpfdw_sentence.is_null() {
        *lpfdw_sentence = IME_SENTENCE.load(Ordering::Relaxed);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetConversionStatus(
    _himc: *mut c_void,
    fdw_conversion: u32,
    fdw_sentence: u32,
) -> i32 {
    IME_CONVERSION.store(fdw_conversion, Ordering::Relaxed);
    IME_SENTENCE.store(fdw_sentence, Ordering::Relaxed);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmNotifyIME(
    _himc: *mut c_void,
    _dw_action: u32,
    _dw_index: u32,
    _dw_value: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmGetOpenStatus(_himc: *mut c_void) -> i32 {
    IME_OPEN.load(Ordering::Relaxed)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetOpenStatus(_himc: *mut c_void, f_open: i32) -> i32 {
    IME_OPEN.store(f_open, Ordering::Relaxed);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetCompositionWindow(
    _himc: *mut c_void,
    _lp_comp_form: *const c_void,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmSetCandidateWindow(
    _himc: *mut c_void,
    _lp_cand_form: *const c_void,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmCreateContext() -> *mut c_void {
    SYNTH_HIMC as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ImmDestroyContext(_himc: *mut c_void) -> i32 {
    1
}
}

// =============================================================================
// SETUPAPI.dll — Enumeración de dispositivos (HID / Gamepads)
// =============================================================================

const ERROR_NO_MORE_ITEMS: u32 = 259;
const SYNTH_HDEVINFO: usize = 0x5E70_0001;

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetClassDevsA(
    _class_guid: *const c_void,
    _enumerator: *const u8,
    _hwnd_parent: *mut c_void,
    _flags: u32,
) -> *mut c_void {
    crate::log::cole_log("[trace-ui] -> ", "SetupDiGetClassDevsA");
    set_last_error(0);
    SYNTH_HDEVINFO as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetClassDevsW(
    _class_guid: *const c_void,
    _enumerator: *const u16,
    _hwnd_parent: *mut c_void,
    _flags: u32,
) -> *mut c_void {
    set_last_error(0);
    SYNTH_HDEVINFO as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiEnumDeviceInfo(
    _device_info_set: *mut c_void,
    _member_index: u32,
    _device_info_data: *mut c_void,
) -> i32 {
    set_last_error(ERROR_NO_MORE_ITEMS);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiEnumDeviceInterfaces(
    _device_info_set: *mut c_void,
    _device_info_data: *mut c_void,
    _interface_class_guid: *const c_void,
    _member_index: u32,
    _device_interface_data: *mut c_void,
) -> i32 {
    set_last_error(ERROR_NO_MORE_ITEMS);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceInterfaceDetailW(
    _device_info_set: *mut c_void,
    _device_interface_data: *mut c_void,
    _device_interface_detail_data: *mut c_void,
    _device_interface_detail_data_size: u32,
    required_size: *mut u32,
    _device_info_data: *mut c_void,
) -> i32 {
    if !required_size.is_null() {
        *required_size = 0;
    }
    set_last_error(ERROR_NO_MORE_ITEMS);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceInterfaceDetailA(
    device_info_set: *mut c_void,
    device_interface_data: *mut c_void,
    device_interface_detail_data: *mut c_void,
    device_interface_detail_data_size: u32,
    required_size: *mut u32,
    device_info_data: *mut c_void,
) -> i32 {
    SetupDiGetDeviceInterfaceDetailW(
        device_info_set,
        device_interface_data,
        device_interface_detail_data,
        device_interface_detail_data_size,
        required_size,
        device_info_data,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiDestroyDeviceInfoList(_device_info_set: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceRegistryPropertyW(
    _device_info_set: *mut c_void,
    _device_info_data: *mut c_void,
    _property: u32,
    _property_reg_data_type: *mut u32,
    _property_buffer: *mut u8,
    _property_buffer_size: u32,
    required_size: *mut u32,
) -> i32 {
    if !required_size.is_null() {
        *required_size = 0;
    }
    set_last_error(ERROR_NO_MORE_ITEMS);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceRegistryPropertyA(
    device_info_set: *mut c_void,
    device_info_data: *mut c_void,
    property: u32,
    property_reg_data_type: *mut u32,
    property_buffer: *mut u8,
    property_buffer_size: u32,
    required_size: *mut u32,
) -> i32 {
    SetupDiGetDeviceRegistryPropertyW(
        device_info_set,
        device_info_data,
        property,
        property_reg_data_type,
        property_buffer,
        property_buffer_size,
        required_size,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceInstanceIdA(
    _device_info_set: *mut c_void,
    _device_info_data: *mut c_void,
    device_instance_id: *mut u8,
    device_instance_id_size: u32,
    required_size: *mut u32,
) -> i32 {
    const ID: &[u8] = b"ROOT\\COLETITAS\\0000\0";
    if !required_size.is_null() {
        *required_size = ID.len() as u32;
    }
    if device_instance_id.is_null() || (device_instance_id_size as usize) < ID.len() {
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    core::ptr::copy_nonoverlapping(ID.as_ptr(), device_instance_id, ID.len());
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDeviceInstanceIdW(
    _device_info_set: *mut c_void,
    _device_info_data: *mut c_void,
    device_instance_id: *mut u16,
    device_instance_id_size: u32,
    required_size: *mut u32,
) -> i32 {
    const ID: &[u8] = b"ROOT\\COLETITAS\\0000\0";
    if !required_size.is_null() {
        *required_size = ID.len() as u32;
    }
    if device_instance_id.is_null() || (device_instance_id_size as usize) < ID.len() {
        set_last_error(122); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }
    for (i, &b) in ID.iter().enumerate() {
        *device_instance_id.add(i) = b as u16;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetDevicePropertyW(
    _device_info_set: *mut c_void,
    _device_info_data: *mut c_void,
    _property_key: *const c_void,
    _property_type: *mut u32,
    _property_buffer: *mut u8,
    _property_buffer_size: u32,
    required_size: *mut u32,
    _flags: u32,
) -> i32 {
    if !required_size.is_null() {
        *required_size = 0;
    }
    set_last_error(1168); // ERROR_NOT_FOUND
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiCreateDeviceInfoList(
    _class_guid: *const c_void,
    _hwnd_parent: *mut c_void,
) -> *mut c_void {
    set_last_error(0);
    SYNTH_HDEVINFO as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetClassDevsExA(
    _class_guid: *const c_void,
    _enumerator: *const u8,
    _hwnd_parent: *mut c_void,
    _flags: u32,
    _device_info_set: *mut c_void,
    _machine_name: *const u8,
    _reserved: *mut c_void,
) -> *mut c_void {
    set_last_error(0);
    SYNTH_HDEVINFO as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetupDiGetClassDevsExW(
    _class_guid: *const c_void,
    _enumerator: *const u16,
    _hwnd_parent: *mut c_void,
    _flags: u32,
    _device_info_set: *mut c_void,
    _machine_name: *const u16,
    _reserved: *mut c_void,
) -> *mut c_void {
    set_last_error(0);
    SYNTH_HDEVINFO as *mut c_void
}
}

// =============================================================================
// HID.DLL — HidD_* y HidP_*
// =============================================================================

const HIDP_STATUS_SUCCESS: i32 = 0x0011_0000;

#[repr(C)]
pub struct HidDAttributes {
    pub size: u32,
    pub vendor_id: u16,
    pub product_id: u16,
    pub version_number: u16,
}

#[repr(C)]
pub struct HidPCaps {
    pub usage: u16,
    pub usage_page: u16,
    pub input_report_byte_length: u16,
    pub output_report_byte_length: u16,
    pub feature_report_byte_length: u16,
    pub reserved: [u16; 17],
    pub number_link_collection_nodes: u16,
    pub number_input_button_caps: u16,
    pub number_input_value_caps: u16,
    pub number_input_data_indices: u16,
    pub number_output_button_caps: u16,
    pub number_output_value_caps: u16,
    pub number_output_data_indices: u16,
    pub number_feature_button_caps: u16,
    pub number_feature_value_caps: u16,
    pub number_feature_data_indices: u16,
}

// GUID estándar de clase HID: `{4D1E55B2-F16F-11CF-88CB-001111000030}`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetHidGuid(hid_guid: *mut [u8; 16]) {
    if !hid_guid.is_null() {
        *hid_guid = [
            0xB2, 0x55, 0x1E, 0x4D,
            0x6F, 0xF1,
            0xCF, 0x11,
            0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30,
        ];
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetPreparsedData(
    _hid_device_object: *mut c_void,
    preparsed_data: *mut *mut c_void,
) -> u8 {
    if !preparsed_data.is_null() {
        *preparsed_data = ptr::null_mut();
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_FreePreparsedData(_preparsed_data: *mut c_void) -> u8 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetAttributes(
    _hid_device_object: *mut c_void,
    _attributes: *mut HidDAttributes,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetManufacturerString(
    _hid_device_object: *mut c_void,
    _buffer: *mut u16,
    _buffer_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetProductString(
    _hid_device_object: *mut c_void,
    _buffer: *mut u16,
    _buffer_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetSerialNumberString(
    _hid_device_object: *mut c_void,
    _buffer: *mut u16,
    _buffer_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetCaps(
    _preparsed_data: *mut c_void,
    _capabilities: *mut HidPCaps,
) -> i32 {
    -1072627711 // HIDP_STATUS_INVALID_PREPARSED_DATA
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetButtonCaps(
    _report_type: i32,
    _button_caps: *mut c_void,
    button_caps_length: *mut u16,
    _preparsed_data: *mut c_void,
) -> i32 {
    if !button_caps_length.is_null() {
        *button_caps_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetValueCaps(
    _report_type: i32,
    _value_caps: *mut c_void,
    value_caps_length: *mut u16,
    _preparsed_data: *mut c_void,
) -> i32 {
    if !value_caps_length.is_null() {
        *value_caps_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_MaxDataListLength(
    _report_type: i32,
    _preparsed_data: *mut c_void,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetData(
    _report_type: i32,
    _data_list: *mut c_void,
    data_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    if !data_length.is_null() {
        *data_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_SetUsages(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage_list: *const u16,
    _usage_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *mut u8,
    _report_length: u32,
) -> i32 {
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_SetUsageValue(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    _usage_value: u32,
    _preparsed_data: *mut c_void,
    _report: *mut u8,
    _report_length: u32,
) -> i32 {
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_SetFeature(
    _hid_device_object: *mut c_void,
    _report_buffer: *const c_void,
    _report_buffer_length: u32,
) -> u8 {
    set_last_error(ERROR_INVALID_HANDLE);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetFeature(
    _hid_device_object: *mut c_void,
    _report_buffer: *mut c_void,
    _report_buffer_length: u32,
) -> u8 {
    set_last_error(ERROR_INVALID_HANDLE);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_SetOutputReport(
    _hid_device_object: *mut c_void,
    _report_buffer: *const c_void,
    _report_buffer_length: u32,
) -> u8 {
    set_last_error(ERROR_INVALID_HANDLE);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetInputReport(
    _hid_device_object: *mut c_void,
    _report_buffer: *mut c_void,
    _report_buffer_length: u32,
) -> u8 {
    set_last_error(ERROR_INVALID_HANDLE);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_SetNumInputBuffers(
    _hid_device_object: *mut c_void,
    _number_buffers: u32,
) -> u8 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetNumInputBuffers(
    _hid_device_object: *mut c_void,
    number_buffers: *mut u32,
) -> u8 {
    if !number_buffers.is_null() {
        *number_buffers = 32;
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_FlushQueue(_hid_device_object: *mut c_void) -> u8 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetIndexedString(
    _hid_device_object: *mut c_void,
    _string_index: u32,
    _buffer: *mut u16,
    _buffer_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetPhysicalDescriptor(
    _hid_device_object: *mut c_void,
    _buffer: *mut c_void,
    _buffer_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_GetConfiguration(
    _hid_device_object: *mut c_void,
    _config: *mut c_void,
    _config_length: u32,
) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidD_SetConfiguration(
    _hid_device_object: *mut c_void,
    _config: *const c_void,
    _config_length: u32,
) -> u8 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetUsages(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage_list: *mut u16,
    usage_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    if !usage_length.is_null() {
        *usage_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetUsagesEx(
    _report_type: i32,
    _link_collection: u16,
    _button_list: *mut c_void,
    usage_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    if !usage_length.is_null() {
        *usage_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetUsageValue(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    usage_value: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    if !usage_value.is_null() {
        *usage_value = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetScaledUsageValue(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    usage_value: *mut i32,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    if !usage_value.is_null() {
        *usage_value = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetUsageValueArray(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    _usage_value: *mut u8,
    _usage_value_byte_length: u16,
    _preparsed_data: *mut c_void,
    _report: *const u8,
    _report_length: u32,
) -> i32 {
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_MaxUsageListLength(
    _report_type: i32,
    _usage_page: u16,
    _preparsed_data: *mut c_void,
) -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetLinkCollectionNodes(
    _link_collection_nodes: *mut c_void,
    link_collection_nodes_length: *mut u32,
    _preparsed_data: *mut c_void,
) -> i32 {
    if !link_collection_nodes_length.is_null() {
        *link_collection_nodes_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetSpecificButtonCaps(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    _button_caps: *mut c_void,
    button_caps_length: *mut u16,
    _preparsed_data: *mut c_void,
) -> i32 {
    if !button_caps_length.is_null() {
        *button_caps_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_GetSpecificValueCaps(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage: u16,
    _value_caps: *mut c_void,
    value_caps_length: *mut u16,
    _preparsed_data: *mut c_void,
) -> i32 {
    if !value_caps_length.is_null() {
        *value_caps_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_InitializeReportForID(
    _report_type: i32,
    _report_id: u8,
    _preparsed_data: *mut c_void,
    _report: *mut u8,
    _report_length: u32,
) -> i32 {
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_SetData(
    _report_type: i32,
    _data_list: *mut c_void,
    data_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *mut u8,
    _report_length: u32,
) -> i32 {
    if !data_length.is_null() {
        *data_length = 0;
    }
    HIDP_STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn HidP_UnsetUsages(
    _report_type: i32,
    _usage_page: u16,
    _link_collection: u16,
    _usage_list: *const u16,
    _usage_length: *mut u32,
    _preparsed_data: *mut c_void,
    _report: *mut u8,
    _report_length: u32,
) -> i32 {
    HIDP_STATUS_SUCCESS
}
}

#[repr(C)]
pub struct WindowInfo {
    pub cb_size: u32,
    pub rc_window: Rect,
    pub rc_client: Rect,
    pub dw_style: u32,
    pub dw_ex_style: u32,
    pub dw_window_status: u32,
    pub cx_window_borders: u32,
    pub cy_window_borders: u32,
    pub atom_window_type: u16,
    pub w_creator_version: u16,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowInfo(hwnd: *mut c_void, pwi: *mut WindowInfo) -> i32 {
    if pwi.is_null() {
        return 0;
    }
    let Some(i) = hwnd_idx(hwnd) else {
        return 0;
    };
    let w = &(*WINDOWS.get())[i];
    (*pwi).cb_size = core::mem::size_of::<WindowInfo>() as u32;
    (*pwi).rc_window = Rect {
        left: w.x,
        top: w.y,
        right: w.x + w.w,
        bottom: w.y + w.h,
    };
    (*pwi).rc_client = Rect {
        left: 0,
        top: 0,
        right: w.w,
        bottom: w.h,
    };
    (*pwi).dw_style = w.style;
    (*pwi).dw_ex_style = w.ex_style;
    (*pwi).dw_window_status = 1; // WS_ACTIVECAPTION
    (*pwi).cx_window_borders = 1;
    (*pwi).cy_window_borders = 1;
    (*pwi).atom_window_type = 0xC000 | (w.class_i as u16);
    (*pwi).w_creator_version = 0x0500;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTitleBarInfo(_hwnd: *mut c_void, pti: *mut u8) -> i32 {
    if pti.is_null() {
        return 0;
    }
    core::ptr::write_bytes(pti.add(4), 0, 40);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawMenuBar(_hwnd: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawCaption(
    _hwnd: *mut c_void,
    _hdc: *mut c_void,
    _lprect: *const Rect,
    _flags: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawFrameControl(
    _hdc: *mut c_void,
    _lprc: *mut Rect,
    _u_type: u32,
    _u_state: u32,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DrawEdge(
    _hdc: *mut c_void,
    _qrc: *mut Rect,
    _edge: u32,
    _grf_flags: u32,
) -> i32 {
    1
}
}

// =============================================================================
// Extras frecuentes de USER32.dll / GDI32.dll para motores de juegos (Unity/SDL)
// =============================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetForegroundWindow() -> *mut c_void {
    GetFocus()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn BringWindowToTop(_hwnd: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsWindow(hwnd: *mut c_void) -> i32 {
    if hwnd_idx(hwnd).is_some() { 1 } else { 0 }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsWindowEnabled(_hwnd: *mut c_void) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn EnableWindow(_hwnd: *mut c_void, _enable: i32) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn IsZoomed(_hwnd: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowLongW(hwnd: *mut c_void, idx: i32) -> i32 {
    GetWindowLongPtrW(hwnd, idx) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetWindowLongW(hwnd: *mut c_void, idx: i32, val: i32) -> i32 {
    SetWindowLongPtrW(hwnd, idx, val as isize) as i32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PostMessageW(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> i32 {
    post_msg(Msg {
        hwnd,
        message: msg,
        wparam: wp,
        lparam: lp,
        time: now_ms() as u32,
        pt_x: CURSOR_X.load(Ordering::Relaxed),
        pt_y: CURSOR_Y.load(Ordering::Relaxed),
    });
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PostMessageA(
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> i32 {
    PostMessageW(hwnd, msg, wp, lp)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CallWindowProcW(
    lp_prev_wnd_func: usize,
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    if lp_prev_wnd_func != 0 {
        let f: WndProc = core::mem::transmute(lp_prev_wnd_func);
        f(hwnd, msg, wp, lp)
    } else {
        DefWindowProcW(hwnd, msg, wp, lp)
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CallWindowProcA(
    lp_prev_wnd_func: usize,
    hwnd: *mut c_void,
    msg: u32,
    wp: usize,
    lp: isize,
) -> isize {
    CallWindowProcW(lp_prev_wnd_func, hwnd, msg, wp, lp)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeDisplaySettingsW(dev_mode: *const c_void, flags: u32) -> i32 {
    let rw = RENDER_WIN_IDX.load(Ordering::Acquire);
    let idx = if rw > 0 { rw } else {
        let mut f = 0usize;
        for i in 1..MAX_HWND {
            if (*WINDOWS.get())[i].used && (*WINDOWS.get())[i].parent == 0 {
                f = i; break;
            }
        }
        f
    };
    if idx > 0 {
        if !dev_mode.is_null() && (flags & 0x4) != 0 {
            request_window_fullscreen(idx);
        } else if dev_mode.is_null() && flags == 0 {
            unset_window_fullscreen(idx);
        }
    }
    0 // DISP_CHANGE_SUCCESSFUL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeDisplaySettingsA(_dev_mode: *const c_void, _flags: u32) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeDisplaySettingsExW(
    _device_name: *const u16,
    _dev_mode: *const c_void,
    _hwnd: *mut c_void,
    flags: u32,
    _lparam: *mut c_void,
) -> i32 {
    ChangeDisplaySettingsW(ptr::null(), flags)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChangeDisplaySettingsExA(
    _lpsz_device_name: *const u8,
    _dev_mode: *const c_void,
    _hwnd: *mut c_void,
    _dwflags: u32,
    _lparam: *mut c_void,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SetProcessDPIAware() -> i32 {
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDpiForWindow(_hwnd: *mut c_void) -> u32 {
    96
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetDpiForSystem() -> u32 {
    96
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void {
    GetDC(hdc)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CreateCompatibleBitmap(
    _hdc: *mut c_void,
    _cx: i32,
    _cy: i32,
) -> *mut c_void {
    0xE210_0001usize as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetStockObject(_i: i32) -> *mut c_void {
    0xE220_0001usize as *mut c_void
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetWindowThreadProcessId(
    _hwnd: *mut c_void,
    lpdw_process_id: *mut u32,
) -> u32 {
    unsafe extern "C" {
        fn getpid() -> i32;
        fn gettid() -> i32;
    }
    if !lpdw_process_id.is_null() {
        *lpdw_process_id = getpid() as u32;
    }
    gettid() as u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetSpecialFolderPathA(
    hwnd: *mut c_void,
    psz_path: *mut u8,
    csidl: i32,
    _f_create: i32,
) -> i32 {
    if SHGetFolderPathA(hwnd, csidl, ptr::null_mut(), 0, psz_path) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetSpecialFolderLocation(
    _hwnd: *mut c_void,
    csidl: i32,
    ppidl: *mut *mut c_void,
) -> i32 {
    if ppidl.is_null() {
        return -2147024809;
    }
    let p = malloc(16) as *mut i32;
    if p.is_null() {
        *ppidl = ptr::null_mut();
        return -2147024882;
    }
    *p = csidl;
    *p.add(1) = 0;
    *ppidl = p as *mut c_void;
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHBrowseForFolderW(_lpbi: *mut c_void) -> *mut c_void {
    let p = malloc(16) as *mut i32;
    if !p.is_null() {
        *p = 0x05; // CSIDL_PERSONAL
        *p.add(1) = 0;
    }
    p as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHBrowseForFolderA(lpbi: *mut c_void) -> *mut c_void {
    SHBrowseForFolderW(lpbi)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetPathFromIDListW(
    pidl: *const c_void,
    psz_path: *mut u16,
) -> i32 {
    if pidl.is_null() || psz_path.is_null() {
        return 0;
    }
    if SHGetFolderPathW(ptr::null_mut(), 0x05, ptr::null_mut(), 0, psz_path) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetPathFromIDListA(
    pidl: *const c_void,
    psz_path: *mut u8,
) -> i32 {
    if pidl.is_null() || psz_path.is_null() {
        return 0;
    }
    if SHGetFolderPathA(ptr::null_mut(), 0x05, ptr::null_mut(), 0, psz_path) == 0 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetPathFromIDListEx(
    pidl: *const c_void,
    psz_path: *mut u16,
    cch_path: u32,
    _opts: u32,
) -> i32 {
    if pidl.is_null() || psz_path.is_null() || cch_path < 4 {
        return 0;
    }
    SHGetPathFromIDListW(pidl, psz_path)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ILFree(pidl: *mut c_void) {
    unsafe extern "C" {
        fn free(p: *mut c_void);
    }
    if !pidl.is_null() && (pidl as usize) >= 0x10000 && (pidl as usize & 0xF) == 0 {
        free(pidl);
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ILCreateFromPathW(_psz_path: *const u16) -> *mut c_void {
    let p = malloc(16) as *mut i32;
    if !p.is_null() {
        *p = 0x05;
        *p.add(1) = 0;
    }
    p as *mut c_void
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ILCreateFromPathA(_psz_path: *const u8) -> *mut c_void {
    ILCreateFromPathW(ptr::null())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetDesktopFolder(ppshf: *mut *mut c_void) -> i32 {
    if !ppshf.is_null() {
        *ppshf = ptr::null_mut();
    }
    -2147467263 // E_NOTIMPL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetFileInfoW(
    _psz_path: *const u16,
    _dw_file_attributes: u32,
    psfi: *mut u8,
    cb_file_info: u32,
    _u_flags: u32,
) -> usize {
    if !psfi.is_null() && cb_file_info > 0 {
        core::ptr::write_bytes(psfi, 0, cb_file_info as usize);
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHGetFileInfoA(
    _psz_path: *const u8,
    _dw_file_attributes: u32,
    psfi: *mut u8,
    cb_file_info: u32,
    _u_flags: u32,
) -> usize {
    if !psfi.is_null() && cb_file_info > 0 {
        core::ptr::write_bytes(psfi, 0, cb_file_info as usize);
    }
    1
}
}

// --- COMDLG32.dll ---
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetOpenFileNameW(_lpofn: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetOpenFileNameA(_lpofn: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSaveFileNameW(_lpofn: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSaveFileNameA(_lpofn: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CommDlgExtendedError() -> u32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChooseColorW(_lpcc: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChooseColorA(_lpcc: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChooseFontW(_lpcf: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ChooseFontA(_lpcf: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PrintDlgW(_lppd: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PrintDlgA(_lppd: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PrintDlgExW(_lppd: *mut c_void) -> i32 {
    -2147467259 // E_FAIL
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PrintDlgExA(_lppd: *mut c_void) -> i32 {
    -2147467259
}
}

#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}
