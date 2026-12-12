
// `ColeQueryInformationProcess` — subconjunto ProcessBasicInformation / etc.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeQueryInformationProcess(
    _process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> ColeStatus {
    unsafe {
        // ProcessBasicInformation = 0
        if info_class == 0 {
            if info.is_null() || info_len < 48 {
                return COLE_STATUS_INVALID_PARAM;
            }
            // Estructura mínima a cero; PebBaseAddress lo rellena el loader en otros caminos
            core::ptr::write_bytes(info as *mut u8, 0, info_len as usize);
            if !return_len.is_null() {
                *return_len = 48;
            }
            return COLE_OK;
        }
        COLE_STATUS_NOT_IMPLEMENTED
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtQueryInformationProcess(
    process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> ColeStatus {
    unsafe { ColeQueryInformationProcess(process, info_class, info, info_len, return_len) }
}
}


cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeQueryInformationThread(
    _thread: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> ColeStatus {
    unsafe {
        if info.is_null() {
            return COLE_STATUS_INVALID_PARAM;
        }
        core::ptr::write_bytes(info as *mut u8, 0, info_len as usize);
        match info_class {
            0 => {
                // ThreadBasicInformation (48 bytes on x64)
                if info_len < 48 {
                    return COLE_STATUS_INVALID_PARAM;
                }
                *(info as *mut i32) = 259; // STILL_ACTIVE
                let teb: usize;
                #[cfg(target_arch = "x86_64")]
                core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nomem, nostack, preserves_flags));
                #[cfg(target_arch = "x86")]
                core::arch::asm!("mov {}, fs:[0x18]", out(reg) teb, options(nomem, nostack, preserves_flags));
                *((info as *mut u8).add(8) as *mut usize) = teb;
                *((info as *mut u8).add(32) as *mut usize) = !0usize;
                *((info as *mut u8).add(40) as *mut i32) = 8;
                *((info as *mut u8).add(44) as *mut i32) = 8;
                if !return_len.is_null() {
                    *return_len = 48;
                }
                COLE_OK
            }
            9 => {
                // ThreadQuerySetWin32StartAddress (8 bytes on x64)
                if info_len < 8 {
                    return COLE_STATUS_INVALID_PARAM;
                }
                if !return_len.is_null() {
                    *return_len = 8;
                }
                COLE_OK
            }
            _ => {
                if !return_len.is_null() {
                    *return_len = info_len;
                }
                COLE_OK
            }
        }
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtQueryInformationThread(
    thread: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> ColeStatus {
    unsafe { ColeQueryInformationThread(thread, info_class, info, info_len, return_len) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ZwQueryInformationThread(
    thread: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> ColeStatus {
    unsafe { ColeQueryInformationThread(thread, info_class, info, info_len, return_len) }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeSetInformationProcess(
    _process: ColeHandle,
    _info_class: u32,
    _info: *mut c_void,
    _info_len: u32,
) -> ColeStatus {
    COLE_STATUS_NOT_IMPLEMENTED
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtSetInformationProcess(
    process: ColeHandle,
    info_class: u32,
    info: *mut c_void,
    info_len: u32,
) -> ColeStatus {
    unsafe { ColeSetInformationProcess(process, info_class, info, info_len) }
}
}

// `ColeFsControlFile` — FSCTL genérico; aún no implementado de verdad.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeFsControlFile(
    _file: ColeHandle,
    _event: ColeHandle,
    _apc_routine: *mut c_void,
    _apc_context: *mut c_void,
    iosb: *mut u64,
    _fs_control_code: u32,
    _in_buf: *mut c_void,
    _in_len: u32,
    _out_buf: *mut c_void,
    _out_len: u32,
) -> ColeStatus {
    unsafe {
        if !iosb.is_null() {
            *iosb = COLE_STATUS_NOT_IMPLEMENTED as u64;
        }
        COLE_STATUS_NOT_IMPLEMENTED
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtFsControlFile(
    file: ColeHandle,
    event: ColeHandle,
    apc_routine: *mut c_void,
    apc_context: *mut c_void,
    iosb: *mut u64,
    fs_control_code: u32,
    in_buf: *mut c_void,
    in_len: u32,
    out_buf: *mut c_void,
    out_len: u32,
) -> ColeStatus {
    unsafe {
        ColeFsControlFile(
            file,
            event,
            apc_routine,
            apc_context,
            iosb,
            fs_control_code,
            in_buf,
            in_len,
            out_buf,
            out_len,
        )
    }
}
}

unsafe extern "C" {
    fn close(fd: i32) -> i32;
}

#[inline]
unsafe fn libc_close(fd: i32) {
    unsafe {
        let _ = close(fd);
    }
}

