// ---------------------------------------------------------------------------
// LdrResSearchResource — búsqueda de recurso en PE
// ---------------------------------------------------------------------------

// LdrResSearchResource — recorre el directorio de recursos PE (.rsrc).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LdrResSearchResource(
    base: *mut c_void,
    paths: *const *const u16,
    npaths: u32,
    flags: u32,
    resource: *mut *mut c_void,
    size: *mut u32,
    _a: *mut c_void,
    _b: *mut c_void,
) -> i32 {
    let _ = flags;
    if base.is_null() || paths.is_null() || npaths == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if !resource.is_null() {
        *resource = ptr::null_mut();
    }
    if !size.is_null() {
        *size = 0;
    }

    let base_u = (base as usize) & !3usize;
    let dos_e_lfanew = *((base_u + 0x3C) as *const u32) as usize;
    let pe = base_u + dos_e_lfanew;
    if *((pe as *const u32)) != 0x0000_4550 {
        return STATUS_INVALID_PARAMETER;
    }
    // PE32+ optional header magic at pe+0x18 → 0x20B
    let magic = *((pe + 0x18) as *const u16);
    let data_dir_off = if magic == 0x20B {
        pe + 0x18 + 0x70 // DataDirectory[0] for PE32+
    } else {
        pe + 0x18 + 0x60
    };
    // Resource dir is index 2
    let rva = *((data_dir_off + 2 * 8) as *const u32) as usize;
    let rsz = *((data_dir_off + 2 * 8 + 4) as *const u32) as usize;
    if rva == 0 || rsz == 0 {
        return STATUS_RESOURCE_NAME_NOT_FOUND;
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Dir {
        characteristics: u32,
        time: u32,
        major: u16,
        minor: u16,
        nname: u16,
        nid: u16,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct Entry {
        name_or_id: u32,
        offset: u32,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct DataEntry {
        rva: u32,
        size: u32,
        codepage: u32,
        reserved: u32,
    }

    unsafe fn walk_level(
        root: usize,
        dir_rva: usize,
        path_idx: u32,
        npaths: u32,
        paths: *const *const u16,
        base_u: usize,
    ) -> Option<(usize, u32)> {
        let dir = (root + dir_rva) as *const Dir;
        let n = (*dir).nname as u32 + (*dir).nid as u32;
        let entries = (root + dir_rva + core::mem::size_of::<Dir>()) as *const Entry;
        let want = if path_idx < npaths {
            *paths.add(path_idx as usize)
        } else {
            ptr::null()
        };
        for pass in 0..2 {
          if pass == 1 && path_idx < 2 {
              break;
          }
          for i in 0..n {
            let e = *entries.add(i as usize);
            let is_string = (e.name_or_id & 0x8000_0000) != 0;
            let id = e.name_or_id & 0x7FFF_FFFF;
            if pass == 0 && path_idx < npaths && !res_id_match(is_string, id, want) {
                if !want.is_null() {
                    continue;
                }
            }
            let off = e.offset & 0x7FFF_FFFF;
            let is_dir = (e.offset & 0x8000_0000) != 0;
            if is_dir {
                if path_idx + 1 < npaths {
                    if let Some(x) = walk_level(root, off as usize, path_idx + 1, npaths, paths, base_u) {
                        return Some(x);
                    }
                } else {
                    // última ruta: bajar al primer data entry
                    if let Some(x) = walk_level(root, off as usize, path_idx + 1, path_idx + 2, paths, base_u) {
                        return Some(x);
                    }
                }
            } else {
                let de = (root + off as usize) as *const DataEntry;
                let data_rva = (*de).rva as usize;
                let data_sz = (*de).size;
                return Some((base_u + data_rva, data_sz));
            }
          }
        }
        None
    }

    let root = base_u + rva;
    match walk_level(root, 0, 0, npaths, paths, base_u) {
        Some((addr, sz)) => {
            if !resource.is_null() {
                *resource = addr as *mut c_void;
            }
            if !size.is_null() {
                *size = sz;
            }
            STATUS_SUCCESS
        }
        None => STATUS_RESOURCE_NAME_NOT_FOUND,
    }
}
}

// helpers used above
fn res_id_match(entry_name_is_string: bool, entry_id: u32, want: *const u16) -> bool {
    if want.is_null() {
        return true;
    }
    if is_intresource(want) {
        !entry_name_is_string && entry_id == (want as usize as u32)
    } else {
        false
    }
}

fn is_intresource(p: *const u16) -> bool {
    (p as usize) < 0x10000
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlCaptureStackBackTrace(
    frames_to_skip: u32,
    frames_to_capture: u32,
    back_trace: *mut *mut c_void,
    back_trace_hash: *mut u32,
) -> u16 {
    crate::log::cole_trace_api("RtlCaptureStackBackTrace");
    if !back_trace_hash.is_null() {
        *back_trace_hash = 0;
    }
    if back_trace.is_null() || frames_to_capture == 0 {
        return 0;
    }

    let mut ctx = core::mem::zeroed::<crate::gnu_bridge::ContextX64>();
    crate::gnu_bridge::gnu_rtl_capture_context(&mut ctx);
    let mut sf = core::mem::zeroed::<crate::cole_dbghelp::StackFrame64>();
    sf.AddrPC.Offset = ctx.rip;
    sf.AddrPC.Mode = 3;
    sf.AddrStack.Offset = ctx.rsp;
    sf.AddrStack.Mode = 3;
    sf.AddrFrame.Offset = ctx.rbp;
    sf.AddrFrame.Mode = 3;

    let max_cap = (frames_to_capture as usize).min(128);
    let skip = (frames_to_skip as usize).saturating_add(1);
    let mut captured = 0usize;
    let mut hash = 0u32;

    for step in 0..(skip + max_cap) {
        let ok = crate::cole_dbghelp::StackWalk64(
            0x8664,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sf,
            &mut ctx as *mut _ as *mut c_void,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        );
        if ok == 0 || sf.AddrPC.Offset < 0x10000 {
            break;
        }
        if step >= skip {
            let pc = sf.AddrPC.Offset as *mut c_void;
            *back_trace.add(captured) = pc;
            hash = hash.wrapping_add(sf.AddrPC.Offset as u32).wrapping_mul(33);
            captured += 1;
            if captured >= max_cap {
                break;
            }
        }
    }

    if !back_trace_hash.is_null() {
        *back_trace_hash = hash;
    }
    captured as u16
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CaptureStackBackTrace(
    frames_to_skip: u32,
    frames_to_capture: u32,
    back_trace: *mut *mut c_void,
    back_trace_hash: *mut u32,
) -> u16 {
    RtlCaptureStackBackTrace(frames_to_skip, frames_to_capture, back_trace, back_trace_hash)
}
}

// ntdll RtlVerifyVersionInfo — delegar a VerifyVersionInfo lógico (siempre "sí" para Win10).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RtlVerifyVersionInfo(
    _version_info: *mut core::ffi::c_void,
    _type_mask: u32,
    _condition_mask: u64,
) -> i32 {
    // STATUS_SUCCESS = 0 → versión cumple
    0
}
}
