use rustix::mm::{mmap_anonymous, MapFlags, ProtFlags};
use std::fs;
use std::path::Path;
use std::ptr;

const KUSER_SHARED_DATA_ADDR: usize = 0x7FFE_0000;
const SYSTEM32_DIR: &str = "/windows/Windows/System32";

pub struct NtEnvironment {
    pub peb: *mut u8,
    pub teb: *mut u8,
    pub stack_top: usize,
}

unsafe fn arch_set_gs(addr: u64) -> Result<(), i64> {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") 158_u64,       // SYS_arch_prctl
            in("rdi") 0x1001_u64,    // ARCH_SET_GS
            in("rsi") addr,
            lateout("rax") ret,
            out("rcx") _,
            out("r11") _,
            options(nostack)
        );
    }
    if ret == 0 { Ok(()) } else { Err(ret) }
}

fn write_u16(base: *mut u8, off: usize, val: u16) {
    unsafe { ptr::write_unaligned(base.add(off) as *mut u16, val) }
}

fn write_u32(base: *mut u8, off: usize, val: u32) {
    unsafe { ptr::write_unaligned(base.add(off) as *mut u32, val) }
}

fn write_u64(base: *mut u8, off: usize, val: u64) {
    unsafe { ptr::write_unaligned(base.add(off) as *mut u64, val) }
}

fn write_utf16(base: *mut u8, off: usize, s: &str) {
    for (i, unit) in s.encode_utf16().chain(core::iter::once(0)).enumerate() {
        write_u16(base, off + i * 2, unit);
    }
}

fn find_file_ci(dir: &str, target_lower: &str) -> Option<String> {
    let entries = fs::read_dir(Path::new(dir)).ok()?;
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            if name.to_ascii_lowercase() == target_lower {
                return Some(entry.path().to_string_lossy().into_owned());
            }
        }
    }
    None
}

fn map_nls_file(filename_lower: &str) -> Result<u64, String> {
    let path = find_file_ci(SYSTEM32_DIR, filename_lower)
        .ok_or_else(|| format!("No se encontró {filename_lower} en {SYSTEM32_DIR}"))?;
    let data = fs::read(&path).map_err(|e| format!("Error leyendo {path}: {e}"))?;
    let size = (data.len() + 0xFFF) & !0xFFF;
    let mem = unsafe {
        mmap_anonymous(
            ptr::null_mut(),
            size.max(0x1000),
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::PRIVATE,
        )
        .map_err(|e| format!("mmap NLS falló para {path}: {e}"))? as *mut u8
    };
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), mem, data.len());
    }
    Ok(mem as u64)
}


fn map_apiset_schema() -> Option<u64> {
    let path = find_file_ci(SYSTEM32_DIR, "apisetschema.dll")?;
    let data = fs::read(&path).ok()?;
    if data.len() < 0x100 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes(data[0x3C..0x40].try_into().ok()?) as usize;
    let num_sec = u16::from_le_bytes(data[pe_off + 6..pe_off + 8].try_into().ok()?) as usize;
    let opt_size = u16::from_le_bytes(data[pe_off + 20..pe_off + 22].try_into().ok()?) as usize;
    let sec_off = pe_off + 24 + opt_size;
    for i in 0..num_sec {
        let s = sec_off + i * 40;
        let name = &data[s..s + 8];
        if name.starts_with(b".apiset") {
            let raw_size = u32::from_le_bytes(data[s + 16..s + 20].try_into().ok()?) as usize;
            let raw_ptr = u32::from_le_bytes(data[s + 20..s + 24].try_into().ok()?) as usize;
            let len = raw_size.min(data.len().saturating_sub(raw_ptr));
            let map_size = (len + 0xFFF) & !0xFFF;
            let mem = unsafe {
                mmap_anonymous(
                    ptr::null_mut(),
                    map_size.max(0x1000),
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::PRIVATE,
                )
                .ok()? as *mut u8
            };
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr().add(raw_ptr), mem, len);
            }
            return Some(mem as u64);
        }
    }
    None
}

pub fn init_nt_environment(image_base: usize, image_nt_path: &str, cmdline: &str) -> Result<NtEnvironment, String> {
    // 1. Mapear KUSER_SHARED_DATA en la dirección fija 0x7FFE0000
    let kusd = unsafe {
        mmap_anonymous(
            KUSER_SHARED_DATA_ADDR as *mut _,
            0x1000,
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::PRIVATE | MapFlags::FIXED,
        )
        .map_err(|e| format!("No se pudo mapear KUSER_SHARED_DATA en 0x7FFE0000: {e}"))?
            as *mut u8
    };

    write_u32(kusd, 0x000, 1000); // TickCountLowDeprecated
    write_u32(kusd, 0x004, 0x0100_0000); // TickCountMultiplier (1.0 ms en Q8.24)
    write_utf16(kusd, 0x030, r"C:\Windows"); // NtSystemRoot
    write_u32(kusd, 0x260, 7601); // NtBuildNumber (Win7 SP1)
    write_u32(kusd, 0x264, 1); // NtProductWinNt
    unsafe { ptr::write(kusd.add(0x268), 1) }; // ProductTypeIsValid
    write_u32(kusd, 0x26C, 6); // NtMajorVersion
    write_u32(kusd, 0x270, 1); // NtMinorVersion
    write_u32(kusd, 0x308, 0); // SystemCall = syscall
    write_u32(kusd, 0x3C0, 4); // ActiveProcessorCount

    // Inicializar relojes reales en KUSER_SHARED_DATA y mantenerlos avanzando cada 1 ms
    // (desbloquea GetSystemTimeAsFileTime / GetTickCount64 / QueryUnbiasedInterruptTime en advapi32 y Win32)
    let update_kusd_clocks = |base_addr: usize, boot_instant: std::time::Instant| {
        use core::sync::atomic::{AtomicU32, Ordering};
        const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
        let kusd_p = base_addr as *mut u8;
        let write_ksys = |off: usize, val: u64| unsafe {
            let low = val as u32;
            let high = (val >> 32) as u32;
            let p_low = kusd_p.add(off) as *mut AtomicU32;
            let p_h1 = kusd_p.add(off + 4) as *mut AtomicU32;
            let p_h2 = kusd_p.add(off + 8) as *mut AtomicU32;
            (*p_h2).store(high, Ordering::Release);
            (*p_low).store(low, Ordering::Release);
            (*p_h1).store(high, Ordering::Release);
        };
        let elapsed = boot_instant.elapsed();
        let interrupt_100ns = (elapsed.as_nanos() / 100) as u64 + 10_000_000;
        let tick_ms = elapsed.as_millis() as u64 + 1000;
        let sys_100ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() * 10_000_000 + (d.subsec_nanos() as u64) / 100 + EPOCH_DIFF_100NS)
            .unwrap_or(EPOCH_DIFF_100NS + 17_000_000_000_000_000);
        write_ksys(0x008, interrupt_100ns); // InterruptTime
        write_ksys(0x014, sys_100ns);       // SystemTime (GetSystemTimeAsFileTime)
        write_ksys(0x320, tick_ms);         // TickCount (GetTickCount64)
        unsafe {
            (*(kusd_p as *mut AtomicU32)).store(tick_ms as u32, Ordering::Release);
        }
    };
    let boot_instant = std::time::Instant::now();
    update_kusd_clocks(KUSER_SHARED_DATA_ADDR, boot_instant);
    let st_lo = unsafe { ptr::read_unaligned((KUSER_SHARED_DATA_ADDR + 0x014) as *const u32) };
    let st_hi = unsafe { ptr::read_unaligned((KUSER_SHARED_DATA_ADDR + 0x018) as *const u32) };
    println!("[cole-nt-ld] KUSD SystemTime=0x{st_hi:08x}_{st_lo:08x} (ticker 15ms activo)");
    let _ = std::thread::Builder::new()
        .name("kusd-tick".to_string())
        .spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_millis(15));
            update_kusd_clocks(KUSER_SHARED_DATA_ADDR, boot_instant);
        });

    // 2. Mapear tablas NLS reales de Windows 7 para RtlInitNlsTables
    let ansi_nls = map_nls_file("c_1252.nls")?;
    let oem_nls = map_nls_file("c_437.nls").or_else(|_| map_nls_file("c_850.nls")).unwrap_or(ansi_nls);
    let unicode_nls = map_nls_file("l_intl.nls")?;
    println!(
        "[cole-nt-ld] Tablas NLS mapeadas: ANSI=0x{ansi_nls:x} OEM=0x{oem_nls:x} UNI=0x{unicode_nls:x}"
    );

    // 3. Stack Win64 dedicado (1 MB)
    let stack_size = 1024 * 1024;
    let stack_base = unsafe {
        mmap_anonymous(
            ptr::null_mut(),
            stack_size,
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::PRIVATE,
        )
        .map_err(|e| format!("No se pudo reservar stack Win64: {e}"))? as usize
    };
    let stack_top = (stack_base + stack_size) & !0xF;

    // 4. Bloque de estructuras NT
    let env_mem = unsafe {
        mmap_anonymous(
            ptr::null_mut(),
            0xA000,
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::PRIVATE,
        )
        .map_err(|e| format!("No se pudo reservar PEB/TEB: {e}"))? as *mut u8
    };

    let teb = env_mem;
    let peb = unsafe { env_mem.add(0x2000) };
    let ldr = unsafe { env_mem.add(0x3000) };
    let params = unsafe { env_mem.add(0x4000) };
    let str_buf = unsafe { env_mem.add(0x5000) };
    let heaps_arr = unsafe { env_mem.add(0x8000) };
    let fast_peb_lock = unsafe { env_mem.add(0x8400) };

    // FastPebLock (RTL_CRITICAL_SECTION x64: DebugInfo=-1, LockCount=-1)
    write_u64(fast_peb_lock, 0x00, u64::MAX);
    write_u32(fast_peb_lock, 0x08, u32::MAX);

    // Inicializar listas vacías en PEB_LDR_DATA (InLoad/InMemory/InInit)
    for list_off in [0x10usize, 0x20, 0x30] {
        let head = ldr as u64 + list_off as u64;
        write_u64(ldr, list_off, head);
        write_u64(ldr, list_off + 8, head);
    }

    // RTL_USER_PROCESS_PARAMETERS completo (CurrentDirectory, DllPath, ImagePathName, CommandLine, Environment)
    write_u32(params, 0x00, 0x3000); // MaximumLength (params 0x1000 + str_buf 0x2000)
    write_u32(params, 0x04, 0x3000); // Length
    write_u32(params, 0x08, 1); // RTL_USER_PROC_PARAMS_NORMALIZED

    let cur_dir_str = r"C:\Windows\System32\";
    let dll_path_str = r"C:\Windows\System32";
    let cur_dir_buf = str_buf;
    let dll_path_buf = unsafe { str_buf.add(0x200) };
    let img_path_buf = unsafe { str_buf.add(0x400) };
    let env_block = unsafe { str_buf.add(0x1000) };

    write_utf16(cur_dir_buf, 0, cur_dir_str);
    let cur_dir_bytes = (cur_dir_str.encode_utf16().count() * 2) as u16;
    write_u16(params, 0x38, cur_dir_bytes);
    write_u16(params, 0x3A, cur_dir_bytes + 2);
    write_u64(params, 0x40, cur_dir_buf as u64);

    write_utf16(dll_path_buf, 0, dll_path_str);
    let dll_path_bytes = (dll_path_str.encode_utf16().count() * 2) as u16;
    write_u16(params, 0x50, dll_path_bytes);
    write_u16(params, 0x52, dll_path_bytes + 2);
    write_u64(params, 0x58, dll_path_buf as u64);

    write_utf16(img_path_buf, 0, image_nt_path);
    let path_bytes = (image_nt_path.encode_utf16().count() * 2) as u16;
    write_u16(params, 0x60, path_bytes);
    write_u16(params, 0x62, path_bytes + 2);
    write_u64(params, 0x68, img_path_buf as u64);

    let cmd_buf = unsafe { str_buf.add(0x600) };
    write_utf16(cmd_buf, 0, cmdline);
    let cmd_bytes = (cmdline.encode_utf16().count() * 2) as u16;
    write_u16(params, 0x70, cmd_bytes);
    write_u16(params, 0x72, cmd_bytes + 2);
    write_u64(params, 0x78, cmd_buf as u64);

    // Bloque de entorno UTF-16 terminado en doble NUL
    let env_vars = [
        r"SystemRoot=C:\Windows",
        r"windir=C:\Windows",
        r"SystemDrive=C:",
        r"Path=C:\Windows\System32;C:\Windows",
    ];
    let mut env_off = 0usize;
    for v in env_vars {
        for u in v.encode_utf16().chain(core::iter::once(0)) {
            write_u16(env_block, env_off, u);
            env_off += 2;
        }
    }
    write_u16(env_block, env_off, 0);
    env_off += 2;
    write_u64(params, 0x80, env_block as u64); // Environment
    write_u64(params, 0x3F0, env_off as u64); // EnvironmentSize

    // PEB x64
    write_u64(peb, 0x10, image_base as u64); // ImageBaseAddress
    write_u64(peb, 0x18, 0); // Ldr = NULL (lo crea LdrpInitializeProcess)
    write_u64(peb, 0x20, params as u64); // ProcessParameters
    write_u64(peb, 0x38, fast_peb_lock as u64); // FastPebLock
    if let Some(apiset) = map_apiset_schema() {
        write_u64(peb, 0x68, apiset); // ApiSetMap
        println!("[cole-nt-ld] ApiSetMap (.apiset) mapeado en 0x{apiset:x}");
    }
    write_u64(peb, 0xA0, ansi_nls); // AnsiCodePageData
    write_u64(peb, 0xA8, oem_nls); // OemCodePageData
    write_u64(peb, 0xB0, unicode_nls); // UnicodeCaseTableData
    write_u32(peb, 0xB8, 4); // NumberOfProcessors
    write_u32(peb, 0x118, 6); // OSMajorVersion
    write_u32(peb, 0x11C, 1); // OSMinorVersion
    write_u16(peb, 0x120, 7601); // OSBuildNumber
    write_u32(peb, 0x124, 2); // OSPlatformId = NT
    write_u32(peb, 0xE8, 0); // NumberOfHeaps
    write_u32(peb, 0xEC, 64); // MaximumNumberOfHeaps
    write_u64(peb, 0xF0, heaps_arr as u64); // ProcessHeaps
    write_u64(peb, 0x238, 0x0010_0000); // HeapSegmentReserve (1 MB)
    write_u64(peb, 0x240, 0x0000_2000); // HeapSegmentCommit (8 KB)
    write_u64(peb, 0x248, 0x0001_0000); // HeapDeCommitTotalFreeThreshold (64 KB)
    write_u64(peb, 0x250, 0x0000_1000); // HeapDeCommitFreeBlockThreshold (4 KB)
    let session_id: u32 = std::env::var("COLETITAS_SESSION_ID")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    write_u32(peb, 0x2C0, session_id); // SessionId

    // TEB x64
    let pid = std::process::id() as u64;
    write_u64(teb, 0x00, u64::MAX); // ExceptionList = -1
    write_u64(teb, 0x08, stack_top as u64); // StackBase
    write_u64(teb, 0x10, stack_base as u64); // StackLimit
    write_u64(teb, 0x30, teb as u64); // Self (NtCurrentTeb)
    write_u64(teb, 0x40, pid); // ClientId.UniqueProcess
    write_u64(teb, 0x48, pid); // ClientId.UniqueThread
    write_u64(teb, 0x60, peb as u64); // ProcessEnvironmentBlock (NtCurrentPeb)

    unsafe {
        arch_set_gs(teb as u64).map_err(|e| format!("ARCH_SET_GS falló con errno {e}"))?;
    }

    Ok(NtEnvironment {
        peb,
        teb,
        stack_top,
    })
}
