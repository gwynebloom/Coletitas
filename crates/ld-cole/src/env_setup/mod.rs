//! `ColeSharedUserData` y `ColeProcessParameters`) dentro de `ld-cole.so`.
//! Inicialización del entorno de proceso Coletitas en espacio de usuario Linux (`PEB`, `TEB`, `GS`,

use core::sync::atomic::Ordering;
use core::ffi::c_void;
use cole_sys::posix::*;
use crate::types::*;
use crate::log::cole_log_hex;

const AT_NULL: u64 = 0;
const ARCH_SET_GS: i32 = 0x1001;

#[inline(always)]
fn is_mmap_error(p: *mut c_void) -> bool {
    p.is_null() || (p as usize) >= usize::MAX - 4095
}

/// Estructura de información de arranque extraída de la pila inicial (`argc`, `argv`, `envp`, `auxv`)
#[derive(Copy, Clone)]
pub struct BootStackInfo {
    pub argc: usize,
    pub argv: *const *const u8,
    pub envp: *const *const u8,
    pub interp_base: usize,
    pub exe_base: usize,
    pub exe_entry: usize,
    pub exe_size: usize,
    pub execfn: *const u8,
}

/// Parsea el frame de pila inicial (`argc`, `argv`, `envp`, `auxv`).
/// NOTA: Cuando `coletitas` lanza `ld-linux.so ./dist/ld-cole.so ./hola.exe`, `AT_PHDR` y `AT_ENTRY`
/// en `auxv` pertenecen al ELF de `ld-cole.so` (`0x7F...`), NO al PE. Por eso solo tomamos
/// `AT_COLE_EXE_BASE` / `AT_COLE_EXE_ENTRY` para `exe_base`, de modo que `cole_ld_main` mapee `./hola.exe`.
pub unsafe fn parse_initial_stack(sp: *const usize) -> BootStackInfo {
    unsafe {
        let argc = *sp;
        let argv = sp.add(1) as *const *const u8;
        let envp = sp.add(1 + argc + 1) as *const *const u8;

        let mut p = sp.add(1 + argc + 1);
        while *p != 0 {
            p = p.add(1);
        }
        let mut auxv = p.add(1);

        let mut info = BootStackInfo {
            argc,
            argv,
            envp,
            interp_base: 0,
            exe_base: 0,
            exe_entry: 0,
            exe_size: 0,
            execfn: core::ptr::null(),
        };

        let mut guard = 0usize;
        while guard < 128 {
            guard += 1;
            let a_type = *auxv as u64;
            let a_val = *auxv.add(1) as usize;
            auxv = auxv.add(2);
            if a_type == AT_NULL {
                break;
            }
            match a_type {
                AT_BASE => info.interp_base = a_val,
                AT_COLE_EXE_BASE => info.exe_base = a_val,
                AT_COLE_EXE_ENTRY => info.exe_entry = a_val,
                AT_COLE_EXE_SIZE => info.exe_size = a_val,
                AT_EXECFN => info.execfn = a_val as *const u8,
                _ => {}
            }
        }
        info
    }
}

unsafe fn map_fixed_or_any(preferred_va: usize, size: usize) -> *mut u8 {
    unsafe {
        let m = mmap(
            preferred_va as *mut c_void,
            size,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            -1,
            0,
        );
        if !is_mmap_error(m) {
            return m as *mut u8;
        }
        let m2 = mmap(
            core::ptr::null_mut(),
            size,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if !is_mmap_error(m2) {
            m2 as *mut u8
        } else {
            core::ptr::null_mut()
        }
    }
}

/// Crea y configura `ColeSharedUserData` (`0x7FFE0000`), `PEB`, `PEB_LDR_DATA`, `ProcessParameters`,
/// `TEB` del hilo principal (incluyendo `TEB->NtTib.Self` en `+0x18` y `TEB->Self` en `+0x30`)
/// y activa el registro de segmento `GS` con `arch_prctl(ARCH_SET_GS)`.
pub unsafe fn setup_coletitas_peb_teb(boot: &BootStackInfo) -> Result<(*mut u8, *mut u8), ColeStatus> {
    unsafe {
        let shared_page = if cole_sys::syscall::raw::syscall3(
            cole_sys::syscall::raw::nr::MSYNC,
            COLE_SHARED_USER_DATA_VA,
            0x2000,
            0,
        ) == 0 {
            COLE_SHARED_USER_DATA_VA as *mut u8
        } else {
            map_fixed_or_any(COLE_SHARED_USER_DATA_VA, 0x2000)
        };
        if !shared_page.is_null() {
            let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
            let _ = clock_gettime(0, &mut ts);
            let ticks_100ns: u64 = 116_444_736_000_000_000u64
                .wrapping_add((ts.tv_sec as u64).wrapping_mul(10_000_000))
                .wrapping_add((ts.tv_nsec as u64) / 100);
            core::ptr::write_unaligned(shared_page.add(0x14) as *mut u32, ticks_100ns as u32);
            core::ptr::write_unaligned(shared_page.add(0x18) as *mut i32, (ticks_100ns >> 32) as i32);
            core::ptr::write_unaligned(shared_page.add(0x1C) as *mut i32, (ticks_100ns >> 32) as i32);
            core::ptr::write_unaligned(shared_page.add(0x26C) as *mut u32, 6);
            core::ptr::write_unaligned(shared_page.add(0x270) as *mut u32, 1);
        }

        let peb = map_fixed_or_any(COLE_DEFAULT_PEB_VA, 0x1000);
        let teb = map_fixed_or_any(COLE_DEFAULT_TEB_VA, 0x2000);
        let ldr = map_fixed_or_any(COLE_DEFAULT_LDR_VA, 0x1000) as *mut ColeLdrData;
        let params = map_fixed_or_any(COLE_DEFAULT_PARAMS_VA, 0x2000);

        if peb.is_null() || teb.is_null() || ldr.is_null() || params.is_null() {
            return Err(COLE_ERR_NO_MEMORY);
        }

        G_PEB_FALLBACK.store(peb as usize, Ordering::Release);
        G_TEB_FALLBACK.store(teb as usize, Ordering::Release);

        (*ldr).Length = core::mem::size_of::<ColeLdrData>() as u32;
        (*ldr).Initialized = 1;
        cole_list_init(&mut (*ldr).InLoadOrderModuleList);
        cole_list_init(&mut (*ldr).InMemoryOrderModuleList);
        cole_list_init(&mut (*ldr).InInitializationOrderModuleList);

        let img_wbuf = params.add(0x400) as *mut u16;
        let cmd_wbuf = params.add(0x800) as *mut u16;

        let exe_cstr = if !boot.execfn.is_null() {
            boot.execfn
        } else if boot.argc > 0 && !boot.argv.is_null() {
            *boot.argv
        } else {
            b"hola.exe\0".as_ptr()
        };

        let mut img_len = 0usize;
        if !exe_cstr.is_null() {
            while img_len < 240 && *exe_cstr.add(img_len) != 0 {
                let ch = *exe_cstr.add(img_len);
                *img_wbuf.add(img_len) = ch as u16;
                img_len += 1;
            }
        }
        *img_wbuf.add(img_len) = 0;

        let mut cmd_len = 0usize;
        for a_i in 0..boot.argc.min(32) {
            let arg_ptr = *boot.argv.add(a_i);
            if arg_ptr.is_null() {
                continue;
            }
            if a_i > 0 && cmd_len < 480 {
                *cmd_wbuf.add(cmd_len) = b' ' as u16;
                cmd_len += 1;
            }
            let mut k = 0usize;
            while k < 128 && cmd_len < 480 && *arg_ptr.add(k) != 0 {
                *cmd_wbuf.add(cmd_len) = *arg_ptr.add(k) as u16;
                cmd_len += 1;
                k += 1;
            }
        }
        *cmd_wbuf.add(cmd_len) = 0;

        *(params.add(0x00) as *mut u32) = 0x1000;
        *(params.add(0x04) as *mut u32) = 0x1000;
        *(params.add(0x08) as *mut u32) = 1;
        *(params.add(0x20) as *mut usize) = 0;
        *(params.add(0x28) as *mut usize) = 1;
        *(params.add(0x30) as *mut usize) = 2;

        let img_us = params.add(0x60) as *mut ColeUnicodeString;
        (*img_us).Length = (img_len * 2) as u16;
        (*img_us).MaximumLength = ((img_len + 1) * 2) as u16;
        (*img_us).Buffer = img_wbuf;

        let cmd_us = params.add(0x70) as *mut ColeUnicodeString;
        (*cmd_us).Length = (cmd_len * 2) as u16;
        (*cmd_us).MaximumLength = ((cmd_len + 1) * 2) as u16;
        (*cmd_us).Buffer = cmd_wbuf;

        #[cfg(target_arch = "x86_64")]
        {
            *(peb.add(0x10) as *mut usize) = boot.exe_base;
            *(peb.add(0x18) as *mut usize) = ldr as usize;
            *(peb.add(0x20) as *mut usize) = params as usize;
            *(peb.add(0x30) as *mut usize) = (0x0000_0000_7FFD_0000usize as *mut core::ffi::c_void) as usize;
            *(peb.add(0xBC) as *mut u32) = 1;
            *(peb.add(0x118) as *mut u32) = 10;
            *(peb.add(0x11C) as *mut u32) = 0;
            *(peb.add(0x120) as *mut u16) = 19045;
        }
        #[cfg(target_arch = "x86")]
        {
            *(peb.add(0x08) as *mut usize) = boot.exe_base;
            *(peb.add(0x0C) as *mut usize) = ldr as usize;
            *(peb.add(0x10) as *mut usize) = params as usize;
            *(peb.add(0x18) as *mut usize) = (0x7FFD_0000usize as *mut core::ffi::c_void) as usize;
            *(peb.add(0x64) as *mut u32) = 1;
            *(peb.add(0xA4) as *mut u32) = 10;
            *(peb.add(0xA8) as *mut u32) = 0;
            *(peb.add(0xAC) as *mut u16) = 19045;
        }

        let rsp_now: usize;
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, rsp", out(reg) rsp_now, options(nomem, nostack));
        #[cfg(target_arch = "x86")]
        core::arch::asm!("mov {}, esp", out(reg) rsp_now, options(nomem, nostack));
        let pid = getpid() as usize;
        let tid = gettid() as usize;

        let tls_array = teb.add(0x1800) as *mut usize;
        *(teb.add(0x00) as *mut usize) = usize::MAX;                   // ExceptionList
        // Limites reales de la pila desde /proc/self/maps (evita que Boehm GC lea pasado el tope del VMA [stack]).
        let mut stack_base = (rsp_now + 0x1000) & !0xFFF;
        let mut stack_limit = rsp_now.saturating_sub(0x800000) & !0xFFF;
        let mut found_vma = false;
        {
            let fd = open(b"/proc/self/maps\0".as_ptr(), 0, 0);
            if fd >= 0 {
                let mut buf = [0u8; 4096];
                let mut line = [0u8; 256];
                let mut llen = 0usize;
                loop {
                    let n = read(fd, buf.as_mut_ptr(), buf.len());
                    if n <= 0 { break; }
                    for k in 0..(n as usize) {
                        let b = buf[k];
                        if b == b'\n' {
                            let mut dash = 0usize;
                            while dash < llen && line[dash] != b'-' { dash += 1; }
                            let mut sp = dash + 1;
                            while sp < llen && line[sp] != b' ' { sp += 1; }
                            if dash > 0 && sp > dash + 1 {
                                let parse_hex = |s: &[u8]| -> usize {
                                    let mut v = 0usize;
                                    for &c in s {
                                        let d = match c {
                                            b'0'..=b'9' => (c - b'0') as usize,
                                            b'a'..=b'f' => (c - b'a' + 10) as usize,
                                            b'A'..=b'F' => (c - b'A' + 10) as usize,
                                            _ => return 0,
                                        };
                                        v = (v << 4) | d;
                                    }
                                    v
                                };
                                let vstart = parse_hex(&line[..dash]);
                                let vend = parse_hex(&line[dash + 1..sp]);
                                if vstart != 0 && vend > vstart && rsp_now >= vstart && rsp_now < vend {
                                    stack_base = vend;
                                    stack_limit = vend.saturating_sub(0x800000);
                                    found_vma = true;
                                    break;
                                }
                            }
                            llen = 0;
                        } else if llen < line.len() {
                            line[llen] = b;
                            llen += 1;
                        }
                    }
                    if found_vma { break; }
                }
                let _ = close(fd);
            }
        }
        if !found_vma {
            let mut attr = [0u8; 64];
            if pthread_getattr_np(pthread_self(), attr.as_mut_ptr()) == 0 {
                let mut saddr: *mut c_void = core::ptr::null_mut();
                let mut ssize: usize = 0;
                if pthread_attr_getstack(attr.as_ptr(), &mut saddr, &mut ssize) == 0
                    && !saddr.is_null()
                    && ssize >= 0x4000
                    && (saddr as usize) < rsp_now
                    && rsp_now < (saddr as usize).wrapping_add(ssize)
                {
                    stack_limit = saddr as usize;
                    stack_base = (saddr as usize).wrapping_add(ssize);
                }
                let _ = pthread_attr_destroy(attr.as_mut_ptr());
            }
        }
        #[cfg(target_pointer_width = "64")]
        {
            *(teb.add(0x08) as *mut usize) = stack_base;  // StackBase (gs:[0x08])
            *(teb.add(0x10) as *mut usize) = stack_limit; // StackLimit (gs:[0x10])
            *(teb.add(0x18) as *mut usize) = teb as usize;                 // NtTib.Self (gs:[0x18])
            *(teb.add(0x30) as *mut usize) = teb as usize;                 // Self pointer (gs:[0x30])
            *(teb.add(0x40) as *mut usize) = pid;                          // ClientId.UniqueProcess
            *(teb.add(0x48) as *mut usize) = tid;                          // ClientId.UniqueThread
            *(teb.add(0x58) as *mut usize) = tls_array as usize;           // ThreadLocalStoragePointer (gs:[0x58])
            *(teb.add(0x60) as *mut usize) = peb as usize;                 // ProcessEnvironmentBlock (gs:[0x60])
        }
        #[cfg(target_pointer_width = "32")]
        {
            *(teb.add(0x00) as *mut usize) = 0xFFFF_FFFF; // NtTib.ExceptionList (SEH chain sentinel)
            *(teb.add(0x04) as *mut usize) = stack_base;  // StackBase (fs:[0x04])
            *(teb.add(0x08) as *mut usize) = stack_limit; // StackLimit (fs:[0x08])
            *(teb.add(0x18) as *mut usize) = teb as usize; // NtTib.Self (fs:[0x18])
            *(teb.add(0x20) as *mut usize) = pid;          // ClientId.UniqueProcess
            *(teb.add(0x24) as *mut usize) = tid;          // ClientId.UniqueThread
            *(teb.add(0x2C) as *mut usize) = tls_array as usize; // ThreadLocalStoragePointer (fs:[0x2C])
            *(teb.add(0x30) as *mut usize) = peb as usize; // ProcessEnvironmentBlock (fs:[0x30])
        }
        crate::pe_loader::register_thread_tls_array(tls_array);

        if arch_prctl(ARCH_SET_GS, teb as usize) == 0 {
            if !shared_page.is_null() {
                core::ptr::write_volatile(shared_page.add(0x7F0) as *mut u32, COLE_TEB_SEG_MAGIC);
            }
            cole_sys::types::mark_teb_segment_active();
            cole_sys::vtable::mark_gs_active();
        }
        cole_log_hex("[ld-cole.so] ", "GS/TEB activo en ", teb as u64);
        cole_log_hex("[ld-cole.so] ", "PEB activo en    ", peb as u64);

        Ok((peb, teb))
    }
}
