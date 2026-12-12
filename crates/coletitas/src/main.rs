#![no_std]
#![no_main]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, suspicious_runtime_symbol_definitions, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

// `coletitas`: Lanzador ELF central (`binfmt_pe` en espacio de usuario, 0 dependencias de libc).
// Selecciona automaticamente el interprete segun el SO objetivo (`ld-linux-cole-*`, futuro `ld-macos-cole-*`),
// la arquitectura del ejecutable PE (`x64` vs `x86`) y la libc elegida al compilar (`glibc` vs `musl`).

pub mod types;
pub mod linux;
pub mod log;
pub mod pe;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    linux::sys_exit_group(134)
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

use crate::linux::*;
use crate::log::cole_log;

unsafe fn sys_getcwd(buf: *mut u8, size: usize) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") 79usize, // SYS_getcwd
            in("rdi") buf,
            in("rsi") size,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

unsafe fn sys_readlink(path: *const u8, buf: *mut u8, size: usize) -> isize {
    let ret: isize;
    unsafe {
        core::arch::asm!(
            "syscall",
            in("rax") 89usize, // SYS_readlink
            in("rdi") path,
            in("rsi") buf,
            in("rdx") size,
            lateout("rax") ret,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

/// Devuelve el directorio absoluto (con `/` final) donde reside el ejecutable `coletitas`.
unsafe fn get_self_exe_dir(out: &mut [u8; 384]) -> usize {
    out.fill(0);
    let n = sys_readlink(b"/proc/self/exe\0".as_ptr(), out.as_mut_ptr(), out.len() - 1);
    if n <= 0 {
        return 0;
    }
    let len = (n as usize).min(out.len() - 1);
    out[len] = 0;
    let mut i = len;
    while i > 0 {
        i -= 1;
        if out[i] == b'/' {
            out[i + 1] = 0;
            return i + 1;
        }
    }
    0
}

unsafe fn join_dir_and_rel(dir: &[u8], dir_len: usize, rel_cstr: &[u8], out: &mut [u8; 512]) -> bool {
    out.fill(0);
    let rel_no_nul = if !rel_cstr.is_empty() && rel_cstr[rel_cstr.len() - 1] == 0 {
        &rel_cstr[..rel_cstr.len() - 1]
    } else {
        rel_cstr
    };
    let rel = if rel_no_nul.starts_with(b"./") { &rel_no_nul[2..] } else { rel_no_nul };
    if dir_len == 0 || dir_len + rel.len() + 1 >= out.len() {
        return false;
    }
    out[..dir_len].copy_from_slice(&dir[..dir_len]);
    out[dir_len..dir_len + rel.len()].copy_from_slice(rel);
    out[dir_len + rel.len()] = 0;
    true
}

unsafe fn find_near_exe_or_fallback(
    exe_dir: &[u8],
    exe_dir_len: usize,
    rel_names: &[&[u8]],
    fallbacks: &[&[u8]],
    out: &mut [u8; 512],
) -> bool {
    out.fill(0);
    // 1. Buscar primero alrededor del ejecutable `coletitas` (/proc/self/exe)
    if exe_dir_len > 0 {
        for &rname in rel_names {
            if join_dir_and_rel(exe_dir, exe_dir_len, rname, out) && file_exists(out.as_ptr()) {
                return true;
            }
        }
    }
    // 2. Fallbacks (CWD y rutas del sistema) — convertir relativos a absolutos con getcwd
    for &p in fallbacks {
        if file_exists(p.as_ptr()) {
            if !p.is_empty() && p[0] == b'/' {
                let l = p.len().min(out.len() - 1);
                out[..l].copy_from_slice(&p[..l]);
                out[l] = 0;
                return true;
            }
            let mut cwd = [0u8; 384];
            if sys_getcwd(cwd.as_mut_ptr(), cwd.len()) > 0 && cwd[0] == b'/' {
                let mut clen = 0usize;
                while clen + 2 < cwd.len() && cwd[clen] != 0 { clen += 1; }
                if clen > 0 && cwd[clen - 1] != b'/' {
                    cwd[clen] = b'/';
                    clen += 1;
                    cwd[clen] = 0;
                }
                if join_dir_and_rel(&cwd, clen, p, out) {
                    return true;
                }
            }
            let l = p.len().min(out.len() - 1);
            out[..l].copy_from_slice(&p[..l]);
            out[l] = 0;
            return true;
        }
    }
    false
}

const CONFIG_SEARCH_PATHS: [&[u8]; 3] = [
    b"./config/coletitas.conf\0",
    b"./coletitas.conf\0",
    b"/etc/coletitas.conf\0",
];

#[cfg(target_os = "linux")]
const FALLBACK_INTERP_X64_PATHS: [&[u8]; 3] = [
    b"./dist/ld-linux-cole-x64.so\0",
    b"./ld-linux-cole-x64.so\0",
    b"/usr/lib/coletitas/ld-linux-cole-x64.so\0",
];

#[cfg(target_os = "linux")]
const FALLBACK_INTERP_X86_PATHS: [&[u8]; 3] = [
    b"./x86/ld-linux-cole-x86.so\0",
    b"./dist/x86/ld-linux-cole-x86.so\0",
    b"/usr/lib32/coletitas/ld-linux-cole-x86.so\0",
];

#[cfg(target_os = "macos")]
const FALLBACK_INTERP_X64_PATHS: [&[u8]; 3] = [
    b"./dist/ld-macos-cole-x64.dylib\0",
    b"./ld-macos-cole-x64.dylib\0",
    b"/usr/local/lib/coletitas/ld-macos-cole-x64.dylib\0",
];

#[cfg(target_os = "macos")]
const FALLBACK_INTERP_X86_PATHS: [&[u8]; 3] = [
    b"./dist/ld-macos-cole-x86.dylib\0",
    b"./ld-macos-cole-x86.dylib\0",
    b"/usr/local/lib/coletitas/ld-macos-cole-x86.dylib\0",
];

#[cfg(target_env = "musl")]
const FALLBACK_SYS_LD_X64_PATHS: [&[u8]; 4] = [
    b"/lib/ld-musl-x86_64.so.1\0",
    b"/lib64/ld-musl-x86_64.so.1\0",
    b"/lib64/ld-linux-x86-64.so.2\0",
    b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2\0",
];

#[cfg(not(target_env = "musl"))]
const FALLBACK_SYS_LD_X64_PATHS: [&[u8]; 4] = [
    b"/lib64/ld-linux-x86-64.so.2\0",
    b"/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2\0",
    b"/usr/lib64/ld-linux-x86-64.so.2\0",
    b"/lib/ld-musl-x86_64.so.1\0",
];

#[cfg(target_env = "musl")]
const FALLBACK_SYS_LD_X86_PATHS: [&[u8]; 4] = [
    b"/lib/ld-musl-i386.so.1\0",
    b"/lib/ld-linux.so.2\0",
    b"/usr/lib32/ld-linux.so.2\0",
    b"/lib32/ld-linux.so.2\0",
];

#[cfg(not(target_env = "musl"))]
const FALLBACK_SYS_LD_X86_PATHS: [&[u8]; 4] = [
    b"/lib/ld-linux.so.2\0",
    b"/usr/lib32/ld-linux.so.2\0",
    b"/lib32/ld-linux.so.2\0",
    b"/lib/ld-musl-i386.so.1\0",
];

#[cfg(target_env = "musl")]
const FALLBACK_HOSTC_PATHS: [&[u8]; 3] = [
    b"./dist/libcole-hostc-musl.so\0",
    b"./libcole-hostc-musl.so\0",
    b"/usr/lib/coletitas/libcole-hostc-musl.so\0",
];

#[cfg(not(target_env = "musl"))]
const FALLBACK_HOSTC_PATHS: [&[u8]; 3] = [
    b"./dist/libcole-hostc-glibc.so\0",
    b"./libcole-hostc-glibc.so\0",
    b"/usr/lib/coletitas/libcole-hostc-glibc.so\0",
];

#[cfg(not(target_env = "musl"))]
const FALLBACK_HOSTC_X86_PATHS: [&[u8]; 3] = [
    b"./x86/libcole-hostc-glibc.so\0",
    b"./dist/x86/libcole-hostc-glibc.so\0",
    b"/usr/lib32/coletitas/libcole-hostc-glibc.so\0",
];

#[inline]
fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r'
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if is_space(first) { s = &s[1..]; } else { break; }
    }
    while let Some(&last) = s.last() {
        if is_space(last) { s = &s[..s.len() - 1]; } else { break; }
    }
    s
}

fn copy_cstr(dst: &mut [u8; 256], src: &[u8]) {
    let n = src.len().min(254);
    for i in 0..n { dst[i] = src[i]; }
    dst[n] = 0;
}

unsafe fn load_optional_conf(
    is_x64: bool,
    interp_out: &mut [u8; 256],
    sys_ld_out: &mut [u8; 256],
) {
    interp_out[0] = 0;
    sys_ld_out[0] = 0;
    for &cpath in &CONFIG_SEARCH_PATHS {
        let fd = unsafe { sys_openat(AT_FDCWD, cpath.as_ptr(), O_RDONLY, 0) };
        if fd >= 0 {
            let mut buf = [0u8; 1024];
            let n = unsafe { sys_read(fd, buf.as_mut_ptr(), buf.len()) };
            let _ = unsafe { sys_close(fd) };
            if n > 0 {
                let slice = &buf[..n as usize];
                for line in slice.split(|&b| b == b'\n') {
                    let trimmed = trim_ascii(line);
                    if trimmed.is_empty() || trimmed[0] == b'#' { continue; }
                    if let Some(eq_pos) = trimmed.iter().position(|&b| b == b'=') {
                        let key = trim_ascii(&trimmed[..eq_pos]);
                        let val = trim_ascii(&trimmed[eq_pos + 1..]);
                        if val.is_empty() { continue; }
                        if is_x64 && key == b"interpreter_x64" {
                            copy_cstr(interp_out, val);
                        } else if !is_x64 && key == b"interpreter_x86" {
                            copy_cstr(interp_out, val);
                        } else if is_x64 && key == b"sys_ld_x64" {
                            copy_cstr(sys_ld_out, val);
                        } else if !is_x64 && key == b"sys_ld_x86" {
                            copy_cstr(sys_ld_out, val);
                        }
                    }
                }
                return;
            }
        }
    }
}

unsafe fn file_exists(path: *const u8) -> bool {
    if path.is_null() || unsafe { *path } == 0 { return false; }
    let fd = unsafe { sys_openat(AT_FDCWD, path, O_RDONLY, 0) };
    if fd >= 0 {
        let _ = unsafe { sys_close(fd) };
        true
    } else {
        false
    }
}

unsafe fn cstr_as_str<'a>(p: *const u8) -> &'a str {
    unsafe {
        let mut len = 0usize;
        while len < 255 && *p.add(len) != 0 { len += 1; }
        core::str::from_utf8(core::slice::from_raw_parts(p, len)).unwrap_or("?")
    }
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    core::arch::naked_asm!(
        "mov rdi, rsp",
        "and rsp, -16",
        "call {entry}",
        "ud2",
        entry = sym coletitas_main,
    );
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn coletitas_main(initial_rsp: *const usize) -> ! {
    unsafe {
        let argc = *initial_rsp;
        let argv = initial_rsp.add(1) as *const *const u8;
        let envp = initial_rsp.add(1 + argc + 1) as *const *const u8;

        if argc < 2 {
            cole_log("[coletitas] ", "Uso: coletitas <ejecutable.exe> [argumentos...]");
            sys_exit_group(1);
        }

        let exe_path = *argv.add(1);
        let fd = sys_openat(AT_FDCWD, exe_path, O_RDONLY, 0);
        if fd < 0 {
            cole_log("[coletitas] ", "ERROR: No se pudo abrir el ejecutable PE");
            sys_exit_group(2);
        }

        let mut hdr = [0u8; 4096];
        let r = sys_read(fd, hdr.as_mut_ptr(), hdr.len());
        let _ = sys_close(fd);
        if r < 0x40 || hdr[0] != b'M' || hdr[1] != b'Z' {
            cole_log("[coletitas] ", "ERROR: El archivo no tiene firma MZ (PE invalido)");
            sys_exit_group(3);
        }
        let e_lfanew = u32::from_le_bytes([hdr[0x3C], hdr[0x3D], hdr[0x3E], hdr[0x3F]]) as usize;
        let mut is_x64 = true;
        if e_lfanew + 6 <= (r as usize)
            && hdr[e_lfanew] == b'P'
            && hdr[e_lfanew + 1] == b'E'
            && hdr[e_lfanew + 2] == 0
            && hdr[e_lfanew + 3] == 0
        {
            let machine = u16::from_le_bytes([hdr[e_lfanew + 4], hdr[e_lfanew + 5]]);
            if machine == 0x014C {
                is_x64 = false;
            }
        }

        let mut conf_interp = [0u8; 256];
        let mut conf_sys_ld = [0u8; 256];
        load_optional_conf(is_x64, &mut conf_interp, &mut conf_sys_ld);

        let fallback_interps = if is_x64 { &FALLBACK_INTERP_X64_PATHS } else { &FALLBACK_INTERP_X86_PATHS };
        let fallback_sys_lds = if is_x64 { &FALLBACK_SYS_LD_X64_PATHS } else { &FALLBACK_SYS_LD_X86_PATHS };

        let mut exe_dir = [0u8; 384];
        let exe_dir_len = get_self_exe_dir(&mut exe_dir);

        let mut chosen_interp_buf = [0u8; 512];
        let mut chosen_interp: *const u8 = core::ptr::null();
        if file_exists(conf_interp.as_ptr()) {
            chosen_interp = conf_interp.as_ptr();
        } else {
            let rel_interps: [&[u8]; 3] = if is_x64 {
                [b"ld-linux-cole-x64.so\0", b"dist/ld-linux-cole-x64.so\0", b"../lib/coletitas/ld-linux-cole-x64.so\0"]
            } else {
                [b"x86/ld-linux-cole-x86.so\0", b"dist/x86/ld-linux-cole-x86.so\0", b"../lib32/coletitas/ld-linux-cole-x86.so\0"]
            };
            if find_near_exe_or_fallback(&exe_dir, exe_dir_len, &rel_interps, fallback_interps, &mut chosen_interp_buf) {
                chosen_interp = chosen_interp_buf.as_ptr();
            }
        }
        if chosen_interp.is_null() {
            cole_log("[coletitas] ", if is_x64 {
                "ERROR: No se encontro ld-linux-cole-x64.so"
            } else {
                "ERROR: No se encontro ld-linux-cole-x86.so"
            });
            sys_exit_group(4);
        }

        let mut chosen_sys_ld: *const u8 = core::ptr::null();
        if file_exists(conf_sys_ld.as_ptr()) {
            chosen_sys_ld = conf_sys_ld.as_ptr();
        } else {
            for &p in fallback_sys_lds {
                if file_exists(p.as_ptr()) {
                    chosen_sys_ld = p.as_ptr();
                    break;
                }
            }
        }

        // Localizar libcole-hostc-{glibc,musl}.so alrededor de `coletitas` (/proc/self/exe).
        // IMPORTANTE: glibc ld.so separa `LD_PRELOAD` por espacios Y ':', pero `LD_LIBRARY_PATH`
        // solo separa por ':' (soporta espacios en rutas!). Por eso ponemos el directorio en
        // `LD_LIBRARY_PATH` y únicamente el nombre base (`libcole-hostc-*.so`) en `LD_PRELOAD`.
        let mut chosen_hostc_buf = [0u8; 512];
        #[cfg(target_env = "musl")]
        let rel_hostc: [&[u8]; 3] = [
            b"libcole-hostc-musl.so\0",
            b"dist/libcole-hostc-musl.so\0",
            b"../lib/coletitas/libcole-hostc-musl.so\0",
        ];
        #[cfg(not(target_env = "musl"))]
        let rel_hostc: [&[u8]; 3] = if is_x64 {
            [
                b"libcole-hostc-glibc.so\0",
                b"dist/libcole-hostc-glibc.so\0",
                b"../lib/coletitas/libcole-hostc-glibc.so\0",
            ]
        } else {
            [
                b"x86/libcole-hostc-glibc.so\0",
                b"dist/x86/libcole-hostc-glibc.so\0",
                b"../lib32/coletitas/libcole-hostc-glibc.so\0",
            ]
        };
        #[cfg(not(target_env = "musl"))]
        let fallback_hostc = if is_x64 { &FALLBACK_HOSTC_PATHS } else { &FALLBACK_HOSTC_X86_PATHS };
        #[cfg(target_env = "musl")]
        let fallback_hostc = &FALLBACK_HOSTC_PATHS;
        let has_hostc = find_near_exe_or_fallback(
            &exe_dir,
            exe_dir_len,
            &rel_hostc,
            fallback_hostc,
            &mut chosen_hostc_buf,
        );

        let mut preload_buf = [0u8; 512];
        let mut libpath_buf = [0u8; 1024];
        let mut new_envp: [*const u8; 256] = [core::ptr::null(); 256];
        let mut final_envp = envp;
        if has_hostc {
            cole_log("[coletitas] HostC: ", cstr_as_str(chosen_hostc_buf.as_ptr()));
            let mut hlen = 0usize;
            while hlen < chosen_hostc_buf.len() && chosen_hostc_buf[hlen] != 0 { hlen += 1; }
            let mut slash_pos = 0usize;
            let mut has_slash = false;
            for i in 0..hlen {
                if chosen_hostc_buf[i] == b'/' {
                    slash_pos = i;
                    has_slash = true;
                }
            }
            let base_slice = if has_slash { &chosen_hostc_buf[slash_pos + 1..hlen] } else { &chosen_hostc_buf[..hlen] };
            let dir_slice = if has_slash { &chosen_hostc_buf[..slash_pos] } else { b"." };

            let pfx_pre = b"LD_PRELOAD=";
            let mut ppos = 0usize;
            for &b in pfx_pre { preload_buf[ppos] = b; ppos += 1; }
            for &b in base_slice {
                if ppos + 2 < preload_buf.len() { preload_buf[ppos] = b; ppos += 1; }
            }

            let pfx_lib = b"LD_LIBRARY_PATH=";
            let mut lpos = 0usize;
            for &b in pfx_lib { libpath_buf[lpos] = b; lpos += 1; }
            for &b in dir_slice {
                if lpos + 2 < libpath_buf.len() { libpath_buf[lpos] = b; lpos += 1; }
            }

            let mut ei = 0usize;
            let mut out_ei = 0usize;
            if !envp.is_null() {
                while ei < 253 {
                    let e = *envp.add(ei);
                    if e.is_null() { break; }
                    let mut is_preload = true;
                    for j in 0..pfx_pre.len() {
                        if *e.add(j) != pfx_pre[j] { is_preload = false; break; }
                    }
                    let mut is_libpath = !is_preload;
                    if is_libpath {
                        for j in 0..pfx_lib.len() {
                            if *e.add(j) != pfx_lib[j] { is_libpath = false; break; }
                        }
                    }
                    if is_preload {
                        let mut k = pfx_pre.len();
                        if *e.add(k) != 0 && ppos + 2 < preload_buf.len() {
                            preload_buf[ppos] = b':';
                            ppos += 1;
                            while ppos + 1 < preload_buf.len() && *e.add(k) != 0 {
                                preload_buf[ppos] = *e.add(k);
                                ppos += 1;
                                k += 1;
                            }
                        }
                    } else if is_libpath {
                        let mut k = pfx_lib.len();
                        if *e.add(k) != 0 && lpos + 2 < libpath_buf.len() {
                            libpath_buf[lpos] = b':';
                            lpos += 1;
                            while lpos + 1 < libpath_buf.len() && *e.add(k) != 0 {
                                libpath_buf[lpos] = *e.add(k);
                                lpos += 1;
                                k += 1;
                            }
                        }
                    } else if out_ei < 253 {
                        new_envp[out_ei] = e;
                        out_ei += 1;
                    }
                    ei += 1;
                }
            }
            preload_buf[ppos] = 0;
            libpath_buf[lpos] = 0;
            new_envp[out_ei] = preload_buf.as_ptr();
            new_envp[out_ei + 1] = libpath_buf.as_ptr();
            new_envp[out_ei + 2] = core::ptr::null();
            final_envp = new_envp.as_ptr();
        }

        cole_log("[coletitas] Interprete: ", cstr_as_str(chosen_interp));

        let mut new_argv: [*const u8; 64] = [core::ptr::null(); 64];
        let max_copy = argc.saturating_sub(1).min(60);

        if !chosen_sys_ld.is_null() {
            new_argv[0] = chosen_sys_ld;
            new_argv[1] = chosen_interp;
            for i in 0..max_copy { new_argv[2 + i] = *argv.add(1 + i); }
            new_argv[2 + max_copy] = core::ptr::null();
            let _ = sys_execve(chosen_sys_ld, new_argv.as_ptr(), final_envp);
        }

        new_argv[0] = chosen_interp;
        for i in 0..max_copy { new_argv[1 + i] = *argv.add(1 + i); }
        new_argv[1 + max_copy] = core::ptr::null();
        let _ = sys_execve(chosen_interp, new_argv.as_ptr(), final_envp);

        cole_log("[coletitas] ", "ERROR: Fallo sys_execve hacia el interprete");
        sys_exit_group(127);
    }
}
