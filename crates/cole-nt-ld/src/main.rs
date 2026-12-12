mod lpc;
mod nt_env;
mod pe;
mod registry;
mod syscall;

use rustix::mm::{mmap_anonymous, MapFlags, ProtFlags};
use std::env;
use std::process::ExitCode;
use std::ptr;

const NTDLL_CANDIDATES: &[&str] = &[
    "/windows/Windows/System32/coletitas-ntdll.dll",
    "/windows/Windows/System32/nitori-7-ntdll.dll",
    "/windows/Windows/System32/ntdll.dll",
];

fn resolve_ntdll_path() -> &'static str {
    for p in NTDLL_CANDIDATES {
        if std::path::Path::new(p).exists() {
            return p;
        }
    }
    NTDLL_CANDIDATES[2]
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(pe_path) = args.next() else {
        eprintln!("Uso: cole-nt-ld <ruta-al-ejecutable.exe>");
        return ExitCode::FAILURE;
    };

    println!("[cole-nt-ld] Cargando PE64: {pe_path}");
    registry::init();

    let ntdll_path = resolve_ntdll_path();
    let ntdll = match pe::load_pe64(ntdll_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("[cole-nt-ld] Error cargando {ntdll_path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "[cole-nt-ld] {ntdll_path} mapeada en {:p} ({} exports)",
        ntdll.base,
        ntdll.exports.len()
    );

    let patched = match syscall::patch_ntdll_syscalls(&ntdll) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("[cole-nt-ld] Error parcheando stubs Nt*: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("[cole-nt-ld] Parcheados {patched} stubs de syscall Nt*/Zw*");

    let exe = match pe::load_pe64(&pe_path) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("[cole-nt-ld] Error cargando {pe_path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "[cole-nt-ld] Imagen mapeada en {:p} (entry RVA=0x{:x})",
        exe.base, exe.entry_rva
    );

    syscall::register_image_range(ntdll.base as usize, ntdll.size_of_image);
    syscall::register_image_range(exe.base as usize, exe.size_of_image);

    let (bound, dll_ranges) = match pe::bind_imports(&exe, &ntdll) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("[cole-nt-ld] Error resolviendo IAT: {e}");
            return ExitCode::FAILURE;
        }
    };
    for (dname, dbase, dsize, dentry) in dll_ranges {
        syscall::register_image_range(dbase, dsize);
        syscall::register_preloaded_dll(dname, dbase, dsize, dentry);
    }
    println!("[cole-nt-ld] IAT resuelta ({bound} imports en total)");

    syscall::install_segv_handler();
    syscall::init_inherited_sections();
    let default_nt_path = {
        let fname = std::path::Path::new(&pe_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("smss.exe");
        format!(r"\SystemRoot\System32\{fname}")
    };
    let image_nt_path = std::env::var("COLETITAS_IMAGE_NT_PATH").unwrap_or(default_nt_path);
    let cmdline = std::env::var("COLETITAS_CMDLINE").unwrap_or_else(|_| image_nt_path.clone());
    let sid_dbg = std::env::var("COLETITAS_SESSION_ID").unwrap_or_else(|_| "0".to_string());
    println!("[cole-nt-ld] ImageNtPath=\"{image_nt_path}\" CmdLine=\"{cmdline}\" SessionId={sid_dbg}");
    let env_nt = match nt_env::init_nt_environment(
        exe.base as usize,
        &image_nt_path,
        &cmdline,
    ) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("[cole-nt-ld] Error armando entorno NT: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!(
        "[cole-nt-ld] PEB={:p} TEB={:p} StackTop=0x{:x} (GS listo)",
        env_nt.peb, env_nt.teb, env_nt.stack_top
    );

    let ldr_init_addr = match ntdll.exports.get("LdrInitializeThunk") {
        Some(&addr) => addr,
        None => {
            eprintln!("[cole-nt-ld] Falta export LdrInitializeThunk en {ntdll_path}");
            return ExitCode::FAILURE;
        }
    };

    // Construir CONTEXT x64 (0x4D0 bytes) apuntando al entry point de smss.exe
    let ctx = unsafe {
        mmap_anonymous(
            ptr::null_mut(),
            0x1000,
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::PRIVATE,
        )
        .expect("mmap CONTEXT") as *mut u8
    };

    let entry_addr = exe.base as usize + exe.entry_rva as usize;
    syscall::register_entry_fallback(entry_addr, env_nt.stack_top - 40, env_nt.peb as usize);
    unsafe {
        ptr::write_unaligned(ctx.add(0x30) as *mut u32, 0x0010_001F); // ContextFlags = CONTEXT_ALL
        ptr::write_unaligned(ctx.add(0x38) as *mut u16, 0x33); // SegCs
        ptr::write_unaligned(ctx.add(0x42) as *mut u16, 0x2B); // SegSs
        ptr::write_unaligned(ctx.add(0x44) as *mut u32, 0x202); // EFlags
        ptr::write_unaligned(ctx.add(0x80) as *mut u64, env_nt.peb as u64); // Rcx = PEB
        ptr::write_unaligned(ctx.add(0x98) as *mut u64, (env_nt.stack_top - 40) as u64); // Rsp
        ptr::write_unaligned(ctx.add(0xF8) as *mut u64, entry_addr as u64); // Rip = smss.exe entry
    }

    if let Some(&iswspace_addr) = ntdll.exports.get("iswspace") {
        let iswspace: extern "win64" fn(u16) -> i32 = unsafe { core::mem::transmute(iswspace_addr) };
        let r_sp = iswspace(b' ' as u16);
        let r_bs = iswspace(b'\\' as u16);
        println!("[cole-nt-ld][DBG] iswspace@0x{iswspace_addr:x}: iswspace(' ')={r_sp}, iswspace('\\')={r_bs}");
    }
    println!(
        "[cole-nt-ld] Arrancando vía LdrInitializeThunk(0x{ldr_init_addr:x}) -> smss.exe(0x{entry_addr:x})...\n"
    );

    // Invocar LdrInitializeThunk(ctx, ntdll_base) sobre el stack Win64
    unsafe {
        core::arch::asm!(
            "mov rsp, r10",
            "sub rsp, 32",
            "call rax",
            in("r10") env_nt.stack_top,
            in("rcx") ctx as usize,
            in("rdx") ntdll.base as usize,
            in("rax") ldr_init_addr,
            options(noreturn)
        );
    }
}
