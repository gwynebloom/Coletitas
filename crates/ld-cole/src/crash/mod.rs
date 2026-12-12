#[cfg(target_arch = "x86_64")]
mod imp {
//! Uso: `crash::install()` una sola vez, antes de `ColeLdrInitialize`.
//!
//! defecto (SA_RESETHAND), asi que el `core` se sigue generando igual que antes.
//! MSVC no usa frame pointers). Despues deja que la señal se re-dispare con la accion por
//! de la pila que caen dentro de un PE cargado a `Modulo+RVA` (pseudo-backtrace: el codigo
//! Imprime por stderr: señal, direccion que falla, registros, y traduce RIP y los valores
//!
//! Reporte de caidas (SIGSEGV/SIGBUS/SIGILL/SIGFPE) para `ld-gnu-coledll.so`.

use core::sync::atomic::{AtomicU32, Ordering};

use cole_sys::posix::exit as libc_exit;
use cole_sys::posix::{open, read, write, close, sigaction, sigaltstack};
use cole_sys::log::{cole_log_hex, cole_write_stderr};
use crate::types::{current_peb, is_valid_user_ptr, ColeLdrData, ColeLdrEntry, ColeListEntry};

/// Layout exacto del kernel Linux x86_64 para `SYS_rt_sigaction` (sigsetsize = 8).
#[repr(C)]
struct KSigAction {
    handler: usize,
    flags: usize,
    restorer: usize,
    mask: u64,
}

#[unsafe(naked)]
unsafe extern "C" fn rt_sigreturn_trampoline() {
    core::arch::naked_asm!(
        "mov eax, 15",
        "syscall",
    );
}

#[repr(C)]
struct StackT {
    ss_sp: *mut u8,
    ss_flags: i32,
    ss_size: usize,
}



const SA_SIGINFO: usize = 0x4;
const SA_RESTORER: usize = 0x0400_0000;
const SA_ONSTACK: usize = 0x0800_0000;
const SA_NODEFER: usize = 0x4000_0000;
const SA_RESETHAND: usize = 0x8000_0000;

const ALT_STACK_SIZE: usize = 128 * 1024;
static mut ALT_STACK: [u8; ALT_STACK_SIZE] = [0u8; ALT_STACK_SIZE];
static IN_HANDLER: AtomicU32 = AtomicU32::new(0);

// Indices en `gregs` de x86_64 (ucontext_t.uc_mcontext.gregs, offset 40 en ucontext_t)
const REG_R8: usize = 0;
const REG_RDI: usize = 8;
const REG_RSI: usize = 9;
const REG_RBP: usize = 10;
const REG_RBX: usize = 11;
const REG_RDX: usize = 12;
const REG_RAX: usize = 13;
const REG_RCX: usize = 14;
const REG_RSP: usize = 15;
const REG_RIP: usize = 16;
const REG_ERR: usize = 19;
const REG_TRAPNO: usize = 20;
const UCONTEXT_GREGS_OFFSET: usize = 40;

/// Diagnostico de pila: TEB.StackBase/StackLimit del hilo caido y lineas de /proc/self/maps
/// cercanas a `fault`, `rsp` y `StackBase`. Solo syscalls/libc crudos (corre en signal handler).
mod stackdbg {
    use cole_sys::log::{cole_log_hex, cole_write_stderr};
    use cole_sys::posix::{open, read, write, close};

    

    const MAPS_LEN: usize = 128 * 1024;
    static mut MAPS: [u8; MAPS_LEN] = [0; MAPS_LEN];

    fn parse_hex(s: &[u8]) -> (usize, usize) {
        let mut v = 0usize;
        let mut n = 0usize;
        for &c in s {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => break,
            };
            v = (v << 4) | d as usize;
            n += 1;
        }
        (v, n)
    }

    pub unsafe fn dump(fault: usize, rsp: usize, rip: usize) {
        let sb: usize;
        let sl: usize;
        unsafe {
            core::arch::asm!(
                "mov {0}, gs:[0x08]",
                "mov {1}, gs:[0x10]",
                out(reg) sb,
                out(reg) sl,
                options(nostack, readonly, preserves_flags)
            );
        }
        cole_log_hex("[crash] ", "TEB.StackBase  = ", sb as u64);
        cole_log_hex("[crash] ", "TEB.StackLimit = ", sl as u64);
        cole_log_hex("[crash] ", "fault - rsp    = ", fault.wrapping_sub(rsp) as u64);
        cole_log_hex("[crash] ", "StackBase - fault = ", sb.wrapping_sub(fault) as u64);

        let fd = unsafe { open(c"/proc/self/maps".as_ptr() as *const u8, 0, 0) };
        if fd < 0 {
            return;
        }
        let buf = (&raw mut MAPS) as *mut u8;
        let mut len = 0usize;
        while len < MAPS_LEN {
            let r = unsafe { read(fd, buf.add(len), MAPS_LEN - len) };
            if r <= 0 {
                break;
            }
            len += r as usize;
        }
        unsafe { close(fd) };

        let data = unsafe { core::slice::from_raw_parts(buf as *const u8, len) };
        cole_write_stderr("[crash] maps cerca de fault/rsp/StackBase/RIP:\n");
        for line in data.split(|&b| b == b'\n') {
            let (start, n1) = parse_hex(line);
            if n1 == 0 || line.get(n1) != Some(&b'-') {
                continue;
            }
            let (end, _) = parse_hex(&line[n1 + 1..]);
            if start <= rip && rip < end {
                cole_write_stderr("  >>> [RIP pertenece a]: ");
                unsafe {
                    write(2, line.as_ptr(), line.len());
                    write(2, b"\n".as_ptr(), 1);
                }
            }
            let near = |a: usize| start <= a.saturating_add(0x10000) && end >= a.saturating_sub(0x10000);
            if (fault != 0 && near(fault)) || near(rsp) || near(sb) || near(rip) {
                unsafe {
                    write(2, b"    ".as_ptr(), 4);
                    write(2, line.as_ptr(), line.len());
                    write(2, b"\n".as_ptr(), 1);
                }
            }
        }
    }

    pub unsafe fn find_map_line(addr: usize) {
        let buf = (&raw const MAPS) as *const u8;
        let data = unsafe { core::slice::from_raw_parts(buf, MAPS_LEN) };
        for line in data.split(|&b| b == b'\n') {
            let (start, n1) = parse_hex(line);
            if n1 == 0 || line.get(n1) != Some(&b'-') {
                continue;
            }
            let (end, _) = parse_hex(&line[n1 + 1..]);
            if start <= addr && addr < end {
                unsafe {
                    write(2, b" (ELF: ".as_ptr(), 7);
                    write(2, line.as_ptr(), line.len());
                    write(2, b")".as_ptr(), 1);
                }
                return;
            }
        }
    }
}

pub fn install() {
    unsafe {
        let st = StackT {
            ss_sp: core::ptr::addr_of_mut!(ALT_STACK) as *mut u8,
            ss_flags: 0,
            ss_size: ALT_STACK_SIZE,
        };
        let _ = sigaltstack((&st as *const StackT) as *const core::ffi::c_void, core::ptr::null_mut());

        for &sig in &[11i32, 7, 4, 8] {
            let sa = KSigAction {
                handler: crash_handler as *const () as usize,
                flags: SA_SIGINFO | SA_ONSTACK | SA_NODEFER | SA_RESETHAND | SA_RESTORER,
                restorer: rt_sigreturn_trampoline as *const () as usize,
                mask: 0,
            };
            let _ = sigaction(sig, (&sa as *const KSigAction) as *const core::ffi::c_void, core::ptr::null_mut());
        }
    }
}

/// Busca el modulo PE (de la lista `InLoadOrderModuleList` del PEB) que contiene `addr`
/// e imprime `  <label> = Modulo+0xRVA`. Devuelve `true` si lo encontro.
pub unsafe fn print_module_for(label: &str, addr: usize) -> bool {
    let peb = current_peb();
    if !is_valid_user_ptr(peb as usize) {
        return false;
    }
    let ldr = *(peb.add(0x18) as *const *mut ColeLdrData);
    if !is_valid_user_ptr(ldr as usize) {
        return false;
    }
    let head = &mut (*ldr).InLoadOrderModuleList as *mut ColeListEntry;
    let mut cur = (*head).Flink;
    let mut guard = 0;
    while !cur.is_null() && cur != head && guard < 128 {
        guard += 1;
        if !is_valid_user_ptr(cur as usize) {
            break;
        }
        // InLoadOrderLinks esta en offset 0 de ColeLdrEntry
        let e = cur as *mut ColeLdrEntry;
        let base = (*e).DllBase as usize;
        let size = (*e).SizeOfImage as usize;
        if base != 0 && size != 0 && addr >= base && addr < base + size {
            cole_write_stderr("  ");
            cole_write_stderr(label);
            cole_write_stderr(" = ");
            let name = &(*e).BaseDllName;
            let buf = name.Buffer;
            if !buf.is_null() && is_valid_user_ptr(buf as usize) {
                let n = (name.Length as usize / 2).min(64);
                let mut tmp = [0u8; 64];
                for i in 0..n {
                    let c = *buf.add(i);
                    tmp[i] = if c < 0x80 && c != 0 { c as u8 } else { b'?' };
                }
                if let Ok(s) = core::str::from_utf8(&tmp[..n]) {
                    cole_write_stderr(s);
                }
            } else {
                cole_write_stderr("<sin nombre>");
            }
            cole_write_stderr(" (base ");
            cole_log_hex("", "", base as u64);
            cole_write_stderr("  +RVA ");
            cole_log_hex("", "", (addr - base) as u64);
            return true;
        }
        cur = (*cur).Flink;
    }
    false
}

extern "C" fn crash_handler(sig: i32, info: *const u8, uctx: *const u8) {
    unsafe {
        if IN_HANDLER.swap(1, Ordering::AcqRel) != 0 {
            libc_exit(139);
        }
        let name = match sig {
            11 => "SIGSEGV",
            7 => "SIGBUS",
            4 => "SIGILL",
            8 => "SIGFPE",
            _ => "SIG?",
        };
        cole_write_stderr("\n========== [coletitas] CAIDA: ");
        cole_write_stderr(name);
        cole_write_stderr(" ==========\n");

        let fault_addr = if info.is_null() { 0 } else { *(info.add(16) as *const u64) };
        cole_log_hex("[crash] ", "fault_addr = ", fault_addr);

        if uctx.is_null() {
            return;
        }
        let g = uctx.add(UCONTEXT_GREGS_OFFSET) as *const u64;
        let rip = *g.add(REG_RIP) as usize;
        let rsp = *g.add(REG_RSP) as usize;

        cole_log_hex("[crash] ", "RIP = ", rip as u64);
        let in_pe = print_module_for("RIP", rip);
        if in_pe {
            cole_write_stderr("\n");
        }
        cole_log_hex("[crash] ", "RSP = ", rsp as u64);
        cole_log_hex("[crash] ", "RBP = ", *g.add(REG_RBP));
        cole_log_hex("[crash] ", "RAX = ", *g.add(REG_RAX));
        cole_log_hex("[crash] ", "RBX = ", *g.add(REG_RBX));
        cole_log_hex("[crash] ", "RCX = ", *g.add(REG_RCX));
        cole_log_hex("[crash] ", "RDX = ", *g.add(REG_RDX));
        cole_log_hex("[crash] ", "RSI = ", *g.add(REG_RSI));
        cole_log_hex("[crash] ", "RDI = ", *g.add(REG_RDI));
        cole_log_hex("[crash] ", "R8  = ", *g.add(REG_R8));
        cole_log_hex("[crash] ", "R9  = ", *g.add(REG_R8 + 1));
        cole_log_hex("[crash] ", "R10 = ", *g.add(REG_R8 + 2));
        cole_log_hex("[crash] ", "R11 = ", *g.add(REG_R8 + 3));
        cole_log_hex("[crash] ", "R12 = ", *g.add(REG_R8 + 4));
        cole_log_hex("[crash] ", "R13 = ", *g.add(REG_R8 + 5));
        cole_log_hex("[crash] ", "R14 = ", *g.add(REG_R8 + 6));
        cole_log_hex("[crash] ", "R15 = ", *g.add(REG_R8 + 7));
        let trapno = *g.add(REG_TRAPNO);
        cole_log_hex("[crash] ", "ERR = ", *g.add(REG_ERR));
        cole_log_hex("[crash] ", "TRAPNO = ", trapno);
        if trapno == 13 {
            cole_write_stderr("[crash] DIAGNOSTICO: TRAPNO=13 es #GP (General Protection Fault).\n");
            cole_write_stderr("        En x86-64 ocurre por desalineacion de pila RSP en instrucciones SSE/AVX (movaps/movdqa).\n");
        }
        if (rsp & 0xF) != 0 && (rsp & 0xF) != 8 {
            cole_log_hex("[crash] ALERTA: RSP desalineado mod 16 = ", "", (rsp & 0xF) as u64);
        }
        stackdbg::dump(fault_addr as usize, rsp, rip);

        // Volcado crudo de las primeras 32 qwords de la pila:
        if is_valid_user_ptr(rsp) && (rsp & 7) == 0 {
            cole_write_stderr("[crash] volcado crudo de pila (primeras 32 qwords):\n");
            let sp = rsp as *const usize;
            for i in 0..32 {
                let v = core::ptr::read_volatile(sp.add(i));
                cole_write_stderr("  [rsp+");
                cole_log_hex("", "", (i * 8) as u64);
                cole_write_stderr("] = ");
                cole_log_hex("", "", v as u64);
                let pe_match = print_module_for("    ret-PE", v);
                if !pe_match && is_valid_user_ptr(v) {
                    stackdbg::find_map_line(v);
                }
                cole_write_stderr("\n");
            }

            cole_write_stderr("[crash] pila -> candidatos a direccion de retorno PE:\n");
            let mut shown = 0;
            for i in 0..512 {
                let v = core::ptr::read_volatile(sp.add(i));
                if is_valid_user_ptr(v) && print_module_for("ret", v) {
                    cole_write_stderr("      en [rsp+");
                    cole_log_hex("", "", (i * 8) as u64);
                    shown += 1;
                    if shown >= 24 {
                        break;
                    }
                }
            }
        }

        // Bytes en RIP
        if rip != 0 && is_valid_user_ptr(rip) {
            cole_write_stderr("[crash] bytes en RIP:\n  bytes: ");
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            let p = rip as *const u8;
            for i in 0..16 {
                let b = core::ptr::read_volatile(p.add(i));
                let s = [HEX[(b >> 4) as usize], HEX[(b & 15) as usize], b' '];
                if let Ok(t) = core::str::from_utf8(&s) {
                    cole_write_stderr(t);
                }
            }
            cole_write_stderr("\n");
            // Volcado ampliado: RIP-0x20 .. RIP+0x40
            let start = rip.saturating_sub(32) as *const u8;
            for row in 0..4usize {
                cole_write_stderr("  dump: ");
                for i in 0..16usize {
                    let b = core::ptr::read_volatile(start.add(row * 16 + i));
                    let s = [HEX[(b >> 4) as usize], HEX[(b & 15) as usize], b' '];
                    if let Ok(t) = core::str::from_utf8(&s) {
                        cole_write_stderr(t);
                    }
                }
                cole_write_stderr("\n");
            }
        }
        cole_write_stderr("========== fin del reporte (se genera core igual) ==========\n");
    }
    // Al volver, SA_RESETHAND ya restauro SIG_DFL: la instruccion re-falla y se genera el core.
}

/// Traza de salida: quien llamo a exit/ExitProcess/TerminateProcess/abort.
/// Imprime el estado y las direcciones de retorno (Modulo+RVA) que hay en la pila.
pub unsafe fn report_exit(kind: &str, status: i64) {
    cole_write_stderr("\n[exit-trace] ");
    cole_write_stderr(kind);
    cole_log_hex(" status=", "", status as u64);
    let sp: usize;
    core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
    if !is_valid_user_ptr(sp) || (sp & 7) != 0 {
        return;
    }
    let p = sp as *const usize;
    let mut shown = 0;
    for i in 0..256 {
        let v = core::ptr::read_volatile(p.add(i));
        if is_valid_user_ptr(v) && print_module_for("ret", v) {
            shown += 1;
            if shown >= 16 {
                break;
            }
        }
    }
    cole_write_stderr("[exit-trace] fin\n");
}

}
#[cfg(target_arch = "x86_64")]
pub use imp::*;

#[cfg(target_arch = "x86")]
mod imp32 {
    use core::sync::atomic::{AtomicU32, Ordering};
    use cole_sys::log::{cole_log_hex, cole_write_stderr};
    use cole_sys::posix::{sigaction, sigaltstack};
    use crate::types::{current_peb, is_valid_user_ptr, ColeLdrData, ColeLdrEntry, ColeListEntry};

    #[repr(C)]
    struct KSigAction32 {
        handler: usize,
        flags: usize,
        restorer: usize,
        mask: u64,
    }

    #[repr(C)]
    struct StackT32 {
        ss_sp: *mut u8,
        ss_flags: i32,
        ss_size: usize,
    }

    const SA_SIGINFO: usize = 0x4;
    const SA_ONSTACK: usize = 0x0800_0000;
    const SA_NODEFER: usize = 0x4000_0000;
    const SA_RESETHAND: usize = 0x8000_0000;

    static mut ALT_STACK32: [u8; 64 * 1024] = [0u8; 64 * 1024];
    static IN_HANDLER32: AtomicU32 = AtomicU32::new(0);

    unsafe fn dump_mod_for_addr(addr: usize) {
        let peb = current_peb();
        if !is_valid_user_ptr(peb as usize) { return; }
        let ldr = *(peb.add(0x0C) as *const *mut ColeLdrData);
        if !is_valid_user_ptr(ldr as usize) { return; }
        let head = &(*ldr).InLoadOrderModuleList as *const ColeListEntry as usize;
        let mut cur = (*ldr).InLoadOrderModuleList.Flink as usize;
        let mut guard = 0usize;
        while cur != 0 && cur != head && guard < 128 && is_valid_user_ptr(cur) {
            guard += 1;
            let entry = cur as *const ColeLdrEntry;
            let base = (*entry).DllBase as usize;
            let sz = (*entry).SizeOfImage as usize;
            if base != 0 && sz != 0 && addr >= base && addr < base.wrapping_add(sz) {
                cole_log_hex("[crash] ", "PE base=", base as u64);
                cole_log_hex("[crash] ", "PE RVA =", (addr - base) as u64);
                return;
            }
            cur = (*(cur as *const ColeListEntry)).Flink as usize;
        }
        // Si no es PE, buscar en /proc/self/maps (ELF .so nativo)
        let fd = cole_sys::posix::open(b"/proc/self/maps\0".as_ptr(), 0, 0);
        if fd >= 0 {
            let mut buf = [0u8; 4096];
            let mut line = [0u8; 256];
            let mut llen = 0usize;
            let mut done = false;
            while !done {
                let n = cole_sys::posix::read(fd, buf.as_mut_ptr(), buf.len());
                if n <= 0 { break; }
                for k in 0..(n as usize) {
                    let b = buf[k];
                    if b == b'\n' {
                        let mut dash = 0usize;
                        while dash < llen && line[dash] != b'-' { dash += 1; }
                        let mut sp = dash + 1;
                        while sp < llen && line[sp] != b' ' { sp += 1; }
                        if dash > 0 && sp > dash + 1 {
                            let phex = |sl: &[u8]| -> usize {
                                let mut v = 0usize;
                                for &c in sl {
                                    let d = match c {
                                        b'0'..=b'9' => (c - b'0') as usize,
                                        b'a'..=b'f' => (c - b'a' + 10) as usize,
                                        _ => return 0,
                                    };
                                    v = (v << 4) | d;
                                }
                                v
                            };
                            let s0 = phex(&line[..dash]);
                            let s1 = phex(&line[dash + 1..sp]);
                            if addr >= s0 && addr < s1 {
                                cole_write_stderr("[crash] VMA: ");
                                let _ = cole_sys::posix::write(2, line.as_ptr(), llen);
                                cole_write_stderr("\n");
                                done = true;
                                break;
                            }
                        }
                        llen = 0;
                    } else if llen < line.len() {
                        line[llen] = b;
                        llen += 1;
                    }
                }
            }
            let _ = cole_sys::posix::close(fd);
        }
    }

    unsafe extern "C" fn handler32(sig: i32, info: *const u8, uctx: *const u8) {
        if IN_HANDLER32.swap(1, Ordering::AcqRel) != 0 {
            return;
        }
        cole_write_stderr("\n[crash32] ==================== CAIDA 32-BIT ====================\n");
        cole_log_hex("[crash] ", "signal = ", sig as u64);
        if !info.is_null() {
            let fault = *(info.add(12) as *const usize);
            cole_log_hex("[crash] ", "fault  = ", fault as u64);
        }
        if !uctx.is_null() {
            let gregs = uctx.add(20) as *const usize;
            let eip = *gregs.add(14);
            let esp = *gregs.add(7);
            let ebp = *gregs.add(6);
            let eax = *gregs.add(11);
            let ebx = *gregs.add(8);
            let ecx = *gregs.add(10);
            let edx = *gregs.add(9);
            let esi = *gregs.add(5);
            let edi = *gregs.add(4);
            let err = *gregs.add(13);
            cole_log_hex("[crash] ", "EIP = ", eip as u64);
            dump_mod_for_addr(eip);
            cole_log_hex("[crash] ", "ESP = ", esp as u64);
            cole_log_hex("[crash] ", "EBP = ", ebp as u64);
            cole_log_hex("[crash] ", "EAX = ", eax as u64);
            cole_log_hex("[crash] ", "EBX = ", ebx as u64);
            cole_log_hex("[crash] ", "ECX = ", ecx as u64);
            cole_log_hex("[crash] ", "EDX = ", edx as u64);
            cole_log_hex("[crash] ", "ESI = ", esi as u64);
            cole_log_hex("[crash] ", "EDI = ", edi as u64);
            cole_log_hex("[crash] ", "ERR = ", err as u64);
            if is_valid_user_ptr(esp) {
                for i in 0..4usize {
                    let w = *(esp.wrapping_add(i * 4) as *const usize);
                    cole_log_hex("[crash] ", "STK = ", w as u64);
                    if i == 0 { dump_mod_for_addr(w); }
                }
            }
            let mut fp = ebp;
            for _ in 0..8usize {
                if !is_valid_user_ptr(fp) || !is_valid_user_ptr(fp.wrapping_add(4)) { break; }
                let next_fp = *(fp as *const usize);
                let ret = *(fp.wrapping_add(4) as *const usize);
                cole_log_hex("[crash] ", "BT  = ", ret as u64);
                if next_fp <= fp || next_fp.wrapping_sub(fp) > 0x40000 { break; }
                fp = next_fp;
            }
        }
        cole_write_stderr("[crash32] ====================================================\n");
    }

    pub unsafe fn install() {
        let ss = StackT32 {
            ss_sp: (&raw mut ALT_STACK32) as *mut u8,
            ss_flags: 0,
            ss_size: 64 * 1024,
        };
        let _ = sigaltstack(&ss as *const StackT32 as *const core::ffi::c_void, core::ptr::null_mut());
        let sa = KSigAction32 {
            handler: handler32 as *const () as usize,
            flags: SA_SIGINFO | SA_ONSTACK | SA_NODEFER | SA_RESETHAND,
            restorer: 0,
            mask: 0,
        };
        for &sig in &[11i32, 7i32, 4i32, 8i32, 5i32] {
            let _ = sigaction(sig, &sa as *const KSigAction32 as *const core::ffi::c_void, core::ptr::null_mut());
        }
    }
}

#[cfg(target_arch = "x86")]
pub use imp32::install;
