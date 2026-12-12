use crate::pe::MappedPe;
use crate::registry;
use rustix::mm::{mmap, mmap_anonymous, mprotect, munmap, MapFlags, MprotectFlags, ProtFlags};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

const STATUS_SUCCESS: i32 = 0x0000_0000;
const STATUS_PROCESS_CLONED: i32 = 0x0000_0129;
const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002_u32 as i32;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_NO_TOKEN: i32 = 0xC000_007C_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32 as i32;
const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001A_u32 as i32;

static SSN_NAMES: OnceLock<HashMap<u32, String>> = OnceLock::new();
static NTDLL_EXPORTS: OnceLock<Vec<(usize, String)>> = OnceLock::new();

fn resolve_ntdll_sym(addr: usize) -> Option<String> {
    let syms = NTDLL_EXPORTS.get()?;
    let pos = syms.partition_point(|&(a, _)| a <= addr);
    if pos == 0 {
        return None;
    }
    let (base, ref name) = syms[pos - 1];
    Some(format!("{name}+0x{:x}", addr - base))
}
static PERF_COUNTER: AtomicI64 = AtomicI64::new(100_000);
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(0x100);
static NEXT_VM_HINT: AtomicUsize = AtomicUsize::new(0x0000_0010_0000_0000);
static IMAGE_RANGES: OnceLock<Mutex<Vec<(usize, usize)>>> = OnceLock::new();
static OBJ_DIRS: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
static FILE_HANDLES: OnceLock<Mutex<HashMap<u64, PathBuf>>> = OnceLock::new();
static SECTIONS: OnceLock<Mutex<HashMap<u64, (u64, u32)>>> = OnceLock::new();
static WORKER_FACTORIES: OnceLock<Mutex<HashMap<u64, (usize, usize, bool)>>> = OnceLock::new();
static WORKER_SIGNALS: OnceLock<Mutex<HashMap<u64, Arc<(Mutex<usize>, Condvar)>>>> = OnceLock::new();
static KEYED_EVENTS: OnceLock<Mutex<HashMap<u64, Arc<(Mutex<bool>, Condvar)>>>> = OnceLock::new();
static CHILD_PIDS: OnceLock<Mutex<HashMap<u64, i32>>> = OnceLock::new();
static CHILD_SESSIONS: OnceLock<Mutex<HashMap<u64, u32>>> = OnceLock::new();
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(0);
static SPAWN_COUNT: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static THREAD_IMPERSONATION_TOKEN: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

fn child_pids() -> &'static Mutex<HashMap<u64, i32>> {
    CHILD_PIDS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn child_parent_pids() -> &'static Mutex<HashMap<u64, u64>> {
    static M: OnceLock<Mutex<HashMap<u64, u64>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

fn child_sessions() -> &'static Mutex<HashMap<u64, u32>> {
    CHILD_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

static SHARED_SECTIONS: OnceLock<Mutex<HashMap<u64, PathBuf>>> = OnceLock::new();
static SHARED_EVENTS: OnceLock<Mutex<HashMap<u64, PathBuf>>> = OnceLock::new();
static SUSPENDED_THREADS: OnceLock<Mutex<HashMap<u64, (usize, usize, usize, u64)>>> = OnceLock::new();
static SECTION_ORIG_BASES: OnceLock<Mutex<HashMap<u64, u64>>> = OnceLock::new();
static WIN32K_SSN_NAMES: OnceLock<Mutex<HashMap<u32, String>>> = OnceLock::new();

fn win32k_ssn_names() -> &'static Mutex<HashMap<u32, String>> {
    WIN32K_SSN_NAMES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn section_orig_bases() -> &'static Mutex<HashMap<u64, u64>> {
    SECTION_ORIG_BASES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn suspended_threads() -> &'static Mutex<HashMap<u64, (usize, usize, usize, u64)>> {
    SUSPENDED_THREADS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn thread_tebs() -> &'static Mutex<HashMap<u64, usize>> {
    static M: OnceLock<Mutex<HashMap<u64, usize>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

fn shared_sections() -> &'static Mutex<HashMap<u64, PathBuf>> {
    SHARED_SECTIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn shared_events() -> &'static Mutex<HashMap<u64, PathBuf>> {
    SHARED_EVENTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn event_sync() -> &'static Mutex<HashMap<u64, Arc<(Mutex<(bool, bool)>, Condvar)>>> {
    static M: OnceLock<Mutex<HashMap<u64, Arc<(Mutex<(bool, bool)>, Condvar)>>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

fn named_event_path(raw_name: &str) -> Option<PathBuf> {
    let trimmed = raw_name.trim().trim_start_matches('\\');
    if trimmed.is_empty() {
        return None;
    }
    // Strip leading directory prefixes like BaseNamedObjects or Sessions\0\BaseNamedObjects
    let leaf = trimmed.rsplit('\\').next().unwrap_or(trimmed);
    if leaf.is_empty() {
        return None;
    }
    let clean: String = leaf
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    Some(PathBuf::from(format!("/tmp/coletitas-ev-named-{clean}.bin")))
}

fn timer_deadlines() -> &'static Mutex<HashMap<u64, Option<std::time::Instant>>> {
    static M: OnceLock<Mutex<HashMap<u64, Option<std::time::Instant>>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

fn set_event_state(h: u64, signaled: bool) {
    if let Ok(map) = shared_events().lock() {
        if let Some(path) = map.get(&h) {
            let _ = std::fs::write(path, if signaled { [1u8] } else { [0u8] });
        }
    }
    let pair = event_sync().lock().ok().and_then(|m| m.get(&h).cloned());
    if let Some(p) = pair {
        let (lock, cv) = &*p;
        if let Ok(mut st) = lock.lock() {
            st.0 = signaled;
            if signaled {
                if st.1 {
                    cv.notify_one(); // SynchronizationEvent (auto-reset)
                } else {
                    cv.notify_all(); // NotificationEvent (manual-reset)
                }
            }
        }
    }
}

fn is_event_signaled(h: u64) -> Option<bool> {
    if let Some(p) = event_sync().lock().ok().and_then(|m| m.get(&h).cloned()) {
        if let Ok(st) = p.0.lock() {
            if st.0 {
                return Some(true);
            }
        }
    }
    let path = shared_events().lock().ok()?.get(&h).cloned()?;
    let bytes = std::fs::read(&path).ok()?;
    Some(bytes.first().copied().unwrap_or(0) != 0)
}

fn try_consume_event(h: u64) -> Option<bool> {
    if let Some(p) = event_sync().lock().ok().and_then(|m| m.get(&h).cloned()) {
        if let Ok(mut st) = p.0.lock() {
            if st.0 {
                if st.1 {
                    st.0 = false; // auto-reset
                    if let Ok(map) = shared_events().lock() {
                        if let Some(path) = map.get(&h) {
                            let _ = std::fs::write(path, [0u8]);
                        }
                    }
                }
                return Some(true);
            }
            // Also check cross-process file in case another process signaled it
            if let Some(path) = shared_events().lock().ok().and_then(|m| m.get(&h).cloned()) {
                if std::fs::read(&path).ok().and_then(|b| b.first().copied()).unwrap_or(0) != 0 {
                    if st.1 {
                        let _ = std::fs::write(&path, [0u8]);
                    } else {
                        st.0 = true;
                    }
                    return Some(true);
                }
            }
            return Some(false);
        }
    }
    let path = shared_events().lock().ok()?.get(&h).cloned()?;
    let bytes = std::fs::read(&path).ok()?;
    Some(bytes.first().copied().unwrap_or(0) != 0)
}

pub fn init_inherited_sections() {
    if let Ok(val) = std::env::var("COLETITAS_INHERIT_SECTIONS") {
        if let Ok(mut map) = shared_sections().lock() {
            for item in val.split(',') {
                if let Some((h_str, path)) = item.split_once(':') {
                    let clean = h_str.trim_start_matches("0x");
                    if let Ok(h) = u64::from_str_radix(clean, 16) {
                        map.insert(h, PathBuf::from(path));
                        println!("[cole-nt-ld] Sección heredada 0x{h:x} -> {path}");
                    }
                }
            }
        }
    }
    if let Ok(val) = std::env::var("COLETITAS_INHERIT_EVENTS") {
        if let Ok(mut map) = shared_events().lock() {
            for item in val.split(',') {
                if let Some((h_str, path)) = item.split_once(':') {
                    let clean = h_str.trim_start_matches("0x");
                    if let Ok(h) = u64::from_str_radix(clean, 16) {
                        map.insert(h, PathBuf::from(path));
                        println!("[cole-nt-ld] Evento heredado 0x{h:x} -> {path}");
                    }
                }
            }
        }
    }
}

fn worker_signal(h: u64) -> Arc<(Mutex<usize>, Condvar)> {
    let mut map = WORKER_SIGNALS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap();
    map.entry(h)
        .or_insert_with(|| Arc::new((Mutex::new(0), Condvar::new())))
        .clone()
}

fn wf_to_iocp() -> &'static Mutex<HashMap<u64, u64>> {
    static M: OnceLock<Mutex<HashMap<u64, u64>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

fn iocp_to_wf() -> &'static Mutex<HashMap<u64, u64>> {
    static M: OnceLock<Mutex<HashMap<u64, u64>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

fn iocp_queues() -> &'static Mutex<HashMap<u64, std::collections::VecDeque<(u64, u64)>>> {
    static M: OnceLock<Mutex<HashMap<u64, std::collections::VecDeque<(u64, u64)>>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn post_iocp_completion(iocp_h: u64, key: u64, apc: u64) {
    if let Ok(mut qs) = iocp_queues().lock() {
        qs.entry(iocp_h).or_default().push_back((key, apc));
    }
    let wf_h = iocp_to_wf().lock().ok().and_then(|m| m.get(&iocp_h).copied());
    if let Some(wf) = wf_h {
        let sig = worker_signal(wf);
        let (lock, cv) = &*sig;
        if let Ok(mut pending) = lock.lock() {
            *pending = pending.saturating_add(1);
            cv.notify_one();
        }
        println!("[iocp] Post(iocp=0x{iocp_h:x}, key=0x{key:x}) -> despertando wf=0x{wf:x}");
    }
}

fn remote_dup_handles() -> &'static Mutex<std::collections::HashSet<u64>> {
    static RD: OnceLock<Mutex<std::collections::HashSet<u64>>> = OnceLock::new();
    RD.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

#[allow(dead_code)]
fn api_port_handles() -> &'static Mutex<std::collections::HashSet<u64>> {
    static AP: OnceLock<Mutex<std::collections::HashSet<u64>>> = OnceLock::new();
    AP.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

fn sections() -> &'static Mutex<HashMap<u64, (u64, u32)>> {
    SECTIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn worker_factories() -> &'static Mutex<HashMap<u64, (usize, usize, bool)>> {
    WORKER_FACTORIES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn keyed_events() -> &'static Mutex<HashMap<u64, Arc<(Mutex<bool>, Condvar)>>> {
    KEYED_EVENTS.get_or_init(|| Mutex::new(HashMap::new()))
}

static THREAD_ALERTS: OnceLock<Mutex<HashMap<u64, bool>>> = OnceLock::new();

fn thread_alerts() -> &'static Mutex<HashMap<u64, bool>> {
    THREAD_ALERTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn current_win_tid() -> u64 {
    let tid: u64;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[0x48]",
            out(reg) tid,
            options(nostack, readonly)
        );
    }
    tid
}

fn consume_thread_alert(tid: u64) -> bool {
    if let Ok(mut m) = thread_alerts().lock() {
        if let Some(flag) = m.get_mut(&tid) {
            if *flag {
                *flag = false;
                return true;
            }
        }
    }
    false
}

fn spawn_win64_thread(start_routine: usize, start_param: usize, peb: usize, win_tid: u64) {
    std::thread::spawn(move || {
        let stack_size = 512 * 1024;
        let stack_base = unsafe {
            mmap_anonymous(
                ptr::null_mut(),
                stack_size,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
            .expect("thread stack mmap") as usize
        };
        let stack_top = (stack_base + stack_size) & !0xF;
        let pre_teb = if win_tid != 0 {
            thread_tebs().lock().ok().and_then(|m| m.get(&win_tid).copied())
        } else {
            None
        };
        let teb = if let Some(addr) = pre_teb {
            addr as *mut u8
        } else {
            unsafe {
                mmap_anonymous(
                    ptr::null_mut(),
                    0x2000,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::PRIVATE,
                )
                .expect("thread teb mmap") as *mut u8
            }
        };
        let tid_num: u64 = if win_tid != 0 {
            win_tid
        } else {
            let tid = std::thread::current().id();
            (unsafe { core::mem::transmute::<_, u64>(tid) }) & 0xFFFF_FFFF
        };
        let pid = std::process::id() as u64;
        unsafe {
            ptr::write_unaligned(teb.add(0x00) as *mut u64, u64::MAX);
            ptr::write_unaligned(teb.add(0x08) as *mut u64, stack_top as u64);
            ptr::write_unaligned(teb.add(0x10) as *mut u64, stack_base as u64);
            ptr::write_unaligned(teb.add(0x30) as *mut u64, teb as u64);
            ptr::write_unaligned(teb.add(0x40) as *mut u64, pid);
            ptr::write_unaligned(teb.add(0x48) as *mut u64, tid_num);
            ptr::write_unaligned(teb.add(0x60) as *mut u64, peb as u64);
            let ret: i64;
            core::arch::asm!(
                "syscall",
                in("rax") 158_u64,
                in("rdi") 0x1001_u64,
                in("rsi") teb as u64,
                lateout("rax") ret,
                out("rcx") _,
                out("r11") _,
                options(nostack)
            );
            if ret != 0 {
                eprintln!("[nt] ARCH_SET_GS falló en worker thread: {ret}");
                return;
            }
            println!(
                "[nt] Worker thread Win64 iniciado -> entry=0x{start_routine:x} param=0x{start_param:x}"
            );
            core::arch::asm!(
                "mov rsp, r10",
                "sub rsp, 32",
                "call rax",
                in("r10") stack_top,
                in("rcx") start_param,
                in("rax") start_routine,
                options(noreturn)
            );
        }
    });
}

fn file_handles() -> &'static Mutex<HashMap<u64, PathBuf>> {
    FILE_HANDLES.get_or_init(|| Mutex::new(HashMap::new()))
}

fn obj_dirs() -> &'static Mutex<HashMap<String, u64>> {
    OBJ_DIRS.get_or_init(|| {
        let mut m = HashMap::new();
        for (name, h) in [
            (r"\", 0x4000_0004),
            (r"\??", 0x4000_0008),
            (r"\global??", 0x4000_0008),
            (r"\device", 0x4000_000C),
            (r"\basenamedobjects", 0x4000_0010),
            (r"\windows", 0x4000_0014),
            (r"\windows\windowstations", 0x4000_0018),
            (r"\sessions", 0x4000_001C),
            (r"\sessions\0", 0x4000_0020),
            (r"\sessions\0\basenamedobjects", 0x4000_0024),
            (r"\sessions\0\windows", 0x4000_0028),
            (r"\sessions\0\windows\windowstations", 0x4000_002C),
            (r"\sessions\1", 0x4000_0030),
            (r"\sessions\1\basenamedobjects", 0x4000_0034),
            (r"\sessions\1\windows", 0x4000_0038),
            (r"\sessions\1\windows\windowstations", 0x4000_003C),
            (r"\rpc control", 0x4000_0040),
            (r"\security", 0x4000_0044),
        ] {
            m.insert(name.to_owned(), h);
        }
        Mutex::new(m)
    })
}

fn find_linux_path_ci(base: &Path, rel_parts: &[&str]) -> Option<PathBuf> {
    if rel_parts.last().map(|s| s.eq_ignore_ascii_case("ntdll.dll")).unwrap_or(false) {
        let is_syswow = rel_parts.iter().any(|p| p.eq_ignore_ascii_case("syswow64"))
            || base.to_string_lossy().to_ascii_lowercase().contains("syswow64");
        if !is_syswow {
            let p = ["/windows/Windows/System32/coletitas-ntdll.dll", "/windows/Windows/System32/nitori-7-ntdll.dll", "/windows/Windows/System32/ntdll.dll"].iter().map(PathBuf::from).find(|cand| cand.exists()).unwrap_or_else(|| PathBuf::from("/windows/Windows/System32/ntdll.dll"));
            if p.exists() {
                return Some(p);
            }
        }
    }
    let mut cur = base.to_path_buf();
    for &part in rel_parts {
        if part.is_empty() || part == "." {
            continue;
        }
        let target = part.to_ascii_lowercase();
        let mut matched = None;
        if let Ok(entries) = fs::read_dir(&cur) {
            for e in entries.flatten() {
                if let Some(n) = e.file_name().to_str() {
                    if n.to_ascii_lowercase() == target {
                        matched = Some(e.path());
                        break;
                    }
                }
            }
        }
        cur = matched?;
    }
    Some(cur)
}

fn nt_path_to_linux(nt_path: &str) -> Option<PathBuf> {
    let lower = nt_path.to_ascii_lowercase();
    let (base, rest) = if let Some(r) = lower.strip_prefix(r"\systemroot\") {
        (Path::new("/windows/Windows"), r)
    } else if lower == r"\systemroot" {
        return Some(PathBuf::from("/windows/Windows"));
    } else if let Some(r) = lower.strip_prefix(r"\??\c:\") {
        (Path::new("/windows"), r)
    } else if let Some(r) = lower.strip_prefix(r"\global??\c:\") {
        (Path::new("/windows"), r)
    } else if let Some(r) = lower.strip_prefix(r"\device\harddiskvolume1\") {
        (Path::new("/windows"), r)
    } else {
        return None;
    };
    let parts: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
    find_linux_path_ci(base, &parts)
}
static ENTRY_FALLBACK: OnceLock<(usize, usize, usize)> = OnceLock::new();
static ENTERED_EXE: AtomicBool = AtomicBool::new(false);

pub fn register_entry_fallback(entry: usize, rsp: usize, peb: usize) {
    let _ = ENTRY_FALLBACK.set((entry, rsp, peb));
}

static PRELOADED_DLLS: OnceLock<Mutex<Vec<(String, usize, usize, u32)>>> = OnceLock::new();

pub fn register_preloaded_dll(name: String, base: usize, size: usize, entry_rva: u32) {
    let list = PRELOADED_DLLS.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut guard) = list.lock() {
        guard.push((name, base, size, entry_rva));
    }
}

unsafe fn link_preloaded_dlls_into_peb_ldr(peb: usize) {
    let Some(list) = PRELOADED_DLLS.get() else { return; };
    let Ok(guard) = list.lock() else { return; };
    if guard.is_empty() {
        return;
    }
    let ldr = unsafe { ptr::read_unaligned((peb as *const u8).add(0x18) as *const u64) };
    if ldr <= 0x10000 {
        return;
    }
    let ntdll_entry = unsafe { ptr::read_unaligned((0x78e5_0000usize + 0x132448) as *const u64) };
    let exe_entry = unsafe { ptr::read_unaligned((ldr as usize + 0x10) as *const u64) };

    // Fórmula exacta de Win7 SP1 ntdll!LdrpHashUnicodeString: sum(upcase(c) * 65599) & 0x1F
    let hash_win7_ldr = |s: &str| -> usize {
        let mut h: u32 = 0;
        for ch in s.encode_utf16() {
            let up = if (b'a' as u16..=b'z' as u16).contains(&ch) { ch - 32 } else { ch };
            h = h.wrapping_add((up as u32).wrapping_mul(65599));
        }
        (h & 0x1F) as usize
    };
    let hash_x65599 = |s: &str| -> u32 {
        let mut h: u32 = 0;
        for ch in s.encode_utf16() {
            let up = if (b'a' as u16..=b'z' as u16).contains(&ch) { ch - 32 } else { ch };
            h = h.wrapping_mul(65599).wrapping_add(up as u32);
        }
        h
    };

    let find_bucket_addr = |entry: u64| -> usize {
        if entry <= 0x10000 {
            return 0;
        }
        unsafe {
            let mut cur = ptr::read_unaligned((entry as usize + 0x70) as *const u64) as usize;
            for _ in 0..16 {
                if cur >= 0x78e5_0000 && cur < 0x78ff_9000 {
                    return cur;
                }
                if cur <= 0x10000 {
                    break;
                }
                cur = ptr::read_unaligned(cur as *const u64) as usize;
            }
        }
        0
    };

    let read_base_name = |entry: u64| -> String {
        if entry <= 0x10000 {
            return String::new();
        }
        unsafe {
            let len = ptr::read_unaligned((entry as usize + 0x58) as *const u16) as usize;
            let buf = ptr::read_unaligned((entry as usize + 0x60) as *const u64) as *const u16;
            if buf.is_null() || len == 0 || len > 512 {
                return String::new();
            }
            let slice = core::slice::from_raw_parts(buf, len / 2);
            String::from_utf16_lossy(slice)
        }
    };

    let ntdll_baddr = find_bucket_addr(ntdll_entry);
    let exe_baddr = find_bucket_addr(exe_entry);
    let exe_name = read_base_name(exe_entry);

    // Autodetectar fórmula de bucket de LdrpHashTable comparando ntdll.dll y exe_entry
    let mut use_win7_sum = true;
    let mut hash_tbl_base: usize = 0;
    if ntdll_baddr != 0 {
        let w7_nt = hash_win7_ldr("ntdll.dll");
        let w7_exe = hash_win7_ldr(&exe_name);
        let x_nt = (hash_x65599("ntdll.dll") & 0x1F) as usize;
        let x_exe = (hash_x65599(&exe_name) & 0x1F) as usize;

        if exe_baddr != 0 && !exe_name.is_empty() {
            let delta = (ntdll_baddr as isize - exe_baddr as isize) / 16;
            if delta == (w7_nt as isize - w7_exe as isize) {
                use_win7_sum = true;
                hash_tbl_base = ntdll_baddr - w7_nt * 16;
            } else if delta == (x_nt as isize - x_exe as isize) {
                use_win7_sum = false;
                hash_tbl_base = ntdll_baddr - x_nt * 16;
            } else {
                use_win7_sum = true;
                hash_tbl_base = ntdll_baddr - w7_nt * 16;
            }
        } else {
            use_win7_sum = true;
            hash_tbl_base = ntdll_baddr - w7_nt * 16;
        }
    }

    for (dll_name, base, size, entry_rva) in guard.iter() {
        let Ok(mem) = (unsafe {
            mmap_anonymous(
                ptr::null_mut(),
                0x1000,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        }) else {
            continue;
        };
        let e = mem as *mut u8;
        unsafe {
            // Clonar el layout exacto de LDR_DATA_TABLE_ENTRY de ntdll.dll (0x120 bytes)
            if ntdll_entry > 0x10000 {
                ptr::copy_nonoverlapping(ntdll_entry as *const u8, e, 0x120);
            }
            // Re-inicializar listas auxiliares (ForwarderLinks, ServiceTagLinks, StaticLinks) vacías
            for aux_off in [0x98usize, 0xA8, 0xB8] {
                let p = (e as usize + aux_off) as *mut u64;
                ptr::write_unaligned(p, p as u64);
                ptr::write_unaligned(p.add(1), p as u64);
            }

            let full_str = format!(r"C:\Windows\System32\{dll_name}");
            let full_buf = e.add(0x200);
            let base_buf = e.add(0x400);
            let full_u16: Vec<u16> = full_str.encode_utf16().collect();
            let base_u16: Vec<u16> = dll_name.encode_utf16().collect();
            for (i, &u) in full_u16.iter().enumerate() {
                ptr::write_unaligned(full_buf.add(i * 2) as *mut u16, u);
            }
            ptr::write_unaligned(full_buf.add(full_u16.len() * 2) as *mut u16, 0);
            for (i, &u) in base_u16.iter().enumerate() {
                ptr::write_unaligned(base_buf.add(i * 2) as *mut u16, u);
            }
            ptr::write_unaligned(base_buf.add(base_u16.len() * 2) as *mut u16, 0);

            ptr::write_unaligned(e.add(0x30) as *mut u64, *base as u64);
            ptr::write_unaligned(e.add(0x38) as *mut u64, (*base + *entry_rva as usize) as u64);
            ptr::write_unaligned(e.add(0x40) as *mut u32, *size as u32);

            let flen = (full_u16.len() * 2) as u16;
            ptr::write_unaligned(e.add(0x48) as *mut u16, flen);
            ptr::write_unaligned(e.add(0x4A) as *mut u16, flen + 2);
            ptr::write_unaligned(e.add(0x50) as *mut u64, full_buf as u64);

            let blen = (base_u16.len() * 2) as u16;
            ptr::write_unaligned(e.add(0x58) as *mut u16, blen);
            ptr::write_unaligned(e.add(0x5A) as *mut u16, blen + 2);
            ptr::write_unaligned(e.add(0x60) as *mut u64, base_buf as u64);

            // Marcar como ya inicializada (LDRP_IMAGE_DLL | LDRP_ENTRY_PROCESSED | LDRP_ENTRY_INSERTED | LDRP_PROCESS_ATTACH_CALLED)
            // para que LdrpRunInitializeRoutines no re-ejecute _DllMainCRTStartup (__security_init_cookie)
            // en medio de CsrParseServerCommandLine rompiendo __security_check_cookie (0xc0000409).
            let cur_flags = ptr::read_unaligned(e.add(0x68) as *const u32);
            ptr::write_unaligned(e.add(0x68) as *mut u32, cur_flags | 0x0008_C004);
            ptr::write_unaligned(e.add(0x6C) as *mut u16, 0xFFFF);

            // Enlazar en InLoad (+0x10), InMemory (+0x20), InInit (+0x30)
            for (list_off, link_off) in [(0x10usize, 0x00usize), (0x20, 0x10), (0x30, 0x20)] {
                let head = (ldr as usize + list_off) as *mut u64;
                let tail = ptr::read_unaligned(head.add(1)) as *mut u64;
                let node = (e as usize + link_off) as *mut u64;
                if !tail.is_null() {
                    ptr::write_unaligned(node, head as u64);
                    ptr::write_unaligned(node.add(1), tail as u64);
                    ptr::write_unaligned(tail, node as u64);
                    ptr::write_unaligned(head.add(1), node as u64);
                }
            }

            // Registrar tabla .pdata en LdrpInvertedFunctionTable (0x78f84000) ordenada por ImageBase
            // para que RtlUnwindEx / __try / __finally / __except funcionen en DLLs precargadas (csrsrv, kernel32, etc.)
            {
                let pe_off = ptr::read_unaligned((*base + 0x3C) as *const u32) as usize;
                let exc_dir_off = pe_off + 24 + 112 + 3 * 8;
                if exc_dir_off + 8 <= *size {
                    let exc_rva = ptr::read_unaligned((*base + exc_dir_off) as *const u32) as usize;
                    let exc_sz = ptr::read_unaligned((*base + exc_dir_off + 4) as *const u32);
                    if exc_rva != 0 && exc_sz != 0 {
                        let inv_hdr = (0x78e5_0000usize + 0x134000) as *mut u32;
                        let inv_entries = (0x78e5_0000usize + 0x134010) as *mut u8;
                        let cur_cnt = ptr::read_unaligned(inv_hdr) as usize;
                        let max_cnt = ptr::read_unaligned(inv_hdr.add(1)) as usize;
                        if cur_cnt < max_cnt && max_cnt <= 512 {
                            let mut already = false;
                            let mut pos = cur_cnt;
                            for i in 0..cur_cnt {
                                let ent_base = ptr::read_unaligned(inv_entries.add(i * 24 + 8) as *const u64) as usize;
                                if ent_base == *base {
                                    already = true;
                                    break;
                                }
                                if ent_base > *base && pos == cur_cnt {
                                    pos = i;
                                }
                            }
                            if !already {
                                if pos < cur_cnt {
                                    ptr::copy(
                                        inv_entries.add(pos * 24),
                                        inv_entries.add((pos + 1) * 24),
                                        (cur_cnt - pos) * 24,
                                    );
                                }
                                let dst = inv_entries.add(pos * 24);
                                ptr::write_unaligned(dst as *mut u64, (*base + exc_rva) as u64);
                                ptr::write_unaligned(dst.add(8) as *mut u64, *base as u64);
                                ptr::write_unaligned(dst.add(16) as *mut u32, *size as u32);
                                ptr::write_unaligned(dst.add(20) as *mut u32, exc_sz);
                                ptr::write_unaligned(inv_hdr, (cur_cnt + 1) as u32);
                                // LdrpInvertedFunctionTable.Epoch es un seqlock: IMPAR = escritura en curso, PAR = estable!
                                let epoch = ptr::read_unaligned(inv_hdr.add(2));
                                ptr::write_unaligned(inv_hdr.add(2), (epoch.wrapping_add(2)) & !1);
                            }
                        }
                    }
                }
            }

            // Enlazar en LdrpHashTable[dll_bucket]
            if hash_tbl_base != 0 {
                let dll_bucket = if use_win7_sum {
                    hash_win7_ldr(dll_name)
                } else {
                    (hash_x65599(dll_name) & 0x1F) as usize
                };
                let bhead = (hash_tbl_base + dll_bucket * 16) as *mut u64;
                let btail = ptr::read_unaligned(bhead.add(1)) as *mut u64;
                let hnode = (e as usize + 0x70) as *mut u64;
                if !btail.is_null() {
                    ptr::write_unaligned(hnode, bhead as u64);
                    ptr::write_unaligned(hnode.add(1), btail as u64);
                    ptr::write_unaligned(btail, hnode as u64);
                    ptr::write_unaligned(bhead.add(1), hnode as u64);
                }
                let mode = if use_win7_sum { "win7_sum65599" } else { "x65599" };
                println!(
                    "[cole-nt-ld] Registrada en LdrpHashTable[{dll_bucket}] (mode={mode}, tbl=0x{hash_tbl_base:x}, nt=0x{ntdll_baddr:x}, exe={exe_name}@0x{exe_baddr:x}): {dll_name} @ 0x{base:x}"
                );
            }
        }
    }

    // Copiar lista y soltar lock antes de invocar DllMain(DLL_PROCESS_ATTACH)
    let to_init: Vec<(String, usize, u32)> = guard
        .iter()
        .filter(|(n, _, _, ep)| *ep != 0 && !n.eq_ignore_ascii_case("csrsrv.dll"))
        .map(|(n, b, _, ep)| (n.clone(), *b, *ep))
        .collect();
    let is_win32_proc = to_init.iter().any(|(n, _, _)| {
        n.eq_ignore_ascii_case("kernel32.dll") || n.eq_ignore_ascii_case("kernelbase.dll")
    });
    drop(guard);

    if is_win32_proc {
        unsafe {
            let cur_ro = ptr::read_unaligned((peb as *const u8).add(0x98) as *const u64);
            if cur_ro == 0 {
                if let Ok(sh_raw) = mmap_anonymous(
                    ptr::null_mut(),
                    0x4000,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::PRIVATE,
                ) {
                    let sh = sh_raw as *mut u8;
                    let bsd = sh.add(0x100);
                    ptr::write_unaligned(sh.add(0x08) as *mut u64, bsd as u64); // [1] = BASE_STATIC_SERVER_DATA

                    let write_ustr = |dst_us: *mut u8, dst_buf: *mut u8, s: &str| {
                        let u16s: Vec<u16> = s.encode_utf16().collect();
                        for (i, &c) in u16s.iter().enumerate() {
                            ptr::write_unaligned(dst_buf.add(i * 2) as *mut u16, c);
                        }
                        ptr::write_unaligned(dst_buf.add(u16s.len() * 2) as *mut u16, 0);
                        let blen = (u16s.len() * 2) as u16;
                        ptr::write_unaligned(dst_us as *mut u16, blen);
                        ptr::write_unaligned(dst_us.add(2) as *mut u16, blen + 2);
                        ptr::write_unaligned(dst_us.add(8) as *mut u64, dst_buf as u64);
                    };

                    write_ustr(bsd.add(0x00), sh.add(0x1000), r"C:\Windows");
                    write_ustr(bsd.add(0x10), sh.add(0x1100), r"C:\Windows\system32");
                    write_ustr(bsd.add(0x20), sh.add(0x1200), r"\BaseNamedObjects");

                    ptr::write_unaligned(bsd.add(0x30) as *mut u16, 6);     // WindowsMajorVersion
                    ptr::write_unaligned(bsd.add(0x32) as *mut u16, 1);     // WindowsMinorVersion
                    ptr::write_unaligned(bsd.add(0x34) as *mut u16, 7601);  // BuildNumber
                    ptr::write_unaligned(bsd.add(0x36) as *mut u16, 0x0100);// CSDNumber (SP1)
                    ptr::write_unaligned(bsd.add(0x38) as *mut u16, 0);     // RCNumber
                    for (i, c) in "Service Pack 1".encode_utf16().enumerate() {
                        ptr::write_unaligned(bsd.add(0x3A + i * 2) as *mut u16, c);
                    }
                    // BASE_STATIC_SERVER_DATA.SysInfo (SYSTEM_BASIC_INFORMATION @ +0x140, 64 bytes)
                    ptr::write_unaligned(bsd.add(0x140) as *mut u32, 0);        // Reserved
                    ptr::write_unaligned(bsd.add(0x144) as *mut u32, 156_250);  // TimerResolution
                    ptr::write_unaligned(bsd.add(0x148) as *mut u32, 0x1000);   // PageSize (leído por KernelBase!HeapCreate!)
                    ptr::write_unaligned(bsd.add(0x14C) as *mut u32, 0x8_0000); // NumberOfPhysicalPages
                    ptr::write_unaligned(bsd.add(0x150) as *mut u32, 1);        // LowestPhysicalPageNumber
                    ptr::write_unaligned(bsd.add(0x154) as *mut u32, 0x8_0000); // HighestPhysicalPageNumber
                    ptr::write_unaligned(bsd.add(0x158) as *mut u32, 0x10000);  // AllocationGranularity
                    ptr::write_unaligned(bsd.add(0x160) as *mut u64, 0x10000);  // MinimumUserModeAddress
                    ptr::write_unaligned(bsd.add(0x168) as *mut u64, 0x0000_07FF_FFFE_FFFF); // MaximumUserModeAddress
                    ptr::write_unaligned(bsd.add(0x170) as *mut u64, 0xF);      // ActiveProcessorsAffinityMask
                    ptr::write_unaligned(bsd.add(0x178) as *mut u8, 4);         // NumberOfProcessors

                    ptr::write_unaligned((peb as *mut u8).add(0x88) as *mut u64, sh as u64);
                    ptr::write_unaligned((peb as *mut u8).add(0x98) as *mut u64, sh as u64);
                    println!("[cole-nt-ld] PEB->ReadOnlyStaticServerData inicializada en 0x{:x} (BASE_STATIC_SERVER_DATA @ 0x{:x})", sh as usize, bsd as usize);
                }
            }
        }
    }

    // Limpiar LdrpInLdrInit (ntdll+0x132289 = 0x78f82289) para que RtlLookupFunctionTable
    // use LdrpInvertedFunctionTable (0x78f84000) en lugar de saltar al fallback 0x78e918b0!
    unsafe {
        ptr::write_volatile((0x78e5_0000usize + 0x132289) as *mut u8, 0);
    }

    for (dll_name, base, entry_rva) in to_init {
        let ep_addr = base + entry_rva as usize;
        println!("[cole-nt-ld] Invocando DllMain(ATTACH) de {dll_name} @ 0x{ep_addr:x}");
        let dll_main: extern "win64" fn(usize, u32, usize) -> u32 =
            unsafe { core::mem::transmute(ep_addr) };
        let ok = dll_main(base, 1, 1);
        println!("[cole-nt-ld] DllMain(ATTACH) de {dll_name} -> {ok}");

    }
}

pub fn register_image_range(base: usize, size: usize) {
    let list = IMAGE_RANGES.get_or_init(|| Mutex::new(Vec::new()));
    if let Ok(mut guard) = list.lock() {
        guard.push((base, size));
    }
}

fn find_image_range(addr: usize) -> Option<(usize, usize)> {
    let list = IMAGE_RANGES.get()?;
    let guard = list.lock().ok()?;
    for &(base, size) in guard.iter() {
        if addr >= base && addr < base + size {
            return Some((base, size));
        }
    }
    None
}

#[repr(C)]
pub struct SyscallFrame {
    pub ssn: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub stack_args: *const u64,
}

impl SyscallFrame {
    unsafe fn stack_arg(&self, index_from_5: usize) -> u64 {
        unsafe { ptr::read_unaligned(self.stack_args.add(index_from_5)) }
    }
}

fn read_unicode_string(ustr_ptr: u64) -> Option<String> {
    if ustr_ptr == 0 {
        return None;
    }
    unsafe {
        let p = ustr_ptr as *const u8;
        let len_bytes = ptr::read_unaligned(p as *const u16) as usize;
        let buf = ptr::read_unaligned(p.add(8) as *const u64) as *const u16;
        if buf.is_null() || len_bytes == 0 {
            return Some(String::new());
        }
        let slice = core::slice::from_raw_parts(buf, len_bytes / 2);
        Some(String::from_utf16_lossy(slice))
    }
}


fn read_object_attr_parts(oa_ptr: u64) -> (u64, String) {
    if oa_ptr == 0 {
        return (0, String::new());
    }
    unsafe {
        let p = oa_ptr as *const u8;
        let root = ptr::read_unaligned(p.add(8) as *const u64);
        let name_ptr = ptr::read_unaligned(p.add(16) as *const u64);
        let name = read_unicode_string(name_ptr).unwrap_or_default();
        (root, name)
    }
}

fn read_object_attr_name(oa_ptr: u64) -> String {
    if oa_ptr == 0 {
        return "<null>".into();
    }
    unsafe {
        let p = oa_ptr as *const u8;
        let root = ptr::read_unaligned(p.add(8) as *const u64);
        let name_ptr = ptr::read_unaligned(p.add(16) as *const u64);
        let name = read_unicode_string(name_ptr).unwrap_or_else(|| "<unnamed>".into());
        if root != 0 {
            format!("[root=0x{root:x}] {name}")
        } else {
            name
        }
    }
}

#[unsafe(naked)]
extern "C" fn cole_syscall_trampoline() {
    core::arch::naked_asm!(
        "lea r10, [rsp + 0x28]",
        "push r10",
        "push r9",
        "push r8",
        "push rdx",
        "push rcx",
        "push rax",
        "sub rsp, 40",
        "lea rcx, [rsp + 40]",
        "call {handler}",
        "add rsp, 88",
        "ret",
        handler = sym cole_handle_syscall,
    );
}

fn dispatch_win32k_syscall(f: &SyscallFrame, ssn: u32) -> i32 {
    let name = win32k_ssn_names()
        .lock()
        .ok()
        .and_then(|m| m.get(&ssn).cloned())
        .unwrap_or_else(|| format!("win32k_0x{ssn:04x}"));
    // Asegurar TEB->Win32ThreadInfo (gs:[0x78]) al primer llamado win32k del hilo
    // (CsrConnectToUser en csrsrv.dll lo chequea; si es NULL duerme 30s en bucle y nunca entra a \Windows\ApiPort)
    unsafe {
        let teb: *mut u8;
        core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, readonly));
        if !teb.is_null() {
            let cur_w32t = ptr::read_unaligned(teb.add(0x78) as *const u64);
            if cur_w32t == 0 {
                if let Ok(w32t) = mmap_anonymous(
                    ptr::null_mut(),
                    0x1000,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::PRIVATE,
                ) {
                    ptr::write_unaligned(teb.add(0x78) as *mut u64, w32t as u64);
                }
            }
        }
    }
    if ssn == 0x1000 {
        // NtUserGetThreadState: devolver 1 (non-null / success) tras convertir el hilo a GUI
        println!("[win32k] NtUserGetThreadState(a1=0x{:x}) -> 1 (Win32ThreadInfo listo)", f.arg1);
        return 1;
    }
    // Win7 SP1 x64 Shadow SSDT: 0x123a = NtGdiInit (no exportado por gdi32.dll)
    if ssn == 0x123a || name == "NtGdiInit" {
        unsafe {
            let peb: *mut u8;
            core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, readonly));
            let cur = ptr::read_unaligned(peb.add(0xF8) as *const u64);
            if cur == 0 {
                if let Ok(tbl) = mmap_anonymous(
                    ptr::null_mut(),
                    2 * 1024 * 1024,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::PRIVATE,
                ) {
                    ptr::write_unaligned(peb.add(0xF8) as *mut u64, tbl as u64); // PEB->GdiSharedHandleTable
                    println!("[win32k] NtGdiInit (ssn=0x{ssn:04x}) -> GdiSharedHandleTable=0x{:x}, TRUE (1)", tbl as usize);
                }
            } else {
                println!("[win32k] NtGdiInit (ssn=0x{ssn:04x}) -> TRUE (1)");
            }
        }
        return 1;
    }
    // Win7 SP1 x64 Shadow SSDT: funciones internas de user32.dll (no exportadas por nombre)
    match ssn {
        0x1291 => {
            // NtUserCreateWindowStation -> devolver HWINSTA válido (positivo múltiplo de 4)
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed) as i32;
            println!(
                "[win32k] NtUserCreateWindowStation(a1=0x{:x}, a2=0x{:x}) -> handle=0x{h:x}",
                f.arg1, f.arg2
            );
            return h;
        }
        0x128f => {
            // NtUserCreateDesktopEx -> devolver HDESK válido (positivo múltiplo de 4)
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed) as i32;
            println!(
                "[win32k] NtUserCreateDesktopEx(a1=0x{:x}, a2=0x{:x}) -> handle=0x{h:x}",
                f.arg1, f.arg2
            );
            return h;
        }
        0x102a => {
            // NtUserCallTwoParam (ej. a3=0x6e = SFI_REGISTERLOGONPROCESS)
            println!(
                "[win32k] NtUserCallTwoParam(a1=0x{:x}, a2=0x{:x}, routine=0x{:x}) -> TRUE (1)",
                f.arg1, f.arg2, f.arg3
            );
            return 1;
        }
        0x1002 => {
            // NtUserCallOneParam
            println!(
                "[win32k] NtUserCallOneParam(a1=0x{:x}, routine=0x{:x}) -> TRUE (1)",
                f.arg1, f.arg2
            );
            return 1;
        }
        0x1005 => {
            // NtUserCallNoParam
            println!(
                "[win32k] NtUserCallNoParam(routine=0x{:x}) -> TRUE (1)",
                f.arg1
            );
            return 1;
        }
        _ => {}
    }

    match name.as_str() {
        "NtGdiInitSpool"
        | "SetProcessWindowStation"
        | "NtUserSetProcessWindowStation"
        | "SetThreadDesktop"
        | "NtUserSetThreadDesktop"
        | "SwitchDesktop"
        | "NtUserSwitchDesktop"
        | "CloseDesktop"
        | "NtUserCloseDesktop"
        | "CloseWindowStation"
        | "NtUserCloseWindowStation"
        | "SetWindowStationUser"
        | "NtUserSetWindowStationUser"
        | "UpdatePerUserSystemParameters"
        | "NtUserUpdatePerUserSystemParameters" => {
            println!(
                "[win32k] {name} (ssn=0x{ssn:04x}, a1=0x{:x}, a2=0x{:x}) -> TRUE (1)",
                f.arg1, f.arg2
            );
            1
        }
        "NtUserProcessConnect" => {
            println!(
                "[win32k] NtUserProcessConnect(hProc=0x{:x}, pConnect=0x{:x}, len=0x{:x}) -> SUCCESS",
                f.arg1, f.arg2, f.arg3
            );
            STATUS_SUCCESS
        }
        "NtUserInitialize" | "NtUserInitializeClientPfnArrays" => {
            println!(
                "[win32k] {name}(a1=0x{:x}, a2=0x{:x}, a3=0x{:x}, a4=0x{:x}) -> SUCCESS",
                f.arg1, f.arg2, f.arg3, f.arg4
            );
            STATUS_SUCCESS
        }
        _ => {
            println!(
                "[win32k][STUB] {name} (ssn=0x{ssn:04x}) a1=0x{:x} a2=0x{:x} a3=0x{:x} a4=0x{:x} -> 1",
                f.arg1, f.arg2, f.arg3, f.arg4
            );
            1
        }
    }
}

extern "win64" fn cole_handle_syscall(frame: *const SyscallFrame) -> i32 {
    let f = unsafe { &*frame };
    let ssn = f.ssn as u32;
    if ssn >= 0x1000 {
        return dispatch_win32k_syscall(f, ssn);
    }
    let name = SSN_NAMES
        .get()
        .and_then(|m| m.get(&ssn))
        .map(String::as_str)
        .unwrap_or("NtUnknown");

    match name {
        "NtAllocateVirtualMemory" => nt_allocate_virtual_memory(f),
        "NtFreeVirtualMemory" => nt_free_virtual_memory(f),
        "NtProtectVirtualMemory" => nt_protect_virtual_memory(f),
        "NtQueryVirtualMemory" => nt_query_virtual_memory(f),
        "NtQuerySystemInformation" => nt_query_system_information(f),
        "NtQuerySystemInformationEx" => nt_query_system_information_ex(f),
        "NtQueryInformationProcess" => nt_query_information_process(f),
        "NtQueryPerformanceCounter" => nt_query_performance_counter(f),
        "NtRaiseException" => nt_raise_exception(f),
        "NtContinue" => nt_continue(f),
        "NtCreateEvent" => {
            let out_handle = f.arg1 as *mut u64;
            let (_root, ev_name) = read_object_attr_parts(f.arg3);
            let event_type = f.arg4 as u32; // 0 = NotificationEvent, 1 = SynchronizationEvent
            let auto_reset = event_type == 1;
            let initial_state = (unsafe { f.stack_arg(0) } & 0xFF) != 0;
            if !out_handle.is_null() {
                let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                unsafe { *out_handle = h };
                let (ev_path, is_named) = if let Some(np) = named_event_path(&ev_name) {
                    if !np.exists() {
                        let _ = std::fs::write(&np, if initial_state { [1u8] } else { [0u8] });
                    }
                    (np, true)
                } else {
                    let p = PathBuf::from(format!("/tmp/coletitas-ev-{}-{h:x}.bin", std::process::id()));
                    let _ = std::fs::write(&p, if initial_state { [1u8] } else { [0u8] });
                    (p, false)
                };
                if let Ok(mut map) = shared_events().lock() {
                    map.insert(h, ev_path);
                }
                if let Ok(mut emap) = event_sync().lock() {
                    emap.insert(h, Arc::new((Mutex::new((initial_state, auto_reset)), Condvar::new())));
                }
                if is_named {
                    println!("[nt] NtCreateEvent(\"{ev_name}\", init={initial_state}, auto={auto_reset}) -> handle=0x{h:x}");
                } else {
                    println!("[nt] NtCreateEvent(init={initial_state}, auto={auto_reset}) -> handle=0x{h:x}");
                }
            }
            STATUS_SUCCESS
        }
        "NtOpenKey" | "NtOpenKeyEx" => {
            let out_h = f.arg1 as *mut u64;
            let (root, key_path) = read_object_attr_parts(f.arg3);
            let (eff_root, eff_path) = match root {
                0x0040_0010 => {
                    let sub = key_path.trim_start_matches('\\');
                    (0u64, if sub.is_empty() { r"\Registry\Machine".to_string() } else { format!(r"\Registry\Machine\{sub}") })
                }
                0x0040_0014 => {
                    let sub = key_path.trim_start_matches('\\');
                    (0u64, if sub.is_empty() { r"\Registry\User".to_string() } else { format!(r"\Registry\User\{sub}") })
                }
                0x0040_0018 => {
                    let sub = key_path.trim_start_matches('\\');
                    (0u64, if sub.is_empty() { r"\Registry".to_string() } else { format!(r"\Registry\{sub}") })
                }
                _ => (root, key_path.clone()),
            };
            let trimmed_lower = eff_path.trim_end_matches('\\').to_ascii_lowercase();
            let virtual_root = if eff_root == 0 {
                match trimmed_lower.as_str() {
                    r"\registry\machine" => Some((0x0040_0010u64, r"\Registry\Machine")),
                    r"\registry\user" => Some((0x0040_0014u64, r"\Registry\User")),
                    r"\registry" => Some((0x0040_0018u64, r"\Registry")),
                    _ => None,
                }
            } else {
                None
            };
            if let Some((vh, vname)) = virtual_root {
                if !out_h.is_null() {
                    unsafe { *out_h = vh };
                }
                println!("[nt] {name}(\"{vname}\") -> handle=0x{vh:x} (virtual root)");
                STATUS_SUCCESS
            } else if let Some((raw_h, resolved)) = registry::open_key(to_raw_reg_h(eff_root), &eff_path) {
                let h = to_user_reg_h(raw_h);
                if let Ok(mut pm) = reg_opened_paths().lock() {
                    pm.insert(h, resolved.to_ascii_lowercase());
                }
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                println!("[nt] {name}(\"{resolved}\") -> handle=0x{h:x}");
                STATUS_SUCCESS
            } else if eff_root == 0 && reg_overlay_paths().lock().ok().map(|m| m.contains_key(&norm_reg_overlay_path(&eff_path))).unwrap_or(false) {
                let h = 0x0041_0000u64 | NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                if let Ok(mut hm) = reg_overlay_handles().lock() {
                    hm.insert(h, norm_reg_overlay_path(&eff_path));
                }
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                println!("[nt] {name}(\"{eff_path}\") -> handle=0x{h:x} (overlay)");
                STATUS_SUCCESS
            } else {
                println!("[nt] {name}(\"{eff_path}\", root=0x{eff_root:x}) -> OBJECT_NAME_NOT_FOUND");
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtQueryValueKey" => nt_query_value_key(f),
        "NtEnumerateValueKey" => nt_enumerate_value_key(f),
        "NtEnumerateKey" => nt_enumerate_key(f),
        "NtQueryKey" => nt_query_key(f),
        "NtOpenEvent" => {
            let out_h = f.arg1 as *mut u64;
            let (_root, ev_name) = read_object_attr_parts(f.arg3);
            let obj = read_object_attr_name(f.arg3);
            if let Some(np) = named_event_path(&ev_name) {
                // Eventos creados por ntoskrnl!SeRmInitPhase1 antes de userland
                if !np.exists() && ev_name.to_ascii_lowercase().contains("lsa_authentication_initialized") {
                    let _ = std::fs::write(&np, [0u8]);
                }
                if np.exists() {
                    let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                    if !out_h.is_null() {
                        unsafe { *out_h = h };
                    }
                    if let Ok(mut map) = shared_events().lock() {
                        map.insert(h, np);
                    }
                    println!("[nt] NtOpenEvent(\"{obj}\") -> handle=0x{h:x}");
                    return STATUS_SUCCESS;
                }
            }
            println!("[nt] NtOpenEvent(\"{obj}\") -> OBJECT_NAME_NOT_FOUND");
            STATUS_OBJECT_NAME_NOT_FOUND
        }
        "NtCreateWorkerFactory" => {
            let out_h = f.arg1 as *mut u64;
            let start_routine = unsafe { f.stack_arg(1) } as usize;
            let start_param = unsafe { f.stack_arg(2) } as usize;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            let iocp_h = f.arg4;
            if let Ok(mut wf) = worker_factories().lock() {
                wf.insert(h, (start_routine, start_param, false));
            }
            if iocp_h != 0 {
                if let Ok(mut m) = wf_to_iocp().lock() { m.insert(h, iocp_h); }
                if let Ok(mut m) = iocp_to_wf().lock() { m.insert(iocp_h, h); }
            }
            println!(
                "[nt] NtCreateWorkerFactory(entry=0x{start_routine:x}, param=0x{start_param:x}) -> handle=0x{h:x}"
            );
            STATUS_SUCCESS
        }
        "NtSetInformationWorkerFactory" => {
            let h = f.arg1;
            let class = f.arg2 as u32;
            let val = if f.arg3 != 0 && (f.arg4 as u32) >= 4 {
                unsafe { ptr::read_unaligned(f.arg3 as *const u32) }
            } else {
                std::env::var("COLETITAS_SESSION_ID")
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0)
            };
            println!(
                "[nt] NtSetInformationWorkerFactory(handle=0x{h:x}, class={class}, val=0x{val:x}, len={}) -> SUCCESS",
                f.arg4 as u32
            );
            if class == 4 {
                // WorkerFactoryThreadMinimum: lanzar TppWorkerThread si aún no se lanzó
                let spawn_info = worker_factories().lock().ok().and_then(|mut wf| {
                    let entry = wf.get_mut(&h)?;
                    if !entry.2 && entry.0 != 0 {
                        entry.2 = true;
                        Some((entry.0, entry.1))
                    } else {
                        None
                    }
                });
                if let Some((sr, sp)) = spawn_info {
                    let peb: usize;
                    unsafe {
                        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, readonly));
                    }
                    spawn_win64_thread(sr, sp, peb, 0);
                }
            }
            STATUS_SUCCESS
        }
        "NtWaitForKeyedEvent" => {
            let key = f.arg2;
            println!(
                "[nt] NtWaitForKeyedEvent(h=0x{:x}, key=0x{key:x}, alert={}, to=0x{:x})",
                f.arg1, f.arg3, f.arg4
            );
            if let Some(ranges) = IMAGE_RANGES.get().and_then(|m| m.lock().ok()) {
                let mut trace = String::new();
                for i in 0..96usize {
                    let addr = unsafe { ptr::read_unaligned(f.stack_args.sub(5).add(i)) } as usize;
                    for (idx, &(base, size)) in ranges.iter().enumerate() {
                        if addr >= base && addr < base + size {
                            if idx == 0 {
                                if let Some(sym) = resolve_ntdll_sym(addr) {
                                    trace.push_str(&format!(" [ntdll!{sym}]"));
                                } else {
                                    trace.push_str(&format!(" [ntdll+0x{:x}]", addr - base));
                                }
                            } else {
                                trace.push_str(&format!(" [img{idx}+0x{:x}]", addr - base));
                            }
                            break;
                        }
                    }
                }
                println!("[nt]   stack_trace:{trace}");
            }
            let pair = {
                let mut map = keyed_events().lock().unwrap();
                map.entry(key)
                    .or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new())))
                    .clone()
            };
            let (lock, cv) = &*pair;
            let mut signaled = lock.lock().unwrap();
            while !*signaled {
                signaled = cv.wait(signaled).unwrap();
            }
            *signaled = false;
            println!("[nt] NtWaitForKeyedEvent(key=0x{key:x}) -> WOKE UP");
            STATUS_SUCCESS
        }
        "NtReleaseKeyedEvent" => {
            let key = f.arg2;
            println!("[nt] NtReleaseKeyedEvent(h=0x{:x}, key=0x{key:x})", f.arg1);
            let pair = {
                let mut map = keyed_events().lock().unwrap();
                map.entry(key)
                    .or_insert_with(|| Arc::new((Mutex::new(false), Condvar::new())))
                    .clone()
            };
            let (lock, cv) = &*pair;
            let mut signaled = lock.lock().unwrap();
            *signaled = true;
            cv.notify_one();
            STATUS_SUCCESS
        }
        "NtWorkerFactoryWorkerReady" => {
            println!("[nt] NtWorkerFactoryWorkerReady(handle=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtReleaseWorkerFactoryWorker" => {
            let h = f.arg1;
            let sig = worker_signal(h);
            let (lock, cv) = &*sig;
            if let Ok(mut pending) = lock.lock() {
                *pending = pending.saturating_add(1);
                cv.notify_one();
            }
            println!("[nt] NtReleaseWorkerFactoryWorker(wf=0x{h:x}) -> SUCCESS");
            STATUS_SUCCESS
        }
        "NtWaitForWorkViaWorkerFactory" => {
            let h = f.arg1;
            let mini_packet = f.arg2 as *mut u8;
            if !mini_packet.is_null() {
                unsafe { ptr::write_bytes(mini_packet, 0, 32) };
            }
            let iocp_h = wf_to_iocp().lock().ok().and_then(|m| m.get(&h).copied());
            let pop_iocp = || -> Option<(u64, u64)> {
                let ih = iocp_h?;
                iocp_queues().lock().ok()?.get_mut(&ih)?.pop_front()
            };
            let sig = worker_signal(h);
            let (lock, cv) = &*sig;
            if let Ok(mut pending) = lock.lock() {
                if let Some((key, apc)) = pop_iocp() {
                    if *pending > 0 { *pending -= 1; }
                    if !mini_packet.is_null() {
                        unsafe {
                            ptr::write_unaligned(mini_packet as *mut u64, key);
                            ptr::write_unaligned(mini_packet.add(8) as *mut u64, apc);
                        }
                    }
                    return STATUS_SUCCESS;
                }
                if *pending == 0 {
                    let (g, _) = cv
                        .wait_timeout(pending, std::time::Duration::from_millis(100))
                        .unwrap();
                    pending = g;
                }
                if let Some((key, apc)) = pop_iocp() {
                    if *pending > 0 { *pending -= 1; }
                    if !mini_packet.is_null() {
                        unsafe {
                            ptr::write_unaligned(mini_packet as *mut u64, key);
                            ptr::write_unaligned(mini_packet.add(8) as *mut u64, apc);
                        }
                    }
                    return STATUS_SUCCESS;
                }
                if *pending > 0 {
                    *pending -= 1;
                }
            }
            STATUS_SUCCESS
        }
        "NtQueryInformationThread" => {
            let class = f.arg2 as u32;
            let buf = f.arg3 as *mut u8;
            let len = f.arg4 as u32 as usize;
            let ret_len = unsafe { f.stack_arg(0) } as *mut u32;
            if !buf.is_null() && len > 0 {
                unsafe { ptr::write_bytes(buf, 0, len) };
            }
            if class == 0x00 && !buf.is_null() && len >= 48 {
                // ThreadBasicInformation (48 bytes)
                let cur_teb: u64;
                let cur_tid: u64;
                unsafe {
                    core::arch::asm!("mov {}, gs:[0x30]", out(reg) cur_teb, options(nostack, readonly));
                    core::arch::asm!("mov {}, gs:[0x48]", out(reg) cur_tid, options(nostack, readonly));
                }
                let h = f.arg1;
                let teb_addr = thread_tebs()
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&h).copied())
                    .map(|a| a as u64)
                    .unwrap_or(cur_teb);
                let tid = if h != 0 && h != u64::MAX && h != (u64::MAX - 1) { h } else { cur_tid };
                let pid = std::process::id() as u64;
                unsafe {
                    ptr::write_unaligned(buf.add(0x00) as *mut u32, 0x0000_0103); // ExitStatus = STATUS_PENDING
                    ptr::write_unaligned(buf.add(0x08) as *mut u64, teb_addr);    // TebBaseAddress
                    ptr::write_unaligned(buf.add(0x10) as *mut u64, pid);         // ClientId.UniqueProcess
                    ptr::write_unaligned(buf.add(0x18) as *mut u64, tid);         // ClientId.UniqueThread
                    ptr::write_unaligned(buf.add(0x20) as *mut u64, 0xF);         // AffinityMask
                }
                if !ret_len.is_null() {
                    unsafe { *ret_len = 48 };
                }
            } else if class == 0x0c && !buf.is_null() && len >= 4 {
                // ThreadIsIoPending = 0
                unsafe { *(buf as *mut u32) = 0 };
                if !ret_len.is_null() {
                    unsafe { *ret_len = 4 };
                }
            } else if !ret_len.is_null() {
                unsafe { *ret_len = len as u32 };
            }
            println!("[nt] NtQueryInformationThread(class=0x{class:x}) -> SUCCESS");
            STATUS_SUCCESS
        }
        "NtTerminateThread" => {
            let st = f.arg2 as u32;
            let pid = std::process::id();
            println!(
                "[nt] NtTerminateThread(pid={pid}, handle=0x{:x}, status=0x{st:08x}) -> parked",
                f.arg1
            );
            if st != 0 {
                if let Some(ranges) = IMAGE_RANGES.get().and_then(|m| m.lock().ok()) {
                    let mut trace = String::new();
                    for i in 0..96usize {
                        let addr = unsafe { ptr::read_unaligned(f.stack_args.sub(5).add(i)) } as usize;
                        for (idx, &(base, size)) in ranges.iter().enumerate() {
                            if addr >= base && addr < base + size {
                                if idx == 0 {
                                    if let Some(sym) = resolve_ntdll_sym(addr) {
                                        trace.push_str(&format!(" [ntdll!{sym}]"));
                                    } else {
                                        trace.push_str(&format!(" [ntdll+0x{:x}]", addr - base));
                                    }
                                } else {
                                    trace.push_str(&format!(" [img{idx}+0x{:x}]", addr - base));
                                }
                                break;
                            }
                        }
                    }
                    println!("[nt]   term_stack(pid={pid}, st=0x{st:08x}):{trace}");
                }
            }
            loop {
                std::thread::park();
            }
        }
        "NtCreateIoCompletion"
        | "NtCreateMutant"
        | "NtCreateSemaphore"
        | "NtCreateKeyedEvent"
        | "NtCreateWaitCompletionPacket" => {
            let out_h = f.arg1 as *mut u64;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            println!("[nt] {name} -> handle=0x{h:x}");
            STATUS_SUCCESS
        }
        "NtAlpcSetInformation" => {
            let class = f.arg2 as u32;
            let len = f.arg4 as u32;
            let (q0, q1) = if f.arg3 != 0 && len >= 16 {
                unsafe {
                    (
                        ptr::read_unaligned(f.arg3 as *const u64),
                        ptr::read_unaligned((f.arg3 as *const u64).add(1)),
                    )
                }
            } else {
                (0, 0)
            };
            println!(
                "[nt] NtAlpcSetInformation(handle=0x{:x}, class={class}, len={len}, q0=0x{q0:x}, q1=0x{q1:x}) -> SUCCESS",
                f.arg1
            );
            if class == 2 && q1 != 0 {
                // ALPC_PORT_ASSOCIATE_COMPLETION_PORT: +0x00 = CompletionKey (q0), +0x08 = CompletionPort (q1)
                crate::lpc::associate_completion(f.arg1, q1, q0);
            }
            STATUS_SUCCESS
        }
        "NtSetEvent" => {
            set_event_state(f.arg1, true);
            println!("[nt] NtSetEvent(handle=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtClearEvent" | "NtResetEvent" => {
            set_event_state(f.arg1, false);
            println!("[nt] {name}(handle=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtQueryEvent" => {
            let h = f.arg1;
            let out_buf = f.arg3 as *mut u8;
            let out_len = f.arg4 as usize;
            let ret_len = unsafe { f.stack_arg(0) } as *mut u32;
            let state: i32 = if is_event_signaled(h).unwrap_or(false) { 1 } else { 0 };
            if !out_buf.is_null() && out_len >= 8 {
                unsafe {
                    ptr::write_unaligned(out_buf as *mut u32, 0); // EventType = NotificationEvent
                    ptr::write_unaligned(out_buf.add(4) as *mut i32, state); // EventState
                }
            }
            if !ret_len.is_null() {
                unsafe { *ret_len = 8 };
            }
            println!("[nt] NtQueryEvent(handle=0x{h:x}) -> state={state} (SUCCESS)");
            STATUS_SUCCESS
        }
        "NtReleaseMutant" | "NtReleaseSemaphore" => {
            println!("[nt] {name}(handle=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtCreateTimer" => {
            let out_h = f.arg1 as *mut u64;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            if let Ok(mut tm) = timer_deadlines().lock() {
                tm.insert(h, None);
            }
            println!("[nt] NtCreateTimer -> handle=0x{h:x}");
            STATUS_SUCCESS
        }
        "NtSetTimer" => {
            let h = f.arg1;
            let due_ptr = f.arg2 as *const i64;
            let dur = if !due_ptr.is_null() {
                let raw = unsafe { ptr::read_unaligned(due_ptr) };
                if raw < 0 {
                    std::time::Duration::from_nanos(((-raw) as u64).saturating_mul(100))
                } else {
                    std::time::Duration::from_secs(60)
                }
            } else {
                std::time::Duration::from_secs(60)
            };
            if let Ok(mut tm) = timer_deadlines().lock() {
                tm.insert(h, Some(std::time::Instant::now() + dur));
            }
            println!("[nt] NtSetTimer(handle=0x{h:x}, ms={}) -> SUCCESS", dur.as_millis());
            STATUS_SUCCESS
        }
        "NtDuplicateObject" => {
            let src_proc = f.arg1;
            let src_h = f.arg2;
            let dst_h_ptr = f.arg4 as *mut u64;
            let out_h = if src_proc != 0 && src_proc != u64::MAX {
                let nh = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                if let Ok(mut rd) = remote_dup_handles().lock() {
                    rd.insert(nh);
                }
                // Resolver si el handle remoto apunta a un proceso hijo (para BaseSrvCreateProcess en csrss.exe)
                let src_owner = child_pids().lock().ok().and_then(|m| m.get(&src_proc).copied());
                let resolved = src_owner
                    .and_then(|op| std::fs::read_to_string(format!("/tmp/coletitas-proc-{op}-{src_h:x}.pid")).ok())
                    .or_else(|| std::fs::read_to_string(format!("/tmp/coletitas-proc-any-{src_h:x}.pid")).ok())
                    .and_then(|s| {
                        let mut it = s.trim().split(':');
                        let cpid = it.next()?.parse::<i32>().ok()?;
                        let ppid = it.next().and_then(|p| p.parse::<u64>().ok()).unwrap_or(0);
                        Some((cpid, ppid))
                    });
                if let Some((cpid, ppid)) = resolved {
                    if let Ok(mut m) = child_pids().lock() {
                        m.insert(nh, cpid);
                    }
                    if ppid != 0 {
                        if let Ok(mut pm) = child_parent_pids().lock() {
                            pm.insert(nh, ppid);
                        }
                    }
                    let my_pid = std::process::id();
                    let _ = std::fs::write(format!("/tmp/coletitas-proc-{my_pid}-{nh:x}.pid"), format!("{cpid}:{ppid}"));
                    let _ = std::fs::write(format!("/tmp/coletitas-proc-any-{nh:x}.pid"), format!("{cpid}:{ppid}"));
                }
                nh
            } else {
                src_h
            };
            if !dst_h_ptr.is_null() {
                unsafe { *dst_h_ptr = out_h };
            }
            println!("[nt] NtDuplicateObject(proc=0x{src_proc:x}, src=0x{src_h:x}) -> dst=0x{out_h:x}");
            STATUS_SUCCESS
        }
        "NtQueryDebugFilterState" => {
            // Devuelve 0 (FALSE) para que DbgPrint no intente invocar al kernel debugger
            0
        }
        "NtTraceControl" => {
            println!("[nt] NtTraceControl(op=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtSetInformationProcess" => {
            println!("[nt] NtSetInformationProcess(class=0x{:x}) -> SUCCESS", f.arg2);
            STATUS_SUCCESS
        }
        "NtSetInformationThread" => {
            let class = f.arg2 as u32;
            if class == 5 {
                // ThreadImpersonationToken: 0 = RevertToSelf, non-zero = Impersonate
                let tok = if f.arg3 != 0 && (f.arg4 as usize) >= 8 {
                    unsafe { ptr::read_unaligned(f.arg3 as *const u64) }
                } else {
                    0
                };
                THREAD_IMPERSONATION_TOKEN.with(|c| c.set(tok));
                println!("[nt] NtSetInformationThread(ThreadImpersonationToken=0x{tok:x}) -> SUCCESS");
            } else {
                println!("[nt] NtSetInformationThread(class=0x{class:x}) -> SUCCESS");
            }
            STATUS_SUCCESS
        }
        "NtOpenThreadToken" => {
            let cur = THREAD_IMPERSONATION_TOKEN.with(|c| c.get());
            if cur != 0 {
                let out_h = f.arg4 as *mut u64;
                let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                println!("[nt] NtOpenThreadToken -> handle=0x{h:x}");
                STATUS_SUCCESS
            } else {
                println!("[nt] NtOpenThreadToken -> NO_TOKEN");
                STATUS_NO_TOKEN
            }
        }
        "NtOpenThreadTokenEx" => {
            let cur = THREAD_IMPERSONATION_TOKEN.with(|c| c.get());
            if cur != 0 {
                let out_h = unsafe { f.stack_arg(0) } as *mut u64;
                let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                println!("[nt] NtOpenThreadTokenEx -> handle=0x{h:x}");
                STATUS_SUCCESS
            } else {
                println!("[nt] NtOpenThreadTokenEx -> NO_TOKEN");
                STATUS_NO_TOKEN
            }
        }
        "NtPrivilegeCheck" => {
            let priv_set = f.arg2 as *mut u8;
            let result_ptr = f.arg3 as *mut u8;
            if !priv_set.is_null() {
                unsafe {
                    let count = (ptr::read_unaligned(priv_set as *const u32) as usize).min(64);
                    for i in 0..count {
                        let attr_ptr = priv_set.add(8 + i * 12 + 8) as *mut u32;
                        let cur = ptr::read_unaligned(attr_ptr);
                        ptr::write_unaligned(attr_ptr, cur | 0x8000_0000); // SE_PRIVILEGE_USED_FOR_ACCESS
                    }
                }
            }
            if !result_ptr.is_null() {
                unsafe { *result_ptr = 1 }; // TRUE
            }
            println!("[nt] NtPrivilegeCheck(tok=0x{:x}) -> TRUE (SUCCESS)", f.arg1);
            STATUS_SUCCESS
        }
        "NtAccessCheck" => {
            let desired = f.arg3 as u32;
            let priv_set = unsafe { f.stack_arg(0) } as *mut u8;
            let priv_len = unsafe { f.stack_arg(1) } as *mut u32;
            let granted = unsafe { f.stack_arg(2) } as *mut u32;
            let access_status = unsafe { f.stack_arg(3) } as *mut i32;
            if !priv_set.is_null() && !priv_len.is_null() {
                unsafe {
                    if *priv_len >= 8 {
                        ptr::write_unaligned(priv_set as *mut u32, 0);
                        ptr::write_unaligned(priv_set.add(4) as *mut u32, 0);
                    }
                    *priv_len = 8;
                }
            }
            if !granted.is_null() {
                let g = if desired == 0x0200_0000 { 0x001F_FFFF } else { desired };
                unsafe { *granted = g };
            }
            if !access_status.is_null() {
                unsafe { *access_status = STATUS_SUCCESS };
            }
            println!("[nt] NtAccessCheck(tok=0x{:x}, desired=0x{desired:x}) -> GRANTED", f.arg2);
            STATUS_SUCCESS
        }
        "NtDuplicateToken" => {
            let new_tok_ptr = unsafe { f.stack_arg(1) } as *mut u64;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !new_tok_ptr.is_null() {
                unsafe { *new_tok_ptr = h };
            }
            println!("[nt] NtDuplicateToken(src=0x{:x}) -> handle=0x{h:x}", f.arg1);
            STATUS_SUCCESS
        }
        "NtOpenProcessToken" => {
            let out_h = f.arg3 as *mut u64;
            if !out_h.is_null() {
                let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                unsafe { *out_h = h };
                println!("[nt] NtOpenProcessToken -> handle=0x{h:x}");
            }
            STATUS_SUCCESS
        }
        "NtOpenProcessTokenEx" => {
            let out_h = f.arg4 as *mut u64;
            if !out_h.is_null() {
                let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                unsafe { *out_h = h };
                println!("[nt] NtOpenProcessTokenEx -> handle=0x{h:x}");
            }
            STATUS_SUCCESS
        }
        "NtQueryInformationToken" => {
            let token_h = f.arg1;
            let class = f.arg2 as u32;
            let buf = f.arg3 as *mut u8;
            let len = f.arg4 as usize;
            let ret_len = unsafe { f.stack_arg(0) } as *mut u32;
            const STATUS_BUFFER_TOO_SMALL_VAL: i32 = 0xC000_0023u32 as i32;
            match class {
                1 => {
                    // TokenUser: TOKEN_USER (16 bytes) + SYSTEM SID S-1-5-18 (12 bytes) = 28 bytes
                    let needed = 28usize;
                    if !ret_len.is_null() {
                        unsafe { *ret_len = needed as u32 };
                    }
                    if buf.is_null() || len < needed {
                        println!("[nt] NtQueryInformationToken(h=0x{token_h:x}, TokenUser) -> BUFFER_TOO_SMALL (need={needed})");
                        return STATUS_BUFFER_TOO_SMALL_VAL;
                    }
                    unsafe {
                        ptr::write_bytes(buf, 0, needed);
                        ptr::write_unaligned(buf as *mut u64, (buf as u64) + 16); // User.Sid
                        ptr::write_unaligned(buf.add(8) as *mut u32, 0); // User.Attributes
                        // SID S-1-5-18 (NT AUTHORITY\SYSTEM)
                        let sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
                        ptr::copy_nonoverlapping(sid.as_ptr(), buf.add(16), 12);
                    }
                    println!("[nt] NtQueryInformationToken(h=0x{token_h:x}, TokenUser=S-1-5-18) -> SUCCESS");
                    STATUS_SUCCESS
                }
                2 => {
                    // TokenGroups: GroupCount(4) + pad(4) + SID_AND_ATTRIBUTES(16) + S-1-5-32-544(16) = 40 bytes
                    let needed = 40usize;
                    if !ret_len.is_null() {
                        unsafe { *ret_len = needed as u32 };
                    }
                    if buf.is_null() || len < needed {
                        return STATUS_BUFFER_TOO_SMALL_VAL;
                    }
                    unsafe {
                        ptr::write_bytes(buf, 0, needed);
                        ptr::write_unaligned(buf as *mut u32, 1); // GroupCount = 1
                        ptr::write_unaligned(buf.add(8) as *mut u64, (buf as u64) + 24); // Groups[0].Sid
                        ptr::write_unaligned(buf.add(16) as *mut u32, 0x0000_0007); // SE_GROUP_MANDATORY|ENABLED_BY_DEFAULT|ENABLED
                        // SID S-1-5-32-544 (BUILTIN\Administrators)
                        let sid: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0, 0];
                        ptr::copy_nonoverlapping(sid.as_ptr(), buf.add(24), 16);
                    }
                    println!("[nt] NtQueryInformationToken(h=0x{token_h:x}, TokenGroups) -> SUCCESS");
                    STATUS_SUCCESS
                }
                3 => {
                    // TokenPrivileges: PrivilegeCount = 0 (4 bytes)
                    let needed = 4usize;
                    if !ret_len.is_null() {
                        unsafe { *ret_len = needed as u32 };
                    }
                    if buf.is_null() || len < needed {
                        return STATUS_BUFFER_TOO_SMALL_VAL;
                    }
                    unsafe { ptr::write_unaligned(buf as *mut u32, 0) };
                    println!("[nt] NtQueryInformationToken(h=0x{token_h:x}, TokenPrivileges) -> SUCCESS");
                    STATUS_SUCCESS
                }
                4 | 5 => {
                    // TokenOwner(4) / TokenPrimaryGroup(5): PSID (8 bytes) + S-1-5-18 (12 bytes) = 20 bytes
                    let needed = 20usize;
                    if !ret_len.is_null() {
                        unsafe { *ret_len = needed as u32 };
                    }
                    if buf.is_null() || len < needed {
                        return STATUS_BUFFER_TOO_SMALL_VAL;
                    }
                    unsafe {
                        ptr::write_bytes(buf, 0, needed);
                        ptr::write_unaligned(buf as *mut u64, (buf as u64) + 8);
                        let sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
                        ptr::copy_nonoverlapping(sid.as_ptr(), buf.add(8), 12);
                    }
                    println!("[nt] NtQueryInformationToken(h=0x{token_h:x}, class={class}=S-1-5-18) -> SUCCESS");
                    STATUS_SUCCESS
                }
                6 => {
                    // TokenDefaultDacl: PACL = NULL (8 bytes)
                    let needed = 8usize;
                    if !ret_len.is_null() {
                        unsafe { *ret_len = needed as u32 };
                    }
                    if buf.is_null() || len < needed {
                        return STATUS_BUFFER_TOO_SMALL_VAL;
                    }
                    unsafe { ptr::write_unaligned(buf as *mut u64, 0) };
                    println!("[nt] NtQueryInformationToken(h=0x{token_h:x}, TokenDefaultDacl) -> SUCCESS");
                    STATUS_SUCCESS
                }
                8 | 9 => {
                    // TokenType(8): 1=Primary, TokenImpersonationLevel(9): 2=SecurityImpersonation
                    let needed = 4usize;
                    if !ret_len.is_null() {
                        unsafe { *ret_len = needed as u32 };
                    }
                    if buf.is_null() || len < needed {
                        return STATUS_BUFFER_TOO_SMALL_VAL;
                    }
                    let val: u32 = if class == 8 { 1 } else { 2 };
                    unsafe { ptr::write_unaligned(buf as *mut u32, val) };
                    println!("[nt] NtQueryInformationToken(h=0x{token_h:x}, class={class}={val}) -> SUCCESS");
                    STATUS_SUCCESS
                }
                25 => {
                    // TokenIntegrityLevel: SID_AND_ATTRIBUTES (16B) + S-1-16-16384 System Mandatory Level (12B) = 28B
                    let needed = 28usize;
                    if !ret_len.is_null() {
                        unsafe { *ret_len = needed as u32 };
                    }
                    if buf.is_null() || len < needed {
                        return STATUS_BUFFER_TOO_SMALL_VAL;
                    }
                    unsafe {
                        ptr::write_bytes(buf, 0, needed);
                        ptr::write_unaligned(buf as *mut u64, (buf as u64) + 16);
                        ptr::write_unaligned(buf.add(8) as *mut u32, 0x0000_0060); // SE_GROUP_INTEGRITY|ENABLED
                        let sid: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x40, 0, 0]; // S-1-16-16384
                        ptr::copy_nonoverlapping(sid.as_ptr(), buf.add(16), 12);
                    }
                    println!("[nt] NtQueryInformationToken(h=0x{token_h:x}, TokenIntegrityLevel=System) -> SUCCESS");
                    STATUS_SUCCESS
                }
                12 => {
                    // TokenSessionId
                    if !ret_len.is_null() {
                        unsafe { *ret_len = 4 };
                    }
                    if buf.is_null() || len < 4 {
                        return STATUS_BUFFER_TOO_SMALL_VAL;
                    }
                    let sid: u32 = std::env::var("COLETITAS_SESSION_ID")
                        .ok()
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    unsafe { ptr::write_unaligned(buf as *mut u32, sid) };
                    println!("[nt] NtQueryInformationToken(h=0x{token_h:x}, TokenSessionId={sid}) -> SUCCESS");
                    STATUS_SUCCESS
                }
                18 | 20 => {
                    // TokenElevationType (1) / TokenElevation (1)
                    if !ret_len.is_null() {
                        unsafe { *ret_len = 4 };
                    }
                    if buf.is_null() || len < 4 {
                        return STATUS_BUFFER_TOO_SMALL_VAL;
                    }
                    unsafe { ptr::write_unaligned(buf as *mut u32, 1) };
                    STATUS_SUCCESS
                }
                10 => {
                    // TokenStatistics (56 bytes)
                    let needed = 56usize;
                    if !ret_len.is_null() {
                        unsafe { *ret_len = needed as u32 };
                    }
                    if buf.is_null() || len < needed {
                        return STATUS_BUFFER_TOO_SMALL_VAL;
                    }
                    unsafe {
                        ptr::write_bytes(buf, 0, needed);
                        ptr::write_unaligned(buf as *mut u64, 0x1001); // TokenId
                        ptr::write_unaligned(buf.add(8) as *mut u64, 0x3E7); // SYSTEM_LUID
                    }
                    STATUS_SUCCESS
                }
                _ => {
                    println!("[nt][STUB] NtQueryInformationToken(h=0x{token_h:x}, class={class}, len={len}) -> NOT_IMPLEMENTED");
                    STATUS_NOT_IMPLEMENTED
                }
            }
        }
        "NtSetInformationObject" => {
            println!(
                "[nt] NtSetInformationObject(handle=0x{:x}, class={}, len={}) -> SUCCESS",
                f.arg1, f.arg2, f.arg4
            );
            STATUS_SUCCESS
        }
        "NtInitializeNlsFiles" => {
            let out_base = f.arg1 as *mut u64;
            let out_lcid = f.arg2 as *mut u32;
            let out_size = f.arg3 as *mut u64;
            let nls_path = find_linux_path_ci(Path::new("/windows/Windows/System32"), &["locale.nls"]);
            if let Some(p) = nls_path {
                if let Ok(data) = fs::read(&p) {
                    let map_sz = (data.len() + 0xFFF) & !0xFFF;
                    if let Ok(mem) = unsafe {
                        mmap_anonymous(
                            ptr::null_mut(),
                            map_sz.max(0x1000),
                            ProtFlags::READ | ProtFlags::WRITE,
                            MapFlags::PRIVATE,
                        )
                    } {
                        unsafe {
                            ptr::copy_nonoverlapping(data.as_ptr(), mem as *mut u8, data.len());
                            if !out_base.is_null() {
                                *out_base = mem as u64;
                            }
                            if !out_lcid.is_null() {
                                *out_lcid = 0x0409;
                            }
                            if !out_size.is_null() {
                                *out_size = data.len() as u64;
                            }
                        }
                        println!(
                            "[nt] NtInitializeNlsFiles(locale.nls) -> base=0x{:x} size=0x{:x} lcid=0x0409 (SUCCESS)",
                            mem as usize, data.len()
                        );
                        return STATUS_SUCCESS;
                    }
                }
            }
            println!("[nt] NtInitializeNlsFiles -> OBJECT_NAME_NOT_FOUND");
            STATUS_OBJECT_NAME_NOT_FOUND
        }
        "NtGetNlsSectionPtr" => {
            let sec_type = f.arg1 as u32;
            let sec_data = f.arg2 as u32;
            let out_ptr = f.arg4 as *mut u64;
            let out_size = unsafe { f.stack_arg(0) } as *mut u32;
            let fname = match sec_type {
                11 => format!("c_{sec_data}.nls"),
                9 | 10 => "sortdefault.nls".to_string(),
                _ => "locale.nls".to_string(),
            };
            let p = find_linux_path_ci(Path::new("/windows/Windows/System32"), &[&fname])
                .or_else(|| find_linux_path_ci(Path::new("/windows/Windows/System32"), &["c_1252.nls"]));
            if let Some(path) = p {
                if let Ok(data) = fs::read(&path) {
                    let map_sz = (data.len() + 0xFFF) & !0xFFF;
                    if let Ok(mem) = unsafe {
                        mmap_anonymous(
                            ptr::null_mut(),
                            map_sz.max(0x1000),
                            ProtFlags::READ | ProtFlags::WRITE,
                            MapFlags::PRIVATE,
                        )
                    } {
                        unsafe {
                            ptr::copy_nonoverlapping(data.as_ptr(), mem as *mut u8, data.len());
                            if !out_ptr.is_null() {
                                *out_ptr = mem as u64;
                            }
                            if !out_size.is_null() {
                                *out_size = data.len() as u32;
                            }
                        }
                        println!(
                            "[nt] NtGetNlsSectionPtr(type={sec_type}, data={sec_data} => {}) -> base=0x{:x} size=0x{:x}",
                            path.display(), mem as usize, data.len()
                        );
                        return STATUS_SUCCESS;
                    }
                }
            }
            STATUS_OBJECT_NAME_NOT_FOUND
        }
        "NtQueryDefaultLocale" => {
            let out_lcid = f.arg2 as *mut u32;
            if !out_lcid.is_null() {
                unsafe { *out_lcid = 0x0409 }; // en-US
            }
            STATUS_SUCCESS
        }
        "NtQueryDefaultUILanguage" | "NtQueryInstallUILanguage" => {
            let out_lang = f.arg1 as *mut u16;
            if !out_lang.is_null() {
                unsafe { *out_lang = 0x0409 }; // en-US
            }
            STATUS_SUCCESS
        }
        "NtSetSecurityObject" => {
            println!(
                "[nt] NtSetSecurityObject(handle=0x{:x}, info=0x{:x}) -> SUCCESS",
                f.arg1, f.arg2
            );
            STATUS_SUCCESS
        }
        "NtQuerySecurityObject" => {
            let out_buf = f.arg3 as *mut u8;
            let len = f.arg4 as usize;
            let ret_len = unsafe { f.stack_arg(0) } as *mut u32;
            let needed = 20usize;
            if !ret_len.is_null() {
                unsafe { *ret_len = needed as u32 };
            }
            if out_buf.is_null() || len < needed {
                return 0xC000_0023u32 as i32; // STATUS_BUFFER_TOO_SMALL
            }
            unsafe {
                ptr::write_bytes(out_buf, 0, needed);
                ptr::write(out_buf, 1); // Revision = 1
                ptr::write_unaligned(out_buf.add(2) as *mut u16, 0x8000); // SE_SELF_RELATIVE
            }
            STATUS_SUCCESS
        }
        "NtSetDefaultHardErrorPort" | "NtRegisterThreadTerminatePort" => {
            println!("[nt] {name}(port=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtAllocateLocallyUniqueId" => {
            static NEXT_LUID: AtomicU64 = AtomicU64::new(0x1000);
            let out_luid = f.arg1 as *mut u64;
            let luid = NEXT_LUID.fetch_add(1, Ordering::Relaxed);
            if !out_luid.is_null() {
                unsafe { ptr::write_unaligned(out_luid, luid) };
            }
            println!("[nt] NtAllocateLocallyUniqueId -> 0x{luid:x} (SUCCESS)");
            STATUS_SUCCESS
        }
        "NtAdjustPrivilegesToken" => {
            let prev = unsafe { f.stack_arg(0) } as *mut u32;
            let ret_len = unsafe { f.stack_arg(1) } as *mut u32;
            if !prev.is_null() && f.arg4 >= 4 {
                unsafe { *prev = 0 };
            }
            if !ret_len.is_null() {
                unsafe { *ret_len = 4 };
            }
            println!("[nt] NtAdjustPrivilegesToken(token=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtCreateDirectoryObject" => {
            let obj = read_object_attr_name(f.arg3);
            let out_h = f.arg1 as *mut u64;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            if let Ok(mut dirs) = obj_dirs().lock() {
                dirs.insert(obj.to_ascii_lowercase(), h);
            }
            println!("[nt] NtCreateDirectoryObject(\"{obj}\") -> handle=0x{h:x}");
            STATUS_SUCCESS
        }
        "NtCreateSymbolicLinkObject" => {
            let obj = read_object_attr_name(f.arg3);
            let target = read_unicode_string(f.arg4).unwrap_or_else(|| "<null>".into());
            let out_h = f.arg1 as *mut u64;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            println!("[nt] NtCreateSymbolicLinkObject(\"{obj}\" -> \"{target}\") -> handle=0x{h:x}");
            STATUS_SUCCESS
        }
        "NtAlpcCreatePort" | "NtCreatePort" | "NtCreateWaitablePort" => {
            let obj = read_object_attr_name(f.arg2);
            let out_h = f.arg1 as *mut u64;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            println!("[nt] {name}(\"{obj}\") -> handle=0x{h:x}");
            crate::lpc::create_port(h, &obj)
        }
        "NtSerializeBoot" => {
            println!("[nt] NtSerializeBoot -> SUCCESS");
            STATUS_SUCCESS
        }
        "NtDisplayString" => {
            let text = read_unicode_string(f.arg1).unwrap_or_default();
            println!("[WIN7-SCREEN] {}", text.trim_end());
            STATUS_SUCCESS
        }
        "NtConnectPort" => {
            let out_h = f.arg1 as *mut u64;
            let port_name = read_unicode_string(f.arg2).unwrap_or_default();
            if port_name.eq_ignore_ascii_case(r"\SeRmCommandPort") {
                crate::lpc::start_srm_kernel_bridge();
            }
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            let conn_info = unsafe { f.stack_arg(2) } as *mut u8;
            let conn_len_ptr = unsafe { f.stack_arg(3) } as *mut u32;
            let clen = if !conn_len_ptr.is_null() {
                (unsafe { *conn_len_ptr } as usize).min(0x2000)
            } else {
                0
            };
            let conn_in = if !conn_info.is_null() && clen > 0 {
                unsafe { core::slice::from_raw_parts(conn_info, clen) }
            } else {
                &[]
            };
            // Si el cliente pasó PPORT_VIEW (arg4), crear/mapear archivo compartido /tmp/coletitas-lpcview-<pid>.bin ANTES de conectar
            let client_view = f.arg4 as *mut u8;
            let mut pre_mapped_view: Option<(usize, usize)> = None;
            if !client_view.is_null() {
                let vsz = unsafe { ptr::read_unaligned(client_view.add(0x18) as *const usize) };
                let map_sz = if vsz > 0 && vsz <= 0x10_0000 { (vsz + 0xFFF) & !0xFFF } else { 0x1_0000 };
                let vpath = PathBuf::from(format!("/tmp/coletitas-lpcview-{}.bin", std::process::id()));
                if let Ok(file) = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&vpath)
                {
                    let _ = file.set_len(map_sz as u64);
                    if let Ok(vb) = unsafe {
                        rustix::mm::mmap(ptr::null_mut(), map_sz, ProtFlags::READ | ProtFlags::WRITE, MapFlags::SHARED, &file, 0)
                    } {
                        pre_mapped_view = Some((vb as usize, map_sz));
                    }
                }
            }
            match crate::lpc::connect_port(h, &port_name, conn_in) {
                Ok((_, reply_bytes, server_view_base)) => {
                    if !out_h.is_null() {
                        unsafe { *out_h = h };
                    }
                    if !client_view.is_null() {
                        if let Some((vb, map_sz)) = pre_mapped_view {
                            let remote_vb = if server_view_base != 0 { server_view_base } else { vb as u64 };
                            unsafe {
                                ptr::write_unaligned(client_view.add(0x18) as *mut usize, map_sz);
                                ptr::write_unaligned(client_view.add(0x20) as *mut u64, vb as u64);
                                ptr::write_unaligned(client_view.add(0x28) as *mut u64, remote_vb);
                            }
                            println!("[lpc] ClientView sincronizada: local=0x{vb:x} remote=0x{remote_vb:x} size=0x{map_sz:x}");
                        }
                    }
                    let max_msg_ptr = unsafe { f.stack_arg(1) } as *mut u32;
                    if !max_msg_ptr.is_null() {
                        unsafe { *max_msg_ptr = 0x200 };
                    }
                    if !conn_info.is_null() && !reply_bytes.is_empty() && clen > 0 {
                        let n = reply_bytes.len().min(clen);
                        unsafe { ptr::copy_nonoverlapping(reply_bytes.as_ptr(), conn_info, n) };
                        if !conn_len_ptr.is_null() {
                            unsafe { *conn_len_ptr = n as u32 };
                        }
                    }
                    STATUS_SUCCESS
                }
                Err(st) => st,
            }
        }
        "NtAlpcConnectPort" => {
            let out_h = f.arg1 as *mut u64;
            let port_name = read_unicode_string(f.arg2).unwrap_or_default();
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            let conn_msg = unsafe { f.stack_arg(2) } as *mut u8;
            let conn_payload = if !conn_msg.is_null() {
                let dlen = (unsafe { ptr::read_unaligned(conn_msg as *const u16) } as usize).min(0x2000);
                if dlen > 0 {
                    unsafe { core::slice::from_raw_parts(conn_msg.add(40), dlen) }
                } else {
                    &[]
                }
            } else {
                &[]
            };
            match crate::lpc::connect_port(h, &port_name, conn_payload) {
                Ok((_, reply_bytes, _)) => {
                    if !out_h.is_null() {
                        unsafe { *out_h = h };
                    }
                    if !conn_msg.is_null() && !reply_bytes.is_empty() {
                        let n = reply_bytes.len().min(0x2000);
                        unsafe {
                            ptr::write_unaligned(conn_msg as *mut u16, n as u16);
                            ptr::write_unaligned(conn_msg.add(2) as *mut u16, (40 + n) as u16);
                            ptr::copy_nonoverlapping(reply_bytes.as_ptr(), conn_msg.add(40), n);
                        }
                    }
                    STATUS_SUCCESS
                }
                Err(st) => st,
            }
        }
        "NtAcceptConnectPort" => {
            let out_h = f.arg1 as *mut u64;
            let port_ctx = f.arg2;
            let conn_req = f.arg3 as *const u8;
            let accept = (f.arg4 & 0xFF) != 0;
            let comm_h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = comm_h };
            }
            // Si el servidor pasó ClientView (stack_arg(1)), dar una vista válida
            let client_view = unsafe { f.stack_arg(1) } as *mut u8;
            if !client_view.is_null() {
                if let Ok(vb) = unsafe {
                    mmap_anonymous(ptr::null_mut(), 0x1_0000, ProtFlags::READ | ProtFlags::WRITE, MapFlags::PRIVATE)
                } {
                    unsafe {
                        ptr::write_unaligned(client_view.add(0x08) as *mut usize, 0x1_0000);
                        ptr::write_unaligned(client_view.add(0x10) as *mut u64, vb as u64);
                    }
                }
            }
            crate::lpc::accept_connect_port(comm_h, port_ctx, conn_req, accept)
        }
        "NtAlpcAcceptConnectPort" => {
            let out_h = f.arg1 as *mut u64;
            let port_ctx = unsafe { f.stack_arg(1) };
            let conn_req = unsafe { f.stack_arg(2) } as *const u8;
            let accept = (unsafe { f.stack_arg(4) } & 0xFF) != 0;
            let comm_h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = comm_h };
            }
            crate::lpc::accept_connect_port(comm_h, port_ctx, conn_req, accept)
        }
        "NtAlpcOpenSenderProcess" => {
            let out_h = f.arg1 as *mut u64;
            let pm = f.arg3 as *const u8;
            let sender_pid = if !pm.is_null() {
                unsafe { ptr::read_unaligned(pm.add(0x08) as *const u64) as i32 }
            } else {
                std::process::id() as i32
            };
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            if let Ok(mut m) = child_pids().lock() {
                m.insert(h, sender_pid);
            }
            println!("[nt] NtAlpcOpenSenderProcess(port=0x{:x}, pid={sender_pid}) -> handle=0x{h:x}", f.arg2);
            STATUS_SUCCESS
        }
        "NtAlpcOpenSenderThread" => {
            let out_h = f.arg1 as *mut u64;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            println!("[nt] NtAlpcOpenSenderThread(port=0x{:x}) -> handle=0x{h:x}", f.arg2);
            STATUS_SUCCESS
        }
        "NtAlpcImpersonateClientOfPort" | "NtImpersonateClientOfPort" => {
            println!("[nt] {name}(port=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtListenPort" => crate::lpc::reply_wait_receive(f.arg1, ptr::null_mut(), ptr::null(), f.arg2 as *mut u8),
        "NtCompleteConnectPort" => crate::lpc::complete_connect_port(f.arg1),
        "NtReplyPort" => crate::lpc::send_reply_message(f.arg2 as *const u8),
        "NtReplyWaitReceivePort" | "NtReplyWaitReceivePortEx" => {
            crate::lpc::reply_wait_receive(f.arg1, f.arg2 as *mut u64, f.arg3 as *const u8, f.arg4 as *mut u8)
        }
        "NtAlpcSendWaitReceivePort" => {
            crate::lpc::alpc_send_wait_receive(
                f.arg1,
                f.arg3 as *const u8,
                unsafe { f.stack_arg(0) } as *mut u8,
                unsafe { f.stack_arg(1) } as *mut usize,
                unsafe { f.stack_arg(2) } as *mut u8,
            )
        }
        "NtDelayExecution" => {
            let interval_ptr = f.arg2 as *const i64;
            let ms = if !interval_ptr.is_null() {
                let raw = unsafe { ptr::read_unaligned(interval_ptr) };
                if raw < 0 {
                    ((-raw) as u64 / 10_000).min(1000)
                } else {
                    10
                }
            } else {
                10
            };
            std::thread::sleep(std::time::Duration::from_millis(ms));
            STATUS_SUCCESS
        }
        "NtQueryAttributesFile" => {
            let obj = read_object_attr_name(f.arg1);
            let out_info = f.arg2 as *mut u8;
            if let Some(lp) = nt_path_to_linux(&obj) {
                if !out_info.is_null() {
                    let is_dir = lp.is_dir();
                    unsafe {
                        ptr::write_bytes(out_info, 0, 40);
                        ptr::write_unaligned(
                            out_info.add(32) as *mut u32,
                            if is_dir { 0x10 } else { 0x80 },
                        );
                    }
                }
                println!("[nt] NtQueryAttributesFile(\"{obj}\") -> SUCCESS");
                STATUS_SUCCESS
            } else {
                println!("[nt] NtQueryAttributesFile(\"{obj}\") -> OBJECT_NAME_NOT_FOUND");
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtInitializeRegistry" => {
            println!("[nt] NtInitializeRegistry(boot=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtCreateKey" => {
            let out_h = f.arg1 as *mut u64;
            let (root, key_path) = read_object_attr_parts(f.arg3);
            let (eff_root, eff_path) = match root {
                0x0040_0010 => {
                    let sub = key_path.trim_start_matches('\\');
                    (0u64, if sub.is_empty() { r"\Registry\Machine".to_string() } else { format!(r"\Registry\Machine\{sub}") })
                }
                0x0040_0014 => {
                    let sub = key_path.trim_start_matches('\\');
                    (0u64, if sub.is_empty() { r"\Registry\User".to_string() } else { format!(r"\Registry\User\{sub}") })
                }
                0x0040_0018 => {
                    let sub = key_path.trim_start_matches('\\');
                    (0u64, if sub.is_empty() { r"\Registry".to_string() } else { format!(r"\Registry\{sub}") })
                }
                _ => (root, key_path.clone()),
            };
            let disp_ptr = unsafe { f.stack_arg(2) } as *mut u32;
            if let Some((raw_h, resolved, disp)) = registry::create_key(to_raw_reg_h(eff_root), &eff_path) {
                let h = to_user_reg_h(raw_h);
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                if !disp_ptr.is_null() {
                    unsafe { *disp_ptr = disp };
                }
                let np = norm_reg_overlay_path(&resolved);
                if let Ok(mut pm) = reg_overlay_paths().lock() {
                    pm.entry(np.clone()).or_default();
                }
                if let Ok(mut hm) = reg_overlay_handles().lock() {
                    hm.insert(h, np);
                }
                println!("[nt] NtCreateKey(\"{resolved}\") -> handle=0x{h:x} disp={disp}");
                STATUS_SUCCESS
            } else {
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtSetValueKey" => {
            let handle = f.arg1;
            let val_name = read_unicode_string(f.arg2).unwrap_or_default();
            let data_type = f.arg4 as u32;
            let data_ptr = unsafe { f.stack_arg(0) } as *const u8;
            let data_size = (unsafe { f.stack_arg(1) } as u32) as usize;
            let data = if !data_ptr.is_null() && data_size > 0 {
                unsafe { core::slice::from_raw_parts(data_ptr, data_size).to_vec() }
            } else {
                Vec::new()
            };
            if let Some(kp) = reg_overlay_handles().lock().ok().and_then(|hm| hm.get(&handle).cloned()) {
                if let Ok(mut pm) = reg_overlay_paths().lock() {
                    pm.entry(kp).or_default().insert(val_name.to_ascii_lowercase(), (data_type, data.clone()));
                }
            }
            registry::set_value(to_raw_reg_h(handle), val_name.clone(), data_type, data);
            println!(
                "[nt] NtSetValueKey(h=0x{handle:x}, \"{val_name}\", type={data_type}, len={data_size}) -> SUCCESS"
            );
            STATUS_SUCCESS
        }
        "NtDeleteValueKey" => {
            let handle = f.arg1;
            let val_name = read_unicode_string(f.arg2).unwrap_or_default();
            registry::delete_value(to_raw_reg_h(handle), &val_name);
            println!("[nt] NtDeleteValueKey(h=0x{handle:x}, \"{val_name}\") -> SUCCESS");
            STATUS_SUCCESS
        }
        "NtOpenDirectoryObject" => {
            let obj = read_object_attr_name(f.arg3);
            let out_h = f.arg1 as *mut u64;
            let found = obj_dirs()
                .lock()
                .ok()
                .and_then(|m| m.get(&obj.to_ascii_lowercase()).copied());
            if let Some(h) = found {
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                println!("[nt] NtOpenDirectoryObject(\"{obj}\") -> handle=0x{h:x}");
                STATUS_SUCCESS
            } else {
                println!("[nt] NtOpenDirectoryObject(\"{obj}\") -> OBJECT_NAME_NOT_FOUND");
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtCreateNamedPipeFile" => {
            let out_h = f.arg1 as *mut u64;
            let obj = read_object_attr_name(f.arg3);
            let iosb = f.arg4 as *mut u64;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            if !iosb.is_null() {
                unsafe {
                    ptr::write_unaligned(iosb, 0);
                    ptr::write_unaligned(iosb.add(1), 2); // FILE_CREATED
                }
            }
            println!("[nt] NtCreateNamedPipeFile(\"{obj}\") -> handle=0x{h:x}");
            STATUS_SUCCESS
        }
        "NtFsControlFile" => {
            let file_h = f.arg1;
            let event_h = f.arg2;
            let iosb = unsafe { f.stack_arg(0) } as *mut u64;
            let fsctl = unsafe { f.stack_arg(1) } as u32;
            let st = if fsctl == 0x0011_0008 {
                // FSCTL_PIPE_LISTEN: no client connected yet -> STATUS_PENDING
                if !iosb.is_null() {
                    unsafe {
                        ptr::write_unaligned(iosb, 0x0000_0103); // STATUS_PENDING
                        ptr::write_unaligned(iosb.add(1), 0);
                    }
                }
                0x0000_0103_i32
            } else {
                if !iosb.is_null() {
                    unsafe {
                        ptr::write_unaligned(iosb, 0);
                        ptr::write_unaligned(iosb.add(1), 0);
                    }
                }
                if event_h != 0 {
                    set_event_state(event_h, true);
                }
                STATUS_SUCCESS
            };
            println!("[nt] NtFsControlFile(h=0x{file_h:x}, fsctl=0x{fsctl:08x}) -> 0x{:08x}", st as u32);
            st
        }
        "NtDeviceIoControlFile" => {
            let file_h = f.arg1;
            let event_h = f.arg2;
            let iosb = unsafe { f.stack_arg(0) } as *mut u64;
            let ioctl = unsafe { f.stack_arg(1) } as u32;
            let in_buf = unsafe { f.stack_arg(2) } as *const u8;
            let in_len = (unsafe { f.stack_arg(3) } as u32) as usize;
            let out_buf = unsafe { f.stack_arg(4) } as *mut u8;
            let out_len = (unsafe { f.stack_arg(5) } as u32) as usize;
            let mut info: u64 = 0;
            match ioctl {
                0x0039_0004 | 0x0039_0008 => {
                    // IOCTL_KSEC_RNG / IOCTL_KSEC_RNG_REKEY (RANDOM_FILL_BUFFER)
                    if !out_buf.is_null() && out_len > 0 {
                        let slice = unsafe { std::slice::from_raw_parts_mut(out_buf, out_len) };
                        if let Ok(mut urand) = std::fs::File::open("/dev/urandom") {
                            use std::io::Read;
                            let _ = urand.read_exact(slice);
                        } else {
                            for (i, b) in slice.iter_mut().enumerate() {
                                *b = (i as u8).wrapping_mul(0x5B).wrapping_add(0x3D);
                            }
                        }
                        info = out_len as u64;
                    }
                    println!("[nt] NtDeviceIoControlFile(h=0x{file_h:x}, KSEC_RNG=0x{ioctl:08x}, out={out_len}) -> SUCCESS");
                }
                0x0039_000e | 0x0039_0012 | 0x0039_0016 | 0x0039_001a | 0x0039_001e | 0x0039_0022 => {
                    // IOCTL_KSEC_ENCRYPT_MEMORY* / IOCTL_KSEC_DECRYPT_MEMORY*
                    let n = in_len.min(out_len);
                    if !in_buf.is_null() && !out_buf.is_null() && n > 0 {
                        unsafe {
                            if in_buf as *mut u8 != out_buf {
                                ptr::copy(in_buf, out_buf, n);
                            }
                            for i in 0..n {
                                *out_buf.add(i) ^= 0xA5;
                            }
                        }
                        info = n as u64;
                    }
                    println!("[nt] NtDeviceIoControlFile(h=0x{file_h:x}, KSEC_CRYPT=0x{ioctl:08x}, len={n}) -> SUCCESS");
                }
                0x0039_8000 => {
                    // IOCTL_KSEC_CONNECT_LSA / REGISTER_LSA_PROCESS
                    println!("[nt] NtDeviceIoControlFile(h=0x{file_h:x}, KSEC_CONNECT_LSA) -> SUCCESS");
                }
                _ => {
                    println!("[nt] NtDeviceIoControlFile(h=0x{file_h:x}, ioctl=0x{ioctl:08x}, in={in_len}, out={out_len}) -> SUCCESS");
                }
            }
            if !iosb.is_null() {
                unsafe {
                    ptr::write_unaligned(iosb, 0);
                    ptr::write_unaligned(iosb.add(1), info);
                }
            }
            if event_h != 0 {
                set_event_state(event_h, true);
            }
            STATUS_SUCCESS
        }
        "NtCreateFile" | "NtOpenFile" => {
            let (root, rel_name) = read_object_attr_parts(f.arg3);
            let display_obj = read_object_attr_name(f.arg3);
            let lower = rel_name.to_ascii_lowercase();
            let is_virt_dev = root == 0
                && (lower.starts_with(r"\device\namedpipe")
                    || lower.starts_with(r"\device\mailslot")
                    || lower == r"\device\ksecdd"
                    || lower == r"\device\cng");
            let linux_path = if is_virt_dev {
                None
            } else if root != 0 {
                let parent = file_handles()
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&root).cloned());
                parent.and_then(|p| {
                    let parts: Vec<&str> = rel_name.split('\\').filter(|s| !s.is_empty()).collect();
                    find_linux_path_ci(&p, &parts)
                })
            } else {
                nt_path_to_linux(&rel_name)
            };
            if is_virt_dev || linux_path.is_some() {
                let out_h = f.arg1 as *mut u64;
                let iosb = f.arg4 as *mut u64;
                let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                if !iosb.is_null() {
                    unsafe {
                        ptr::write_unaligned(iosb, 0);
                        ptr::write_unaligned(iosb.add(1), 1);
                    }
                }
                if let Some(lp) = linux_path {
                    println!("[nt] {name}(\"{display_obj}\" => {}) -> handle=0x{h:x}", lp.display());
                    if let Ok(mut fh) = file_handles().lock() {
                        fh.insert(h, lp);
                    }
                } else {
                    println!("[nt] {name}(\"{display_obj}\") -> handle=0x{h:x}");
                }
                STATUS_SUCCESS
            } else if name == "NtCreateFile" && root == 0 {
                let create_disp = unsafe { f.stack_arg(3) } as u32;
                let create_opts = unsafe { f.stack_arg(4) } as u32;
                let can_create = matches!(create_disp, 0 | 2 | 3 | 5);
                let is_dir = (create_opts & 0x01) != 0;
                let stripped = rel_name
                    .strip_prefix(r"\??\C:\")
                    .or_else(|| rel_name.strip_prefix(r"\??\c:\"))
                    .or_else(|| rel_name.strip_prefix(r"\SystemRoot\").map(|s| s));
                let target_lp = if let Some(s) = stripped {
                    let is_sysroot = rel_name.starts_with(r"\SystemRoot\");
                    let rel_unix = s.replace('\\', "/");
                    if is_sysroot {
                        Some(PathBuf::from("/windows/Windows").join(rel_unix))
                    } else {
                        Some(PathBuf::from("/windows").join(rel_unix))
                    }
                } else {
                    None
                };
                if can_create && is_dir && let Some(lp) = target_lp {
                    let _ = std::fs::create_dir_all(&lp);
                    let out_h = f.arg1 as *mut u64;
                    let iosb = f.arg4 as *mut u64;
                    let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                    if !out_h.is_null() {
                        unsafe { *out_h = h };
                    }
                    if !iosb.is_null() {
                        unsafe {
                            ptr::write_unaligned(iosb, 0);
                            ptr::write_unaligned(iosb.add(1), 2); // FILE_CREATED
                        }
                    }
                    println!("[nt] NtCreateFile(\"{display_obj}\" => {} [DIR CREATED]) -> handle=0x{h:x}", lp.display());
                    if let Ok(mut fh) = file_handles().lock() {
                        fh.insert(h, lp);
                    }
                    STATUS_SUCCESS
                } else {
                    println!("[nt][STUB] {name}(\"{display_obj}\") -> OBJECT_NAME_NOT_FOUND");
                    STATUS_OBJECT_NAME_NOT_FOUND
                }
            } else {
                println!("[nt][STUB] {name}(\"{display_obj}\") -> OBJECT_NAME_NOT_FOUND");
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtCreateSection" => {
            let obj = read_object_attr_name(f.arg3);
            let max_size_ptr = f.arg4 as *const u64;
            let req_max = if !max_size_ptr.is_null() {
                unsafe { ptr::read_unaligned(max_size_ptr) }
            } else {
                0
            };
            let sec_len = ((req_max.max(0x1_0000).min(64 * 1024 * 1024)) + 0xFFF) & !0xFFF;
            let alloc_attrs = unsafe { f.stack_arg(1) } as u32;
            let file_h = unsafe { f.stack_arg(2) } & !3;
            let out_h = f.arg1 as *mut u64;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            if let Ok(mut secs) = sections().lock() {
                secs.insert(h, (file_h, alloc_attrs));
            }
            if file_h == 0 {
                let sec_path = if !obj.is_empty() && obj != "<null>" && obj != "<unnamed>" {
                    crate::lpc::named_section_path(&obj)
                } else {
                    PathBuf::from(format!("/tmp/coletitas-sec-{}-{h:x}.bin", std::process::id()))
                };
                if let Ok(file) = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&sec_path)
                {
                    let _ = file.set_len(sec_len);
                    if let Ok(mut ss) = shared_sections().lock() {
                        ss.insert(h, sec_path);
                    }
                }
            }
            println!("[nt] NtCreateSection(\"{obj}\", max=0x{sec_len:x}, file=0x{file_h:x}, attrs=0x{alloc_attrs:x}) -> handle=0x{h:x}");
            STATUS_SUCCESS
        }
        "NtMakeTemporaryObject" => {
            println!("[nt] NtMakeTemporaryObject(h=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtMapViewOfSection" => nt_map_view_of_section(f),
        "NtUnmapViewOfSection" => {
            println!("[nt] NtUnmapViewOfSection(base=0x{:x}) -> SUCCESS", f.arg2);
            STATUS_SUCCESS
        }
        "NtQuerySection" => {
            let sec_h = f.arg1;
            let class = f.arg2 as u32;
            let buf = f.arg3 as *mut u8;
            let len = f.arg4 as usize;
            let ret_len = unsafe { f.stack_arg(0) } as *mut u32;
            match class {
                0 => {
                    // SectionBasicInformation (24 bytes: BaseAddress, AllocationAttributes, MaximumSize)
                    if !ret_len.is_null() {
                        unsafe { *ret_len = 24 };
                    }
                    if !buf.is_null() && len >= 24 {
                        let sz = shared_sections()
                            .lock()
                            .ok()
                            .and_then(|m| m.get(&sec_h).and_then(|p| fs::metadata(p).ok().map(|md| md.len())))
                            .unwrap_or(0x10_0000);
                        unsafe {
                            ptr::write_bytes(buf, 0, 24);
                            ptr::write_unaligned(buf.add(8) as *mut u32, 0x0800_0000); // SEC_COMMIT
                            ptr::write_unaligned(buf.add(16) as *mut u64, sz);
                        }
                    }
                    println!("[nt] NtQuerySection(h=0x{sec_h:x}, SectionBasicInformation) -> SUCCESS");
                    STATUS_SUCCESS
                }
                2 => {
                    // SectionOriginalBaseInformation (8 bytes)
                    if !ret_len.is_null() {
                        unsafe { *ret_len = 8 };
                    }
                    if !buf.is_null() && len >= 8 {
                        let orig = section_orig_bases()
                            .lock()
                            .ok()
                            .and_then(|m| m.get(&sec_h).copied())
                            .unwrap_or(0);
                        unsafe { ptr::write_unaligned(buf as *mut u64, orig) };
                    }
                    STATUS_SUCCESS
                }
                _ => {
                    println!("[nt][STUB] NtQuerySection(h=0x{sec_h:x}, class={class}, len={len}) -> NOT_IMPLEMENTED");
                    STATUS_NOT_IMPLEMENTED
                }
            }
        }
        "NtSetSystemInformation" => {
            let class = f.arg1 as u32;
            if class == 38 {
                // SystemExtendServiceTableInformation -> carga de win32k.sys!
                let path = read_unicode_string(f.arg2).unwrap_or_else(|| "<win32k>".into());
                println!("[nt][WIN32K] NtSetSystemInformation(ExtendServiceTable: \"{path}\") -> SUCCESS");
            } else {
                println!("[nt] NtSetSystemInformation(class={class}) -> SUCCESS");
            }
            STATUS_SUCCESS
        }
        "NtOpenSection" => {
            let obj = read_object_attr_name(f.arg3);
            let sec_path = crate::lpc::named_section_path(&obj);
            if sec_path.exists() {
                let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                let out_h = f.arg1 as *mut u64;
                if !out_h.is_null() {
                    unsafe { *out_h = h };
                }
                if let Ok(mut secs) = sections().lock() {
                    secs.insert(h, (0, 0x0800_0000));
                }
                if let Ok(mut ss) = shared_sections().lock() {
                    ss.insert(h, sec_path.clone());
                }
                println!("[nt] NtOpenSection(\"{obj}\" => {}) -> handle=0x{h:x} (REAL SHARED)", sec_path.display());
                STATUS_SUCCESS
            } else {
                println!("[nt][STUB] NtOpenSection(\"{obj}\") -> OBJECT_NAME_NOT_FOUND");
                STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        "NtResumeThread" => {
            let h = f.arg1;
            let prev = f.arg2 as *mut u32;
            if !prev.is_null() {
                unsafe { *prev = 1 };
            }
            let pending = suspended_threads().lock().ok().and_then(|mut m| m.remove(&h));
            if let Some((start, param, peb, win_tid)) = pending {
                println!("[nt] NtResumeThread(handle=0x{h:x}) -> lanzando hilo Win64 0x{start:x} (tid=0x{win_tid:x})");
                spawn_win64_thread(start, param, peb, win_tid);
            } else {
                println!("[nt] NtResumeThread(handle=0x{h:x}) -> SUCCESS");
            }
            STATUS_SUCCESS
        }
        "NtOpenThread" => {
            let out_h = f.arg1 as *mut u64;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            println!("[nt] NtOpenThread(cid=0x{:x}) -> handle=0x{h:x}", f.arg4);
            STATUS_SUCCESS
        }
        "NtCreateThreadEx" => {
            let out_h = f.arg1 as *mut u64;
            let start_routine = unsafe { f.stack_arg(0) } as usize;
            let arg = unsafe { f.stack_arg(1) } as usize;
            let create_flags = unsafe { f.stack_arg(2) } as u32;
            let attr_list = unsafe { f.stack_arg(6) } as *const u8;
            let h = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
            if !out_h.is_null() {
                unsafe { *out_h = h };
            }
            let peb_cur: usize;
            unsafe {
                core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb_cur, options(nostack, readonly));
            }
            let pre_teb = unsafe {
                mmap_anonymous(
                    ptr::null_mut(),
                    0x2000,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::PRIVATE,
                )
                .ok()
                .map(|p| p as *mut u8)
            };
            if let Some(teb_ptr) = pre_teb {
                let pid = std::process::id() as u64;
                unsafe {
                    ptr::write_unaligned(teb_ptr.add(0x00) as *mut u64, u64::MAX);
                    ptr::write_unaligned(teb_ptr.add(0x30) as *mut u64, teb_ptr as u64);
                    ptr::write_unaligned(teb_ptr.add(0x40) as *mut u64, pid);
                    ptr::write_unaligned(teb_ptr.add(0x48) as *mut u64, h);
                    ptr::write_unaligned(teb_ptr.add(0x60) as *mut u64, peb_cur as u64);
                }
                if let Ok(mut tm) = thread_tebs().lock() {
                    tm.insert(h, teb_ptr as usize);
                }
            }
            if !attr_list.is_null() {
                let total_len = unsafe { ptr::read_unaligned(attr_list as *const usize) };
                if total_len >= 8 + 32 && total_len <= 4096 {
                    let count = (total_len - 8) / 32;
                    for i in 0..count {
                        let entry = unsafe { attr_list.add(8 + i * 32) };
                        let attr = unsafe { ptr::read_unaligned(entry as *const u64) };
                        let val = unsafe { ptr::read_unaligned(entry.add(16) as *const u64) };
                        if attr == 0x10003 && val != 0 {
                            let cid = val as *mut u64;
                            let pid = std::process::id() as u64;
                            unsafe {
                                ptr::write_unaligned(cid, pid);
                                ptr::write_unaligned(cid.add(1), h);
                            }
                        } else if (attr & 0xFFFF) == 4 && val != 0 {
                            // PS_ATTRIBUTE_TEB_ADDRESS (0x10004)
                            if let Some(teb_ptr) = pre_teb {
                                unsafe { ptr::write_unaligned(val as *mut u64, teb_ptr as u64) };
                            }
                        }
                    }
                }
            }
            let peb: usize;
            unsafe {
                core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, readonly));
            }
            let suspended = (create_flags & 1) != 0;
            println!(
                "[nt] NtCreateThreadEx(start=0x{start_routine:x}, arg=0x{arg:x}, flags=0x{create_flags:x}) -> handle=0x{h:x}"
            );
            if start_routine != 0 {
                if suspended {
                    if let Ok(mut map) = suspended_threads().lock() {
                        map.insert(h, (start_routine, arg, peb, h));
                    }
                } else {
                    spawn_win64_thread(start_routine, arg, peb, h);
                }
            }
            STATUS_SUCCESS
        }
        "NtWaitForSingleObject" => {
            let h = f.arg1;
            let maybe_pid = child_pids().lock().ok().and_then(|m| m.get(&h).copied());
            if let Some(pid) = maybe_pid {
                println!("[nt] NtWaitForSingleObject(child_proc=0x{h:x}, pid={pid}) -> esperando...");
                let mut wstatus: i32 = 0;
                let ret: i64;
                unsafe {
                    core::arch::asm!(
                        "syscall",
                        in("rax") 61_u64, // SYS_wait4
                        in("rdi") pid as i64,
                        in("rsi") &mut wstatus as *mut i32,
                        in("rdx") 0_u64,
                        in("r10") 0_u64,
                        lateout("rax") ret,
                        out("rcx") _,
                        out("r11") _,
                    );
                }
                if ret == -10 {
                    // -ECHILD (proceso nieto, ej. csrss.exe): esperar mientras siga vivo con kill(pid, 0)
                    loop {
                        let kret: i64;
                        unsafe {
                            core::arch::asm!(
                                "syscall",
                                in("rax") 62_u64, // SYS_kill
                                in("rdi") pid as i64,
                                in("rsi") 0_i64,
                                lateout("rax") kret,
                                out("rcx") _,
                                out("r11") _,
                            );
                        }
                        if kret == -3 {
                            break; // -ESRCH: proceso realmente murió
                        }
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                }
                println!("[nt] NtWaitForSingleObject(child_proc=0x{h:x}, pid={pid}) -> hijo terminó (wstatus=0x{wstatus:x})");
                STATUS_SUCCESS
            } else if remote_dup_handles().lock().ok().map(|s| s.contains(&h)).unwrap_or(false) {
                println!("[nt] NtWaitForSingleObject(remote_dup=0x{h:x}) -> esperando proceso remoto (parked)");
                loop {
                    std::thread::park();
                }
            } else if let Some(pair) = event_sync().lock().ok().and_then(|m| m.get(&h).cloned()) {
                let timeout_ptr = f.arg3 as *const i64;
                let timeout_dur: Option<std::time::Duration> = if !timeout_ptr.is_null() {
                    let raw = unsafe { ptr::read_unaligned(timeout_ptr) };
                    if raw < 0 {
                        Some(std::time::Duration::from_nanos(((-raw) as u64).saturating_mul(100)))
                    } else if raw == 0 {
                        Some(std::time::Duration::ZERO)
                    } else {
                        Some(std::time::Duration::from_secs(15))
                    }
                } else {
                    None
                };
                let (lock, cv) = &*pair;
                let mut st = lock.lock().unwrap();
                let start = std::time::Instant::now();
                let mut timed_out = false;
                let shared_path = shared_events().lock().ok().and_then(|m| m.get(&h).cloned());
                while !st.0 {
                    if let Some(ref sp) = shared_path {
                        if std::fs::read(sp).ok().and_then(|b| b.first().copied()).unwrap_or(0) != 0 {
                            st.0 = true;
                            break;
                        }
                    }
                    if let Some(limit) = timeout_dur {
                        let elapsed = start.elapsed();
                        if elapsed >= limit {
                            timed_out = true;
                            break;
                        }
                        let rem = (limit - elapsed).min(std::time::Duration::from_millis(10));
                        let (guard, _res) = cv.wait_timeout(st, rem).unwrap();
                        st = guard;
                    } else {
                        let (guard, _res) = cv.wait_timeout(st, std::time::Duration::from_millis(10)).unwrap();
                        st = guard;
                    }
                }
                if !timed_out {
                    if st.1 {
                        st.0 = false; // auto-reset SynchronizationEvent
                        if let Some(ref sp) = shared_path {
                            let _ = std::fs::write(sp, [0u8]);
                        }
                    }
                    STATUS_SUCCESS
                } else {
                    0x0000_0102_i32 // STATUS_TIMEOUT
                }
            } else if let Some(sp) = shared_events().lock().ok().and_then(|m| m.get(&h).cloned()) {
                let timeout_ptr = f.arg3 as *const i64;
                let timeout_dur: Option<std::time::Duration> = if !timeout_ptr.is_null() {
                    let raw = unsafe { ptr::read_unaligned(timeout_ptr) };
                    if raw < 0 {
                        Some(std::time::Duration::from_nanos(((-raw) as u64).saturating_mul(100)))
                    } else if raw == 0 {
                        Some(std::time::Duration::ZERO)
                    } else {
                        Some(std::time::Duration::from_secs(15))
                    }
                } else {
                    None
                };
                let alertable = (f.arg2 & 0xFF) != 0;
                let cur_tid = current_win_tid();
                let start = std::time::Instant::now();
                loop {
                    if alertable && consume_thread_alert(cur_tid) {
                        break 0x0000_0101_i32; // STATUS_ALERTED
                    }
                    if std::fs::read(&sp).ok().and_then(|b| b.first().copied()).unwrap_or(0) != 0 {
                        break STATUS_SUCCESS;
                    }
                    if let Some(limit) = timeout_dur {
                        if start.elapsed() >= limit {
                            break 0x0000_0102_i32; // STATUS_TIMEOUT
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            } else {
                println!("[nt] NtWaitForSingleObject(handle=0x{h:x}, to=0x{:x}) -> SUCCESS", f.arg3);
                STATUS_SUCCESS
            }
        }
        "NtAlertThread" => {
            let th = if f.arg1 == u64::MAX - 1 { current_win_tid() } else { f.arg1 };
            if let Ok(mut m) = thread_alerts().lock() {
                m.insert(th, true);
            }
            println!("[nt] NtAlertThread(handle=0x{th:x}) -> SUCCESS");
            STATUS_SUCCESS
        }
        "NtTestAlert" => {
            let tid = current_win_tid();
            if consume_thread_alert(tid) {
                println!("[nt] NtTestAlert(tid=0x{tid:x}) -> STATUS_ALERTED");
                0x0000_0101_i32 // STATUS_ALERTED
            } else {
                STATUS_SUCCESS
            }
        }
        "NtWaitForMultipleObjects" => {
            let count = (f.arg1 as usize).min(64);
            let handles_ptr = f.arg2 as *const u64;
            let wait_type = f.arg3 as u32; // 0 = WaitAll, 1 = WaitAny
            let alertable = (f.arg4 & 0xFF) != 0;
            let cur_tid = current_win_tid();
            let timeout_ptr = unsafe { f.stack_arg(0) } as *const i64;
            let mut handles = Vec::with_capacity(count);
            if !handles_ptr.is_null() {
                for i in 0..count {
                    handles.push(unsafe { ptr::read_unaligned(handles_ptr.add(i)) });
                }
            }
            let max_wait_ms: u64 = if !timeout_ptr.is_null() {
                let raw = unsafe { ptr::read_unaligned(timeout_ptr) };
                if raw < 0 {
                    ((-raw) as u64 / 10_000).min(15_000)
                } else if raw == 0 {
                    0
                } else {
                    15_000
                }
            } else {
                15_000
            };
            println!(
                "[nt] NtWaitForMultipleObjects(count={count}, handles={handles:x?}, wait_type={wait_type}, max_ms={max_wait_ms})"
            );
            let start = std::time::Instant::now();
            loop {
                if alertable && consume_thread_alert(cur_tid) {
                    println!("[nt] NtWaitForMultipleObjects(tid=0x{cur_tid:x}) -> STATUS_ALERTED");
                    break 0x0000_0101_i32; // STATUS_ALERTED
                }
                let mut all_ready = true;
                let mut first_ready: Option<usize> = None;
                for (idx, &h) in handles.iter().enumerate() {
                    let mut ready = false;
                    if let Some(pid) = child_pids().lock().ok().and_then(|m| m.get(&h).copied()) {
                        let mut wstatus: i32 = 0;
                        let ret: i64;
                        unsafe {
                            core::arch::asm!(
                                "syscall",
                                in("rax") 61_u64, // SYS_wait4
                                in("rdi") pid as i64,
                                in("rsi") &mut wstatus as *mut i32,
                                in("rdx") 1_u64, // WNOHANG
                                in("r10") 0_u64,
                                lateout("rax") ret,
                                out("rcx") _,
                                out("r11") _,
                            );
                        }
                        if ret > 0 || ret == -10 {
                            // child exited or already reaped (ECHILD)
                            ready = true;
                        }
                    } else if let Some(sig) = try_consume_event(h) {
                        if sig {
                            ready = true;
                        }
                    } else if let Some(opt_dl) = timer_deadlines().lock().ok().and_then(|m| m.get(&h).copied()) {
                        if let Some(dl) = opt_dl {
                            if std::time::Instant::now() >= dl {
                                ready = true;
                            }
                        }
                    }
                    if ready {
                        if first_ready.is_none() {
                            first_ready = Some(idx);
                        }
                    } else {
                        all_ready = false;
                    }
                }
                if wait_type == 1 {
                    if let Some(idx) = first_ready {
                        println!("[nt] NtWaitForMultipleObjects -> WAIT_{idx} (handle=0x{:x})", handles[idx]);
                        break idx as i32;
                    }
                } else if all_ready {
                    println!("[nt] NtWaitForMultipleObjects -> WAIT_0 (all ready)");
                    break STATUS_SUCCESS;
                }
                if start.elapsed().as_millis() as u64 >= max_wait_ms {
                    println!("[nt] NtWaitForMultipleObjects -> STATUS_TIMEOUT");
                    break 0x0000_0102_i32; // STATUS_TIMEOUT
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        "NtCreateUserProcess" => {
            let out_proc = f.arg1 as *mut u64;
            let out_thread = f.arg2 as *mut u64;
            let pflags = unsafe { f.stack_arg(2) } as u32;
            let tflags = unsafe { f.stack_arg(3) } as u32;
            let params_ptr = unsafe { f.stack_arg(4) };
            let create_info = unsafe { f.stack_arg(5) } as *mut u8;
            let attr_list = unsafe { f.stack_arg(6) } as *const u8;

            let mut img_attr: Option<String> = None;
            let mut client_id_ptr: *mut u64 = ptr::null_mut();
            let mut image_info_ptr: *mut u8 = ptr::null_mut();

            if !attr_list.is_null() {
                let total_len = unsafe { ptr::read_unaligned(attr_list as *const usize) };
                if total_len >= 8 + 32 && total_len <= 4096 {
                    let count = (total_len - 8) / 32;
                    for i in 0..count {
                        let entry = unsafe { attr_list.add(8 + i * 32) };
                        let attr = unsafe { ptr::read_unaligned(entry as *const u64) };
                        let size = unsafe { ptr::read_unaligned(entry.add(8) as *const usize) };
                        let val = unsafe { ptr::read_unaligned(entry.add(16) as *const u64) };
                        if attr == 0x20005 && val != 0 && size >= 2 && size <= 1024 {
                            // PS_ATTRIBUTE_IMAGE_NAME
                            let slice = unsafe {
                                core::slice::from_raw_parts(val as *const u16, size / 2)
                            };
                            img_attr = Some(
                                String::from_utf16_lossy(slice)
                                    .trim_end_matches('\0')
                                    .to_string(),
                            );
                        } else if attr == 0x10003 && val != 0 {
                            // PS_ATTRIBUTE_CLIENT_ID
                            client_id_ptr = val as *mut u64;
                        } else if (attr & 0xFFFF) == 6 && val != 0 && size >= 64 {
                            // PS_ATTRIBUTE_IMAGE_INFO (SECTION_IMAGE_INFORMATION, 64 bytes)
                            image_info_ptr = val as *mut u8;
                        }
                    }
                }
            }

            let params_img = if params_ptr != 0 {
                read_unicode_string(params_ptr + 0x60).unwrap_or_default()
            } else {
                String::new()
            };
            let params_cmd = if params_ptr != 0 {
                read_unicode_string(params_ptr + 0x70).unwrap_or_default()
            } else {
                String::new()
            };

            let is_clone = img_attr.is_none() && (pflags & 0x80) != 0;
            if is_clone {
                println!(
                    "[nt][CLONE] NtCreateUserProcess(pflags=0x{pflags:x}, tflags=0x{tflags:x}, params_img=\"{params_img}\", cmd=\"{params_cmd}\") -> fork()"
                );
                let pid: i64;
                unsafe {
                    core::arch::asm!(
                        "syscall",
                        in("rax") 57_u64, // SYS_fork
                        lateout("rax") pid,
                        out("rcx") _,
                        out("r11") _,
                    );
                }
                if pid < 0 {
                    eprintln!("[nt][CLONE] SYS_fork falló: {pid}");
                    STATUS_NOT_IMPLEMENTED
                } else if pid == 0 {
                    // Hijo clonado: actualizar TEB->ClientId y devolver STATUS_PROCESS_CLONED
                    let new_pid = std::process::id() as u64;
                    unsafe {
                        let teb: *mut u8;
                        core::arch::asm!("mov {}, gs:[0x30]", out(reg) teb, options(nostack, readonly));
                        ptr::write_unaligned(teb.add(0x40) as *mut u64, new_pid);
                        ptr::write_unaligned(teb.add(0x48) as *mut u64, new_pid);
                    }
                    println!("[nt][CLONE][CHILD pid={new_pid}] Retornando STATUS_PROCESS_CLONED (0x129)!");
                    STATUS_PROCESS_CLONED
                } else {
                    // Padre: entregar handles + CLIENT_ID + PsCreateSuccess
                    let ph = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                    let th = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                    if !out_proc.is_null() {
                        unsafe { *out_proc = ph };
                    }
                    if !out_thread.is_null() {
                        unsafe { *out_thread = th };
                    }
                    if !client_id_ptr.is_null() {
                        unsafe {
                            ptr::write_unaligned(client_id_ptr, pid as u64);
                            ptr::write_unaligned(client_id_ptr.add(1), pid as u64);
                        }
                    }
                    if !create_info.is_null() {
                        // PS_CREATE_INFO.State = PsCreateSuccess (7)
                        unsafe { ptr::write_unaligned(create_info.add(8) as *mut u32, 7) };
                    }
                    if let Ok(mut map) = child_pids().lock() {
                        map.insert(ph, pid as i32);
                    }
                    println!(
                        "[nt][CLONE][PARENT] Hijo clonado pid={pid} (proc_h=0x{ph:x}, thr_h=0x{th:x}) -> SUCCESS"
                    );
                    STATUS_SUCCESS
                }
            } else {
                let img = img_attr.unwrap_or(params_img);
                let low = img.to_ascii_lowercase();
                if low.contains("autochk.exe") || low.contains("setupcl.exe") {
                    println!(
                        "[nt][SPAWN] NtCreateUserProcess(\"{img}\", cmd=\"{params_cmd}\", pflags=0x{pflags:x}) -> omitido (boot util)"
                    );
                    return STATUS_NOT_IMPLEMENTED;
                }

                let depth: u32 = std::env::var("COLETITAS_DEPTH")
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                let spawned_so_far = SPAWN_COUNT.fetch_add(1, Ordering::Relaxed);
                if depth >= 5 || spawned_so_far >= 16 {
                    println!(
                        "[nt][SPAWN] BLOQUEADO por límite anti-forkbomb (depth={depth}, count={spawned_so_far}, img=\"{img}\", cmd=\"{params_cmd}\")"
                    );
                    return STATUS_NOT_IMPLEMENTED;
                }

                // Determinar ejecutable Linux destino (si pflags==0x84 y img=="00000000", es smss.exe hijo de Session 0)
                let (linux_target, nt_target, child_cmd) = if pflags == 0x84 && img == "00000000" {
                    if depth >= 1 {
                        println!(
                            "[nt][SPAWN] BLOQUEADO: smss hijo (depth={depth}) intentó re-spawnear smss"
                        );
                        return STATUS_NOT_IMPLEMENTED;
                    }
                    let full_cmd = if params_cmd.starts_with(' ') {
                        format!(r"\SystemRoot\System32\smss.exe{params_cmd}")
                    } else {
                        params_cmd.clone()
                    };
                    (
                        PathBuf::from("/windows/Windows/System32/smss.exe"),
                        r"\SystemRoot\System32\smss.exe".to_string(),
                        full_cmd,
                    )
                } else if let Some(lp) = nt_path_to_linux(&img) {
                    (lp, img.clone(), params_cmd.clone())
                } else {
                    println!(
                        "[nt][SPAWN] NtCreateUserProcess(\"{img}\", cmd=\"{params_cmd}\", pflags=0x{pflags:x}) -> OBJECT_NAME_NOT_FOUND"
                    );
                    return STATUS_OBJECT_NAME_NOT_FOUND;
                };

                let sid = if (pflags & 0x80) != 0 {
                    NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed) as u32
                } else {
                    0
                };

                let inherit_secs = shared_sections()
                    .lock()
                    .ok()
                    .map(|m| {
                        m.iter()
                            .map(|(h, p)| format!("0x{h:x}:{}", p.display()))
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();

                let inherit_evs = shared_events()
                    .lock()
                    .ok()
                    .map(|m| {
                        m.iter()
                            .map(|(h, p)| format!("0x{h:x}:{}", p.display()))
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();

                let self_exe = std::env::current_exe()
                    .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/cole-nt-ld"));
                println!(
                    "[nt][SPAWN] Lanzando hijo (depth={}, sid={sid}): {} (cmd=\"{child_cmd}\", pflags=0x{pflags:x})",
                    depth + 1,
                    linux_target.display()
                );
                match std::process::Command::new(&self_exe)
                    .arg(&linux_target)
                    .env("COLETITAS_IMAGE_NT_PATH", &nt_target)
                    .env("COLETITAS_CMDLINE", &child_cmd)
                    .env("COLETITAS_INHERIT_SECTIONS", &inherit_secs)
                    .env("COLETITAS_INHERIT_EVENTS", &inherit_evs)
                    .env("COLETITAS_DEPTH", (depth + 1).to_string())
                    .env("COLETITAS_SESSION_ID", sid.to_string())
                    .spawn()
                {
                    Ok(child) => {
                        let cpid = child.id() as i32;
                        let ph = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                        let th = NEXT_HANDLE.fetch_add(4, Ordering::Relaxed);
                        if !out_proc.is_null() {
                            unsafe { *out_proc = ph };
                        }
                        if !out_thread.is_null() {
                            unsafe { *out_thread = th };
                        }
                        if !client_id_ptr.is_null() {
                            unsafe {
                                ptr::write_unaligned(client_id_ptr, cpid as u64);
                                ptr::write_unaligned(client_id_ptr.add(1), cpid as u64);
                            }
                        }
                        if !image_info_ptr.is_null() {
                            // Leer Subsystem real desde el encabezado PE64 del ejecutable hijo
                            let subsys: u32 = fs::read(&linux_target)
                                .ok()
                                .and_then(|b| {
                                    if b.len() < 0x100 || &b[0..2] != b"MZ" { return None; }
                                    let pe = u32::from_le_bytes(b[0x3C..0x40].try_into().ok()?) as usize;
                                    if pe + 24 + 70 > b.len() { return None; }
                                    Some(u16::from_le_bytes(b[pe + 24 + 68..pe + 24 + 70].try_into().ok()?) as u32)
                                })
                                .unwrap_or(1);
                            unsafe {
                                // SECTION_IMAGE_INFORMATION x64 (64 bytes):
                                // +0x00 TransferAddress, +0x08 ZeroBits(u32)+pad, +0x10 MaximumStackSize,
                                // +0x18 CommittedStackSize, +0x20 SubSystemType, +0x24 Minor, +0x26 Major,
                                // +0x2C ImageCharacteristics, +0x30 Machine, +0x32 ImageContainsCode
                                ptr::write_bytes(image_info_ptr, 0, 64);
                                ptr::write_unaligned(image_info_ptr.add(0x10) as *mut u64, 0x10_0000);
                                ptr::write_unaligned(image_info_ptr.add(0x18) as *mut u64, 0x1_0000);
                                ptr::write_unaligned(image_info_ptr.add(0x20) as *mut u32, subsys);
                                ptr::write_unaligned(image_info_ptr.add(0x24) as *mut u16, 1);
                                ptr::write_unaligned(image_info_ptr.add(0x26) as *mut u16, 6);
                                ptr::write_unaligned(image_info_ptr.add(0x2C) as *mut u16, 0x0022);
                                ptr::write_unaligned(image_info_ptr.add(0x30) as *mut u16, 0x8664);
                                ptr::write_unaligned(image_info_ptr.add(0x32) as *mut u8, 1);
                            }
                        }
                        if !create_info.is_null() {
                            unsafe { ptr::write_unaligned(create_info.add(8) as *mut u32, 7) };
                        }
                        if let Ok(mut map) = child_pids().lock() {
                            map.insert(ph, cpid);
                        }
                        if let Ok(mut smap) = child_sessions().lock() {
                            smap.insert(ph, sid);
                        }
                        let my_pid = std::process::id();
                        if let Ok(mut pm) = child_parent_pids().lock() {
                            pm.insert(ph, my_pid as u64);
                        }
                        let _ = std::fs::write(format!("/tmp/coletitas-proc-{my_pid}-{ph:x}.pid"), format!("{cpid}:{my_pid}"));
                        let _ = std::fs::write(format!("/tmp/coletitas-proc-any-{ph:x}.pid"), format!("{cpid}:{my_pid}"));
                        println!(
                            "[nt][SPAWN] Proceso hijo pid={cpid} lanzado (proc_h=0x{ph:x}, thr_h=0x{th:x}) -> SUCCESS"
                        );
                        STATUS_SUCCESS
                    }
                    Err(e) => {
                        eprintln!("[nt][SPAWN] Error lanzando hijo: {e}");
                        STATUS_NOT_IMPLEMENTED
                    }
                }
            }
        }
        "NtRaiseHardError" => {
            let status = f.arg1 as u32;
            let nparams = f.arg2 as usize;
            let params_ptr = f.arg4 as *const u64;
            let p0 = if nparams > 0 && !params_ptr.is_null() {
                unsafe { ptr::read_unaligned(params_ptr) }
            } else {
                0
            };
            println!(
                "[nt] NtRaiseHardError(status=0x{status:08x}, nparams={nparams}, p0=0x{p0:x})"
            );
            if status == 0xC000_0145 {
                let heap: u64;
                unsafe {
                    let peb: u64;
                    core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, readonly));
                    heap = ptr::read_unaligned((peb as *const u8).add(0x30) as *const u64);
                }
                println!("[cole-nt-ld] LdrpInitializeProcess terminó con PEB->ProcessHeap=0x{heap:x}");
                if heap != 0 {
                    if let Some(&(entry, rsp, peb)) = ENTRY_FALLBACK.get() {
                        println!("[cole-nt-ld] Saltando directo a smss.exe NtProcessStartup(0x{entry:x})...
");
                        unsafe {
                            core::arch::asm!(
                                "mov rsp, r10",
                                "jmp rax",
                                in("r10") rsp,
                                in("rcx") peb,
                                in("rax") entry,
                                options(noreturn)
                            );
                        }
                    }
                }
            }
            STATUS_SUCCESS
        }
        "NtClose" => {
            let _ = registry::close_key(to_raw_reg_h(f.arg1));
            if let Ok(mut fh) = file_handles().lock() { fh.remove(&f.arg1); }
            println!("[nt] NtClose(handle=0x{:x}) -> SUCCESS", f.arg1);
            STATUS_SUCCESS
        }
        "NtRequestWaitReplyPort" => {
            crate::lpc::request_wait_reply(f.arg1, f.arg2 as *const u8, f.arg3 as *mut u8)
        }
        "NtTerminateProcess" => {
            if (f.arg2 as u32) != 0 {
                let mut frames = Vec::new();
                let sp = f.stack_args as usize;
                if sp > 0x10000 {
                    for i in 0..128usize {
                        let v = unsafe { ptr::read_unaligned((sp + i * 8) as *const u64) } as usize;
                        if let Some((base, _)) = find_image_range(v) {
                            if v != base {
                                frames.push(format!("0x{v:x}(base=0x{base:x}+0x{:x})", v - base));
                                if frames.len() >= 10 {
                                    break;
                                }
                            }
                        }
                    }
                }
                println!("[nt][TERM_STACK] status=0x{:08x} frames: {}", f.arg2 as u32, frames.join(" <- "));
            }
            let h = f.arg1;
            let status = f.arg2 as i32;
            println!("[nt] NtTerminateProcess(proc=0x{h:x}, status=0x{status:08x})");
            if (status as u32) == 0xC000_0409 {
                // Volcar contexto GS de csrsrv.dll (si está mapeada en 0x7ff71090000)
                if find_image_range(0x7ff7_1090_000).is_some() {
                    unsafe {
                        let cookie = ptr::read_unaligned(0x7ff7_109a_100usize as *const u64);
                        let bad_rcx = ptr::read_unaligned(0x7ff7_109a_2b0usize as *const u64);
                        let cap_rsp = ptr::read_unaligned(0x7ff7_109a_2b8usize as *const u64);
                        let cap_rip = ptr::read_unaligned(0x7ff7_109a_318usize as *const u64);
                        let caller_ret = if cap_rsp > 0x10000 {
                            ptr::read_unaligned((cap_rsp as usize + 0x70) as *const u64)
                        } else {
                            0
                        };
                        println!(
                            "[GS-DIAG] csrsrv cookie=0x{cookie:016x} bad_rcx=0x{bad_rcx:016x} cap_rsp=0x{cap_rsp:x} cap_rip=0x{cap_rip:x} caller_ret=0x{caller_ret:x} (rva=0x{:x})",
                            caller_ret.wrapping_sub(0x7ff7_1090_000)
                        );
                    }
                }
            }
            if h == 0 || h == u64::MAX {
                std::process::exit(status);
            }
            if let Some(pid) = child_pids().lock().ok().and_then(|mut m| m.remove(&h)) {
                let mut wstatus: i32 = 0;
                unsafe {
                    let _r1: i64;
                    core::arch::asm!(
                        "syscall",
                        in("rax") 62_u64, // SYS_kill
                        in("rdi") pid as i64,
                        in("rsi") 9_u64,
                        lateout("rax") _r1,
                        out("rcx") _,
                        out("r11") _,
                    );
                    let _r2: i64;
                    core::arch::asm!(
                        "syscall",
                        in("rax") 61_u64, // SYS_wait4
                        in("rdi") pid as i64,
                        in("rsi") &mut wstatus as *mut i32,
                        in("rdx") 0_u64,
                        in("r10") 0_u64,
                        lateout("rax") _r2,
                        out("rcx") _,
                        out("r11") _,
                    );
                }
            }
            STATUS_SUCCESS
        }
        _ => {
            println!(
                "[nt][STUB] {name} (ssn=0x{ssn:04x}) a1=0x{:x} a2=0x{:x} a3=0x{:x} a4=0x{:x}",
                f.arg1, f.arg2, f.arg3, f.arg4
            );
            STATUS_NOT_IMPLEMENTED
        }
    }
}


fn write_reg_value_info(
    val: &registry::RegValue,
    class: u32,
    buf: *mut u8,
    len: usize,
    ret_len: *mut u32,
) -> i32 {
    let name_u16: Vec<u16> = val.name.encode_utf16().collect();
    let name_bytes = name_u16.len() * 2;
    let data_bytes = val.data.len();

    match class {
        0 => {
            // KeyValueBasicInformation: TitleIndex(4), Type(4), NameLength(4), Name
            let needed = 12 + name_bytes;
            if !ret_len.is_null() {
                unsafe { *ret_len = needed as u32 };
            }
            if buf.is_null() || len < 12 {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_unaligned(buf.add(0) as *mut u32, 0);
                ptr::write_unaligned(buf.add(4) as *mut u32, val.data_type);
                ptr::write_unaligned(buf.add(8) as *mut u32, name_bytes as u32);
                let avail = len.saturating_sub(12);
                let copy_u16 = (avail / 2).min(name_u16.len());
                for (i, &u) in name_u16.iter().take(copy_u16).enumerate() {
                    ptr::write_unaligned(buf.add(12 + i * 2) as *mut u16, u);
                }
            }
            if len < needed {
                return STATUS_BUFFER_OVERFLOW;
            }
            STATUS_SUCCESS
        }
        1 => {
            // KeyValueFullInformation: TitleIndex(4), Type(4), DataOffset(4), DataLength(4), NameLength(4), Name, pad, Data
            let data_off = (20 + name_bytes + 3) & !3;
            let needed = data_off + data_bytes;
            if !ret_len.is_null() {
                unsafe { *ret_len = needed as u32 };
            }
            if buf.is_null() || len < 20 {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(buf, 0, len.min(needed));
                ptr::write_unaligned(buf.add(0) as *mut u32, 0);
                ptr::write_unaligned(buf.add(4) as *mut u32, val.data_type);
                ptr::write_unaligned(buf.add(8) as *mut u32, data_off as u32);
                ptr::write_unaligned(buf.add(12) as *mut u32, data_bytes as u32);
                ptr::write_unaligned(buf.add(16) as *mut u32, name_bytes as u32);
                let name_avail = len.saturating_sub(20);
                let copy_u16 = (name_avail / 2).min(name_u16.len());
                for (i, &u) in name_u16.iter().take(copy_u16).enumerate() {
                    ptr::write_unaligned(buf.add(20 + i * 2) as *mut u16, u);
                }
                if data_bytes > 0 && len > data_off {
                    let copy_data = (len - data_off).min(data_bytes);
                    ptr::copy_nonoverlapping(val.data.as_ptr(), buf.add(data_off), copy_data);
                }
            }
            if len < needed {
                return STATUS_BUFFER_OVERFLOW;
            }
            STATUS_SUCCESS
        }
        2 => {
            // KeyValuePartialInformation: TitleIndex(4), Type(4), DataLength(4), Data
            let needed = 12 + data_bytes;
            if !ret_len.is_null() {
                unsafe { *ret_len = needed as u32 };
            }
            if buf.is_null() || len < 12 {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_unaligned(buf.add(0) as *mut u32, 0);
                ptr::write_unaligned(buf.add(4) as *mut u32, val.data_type);
                ptr::write_unaligned(buf.add(8) as *mut u32, data_bytes as u32);
                let copy_data = len.saturating_sub(12).min(data_bytes);
                if copy_data > 0 {
                    ptr::copy_nonoverlapping(val.data.as_ptr(), buf.add(12), copy_data);
                }
            }
            if len < needed {
                return STATUS_BUFFER_OVERFLOW;
            }
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}



#[inline]
fn to_user_reg_h(h: u64) -> u64 {
    if (h & 0x8000_0000) != 0 {
        (h & 0x0FFF_FFFF) | 0x0040_0000
    } else {
        h
    }
}

#[inline]
fn to_raw_reg_h(h: u64) -> u64 {
    if (h & 0xFFFF_0000) == 0x0040_0000 {
        (h & 0x0000_FFFF) | 0x8000_0000
    } else {
        h
    }
}

fn reg_overlay_paths() -> &'static Mutex<HashMap<String, HashMap<String, (u32, Vec<u8>)>>> {
    static MAP: OnceLock<Mutex<HashMap<String, HashMap<String, (u32, Vec<u8>)>>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn reg_opened_paths() -> &'static Mutex<HashMap<u64, String>> {
    static M: OnceLock<Mutex<HashMap<u64, String>>> = OnceLock::new();
    M.get_or_init(|| Mutex::new(HashMap::new()))
}

fn reg_overlay_handles() -> &'static Mutex<HashMap<u64, String>> {
    static MAP: OnceLock<Mutex<HashMap<u64, String>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

fn norm_reg_overlay_path(p: &str) -> String {
    p.trim_end_matches('\\')
        .to_ascii_lowercase()
        .replace(r"\currentcontrolset\", r"\controlset001\")
}

fn nt_query_value_key(f: &SyscallFrame) -> i32 {
    let handle = f.arg1;
    let val_name = read_unicode_string(f.arg2).unwrap_or_default();
    let class = f.arg3 as u32;
    let buf = f.arg4 as *mut u8;
    let len = (unsafe { f.stack_arg(0) } as u32) as usize;
    let ret_len = unsafe { f.stack_arg(1) } as *mut u32;

    let overlay_val = reg_overlay_handles()
        .lock()
        .ok()
        .and_then(|hm| hm.get(&handle).cloned())
        .and_then(|kp| {
            reg_overlay_paths()
                .lock()
                .ok()
                .and_then(|pm| pm.get(&kp).and_then(|vs| vs.get(&val_name.to_ascii_lowercase()).cloned()))
        })
        .map(|(data_type, data)| registry::RegValue {
            name: val_name.clone(),
            data_type,
            data,
        });
    let policy_fallback = if val_name.eq_ignore_ascii_case("DisableShutdownNamedPipe") {
        // Policy oficial de Windows 7: usar endpoint local ncalrpc ("WindowsShutdown") en vez de ncacn_np remoto
        Some(registry::RegValue {
            name: val_name.clone(),
            data_type: 4, // REG_DWORD
            data: 1u32.to_le_bytes().to_vec(),
        })
    } else {
        None
    };
    match overlay_val
        .or_else(|| registry::query_value(to_raw_reg_h(handle), &val_name))
        .or(policy_fallback)
    {
        Some(v) => {
            let st = write_reg_value_info(&v, class, buf, len, ret_len);
            println!(
                "[nt] NtQueryValueKey(h=0x{handle:x}, \"{val_name}\", class={class}) -> type={} len={} st=0x{:08x}",
                v.data_type,
                v.data.len(),
                st as u32
            );
            st
        }
        None => {
            println!("[nt] NtQueryValueKey(h=0x{handle:x}, \"{val_name}\") -> OBJECT_NAME_NOT_FOUND");
            STATUS_OBJECT_NAME_NOT_FOUND
        }
    }
}

fn nt_enumerate_value_key(f: &SyscallFrame) -> i32 {
    let handle = f.arg1;
    let index = f.arg2 as usize;
    let class = f.arg3 as u32;
    let buf = f.arg4 as *mut u8;
    let len = (unsafe { f.stack_arg(0) } as u32) as usize;
    let ret_len = unsafe { f.stack_arg(1) } as *mut u32;

    match registry::enumerate_value(to_raw_reg_h(handle), index) {
        Some(v) => {
            let st = write_reg_value_info(&v, class, buf, len, ret_len);
            println!(
                "[nt] NtEnumerateValueKey(h=0x{handle:x}, idx={index}, \"{}\") -> type={} len={} st=0x{:08x}",
                v.name,
                v.data_type,
                v.data.len(),
                st as u32
            );
            st
        }
        None => STATUS_NO_MORE_ENTRIES,
    }
}

fn nt_enumerate_key(f: &SyscallFrame) -> i32 {
    let handle = f.arg1;
    let index = f.arg2 as usize;
    let class = f.arg3 as u32;
    let buf = f.arg4 as *mut u8;
    let len = (unsafe { f.stack_arg(0) } as u32) as usize;
    let ret_len = unsafe { f.stack_arg(1) } as *mut u32;

    let Some((name, last_write)) = registry::enumerate_subkey(to_raw_reg_h(handle), index) else {
        return STATUS_NO_MORE_ENTRIES;
    };
    let name_u16: Vec<u16> = name.encode_utf16().collect();
    let name_bytes = name_u16.len() * 2;

    match class {
        0 => {
            // KeyBasicInformation: LastWriteTime(8), TitleIndex(4), NameLength(4), Name
            let needed = 16 + name_bytes;
            if !ret_len.is_null() {
                unsafe { *ret_len = needed as u32 };
            }
            if buf.is_null() || len < 16 {
                return STATUS_BUFFER_TOO_SMALL;
            }
            if len < needed {
                return STATUS_BUFFER_OVERFLOW;
            }
            unsafe {
                ptr::write_unaligned(buf.add(0) as *mut u64, last_write);
                ptr::write_unaligned(buf.add(8) as *mut u32, 0);
                ptr::write_unaligned(buf.add(12) as *mut u32, name_bytes as u32);
                for (i, &u) in name_u16.iter().enumerate() {
                    ptr::write_unaligned(buf.add(16 + i * 2) as *mut u16, u);
                }
            }
            println!("[nt] NtEnumerateKey(h=0x{handle:x}, idx={index}) -> \"{name}\"");
            STATUS_SUCCESS
        }
        1 => {
            // KeyNodeInformation: LastWrite(8), TitleIndex(4), ClassOff(4), ClassLen(4), NameLen(4), Name
            let needed = 24 + name_bytes;
            if !ret_len.is_null() {
                unsafe { *ret_len = needed as u32 };
            }
            if buf.is_null() || len < 24 {
                return STATUS_BUFFER_TOO_SMALL;
            }
            if len < needed {
                return STATUS_BUFFER_OVERFLOW;
            }
            unsafe {
                ptr::write_unaligned(buf.add(0) as *mut u64, last_write);
                ptr::write_unaligned(buf.add(8) as *mut u32, 0);
                ptr::write_unaligned(buf.add(12) as *mut u32, u32::MAX);
                ptr::write_unaligned(buf.add(16) as *mut u32, 0);
                ptr::write_unaligned(buf.add(20) as *mut u32, name_bytes as u32);
                for (i, &u) in name_u16.iter().enumerate() {
                    ptr::write_unaligned(buf.add(24 + i * 2) as *mut u16, u);
                }
            }
            println!("[nt] NtEnumerateKey(h=0x{handle:x}, idx={index}, Node) -> \"{name}\"");
            STATUS_SUCCESS
        }
        _ => STATUS_INVALID_PARAMETER,
    }
}

fn nt_query_key(f: &SyscallFrame) -> i32 {
    let handle = f.arg1;
    let class = f.arg2 as u32;
    let buf = f.arg3 as *mut u8;
    let len = f.arg4 as usize;
    let ret_len = unsafe { f.stack_arg(0) } as *mut u32;

    // KeyVirtualizationInformation(5), KeyFlagsInformation(6), KeyHandleTagsInformation(7):
    // kernel32!LocalBaseRegOpenKey consulta class=7 (4 bytes) sobre el root handle en CADA RegOpenKeyExW!
    if matches!(class, 5 | 6 | 7) {
        if !ret_len.is_null() {
            unsafe { *ret_len = 4 };
        }
        if buf.is_null() || len < 4 {
            return STATUS_BUFFER_TOO_SMALL;
        }
        unsafe { ptr::write_unaligned(buf as *mut u32, 0) };
        return STATUS_SUCCESS;
    }

    let Some(info) = registry::query_key_info(to_raw_reg_h(handle)) else {
        return STATUS_INVALID_PARAMETER;
    };

    match class {
        2 => {
            // KeyFullInformation (44 bytes + optional Class UTF-16LE)
            let key_path = reg_opened_paths()
                .lock()
                .ok()
                .and_then(|m| m.get(&handle).cloned())
                .unwrap_or_default();
            let class_str: Option<&str> = if key_path.ends_with(r"\control\lsa\jd")
                || key_path.ends_with(r"\control\lsa\skew1")
                || key_path.ends_with(r"\control\lsa\gbg")
                || key_path.ends_with(r"\control\lsa\data")
            {
                Some("01234567")
            } else {
                None
            };
            let class_u16: Vec<u16> = class_str
                .map(|s| s.encode_utf16().collect())
                .unwrap_or_default();
            let class_bytes = class_u16.len() * 2;
            let needed = 44usize + class_bytes;
            if !ret_len.is_null() {
                unsafe { *ret_len = needed as u32 };
            }
            if buf.is_null() || len < 44 {
                return STATUS_BUFFER_TOO_SMALL;
            }
            unsafe {
                ptr::write_bytes(buf, 0, len.min(needed));
                ptr::write_unaligned(buf.add(0) as *mut u64, info.last_write);
                if class_bytes > 0 {
                    ptr::write_unaligned(buf.add(12) as *mut u32, 44); // ClassOffset
                    ptr::write_unaligned(buf.add(16) as *mut u32, class_bytes as u32); // ClassLength
                } else {
                    ptr::write_unaligned(buf.add(12) as *mut u32, u32::MAX); // ClassOffset = -1
                }
                ptr::write_unaligned(buf.add(20) as *mut u32, info.subkey_count);
                ptr::write_unaligned(buf.add(24) as *mut u32, info.max_subkey_name_bytes);
                ptr::write_unaligned(buf.add(32) as *mut u32, info.value_count);
                ptr::write_unaligned(buf.add(36) as *mut u32, info.max_value_name_bytes);
                ptr::write_unaligned(buf.add(40) as *mut u32, info.max_value_data_bytes);
                if class_bytes > 0 && len >= needed {
                    for (i, w) in class_u16.iter().enumerate() {
                        ptr::write_unaligned(buf.add(44 + i * 2) as *mut u16, *w);
                    }
                }
            }
            let st = if len < needed { STATUS_BUFFER_OVERFLOW } else { STATUS_SUCCESS };
            println!(
                "[nt] NtQueryKey(h=0x{handle:x}, Full) -> subkeys={} values={} class_len={class_bytes} st=0x{:08x}",
                info.subkey_count, info.value_count, st as u32
            );
            st
        }
        _ => {
            println!("[nt][STUB] NtQueryKey(h=0x{handle:x}, class={class}) -> NOT_IMPLEMENTED");
            STATUS_NOT_IMPLEMENTED
        }
    }
}

fn nt_continue(f: &SyscallFrame) -> ! {
    let ctx = f.arg1 as *const u8;
    unsafe {
        let rcx = ptr::read_unaligned(ctx.add(0x80) as *const u64);
        let rsp = ptr::read_unaligned(ctx.add(0x98) as *const u64);
        let rip = ptr::read_unaligned(ctx.add(0xF8) as *const u64);
        if rcx > 0x10000 {
            let params_ptr = ptr::read_unaligned((rcx as *const u8).add(0x20) as *const u64);
            if params_ptr > 0x10000 {
                let flags = ptr::read_unaligned((params_ptr as *const u8).add(0x08) as *const u32);
                let cmd_len = ptr::read_unaligned((params_ptr as *const u8).add(0x70) as *const u16);
                let cmd_buf = ptr::read_unaligned((params_ptr as *const u8).add(0x78) as *const u64);
                let cmd_str = read_unicode_string(params_ptr + 0x70).unwrap_or_default();
                println!(
                    "[nt][DBG] NtContinue PEB->Params=0x{params_ptr:x} Flags=0x{flags:x} CmdLen={cmd_len} CmdBuf=0x{cmd_buf:x} Cmd=\"{cmd_str}\""
                );
            }
        }
        println!("[nt] NtContinue -> saltando a 0x{rip:x} (rsp=0x{rsp:x}, rcx=0x{rcx:x})");
        core::arch::asm!(
            "mov rsp, r10",
            "jmp rax",
            in("r10") rsp,
            in("rcx") rcx,
            in("rax") rip,
            options(noreturn)
        );
    }
}

fn nt_raise_exception(f: &SyscallFrame) -> ! {
    let rec = f.arg1 as *const u8;
    if !rec.is_null() {
        let code = unsafe { ptr::read_unaligned(rec as *const u32) };
        let flags = unsafe { ptr::read_unaligned(rec.add(4) as *const u32) };
        let addr = unsafe { ptr::read_unaligned(rec.add(0x10) as *const u64) };
        let ctx = f.arg2 as *const u8;
        let (ctx_rip, ctx_rsp) = if !ctx.is_null() {
            unsafe {
                (
                    ptr::read_unaligned(ctx.add(0xF8) as *const u64),
                    ptr::read_unaligned(ctx.add(0x98) as *const u64),
                )
            }
        } else {
            (0, 0)
        };
        eprintln!(
            "[nt][EXCEPTION] NtRaiseException: code=0x{code:08x} flags=0x{flags:x} addr=0x{addr:x} ctx_rip=0x{ctx_rip:x} ctx_rsp=0x{ctx_rsp:x}"
        );
        if ctx_rsp > 0x10000 {
            let mut frames = Vec::new();
            for i in 0..512usize {
                let v = unsafe { ptr::read_unaligned((ctx_rsp as usize + i * 8) as *const u64) } as usize;
                if let Some((base, _)) = find_image_range(v) {
                    if v != base {
                        frames.push(format!("+0x{:x}:0x{v:x}(base=0x{base:x}+0x{:x})", i * 8, v - base));
                        if frames.len() >= 14 {
                            break;
                        }
                    }
                }
            }
            eprintln!("[nt][EXCEPTION] stack_frames: {}", frames.join(" <- "));
        }
    } else {
        eprintln!("[nt][EXCEPTION] NtRaiseException (ExceptionRecord=NULL)");
    }
    std::process::exit(1);
}

fn nt_query_information_process(f: &SyscallFrame) -> i32 {
    let class = f.arg2 as u32;
    let buf = f.arg3 as *mut u8;
    let len = f.arg4 as usize;
    let ret_len = unsafe { f.stack_arg(0) } as *mut u32;

    match class {
        0x18 => {
            // ProcessSessionInformation (4 bytes: SessionId)
            if !ret_len.is_null() {
                unsafe { *ret_len = 4 };
            }
            if buf.is_null() || len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let sid = if f.arg1 != 0 && f.arg1 != u64::MAX {
                child_sessions()
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&f.arg1).copied())
                    .unwrap_or(0)
            } else {
                0
            };
            unsafe { ptr::write_unaligned(buf as *mut u32, sid) };
            println!("[nt] NtQueryInformationProcess(ProcessSessionInformation, h=0x{:x}) -> session={sid}", f.arg1);
            STATUS_SUCCESS
        }
        0x17 => {
            // ProcessDeviceMap (36 bytes: DriveMap=C:(bit 2), DriveType[2]=DRIVE_FIXED(3))
            if !ret_len.is_null() {
                unsafe { *ret_len = 36 };
            }
            if buf.is_null() || len < 36 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_bytes(buf, 0, 36);
                ptr::write_unaligned(buf as *mut u32, 0x0000_0004); // C:
                ptr::write_unaligned(buf.add(4 + 2), 3u8); // DRIVE_FIXED
            }
            println!("[nt] NtQueryInformationProcess(ProcessDeviceMap) -> C:");
            STATUS_SUCCESS
        }
        0x07 => {
            // ProcessDebugPort (8 bytes: 0 = sin debugger)
            if !ret_len.is_null() {
                unsafe { *ret_len = 8 };
            }
            if buf.is_null() || len < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::write_unaligned(buf as *mut u64, 0) };
            println!("[nt] NtQueryInformationProcess(ProcessDebugPort) -> 0");
            STATUS_SUCCESS
        }
        0x1C => {
            // ProcessLUIDDeviceMapsEnabled (4 bytes: 0)
            if !ret_len.is_null() {
                unsafe { *ret_len = 4 };
            }
            if buf.is_null() || len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::write_unaligned(buf as *mut u32, 0) };
            println!("[nt] NtQueryInformationProcess(ProcessLUIDDeviceMapsEnabled) -> 0");
            STATUS_SUCCESS
        }
        0x25 => {
            // ProcessImageInformation (SECTION_IMAGE_INFORMATION, 64 bytes)
            if !ret_len.is_null() {
                unsafe { *ret_len = 64 };
            }
            if buf.is_null() || len < 64 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let target_pid = if f.arg1 != 0 && f.arg1 != u64::MAX {
                child_pids()
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&f.arg1).copied())
                    .map(|p| p as u32)
                    .unwrap_or_else(std::process::id)
            } else {
                std::process::id()
            };
            let mut max_stack: u64 = 0x10_0000;
            let mut commit_stack: u64 = 0x1_0000;
            let mut subsys: u32 = 2; // IMAGE_SUBSYSTEM_WINDOWS_GUI default
            let mut subsys_minor: u16 = 1;
            let mut subsys_major: u16 = 6;
            let mut chars: u16 = 0x0022;
            let mut machine: u16 = 0x8664;
            if let Ok(cmdline) = std::fs::read(format!("/proc/{target_pid}/cmdline")) {
                for part in cmdline.split(|&b| b == 0) {
                    if let Ok(s) = std::str::from_utf8(part) {
                        if s.to_ascii_lowercase().ends_with(".exe") {
                            if let Ok(hdr) = std::fs::read(s) {
                                if hdr.len() >= 0x40 && &hdr[0..2] == b"MZ" {
                                    let pe = u32::from_le_bytes([hdr[0x3c], hdr[0x3d], hdr[0x3e], hdr[0x3f]]) as usize;
                                    if pe + 24 + 88 <= hdr.len() && &hdr[pe..pe + 4] == b"PE\0\0" {
                                        machine = u16::from_le_bytes([hdr[pe + 4], hdr[pe + 5]]);
                                        chars = u16::from_le_bytes([hdr[pe + 22], hdr[pe + 23]]);
                                        let opt = pe + 24;
                                        let magic = u16::from_le_bytes([hdr[opt], hdr[opt + 1]]);
                                        subsys_major = u16::from_le_bytes([hdr[opt + 48], hdr[opt + 49]]);
                                        subsys_minor = u16::from_le_bytes([hdr[opt + 50], hdr[opt + 51]]);
                                        subsys = u16::from_le_bytes([hdr[opt + 68], hdr[opt + 69]]) as u32;
                                        if magic == 0x20b {
                                            max_stack = u64::from_le_bytes(hdr[opt + 72..opt + 80].try_into().unwrap_or([0; 8]));
                                            commit_stack = u64::from_le_bytes(hdr[opt + 80..opt + 88].try_into().unwrap_or([0; 8]));
                                        }
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
            unsafe {
                ptr::write_bytes(buf, 0, 64);
                ptr::write_unaligned(buf.add(0x10) as *mut u64, max_stack);    // MaximumStackSize
                ptr::write_unaligned(buf.add(0x18) as *mut u64, commit_stack); // CommittedStackSize
                ptr::write_unaligned(buf.add(0x20) as *mut u32, subsys);       // SubSystemType (real PE)
                ptr::write_unaligned(buf.add(0x24) as *mut u16, subsys_minor); // SubSystemMinor
                ptr::write_unaligned(buf.add(0x26) as *mut u16, subsys_major); // SubSystemMajor
                ptr::write_unaligned(buf.add(0x2C) as *mut u16, chars);        // ImageCharacteristics
                ptr::write_unaligned(buf.add(0x30) as *mut u16, machine);      // Machine (AMD64)
                ptr::write_unaligned(buf.add(0x32) as *mut u8, 1);             // ImageContainsCode
            }
            println!("[nt] NtQueryInformationProcess(ProcessImageInformation, pid={target_pid}, subsys={subsys}) -> SUCCESS");
            STATUS_SUCCESS
        }
        0x24 => {
            if !ret_len.is_null() {
                unsafe { *ret_len = 4 };
            }
            if buf.is_null() || len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_unaligned(buf as *mut u32, 0x4E49_544F);
            }
            println!("[nt] NtQueryInformationProcess(ProcessCookie) -> SUCCESS");
            STATUS_SUCCESS
        }
        0x00 => {
            let is_extended = len == 64;
            let needed = if is_extended { 64usize } else { 48usize };
            if !ret_len.is_null() {
                unsafe { *ret_len = needed as u32 };
            }
            if buf.is_null() || len < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let peb: u64;
            let target_pid = if f.arg1 != 0 && f.arg1 != u64::MAX {
                child_pids()
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&f.arg1).copied())
                    .map(|p| p as u64)
                    .unwrap_or_else(|| std::process::id() as u64)
            } else {
                std::process::id() as u64
            };
            let parent_pid = if f.arg1 != 0 && f.arg1 != u64::MAX {
                child_parent_pids()
                    .lock()
                    .ok()
                    .and_then(|m| m.get(&f.arg1).copied())
                    .unwrap_or(0)
            } else {
                std::os::unix::process::parent_id() as u64
            };
            unsafe {
                core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, readonly));
                ptr::write_bytes(buf, 0, needed);
                if is_extended {
                    // PROCESS_EXTENDED_BASIC_INFORMATION (64 bytes):
                    // +0x00 Size=64, +0x08 BasicInfo(48B), +0x38 Flags (bit 0 = IsProtectedProcess)
                    ptr::write_unaligned(buf.add(0x00) as *mut u64, 64);
                    ptr::write_unaligned(buf.add(0x08) as *mut u32, 0x0000_0103); // ExitStatus = STATUS_PENDING
                    ptr::write_unaligned(buf.add(0x10) as *mut u64, peb);
                    ptr::write_unaligned(buf.add(0x18) as *mut u64, 0xF);
                    ptr::write_unaligned(buf.add(0x28) as *mut u64, target_pid);
                    ptr::write_unaligned(buf.add(0x30) as *mut u64, parent_pid);
                    ptr::write_unaligned(buf.add(0x38) as *mut u32, 0x1); // IsProtectedProcess = 1
                } else {
                    ptr::write_unaligned(buf.add(0x00) as *mut u32, 0x0000_0103); // ExitStatus = STATUS_PENDING
                    ptr::write_unaligned(buf.add(0x08) as *mut u64, peb);
                    ptr::write_unaligned(buf.add(0x10) as *mut u64, 0xF);
                    ptr::write_unaligned(buf.add(0x20) as *mut u64, target_pid);
                    ptr::write_unaligned(buf.add(0x28) as *mut u64, parent_pid);
                }
            }
            println!(
                "[nt] NtQueryInformationProcess(ProcessBasicInformation, h=0x{:x}, ext={is_extended}) -> pid={target_pid} ppid={parent_pid} SUCCESS",
                f.arg1
            );
            STATUS_SUCCESS
        }
        _ => {
            println!(
                "[nt][STUB] NtQueryInformationProcess(class=0x{class:x}, len={len}) -> NOT_IMPLEMENTED"
            );
            STATUS_NOT_IMPLEMENTED
        }
    }
}


fn nt_query_system_information_ex(f: &SyscallFrame) -> i32 {
    let class = f.arg1 as u32;
    let in_buf = f.arg2 as *const u32;
    let in_len = f.arg3 as usize;
    let out_buf = f.arg4 as *mut u8;
    let out_len = (unsafe { f.stack_arg(0) } as u32) as usize;
    let ret_len = unsafe { f.stack_arg(1) } as *mut u32;

    if class == 0x6B && !in_buf.is_null() && in_len >= 4 {
        // SystemLogicalProcessorInformationEx
        let rel = unsafe { ptr::read_unaligned(in_buf) };
        match rel {
            4 => {
                // RelationGroup (0x50 = 80 bytes)
                let needed = 0x50usize;
                if !ret_len.is_null() {
                    unsafe { *ret_len = needed as u32 };
                }
                if out_buf.is_null() || out_len < needed {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                unsafe {
                    ptr::write_bytes(out_buf, 0, needed);
                    ptr::write_unaligned(out_buf.add(0x00) as *mut u32, 4); // RelationGroup
                    ptr::write_unaligned(out_buf.add(0x04) as *mut u32, needed as u32);
                    ptr::write_unaligned(out_buf.add(0x08) as *mut u16, 1); // MaximumGroupCount
                    ptr::write_unaligned(out_buf.add(0x0A) as *mut u16, 1); // ActiveGroupCount
                    ptr::write(out_buf.add(0x20), 4); // MaximumProcessorCount
                    ptr::write(out_buf.add(0x21), 4); // ActiveProcessorCount
                    ptr::write_unaligned(out_buf.add(0x48) as *mut u64, 0xF); // ActiveProcessorMask
                }
                println!("[nt] NtQuerySystemInformationEx(RelationGroup) -> SUCCESS");
                return STATUS_SUCCESS;
            }
            1 => {
                // RelationNumaNode (0x30 = 48 bytes)
                let needed = 0x30usize;
                if !ret_len.is_null() {
                    unsafe { *ret_len = needed as u32 };
                }
                if out_buf.is_null() || out_len < needed {
                    return STATUS_INFO_LENGTH_MISMATCH;
                }
                unsafe {
                    ptr::write_bytes(out_buf, 0, needed);
                    ptr::write_unaligned(out_buf.add(0x00) as *mut u32, 1); // RelationNumaNode
                    ptr::write_unaligned(out_buf.add(0x04) as *mut u32, needed as u32);
                    ptr::write_unaligned(out_buf.add(0x08) as *mut u32, 0); // NodeNumber = 0
                    ptr::write_unaligned(out_buf.add(0x20) as *mut u64, 0xF); // GroupMask.Mask
                    ptr::write_unaligned(out_buf.add(0x28) as *mut u16, 0); // GroupMask.Group
                }
                println!("[nt] NtQuerySystemInformationEx(RelationNumaNode) -> SUCCESS");
                return STATUS_SUCCESS;
            }
            _ => {
                println!("[nt][STUB] NtQuerySystemInformationEx(0x6b, rel={rel}) -> NOT_IMPLEMENTED");
                return STATUS_NOT_IMPLEMENTED;
            }
        }
    }

    println!("[nt][STUB] NtQuerySystemInformationEx(class=0x{class:x}) -> NOT_IMPLEMENTED");
    STATUS_NOT_IMPLEMENTED
}

fn nt_query_system_information(f: &SyscallFrame) -> i32 {
    let class = f.arg1 as u32;
    let buf = f.arg2 as *mut u8;
    let len = f.arg3 as usize;
    let ret_len = f.arg4 as *mut u32;

    match class {
        35 => {
            // SystemKernelDebuggerInformation (2 bytes: Enabled=0, NotPresent=1)
            if !ret_len.is_null() {
                unsafe { *ret_len = 2 };
            }
            if buf.is_null() || len < 2 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write(buf, 0);
                ptr::write(buf.add(1), 1);
            }
            STATUS_SUCCESS
        }
        3 => {
            // SystemTimeOfDayInformation (48 bytes)
            let needed = 48usize;
            if !ret_len.is_null() {
                unsafe { *ret_len = needed as u32 };
            }
            if buf.is_null() || len < needed {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default();
            let ft: u64 = 116_444_736_000_000_000
                + now.as_secs() * 10_000_000
                + (now.subsec_nanos() as u64) / 100;
            let boot_ft = ft.saturating_sub(10_000_000);
            unsafe {
                ptr::write_bytes(buf, 0, needed);
                ptr::write_unaligned(buf.add(0x00) as *mut u64, boot_ft);
                ptr::write_unaligned(buf.add(0x08) as *mut u64, ft);
                ptr::write_unaligned(buf.add(0x10) as *mut i64, 0); // TimeZoneBias
                ptr::write_unaligned(buf.add(0x18) as *mut u32, 0); // TimeZoneId
            }
            println!("[nt] NtQuerySystemInformation(SystemTimeOfDayInformation) -> SUCCESS");
            STATUS_SUCCESS
        }
        37 | 50 => {
            // SystemRangeStartInformation (class=50, 8 bytes)
            if !ret_len.is_null() {
                unsafe { *ret_len = 8 };
            }
            if buf.is_null() || len < 8 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::write_unaligned(buf as *mut u64, 0xFFFF_0800_0000_0000) };
            STATUS_SUCCESS
        }
        9 => {
            // SystemFlagsInformation (NtGlobalFlag = 0)
            if !ret_len.is_null() {
                unsafe { *ret_len = 4 };
            }
            if buf.is_null() || len < 4 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe { ptr::write_unaligned(buf as *mut u32, 0) };
            STATUS_SUCCESS
        }
        0 => {
            // SystemBasicInformation (64 bytes)
            if !ret_len.is_null() {
                unsafe { *ret_len = 64 };
            }
            if buf.is_null() || len < 64 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_bytes(buf, 0, 64);
                ptr::write_unaligned(buf.add(0x04) as *mut u32, 156_250);
                ptr::write_unaligned(buf.add(0x08) as *mut u32, 0x1000);
                ptr::write_unaligned(buf.add(0x0C) as *mut u32, 0x8_0000);
                ptr::write_unaligned(buf.add(0x10) as *mut u32, 1);
                ptr::write_unaligned(buf.add(0x14) as *mut u32, 0x8_0000);
                ptr::write_unaligned(buf.add(0x18) as *mut u32, 0x10000);
                ptr::write_unaligned(buf.add(0x20) as *mut u64, 0x10000);
                ptr::write_unaligned(buf.add(0x28) as *mut u64, 0x0000_07FF_FFFE_FFFF);
                ptr::write_unaligned(buf.add(0x30) as *mut u64, 0xF);
                ptr::write(buf.add(0x38), 4);
            }
            println!("[nt] NtQuerySystemInformation(SystemBasicInformation) -> SUCCESS");
            STATUS_SUCCESS
        }
        1 => {
            // SystemProcessorInformation (12 bytes)
            if !ret_len.is_null() {
                unsafe { *ret_len = 12 };
            }
            if buf.is_null() || len < 12 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_bytes(buf, 0, 12);
                ptr::write_unaligned(buf.add(0x00) as *mut u16, 9); // PROCESSOR_ARCHITECTURE_AMD64
                ptr::write_unaligned(buf.add(0x02) as *mut u16, 6); // ProcessorLevel
                ptr::write_unaligned(buf.add(0x04) as *mut u16, 0x3A09); // ProcessorRevision
            }
            println!("[nt] NtQuerySystemInformation(SystemProcessorInformation) -> SUCCESS");
            STATUS_SUCCESS
        }
        55 => {
            // SystemNumaProcessorMap (1032 bytes en x64)
            if !ret_len.is_null() {
                unsafe { *ret_len = 16 };
            }
            if buf.is_null() || len < 16 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            unsafe {
                ptr::write_bytes(buf, 0, len.min(1032));
                ptr::write_unaligned(buf.add(0x00) as *mut u32, 0); // HighestNodeNumber = 0
                ptr::write_unaligned(buf.add(0x08) as *mut u64, 0xF); // Node 0 mask = 4 CPUs
            }
            println!("[nt] NtQuerySystemInformation(SystemNumaProcessorMap) -> SUCCESS");
            STATUS_SUCCESS
        }
        _ => {
            println!(
                "[nt][STUB] NtQuerySystemInformation(class={class}, buf={buf:p}, len={len}) -> NOT_IMPLEMENTED"
            );
            STATUS_NOT_IMPLEMENTED
        }
    }
}

fn nt_query_performance_counter(f: &SyscallFrame) -> i32 {
    let counter = f.arg1 as *mut i64;
    let freq = f.arg2 as *mut i64;
    if !counter.is_null() {
        let val = PERF_COUNTER.fetch_add(1000, Ordering::Relaxed);
        unsafe { *counter = val };
    }
    if !freq.is_null() {
        unsafe { *freq = 10_000_000 };
    }
    STATUS_SUCCESS
}


fn map_pe_image_raw(path: &Path) -> Option<(usize, usize, u64)> {
    let data = fs::read(path).ok()?;
    if data.len() < 0x100 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32::from_le_bytes(data[0x3C..0x40].try_into().ok()?) as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return None;
    }
    let num_sec = u16::from_le_bytes(data[pe_off + 6..pe_off + 8].try_into().ok()?) as usize;
    let opt_size = u16::from_le_bytes(data[pe_off + 20..pe_off + 22].try_into().ok()?) as usize;
    let opt_off = pe_off + 24;
    let magic = u16::from_le_bytes(data[opt_off..opt_off + 2].try_into().ok()?);
    let preferred_base = if magic == 0x20B {
        u64::from_le_bytes(data[opt_off + 24..opt_off + 32].try_into().ok()?)
    } else {
        u32::from_le_bytes(data[opt_off + 28..opt_off + 32].try_into().ok()?) as u64
    };
    let size_of_image = u32::from_le_bytes(data[opt_off + 56..opt_off + 60].try_into().ok()?) as usize;
    let size_of_headers = u32::from_le_bytes(data[opt_off + 60..opt_off + 64].try_into().ok()?) as usize;

    let map_size = (size_of_image + 0xFFF) & !0xFFF;
    let align_size = (map_size + 0xFFFF) & !0xFFFF;
    let mut base: *mut u8 = ptr::null_mut();
    if magic == 0x20B && preferred_base >= 0x10_0000 && preferred_base < 0x0000_7FFF_0000_0000 {
        if let Ok(p) = unsafe {
            mmap_anonymous(
                preferred_base as *mut _,
                map_size,
                ProtFlags::READ | ProtFlags::WRITE | ProtFlags::EXEC,
                MapFlags::PRIVATE,
            )
        } {
            if (p as u64) == preferred_base {
                base = p as *mut u8;
            } else {
                let _ = unsafe { munmap(p, map_size) };
            }
        }
    }
    if base.is_null() {
        let hint = NEXT_VM_HINT.fetch_add(align_size, Ordering::Relaxed);
        base = unsafe {
            mmap_anonymous(
                hint as *mut _,
                map_size,
                ProtFlags::READ | ProtFlags::WRITE | ProtFlags::EXEC,
                MapFlags::PRIVATE,
            )
            .ok()? as *mut u8
        };
    }
    unsafe {
        ptr::copy_nonoverlapping(data.as_ptr(), base, size_of_headers.min(data.len()).min(map_size));
        let sec_off = opt_off + opt_size;
        for i in 0..num_sec {
            let s = sec_off + i * 40;
            if s + 40 > data.len() {
                break;
            }
            let vaddr = u32::from_le_bytes(data[s + 12..s + 16].try_into().unwrap()) as usize;
            let raw_size = u32::from_le_bytes(data[s + 16..s + 20].try_into().unwrap()) as usize;
            let raw_ptr = u32::from_le_bytes(data[s + 20..s + 24].try_into().unwrap()) as usize;
            let len = raw_size.min(data.len().saturating_sub(raw_ptr));
            if len > 0 && vaddr + len <= map_size {
                ptr::copy_nonoverlapping(data.as_ptr().add(raw_ptr), base.add(vaddr), len);
            }
        }
    }
    Some((base as usize, map_size, preferred_base))
}

fn nt_map_view_of_section(f: &SyscallFrame) -> i32 {
    let sec_h = f.arg1;
    let base_ptr = f.arg3 as *mut usize;
    let commit_size = unsafe { f.stack_arg(0) } as usize;
    let view_size_ptr = unsafe { f.stack_arg(2) } as *mut usize;

    // Si es una sección SEC_IMAGE (0x0100_0000) con archivo real, mapear la imagen PE real
    let sec_meta = sections().lock().ok().and_then(|m| m.get(&sec_h).copied());
    if let Some((file_h, alloc_attrs)) = sec_meta {
        if file_h != 0 && (alloc_attrs & 0x0100_0000) != 0 {
            let path = file_handles().lock().ok().and_then(|m| m.get(&file_h).cloned());
            if let Some(p) = path {
                if let Some((base, map_size, pref_base)) = map_pe_image_raw(&p) {
                    if let Ok(mut ob) = section_orig_bases().lock() {
                        ob.insert(sec_h, pref_base);
                    }
                    register_image_range(base, map_size);
                    if !base_ptr.is_null() {
                        unsafe { *base_ptr = base };
                    }
                    if !view_size_ptr.is_null() {
                        unsafe { *view_size_ptr = map_size };
                    }
                    println!(
                        "[nt] NtMapViewOfSection(SEC_IMAGE {}) -> base=0x{base:x} size=0x{map_size:x}",
                        p.display()
                    );
                    let p_low = p.to_string_lossy().to_ascii_lowercase();
                    if !p_low.contains("syswow64")
                        && (p_low.ends_with("/gdi32.dll")
                            || p_low.ends_with("/user32.dll")
                            || p_low.ends_with("/winsrv.dll")
                            || p_low.ends_with("/imm32.dll"))
                    {
                        let n = patch_win32k_syscalls(base, map_size, &p_low);
                        if n > 0 {
                            println!("[win32k] Parcheados {n} stubs Shadow SSDT en {}", p.display());
                        }
                    }
                    return if base as u64 != pref_base {
                        0x4000_0003_i32 // STATUS_IMAGE_NOT_AT_BASE
                    } else {
                        STATUS_SUCCESS
                    };
                }
            }
        }
    }

    let shared_path = shared_sections().lock().ok().and_then(|m| m.get(&sec_h).cloned());
    let file_len = shared_path
        .as_ref()
        .and_then(|sp| fs::metadata(sp).ok())
        .map(|m| m.len() as usize)
        .unwrap_or(0);
    let req_view = if !view_size_ptr.is_null() {
        unsafe { *view_size_ptr }
    } else {
        0
    };
    let size = ((req_view.max(commit_size).max(file_len).max(0x1_0000)) + 0xFFF) & !0xFFF;
    let align_size = (size + 0xFFFF) & !0xFFFF;
    let req_base = if !base_ptr.is_null() {
        unsafe { *base_ptr }
    } else {
        0
    };
    let hint = if req_base != 0 {
        req_base & !0xFFF
    } else {
        NEXT_VM_HINT.fetch_add(align_size, Ordering::Relaxed)
    };
    let mapped = if let Some(sp) = shared_path {
        if let Ok(file) = fs::OpenOptions::new().read(true).write(true).open(&sp) {
            if let Ok(meta) = file.metadata() {
                if (meta.len() as usize) < size {
                    let _ = file.set_len(size as u64);
                }
            }
            unsafe {
                mmap(
                    hint as *mut _,
                    size,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::SHARED,
                    &file,
                    0,
                )
            }
        } else {
            unsafe {
                mmap_anonymous(
                    hint as *mut _,
                    size,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::PRIVATE,
                )
            }
        }
    } else {
        unsafe {
            mmap_anonymous(
                hint as *mut _,
                size,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        }
    };
    match mapped {
        Ok(addr) => {
            if !base_ptr.is_null() {
                unsafe { *base_ptr = addr as usize };
            }
            if !view_size_ptr.is_null() {
                unsafe { *view_size_ptr = size };
            }
            println!(
                "[nt] NtMapViewOfSection(sec=0x{sec_h:x}) -> base=0x{:x} size=0x{size:x}",
                addr as usize
            );
            STATUS_SUCCESS
        }
        Err(_) => STATUS_INVALID_PARAMETER,
    }
}

fn nt_allocate_virtual_memory(f: &SyscallFrame) -> i32 {
    let base_ptr = f.arg2 as *mut usize;
    let size_ptr = f.arg4 as *mut usize;
    let alloc_type = unsafe { f.stack_arg(0) } as u32;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        let req_base = *base_ptr;
        let req_size = (*size_ptr + 0xFFF) & !0xFFF;
        if req_size == 0 {
            return STATUS_INVALID_PARAMETER;
        }

        // MEM_COMMIT (0x1000) sin MEM_RESERVE (0x2000) sobre una dirección ya reservada:
        // las páginas ya fueron mapeadas RW en la reserva, solo aseguramos permisos y devolvemos la misma base.
        const MEM_COMMIT: u32 = 0x1000;
        const MEM_RESERVE: u32 = 0x2000;
        if req_base != 0 && (alloc_type & MEM_COMMIT) != 0 && (alloc_type & MEM_RESERVE) == 0 {
            let page_base = req_base & !0xFFF;
            let page_end = (req_base + *size_ptr + 0xFFF) & !0xFFF;
            let commit_size = page_end - page_base;
            if mprotect(
                page_base as *mut _,
                commit_size,
                MprotectFlags::READ | MprotectFlags::WRITE,
            )
            .is_err()
            {
                let _ = mmap_anonymous(
                    page_base as *mut _,
                    commit_size,
                    ProtFlags::READ | ProtFlags::WRITE,
                    MapFlags::PRIVATE | MapFlags::FIXED,
                );
            }
            *base_ptr = page_base;
            *size_ptr = commit_size;
            println!(
                "[nt] NtAllocateVirtualMemory(COMMIT) -> base=0x{page_base:x} size=0x{commit_size:x}"
            );
            return STATUS_SUCCESS;
        }

        let align_size = (req_size + 0xFFFF) & !0xFFFF;
        let hint = if req_base != 0 {
            req_base & !0xFFF
        } else {
            NEXT_VM_HINT.fetch_add(align_size, Ordering::Relaxed)
        };
        let mapped = mmap_anonymous(
            hint as *mut _,
            req_size,
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::PRIVATE,
        );
        match mapped {
            Ok(addr) => {
                *base_ptr = addr as usize;
                *size_ptr = req_size;
                println!(
                    "[nt] NtAllocateVirtualMemory(RESERVE) -> base=0x{:x} size=0x{:x}",
                    addr as usize, req_size
                );
                STATUS_SUCCESS
            }
            Err(_) => STATUS_INVALID_PARAMETER,
        }
    }
}

fn nt_free_virtual_memory(f: &SyscallFrame) -> i32 {
    let base_ptr = f.arg2 as *mut usize;
    let size_ptr = f.arg3 as *mut usize;
    let free_type = f.arg4 as u32;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    const MEM_DECOMMIT: u32 = 0x4000;
    const MEM_RELEASE: u32 = 0x8000;
    unsafe {
        let addr = *base_ptr & !0xFFF;
        let size = (*size_ptr + 0xFFF) & !0xFFF;
        if addr != 0 && size != 0 {
            if (free_type & MEM_RELEASE) != 0 {
                let _ = munmap(addr as *mut _, size);
            } else if (free_type & MEM_DECOMMIT) != 0 {
                // Mantener la reserva mapeada en Linux; solo limpiar páginas si es seguro
                let _ = mprotect(
                    addr as *mut _,
                    size,
                    MprotectFlags::READ | MprotectFlags::WRITE,
                );
            }
        }
    }
    STATUS_SUCCESS
}


fn nt_query_virtual_memory(f: &SyscallFrame) -> i32 {
    let addr = f.arg2 as usize;
    let class = f.arg3 as u32;
    let buf = f.arg4 as *mut u8;
    let len = unsafe { f.stack_arg(0) } as usize;
    let ret_len = unsafe { f.stack_arg(1) } as *mut usize;

    match class {
        0 => {
            // MemoryBasicInformation (48 bytes en x64)
            if !ret_len.is_null() {
                unsafe { *ret_len = 48 };
            }
            if buf.is_null() || len < 48 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let page = addr & !0xFFF;
            let (alloc_base, region_size) = find_image_range(addr).unwrap_or((page, 0x10_0000));
            unsafe {
                ptr::write_bytes(buf, 0, 48);
                ptr::write_unaligned(buf.add(0x00) as *mut u64, page as u64); // BaseAddress
                ptr::write_unaligned(buf.add(0x08) as *mut u64, alloc_base as u64); // AllocationBase
                ptr::write_unaligned(buf.add(0x10) as *mut u32, 0x40); // PAGE_EXECUTE_READWRITE
                ptr::write_unaligned(buf.add(0x18) as *mut u64, region_size as u64); // RegionSize
                ptr::write_unaligned(buf.add(0x20) as *mut u32, 0x1000); // MEM_COMMIT
                ptr::write_unaligned(buf.add(0x24) as *mut u32, 0x40); // Protect
                ptr::write_unaligned(buf.add(0x28) as *mut u32, 0x0100_0000); // MEM_IMAGE
            }
            println!("[nt] NtQueryVirtualMemory(Basic, addr=0x{addr:x}) -> SUCCESS");
            STATUS_SUCCESS
        }
        3 => {
            // MemoryRegionInformation (24 bytes en Win7 x64, 32 en Win8+)
            let needed = 32usize.min(len);
            if !ret_len.is_null() {
                unsafe { *ret_len = needed };
            }
            if buf.is_null() || len < 24 {
                return STATUS_INFO_LENGTH_MISMATCH;
            }
            let page = addr & !0xFFF;
            let (alloc_base, region_size, is_img) = match find_image_range(addr) {
                Some((b, s)) => (b, s, true),
                None => (page, 0x20_0000, false),
            };
            unsafe {
                ptr::write_bytes(buf, 0, needed);
                ptr::write_unaligned(buf.add(0x00) as *mut u64, alloc_base as u64); // AllocationBase
                ptr::write_unaligned(buf.add(0x08) as *mut u32, 0x40); // AllocationProtect
                ptr::write_unaligned(buf.add(0x0C) as *mut u32, if is_img { 0x4 } else { 0x1 }); // MappedImage vs Private
                ptr::write_unaligned(buf.add(0x10) as *mut u64, region_size as u64); // RegionSize
                if needed >= 32 {
                    ptr::write_unaligned(buf.add(0x18) as *mut u64, region_size as u64); // CommitSize
                }
            }
            let inv_cnt = if alloc_base == 0x78e5_0000 {
                unsafe { ptr::read_unaligned((alloc_base + 0x134000) as *const u32) }
            } else {
                0
            };
            println!(
                "[nt] NtQueryVirtualMemory(Region, addr=0x{addr:x}, len={len}, ret_len={needed}) -> base=0x{alloc_base:x} size=0x{region_size:x} img={is_img} inv_cnt={inv_cnt}"
            );
            if alloc_base == 0x78e5_0000 {
                unsafe {
                    let tbl = (alloc_base + 0x134010) as *const u8;
                    for i in 0..inv_cnt.min(4) as usize {
                        let e = tbl.add(i * 24);
                        let ft = ptr::read_unaligned(e as *const u64);
                        let ib = ptr::read_unaligned(e.add(8) as *const u64);
                        let sz = ptr::read_unaligned(e.add(16) as *const u32);
                        let st = ptr::read_unaligned(e.add(20) as *const u32);
                        println!("[nt][DBG] InvTbl[{i}]: ft=0x{ft:x} base=0x{ib:x} img_sz=0x{sz:x} tbl_sz=0x{st:x}");
                    }
                }
            }
            if is_img && !ENTERED_EXE.swap(true, Ordering::SeqCst) {
                let heap: u64;
                unsafe {
                    let peb: u64;
                    core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, readonly));
                    heap = ptr::read_unaligned((peb as *const u8).add(0x30) as *const u64);
                }
                if heap != 0 {
                    if let Some(&(entry, rsp, peb)) = ENTRY_FALLBACK.get() {
                        // Asegurar LdrpNtDllDataTableEntry (ntdll+0x132448) para forwarders NTDLL.*
                        if alloc_base == 0x78e5_0000 {
                            unsafe {
                                let slot = (alloc_base + 0x132448) as *mut u64;
                                if ptr::read_unaligned(slot) == 0 {
                                    let mut found: u64 = 0;
                                    let ldr = ptr::read_unaligned((peb as *const u8).add(0x18) as *const u64);
                                    if ldr > 0x10000 {
                                        let head = ldr + 0x10; // InLoadOrderModuleList
                                        let mut cur = ptr::read_unaligned(head as *const u64);
                                        for _ in 0..32 {
                                            if cur == 0 || cur == head {
                                                break;
                                            }
                                            let dll_base = ptr::read_unaligned((cur as *const u8).add(0x30) as *const u64);
                                            if dll_base == alloc_base as u64 {
                                                found = cur;
                                                break;
                                            }
                                            cur = ptr::read_unaligned(cur as *const u64);
                                        }
                                    }
                                    if found == 0 {
                                        if let Ok(mem) = mmap_anonymous(
                                            ptr::null_mut(),
                                            0x1000,
                                            ProtFlags::READ | ProtFlags::WRITE,
                                            MapFlags::PRIVATE,
                                        ) {
                                            let p = mem as *mut u8;
                                            ptr::write_unaligned(p.add(0x30) as *mut u64, alloc_base as u64);
                                            ptr::write_unaligned(p.add(0x40) as *mut u32, region_size as u32);
                                            found = p as u64;
                                        }
                                    }
                                    if found != 0 {
                                        ptr::write_unaligned(slot, found);
                                        println!("[cole-nt-ld] LdrpNtDllDataTableEntry (0x{:x}) = 0x{found:x}", slot as usize);
                                    }
                                }
                            }
                        }
                        unsafe { link_preloaded_dlls_into_peb_ldr(peb); }
                        println!(
                            "[cole-nt-ld] LdrpInitializeProcess listo (ProcessHeap=0x{heap:x}). Saltando a entry (0x{entry:x})...\n"
                        );
                        unsafe {
                            core::arch::asm!(
                                "mov rsp, r10",
                                "jmp rax",
                                in("r10") rsp,
                                in("rcx") peb,
                                in("rax") entry,
                                options(noreturn)
                            );
                        }
                    }
                }
            }
            STATUS_SUCCESS
        }
        _ => {
            println!(
                "[nt][STUB] NtQueryVirtualMemory(addr=0x{addr:x}, class={class}, len={len}) -> NOT_IMPLEMENTED"
            );
            STATUS_NOT_IMPLEMENTED
        }
    }
}

fn nt_protect_virtual_memory(f: &SyscallFrame) -> i32 {
    let base_ptr = f.arg2 as *mut usize;
    let size_ptr = f.arg3 as *mut usize;
    let new_prot = f.arg4 as u32;
    let old_prot_ptr = unsafe { f.stack_arg(0) } as *mut u32;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let prot = match new_prot & 0xFF {
        0x01 => MprotectFlags::empty(),
        0x02 => MprotectFlags::READ,
        0x04 | 0x08 => MprotectFlags::READ | MprotectFlags::WRITE,
        0x10 => MprotectFlags::EXEC,
        0x20 => MprotectFlags::READ | MprotectFlags::EXEC,
        0x40 | 0x80 => MprotectFlags::READ | MprotectFlags::WRITE | MprotectFlags::EXEC,
        _ => MprotectFlags::READ | MprotectFlags::WRITE,
    };
    unsafe {
        let page = *base_ptr & !0xFFF;
        let size = (*size_ptr + 0xFFF) & !0xFFF;
        let _ = mprotect(page as *mut _, size, prot);
        if !old_prot_ptr.is_null() {
            *old_prot_ptr = 0x04;
        }
    }
    STATUS_SUCCESS
}

pub fn patch_ntdll_syscalls(ntdll: &MappedPe) -> Result<usize, String> {
    let mut stubs: Vec<(u32, usize, String)> = Vec::new();
    let mut ssn_map: HashMap<u32, String> = HashMap::new();

    for (name, &addr) in &ntdll.exports {
        let bytes = unsafe { core::slice::from_raw_parts(addr as *const u8, 12) };
        if bytes[0] == 0x4C && bytes[1] == 0x8B && bytes[2] == 0xD1 && bytes[3] == 0xB8 {
            let ssn = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            if name.starts_with("Nt") || !ssn_map.contains_key(&ssn) {
                ssn_map.insert(ssn, name.clone());
            }
            stubs.push((ssn, addr, name.clone()));
        }
    }

    stubs.sort_by_key(|&(_, addr, _)| addr);
    stubs.dedup_by_key(|&mut (_, addr, _)| addr);

    let mut all_exp: Vec<(usize, String)> = ntdll
        .exports
        .iter()
        .map(|(n, &a)| (a, n.clone()))
        .collect();
    all_exp.sort_by_key(|&(a, _)| a);
    let _ = NTDLL_EXPORTS.set(all_exp);
    let _ = SSN_NAMES.set(ssn_map);

    let tramp_bytes = ((stubs.len() * 32) + 0xFFF) & !0xFFF;
    let tramp_mem = unsafe {
        mmap_anonymous(
            ptr::null_mut(),
            tramp_bytes.max(0x1000),
            ProtFlags::READ | ProtFlags::WRITE,
            MapFlags::PRIVATE,
        )
        .map_err(|e| format!("No se pudo reservar página de trampolines: {e}"))? as *mut u8
    };

    unsafe {
        mprotect(
            ntdll.base as *mut _,
            ntdll.size_of_image,
            MprotectFlags::READ | MprotectFlags::WRITE | MprotectFlags::EXEC,
        )
        .map_err(|e| format!("mprotect RWX falló en ntdll: {e}"))?;
    }

    let dispatch_addr = cole_syscall_trampoline as *const () as usize as u64;

    for (i, &(ssn, stub_addr, _)) in stubs.iter().enumerate() {
        let slot = unsafe { tramp_mem.add(i * 32) };

        unsafe {
            ptr::write(slot.add(0), 0xB8);
            ptr::write_unaligned(slot.add(1) as *mut u32, ssn);
            ptr::write(slot.add(5), 0x49);
            ptr::write(slot.add(6), 0xBB);
            ptr::write_unaligned(slot.add(7) as *mut u64, dispatch_addr);
            ptr::write(slot.add(15), 0x41);
            ptr::write(slot.add(16), 0xFF);
            ptr::write(slot.add(17), 0xE3);

            let dst = stub_addr as *mut u8;
            ptr::write(dst.add(0), 0x48);
            ptr::write(dst.add(1), 0xB8);
            ptr::write_unaligned(dst.add(2) as *mut u64, slot as u64);
            ptr::write(dst.add(10), 0xFF);
            ptr::write(dst.add(11), 0xE0);
        }
    }

    unsafe {
        mprotect(
            tramp_mem as *mut _,
            tramp_bytes.max(0x1000),
            MprotectFlags::READ | MprotectFlags::EXEC,
        )
        .map_err(|e| format!("mprotect RX falló en trampolines: {e}"))?;
    }

    Ok(stubs.len())
}

pub fn patch_win32k_syscalls(base: usize, map_size: usize, dll_label: &str) -> usize {
    if map_size < 0x1000 {
        return 0;
    }
    let img = unsafe { core::slice::from_raw_parts(base as *const u8, map_size) };
    if &img[0..2] != b"MZ" {
        return 0;
    }
    let pe_off = u32::from_le_bytes(img[0x3C..0x40].try_into().unwrap()) as usize;
    if pe_off + 24 + 120 > map_size || &img[pe_off..pe_off + 4] != b"PE\0\0" {
        return 0;
    }
    let opt_off = pe_off + 24;
    let magic = u16::from_le_bytes(img[opt_off..opt_off + 2].try_into().unwrap());
    if magic != 0x20B {
        return 0;
    }

    // 1. Mapear RVA -> nombre de export para nombrar stubs exportados (NtGdi*, NtUser*)
    let mut rva_to_name: HashMap<usize, String> = HashMap::new();
    let num_dirs = u32::from_le_bytes(img[opt_off + 108..opt_off + 112].try_into().unwrap()) as usize;
    if num_dirs > 0 {
        let exp_rva = u32::from_le_bytes(img[opt_off + 112..opt_off + 116].try_into().unwrap()) as usize;
        if exp_rva != 0 && exp_rva + 40 <= map_size {
            let num_names = u32::from_le_bytes(img[exp_rva + 24..exp_rva + 28].try_into().unwrap()) as usize;
            let funcs_rva = u32::from_le_bytes(img[exp_rva + 28..exp_rva + 32].try_into().unwrap()) as usize;
            let names_rva = u32::from_le_bytes(img[exp_rva + 32..exp_rva + 36].try_into().unwrap()) as usize;
            let ords_rva = u32::from_le_bytes(img[exp_rva + 36..exp_rva + 40].try_into().unwrap()) as usize;
            for i in 0..num_names {
                if names_rva + i * 4 + 4 > map_size || ords_rva + i * 2 + 2 > map_size {
                    break;
                }
                let nrva = u32::from_le_bytes(img[names_rva + i * 4..names_rva + i * 4 + 4].try_into().unwrap()) as usize;
                let ord = u16::from_le_bytes(img[ords_rva + i * 2..ords_rva + i * 2 + 2].try_into().unwrap()) as usize;
                if funcs_rva + ord * 4 + 4 > map_size || nrva >= map_size {
                    continue;
                }
                let frva = u32::from_le_bytes(img[funcs_rva + ord * 4..funcs_rva + ord * 4 + 4].try_into().unwrap()) as usize;
                if let Ok(cstr) = unsafe { std::ffi::CStr::from_ptr((base + nrva) as *const _).to_str() } {
                    rva_to_name.entry(frva).or_insert_with(|| cstr.to_string());
                }
            }
        }
    }

    // 2. Escanear toda la imagen buscando stubs Shadow SSDT: 4C 8B D1 B8 <ssn:u32> 0F 05
    let mut stubs: Vec<(u32, usize, String)> = Vec::new();
    let mut off = 0usize;
    while off + 12 <= map_size {
        if img[off] == 0x4C
            && img[off + 1] == 0x8B
            && img[off + 2] == 0xD1
            && img[off + 3] == 0xB8
            && img[off + 8] == 0x0F
            && img[off + 9] == 0x05
        {
            let ssn = u32::from_le_bytes([img[off + 4], img[off + 5], img[off + 6], img[off + 7]]);
            if (0x1000..0x1500).contains(&ssn) {
                let name = rva_to_name
                    .get(&off)
                    .cloned()
                    .unwrap_or_else(|| format!("win32k_0x{ssn:04x}"));
                stubs.push((ssn, base + off, name));
                off += 10;
                continue;
            }
        }
        off += 1;
    }

    if stubs.is_empty() {
        return 0;
    }

    // Asegurar permisos RWX en la imagen antes de parchear los stubs .text (load_pe64 deja .text en RX)
    let _ = unsafe {
        mprotect(
            base as *mut _,
            (map_size + 0xFFF) & !0xFFF,
            MprotectFlags::READ | MprotectFlags::WRITE | MprotectFlags::EXEC,
        )
    };

    let tramp_bytes = ((stubs.len() * 32) + 0xFFF) & !0xFFF;
    let alloc_len = tramp_bytes.max(0x1000);
    // Reservar trampolines por debajo de 4 GB (< 0x70000000) para poder parchear cada stub de 11 bytes
    // con solo 7 bytes: `B8 <addr32> FF E0` (mov eax, imm32; jmp rax), sin pisar jamás el byte 11!
    static NEXT_W32K_TRAMP: AtomicUsize = AtomicUsize::new(0x5200_0000);
    let mut tramp_raw = ptr::null_mut();
    for _ in 0..32 {
        let hint = NEXT_W32K_TRAMP.fetch_add((alloc_len + 0xFFFF) & !0xFFFF, Ordering::Relaxed);
        if let Ok(p) = unsafe {
            mmap_anonymous(
                hint as *mut _,
                alloc_len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        } {
            if (p as usize) + alloc_len < 0x1_0000_0000 {
                tramp_raw = p;
                break;
            }
            let _ = unsafe { munmap(p, alloc_len) };
        }
    }
    if tramp_raw.is_null() {
        let Ok(p) = (unsafe {
            mmap_anonymous(
                ptr::null_mut(),
                alloc_len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        }) else {
            return 0;
        };
        tramp_raw = p;
    }
    let tramp_mem = tramp_raw as *mut u8;
    let dispatch_addr = cole_syscall_trampoline as *const () as usize as u64;

    if let Ok(mut map) = win32k_ssn_names().lock() {
        for (i, (ssn, stub_addr, name)) in stubs.iter().enumerate() {
            map.entry(*ssn).or_insert_with(|| name.clone());
            let slot = unsafe { tramp_mem.add(i * 32) };
            unsafe {
                ptr::write(slot.add(0), 0xB8);
                ptr::write_unaligned(slot.add(1) as *mut u32, *ssn);
                ptr::write(slot.add(5), 0x49);
                ptr::write(slot.add(6), 0xBB);
                ptr::write_unaligned(slot.add(7) as *mut u64, dispatch_addr);
                ptr::write(slot.add(15), 0x41);
                ptr::write(slot.add(16), 0xFF);
                ptr::write(slot.add(17), 0xE3);

                let dst = *stub_addr as *mut u8;
                if (slot as u64) < 0x1_0000_0000 {
                    // 7 bytes exactos: mov eax, <slot32>; jmp rax; 3x nop (no toca bytes 10..11)
                    ptr::write(dst.add(0), 0xB8);
                    ptr::write_unaligned(dst.add(1) as *mut u32, slot as u32);
                    ptr::write(dst.add(5), 0xFF);
                    ptr::write(dst.add(6), 0xE0);
                    ptr::write(dst.add(7), 0x90);
                    ptr::write(dst.add(8), 0x90);
                    ptr::write(dst.add(9), 0x90);
                } else {
                    ptr::write(dst.add(0), 0x48);
                    ptr::write(dst.add(1), 0xB8);
                    ptr::write_unaligned(dst.add(2) as *mut u64, slot as u64);
                    ptr::write(dst.add(10), 0xFF);
                    ptr::write(dst.add(11), 0xE0);
                }
            }
        }
    }

    let _ = unsafe {
        mprotect(
            tramp_mem as *mut _,
            tramp_bytes.max(0x1000),
            MprotectFlags::READ | MprotectFlags::EXEC,
        )
    };
    let _ = dll_label;
    stubs.len()
}

pub fn install_segv_handler() {
    #[repr(C)]
    struct SigAction {
        sa_sigaction: usize,
        sa_flags: u64,
        sa_restorer: usize,
        sa_mask: [u64; 16],
    }

    unsafe extern "C" fn segv_handler(sig: i32, info: *const u8, uctx: *const u8) {
        let fault_addr = if !info.is_null() {
            unsafe { ptr::read_unaligned(info.add(0x10) as *const u64) }
        } else {
            0
        };
        // Linux x86_64 ucontext_t: mcontext.gregs starts at +0x28
        // REG_R8=0, R9=1, R10=2, R11=3, R12=4, R13=5, R14=6, R15=7,
        // RDI=8, RSI=9, RBP=10, RBX=11, RDX=12, RAX=13, RCX=14, RSP=15, RIP=16
        let (rip, rsp, rcx, rdx, rax, rbx) = if !uctx.is_null() {
            unsafe {
                let gregs = uctx.add(0x28) as *const u64;
                (
                    ptr::read_unaligned(gregs.add(16)),
                    ptr::read_unaligned(gregs.add(15)),
                    ptr::read_unaligned(gregs.add(14)),
                    ptr::read_unaligned(gregs.add(12)),
                    ptr::read_unaligned(gregs.add(13)),
                    ptr::read_unaligned(gregs.add(11)),
                )
            }
        } else {
            (0, 0, 0, 0, 0, 0)
        };
        let tid: i64;
        unsafe {
            core::arch::asm!(
                "syscall",
                in("rax") 186_u64, // SYS_gettid
                lateout("rax") tid,
                out("rcx") _,
                out("r11") _,
                options(nostack)
            );
        }
        eprintln!(
            "[SEGV] sig={sig} pid={} tid={tid} addr=0x{fault_addr:x} rip=0x{rip:x} rsp=0x{rsp:x} rcx=0x{rcx:x} rdx=0x{rdx:x} rax=0x{rax:x} rbx=0x{rbx:x}",
            std::process::id()
        );
        if rsp > 0x10000 {
            let mut frames = Vec::new();
            for i in 0..48usize {
                let v = unsafe { ptr::read_unaligned((rsp as usize + i * 8) as *const u64) } as usize;
                if let Some((base, _)) = find_image_range(v) {
                    frames.push(format!("0x{v:x}(base=0x{base:x}+0x{:x})", v - base));
                    if frames.len() >= 8 {
                        break;
                    }
                }
            }
            eprintln!("[SEGV] stack_frames: {}", frames.join(" <- "));
        }
        unsafe {
            core::arch::asm!(
                "syscall",
                in("rax") 231_u64, // SYS_exit_group
                in("rdi") (128 + sig) as u64,
                options(noreturn)
            );
        }
    }

    #[unsafe(naked)]
    unsafe extern "C" fn segv_restorer() {
        core::arch::naked_asm!("mov eax, 15", "syscall");
    }

    // Registrar sigaltstack (64 KB) para poder volcar incluso ante stack overflow / rsp roto
    #[repr(C)]
    struct StackT {
        ss_sp: usize,
        ss_flags: i32,
        _pad: i32,
        ss_size: usize,
    }
    if let Ok(alt_sp) = unsafe {
        rustix::mm::mmap_anonymous(
            ptr::null_mut(),
            65536,
            rustix::mm::ProtFlags::READ | rustix::mm::ProtFlags::WRITE,
            rustix::mm::MapFlags::PRIVATE,
        )
    } {
        let ss = StackT {
            ss_sp: alt_sp as usize,
            ss_flags: 0,
            _pad: 0,
            ss_size: 65536,
        };
        unsafe {
            let _ret: i64;
            core::arch::asm!(
                "syscall",
                in("rax") 131_u64, // SYS_sigaltstack
                in("rdi") &ss as *const StackT,
                in("rsi") 0_u64,
                lateout("rax") _ret,
                out("rcx") _,
                out("r11") _,
            );
        }
    }

    let sa = SigAction {
        sa_sigaction: segv_handler as *const () as usize,
        sa_flags: 0x0400_0000 | 0x0800_0000 | 0x0000_0004 | 0x8000_0000, // SA_RESTORER | SA_ONSTACK | SA_SIGINFO | SA_RESETHAND
        sa_restorer: segv_restorer as *const () as usize,
        sa_mask: [0u64; 16],
    };
    for sig_num in [4_u64, 5, 6, 7, 8, 11, 15, 31] {
        // SIGILL(4), SIGTRAP(5), SIGBUS(7), SIGFPE(8), SIGSEGV(11)
        unsafe {
            let _ret: i64;
            core::arch::asm!(
                "syscall",
                in("rax") 13_u64, // SYS_rt_sigaction
                in("rdi") sig_num,
                in("rsi") &sa as *const SigAction,
                in("rdx") 0_u64,
                in("r10") 8_u64,  // sigsetsize = 8
                lateout("rax") _ret,
                out("rcx") _,
                out("r11") _,
            );
        }
    }
}
