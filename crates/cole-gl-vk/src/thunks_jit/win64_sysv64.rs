
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub struct SyncCell<T>(pub UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    pub const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }
    #[inline(always)]
    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

const RTLD_LAZY: i32 = 1;
const RTLD_NOW: i32 = 2;
const RTLD_GLOBAL: i32 = 0x100;

const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const PROT_EXEC: i32 = 0x4;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;

unsafe extern "C" {
    fn dlopen(filename: *const u8, flags: i32) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn write(fd: i32, buf: *const u8, count: usize) -> isize;
}

fn gl_log(msg: &str) {
    unsafe {
        let _ = write(2, b"[libcole-gl.so] ".as_ptr(), 16);
        let _ = write(2, msg.as_ptr(), msg.len());
        let _ = write(2, b"\n".as_ptr(), 1);
    }
}

/// Resuelve una vez el puntero `sysv64` real de `libvulkan.so` y lo cachea en `$cache`.
macro_rules! cached_raw {
    ($cache:ident, $dev:expr, $name:expr) => {{
        let mut r = $cache.load(Ordering::Relaxed);
        if r == 0 {
            r = lookup_raw_vk_device($dev, $name.as_ptr());
            if r != 0 {
                $cache.store(r, Ordering::Relaxed);
            }
        }
        r
    }};
}

// ===========================================================================
// Traductor JIT `win64` -> `sysv64` para funciones `vk*` y `gl*` de Linux
// ===========================================================================

#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn win64_to_sysv64_bridge() {
    core::arch::naked_asm!(
        // Al entrar desde el llamador MS x64 (`win64`), RSP % 16 == 8:
        //   [rsp + 0x00] = return address
        //   [rsp + 0x08] = shadow space slot 0 (preserva rdi)
        //   [rsp + 0x10] = shadow space slot 1 (preserva rsi)
        //   [rsp + 0x28] = arg5
        //   [rsp + 0x30] = arg6
        //   [rsp + 0x38..0x60] = arg7..arg12
        //   rax          = dirección de la función real sysv64 en libvulkan.so.1 / libGL.so.1
        // Reservamos 0xD8 bytes (216 = 13*16 + 8 -> RSP queda alineado a 16 bytes):
        //   [rsp + 0x00..0x28] = arg7..arg12 para el callee sysv64
        //   [rsp + 0x30..0xC0] = preservación de xmm6..xmm15 (no volátiles en win64, volátiles en sysv64)
        "mov [rsp + 0x08], rdi",
        "mov [rsp + 0x10], rsi",
        "mov rdi, rcx",
        "mov rsi, rdx",
        "mov rdx, r8",
        "mov rcx, r9",
        "mov r8, [rsp + 0x28]",
        "mov r9, [rsp + 0x30]",
        "sub rsp, 0xD8",
        "movaps [rsp + 0x30], xmm6",
        "movaps [rsp + 0x40], xmm7",
        "movaps [rsp + 0x50], xmm8",
        "movaps [rsp + 0x60], xmm9",
        "movaps [rsp + 0x70], xmm10",
        "movaps [rsp + 0x80], xmm11",
        "movaps [rsp + 0x90], xmm12",
        "movaps [rsp + 0xA0], xmm13",
        "movaps [rsp + 0xB0], xmm14",
        "movaps [rsp + 0xC0], xmm15",
        "mov r10, [rsp + 0x110]",
        "mov [rsp + 0x00], r10",
        "mov r10, [rsp + 0x118]",
        "mov [rsp + 0x08], r10",
        "mov r10, [rsp + 0x120]",
        "mov [rsp + 0x10], r10",
        "mov r10, [rsp + 0x128]",
        "mov [rsp + 0x18], r10",
        "mov r10, [rsp + 0x130]",
        "mov [rsp + 0x20], r10",
        "mov r10, [rsp + 0x138]",
        "mov [rsp + 0x28], r10",
        "call rax",
        "movaps xmm6, [rsp + 0x30]",
        "movaps xmm7, [rsp + 0x40]",
        "movaps xmm8, [rsp + 0x50]",
        "movaps xmm9, [rsp + 0x60]",
        "movaps xmm10, [rsp + 0x70]",
        "movaps xmm11, [rsp + 0x80]",
        "movaps xmm12, [rsp + 0x90]",
        "movaps xmm13, [rsp + 0xA0]",
        "movaps xmm14, [rsp + 0xB0]",
        "movaps xmm15, [rsp + 0xC0]",
        "add rsp, 0xD8",
        "mov rdi, [rsp + 0x08]",
        "mov rsi, [rsp + 0x10]",
        "ret",
    );
}

const MAX_THUNKS: usize = 8192;
const THUNK_SLOT_SIZE: usize = 32;

#[derive(Copy, Clone)]
struct ThunkEntry {
    sysv_target: usize,
    win64_thunk: usize,
}

static THUNK_PAGE: AtomicUsize = AtomicUsize::new(0);
static THUNK_COUNT: AtomicUsize = AtomicUsize::new(0);
static THUNK_TABLE: SyncCell<[ThunkEntry; MAX_THUNKS]> = SyncCell::new([
    ThunkEntry {
        sysv_target: 0,
        win64_thunk: 0,
    };
    MAX_THUNKS
]);

pub unsafe fn wrap_sysv64_to_win64(sysv_fn: usize) -> usize {
    if sysv_fn == 0 {
        return 0;
    }
    let used = THUNK_COUNT.load(Ordering::Acquire);
    let table = &mut *THUNK_TABLE.get();
    for i in 0..used {
        if table[i].sysv_target == sysv_fn {
            return table[i].win64_thunk;
        }
    }
    if used >= MAX_THUNKS {
        return sysv_fn;
    }

    let mut page = THUNK_PAGE.load(Ordering::Acquire);
    if page == 0 {
        let ptr = mmap(
            ptr::null_mut(),
            MAX_THUNKS * THUNK_SLOT_SIZE,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if ptr.is_null() || (ptr as usize) == usize::MAX {
            return sysv_fn;
        }
        page = ptr as usize;
        THUNK_PAGE.store(page, Ordering::Release);
    }

    let slot_addr = page + used * THUNK_SLOT_SIZE;
    let code = slot_addr as *mut u8;
    #[cfg(target_arch = "x86")]
    {
        let _ = (page, used);
        sysv_fn
    }
    #[cfg(target_arch = "x86_64")]
    {
            let bridge_addr = win64_to_sysv64_bridge as *const () as usize;

            // movabs rax, sysv_fn (48 B8 <u64>)
            *code.add(0) = 0x48;
            *code.add(1) = 0xB8;
            core::ptr::write_unaligned(code.add(2) as *mut u64, sysv_fn as u64);

            // movabs r11, bridge_addr (49 BB <u64>)
            *code.add(10) = 0x49;
            *code.add(11) = 0xBB;
            core::ptr::write_unaligned(code.add(12) as *mut u64, bridge_addr as u64);

            // jmp r11 (41 FF E3)
            *code.add(20) = 0x41;
            *code.add(21) = 0xFF;
            *code.add(22) = 0xE3;

            table[used] = ThunkEntry {
                sysv_target: sysv_fn,
                win64_thunk: slot_addr,
            };
            THUNK_COUNT.store(used + 1, Ordering::Release);
            slot_addr
    }
}

