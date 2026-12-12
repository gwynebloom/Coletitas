//! Tipos base, estructuras de proceso/hilo (PEB, TEB, LDR, SharedUserData) y códigos de estado de Coletitas

use core::sync::atomic::{AtomicUsize, Ordering};

pub type ColeStatus = i32;
pub type ColeHandle = *mut core::ffi::c_void;
pub type ColePtr = *mut core::ffi::c_void;
pub type ColeBool = i32;

// Códigos de estado binarios de Coletitas
pub const COLE_OK: ColeStatus = 0;
pub const COLE_WAIT_0: ColeStatus = 0;
pub const COLE_WAIT_ABANDONED: ColeStatus = 0x0000_0080;
pub const COLE_TIMEOUT: ColeStatus = 0x0000_0102;
pub const COLE_PENDING: ColeStatus = 0x0000_0103;
pub const COLE_NO_MORE_FILES: ColeStatus = 0x80000006u32 as i32;
pub const COLE_NO_MORE_ENTRIES: ColeStatus = 0x8000001Au32 as i32;
pub const COLE_BUFFER_OVERFLOW: ColeStatus = 0x80000005u32 as i32;

pub const COLE_ERR_GENERAL: ColeStatus = -1073741823;          // 0xC0000001
pub const COLE_ERR_NOT_IMPLEMENTED: ColeStatus = -1073741822;  // 0xC0000002
pub const COLE_ERR_INVALID_CLASS: ColeStatus = -1073741821;    // 0xC0000003
pub const COLE_ERR_LEN_MISMATCH: ColeStatus = -1073741820;     // 0xC0000004
pub const COLE_ERR_ACCESS_VIOLATION: ColeStatus = -1073741819; // 0xC0000005
pub const COLE_ERR_INVALID_HANDLE: ColeStatus = -1073741816;   // 0xC0000008
pub const COLE_ERR_INVALID_PARAM: ColeStatus = -1073741811;    // 0xC000000D
pub const COLE_ERR_NO_SUCH_FILE: ColeStatus = -1073741809;     // 0xC000000F
pub const COLE_ERR_EOF: ColeStatus = -1073741807;              // 0xC0000011
pub const COLE_ERR_NO_MEMORY: ColeStatus = -1073741801;        // 0xC0000017
pub const COLE_ERR_ACCESS_DENIED: ColeStatus = -1073741790;    // 0xC0000022
pub const COLE_ERR_BUFFER_TOO_SMALL: ColeStatus = -1073741789; // 0xC0000023
pub const COLE_ERR_OBJECT_TYPE_MISMATCH: ColeStatus = -1073741788; // 0xC0000024
pub const COLE_ERR_INVALID_NAME: ColeStatus = 0xC0000033u32 as i32;
pub const COLE_ERR_NAME_NOT_FOUND: ColeStatus = -1073741772;   // 0xC0000034
pub const COLE_ERR_NAME_COLLISION: ColeStatus = -1073741771;   // 0xC0000035
pub const COLE_ERR_PATH_NOT_FOUND: ColeStatus = -1073741766;   // 0xC000003A
pub const COLE_ERR_MUTANT_NOT_OWNED: ColeStatus = 0xC0000046u32 as i32;
pub const COLE_ERR_SEMAPHORE_LIMIT: ColeStatus = 0xC0000047u32 as i32;
pub const COLE_ERR_PROC_NOT_FOUND: ColeStatus = -1073741702;   // 0xC000007A
pub const COLE_ERR_BAD_IMAGE_FORMAT: ColeStatus = -1073741701; // 0xC000007B
pub const COLE_ERR_MOD_NOT_FOUND: ColeStatus = -1073741515;    // 0xC0000135
pub const COLE_ERR_ENTRY_NOT_FOUND: ColeStatus = -1073741511;  // 0xC0000139

// Constantes de Protección y Asignación de Memoria Virtual
pub const PAGE_NOACCESS: u32          = 0x01;
pub const PAGE_READONLY: u32          = 0x02;
pub const PAGE_READWRITE: u32         = 0x04;
pub const PAGE_WRITECOPY: u32         = 0x08;
pub const PAGE_EXECUTE: u32           = 0x10;
pub const PAGE_EXECUTE_READ: u32      = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
pub const PAGE_GUARD: u32             = 0x100;

pub const MEM_COMMIT: u32      = 0x0000_1000;
pub const MEM_RESERVE: u32     = 0x0000_2000;
pub const MEM_DECOMMIT: u32    = 0x0000_4000;
pub const MEM_RELEASE: u32     = 0x0000_8000;
pub const MEM_FREE: u32        = 0x0001_0000;
pub const MEM_PRIVATE: u32     = 0x0002_0000;
pub const MEM_MAPPED: u32      = 0x0004_0000;
pub const MEM_RESET: u32       = 0x0008_0000;
pub const MEM_IMAGE: u32       = 0x0100_0000;

// Constantes de Creación/Apertura de Archivos
pub const FILE_SUPERSEDE: u32           = 0x0000_0000;
pub const FILE_OPEN: u32                = 0x0000_0001;
pub const FILE_CREATE: u32              = 0x0000_0002;
pub const FILE_OPEN_IF: u32             = 0x0000_0003;
pub const FILE_OVERWRITE: u32           = 0x0000_0004;
pub const FILE_OVERWRITE_IF: u32        = 0x0000_0005;

pub const FILE_SUPERSEDED: usize        = 0;
pub const FILE_OPENED: usize            = 1;
pub const FILE_CREATED: usize           = 2;
pub const FILE_OVERWRITTEN: usize       = 3;

pub const FILE_DIRECTORY_FILE: u32      = 0x0000_0001;
pub const FILE_NON_DIRECTORY_FILE: u32  = 0x0000_0040;
pub const FILE_DELETE_ON_CLOSE: u32     = 0x0000_1000;

pub const FILE_ATTRIBUTE_READONLY: u32  = 0x0000_0001;
pub const FILE_ATTRIBUTE_HIDDEN: u32    = 0x0000_0002;
pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_ARCHIVE: u32   = 0x0000_0020;
pub const FILE_ATTRIBUTE_NORMAL: u32    = 0x0000_0080;

// Tipos de Valores del Registro
pub const REG_NONE: u32       = 0;
pub const REG_SZ: u32         = 1;
pub const REG_EXPAND_SZ: u32  = 2;
pub const REG_BINARY: u32     = 3;
pub const REG_DWORD: u32      = 4;
pub const REG_MULTI_SZ: u32   = 7;
pub const REG_QWORD: u32      = 11;

// Direcciones fijas de estructuras de entorno Coletitas en el espacio de usuario Linux
pub const COLE_SHARED_USER_DATA_VA: usize = 0x0000_0000_7FFE_0000;
pub const COLE_DEFAULT_PEB_VA: usize      = 0x0000_0000_7FFD_D000;
pub const COLE_DEFAULT_TEB_VA: usize      = 0x0000_0000_7FFD_E000;
pub const COLE_DEFAULT_LDR_VA: usize      = 0x0000_0000_7FFD_C000;
pub const COLE_DEFAULT_PARAMS_VA: usize   = 0x0000_0000_7FFD_A000;

pub const USER_ADDR_MIN: usize = 0x10000;
#[cfg(target_pointer_width = "64")]
pub const USER_ADDR_MAX: usize = 0x0000_7FFF_FFFF_0000;
#[cfg(target_pointer_width = "32")]
pub const USER_ADDR_MAX: usize = 0xFFFF_F000;

pub static G_TEB_FALLBACK: AtomicUsize = AtomicUsize::new(0);
pub static G_PEB_FALLBACK: AtomicUsize = AtomicUsize::new(0);
pub const COLE_TEB_SEG_MAGIC_VA: usize = COLE_SHARED_USER_DATA_VA + 0x7F0;
pub const COLE_TEB_SEG_MAGIC: u32 = 0x4753_4F4B; // "GSOK"
static TEB_SEG_READY: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

#[inline(always)]
pub fn mark_teb_segment_active() {
    TEB_SEG_READY.store(1, Ordering::Release);
}

#[inline(always)]
pub fn is_teb_segment_active() -> bool {
    if TEB_SEG_READY.load(Ordering::Acquire) != 0 {
        return true;
    }
    #[cfg(target_arch = "x86")]
    unsafe {
        let fs_sel: u16;
        core::arch::asm!("mov {:x}, fs", out(reg) fs_sel, options(nostack, preserves_flags, nomem));
        if fs_sel != 0 {
            TEB_SEG_READY.store(1, Ordering::Release);
            return true;
        }
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        // Verificar sin recursion (syscall crudo sin check_ret) si 0x7FFE_0000 está mapeado y marcado GSOK
        let ms = crate::syscall::raw::syscall3(
            crate::syscall::raw::nr::MSYNC,
            COLE_SHARED_USER_DATA_VA,
            4096,
            0,
        );
        if ms == 0 {
            let magic = core::ptr::read_volatile(COLE_TEB_SEG_MAGIC_VA as *const u32);
            if magic == COLE_TEB_SEG_MAGIC {
                TEB_SEG_READY.store(1, Ordering::Release);
                return true;
            }
        }
        return false;
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    {
        false
    }
}

#[inline(always)]
pub fn is_valid_user_ptr(addr: usize) -> bool {
    addr >= USER_ADDR_MIN && addr < USER_ADDR_MAX
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct ColeLargeInteger {
    pub QuadPart: i64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ColeIoStatusBlock {
    pub Status: ColeStatus,
    pub _pad: u32,
    pub Information: usize,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ColeObjectAttributes {
    pub Length: u32,
    pub _pad0: u32,
    pub RootDirectory: ColeHandle,
    pub ObjectName: *mut ColeUnicodeString,
    pub Attributes: u32,
    pub _pad1: u32,
    pub SecurityDescriptor: ColePtr,
    pub SecurityQualityOfService: ColePtr,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ColeClientId {
    pub UniqueProcess: ColeHandle,
    pub UniqueThread: ColeHandle,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct ColeMemoryBasicInformation {
    pub BaseAddress: ColePtr,
    pub AllocationBase: ColePtr,
    pub AllocationProtect: u32,
    pub PartitionId: u16,
    pub _pad0: u16,
    pub RegionSize: usize,
    pub State: u32,
    pub Protect: u32,
    pub Type: u32,
    pub _pad1: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct ColeFileBasicInformation {
    pub CreationTime: i64,
    pub LastAccessTime: i64,
    pub LastWriteTime: i64,
    pub ChangeTime: i64,
    pub FileAttributes: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct ColeFileStandardInformation {
    pub AllocationSize: i64,
    pub EndOfFile: i64,
    pub NumberOfLinks: u32,
    pub DeletePending: u8,
    pub Directory: u8,
    pub _pad: [u8; 2],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct ColeFileNetworkOpenInformation {
    pub CreationTime: i64,
    pub LastAccessTime: i64,
    pub LastWriteTime: i64,
    pub ChangeTime: i64,
    pub AllocationSize: i64,
    pub EndOfFile: i64,
    pub FileAttributes: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct ColeTimeFields {
    pub Year: i16,
    pub Month: i16,
    pub Day: i16,
    pub Hour: i16,
    pub Minute: i16,
    pub Second: i16,
    pub Milliseconds: i16,
    pub Weekday: i16,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ColeCriticalSection {
    pub DebugInfo: ColePtr,
    pub LockCount: i32,
    pub RecursionCount: i32,
    pub OwningThread: ColeHandle,
    pub LockSemaphore: ColeHandle,
    pub SpinCount: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ColeSrwLock {
    pub Ptr: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ColeConditionVariable {
    pub Ptr: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ColeRunOnce {
    pub Ptr: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ColeSListEntry {
    pub Next: *mut ColeSListEntry,
}

#[repr(C, align(16))]
#[derive(Copy, Clone)]
pub struct ColeSListHeader {
    pub Alignment: u64,
    pub Region: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ColeUnicodeString {
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *mut u16,
}

impl ColeUnicodeString {
    pub const fn empty() -> Self {
        Self {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        }
    }

    pub fn as_slice(&self) -> &[u16] {
        let addr = self.Buffer as usize;
        if self.Buffer.is_null() || self.Length == 0 || !is_valid_user_ptr(addr) {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.Buffer, (self.Length / 2) as usize) }
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ColeAnsiString {
    pub Length: u16,
    pub MaximumLength: u16,
    pub Buffer: *mut u8,
}

impl ColeAnsiString {
    pub const fn empty() -> Self {
        Self {
            Length: 0,
            MaximumLength: 0,
            Buffer: core::ptr::null_mut(),
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        let addr = self.Buffer as usize;
        if self.Buffer.is_null() || self.Length == 0 || !is_valid_user_ptr(addr) {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.Buffer, self.Length as usize) }
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug)]
pub struct ColeListEntry {
    pub Flink: *mut ColeListEntry,
    pub Blink: *mut ColeListEntry,
}

impl ColeListEntry {
    pub const fn null() -> Self {
        Self {
            Flink: core::ptr::null_mut(),
            Blink: core::ptr::null_mut(),
        }
    }
}

#[inline(always)]
pub unsafe fn cole_list_init(head: *mut ColeListEntry) {
    unsafe {
        (*head).Flink = head;
        (*head).Blink = head;
    }
}

#[inline(always)]
pub unsafe fn cole_list_insert_tail(head: *mut ColeListEntry, entry: *mut ColeListEntry) {
    unsafe {
        let blink = (*head).Blink;
        (*entry).Flink = head;
        (*entry).Blink = blink;
        (*blink).Flink = entry;
        (*head).Blink = entry;
    }
}

#[inline(always)]
pub unsafe fn cole_list_remove(entry: *mut ColeListEntry) -> bool {
    unsafe {
        let flink = (*entry).Flink;
        let blink = (*entry).Blink;
        if flink.is_null() || blink.is_null() {
            return false;
        }
        (*blink).Flink = flink;
        (*flink).Blink = blink;
        (*entry).Flink = core::ptr::null_mut();
        (*entry).Blink = core::ptr::null_mut();
        flink == blink
    }
}

/// Estructura de datos del cargador (`PEB->Ldr` en offset +0x18 del PEB)
#[repr(C)]
#[derive(Copy, Clone)]
pub struct ColeLdrData {
    pub Length: u32,                                    // +0x00
    pub Initialized: u8,                                // +0x04
    pub _pad0: [u8; 3],                                 // +0x05
    pub SsHandle: ColePtr,                              // +0x08
    pub InLoadOrderModuleList: ColeListEntry,           // +0x10
    pub InMemoryOrderModuleList: ColeListEntry,         // +0x20
    pub InInitializationOrderModuleList: ColeListEntry, // +0x30
    pub EntryInProgress: ColePtr,                       // +0x40
    pub ShutdownInProgress: u8,                         // +0x48
    pub _pad1: [u8; 7],                                 // +0x49
    pub ShutdownThreadId: ColePtr,                      // +0x50
}

/// Entrada de módulo cargado en `ColeLdrData` (compatible a nivel de offsets con binarios PE x64)
#[repr(C)]
#[derive(Copy, Clone)]
pub struct ColeLdrEntry {
    pub InLoadOrderLinks: ColeListEntry,           // +0x00
    pub InMemoryOrderLinks: ColeListEntry,         // +0x10
    pub InInitializationOrderLinks: ColeListEntry, // +0x20
    pub DllBase: ColePtr,                          // +0x30
    pub EntryPoint: ColePtr,                       // +0x38
    pub SizeOfImage: u32,                          // +0x40
    pub _pad0: u32,                                // +0x44
    pub FullDllName: ColeUnicodeString,            // +0x48
    pub BaseDllName: ColeUnicodeString,            // +0x58
    pub Flags: u32,                                // +0x68
    pub LoadCount: i16,                            // +0x6C
    pub TlsIndex: u16,                             // +0x6E
    pub HashLinks: ColeListEntry,                  // +0x70
    pub TimeDateStamp: u32,                        // +0x80
    pub _pad1: u32,                                // +0x84
    pub EntryPointActivationContext: ColePtr,      // +0x88
    pub PatchInformation: ColePtr,                 // +0x90
}

pub const LDR_FLAG_STATIC_LINK: u32           = 0x0000_0002;
pub const LDR_FLAG_IMAGE_DLL: u32             = 0x0000_0004;
pub const LDR_FLAG_LOAD_IN_PROGRESS: u32      = 0x0000_1000;
pub const LDR_FLAG_UNLOAD_IN_PROGRESS: u32    = 0x0000_2000;
pub const LDR_FLAG_ENTRY_PROCESSED: u32       = 0x0000_4000;
pub const LDR_FLAG_ENTRY_INSERTED: u32        = 0x0000_8000;
pub const LDR_FLAG_DONT_CALL_FOR_THREADS: u32 = 0x0004_0000;
pub const LDR_FLAG_PROCESS_ATTACH_CALLED: u32 = 0x0008_0000;
pub const LDR_FLAG_ELF_NATIVE_SO: u32         = 0x4000_0000; // Módulo ELF .so nativo de Coletitas

pub const DLL_PROCESS_DETACH: u32 = 0;
pub const DLL_PROCESS_ATTACH: u32 = 1;
pub const DLL_THREAD_ATTACH: u32  = 2;
pub const DLL_THREAD_DETACH: u32  = 3;

/// Accesores rápidos al TEB (`gs:[0x30]`) y PEB (`gs:[0x60]`) configurados por `ld-coletitasdll-linux.so`,
/// con fallback automático a `G_TEB_FALLBACK` / `G_PEB_FALLBACK` si el kernel host restringe `ARCH_SET_GS`.
#[inline(always)]
pub fn current_teb() -> *mut u8 {
    if !is_teb_segment_active() {
        return G_TEB_FALLBACK.load(Ordering::Relaxed) as *mut u8;
    }
    let mut ptr: usize;
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "mov {0}, gs:[0x30]",
            out(reg) ptr,
            options(nostack, preserves_flags, readonly)
        );
        #[cfg(target_arch = "x86")]
        core::arch::asm!(
            "mov {0}, fs:[0x18]",
            out(reg) ptr,
            options(nostack, preserves_flags, readonly)
        );
    }
    if !is_valid_user_ptr(ptr) {
        ptr = G_TEB_FALLBACK.load(Ordering::Relaxed);
    }
    ptr as *mut u8
}

#[inline(always)]
pub fn current_peb() -> *mut u8 {
    if !is_teb_segment_active() {
        return G_PEB_FALLBACK.load(Ordering::Relaxed) as *mut u8;
    }
    let mut ptr: usize;
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "mov {0}, gs:[0x60]",
            out(reg) ptr,
            options(nostack, preserves_flags, readonly)
        );
        #[cfg(target_arch = "x86")]
        core::arch::asm!(
            "mov {0}, fs:[0x30]",
            out(reg) ptr,
            options(nostack, preserves_flags, readonly)
        );
    }
    if !is_valid_user_ptr(ptr) {
        ptr = G_PEB_FALLBACK.load(Ordering::Relaxed);
    }
    ptr as *mut u8
}

#[inline(always)]
pub fn current_pid() -> u32 {
    let teb = current_teb();
    if is_valid_user_ptr(teb as usize) {
        #[cfg(target_pointer_width = "64")]
        let p = unsafe { *(teb.add(0x40) as *const u64) as u32 };
        #[cfg(target_pointer_width = "32")]
        let p = unsafe { *(teb.add(0x20) as *const u32) };
        if p != 0 {
            return p;
        }
    }
    unsafe { crate::syscall::mem_proc::getpid() as u32 }
}

#[inline(always)]
pub fn current_tid() -> u32 {
    let teb = current_teb();
    if is_valid_user_ptr(teb as usize) {
        #[cfg(target_pointer_width = "64")]
        let t = unsafe { *(teb.add(0x48) as *const u64) as u32 };
        #[cfg(target_pointer_width = "32")]
        let t = unsafe { *(teb.add(0x24) as *const u32) };
        if t != 0 {
            return t;
        }
    }
    unsafe { crate::syscall::mem_proc::gettid() as u32 }
}

#[inline(always)]
pub fn set_last_error(err: u32) {
    let teb = current_teb();
    if is_valid_user_ptr(teb as usize) {
        unsafe {
            #[cfg(target_pointer_width = "64")]
            { *(teb.add(0x68) as *mut u32) = err; }
            #[cfg(target_pointer_width = "32")]
            { *(teb.add(0x34) as *mut u32) = err; }
        }
    }
}

#[inline(always)]
pub fn get_last_error() -> u32 {
    let teb = current_teb();
    if is_valid_user_ptr(teb as usize) {
        #[cfg(target_pointer_width = "64")]
        unsafe { *(teb.add(0x68) as *const u32) }
        #[cfg(target_pointer_width = "32")]
        unsafe { *(teb.add(0x34) as *const u32) }
    } else {
        0
    }
}

#[inline(always)]
pub fn set_last_status(status: ColeStatus) {
    let teb = current_teb();
    if is_valid_user_ptr(teb as usize) {
        unsafe {
            *(teb.add(0x1250) as *mut i32) = status;
        }
    }
}

#[inline(always)]
pub fn get_last_status() -> ColeStatus {
    let teb = current_teb();
    if is_valid_user_ptr(teb as usize) {
        unsafe { *(teb.add(0x1250) as *const i32) }
    } else {
        0
    }
}


use core::cell::UnsafeCell;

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

#[cfg(target_pointer_width = "64")]
pub const VIRTUAL_COLESYS_BASE: usize = 0x0000_0001_8000_0000;
#[cfg(target_pointer_width = "64")]
pub const VIRTUAL_COLEUI_BASE: usize = 0x0000_0001_9000_0000;
#[cfg(target_pointer_width = "64")]
pub const VIRTUAL_COLEGL_BASE: usize = 0x0000_0001_A000_0000;
#[cfg(target_pointer_width = "32")]
pub const VIRTUAL_COLESYS_BASE: usize = 0x7A00_0000;
#[cfg(target_pointer_width = "32")]
pub const VIRTUAL_COLEUI_BASE: usize = 0x7B00_0000;
#[cfg(target_pointer_width = "32")]
pub const VIRTUAL_COLEGL_BASE: usize = 0x7C00_0000;
pub const COLE_SHARED_RUNTIME_VA: usize = 0x0000_0000_7FFE_0800;

/// CONTEXT x64 Windows completo (0x4D0 = 1232 bytes, alineado a 16 bytes).
#[repr(C, align(16))]
#[derive(Copy, Clone)]
pub struct ContextX64 {
    pub p1: u64,
    pub p2: u64,
    pub p3: u64,
    pub p4: u64,
    pub p5: u64,
    pub p6: u64,
    pub context_flags: u32,
    pub mx_csr: u32,
    pub seg_cs: u16,
    pub seg_ds: u16,
    pub seg_es: u16,
    pub seg_fs: u16,
    pub seg_gs: u16,
    pub seg_ss: u16,
    pub eflags: u32,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub flt_header: [u8; 0xA0],
    pub xmm: [[u64; 2]; 16],
    pub reserved_and_vec: [u8; 0x230],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct RuntimeFunction {
    pub begin_rva: u32,
    pub end_rva: u32,
    pub unwind_rva: u32,
}


// ============================================================================
// Estructuras compartidas Win64 (SEH, FindData, Overlapped, StartupInfo, StackFrame64)
// ============================================================================

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ExceptionRecord {
    pub code: u32,
    pub flags: u32,
    pub record: *mut ExceptionRecord,
    pub address: *mut core::ffi::c_void,
    pub nparams: u32,
    pub _pad: u32,
    pub info: [usize; 15],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ExceptionPointers {
    pub record: *mut ExceptionRecord,
    pub context: *mut core::ffi::c_void,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct DispatcherContext {
    pub ControlPc: u64,
    pub ImageBase: u64,
    pub FunctionEntry: *mut core::ffi::c_void,
    pub EstablisherFrame: u64,
    pub TargetIp: u64,
    pub ContextRecord: *mut ContextX64,
    pub LanguageHandler: *mut core::ffi::c_void,
    pub HandlerData: *mut core::ffi::c_void,
    pub HistoryTable: *mut core::ffi::c_void,
    pub ScopeIndex: u32,
    pub Fill0: u32,
}

#[repr(C, packed(4))]
#[derive(Copy, Clone)]
pub struct Win32FindDataW {
    pub attrs: u32,
    pub ctime: u64,
    pub atime: u64,
    pub mtime: u64,
    pub size_high: u32,
    pub size_low: u32,
    pub reserved0: u32,
    pub reserved1: u32,
    pub file_name: [u16; 260],
    pub alt_name: [u16; 14],
}

#[repr(C, packed(4))]
#[derive(Copy, Clone)]
pub struct Win32FileAttributeData {
    pub attrs: u32,
    pub ctime: u64,
    pub atime: u64,
    pub mtime: u64,
    pub size_high: u32,
    pub size_low: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Overlapped {
    pub internal: usize,
    pub internal_high: usize,
    pub offset: u32,
    pub offset_high: u32,
    pub event: *mut core::ffi::c_void,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct StartupInfoW {
    pub cb: u32,
    pub reserved: *mut u16,
    pub desktop: *mut u16,
    pub title: *mut u16,
    pub x: u32,
    pub y: u32,
    pub x_size: u32,
    pub y_size: u32,
    pub x_count_chars: u32,
    pub y_count_chars: u32,
    pub fill_attribute: u32,
    pub flags: u32,
    pub show_window: u16,
    pub cb_reserved2: u16,
    pub lp_reserved2: *mut u8,
    pub std_input: ColeHandle,
    pub std_output: ColeHandle,
    pub std_error: ColeHandle,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct ProcessInformation {
    pub process: ColeHandle,
    pub thread: ColeHandle,
    pub process_id: u32,
    pub thread_id: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Address64 {
    pub Offset: u64,
    pub Segment: u16,
    pub Mode: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct KdHelp64 {
    pub Thread: u64,
    pub ThCallbackStack: u32,
    pub ThCallbackBStore: u32,
    pub NextCallback: u32,
    pub FramePointer: u32,
    pub KiCallUserMode: u64,
    pub KeUserCallbackDispatcher: u64,
    pub SystemRangeStart: u64,
    pub KiUserExceptionDispatcher: u64,
    pub StackBase: u64,
    pub StackLimit: u64,
    pub BuildVersion: u32,
    pub RetpolineStubFunctionTableSize: u32,
    pub RetpolineStubFunctionTable: u64,
    pub RetpolineStubOffset: u32,
    pub RetpolineStubSize: u32,
    pub Reserved0: [u64; 2],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct StackFrame64 {
    pub AddrPC: Address64,
    pub AddrReturn: Address64,
    pub AddrFrame: Address64,
    pub AddrStack: Address64,
    pub AddrBStore: Address64,
    pub FuncTableEntry: *mut core::ffi::c_void,
    pub Params: [u64; 4],
    pub Far: i32,
    pub Virtual: i32,
    pub Reserved: [u64; 3],
    pub KdHelp: KdHelp64,
}

pub type ColeLdrDataTableEntry = ColeLdrEntry;
