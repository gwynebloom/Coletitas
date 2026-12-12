use core::ffi::c_void;

pub type ColeStatus = i32;
pub type ColeHandle = *mut c_void;

pub const COLE_OK: ColeStatus = 0;
pub const COLE_STATUS_INVALID_HANDLE: ColeStatus = -1073741816; // 0xC0000008
pub const COLE_STATUS_NOT_IMPLEMENTED: ColeStatus = -1073741822; // 0xC0000002
pub const COLE_STATUS_INVALID_PARAM: ColeStatus = -1073741811; // 0xC000000D

// ---------------------------------------------------------------------------
// Tabla de handles mínima (compartida semánticamente con ld-gnu-coledll)
// ---------------------------------------------------------------------------

const MAX_HANDLES: usize = 4096;
const HANDLE_FREE: u32 = 0;
const HANDLE_FD: u32 = 1;
const HANDLE_OPAQUE: u32 = 2;

#[derive(Copy, Clone)]
struct HandleSlot {
    kind: u32,
    value: isize,
}

static mut HANDLES: [HandleSlot; MAX_HANDLES] = [HandleSlot {
    kind: HANDLE_FREE,
    value: 0,
}; MAX_HANDLES];

/// Reserva un slot; devuelve handle codificado (índice+1) o null.
pub unsafe fn cole_handle_alloc(kind: u32, value: isize) -> ColeHandle {
    unsafe {
        for i in 1..MAX_HANDLES {
            if HANDLES[i].kind == HANDLE_FREE {
                HANDLES[i].kind = kind;
                HANDLES[i].value = value;
                return i as ColeHandle;
            }
        }
        core::ptr::null_mut()
    }
}

pub unsafe fn cole_handle_lookup(h: ColeHandle) -> Option<(u32, isize)> {
    unsafe {
        let i = h as usize;
        if i == 0 || i >= MAX_HANDLES {
            return None;
        }
        if HANDLES[i].kind == HANDLE_FREE {
            return None;
        }
        Some((HANDLES[i].kind, HANDLES[i].value))
    }
}

// `ColeClose` — cierra un handle Coletitas (fd Linux u opaco).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeClose(handle: ColeHandle) -> ColeStatus {
    unsafe {
        if handle.is_null() {
            return COLE_STATUS_INVALID_HANDLE;
        }
        // Pseudo-handles de proceso/hilo
        let hv = handle as isize;
        if hv == -1 || hv == -2 {
            return COLE_OK;
        }
        // ¿Handle de tabla?
        let i = handle as usize;
        if i > 0 && i < MAX_HANDLES && HANDLES[i].kind != HANDLE_FREE {
            if HANDLES[i].kind == HANDLE_FD {
                let fd = HANDLES[i].value as i32;
                if fd >= 0 {
                    libc_close(fd);
                }
            }
            HANDLES[i].kind = HANDLE_FREE;
            HANDLES[i].value = 0;
            return COLE_OK;
        }
        // ¿FD crudo pequeño?
        if hv > 2 && hv < 1024 {
            libc_close(hv as i32);
            return COLE_OK;
        }
        COLE_STATUS_INVALID_HANDLE
    }
}
}

// Wrapper ntdll: `NtClose` → `ColeClose`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn NtClose(handle: ColeHandle) -> ColeStatus {
    unsafe { ColeClose(handle) }
}
}
