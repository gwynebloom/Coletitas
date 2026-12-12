use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};

static SSL_HANDLE: AtomicUsize = AtomicUsize::new(0);
static CRYPTO_HANDLE: AtomicUsize = AtomicUsize::new(0);

pub unsafe fn ensure_openssl_loaded() -> bool {
    if SSL_HANDLE.load(Ordering::Acquire) != 0 {
        return true;
    }
    let mut h_ssl = ::cole_sys::vtable::dlopen(b"libssl.so.3\0".as_ptr(), 2);
    if h_ssl.is_null() {
        h_ssl = ::cole_sys::vtable::dlopen(b"libssl.so.1.1\0".as_ptr(), 2);
    }
    let mut h_cry = ::cole_sys::vtable::dlopen(b"libcrypto.so.3\0".as_ptr(), 2);
    if h_cry.is_null() {
        h_cry = ::cole_sys::vtable::dlopen(b"libcrypto.so.1.1\0".as_ptr(), 2);
    }
    if !h_ssl.is_null() {
        SSL_HANDLE.store(h_ssl as usize, Ordering::Release);
        CRYPTO_HANDLE.store(h_cry as usize, Ordering::Release);
        return true;
    }
    false
}

pub unsafe fn lookup_openssl_sym(name: *const u8) -> *mut c_void {
    let _ = ensure_openssl_loaded();
    let h = SSL_HANDLE.load(Ordering::Acquire) as *mut c_void;
    if !h.is_null() {
        let p = ::cole_sys::vtable::dlsym(h, name);
        if !p.is_null() { return p; }
    }
    let hc = CRYPTO_HANDLE.load(Ordering::Acquire) as *mut c_void;
    if !hc.is_null() {
        return ::cole_sys::vtable::dlsym(hc, name);
    }
    core::ptr::null_mut()
}
