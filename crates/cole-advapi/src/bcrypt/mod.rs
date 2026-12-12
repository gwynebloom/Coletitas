//! bcrypt.dll — CNG mínimo (RNG + hash) sobre OpenSSL /dev/urandom.

use cole_sys::posix::*;
use cole_sys::types::SyncCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};


const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_HANDLE: i32 = -1073741816; // 0xC0000008
const STATUS_INVALID_PARAMETER: i32 = -1073741811; // 0xC000000D
const STATUS_NOT_SUPPORTED: i32 = -1073741637; // 0xC00000BB
const STATUS_NO_MEMORY: i32 = -1073741801; // 0xC0000017



const MAX_ALG: usize = 32;
const MAX_HASH: usize = 64;

#[derive(Copy, Clone)]
struct AlgSlot {
    used: bool,
    kind: u8, // 1=RNG 2=SHA1 3=SHA256 4=SHA512 5=MD5
}

#[derive(Copy, Clone)]
struct HashSlot {
    used: bool,
    kind: u8,
    ctx: usize, // EVP_MD_CTX*
}

static ALGS: SyncCell<[AlgSlot; MAX_ALG]> = SyncCell::new([
    AlgSlot {
        used: false,
        kind: 0,
    };
    MAX_ALG
]);
static HASHES: SyncCell<[HashSlot; MAX_HASH]> = SyncCell::new([
    HashSlot {
        used: false,
        kind: 0,
        ctx: 0,
    };
    MAX_HASH
]);

fn alg_handle(i: usize) -> *mut c_void {
    (0xBC10_0000usize | i) as *mut c_void
}
fn alg_idx(h: *mut c_void) -> Option<usize> {
    let v = h as usize;
    if (v & 0xFFFF_0000) != 0xBC10_0000 {
        return None;
    }
    let i = v & 0xFFFF;
    if i == 0 || i >= MAX_ALG {
        return None;
    }
    unsafe {
        if (*ALGS.get())[i].used {
            Some(i)
        } else {
            None
        }
    }
}
fn hash_handle(i: usize) -> *mut c_void {
    (0xBC20_0000usize | i) as *mut c_void
}
fn hash_idx(h: *mut c_void) -> Option<usize> {
    let v = h as usize;
    if (v & 0xFFFF_0000) != 0xBC20_0000 {
        return None;
    }
    let i = v & 0xFFFF;
    if i == 0 || i >= MAX_HASH {
        return None;
    }
    unsafe {
        if (*HASHES.get())[i].used {
            Some(i)
        } else {
            None
        }
    }
}

fn utf16_eq_ascii(name: *const u16, ascii: &[u8]) -> bool {
    if name.is_null() {
        return false;
    }
    unsafe {
        for (i, &c) in ascii.iter().enumerate() {
            let w = *name.add(i);
            if w == 0 {
                return false;
            }
            let a = if (b'A'..=b'Z').contains(&c) {
                c + 32
            } else {
                c
            };
            let b = if w >= b'A' as u16 && w <= b'Z' as u16 {
                (w as u8) + 32
            } else if w < 128 {
                w as u8
            } else {
                return false;
            };
            if a != b {
                return false;
            }
        }
        *name.add(ascii.len()) == 0
    }
}

fn kind_from_name(name: *const u16) -> u8 {
    if utf16_eq_ascii(name, b"RNG") {
        1
    } else if utf16_eq_ascii(name, b"SHA1") {
        2
    } else if utf16_eq_ascii(name, b"SHA256") {
        3
    } else if utf16_eq_ascii(name, b"SHA512") {
        4
    } else if utf16_eq_ascii(name, b"MD5") {
        5
    } else {
        0
    }
}

fn digest_name(kind: u8) -> *const u8 {
    match kind {
        2 => b"SHA1\0".as_ptr(),
        3 => b"SHA256\0".as_ptr(),
        4 => b"SHA512\0".as_ptr(),
        5 => b"MD5\0".as_ptr(),
        _ => ptr::null(),
    }
}

cole_sys::cole_winapi! {
pub unsafe fn BCryptOpenAlgorithmProvider(
    ph: *mut *mut c_void,
    alg_id: *const u16,
    _impl_: *const u16,
    _flags: u32,
) -> i32 {
    if ph.is_null() || alg_id.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let kind = kind_from_name(alg_id);
    if kind == 0 {
        return STATUS_NOT_SUPPORTED;
    }
    let t = &mut *ALGS.get();
    for i in 1..MAX_ALG {
        if !t[i].used {
            t[i].used = true;
            t[i].kind = kind;
            *ph = alg_handle(i);
            return STATUS_SUCCESS;
        }
    }
    STATUS_NO_MEMORY
}
}

cole_sys::cole_winapi! {
pub unsafe fn BCryptCloseAlgorithmProvider(h: *mut c_void, _flags: u32) -> i32 {
    let Some(i) = alg_idx(h) else {
        return STATUS_INVALID_HANDLE;
    };
    (*ALGS.get())[i].used = false;
    STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn BCryptGenRandom(
    h: *mut c_void,
    pb: *mut u8,
    cb: u32,
    flags: u32,
) -> i32 {
    if pb.is_null() || cb == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // BCRYPT_USE_SYSTEM_PREFERRED_RNG = 2 — h can be null
    if flags & 2 == 0 {
        if let Some(i) = alg_idx(h) {
            if (*ALGS.get())[i].kind != 1 {
                // still allow any alg handle for random on some call sites
            }
        } else if !h.is_null() {
            return STATUS_INVALID_HANDLE;
        }
    }
    let fd = open(b"/dev/urandom\0".as_ptr(), 0, 0);
    if fd < 0 {
        return STATUS_NOT_SUPPORTED;
    }
    let mut off = 0usize;
    let total = cb as usize;
    while off < total {
        let n = read(fd, pb.add(off), total - off);
        if n <= 0 {
            close(fd);
            return STATUS_NOT_SUPPORTED;
        }
        off += n as usize;
    }
    close(fd);
    STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn BCryptCreateHash(
    h_alg: *mut c_void,
    ph_hash: *mut *mut c_void,
    _hash_object: *mut u8,
    _hash_object_len: u32,
    _secret: *mut u8,
    _secret_len: u32,
    _flags: u32,
) -> i32 {
    if ph_hash.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(ai) = alg_idx(h_alg) else {
        return STATUS_INVALID_HANDLE;
    };
    let kind = (*ALGS.get())[ai].kind;
    if kind < 2 {
        return STATUS_NOT_SUPPORTED;
    }
    let name = digest_name(kind);
    let md = EVP_get_digestbyname(name);
    if md.is_null() {
        return STATUS_NOT_SUPPORTED;
    }
    let ctx = EVP_MD_CTX_new();
    if ctx.is_null() {
        return STATUS_NO_MEMORY;
    }
    if EVP_DigestInit_ex(ctx, md, ptr::null_mut()) != 1 {
        EVP_MD_CTX_free(ctx);
        return STATUS_NOT_SUPPORTED;
    }
    let t = &mut *HASHES.get();
    for i in 1..MAX_HASH {
        if !t[i].used {
            t[i].used = true;
            t[i].kind = kind;
            t[i].ctx = ctx as usize;
            *ph_hash = hash_handle(i);
            return STATUS_SUCCESS;
        }
    }
    EVP_MD_CTX_free(ctx);
    STATUS_NO_MEMORY
}
}

cole_sys::cole_winapi! {
pub unsafe fn BCryptHashData(
    h_hash: *mut c_void,
    pb: *mut u8,
    cb: u32,
    _flags: u32,
) -> i32 {
    let Some(i) = hash_idx(h_hash) else {
        return STATUS_INVALID_HANDLE;
    };
    if pb.is_null() && cb != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let ctx = (*HASHES.get())[i].ctx as *mut c_void;
    if EVP_DigestUpdate(ctx, pb as *const c_void, cb as usize) != 1 {
        return STATUS_NOT_SUPPORTED;
    }
    STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn BCryptFinishHash(
    h_hash: *mut c_void,
    pb: *mut u8,
    cb: u32,
    _flags: u32,
) -> i32 {
    let Some(i) = hash_idx(h_hash) else {
        return STATUS_INVALID_HANDLE;
    };
    if pb.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let ctx = (*HASHES.get())[i].ctx as *mut c_void;
    let mut out_len = 0u32;
    if EVP_DigestFinal_ex(ctx, pb, &mut out_len) != 1 {
        return STATUS_NOT_SUPPORTED;
    }
    if out_len > cb {
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn BCryptDestroyHash(h_hash: *mut c_void) -> i32 {
    let Some(i) = hash_idx(h_hash) else {
        return STATUS_INVALID_HANDLE;
    };
    let ctx = (*HASHES.get())[i].ctx as *mut c_void;
    if !ctx.is_null() {
        EVP_MD_CTX_free(ctx);
    }
    (*HASHES.get())[i].used = false;
    (*HASHES.get())[i].ctx = 0;
    STATUS_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn BCryptGetProperty(
    h: *mut c_void,
    prop: *const u16,
    pb: *mut u8,
    cb: u32,
    pcb: *mut u32,
    _flags: u32,
) -> i32 {
    // BCRYPT_HASH_LENGTH / ObjectLength
    if prop.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let kind = if let Some(i) = alg_idx(h) {
        (*ALGS.get())[i].kind
    } else if let Some(i) = hash_idx(h) {
        (*HASHES.get())[i].kind
    } else {
        return STATUS_INVALID_HANDLE;
    };
    let len: u32 = match kind {
        2 => 20,
        3 => 32,
        4 => 64,
        5 => 16,
        1 => 0,
        _ => 0,
    };
    // if property is ObjectLength (common) return 0
    if utf16_eq_ascii(prop, b"ObjectLength") {
        if !pcb.is_null() {
            *pcb = 4;
        }
        if !pb.is_null() && cb >= 4 {
            pb.copy_from_nonoverlapping((0u32).to_le_bytes().as_ptr(), 4);
        }
        return STATUS_SUCCESS;
    }
    if utf16_eq_ascii(prop, b"HashDigestLength") || utf16_eq_ascii(prop, b"HashLength") {
        if !pcb.is_null() {
            *pcb = 4;
        }
        if !pb.is_null() && cb >= 4 {
            pb.copy_from_nonoverlapping(len.to_le_bytes().as_ptr(), 4);
        }
        return STATUS_SUCCESS;
    }
    STATUS_NOT_SUPPORTED
}
}

// ---------------------------------------------------------------------------
// PBKDF2-HMAC real (RFC 2898) sobre EVP_Digest* de OpenSSL
// ---------------------------------------------------------------------------

unsafe fn evp_hmac_once(
    md: *const c_void,
    block_len: usize,
    digest_len: usize,
    key: &[u8],
    msg1: &[u8],
    msg2: &[u8],
    out: &mut [u8],
) -> bool {
    let mut k_pad = [0u8; 128];
    let ctx = EVP_MD_CTX_new();
    if ctx.is_null() {
        return false;
    }
    if key.len() > block_len {
        let mut out_len: u32 = 0;
        if EVP_DigestInit_ex(ctx, md, ptr::null_mut()) != 1
            || EVP_DigestUpdate(ctx, key.as_ptr() as *const c_void, key.len()) != 1
            || EVP_DigestFinal_ex(ctx, k_pad.as_mut_ptr(), &mut out_len) != 1
        {
            EVP_MD_CTX_free(ctx);
            return false;
        }
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5Cu8; 128];
    for i in 0..block_len {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }

    let mut inner = [0u8; 64];
    let mut inner_len: u32 = 0;
    let ok_in = EVP_DigestInit_ex(ctx, md, ptr::null_mut()) == 1
        && EVP_DigestUpdate(ctx, ipad.as_ptr() as *const c_void, block_len) == 1
        && (msg1.is_empty() || EVP_DigestUpdate(ctx, msg1.as_ptr() as *const c_void, msg1.len()) == 1)
        && (msg2.is_empty() || EVP_DigestUpdate(ctx, msg2.as_ptr() as *const c_void, msg2.len()) == 1)
        && EVP_DigestFinal_ex(ctx, inner.as_mut_ptr(), &mut inner_len) == 1;
    if !ok_in {
        EVP_MD_CTX_free(ctx);
        return false;
    }

    let mut final_len: u32 = 0;
    let ok_out = EVP_DigestInit_ex(ctx, md, ptr::null_mut()) == 1
        && EVP_DigestUpdate(ctx, opad.as_ptr() as *const c_void, block_len) == 1
        && EVP_DigestUpdate(ctx, inner.as_ptr() as *const c_void, digest_len) == 1
        && EVP_DigestFinal_ex(ctx, out.as_mut_ptr(), &mut final_len) == 1;
    EVP_MD_CTX_free(ctx);
    ok_out
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn BCryptDeriveKeyPBKDF2(
    h_prf: *mut c_void,
    pb_password: *const u8,
    cb_password: u32,
    pb_salt: *const u8,
    cb_salt: u32,
    c_iterations: u64,
    pb_derived_key: *mut u8,
    cb_derived_key: u32,
    _dw_flags: u32,
) -> i32 {
    if pb_derived_key.is_null() || cb_derived_key == 0 || c_iterations == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(ai) = alg_idx(h_prf) else {
        return STATUS_INVALID_HANDLE;
    };
    let kind = (*ALGS.get())[ai].kind;
    let (digest_len, block_len): (usize, usize) = match kind {
        2 => (20, 64),  // SHA1
        3 => (32, 64),  // SHA256
        4 => (64, 128), // SHA512
        5 => (16, 64),  // MD5
        _ => return STATUS_NOT_SUPPORTED,
    };
    let md = EVP_get_digestbyname(digest_name(kind));
    if md.is_null() {
        return STATUS_NOT_SUPPORTED;
    }
    let pwd = if !pb_password.is_null() && cb_password > 0 {
        core::slice::from_raw_parts(pb_password, cb_password as usize)
    } else {
        &[]
    };
    let salt = if !pb_salt.is_null() && cb_salt > 0 {
        core::slice::from_raw_parts(pb_salt, cb_salt as usize)
    } else {
        &[]
    };

    let dk_len = cb_derived_key as usize;
    let mut written = 0usize;
    let mut block_index: u32 = 1;
    while written < dk_len {
        let be_idx = block_index.to_be_bytes();
        let mut u = [0u8; 64];
        let mut t = [0u8; 64];
        if !evp_hmac_once(md, block_len, digest_len, pwd, salt, &be_idx, &mut u[..digest_len]) {
            return STATUS_NOT_SUPPORTED;
        }
        t[..digest_len].copy_from_slice(&u[..digest_len]);
        let mut iter = 1u64;
        while iter < c_iterations {
            let mut next_u = [0u8; 64];
            if !evp_hmac_once(md, block_len, digest_len, pwd, &u[..digest_len], &[], &mut next_u[..digest_len]) {
                return STATUS_NOT_SUPPORTED;
            }
            for j in 0..digest_len {
                t[j] ^= next_u[j];
            }
            u[..digest_len].copy_from_slice(&next_u[..digest_len]);
            iter += 1;
        }
        let take = (dk_len - written).min(digest_len);
        core::ptr::copy_nonoverlapping(t.as_ptr(), pb_derived_key.add(written), take);
        written += take;
        block_index = block_index.wrapping_add(1);
    }
    STATUS_SUCCESS
}
}
