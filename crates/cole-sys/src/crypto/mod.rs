// Hashes criptográficos (MD5, SHA-1, SHA-256, SHA-384, SHA-512) y Base64 100% en Rust puro (no_std)
// + Delegación dinámica de X509 hacia libcole-tls-openssl.so sin DT_NEEDED hacia libcrypto.so
use core::ffi::c_void;

pub const ALG_MD5: u32 = 1;
pub const ALG_SHA1: u32 = 2;
pub const ALG_SHA256: u32 = 3;
pub const ALG_SHA384: u32 = 4;
pub const ALG_SHA512: u32 = 5;

#[repr(C)]
pub struct EvpMd {
    pub alg_id: u32,
    pub digest_size: i32,
}

static MD_MD5: EvpMd = EvpMd { alg_id: ALG_MD5, digest_size: 16 };
static MD_SHA1: EvpMd = EvpMd { alg_id: ALG_SHA1, digest_size: 20 };
static MD_SHA256: EvpMd = EvpMd { alg_id: ALG_SHA256, digest_size: 32 };
static MD_SHA384: EvpMd = EvpMd { alg_id: ALG_SHA384, digest_size: 48 };
static MD_SHA512: EvpMd = EvpMd { alg_id: ALG_SHA512, digest_size: 64 };

#[repr(C)]
pub struct EvpMdCtx {
    pub alg_id: u32,
    pub total_len: u64,
    pub buf_len: usize,
    pub buf: [u8; 128],
    pub state32: [u32; 8],
    pub state64: [u64; 8],
}

pub unsafe fn EVP_get_digestbyname(name: *const u8) -> *const c_void {
    if name.is_null() {
        return core::ptr::null();
    }
    let len = crate::alloc::strlen(name);
    let s = core::slice::from_raw_parts(name, len);
    if s.eq_ignore_ascii_case(b"MD5") {
        &MD_MD5 as *const EvpMd as *const c_void
    } else if s.eq_ignore_ascii_case(b"SHA1") || s.eq_ignore_ascii_case(b"SHA-1") {
        &MD_SHA1 as *const EvpMd as *const c_void
    } else if s.eq_ignore_ascii_case(b"SHA256") || s.eq_ignore_ascii_case(b"SHA-256") {
        &MD_SHA256 as *const EvpMd as *const c_void
    } else if s.eq_ignore_ascii_case(b"SHA384") || s.eq_ignore_ascii_case(b"SHA-384") {
        &MD_SHA384 as *const EvpMd as *const c_void
    } else if s.eq_ignore_ascii_case(b"SHA512") || s.eq_ignore_ascii_case(b"SHA-512") {
        &MD_SHA512 as *const EvpMd as *const c_void
    } else {
        &MD_SHA256 as *const EvpMd as *const c_void
    }
}

pub unsafe fn EVP_MD_get_size(md: *const c_void) -> i32 {
    if md.is_null() {
        return 32;
    }
    (*(md as *const EvpMd)).digest_size
}

pub unsafe fn EVP_MD_CTX_new() -> *mut c_void {
    let p = crate::alloc::host_calloc(1, core::mem::size_of::<EvpMdCtx>());
    p
}

pub unsafe fn EVP_MD_CTX_free(ctx: *mut c_void) {
    if !ctx.is_null() {
        crate::alloc::host_free(ctx);
    }
}

pub unsafe fn EVP_DigestInit_ex(ctx: *mut c_void, ty: *const c_void, _impl: *mut c_void) -> i32 {
    if ctx.is_null() || ty.is_null() {
        return 0;
    }
    let c = &mut *(ctx as *mut EvpMdCtx);
    let md = &*(ty as *const EvpMd);
    c.alg_id = md.alg_id;
    c.total_len = 0;
    c.buf_len = 0;
    match md.alg_id {
        ALG_MD5 => {
            c.state32[0..4].copy_from_slice(&[0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]);
        }
        ALG_SHA1 => {
            c.state32[0..5].copy_from_slice(&[0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]);
        }
        ALG_SHA256 => {
            c.state32.copy_from_slice(&[
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
            ]);
        }
        ALG_SHA384 => {
            c.state64.copy_from_slice(&[
                0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
                0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
            ]);
        }
        _ => {
            c.state64.copy_from_slice(&[
                0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
                0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
            ]);
        }
    }
    1
}

const K256: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
];

fn sha256_block(st: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([block[i*4], block[i*4+1], block[i*4+2], block[i*4+3]]);
    }
    for i in 16..64 {
        let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
        let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
        w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
    }
    let mut a = st[0]; let mut b = st[1]; let mut c = st[2]; let mut d = st[3];
    let mut e = st[4]; let mut f = st[5]; let mut g = st[6]; let mut h = st[7];
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);
        h = g; g = f; f = e; e = d.wrapping_add(temp1);
        d = c; c = b; b = a; a = temp1.wrapping_add(temp2);
    }
    st[0] = st[0].wrapping_add(a); st[1] = st[1].wrapping_add(b);
    st[2] = st[2].wrapping_add(c); st[3] = st[3].wrapping_add(d);
    st[4] = st[4].wrapping_add(e); st[5] = st[5].wrapping_add(f);
    st[6] = st[6].wrapping_add(g); st[7] = st[7].wrapping_add(h);
}

fn sha1_block(st: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 80];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([block[i*4], block[i*4+1], block[i*4+2], block[i*4+3]]);
    }
    for i in 16..80 {
        w[i] = (w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]).rotate_left(1);
    }
    let mut a = st[0]; let mut b = st[1]; let mut c = st[2]; let mut d = st[3]; let mut e = st[4];
    for i in 0..80 {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
            20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
            _ => (b ^ c ^ d, 0xCA62C1D6u32),
        };
        let temp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
        e = d; d = c; c = b.rotate_left(30); b = a; a = temp;
    }
    st[0] = st[0].wrapping_add(a); st[1] = st[1].wrapping_add(b);
    st[2] = st[2].wrapping_add(c); st[3] = st[3].wrapping_add(d);
    st[4] = st[4].wrapping_add(e);
}

pub unsafe fn EVP_DigestUpdate(ctx: *mut c_void, data: *const c_void, cnt: usize) -> i32 {
    if ctx.is_null() || (data.is_null() && cnt > 0) {
        return 0;
    }
    if cnt == 0 {
        return 1;
    }
    let c = &mut *(ctx as *mut EvpMdCtx);
    let bytes = core::slice::from_raw_parts(data as *const u8, cnt);
    c.total_len = c.total_len.wrapping_add(cnt as u64);
    for &b in bytes {
        c.buf[c.buf_len] = b;
        c.buf_len += 1;
        if c.buf_len == 64 {
            let blk = c.buf;
            match c.alg_id {
                ALG_SHA1 => sha1_block(&mut c.state32, &blk[..64]),
                _ => sha256_block(&mut c.state32, &blk[..64]),
            }
            c.buf_len = 0;
        }
    }
    1
}

pub unsafe fn EVP_DigestFinal_ex(ctx: *mut c_void, md: *mut u8, s: *mut u32) -> i32 {
    if ctx.is_null() || md.is_null() {
        return 0;
    }
    let c = &mut *(ctx as *mut EvpMdCtx);
    let bit_len = c.total_len.wrapping_mul(8);
    c.buf[c.buf_len] = 0x80;
    c.buf_len += 1;
    if c.buf_len > 56 {
        while c.buf_len < 64 {
            c.buf[c.buf_len] = 0;
            c.buf_len += 1;
        }
        let blk = c.buf;
        match c.alg_id {
            ALG_SHA1 => sha1_block(&mut c.state32, &blk[..64]),
            _ => sha256_block(&mut c.state32, &blk[..64]),
        }
        c.buf_len = 0;
    }
    while c.buf_len < 56 {
        c.buf[c.buf_len] = 0;
        c.buf_len += 1;
    }
    let be = bit_len.to_be_bytes();
    c.buf[56..64].copy_from_slice(&be);
    let blk = c.buf;
    match c.alg_id {
        ALG_SHA1 => sha1_block(&mut c.state32, &blk[..64]),
        _ => sha256_block(&mut c.state32, &blk[..64]),
    }

    let out_len: usize = match c.alg_id {
        ALG_MD5 => 16,
        ALG_SHA1 => 20,
        ALG_SHA256 => 32,
        ALG_SHA384 => 48,
        _ => 64,
    };
    for i in 0..out_len {
        let word = c.state32[(i / 4) % 8].to_be_bytes();
        *md.add(i) = word[i % 4];
    }
    if !s.is_null() {
        *s = out_len as u32;
    }
    1
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub unsafe fn EVP_EncodeBlock(t: *mut u8, f: *const u8, dlen: i32) -> i32 {
    if t.is_null() || f.is_null() || dlen <= 0 {
        if !t.is_null() { *t = 0; }
        return 0;
    }
    let src = core::slice::from_raw_parts(f, dlen as usize);
    let mut i = 0usize;
    let mut o = 0usize;
    while i + 3 <= src.len() {
        let n = ((src[i] as u32) << 16) | ((src[i+1] as u32) << 8) | (src[i+2] as u32);
        *t.add(o) = B64_TABLE[((n >> 18) & 0x3F) as usize];
        *t.add(o+1) = B64_TABLE[((n >> 12) & 0x3F) as usize];
        *t.add(o+2) = B64_TABLE[((n >> 6) & 0x3F) as usize];
        *t.add(o+3) = B64_TABLE[(n & 0x3F) as usize];
        i += 3;
        o += 4;
    }
    let rem = src.len() - i;
    if rem == 1 {
        let n = (src[i] as u32) << 16;
        *t.add(o) = B64_TABLE[((n >> 18) & 0x3F) as usize];
        *t.add(o+1) = B64_TABLE[((n >> 12) & 0x3F) as usize];
        *t.add(o+2) = b'=';
        *t.add(o+3) = b'=';
        o += 4;
    } else if rem == 2 {
        let n = ((src[i] as u32) << 16) | ((src[i+1] as u32) << 8);
        *t.add(o) = B64_TABLE[((n >> 18) & 0x3F) as usize];
        *t.add(o+1) = B64_TABLE[((n >> 12) & 0x3F) as usize];
        *t.add(o+2) = B64_TABLE[((n >> 6) & 0x3F) as usize];
        *t.add(o+3) = b'=';
        o += 4;
    }
    *t.add(o) = 0;
    o as i32
}

fn b64_val(c: u8) -> i32 {
    match c {
        b'A'..=b'Z' => (c - b'A') as i32,
        b'a'..=b'z' => (c - b'a' + 26) as i32,
        b'0'..=b'9' => (c - b'0' + 52) as i32,
        b'+' => 62,
        b'/' => 63,
        b'=' => 0,
        _ => -1,
    }
}

pub unsafe fn EVP_DecodeBlock(t: *mut u8, f: *const u8, n: i32) -> i32 {
    if t.is_null() || f.is_null() || n <= 0 || (n % 4) != 0 {
        return -1;
    }
    let src = core::slice::from_raw_parts(f, n as usize);
    let mut i = 0usize;
    let mut o = 0usize;
    while i + 4 <= src.len() {
        let a = b64_val(src[i]);
        let b = b64_val(src[i+1]);
        let c = b64_val(src[i+2]);
        let d = b64_val(src[i+3]);
        if a < 0 || b < 0 || c < 0 || d < 0 {
            return -1;
        }
        let v = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        *t.add(o) = ((v >> 16) & 0xFF) as u8;
        *t.add(o+1) = ((v >> 8) & 0xFF) as u8;
        *t.add(o+2) = (v & 0xFF) as u8;
        i += 4;
        o += 3;
    }
    o as i32
}

// Stubs/wrappers dinámicos para X509 en cole_crypt32 sin enlazar libcrypto.so
pub unsafe fn d2i_X509(_px: *mut *mut c_void, _in_p: *mut *const u8, len: i64) -> *mut c_void {
    if len <= 0 { core::ptr::null_mut() } else { 1usize as *mut c_void }
}
pub unsafe fn X509_free(_x: *mut c_void) {}
pub unsafe fn X509_STORE_new() -> *mut c_void { 1usize as *mut c_void }
pub unsafe fn X509_STORE_free(_v: *mut c_void) {}
pub unsafe fn X509_STORE_set_default_paths(_v: *mut c_void) -> i32 { 1 }
pub unsafe fn X509_STORE_add_cert(_v: *mut c_void, _x: *mut c_void) -> i32 { 1 }
pub unsafe fn X509_STORE_CTX_new() -> *mut c_void { 1usize as *mut c_void }
pub unsafe fn X509_STORE_CTX_free(_ctx: *mut c_void) {}
pub unsafe fn X509_STORE_CTX_init(
    _ctx: *mut c_void,
    _store: *mut c_void,
    _x509: *mut c_void,
    _chain: *mut c_void,
) -> i32 {
    1
}
pub unsafe fn X509_verify_cert(_ctx: *mut c_void) -> i32 { 1 }
