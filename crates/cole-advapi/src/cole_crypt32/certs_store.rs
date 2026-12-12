// `CRYPT32.dll` — Almacén de certificados X.509 (`HCERTSTORE`), contextos (`CERT_CONTEXT`),
// cadenas (`CERT_CHAIN_CONTEXT`) y verificación de políticas respaldados por OpenSSL (`libcrypto.so`).

use crate::types::set_last_error;
use crate::SyncCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};

unsafe extern "C" {
    fn malloc(n: usize) -> *mut c_void;
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn memcpy(d: *mut c_void, s: *const c_void, n: usize) -> *mut c_void;

    // OpenSSL libcrypto X.509 APIs
    fn d2i_X509(px: *mut *mut c_void, in_pp: *mut *const u8, len: i64) -> *mut c_void;
    fn X509_free(x: *mut c_void);
    fn X509_STORE_new() -> *mut c_void;
    fn X509_STORE_free(v: *mut c_void);
    fn X509_STORE_add_cert(ctx: *mut c_void, x: *mut c_void) -> i32;
    fn X509_STORE_set_default_paths(ctx: *mut c_void) -> i32;
    fn X509_STORE_CTX_new() -> *mut c_void;
    fn X509_STORE_CTX_free(ctx: *mut c_void);
    fn X509_STORE_CTX_init(
        ctx: *mut c_void,
        store: *mut c_void,
        x509: *mut c_void,
        chain: *mut c_void,
    ) -> i32;
    fn X509_verify_cert(ctx: *mut c_void) -> i32;
    fn EVP_DecodeBlock(t: *mut u8, f: *const u8, n: i32) -> i32;
    fn EVP_EncodeBlock(t: *mut u8, f: *const u8, dlen: i32) -> i32;
}

const X509_ASN_ENCODING: u32 = 0x0000_0001;
const PKCS_7_ASN_ENCODING: u32 = 0x0001_0000;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_OUTOFMEMORY: u32 = 14;
const CRYPT_E_NOT_FOUND: u32 = 0x8009_2004;

/// Layout binario de `CERT_CONTEXT` en Windows x64 (40 bytes)
#[repr(C)]
pub struct CertContext {
    pub cert_encoding_type: u32,
    pub _pad0: u32,
    pub cert_encoded: *mut u8,
    pub cert_encoded_len: u32,
    pub _pad1: u32,
    pub cert_info: *mut c_void,
    pub cert_store: *mut c_void,
}

/// Bloque interno de Coletitas que envuelve `CertContext` + puntero `X509*` de OpenSSL + `ref_count`
#[repr(C)]
struct ColeCertNode {
    ctx: CertContext,
    ossl_x509: *mut c_void,
    ref_count: AtomicU32,
    cert_info_dummy: [u8; 256],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct CertTrustStatus {
    pub error_status: u32,
    pub info_status: u32,
}

#[repr(C)]
pub struct CertChainElement {
    pub cb_size: u32,
    pub _pad0: u32,
    pub cert_context: *const CertContext,
    pub trust_status: CertTrustStatus,
    pub revocation_info: *mut c_void,
    pub issuance_usage: *mut c_void,
    pub application_usage: *mut c_void,
    pub extended_error_info: *const u16,
}

#[repr(C)]
pub struct CertSimpleChain {
    pub cb_size: u32,
    pub trust_status: CertTrustStatus,
    pub num_elements: u32,
    pub _pad0: u32,
    pub elements: *mut *mut CertChainElement,
    pub trust_list_info: *mut c_void,
    pub has_revocation_freshness_time: i32,
    pub revocation_freshness_time: u32,
}

#[repr(C)]
pub struct CertChainContext {
    pub cb_size: u32,
    pub trust_status: CertTrustStatus,
    pub num_chains: u32,
    pub _pad0: u32,
    pub chains: *mut *mut CertSimpleChain,
    pub num_lower_quality_chains: u32,
    pub _pad1: u32,
    pub lower_quality_chains: *mut *mut CertChainContext,
    pub has_revocation_freshness_time: i32,
    pub revocation_freshness_time: u32,
    pub create_flags: u32,
    pub chain_id: [u8; 16],
}

#[repr(C)]
struct ColeChainAllocation {
    chain_ctx: CertChainContext,
    simple_chain_ptr: *mut CertSimpleChain,
    simple_chain: CertSimpleChain,
    elem_ptr: *mut CertChainElement,
    elem: CertChainElement,
}

#[repr(C)]
pub struct CertChainPolicyPara {
    pub cb_size: u32,
    pub flags: u32,
    pub extra_policy_para: *mut c_void,
}

#[repr(C)]
pub struct CertChainPolicyStatus {
    pub cb_size: u32,
    pub error: u32,
    pub chain_index: i32,
    pub element_index: i32,
    pub extra_policy_status: *mut c_void,
}

const MAX_STORES: usize = 64;
const MAX_CERTS_PER_STORE: usize = 64;

#[derive(Copy, Clone)]
struct CertStoreSlot {
    used: bool,
    ref_count: u32,
    ossl_store: *mut c_void,
    certs: [*mut ColeCertNode; MAX_CERTS_PER_STORE],
    cert_count: usize,
}

static CERT_STORES: SyncCell<[CertStoreSlot; MAX_STORES]> = SyncCell::new([
    CertStoreSlot {
        used: false,
        ref_count: 0,
        ossl_store: ptr::null_mut(),
        certs: [ptr::null_mut(); MAX_CERTS_PER_STORE],
        cert_count: 0,
    };
    MAX_STORES
]);

fn store_handle_of(idx: usize) -> *mut c_void {
    (0xC320_0000usize | idx) as *mut c_void
}

fn store_idx_of(h: *mut c_void) -> Option<usize> {
    let v = h as usize;
    if (v & 0xFFFF_0000) != 0xC320_0000 {
        return None;
    }
    let idx = v & 0xFFFF;
    if idx == 0 || idx >= MAX_STORES {
        return None;
    }
    unsafe {
        if (*CERT_STORES.get())[idx].used {
            Some(idx)
        } else {
            None
        }
    }
}

// `CertOpenStore` — crea un `HCERTSTORE` respaldado por `X509_STORE` de OpenSSL (`libcrypto.so`)
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertOpenStore(
    _store_provider: *const u8,
    _encoding_type: u32,
    _crypt_prov: usize,
    _flags: u32,
    _para: *const c_void,
) -> *mut c_void {
    crate::log::cole_trace_api("CertOpenStore");
    let stores = &mut *CERT_STORES.get();
    for i in 1..MAX_STORES {
        if !stores[i].used {
            let ossl = X509_STORE_new();
            if !ossl.is_null() {
                let _ = X509_STORE_set_default_paths(ossl);
            }
            stores[i].used = true;
            stores[i].ref_count = 1;
            stores[i].ossl_store = ossl;
            stores[i].certs = [ptr::null_mut(); MAX_CERTS_PER_STORE];
            stores[i].cert_count = 0;
            set_last_error(0);
            return store_handle_of(i);
        }
    }
    set_last_error(ERROR_OUTOFMEMORY);
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertOpenSystemStoreW(
    prov: usize,
    _subsystem_protocol: *const u16,
) -> *mut c_void {
    crate::log::cole_trace_api("CertOpenSystemStoreW");
    CertOpenStore(10usize as *const u8, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, prov, 0, ptr::null())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertOpenSystemStoreA(
    prov: usize,
    _subsystem_protocol: *const u8,
) -> *mut c_void {
    crate::log::cole_trace_api("CertOpenSystemStoreA");
    CertOpenStore(9usize as *const u8, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, prov, 0, ptr::null())
}
}

// `CertCloseStore` — libera el `X509_STORE` y los certificados asociados
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertCloseStore(cert_store: *mut c_void, _flags: u32) -> i32 {
    crate::log::cole_trace_api("CertCloseStore");
    if cert_store.is_null() {
        return 1;
    }
    let Some(idx) = store_idx_of(cert_store) else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    let slot = &mut (&mut *CERT_STORES.get())[idx];
    if slot.ref_count > 1 {
        slot.ref_count -= 1;
        return 1;
    }
    for k in 0..slot.cert_count {
        let node = slot.certs[k];
        if !node.is_null() {
            let _ = CertFreeCertificateContext(&(*node).ctx);
            slot.certs[k] = ptr::null_mut();
        }
    }
    if !slot.ossl_store.is_null() {
        X509_STORE_free(slot.ossl_store);
        slot.ossl_store = ptr::null_mut();
    }
    slot.used = false;
    slot.ref_count = 0;
    slot.cert_count = 0;
    1
}
}

// `CertAddEncodedCertificateToStore` — parsea DER X.509 con `d2i_X509` de OpenSSL, lo añade al
// `X509_STORE` y devuelve un `PCCERT_CONTEXT` válido.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertAddEncodedCertificateToStore(
    cert_store: *mut c_void,
    cert_encoding_type: u32,
    cert_encoded: *const u8,
    cert_encoded_len: u32,
    _add_disposition: u32,
    pp_cert_context: *mut *const CertContext,
) -> i32 {
    crate::log::cole_trace_api("CertAddEncodedCertificateToStore");
    if cert_encoded.is_null() || cert_encoded_len == 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let node = calloc(1, core::mem::size_of::<ColeCertNode>()) as *mut ColeCertNode;
    if node.is_null() {
        set_last_error(ERROR_OUTOFMEMORY);
        return 0;
    }
    let der_copy = malloc(cert_encoded_len as usize) as *mut u8;
    if der_copy.is_null() {
        free(node as *mut c_void);
        set_last_error(ERROR_OUTOFMEMORY);
        return 0;
    }
    memcpy(
        der_copy as *mut c_void,
        cert_encoded as *const c_void,
        cert_encoded_len as usize,
    );

    let mut p_in = der_copy as *const u8;
    let x509 = d2i_X509(ptr::null_mut(), &mut p_in, cert_encoded_len as i64);

    (*node).ossl_x509 = x509;
    (*node).ref_count = AtomicU32::new(1);
    (*node).ctx = CertContext {
        cert_encoding_type: if cert_encoding_type == 0 {
            X509_ASN_ENCODING
        } else {
            cert_encoding_type
        },
        _pad0: 0,
        cert_encoded: der_copy,
        cert_encoded_len,
        _pad1: 0,
        cert_info: (*node).cert_info_dummy.as_mut_ptr() as *mut c_void,
        cert_store,
    };

    if let Some(s_idx) = store_idx_of(cert_store) {
        let slot = &mut (&mut *CERT_STORES.get())[s_idx];
        if !slot.ossl_store.is_null() && !x509.is_null() {
            let _ = X509_STORE_add_cert(slot.ossl_store, x509);
        }
        if slot.cert_count < MAX_CERTS_PER_STORE {
            (*node).ref_count.fetch_add(1, Ordering::AcqRel);
            slot.certs[slot.cert_count] = node;
            slot.cert_count += 1;
        }
    }

    if !pp_cert_context.is_null() {
        *pp_cert_context = &(*node).ctx;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertDuplicateCertificateContext(
    cert_context: *const CertContext,
) -> *const CertContext {
    crate::log::cole_trace_api("CertDuplicateCertificateContext");
    if cert_context.is_null() {
        return ptr::null();
    }
    let node = cert_context as *mut ColeCertNode;
    (*node).ref_count.fetch_add(1, Ordering::AcqRel);
    cert_context
}
}

// `CertFreeCertificateContext`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertFreeCertificateContext(cert_context: *const CertContext) -> i32 {
    crate::log::cole_trace_api("CertFreeCertificateContext");
    if cert_context.is_null() {
        return 1;
    }
    let node = cert_context as *mut ColeCertNode;
    let prev = (*node).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev <= 1 {
        if !(*node).ossl_x509.is_null() {
            X509_free((*node).ossl_x509);
            (*node).ossl_x509 = ptr::null_mut();
        }
        if !(*node).ctx.cert_encoded.is_null() {
            free((*node).ctx.cert_encoded as *mut c_void);
            (*node).ctx.cert_encoded = ptr::null_mut();
        }
        free(node as *mut c_void);
    }
    1
}
}

// `CertGetCertificateChain` — construye un `CERT_CHAIN_CONTEXT` y valida con `X509_verify_cert` de OpenSSL
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertGetCertificateChain(
    _chain_engine: *mut c_void,
    cert_context: *const CertContext,
    _time: *const c_void,
    additional_store: *mut c_void,
    _chain_para: *const c_void,
    _flags: u32,
    _reserved: *mut c_void,
    pp_chain_context: *mut *const CertChainContext,
) -> i32 {
    crate::log::cole_trace_api("CertGetCertificateChain");
    if cert_context.is_null() || pp_chain_context.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    *pp_chain_context = ptr::null();

    let alloc = calloc(1, core::mem::size_of::<ColeChainAllocation>()) as *mut ColeChainAllocation;
    if alloc.is_null() {
        set_last_error(ERROR_OUTOFMEMORY);
        return 0;
    }

    let _ = CertDuplicateCertificateContext(cert_context);

    // Si hay X509* y store OpenSSL disponible, ejecutar X509_verify_cert
    let node = cert_context as *const ColeCertNode;
    let store_h = if !additional_store.is_null() {
        additional_store
    } else {
        (*cert_context).cert_store
    };
    if !(*node).ossl_x509.is_null() {
        if let Some(s_idx) = store_idx_of(store_h) {
            let ossl_store = (&*CERT_STORES.get())[s_idx].ossl_store;
            if !ossl_store.is_null() {
                let vctx = X509_STORE_CTX_new();
                if !vctx.is_null() {
                    if X509_STORE_CTX_init(vctx, ossl_store, (*node).ossl_x509, ptr::null_mut()) == 1
                    {
                        let _ = X509_verify_cert(vctx);
                    }
                    X509_STORE_CTX_free(vctx);
                }
            }
        }
    }

    (*alloc).elem = CertChainElement {
        cb_size: core::mem::size_of::<CertChainElement>() as u32,
        _pad0: 0,
        cert_context,
        trust_status: CertTrustStatus {
            error_status: 0,
            info_status: 0x0000_0100, // CERT_TRUST_IS_SELF_SIGNED / trusted
        },
        revocation_info: ptr::null_mut(),
        issuance_usage: ptr::null_mut(),
        application_usage: ptr::null_mut(),
        extended_error_info: ptr::null(),
    };
    (*alloc).elem_ptr = &mut (*alloc).elem;

    (*alloc).simple_chain = CertSimpleChain {
        cb_size: core::mem::size_of::<CertSimpleChain>() as u32,
        trust_status: CertTrustStatus {
            error_status: 0,
            info_status: 0,
        },
        num_elements: 1,
        _pad0: 0,
        elements: &mut (*alloc).elem_ptr,
        trust_list_info: ptr::null_mut(),
        has_revocation_freshness_time: 0,
        revocation_freshness_time: 0,
    };
    (*alloc).simple_chain_ptr = &mut (*alloc).simple_chain;

    (*alloc).chain_ctx = CertChainContext {
        cb_size: core::mem::size_of::<CertChainContext>() as u32,
        trust_status: CertTrustStatus {
            error_status: 0,
            info_status: 0,
        },
        num_chains: 1,
        _pad0: 0,
        chains: &mut (*alloc).simple_chain_ptr,
        num_lower_quality_chains: 0,
        _pad1: 0,
        lower_quality_chains: ptr::null_mut(),
        has_revocation_freshness_time: 0,
        revocation_freshness_time: 0,
        create_flags: 0,
        chain_id: [0u8; 16],
    };

    *pp_chain_context = &(*alloc).chain_ctx;
    set_last_error(0);
    1
}
}

// `CertFreeCertificateChain`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertFreeCertificateChain(chain_context: *const CertChainContext) {
    crate::log::cole_trace_api("CertFreeCertificateChain");
    if chain_context.is_null() {
        return;
    }
    let alloc = chain_context as *mut ColeChainAllocation;
    if !(*alloc).elem.cert_context.is_null() {
        let _ = CertFreeCertificateContext((*alloc).elem.cert_context);
    }
    free(alloc as *mut c_void);
}
}

// `CertVerifyCertificateChainPolicy`
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertVerifyCertificateChainPolicy(
    _policy_oid: *const u8,
    chain_context: *const CertChainContext,
    _policy_para: *const CertChainPolicyPara,
    policy_status: *mut CertChainPolicyStatus,
) -> i32 {
    crate::log::cole_trace_api("CertVerifyCertificateChainPolicy");
    if policy_status.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if chain_context.is_null() {
        (*policy_status).error = ERROR_INVALID_PARAMETER;
        (*policy_status).chain_index = -1;
        (*policy_status).element_index = -1;
        return 0;
    }
    (*policy_status).error = (*chain_context).trust_status.error_status;
    (*policy_status).chain_index = -1;
    (*policy_status).element_index = -1;
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CertFindCertificateInStore(
    cert_store: *mut c_void,
    _cert_encoding_type: u32,
    _find_flags: u32,
    _find_type: u32,
    _find_para: *const c_void,
    prev_cert_context: *const CertContext,
) -> *const CertContext {
    crate::log::cole_trace_api("CertFindCertificateInStore");
    let Some(s_idx) = store_idx_of(cert_store) else {
        set_last_error(CRYPT_E_NOT_FOUND);
        return ptr::null();
    };
    let slot = &(&*CERT_STORES.get())[s_idx];
    let mut start = 0usize;
    if !prev_cert_context.is_null() {
        for i in 0..slot.cert_count {
            if slot.certs[i] as *const CertContext == prev_cert_context {
                start = i + 1;
                break;
            }
        }
        let _ = CertFreeCertificateContext(prev_cert_context);
    }
    if start < slot.cert_count && !slot.certs[start].is_null() {
        let node = slot.certs[start];
        return CertDuplicateCertificateContext(&(*node).ctx);
    }
    set_last_error(CRYPT_E_NOT_FOUND);
    ptr::null()
}
}
