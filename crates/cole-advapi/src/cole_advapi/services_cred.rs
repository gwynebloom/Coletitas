
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptCreateHash(
    hprov: ColeHandle,
    algid: u32,
    _hkey: ColeHandle,
    _flags: u32,
    phhash: *mut ColeHandle,
) -> i32 {
    crate::log::cole_trace_api("CryptCreateHash");
    if prov_idx(hprov).is_none() || phhash.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let md = EVP_get_digestbyname(alg_to_name(algid));
    if md.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let ctx = EVP_MD_CTX_new();
    if ctx.is_null() {
        return 0;
    }
    if EVP_DigestInit_ex(ctx, md, ptr::null_mut()) != 1 {
        EVP_MD_CTX_free(ctx);
        return 0;
    }
    let t = &mut *HASH.get();
    for i in 1..MAX_HASH {
        if !t[i].used {
            t[i].used = true;
            t[i].ctx = ctx;
            t[i].md = md;
            t[i].size = EVP_MD_get_size(md) as u32;
            *phhash = hash_handle(i);
            return 1;
        }
    }
    EVP_MD_CTX_free(ctx);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptHashData(
    hhash: ColeHandle,
    data: *const u8,
    len: u32,
    _flags: u32,
) -> i32 {
    crate::log::cole_trace_api("CryptHashData");
    let Some(i) = hash_idx(hhash) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let h = &(*HASH.get())[i];
    if data.is_null() && len > 0 {
        return 0;
    }
    if EVP_DigestUpdate(h.ctx, data as *const c_void, len as usize) == 1 {
        1
    } else {
        0
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptGetHashParam(
    hhash: ColeHandle,
    param: u32,
    data: *mut u8,
    len: *mut u32,
    _flags: u32,
) -> i32 {
    crate::log::cole_trace_api("CryptGetHashParam");
    let Some(i) = hash_idx(hhash) else {
        set_last_error(ERROR_INVALID_HANDLE);
        return 0;
    };
    let h = &mut (*HASH.get())[i];
    // HP_HASHVAL = 2, HP_HASHSIZE = 4
    if param == 4 {
        if !len.is_null() {
            if data.is_null() {
                *len = 4;
                return 1;
            }
            if *len < 4 {
                *len = 4;
                set_last_error(ERROR_MORE_DATA);
                return 0;
            }
            let sz = h.size.to_le_bytes();
            memcpy(data as *mut c_void, sz.as_ptr() as *const c_void, 4);
            *len = 4;
        }
        return 1;
    }
    if param == 2 {
        let need = h.size;
        if len.is_null() {
            return 0;
        }
        if data.is_null() {
            *len = need;
            return 1;
        }
        if *len < need {
            *len = need;
            set_last_error(ERROR_MORE_DATA);
            return 0;
        }
        let mut outl = 0u32;
        if EVP_DigestFinal_ex(h.ctx, data, &mut outl) != 1 {
            return 0;
        }
        *len = outl;
        // reiniciar hash para posibles usos posteriores
        EVP_DigestInit_ex(h.ctx, h.md, ptr::null_mut());
        return 1;
    }
    set_last_error(ERROR_INVALID_PARAMETER);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn CryptDestroyHash(hhash: ColeHandle) -> i32 {
    crate::log::cole_trace_api("CryptDestroyHash");
    if let Some(i) = hash_idx(hhash) {
        let h = &mut (*HASH.get())[i];
        if !h.ctx.is_null() {
            EVP_MD_CTX_free(h.ctx);
        }
        h.ctx = ptr::null_mut();
        h.md = ptr::null();
        h.used = false;
        return 1;
    }
    0
}
}

// ---------------------------------------------------------------------------
// Identity / tokens
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserNameA(buf: *mut u8, size: *mut u32) -> i32 {
    crate::log::cole_trace_api("GetUserNameA");
    if buf.is_null() || size.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut pwd = core::mem::zeroed::<Passwd>();
    let mut pbuf = [0u8; 4096];
    let mut result: *mut Passwd = ptr::null_mut();
    let uid = getuid();
    if getpwuid_r(uid, &mut pwd, pbuf.as_mut_ptr(), pbuf.len(), &mut result) != 0 || result.is_null()
    {
        let fallback = b"user";
        if *size as usize <= fallback.len() {
            *size = (fallback.len() + 1) as u32;
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        memcpy(buf as *mut c_void, fallback.as_ptr() as *const c_void, fallback.len());
        *buf.add(fallback.len()) = 0;
        *size = (fallback.len() + 1) as u32;
        return 1;
    }
    let n = strlen(pwd.pw_name);
    if *size as usize <= n {
        *size = (n + 1) as u32;
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    memcpy(buf as *mut c_void, pwd.pw_name as *const c_void, n);
    *buf.add(n) = 0;
    *size = (n + 1) as u32;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetUserNameW(buf: *mut u16, size: *mut u32) -> i32 {
    crate::log::cole_trace_api("GetUserNameW");
    let mut tmp = [0u8; 256];
    let mut sz = 256u32;
    if GetUserNameA(tmp.as_mut_ptr(), &mut sz) == 0 {
        return 0;
    }
    let n = (sz as usize).saturating_sub(1);
    if size.is_null() {
        return 0;
    }
    if buf.is_null() || (*size as usize) <= n {
        *size = (n + 1) as u32;
        set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for i in 0..n {
        *buf.add(i) = tmp[i] as u16;
    }
    *buf.add(n) = 0;
    *size = (n + 1) as u32;
    1
}
}

/// Token sintético: handle opaco con SID fijo de usuario.
#[repr(C)]
struct ColeToken {
    magic: u32,
    uid: u32,
    sid: [u8; 28], // SID version + subauthorities
}

const TOKEN_MAGIC: u32 = 0xC0_1E_70_1E;
static TOKEN_SLOT: SyncCell<ColeToken> = SyncCell::new(ColeToken {
    magic: 0,
    uid: 0,
    sid: [0; 28],
});

fn make_sid(uid: u32) -> [u8; 28] {
    // S-1-5-21-... simplified: S-1-5-88-uid (Unix mapping style)
    let mut s = [0u8; 28];
    s[0] = 1; // revision
    s[1] = 2; // subauth count
    // identifier authority NT: 0 0 0 0 0 5
    s[7] = 5;
    // subauth0 = 88
    s[8..12].copy_from_slice(&88u32.to_le_bytes());
    s[12..16].copy_from_slice(&uid.to_le_bytes());
    s
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn OpenProcessToken(
    process: ColeHandle,
    _access: u32,
    token: *mut ColeHandle,
) -> i32 {
    crate::log::cole_trace_api("OpenProcessToken");
    let _ = process; // current process only
    if token.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let uid = getuid();
    let t = &mut *TOKEN_SLOT.get();
    t.magic = TOKEN_MAGIC;
    t.uid = uid;
    t.sid = make_sid(uid);
    *token = t as *mut ColeToken as ColeHandle;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetTokenInformation(
    token: ColeHandle,
    class: u32,
    info: *mut c_void,
    info_len: u32,
    return_len: *mut u32,
) -> i32 {
    crate::log::cole_trace_api("GetTokenInformation");
    let t = token as *mut ColeToken;
    if t.is_null() || (*t).magic != TOKEN_MAGIC {
        set_last_error(ERROR_NO_TOKEN);
        return 0;
    }
    // TokenUser = 1 → TOKEN_USER { SID_AND_ATTRIBUTES { Sid, Attributes } }
    if class == 1 {
        #[repr(C)]
        struct SidAndAttr {
            sid: *mut c_void,
            attr: u32,
        }
        #[repr(C)]
        struct TokenUser {
            user: SidAndAttr,
        }
        let need = core::mem::size_of::<TokenUser>() as u32;
        if !return_len.is_null() {
            *return_len = need;
        }
        if info.is_null() || info_len < need {
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        let u = info as *mut TokenUser;
        (*u).user.sid = (*t).sid.as_mut_ptr() as *mut c_void;
        (*u).user.attr = 0;
        return 1;
    }
    // TokenElevation = 20 → elevated = 0
    if class == 20 {
        if !return_len.is_null() {
            *return_len = 4;
        }
        if info.is_null() || info_len < 4 {
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        *(info as *mut u32) = 0;
        return 1;
    }
    set_last_error(ERROR_INVALID_PARAMETER);
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSidSubAuthority(sid: *mut c_void, sub: u32) -> *mut u32 {
    crate::log::cole_trace_api("GetSidSubAuthority");
    if sid.is_null() {
        return ptr::null_mut();
    }
    // layout: rev(1) count(1) idauth(6) then subauth u32s
    let p = sid as *mut u8;
    let count = *p.add(1) as u32;
    if sub >= count {
        return ptr::null_mut();
    }
    (p.add(8 + (sub as usize) * 4)) as *mut u32
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GetSidSubAuthorityCount(sid: *mut c_void) -> *mut u8 {
    crate::log::cole_trace_api("GetSidSubAuthorityCount");
    if sid.is_null() {
        return ptr::null_mut();
    }
    (sid as *mut u8).add(1)
}
}

// ---------------------------------------------------------------------------
// Event log — escribe a stderr (útil en depuración); no falla
// ---------------------------------------------------------------------------

static EVT: AtomicUsize = AtomicUsize::new(1);

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegisterEventSourceW(
    _unc: *const u16,
    source: *const u16,
) -> ColeHandle {
    crate::log::cole_trace_api("RegisterEventSourceW");
    let id = EVT.fetch_add(1, Ordering::AcqRel);
    let _ = source;
    (0xC000_0000usize | id) as ColeHandle
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn DeregisterEventSource(h: ColeHandle) -> i32 {
    crate::log::cole_trace_api("DeregisterEventSource");
    let _ = h;
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ReportEventW(
    h: ColeHandle,
    typ: u16,
    category: u16,
    event_id: u32,
    _user_sid: *mut c_void,
    num_strings: u16,
    data_size: u32,
    strings: *const *const u16,
    _raw: *mut c_void,
) -> i32 {
    crate::log::cole_trace_api("ReportEventW");
    let _ = (h, typ, category, event_id, data_size);
    // opcional: volcar primera string a stderr
    if num_strings > 0 && !strings.is_null() {
        let s = *strings;
        if !s.is_null() {
            let mut utf8 = [0u8; 512];
            let n = utf16_z_to_utf8(s, &mut utf8);
            write(2, b"[ReportEvent] ".as_ptr() as *const c_void, 14);
            write(2, utf8.as_ptr() as *const c_void, n);
            write(2, b"\n".as_ptr() as *const c_void, 1);
        }
    }
    1
}
}

// ---------------------------------------------------------------------------
// SHLWAPI.dll / ADVAPI32 — SHDeleteKeyW / SHDeleteKeyA / RegDeleteKeyW / RegDeleteKeyA
// ---------------------------------------------------------------------------

#[repr(C)]
struct AdvDirEnt {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
    d_name: [u8; 256],
}

unsafe extern "C" {
    fn opendir(name: *const u8) -> *mut c_void;
    fn readdir(dir: *mut c_void) -> *mut AdvDirEnt;
    fn closedir(dir: *mut c_void) -> i32;
    fn rmdir(path: *const u8) -> i32;
}

unsafe fn rm_rf_reg_dir(path: &[u8], depth: usize) -> i32 {
    if depth > 16 {
        return -1;
    }
    let dir = opendir(path.as_ptr());
    if dir.is_null() {
        return -1;
    }
    let plen = path.iter().position(|&c| c == 0).unwrap_or(0);
    loop {
        let ent = readdir(dir);
        if ent.is_null() {
            break;
        }
        let name_ptr = (*ent).d_name.as_ptr();
        let nlen = strlen(name_ptr);
        if (nlen == 1 && *name_ptr == b'.')
            || (nlen == 2 && *name_ptr == b'.' && *name_ptr.add(1) == b'.')
        {
            continue;
        }
        let mut child = [0u8; 900];
        if plen + 1 + nlen >= child.len() {
            continue;
        }
        memcpy(child.as_mut_ptr() as *mut c_void, path.as_ptr() as *const c_void, plen);
        child[plen] = b'/';
        memcpy(
            child.as_mut_ptr().add(plen + 1) as *mut c_void,
            name_ptr as *const c_void,
            nlen,
        );
        child[plen + 1 + nlen] = 0;
        // DT_DIR == 4; si no es archivo normal probamos unlink primero y luego recursión
        if unlink(child.as_ptr()) != 0 {
            let _ = rm_rf_reg_dir(&child, depth + 1);
        }
    }
    closedir(dir);
    rmdir(path.as_ptr())
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHDeleteKeyW(hkey: ColeHandle, psz_sub_key: *const u16) -> u32 {
    crate::log::cole_trace_api("SHDeleteKeyW");
    let mut sub = [0u8; 512];
    if !psz_sub_key.is_null() {
        utf16_z_to_utf8(psz_sub_key, &mut sub);
    }
    let sub_s =
        core::str::from_utf8(&sub[..sub.iter().position(|&c| c == 0).unwrap_or(0)]).unwrap_or("");
    let mut path = [0u8; 768];
    if !build_key_path(hkey, sub_s, &mut path) {
        return ERROR_INVALID_PARAMETER;
    }
    let _ = rm_rf_reg_dir(&path, 0);
    ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SHDeleteKeyA(hkey: ColeHandle, psz_sub_key: *const u8) -> u32 {
    crate::log::cole_trace_api("SHDeleteKeyA");
    let mut tmp = [0u16; 512];
    if !psz_sub_key.is_null() {
        let s = cstr_to_slice(psz_sub_key);
        for (i, &c) in s.iter().enumerate().take(511) {
            tmp[i] = c as u16;
        }
    }
    SHDeleteKeyW(hkey, tmp.as_ptr())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteKeyW(hkey: ColeHandle, sub_key: *const u16) -> u32 {
    crate::log::cole_trace_api("RegDeleteKeyW");
    SHDeleteKeyW(hkey, sub_key)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteKeyA(hkey: ColeHandle, sub_key: *const u8) -> u32 {
    crate::log::cole_trace_api("RegDeleteKeyA");
    SHDeleteKeyA(hkey, sub_key)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteKeyExW(
    hkey: ColeHandle,
    sub_key: *const u16,
    _sam_desired: u32,
    _reserved: u32,
) -> u32 {
    SHDeleteKeyW(hkey, sub_key)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteKeyExA(
    hkey: ColeHandle,
    sub_key: *const u8,
    _sam_desired: u32,
    _reserved: u32,
) -> u32 {
    SHDeleteKeyA(hkey, sub_key)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteTreeW(hkey: ColeHandle, sub_key: *const u16) -> u32 {
    SHDeleteKeyW(hkey, sub_key)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegDeleteTreeA(hkey: ColeHandle, sub_key: *const u8) -> u32 {
    SHDeleteKeyA(hkey, sub_key)
}
}

// ---------------------------------------------------------------------------
// RtlGenRandom (advapi32!SystemFunction036)
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn getrandom(buf: *mut c_void, len: usize, flags: u32) -> isize;
}

// `BOOLEAN RtlGenRandom(PVOID RandomBuffer, ULONG RandomBufferLength)` — CSPRNG del sistema.
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn SystemFunction036(buf: *mut c_void, len: u32) -> u8 {
    crate::log::cole_trace_api("SystemFunction036");
    if buf.is_null() {
        set_last_error(87);
        return 0;
    }
    let total = len as usize;
    let mut done = 0usize;
    let mut retries = 0u32;
    while done < total {
        // SAFETY: `buf` apunta a `len` bytes escribibles según el contrato de la API.
        let n = unsafe { getrandom(buf.cast::<u8>().add(done).cast(), total - done, 0) };
        if n > 0 {
            done += n as usize;
        } else {
            retries += 1;
            if retries > 8 {
                set_last_error(5);
                return 0;
            }
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn AdjustTokenPrivileges(
    _token_handle: ColeHandle,
    _disable_all_privileges: i32,
    _new_state: *const c_void,
    _buffer_length: u32,
    _previous_state: *mut c_void,
    return_length: *mut u32,
) -> i32 {
    if !return_length.is_null() {
        *return_length = 0;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LookupPrivilegeValueA(
    _lp_system_name: *const u8,
    _lp_name: *const u8,
    lp_luid: *mut u64,
) -> i32 {
    if !lp_luid.is_null() {
        *lp_luid = 20;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn LookupPrivilegeValueW(
    _lp_system_name: *const u16,
    _lp_name: *const u16,
    lp_luid: *mut u64,
) -> i32 {
    if !lp_luid.is_null() {
        *lp_luid = 20;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
    _string_security_descriptor: *const u16,
    _string_sd_revision: u32,
    security_descriptor: *mut *mut c_void,
    security_descriptor_size: *mut u32,
) -> i32 {
    if security_descriptor.is_null() {
        set_last_error(87);
        return 0;
    }
    let sd = crate::cole_sys::LocalAlloc(0x40, 64);
    if sd.is_null() {
        set_last_error(8);
        return 0;
    }
    *(sd as *mut u8) = 1; // Revision = 1
    *((sd as *mut u8).add(2) as *mut u16) = 0x8004; // SE_SELF_RELATIVE | SE_DACL_PRESENT
    *security_descriptor = sd;
    if !security_descriptor_size.is_null() {
        *security_descriptor_size = 64;
    }
    set_last_error(0);
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ConvertStringSecurityDescriptorToSecurityDescriptorA(
    _string_security_descriptor: *const u8,
    string_sd_revision: u32,
    security_descriptor: *mut *mut c_void,
    security_descriptor_size: *mut u32,
) -> i32 {
    ConvertStringSecurityDescriptorToSecurityDescriptorW(
        ptr::null(),
        string_sd_revision,
        security_descriptor,
        security_descriptor_size,
    )
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegConnectRegistryW(
    _lp_machine_name: *const u16,
    h_key: usize,
    phk_result: *mut usize,
) -> i32 {
    if !phk_result.is_null() {
        *phk_result = h_key;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegConnectRegistryA(
    _lp_machine_name: *const u8,
    h_key: usize,
    phk_result: *mut usize,
) -> i32 {
    if !phk_result.is_null() {
        *phk_result = h_key;
    }
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegLoadKeyW(
    _h_key: usize,
    _lp_sub_key: *const u16,
    _lp_file: *const u16,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegLoadKeyA(
    _h_key: usize,
    _lp_sub_key: *const u8,
    _lp_file: *const u8,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegSaveKeyW(
    _h_key: usize,
    _lp_file: *const u16,
    _lp_security_attributes: *mut c_void,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegSaveKeyA(
    _h_key: usize,
    _lp_file: *const u8,
    _lp_security_attributes: *mut c_void,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegSaveKeyExW(
    _h_key: usize,
    _lp_file: *const u16,
    _lp_security_attributes: *mut c_void,
    _flags: u32,
) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn RegSaveKeyExA(
    _h_key: usize,
    _lp_file: *const u8,
    _lp_security_attributes: *mut c_void,
    _flags: u32,
) -> i32 {
    0
}
}
