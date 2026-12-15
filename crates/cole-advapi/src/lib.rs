//! `libcole-advapi.so` — Registro de Windows, Seguridad, Criptografía (Advapi32, BCrypt, Crypt32, WinTrust, ETW) 100% `no_std`.
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

#[path = "advapi/mod.rs"]
pub mod cole_advapi;
#[path = "bcrypt/mod.rs"]
pub mod cole_bcrypt;
#[path = "crypt32/mod.rs"]
pub mod cole_crypt32;
#[path = "ext/mod.rs"]
pub mod ext;

use cole_sys::vtable::{ColeHostVtable, register_host_vtable};

#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_advapi_resolve_symbol(name: *const u8, len: usize) -> usize {
    if name.is_null() || len == 0 {
        return 0;
    }
    let sym = core::slice::from_raw_parts(name, len);
    match sym {
        b"BCryptOpenAlgorithmProvider" => return fn_addr(crate::cole_bcrypt::BCryptOpenAlgorithmProvider as *const ()),
        b"BCryptCloseAlgorithmProvider" => return fn_addr(crate::cole_bcrypt::BCryptCloseAlgorithmProvider as *const ()),
        b"BCryptGenRandom" => return fn_addr(crate::cole_bcrypt::BCryptGenRandom as *const ()),
        b"BCryptCreateHash" => return fn_addr(crate::cole_bcrypt::BCryptCreateHash as *const ()),
        b"BCryptHashData" => return fn_addr(crate::cole_bcrypt::BCryptHashData as *const ()),
        b"BCryptFinishHash" => return fn_addr(crate::cole_bcrypt::BCryptFinishHash as *const ()),
        b"BCryptDestroyHash" => return fn_addr(crate::cole_bcrypt::BCryptDestroyHash as *const ()),
        b"BCryptGetProperty" => return fn_addr(crate::cole_bcrypt::BCryptGetProperty as *const ()),
        b"SHDeleteKeyW" => return fn_addr(crate::cole_advapi::SHDeleteKeyW as *const ()),
        b"SHDeleteKeyA" => return fn_addr(crate::cole_advapi::SHDeleteKeyA as *const ()),
        b"RegDeleteKeyW" => return fn_addr(crate::cole_advapi::RegDeleteKeyW as *const ()),
        b"RegDeleteKeyA" => return fn_addr(crate::cole_advapi::RegDeleteKeyA as *const ()),
        b"CertOpenStore" => return fn_addr(crate::cole_crypt32::CertOpenStore as *const ()),
        b"CertOpenSystemStoreW" => return fn_addr(crate::cole_crypt32::CertOpenSystemStoreW as *const ()),
        b"CertOpenSystemStoreA" => return fn_addr(crate::cole_crypt32::CertOpenSystemStoreA as *const ()),
        b"CertCloseStore" => return fn_addr(crate::cole_crypt32::CertCloseStore as *const ()),
        b"CertAddEncodedCertificateToStore" => return fn_addr(crate::cole_crypt32::CertAddEncodedCertificateToStore as *const ()),
        b"CertDuplicateCertificateContext" => return fn_addr(crate::cole_crypt32::CertDuplicateCertificateContext as *const ()),
        b"CertFreeCertificateContext" => return fn_addr(crate::cole_crypt32::CertFreeCertificateContext as *const ()),
        b"CertGetCertificateChain" => return fn_addr(crate::cole_crypt32::CertGetCertificateChain as *const ()),
        b"CertFreeCertificateChain" => return fn_addr(crate::cole_crypt32::CertFreeCertificateChain as *const ()),
        b"CertVerifyCertificateChainPolicy" => return fn_addr(crate::cole_crypt32::CertVerifyCertificateChainPolicy as *const ()),
        b"CertFindCertificateInStore" => return fn_addr(crate::cole_crypt32::CertFindCertificateInStore as *const ()),
        b"SystemFunction036" | b"RtlGenRandom" => return fn_addr(crate::cole_advapi::SystemFunction036 as *const ()),
        b"RegOpenKeyExW" => return fn_addr(crate::cole_advapi::RegOpenKeyExW as *const ()),
        b"RegOpenKeyExA" => return fn_addr(crate::cole_advapi::RegOpenKeyExA as *const ()),
        b"RegOpenKeyW" => return fn_addr(crate::cole_advapi::RegOpenKeyW as *const ()),
        b"RegOpenKeyA" => return fn_addr(crate::cole_advapi::RegOpenKeyA as *const ()),
        b"RegCreateKeyExW" => return fn_addr(crate::cole_advapi::RegCreateKeyExW as *const ()),
        b"RegCreateKeyExA" => return fn_addr(crate::cole_advapi::RegCreateKeyExA as *const ()),
        b"RegCreateKeyW" => return fn_addr(crate::cole_advapi::RegCreateKeyW as *const ()),
        b"RegCreateKeyA" => return fn_addr(crate::cole_advapi::RegCreateKeyA as *const ()),
        b"RegCloseKey" => return fn_addr(crate::cole_advapi::RegCloseKey as *const ()),
        b"RegFlushKey" => return fn_addr(crate::cole_advapi::RegFlushKey as *const ()),
        b"RegSetValueExW" => return fn_addr(crate::cole_advapi::RegSetValueExW as *const ()),
        b"RegSetValueExA" => return fn_addr(crate::cole_advapi::RegSetValueExA as *const ()),
        b"RegQueryValueExW" => return fn_addr(crate::cole_advapi::RegQueryValueExW as *const ()),
        b"RegQueryValueExA" => return fn_addr(crate::cole_advapi::RegQueryValueExA as *const ()),
        b"RegGetValueW" => return fn_addr(crate::cole_advapi::RegGetValueW as *const ()),
        b"RegGetValueA" => return fn_addr(crate::cole_advapi::RegGetValueA as *const ()),
        b"RegQueryInfoKeyW" | b"RegQueryInfoKeyWW" => return fn_addr(crate::cole_advapi::RegQueryInfoKeyW as *const ()),
        b"RegQueryInfoKeyA" | b"RegQueryInfoKeyAA" => return fn_addr(crate::cole_advapi::RegQueryInfoKeyA as *const ()),
        b"RegEnumKeyExW" => return fn_addr(crate::cole_advapi::RegEnumKeyExW as *const ()),
        b"RegEnumKeyExA" => return fn_addr(crate::cole_advapi::RegEnumKeyExA as *const ()),
        b"RegEnumKeyW" => return fn_addr(crate::cole_advapi::RegEnumKeyW as *const ()),
        b"RegEnumKeyA" => return fn_addr(crate::cole_advapi::RegEnumKeyA as *const ()),
        b"RegEnumValueW" => return fn_addr(crate::cole_advapi::RegEnumValueW as *const ()),
        b"RegEnumValueA" => return fn_addr(crate::cole_advapi::RegEnumValueA as *const ()),
        b"RegDeleteValueA" => return fn_addr(crate::cole_advapi::RegDeleteValueA as *const ()),
        b"RegDeleteValueW" => return fn_addr(crate::cole_advapi::RegDeleteValueW as *const ()),
        b"RegDeleteKeyExW" => return fn_addr(crate::cole_advapi::RegDeleteKeyExW as *const ()),
        b"RegDeleteKeyExA" => return fn_addr(crate::cole_advapi::RegDeleteKeyExA as *const ()),
        b"RegDeleteTreeW" => return fn_addr(crate::cole_advapi::RegDeleteTreeW as *const ()),
        b"RegDeleteTreeA" => return fn_addr(crate::cole_advapi::RegDeleteTreeA as *const ()),
        b"CryptAcquireContextW" => return fn_addr(crate::cole_advapi::CryptAcquireContextW as *const ()),
        b"CryptAcquireContextA" => return fn_addr(crate::cole_advapi::CryptAcquireContextA as *const ()),
        b"CryptReleaseContext" => return fn_addr(crate::cole_advapi::CryptReleaseContext as *const ()),
        b"CryptGenRandom" => return fn_addr(crate::cole_advapi::CryptGenRandom as *const ()),
        b"CryptCreateHash" => return fn_addr(crate::cole_advapi::CryptCreateHash as *const ()),
        b"CryptHashData" => return fn_addr(crate::cole_advapi::CryptHashData as *const ()),
        b"CryptGetHashParam" => return fn_addr(crate::cole_advapi::CryptGetHashParam as *const ()),
        b"CryptDestroyHash" => return fn_addr(crate::cole_advapi::CryptDestroyHash as *const ()),
        b"GetUserNameA" => return fn_addr(crate::cole_advapi::GetUserNameA as *const ()),
        b"GetUserNameW" => return fn_addr(crate::cole_advapi::GetUserNameW as *const ()),
        b"OpenProcessToken" => return fn_addr(crate::cole_advapi::OpenProcessToken as *const ()),
        b"GetTokenInformation" => return fn_addr(crate::cole_advapi::GetTokenInformation as *const ()),
        b"GetSidSubAuthority" => return fn_addr(crate::cole_advapi::GetSidSubAuthority as *const ()),
        b"GetSidSubAuthorityCount" => return fn_addr(crate::cole_advapi::GetSidSubAuthorityCount as *const ()),
        b"BCryptDeriveKeyPBKDF2" => return fn_addr(crate::cole_bcrypt::BCryptDeriveKeyPBKDF2 as *const ()),
        b"AllocateAndInitializeSid" => return fn_addr(crate::cole_advapi::AllocateAndInitializeSid as *const ()),
        b"FreeSid" => return fn_addr(crate::cole_advapi::FreeSid as *const ()),
        b"CopySid" => return fn_addr(crate::cole_advapi::CopySid as *const ()),
        b"GetLengthSid" => return fn_addr(crate::cole_advapi::GetLengthSid as *const ()),
        b"LookupAccountSidW" => return fn_addr(crate::cole_advapi::LookupAccountSidW as *const ()),
        b"BuildTrusteeWithSidW" => return fn_addr(crate::cole_advapi::BuildTrusteeWithSidW as *const ()),
        b"OpenThreadToken" => return fn_addr(crate::cole_advapi::OpenThreadToken as *const ()),
        b"DuplicateToken" => return fn_addr(crate::cole_advapi::DuplicateToken as *const ()),
        b"ImpersonateLoggedOnUser" => return fn_addr(crate::cole_advapi::ImpersonateLoggedOnUser as *const ()),
        b"RevertToSelf" => return fn_addr(crate::cole_advapi::RevertToSelf as *const ()),
        b"GetNamedSecurityInfoW" => return fn_addr(crate::cole_advapi::GetNamedSecurityInfoW as *const ()),
        b"SetNamedSecurityInfoW" => return fn_addr(crate::cole_advapi::SetNamedSecurityInfoW as *const ()),
        b"SetEntriesInAclW" => return fn_addr(crate::cole_advapi::SetEntriesInAclW as *const ()),
        b"GetEffectiveRightsFromAclW" => return fn_addr(crate::cole_advapi::GetEffectiveRightsFromAclW as *const ()),
        b"CreateProcessWithLogonW" => return fn_addr(crate::cole_advapi::CreateProcessWithLogonW as *const ()),
        b"EventRegister" => return fn_addr(crate::cole_advapi::EventRegister as *const ()),
        b"EventUnregister" => return fn_addr(crate::cole_advapi::EventUnregister as *const ()),
        b"EventWriteTransfer" => return fn_addr(crate::cole_advapi::EventWriteTransfer as *const ()),
        b"EventWrite" => return fn_addr(cole_advapi_event_write as *const ()),
        b"EventSetInformation" => return fn_addr(cole_advapi_event_set_information as *const ()),
        b"EventWriteEx" => return fn_addr(cole_advapi_event_write_ex as *const ()),
        b"EventWriteString" => return fn_addr(cole_advapi_event_write_string as *const ()),
        b"EventActivityIdControl" => return fn_addr(cole_advapi_event_activity_id_control as *const ()),
        b"EventEnabled" => return fn_addr(cole_advapi_event_enabled as *const ()),
        b"EventProviderEnabled" => return fn_addr(cole_advapi_event_provider_enabled as *const ()),
        b"SetKernelObjectSecurity" => return fn_addr(cole_advapi_set_kernel_object_security as *const ()),
        b"SetThreadToken" => return fn_addr(cole_advapi_set_thread_token as *const ()),
        b"RegisterEventSourceW" => return fn_addr(crate::cole_advapi::RegisterEventSourceW as *const ()),
        b"DeregisterEventSource" => return fn_addr(crate::cole_advapi::DeregisterEventSource as *const ()),
        b"ReportEventW" => return fn_addr(crate::cole_advapi::ReportEventW as *const ()),
        b"AllocateLocallyUniqueId" => return fn_addr(crate::ext::gnu_advapi_allocate_locally_unique_id as *const ()),
        b"RegNotifyChangeKeyValue" => return fn_addr(crate::ext::gnu_advapi_reg_notify_change_key_value as *const ()),
        b"InitializeSecurityDescriptor" => return fn_addr(crate::ext::gnu_advapi_initialize_security_descriptor as *const ()),
        b"SetSecurityDescriptorDacl" => return fn_addr(crate::ext::gnu_advapi_set_security_descriptor_dacl as *const ()),
        b"SetSecurityDescriptorGroup" | b"SetSecurityDescriptorOwner" => { return fn_addr(crate::ext::gnu_advapi_set_security_descriptor_owner as *const ()) }
        b"IsValidSecurityDescriptor" => return fn_addr(crate::ext::gnu_advapi_is_valid_security_descriptor as *const ()),
        b"WinVerifyTrust" | b"WinVerifyTrustEx" => { return fn_addr(crate::ext::gnu_wintrust_win_verify_trust as *const ()) }
        b"AdjustTokenPrivileges" => return fn_addr(crate::cole_advapi::AdjustTokenPrivileges as *const ()),
        b"LookupPrivilegeValueA" => return fn_addr(crate::cole_advapi::LookupPrivilegeValueA as *const ()),
        b"LookupPrivilegeValueW" => return fn_addr(crate::cole_advapi::LookupPrivilegeValueW as *const ()),
        b"ConvertStringSecurityDescriptorToSecurityDescriptorW" => return fn_addr(crate::cole_advapi::ConvertStringSecurityDescriptorToSecurityDescriptorW as *const ()),
        b"ConvertStringSecurityDescriptorToSecurityDescriptorA" => return fn_addr(crate::cole_advapi::ConvertStringSecurityDescriptorToSecurityDescriptorA as *const ()),
        b"RegConnectRegistryW" => return fn_addr(crate::cole_advapi::RegConnectRegistryW as *const ()),
        b"RegConnectRegistryA" => return fn_addr(crate::cole_advapi::RegConnectRegistryA as *const ()),
        b"RegLoadKeyW" => return fn_addr(crate::cole_advapi::RegLoadKeyW as *const ()),
        b"RegLoadKeyA" => return fn_addr(crate::cole_advapi::RegLoadKeyA as *const ()),
        b"RegSaveKeyW" => return fn_addr(crate::cole_advapi::RegSaveKeyW as *const ()),
        b"RegSaveKeyA" => return fn_addr(crate::cole_advapi::RegSaveKeyA as *const ()),
        b"RegSaveKeyExW" => return fn_addr(crate::cole_advapi::RegSaveKeyExW as *const ()),
        b"RegSaveKeyExA" => return fn_addr(crate::cole_advapi::RegSaveKeyExA as *const ()),
        b"OpenSCManagerW" => return fn_addr(crate::ext::OpenSCManagerW as *const ()),
        b"OpenSCManagerA" => return fn_addr(crate::ext::OpenSCManagerA as *const ()),
        b"OpenServiceW" => return fn_addr(crate::ext::OpenServiceW as *const ()),
        b"OpenServiceA" => return fn_addr(crate::ext::OpenServiceA as *const ()),
        b"CloseServiceHandle" => return fn_addr(crate::ext::CloseServiceHandle as *const ()),
        b"QueryServiceStatus" => return fn_addr(crate::ext::QueryServiceStatus as *const ()),
        b"QueryServiceStatusEx" => return fn_addr(crate::ext::QueryServiceStatusEx as *const ()),
        b"StartServiceW" => return fn_addr(crate::ext::StartServiceW as *const ()),
        b"StartServiceA" => return fn_addr(crate::ext::StartServiceA as *const ()),
        b"ControlService" => return fn_addr(crate::ext::ControlService as *const ()),
        b"EnumServicesStatusExW" => return fn_addr(crate::ext::EnumServicesStatusExW as *const ()),
        b"EnumServicesStatusExA" => return fn_addr(crate::ext::EnumServicesStatusExA as *const ()),
        b"GetCurrentHwProfileA" => return fn_addr(crate::ext::GetCurrentHwProfileA as *const ()),
        b"CertEnumCertificatesInStore" => return fn_addr(crate::ext::CertEnumCertificatesInStore as *const ()),
        b"CertGetCertificateContextProperty" => return fn_addr(crate::ext::CertGetCertificateContextProperty as *const ()),
        b"CryptBinaryToStringA" => return fn_addr(crate::ext::CryptBinaryToStringA as *const ()),
        _ => 0,
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

cole_sys::cole_winapi! {
pub unsafe fn cole_advapi_event_write(
    reg_handle: u64,
    desc: *const core::ffi::c_void,
    user_data_count: u32,
    user_data: *const core::ffi::c_void,
) -> u32 {
    let _ = (reg_handle, desc, user_data_count, user_data);
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_advapi_set_kernel_object_security(
    _handle: *mut core::ffi::c_void,
    _sec_info: u32,
    _sec_desc: *mut core::ffi::c_void,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_advapi_set_thread_token(
    _thread: *mut core::ffi::c_void,
    _token: *mut core::ffi::c_void,
) -> i32 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_advapi_event_set_information(
    _reg_handle: u64,
    _info_class: u32,
    _event_info: *const core::ffi::c_void,
    _info_len: u32,
) -> u32 {
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_advapi_event_write_ex(
    _reg_handle: u64,
    _desc: *const core::ffi::c_void,
    _filter: u64,
    _flags: u32,
    _activity_id: *const core::ffi::c_void,
    _related_activity_id: *const core::ffi::c_void,
    _user_data_count: u32,
    _user_data: *const core::ffi::c_void,
) -> u32 {
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_advapi_event_write_string(
    _reg_handle: u64,
    _level: u8,
    _keyword: u64,
    _string: *const u16,
) -> u32 {
    0 // ERROR_SUCCESS
}
}

static ETW_ACTIVITY_GUID: cole_sys::types::SyncCell<[u8; 16]> = cole_sys::types::SyncCell::new([0u8; 16]);

cole_sys::cole_winapi! {
pub unsafe fn cole_advapi_event_activity_id_control(
    control_code: u32,
    activity_id: *mut u8,
) -> u32 {
    if activity_id.is_null() {
        return 87; // ERROR_INVALID_PARAMETER
    }
    let cur = &mut *ETW_ACTIVITY_GUID.get();
    match control_code {
        1 => { // EVENT_ACTIVITY_CTRL_GET_ID
            core::ptr::copy_nonoverlapping(cur.as_ptr(), activity_id, 16);
        }
        2 => { // EVENT_ACTIVITY_CTRL_SET_ID
            core::ptr::copy_nonoverlapping(activity_id, cur.as_mut_ptr(), 16);
        }
        3 => { // EVENT_ACTIVITY_CTRL_CREATE_ID
            let _ = cole_sys::posix::getrandom(activity_id, 16, 0);
        }
        4 => { // EVENT_ACTIVITY_CTRL_GET_SET_ID
            let mut tmp = [0u8; 16];
            core::ptr::copy_nonoverlapping(cur.as_ptr(), tmp.as_mut_ptr(), 16);
            core::ptr::copy_nonoverlapping(activity_id, cur.as_mut_ptr(), 16);
            core::ptr::copy_nonoverlapping(tmp.as_ptr(), activity_id, 16);
        }
        5 => { // EVENT_ACTIVITY_CTRL_CREATE_SET_ID
            let mut tmp = [0u8; 16];
            core::ptr::copy_nonoverlapping(cur.as_ptr(), tmp.as_mut_ptr(), 16);
            let _ = cole_sys::posix::getrandom(cur.as_mut_ptr(), 16, 0);
            core::ptr::copy_nonoverlapping(tmp.as_ptr(), activity_id, 16);
        }
        _ => return 87,
    }
    0 // ERROR_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_advapi_event_enabled(_reg_handle: u64, _desc: *const core::ffi::c_void) -> u8 {
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_advapi_event_provider_enabled(_reg_handle: u64, _level: u8, _keyword: u64) -> u8 {
    0
}
}
