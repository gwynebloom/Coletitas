//! `cole-sys`: Primitivas del kernel Linux (`syscall`), `futex`, `ColeHostVtable` (~12-16 funciones),
//! `libm` IEEE-754 en Rust puro, formateo `stdio`/`strftime` en Rust puro y `EVP`/`X509` en Rust puro.
//! Cero dependencia directa de `glibc` (`libc.so.6`).
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, suspicious_runtime_symbol_definitions, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

#[path = "types/mod.rs"]
pub mod types;
#[path = "log/mod.rs"]
pub mod log;
#[path = "syscall/mod.rs"]
pub mod syscall;
#[path = "vtable/mod.rs"]
pub mod vtable;
#[path = "futex/mod.rs"]
pub mod futex;
#[path = "alloc/mod.rs"]
pub mod alloc;
#[path = "unwind/mod.rs"]
pub mod unwind;
#[path = "math/mod.rs"]
pub mod math;
#[path = "time_fmt/mod.rs"]
pub mod time_fmt;
#[path = "stdio_fmt/mod.rs"]
pub mod stdio_fmt;
#[path = "crypto/mod.rs"]
pub mod crypto;
#[path = "posix/mod.rs"]
pub mod posix;

pub use types::SyncCell;

/// Macro ABI dual para Win32/COM: `extern "win64"` en x86_64, `extern "stdcall"` en x86 (32-bit).
#[cfg(target_arch = "x86_64")]
#[macro_export]
macro_rules! cole_winapi {
    ($(#[$meta:meta])* $vis:vis unsafe fn $name:ident ($($args:tt)*) $(-> $ret:ty)? $body:block) => {
        $(#[$meta])* $vis unsafe extern "win64" fn $name ($($args)*) $(-> $ret)? $body
    };
    ($(#[$meta:meta])* $vis:vis fn $name:ident ($($args:tt)*) $(-> $ret:ty)? $body:block) => {
        $(#[$meta])* $vis extern "win64" fn $name ($($args)*) $(-> $ret)? $body
    };
}

#[cfg(target_arch = "x86")]
#[macro_export]
macro_rules! cole_winapi {
    ($(#[$meta:meta])* $vis:vis unsafe fn $name:ident ($($args:tt)*) $(-> $ret:ty)? $body:block) => {
        $(#[$meta])* $vis unsafe extern "stdcall" fn $name ($($args)*) $(-> $ret)? {
            #[repr(align(32))]
            struct _ColeStackAlign32([u8; 32]);
            let mut _cole_sa = ::core::mem::MaybeUninit::<_ColeStackAlign32>::uninit();
            ::core::hint::black_box(_cole_sa.as_mut_ptr());
            $body
        }
    };
    ($(#[$meta:meta])* $vis:vis fn $name:ident ($($args:tt)*) $(-> $ret:ty)? $body:block) => {
        $(#[$meta])* $vis extern "stdcall" fn $name ($($args)*) $(-> $ret)? {
            #[repr(align(32))]
            struct _ColeStackAlign32([u8; 32]);
            let mut _cole_sa = ::core::mem::MaybeUninit::<_ColeStackAlign32>::uninit();
            ::core::hint::black_box(_cole_sa.as_mut_ptr());
            $body
        }
    };
}

/// Macro ABI dual para CRT / variádicas: `extern "win64"` en x86_64, `extern "C"` (cdecl) en x86 (32-bit).
#[cfg(target_arch = "x86_64")]
#[macro_export]
macro_rules! cole_cdecl {
    ($(#[$meta:meta])* $vis:vis unsafe fn $name:ident ($($args:tt)*) $(-> $ret:ty)? $body:block) => {
        $(#[$meta])* $vis unsafe extern "win64" fn $name ($($args)*) $(-> $ret)? $body
    };
    ($(#[$meta:meta])* $vis:vis fn $name:ident ($($args:tt)*) $(-> $ret:ty)? $body:block) => {
        $(#[$meta])* $vis extern "win64" fn $name ($($args)*) $(-> $ret)? $body
    };
}

#[cfg(target_arch = "x86")]
#[macro_export]
macro_rules! cole_cdecl {
    ($(#[$meta:meta])* $vis:vis unsafe fn $name:ident ($($args:tt)*) $(-> $ret:ty)? $body:block) => {
        $(#[$meta])* $vis unsafe extern "C" fn $name ($($args)*) $(-> $ret)? {
            #[repr(align(32))]
            struct _ColeStackAlign32([u8; 32]);
            let mut _cole_sa = ::core::mem::MaybeUninit::<_ColeStackAlign32>::uninit();
            ::core::hint::black_box(_cole_sa.as_mut_ptr());
            $body
        }
    };
    ($(#[$meta:meta])* $vis:vis fn $name:ident ($($args:tt)*) $(-> $ret:ty)? $body:block) => {
        $(#[$meta])* $vis extern "C" fn $name ($($args)*) $(-> $ret)? {
            #[repr(align(32))]
            struct _ColeStackAlign32([u8; 32]);
            let mut _cole_sa = ::core::mem::MaybeUninit::<_ColeStackAlign32>::uninit();
            ::core::hint::black_box(_cole_sa.as_mut_ptr());
            $body
        }
    };
}

/// Tipo puntero a función Win32/COM dual (`win64` en x86_64, `stdcall` en x86).
#[cfg(target_arch = "x86_64")]
#[macro_export]
macro_rules! cole_winapi_ty {
    (unsafe fn ($($args:tt)*) $(-> $ret:ty)?) => { unsafe extern "win64" fn($($args)*) $(-> $ret)? };
    (fn ($($args:tt)*) $(-> $ret:ty)?) => { extern "win64" fn($($args)*) $(-> $ret)? };
}

#[cfg(target_arch = "x86")]
#[macro_export]
macro_rules! cole_winapi_ty {
    (unsafe fn ($($args:tt)*) $(-> $ret:ty)?) => { unsafe extern "stdcall" fn($($args)*) $(-> $ret)? };
    (fn ($($args:tt)*) $(-> $ret:ty)?) => { extern "stdcall" fn($($args)*) $(-> $ret)? };
}

/// Tipo puntero a función CRT/cdecl dual (`win64` en x86_64, `C` en x86).
#[cfg(target_arch = "x86_64")]
#[macro_export]
macro_rules! cole_cdecl_ty {
    (unsafe fn ($($args:tt)*) $(-> $ret:ty)?) => { unsafe extern "win64" fn($($args)*) $(-> $ret)? };
    (fn ($($args:tt)*) $(-> $ret:ty)?) => { extern "win64" fn($($args)*) $(-> $ret)? };
}

#[cfg(target_arch = "x86")]
#[macro_export]
macro_rules! cole_cdecl_ty {
    (unsafe fn ($($args:tt)*) $(-> $ret:ty)?) => { unsafe extern "C" fn($($args)*) $(-> $ret)? };
    (fn ($($args:tt)*) $(-> $ret:ty)?) => { extern "C" fn($($args)*) $(-> $ret)? };
}
