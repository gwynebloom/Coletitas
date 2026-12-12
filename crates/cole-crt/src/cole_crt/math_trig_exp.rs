
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_p_wenviron() -> *mut *mut *mut u16 {
    ensure_once(&WENV_STATE, build_wenv);
    WENV_PP.get()
}
}

// `_configure_wide_argv(mode)`: 0 = sin argumentos, 1 = sin expandir, 2 = expandido.
// No se hace globbing (solo aplica si el exe enlaza `wsetargv.obj`); 2 se trata como 1.
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_configure_wide_argv(mode: i32) -> i32 {
    match mode {
        0 => 0,
        1 | 2 => {
            ensure_once(&WARGV_STATE, build_wargv);
            0
        }
        _ => {
            set_errno(EINVAL);
            EINVAL
        }
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_initialize_wide_environment() -> i32 {
    ensure_once(&WENV_STATE, build_wenv);
    0
}
}

// ============================================================================
// Resolucion por nombre
// ============================================================================

#[inline(always)]
fn a(p: *const ()) -> usize {
    p as usize
}

pub unsafe fn lookup(name: &[u8]) -> usize {
    match name {
        b"__p___wargv" => a(cole_crt_p_wargv as *const ()),
        b"__p__wenviron" => a(cole_crt_p_wenviron as *const ()),
        b"_configure_wide_argv" => a(cole_crt_configure_wide_argv as *const ()),
        b"_initialize_wide_environment" => a(cole_crt_initialize_wide_environment as *const ()),

        b"__stdio_common_vfprintf" | b"__stdio_common_vfprintf_s" => {
            a(cole_crt_stdio_common_vfprintf as *const ())
        }
        b"__stdio_common_vfwprintf" | b"__stdio_common_vfwprintf_s" => {
            a(cole_crt_stdio_common_vfwprintf as *const ())
        }
        b"__stdio_common_vsprintf" => a(cole_crt_stdio_common_vsprintf as *const ()),
        b"__stdio_common_vswprintf" => a(cole_crt_stdio_common_vswprintf as *const ()),
        b"__stdio_common_vsprintf_s" => a(cole_crt_stdio_common_vsprintf_s as *const ()),
        b"__stdio_common_vswprintf_s" => a(cole_crt_stdio_common_vswprintf_s as *const ()),
        b"__stdio_common_vsnprintf_s" => a(cole_crt_stdio_common_vsnprintf_s as *const ()),
        b"__stdio_common_vsnwprintf_s" => a(cole_crt_stdio_common_vsnwprintf_s as *const ()),
        b"_vswprintf_c_l" | b"_vsnwprintf_l" => a(cole_crt_vswprintf_c_l as *const ()),
        b"_vsnwprintf" | b"vswprintf" | b"_vswprintf" => a(cole_crt_vsnwprintf as *const ()),
        b"vswprintf_s" => a(cole_crt_vswprintf_s as *const ()),
        b"vsprintf_s" => a(cole_crt_vsprintf_s as *const ()),
        b"sprintf_s" => a(cole_crt_sprintf_s as *const ()),
        b"swprintf_s" => a(cole_crt_swprintf_s as *const ()),
        b"sprintf" => a(cole_crt_sprintf as *const ()),
        b"snprintf" | b"_snprintf" => a(cole_crt_snprintf as *const ()),
        b"_snprintf_s" => a(cole_crt_snprintf_s as *const ()),
        b"_snwprintf" | b"swprintf" | b"_swprintf" => a(cole_crt_snwprintf as *const ()),
        b"_snwprintf_s" => a(cole_crt_snwprintf_s as *const ()),
        b"vsnprintf" | b"_vsnprintf" => a(cole_crt_vsnprintf as *const ()),
        b"_vsnprintf_s" => a(cole_crt_vsnprintf_s as *const ()),
        b"_vsnwprintf_s" => a(cole_crt_vsnwprintf_s as *const ()),
        b"vsprintf" => a(cole_crt_vsprintf as *const ()),
        b"vfprintf" | b"vfprintf_s" => a(cole_crt_vfprintf as *const ()),
        b"_vfprintf_l" => a(cole_crt_vfprintf_l as *const ()),
        b"fprintf" | b"fprintf_s" => a(cole_crt_fprintf as *const ()),
        b"vfwprintf" | b"vfwprintf_s" => a(cole_crt_vfwprintf as *const ()),
        b"fwprintf" | b"fwprintf_s" => a(cole_crt_fwprintf as *const ()),
        b"vprintf" | b"vprintf_s" => a(cole_crt_vprintf as *const ()),
        b"vwprintf" | b"vwprintf_s" => a(cole_crt_vwprintf as *const ()),
        b"wprintf" | b"wprintf_s" => a(cole_crt_wprintf as *const ()),
        b"__stdio_common_vsscanf" => a(cole_crt_stdio_common_vsscanf as *const ()),
        b"__stdio_common_vfscanf" => a(cole_crt_stdio_common_vfscanf as *const ()),
        b"__stdio_common_vswscanf" => a(cole_crt_stdio_common_vswscanf as *const ()),
        b"vsscanf" | b"vsscanf_s" => a(cole_crt_vsscanf as *const ()),
        b"sscanf" | b"sscanf_s" => a(cole_crt_sscanf as *const ()),
        b"vfscanf" | b"vfscanf_s" => a(cole_crt_vfscanf as *const ()),
        b"fscanf" | b"fscanf_s" => a(cole_crt_fscanf as *const ()),
        b"vswscanf" | b"vswscanf_s" => a(cole_crt_vswscanf as *const ()),
        b"swscanf" | b"swscanf_s" => a(cole_crt_swscanf as *const ()),

        // --- Math / Float / fenv (ABI win64 -> libm sysv64) ---
        b"frexp" | b"_frexp" => a(cole_crt_frexp as *const ()),
        b"frexpf" | b"_frexpf" => a(cole_crt_frexpf as *const ()),
        b"ldexp" | b"_ldexp" => a(cole_crt_ldexp as *const ()),
        b"ldexpf" | b"_ldexpf" => a(cole_crt_ldexpf as *const ()),
        b"modf" | b"_modf" => a(cole_crt_modf as *const ()),
        b"modff" | b"_modff" => a(cole_crt_modff as *const ()),
        b"scalbn" | b"_scalbn" | b"_scalb" | b"scalb" => a(cole_crt_scalbn as *const ()),
        b"scalbnf" | b"_scalbnf" | b"_scalbf" | b"scalbf" => a(cole_crt_scalbnf as *const ()),
        b"scalbln" | b"_scalbln" => a(cole_crt_scalbln as *const ()),
        b"scalblnf" | b"_scalblnf" => a(cole_crt_scalblnf as *const ()),
        b"remquo" | b"_remquo" => a(cole_crt_remquo as *const ()),
        b"remquof" | b"_remquof" => a(cole_crt_remquof as *const ()),
        b"sincos" | b"_sincos" => a(cole_crt_sincos as *const ()),
        b"sincosf" | b"_sincosf" => a(cole_crt_sincosf as *const ()),
        b"jn" | b"_jn" => a(cole_crt_jn as *const ()),
        b"jnf" | b"_jnf" => a(cole_crt_jnf as *const ()),
        b"yn" | b"_yn" => a(cole_crt_yn as *const ()),
        b"ynf" | b"_ynf" => a(cole_crt_ynf as *const ()),
        b"j0" | b"_j0" => a(cole_crt_j0 as *const ()),
        b"j0f" | b"_j0f" => a(cole_crt_j0f as *const ()),
        b"j1" | b"_j1" => a(cole_crt_j1 as *const ()),
        b"j1f" | b"_j1f" => a(cole_crt_j1f as *const ()),
        b"y0" | b"_y0" => a(cole_crt_y0 as *const ()),
        b"y0f" | b"_y0f" => a(cole_crt_y0f as *const ()),
        b"y1" | b"_y1" => a(cole_crt_y1 as *const ()),
        b"y1f" | b"_y1f" => a(cole_crt_y1f as *const ()),
        b"lgamma_r" => a(cole_crt_lgamma_r as *const ()),
        b"lgammaf_r" => a(cole_crt_lgammaf_r as *const ()),

        b"sin" => a(cole_crt_sin as *const ()),
        b"cos" => a(cole_crt_cos as *const ()),
        b"tan" => a(cole_crt_tan as *const ()),
        b"asin" => a(cole_crt_asin as *const ()),
        b"acos" => a(cole_crt_acos as *const ()),
        b"atan" => a(cole_crt_atan as *const ()),
        b"atan2" => a(cole_crt_atan2 as *const ()),
        b"sinh" => a(cole_crt_sinh as *const ()),
        b"cosh" => a(cole_crt_cosh as *const ()),
        b"tanh" => a(cole_crt_tanh as *const ()),
        b"asinh" => a(cole_crt_asinh as *const ()),
        b"acosh" => a(cole_crt_acosh as *const ()),
        b"atanh" => a(cole_crt_atanh as *const ()),
        b"exp" => a(cole_crt_exp as *const ()),
        b"exp2" => a(cole_crt_exp2 as *const ()),
        b"expm1" => a(cole_crt_expm1 as *const ()),
        b"log" => a(cole_crt_log as *const ()),
        b"log10" => a(cole_crt_log10 as *const ()),
        b"log2" => a(cole_crt_log2 as *const ()),
        b"log1p" => a(cole_crt_log1p as *const ()),
        b"logb" | b"_logb" => a(cole_crt_logb as *const ()),
        b"pow" => a(cole_crt_pow as *const ()),
        b"sqrt" => a(cole_crt_sqrt as *const ()),
        b"cbrt" => a(cole_crt_cbrt as *const ()),
        b"hypot" | b"_hypot" => a(cole_crt_hypot as *const ()),
        b"erf" => a(cole_crt_erf as *const ()),
        b"erfc" => a(cole_crt_erfc as *const ()),
        b"tgamma" => a(cole_crt_tgamma as *const ()),
        b"lgamma" => a(cole_crt_lgamma as *const ()),
        b"ceil" => a(cole_crt_ceil as *const ()),
        b"floor" => a(cole_crt_floor as *const ()),
        b"trunc" => a(cole_crt_trunc as *const ()),
        b"round" => a(cole_crt_round as *const ()),
        b"rint" => a(cole_crt_rint as *const ()),
        b"nearbyint" => a(cole_crt_nearbyint as *const ()),
        b"fabs" => a(cole_crt_fabs as *const ()),
        b"fmod" => a(cole_crt_fmod as *const ()),
        b"remainder" => a(cole_crt_remainder as *const ()),
        b"copysign" | b"_copysign" => a(cole_crt_copysign as *const ()),
        b"nextafter" | b"_nextafter" => a(cole_crt_nextafter as *const ()),
        b"nexttoward" => a(cole_crt_nexttoward as *const ()),
        b"fdim" => a(cole_crt_fdim as *const ()),
        b"fmax" => a(cole_crt_fmax as *const ()),
        b"fmin" => a(cole_crt_fmin as *const ()),
        b"fma" => a(cole_crt_fma as *const ()),

        b"sinf" => a(cole_crt_sinf as *const ()),
        b"cosf" => a(cole_crt_cosf as *const ()),
        b"tanf" => a(cole_crt_tanf as *const ()),
        b"asinf" => a(cole_crt_asinf as *const ()),
        b"acosf" => a(cole_crt_acosf as *const ()),
        b"atanf" => a(cole_crt_atanf as *const ()),
        b"atan2f" => a(cole_crt_atan2f as *const ()),
        b"sinhf" => a(cole_crt_sinhf as *const ()),
        b"coshf" => a(cole_crt_coshf as *const ()),
        b"tanhf" => a(cole_crt_tanhf as *const ()),
        b"asinhf" => a(cole_crt_asinhf as *const ()),
        b"acoshf" => a(cole_crt_acoshf as *const ()),
        b"atanhf" => a(cole_crt_atanhf as *const ()),
        b"expf" => a(cole_crt_expf as *const ()),
        b"exp2f" => a(cole_crt_exp2f as *const ()),
        b"expm1f" => a(cole_crt_expm1f as *const ()),
        b"logf" => a(cole_crt_logf as *const ()),
        b"log10f" => a(cole_crt_log10f as *const ()),
        b"log2f" => a(cole_crt_log2f as *const ()),
        b"log1pf" => a(cole_crt_log1pf as *const ()),
        b"logbf" | b"_logbf" => a(cole_crt_logbf as *const ()),
        b"powf" => a(cole_crt_powf as *const ()),
        b"sqrtf" => a(cole_crt_sqrtf as *const ()),
        b"cbrtf" => a(cole_crt_cbrtf as *const ()),
        b"hypotf" | b"_hypotf" => a(cole_crt_hypotf as *const ()),
        b"erff" => a(cole_crt_erff as *const ()),
        b"erfcf" => a(cole_crt_erfcf as *const ()),
        b"tgammaf" => a(cole_crt_tgammaf as *const ()),
        b"lgammaf" => a(cole_crt_lgammaf as *const ()),
        b"ceilf" => a(cole_crt_ceilf as *const ()),
        b"floorf" => a(cole_crt_floorf as *const ()),
        b"truncf" => a(cole_crt_truncf as *const ()),
        b"roundf" => a(cole_crt_roundf as *const ()),
        b"rintf" => a(cole_crt_rintf as *const ()),
        b"nearbyintf" => a(cole_crt_nearbyintf as *const ()),
        b"fabsf" => a(cole_crt_fabsf as *const ()),
        b"fmodf" => a(cole_crt_fmodf as *const ()),
        b"remainderf" => a(cole_crt_remainderf as *const ()),
        b"copysignf" | b"_copysignf" => a(cole_crt_copysignf as *const ()),
        b"nextafterf" | b"_nextafterf" => a(cole_crt_nextafterf as *const ()),
        b"nexttowardf" => a(cole_crt_nexttowardf as *const ()),
        b"fdimf" => a(cole_crt_fdimf as *const ()),
        b"fmaxf" => a(cole_crt_fmaxf as *const ()),
        b"fminf" => a(cole_crt_fminf as *const ()),
        b"fmaf" => a(cole_crt_fmaf as *const ()),

        b"ilogb" | b"_ilogb" => a(cole_crt_ilogb as *const ()),
        b"ilogbf" | b"_ilogbf" => a(cole_crt_ilogbf as *const ()),
        b"lrint" => a(cole_crt_lrint as *const ()),
        b"lrintf" => a(cole_crt_lrintf as *const ()),
        b"llrint" => a(cole_crt_llrint as *const ()),
        b"llrintf" => a(cole_crt_llrintf as *const ()),
        b"lround" => a(cole_crt_lround as *const ()),
        b"lroundf" => a(cole_crt_lroundf as *const ()),
        b"llround" => a(cole_crt_llround as *const ()),
        b"llroundf" => a(cole_crt_llroundf as *const ()),
        b"nan" => a(cole_crt_nan as *const ()),
        b"nanf" => a(cole_crt_nanf as *const ()),

        b"_dclass" | b"_ldclass" => a(cole_crt_dclass as *const ()),
        b"_fdclass" => a(cole_crt_fdclass as *const ()),
        b"_dtest" | b"_ldtest" => a(cole_crt_dtest as *const ()),
        b"_fdtest" => a(cole_crt_fdtest as *const ()),
        b"_dsign" | b"_ldsign" => a(cole_crt_dsign as *const ()),
        b"_fdsign" => a(cole_crt_fdsign as *const ()),
        b"_dpcomp" | b"_ldpcomp" => a(cole_crt_dpcomp as *const ()),
        b"_fdpcomp" => a(cole_crt_fdpcomp as *const ()),
        b"_chgsign" => a(cole_crt_chgsign as *const ()),
        b"_chgsignf" => a(cole_crt_chgsignf as *const ()),
        b"_cabs" => a(cole_crt_cabs as *const ()),

        b"ecvt" | b"_ecvt" => a(cole_crt_ecvt as *const ()),
        b"fcvt" | b"_fcvt" => a(cole_crt_fcvt as *const ()),
        b"gcvt" | b"_gcvt" => a(cole_crt_gcvt as *const ()),
        b"_ecvt_s" => a(cole_crt_ecvt_s as *const ()),
        b"_fcvt_s" => a(cole_crt_fcvt_s as *const ()),
        b"_gcvt_s" => a(cole_crt_gcvt_s as *const ()),

        b"fegetround" => a(cole_crt_fegetround as *const ()),
        b"fesetround" => a(cole_crt_fesetround as *const ()),
        b"feclearexcept" => a(cole_crt_feclearexcept as *const ()),
        b"fetestexcept" => a(cole_crt_fetestexcept as *const ()),
        b"feraiseexcept" => a(cole_crt_feraiseexcept as *const ()),
        b"fegetenv" => a(cole_crt_fegetenv as *const ()),
        b"fesetenv" => a(cole_crt_fesetenv as *const ()),
        b"feholdexcept" => a(cole_crt_feholdexcept as *const ()),
        b"feupdateenv" => a(cole_crt_feupdateenv as *const ()),
        b"fegetexceptflag" => a(cole_crt_fegetexceptflag as *const ()),
        b"fesetexceptflag" => a(cole_crt_fesetexceptflag as *const ()),
        b"_fpreset" => a(cole_crt_fpreset as *const ()),
        b"_clear87" | b"_status87" => a(cole_crt_status87 as *const ()),
        b"_control87" => a(cole_crt_control87 as *const ()),
        b"__control87_2" => a(cole_crt_control87_2 as *const ()),
        _ => 0,
    }
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vswprintf_c_l(
    buffer: *mut u16,
    count: usize,
    format: *const u16,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    sprintf_core::<u16>(OPT_LEGACY_WIDE_SPECIFIERS, buffer, count, format, arglist, true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsnwprintf(
    buffer: *mut u16,
    count: usize,
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    sprintf_core::<u16>(OPT_LEGACY_WIDE_SPECIFIERS, buffer, count, format, arglist, true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vswprintf_s(
    buffer: *mut u16,
    size_of_buffer: usize,
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    sprintf_s_core::<u16>(buffer, size_of_buffer, format, arglist, true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsprintf_s(
    buffer: *mut u8,
    size_of_buffer: usize,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    sprintf_s_core::<u8>(buffer, size_of_buffer, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsnprintf(
    buffer: *mut u8,
    count: usize,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    sprintf_core::<u8>(0, buffer, count, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsnprintf_s(
    buffer: *mut u8,
    size_of_buffer: usize,
    max_count: usize,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    snprintf_s_core::<u8>(buffer, size_of_buffer, max_count, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsnwprintf_s(
    buffer: *mut u16,
    size_of_buffer: usize,
    max_count: usize,
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    snprintf_s_core::<u16>(buffer, size_of_buffer, max_count, format, arglist, true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_sprintf_s(
    buffer: *mut u8,
    size_of_buffer: usize,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    sprintf_s_core::<u8>(buffer, size_of_buffer, format, args.as_ptr(), false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_swprintf_s(
    buffer: *mut u16,
    size_of_buffer: usize,
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    sprintf_s_core::<u16>(buffer, size_of_buffer, format, args.as_ptr(), true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_sprintf(
    buffer: *mut u8,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    sprintf_core::<u8>(0, buffer, usize::MAX / 2, format, args.as_ptr(), false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_snprintf(
    buffer: *mut u8,
    count: usize,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    sprintf_core::<u8>(0, buffer, count, format, args.as_ptr(), false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_snprintf_s(
    buffer: *mut u8,
    size_of_buffer: usize,
    max_count: usize,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    snprintf_s_core::<u8>(buffer, size_of_buffer, max_count, format, args.as_ptr(), false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_snwprintf(
    buffer: *mut u16,
    count: usize,
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    sprintf_core::<u16>(OPT_LEGACY_WIDE_SPECIFIERS, buffer, count, format, args.as_ptr(), true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_snwprintf_s(
    buffer: *mut u16,
    size_of_buffer: usize,
    max_count: usize,
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    snprintf_s_core::<u16>(buffer, size_of_buffer, max_count, format, args.as_ptr(), true)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsprintf(
    buffer: *mut u8,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    sprintf_core::<u8>(0, buffer, usize::MAX / 2, format, arglist, false)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vfprintf(
    stream: *mut c_void,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    cole_crt_stdio_common_vfprintf(0, stream, format, core::ptr::null_mut(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vfprintf_l(
    stream: *mut c_void,
    format: *const u8,
    locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    cole_crt_stdio_common_vfprintf(0, stream, format, locale, arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fprintf(
    stream: *mut c_void,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_stdio_common_vfprintf(0, stream, format, core::ptr::null_mut(), args.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vfwprintf(
    stream: *mut c_void,
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    cole_crt_stdio_common_vfwprintf(OPT_LEGACY_WIDE_SPECIFIERS, stream, format, core::ptr::null_mut(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fwprintf(
    stream: *mut c_void,
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_stdio_common_vfwprintf(OPT_LEGACY_WIDE_SPECIFIERS, stream, format, core::ptr::null_mut(), args.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vprintf(
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    cole_crt_stdio_common_vfprintf(0, stdout, format, core::ptr::null_mut(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vwprintf(
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    cole_crt_stdio_common_vfwprintf(OPT_LEGACY_WIDE_SPECIFIERS, stdout, format, core::ptr::null_mut(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_wprintf(
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_stdio_common_vfwprintf(OPT_LEGACY_WIDE_SPECIFIERS, stdout, format, core::ptr::null_mut(), args.as_ptr())
}
}

unsafe fn normalize_scanf_fmt(fmt: *const u8, out: &mut [u8; 512]) {
    if fmt.is_null() {
        out[0] = 0;
        return;
    }
    let mut i = 0usize;
    let mut o = 0usize;
    while *fmt.add(i) != 0 && o + 4 < out.len() {
        if *fmt.add(i) == b'%'
            && *fmt.add(i + 1) == b'I'
            && *fmt.add(i + 2) == b'6'
            && *fmt.add(i + 3) == b'4'
        {
            out[o] = b'%';
            out[o + 1] = b'l';
            out[o + 2] = b'l';
            o += 3;
            i += 4;
            continue;
        }
        out[o] = *fmt.add(i);
        o += 1;
        i += 1;
    }
    out[o] = 0;
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vsscanf(
    buffer: *const u8,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    if buffer.is_null() || format.is_null() || arglist.is_null() {
        return -1;
    }
    let mut fbuf = [0u8; 512];
    normalize_scanf_fmt(format, &mut fbuf);
cole_vsscanf_args(buffer, fbuf.as_ptr(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_sscanf(
    buffer: *const u8,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_vsscanf(buffer, format, args.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vfscanf(
    stream: *mut c_void,
    format: *const u8,
    arglist: *const u64,
) -> i32 {
    if stream.is_null() || format.is_null() || arglist.is_null() {
        return -1;
    }
    let mut fbuf = [0u8; 512];
    normalize_scanf_fmt(format, &mut fbuf);
    let target = resolve_stream(stream);
cole_vfscanf_args(target, fbuf.as_ptr(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fscanf(
    stream: *mut c_void,
    format: *const u8,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_vfscanf(stream, format, args.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_vswscanf(
    buffer: *const u16,
    format: *const u16,
    arglist: *const u64,
) -> i32 {
    if buffer.is_null() || format.is_null() || arglist.is_null() {
        return -1;
    }
    let mut b_u8 = [0u8; 1024];
    let mut f_u8 = [0u8; 512];
    let mut i = 0usize;
    while i + 1 < b_u8.len() && *buffer.add(i) != 0 {
        b_u8[i] = (*buffer.add(i) & 0xFF) as u8;
        i += 1;
    }
    b_u8[i] = 0;
    let mut j = 0usize;
    while j + 1 < f_u8.len() && *format.add(j) != 0 {
        f_u8[j] = (*format.add(j) & 0xFF) as u8;
        j += 1;
    }
    f_u8[j] = 0;
    cole_crt_vsscanf(b_u8.as_ptr(), f_u8.as_ptr(), arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_swscanf(
    buffer: *const u16,
    format: *const u16,
    a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64,
) -> i32 {
    let args = [a0, a1, a2, a3, a4, a5, a6, a7];
    cole_crt_vswscanf(buffer, format, args.as_ptr())
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vsscanf(
    _options: u64,
    buffer: *const u8,
    _buffer_count: usize,
    format: *const u8,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    cole_crt_vsscanf(buffer, format, arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vfscanf(
    _options: u64,
    stream: *mut c_void,
    format: *const u8,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    cole_crt_vfscanf(stream, format, arglist)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_stdio_common_vswscanf(
    _options: u64,
    buffer: *const u16,
    _buffer_count: usize,
    format: *const u16,
    _locale: *mut c_void,
    arglist: *const u64,
) -> i32 {
    cole_crt_vswscanf(buffer, format, arglist)
}
}

// ============================================================================
// Puente UCRT / MSVCRT / C99 Math & Floating-Point ( ->  )
