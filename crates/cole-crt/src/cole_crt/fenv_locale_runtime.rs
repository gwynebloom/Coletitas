// ============================================================================

unsafe extern "C" {
    fn libm_frexp(x: f64, exp: *mut i32) -> f64;
    fn libm_frexpf(x: f32, exp: *mut i32) -> f32;
    fn libm_ldexp(x: f64, exp: i32) -> f64;
    fn libm_ldexpf(x: f32, exp: i32) -> f32;
    fn libm_modf(x: f64, iptr: *mut f64) -> f64;
    fn libm_modff(x: f32, iptr: *mut f32) -> f32;
    fn libm_scalbn(x: f64, n: i32) -> f64;
    fn libm_scalbnf(x: f32, n: i32) -> f32;
    fn libm_scalbln(x: f64, n: i64) -> f64;
    fn libm_scalblnf(x: f32, n: i64) -> f32;
    fn libm_remquo(x: f64, y: f64, quo: *mut i32) -> f64;
    fn libm_remquof(x: f32, y: f32, quo: *mut i32) -> f32;
    fn libm_sincos(x: f64, sinp: *mut f64, cosp: *mut f64);
    fn libm_sincosf(x: f32, sinp: *mut f32, cosp: *mut f32);
    fn libm_jn(n: i32, x: f64) -> f64;
    fn libm_jnf(n: i32, x: f32) -> f32;
    fn libm_yn(n: i32, x: f64) -> f64;
    fn libm_ynf(n: i32, x: f32) -> f32;
    fn libm_j0(x: f64) -> f64;
    fn libm_j0f(x: f32) -> f32;
    fn libm_j1(x: f64) -> f64;
    fn libm_j1f(x: f32) -> f32;
    fn libm_y0(x: f64) -> f64;
    fn libm_y0f(x: f32) -> f32;
    fn libm_y1(x: f64) -> f64;
    fn libm_y1f(x: f32) -> f32;
    fn libm_lgamma_r(x: f64, signgamp: *mut i32) -> f64;
    fn libm_lgammaf_r(x: f32, signgamp: *mut i32) -> f32;

    fn libm_sin(x: f64) -> f64;
    fn libm_cos(x: f64) -> f64;
    fn libm_tan(x: f64) -> f64;
    fn libm_asin(x: f64) -> f64;
    fn libm_acos(x: f64) -> f64;
    fn libm_atan(x: f64) -> f64;
    fn libm_atan2(y: f64, x: f64) -> f64;
    fn libm_sinh(x: f64) -> f64;
    fn libm_cosh(x: f64) -> f64;
    fn libm_tanh(x: f64) -> f64;
    fn libm_asinh(x: f64) -> f64;
    fn libm_acosh(x: f64) -> f64;
    fn libm_atanh(x: f64) -> f64;
    fn libm_exp(x: f64) -> f64;
    fn libm_exp2(x: f64) -> f64;
    fn libm_expm1(x: f64) -> f64;
    fn libm_log(x: f64) -> f64;
    fn libm_log10(x: f64) -> f64;
    fn libm_log2(x: f64) -> f64;
    fn libm_log1p(x: f64) -> f64;
    fn libm_logb(x: f64) -> f64;
    fn libm_pow(x: f64, y: f64) -> f64;
    fn libm_sqrt(x: f64) -> f64;
    fn libm_cbrt(x: f64) -> f64;
    fn libm_hypot(x: f64, y: f64) -> f64;
    fn libm_erf(x: f64) -> f64;
    fn libm_erfc(x: f64) -> f64;
    fn libm_tgamma(x: f64) -> f64;
    fn libm_lgamma(x: f64) -> f64;
    fn libm_ceil(x: f64) -> f64;
    fn libm_floor(x: f64) -> f64;
    fn libm_trunc(x: f64) -> f64;
    fn libm_round(x: f64) -> f64;
    fn libm_rint(x: f64) -> f64;
    fn libm_nearbyint(x: f64) -> f64;
    fn libm_fabs(x: f64) -> f64;
    fn libm_fmod(x: f64, y: f64) -> f64;
    fn libm_remainder(x: f64, y: f64) -> f64;
    fn libm_copysign(x: f64, y: f64) -> f64;
    fn libm_nextafter(x: f64, y: f64) -> f64;
    fn libm_nexttoward(x: f64, y: f64) -> f64;
    fn libm_fdim(x: f64, y: f64) -> f64;
    fn libm_fmax(x: f64, y: f64) -> f64;
    fn libm_fmin(x: f64, y: f64) -> f64;
    fn libm_fma(x: f64, y: f64, z: f64) -> f64;

    fn libm_sinf(x: f32) -> f32;
    fn libm_cosf(x: f32) -> f32;
    fn libm_tanf(x: f32) -> f32;
    fn libm_asinf(x: f32) -> f32;
    fn libm_acosf(x: f32) -> f32;
    fn libm_atanf(x: f32) -> f32;
    fn libm_atan2f(y: f32, x: f32) -> f32;
    fn libm_sinhf(x: f32) -> f32;
    fn libm_coshf(x: f32) -> f32;
    fn libm_tanhf(x: f32) -> f32;
    fn libm_asinhf(x: f32) -> f32;
    fn libm_acoshf(x: f32) -> f32;
    fn libm_atanhf(x: f32) -> f32;
    fn libm_expf(x: f32) -> f32;
    fn libm_exp2f(x: f32) -> f32;
    fn libm_expm1f(x: f32) -> f32;
    fn libm_logf(x: f32) -> f32;
    fn libm_log10f(x: f32) -> f32;
    fn libm_log2f(x: f32) -> f32;
    fn libm_log1pf(x: f32) -> f32;
    fn libm_logbf(x: f32) -> f32;
    fn libm_powf(x: f32, y: f32) -> f32;
    fn libm_sqrtf(x: f32) -> f32;
    fn libm_cbrtf(x: f32) -> f32;
    fn libm_hypotf(x: f32, y: f32) -> f32;
    fn libm_erff(x: f32) -> f32;
    fn libm_erfcf(x: f32) -> f32;
    fn libm_tgammaf(x: f32) -> f32;
    fn libm_lgammaf(x: f32) -> f32;
    fn libm_ceilf(x: f32) -> f32;
    fn libm_floorf(x: f32) -> f32;
    fn libm_truncf(x: f32) -> f32;
    fn libm_roundf(x: f32) -> f32;
    fn libm_rintf(x: f32) -> f32;
    fn libm_nearbyintf(x: f32) -> f32;
    fn libm_fabsf(x: f32) -> f32;
    fn libm_fmodf(x: f32, y: f32) -> f32;
    fn libm_remainderf(x: f32, y: f32) -> f32;
    fn libm_copysignf(x: f32, y: f32) -> f32;
    fn libm_nextafterf(x: f32, y: f32) -> f32;
    fn libm_nexttowardf(x: f32, y: f64) -> f32;
    fn libm_fdimf(x: f32, y: f32) -> f32;
    fn libm_fmaxf(x: f32, y: f32) -> f32;
    fn libm_fminf(x: f32, y: f32) -> f32;
    fn libm_fmaf(x: f32, y: f32, z: f32) -> f32;

    fn libm_ilogb(x: f64) -> i32;
    fn libm_ilogbf(x: f32) -> i32;
    fn libm_lrint(x: f64) -> i64;
    fn libm_lrintf(x: f32) -> i64;
    fn libm_llrint(x: f64) -> i64;
    fn libm_llrintf(x: f32) -> i64;
    fn libm_lround(x: f64) -> i64;
    fn libm_lroundf(x: f32) -> i64;
    fn libm_llround(x: f64) -> i64;
    fn libm_llroundf(x: f32) -> i64;
    fn libm_nan(tagp: *const u8) -> f64;
    fn libm_nanf(tagp: *const u8) -> f32;

    fn libc_ecvt(val: f64, ndigit: i32, decpt: *mut i32, sign: *mut i32) -> *mut u8;
    fn libc_fcvt(val: f64, ndigit: i32, decpt: *mut i32, sign: *mut i32) -> *mut u8;
    fn libc_gcvt(val: f64, ndigit: i32, buf: *mut u8) -> *mut u8;
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_frexp(x: f64, exp: *mut i32) -> f64 {
    libm_frexp(x, exp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_frexpf(x: f32, exp: *mut i32) -> f32 {
    libm_frexpf(x, exp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_ldexp(x: f64, exp: i32) -> f64 {
    libm_ldexp(x, exp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_ldexpf(x: f32, exp: i32) -> f32 {
    libm_ldexpf(x, exp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_modf(x: f64, iptr: *mut f64) -> f64 {
    libm_modf(x, iptr)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_modff(x: f32, iptr: *mut f32) -> f32 {
    libm_modff(x, iptr)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_scalbn(x: f64, n: i32) -> f64 {
    libm_scalbn(x, n)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_scalbnf(x: f32, n: i32) -> f32 {
    libm_scalbnf(x, n)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_scalbln(x: f64, n: i32) -> f64 {
    libm_scalbln(x, n as i64)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_scalblnf(x: f32, n: i32) -> f32 {
    libm_scalblnf(x, n as i64)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_remquo(x: f64, y: f64, quo: *mut i32) -> f64 {
    libm_remquo(x, y, quo)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_remquof(x: f32, y: f32, quo: *mut i32) -> f32 {
    libm_remquof(x, y, quo)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_sincos(x: f64, sinp: *mut f64, cosp: *mut f64) {
    libm_sincos(x, sinp, cosp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_sincosf(x: f32, sinp: *mut f32, cosp: *mut f32) {
    libm_sincosf(x, sinp, cosp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_jn(n: i32, x: f64) -> f64 {
    libm_jn(n, x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_jnf(n: i32, x: f32) -> f32 {
    libm_jnf(n, x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_yn(n: i32, x: f64) -> f64 {
    libm_yn(n, x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_ynf(n: i32, x: f32) -> f32 {
    libm_ynf(n, x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_j0(x: f64) -> f64 {
    libm_j0(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_j0f(x: f32) -> f32 {
    libm_j0f(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_j1(x: f64) -> f64 {
    libm_j1(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_j1f(x: f32) -> f32 {
    libm_j1f(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_y0(x: f64) -> f64 {
    libm_y0(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_y0f(x: f32) -> f32 {
    libm_y0f(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_y1(x: f64) -> f64 {
    libm_y1(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_y1f(x: f32) -> f32 {
    libm_y1f(x)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_lgamma_r(x: f64, signgamp: *mut i32) -> f64 {
    libm_lgamma_r(x, signgamp)
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_lgammaf_r(x: f32, signgamp: *mut i32) -> f32 {
    libm_lgammaf_r(x, signgamp)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sin(x: f64) -> f64 { libm_sin(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_cos(x: f64) -> f64 { libm_cos(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tan(x: f64) -> f64 { libm_tan(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_asin(x: f64) -> f64 { libm_asin(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_acos(x: f64) -> f64 { libm_acos(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atan(x: f64) -> f64 { libm_atan(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atan2(y: f64, x: f64) -> f64 { libm_atan2(y, x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sinh(x: f64) -> f64 { libm_sinh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_cosh(x: f64) -> f64 { libm_cosh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tanh(x: f64) -> f64 { libm_tanh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_asinh(x: f64) -> f64 { libm_asinh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_acosh(x: f64) -> f64 { libm_acosh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atanh(x: f64) -> f64 { libm_atanh(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_exp(x: f64) -> f64 { libm_exp(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_exp2(x: f64) -> f64 { libm_exp2(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_expm1(x: f64) -> f64 { libm_expm1(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log(x: f64) -> f64 { libm_log(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log10(x: f64) -> f64 { libm_log10(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log2(x: f64) -> f64 { libm_log2(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log1p(x: f64) -> f64 { libm_log1p(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_logb(x: f64) -> f64 { libm_logb(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_pow(x: f64, y: f64) -> f64 { libm_pow(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sqrt(x: f64) -> f64 { libm_sqrt(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_cbrt(x: f64) -> f64 { libm_cbrt(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_hypot(x: f64, y: f64) -> f64 { libm_hypot(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_erf(x: f64) -> f64 { libm_erf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_erfc(x: f64) -> f64 { libm_erfc(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tgamma(x: f64) -> f64 { libm_tgamma(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lgamma(x: f64) -> f64 { libm_lgamma(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_ceil(x: f64) -> f64 { libm_ceil(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_floor(x: f64) -> f64 { libm_floor(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_trunc(x: f64) -> f64 { libm_trunc(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_round(x: f64) -> f64 { libm_round(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_rint(x: f64) -> f64 { libm_rint(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nearbyint(x: f64) -> f64 { libm_nearbyint(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fabs(x: f64) -> f64 { libm_fabs(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmod(x: f64, y: f64) -> f64 { libm_fmod(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_remainder(x: f64, y: f64) -> f64 { libm_remainder(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_copysign(x: f64, y: f64) -> f64 { libm_copysign(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nextafter(x: f64, y: f64) -> f64 { libm_nextafter(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nexttoward(x: f64, y: f64) -> f64 { libm_nexttoward(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fdim(x: f64, y: f64) -> f64 { libm_fdim(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmax(x: f64, y: f64) -> f64 { libm_fmax(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmin(x: f64, y: f64) -> f64 { libm_fmin(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fma(x: f64, y: f64, z: f64) -> f64 { libm_fma(x, y, z) }
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sinf(x: f32) -> f32 { libm_sinf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_cosf(x: f32) -> f32 { libm_cosf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tanf(x: f32) -> f32 { libm_tanf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_asinf(x: f32) -> f32 { libm_asinf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_acosf(x: f32) -> f32 { libm_acosf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atanf(x: f32) -> f32 { libm_atanf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atan2f(y: f32, x: f32) -> f32 { libm_atan2f(y, x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sinhf(x: f32) -> f32 { libm_sinhf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_coshf(x: f32) -> f32 { libm_coshf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tanhf(x: f32) -> f32 { libm_tanhf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_asinhf(x: f32) -> f32 { libm_asinhf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_acoshf(x: f32) -> f32 { libm_acoshf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_atanhf(x: f32) -> f32 { libm_atanhf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_expf(x: f32) -> f32 { libm_expf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_exp2f(x: f32) -> f32 { libm_exp2f(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_expm1f(x: f32) -> f32 { libm_expm1f(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_logf(x: f32) -> f32 { libm_logf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log10f(x: f32) -> f32 { libm_log10f(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log2f(x: f32) -> f32 { libm_log2f(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_log1pf(x: f32) -> f32 { libm_log1pf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_logbf(x: f32) -> f32 { libm_logbf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_powf(x: f32, y: f32) -> f32 { libm_powf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_sqrtf(x: f32) -> f32 { libm_sqrtf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_cbrtf(x: f32) -> f32 { libm_cbrtf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_hypotf(x: f32, y: f32) -> f32 { libm_hypotf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_erff(x: f32) -> f32 { libm_erff(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_erfcf(x: f32) -> f32 { libm_erfcf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_tgammaf(x: f32) -> f32 { libm_tgammaf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lgammaf(x: f32) -> f32 { libm_lgammaf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_ceilf(x: f32) -> f32 { libm_ceilf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_floorf(x: f32) -> f32 { libm_floorf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_truncf(x: f32) -> f32 { libm_truncf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_roundf(x: f32) -> f32 { libm_roundf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_rintf(x: f32) -> f32 { libm_rintf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nearbyintf(x: f32) -> f32 { libm_nearbyintf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fabsf(x: f32) -> f32 { libm_fabsf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmodf(x: f32, y: f32) -> f32 { libm_fmodf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_remainderf(x: f32, y: f32) -> f32 { libm_remainderf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_copysignf(x: f32, y: f32) -> f32 { libm_copysignf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nextafterf(x: f32, y: f32) -> f32 { libm_nextafterf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nexttowardf(x: f32, y: f64) -> f32 { libm_nexttowardf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fdimf(x: f32, y: f32) -> f32 { libm_fdimf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmaxf(x: f32, y: f32) -> f32 { libm_fmaxf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fminf(x: f32, y: f32) -> f32 { libm_fminf(x, y) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_fmaf(x: f32, y: f32, z: f32) -> f32 { libm_fmaf(x, y, z) }
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_ilogb(x: f64) -> i32 { libm_ilogb(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_ilogbf(x: f32) -> i32 { libm_ilogbf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lrint(x: f64) -> i32 { libm_lrint(x) as i32 }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lrintf(x: f32) -> i32 { libm_lrintf(x) as i32 }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_llrint(x: f64) -> i64 { libm_llrint(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_llrintf(x: f32) -> i64 { libm_llrintf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lround(x: f64) -> i32 { libm_lround(x) as i32 }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_lroundf(x: f32) -> i32 { libm_lroundf(x) as i32 }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_llround(x: f64) -> i64 { libm_llround(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_llroundf(x: f32) -> i64 { libm_llroundf(x) }
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nan(tagp: *const u8) -> f64 {
    if tagp.is_null() { libm_nan(b"\0".as_ptr()) } else { libm_nan(tagp) }
}
}
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)] pub unsafe fn cole_crt_nanf(tagp: *const u8) -> f32 {
    if tagp.is_null() { libm_nanf(b"\0".as_ptr()) } else { libm_nanf(tagp) }
}
}

// Clasificación e inspección flotante UCRT
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_dclass(x: f64) -> i16 {
    if x.is_nan() {
        2 // FP_NAN
    } else if x.is_infinite() {
        1 // FP_INFINITE
    } else if x == 0.0 {
        0 // FP_ZERO
    } else if x.is_subnormal() {
        -2 // FP_SUBNORMAL
    } else {
        -1 // FP_NORMAL
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fdclass(x: f32) -> i16 {
    if x.is_nan() {
        2
    } else if x.is_infinite() {
        1
    } else if x == 0.0 {
        0
    } else if x.is_subnormal() {
        -2
    } else {
        -1
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_dtest(px: *const f64) -> i16 {
    if px.is_null() { 0 } else { cole_crt_dclass(*px) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fdtest(px: *const f32) -> i16 {
    if px.is_null() { 0 } else { cole_crt_fdclass(*px) }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_dsign(x: f64) -> i32 {
    if x.is_sign_negative() { 0x8000 } else { 0 }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fdsign(x: f32) -> i32 {
    if x.is_sign_negative() { 0x8000 } else { 0 }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_dpcomp(x: f64, y: f64) -> i32 {
    if x.is_nan() || y.is_nan() {
        0
    } else if x < y {
        1
    } else if x == y {
        2
    } else {
        4
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fdpcomp(x: f32, y: f32) -> i32 {
    if x.is_nan() || y.is_nan() {
        0
    } else if x < y {
        1
    } else if x == y {
        2
    } else {
        4
    }
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_chgsign(x: f64) -> f64 {
    f64::from_bits(x.to_bits() ^ 0x8000_0000_0000_0000)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_chgsignf(x: f32) -> f32 {
    f32::from_bits(x.to_bits() ^ 0x8000_0000)
}
}

#[repr(C)]
pub struct WinComplex {
    pub x: f64,
    pub y: f64,
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_cabs(z: WinComplex) -> f64 {
    libm_hypot(z.x, z.y)
}
}

// Conversiones de punto flotante a cadena (_ecvt, _fcvt, _gcvt)
cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_ecvt(val: f64, ndigit: i32, decpt: *mut i32, sign: *mut i32) -> *mut u8 {
    libc_ecvt(val, ndigit, decpt, sign)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fcvt(val: f64, ndigit: i32, decpt: *mut i32, sign: *mut i32) -> *mut u8 {
    libc_fcvt(val, ndigit, decpt, sign)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_gcvt(val: f64, ndigit: i32, buf: *mut u8) -> *mut u8 {
    libc_gcvt(val, ndigit, buf)
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_ecvt_s(
    buf: *mut u8,
    size: usize,
    val: f64,
    count: i32,
    dec: *mut i32,
    sign: *mut i32,
) -> i32 {
    if buf.is_null() || size == 0 {
        return EINVAL;
    }
    let s = libc_ecvt(val, count, dec, sign);
    if s.is_null() {
        *buf = 0;
        return EINVAL;
    }
    let mut i = 0usize;
    while i + 1 < size && *s.add(i) != 0 {
        *buf.add(i) = *s.add(i);
        i += 1;
    }
    *buf.add(i) = 0;
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fcvt_s(
    buf: *mut u8,
    size: usize,
    val: f64,
    count: i32,
    dec: *mut i32,
    sign: *mut i32,
) -> i32 {
    if buf.is_null() || size == 0 {
        return EINVAL;
    }
    let s = libc_fcvt(val, count, dec, sign);
    if s.is_null() {
        *buf = 0;
        return EINVAL;
    }
    let mut i = 0usize;
    while i + 1 < size && *s.add(i) != 0 {
        *buf.add(i) = *s.add(i);
        i += 1;
    }
    *buf.add(i) = 0;
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_gcvt_s(
    buf: *mut u8,
    size: usize,
    val: f64,
    digits: i32,
) -> i32 {
    if buf.is_null() || size == 0 {
        return EINVAL;
    }
    let _ = libc_gcvt(val, digits, buf);
    0
}
}

// fenv.h compatible con UCRT (sizeof(fenv_t) == 8 bytes en Windows)
static FE_ROUND_MODE: AtomicU32 = AtomicU32::new(0);
static FE_EXCEPT_FLAGS: AtomicU32 = AtomicU32::new(0);

#[repr(C)]
pub struct WinFenvT {
    pub ctl: u32,
    pub stat: u32,
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fegetround() -> i32 {
    FE_ROUND_MODE.load(Ordering::Relaxed) as i32
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fesetround(round: i32) -> i32 {
    FE_ROUND_MODE.store(round as u32, Ordering::Relaxed);
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_feclearexcept(excepts: i32) -> i32 {
    FE_EXCEPT_FLAGS.fetch_and(!(excepts as u32), Ordering::Relaxed);
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fetestexcept(excepts: i32) -> i32 {
    (FE_EXCEPT_FLAGS.load(Ordering::Relaxed) & (excepts as u32)) as i32
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_feraiseexcept(excepts: i32) -> i32 {
    FE_EXCEPT_FLAGS.fetch_or(excepts as u32, Ordering::Relaxed);
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fegetenv(envp: *mut WinFenvT) -> i32 {
    if !envp.is_null() {
        (*envp).ctl = FE_ROUND_MODE.load(Ordering::Relaxed);
        (*envp).stat = FE_EXCEPT_FLAGS.load(Ordering::Relaxed);
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fesetenv(envp: *const WinFenvT) -> i32 {
    if envp.is_null() || (envp as isize) == -1 {
        FE_ROUND_MODE.store(0, Ordering::Relaxed);
        FE_EXCEPT_FLAGS.store(0, Ordering::Relaxed);
    } else {
        FE_ROUND_MODE.store((*envp).ctl, Ordering::Relaxed);
        FE_EXCEPT_FLAGS.store((*envp).stat, Ordering::Relaxed);
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_feholdexcept(envp: *mut WinFenvT) -> i32 {
    if !envp.is_null() {
        (*envp).ctl = FE_ROUND_MODE.load(Ordering::Relaxed);
        (*envp).stat = FE_EXCEPT_FLAGS.swap(0, Ordering::Relaxed);
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_feupdateenv(envp: *const WinFenvT) -> i32 {
    if !envp.is_null() && (envp as isize) != -1 {
        FE_ROUND_MODE.store((*envp).ctl, Ordering::Relaxed);
        FE_EXCEPT_FLAGS.fetch_or((*envp).stat, Ordering::Relaxed);
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fegetexceptflag(flagp: *mut u32, excepts: i32) -> i32 {
    if !flagp.is_null() {
        *flagp = FE_EXCEPT_FLAGS.load(Ordering::Relaxed) & (excepts as u32);
    }
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fesetexceptflag(flagp: *const u32, excepts: i32) -> i32 {
    let mask = excepts as u32;
    let val = if flagp.is_null() { 0 } else { *flagp & mask };
    let cur = FE_EXCEPT_FLAGS.load(Ordering::Relaxed);
    FE_EXCEPT_FLAGS.store((cur & !mask) | val, Ordering::Relaxed);
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_fpreset() {
    FE_ROUND_MODE.store(0, Ordering::Relaxed);
    FE_EXCEPT_FLAGS.store(0, Ordering::Relaxed);
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_status87() -> u32 {
    0
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_control87(_new_ctrl: u32, _mask: u32) -> u32 {
    0x0008_001F // _MCW_EM default
}
}

cole_sys::cole_cdecl! {
#[unsafe(no_mangle)]
pub unsafe fn cole_crt_control87_2(
    _new_ctrl: u32,
    _mask: u32,
    x86_cw: *mut u32,
    sse2_cw: *mut u32,
) -> i32 {
    if !x86_cw.is_null() {
        *x86_cw = 0x0008_001F;
    }
    if !sse2_cw.is_null() {
        *sse2_cw = 0x0008_001F;
    }
    1
}
}
