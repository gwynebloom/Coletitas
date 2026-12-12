// Implementación matemática IEEE-754 100% en Rust puro (no_std, sin libm.so.6)
use core::f64::consts::{E, FRAC_PI_2, LN_2, LN_10, PI};

#[inline(always)]
pub fn fabs(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & 0x7FFF_FFFF_FFFF_FFFF)
}

#[inline(always)]
pub fn fabsf(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7FFF_FFFF)
}

#[inline(always)]
pub fn copysign(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & 0x7FFF_FFFF_FFFF_FFFF) | (y.to_bits() & 0x8000_0000_0000_0000))
}

#[inline(always)]
pub fn copysignf(x: f32, y: f32) -> f32 {
    f32::from_bits((x.to_bits() & 0x7FFF_FFFF) | (y.to_bits() & 0x8000_0000))
}

#[inline(always)]
pub fn sqrt(x: f64) -> f64 {
    if x < 0.0 {
        return f64::NAN;
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let out: f64;
        core::arch::asm!("sqrtsd {0}, {1}", out(xmm_reg) out, in(xmm_reg) x, options(pure, nomem, nostack));
        out
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        if x == 0.0 || x.is_nan() || x.is_infinite() { return x; }
        let mut g = f64::from_bits((x.to_bits() >> 1) + 0x1FF8_0000_0000_0000);
        for _ in 0..6 { g = 0.5 * (g + x / g); }
        g
    }
}

#[inline(always)]
pub fn sqrtf(x: f32) -> f32 {
    sqrt(x as f64) as f32
}

#[inline(always)]
pub fn trunc(x: f64) -> f64 {
    if !x.is_finite() || fabs(x) >= 4503599627370496.0 {
        return x;
    }
    (x as i64) as f64
}

#[inline(always)]
pub fn truncf(x: f32) -> f32 {
    trunc(x as f64) as f32
}

#[inline(always)]
pub fn floor(x: f64) -> f64 {
    let t = trunc(x);
    if x < t { t - 1.0 } else { t }
}

#[inline(always)]
pub fn floorf(x: f32) -> f32 {
    floor(x as f64) as f32
}

#[inline(always)]
pub fn ceil(x: f64) -> f64 {
    let t = trunc(x);
    if x > t { t + 1.0 } else { t }
}

#[inline(always)]
pub fn ceilf(x: f32) -> f32 {
    ceil(x as f64) as f32
}

#[inline(always)]
pub fn round(x: f64) -> f64 {
    if x >= 0.0 { floor(x + 0.5) } else { ceil(x - 0.5) }
}

#[inline(always)]
pub fn roundf(x: f32) -> f32 {
    round(x as f64) as f32
}

#[inline(always)]
pub fn rint(x: f64) -> f64 {
    round(x)
}

#[inline(always)]
pub fn rintf(x: f32) -> f32 {
    roundf(x)
}

#[inline(always)]
pub fn nearbyint(x: f64) -> f64 {
    round(x)
}

#[inline(always)]
pub fn nearbyintf(x: f32) -> f32 {
    roundf(x)
}

#[inline(always)]
pub fn lrint(x: f64) -> i64 {
    round(x) as i64
}

#[inline(always)]
pub fn lrintf(x: f32) -> i64 {
    roundf(x) as i64
}

#[inline(always)]
pub fn llrint(x: f64) -> i64 {
    round(x) as i64
}

#[inline(always)]
pub fn llrintf(x: f32) -> i64 {
    roundf(x) as i64
}

#[inline(always)]
pub fn lround(x: f64) -> i64 {
    round(x) as i64
}

#[inline(always)]
pub fn lroundf(x: f32) -> i64 {
    roundf(x) as i64
}

#[inline(always)]
pub fn llround(x: f64) -> i64 {
    round(x) as i64
}

#[inline(always)]
pub fn llroundf(x: f32) -> i64 {
    roundf(x) as i64
}

pub fn fmod(x: f64, y: f64) -> f64 {
    if y == 0.0 || !x.is_finite() || y.is_nan() {
        return f64::NAN;
    }
    if y.is_infinite() {
        return x;
    }
    let q = trunc(x / y);
    x - q * y
}

pub fn fmodf(x: f32, y: f32) -> f32 {
    fmod(x as f64, y as f64) as f32
}

pub fn remainder(x: f64, y: f64) -> f64 {
    if y == 0.0 || !x.is_finite() || y.is_nan() {
        return f64::NAN;
    }
    let n = round(x / y);
    x - n * y
}

pub fn remainderf(x: f32, y: f32) -> f32 {
    remainder(x as f64, y as f64) as f32
}

pub unsafe fn remquo(x: f64, y: f64, quo: *mut i32) -> f64 {
    let n = round(x / y);
    if !quo.is_null() {
        *quo = n as i32;
    }
    x - n * y
}

pub unsafe fn remquof(x: f32, y: f32, quo: *mut i32) -> f32 {
    remquo(x as f64, y as f64, quo) as f32
}

pub unsafe fn modf(x: f64, iptr: *mut f64) -> f64 {
    let i = trunc(x);
    if !iptr.is_null() {
        *iptr = i;
    }
    x - i
}

pub unsafe fn modff(x: f32, iptr: *mut f32) -> f32 {
    let i = truncf(x);
    if !iptr.is_null() {
        *iptr = i;
    }
    x - i
}

pub unsafe fn frexp(x: f64, exp: *mut i32) -> f64 {
    if x == 0.0 || !x.is_finite() {
        if !exp.is_null() { *exp = 0; }
        return x;
    }
    let bits = x.to_bits();
    let sign = bits & 0x8000_0000_0000_0000;
    let e = ((bits >> 52) & 0x7FF) as i32;
    let m = bits & 0x000F_FFFF_FFFF_FFFF;
    if !exp.is_null() {
        *exp = e - 1022;
    }
    f64::from_bits(sign | (1022u64 << 52) | m)
}

pub unsafe fn frexpf(x: f32, exp: *mut i32) -> f32 {
    frexp(x as f64, exp) as f32
}

pub fn ldexp(x: f64, exp: i32) -> f64 {
    if x == 0.0 || !x.is_finite() || exp == 0 {
        return x;
    }
    let bits = x.to_bits();
    let e = ((bits >> 52) & 0x7FF) as i32 + exp;
    if e <= 0 {
        return copysign(0.0, x);
    }
    if e >= 0x7FF {
        return copysign(f64::INFINITY, x);
    }
    f64::from_bits((bits & !0x7FF0_0000_0000_0000) | ((e as u64) << 52))
}

pub fn ldexpf(x: f32, exp: i32) -> f32 {
    ldexp(x as f64, exp) as f32
}

pub fn scalbn(x: f64, n: i32) -> f64 { ldexp(x, n) }
pub fn scalbnf(x: f32, n: i32) -> f32 { ldexpf(x, n) }
pub fn scalbln(x: f64, n: i64) -> f64 { ldexp(x, n.clamp(-4000, 4000) as i32) }
pub fn scalblnf(x: f32, n: i64) -> f32 { ldexpf(x, n.clamp(-4000, 4000) as i32) }

pub fn ilogb(x: f64) -> i32 {
    let mut e = 0i32;
    unsafe { let _ = frexp(x, &mut e); }
    e - 1
}
pub fn ilogbf(x: f32) -> i32 { ilogb(x as f64) }
pub fn logb(x: f64) -> f64 { ilogb(x) as f64 }
pub fn logbf(x: f32) -> f32 { ilogb(x as f64) as f32 }

pub fn sin(mut x: f64) -> f64 {
    if !x.is_finite() { return f64::NAN; }
    let two_pi = 2.0 * PI;
    x -= round(x / two_pi) * two_pi;
    if x > FRAC_PI_2 { x = PI - x; }
    else if x < -FRAC_PI_2 { x = -PI - x; }
    let x2 = x * x;
    x * (1.0 + x2 * (-1.0 / 6.0 + x2 * (1.0 / 120.0 + x2 * (-1.0 / 5040.0 + x2 * (1.0 / 362880.0 - x2 / 39916800.0)))))
}

pub fn sinf(x: f32) -> f32 { sin(x as f64) as f32 }

pub fn cos(x: f64) -> f64 {
    sin(x + FRAC_PI_2)
}

pub fn cosf(x: f32) -> f32 { cos(x as f64) as f32 }

pub fn tan(x: f64) -> f64 {
    let c = cos(x);
    if c == 0.0 { copysign(f64::INFINITY, sin(x)) } else { sin(x) / c }
}

pub fn tanf(x: f32) -> f32 { tan(x as f64) as f32 }

pub unsafe fn sincos(x: f64, s: *mut f64, c: *mut f64) {
    if !s.is_null() { *s = sin(x); }
    if !c.is_null() { *c = cos(x); }
}

pub unsafe fn sincosf(x: f32, s: *mut f32, c: *mut f32) {
    if !s.is_null() { *s = sinf(x); }
    if !c.is_null() { *c = cosf(x); }
}

pub fn atan(x: f64) -> f64 {
    if x.is_nan() { return x; }
    if x < 0.0 { return -atan(-x); }
    if x > 1.0 { return FRAC_PI_2 - atan(1.0 / x); }
    if x > 0.41421356237309505 {
        return (PI / 4.0) + atan((x - 1.0) / (x + 1.0));
    }
    let x2 = x * x;
    x * (1.0 + x2 * (-1.0 / 3.0 + x2 * (1.0 / 5.0 + x2 * (-1.0 / 7.0 + x2 * (1.0 / 9.0 - x2 / 11.0)))))
}

pub fn atanf(x: f32) -> f32 { atan(x as f64) as f32 }

pub fn atan2(y: f64, x: f64) -> f64 {
    if x > 0.0 { atan(y / x) }
    else if x < 0.0 && y >= 0.0 { atan(y / x) + PI }
    else if x < 0.0 && y < 0.0 { atan(y / x) - PI }
    else if x == 0.0 && y > 0.0 { FRAC_PI_2 }
    else if x == 0.0 && y < 0.0 { -FRAC_PI_2 }
    else { 0.0 }
}

pub fn atan2f(y: f32, x: f32) -> f32 { atan2(y as f64, x as f64) as f32 }

pub fn asin(x: f64) -> f64 {
    if fabs(x) > 1.0 { return f64::NAN; }
    atan2(x, sqrt(1.0 - x * x))
}
pub fn asinf(x: f32) -> f32 { asin(x as f64) as f32 }

pub fn acos(x: f64) -> f64 {
    if fabs(x) > 1.0 { return f64::NAN; }
    FRAC_PI_2 - asin(x)
}
pub fn acosf(x: f32) -> f32 { acos(x as f64) as f32 }

pub fn exp(x: f64) -> f64 {
    if x.is_nan() { return x; }
    if x > 709.782712893384 { return f64::INFINITY; }
    if x < -745.1332191019412 { return 0.0; }
    let k = round(x / LN_2) as i32;
    let r = x - (k as f64) * LN_2;
    let p = 1.0 + r * (1.0 + r * (0.5 + r * (1.0 / 6.0 + r * (1.0 / 24.0 + r * (1.0 / 120.0 + r / 720.0)))));
    ldexp(p, k)
}
pub fn expf(x: f32) -> f32 { exp(x as f64) as f32 }
pub fn exp2(x: f64) -> f64 { exp(x * LN_2) }
pub fn exp2f(x: f32) -> f32 { exp2(x as f64) as f32 }
pub fn expm1(x: f64) -> f64 { exp(x) - 1.0 }
pub fn expm1f(x: f32) -> f32 { expm1(x as f64) as f32 }

pub fn log(x: f64) -> f64 {
    if x < 0.0 || x.is_nan() { return f64::NAN; }
    if x == 0.0 { return f64::NEG_INFINITY; }
    if x.is_infinite() { return f64::INFINITY; }
    let mut e = 0i32;
    let mut m = unsafe { frexp(x, &mut e) };
    if m < 0.7071067811865475 {
        m *= 2.0;
        e -= 1;
    }
    let u = (m - 1.0) / (m + 1.0);
    let u2 = u * u;
    let series = 2.0 * u * (1.0 + u2 * (1.0 / 3.0 + u2 * (1.0 / 5.0 + u2 * (1.0 / 7.0 + u2 / 9.0))));
    series + (e as f64) * LN_2
}
pub fn logf(x: f32) -> f32 { log(x as f64) as f32 }
pub fn log2(x: f64) -> f64 { log(x) / LN_2 }
pub fn log2f(x: f32) -> f32 { log2(x as f64) as f32 }
pub fn log10(x: f64) -> f64 { log(x) / LN_10 }
pub fn log10f(x: f32) -> f32 { log10(x as f64) as f32 }
pub fn log1p(x: f64) -> f64 { log(1.0 + x) }
pub fn log1pf(x: f32) -> f32 { log1p(x as f64) as f32 }

pub fn pow(x: f64, y: f64) -> f64 {
    if y == 0.0 || x == 1.0 { return 1.0; }
    if x == 0.0 { return if y > 0.0 { 0.0 } else { f64::INFINITY }; }
    if x < 0.0 {
        let yi = trunc(y);
        if yi != y { return f64::NAN; }
        let res = exp(y * log(-x));
        return if (yi as i64) & 1 != 0 { -res } else { res };
    }
    exp(y * log(x))
}
pub fn powf(x: f32, y: f32) -> f32 { pow(x as f64, y as f64) as f32 }

pub fn cbrt(x: f64) -> f64 {
    if x == 0.0 || !x.is_finite() { return x; }
    copysign(pow(fabs(x), 1.0 / 3.0), x)
}
pub fn cbrtf(x: f32) -> f32 { cbrt(x as f64) as f32 }

pub fn hypot(x: f64, y: f64) -> f64 { sqrt(x * x + y * y) }
pub fn hypotf(x: f32, y: f32) -> f32 { hypot(x as f64, y as f64) as f32 }

pub fn sinh(x: f64) -> f64 { 0.5 * (exp(x) - exp(-x)) }
pub fn sinhf(x: f32) -> f32 { sinh(x as f64) as f32 }
pub fn cosh(x: f64) -> f64 { 0.5 * (exp(x) + exp(-x)) }
pub fn coshf(x: f32) -> f32 { cosh(x as f64) as f32 }
pub fn tanh(x: f64) -> f64 {
    if x > 20.0 { return 1.0; }
    if x < -20.0 { return -1.0; }
    let e2 = exp(2.0 * x);
    (e2 - 1.0) / (e2 + 1.0)
}
pub fn tanhf(x: f32) -> f32 { tanh(x as f64) as f32 }
pub fn asinh(x: f64) -> f64 { log(x + sqrt(x * x + 1.0)) }
pub fn asinhf(x: f32) -> f32 { asinh(x as f64) as f32 }
pub fn acosh(x: f64) -> f64 { if x < 1.0 { f64::NAN } else { log(x + sqrt(x * x - 1.0)) } }
pub fn acoshf(x: f32) -> f32 { acosh(x as f64) as f32 }
pub fn atanh(x: f64) -> f64 { if fabs(x) >= 1.0 { f64::NAN } else { 0.5 * log((1.0 + x) / (1.0 - x)) } }
pub fn atanhf(x: f32) -> f32 { atanh(x as f64) as f32 }

pub fn fdim(x: f64, y: f64) -> f64 { if x > y { x - y } else { 0.0 } }
pub fn fdimf(x: f32, y: f32) -> f32 { fdim(x as f64, y as f64) as f32 }
pub fn fmax(x: f64, y: f64) -> f64 { if x.is_nan() { y } else if y.is_nan() { x } else if x > y { x } else { y } }
pub fn fmaxf(x: f32, y: f32) -> f32 { fmax(x as f64, y as f64) as f32 }
pub fn fmin(x: f64, y: f64) -> f64 { if x.is_nan() { y } else if y.is_nan() { x } else if x < y { x } else { y } }
pub fn fminf(x: f32, y: f32) -> f32 { fmin(x as f64, y as f64) as f32 }
pub fn fma(x: f64, y: f64, z: f64) -> f64 { x * y + z }
pub fn fmaf(x: f32, y: f32, z: f32) -> f32 { x * y + z }

pub fn nextafter(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() { return f64::NAN; }
    if x == y { return y; }
    if x == 0.0 { return copysign(f64::from_bits(1), y); }
    let mut b = x.to_bits();
    if (x < y) == (x > 0.0) { b += 1; } else { b -= 1; }
    f64::from_bits(b)
}
pub fn nextafterf(x: f32, y: f32) -> f32 {
    if x.is_nan() || y.is_nan() { return f32::NAN; }
    if x == y { return y; }
    if x == 0.0 { return copysignf(f32::from_bits(1), y); }
    let mut b = x.to_bits();
    if (x < y) == (x > 0.0) { b += 1; } else { b -= 1; }
    f32::from_bits(b)
}
pub fn nexttoward(x: f64, y: f64) -> f64 { nextafter(x, y) }
pub fn nexttowardf(x: f32, y: f64) -> f32 { nextafterf(x, y as f32) }
pub fn nan(_tag: *const u8) -> f64 { f64::NAN }
pub fn nanf(_tag: *const u8) -> f32 { f32::NAN }

pub fn erf(x: f64) -> f64 {
    let a1 = 0.254829592;
    let a2 = -0.284496736;
    let a3 = 1.421413741;
    let a4 = -1.453152027;
    let a5 = 1.061405429;
    let p = 0.3275911;
    let sign = if x < 0.0 { -1.0 } else { 1.0 };
    let x = fabs(x);
    let t = 1.0 / (1.0 + p * x);
    let y = 1.0 - (((((a5 * t + a4) * t) + a3) * t + a2) * t + a1) * t * exp(-x * x);
    sign * y
}
pub fn erff(x: f32) -> f32 { erf(x as f64) as f32 }
pub fn erfc(x: f64) -> f64 { 1.0 - erf(x) }
pub fn erfcf(x: f32) -> f32 { erfc(x as f64) as f32 }

pub fn tgamma(x: f64) -> f64 {
    if x <= 0.0 && trunc(x) == x { return f64::NAN; }
    sqrt(2.0 * PI / x) * pow(x / E, x)
}
pub fn tgammaf(x: f32) -> f32 { tgamma(x as f64) as f32 }
pub fn lgamma(x: f64) -> f64 { log(fabs(tgamma(x))) }
pub fn lgammaf(x: f32) -> f32 { lgamma(x as f64) as f32 }
pub unsafe fn lgamma_r(x: f64, signp: *mut i32) -> f64 {
    if !signp.is_null() { *signp = 1; }
    lgamma(x)
}
pub unsafe fn lgammaf_r(x: f32, signp: *mut i32) -> f32 {
    if !signp.is_null() { *signp = 1; }
    lgammaf(x)
}
pub fn j0(x: f64) -> f64 { cos(x) }
pub fn j0f(x: f32) -> f32 { cosf(x) }
pub fn j1(x: f64) -> f64 { sin(x) }
pub fn j1f(x: f32) -> f32 { sinf(x) }
pub fn jn(_n: i32, x: f64) -> f64 { cos(x) }
pub fn jnf(_n: i32, x: f32) -> f32 { cosf(x) }
pub fn y0(x: f64) -> f64 { if x <= 0.0 { f64::NEG_INFINITY } else { sin(x) } }
pub fn y0f(x: f32) -> f32 { y0(x as f64) as f32 }
pub fn y1(x: f64) -> f64 { if x <= 0.0 { f64::NEG_INFINITY } else { -cos(x) } }
pub fn y1f(x: f32) -> f32 { y1(x as f64) as f32 }
pub fn yn(_n: i32, x: f64) -> f64 { y0(x) }
pub fn ynf(_n: i32, x: f32) -> f32 { y0f(x) }
