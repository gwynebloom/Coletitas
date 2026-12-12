//! Operaciones IEEE-754 de manipulación de bits, redondeo, clasificación y descomposición (`frexp`, `ldexp`, `modf`, `fmod`).

#[inline(always)]
pub fn fabs_f64(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & 0x7FFF_FFFF_FFFF_FFFF)
}

#[inline(always)]
pub fn fabs_f32(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7FFF_FFFF)
}

#[inline(always)]
pub fn copysign_f64(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & 0x7FFF_FFFF_FFFF_FFFF) | (y.to_bits() & 0x8000_0000_0000_0000))
}

#[inline(always)]
pub fn copysign_f32(x: f32, y: f32) -> f32 {
    f32::from_bits((x.to_bits() & 0x7FFF_FFFF) | (y.to_bits() & 0x8000_0000))
}

#[inline(always)]
pub fn sqrt_f64(x: f64) -> f64 {
    if x < 0.0 {
        return f64::NAN;
    }
    #[cfg(all(any(target_arch = "x86_64", target_arch = "x86"), target_feature = "sse2"))]
    unsafe {
        let mut out = x;
        core::arch::asm!("sqrtsd {0}, {0}", inout(xmm_reg) out, options(pure, nomem, nostack));
        return out;
    }
    #[cfg(not(all(any(target_arch = "x86_64", target_arch = "x86"), target_feature = "sse2")))]
    {
        if x == 0.0 || x.is_nan() || x.is_infinite() { return x; }
        let mut y = f64::from_bits((x.to_bits() >> 1) + (0x3ff0000000000000u64 >> 1));
        for _ in 0..6 { y = 0.5 * (y + x / y); }
        y
    }
}

#[inline(always)]
pub fn sqrt_f32(x: f32) -> f32 {
    sqrt_f64(x as f64) as f32
}

pub fn trunc_f64(x: f64) -> f64 {
    let bits = x.to_bits();
    let exp = ((bits >> 52) & 0x7FF) as i32 - 1023;
    if exp < 0 {
        return f64::from_bits(bits & 0x8000_0000_0000_0000);
    }
    if exp >= 52 {
        return x;
    }
    let mask = !((1u64 << (52 - exp)) - 1);
    f64::from_bits(bits & mask)
}

pub fn floor_f64(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = trunc_f64(x);
    if x < t { t - 1.0 } else { t }
}

pub fn ceil_f64(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = trunc_f64(x);
    if x > t { t + 1.0 } else { t }
}

pub fn round_f64(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = trunc_f64(x);
    let rem = fabs_f64(x - t);
    if rem >= 0.5 {
        if x < 0.0 { t - 1.0 } else { t + 1.0 }
    } else {
        t
    }
}

pub fn rint_f64(x: f64) -> f64 {
    if x.is_nan() || x.is_infinite() || x == 0.0 {
        return x;
    }
    let t = trunc_f64(x);
    let rem = fabs_f64(x - t);
    if rem > 0.5 {
        if x < 0.0 { t - 1.0 } else { t + 1.0 }
    } else if rem < 0.5 {
        t
    } else {
        let i = t as i64;
        if (i & 1) != 0 {
            if x < 0.0 { t - 1.0 } else { t + 1.0 }
        } else {
            t
        }
    }
}

pub fn fmod_f64(x: f64, y: f64) -> f64 {
    if y == 0.0 || x.is_nan() || y.is_nan() || x.is_infinite() {
        return f64::NAN;
    }
    if y.is_infinite() || x == 0.0 {
        return x;
    }
    let q = trunc_f64(x / y);
    x - q * y
}

pub fn remainder_f64(x: f64, y: f64) -> f64 {
    if y == 0.0 || x.is_nan() || y.is_nan() || x.is_infinite() {
        return f64::NAN;
    }
    let q = rint_f64(x / y);
    x - q * y
}

pub unsafe fn remquo_f64(x: f64, y: f64, quo: *mut i32) -> f64 {
    if y == 0.0 || x.is_nan() || y.is_nan() || x.is_infinite() {
        if !quo.is_null() { *quo = 0; }
        return f64::NAN;
    }
    let q = rint_f64(x / y);
    if !quo.is_null() {
        *quo = (q as i64) as i32;
    }
    x - q * y
}

pub unsafe fn frexp_f64(mut x: f64, exp: *mut i32) -> f64 {
    if exp.is_null() {
        return x;
    }
    let mut bits = x.to_bits();
    let e = ((bits >> 52) & 0x7FF) as i32;
    if e == 0x7FF {
        *exp = 0;
        return x;
    }
    if e == 0 {
        if (bits & 0x7FFF_FFFF_FFFF_FFFF) == 0 {
            *exp = 0;
            return x;
        }
        x *= 18014398509481984.0; // 2^54
        bits = x.to_bits();
        let e2 = ((bits >> 52) & 0x7FF) as i32;
        *exp = e2 - 1022 - 54;
        return f64::from_bits((bits & 0x800F_FFFF_FFFF_FFFF) | (1022u64 << 52));
    }
    *exp = e - 1022;
    f64::from_bits((bits & 0x800F_FFFF_FFFF_FFFF) | (1022u64 << 52))
}

pub fn ldexp_f64(mut x: f64, mut n: i32) -> f64 {
    if x == 0.0 || x.is_nan() || x.is_infinite() || n == 0 {
        return x;
    }
    if n > 1023 {
        x *= f64::from_bits((1023u64 + 1023) << 52);
        n -= 1023;
        if n > 1023 {
            x *= f64::from_bits((1023u64 + 1023) << 52);
            n = n.min(1023);
        }
    } else if n < -1022 {
        x *= f64::from_bits(1u64 << 52); // 2^-1022
        n += 1022;
        if n < -1022 {
            x *= f64::from_bits(1u64 << 52);
            n = n.max(-1022);
        }
    }
    let scale = f64::from_bits(((n + 1023) as u64) << 52);
    x * scale
}

pub unsafe fn modf_f64(x: f64, iptr: *mut f64) -> f64 {
    if x.is_nan() {
        if !iptr.is_null() { *iptr = x; }
        return x;
    }
    if x.is_infinite() {
        if !iptr.is_null() { *iptr = x; }
        return copysign_f64(0.0, x);
    }
    let t = trunc_f64(x);
    if !iptr.is_null() {
        *iptr = t;
    }
    copysign_f64(x - t, x)
}

pub fn ilogb_f64(x: f64) -> i32 {
    if x == 0.0 { return -2147483648; }
    if x.is_nan() || x.is_infinite() { return 2147483647; }
    let mut e = 0i32;
    unsafe { let _ = frexp_f64(x, &mut e); }
    e - 1
}

pub fn logb_f64(x: f64) -> f64 {
    if x == 0.0 { return f64::NEG_INFINITY; }
    if x.is_nan() { return x; }
    if x.is_infinite() { return f64::INFINITY; }
    ilogb_f64(x) as f64
}

pub fn nextafter_f64(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() { return f64::NAN; }
    if x == y { return y; }
    if x == 0.0 {
        return copysign_f64(f64::from_bits(1), y);
    }
    let mut ux = x.to_bits();
    if (x > 0.0) == (y > x) {
        ux += 1;
    } else {
        ux -= 1;
    }
    f64::from_bits(ux)
}

pub fn nextafter_f32(x: f32, y: f32) -> f32 {
    if x.is_nan() || y.is_nan() { return f32::NAN; }
    if x == y { return y; }
    if x == 0.0 {
        return copysign_f32(f32::from_bits(1), y);
    }
    let mut ux = x.to_bits();
    if (x > 0.0) == (y > x) {
        ux += 1;
    } else {
        ux -= 1;
    }
    f32::from_bits(ux)
}
