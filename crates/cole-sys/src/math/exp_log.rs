//! Funciones exponenciales, logarítmicas, potencias, hiperbólicas, función error y gamma en Rust puro.

use crate::math::fenv_misc::{copysign_f64, fabs_f64, floor_f64, frexp_f64, ldexp_f64, round_f64, sqrt_f64, trunc_f64};
use crate::math::trig::sin_f64;

const LN2_HI: f64 = 0.693147180369123816490;
const LN2_LO: f64 = 1.90821492927058770002e-10;
const INV_LN2: f64 = 1.44269504088896338700;
const LOG10_E: f64 = 0.43429448190325182765;

pub fn exp_f64(x: f64) -> f64 {
    if x.is_nan() { return x; }
    if x > 709.782712893384 { return f64::INFINITY; }
    if x < -745.1332191019411 { return 0.0; }
    let k = round_f64(x * INV_LN2);
    let ki = k as i32;
    let r = (x - k * LN2_HI) - k * LN2_LO;
    // Aproximación minimax de Taylor grado 11 en [-ln2/2, ln2/2]
    let r2 = r * r;
    let p = 1.0 + r + r2 * (0.5 + r * (1.0 / 6.0 + r * (1.0 / 24.0 + r * (1.0 / 120.0 + r * (1.0 / 720.0 + r * (1.0 / 5040.0 + r * (1.0 / 40320.0 + r * (1.0 / 362880.0 + r * (1.0 / 3628800.0 + r * (1.0 / 39916800.0))))))))));
    ldexp_f64(p, ki)
}

pub fn exp2_f64(x: f64) -> f64 {
    exp_f64(x * core::f64::consts::LN_2)
}

pub fn expm1_f64(x: f64) -> f64 {
    if fabs_f64(x) < 1e-5 {
        return x + 0.5 * x * x + (1.0 / 6.0) * x * x * x;
    }
    exp_f64(x) - 1.0
}

pub fn log_f64(x: f64) -> f64 {
    if x.is_nan() || x < 0.0 { return f64::NAN; }
    if x == 0.0 { return f64::NEG_INFINITY; }
    if x.is_infinite() { return f64::INFINITY; }
    let mut k = 0i32;
    let mut m = unsafe { frexp_f64(x, &mut k) };
    if m < core::f64::consts::FRAC_1_SQRT_2 {
        m *= 2.0;
        k -= 1;
    }
    let f = m - 1.0;
    let s = f / (2.0 + f);
    let z = s * s;
    let w = z * z;
    let t1 = w * (0.3999999999940941908 + w * (0.2222219843214978396 + w * 0.1531383769920937332));
    let t2 = z * (0.6666666666666735130 + w * (0.2857142874366239149 + w * (0.1818357216161805012 + w * 0.1479819860511658591)));
    let r = t2 + t1;
    let hfsq = 0.5 * f * f;
    let dk = k as f64;
    dk * LN2_HI - ((hfsq - (s * (hfsq + r) + dk * LN2_LO)) - f)
}

pub fn log2_f64(x: f64) -> f64 {
    log_f64(x) * INV_LN2
}

pub fn log10_f64(x: f64) -> f64 {
    log_f64(x) * LOG10_E
}

pub fn log1p_f64(x: f64) -> f64 {
    if x < -1.0 { return f64::NAN; }
    if x == -1.0 { return f64::NEG_INFINITY; }
    if fabs_f64(x) < 1e-4 {
        return x - 0.5 * x * x + (1.0 / 3.0) * x * x * x - 0.25 * x * x * x * x;
    }
    log_f64(1.0 + x)
}

pub fn pow_f64(x: f64, y: f64) -> f64 {
    if y == 0.0 || x == 1.0 { return 1.0; }
    if x.is_nan() || y.is_nan() { return f64::NAN; }
    if x == 0.0 {
        if y > 0.0 { return 0.0; }
        return f64::INFINITY;
    }
    if x < 0.0 {
        let yi = trunc_f64(y);
        if yi != y {
            return f64::NAN;
        }
        let mag = exp_f64(y * log_f64(-x));
        let odd = ((yi as i64) & 1) != 0;
        return if odd { -mag } else { mag };
    }
    exp_f64(y * log_f64(x))
}

pub fn cbrt_f64(x: f64) -> f64 {
    if x == 0.0 || x.is_nan() || x.is_infinite() { return x; }
    let ax = fabs_f64(x);
    let mut y = exp_f64(log_f64(ax) / 3.0);
    y = (2.0 * y + ax / (y * y)) / 3.0;
    copysign_f64(y, x)
}

pub fn hypot_f64(x: f64, y: f64) -> f64 {
    let mut ax = fabs_f64(x);
    let mut ay = fabs_f64(y);
    if ax.is_infinite() || ay.is_infinite() { return f64::INFINITY; }
    if ax.is_nan() || ay.is_nan() { return f64::NAN; }
    if ax < ay {
        core::mem::swap(&mut ax, &mut ay);
    }
    if ax == 0.0 { return 0.0; }
    let r = ay / ax;
    ax * sqrt_f64(1.0 + r * r)
}

pub fn sinh_f64(x: f64) -> f64 {
    if fabs_f64(x) < 1e-4 {
        return x + (x * x * x) / 6.0;
    }
    if fabs_f64(x) < 22.0 {
        let t = expm1_f64(fabs_f64(x));
        return copysign_f64(0.5 * (t + t / (t + 1.0)), x);
    }
    copysign_f64(0.5 * exp_f64(fabs_f64(x)), x)
}

pub fn cosh_f64(x: f64) -> f64 {
    let ax = fabs_f64(x);
    if ax < 22.0 {
        let e = exp_f64(ax);
        return 0.5 * (e + 1.0 / e);
    }
    0.5 * exp_f64(ax)
}

pub fn tanh_f64(x: f64) -> f64 {
    let ax = fabs_f64(x);
    if ax > 22.0 { return copysign_f64(1.0, x); }
    if ax < 1e-5 { return x; }
    let t = expm1_f64(2.0 * ax);
    copysign_f64(t / (t + 2.0), x)
}

pub fn asinh_f64(x: f64) -> f64 {
    let ax = fabs_f64(x);
    if ax < 1e-4 { return x; }
    copysign_f64(log_f64(ax + sqrt_f64(ax * ax + 1.0)), x)
}

pub fn acosh_f64(x: f64) -> f64 {
    if x < 1.0 { return f64::NAN; }
    log_f64(x + sqrt_f64(x - 1.0) * sqrt_f64(x + 1.0))
}

pub fn atanh_f64(x: f64) -> f64 {
    if fabs_f64(x) > 1.0 { return f64::NAN; }
    if fabs_f64(x) == 1.0 { return copysign_f64(f64::INFINITY, x); }
    0.5 * log1p_f64((2.0 * x) / (1.0 - x))
}

pub fn erf_f64(x: f64) -> f64 {
    if x.is_nan() { return x; }
    let ax = fabs_f64(x);
    if ax > 6.0 { return copysign_f64(1.0, x); }
    let t = 1.0 / (1.0 + 0.3275911 * ax);
    let poly = t * (0.254829592 + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
    let res = 1.0 - poly * exp_f64(-ax * ax);
    copysign_f64(res, x)
}

pub fn erfc_f64(x: f64) -> f64 {
    1.0 - erf_f64(x)
}

pub fn tgamma_f64(x: f64) -> f64 {
    if x.is_nan() { return x; }
    if x <= 0.0 && floor_f64(x) == x { return f64::NAN; }
    if x < 0.5 {
        return core::f64::consts::PI / (sin_f64(core::f64::consts::PI * x) * tgamma_f64(1.0 - x));
    }
    // Aproximación de Lanczos g=7, n=9
    const P: [f64; 9] = [
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7,
    ];
    let z = x - 1.0;
    let mut a = P[0];
    for i in 1..9 {
        a += P[i] / (z + (i as f64));
    }
    let t = z + 7.5;
    sqrt_f64(2.0 * core::f64::consts::PI) * pow_f64(t, z + 0.5) * exp_f64(-t) * a
}

pub unsafe fn lgamma_r_f64(x: f64, signp: *mut i32) -> f64 {
    let g = tgamma_f64(x);
    if !signp.is_null() {
        *signp = if g < 0.0 { -1 } else { 1 };
    }
    log_f64(fabs_f64(g))
}
