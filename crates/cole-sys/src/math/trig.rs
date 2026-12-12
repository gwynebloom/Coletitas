//! Funciones trigonométricas directas e inversas (`sin`, `cos`, `tan`, `sincos`, `asin`, `acos`, `atan`, `atan2`) en Rust puro.

use crate::math::fenv_misc::{copysign_f64, fabs_f64, round_f64, sqrt_f64};

const PIO2_HI: f64 = 1.57079632679489655800;
const PIO2_LO: f64 = 6.12323399573676603587e-17;
const INV_PIO2: f64 = 0.63661977236758138243;

#[inline(always)]
fn kernel_sin(x: f64) -> f64 {
    let z = x * x;
    let v = z * x;
    let r = -1.66666666666666324348e-01
        + z * (8.33333333332248946124e-03
            + z * (-1.98412698298579493134e-04
                + z * (2.75573137070700676789e-06
                    + z * (-2.50507602534068634195e-08 + z * 1.58969099521155010221e-10))));
    x + v * r
}

#[inline(always)]
fn kernel_cos(x: f64) -> f64 {
    let z = x * x;
    let r = z * (4.16666666666666019037e-02
        + z * (-1.38888888888741095749e-03
            + z * (2.48015872894767294178e-05
                + z * (-2.75573143513906633035e-07
                    + z * (2.08757232129817482790e-09 - z * 1.13596475577881948265e-11)))));
    1.0 - 0.5 * z + z * r
}

pub fn sin_cos_f64(x: f64) -> (f64, f64) {
    if x.is_nan() || x.is_infinite() {
        return (f64::NAN, f64::NAN);
    }
    let k = round_f64(x * INV_PIO2);
    let r = (x - k * PIO2_HI) - k * PIO2_LO;
    let s = kernel_sin(r);
    let c = kernel_cos(r);
    match (k as i64) & 3 {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    }
}

pub fn sin_f64(x: f64) -> f64 {
    sin_cos_f64(x).0
}

pub fn cos_f64(x: f64) -> f64 {
    sin_cos_f64(x).1
}

pub fn tan_f64(x: f64) -> f64 {
    let (s, c) = sin_cos_f64(x);
    s / c
}

pub fn atan_f64(x: f64) -> f64 {
    if x.is_nan() { return x; }
    let ax = fabs_f64(x);
    if ax > 1e18 {
        return copysign_f64(core::f64::consts::FRAC_PI_2, x);
    }
    let (mut z, hi, lo) = if ax >= 2.414213562373095 {
        (-1.0 / ax, core::f64::consts::FRAC_PI_2, 6.123233995736766e-17)
    } else if ax >= 0.4142135623730950 {
        ((ax - 1.0) / (ax + 1.0), core::f64::consts::FRAC_PI_4, 3.061616997868383e-17)
    } else {
        (ax, 0.0, 0.0)
    };
    let w = z * z;
    let s1 = w * (3.33333333333329318027e-01 + w * (-1.42857142725034663711e-01 + w * (9.09088713343650656196e-02 + w * (-6.66655622882257995895e-02 + w * 4.97687799461593236017e-02))));
    let s2 = w * w * (-1.99999999998764832476e-01 + w * (1.11111104054623557880e-01 + w * (-7.69187620504482999495e-02 + w * 5.87730777217906832647e-02)));
    z = hi - ((z * (s1 + s2) - lo) - z);
    copysign_f64(z, x)
}

pub fn atan2_f64(y: f64, x: f64) -> f64 {
    if x.is_nan() || y.is_nan() { return f64::NAN; }
    if x == 0.0 && y == 0.0 {
        return if (x.to_bits() >> 63) != 0 {
            copysign_f64(core::f64::consts::PI, y)
        } else {
            y
        };
    }
    if x.is_infinite() && y.is_infinite() {
        let a = if x > 0.0 { core::f64::consts::FRAC_PI_4 } else { 3.0 * core::f64::consts::FRAC_PI_4 };
        return copysign_f64(a, y);
    }
    if x == 0.0 {
        return copysign_f64(core::f64::consts::FRAC_PI_2, y);
    }
    let a = atan_f64(fabs_f64(y / x));
    if x > 0.0 {
        copysign_f64(a, y)
    } else {
        copysign_f64(core::f64::consts::PI - a, y)
    }
}

pub fn asin_f64(x: f64) -> f64 {
    if x.is_nan() || fabs_f64(x) > 1.0 { return f64::NAN; }
    if fabs_f64(x) == 1.0 { return copysign_f64(core::f64::consts::FRAC_PI_2, x); }
    atan2_f64(x, sqrt_f64((1.0 - x) * (1.0 + x)))
}

pub fn acos_f64(x: f64) -> f64 {
    if x.is_nan() || fabs_f64(x) > 1.0 { return f64::NAN; }
    if x == 1.0 { return 0.0; }
    if x == -1.0 { return core::f64::consts::PI; }
    atan2_f64(sqrt_f64((1.0 - x) * (1.0 + x)), x)
}
