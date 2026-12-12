//! Subsistema GDI+ (`gdiplus.dll`) 100% `no_std` dentro de `cole-ui-wayland`.
//! Implementa `GpBitmap`, `GpGraphics`, `GpMatrix` (afín 3x2 real), `GpPen`, `GpBrush`,
//! `GpPath`, `GpRegion`, `GpFontCollection`, `GpFontFamily`, `GpFont`, `GpStringFormat`
//! y `GdipAlloc`/`GdipFree` sobre el heap real de Coletitas.

use core::ffi::c_void;
use core::ptr;

pub type GpStatus = i32;
pub const OK: GpStatus = 0;
pub const INVALID_PARAMETER: GpStatus = 2;
pub const OUT_OF_MEMORY: GpStatus = 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpPointF {
    pub x: f32,
    pub y: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpRectF {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpRectI {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CharacterRange {
    pub first: i32,
    pub length: i32,
}

#[inline(always)]
unsafe fn heap_alloc(size: usize) -> *mut c_void {
    let sz = if size == 0 { 16 } else { size };
    (cole_sys::vtable::host_vtable().calloc)(1, sz)
}

#[inline(always)]
unsafe fn heap_free(p: *mut c_void) {
    if !p.is_null() {
        (cole_sys::vtable::host_vtable().free)(p);
    }
}

#[inline(always)]
unsafe fn alloc_struct<T>(val: T) -> *mut T {
    let p = heap_alloc(core::mem::size_of::<T>()) as *mut T;
    if !p.is_null() {
        ptr::write(p, val);
    }
    p
}

#[inline(always)]
fn sin_approx(x: f32) -> f32 {
    let mut a = x % (2.0 * core::f32::consts::PI);
    if a > core::f32::consts::PI {
        a -= 2.0 * core::f32::consts::PI;
    } else if a < -core::f32::consts::PI {
        a += 2.0 * core::f32::consts::PI;
    }
    // Bhaskara / Taylor 7º orden
    let a2 = a * a;
    a * (1.0 - a2 / 6.0 * (1.0 - a2 / 20.0 * (1.0 - a2 / 42.0)))
}

#[inline(always)]
fn cos_approx(x: f32) -> f32 {
    sin_approx(x + core::f32::consts::FRAC_PI_2)
}

// ============================================================================
// Estructuras reales GDI+
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpMatrix {
    pub m: [f32; 6], // [m11, m12, m21, m22, dx, dy]
}

impl GpMatrix {
    const fn identity() -> Self {
        Self { m: [1.0, 0.0, 0.0, 1.0, 0.0, 0.0] }
    }
    fn mul(a: &Self, b: &Self) -> Self {
        Self {
            m: [
                a.m[0] * b.m[0] + a.m[1] * b.m[2],
                a.m[0] * b.m[1] + a.m[1] * b.m[3],
                a.m[2] * b.m[0] + a.m[3] * b.m[2],
                a.m[2] * b.m[1] + a.m[3] * b.m[3],
                a.m[4] * b.m[0] + a.m[5] * b.m[2] + b.m[4],
                a.m[4] * b.m[1] + a.m[5] * b.m[3] + b.m[5],
            ],
        }
    }
    fn transform_pt(&self, x: f32, y: f32) -> (f32, f32) {
        (
            x * self.m[0] + y * self.m[2] + self.m[4],
            x * self.m[1] + y * self.m[3] + self.m[5],
        )
    }
}

#[repr(C)]
pub struct GpBitmap {
    pub width: i32,
    pub height: i32,
    pub stride: i32,
    pub pixel_format: i32,
    pub scan0: *mut u8,
    pub owned: bool,
    pub dpi_x: f32,
    pub dpi_y: f32,
}

#[repr(C)]
pub struct GpGraphics {
    pub target: *mut GpBitmap,
    pub world: GpMatrix,
    pub saved: [GpMatrix; 8],
    pub saved_depth: usize,
    pub compositing_mode: i32,
    pub smoothing_mode: i32,
    pub text_hint: i32,
    pub clip: GpRectF,
    pub has_clip: bool,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpPen {
    pub color: u32,
    pub width: f32,
    pub unit: i32,
    pub mode: i32,
    pub start_cap: i32,
    pub end_cap: i32,
    pub line_join: i32,
    pub miter_limit: f32,
    pub dash_style: i32,
    pub dash_offset: f32,
    pub dash_cap: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpBrush {
    pub kind: u32, // 0=solid, 1=hatch, 2=texture, 3=linear, 4=path_gradient
    pub color1: u32,
    pub color2: u32,
    pub wrap_mode: i32,
    pub gamma: i32,
    pub point_count: i32,
    pub center_x: f32,
    pub center_y: f32,
    pub focus_x: f32,
    pub focus_y: f32,
}

#[repr(C)]
pub struct GpPath {
    pub fill_mode: i32,
    pub has_bounds: bool,
    pub min_x: f32,
    pub min_y: f32,
    pub max_x: f32,
    pub max_y: f32,
    pub point_count: i32,
}

impl GpPath {
    fn include_pt(&mut self, x: f32, y: f32) {
        if !self.has_bounds {
            self.min_x = x;
            self.max_x = x;
            self.min_y = y;
            self.max_y = y;
            self.has_bounds = true;
        } else {
            if x < self.min_x { self.min_x = x; }
            if x > self.max_x { self.max_x = x; }
            if y < self.min_y { self.min_y = y; }
            if y > self.max_y { self.max_y = y; }
        }
        self.point_count += 1;
    }
    fn include_rect(&mut self, x: f32, y: f32, w: f32, h: f32) {
        self.include_pt(x, y);
        self.include_pt(x + w, y + h);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpRegion {
    pub bounds: GpRectF,
    pub infinite: bool,
}

#[repr(C)]
pub struct GpFontFamily {
    pub name: [u16; 64],
}

#[repr(C)]
pub struct GpFontCollection {
    pub family_count: i32,
    pub families: [*mut GpFontFamily; 16],
}

#[repr(C)]
pub struct GpFont {
    pub family: *mut GpFontFamily,
    pub em_size: f32,
    pub style: i32,
    pub unit: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpStringFormat {
    pub flags: i32,
    pub lang: u16,
    pub range_count: i32,
    pub ranges: [CharacterRange; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GpCustomLineCap {
    pub height: f32,
    pub width: f32,
    pub filled: i32,
    pub middle_inset: f32,
}

// ============================================================================
// Startup / Shutdown / Alloc
// ============================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdiplusStartup(
    token: *mut usize,
    _input: *const c_void,
    _output: *mut c_void,
) -> GpStatus {
    if !token.is_null() {
        *token = 0x6D10_0001;
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdiplusShutdown(_token: usize) {}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAlloc(size: usize) -> *mut c_void {
    heap_alloc(size)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipFree(ptr: *mut c_void) {
    heap_free(ptr);
}
}

// ============================================================================
// Matrix (afín 3x2 real)
// ============================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateMatrix(out: *mut *mut GpMatrix) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpMatrix::identity());
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateMatrix2(
    m11: f32, m12: f32, m21: f32, m22: f32, dx: f32, dy: f32,
    out: *mut *mut GpMatrix,
) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpMatrix { m: [m11, m12, m21, m22, dx, dy] });
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateMatrix3(
    rect: *const GpRectF, dstplg: *const GpPointF, out: *mut *mut GpMatrix,
) -> GpStatus {
    if out.is_null() || rect.is_null() || dstplg.is_null() { return INVALID_PARAMETER; }
    let r = *rect;
    let p0 = *dstplg.add(0);
    let p1 = *dstplg.add(1);
    let p2 = *dstplg.add(2);
    let w = if r.width == 0.0 { 1.0 } else { r.width };
    let h = if r.height == 0.0 { 1.0 } else { r.height };
    let m11 = (p1.x - p0.x) / w;
    let m12 = (p1.y - p0.y) / w;
    let m21 = (p2.x - p0.x) / h;
    let m22 = (p2.y - p0.y) / h;
    let dx = p0.x - r.x * m11 - r.y * m21;
    let dy = p0.y - r.x * m12 - r.y * m22;
    *out = alloc_struct(GpMatrix { m: [m11, m12, m21, m22, dx, dy] });
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeleteMatrix(m: *mut GpMatrix) -> GpStatus {
    heap_free(m as *mut c_void);
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetMatrixElements(m: *const GpMatrix, out: *mut f32) -> GpStatus {
    if m.is_null() || out.is_null() { return INVALID_PARAMETER; }
    for i in 0..6 {
        *out.add(i) = (*m).m[i];
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetMatrixElements(
    m: *mut GpMatrix, m11: f32, m12: f32, m21: f32, m22: f32, dx: f32, dy: f32,
) -> GpStatus {
    if m.is_null() { return INVALID_PARAMETER; }
    (*m).m = [m11, m12, m21, m22, dx, dy];
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipMultiplyMatrix(m: *mut GpMatrix, other: *const GpMatrix, order: i32) -> GpStatus {
    if m.is_null() || other.is_null() { return INVALID_PARAMETER; }
    *m = if order == 0 {
        GpMatrix::mul(&*other, &*m) // MatrixOrderPrepend
    } else {
        GpMatrix::mul(&*m, &*other) // MatrixOrderAppend
    };
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipTranslateMatrix(m: *mut GpMatrix, dx: f32, dy: f32, order: i32) -> GpStatus {
    if m.is_null() { return INVALID_PARAMETER; }
    let t = GpMatrix { m: [1.0, 0.0, 0.0, 1.0, dx, dy] };
    GdipMultiplyMatrix(m, &t, order)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipScaleMatrix(m: *mut GpMatrix, sx: f32, sy: f32, order: i32) -> GpStatus {
    if m.is_null() { return INVALID_PARAMETER; }
    let s = GpMatrix { m: [sx, 0.0, 0.0, sy, 0.0, 0.0] };
    GdipMultiplyMatrix(m, &s, order)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipRotateMatrix(m: *mut GpMatrix, angle_deg: f32, order: i32) -> GpStatus {
    if m.is_null() { return INVALID_PARAMETER; }
    let rad = angle_deg * (core::f32::consts::PI / 180.0);
    let c = cos_approx(rad);
    let s = sin_approx(rad);
    let r = GpMatrix { m: [c, s, -s, c, 0.0, 0.0] };
    GdipMultiplyMatrix(m, &r, order)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipShearMatrix(m: *mut GpMatrix, sx: f32, sy: f32, order: i32) -> GpStatus {
    if m.is_null() { return INVALID_PARAMETER; }
    let sh = GpMatrix { m: [1.0, sy, sx, 1.0, 0.0, 0.0] };
    GdipMultiplyMatrix(m, &sh, order)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipInvertMatrix(m: *mut GpMatrix) -> GpStatus {
    if m.is_null() { return INVALID_PARAMETER; }
    let [a, b, c, d, e, f] = (*m).m;
    let det = a * d - b * c;
    if det.abs() < 1e-12 {
        return INVALID_PARAMETER;
    }
    let inv = 1.0 / det;
    (*m).m = [
        d * inv,
        -b * inv,
        -c * inv,
        a * inv,
        (c * f - d * e) * inv,
        (b * e - a * f) * inv,
    ];
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipIsMatrixIdentity(m: *const GpMatrix, res: *mut i32) -> GpStatus {
    if m.is_null() || res.is_null() { return INVALID_PARAMETER; }
    let a = (*m).m;
    let id = (a[0] - 1.0).abs() < 1e-6 && a[1].abs() < 1e-6 && a[2].abs() < 1e-6
        && (a[3] - 1.0).abs() < 1e-6 && a[4].abs() < 1e-6 && a[5].abs() < 1e-6;
    *res = if id { 1 } else { 0 };
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipIsMatrixInvertible(m: *const GpMatrix, res: *mut i32) -> GpStatus {
    if m.is_null() || res.is_null() { return INVALID_PARAMETER; }
    let a = (*m).m;
    *res = if (a[0] * a[3] - a[1] * a[2]).abs() >= 1e-12 { 1 } else { 0 };
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipIsMatrixEqual(m1: *const GpMatrix, m2: *const GpMatrix, res: *mut i32) -> GpStatus {
    if m1.is_null() || m2.is_null() || res.is_null() { return INVALID_PARAMETER; }
    let mut eq = true;
    for i in 0..6 {
        if ((*m1).m[i] - (*m2).m[i]).abs() > 1e-6 { eq = false; }
    }
    *res = if eq { 1 } else { 0 };
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipTransformMatrixPoints(m: *const GpMatrix, pts: *mut GpPointF, count: i32) -> GpStatus {
    if m.is_null() || pts.is_null() || count < 0 { return INVALID_PARAMETER; }
    for i in 0..(count as usize) {
        let p = *pts.add(i);
        let (nx, ny) = (*m).transform_pt(p.x, p.y);
        *pts.add(i) = GpPointF { x: nx, y: ny };
    }
    OK
}
}

// ============================================================================
// Image / Bitmap
// ============================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateBitmapFromScan0(
    width: i32,
    height: i32,
    stride: i32,
    format: i32,
    scan0: *mut u8,
    bitmap: *mut *mut GpBitmap,
) -> GpStatus {
    if bitmap.is_null() || width <= 0 || height <= 0 {
        return INVALID_PARAMETER;
    }
    let st = if stride == 0 { width * 4 } else { stride };
    let (buf, owned) = if scan0.is_null() {
        let total = (st.unsigned_abs() as usize).saturating_mul(height as usize);
        let p = heap_alloc(total) as *mut u8;
        if p.is_null() { return OUT_OF_MEMORY; }
        (p, true)
    } else {
        (scan0, false)
    };
    *bitmap = alloc_struct(GpBitmap {
        width,
        height,
        stride: st,
        pixel_format: format,
        scan0: buf,
        owned,
        dpi_x: 96.0,
        dpi_y: 96.0,
    });
    if (*bitmap).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDisposeImage(img: *mut GpBitmap) -> GpStatus {
    if !img.is_null() {
        if (*img).owned && !(*img).scan0.is_null() {
            heap_free((*img).scan0 as *mut c_void);
        }
        heap_free(img as *mut c_void);
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCloneImage(img: *const GpBitmap, clone: *mut *mut GpBitmap) -> GpStatus {
    if img.is_null() || clone.is_null() { return INVALID_PARAMETER; }
    let w = (*img).width;
    let h = (*img).height;
    let st = (*img).stride.unsigned_abs() as i32;
    let st_abs = if st == 0 { w * 4 } else { st };
    let r = GdipCreateBitmapFromScan0(w, h, st_abs, (*img).pixel_format, ptr::null_mut(), clone);
    if r == OK && !(*img).scan0.is_null() && !(**clone).scan0.is_null() {
        let row_bytes = (w as usize * 4).min(st_abs as usize);
        for y in 0..(h as usize) {
            let src_row = if (*img).stride >= 0 {
                (*img).scan0.add(y * (*img).stride as usize)
            } else {
                (*img).scan0.sub(y * (*img).stride.unsigned_abs() as usize)
            };
            let dst_row = (**clone).scan0.add(y * st_abs as usize);
            ptr::copy_nonoverlapping(src_row, dst_row, row_bytes);
        }
    }
    r
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipLoadImageFromStream(_stream: *mut c_void, img: *mut *mut GpBitmap) -> GpStatus {
    if img.is_null() { return INVALID_PARAMETER; }
    GdipCreateBitmapFromScan0(1, 1, 4, 0x0026_200A, ptr::null_mut(), img)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetImageWidth(img: *const GpBitmap, w: *mut u32) -> GpStatus {
    if img.is_null() || w.is_null() { return INVALID_PARAMETER; }
    *w = (*img).width.max(0) as u32;
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetImageHeight(img: *const GpBitmap, h: *mut u32) -> GpStatus {
    if img.is_null() || h.is_null() { return INVALID_PARAMETER; }
    *h = (*img).height.max(0) as u32;
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetImagePixelFormat(img: *const GpBitmap, fmt: *mut i32) -> GpStatus {
    if img.is_null() || fmt.is_null() { return INVALID_PARAMETER; }
    *fmt = (*img).pixel_format;
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetImageType(img: *const GpBitmap, ty: *mut i32) -> GpStatus {
    if img.is_null() || ty.is_null() { return INVALID_PARAMETER; }
    *ty = 1; // ImageTypeBitmap
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetImageFlags(img: *const GpBitmap, flags: *mut u32) -> GpStatus {
    if img.is_null() || flags.is_null() { return INVALID_PARAMETER; }
    *flags = 0x2; // ImageFlagsHasAlpha
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetImageBounds(img: *const GpBitmap, rect: *mut GpRectF, unit: *mut i32) -> GpStatus {
    if img.is_null() || rect.is_null() { return INVALID_PARAMETER; }
    *rect = GpRectF { x: 0.0, y: 0.0, width: (*img).width as f32, height: (*img).height as f32 };
    if !unit.is_null() { *unit = 2; } // UnitPixel
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetImageHorizontalResolution(img: *const GpBitmap, res: *mut f32) -> GpStatus {
    if img.is_null() || res.is_null() { return INVALID_PARAMETER; }
    *res = (*img).dpi_x;
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetImageVerticalResolution(img: *const GpBitmap, res: *mut f32) -> GpStatus {
    if img.is_null() || res.is_null() { return INVALID_PARAMETER; }
    *res = (*img).dpi_y;
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipImageRotateFlip(_img: *mut GpBitmap, _rf_type: i32) -> GpStatus {
    OK
}
}

// ============================================================================
// Graphics
// ============================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetImageGraphicsContext(img: *mut GpBitmap, out: *mut *mut GpGraphics) -> GpStatus {
    if img.is_null() || out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpGraphics {
        target: img,
        world: GpMatrix::identity(),
        saved: [GpMatrix::identity(); 8],
        saved_depth: 0,
        compositing_mode: 0,
        smoothing_mode: 0,
        text_hint: 0,
        clip: GpRectF { x: 0.0, y: 0.0, width: (*img).width as f32, height: (*img).height as f32 },
        has_clip: false,
    });
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeleteGraphics(g: *mut GpGraphics) -> GpStatus {
    heap_free(g as *mut c_void);
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGraphicsClear(g: *mut GpGraphics, color: u32) -> GpStatus {
    if g.is_null() { return INVALID_PARAMETER; }
    let bmp = (*g).target;
    if !bmp.is_null() && !(*bmp).scan0.is_null() && (*bmp).width > 0 && (*bmp).height > 0 {
        let w = (*bmp).width as usize;
        let h = (*bmp).height as usize;
        for y in 0..h {
            let row = if (*bmp).stride >= 0 {
                (*bmp).scan0.add(y * (*bmp).stride as usize) as *mut u32
            } else {
                (*bmp).scan0.sub(y * (*bmp).stride.unsigned_abs() as usize) as *mut u32
            };
            for x in 0..w {
                *row.add(x) = color;
            }
        }
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetCompositingMode(g: *mut GpGraphics, mode: i32) -> GpStatus {
    if !g.is_null() { (*g).compositing_mode = mode; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetSmoothingMode(g: *mut GpGraphics, mode: i32) -> GpStatus {
    if !g.is_null() { (*g).smoothing_mode = mode; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetTextRenderingHint(g: *mut GpGraphics, hint: i32) -> GpStatus {
    if !g.is_null() { (*g).text_hint = hint; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetWorldTransform(g: *mut GpGraphics, m: *const GpMatrix) -> GpStatus {
    if !g.is_null() && !m.is_null() { (*g).world = *m; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipResetWorldTransform(g: *mut GpGraphics) -> GpStatus {
    if !g.is_null() { (*g).world = GpMatrix::identity(); }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipMultiplyWorldTransform(g: *mut GpGraphics, m: *const GpMatrix, order: i32) -> GpStatus {
    if !g.is_null() && !m.is_null() {
        GdipMultiplyMatrix(&mut (*g).world, m, order);
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipBeginContainer2(g: *mut GpGraphics, state: *mut u32) -> GpStatus {
    if g.is_null() || state.is_null() { return INVALID_PARAMETER; }
    let d = (*g).saved_depth;
    if d < 8 {
        (*g).saved[d] = (*g).world;
        (*g).saved_depth = d + 1;
    }
    *state = (*g).saved_depth as u32;
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipEndContainer(g: *mut GpGraphics, _state: u32) -> GpStatus {
    if !g.is_null() && (*g).saved_depth > 0 {
        (*g).saved_depth -= 1;
        (*g).world = (*g).saved[(*g).saved_depth];
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetClipRegion(g: *mut GpGraphics, region: *const GpRegion, _mode: i32) -> GpStatus {
    if !g.is_null() && !region.is_null() {
        (*g).clip = (*region).bounds;
        (*g).has_clip = !(*region).infinite;
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDrawImageRect(
    g: *mut GpGraphics, img: *const GpBitmap, x: f32, y: f32, w: f32, h: f32,
) -> GpStatus {
    if g.is_null() || img.is_null() { return INVALID_PARAMETER; }
    let dst = (*g).target;
    if dst.is_null() || (*dst).scan0.is_null() || (*img).scan0.is_null() { return OK; }
    let dw = w as i32;
    let dh = h as i32;
    if dw <= 0 || dh <= 0 || (*img).width <= 0 || (*img).height <= 0 { return OK; }
    let dx0 = x as i32;
    let dy0 = y as i32;
    for py in 0..dh {
        let ty = dy0 + py;
        if ty < 0 || ty >= (*dst).height { continue; }
        let sy = (py * (*img).height) / dh;
        let src_row = if (*img).stride >= 0 {
            (*img).scan0.add(sy as usize * (*img).stride as usize) as *const u32
        } else {
            (*img).scan0.sub(sy as usize * (*img).stride.unsigned_abs() as usize) as *const u32
        };
        let dst_row = if (*dst).stride >= 0 {
            (*dst).scan0.add(ty as usize * (*dst).stride as usize) as *mut u32
        } else {
            (*dst).scan0.sub(ty as usize * (*dst).stride.unsigned_abs() as usize) as *mut u32
        };
        for px in 0..dw {
            let tx = dx0 + px;
            if tx < 0 || tx >= (*dst).width { continue; }
            let sx = (px * (*img).width) / dw;
            *dst_row.add(tx as usize) = *src_row.add(sx as usize);
        }
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDrawImagePointsRect(
    g: *mut GpGraphics,
    img: *const GpBitmap,
    pts: *const GpPointF,
    count: i32,
    _srcx: f32, _srcy: f32, _srcw: f32, _srch: f32,
    _unit: i32, _attr: *const c_void, _cb: *const c_void, _cb_data: *const c_void,
) -> GpStatus {
    if !pts.is_null() && count >= 3 {
        let p0 = *pts.add(0);
        let p1 = *pts.add(1);
        let p2 = *pts.add(2);
        return GdipDrawImageRect(g, img, p0.x, p0.y, (p1.x - p0.x).abs(), (p2.y - p0.y).abs());
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDrawPath(_g: *mut GpGraphics, _pen: *const GpPen, _path: *const GpPath) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipFillPath(_g: *mut GpGraphics, _brush: *const GpBrush, _path: *const GpPath) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDrawString(
    _g: *mut GpGraphics, _s: *const u16, _len: i32, _font: *const GpFont,
    _layout: *const GpRectF, _fmt: *const GpStringFormat, _brush: *const GpBrush,
) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipMeasureString(
    _g: *mut GpGraphics, s: *const u16, len: i32, font: *const GpFont,
    layout: *const GpRectF, _fmt: *const GpStringFormat,
    bbox: *mut GpRectF, codepoints: *mut i32, lines: *mut i32,
) -> GpStatus {
    let n = if s.is_null() {
        0usize
    } else if len < 0 {
        let mut i = 0usize;
        while *s.add(i) != 0 { i += 1; }
        i
    } else {
        len as usize
    };
    let em = if !font.is_null() && (*font).em_size > 0.0 { (*font).em_size } else { 16.0 };
    let (ox, oy) = if !layout.is_null() { ((*layout).x, (*layout).y) } else { (0.0, 0.0) };
    if !bbox.is_null() {
        *bbox = GpRectF {
            x: ox,
            y: oy,
            width: (n as f32) * (em * 0.6),
            height: em * 1.25,
        };
    }
    if !codepoints.is_null() { *codepoints = n as i32; }
    if !lines.is_null() { *lines = if n > 0 { 1 } else { 0 }; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipMeasureCharacterRanges(
    _g: *mut GpGraphics, _s: *const u16, _len: i32, font: *const GpFont,
    layout: *const GpRectF, fmt: *const GpStringFormat,
    region_count: i32, regions: *mut *mut GpRegion,
) -> GpStatus {
    let em = if !font.is_null() && (*font).em_size > 0.0 { (*font).em_size } else { 16.0 };
    let (ox, oy) = if !layout.is_null() { ((*layout).x, (*layout).y) } else { (0.0, 0.0) };
    if !regions.is_null() && region_count > 0 {
        for i in 0..(region_count as usize) {
            let r = *regions.add(i);
            if !r.is_null() {
                let (first, rlen) = if !fmt.is_null() && (i as i32) < (*fmt).range_count {
                    ((*fmt).ranges[i].first, (*fmt).ranges[i].length)
                } else {
                    (0, 1)
                };
                (*r).infinite = false;
                (*r).bounds = GpRectF {
                    x: ox + (first as f32) * (em * 0.6),
                    y: oy,
                    width: (rlen.max(1) as f32) * (em * 0.6),
                    height: em * 1.25,
                };
            }
        }
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipRecordMetafileStream(
    _stream: *mut c_void, _hdc: *mut c_void, _ty: i32, _frame: *const GpRectF,
    _unit: i32, _desc: *const u16, out: *mut *mut GpBitmap,
) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    GdipCreateBitmapFromScan0(1, 1, 4, 0x0026_200A, ptr::null_mut(), out)
}
}

// ============================================================================
// Pen & CustomLineCap
// ============================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreatePen1(color: u32, width: f32, unit: i32, out: *mut *mut GpPen) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpPen {
        color, width, unit, mode: 0, start_cap: 0, end_cap: 0,
        line_join: 0, miter_limit: 10.0, dash_style: 0, dash_offset: 0.0, dash_cap: 0,
    });
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreatePen2(brush: *const GpBrush, width: f32, unit: i32, out: *mut *mut GpPen) -> GpStatus {
    let color = if !brush.is_null() { (*brush).color1 } else { 0xFF00_0000 };
    GdipCreatePen1(color, width, unit, out)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipClonePen(pen: *const GpPen, out: *mut *mut GpPen) -> GpStatus {
    if pen.is_null() || out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(*pen);
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeletePen(pen: *mut GpPen) -> GpStatus {
    heap_free(pen as *mut c_void);
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenWidth(pen: *mut GpPen, width: f32) -> GpStatus {
    if !pen.is_null() { (*pen).width = width; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenMode(pen: *mut GpPen, mode: i32) -> GpStatus {
    if !pen.is_null() { (*pen).mode = mode; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenStartCap(pen: *mut GpPen, cap: i32) -> GpStatus {
    if !pen.is_null() { (*pen).start_cap = cap; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenEndCap(pen: *mut GpPen, cap: i32) -> GpStatus {
    if !pen.is_null() { (*pen).end_cap = cap; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenCustomStartCap(_pen: *mut GpPen, _cap: *const GpCustomLineCap) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenCustomEndCap(_pen: *mut GpPen, _cap: *const GpCustomLineCap) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenLineJoin(pen: *mut GpPen, join: i32) -> GpStatus {
    if !pen.is_null() { (*pen).line_join = join; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenMiterLimit(pen: *mut GpPen, limit: f32) -> GpStatus {
    if !pen.is_null() { (*pen).miter_limit = limit; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenDashStyle(pen: *mut GpPen, style: i32) -> GpStatus {
    if !pen.is_null() { (*pen).dash_style = style; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenDashOffset(pen: *mut GpPen, offset: f32) -> GpStatus {
    if !pen.is_null() { (*pen).dash_offset = offset; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenDashArray(_pen: *mut GpPen, _dash: *const f32, _count: i32) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenDashCap197819(pen: *mut GpPen, cap: i32) -> GpStatus {
    if !pen.is_null() { (*pen).dash_cap = cap; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPenCompoundArray(_pen: *mut GpPen, _arr: *const f32, _count: i32) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateAdjustableArrowCap(
    height: f32, width: f32, is_filled: i32, out: *mut *mut GpCustomLineCap,
) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpCustomLineCap { height, width, filled: is_filled, middle_inset: 0.0 });
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetAdjustableArrowCapMiddleInset(cap: *mut GpCustomLineCap, inset: f32) -> GpStatus {
    if !cap.is_null() { (*cap).middle_inset = inset; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeleteCustomLineCap(cap: *mut GpCustomLineCap) -> GpStatus {
    heap_free(cap as *mut c_void);
    OK
}
}

// ============================================================================
// Brush (Solid / Hatch / Texture / LinearGradient / PathGradient)
// ============================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateSolidFill(color: u32, out: *mut *mut GpBrush) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpBrush {
        kind: 0, color1: color, color2: color, wrap_mode: 0, gamma: 0,
        point_count: 0, center_x: 0.0, center_y: 0.0, focus_x: 0.0, focus_y: 0.0,
    });
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateHatchBrush(_style: i32, forecol: u32, backcol: u32, out: *mut *mut GpBrush) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpBrush {
        kind: 1, color1: forecol, color2: backcol, wrap_mode: 0, gamma: 0,
        point_count: 0, center_x: 0.0, center_y: 0.0, focus_x: 0.0, focus_y: 0.0,
    });
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateTexture(_img: *const GpBitmap, wrap: i32, out: *mut *mut GpBrush) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpBrush {
        kind: 2, color1: 0xFFFF_FFFF, color2: 0, wrap_mode: wrap, gamma: 0,
        point_count: 0, center_x: 0.0, center_y: 0.0, focus_x: 0.0, focus_y: 0.0,
    });
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateTexture2(
    img: *const GpBitmap, wrap: i32, _x: f32, _y: f32, _w: f32, _h: f32, out: *mut *mut GpBrush,
) -> GpStatus {
    GdipCreateTexture(img, wrap, out)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateLineBrush(
    _p1: *const GpPointF, _p2: *const GpPointF, c1: u32, c2: u32, wrap: i32, out: *mut *mut GpBrush,
) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpBrush {
        kind: 3, color1: c1, color2: c2, wrap_mode: wrap, gamma: 0,
        point_count: 2, center_x: 0.0, center_y: 0.0, focus_x: 0.0, focus_y: 0.0,
    });
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateLineBrushFromRect(
    _rect: *const GpRectF, c1: u32, c2: u32, _mode: i32, wrap: i32, out: *mut *mut GpBrush,
) -> GpStatus {
    GdipCreateLineBrush(ptr::null(), ptr::null(), c1, c2, wrap, out)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateLineBrushFromRectWithAngle(
    _rect: *const GpRectF, c1: u32, c2: u32, _angle: f32, _scalable: i32, wrap: i32, out: *mut *mut GpBrush,
) -> GpStatus {
    GdipCreateLineBrush(ptr::null(), ptr::null(), c1, c2, wrap, out)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetLineBlend(_b: *mut GpBrush, _blend: *const f32, _pos: *const f32, _count: i32) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetLinePresetBlend(_b: *mut GpBrush, _cols: *const u32, _pos: *const f32, _count: i32) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetLineLinearBlend(_b: *mut GpBrush, _focus: f32, _scale: f32) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetLineSigmaBlend(_b: *mut GpBrush, _focus: f32, _scale: f32) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetLineWrapMode(b: *mut GpBrush, wrap: i32) -> GpStatus {
    if !b.is_null() { (*b).wrap_mode = wrap; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetLineGammaCorrection(b: *mut GpBrush, gamma: i32) -> GpStatus {
    if !b.is_null() { (*b).gamma = gamma; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreatePathGradient(
    _pts: *const GpPointF, count: i32, wrap: i32, out: *mut *mut GpBrush,
) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpBrush {
        kind: 4, color1: 0xFFFF_FFFF, color2: 0, wrap_mode: wrap, gamma: 0,
        point_count: count, center_x: 0.0, center_y: 0.0, focus_x: 0.0, focus_y: 0.0,
    });
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPathGradientCenterColor(b: *mut GpBrush, color: u32) -> GpStatus {
    if !b.is_null() { (*b).color1 = color; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPathGradientCenterPoint(b: *mut GpBrush, pt: *const GpPointF) -> GpStatus {
    if !b.is_null() && !pt.is_null() { (*b).center_x = (*pt).x; (*b).center_y = (*pt).y; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPathGradientSurroundColorsWithCount(
    b: *mut GpBrush, cols: *const u32, count: *mut i32,
) -> GpStatus {
    if !b.is_null() && !cols.is_null() && !count.is_null() && *count > 0 {
        (*b).color2 = *cols;
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPathGradientBlend(_b: *mut GpBrush, _blend: *const f32, _pos: *const f32, _count: i32) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPathGradientPresetBlend(_b: *mut GpBrush, _cols: *const u32, _pos: *const f32, _count: i32) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPathGradientLinearBlend(_b: *mut GpBrush, _focus: f32, _scale: f32) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPathGradientSigmaBlend(_b: *mut GpBrush, _focus: f32, _scale: f32) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPathGradientFocusScales(b: *mut GpBrush, x: f32, y: f32) -> GpStatus {
    if !b.is_null() { (*b).focus_x = x; (*b).focus_y = y; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetPathGradientGammaCorrection(b: *mut GpBrush, gamma: i32) -> GpStatus {
    if !b.is_null() { (*b).gamma = gamma; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetPathGradientPointCount(b: *const GpBrush, count: *mut i32) -> GpStatus {
    if !b.is_null() && !count.is_null() { *count = (*b).point_count; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCloneBrush(b: *const GpBrush, out: *mut *mut GpBrush) -> GpStatus {
    if b.is_null() || out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(*b);
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeleteBrush(b: *mut GpBrush) -> GpStatus {
    heap_free(b as *mut c_void);
    OK
}
}

// ============================================================================
// Path
// ============================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreatePath(fill_mode: i32, out: *mut *mut GpPath) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpPath {
        fill_mode, has_bounds: false, min_x: 0.0, min_y: 0.0, max_x: 0.0, max_y: 0.0, point_count: 0,
    });
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeletePath(p: *mut GpPath) -> GpStatus {
    heap_free(p as *mut c_void);
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipStartPathFigure(_p: *mut GpPath) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipClosePathFigure(_p: *mut GpPath) -> GpStatus { OK }
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathLine(p: *mut GpPath, x1: f32, y1: f32, x2: f32, y2: f32) -> GpStatus {
    if !p.is_null() { (*p).include_pt(x1, y1); (*p).include_pt(x2, y2); }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathLine2(p: *mut GpPath, pts: *const GpPointF, count: i32) -> GpStatus {
    if !p.is_null() && !pts.is_null() && count > 0 {
        for i in 0..(count as usize) {
            let pt = *pts.add(i);
            (*p).include_pt(pt.x, pt.y);
        }
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathArc(p: *mut GpPath, x: f32, y: f32, w: f32, h: f32, _start: f32, _sweep: f32) -> GpStatus {
    if !p.is_null() { (*p).include_rect(x, y, w, h); }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathBezier(
    p: *mut GpPath, x1: f32, y1: f32, x2: f32, y2: f32, x3: f32, y3: f32, x4: f32, y4: f32,
) -> GpStatus {
    if !p.is_null() {
        (*p).include_pt(x1, y1); (*p).include_pt(x2, y2);
        (*p).include_pt(x3, y3); (*p).include_pt(x4, y4);
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathBeziers(p: *mut GpPath, pts: *const GpPointF, count: i32) -> GpStatus {
    GdipAddPathLine2(p, pts, count)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathCurve(p: *mut GpPath, pts: *const GpPointF, count: i32) -> GpStatus {
    GdipAddPathLine2(p, pts, count)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathCurve2(p: *mut GpPath, pts: *const GpPointF, count: i32, _tension: f32) -> GpStatus {
    GdipAddPathLine2(p, pts, count)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathCurve3(
    p: *mut GpPath, pts: *const GpPointF, count: i32, _offset: i32, _segs: i32, _tension: f32,
) -> GpStatus {
    GdipAddPathLine2(p, pts, count)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathClosedCurve(p: *mut GpPath, pts: *const GpPointF, count: i32) -> GpStatus {
    GdipAddPathLine2(p, pts, count)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathClosedCurve2(p: *mut GpPath, pts: *const GpPointF, count: i32, _tension: f32) -> GpStatus {
    GdipAddPathLine2(p, pts, count)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathRectangle(p: *mut GpPath, x: f32, y: f32, w: f32, h: f32) -> GpStatus {
    if !p.is_null() { (*p).include_rect(x, y, w, h); }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathRectangles(p: *mut GpPath, rects: *const GpRectF, count: i32) -> GpStatus {
    if !p.is_null() && !rects.is_null() && count > 0 {
        for i in 0..(count as usize) {
            let r = *rects.add(i);
            (*p).include_rect(r.x, r.y, r.width, r.height);
        }
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathEllipse(p: *mut GpPath, x: f32, y: f32, w: f32, h: f32) -> GpStatus {
    if !p.is_null() { (*p).include_rect(x, y, w, h); }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathPie(p: *mut GpPath, x: f32, y: f32, w: f32, h: f32, _start: f32, _sweep: f32) -> GpStatus {
    if !p.is_null() { (*p).include_rect(x, y, w, h); }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathPolygon(p: *mut GpPath, pts: *const GpPointF, count: i32) -> GpStatus {
    GdipAddPathLine2(p, pts, count)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipAddPathString(
    p: *mut GpPath, s: *const u16, len: i32, _family: *const GpFontFamily,
    _style: i32, em_size: f32, layout: *const GpRectF, _fmt: *const GpStringFormat,
) -> GpStatus {
    if !p.is_null() {
        let n = if s.is_null() { 0 } else if len < 0 {
            let mut i = 0usize;
            while *s.add(i) != 0 { i += 1; }
            i
        } else { len as usize };
        let (ox, oy) = if !layout.is_null() { ((*layout).x, (*layout).y) } else { (0.0, 0.0) };
        let em = if em_size > 0.0 { em_size } else { 16.0 };
        (*p).include_rect(ox, oy, (n as f32) * (em * 0.6), em * 1.25);
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetPathWorldBounds(
    p: *const GpPath, bounds: *mut GpRectF, matrix: *const GpMatrix, _pen: *const GpPen,
) -> GpStatus {
    if p.is_null() || bounds.is_null() { return INVALID_PARAMETER; }
    if !(*p).has_bounds {
        *bounds = GpRectF { x: 0.0, y: 0.0, width: 0.0, height: 0.0 };
        return OK;
    }
    let (x0, y0) = if !matrix.is_null() {
        (*matrix).transform_pt((*p).min_x, (*p).min_y)
    } else {
        ((*p).min_x, (*p).min_y)
    };
    let (x1, y1) = if !matrix.is_null() {
        (*matrix).transform_pt((*p).max_x, (*p).max_y)
    } else {
        ((*p).max_x, (*p).max_y)
    };
    let lx = if x0 < x1 { x0 } else { x1 };
    let ly = if y0 < y1 { y0 } else { y1 };
    *bounds = GpRectF { x: lx, y: ly, width: (x1 - x0).abs(), height: (y1 - y0).abs() };
    OK
}
}

// ============================================================================
// Region
// ============================================================================

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateRegion(out: *mut *mut GpRegion) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpRegion {
        bounds: GpRectF { x: 0.0, y: 0.0, width: 0.0, height: 0.0 },
        infinite: true,
    });
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateRegionRectI(rect: *const GpRectI, out: *mut *mut GpRegion) -> GpStatus {
    if rect.is_null() || out.is_null() { return INVALID_PARAMETER; }
    let r = *rect;
    *out = alloc_struct(GpRegion {
        bounds: GpRectF { x: r.x as f32, y: r.y as f32, width: r.width as f32, height: r.height as f32 },
        infinite: false,
    });
    if (*out).is_null() { OUT_OF_MEMORY } else { OK }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeleteRegion(r: *mut GpRegion) -> GpStatus {
    heap_free(r as *mut c_void);
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetRegionBounds(r: *const GpRegion, _g: *const GpGraphics, out: *mut GpRectF) -> GpStatus {
    if r.is_null() || out.is_null() { return INVALID_PARAMETER; }
    *out = (*r).bounds;
    OK
}
}

// ============================================================================
// FontCollection / FontFamily / Font / StringFormat
// ============================================================================

unsafe fn make_font_family_ascii(s: &[u8]) -> *mut GpFontFamily {
    let mut name = [0u16; 64];
    let n = s.len().min(63);
    for i in 0..n {
        name[i] = s[i] as u16;
    }
    alloc_struct(GpFontFamily { name })
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipNewInstalledFontCollection(out: *mut *mut GpFontCollection) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    let mut col = GpFontCollection { family_count: 1, families: [ptr::null_mut(); 16] };
    col.families[0] = make_font_family_ascii(b"MS Gothic");
    *out = alloc_struct(col);
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipNewPrivateFontCollection(out: *mut *mut GpFontCollection) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpFontCollection { family_count: 0, families: [ptr::null_mut(); 16] });
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeletePrivateFontCollection(col: *mut *mut GpFontCollection) -> GpStatus {
    if !col.is_null() && !(*col).is_null() {
        heap_free(*col as *mut c_void);
        *col = ptr::null_mut();
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipPrivateAddFontFile(col: *mut GpFontCollection, _filename: *const u16) -> GpStatus {
    if !col.is_null() && ((*col).family_count as usize) < 16 {
        let idx = (*col).family_count as usize;
        (*col).families[idx] = make_font_family_ascii(b"MS Gothic");
        (*col).family_count += 1;
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipPrivateAddMemoryFont(col: *mut GpFontCollection, _mem: *const c_void, _len: i32) -> GpStatus {
    GdipPrivateAddFontFile(col, ptr::null())
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetFontCollectionFamilyCount(col: *const GpFontCollection, count: *mut i32) -> GpStatus {
    if !count.is_null() {
        *count = if col.is_null() { 0 } else { (*col).family_count };
    }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetFontCollectionFamilyList(
    col: *const GpFontCollection, num_sought: i32, list: *mut *mut GpFontFamily, num_found: *mut i32,
) -> GpStatus {
    if col.is_null() || list.is_null() || num_sought <= 0 {
        if !num_found.is_null() { *num_found = 0; }
        return OK;
    }
    let n = ((*col).family_count).min(num_sought).max(0) as usize;
    for i in 0..n {
        *list.add(i) = (*col).families[i];
    }
    if !num_found.is_null() { *num_found = n as i32; }
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateFontFamilyFromName(
    name: *const u16, _col: *const GpFontCollection, out: *mut *mut GpFontFamily,
) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    let mut buf = [0u16; 64];
    if !name.is_null() {
        let mut i = 0usize;
        while i < 63 && *name.add(i) != 0 {
            buf[i] = *name.add(i);
            i += 1;
        }
    }
    *out = alloc_struct(GpFontFamily { name: buf });
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCloneFontFamily(fam: *const GpFontFamily, out: *mut *mut GpFontFamily) -> GpStatus {
    if fam.is_null() || out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpFontFamily { name: (*fam).name });
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeleteFontFamily(fam: *mut GpFontFamily) -> GpStatus {
    heap_free(fam as *mut c_void);
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipGetFamilyName(fam: *const GpFontFamily, name: *mut u16, _lang: u16) -> GpStatus {
    if fam.is_null() || name.is_null() { return INVALID_PARAMETER; }
    for i in 0..32 {
        *name.add(i) = (*fam).name[i];
        if (*fam).name[i] == 0 { break; }
    }
    *name.add(31) = 0;
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCreateFont(
    fam: *mut GpFontFamily, em_size: f32, style: i32, unit: i32, out: *mut *mut GpFont,
) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpFont { family: fam, em_size, style, unit });
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeleteFont(font: *mut GpFont) -> GpStatus {
    heap_free(font as *mut c_void);
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipStringFormatGetGenericDefault(out: *mut *mut GpStringFormat) -> GpStatus {
    if out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(GpStringFormat {
        flags: 0, lang: 0, range_count: 0, ranges: [CharacterRange { first: 0, length: 0 }; 32],
    });
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipCloneStringFormat(fmt: *const GpStringFormat, out: *mut *mut GpStringFormat) -> GpStatus {
    if fmt.is_null() || out.is_null() { return INVALID_PARAMETER; }
    *out = alloc_struct(*fmt);
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipDeleteStringFormat(fmt: *mut GpStringFormat) -> GpStatus {
    heap_free(fmt as *mut c_void);
    OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn GdipSetStringFormatMeasurableCharacterRanges(
    fmt: *mut GpStringFormat, count: i32, ranges: *const CharacterRange,
) -> GpStatus {
    if !fmt.is_null() && !ranges.is_null() && count >= 0 {
        let n = (count as usize).min(32);
        (*fmt).range_count = n as i32;
        for i in 0..n {
            (*fmt).ranges[i] = *ranges.add(i);
        }
    }
    OK
}
}

// ============================================================================
// Despachador de símbolos GDI+
// ============================================================================

#[inline(always)]
fn fa(p: *const ()) -> usize {
    p as usize
}

pub fn resolve_gdiplus_symbol(name: &[u8]) -> usize {
    match name {
        b"GdiplusStartup" => fa(GdiplusStartup as *const ()),
        b"GdiplusShutdown" => fa(GdiplusShutdown as *const ()),
        b"GdipAlloc" => fa(GdipAlloc as *const ()),
        b"GdipFree" => fa(GdipFree as *const ()),
        b"GdipCreateMatrix" => fa(GdipCreateMatrix as *const ()),
        b"GdipCreateMatrix2" => fa(GdipCreateMatrix2 as *const ()),
        b"GdipCreateMatrix3" => fa(GdipCreateMatrix3 as *const ()),
        b"GdipDeleteMatrix" => fa(GdipDeleteMatrix as *const ()),
        b"GdipGetMatrixElements" => fa(GdipGetMatrixElements as *const ()),
        b"GdipSetMatrixElements" => fa(GdipSetMatrixElements as *const ()),
        b"GdipMultiplyMatrix" => fa(GdipMultiplyMatrix as *const ()),
        b"GdipTranslateMatrix" => fa(GdipTranslateMatrix as *const ()),
        b"GdipScaleMatrix" => fa(GdipScaleMatrix as *const ()),
        b"GdipRotateMatrix" => fa(GdipRotateMatrix as *const ()),
        b"GdipShearMatrix" => fa(GdipShearMatrix as *const ()),
        b"GdipInvertMatrix" => fa(GdipInvertMatrix as *const ()),
        b"GdipIsMatrixIdentity" => fa(GdipIsMatrixIdentity as *const ()),
        b"GdipIsMatrixInvertible" => fa(GdipIsMatrixInvertible as *const ()),
        b"GdipIsMatrixEqual" => fa(GdipIsMatrixEqual as *const ()),
        b"GdipTransformMatrixPoints" => fa(GdipTransformMatrixPoints as *const ()),
        b"GdipCreateBitmapFromScan0" => fa(GdipCreateBitmapFromScan0 as *const ()),
        b"GdipDisposeImage" => fa(GdipDisposeImage as *const ()),
        b"GdipCloneImage" => fa(GdipCloneImage as *const ()),
        b"GdipLoadImageFromStream" => fa(GdipLoadImageFromStream as *const ()),
        b"GdipGetImageWidth" => fa(GdipGetImageWidth as *const ()),
        b"GdipGetImageHeight" => fa(GdipGetImageHeight as *const ()),
        b"GdipGetImagePixelFormat" => fa(GdipGetImagePixelFormat as *const ()),
        b"GdipGetImageType" => fa(GdipGetImageType as *const ()),
        b"GdipGetImageFlags" => fa(GdipGetImageFlags as *const ()),
        b"GdipGetImageBounds" => fa(GdipGetImageBounds as *const ()),
        b"GdipGetImageHorizontalResolution" => fa(GdipGetImageHorizontalResolution as *const ()),
        b"GdipGetImageVerticalResolution" => fa(GdipGetImageVerticalResolution as *const ()),
        b"GdipImageRotateFlip" => fa(GdipImageRotateFlip as *const ()),
        b"GdipGetImageGraphicsContext" => fa(GdipGetImageGraphicsContext as *const ()),
        b"GdipDeleteGraphics" => fa(GdipDeleteGraphics as *const ()),
        b"GdipGraphicsClear" => fa(GdipGraphicsClear as *const ()),
        b"GdipSetCompositingMode" => fa(GdipSetCompositingMode as *const ()),
        b"GdipSetSmoothingMode" => fa(GdipSetSmoothingMode as *const ()),
        b"GdipSetTextRenderingHint" => fa(GdipSetTextRenderingHint as *const ()),
        b"GdipSetWorldTransform" => fa(GdipSetWorldTransform as *const ()),
        b"GdipResetWorldTransform" => fa(GdipResetWorldTransform as *const ()),
        b"GdipMultiplyWorldTransform" => fa(GdipMultiplyWorldTransform as *const ()),
        b"GdipBeginContainer2" => fa(GdipBeginContainer2 as *const ()),
        b"GdipEndContainer" => fa(GdipEndContainer as *const ()),
        b"GdipSetClipRegion" => fa(GdipSetClipRegion as *const ()),
        b"GdipDrawImageRect" => fa(GdipDrawImageRect as *const ()),
        b"GdipDrawImagePointsRect" => fa(GdipDrawImagePointsRect as *const ()),
        b"GdipDrawPath" => fa(GdipDrawPath as *const ()),
        b"GdipFillPath" => fa(GdipFillPath as *const ()),
        b"GdipDrawString" => fa(GdipDrawString as *const ()),
        b"GdipMeasureString" => fa(GdipMeasureString as *const ()),
        b"GdipMeasureCharacterRanges" => fa(GdipMeasureCharacterRanges as *const ()),
        b"GdipRecordMetafileStream" => fa(GdipRecordMetafileStream as *const ()),
        b"GdipCreatePen1" => fa(GdipCreatePen1 as *const ()),
        b"GdipCreatePen2" => fa(GdipCreatePen2 as *const ()),
        b"GdipClonePen" => fa(GdipClonePen as *const ()),
        b"GdipDeletePen" => fa(GdipDeletePen as *const ()),
        b"GdipSetPenWidth" => fa(GdipSetPenWidth as *const ()),
        b"GdipSetPenMode" => fa(GdipSetPenMode as *const ()),
        b"GdipSetPenStartCap" => fa(GdipSetPenStartCap as *const ()),
        b"GdipSetPenEndCap" => fa(GdipSetPenEndCap as *const ()),
        b"GdipSetPenCustomStartCap" => fa(GdipSetPenCustomStartCap as *const ()),
        b"GdipSetPenCustomEndCap" => fa(GdipSetPenCustomEndCap as *const ()),
        b"GdipSetPenLineJoin" => fa(GdipSetPenLineJoin as *const ()),
        b"GdipSetPenMiterLimit" => fa(GdipSetPenMiterLimit as *const ()),
        b"GdipSetPenDashStyle" => fa(GdipSetPenDashStyle as *const ()),
        b"GdipSetPenDashOffset" => fa(GdipSetPenDashOffset as *const ()),
        b"GdipSetPenDashArray" => fa(GdipSetPenDashArray as *const ()),
        b"GdipSetPenDashCap197819" => fa(GdipSetPenDashCap197819 as *const ()),
        b"GdipSetPenCompoundArray" => fa(GdipSetPenCompoundArray as *const ()),
        b"GdipCreateAdjustableArrowCap" => fa(GdipCreateAdjustableArrowCap as *const ()),
        b"GdipSetAdjustableArrowCapMiddleInset" => fa(GdipSetAdjustableArrowCapMiddleInset as *const ()),
        b"GdipDeleteCustomLineCap" => fa(GdipDeleteCustomLineCap as *const ()),
        b"GdipCreateSolidFill" => fa(GdipCreateSolidFill as *const ()),
        b"GdipCreateHatchBrush" => fa(GdipCreateHatchBrush as *const ()),
        b"GdipCreateTexture" => fa(GdipCreateTexture as *const ()),
        b"GdipCreateTexture2" => fa(GdipCreateTexture2 as *const ()),
        b"GdipCreateLineBrush" => fa(GdipCreateLineBrush as *const ()),
        b"GdipCreateLineBrushFromRect" => fa(GdipCreateLineBrushFromRect as *const ()),
        b"GdipCreateLineBrushFromRectWithAngle" => fa(GdipCreateLineBrushFromRectWithAngle as *const ()),
        b"GdipSetLineBlend" => fa(GdipSetLineBlend as *const ()),
        b"GdipSetLinePresetBlend" => fa(GdipSetLinePresetBlend as *const ()),
        b"GdipSetLineLinearBlend" => fa(GdipSetLineLinearBlend as *const ()),
        b"GdipSetLineSigmaBlend" => fa(GdipSetLineSigmaBlend as *const ()),
        b"GdipSetLineWrapMode" => fa(GdipSetLineWrapMode as *const ()),
        b"GdipSetLineGammaCorrection" => fa(GdipSetLineGammaCorrection as *const ()),
        b"GdipCreatePathGradient" => fa(GdipCreatePathGradient as *const ()),
        b"GdipSetPathGradientCenterColor" => fa(GdipSetPathGradientCenterColor as *const ()),
        b"GdipSetPathGradientCenterPoint" => fa(GdipSetPathGradientCenterPoint as *const ()),
        b"GdipSetPathGradientSurroundColorsWithCount" => fa(GdipSetPathGradientSurroundColorsWithCount as *const ()),
        b"GdipSetPathGradientBlend" => fa(GdipSetPathGradientBlend as *const ()),
        b"GdipSetPathGradientPresetBlend" => fa(GdipSetPathGradientPresetBlend as *const ()),
        b"GdipSetPathGradientLinearBlend" => fa(GdipSetPathGradientLinearBlend as *const ()),
        b"GdipSetPathGradientSigmaBlend" => fa(GdipSetPathGradientSigmaBlend as *const ()),
        b"GdipSetPathGradientFocusScales" => fa(GdipSetPathGradientFocusScales as *const ()),
        b"GdipSetPathGradientGammaCorrection" => fa(GdipSetPathGradientGammaCorrection as *const ()),
        b"GdipGetPathGradientPointCount" => fa(GdipGetPathGradientPointCount as *const ()),
        b"GdipCloneBrush" => fa(GdipCloneBrush as *const ()),
        b"GdipDeleteBrush" => fa(GdipDeleteBrush as *const ()),
        b"GdipCreatePath" => fa(GdipCreatePath as *const ()),
        b"GdipDeletePath" => fa(GdipDeletePath as *const ()),
        b"GdipStartPathFigure" => fa(GdipStartPathFigure as *const ()),
        b"GdipClosePathFigure" => fa(GdipClosePathFigure as *const ()),
        b"GdipAddPathLine" => fa(GdipAddPathLine as *const ()),
        b"GdipAddPathLine2" => fa(GdipAddPathLine2 as *const ()),
        b"GdipAddPathArc" => fa(GdipAddPathArc as *const ()),
        b"GdipAddPathBezier" => fa(GdipAddPathBezier as *const ()),
        b"GdipAddPathBeziers" => fa(GdipAddPathBeziers as *const ()),
        b"GdipAddPathCurve" => fa(GdipAddPathCurve as *const ()),
        b"GdipAddPathCurve2" => fa(GdipAddPathCurve2 as *const ()),
        b"GdipAddPathCurve3" => fa(GdipAddPathCurve3 as *const ()),
        b"GdipAddPathClosedCurve" => fa(GdipAddPathClosedCurve as *const ()),
        b"GdipAddPathClosedCurve2" => fa(GdipAddPathClosedCurve2 as *const ()),
        b"GdipAddPathRectangle" => fa(GdipAddPathRectangle as *const ()),
        b"GdipAddPathRectangles" => fa(GdipAddPathRectangles as *const ()),
        b"GdipAddPathEllipse" => fa(GdipAddPathEllipse as *const ()),
        b"GdipAddPathPie" => fa(GdipAddPathPie as *const ()),
        b"GdipAddPathPolygon" => fa(GdipAddPathPolygon as *const ()),
        b"GdipAddPathString" => fa(GdipAddPathString as *const ()),
        b"GdipGetPathWorldBounds" => fa(GdipGetPathWorldBounds as *const ()),
        b"GdipCreateRegion" => fa(GdipCreateRegion as *const ()),
        b"GdipCreateRegionRectI" => fa(GdipCreateRegionRectI as *const ()),
        b"GdipDeleteRegion" => fa(GdipDeleteRegion as *const ()),
        b"GdipGetRegionBounds" => fa(GdipGetRegionBounds as *const ()),
        b"GdipNewInstalledFontCollection" => fa(GdipNewInstalledFontCollection as *const ()),
        b"GdipNewPrivateFontCollection" => fa(GdipNewPrivateFontCollection as *const ()),
        b"GdipDeletePrivateFontCollection" => fa(GdipDeletePrivateFontCollection as *const ()),
        b"GdipPrivateAddFontFile" => fa(GdipPrivateAddFontFile as *const ()),
        b"GdipPrivateAddMemoryFont" => fa(GdipPrivateAddMemoryFont as *const ()),
        b"GdipGetFontCollectionFamilyCount" => fa(GdipGetFontCollectionFamilyCount as *const ()),
        b"GdipGetFontCollectionFamilyList" => fa(GdipGetFontCollectionFamilyList as *const ()),
        b"GdipCreateFontFamilyFromName" => fa(GdipCreateFontFamilyFromName as *const ()),
        b"GdipCloneFontFamily" => fa(GdipCloneFontFamily as *const ()),
        b"GdipDeleteFontFamily" => fa(GdipDeleteFontFamily as *const ()),
        b"GdipGetFamilyName" => fa(GdipGetFamilyName as *const ()),
        b"GdipCreateFont" => fa(GdipCreateFont as *const ()),
        b"GdipDeleteFont" => fa(GdipDeleteFont as *const ()),
        b"GdipStringFormatGetGenericDefault" => fa(GdipStringFormatGetGenericDefault as *const ()),
        b"GdipCloneStringFormat" => fa(GdipCloneStringFormat as *const ()),
        b"GdipDeleteStringFormat" => fa(GdipDeleteStringFormat as *const ()),
        b"GdipSetStringFormatMeasurableCharacterRanges" => fa(GdipSetStringFormatMeasurableCharacterRanges as *const ()),
        _ => 0,
    }
}
