// ===========================================================================
// Wrappers explícitos `extern "win64"` para funciones OpenGL que mezclan
// argumentos enteros y flotantes (donde win64 pone floats en xmm1..xmm3 y
// sysv64 los espera en xmm0..xmm3).
// ===========================================================================

cole_sys::cole_winapi! {
pub unsafe fn cole_glUniform1f(location: i32, v0: f32) {
    let p = lookup_raw_linux_gl(b"glUniform1f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f32) = core::mem::transmute(p);
        f(location, v0);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glUniform2f(location: i32, v0: f32, v1: f32) {
    let p = lookup_raw_linux_gl(b"glUniform2f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f32, f32) = core::mem::transmute(p);
        f(location, v0, v1);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glUniform3f(location: i32, v0: f32, v1: f32, v2: f32) {
    let p = lookup_raw_linux_gl(b"glUniform3f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f32, f32, f32) = core::mem::transmute(p);
        f(location, v0, v1, v2);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glUniform4f(location: i32, v0: f32, v1: f32, v2: f32, v3: f32) {
    let p = lookup_raw_linux_gl(b"glUniform4f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f32, f32, f32, f32) = core::mem::transmute(p);
        f(location, v0, v1, v2, v3);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glTexParameterf(target: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glTexParameterf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(target, pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glSamplerParameterf(sampler: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glSamplerParameterf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(sampler, pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glClearBufferfi(
    buffer: u32,
    drawbuffer: i32,
    depth: f32,
    stencil: i32,
) {
    let p = lookup_raw_linux_gl(b"glClearBufferfi\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, i32, f32, i32) = core::mem::transmute(p);
        f(buffer, drawbuffer, depth, stencil);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glVertexAttrib1f(index: u32, x: f32) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib1f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(index, x);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glVertexAttrib2f(index: u32, x: f32, y: f32) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib2f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32, f32) = core::mem::transmute(p);
        f(index, x, y);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glVertexAttrib3f(index: u32, x: f32, y: f32, z: f32) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib3f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32, f32, f32) = core::mem::transmute(p);
        f(index, x, y, z);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glVertexAttrib4f(index: u32, x: f32, y: f32, z: f32, w: f32) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib4f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32, f32, f32, f32) = core::mem::transmute(p);
        f(index, x, y, z, w);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glOrtho(
    left: f64,
    right: f64,
    bottom: f64,
    top: f64,
    near_val: f64,
    far_val: f64,
) {
    let p = lookup_raw_linux_gl(b"glOrtho\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(f64, f64, f64, f64, f64, f64) = core::mem::transmute(p);
        f(left, right, bottom, top, near_val, far_val);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glFrustum(
    left: f64,
    right: f64,
    bottom: f64,
    top: f64,
    near_val: f64,
    far_val: f64,
) {
    let p = lookup_raw_linux_gl(b"glFrustum\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(f64, f64, f64, f64, f64, f64) = core::mem::transmute(p);
        f(left, right, bottom, top, near_val, far_val);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glPixelStoref(pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glPixelStoref\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glPointParameterf(pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glPointParameterf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glLightf(light: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glLightf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(light, pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glLightModelf(pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glLightModelf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glMaterialf(face: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glMaterialf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(face, pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glTexEnvf(target: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glTexEnvf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(target, pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glTexGenf(coord: u32, pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glTexGenf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f32) = core::mem::transmute(p);
        f(coord, pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glTexGend(coord: u32, pname: u32, param: f64) {
    let p = lookup_raw_linux_gl(b"glTexGend\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, u32, f64) = core::mem::transmute(p);
        f(coord, pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glFogf(pname: u32, param: f32) {
    let p = lookup_raw_linux_gl(b"glFogf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(pname, param);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glAlphaFunc(func: u32, ref_val: f32) {
    let p = lookup_raw_linux_gl(b"glAlphaFunc\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32) = core::mem::transmute(p);
        f(func, ref_val);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glSampleCoverage(value: f32, invert: u8) {
    let p = lookup_raw_linux_gl(b"glSampleCoverage\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(f32, u8) = core::mem::transmute(p);
        f(value, invert);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glUniform1d(location: i32, x: f64) {
    let p = lookup_raw_linux_gl(b"glUniform1d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f64) = core::mem::transmute(p);
        f(location, x);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glUniform2d(location: i32, x: f64, y: f64) {
    let p = lookup_raw_linux_gl(b"glUniform2d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f64, f64) = core::mem::transmute(p);
        f(location, x, y);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glUniform3d(location: i32, x: f64, y: f64, z: f64) {
    let p = lookup_raw_linux_gl(b"glUniform3d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f64, f64, f64) = core::mem::transmute(p);
        f(location, x, y, z);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glUniform4d(location: i32, x: f64, y: f64, z: f64, w: f64) {
    let p = lookup_raw_linux_gl(b"glUniform4d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(i32, f64, f64, f64, f64) = core::mem::transmute(p);
        f(location, x, y, z, w);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glVertexAttrib1d(index: u32, x: f64) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib1d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f64) = core::mem::transmute(p);
        f(index, x);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glVertexAttrib2d(index: u32, x: f64, y: f64) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib2d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f64, f64) = core::mem::transmute(p);
        f(index, x, y);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glVertexAttrib3d(index: u32, x: f64, y: f64, z: f64) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib3d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f64, f64, f64) = core::mem::transmute(p);
        f(index, x, y, z);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glVertexAttrib4d(index: u32, x: f64, y: f64, z: f64, w: f64) {
    let p = lookup_raw_linux_gl(b"glVertexAttrib4d\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f64, f64, f64, f64) = core::mem::transmute(p);
        f(index, x, y, z, w);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glProgramUniform1f(program: u32, location: i32, v0: f32) {
    let p = lookup_raw_linux_gl(b"glProgramUniform1f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, i32, f32) = core::mem::transmute(p);
        f(program, location, v0);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glProgramUniform2f(program: u32, location: i32, v0: f32, v1: f32) {
    let p = lookup_raw_linux_gl(b"glProgramUniform2f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, i32, f32, f32) = core::mem::transmute(p);
        f(program, location, v0, v1);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glProgramUniform3f(
    program: u32,
    location: i32,
    v0: f32,
    v1: f32,
    v2: f32,
) {
    let p = lookup_raw_linux_gl(b"glProgramUniform3f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, i32, f32, f32, f32) = core::mem::transmute(p);
        f(program, location, v0, v1, v2);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glProgramUniform4f(
    program: u32,
    location: i32,
    v0: f32,
    v1: f32,
    v2: f32,
    v3: f32,
) {
    let p = lookup_raw_linux_gl(b"glProgramUniform4f\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, i32, f32, f32, f32, f32) = core::mem::transmute(p);
        f(program, location, v0, v1, v2, v3);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glViewportIndexedf(
    index: u32,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
) {
    let p = lookup_raw_linux_gl(b"glViewportIndexedf\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f32, f32, f32, f32) = core::mem::transmute(p);
        f(index, x, y, w, h);
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_glDepthRangeIndexed(index: u32, n: f64, f_val: f64) {
    let p = lookup_raw_linux_gl(b"glDepthRangeIndexed\0".as_ptr());
    if p != 0 {
        let f: unsafe extern "C" fn(u32, f64, f64) = core::mem::transmute(p);
        f(index, n, f_val);
    }
}
}


#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

unsafe fn resolve_gl_or_wgl_slice(name: &[u8]) -> usize {
    // 1. Si es un símbolo Vulkan (`vk*`), resolver contra el subsistema `vulkan-1.dll`
    if name.starts_with(b"vk") {
        let custom = lookup_vk_custom_interceptor(name);
        if custom != 0 {
            return custom;
        }
        if name.len() < 127 {
            let mut cbuf = [0u8; 128];
            cbuf[..name.len()].copy_from_slice(name);
            cbuf[name.len()] = 0;
            let sysv = lookup_raw_vk_instance(ptr::null_mut(), cbuf.as_ptr());
            if sysv != 0 {
                return wrap_sysv64_to_win64(sysv);
            }
        }
        return 0;
    }

    match name {
        b"wglCreateContext" => return fn_addr(wglCreateContext as *const ()),
        b"wglCreateContextAttribsARB" => return fn_addr(wglCreateContextAttribsARB as *const ()),
        b"wglDeleteContext" => return fn_addr(wglDeleteContext as *const ()),
        b"wglMakeCurrent" => return fn_addr(wglMakeCurrent as *const ()),
        b"wglGetCurrentContext" => return fn_addr(wglGetCurrentContext as *const ()),
        b"wglGetCurrentDC" => return fn_addr(wglGetCurrentDC as *const ()),
        b"wglGetProcAddress" => return fn_addr(wglGetProcAddress as *const ()),
        b"wglShareLists" => return fn_addr(wglShareLists as *const ()),
        b"wglSwapBuffers" => return fn_addr(wglSwapBuffers as *const ()),
        b"wglSwapIntervalEXT" => return fn_addr(wglSwapIntervalEXT as *const ()),
        b"wglGetSwapIntervalEXT" => return fn_addr(wglGetSwapIntervalEXT as *const ()),
        b"wglGetExtensionsStringARB" => return fn_addr(wglGetExtensionsStringARB as *const ()),
        b"wglGetExtensionsStringEXT" => return fn_addr(wglGetExtensionsStringEXT as *const ()),
        b"wglChoosePixelFormatARB" => return fn_addr(wglChoosePixelFormatARB as *const ()),
        b"wglGetPixelFormatAttribivARB" => {
            return fn_addr(wglGetPixelFormatAttribivARB as *const ())
        }

        // Mixed int + float OpenGL functions
        b"glUniform1f" => return fn_addr(cole_glUniform1f as *const ()),
        b"glUniform2f" => return fn_addr(cole_glUniform2f as *const ()),
        b"glUniform3f" => return fn_addr(cole_glUniform3f as *const ()),
        b"glUniform4f" => return fn_addr(cole_glUniform4f as *const ()),
        b"glTexParameterf" => return fn_addr(cole_glTexParameterf as *const ()),
        b"glSamplerParameterf" => return fn_addr(cole_glSamplerParameterf as *const ()),
        b"glClearBufferfi" => return fn_addr(cole_glClearBufferfi as *const ()),
        b"glVertexAttrib1f" => return fn_addr(cole_glVertexAttrib1f as *const ()),
        b"glVertexAttrib2f" => return fn_addr(cole_glVertexAttrib2f as *const ()),
        b"glVertexAttrib3f" => return fn_addr(cole_glVertexAttrib3f as *const ()),
        b"glVertexAttrib4f" | b"glVertexAttrib4fARB" => return fn_addr(cole_glVertexAttrib4f as *const ()),
        b"glUniform1fARB" => return fn_addr(cole_glUniform1f as *const ()),
        b"glUniform2fARB" => return fn_addr(cole_glUniform2f as *const ()),
        b"glUniform3fARB" => return fn_addr(cole_glUniform3f as *const ()),
        b"glUniform4fARB" => return fn_addr(cole_glUniform4f as *const ()),
        b"glVertexAttrib1fARB" => return fn_addr(cole_glVertexAttrib1f as *const ()),
        b"glVertexAttrib2fARB" => return fn_addr(cole_glVertexAttrib2f as *const ()),
        b"glVertexAttrib3fARB" => return fn_addr(cole_glVertexAttrib3f as *const ()),
        b"glOrtho" => return fn_addr(cole_glOrtho as *const ()),
        b"glFrustum" => return fn_addr(cole_glFrustum as *const ()),
        b"glPixelStoref" => return fn_addr(cole_glPixelStoref as *const ()),
        b"glPointParameterf" | b"glPointParameterfARB" | b"glPointParameterfEXT" => {
            return fn_addr(cole_glPointParameterf as *const ())
        }
        b"glLightf" => return fn_addr(cole_glLightf as *const ()),
        b"glLightModelf" => return fn_addr(cole_glLightModelf as *const ()),
        b"glMaterialf" => return fn_addr(cole_glMaterialf as *const ()),
        b"glTexEnvf" => return fn_addr(cole_glTexEnvf as *const ()),
        b"glTexGenf" => return fn_addr(cole_glTexGenf as *const ()),
        b"glTexGend" => return fn_addr(cole_glTexGend as *const ()),
        b"glFogf" => return fn_addr(cole_glFogf as *const ()),
        b"glAlphaFunc" => return fn_addr(cole_glAlphaFunc as *const ()),
        b"glSampleCoverage" | b"glSampleCoverageARB" => {
            return fn_addr(cole_glSampleCoverage as *const ())
        }
        b"glUniform1d" => return fn_addr(cole_glUniform1d as *const ()),
        b"glUniform2d" => return fn_addr(cole_glUniform2d as *const ()),
        b"glUniform3d" => return fn_addr(cole_glUniform3d as *const ()),
        b"glUniform4d" => return fn_addr(cole_glUniform4d as *const ()),
        b"glVertexAttrib1d" => return fn_addr(cole_glVertexAttrib1d as *const ()),
        b"glVertexAttrib2d" => return fn_addr(cole_glVertexAttrib2d as *const ()),
        b"glVertexAttrib3d" => return fn_addr(cole_glVertexAttrib3d as *const ()),
        b"glVertexAttrib4d" => return fn_addr(cole_glVertexAttrib4d as *const ()),
        b"glProgramUniform1f" | b"glProgramUniform1fEXT" => {
            return fn_addr(cole_glProgramUniform1f as *const ())
        }
        b"glProgramUniform2f" | b"glProgramUniform2fEXT" => {
            return fn_addr(cole_glProgramUniform2f as *const ())
        }
        b"glProgramUniform3f" | b"glProgramUniform3fEXT" => {
            return fn_addr(cole_glProgramUniform3f as *const ())
        }
        b"glProgramUniform4f" | b"glProgramUniform4fEXT" => {
            return fn_addr(cole_glProgramUniform4f as *const ())
        }
        b"glViewportIndexedf" => return fn_addr(cole_glViewportIndexedf as *const ()),
        b"glDepthRangeIndexed" => return fn_addr(cole_glDepthRangeIndexed as *const ()),
        _ => {}
    }

    if name.len() >= 127 {
        return 0;
    }
    let mut cbuf = [0u8; 128];
    cbuf[..name.len()].copy_from_slice(name);
    cbuf[name.len()] = 0;

    let sysv = lookup_raw_linux_gl(cbuf.as_ptr());
    if sysv != 0 {
        return wrap_sysv64_to_win64(sysv);
    }
    0
}

cole_sys::cole_winapi! {
pub unsafe fn wglGetProcAddress(lpsz_proc: *const u8) -> *mut c_void {
    gl_log("-> wglGetProcAddress");
    if lpsz_proc.is_null() {
        return ptr::null_mut();
    }
    let mut len = 0usize;
    while len < 127 && *lpsz_proc.add(len) != 0 {
        len += 1;
    }
    if len == 0 {
        return ptr::null_mut();
    }
    let slice = core::slice::from_raw_parts(lpsz_proc, len);
    resolve_gl_or_wgl_slice(slice) as *mut c_void
}
}

/// Punto de entrada exportado por `libcole-gl.so` para `ld-gnu-coledll.so`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_gl_resolve_symbol(name_ptr: *const u8, name_len: usize) -> usize {
    if name_ptr.is_null() || name_len == 0 {
        return 0;
    }
    let name = core::slice::from_raw_parts(name_ptr, name_len);
    resolve_gl_or_wgl_slice(name)
}

