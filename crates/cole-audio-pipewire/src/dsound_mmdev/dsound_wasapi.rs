cole_sys::cole_winapi! {
unsafe fn ds_buf_unlock(
    this: *mut DSoundBufferObj,
    pv1: *const c_void,
    dw1: u32,
    pv2: *const c_void,
    dw2: u32,
) -> i32 {
    if !(*this).pa_stream.is_null() {
        if let Some(pa_write) = *PA_WRITE.get() {
            let mut err = 0i32;
            if !pv1.is_null() && dw1 > 0 {
                let _ = pa_write((*this).pa_stream, pv1, dw1 as usize, &mut err);
            }
            if !pv2.is_null() && dw2 > 0 {
                let _ = pa_write((*this).pa_stream, pv2, dw2 as usize, &mut err);
            }
        }
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_play(
    this: *mut DSoundBufferObj,
    _r1: u32,
    _prio: u32,
    _flags: u32,
) -> i32 {
    if !(*this).playing {
        (*this).playing = true;
        (*this).start_ms = monotonic_ms();
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_stop(this: *mut DSoundBufferObj) -> i32 {
    (*this).playing = false;
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_ok(_this: *mut DSoundBufferObj) -> i32 {
    0
}
}

static DS_BUF_VTBL: SyncCell<[usize; 22]> = SyncCell::new([0; 22]);
static DS_VTBL: SyncCell<[usize; 12]> = SyncCell::new([0; 12]);
static DS_INIT: AtomicI32 = AtomicI32::new(0);

unsafe fn init_ds_vtbls() {
    if DS_INIT.load(Ordering::Acquire) == 0 {
        let b = &mut *DS_BUF_VTBL.get();
        b[0] = ds_qi as *const () as usize;
        b[1] = ds_addref as *const () as usize;
        b[2] = ds_release as *const () as usize;
        b[3] = ds_buf_get_caps as *const () as usize;
        b[4] = ds_buf_get_current_pos as *const () as usize;
        b[5] = ds_buf_get_format as *const () as usize;
        b[6] = ds_buf_get_zero as *const () as usize;
        b[7] = ds_buf_get_zero as *const () as usize;
        b[8] = ds_buf_get_freq as *const () as usize;
        b[9] = ds_buf_get_status as *const () as usize;
        b[10] = ds_buf_ok as *const () as usize;
        b[11] = ds_buf_lock as *const () as usize;
        b[12] = ds_buf_play as *const () as usize;
        b[13] = ds_buf_ok as *const () as usize;
        b[14] = ds_buf_ok as *const () as usize;
        b[15] = ds_buf_ok as *const () as usize;
        b[16] = ds_buf_ok as *const () as usize;
        b[17] = ds_buf_ok as *const () as usize;
        b[18] = ds_buf_stop as *const () as usize;
        b[19] = ds_buf_unlock as *const () as usize;
        b[20] = ds_buf_ok as *const () as usize;
        b[21] = ds_buf_ok as *const () as usize;

        let d = &mut *DS_VTBL.get();
        d[0] = ds_qi as *const () as usize;
        d[1] = ds_addref as *const () as usize;
        d[2] = ds_release as *const () as usize;
        d[3] = ds_create_sound_buffer as *const () as usize;
        d[4] = ds_get_caps as *const () as usize;
        d[5] = ds_duplicate_buffer as *const () as usize;
        d[6] = ds_buf_ok as *const () as usize;
        d[7] = ds_buf_ok as *const () as usize;
        d[8] = ds_get_speaker_config as *const () as usize;
        d[9] = ds_buf_ok as *const () as usize;
        d[10] = ds_buf_ok as *const () as usize;
        d[11] = ds_verify_cert as *const () as usize;
        DS_INIT.store(1, Ordering::Release);
    }
}

cole_sys::cole_winapi! {
unsafe fn ds_create_sound_buffer(
    _this: *mut DSoundObj,
    p_desc: *const DSBufferDesc,
    pp_buf: *mut *mut c_void,
    _outer: *mut c_void,
) -> i32 {
    if pp_buf.is_null() || p_desc.is_null() {
        return 0x8007_0057u32 as i32;
    }
    init_ds_vtbls();
    let bsz = ((*p_desc).dw_buffer_bytes).max(65536);
    let mem = calloc(1, bsz as usize) as *mut u8;
    let obj = calloc(1, core::mem::size_of::<DSoundBufferObj>()) as *mut DSoundBufferObj;
    if mem.is_null() || obj.is_null() {
        return 0x8007_000Eu32 as i32;
    }
    let mut sr = 44100u32;
    let mut ch = 2u16;
    let mut bps = 16u16;
    if !(*p_desc).lpwfx_format.is_null() {
        let wfx = &*(*p_desc).lpwfx_format;
        if wfx.samples_per_sec > 0 {
            sr = wfx.samples_per_sec;
        }
        if wfx.channels > 0 {
            ch = wfx.channels;
        }
        if wfx.bits_per_sample > 0 {
            bps = wfx.bits_per_sample;
        }
    }
    (*obj).vtbl = DS_BUF_VTBL.get() as *const usize;
    (*obj).ref_cnt = 1;
    (*obj).buf_ptr = mem;
    (*obj).buf_size = bsz;
    (*obj).buf_flags = (*p_desc).dw_flags;
    (*obj).sample_rate = sr;
    (*obj).channels = ch;
    (*obj).bits_per_sample = bps;
    (*obj).avg_bytes_per_sec = sr * (ch as u32) * ((bps as u32) / 8).max(1);
    (*obj).start_ms = monotonic_ms();

    if ((*p_desc).dw_flags & 1) == 0 && ensure_pulse_simple() {
        if let Some(pa_new) = *PA_NEW.get() {
            let ss = PaSampleSpec {
                format: if bps == 32 { 5 } else { 3 }, // PA_SAMPLE_FLOAT32LE=5, S16LE=3
                rate: sr,
                channels: ch.clamp(1, 8) as u8,
            };
            let mut err = 0i32;
            (*obj).pa_stream = pa_new(
                ptr::null(),
                b"Coletitas\0".as_ptr(),
                1,
                ptr::null(),
                b"DirectSound\0".as_ptr(),
                &ss,
                ptr::null(),
                ptr::null(),
                &mut err,
            );
        }
    }
    *pp_buf = obj as *mut c_void;
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_get_caps(_this: *mut DSoundObj, p_caps: *mut u32) -> i32 {
    if !p_caps.is_null() {
        *p_caps.add(0) = 96; // dwSize = sizeof(DSCAPS)
        for i in 1..24 {
            *p_caps.add(i) = 0;
        }
        *p_caps.add(1) = 0x0000_0FBF; // dwFlags
        *p_caps.add(2) = 100;         // dwMinSecondarySampleRate
        *p_caps.add(3) = 200000;      // dwMaxSecondarySampleRate
        *p_caps.add(4) = 1;           // dwPrimaryBuffers
        *p_caps.add(5) = 64;          // dwMaxHwMixingAllBuffers
        *p_caps.add(6) = 64;          // dwMaxHwMixingStaticBuffers
        *p_caps.add(7) = 64;          // dwMaxHwMixingStreamingBuffers
        *p_caps.add(8) = 64;          // dwFreeHwMixingAllBuffers
        *p_caps.add(9) = 64;          // dwFreeHwMixingStaticBuffers
        *p_caps.add(10) = 64;         // dwFreeHwMixingStreamingBuffers
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_duplicate_buffer(
    _this: *mut DSoundObj,
    p_orig: *mut c_void,
    pp_dup: *mut *mut c_void,
) -> i32 {
    if pp_dup.is_null() {
        return 0x8007_0057u32 as i32;
    }
    *pp_dup = p_orig;
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_get_speaker_config(_this: *mut DSoundObj, p_cfg: *mut u32) -> i32 {
    if !p_cfg.is_null() {
        *p_cfg = 2; // DSSPEAKER_STEREO
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_verify_cert(_this: *mut DSoundObj, p_cert: *mut u32) -> i32 {
    if !p_cert.is_null() {
        *p_cert = 1;
    }
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn DirectSoundCreate(
    _guid: *const c_void,
    pp_ds: *mut *mut c_void,
    _outer: *mut c_void,
) -> i32 {
    if pp_ds.is_null() {
        return 0x8007_0057u32 as i32;
    }
    init_ds_vtbls();
    let obj = calloc(1, core::mem::size_of::<DSoundObj>()) as *mut DSoundObj;
    if obj.is_null() {
        return 0x8007_000Eu32 as i32;
    }
    (*obj).vtbl = DS_VTBL.get() as *const usize;
    (*obj).ref_cnt = 1;
    *pp_ds = obj as *mut c_void;
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn DirectSoundCreate8(
    guid: *const c_void,
    pp_ds: *mut *mut c_void,
    outer: *mut c_void,
) -> i32 {
    DirectSoundCreate(guid, pp_ds, outer)
}
}

cole_sys::cole_winapi! {
pub unsafe fn DirectSoundEnumerateA(cb: usize, ctx: *mut c_void) -> i32 {
    if cb != 0 {
        type EnumA = cole_sys::cole_winapi_ty!(unsafe fn(*const c_void, *const u8, *const u8, *mut c_void) -> i32);
        let f: EnumA = core::mem::transmute(cb);
        if f(
            ptr::null(),
            b"Primary Sound Driver\0".as_ptr(),
            b"\0".as_ptr(),
            ctx,
        ) != 0
        {
            let _ = f(
                (&raw const DEFAULT_DS_GUID) as *const c_void,
                b"Coletitas DirectSound\0".as_ptr(),
                b"Primary\0".as_ptr(),
                ctx,
            );
        }
    }
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn DirectSoundEnumerateW(cb: usize, ctx: *mut c_void) -> i32 {
    if cb != 0 {
        type EnumW = cole_sys::cole_winapi_ty!(unsafe fn(*const c_void, *const u16, *const u16, *mut c_void) -> i32);
        let f: EnumW = core::mem::transmute(cb);
        let desc: [u16; 22] = [
            b'C' as u16, b'o' as u16, b'l' as u16, b'e' as u16,
            b't' as u16, b'i' as u16, b't' as u16, b'a' as u16,
            b's' as u16, b' ' as u16, b'D' as u16, b'i' as u16,
            b'r' as u16, b'e' as u16, b'c' as u16, b't' as u16,
            b'S' as u16, b'o' as u16, b'u' as u16, b'n' as u16,
            b'd' as u16, 0,
        ];
        let drv: [u16; 8] = [
            b'P' as u16, b'r' as u16, b'i' as u16, b'm' as u16,
            b'a' as u16, b'r' as u16, b'y' as u16, 0,
        ];
        if f(ptr::null(), desc.as_ptr(), drv.as_ptr(), ctx) != 0 {
            let _ = f(
                (&raw const DEFAULT_DS_GUID) as *const c_void,
                desc.as_ptr(),
                drv.as_ptr(),
                ctx,
            );
        }
    }
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn DirectSoundCaptureCreate(
    _guid: *const c_void,
    pp_dsc: *mut *mut c_void,
    _outer: *mut c_void,
) -> i32 {
    if !pp_dsc.is_null() {
        *pp_dsc = ptr::null_mut();
    }
    0x8878_0078u32 as i32 // DSERR_NODRIVER
}
}

cole_sys::cole_winapi! {
pub unsafe fn DirectSoundCaptureCreate8(
    guid: *const c_void,
    pp_dsc: *mut *mut c_void,
    outer: *mut c_void,
) -> i32 {
    DirectSoundCaptureCreate(guid, pp_dsc, outer)
}
}

cole_sys::cole_winapi! {
pub unsafe fn DirectSoundCaptureEnumerateA(_cb: usize, _ctx: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn DirectSoundCaptureEnumerateW(_cb: usize, _ctx: *mut c_void) -> i32 {
    0
}
}

#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

#[repr(C)]
pub struct TimeCaps {
    pub w_period_min: u32,
    pub w_period_max: u32,
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn timeGetDevCaps(ptc: *mut TimeCaps, cbtc: u32) -> u32 {
    if ptc.is_null() || (cbtc as usize) < core::mem::size_of::<TimeCaps>() {
        return MMSYSERR_INVALPARAM;
    }
    let tc = &mut *ptc;
    tc.w_period_min = 1;
    tc.w_period_max = 1_000_000;
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn waveOutMessage(
    _hwo: *mut c_void,
    u_msg: u32,
    dw1: usize,
    _dw2: usize,
) -> u32 {
    const DRV_QUERYDEVICEINTERFACE: u32 = 0x080C;
    const DRV_QUERYDEVICEINTERFACESIZE: u32 = 0x080D;
    const DRV_QUERYFUNCTIONINSTANCEID: u32 = 0x0811;
    const DRV_QUERYFUNCTIONINSTANCEIDSIZE: u32 = 0x0812;
    const ENDPOINT_ID: &[u8] = b"{0.0.0.00000000}.{00000000-0000-0000-0000-000000000001}";
    match u_msg {
        DRV_QUERYDEVICEINTERFACESIZE | DRV_QUERYFUNCTIONINSTANCEIDSIZE => {
            if dw1 != 0 {
                *(dw1 as *mut u32) = ((ENDPOINT_ID.len() + 1) * 2) as u32;
                return MMSYSERR_NOERROR;
            }
            MMSYSERR_INVALPARAM
        }
        DRV_QUERYDEVICEINTERFACE | DRV_QUERYFUNCTIONINSTANCEID => {
            if dw1 != 0 {
                let dst = dw1 as *mut u16;
                for (i, &b) in ENDPOINT_ID.iter().enumerate() {
                    *dst.add(i) = b as u16;
                }
                *dst.add(ENDPOINT_ID.len()) = 0;
                return MMSYSERR_NOERROR;
            }
            MMSYSERR_INVALPARAM
        }
        _ => MMSYSERR_NOERROR,
    }
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn waveInMessage(
    _hwi: *mut c_void,
    u_msg: u32,
    dw1: usize,
    _dw2: usize,
) -> u32 {
    const DRV_QUERYDEVICEINTERFACE: u32 = 0x080C;
    const DRV_QUERYDEVICEINTERFACESIZE: u32 = 0x080D;
    const DRV_QUERYFUNCTIONINSTANCEID: u32 = 0x0811;
    const DRV_QUERYFUNCTIONINSTANCEIDSIZE: u32 = 0x0812;
    const ENDPOINT_ID: &[u8] = b"{0.0.1.00000000}.{00000000-0000-0000-0000-000000000002}";
    match u_msg {
        DRV_QUERYDEVICEINTERFACESIZE | DRV_QUERYFUNCTIONINSTANCEIDSIZE => {
            if dw1 != 0 {
                *(dw1 as *mut u32) = ((ENDPOINT_ID.len() + 1) * 2) as u32;
                return MMSYSERR_NOERROR;
            }
            MMSYSERR_INVALPARAM
        }
        DRV_QUERYDEVICEINTERFACE | DRV_QUERYFUNCTIONINSTANCEID => {
            if dw1 != 0 {
                let dst = dw1 as *mut u16;
                for (i, &b) in ENDPOINT_ID.iter().enumerate() {
                    *dst.add(i) = b as u16;
                }
                *dst.add(ENDPOINT_ID.len()) = 0;
                return MMSYSERR_NOERROR;
            }
            MMSYSERR_INVALPARAM
        }
        _ => MMSYSERR_NOERROR,
    }
}
}

unsafe fn write_mm_err_w(mmr_error: u32, psz_text: *mut u16, cch_text: u32) -> u32 {
    if psz_text.is_null() || cch_text == 0 {
        return MMSYSERR_INVALPARAM;
    }
    let msg: &[u8] = match mmr_error {
        0 => b"No error",
        2 => b"Device ID out of range",
        5 => b"Invalid handle",
        6 => b"No driver present",
        7 => b"Out of memory",
        11 => b"Invalid parameter",
        32 => b"Unsupported wave format",
        _ => b"Multimedia audio error",
    };
    let n = msg.len().min((cch_text as usize) - 1);
    for i in 0..n {
        *psz_text.add(i) = msg[i] as u16;
    }
    *psz_text.add(n) = 0;
    MMSYSERR_NOERROR
}

unsafe fn write_mm_err_a(mmr_error: u32, psz_text: *mut u8, cch_text: u32) -> u32 {
    if psz_text.is_null() || cch_text == 0 {
        return MMSYSERR_INVALPARAM;
    }
    let mut wbuf = [0u16; 128];
    let _ = write_mm_err_w(mmr_error, wbuf.as_mut_ptr(), 128);
    let mut i = 0usize;
    let cap = (cch_text as usize) - 1;
    while i < cap && wbuf[i] != 0 {
        *psz_text.add(i) = (wbuf[i] & 0xFF) as u8;
        i += 1;
    }
    *psz_text.add(i) = 0;
    MMSYSERR_NOERROR
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn waveOutGetErrorTextW(mmr: u32, psz: *mut u16, cch: u32) -> u32 {
    write_mm_err_w(mmr, psz, cch)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn waveOutGetErrorTextA(mmr: u32, psz: *mut u8, cch: u32) -> u32 {
    write_mm_err_a(mmr, psz, cch)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn waveInGetErrorTextW(mmr: u32, psz: *mut u16, cch: u32) -> u32 {
    write_mm_err_w(mmr, psz, cch)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn waveInGetErrorTextA(mmr: u32, psz: *mut u8, cch: u32) -> u32 {
    write_mm_err_a(mmr, psz, cch)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PlaySoundA(
    psz_sound: *const u8,
    _hmod: *mut c_void,
    fdw_sound: u32,
) -> i32 {
    if psz_sound.is_null() {
        return 1;
    }
    const SND_MEMORY: u32 = 0x0004;
    if (fdw_sound & SND_MEMORY) != 0 && ensure_pulse_simple() {
        let b = psz_sound;
        if *b == b'R' && *b.add(1) == b'I' && *b.add(2) == b'F' && *b.add(3) == b'F' {
            let channels = u16::from_le_bytes([*b.add(22), *b.add(23)]).max(1).min(2) as u8;
            let rate = u32::from_le_bytes([*b.add(24), *b.add(25), *b.add(26), *b.add(27)]).clamp(8000, 192000);
            let bits = u16::from_le_bytes([*b.add(34), *b.add(35)]);
            let data_sz = u32::from_le_bytes([*b.add(40), *b.add(41), *b.add(42), *b.add(43)]) as usize;
            if data_sz > 0 && data_sz <= 16 * 1024 * 1024 {
                if let (Some(new_fn), Some(write_fn), Some(free_fn)) = (
                    *PA_NEW.get(),
                    *PA_WRITE.get(),
                    *PA_FREE.get(),
                ) {
                    let spec = PaSampleSpec {
                        format: if bits == 8 { 0 } else if bits == 32 { 5 } else { 3 },
                        rate,
                        channels,
                    };
                    let mut err = 0i32;
                    let pa = new_fn(
                        ptr::null(),
                        b"Coletitas\0".as_ptr(),
                        1, // PA_STREAM_PLAYBACK
                        ptr::null(),
                        b"PlaySound\0".as_ptr(),
                        &spec,
                        ptr::null(),
                        ptr::null(),
                        &mut err,
                    );
                    if !pa.is_null() {
                        let _ = write_fn(pa, b.add(44) as *const c_void, data_sz, &mut err);
                        free_fn(pa);
                    }
                }
            }
        }
    }
    1
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn PlaySoundW(
    psz_sound: *const u16,
    hmod: *mut c_void,
    fdw_sound: u32,
) -> i32 {
    PlaySoundA(psz_sound as *const u8, hmod, fdw_sound)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn sndPlaySoundA(psz_sound: *const u8, fu_sound: u32) -> i32 {
    PlaySoundA(psz_sound, ptr::null_mut(), fu_sound)
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn sndPlaySoundW(psz_sound: *const u16, fu_sound: u32) -> i32 {
    PlaySoundW(psz_sound, ptr::null_mut(), fu_sound)
}
}

/// Punto de entrada exportado por `libcole-audio.so` para `ld-gnu-coledll.so`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_audio_resolve_symbol(name_ptr: *const u8, name_len: usize) -> usize {
    if name_ptr.is_null() || name_len == 0 {
        return 0;
    }
    let name = unsafe { core::slice::from_raw_parts(name_ptr, name_len) };
    match name {
        b"waveOutGetNumDevs" => fn_addr(waveOutGetNumDevs as *const ()),
        b"waveOutGetDevCapsA" => fn_addr(waveOutGetDevCapsA as *const ()),
        b"waveOutGetDevCapsW" => fn_addr(waveOutGetDevCapsW as *const ()),
        b"waveOutOpen" => fn_addr(waveOutOpen as *const ()),
        b"waveOutPrepareHeader" => fn_addr(waveOutPrepareHeader as *const ()),
        b"waveOutUnprepareHeader" => fn_addr(waveOutUnprepareHeader as *const ()),
        b"waveOutWrite" => fn_addr(waveOutWrite as *const ()),
        b"waveOutPause" => fn_addr(waveOutPause as *const ()),
        b"waveOutRestart" => fn_addr(waveOutRestart as *const ()),
        b"waveOutReset" => fn_addr(waveOutReset as *const ()),
        b"waveOutGetPosition" => fn_addr(waveOutGetPosition as *const ()),
        b"waveOutGetVolume" => fn_addr(waveOutGetVolume as *const ()),
        b"waveOutSetVolume" => fn_addr(waveOutSetVolume as *const ()),
        b"waveOutClose" => fn_addr(waveOutClose as *const ()),
        b"waveInGetNumDevs" => fn_addr(waveInGetNumDevs as *const ()),
        b"waveInGetDevCapsA" => fn_addr(waveInGetDevCapsA as *const ()),
        b"waveInGetDevCapsW" => fn_addr(waveInGetDevCapsW as *const ()),
        b"waveInOpen" => fn_addr(waveInOpen as *const ()),
        b"waveInPrepareHeader" => fn_addr(waveInPrepareHeader as *const ()),
        b"waveInUnprepareHeader" => fn_addr(waveInUnprepareHeader as *const ()),
        b"waveInAddBuffer" => fn_addr(waveInAddBuffer as *const ()),
        b"waveInStart" => fn_addr(waveInStart as *const ()),
        b"waveInStop" => fn_addr(waveInStop as *const ()),
        b"waveInReset" => fn_addr(waveInReset as *const ()),
        b"waveInClose" => fn_addr(waveInClose as *const ()),
        b"DirectSoundCreate" => fn_addr(DirectSoundCreate as *const ()),
        b"DirectSoundCreate8" => fn_addr(DirectSoundCreate8 as *const ()),
        b"DirectSoundEnumerateA" => fn_addr(DirectSoundEnumerateA as *const ()),
        b"DirectSoundEnumerateW" => fn_addr(DirectSoundEnumerateW as *const ()),
        b"DirectSoundCaptureCreate" => fn_addr(DirectSoundCaptureCreate as *const ()),
        b"DirectSoundCaptureCreate8" => fn_addr(DirectSoundCaptureCreate8 as *const ()),
        b"DirectSoundCaptureEnumerateA" => fn_addr(DirectSoundCaptureEnumerateA as *const ()),
        b"DirectSoundCaptureEnumerateW" => fn_addr(DirectSoundCaptureEnumerateW as *const ()),
        b"timeGetDevCaps" => fn_addr(timeGetDevCaps as *const ()),
        b"waveOutMessage" => fn_addr(waveOutMessage as *const ()),
        b"waveInMessage" => fn_addr(waveInMessage as *const ()),
        b"waveOutGetErrorTextW" => fn_addr(waveOutGetErrorTextW as *const ()),
        b"waveOutGetErrorTextA" => fn_addr(waveOutGetErrorTextA as *const ()),
        b"waveInGetErrorTextW" => fn_addr(waveInGetErrorTextW as *const ()),
        b"waveInGetErrorTextA" => fn_addr(waveInGetErrorTextA as *const ()),
        b"PlaySoundA" => fn_addr(PlaySoundA as *const ()),
        b"PlaySoundW" => fn_addr(PlaySoundW as *const ()),
        b"sndPlaySoundA" => fn_addr(sndPlaySoundA as *const ()),
        b"sndPlaySoundW" => fn_addr(sndPlaySoundW as *const ()),
        _ => 0,
    }
}

