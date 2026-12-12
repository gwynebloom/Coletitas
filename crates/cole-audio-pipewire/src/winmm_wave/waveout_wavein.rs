cole_sys::cole_winapi! {
pub unsafe fn waveOutPrepareHeader(
    hwo: *mut c_void,
    pwh: *mut WaveHdr,
    cbwh: u32,
) -> u32 {
    if wave_idx_of(hwo).is_none()
        || pwh.is_null()
        || (cbwh as usize) < core::mem::size_of::<WaveHdr>()
    {
        return MMSYSERR_INVALPARAM;
    }
    (*pwh).flags |= WHDR_PREPARED;
    (*pwh).flags &= !WHDR_DONE;
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutUnprepareHeader(
    hwo: *mut c_void,
    pwh: *mut WaveHdr,
    cbwh: u32,
) -> u32 {
    if wave_idx_of(hwo).is_none()
        || pwh.is_null()
        || (cbwh as usize) < core::mem::size_of::<WaveHdr>()
    {
        return MMSYSERR_INVALPARAM;
    }
    (*pwh).flags &= !WHDR_PREPARED;
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutWrite(
    hwo: *mut c_void,
    pwh: *mut WaveHdr,
    cbwh: u32,
) -> u32 {
    let Some(idx) = wave_idx_of(hwo) else {
        return MMSYSERR_INVALHANDLE;
    };
    if pwh.is_null() || (cbwh as usize) < core::mem::size_of::<WaveHdr>() {
        return MMSYSERR_INVALPARAM;
    }
    let len = (*pwh).buffer_length as usize;
    let data = (*pwh).data;
    let slot = &mut (&mut *WAVE_DEVS.get())[idx];

    if !slot.pa_stream.is_null() && !data.is_null() && len > 0 {
        if let Some(pa_write) = *PA_WRITE.get() {
            let mut err = 0i32;
            let _ = pa_write(slot.pa_stream, data as *const c_void, len, &mut err);
        }
    }
    slot.bytes_processed = slot.bytes_processed.wrapping_add(len as u64);
    (*pwh).flags |= WHDR_DONE;

    let slot_copy = *slot;
    notify_wave_callback(&slot_copy, hwo, WOM_DONE, pwh as usize);
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutPause(hwo: *mut c_void) -> u32 {
    if wave_idx_of(hwo).is_none() {
        return MMSYSERR_INVALHANDLE;
    }
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutRestart(hwo: *mut c_void) -> u32 {
    if wave_idx_of(hwo).is_none() {
        return MMSYSERR_INVALHANDLE;
    }
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutReset(hwo: *mut c_void) -> u32 {
    let Some(idx) = wave_idx_of(hwo) else {
        return MMSYSERR_INVALHANDLE;
    };
    let slot = &mut (&mut *WAVE_DEVS.get())[idx];
    if !slot.pa_stream.is_null() {
        if let Some(pa_flush) = *PA_FLUSH.get() {
            let mut err = 0i32;
            let _ = pa_flush(slot.pa_stream, &mut err);
        }
    }
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutGetPosition(
    hwo: *mut c_void,
    pmmt: *mut MmTime,
    cbmmt: u32,
) -> u32 {
    let Some(idx) = wave_idx_of(hwo) else {
        return MMSYSERR_INVALHANDLE;
    };
    if pmmt.is_null() || (cbmmt as usize) < core::mem::size_of::<MmTime>() {
        return MMSYSERR_INVALPARAM;
    }
    let slot = (&*WAVE_DEVS.get())[idx];
    let bytes = slot.bytes_processed;
    match (*pmmt).w_type {
        TIME_MS => {
            let elapsed = monotonic_ms().wrapping_sub(slot.start_ms);
            (*pmmt).u_val1 = elapsed;
        }
        TIME_SAMPLES => {
            let samples = bytes / (slot.block_align.max(1) as u64);
            (*pmmt).u_val1 = samples as u32;
        }
        _ => {
            (*pmmt).w_type = TIME_BYTES;
            (*pmmt).u_val1 = bytes as u32;
        }
    }
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutGetVolume(hwo: *mut c_void, pdw_volume: *mut u32) -> u32 {
    if pdw_volume.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if let Some(idx) = wave_idx_of(hwo) {
        *pdw_volume = (&*WAVE_DEVS.get())[idx].volume;
    } else {
        *pdw_volume = 0xFFFF_FFFF;
    }
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutSetVolume(hwo: *mut c_void, dw_volume: u32) -> u32 {
    if let Some(idx) = wave_idx_of(hwo) {
        (&mut *WAVE_DEVS.get())[idx].volume = dw_volume;
    }
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutClose(hwo: *mut c_void) -> u32 {
    let Some(idx) = wave_idx_of(hwo) else {
        return MMSYSERR_INVALHANDLE;
    };
    let slot_copy = (&*WAVE_DEVS.get())[idx];
    if !slot_copy.pa_stream.is_null() {
        if let Some(pa_free) = *PA_FREE.get() {
            pa_free(slot_copy.pa_stream);
        }
    }
    (&mut *WAVE_DEVS.get())[idx].used = false;
    (&mut *WAVE_DEVS.get())[idx].pa_stream = ptr::null_mut();
    notify_wave_callback(&slot_copy, hwo, WOM_CLOSE, 0);
    MMSYSERR_NOERROR
}
}

// ---------------------------------------------------------------------------
// WaveIn
// ---------------------------------------------------------------------------

cole_sys::cole_winapi! {
pub unsafe fn waveInGetNumDevs() -> u32 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveInGetDevCapsA(
    _device_id: usize,
    pwic: *mut WaveInCapsA,
    cbwic: u32,
) -> u32 {
    if pwic.is_null() || (cbwic as usize) < core::mem::size_of::<WaveInCapsA>() {
        return MMSYSERR_INVALPARAM;
    }
    let mut pname = [0u8; 32];
    let label = b"Coletitas Linux Mic\0";
    pname[..label.len()].copy_from_slice(label);
    let caps = WaveInCapsA {
        mid: 1,
        pid: 101,
        driver_version: 0x0100,
        pname,
        formats: 0x000F_FFFF,
        channels: 2,
        reserved1: 0,
    };
    core::ptr::write_unaligned(pwic, caps);
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveInGetDevCapsW(
    _device_id: usize,
    pwic: *mut WaveInCapsW,
    cbwic: u32,
) -> u32 {
    if pwic.is_null() || (cbwic as usize) < core::mem::size_of::<WaveInCapsW>() {
        return MMSYSERR_INVALPARAM;
    }
    let mut pname = [0u16; 32];
    let label = b"Coletitas Linux Mic";
    for (i, &c) in label.iter().enumerate() {
        pname[i] = c as u16;
    }
    let caps = WaveInCapsW {
        mid: 1,
        pid: 101,
        driver_version: 0x0100,
        pname,
        formats: 0x000F_FFFF,
        channels: 2,
        reserved1: 0,
    };
    core::ptr::write_unaligned(pwic, caps);
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveInOpen(
    phwi: *mut *mut c_void,
    _device_id: u32,
    pwfx: *const WaveFormatEx,
    callback: usize,
    instance: usize,
    fdw_open: u32,
) -> u32 {
    if pwfx.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    if (fdw_open & WAVE_FORMAT_QUERY) != 0 {
        return MMSYSERR_NOERROR;
    }
    if phwi.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    *phwi = ptr::null_mut();

    let wfx = *pwfx;
    let devs = &mut *WAVE_DEVS.get();
    for i in 1..MAX_WAVE_DEVS {
        if !devs[i].used {
            devs[i] = WaveDevSlot {
                used: true,
                is_input: true,
                pa_stream: ptr::null_mut(),
                channels: wfx.channels.max(1),
                sample_rate: wfx.samples_per_sec.max(8000),
                block_align: wfx.block_align.max(1),
                bits_per_sample: wfx.bits_per_sample.max(8),
                callback,
                instance,
                fdw_open,
                bytes_processed: 0,
                start_ms: monotonic_ms(),
                volume: 0xFFFF_FFFF,
            };
            let h = wave_handle_of(i);
            *phwi = h;
            let slot_copy = devs[i];
            notify_wave_callback(&slot_copy, h, WIM_OPEN, 0);
            return MMSYSERR_NOERROR;
        }
    }
    MMSYSERR_NOMEM
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveInPrepareHeader(
    hwi: *mut c_void,
    pwh: *mut WaveHdr,
    cbwh: u32,
) -> u32 {
    waveOutPrepareHeader(hwi, pwh, cbwh)
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveInUnprepareHeader(
    hwi: *mut c_void,
    pwh: *mut WaveHdr,
    cbwh: u32,
) -> u32 {
    waveOutUnprepareHeader(hwi, pwh, cbwh)
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveInAddBuffer(
    hwi: *mut c_void,
    pwh: *mut WaveHdr,
    cbwh: u32,
) -> u32 {
    let Some(idx) = wave_idx_of(hwi) else {
        return MMSYSERR_INVALHANDLE;
    };
    if pwh.is_null() || (cbwh as usize) < core::mem::size_of::<WaveHdr>() {
        return MMSYSERR_INVALPARAM;
    }
    (*pwh).bytes_recorded = 0;
    (*pwh).flags |= WHDR_DONE;
    let slot_copy = (&*WAVE_DEVS.get())[idx];
    notify_wave_callback(&slot_copy, hwi, WIM_DATA, pwh as usize);
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveInStart(hwi: *mut c_void) -> u32 {
    if wave_idx_of(hwi).is_none() {
        return MMSYSERR_INVALHANDLE;
    }
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveInStop(hwi: *mut c_void) -> u32 {
    if wave_idx_of(hwi).is_none() {
        return MMSYSERR_INVALHANDLE;
    }
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveInReset(hwi: *mut c_void) -> u32 {
    if wave_idx_of(hwi).is_none() {
        return MMSYSERR_INVALHANDLE;
    }
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveInClose(hwi: *mut c_void) -> u32 {
    let Some(idx) = wave_idx_of(hwi) else {
        return MMSYSERR_INVALHANDLE;
    };
    let slot_copy = (&*WAVE_DEVS.get())[idx];
    (&mut *WAVE_DEVS.get())[idx].used = false;
    notify_wave_callback(&slot_copy, hwi, WIM_CLOSE, 0);
    MMSYSERR_NOERROR
}
}

// ---------------------------------------------------------------------------
// DirectSound / DirectSound8 (dsound.dll)
// ---------------------------------------------------------------------------

unsafe extern "C" {
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
}

#[repr(C)]
#[derive(Copy, Clone)]
struct DsGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

static DEFAULT_DS_GUID: DsGuid = DsGuid {
    data1: 0xDEF0_0000,
    data2: 0x9C6D,
    data3: 0x47ED,
    data4: [0xAA, 0xF1, 0x4D, 0xDA, 0x8F, 0x2B, 0x5C, 0x03],
};

#[repr(C)]
struct DSBufferDesc {
    dw_size: u32,
    dw_flags: u32,
    dw_buffer_bytes: u32,
    dw_reserved: u32,
    lpwfx_format: *const WaveFormatEx,
}

#[repr(C)]
struct DSoundBufferObj {
    vtbl: *const usize,
    ref_cnt: u32,
    buf_ptr: *mut u8,
    buf_size: u32,
    buf_flags: u32,
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
    avg_bytes_per_sec: u32,
    playing: bool,
    start_ms: u32,
    pa_stream: *mut c_void,
}

#[repr(C)]
struct DSoundObj {
    vtbl: *const usize,
    ref_cnt: u32,
}

cole_sys::cole_winapi! {
unsafe fn ds_qi(
    this: *mut c_void,
    riid: *const DsGuid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return 0x8000_4003u32 as i32; // E_POINTER
    }
    if !riid.is_null() {
        let g = core::ptr::read_unaligned(riid);
        let d1 = g.data1;
        // Aceptar IUnknown (00000000), IDirectSound (279AFA83), IDirectSound8 (C50A7E93),
        // IDirectSoundBuffer (279AFA85), IDirectSoundBuffer8 (6825A449).
        // Rechazar IID_IDirectSoundNotify (B0210783) y demás interfaces con vtable distinta.
        let ok = d1 == 0x0000_0000
            || d1 == 0x279A_FA83
            || d1 == 0xC50A_7E93
            || d1 == 0x279A_FA85
            || d1 == 0x6825_A449;
        if !ok {
            *ppv = ptr::null_mut();
            return 0x8000_4002u32 as i32; // E_NOINTERFACE
        }
    }
    *ppv = this;
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_addref(_this: *mut c_void) -> u32 {
    2
}
}

cole_sys::cole_winapi! {
unsafe fn ds_release(_this: *mut c_void) -> u32 {
    1
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_get_caps(this: *mut DSoundBufferObj, p_caps: *mut u32) -> i32 {
    if !p_caps.is_null() {
        *p_caps.add(0) = 20; // dwSize = sizeof(DSBCAPS)
        *p_caps.add(1) = (*this).buf_flags;
        *p_caps.add(2) = (*this).buf_size;
        *p_caps.add(3) = 0;
        *p_caps.add(4) = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_get_current_pos(
    this: *mut DSoundBufferObj,
    p_play: *mut u32,
    p_write: *mut u32,
) -> i32 {
    let sz = (*this).buf_size.max(4096);
    let elapsed = monotonic_ms().wrapping_sub((*this).start_ms) as u64;
    let bps = (*this).avg_bytes_per_sec.max(176400) as u64;
    let play_pos = (((elapsed * bps) / 1000) % (sz as u64)) as u32 & !3u32;
    let write_pos = (play_pos + 4096) % sz;
    if !p_play.is_null() {
        *p_play = play_pos;
    }
    if !p_write.is_null() {
        *p_write = write_pos;
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_get_format(
    this: *mut DSoundBufferObj,
    pwfx: *mut WaveFormatEx,
    alloc_sz: u32,
    written: *mut u32,
) -> i32 {
    if !written.is_null() {
        *written = core::mem::size_of::<WaveFormatEx>() as u32;
    }
    if !pwfx.is_null() && (alloc_sz as usize) >= core::mem::size_of::<WaveFormatEx>() {
        let ch = (*this).channels.max(2);
        let sr = (*this).sample_rate.max(44100);
        let bps = (*this).bits_per_sample.max(16);
        let ba = ch * (bps / 8);
        *pwfx = WaveFormatEx {
            format_tag: 1,
            channels: ch,
            samples_per_sec: sr,
            avg_bytes_per_sec: sr * (ba as u32),
            block_align: ba,
            bits_per_sample: bps,
            cb_size: 0,
        };
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_get_zero(_this: *mut DSoundBufferObj, p_out: *mut i32) -> i32 {
    if !p_out.is_null() {
        *p_out = 0;
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_get_freq(this: *mut DSoundBufferObj, p_freq: *mut u32) -> i32 {
    if !p_freq.is_null() {
        *p_freq = (*this).sample_rate.max(44100);
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_get_status(this: *mut DSoundBufferObj, p_status: *mut u32) -> i32 {
    if !p_status.is_null() {
        *p_status = if (*this).playing { 1 } else { 0 };
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_lock(
    this: *mut DSoundBufferObj,
    offset: u32,
    bytes: u32,
    ppv1: *mut *mut c_void,
    pdw1: *mut u32,
    ppv2: *mut *mut c_void,
    pdw2: *mut u32,
    flags: u32,
) -> i32 {
    if ppv1.is_null() || pdw1.is_null() {
        return 0x8007_0057u32 as i32;
    }
    let sz = (*this).buf_size.max(4096);
    let off = offset % sz;
    let req = if (flags & 2) != 0 || bytes == 0 || bytes > sz {
        sz
    } else {
        bytes
    };
    let n1 = req.min(sz - off);
    *ppv1 = (*this).buf_ptr.add(off as usize) as *mut c_void;
    *pdw1 = n1;
    let n2 = req - n1;
    if !ppv2.is_null() {
        *ppv2 = if n2 > 0 {
            (*this).buf_ptr as *mut c_void
        } else {
            ptr::null_mut()
        };
    }
    if !pdw2.is_null() {
        *pdw2 = n2;
    }
    0
}
}

