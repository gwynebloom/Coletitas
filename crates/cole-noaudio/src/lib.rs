//! `libcole-noaudio.so` — Backend de audio silencioso (stubs seguros) para entornos sin servidor de audio.
//! Se carga automáticamente cuando Coletitas no detecta PipeWire ni ALSA activos.

#![no_std]
#![allow(
    unsafe_op_in_unsafe_fn,
    non_snake_case,
    non_camel_case_types,
    non_upper_case_globals,
    unused_variables
)]

use cole_sys::vtable::{ColeHostVtable, register_host_vtable};
use core::ffi::c_void;

const MMSYSERR_NOERROR: u32 = 0;
const MMSYSERR_NODRIVER: u32 = 6;
const MMSYSERR_NOTSUPPORTED: u32 = 8;
const WHDR_DONE: u32 = 0x0000_0001;
const WHDR_PREPARED: u32 = 0x0000_0002;
const DS_OK: i32 = 0;
const DSERR_NODRIVER: i32 = 0x8878_0078u32 as i32;

#[repr(C)]
pub struct WaveHdr {
    pub data: *mut u8,
    pub buffer_length: u32,
    pub bytes_recorded: u32,
    pub user: usize,
    pub flags: u32,
    pub loops: u32,
    pub next: *mut WaveHdr,
    pub reserved: usize,
}

#[repr(C)]
pub struct MmTime {
    pub w_type: u32,
    pub u_val1: u32,
    pub u_val2: u32,
}

#[repr(C)]
pub struct TimeCaps {
    pub w_period_min: u32,
    pub w_period_max: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}

// ---------------------------------------------------------------------------
// WINMM waveOut* (modo sin hardware de audio)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutGetNumDevs() -> u32 {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutGetDevCapsA(_dev_id: usize, _caps: *mut c_void, _size: u32) -> u32 {
    MMSYSERR_NODRIVER
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutGetDevCapsW(_dev_id: usize, _caps: *mut c_void, _size: u32) -> u32 {
    MMSYSERR_NODRIVER
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutOpen(
    phwo: *mut usize,
    _dev_id: u32,
    _wfx: *const c_void,
    _callback: usize,
    _instance: usize,
    _flags: u32,
) -> u32 {
    if !phwo.is_null() {
        *phwo = 0;
    }
    MMSYSERR_NODRIVER
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutPrepareHeader(_hwo: usize, pwh: *mut WaveHdr, _cbwh: u32) -> u32 {
    if !pwh.is_null() {
        (*pwh).flags |= WHDR_PREPARED;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutUnprepareHeader(_hwo: usize, pwh: *mut WaveHdr, _cbwh: u32) -> u32 {
    if !pwh.is_null() {
        (*pwh).flags &= !WHDR_PREPARED;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutWrite(_hwo: usize, pwh: *mut WaveHdr, _cbwh: u32) -> u32 {
    if !pwh.is_null() {
        (*pwh).flags |= WHDR_DONE;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutPause(_hwo: usize) -> u32 {
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutRestart(_hwo: usize) -> u32 {
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutReset(_hwo: usize) -> u32 {
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutGetPosition(_hwo: usize, pmmt: *mut MmTime, _cbmmt: u32) -> u32 {
    if !pmmt.is_null() {
        (*pmmt).u_val1 = 0;
        (*pmmt).u_val2 = 0;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutGetVolume(_hwo: usize, pdw_volume: *mut u32) -> u32 {
    if !pdw_volume.is_null() {
        *pdw_volume = 0;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutSetVolume(_hwo: usize, _dw_volume: u32) -> u32 {
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutClose(_hwo: usize) -> u32 {
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutMessage(_hwo: usize, _msg: u32, _dw1: usize, _dw2: usize) -> u32 {
    MMSYSERR_NOTSUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutGetErrorTextA(_err: u32, psz: *mut u8, cch: u32) -> u32 {
    if !psz.is_null() && cch > 0 {
        *psz = 0;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveOutGetErrorTextW(_err: u32, psz: *mut u16, cch: u32) -> u32 {
    if !psz.is_null() && cch > 0 {
        *psz = 0;
    }
    MMSYSERR_NOERROR
}

// ---------------------------------------------------------------------------
// WINMM waveIn* (modo sin micrófono/captura)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInGetNumDevs() -> u32 {
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInGetDevCapsA(_dev_id: usize, _caps: *mut c_void, _size: u32) -> u32 {
    MMSYSERR_NODRIVER
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInGetDevCapsW(_dev_id: usize, _caps: *mut c_void, _size: u32) -> u32 {
    MMSYSERR_NODRIVER
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInOpen(
    phwi: *mut usize,
    _dev_id: u32,
    _wfx: *const c_void,
    _callback: usize,
    _instance: usize,
    _flags: u32,
) -> u32 {
    if !phwi.is_null() {
        *phwi = 0;
    }
    MMSYSERR_NODRIVER
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInPrepareHeader(_hwi: usize, pwh: *mut WaveHdr, _cbwh: u32) -> u32 {
    if !pwh.is_null() {
        (*pwh).flags |= WHDR_PREPARED;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInUnprepareHeader(_hwi: usize, pwh: *mut WaveHdr, _cbwh: u32) -> u32 {
    if !pwh.is_null() {
        (*pwh).flags &= !WHDR_PREPARED;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInAddBuffer(_hwi: usize, pwh: *mut WaveHdr, _cbwh: u32) -> u32 {
    if !pwh.is_null() {
        (*pwh).bytes_recorded = 0;
        (*pwh).flags |= WHDR_DONE;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInStart(_hwi: usize) -> u32 {
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInStop(_hwi: usize) -> u32 {
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInReset(_hwi: usize) -> u32 {
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInClose(_hwi: usize) -> u32 {
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInMessage(_hwi: usize, _msg: u32, _dw1: usize, _dw2: usize) -> u32 {
    MMSYSERR_NOTSUPPORTED
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInGetErrorTextA(_err: u32, psz: *mut u8, cch: u32) -> u32 {
    if !psz.is_null() && cch > 0 {
        *psz = 0;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn waveInGetErrorTextW(_err: u32, psz: *mut u16, cch: u32) -> u32 {
    if !psz.is_null() && cch > 0 {
        *psz = 0;
    }
    MMSYSERR_NOERROR
}

// ---------------------------------------------------------------------------
// WINMM auxiliares + DirectSound (modo sin hardware de audio)
// ---------------------------------------------------------------------------

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn timeGetDevCaps(ptc: *mut TimeCaps, cbtc: u32) -> u32 {
    if !ptc.is_null() && cbtc as usize >= core::mem::size_of::<TimeCaps>() {
        (*ptc).w_period_min = 1;
        (*ptc).w_period_max = 1_000_000;
    }
    MMSYSERR_NOERROR
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn PlaySoundA(_psz: *const u8, _hmod: usize, _fdw: u32) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn PlaySoundW(_psz: *const u16, _hmod: usize, _fdw: u32) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn sndPlaySoundA(_psz: *const u8, _fu: u32) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn sndPlaySoundW(_psz: *const u16, _fu: u32) -> i32 {
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn DirectSoundCreate(
    _guid: *const c_void,
    pp_ds: *mut *mut c_void,
    _outer: *mut c_void,
) -> i32 {
    if !pp_ds.is_null() {
        *pp_ds = core::ptr::null_mut();
    }
    DSERR_NODRIVER
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn DirectSoundCreate8(
    _guid: *const c_void,
    pp_ds: *mut *mut c_void,
    _outer: *mut c_void,
) -> i32 {
    if !pp_ds.is_null() {
        *pp_ds = core::ptr::null_mut();
    }
    DSERR_NODRIVER
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn DirectSoundEnumerateA(_cb: *const c_void, _ctx: *mut c_void) -> i32 {
    DS_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn DirectSoundEnumerateW(_cb: *const c_void, _ctx: *mut c_void) -> i32 {
    DS_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn DirectSoundCaptureCreate(
    _guid: *const c_void,
    pp_dsc: *mut *mut c_void,
    _outer: *mut c_void,
) -> i32 {
    if !pp_dsc.is_null() {
        *pp_dsc = core::ptr::null_mut();
    }
    DSERR_NODRIVER
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn DirectSoundCaptureCreate8(
    _guid: *const c_void,
    pp_dsc: *mut *mut c_void,
    _outer: *mut c_void,
) -> i32 {
    if !pp_dsc.is_null() {
        *pp_dsc = core::ptr::null_mut();
    }
    DSERR_NODRIVER
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn DirectSoundCaptureEnumerateA(_cb: *const c_void, _ctx: *mut c_void) -> i32 {
    DS_OK
}

#[unsafe(no_mangle)]
pub unsafe extern "win64" fn DirectSoundCaptureEnumerateW(_cb: *const c_void, _ctx: *mut c_void) -> i32 {
    DS_OK
}

// ---------------------------------------------------------------------------
// Despachador de símbolos para ld-cole
// ---------------------------------------------------------------------------

#[inline(always)]
fn fn_addr(p: *const ()) -> usize {
    p as usize
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_audio_resolve_symbol(name_ptr: *const u8, name_len: usize) -> usize {
    if name_ptr.is_null() || name_len == 0 {
        return 0;
    }
    let name = core::slice::from_raw_parts(name_ptr, name_len);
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

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}
