//! viven en `cole_time.rs` dentro de `ld-gnu-coledll.so`.
//! Los temporizadores puros de `WINMM.dll` (`timeGetTime`, `timeBeginPeriod`, `timeEndPeriod`)
//! Redirige flujos de audio a PulseAudio / PipeWire (`libpulse-simple.so.0`) bajo demanda.
//! preparado también para `dsound.dll`, `xaudio2_*.dll` y `mmdevapi.dll`).
//! `libcole-audio.so` — Subsistema de Audio de Coletitas (`waveOut*` / `waveIn*` de `WINMM.dll`,
#![no_std]
#![allow(unsafe_op_in_unsafe_fn, unused_unsafe, unused_imports, unused_variables, unused_mut, unused_assignments, unused_parens, dead_code, non_snake_case, non_camel_case_types, non_upper_case_globals, static_mut_refs, clashing_extern_declarations, improper_ctypes_definitions, improper_ctypes, unreachable_code, unreachable_patterns)]

use cole_sys::posix::*;
use cole_sys::vtable::{ColeHostVtable, register_host_vtable};

pub mod wasapi;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cole_backend_init(vt: *const ColeHostVtable) -> i32 {
    register_host_vtable(vt);
    0
}

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

pub struct SyncCell<T>(pub UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

impl<T> SyncCell<T> {
    pub const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }
    #[inline(always)]
    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

const RTLD_NOW: i32 = 2;
const CLOCK_MONOTONIC: i32 = 1;





#[inline(always)]
unsafe fn monotonic_ms() -> u32 {
    let mut ts = Timespec::default();
    if clock_gettime(CLOCK_MONOTONIC, &mut ts) == 0 {
        ((ts.tv_sec as u64)
            .wrapping_mul(1000)
            .wrapping_add((ts.tv_nsec as u64) / 1_000_000)) as u32
    } else {
        0
    }
}

const MMSYSERR_NOERROR: u32 = 0;
const MMSYSERR_INVALHANDLE: u32 = 5;
const MMSYSERR_NOMEM: u32 = 7;
const MMSYSERR_INVALPARAM: u32 = 11;

const WAVE_FORMAT_QUERY: u32 = 0x0001;
const CALLBACK_TYPEMASK: u32 = 0x0007_0000;
const CALLBACK_FUNCTION: u32 = 0x0003_0000;
const CALLBACK_EVENT: u32 = 0x0005_0000;

const WOM_OPEN: u32 = 0x3BB;
const WOM_CLOSE: u32 = 0x3BC;
const WOM_DONE: u32 = 0x3BD;
const WIM_OPEN: u32 = 0x3BE;
const WIM_CLOSE: u32 = 0x3BF;
const WIM_DATA: u32 = 0x3C0;

const WHDR_DONE: u32 = 0x0000_0001;
const WHDR_PREPARED: u32 = 0x0000_0002;

const TIME_MS: u32 = 0x0001;
const TIME_SAMPLES: u32 = 0x0002;
const TIME_BYTES: u32 = 0x0004;

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct WaveFormatEx {
    pub format_tag: u16,
    pub channels: u16,
    pub samples_per_sec: u32,
    pub avg_bytes_per_sec: u32,
    pub block_align: u16,
    pub bits_per_sample: u16,
    pub cb_size: u16,
}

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
#[derive(Copy, Clone)]
pub struct WaveOutCapsA {
    pub mid: u16,
    pub pid: u16,
    pub driver_version: u32,
    pub pname: [u8; 32],
    pub formats: u32,
    pub channels: u16,
    pub reserved1: u16,
    pub support: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct WaveOutCapsW {
    pub mid: u16,
    pub pid: u16,
    pub driver_version: u32,
    pub pname: [u16; 32],
    pub formats: u32,
    pub channels: u16,
    pub reserved1: u16,
    pub support: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct WaveInCapsA {
    pub mid: u16,
    pub pid: u16,
    pub driver_version: u32,
    pub pname: [u8; 32],
    pub formats: u32,
    pub channels: u16,
    pub reserved1: u16,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct WaveInCapsW {
    pub mid: u16,
    pub pid: u16,
    pub driver_version: u32,
    pub pname: [u16; 32],
    pub formats: u32,
    pub channels: u16,
    pub reserved1: u16,
}

// ---------------------------------------------------------------------------
// FFI dinámico hacia `libpulse-simple.so.0` (PulseAudio / PipeWire-Pulse)
// ---------------------------------------------------------------------------

#[repr(C)]
struct PaSampleSpec {
    format: i32,
    rate: u32,
    channels: u8,
}

type PaSimpleNewFn = unsafe extern "C" fn(
    server: *const u8,
    name: *const u8,
    dir: i32,
    dev: *const u8,
    stream_name: *const u8,
    ss: *const PaSampleSpec,
    map: *const c_void,
    attr: *const c_void,
    error: *mut i32,
) -> *mut c_void;
type PaSimpleWriteFn =
    unsafe extern "C" fn(s: *mut c_void, data: *const c_void, bytes: usize, error: *mut i32) -> i32;
type PaSimpleReadFn =
    unsafe extern "C" fn(s: *mut c_void, data: *mut c_void, bytes: usize, error: *mut i32) -> i32;
type PaSimpleFlushFn = unsafe extern "C" fn(s: *mut c_void, error: *mut i32) -> i32;
type PaSimpleFreeFn = unsafe extern "C" fn(s: *mut c_void);

static PA_SIMPLE_INIT: AtomicI32 = AtomicI32::new(0);
static PA_NEW: SyncCell<Option<PaSimpleNewFn>> = SyncCell::new(None);
static PA_WRITE: SyncCell<Option<PaSimpleWriteFn>> = SyncCell::new(None);
static PA_READ: SyncCell<Option<PaSimpleReadFn>> = SyncCell::new(None);
static PA_FLUSH: SyncCell<Option<PaSimpleFlushFn>> = SyncCell::new(None);
static PA_FREE: SyncCell<Option<PaSimpleFreeFn>> = SyncCell::new(None);

unsafe fn ensure_pulse_simple() -> bool {
    let st = PA_SIMPLE_INIT.load(Ordering::Acquire);
    if st == 1 {
        return true;
    }
    if st == -1 {
        return false;
    }
    let h = dlopen(b"libpulse-simple.so.0\0".as_ptr(), RTLD_NOW);
    if h.is_null() {
        PA_SIMPLE_INIT.store(-1, Ordering::Release);
        return false;
    }
    let f_new = dlsym(h, b"pa_simple_new\0".as_ptr());
    let f_write = dlsym(h, b"pa_simple_write\0".as_ptr());
    let f_read = dlsym(h, b"pa_simple_read\0".as_ptr());
    let f_flush = dlsym(h, b"pa_simple_flush\0".as_ptr());
    let f_free = dlsym(h, b"pa_simple_free\0".as_ptr());
    if !f_new.is_null() && !f_write.is_null() && !f_free.is_null() {
        *PA_NEW.get() = Some(core::mem::transmute(f_new));
        *PA_WRITE.get() = Some(core::mem::transmute(f_write));
        if !f_read.is_null() {
            *PA_READ.get() = Some(core::mem::transmute(f_read));
        }
        if !f_flush.is_null() {
            *PA_FLUSH.get() = Some(core::mem::transmute(f_flush));
        }
        *PA_FREE.get() = Some(core::mem::transmute(f_free));
        PA_SIMPLE_INIT.store(1, Ordering::Release);
        true
    } else {
        PA_SIMPLE_INIT.store(-1, Ordering::Release);
        false
    }
}

// ---------------------------------------------------------------------------
// WaveOut / WaveIn
// ---------------------------------------------------------------------------

const MAX_WAVE_DEVS: usize = 16;

#[derive(Copy, Clone)]
struct WaveDevSlot {
    used: bool,
    is_input: bool,
    pa_stream: *mut c_void,
    channels: u16,
    sample_rate: u32,
    block_align: u16,
    bits_per_sample: u16,
    callback: usize,
    instance: usize,
    fdw_open: u32,
    bytes_processed: u64,
    start_ms: u32,
    volume: u32,
}

static WAVE_DEVS: SyncCell<[WaveDevSlot; MAX_WAVE_DEVS]> = SyncCell::new([
    WaveDevSlot {
        used: false,
        is_input: false,
        pa_stream: ptr::null_mut(),
        channels: 2,
        sample_rate: 44100,
        block_align: 4,
        bits_per_sample: 16,
        callback: 0,
        instance: 0,
        fdw_open: 0,
        bytes_processed: 0,
        start_ms: 0,
        volume: 0xFFFF_FFFF,
    };
    MAX_WAVE_DEVS
]);

fn wave_handle_of(idx: usize) -> *mut c_void {
    (0xAA00_0000usize | idx) as *mut c_void
}

fn wave_idx_of(h: *mut c_void) -> Option<usize> {
    let v = h as usize;
    if (v & 0xFFFF_0000) != 0xAA00_0000 {
        return None;
    }
    let idx = v & 0xFFFF;
    if idx == 0 || idx >= MAX_WAVE_DEVS {
        return None;
    }
    unsafe {
        if (*WAVE_DEVS.get())[idx].used {
            Some(idx)
        } else {
            None
        }
    }
}

unsafe fn notify_wave_callback(slot: &WaveDevSlot, hdev: *mut c_void, msg: u32, param1: usize) {
    let cb_type = slot.fdw_open & CALLBACK_TYPEMASK;
    if slot.callback == 0 {
        return;
    }
    if cb_type == CALLBACK_EVENT {
        let sym = cole_sys::vtable::resolve_win_symbol(b"SetEvent");
        if sym != 0 {
            let set_ev: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32) = core::mem::transmute(sym);
            let _ = set_ev(slot.callback as *mut c_void);
        }
    } else if cb_type == CALLBACK_FUNCTION {
        type WaveCallbackFn = cole_sys::cole_winapi_ty!(unsafe fn(
            hdev: *mut c_void,
            u_msg: u32,
            dw_instance: usize,
            dw_param1: usize,
            dw_param2: usize,
        ));
        let f: WaveCallbackFn = core::mem::transmute(slot.callback);
        f(hdev, msg, slot.instance, param1, 0);
    }
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutGetNumDevs() -> u32 {
    1
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutGetDevCapsA(
    _device_id: usize,
    pwoc: *mut WaveOutCapsA,
    cbwoc: u32,
) -> u32 {
    if pwoc.is_null() || (cbwoc as usize) < core::mem::size_of::<WaveOutCapsA>() {
        return MMSYSERR_INVALPARAM;
    }
    let mut pname = [0u8; 32];
    let label = b"Coletitas Linux Audio\0";
    pname[..label.len()].copy_from_slice(label);
    let caps = WaveOutCapsA {
        mid: 1,
        pid: 100,
        driver_version: 0x0100,
        pname,
        formats: 0x000F_FFFF,
        channels: 2,
        reserved1: 0,
        support: 0x000C,
    };
    core::ptr::write_unaligned(pwoc, caps);
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutGetDevCapsW(
    _device_id: usize,
    pwoc: *mut WaveOutCapsW,
    cbwoc: u32,
) -> u32 {
    if pwoc.is_null() || (cbwoc as usize) < core::mem::size_of::<WaveOutCapsW>() {
        return MMSYSERR_INVALPARAM;
    }
    let mut pname = [0u16; 32];
    let label = b"Coletitas Linux Audio";
    for (i, &c) in label.iter().enumerate() {
        pname[i] = c as u16;
    }
    let caps = WaveOutCapsW {
        mid: 1,
        pid: 100,
        driver_version: 0x0100,
        pname,
        formats: 0x000F_FFFF,
        channels: 2,
        reserved1: 0,
        support: 0x000C,
    };
    core::ptr::write_unaligned(pwoc, caps);
    MMSYSERR_NOERROR
}
}

cole_sys::cole_winapi! {
pub unsafe fn waveOutOpen(
    phwo: *mut *mut c_void,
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
    if phwo.is_null() {
        return MMSYSERR_INVALPARAM;
    }
    *phwo = ptr::null_mut();

    let wfx = core::ptr::read_unaligned(pwfx);
    let devs = &mut *WAVE_DEVS.get();
    for i in 1..MAX_WAVE_DEVS {
        if !devs[i].used {
            let mut pa_ptr = ptr::null_mut();
            if ensure_pulse_simple() {
                if let Some(pa_new) = *PA_NEW.get() {
                    let pa_fmt = if wfx.format_tag == 3 || wfx.bits_per_sample == 32 {
                        5 // PA_SAMPLE_FLOAT32LE
                    } else if wfx.bits_per_sample == 8 {
                        0 // PA_SAMPLE_U8
                    } else {
                        3 // PA_SAMPLE_S16LE
                    };
                    let ss = PaSampleSpec {
                        format: pa_fmt,
                        rate: wfx.samples_per_sec.max(8000),
                        channels: (wfx.channels.clamp(1, 8)) as u8,
                    };
                    let mut err = 0i32;
                    pa_ptr = pa_new(
                        ptr::null(),
                        b"Coletitas\0".as_ptr(),
                        1, // PA_STREAM_PLAYBACK
                        ptr::null(),
                        b"WaveOut\0".as_ptr(),
                        &ss,
                        ptr::null(),
                        ptr::null(),
                        &mut err,
                    );
                }
            }
            devs[i] = WaveDevSlot {
                used: true,
                is_input: false,
                pa_stream: pa_ptr,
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
            cole_sys::log::cole_log_hex("[cole-audio] ", "waveOutOpen pa_stream=", pa_ptr as u64);
            let h = wave_handle_of(i);
            *phwo = h;
            let slot_copy = devs[i];
            notify_wave_callback(&slot_copy, h, WOM_OPEN, 0);
            return MMSYSERR_NOERROR;
        }
    }
    MMSYSERR_NOMEM
}
}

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
        cole_sys::log::cole_log_hex("[cole-audio] ", "waveOutClose pa_stream=", slot_copy.pa_stream as u64);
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

    let wfx = core::ptr::read_unaligned(pwfx);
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
        core::ptr::write_unaligned(pwfx, WaveFormatEx {
            format_tag: 1,
            channels: ch,
            samples_per_sec: sr,
            avg_bytes_per_sec: sr * (ba as u32),
            block_align: ba,
            bits_per_sample: bps,
            cb_size: 0,
        });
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
unsafe fn ds_buf_ok1(_this: *mut c_void) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_ok2(_this: *mut c_void, _a1: usize) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_ok3(_this: *mut c_void, _a1: usize, _a2: usize) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_ok4(_this: *mut c_void, _a1: usize, _a2: usize, _a3: usize) -> i32 {
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_set_format(this: *mut DSoundBufferObj, p_wfx: *const WaveFormatEx) -> i32 {
    if !this.is_null() && !p_wfx.is_null() {
        let wfx = core::ptr::read_unaligned(p_wfx);
        if wfx.samples_per_sec > 0 {
            (*this).sample_rate = wfx.samples_per_sec;
        }
        if wfx.channels > 0 {
            (*this).channels = wfx.channels;
        }
        if wfx.bits_per_sample > 0 {
            (*this).bits_per_sample = wfx.bits_per_sample;
        }
        (*this).avg_bytes_per_sec = (*this).sample_rate
            * ((*this).channels as u32)
            * (((*this).bits_per_sample as u32) / 8).max(1);
    }
    0
}
}

cole_sys::cole_winapi! {
unsafe fn ds_buf_set_freq(this: *mut DSoundBufferObj, dw_freq: u32) -> i32 {
    if !this.is_null() && dw_freq > 0 {
        (*this).sample_rate = dw_freq;
        (*this).avg_bytes_per_sec = (*this).sample_rate
            * ((*this).channels as u32)
            * (((*this).bits_per_sample as u32) / 8).max(1);
    }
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
        b[10] = ds_buf_ok3 as *const () as usize; // Initialize(this, pDS, pDesc)
        b[11] = ds_buf_lock as *const () as usize;
        b[12] = ds_buf_play as *const () as usize;
        b[13] = ds_buf_ok2 as *const () as usize; // SetCurrentPosition(this, dwPos)
        b[14] = ds_buf_set_format as *const () as usize; // SetFormat(this, pWfx)
        b[15] = ds_buf_ok2 as *const () as usize; // SetVolume(this, lVol)
        b[16] = ds_buf_ok2 as *const () as usize; // SetPan(this, lPan)
        b[17] = ds_buf_set_freq as *const () as usize; // SetFrequency(this, dwFreq)
        b[18] = ds_buf_stop as *const () as usize;
        b[19] = ds_buf_unlock as *const () as usize;
        b[20] = ds_buf_ok1 as *const () as usize; // Restore(this)
        b[21] = ds_buf_ok4 as *const () as usize; // SetFX(this, count, pDesc, pRes)

        let d = &mut *DS_VTBL.get();
        d[0] = ds_qi as *const () as usize;
        d[1] = ds_addref as *const () as usize;
        d[2] = ds_release as *const () as usize;
        d[3] = ds_create_sound_buffer as *const () as usize;
        d[4] = ds_get_caps as *const () as usize;
        d[5] = ds_duplicate_buffer as *const () as usize;
        d[6] = ds_buf_ok3 as *const () as usize; // SetCooperativeLevel(this, hwnd, dwLevel)
        d[7] = ds_buf_ok1 as *const () as usize; // Compact(this)
        d[8] = ds_get_speaker_config as *const () as usize;
        d[9] = ds_buf_ok2 as *const () as usize; // SetSpeakerConfig(this, dwCfg)
        d[10] = ds_buf_ok2 as *const () as usize; // Initialize(this, pcGuid)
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
        let wfx = core::ptr::read_unaligned((*p_desc).lpwfx_format);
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
            cole_sys::log::cole_log_hex("[cole-audio] ", "DSoundCreateBuf pa_stream=", (*obj).pa_stream as u64);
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
        *p_cfg = 4; // DSSPEAKER_STEREO (0x04; 0x02 era DSSPEAKER_MONO!)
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
        b"ColeCreateMMDeviceEnumerator" => fn_addr(wasapi::ColeCreateMMDeviceEnumerator as *const ()),
        b"ActivateAudioInterfaceAsync" => fn_addr(wasapi::ActivateAudioInterfaceAsync as *const ()),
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

