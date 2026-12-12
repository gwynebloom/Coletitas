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

#[repr(C)]
#[derive(Copy, Clone, Default)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

unsafe extern "C" {
    fn dlopen(filename: *const u8, flags: i32) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const u8) -> *mut c_void;
    fn clock_gettime(clk_id: i32, tp: *mut Timespec) -> i32;
}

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

#[repr(C)]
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
        let sym = dlsym(ptr::null_mut(), b"SetEvent\0".as_ptr());
        if !sym.is_null() {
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

    let wfx = *pwfx;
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

