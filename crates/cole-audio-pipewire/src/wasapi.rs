//! Full WASAPI (Windows Audio Session API) + MMDeviceAPI implementation
//! backed by PipeWire-Pulse (`libpulse-simple.so.0`) with low-latency `PaBufferAttr`,
//! lock-free SPSC ring buffer, dedicated `pthread` pump thread, and real Win32 `SetEvent`
//! signaling for `AUDCLNT_STREAMFLAGS_EVENTCALLBACK`.

use cole_sys::posix::*;
use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use super::{
    CLOCK_MONOTONIC, PA_FLUSH, PA_FREE, PA_NEW, PA_READ, PA_WRITE, PaSampleSpec, WaveFormatEx,
    ensure_pulse_simple,
};

// ---------------------------------------------------------------------------
// HRESULTs & WASAPI Constants
// ---------------------------------------------------------------------------

const S_OK: i32 = 0;
const S_FALSE: i32 = 1;
const E_NOTIMPL: i32 = 0x8000_4001u32 as i32;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const E_POINTER: i32 = 0x8000_4003u32 as i32;
const E_FAIL: i32 = 0x8000_4005u32 as i32;
const E_OUTOFMEMORY: i32 = 0x8007_000Eu32 as i32;
const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const E_NOTFOUND: i32 = 0x8007_0490u32 as i32;
const STG_E_ACCESSDENIED: i32 = 0x8003_0005u32 as i32;

const AUDCLNT_E_NOT_INITIALIZED: i32 = 0x8889_0001u32 as i32;
const AUDCLNT_E_ALREADY_INITIALIZED: i32 = 0x8889_0002u32 as i32;
const AUDCLNT_E_WRONG_ENDPOINT_TYPE: i32 = 0x8889_0003u32 as i32;
const AUDCLNT_E_NOT_STOPPED: i32 = 0x8889_0005u32 as i32;
const AUDCLNT_E_BUFFER_TOO_LARGE: i32 = 0x8889_0006u32 as i32;
const AUDCLNT_E_OUT_OF_ORDER: i32 = 0x8889_0007u32 as i32;
const AUDCLNT_E_UNSUPPORTED_FORMAT: i32 = 0x8889_0008u32 as i32;
const AUDCLNT_E_INVALID_SIZE: i32 = 0x8889_0009u32 as i32;
const AUDCLNT_E_BUFFER_OPERATION_PENDING: i32 = 0x8889_000Bu32 as i32;
const AUDCLNT_E_EVENTHANDLE_NOT_SET: i32 = 0x8889_0014u32 as i32;
const AUDCLNT_S_BUFFER_EMPTY: i32 = 0x0889_0001;

const E_RENDER: u32 = 0;
const E_CAPTURE: u32 = 1;
const E_ALL: u32 = 2;

const DEVICE_STATE_ACTIVE: u32 = 0x0000_0001;

const AUDCLNT_SHAREMODE_SHARED: u32 = 0;
const AUDCLNT_SHAREMODE_EXCLUSIVE: u32 = 1;

const AUDCLNT_STREAMFLAGS_LOOPBACK: u32 = 0x0002_0000;
const AUDCLNT_STREAMFLAGS_EVENTCALLBACK: u32 = 0x0004_0000;

const AUDCLNT_BUFFERFLAGS_SILENT: u32 = 0x0000_0002;
const AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ: u32 = 0x0000_0001;

const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

// PulseAudio sample format enums (pa_sample_format_t)
const PA_SAMPLE_U8: i32 = 0;
const PA_SAMPLE_S16LE: i32 = 3;
const PA_SAMPLE_FLOAT32LE: i32 = 5;
const PA_SAMPLE_S32LE: i32 = 7;
const PA_SAMPLE_S24LE: i32 = 9;

const PA_STREAM_PLAYBACK: i32 = 1;
const PA_STREAM_RECORD: i32 = 2;

// PROPVARIANT types
const VT_EMPTY: u16 = 0;
const VT_UI4: u16 = 19;
const VT_LPWSTR: u16 = 31;
const VT_BLOB: u16 = 65;

// 100-nanosecond units (REFERENCE_TIME)
const DEFAULT_PERIOD_HNS: i64 = 100_000; // 10 ms
const MIN_PERIOD_HNS: i64 = 30_000; // 3 ms
const MAX_BUFFER_HNS: i64 = 20_000_000; // 2000 ms

// ---------------------------------------------------------------------------
// Structures & GUIDs
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct PropertyKey {
    pub fmtid: Guid,
    pub pid: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct PropVariant {
    pub vt: u16,
    pub reserved1: u16,
    pub reserved2: u16,
    pub reserved3: u16,
    pub data0: u64,
    pub data1: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct WaveFormatExtensible {
    pub format: WaveFormatEx,
    pub valid_bits_per_sample: u16,
    pub channel_mask: u32,
    pub sub_format: Guid,
}

#[repr(C)]
struct PaBufferAttr {
    maxlength: u32,
    tlength: u32,
    prebuf: u32,
    minreq: u32,
    fragsize: u32,
}

const IID_IUNKNOWN: Guid = Guid {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

const IID_IMMDEVICE_ENUMERATOR: Guid = Guid {
    data1: 0xA956_64D2,
    data2: 0x9614,
    data3: 0x4F35,
    data4: [0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6],
};

const IID_IMMDEVICE_COLLECTION: Guid = Guid {
    data1: 0x0BD7_A1BE,
    data2: 0x7A1A,
    data3: 0x44DB,
    data4: [0x83, 0x97, 0xCC, 0x53, 0x92, 0x38, 0x7B, 0x5E],
};

const IID_IMMDEVICE: Guid = Guid {
    data1: 0xD666_063F,
    data2: 0x1587,
    data3: 0x4E43,
    data4: [0x81, 0xF1, 0xB9, 0x48, 0xE8, 0x07, 0x36, 0x3F],
};

const IID_IMMENDPOINT: Guid = Guid {
    data1: 0x1BE0_9788,
    data2: 0x6894,
    data3: 0x4089,
    data4: [0x85, 0x86, 0x9A, 0x2A, 0x6C, 0x26, 0x5A, 0xC5],
};

const IID_IPROPERTY_STORE: Guid = Guid {
    data1: 0x886D_8EEB,
    data2: 0x8CF2,
    data3: 0x4446,
    data4: [0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99],
};

const IID_IAUDIO_CLIENT: Guid = Guid {
    data1: 0x1CB9_AD4C,
    data2: 0xDBFA,
    data3: 0x4C32,
    data4: [0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2],
};

const IID_IAUDIO_CLIENT2: Guid = Guid {
    data1: 0x7267_78CD,
    data2: 0xF60A,
    data3: 0x4EDA,
    data4: [0x82, 0xDE, 0xE4, 0x76, 0x10, 0xCD, 0x78, 0xAA],
};

const IID_IAUDIO_CLIENT3: Guid = Guid {
    data1: 0x7ED4_EE07,
    data2: 0x8E67,
    data3: 0x4CD4,
    data4: [0x8C, 0x1A, 0x2B, 0x7A, 0x59, 0x87, 0xAD, 0x42],
};

const IID_IAUDIO_RENDER_CLIENT: Guid = Guid {
    data1: 0xF294_ACFC,
    data2: 0x3146,
    data3: 0x4483,
    data4: [0xA7, 0xBF, 0xAD, 0xDC, 0xA7, 0xC2, 0x60, 0xE2],
};

const IID_IAUDIO_CAPTURE_CLIENT: Guid = Guid {
    data1: 0xC8AD_BD64,
    data2: 0xE71E,
    data3: 0x48A0,
    data4: [0xA4, 0xDE, 0x18, 0x5C, 0x39, 0x5C, 0xD3, 0x17],
};

const IID_IAUDIO_CLOCK: Guid = Guid {
    data1: 0xCD63_314F,
    data2: 0x3FBA,
    data3: 0x4A1B,
    data4: [0x81, 0x2C, 0xEF, 0x96, 0x35, 0x87, 0x28, 0xE7],
};

const IID_ISIMPLE_AUDIO_VOLUME: Guid = Guid {
    data1: 0x87CE_5498,
    data2: 0x68D6,
    data3: 0x44E5,
    data4: [0x92, 0x15, 0x6D, 0xA4, 0x7E, 0xF8, 0x83, 0xD8],
};

const IID_IAUDIO_STREAM_VOLUME: Guid = Guid {
    data1: 0x9301_4887,
    data2: 0x242D,
    data3: 0x4068,
    data4: [0x8A, 0x15, 0xCF, 0x5E, 0x93, 0xB9, 0x0F, 0xE3],
};

const IID_IAUDIO_ENDPOINT_VOLUME: Guid = Guid {
    data1: 0x5CDF_2C82,
    data2: 0x841E,
    data3: 0x4546,
    data4: [0x97, 0x22, 0x0C, 0xF7, 0x40, 0x78, 0x22, 0x9A],
};

const IID_IAUDIO_SESSION_CONTROL: Guid = Guid {
    data1: 0xF4B1_A599,
    data2: 0x7266,
    data3: 0x4319,
    data4: [0xA8, 0xCA, 0xE7, 0x0A, 0xCB, 0x11, 0xE8, 0xCD],
};

const IID_IAUDIO_SESSION_CONTROL2: Guid = Guid {
    data1: 0xBFB7_FF88,
    data2: 0x7239,
    data3: 0x4FC9,
    data4: [0x8F, 0xA2, 0x07, 0xC9, 0x50, 0xBE, 0x9C, 0x6D],
};

const IID_IAUDIO_SESSION_MANAGER: Guid = Guid {
    data1: 0xBFA9_71F1,
    data2: 0x4D5E,
    data3: 0x40BB,
    data4: [0x93, 0x5E, 0x96, 0x70, 0x39, 0xBF, 0xBE, 0xE4],
};

const IID_IAUDIO_SESSION_MANAGER2: Guid = Guid {
    data1: 0x77AA_99A0,
    data2: 0x1BD6,
    data3: 0x484F,
    data4: [0x8B, 0xC7, 0x2C, 0x65, 0x4C, 0x9A, 0x9B, 0x6F],
};

const IID_IACTIVATE_AUDIO_INTERFACE_ASYNC_OP: Guid = Guid {
    data1: 0x72A2_2D78,
    data2: 0xCDE4,
    data3: 0x431D,
    data4: [0xB8, 0xCC, 0x84, 0x3A, 0x71, 0x19, 0x9B, 0x6D],
};

const KSDATAFORMAT_SUBTYPE_PCM: Guid = Guid {
    data1: 0x0000_0001,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};

const KSDATAFORMAT_SUBTYPE_IEEE_FLOAT: Guid = Guid {
    data1: 0x0000_0003,
    data2: 0x0000,
    data3: 0x0010,
    data4: [0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71],
};

// Property keys
const PKEY_DEVICE_FMTID: Guid = Guid {
    data1: 0xA45C_254E,
    data2: 0xDF1C,
    data3: 0x4EFD,
    data4: [0x80, 0x20, 0x67, 0xD1, 0x46, 0xA8, 0x50, 0xE0],
};

const PKEY_DEVICE_IFACE_FMTID: Guid = Guid {
    data1: 0x026E_516E,
    data2: 0xB814,
    data3: 0x414B,
    data4: [0x83, 0xCD, 0x85, 0x6D, 0x6F, 0xEF, 0x48, 0x22],
};

const PKEY_AUDIOENGINE_DEVICEFORMAT_FMTID: Guid = Guid {
    data1: 0xF19F_064D,
    data2: 0x082C,
    data3: 0x4E27,
    data4: [0xBC, 0x73, 0x68, 0x82, 0xA1, 0xBB, 0x8E, 0x4C],
};

const PKEY_AUDIOENGINE_OEMFORMAT_FMTID: Guid = Guid {
    data1: 0xE487_0E26,
    data2: 0x3CC5,
    data3: 0x4CD2,
    data4: [0xBA, 0x46, 0xCA, 0x0A, 0x9A, 0x70, 0xED, 0x04],
};

const PKEY_AUDIOENDPOINT_FMTID: Guid = Guid {
    data1: 0x1DA5_D803,
    data2: 0xD492,
    data3: 0x4EDD,
    data4: [0x8C, 0x23, 0xE0, 0xC0, 0xFF, 0xEE, 0x7F, 0x0E],
};

// Device IDs (ASCII -> UTF-16LE on allocation)
const RENDER_DEV_ID: &[u8] = b"{0.0.0.00000000}.{cole-pipewire-render-0}";
const CAPTURE_DEV_ID: &[u8] = b"{0.0.1.00000000}.{cole-pipewire-capture-0}";

// ---------------------------------------------------------------------------
// Helpers: Time, Win32 SetEvent, CoTaskMem-compatible allocators
// ---------------------------------------------------------------------------

#[inline]
unsafe fn qpc_100ns() -> u64 {
    let mut ts = Timespec::default();
    if clock_gettime(CLOCK_MONOTONIC, &mut ts) == 0 {
        (ts.tv_sec as u64)
            .wrapping_mul(10_000_000)
            .wrapping_add((ts.tv_nsec as u64) / 100)
    } else {
        0
    }
}

static SET_EVENT_FN: AtomicUsize = AtomicUsize::new(0);

#[inline]
unsafe fn signal_win32_event(handle: usize) {
    if handle == 0 {
        return;
    }
    let mut f = SET_EVENT_FN.load(Ordering::Acquire);
    if f == 0 {
        f = cole_sys::vtable::resolve_win_symbol(b"SetEvent");
        if f != 0 {
            SET_EVENT_FN.store(f, Ordering::Release);
        }
    }
    if f != 0 {
        let set_event: cole_sys::cole_winapi_ty!(unsafe fn(usize) -> i32) = core::mem::transmute(f);
        let _ = set_event(handle);
    }
}

unsafe fn alloc_cotask_utf16(ascii: &[u8]) -> *mut u16 {
    let n = ascii.len() + 1;
    let p = malloc(n * 2) as *mut u16;
    if p.is_null() {
        return ptr::null_mut();
    }
    for (i, &b) in ascii.iter().enumerate() {
        *p.add(i) = b as u16;
    }
    *p.add(ascii.len()) = 0;
    p
}

unsafe fn alloc_mix_format_extensible(rate: u32, channels: u16) -> *mut WaveFormatExtensible {
    let p = malloc(core::mem::size_of::<WaveFormatExtensible>()) as *mut WaveFormatExtensible;
    if p.is_null() {
        return ptr::null_mut();
    }
    let ch = channels.clamp(1, 8);
    let block_align = ch * 4; // 32-bit float
    let channel_mask = match ch {
        1 => 0x0000_0004, // SPEAKER_FRONT_CENTER
        2 => 0x0000_0003, // SPEAKER_FRONT_LEFT | SPEAKER_FRONT_RIGHT
        4 => 0x0000_0033, // Quad
        6 => 0x0000_003F, // 5.1
        8 => 0x0000_063F, // 7.1
        _ => 0x0000_0003,
    };
    ptr::write_unaligned(p, WaveFormatExtensible {
        format: WaveFormatEx {
            format_tag: WAVE_FORMAT_EXTENSIBLE,
            channels: ch,
            samples_per_sec: rate,
            avg_bytes_per_sec: rate * (block_align as u32),
            block_align,
            bits_per_sample: 32,
            cb_size: 22,
        },
        valid_bits_per_sample: 32,
        channel_mask,
        sub_format: KSDATAFORMAT_SUBTYPE_IEEE_FLOAT,
    });
    p
}

#[inline]
unsafe fn guid_eq(a: *const Guid, b: &Guid) -> bool {
    if a.is_null() {
        return false;
    }
    ptr::read_unaligned(a) == *b
}

#[derive(Copy, Clone)]
struct ParsedFormat {
    pa_format: i32,
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
    block_align: u16,
    is_float: bool,
}

unsafe fn parse_wave_format(fmt: *const WaveFormatEx) -> Option<ParsedFormat> {
    if fmt.is_null() {
        return None;
    }
    let wfx = ptr::read_unaligned(fmt);
    if wfx.channels == 0 || wfx.channels > 8 || wfx.samples_per_sec < 8000 || wfx.samples_per_sec > 384_000 {
        return None;
    }
    let (is_float, bits) = match wfx.format_tag {
        WAVE_FORMAT_PCM => (false, wfx.bits_per_sample),
        WAVE_FORMAT_IEEE_FLOAT => {
            if wfx.bits_per_sample != 32 {
                return None;
            }
            (true, 32)
        }
        WAVE_FORMAT_EXTENSIBLE => {
            if wfx.cb_size < 22 {
                return None;
            }
            let ext = ptr::read_unaligned(fmt as *const WaveFormatExtensible);
            let sub_fmt: Guid = ext.sub_format;
            if sub_fmt == KSDATAFORMAT_SUBTYPE_IEEE_FLOAT {
                if wfx.bits_per_sample != 32 {
                    return None;
                }
                (true, 32)
            } else if sub_fmt == KSDATAFORMAT_SUBTYPE_PCM {
                (false, wfx.bits_per_sample)
            } else {
                return None;
            }
        }
        _ => return None,
    };

    let pa_format = if is_float {
        PA_SAMPLE_FLOAT32LE
    } else {
        match bits {
            8 => PA_SAMPLE_U8,
            16 => PA_SAMPLE_S16LE,
            24 => PA_SAMPLE_S24LE,
            32 => PA_SAMPLE_S32LE,
            _ => return None,
        }
    };

    let expected_ba = wfx.channels * (bits / 8);
    let block_align = if wfx.block_align == expected_ba {
        wfx.block_align
    } else if wfx.block_align == 0 {
        expected_ba
    } else {
        return None;
    };

    Some(ParsedFormat {
        pa_format,
        sample_rate: wfx.samples_per_sec,
        channels: wfx.channels,
        bits_per_sample: bits,
        block_align,
        is_float,
    })
}

// ---------------------------------------------------------------------------
// Shared Audio Client State & Pump Thread
// ---------------------------------------------------------------------------

struct AudioClientState {
    ref_count: AtomicU32,
    is_capture: bool,
    initialized: AtomicBool,
    running: AtomicBool,
    stop_thread: AtomicBool,
    thread_started: AtomicBool,
    thread_handle: usize,

    // Format
    pa_format: i32,
    sample_rate: u32,
    channels: u16,
    bits_per_sample: u16,
    block_align: u16,
    is_float: bool,

    // Buffering
    stream_flags: u32,
    buffer_frames: u32,
    period_frames: u32,
    ring_buf: *mut u8,
    staging_buf: *mut u8,
    staging_locked: AtomicBool,
    staging_frames: u32,

    // Lock-free SPSC frame cursors (monotonic)
    write_frames: AtomicU64,
    read_frames: AtomicU64,
    frames_played: AtomicU64,

    // Event callback
    event_handle: AtomicUsize,

    // PipeWire-Pulse handle
    pa_stream: *mut c_void,

    // Volume & Mute (f32 bits in AtomicU32)
    master_vol_bits: AtomicU32,
    muted: AtomicBool,
    channel_vol_bits: [AtomicU32; 8],
}

impl AudioClientState {
    unsafe fn new(is_capture: bool) -> *mut Self {
        let p = calloc(1, core::mem::size_of::<Self>()) as *mut Self;
        if p.is_null() {
            return ptr::null_mut();
        }
        (*p).ref_count = AtomicU32::new(1);
        (*p).is_capture = is_capture;
        (*p).pa_format = PA_SAMPLE_FLOAT32LE;
        (*p).sample_rate = 48_000;
        (*p).channels = 2;
        (*p).bits_per_sample = 32;
        (*p).block_align = 8;
        (*p).is_float = true;
        (*p).master_vol_bits = AtomicU32::new(1.0f32.to_bits());
        (*p).muted = AtomicBool::new(false);
        for i in 0..8 {
            (*p).channel_vol_bits[i] = AtomicU32::new(1.0f32.to_bits());
        }
        p
    }

    unsafe fn add_ref(this: *mut Self) {
        if !this.is_null() {
            (*this).ref_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    unsafe fn release(this: *mut Self) {
        if this.is_null() {
            return;
        }
        if (*this).ref_count.fetch_sub(1, Ordering::AcqRel) == 1 {
            (*this).running.store(false, Ordering::Release);
            (*this).stop_thread.store(true, Ordering::Release);
            if (*this).thread_started.swap(false, Ordering::AcqRel) && (*this).thread_handle != 0 {
                pthread_join((*this).thread_handle, ptr::null_mut());
                (*this).thread_handle = 0;
            }
            if !(*this).pa_stream.is_null() {
                cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI release pa_stream=", (*this).pa_stream as u64);
                cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI release frames_played=", (*this).frames_played.load(Ordering::Relaxed));
                cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI release write_frames=", (*this).write_frames.load(Ordering::Relaxed));
                if let Some(free_fn) = *PA_FREE.get() {
                    free_fn((*this).pa_stream);
                }
                (*this).pa_stream = ptr::null_mut();
            }
            if !(*this).ring_buf.is_null() {
                free((*this).ring_buf as *mut c_void);
                (*this).ring_buf = ptr::null_mut();
            }
            if !(*this).staging_buf.is_null() {
                free((*this).staging_buf as *mut c_void);
                (*this).staging_buf = ptr::null_mut();
            }
            free(this as *mut c_void);
        }
    }

    #[inline]
    unsafe fn padding_frames(&self) -> u32 {
        let w = self.write_frames.load(Ordering::Acquire);
        let r = self.read_frames.load(Ordering::Acquire);
        w.saturating_sub(r).min(self.buffer_frames as u64) as u32
    }

    unsafe fn apply_volume_inplace(&self, buf: *mut u8, num_frames: u32) {
        let muted = self.muted.load(Ordering::Relaxed);
        let master = f32::from_bits(self.master_vol_bits.load(Ordering::Relaxed)).clamp(0.0, 1.0);
        let ch_count = (self.channels as usize).min(8);

        if muted || master <= 0.0001 {
            let total_bytes = (num_frames as usize) * (self.block_align as usize);
            let fill = if self.pa_format == PA_SAMPLE_U8 { 0x80u8 } else { 0u8 };
            ptr::write_bytes(buf, fill, total_bytes);
            return;
        }

        let mut all_unity = master >= 0.9999 && master <= 1.0001;
        let mut gains = [1.0f32; 8];
        for c in 0..ch_count {
            let cv = f32::from_bits(self.channel_vol_bits[c].load(Ordering::Relaxed)).clamp(0.0, 1.0);
            gains[c] = master * cv;
            if gains[c] < 0.9999 || gains[c] > 1.0001 {
                all_unity = false;
            }
        }
        if all_unity {
            return;
        }

        let frames = num_frames as usize;
        if self.is_float && self.bits_per_sample == 32 {
            let samples = buf as *mut f32;
            for f in 0..frames {
                let base = f * ch_count;
                for c in 0..ch_count {
                    let s = ptr::read_unaligned(samples.add(base + c));
                    ptr::write_unaligned(samples.add(base + c), s * gains[c]);
                }
            }
        } else if !self.is_float && self.bits_per_sample == 16 {
            let samples = buf as *mut i16;
            for f in 0..frames {
                let base = f * ch_count;
                for c in 0..ch_count {
                    let s = ptr::read_unaligned(samples.add(base + c)) as f32;
                    let scaled = (s * gains[c]).clamp(-32768.0, 32767.0) as i16;
                    ptr::write_unaligned(samples.add(base + c), scaled);
                }
            }
        } else if !self.is_float && self.bits_per_sample == 32 {
            let samples = buf as *mut i32;
            for f in 0..frames {
                let base = f * ch_count;
                for c in 0..ch_count {
                    let s = ptr::read_unaligned(samples.add(base + c)) as f32;
                    let scaled = (s * gains[c]).clamp(-2147483648.0, 2147483520.0) as i32;
                    ptr::write_unaligned(samples.add(base + c), scaled);
                }
            }
        }
    }
}

unsafe extern "C" fn wasapi_pump_thread(arg: *mut c_void) -> *mut c_void {
    let state = arg as *mut AudioClientState;
    if state.is_null() {
        return ptr::null_mut();
    }

    let st = &*state;
    let period_frames = st.period_frames.max(64) as usize;
    let block_align = st.block_align.max(1) as usize;
    let chunk_bytes = period_frames * block_align;
    let period_us = ((period_frames as u64) * 1_000_000 / (st.sample_rate.max(8000) as u64)).max(1000) as u32;
    let silence_byte = if st.pa_format == PA_SAMPLE_U8 { 0x80u8 } else { 0u8 };

    let chunk_buf = malloc(chunk_bytes) as *mut u8;
    if chunk_buf.is_null() {
        return ptr::null_mut();
    }
    let mut dbg_ticks: u32 = 0;

    while !st.stop_thread.load(Ordering::Acquire) {
        if !st.running.load(Ordering::Acquire) {
            usleep(2000);
            continue;
        }

        if !st.is_capture {
            // Render path: drain up to period_frames from ring buffer
            let w = st.write_frames.load(Ordering::Acquire);
            let r = st.read_frames.load(Ordering::Acquire);
            let avail = w.saturating_sub(r) as usize;
            let to_read = avail.min(period_frames);

            if to_read > 0 && !st.ring_buf.is_null() {
                let cap = st.buffer_frames as usize;
                let start = (r as usize) % cap;
                let first = to_read.min(cap - start);
                let second = to_read - first;

                ptr::copy_nonoverlapping(
                    st.ring_buf.add(start * block_align),
                    chunk_buf,
                    first * block_align,
                );
                if second > 0 {
                    ptr::copy_nonoverlapping(
                        st.ring_buf,
                        chunk_buf.add(first * block_align),
                        second * block_align,
                    );
                }
                st.read_frames.store(r + (to_read as u64), Ordering::Release);
            }

            if to_read < period_frames {
                ptr::write_bytes(
                    chunk_buf.add(to_read * block_align),
                    silence_byte,
                    (period_frames - to_read) * block_align,
                );
            }

            // Write to PipeWire-Pulse (naturally paces at hardware DAC clock)
            let mut wrote_pa = false;
            if !st.pa_stream.is_null() {
                if let Some(write_fn) = *PA_WRITE.get() {
                    let mut err = 0i32;
                    let rc = write_fn(st.pa_stream, chunk_buf as *const c_void, chunk_bytes, &mut err);
                    if rc >= 0 {
                        wrote_pa = true;
                    } else if dbg_ticks < 5 {
                        cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI pa_write err=", err as u64);
                    }
                }
            }
            if dbg_ticks < 2 {
                cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI pump tick to_read=", to_read as u64);
                cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI pump ev=", st.event_handle.load(Ordering::Relaxed) as u64);
                dbg_ticks += 1;
            }
            if !wrote_pa {
                usleep(period_us);
            }

            st.frames_played.fetch_add(period_frames as u64, Ordering::Release);

            if (st.stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) != 0 {
                let ev = st.event_handle.load(Ordering::Acquire);
                if ev != 0 {
                    signal_win32_event(ev);
                }
            }
        } else {
            // Capture path: read from PipeWire-Pulse into ring buffer
            let mut read_pa = false;
            if !st.pa_stream.is_null() {
                if let Some(read_fn) = *PA_READ.get() {
                    let mut err = 0i32;
                    let rc = read_fn(st.pa_stream, chunk_buf as *mut c_void, chunk_bytes, &mut err);
                    if rc >= 0 {
                        read_pa = true;
                    }
                }
            }
            if !read_pa {
                ptr::write_bytes(chunk_buf, silence_byte, chunk_bytes);
                usleep(period_us);
            }

            if !st.ring_buf.is_null() {
                let cap = st.buffer_frames as usize;
                let w = st.write_frames.load(Ordering::Acquire);
                let r = st.read_frames.load(Ordering::Acquire);
                let used = w.saturating_sub(r) as usize;
                let free_space = cap.saturating_sub(used);
                let to_write = period_frames.min(free_space);
                if to_write > 0 {
                    let start = (w as usize) % cap;
                    let first = to_write.min(cap - start);
                    let second = to_write - first;
                    ptr::copy_nonoverlapping(
                        chunk_buf,
                        st.ring_buf.add(start * block_align),
                        first * block_align,
                    );
                    if second > 0 {
                        ptr::copy_nonoverlapping(
                            chunk_buf.add(first * block_align),
                            st.ring_buf,
                            second * block_align,
                        );
                    }
                    st.write_frames.store(w + (to_write as u64), Ordering::Release);
                }
            }

            st.frames_played.fetch_add(period_frames as u64, Ordering::Release);

            if (st.stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) != 0 {
                let ev = st.event_handle.load(Ordering::Acquire);
                if ev != 0 {
                    signal_win32_event(ev);
                }
            }
        }
    }

    free(chunk_buf as *mut c_void);
    ptr::null_mut()
}

// ---------------------------------------------------------------------------
// 1. IMMDeviceEnumerator
// ---------------------------------------------------------------------------

#[repr(C)]
struct MMDeviceEnumeratorVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    enum_audio_endpoints: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32),
    get_default_audio_endpoint: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, u32, *mut *mut c_void) -> i32),
    get_device: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const u16, *mut *mut c_void) -> i32),
    register_endpoint_notification_callback: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void) -> i32),
    unregister_endpoint_notification_callback: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void) -> i32),
}

#[repr(C)]
struct MMDeviceEnumeratorObj {
    vtbl: *const MMDeviceEnumeratorVtbl,
    ref_count: AtomicU32,
}

static MM_DEV_ENUM_VTBL: MMDeviceEnumeratorVtbl = MMDeviceEnumeratorVtbl {
    query_interface: enum_qi,
    add_ref: enum_add_ref,
    release: enum_release,
    enum_audio_endpoints: enum_audio_endpoints,
    get_default_audio_endpoint: enum_get_default_endpoint,
    get_device: enum_get_device,
    register_endpoint_notification_callback: enum_register_cb,
    unregister_endpoint_notification_callback: enum_unregister_cb,
};

cole_sys::cole_winapi! {
unsafe fn enum_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IMMDEVICE_ENUMERATOR) {
        enum_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn enum_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut MMDeviceEnumeratorObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn enum_release(this: *mut c_void) -> u32 {
    let obj = this as *mut MMDeviceEnumeratorObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn enum_audio_endpoints(
    _this: *mut c_void,
    data_flow: u32,
    state_mask: u32,
    pp_devices: *mut *mut c_void,
) -> i32 {
    if pp_devices.is_null() {
        return E_POINTER;
    }
    *pp_devices = ptr::null_mut();
    if data_flow > E_ALL {
        return E_INVALIDARG;
    }
    let active = (state_mask & DEVICE_STATE_ACTIVE) != 0;
    let col = create_device_collection(data_flow, active);
    if col.is_null() {
        return E_OUTOFMEMORY;
    }
    *pp_devices = col;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn enum_get_default_endpoint(
    _this: *mut c_void,
    data_flow: u32,
    _role: u32,
    pp_endpoint: *mut *mut c_void,
) -> i32 {
    if pp_endpoint.is_null() {
        return E_POINTER;
    }
    *pp_endpoint = ptr::null_mut();
    let is_capture = match data_flow {
        E_RENDER => false,
        E_CAPTURE => true,
        _ => return E_INVALIDARG,
    };
    let dev = create_mm_device(is_capture);
    if dev.is_null() {
        return E_OUTOFMEMORY;
    }
    *pp_endpoint = dev;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn enum_get_device(
    _this: *mut c_void,
    pwstr_id: *const u16,
    pp_device: *mut *mut c_void,
) -> i32 {
    if pp_device.is_null() {
        return E_POINTER;
    }
    *pp_device = ptr::null_mut();
    if pwstr_id.is_null() {
        return E_INVALIDARG;
    }
    // Check if ID contains "capture" or "{0.0.1."
    let mut is_capture = false;
    let mut i = 0usize;
    while i < 128 {
        let c = *pwstr_id.add(i);
        if c == 0 {
            break;
        }
        if c == b'1' as u16 && i == 5 {
            is_capture = true;
            break;
        }
        i += 1;
    }
    let dev = create_mm_device(is_capture);
    if dev.is_null() {
        return E_OUTOFMEMORY;
    }
    *pp_device = dev;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn enum_register_cb(_this: *mut c_void, p_client: *mut c_void) -> i32 {
    if p_client.is_null() {
        return E_POINTER;
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn enum_unregister_cb(_this: *mut c_void, p_client: *mut c_void) -> i32 {
    if p_client.is_null() {
        return E_POINTER;
    }
    S_OK
}
}

// Entry point invoked by `cole-ole` (`CoCreateInstance` / `CoCreateInstanceEx`)
// for `CLSID_MMDeviceEnumerator` (`{BCDE0395-E52F-467C-8E3D-C4579291692E}`).
cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ColeCreateMMDeviceEnumerator(
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if !riid.is_null() && !guid_eq(riid, &IID_IUNKNOWN) && !guid_eq(riid, &IID_IMMDEVICE_ENUMERATOR) {
        return E_NOINTERFACE;
    }
    let obj = calloc(1, core::mem::size_of::<MMDeviceEnumeratorObj>()) as *mut MMDeviceEnumeratorObj;
    if obj.is_null() {
        return E_OUTOFMEMORY;
    }
    (*obj).vtbl = &MM_DEV_ENUM_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    *ppv = obj as *mut c_void;
    S_OK
}
}

// ---------------------------------------------------------------------------
// 2. IMMDeviceCollection
// ---------------------------------------------------------------------------

#[repr(C)]
struct MMDeviceCollectionVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_count: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
    item: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *mut *mut c_void) -> i32),
}

#[repr(C)]
struct MMDeviceCollectionObj {
    vtbl: *const MMDeviceCollectionVtbl,
    ref_count: AtomicU32,
    count: u32,
    flows: [bool; 2], // false = render, true = capture
}

static MM_DEV_COL_VTBL: MMDeviceCollectionVtbl = MMDeviceCollectionVtbl {
    query_interface: col_qi,
    add_ref: col_add_ref,
    release: col_release,
    get_count: col_get_count,
    item: col_item,
};

unsafe fn create_device_collection(data_flow: u32, active: bool) -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<MMDeviceCollectionObj>()) as *mut MMDeviceCollectionObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    (*obj).vtbl = &MM_DEV_COL_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    if !active {
        (*obj).count = 0;
    } else if data_flow == E_RENDER {
        (*obj).count = 1;
        (*obj).flows[0] = false;
    } else if data_flow == E_CAPTURE {
        (*obj).count = 1;
        (*obj).flows[0] = true;
    } else {
        (*obj).count = 2;
        (*obj).flows[0] = false;
        (*obj).flows[1] = true;
    }
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn col_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IMMDEVICE_COLLECTION) {
        col_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn col_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut MMDeviceCollectionObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn col_release(this: *mut c_void) -> u32 {
    let obj = this as *mut MMDeviceCollectionObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn col_get_count(this: *mut c_void, pc_devices: *mut u32) -> i32 {
    if pc_devices.is_null() {
        return E_POINTER;
    }
    let obj = this as *mut MMDeviceCollectionObj;
    *pc_devices = (*obj).count;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn col_item(this: *mut c_void, n_device: u32, pp_device: *mut *mut c_void) -> i32 {
    if pp_device.is_null() {
        return E_POINTER;
    }
    *pp_device = ptr::null_mut();
    let obj = this as *mut MMDeviceCollectionObj;
    if n_device >= (*obj).count {
        return E_INVALIDARG;
    }
    let dev = create_mm_device((*obj).flows[n_device as usize]);
    if dev.is_null() {
        return E_OUTOFMEMORY;
    }
    *pp_device = dev;
    S_OK
}
}

// ---------------------------------------------------------------------------
// 3. IMMDevice & IMMEndpoint
// ---------------------------------------------------------------------------

#[repr(C)]
struct MMDeviceVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    activate: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, u32, *mut c_void, *mut *mut c_void) -> i32),
    open_property_store: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *mut *mut c_void) -> i32),
    get_id: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut u16) -> i32),
    get_state: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
}

#[repr(C)]
struct MMDeviceObj {
    vtbl: *const MMDeviceVtbl,
    ref_count: AtomicU32,
    is_capture: bool,
}

static MM_DEVICE_VTBL: MMDeviceVtbl = MMDeviceVtbl {
    query_interface: dev_qi,
    add_ref: dev_add_ref,
    release: dev_release,
    activate: dev_activate,
    open_property_store: dev_open_property_store,
    get_id: dev_get_id,
    get_state: dev_get_state,
};

unsafe fn create_mm_device(is_capture: bool) -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<MMDeviceObj>()) as *mut MMDeviceObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    (*obj).vtbl = &MM_DEVICE_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).is_capture = is_capture;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn dev_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    let obj = this as *mut MMDeviceObj;
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IMMDEVICE) {
        dev_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    if guid_eq(riid, &IID_IMMENDPOINT) {
        let ep = create_mm_endpoint((*obj).is_capture);
        if ep.is_null() {
            return E_OUTOFMEMORY;
        }
        *ppv = ep;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn dev_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut MMDeviceObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn dev_release(this: *mut c_void) -> u32 {
    let obj = this as *mut MMDeviceObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn dev_activate(
    this: *mut c_void,
    iid: *const Guid,
    _dw_cls_ctx: u32,
    _p_activation_params: *mut c_void,
    pp_interface: *mut *mut c_void,
) -> i32 {
    if pp_interface.is_null() {
        return E_POINTER;
    }
    *pp_interface = ptr::null_mut();
    if iid.is_null() {
        return E_INVALIDARG;
    }
    let obj = this as *mut MMDeviceObj;
    let is_capture = (*obj).is_capture;

    if guid_eq(iid, &IID_IAUDIO_CLIENT)
        || guid_eq(iid, &IID_IAUDIO_CLIENT2)
        || guid_eq(iid, &IID_IAUDIO_CLIENT3)
    {
        let client = create_audio_client(is_capture);
        if client.is_null() {
            return E_OUTOFMEMORY;
        }
        *pp_interface = client;
        return S_OK;
    }
    if guid_eq(iid, &IID_IAUDIO_ENDPOINT_VOLUME) {
        let vol = create_endpoint_volume();
        if vol.is_null() {
            return E_OUTOFMEMORY;
        }
        *pp_interface = vol;
        return S_OK;
    }
    if guid_eq(iid, &IID_IAUDIO_SESSION_MANAGER) || guid_eq(iid, &IID_IAUDIO_SESSION_MANAGER2) {
        let mgr = create_session_manager(is_capture);
        if mgr.is_null() {
            return E_OUTOFMEMORY;
        }
        *pp_interface = mgr;
        return S_OK;
    }
    cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI dev_activate E_NOINTERFACE iid.data1=", (*iid).data1 as u64);
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn dev_open_property_store(
    this: *mut c_void,
    _stgm_access: u32,
    pp_properties: *mut *mut c_void,
) -> i32 {
    if pp_properties.is_null() {
        return E_POINTER;
    }
    *pp_properties = ptr::null_mut();
    let obj = this as *mut MMDeviceObj;
    let store = create_property_store((*obj).is_capture);
    if store.is_null() {
        return E_OUTOFMEMORY;
    }
    *pp_properties = store;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn dev_get_id(this: *mut c_void, ppstr_id: *mut *mut u16) -> i32 {
    if ppstr_id.is_null() {
        return E_POINTER;
    }
    let obj = this as *mut MMDeviceObj;
    let id = if (*obj).is_capture {
        CAPTURE_DEV_ID
    } else {
        RENDER_DEV_ID
    };
    let s = alloc_cotask_utf16(id);
    if s.is_null() {
        return E_OUTOFMEMORY;
    }
    *ppstr_id = s;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn dev_get_state(_this: *mut c_void, pdw_state: *mut u32) -> i32 {
    if pdw_state.is_null() {
        return E_POINTER;
    }
    *pdw_state = DEVICE_STATE_ACTIVE;
    S_OK
}
}

// IMMEndpoint

#[repr(C)]
struct MMEndpointVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_data_flow: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
}

#[repr(C)]
struct MMEndpointObj {
    vtbl: *const MMEndpointVtbl,
    ref_count: AtomicU32,
    is_capture: bool,
}

static MM_ENDPOINT_VTBL: MMEndpointVtbl = MMEndpointVtbl {
    query_interface: ep_qi,
    add_ref: ep_add_ref,
    release: ep_release,
    get_data_flow: ep_get_data_flow,
};

unsafe fn create_mm_endpoint(is_capture: bool) -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<MMEndpointObj>()) as *mut MMEndpointObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    (*obj).vtbl = &MM_ENDPOINT_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).is_capture = is_capture;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn ep_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    let obj = this as *mut MMEndpointObj;
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IMMENDPOINT) {
        ep_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    if guid_eq(riid, &IID_IMMDEVICE) {
        let dev = create_mm_device((*obj).is_capture);
        if dev.is_null() {
            return E_OUTOFMEMORY;
        }
        *ppv = dev;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn ep_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut MMEndpointObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn ep_release(this: *mut c_void) -> u32 {
    let obj = this as *mut MMEndpointObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn ep_get_data_flow(this: *mut c_void, p_data_flow: *mut u32) -> i32 {
    if p_data_flow.is_null() {
        return E_POINTER;
    }
    let obj = this as *mut MMEndpointObj;
    *p_data_flow = if (*obj).is_capture { E_CAPTURE } else { E_RENDER };
    S_OK
}
}

// ---------------------------------------------------------------------------
// 4. IPropertyStore
// ---------------------------------------------------------------------------

#[repr(C)]
struct PropertyStoreVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_count: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
    get_at: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *mut PropertyKey) -> i32),
    get_value: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const PropertyKey, *mut PropVariant) -> i32),
    set_value: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const PropertyKey, *const PropVariant) -> i32),
    commit: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
}

#[repr(C)]
struct PropertyStoreObj {
    vtbl: *const PropertyStoreVtbl,
    ref_count: AtomicU32,
    is_capture: bool,
}

static PROP_STORE_VTBL: PropertyStoreVtbl = PropertyStoreVtbl {
    query_interface: ps_qi,
    add_ref: ps_add_ref,
    release: ps_release,
    get_count: ps_get_count,
    get_at: ps_get_at,
    get_value: ps_get_value,
    set_value: ps_set_value,
    commit: ps_commit,
};

unsafe fn create_property_store(is_capture: bool) -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<PropertyStoreObj>()) as *mut PropertyStoreObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    (*obj).vtbl = &PROP_STORE_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).is_capture = is_capture;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn ps_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IPROPERTY_STORE) {
        ps_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn ps_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut PropertyStoreObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn ps_release(this: *mut c_void) -> u32 {
    let obj = this as *mut PropertyStoreObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn ps_get_count(_this: *mut c_void, c_props: *mut u32) -> i32 {
    if c_props.is_null() {
        return E_POINTER;
    }
    *c_props = 6;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ps_get_at(_this: *mut c_void, i_prop: u32, pkey: *mut PropertyKey) -> i32 {
    if pkey.is_null() {
        return E_POINTER;
    }
    match i_prop {
        0 => *pkey = PropertyKey { fmtid: PKEY_DEVICE_FMTID, pid: 14 },
        1 => *pkey = PropertyKey { fmtid: PKEY_DEVICE_FMTID, pid: 2 },
        2 => *pkey = PropertyKey { fmtid: PKEY_DEVICE_IFACE_FMTID, pid: 2 },
        3 => *pkey = PropertyKey { fmtid: PKEY_AUDIOENGINE_DEVICEFORMAT_FMTID, pid: 0 },
        4 => *pkey = PropertyKey { fmtid: PKEY_AUDIOENDPOINT_FMTID, pid: 0 },
        5 => *pkey = PropertyKey { fmtid: PKEY_AUDIOENDPOINT_FMTID, pid: 3 },
        _ => return E_INVALIDARG,
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ps_get_value(
    this: *mut c_void,
    key: *const PropertyKey,
    pv: *mut PropVariant,
) -> i32 {
    if key.is_null() || pv.is_null() {
        return E_POINTER;
    }
    ptr::write_bytes(pv as *mut u8, 0, core::mem::size_of::<PropVariant>());
    let k = ptr::read_unaligned(key);
    let obj = this as *mut PropertyStoreObj;
    let is_capture = (*obj).is_capture;

    if k.fmtid == PKEY_DEVICE_FMTID && k.pid == 14 {
        let name: &[u8] = if is_capture {
            b"Coletitas PipeWire Microphone"
        } else {
            b"Coletitas PipeWire Audio (Stereo)"
        };
        (*pv).vt = VT_LPWSTR;
        (*pv).data0 = alloc_cotask_utf16(name) as u64;
        return S_OK;
    }
    if (k.fmtid == PKEY_DEVICE_FMTID && k.pid == 2)
        || (k.fmtid == PKEY_DEVICE_IFACE_FMTID && k.pid == 2)
    {
        let name: &[u8] = if is_capture {
            b"PipeWire Capture"
        } else {
            b"PipeWire Audio"
        };
        (*pv).vt = VT_LPWSTR;
        (*pv).data0 = alloc_cotask_utf16(name) as u64;
        return S_OK;
    }
    if (k.fmtid == PKEY_AUDIOENGINE_DEVICEFORMAT_FMTID && k.pid == 0)
        || (k.fmtid == PKEY_AUDIOENGINE_OEMFORMAT_FMTID && k.pid == 3)
    {
        let fmt = alloc_mix_format_extensible(48_000, 2);
        if fmt.is_null() {
            return E_OUTOFMEMORY;
        }
        (*pv).vt = VT_BLOB;
        (*pv).data0 = core::mem::size_of::<WaveFormatExtensible>() as u64;
        (*pv).data1 = fmt as u64;
        return S_OK;
    }
    if k.fmtid == PKEY_AUDIOENDPOINT_FMTID && k.pid == 0 {
        // EndpointFormFactor: Speakers = 1, Microphone = 4
        (*pv).vt = VT_UI4;
        (*pv).data0 = if is_capture { 4 } else { 1 };
        return S_OK;
    }
    if k.fmtid == PKEY_AUDIOENDPOINT_FMTID && k.pid == 3 {
        // PhysicalSpeakers: SPEAKER_FRONT_LEFT | SPEAKER_FRONT_RIGHT
        (*pv).vt = VT_UI4;
        (*pv).data0 = 0x0000_0003;
        return S_OK;
    }

    (*pv).vt = VT_EMPTY;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ps_set_value(
    _this: *mut c_void,
    _key: *const PropertyKey,
    _propvar: *const PropVariant,
) -> i32 {
    STG_E_ACCESSDENIED
}
}

cole_sys::cole_winapi! {
unsafe fn ps_commit(_this: *mut c_void) -> i32 {
    S_OK
}
}

// ---------------------------------------------------------------------------
// 5. IAudioClient / IAudioClient2 / IAudioClient3
// ---------------------------------------------------------------------------

#[repr(C)]
struct AudioClientVtbl {
    // IUnknown (0..2)
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    // IAudioClient (3..14)
    initialize: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, u32, i64, i64, *const WaveFormatEx, *const Guid) -> i32),
    get_buffer_size: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
    get_stream_latency: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut i64) -> i32),
    get_current_padding: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
    is_format_supported: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *const WaveFormatEx, *mut *mut WaveFormatEx) -> i32),
    get_mix_format: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut WaveFormatEx) -> i32),
    get_device_period: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut i64, *mut i64) -> i32),
    start: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    stop: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    reset: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    set_event_handle: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, usize) -> i32),
    get_service: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    // IAudioClient2 (15..17)
    is_offload_capable: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *mut i32) -> i32),
    set_client_properties: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const c_void) -> i32),
    get_buffer_size_limits: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const WaveFormatEx, i32, *mut i64, *mut i64) -> i32),
    // IAudioClient3 (18..20)
    get_shared_mode_engine_period: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const WaveFormatEx, *mut u32, *mut u32, *mut u32, *mut u32) -> i32),
    get_current_shared_mode_engine_period: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut WaveFormatEx, *mut u32) -> i32),
    initialize_shared_audio_stream: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, u32, *const WaveFormatEx, *const Guid) -> i32),
}

#[repr(C)]
struct AudioClientObj {
    vtbl: *const AudioClientVtbl,
    ref_count: AtomicU32,
    state: *mut AudioClientState,
}

static AUDIO_CLIENT_VTBL: AudioClientVtbl = AudioClientVtbl {
    query_interface: ac_qi,
    add_ref: ac_add_ref,
    release: ac_release,
    initialize: ac_initialize,
    get_buffer_size: ac_get_buffer_size,
    get_stream_latency: ac_get_stream_latency,
    get_current_padding: ac_get_current_padding,
    is_format_supported: ac_is_format_supported,
    get_mix_format: ac_get_mix_format,
    get_device_period: ac_get_device_period,
    start: ac_start,
    stop: ac_stop,
    reset: ac_reset,
    set_event_handle: ac_set_event_handle,
    get_service: ac_get_service,
    is_offload_capable: ac2_is_offload_capable,
    set_client_properties: ac2_set_client_properties,
    get_buffer_size_limits: ac2_get_buffer_size_limits,
    get_shared_mode_engine_period: ac3_get_shared_mode_engine_period,
    get_current_shared_mode_engine_period: ac3_get_current_shared_mode_engine_period,
    initialize_shared_audio_stream: ac3_initialize_shared_audio_stream,
};

unsafe fn create_audio_client(is_capture: bool) -> *mut c_void {
    let state = AudioClientState::new(is_capture);
    if state.is_null() {
        return ptr::null_mut();
    }
    let obj = calloc(1, core::mem::size_of::<AudioClientObj>()) as *mut AudioClientObj;
    if obj.is_null() {
        AudioClientState::release(state);
        return ptr::null_mut();
    }
    (*obj).vtbl = &AUDIO_CLIENT_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).state = state;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn ac_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN)
        || guid_eq(riid, &IID_IAUDIO_CLIENT)
        || guid_eq(riid, &IID_IAUDIO_CLIENT2)
        || guid_eq(riid, &IID_IAUDIO_CLIENT3)
    {
        ac_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn ac_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioClientObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn ac_release(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioClientObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        AudioClientState::release((*obj).state);
        free(this);
        0
    } else {
        prev - 1
    }
}
}

unsafe fn ac_init_internal(
    st: &mut AudioClientState,
    share_mode: u32,
    stream_flags: u32,
    hns_buffer_duration: i64,
    hns_periodicity: i64,
    p_format: *const WaveFormatEx,
    override_period_frames: Option<u32>,
) -> i32 {
    if st.initialized.load(Ordering::Acquire) {
        return AUDCLNT_E_ALREADY_INITIALIZED;
    }
    if share_mode != AUDCLNT_SHAREMODE_SHARED && share_mode != AUDCLNT_SHAREMODE_EXCLUSIVE {
        return E_INVALIDARG;
    }
    let parsed = match parse_wave_format(p_format) {
        Some(p) => p,
        None => return AUDCLNT_E_UNSUPPORTED_FORMAT,
    };

    st.pa_format = parsed.pa_format;
    st.sample_rate = parsed.sample_rate;
    st.channels = parsed.channels;
    st.bits_per_sample = parsed.bits_per_sample;
    st.block_align = parsed.block_align;
    st.is_float = parsed.is_float;
    st.stream_flags = stream_flags;

    // Loopback on a render endpoint behaves like capture
    if (stream_flags & AUDCLNT_STREAMFLAGS_LOOPBACK) != 0 {
        st.is_capture = true;
    }

    let period_frames = if let Some(pf) = override_period_frames {
        pf.clamp(64, st.sample_rate / 10)
    } else {
        let p_hns = if hns_periodicity > 0 {
            hns_periodicity.clamp(MIN_PERIOD_HNS, 1_000_000)
        } else {
            DEFAULT_PERIOD_HNS
        };
        (((st.sample_rate as i64) * p_hns) / 10_000_000).max(64) as u32
    };

    let req_buf_frames = if hns_buffer_duration > 0 {
        let dur = hns_buffer_duration.clamp(MIN_PERIOD_HNS, MAX_BUFFER_HNS);
        (((st.sample_rate as i64) * dur) / 10_000_000).max(period_frames as i64) as u32
    } else {
        // Default 30ms buffer (3 periods)
        period_frames * 3
    };

    // Ensure ring buffer holds at least 2 periods so SPSC never stalls
    let buffer_frames = req_buf_frames.max(period_frames * 2);
    st.period_frames = period_frames;
    st.buffer_frames = buffer_frames;

    let buf_bytes = (buffer_frames as usize) * (st.block_align as usize);
    st.ring_buf = calloc(1, buf_bytes) as *mut u8;
    st.staging_buf = calloc(1, buf_bytes) as *mut u8;
    if st.ring_buf.is_null() || st.staging_buf.is_null() {
        if !st.ring_buf.is_null() {
            free(st.ring_buf as *mut c_void);
            st.ring_buf = ptr::null_mut();
        }
        if !st.staging_buf.is_null() {
            free(st.staging_buf as *mut c_void);
            st.staging_buf = ptr::null_mut();
        }
        return E_OUTOFMEMORY;
    }

    // Open low-latency PipeWire-Pulse stream
    if ensure_pulse_simple() {
        if let Some(new_fn) = *PA_NEW.get() {
            let spec = PaSampleSpec {
                format: st.pa_format,
                rate: st.sample_rate,
                channels: st.channels as u8,
            };
            let period_bytes = (period_frames * (st.block_align as u32)).max(256);
            let attr = if !st.is_capture {
                PaBufferAttr {
                    maxlength: !0u32,
                    tlength: period_bytes * 2,
                    prebuf: !0u32,
                    minreq: period_bytes,
                    fragsize: !0u32,
                }
            } else {
                PaBufferAttr {
                    maxlength: !0u32,
                    tlength: !0u32,
                    prebuf: !0u32,
                    minreq: !0u32,
                    fragsize: period_bytes,
                }
            };
            let mut err = 0i32;
            let dir = if st.is_capture { PA_STREAM_RECORD } else { PA_STREAM_PLAYBACK };
            let stream_name: &[u8] = if st.is_capture {
                b"WASAPI Capture\0"
            } else {
                b"WASAPI Render\0"
            };
            st.pa_stream = new_fn(
                ptr::null(),
                b"Coletitas\0".as_ptr(),
                dir,
                ptr::null(),
                stream_name.as_ptr(),
                &spec,
                ptr::null(),
                &attr as *const PaBufferAttr as *const c_void,
                &mut err,
            );
        }
    }

    cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI Init flags=", stream_flags as u64);
    cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI Init rate=", st.sample_rate as u64);
    cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI Init buf_frames=", st.buffer_frames as u64);
    cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI Init period_frames=", st.period_frames as u64);
    cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI Init pa_stream=", st.pa_stream as u64);
    st.write_frames.store(0, Ordering::Release);
    st.read_frames.store(0, Ordering::Release);
    st.frames_played.store(0, Ordering::Release);
    st.initialized.store(true, Ordering::Release);
    S_OK
}

cole_sys::cole_winapi! {
unsafe fn ac_initialize(
    this: *mut c_void,
    share_mode: u32,
    stream_flags: u32,
    hns_buffer_duration: i64,
    hns_periodicity: i64,
    p_format: *const WaveFormatEx,
    _audio_session_guid: *const Guid,
) -> i32 {
    let obj = this as *mut AudioClientObj;
    ac_init_internal(
        &mut *(*obj).state,
        share_mode,
        stream_flags,
        hns_buffer_duration,
        hns_periodicity,
        p_format,
        None,
    )
}
}

cole_sys::cole_winapi! {
unsafe fn ac_get_buffer_size(this: *mut c_void, p_num_buffer_frames: *mut u32) -> i32 {
    if p_num_buffer_frames.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut AudioClientObj)).state;
    if !st.initialized.load(Ordering::Acquire) {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    *p_num_buffer_frames = st.buffer_frames;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac_get_stream_latency(this: *mut c_void, phns_latency: *mut i64) -> i32 {
    if phns_latency.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut AudioClientObj)).state;
    if !st.initialized.load(Ordering::Acquire) {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    *phns_latency = ((st.period_frames as i64) * 10_000_000) / (st.sample_rate.max(1) as i64);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac_get_current_padding(this: *mut c_void, p_num_padding_frames: *mut u32) -> i32 {
    if p_num_padding_frames.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut AudioClientObj)).state;
    if !st.initialized.load(Ordering::Acquire) {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    *p_num_padding_frames = st.padding_frames();
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac_is_format_supported(
    _this: *mut c_void,
    share_mode: u32,
    p_format: *const WaveFormatEx,
    pp_closest_match: *mut *mut WaveFormatEx,
) -> i32 {
    if !pp_closest_match.is_null() {
        *pp_closest_match = ptr::null_mut();
    }
    if p_format.is_null() {
        return E_POINTER;
    }
    if share_mode != AUDCLNT_SHAREMODE_SHARED && share_mode != AUDCLNT_SHAREMODE_EXCLUSIVE {
        return E_INVALIDARG;
    }
    if parse_wave_format(p_format).is_some() {
        return S_OK;
    }
    if share_mode == AUDCLNT_SHAREMODE_SHARED && !pp_closest_match.is_null() {
        let closest = alloc_mix_format_extensible(48_000, 2);
        if !closest.is_null() {
            *pp_closest_match = closest as *mut WaveFormatEx;
            return S_FALSE;
        }
    }
    AUDCLNT_E_UNSUPPORTED_FORMAT
}
}

cole_sys::cole_winapi! {
unsafe fn ac_get_mix_format(
    _this: *mut c_void,
    pp_device_format: *mut *mut WaveFormatEx,
) -> i32 {
    if pp_device_format.is_null() {
        return E_POINTER;
    }
    let fmt = alloc_mix_format_extensible(48_000, 2);
    if fmt.is_null() {
        return E_OUTOFMEMORY;
    }
    *pp_device_format = fmt as *mut WaveFormatEx;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac_get_device_period(
    _this: *mut c_void,
    phns_default_device_period: *mut i64,
    phns_minimum_device_period: *mut i64,
) -> i32 {
    if phns_default_device_period.is_null() && phns_minimum_device_period.is_null() {
        return E_POINTER;
    }
    if !phns_default_device_period.is_null() {
        *phns_default_device_period = DEFAULT_PERIOD_HNS;
    }
    if !phns_minimum_device_period.is_null() {
        *phns_minimum_device_period = MIN_PERIOD_HNS;
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac_start(this: *mut c_void) -> i32 {
    let state = (*(this as *mut AudioClientObj)).state;
    let st = &mut *state;
    if !st.initialized.load(Ordering::Acquire) {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    if (st.stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) != 0
        && st.event_handle.load(Ordering::Acquire) == 0
    {
        return AUDCLNT_E_EVENTHANDLE_NOT_SET;
    }
    st.running.store(true, Ordering::Release);

    if !st.thread_started.swap(true, Ordering::AcqRel) {
        st.stop_thread.store(false, Ordering::Release);
        let mut tid = 0usize;
        if pthread_create(&mut tid, ptr::null(), wasapi_pump_thread, state as *mut c_void) == 0 {
            st.thread_handle = tid;
        } else {
            st.thread_started.store(false, Ordering::Release);
            return E_FAIL;
        }
    }

    cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI Start ev=", st.event_handle.load(Ordering::Acquire) as u64);
    // Immediately kick event-driven render clients so they fill the first period
    if !st.is_capture && (st.stream_flags & AUDCLNT_STREAMFLAGS_EVENTCALLBACK) != 0 {
        let ev = st.event_handle.load(Ordering::Acquire);
        if ev != 0 {
            signal_win32_event(ev);
        }
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac_stop(this: *mut c_void) -> i32 {
    let st = &*(*(this as *mut AudioClientObj)).state;
    if !st.initialized.load(Ordering::Acquire) {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    st.running.store(false, Ordering::Release);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac_reset(this: *mut c_void) -> i32 {
    let st = &*(*(this as *mut AudioClientObj)).state;
    if !st.initialized.load(Ordering::Acquire) {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    if st.running.load(Ordering::Acquire) {
        return AUDCLNT_E_NOT_STOPPED;
    }
    st.write_frames.store(0, Ordering::Release);
    st.read_frames.store(0, Ordering::Release);
    st.frames_played.store(0, Ordering::Release);
    if !st.pa_stream.is_null() {
        if let Some(flush_fn) = *PA_FLUSH.get() {
            let mut err = 0i32;
            let _ = flush_fn(st.pa_stream, &mut err);
        }
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac_set_event_handle(this: *mut c_void, event_handle: usize) -> i32 {
    let st = &*(*(this as *mut AudioClientObj)).state;
    if !st.initialized.load(Ordering::Acquire) {
        return AUDCLNT_E_NOT_INITIALIZED;
    }
    if event_handle == 0 {
        return E_INVALIDARG;
    }
    st.event_handle.store(event_handle, Ordering::Release);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac_get_service(
    this: *mut c_void,
    riid: *const Guid,
    ppv: *mut *mut c_void,
) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    let state = (*(this as *mut AudioClientObj)).state;
    if !(*state).initialized.load(Ordering::Acquire) {
        return AUDCLNT_E_NOT_INITIALIZED;
    }

    if guid_eq(riid, &IID_IAUDIO_RENDER_CLIENT) {
        if (*state).is_capture {
            return AUDCLNT_E_WRONG_ENDPOINT_TYPE;
        }
        let rc = create_render_client(state);
        if rc.is_null() {
            return E_OUTOFMEMORY;
        }
        *ppv = rc;
        return S_OK;
    }
    if guid_eq(riid, &IID_IAUDIO_CAPTURE_CLIENT) {
        if !(*state).is_capture {
            return AUDCLNT_E_WRONG_ENDPOINT_TYPE;
        }
        let cc = create_capture_client(state);
        if cc.is_null() {
            return E_OUTOFMEMORY;
        }
        *ppv = cc;
        return S_OK;
    }
    if guid_eq(riid, &IID_IAUDIO_CLOCK) {
        let clk = create_audio_clock(state);
        if clk.is_null() {
            return E_OUTOFMEMORY;
        }
        *ppv = clk;
        return S_OK;
    }
    if guid_eq(riid, &IID_ISIMPLE_AUDIO_VOLUME) {
        let vol = create_simple_audio_volume(state);
        if vol.is_null() {
            return E_OUTOFMEMORY;
        }
        *ppv = vol;
        return S_OK;
    }
    if guid_eq(riid, &IID_IAUDIO_STREAM_VOLUME) {
        let svol = create_stream_volume(state);
        if svol.is_null() {
            return E_OUTOFMEMORY;
        }
        *ppv = svol;
        return S_OK;
    }
    if guid_eq(riid, &IID_IAUDIO_SESSION_CONTROL) || guid_eq(riid, &IID_IAUDIO_SESSION_CONTROL2) {
        let ctrl = create_session_control(state);
        if ctrl.is_null() {
            return E_OUTOFMEMORY;
        }
        *ppv = ctrl;
        return S_OK;
    }
    if !riid.is_null() {
        cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI GetService E_NOINTERFACE iid.data1=", (*riid).data1 as u64);
    }
    E_NOINTERFACE
}
}

// IAudioClient2

cole_sys::cole_winapi! {
unsafe fn ac2_is_offload_capable(
    _this: *mut c_void,
    _category: u32,
    pb_offload_capable: *mut i32,
) -> i32 {
    if pb_offload_capable.is_null() {
        return E_POINTER;
    }
    *pb_offload_capable = 0;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac2_set_client_properties(
    _this: *mut c_void,
    p_properties: *const c_void,
) -> i32 {
    if p_properties.is_null() {
        return E_POINTER;
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac2_get_buffer_size_limits(
    _this: *mut c_void,
    p_format: *const WaveFormatEx,
    _b_event_driven: i32,
    phns_min: *mut i64,
    phns_max: *mut i64,
) -> i32 {
    if p_format.is_null() || phns_min.is_null() || phns_max.is_null() {
        return E_POINTER;
    }
    *phns_min = MIN_PERIOD_HNS;
    *phns_max = MAX_BUFFER_HNS;
    S_OK
}
}

// IAudioClient3

cole_sys::cole_winapi! {
unsafe fn ac3_get_shared_mode_engine_period(
    _this: *mut c_void,
    p_format: *const WaveFormatEx,
    p_default_period: *mut u32,
    p_fundamental_period: *mut u32,
    p_min_period: *mut u32,
    p_max_period: *mut u32,
) -> i32 {
    let rate = match parse_wave_format(p_format) {
        Some(p) => p.sample_rate,
        None => return AUDCLNT_E_UNSUPPORTED_FORMAT,
    };
    let default_f = rate / 100; // 10ms
    let min_f = (rate * 3) / 1000; // 3ms
    if !p_default_period.is_null() {
        *p_default_period = default_f;
    }
    if !p_fundamental_period.is_null() {
        *p_fundamental_period = min_f.max(64);
    }
    if !p_min_period.is_null() {
        *p_min_period = min_f.max(64);
    }
    if !p_max_period.is_null() {
        *p_max_period = default_f * 2;
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac3_get_current_shared_mode_engine_period(
    this: *mut c_void,
    pp_format: *mut *mut WaveFormatEx,
    p_current_period: *mut u32,
) -> i32 {
    let st = &*(*(this as *mut AudioClientObj)).state;
    if !pp_format.is_null() {
        let fmt = alloc_mix_format_extensible(st.sample_rate, st.channels);
        if fmt.is_null() {
            return E_OUTOFMEMORY;
        }
        *pp_format = fmt as *mut WaveFormatEx;
    }
    if !p_current_period.is_null() {
        *p_current_period = if st.period_frames > 0 {
            st.period_frames
        } else {
            st.sample_rate / 100
        };
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ac3_initialize_shared_audio_stream(
    this: *mut c_void,
    stream_flags: u32,
    period_in_frames: u32,
    p_format: *const WaveFormatEx,
    _audio_session_guid: *const Guid,
) -> i32 {
    let obj = this as *mut AudioClientObj;
    let override_pf = if period_in_frames > 0 {
        Some(period_in_frames)
    } else {
        None
    };
    ac_init_internal(
        &mut *(*obj).state,
        AUDCLNT_SHAREMODE_SHARED,
        stream_flags,
        0,
        0,
        p_format,
        override_pf,
    )
}
}

// ---------------------------------------------------------------------------
// 6. IAudioRenderClient
// ---------------------------------------------------------------------------

#[repr(C)]
struct AudioRenderClientVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_buffer: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *mut *mut u8) -> i32),
    release_buffer: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, u32) -> i32),
}

#[repr(C)]
struct AudioRenderClientObj {
    vtbl: *const AudioRenderClientVtbl,
    ref_count: AtomicU32,
    state: *mut AudioClientState,
}

static RENDER_CLIENT_VTBL: AudioRenderClientVtbl = AudioRenderClientVtbl {
    query_interface: rc_qi,
    add_ref: rc_add_ref,
    release: rc_release,
    get_buffer: rc_get_buffer,
    release_buffer: rc_release_buffer,
};

unsafe fn create_render_client(state: *mut AudioClientState) -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<AudioRenderClientObj>()) as *mut AudioRenderClientObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    AudioClientState::add_ref(state);
    (*obj).vtbl = &RENDER_CLIENT_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).state = state;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn rc_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IAUDIO_RENDER_CLIENT) {
        rc_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn rc_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioRenderClientObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn rc_release(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioRenderClientObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        AudioClientState::release((*obj).state);
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn rc_get_buffer(
    this: *mut c_void,
    num_frames_requested: u32,
    pp_data: *mut *mut u8,
) -> i32 {
    if pp_data.is_null() {
        return E_POINTER;
    }
    *pp_data = ptr::null_mut();
    let st = &mut *(*(this as *mut AudioRenderClientObj)).state;
    if num_frames_requested == 0 {
        return S_OK;
    }
    let avail = st.buffer_frames.saturating_sub(st.padding_frames());
    if num_frames_requested > avail {
        cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI GetBuffer TOO_LARGE req=", num_frames_requested as u64);
        cole_sys::log::cole_log_hex("[cole-audio] ", "WASAPI GetBuffer avail=", avail as u64);
        return AUDCLNT_E_BUFFER_TOO_LARGE;
    }
    if st.staging_locked.swap(true, Ordering::AcqRel) {
        cole_sys::log::cole_log("[cole-audio] ", "WASAPI GetBuffer OUT_OF_ORDER");
        return AUDCLNT_E_OUT_OF_ORDER;
    }
    st.staging_frames = num_frames_requested;
    let bytes = (num_frames_requested as usize) * (st.block_align as usize);
    ptr::write_bytes(st.staging_buf, 0, bytes);
    *pp_data = st.staging_buf;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn rc_release_buffer(
    this: *mut c_void,
    num_frames_written: u32,
    dw_flags: u32,
) -> i32 {
    let st = &mut *(*(this as *mut AudioRenderClientObj)).state;
    if num_frames_written == 0 {
        st.staging_locked.store(false, Ordering::Release);
        return S_OK;
    }
    if !st.staging_locked.load(Ordering::Acquire) {
        return AUDCLNT_E_OUT_OF_ORDER;
    }
    if num_frames_written > st.staging_frames {
        return AUDCLNT_E_INVALID_SIZE;
    }

    let silent = (dw_flags & AUDCLNT_BUFFERFLAGS_SILENT) != 0;
    let block_align = st.block_align as usize;
    let cap = st.buffer_frames as usize;
    let w = st.write_frames.load(Ordering::Acquire);
    let start = (w as usize) % cap;
    let n = num_frames_written as usize;
    let first = n.min(cap - start);
    let second = n - first;

    if silent {
        let fill = if st.pa_format == PA_SAMPLE_U8 { 0x80u8 } else { 0u8 };
        ptr::write_bytes(st.ring_buf.add(start * block_align), fill, first * block_align);
        if second > 0 {
            ptr::write_bytes(st.ring_buf, fill, second * block_align);
        }
    } else {
        st.apply_volume_inplace(st.staging_buf, num_frames_written);
        ptr::copy_nonoverlapping(
            st.staging_buf,
            st.ring_buf.add(start * block_align),
            first * block_align,
        );
        if second > 0 {
            ptr::copy_nonoverlapping(
                st.staging_buf.add(first * block_align),
                st.ring_buf,
                second * block_align,
            );
        }
    }

    st.write_frames.store(w + (num_frames_written as u64), Ordering::Release);
    st.staging_locked.store(false, Ordering::Release);
    S_OK
}
}

// ---------------------------------------------------------------------------
// 7. IAudioCaptureClient
// ---------------------------------------------------------------------------

#[repr(C)]
struct AudioCaptureClientVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_buffer: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut u8, *mut u32, *mut u32, *mut u64, *mut u64) -> i32),
    release_buffer: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32) -> i32),
    get_next_packet_size: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
}

#[repr(C)]
struct AudioCaptureClientObj {
    vtbl: *const AudioCaptureClientVtbl,
    ref_count: AtomicU32,
    state: *mut AudioClientState,
}

static CAPTURE_CLIENT_VTBL: AudioCaptureClientVtbl = AudioCaptureClientVtbl {
    query_interface: cc_qi,
    add_ref: cc_add_ref,
    release: cc_release,
    get_buffer: cc_get_buffer,
    release_buffer: cc_release_buffer,
    get_next_packet_size: cc_get_next_packet_size,
};

unsafe fn create_capture_client(state: *mut AudioClientState) -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<AudioCaptureClientObj>()) as *mut AudioCaptureClientObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    AudioClientState::add_ref(state);
    (*obj).vtbl = &CAPTURE_CLIENT_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).state = state;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn cc_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IAUDIO_CAPTURE_CLIENT) {
        cc_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn cc_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioCaptureClientObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn cc_release(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioCaptureClientObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        AudioClientState::release((*obj).state);
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn cc_get_buffer(
    this: *mut c_void,
    pp_data: *mut *mut u8,
    p_num_frames_to_read: *mut u32,
    pdw_flags: *mut u32,
    pu64_device_position: *mut u64,
    pu64_qpc_position: *mut u64,
) -> i32 {
    if pp_data.is_null() || p_num_frames_to_read.is_null() || pdw_flags.is_null() {
        return E_POINTER;
    }
    let st = &mut *(*(this as *mut AudioCaptureClientObj)).state;
    let avail = st.padding_frames();
    if avail == 0 {
        *pp_data = ptr::null_mut();
        *p_num_frames_to_read = 0;
        *pdw_flags = 0;
        return AUDCLNT_S_BUFFER_EMPTY;
    }
    if st.staging_locked.swap(true, Ordering::AcqRel) {
        return AUDCLNT_E_BUFFER_OPERATION_PENDING;
    }

    let n = avail.min(st.period_frames) as usize;
    let block_align = st.block_align as usize;
    let cap = st.buffer_frames as usize;
    let r = st.read_frames.load(Ordering::Acquire);
    let start = (r as usize) % cap;
    let first = n.min(cap - start);
    let second = n - first;

    ptr::copy_nonoverlapping(
        st.ring_buf.add(start * block_align),
        st.staging_buf,
        first * block_align,
    );
    if second > 0 {
        ptr::copy_nonoverlapping(
            st.ring_buf,
            st.staging_buf.add(first * block_align),
            second * block_align,
        );
    }

    st.staging_frames = n as u32;
    *pp_data = st.staging_buf;
    *p_num_frames_to_read = n as u32;
    *pdw_flags = 0;
    if !pu64_device_position.is_null() {
        *pu64_device_position = r;
    }
    if !pu64_qpc_position.is_null() {
        *pu64_qpc_position = qpc_100ns();
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn cc_release_buffer(this: *mut c_void, num_frames_read: u32) -> i32 {
    let st = &mut *(*(this as *mut AudioCaptureClientObj)).state;
    if num_frames_read > 0 {
        let r = st.read_frames.load(Ordering::Acquire);
        st.read_frames.store(r + (num_frames_read as u64), Ordering::Release);
    }
    st.staging_locked.store(false, Ordering::Release);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn cc_get_next_packet_size(
    this: *mut c_void,
    p_num_frames_in_next_packet: *mut u32,
) -> i32 {
    if p_num_frames_in_next_packet.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut AudioCaptureClientObj)).state;
    *p_num_frames_in_next_packet = st.padding_frames().min(st.period_frames);
    S_OK
}
}

// ---------------------------------------------------------------------------
// 8. IAudioClock
// ---------------------------------------------------------------------------

#[repr(C)]
struct AudioClockVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_frequency: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u64) -> i32),
    get_position: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u64, *mut u64) -> i32),
    get_characteristics: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
}

#[repr(C)]
struct AudioClockObj {
    vtbl: *const AudioClockVtbl,
    ref_count: AtomicU32,
    state: *mut AudioClientState,
}

static AUDIO_CLOCK_VTBL: AudioClockVtbl = AudioClockVtbl {
    query_interface: clk_qi,
    add_ref: clk_add_ref,
    release: clk_release,
    get_frequency: clk_get_frequency,
    get_position: clk_get_position,
    get_characteristics: clk_get_characteristics,
};

unsafe fn create_audio_clock(state: *mut AudioClientState) -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<AudioClockObj>()) as *mut AudioClockObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    AudioClientState::add_ref(state);
    (*obj).vtbl = &AUDIO_CLOCK_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).state = state;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn clk_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IAUDIO_CLOCK) {
        clk_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn clk_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioClockObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn clk_release(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioClockObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        AudioClientState::release((*obj).state);
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn clk_get_frequency(this: *mut c_void, pu64_frequency: *mut u64) -> i32 {
    if pu64_frequency.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut AudioClockObj)).state;
    *pu64_frequency = st.sample_rate as u64;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn clk_get_position(
    this: *mut c_void,
    pu64_position: *mut u64,
    pu64_qpc_position: *mut u64,
) -> i32 {
    if pu64_position.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut AudioClockObj)).state;
    *pu64_position = st.frames_played.load(Ordering::Acquire);
    if !pu64_qpc_position.is_null() {
        *pu64_qpc_position = qpc_100ns();
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn clk_get_characteristics(_this: *mut c_void, pdw_chars: *mut u32) -> i32 {
    if pdw_chars.is_null() {
        return E_POINTER;
    }
    *pdw_chars = AUDIOCLOCK_CHARACTERISTIC_FIXED_FREQ;
    S_OK
}
}

// ---------------------------------------------------------------------------
// 9. ISimpleAudioVolume & IAudioStreamVolume
// ---------------------------------------------------------------------------

#[repr(C)]
struct SimpleAudioVolumeVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    set_master_volume: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, f32, *const Guid) -> i32),
    get_master_volume: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut f32) -> i32),
    set_mute: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, i32, *const Guid) -> i32),
    get_mute: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut i32) -> i32),
}

#[repr(C)]
struct SimpleAudioVolumeObj {
    vtbl: *const SimpleAudioVolumeVtbl,
    ref_count: AtomicU32,
    state: *mut AudioClientState,
}

static SIMPLE_VOL_VTBL: SimpleAudioVolumeVtbl = SimpleAudioVolumeVtbl {
    query_interface: sv_qi,
    add_ref: sv_add_ref,
    release: sv_release,
    set_master_volume: sv_set_master_volume,
    get_master_volume: sv_get_master_volume,
    set_mute: sv_set_mute,
    get_mute: sv_get_mute,
};

unsafe fn create_simple_audio_volume(state: *mut AudioClientState) -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<SimpleAudioVolumeObj>()) as *mut SimpleAudioVolumeObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    AudioClientState::add_ref(state);
    (*obj).vtbl = &SIMPLE_VOL_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).state = state;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn sv_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_ISIMPLE_AUDIO_VOLUME) {
        sv_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn sv_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut SimpleAudioVolumeObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn sv_release(this: *mut c_void) -> u32 {
    let obj = this as *mut SimpleAudioVolumeObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        AudioClientState::release((*obj).state);
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn sv_set_master_volume(
    this: *mut c_void,
    level: f32,
    _event_ctx: *const Guid,
) -> i32 {
    if !(0.0..=1.0).contains(&level) {
        return E_INVALIDARG;
    }
    let st = &*(*(this as *mut SimpleAudioVolumeObj)).state;
    st.master_vol_bits.store(level.to_bits(), Ordering::Relaxed);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn sv_get_master_volume(this: *mut c_void, pf_level: *mut f32) -> i32 {
    if pf_level.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut SimpleAudioVolumeObj)).state;
    *pf_level = f32::from_bits(st.master_vol_bits.load(Ordering::Relaxed));
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn sv_set_mute(this: *mut c_void, b_mute: i32, _event_ctx: *const Guid) -> i32 {
    let st = &*(*(this as *mut SimpleAudioVolumeObj)).state;
    st.muted.store(b_mute != 0, Ordering::Relaxed);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn sv_get_mute(this: *mut c_void, pb_mute: *mut i32) -> i32 {
    if pb_mute.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut SimpleAudioVolumeObj)).state;
    *pb_mute = if st.muted.load(Ordering::Relaxed) { 1 } else { 0 };
    S_OK
}
}

// IAudioStreamVolume

#[repr(C)]
struct AudioStreamVolumeVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_channel_count: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
    set_channel_volume: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, f32) -> i32),
    get_channel_volume: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *mut f32) -> i32),
    set_all_volumes: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *const f32) -> i32),
    get_all_volumes: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *mut f32) -> i32),
}

#[repr(C)]
struct AudioStreamVolumeObj {
    vtbl: *const AudioStreamVolumeVtbl,
    ref_count: AtomicU32,
    state: *mut AudioClientState,
}

static STREAM_VOL_VTBL: AudioStreamVolumeVtbl = AudioStreamVolumeVtbl {
    query_interface: stv_qi,
    add_ref: stv_add_ref,
    release: stv_release,
    get_channel_count: stv_get_channel_count,
    set_channel_volume: stv_set_channel_volume,
    get_channel_volume: stv_get_channel_volume,
    set_all_volumes: stv_set_all_volumes,
    get_all_volumes: stv_get_all_volumes,
};

unsafe fn create_stream_volume(state: *mut AudioClientState) -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<AudioStreamVolumeObj>()) as *mut AudioStreamVolumeObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    AudioClientState::add_ref(state);
    (*obj).vtbl = &STREAM_VOL_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).state = state;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn stv_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IAUDIO_STREAM_VOLUME) {
        stv_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn stv_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioStreamVolumeObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn stv_release(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioStreamVolumeObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        AudioClientState::release((*obj).state);
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn stv_get_channel_count(this: *mut c_void, pdw_count: *mut u32) -> i32 {
    if pdw_count.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut AudioStreamVolumeObj)).state;
    *pdw_count = st.channels as u32;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn stv_set_channel_volume(this: *mut c_void, idx: u32, level: f32) -> i32 {
    let st = &*(*(this as *mut AudioStreamVolumeObj)).state;
    if idx >= (st.channels as u32) || idx >= 8 || !(0.0..=1.0).contains(&level) {
        return E_INVALIDARG;
    }
    st.channel_vol_bits[idx as usize].store(level.to_bits(), Ordering::Relaxed);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn stv_get_channel_volume(this: *mut c_void, idx: u32, pf_level: *mut f32) -> i32 {
    if pf_level.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut AudioStreamVolumeObj)).state;
    if idx >= (st.channels as u32) || idx >= 8 {
        return E_INVALIDARG;
    }
    *pf_level = f32::from_bits(st.channel_vol_bits[idx as usize].load(Ordering::Relaxed));
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn stv_set_all_volumes(this: *mut c_void, count: u32, pf_vols: *const f32) -> i32 {
    if pf_vols.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut AudioStreamVolumeObj)).state;
    if count != st.channels as u32 {
        return E_INVALIDARG;
    }
    for i in 0..(count as usize).min(8) {
        let v = (*pf_vols.add(i)).clamp(0.0, 1.0);
        st.channel_vol_bits[i].store(v.to_bits(), Ordering::Relaxed);
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn stv_get_all_volumes(this: *mut c_void, count: u32, pf_vols: *mut f32) -> i32 {
    if pf_vols.is_null() {
        return E_POINTER;
    }
    let st = &*(*(this as *mut AudioStreamVolumeObj)).state;
    if count != st.channels as u32 {
        return E_INVALIDARG;
    }
    for i in 0..(count as usize).min(8) {
        *pf_vols.add(i) = f32::from_bits(st.channel_vol_bits[i].load(Ordering::Relaxed));
    }
    S_OK
}
}

// ---------------------------------------------------------------------------
// 10. IAudioEndpointVolume
// ---------------------------------------------------------------------------

#[repr(C)]
struct AudioEndpointVolumeVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    register_notify: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void) -> i32),
    unregister_notify: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void) -> i32),
    get_channel_count: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
    set_master_volume_level: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, f32, *const Guid) -> i32),
    set_master_volume_level_scalar: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, f32, *const Guid) -> i32),
    get_master_volume_level: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut f32) -> i32),
    get_master_volume_level_scalar: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut f32) -> i32),
    set_channel_volume_level: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, f32, *const Guid) -> i32),
    set_channel_volume_level_scalar: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, f32, *const Guid) -> i32),
    get_channel_volume_level: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *mut f32) -> i32),
    get_channel_volume_level_scalar: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, u32, *mut f32) -> i32),
    set_mute: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, i32, *const Guid) -> i32),
    get_mute: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut i32) -> i32),
    get_volume_step_info: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32, *mut u32) -> i32),
    volume_step_up: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid) -> i32),
    volume_step_down: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid) -> i32),
    query_hardware_support: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
    get_volume_range: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut f32, *mut f32, *mut f32) -> i32),
}

#[repr(C)]
struct AudioEndpointVolumeObj {
    vtbl: *const AudioEndpointVolumeVtbl,
    ref_count: AtomicU32,
    scalar_bits: AtomicU32,
    muted: AtomicBool,
}

static ENDPOINT_VOL_VTBL: AudioEndpointVolumeVtbl = AudioEndpointVolumeVtbl {
    query_interface: ev_qi,
    add_ref: ev_add_ref,
    release: ev_release,
    register_notify: ev_ok_ptr,
    unregister_notify: ev_ok_ptr,
    get_channel_count: ev_get_channel_count,
    set_master_volume_level: ev_set_master_db,
    set_master_volume_level_scalar: ev_set_master_scalar,
    get_master_volume_level: ev_get_master_db,
    get_master_volume_level_scalar: ev_get_master_scalar,
    set_channel_volume_level: ev_set_ch_db,
    set_channel_volume_level_scalar: ev_set_ch_scalar,
    get_channel_volume_level: ev_get_ch_db,
    get_channel_volume_level_scalar: ev_get_ch_scalar,
    set_mute: ev_set_mute,
    get_mute: ev_get_mute,
    get_volume_step_info: ev_get_step_info,
    volume_step_up: ev_step_up,
    volume_step_down: ev_step_down,
    query_hardware_support: ev_query_hw_support,
    get_volume_range: ev_get_volume_range,
};

unsafe fn create_endpoint_volume() -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<AudioEndpointVolumeObj>()) as *mut AudioEndpointVolumeObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    (*obj).vtbl = &ENDPOINT_VOL_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).scalar_bits = AtomicU32::new(1.0f32.to_bits());
    (*obj).muted = AtomicBool::new(false);
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn ev_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IAUDIO_ENDPOINT_VOLUME) {
        ev_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn ev_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioEndpointVolumeObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn ev_release(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioEndpointVolumeObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn ev_ok_ptr(_this: *mut c_void, _p: *mut c_void) -> i32 {
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_get_channel_count(_this: *mut c_void, pn: *mut u32) -> i32 {
    if pn.is_null() {
        return E_POINTER;
    }
    *pn = 2;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_set_master_db(this: *mut c_void, db: f32, _ctx: *const Guid) -> i32 {
    let scalar = ((db + 65.25) / 65.25).clamp(0.0, 1.0);
    let obj = this as *mut AudioEndpointVolumeObj;
    (*obj).scalar_bits.store(scalar.to_bits(), Ordering::Relaxed);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_set_master_scalar(this: *mut c_void, level: f32, _ctx: *const Guid) -> i32 {
    let obj = this as *mut AudioEndpointVolumeObj;
    (*obj).scalar_bits.store(level.clamp(0.0, 1.0).to_bits(), Ordering::Relaxed);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_get_master_db(this: *mut c_void, pf_db: *mut f32) -> i32 {
    if pf_db.is_null() {
        return E_POINTER;
    }
    let obj = this as *mut AudioEndpointVolumeObj;
    let s = f32::from_bits((*obj).scalar_bits.load(Ordering::Relaxed));
    *pf_db = -65.25 * (1.0 - s);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_get_master_scalar(this: *mut c_void, pf: *mut f32) -> i32 {
    if pf.is_null() {
        return E_POINTER;
    }
    let obj = this as *mut AudioEndpointVolumeObj;
    *pf = f32::from_bits((*obj).scalar_bits.load(Ordering::Relaxed));
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_set_ch_db(this: *mut c_void, _ch: u32, db: f32, ctx: *const Guid) -> i32 {
    ev_set_master_db(this, db, ctx)
}
}

cole_sys::cole_winapi! {
unsafe fn ev_set_ch_scalar(this: *mut c_void, _ch: u32, s: f32, ctx: *const Guid) -> i32 {
    ev_set_master_scalar(this, s, ctx)
}
}

cole_sys::cole_winapi! {
unsafe fn ev_get_ch_db(this: *mut c_void, _ch: u32, pf_db: *mut f32) -> i32 {
    ev_get_master_db(this, pf_db)
}
}

cole_sys::cole_winapi! {
unsafe fn ev_get_ch_scalar(this: *mut c_void, _ch: u32, pf: *mut f32) -> i32 {
    ev_get_master_scalar(this, pf)
}
}

cole_sys::cole_winapi! {
unsafe fn ev_set_mute(this: *mut c_void, b_mute: i32, _ctx: *const Guid) -> i32 {
    let obj = this as *mut AudioEndpointVolumeObj;
    (*obj).muted.store(b_mute != 0, Ordering::Relaxed);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_get_mute(this: *mut c_void, pb_mute: *mut i32) -> i32 {
    if pb_mute.is_null() {
        return E_POINTER;
    }
    let obj = this as *mut AudioEndpointVolumeObj;
    *pb_mute = if (*obj).muted.load(Ordering::Relaxed) { 1 } else { 0 };
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_get_step_info(this: *mut c_void, pn_step: *mut u32, pn_step_count: *mut u32) -> i32 {
    let obj = this as *mut AudioEndpointVolumeObj;
    let s = f32::from_bits((*obj).scalar_bits.load(Ordering::Relaxed));
    if !pn_step.is_null() {
        *pn_step = (s * 100.0) as u32;
    }
    if !pn_step_count.is_null() {
        *pn_step_count = 100;
    }
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_step_up(this: *mut c_void, _ctx: *const Guid) -> i32 {
    let obj = this as *mut AudioEndpointVolumeObj;
    let s = (f32::from_bits((*obj).scalar_bits.load(Ordering::Relaxed)) + 0.02).min(1.0);
    (*obj).scalar_bits.store(s.to_bits(), Ordering::Relaxed);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_step_down(this: *mut c_void, _ctx: *const Guid) -> i32 {
    let obj = this as *mut AudioEndpointVolumeObj;
    let s = (f32::from_bits((*obj).scalar_bits.load(Ordering::Relaxed)) - 0.02).max(0.0);
    (*obj).scalar_bits.store(s.to_bits(), Ordering::Relaxed);
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_query_hw_support(_this: *mut c_void, pdw: *mut u32) -> i32 {
    if pdw.is_null() {
        return E_POINTER;
    }
    *pdw = 0x0000_0003; // ENDPOINT_HARDWARE_SUPPORT_VOLUME | MUTE
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn ev_get_volume_range(
    _this: *mut c_void,
    p_min: *mut f32,
    p_max: *mut f32,
    p_inc: *mut f32,
) -> i32 {
    if !p_min.is_null() {
        *p_min = -65.25;
    }
    if !p_max.is_null() {
        *p_max = 0.0;
    }
    if !p_inc.is_null() {
        *p_inc = 0.5;
    }
    S_OK
}
}

// ---------------------------------------------------------------------------
// 11. IAudioSessionControl / IAudioSessionControl2 & IAudioSessionManager
// ---------------------------------------------------------------------------

#[repr(C)]
struct AudioSessionControlVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_state: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
    get_display_name: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut u16) -> i32),
    set_display_name: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const u16, *const Guid) -> i32),
    get_icon_path: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut u16) -> i32),
    set_icon_path: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const u16, *const Guid) -> i32),
    get_grouping_param: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut Guid) -> i32),
    set_grouping_param: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *const Guid) -> i32),
    register_notif: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void) -> i32),
    unregister_notif: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void) -> i32),
    // IAudioSessionControl2
    get_session_id: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut u16) -> i32),
    get_session_instance_id: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut *mut u16) -> i32),
    get_process_id: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut u32) -> i32),
    is_system_sounds_session: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> i32),
    set_ducking_preference: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, i32) -> i32),
}

#[repr(C)]
struct AudioSessionControlObj {
    vtbl: *const AudioSessionControlVtbl,
    ref_count: AtomicU32,
    state: *mut AudioClientState,
}

static SESSION_CTRL_VTBL: AudioSessionControlVtbl = AudioSessionControlVtbl {
    query_interface: sc_qi,
    add_ref: sc_add_ref,
    release: sc_release,
    get_state: sc_get_state,
    get_display_name: sc_get_display_name,
    set_display_name: sc_set_str,
    get_icon_path: sc_get_empty_str,
    set_icon_path: sc_set_str,
    get_grouping_param: sc_get_grouping,
    set_grouping_param: sc_set_grouping,
    register_notif: ev_ok_ptr,
    unregister_notif: ev_ok_ptr,
    get_session_id: sc_get_display_name,
    get_session_instance_id: sc_get_display_name,
    get_process_id: sc_get_pid,
    is_system_sounds_session: sc_is_sys_sounds,
    set_ducking_preference: sc_set_ducking,
};

unsafe fn create_session_control(state: *mut AudioClientState) -> *mut c_void {
    let obj = calloc(1, core::mem::size_of::<AudioSessionControlObj>()) as *mut AudioSessionControlObj;
    if obj.is_null() {
        return ptr::null_mut();
    }
    AudioClientState::add_ref(state);
    (*obj).vtbl = &SESSION_CTRL_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).state = state;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn sc_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN)
        || guid_eq(riid, &IID_IAUDIO_SESSION_CONTROL)
        || guid_eq(riid, &IID_IAUDIO_SESSION_CONTROL2)
    {
        sc_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn sc_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioSessionControlObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn sc_release(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioSessionControlObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        AudioClientState::release((*obj).state);
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn sc_get_state(_this: *mut c_void, p_ret: *mut u32) -> i32 {
    if p_ret.is_null() {
        return E_POINTER;
    }
    *p_ret = 1; // AudioSessionStateActive
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn sc_get_display_name(_this: *mut c_void, p_ret: *mut *mut u16) -> i32 {
    if p_ret.is_null() {
        return E_POINTER;
    }
    *p_ret = alloc_cotask_utf16(b"Coletitas Audio Session");
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn sc_get_empty_str(_this: *mut c_void, p_ret: *mut *mut u16) -> i32 {
    if p_ret.is_null() {
        return E_POINTER;
    }
    *p_ret = alloc_cotask_utf16(b"");
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn sc_set_str(_this: *mut c_void, _val: *const u16, _ctx: *const Guid) -> i32 {
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn sc_get_grouping(_this: *mut c_void, p_ret: *mut Guid) -> i32 {
    if p_ret.is_null() {
        return E_POINTER;
    }
    ptr::write_bytes(p_ret as *mut u8, 0, core::mem::size_of::<Guid>());
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn sc_set_grouping(_this: *mut c_void, _val: *const Guid, _ctx: *const Guid) -> i32 {
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn sc_get_pid(_this: *mut c_void, p_pid: *mut u32) -> i32 {
    if p_pid.is_null() {
        return E_POINTER;
    }
    *p_pid = getpid() as u32;
    S_OK
}
}

cole_sys::cole_winapi! {
unsafe fn sc_is_sys_sounds(_this: *mut c_void) -> i32 {
    S_FALSE
}
}

cole_sys::cole_winapi! {
unsafe fn sc_set_ducking(_this: *mut c_void, _opt_out: i32) -> i32 {
    S_OK
}
}

// IAudioSessionManager

#[repr(C)]
struct AudioSessionManagerVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_audio_session_control: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, u32, *mut *mut c_void) -> i32),
    get_simple_audio_volume: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, u32, *mut *mut c_void) -> i32),
}

#[repr(C)]
struct AudioSessionManagerObj {
    vtbl: *const AudioSessionManagerVtbl,
    ref_count: AtomicU32,
    state: *mut AudioClientState,
}

static SESSION_MGR_VTBL: AudioSessionManagerVtbl = AudioSessionManagerVtbl {
    query_interface: sm_qi,
    add_ref: sm_add_ref,
    release: sm_release,
    get_audio_session_control: sm_get_ctrl,
    get_simple_audio_volume: sm_get_vol,
};

unsafe fn create_session_manager(is_capture: bool) -> *mut c_void {
    let state = AudioClientState::new(is_capture);
    if state.is_null() {
        return ptr::null_mut();
    }
    let obj = calloc(1, core::mem::size_of::<AudioSessionManagerObj>()) as *mut AudioSessionManagerObj;
    if obj.is_null() {
        AudioClientState::release(state);
        return ptr::null_mut();
    }
    (*obj).vtbl = &SESSION_MGR_VTBL;
    (*obj).ref_count = AtomicU32::new(1);
    (*obj).state = state;
    obj as *mut c_void
}

cole_sys::cole_winapi! {
unsafe fn sm_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN)
        || guid_eq(riid, &IID_IAUDIO_SESSION_MANAGER)
        || guid_eq(riid, &IID_IAUDIO_SESSION_MANAGER2)
    {
        sm_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn sm_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioSessionManagerObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn sm_release(this: *mut c_void) -> u32 {
    let obj = this as *mut AudioSessionManagerObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        AudioClientState::release((*obj).state);
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn sm_get_ctrl(
    this: *mut c_void,
    _session_guid: *const Guid,
    _flags: u32,
    pp_ctrl: *mut *mut c_void,
) -> i32 {
    if pp_ctrl.is_null() {
        return E_POINTER;
    }
    let obj = this as *mut AudioSessionManagerObj;
    *pp_ctrl = create_session_control((*obj).state);
    if (*pp_ctrl).is_null() { E_OUTOFMEMORY } else { S_OK }
}
}

cole_sys::cole_winapi! {
unsafe fn sm_get_vol(
    this: *mut c_void,
    _session_guid: *const Guid,
    _flags: u32,
    pp_vol: *mut *mut c_void,
) -> i32 {
    if pp_vol.is_null() {
        return E_POINTER;
    }
    let obj = this as *mut AudioSessionManagerObj;
    *pp_vol = create_simple_audio_volume((*obj).state);
    if (*pp_vol).is_null() { E_OUTOFMEMORY } else { S_OK }
}
}

// ---------------------------------------------------------------------------
// 12. ActivateAudioInterfaceAsync (mmdevapi.dll)
// ---------------------------------------------------------------------------

#[repr(C)]
struct ActivateAsyncOpVtbl {
    query_interface: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32),
    add_ref: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    release: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32),
    get_activate_result: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut i32, *mut *mut c_void) -> i32),
}

#[repr(C)]
struct ActivateAsyncOpObj {
    vtbl: *const ActivateAsyncOpVtbl,
    ref_count: AtomicU32,
    hr: i32,
    activated: *mut c_void,
}

static ACTIVATE_ASYNC_OP_VTBL: ActivateAsyncOpVtbl = ActivateAsyncOpVtbl {
    query_interface: aop_qi,
    add_ref: aop_add_ref,
    release: aop_release,
    get_activate_result: aop_get_result,
};

cole_sys::cole_winapi! {
unsafe fn aop_qi(this: *mut c_void, riid: *const Guid, ppv: *mut *mut c_void) -> i32 {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if guid_eq(riid, &IID_IUNKNOWN) || guid_eq(riid, &IID_IACTIVATE_AUDIO_INTERFACE_ASYNC_OP) {
        aop_add_ref(this);
        *ppv = this;
        return S_OK;
    }
    E_NOINTERFACE
}
}

cole_sys::cole_winapi! {
unsafe fn aop_add_ref(this: *mut c_void) -> u32 {
    let obj = this as *mut ActivateAsyncOpObj;
    (*obj).ref_count.fetch_add(1, Ordering::Relaxed) + 1
}
}

cole_sys::cole_winapi! {
unsafe fn aop_release(this: *mut c_void) -> u32 {
    let obj = this as *mut ActivateAsyncOpObj;
    let prev = (*obj).ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        if !(*obj).activated.is_null() {
            let vtbl = *((*obj).activated as *const *const usize);
            let rel_fn: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32) =
                core::mem::transmute(*vtbl.add(2));
            let _ = rel_fn((*obj).activated);
            (*obj).activated = ptr::null_mut();
        }
        free(this);
        0
    } else {
        prev - 1
    }
}
}

cole_sys::cole_winapi! {
unsafe fn aop_get_result(
    this: *mut c_void,
    activate_result: *mut i32,
    activated_interface: *mut *mut c_void,
) -> i32 {
    let obj = this as *mut ActivateAsyncOpObj;
    if !activate_result.is_null() {
        *activate_result = (*obj).hr;
    }
    if !activated_interface.is_null() {
        *activated_interface = (*obj).activated;
        if !(*obj).activated.is_null() {
            // AddRef returned COM interface (slot 1 of IUnknown vtbl)
            let vtbl = *((*obj).activated as *const *const usize);
            let add_ref_fn: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void) -> u32) =
                core::mem::transmute(*vtbl.add(1));
            let _ = add_ref_fn((*obj).activated);
        }
    }
    S_OK
}
}

cole_sys::cole_winapi! {
#[unsafe(no_mangle)]
pub unsafe fn ActivateAudioInterfaceAsync(
    device_interface_path: *const u16,
    riid: *const Guid,
    _activation_params: *mut c_void,
    completion_handler: *mut c_void,
    activation_operation: *mut *mut c_void,
) -> i32 {
    if riid.is_null() || completion_handler.is_null() || activation_operation.is_null() {
        return E_POINTER;
    }
    *activation_operation = ptr::null_mut();

    let mut is_capture = false;
    if !device_interface_path.is_null() {
        // Check for capture endpoint marker ("{0.0.1." or "DEVINTERFACE_AUDIO_CAPTURE")
        let mut i = 0usize;
        while i < 64 {
            let c = *device_interface_path.add(i);
            if c == 0 {
                break;
            }
            if c == b'1' as u16 && i == 5 {
                is_capture = true;
                break;
            }
            i += 1;
        }
    }

    let dev = create_mm_device(is_capture);
    if dev.is_null() {
        return E_OUTOFMEMORY;
    }
    let mut iface: *mut c_void = ptr::null_mut();
    let hr = dev_activate(dev, riid, 0, ptr::null_mut(), &mut iface);
    dev_release(dev);

    let op = calloc(1, core::mem::size_of::<ActivateAsyncOpObj>()) as *mut ActivateAsyncOpObj;
    if op.is_null() {
        return E_OUTOFMEMORY;
    }
    (*op).vtbl = &ACTIVATE_ASYNC_OP_VTBL;
    (*op).ref_count = AtomicU32::new(1);
    (*op).hr = hr;
    (*op).activated = iface;

    *activation_operation = op as *mut c_void;

    // Invoke IActivateAudioInterfaceCompletionHandler::ActivateCompleted(op) (vtable slot 3)
    let h_vtbl = *(completion_handler as *const *const usize);
    let on_complete: cole_sys::cole_winapi_ty!(unsafe fn(*mut c_void, *mut c_void) -> i32) =
        core::mem::transmute(*h_vtbl.add(3));
    let _ = on_complete(completion_handler, op as *mut c_void);

    S_OK
}
}
