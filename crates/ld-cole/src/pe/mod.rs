//! Parser y cargador de imágenes PE32+ (64-bit) para Coletitas (`cole-binfmt-stub` y `ld-dll-linux.so`)

use core::ffi::c_void;
use cole_sys::posix::*;
use crate::types::*;

pub const DOS_MAGIC: u16 = 0x5A4D;       // "MZ"
pub const PE_SIGNATURE: u32 = 0x00004550; // "PE\0\0"
pub const PE64_OPT_MAGIC: u16 = 0x020B;   // PE32+

#[derive(Copy, Clone)]
pub struct MappedPeImage {
    pub base: usize,
    pub preferred_base: usize,
    pub size_of_image: usize,
    pub entry_rva: u32,
    pub entry_point: usize,
    pub num_sections: u16,
    pub subsystem: u16,
    pub stack_reserve: u64,
    pub stack_commit: u64,
}

/// Mapea un archivo PE32+ (`.exe` o `.dll`) desde un descriptor Linux abierto `fd`
pub unsafe fn map_pe_image_from_fd(fd: i32, allow_preferred_base: bool) -> Result<MappedPeImage, ColeStatus> {
    unsafe {
        let mut hdr = [0u8; 4096];
        let n = pread(fd, hdr.as_mut_ptr(), hdr.len(), 0);
        if n < 256 {
            return Err(COLE_ERR_BAD_IMAGE_FORMAT);
        }

        let p = hdr.as_ptr();
        if core::ptr::read_unaligned(p as *const u16) != DOS_MAGIC {
            return Err(COLE_ERR_BAD_IMAGE_FORMAT);
        }
        let e_lfanew = core::ptr::read_unaligned(p.add(0x3C) as *const u32) as usize;
        if e_lfanew < 0x40 || e_lfanew + 0x108 > hdr.len() {
            return Err(COLE_ERR_BAD_IMAGE_FORMAT);
        }
        if core::ptr::read_unaligned(p.add(e_lfanew) as *const u32) != PE_SIGNATURE {
            return Err(COLE_ERR_BAD_IMAGE_FORMAT);
        }

        let num_sections = core::ptr::read_unaligned(p.add(e_lfanew + 6) as *const u16);
        let opt_hdr_sz = core::ptr::read_unaligned(p.add(e_lfanew + 20) as *const u16) as usize;
        let opt = p.add(e_lfanew + 24);
        let magic = core::ptr::read_unaligned(opt as *const u16);
        #[cfg(target_arch = "x86")]
        {
            if magic != PE32_OPT_MAGIC {
                return Err(COLE_ERR_BAD_IMAGE_FORMAT);
            }
            return map_pe32_image_from_fd(fd, &hdr, e_lfanew, allow_preferred_base);
        }
        #[cfg(target_arch = "x86_64")]
        {
            if magic != PE64_OPT_MAGIC {
                return Err(COLE_ERR_BAD_IMAGE_FORMAT);
            }
        }

        let entry_rva = core::ptr::read_unaligned(opt.add(16) as *const u32);
        let preferred_base = core::ptr::read_unaligned(opt.add(24) as *const u64) as usize;
        let size_of_image = core::ptr::read_unaligned(opt.add(56) as *const u32) as usize;
        let size_of_headers = core::ptr::read_unaligned(opt.add(60) as *const u32) as usize;
        let subsystem = core::ptr::read_unaligned(opt.add(68) as *const u16);
        let stack_reserve = core::ptr::read_unaligned(opt.add(72) as *const u64);
        let stack_commit = core::ptr::read_unaligned(opt.add(80) as *const u64);

        if size_of_image == 0 || size_of_image > 512 * 1024 * 1024 {
            return Err(COLE_ERR_BAD_IMAGE_FORMAT);
        }

        let alloc_sz = (size_of_image + 0xFFF) & !0xFFF;
        let mut mapped_ptr: *mut c_void = core::ptr::null_mut();

        if allow_preferred_base && is_valid_user_ptr(preferred_base) {
            mapped_ptr = mmap(
                preferred_base as *mut c_void,
                alloc_sz,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            );
        }
        if (mapped_ptr.is_null() || (mapped_ptr as usize) >= usize::MAX - 4095) {
            mapped_ptr = mmap(
                core::ptr::null_mut(),
                alloc_sz,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
        }
        if (mapped_ptr.is_null() || (mapped_ptr as usize) >= usize::MAX - 4095) {
            return Err(COLE_ERR_NO_MEMORY);
        }

        let image_base = mapped_ptr as usize;
        let hdr_to_read = size_of_headers.max(4096).min(alloc_sz);
        let _ = pread(fd, image_base as *mut u8, hdr_to_read, 0);

        let sec_base = (image_base + e_lfanew + 24 + opt_hdr_sz) as *const u8;
        for i in 0..(num_sections as usize).min(96) {
            let s = sec_base.add(i * 40);
            if (s as usize) + 40 > image_base + alloc_sz {
                break;
            }
            let vsz = core::ptr::read_unaligned(s.add(8) as *const u32) as usize;
            let va = core::ptr::read_unaligned(s.add(12) as *const u32) as usize;
            let raw_sz = core::ptr::read_unaligned(s.add(16) as *const u32) as usize;
            let raw_ptr = core::ptr::read_unaligned(s.add(20) as *const u32) as u64;

            if va >= size_of_image {
                continue;
            }
            let room = size_of_image - va;
            let copy_len = raw_sz.min(if vsz > 0 { vsz } else { raw_sz }).min(room);
            if copy_len > 0 && raw_ptr > 0 {
                let dst = (image_base + va) as *mut u8;
                let _ = pread(fd, dst, copy_len, raw_ptr as i64);
            }
        }

        // Aplicar relocalizaciones base (.reloc) si se mapeó en una dirección distinta a preferred_base
        if image_base != preferred_base {
            let delta = (image_base as i64) - (preferred_base as i64);
            let reloc_rva = core::ptr::read_unaligned(opt.add(0x70 + 5 * 8) as *const u32) as usize;
            let reloc_sz = core::ptr::read_unaligned(opt.add(0x70 + 5 * 8 + 4) as *const u32) as usize;
            if reloc_rva != 0 && reloc_sz >= 8 {
                apply_pe_relocations(image_base as u64, size_of_image, reloc_rva, reloc_sz, delta);
            }
        }

        init_pe_security_cookie(image_base as u64);

        Ok(MappedPeImage {
            base: image_base,
            preferred_base,
            size_of_image,
            entry_rva,
            entry_point: if entry_rva != 0 {
                image_base + entry_rva as usize
            } else {
                0
            },
            num_sections,
            subsystem,
            stack_reserve,
            stack_commit,
        })
    }
}

pub unsafe fn apply_pe_relocations(
    base: u64,
    size_of_image: usize,
    reloc_rva: usize,
    reloc_sz: usize,
    delta: i64,
) {
    unsafe {
        if delta == 0 || reloc_rva == 0 || reloc_sz == 0 || reloc_rva >= size_of_image {
            return;
        }
        let img_end = base + size_of_image as u64;
        let reloc_base = (base + reloc_rva as u64) as *const u8;
        let mut offset = 0usize;

        while offset + 8 <= reloc_sz {
            let page_rva = core::ptr::read_unaligned(reloc_base.add(offset) as *const u32) as u64;
            let block_sz = core::ptr::read_unaligned(reloc_base.add(offset + 4) as *const u32) as usize;
            if block_sz < 8 || offset + block_sz > reloc_sz {
                break;
            }
            let count = (block_sz - 8) / 2;
            let entries = reloc_base.add(offset + 8) as *const u16;
            for i in 0..count {
                let entry = core::ptr::read_unaligned(entries.add(i));
                let rtype = (entry >> 12) & 0xF;
                let roff = (entry & 0xFFF) as u64;
                let target = base + page_rva + roff;
                match rtype {
                    10 => {
                        if target >= base && target + 8 <= img_end {
                            let p = target as *mut u64;
                            let v = core::ptr::read_unaligned(p);
                            core::ptr::write_unaligned(p, (v as i64 + delta) as u64);
                        }
                    }
                    3 => {
                        if target >= base && target + 4 <= img_end {
                            let p = target as *mut u32;
                            let v = core::ptr::read_unaligned(p);
                            core::ptr::write_unaligned(p, (v as i64 + delta) as u32);
                        }
                    }
                    _ => {}
                }
            }
            offset += block_sz;
        }
    }
}

pub unsafe fn init_pe_security_cookie(image_base: u64) {
    unsafe {
        if !is_valid_user_ptr(image_base as usize) {
            return;
        }
        let b = image_base as *const u8;
        if core::ptr::read_unaligned(b as *const u16) != DOS_MAGIC {
            return;
        }
        let e_lfanew = core::ptr::read_unaligned(b.add(0x3C) as *const u32) as usize;
        let opt = b.add(e_lfanew + 24);
        if core::ptr::read_unaligned(opt as *const u16) != PE64_OPT_MAGIC {
            return;
        }
        let size_of_image = core::ptr::read_unaligned(opt.add(56) as *const u32) as u64;
        let lc_rva = core::ptr::read_unaligned(opt.add(0x70 + 10 * 8) as *const u32) as u64;
        let lc_size = core::ptr::read_unaligned(opt.add(0x70 + 10 * 8 + 4) as *const u32) as usize;
        if lc_rva == 0 || lc_size < 0x40 || lc_rva >= size_of_image {
            return;
        }
        let lc_ptr = b.add(lc_rva as usize);
        let cfg_size = core::ptr::read_unaligned(lc_ptr as *const u32) as usize;
        if cfg_size < 0x50 {
            return;
        }
        let cookie_field = core::ptr::read_unaligned(lc_ptr.add(0x58) as *const u64);
        let cookie_va = if cookie_field >= image_base && cookie_field + 8 <= image_base + size_of_image {
            cookie_field
        } else if cookie_field != 0 && cookie_field < size_of_image {
            image_base + cookie_field
        } else {
            0
        };
        if !is_valid_user_ptr(cookie_va as usize) {
            return;
        }
        let current = core::ptr::read_unaligned(cookie_va as *const u64);
        if current == 0x0000_2B99_2DDF_A232 || current == 0 || current == 0xBB40_E64E || current == 0xBB40 {
            let mut new_c = (image_base ^ (image_base >> 16) ^ 0x0000_5DEE_CE66_D1A5u64) & 0x0000_FFFF_FFFF_FFFFu64;
            if new_c == 0 || new_c == current {
                new_c = 0x0000_2B99_2DDF_A233u64;
            }
            core::ptr::write_unaligned(cookie_va as *mut u64, new_c);
            if cookie_va + 16 <= image_base + size_of_image {
                let next_q = core::ptr::read_unaligned((cookie_va + 8) as *const u64);
                if next_q == !current || next_q == 0xFFFF_D466_D220_5DCDu64 {
                    core::ptr::write_unaligned((cookie_va + 8) as *mut u64, !new_c);
                }
            }
        }
    }
}

include!("pe32.rs");
