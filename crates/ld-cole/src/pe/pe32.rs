// Cargador de imágenes PE32 de 32 bits (`Magic = 0x010B`, `Machine = 0x014C` i386).

#[inline(always)]
fn pe32_is_mmap_err(p: *mut c_void) -> bool {
    p.is_null() || (p as usize) >= (usize::MAX - 4095)
}

pub const PE32_OPT_MAGIC: u16 = 0x010B;
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014C;

/// Mapea una imagen PE32 de 32 bits en el espacio de direcciones inferior (< 2 GB, `MAP_32BIT`)
pub unsafe fn map_pe32_image_from_fd(
    fd: i32,
    hdr: &[u8; 4096],
    e_lfanew: usize,
    allow_preferred_base: bool,
) -> Result<MappedPeImage, ColeStatus> {
    let p = hdr.as_ptr();
    let num_sections = core::ptr::read_unaligned(p.add(e_lfanew + 6) as *const u16);
    let opt_hdr_sz = core::ptr::read_unaligned(p.add(e_lfanew + 20) as *const u16) as usize;
    let opt = p.add(e_lfanew + 24);
    let magic = core::ptr::read_unaligned(opt as *const u16);
    if magic != PE32_OPT_MAGIC {
        return Err(COLE_ERR_BAD_IMAGE_FORMAT);
    }

    let entry_rva = core::ptr::read_unaligned(opt.add(16) as *const u32);
    // En PE32 (32 bits), ImageBase está en opt + 28 como u32
    let preferred_base = core::ptr::read_unaligned(opt.add(28) as *const u32) as usize;
    let size_of_image = core::ptr::read_unaligned(opt.add(56) as *const u32) as usize;
    let size_of_headers = core::ptr::read_unaligned(opt.add(60) as *const u32) as usize;
    let subsystem = core::ptr::read_unaligned(opt.add(68) as *const u16);
    let stack_reserve = core::ptr::read_unaligned(opt.add(72) as *const u32) as u64;
    let stack_commit = core::ptr::read_unaligned(opt.add(76) as *const u32) as u64;

    if size_of_image == 0 || size_of_image > 512 * 1024 * 1024 {
        return Err(COLE_ERR_BAD_IMAGE_FORMAT);
    }

    let alloc_sz = (size_of_image + 0xFFF) & !0xFFF;
    let mut mapped_ptr: *mut c_void = core::ptr::null_mut();

    let _ = allow_preferred_base;
    // Intentar siempre la ImageBase preferida (< 2 GB) con MAP_FIXED_NOREPLACE:
    // en Windows 32-bit las DLLs empaquetadas (ej. emotedriver.dll) o sin .reloc esperan su base preferida
    // y direcciones positivas (< 0x8000_0000).
    if preferred_base >= 0x10000 && preferred_base < 0x7FFF_0000 {
        mapped_ptr = mmap(
            preferred_base as *mut c_void,
            alloc_sz,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
            -1,
            0,
        );
    }
    // Si la base preferida ya está ocupada, buscar un bloque libre < 2 GB (0x1800_0000..0x6F00_0000)
    #[cfg(target_arch = "x86")]
    if pe32_is_mmap_err(mapped_ptr) {
        static NEXT_LOW_DLL_BASE: core::sync::atomic::AtomicUsize =
            core::sync::atomic::AtomicUsize::new(0x1800_0000);
        let step = (alloc_sz + 0xFFFF) & !0xFFFF;
        for _ in 0..64 {
            let cand = NEXT_LOW_DLL_BASE.fetch_add(step, core::sync::atomic::Ordering::Relaxed);
            if cand >= 0x6F00_0000 || cand.saturating_add(alloc_sz) >= 0x7800_0000 {
                break;
            }
            let p = mmap(
                cand as *mut c_void,
                alloc_sz,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            );
            if !pe32_is_mmap_err(p) {
                mapped_ptr = p;
                break;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if pe32_is_mmap_err(mapped_ptr) {
        // MAP_32BIT = 0x40 para garantizar direcciones de 32 bits (< 2 GB)
        mapped_ptr = mmap(
            core::ptr::null_mut(),
            alloc_sz,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS | 0x40,
            -1,
            0,
        );
    }
    if pe32_is_mmap_err(mapped_ptr) {
        mapped_ptr = mmap(
            core::ptr::null_mut(),
            alloc_sz,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
    }
    if pe32_is_mmap_err(mapped_ptr) {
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

    // En PE32, DataDirectory comienza en opt + 0x60; BaseReloc es el índice 5 (0x60 + 5*8)
    if image_base != preferred_base {
        let delta = (image_base as i64) - (preferred_base as i64);
        let reloc_rva = core::ptr::read_unaligned(opt.add(0x60 + 5 * 8) as *const u32) as usize;
        let reloc_sz = core::ptr::read_unaligned(opt.add(0x60 + 5 * 8 + 4) as *const u32) as usize;
        if reloc_rva != 0 && reloc_sz >= 8 {
            apply_pe_relocations(image_base as u64, size_of_image, reloc_rva, reloc_sz, delta);
        }
    }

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
