// ===========================================================================
// Gobernador de memoria de GPU (VkDeviceMemory / imagenes / buffers)
// ===========================================================================
// En una APU la "VRAM" es RAM del sistema (GTT): si DXVK pide de mas, el kernel no puede
// paginarla y el equipo entero se congela. Este modulo garantiza que eso no pase:
//
//  * Reserva ATOMICA y sin locks (CAS) por heap y por "pool de RAM del sistema" ANTES de llamar
//    al driver; si el driver falla se revierte con RAII (`Reservation::drop`). Ningun hilo de
//    DXVK puede sobrepasar el tope aunque compitan 4+ hilos.
//  * Topologia real (heaps / tipos) leida del driver; deteccion de UMA (iGPU/APU) vs dGPU.
//  * Presupuesto REAL: mitad de MemTotal para el pool de RAM compartida (o COLE_VK_MAX_MB),
//    mas una reserva intocable para el SO (max(1 GiB, MemTotal/8), o COLE_VK_RESERVE_MB) que se
//    comprueba contra MemAvailable de /proc/meminfo en cada chunk grande.
//  * VK_EXT_memory_budget dinamico hacia DXVK: DXVK ve el margen real que queda y se frena el
//    solo (libera chunks / usa bloques chicos) antes de que tengamos que rechazar nada.
//  * Chunks grandes se rechazan antes (80% / 90% del tope) para que DXVK baje a bloques
//    menores en vez de apurar el ultimo MB.
//  * COLE_VK_GOVERNOR=0 lo desactiva por completo; COLE_VK_LOG=1 loguea cada segundo.

mod sysx {
    unsafe extern "C" {
        pub fn open(path: *const u8, flags: i32, ...) -> i32;
        pub fn read(fd: i32, buf: *mut u8, n: usize) -> isize;
        pub fn close(fd: i32) -> i32;
        pub fn clock_gettime(clk: i32, ts: *mut [i64; 2]) -> i32;
        pub fn getenv(name: *const u8) -> *const u8;
    }
}

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

const MAX_HEAPS: usize = 16;
const MAX_TYPES: usize = 32;
const HEAP_FLAG_DEVICE_LOCAL: u32 = 0x1;
const VK_ERROR_OUT_OF_DEVICE_MEMORY: i32 = -2;
const VK_ERROR_INITIALIZATION_FAILED: i32 = -3;

// Estadisticas
static VM_LIVE: AtomicU64 = AtomicU64::new(0);
static VM_PEAK: AtomicU64 = AtomicU64::new(0);
static VM_ALLOC_N: AtomicU64 = AtomicU64::new(0);
static VM_FREE_N: AtomicU64 = AtomicU64::new(0);
static VM_REJECTED: AtomicU64 = AtomicU64::new(0);
static VM_TABLE_FULL: AtomicU64 = AtomicU64::new(0);
static IMG_NEW: AtomicU64 = AtomicU64::new(0);
static IMG_DEL: AtomicU64 = AtomicU64::new(0);
static BUF_NEW: AtomicU64 = AtomicU64::new(0);
static BUF_DEL: AtomicU64 = AtomicU64::new(0);
static BUF_BYTES: AtomicU64 = AtomicU64::new(0);
static IMG_EST_BYTES: AtomicU64 = AtomicU64::new(0); // estimado (4 B/pixel, +1/3 si hay mips)
static IMG_BIG_N: AtomicU64 = AtomicU64::new(0); // imagenes >= 1 Mpixel
static IMG_MSAA_N: AtomicU64 = AtomicU64::new(0);
static DIAG_DUMPED: AtomicI32 = AtomicI32::new(0);
static SUBMIT_N: AtomicU64 = AtomicU64::new(0);
static WAITF_N: AtomicU64 = AtomicU64::new(0);
static WAITS_N: AtomicU64 = AtomicU64::new(0);
static BIG_LOGS: AtomicU64 = AtomicU64::new(0);
static VM_LAST_LOG_MS: AtomicU64 = AtomicU64::new(0);

// Contabilidad viva
static SYS_LIVE: AtomicU64 = AtomicU64::new(0); // bytes que salen de la RAM del sistema
static HEAP_LIVE: [AtomicU64; MAX_HEAPS] = [const { AtomicU64::new(0) }; MAX_HEAPS];
static DEVICE_N: AtomicI32 = AtomicI32::new(0);

// Topologia del driver (tamanos SIN recortar)
static TOPO_READY: AtomicI32 = AtomicI32::new(0);
static HEAP_COUNT: AtomicU32 = AtomicU32::new(0);
static TYPE_COUNT: AtomicU32 = AtomicU32::new(0);
static HEAP_RAW_SIZE: [AtomicU64; MAX_HEAPS] = [const { AtomicU64::new(0) }; MAX_HEAPS];
static HEAP_FLAGS: [AtomicU32; MAX_HEAPS] = [const { AtomicU32::new(0) }; MAX_HEAPS];
static TYPE_HEAP: [AtomicU32; MAX_TYPES] = [const { AtomicU32::new(0) }; MAX_TYPES];
static PHYS_DEV: AtomicUsize = AtomicUsize::new(0);
static IS_UMA: AtomicI32 = AtomicI32::new(0); // 0 = ?, 1 = UMA, -1 = dGPU

// Configuracion (se calcula una vez)
static CFG_READY: AtomicI32 = AtomicI32::new(0);
static CFG_ENABLED: AtomicI32 = AtomicI32::new(1);
static CFG_USER_CAP: AtomicU64 = AtomicU64::new(0); // COLE_VK_MAX_MB (0 = auto)
static CFG_RESERVE: AtomicU64 = AtomicU64::new(GIB);
static CFG_MEM_TOTAL: AtomicU64 = AtomicU64::new(0);
static CFG_SYS_CAP: AtomicU64 = AtomicU64::new(u64::MAX);

// Cache de MemAvailable
static AVAIL_BYTES: AtomicU64 = AtomicU64::new(u64::MAX);
static AVAIL_MS: AtomicU64 = AtomicU64::new(0);

struct LogBuf {
    b: [u8; 320],
    n: usize,
}
impl LogBuf {
    fn new() -> Self {
        LogBuf { b: [0; 320], n: 0 }
    }
    fn s(&mut self, t: &[u8]) -> &mut Self {
        for &c in t {
            if self.n < self.b.len() {
                self.b[self.n] = c;
                self.n += 1;
            }
        }
        self
    }
    fn u(&mut self, mut v: u64) -> &mut Self {
        let mut tmp = [0u8; 20];
        let mut t = 0;
        if v == 0 {
            tmp[0] = b'0';
            t = 1;
        }
        while v > 0 {
            tmp[t] = b'0' + (v % 10) as u8;
            v /= 10;
            t += 1;
        }
        while t > 0 {
            t -= 1;
            if self.n < self.b.len() {
                self.b[self.n] = tmp[t];
                self.n += 1;
            }
        }
        self
    }
    fn emit(&self) {
        let st = unsafe { core::str::from_utf8_unchecked(&self.b[..self.n]) };
        gl_log(st);
    }
}

fn mono_ms() -> u64 {
    let mut ts = [0i64; 2];
    unsafe {
        sysx::clock_gettime(1, &mut ts);
    }
    (ts[0] as u64) * 1000 + (ts[1] as u64) / 1_000_000
}

// ---------------------------------------------------------------------------
// Tabla hash lock-free handle -> (tamano | heap | flags). Clave 0 = vacio, MAX = tumba.
// ---------------------------------------------------------------------------
const VM_TAB: usize = 1 << 16;
const VM_TOMB: u64 = u64::MAX;
static VM_KEYS: [AtomicU64; VM_TAB] = [const { AtomicU64::new(0) }; VM_TAB];
static VM_VALS: [AtomicU64; VM_TAB] = [const { AtomicU64::new(0) }; VM_TAB];

const PK_SIZE_MASK: u64 = (1 << 56) - 1;
const PK_HEAP_SHIFT: u32 = 56;
const PK_SYS_BIT: u64 = 1 << 60;

#[inline]
fn pk_pack(size: u64, heap: usize, sys: bool) -> u64 {
    (size & PK_SIZE_MASK) | ((heap as u64 & 0xF) << PK_HEAP_SHIFT) | if sys { PK_SYS_BIT } else { 0 }
}

#[inline]
fn vm_hash(h: u64) -> usize {
    ((h.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40) as usize) & (VM_TAB - 1)
}

fn vm_insert(h: u64, packed: u64) -> bool {
    if h == 0 || h == VM_TOMB {
        return false;
    }
    let mut i = vm_hash(h);
    let mut steps = 0usize;
    while steps < VM_TAB {
        let k = VM_KEYS[i].load(Ordering::Acquire);
        if k == 0 || k == VM_TOMB {
            if VM_KEYS[i]
                .compare_exchange(k, h, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                VM_VALS[i].store(packed, Ordering::Release);
                return true;
            }
            steps += 1;
            continue; // otro hilo gano este slot: reintentar el mismo
        }
        if k == h {
            VM_VALS[i].store(packed, Ordering::Release);
            return true;
        }
        i = (i + 1) & (VM_TAB - 1);
        steps += 1;
    }
    false
}

fn vm_remove(h: u64) -> u64 {
    if h == 0 || h == VM_TOMB {
        return 0;
    }
    let mut i = vm_hash(h);
    for _ in 0..VM_TAB {
        let k = VM_KEYS[i].load(Ordering::Acquire);
        if k == 0 {
            return 0;
        }
        if k == h {
            let v = VM_VALS[i].swap(0, Ordering::AcqRel);
            VM_KEYS[i].store(VM_TOMB, Ordering::Release);
            return v;
        }
        i = (i + 1) & (VM_TAB - 1);
    }
    0
}

/// Vacia contabilidad y tabla (solo cuando ya no queda ningun VkDevice vivo).
fn gov_reset_accounting() {
    for i in 0..VM_TAB {
        VM_KEYS[i].store(0, Ordering::Relaxed);
        VM_VALS[i].store(0, Ordering::Relaxed);
    }
    for h in HEAP_LIVE.iter() {
        h.store(0, Ordering::Relaxed);
    }
    SYS_LIVE.store(0, Ordering::Relaxed);
    VM_LIVE.store(0, Ordering::Release);
}

// ---------------------------------------------------------------------------
// /proc/meminfo y entorno
// ---------------------------------------------------------------------------
unsafe fn parse_u64_at(p: *const u8) -> Option<u64> {
    let mut v: u64 = 0;
    let mut any = false;
    let mut i = 0usize;
    while i < 20 {
        let c = *p.add(i);
        if c >= b'0' && c <= b'9' {
            v = v.wrapping_mul(10).wrapping_add((c - b'0') as u64);
            any = true;
            i += 1;
        } else {
            break;
        }
    }
    if any { Some(v) } else { None }
}

unsafe fn env_u64(name: &[u8]) -> Option<u64> {
    let e = sysx::getenv(name.as_ptr());
    if e.is_null() { None } else { parse_u64_at(e) }
}

/// (MemTotal, MemAvailable) en bytes, leidos de /proc/meminfo.
unsafe fn read_meminfo() -> Option<(u64, u64)> {
    let fd = sysx::open(b"/proc/meminfo\0".as_ptr(), 0);
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 1024];
    let n = sysx::read(fd, buf.as_mut_ptr(), buf.len() - 1);
    sysx::close(fd);
    if n <= 0 {
        return None;
    }
    let n = n as usize;
    let mut total = 0u64;
    let mut avail = u64::MAX;
    let mut i = 0usize;
    while i < n {
        let line_end = {
            let mut j = i;
            while j < n && buf[j] != b'\n' {
                j += 1;
            }
            j
        };
        let line = &buf[i..line_end];
        let field = |key: &[u8]| -> Option<u64> {
            if line.len() > key.len() && &line[..key.len()] == key {
                let mut k = key.len();
                while k < line.len() && line[k] == b' ' {
                    k += 1;
                }
                let mut v = 0u64;
                let mut any = false;
                while k < line.len() && line[k].is_ascii_digit() {
                    v = v.wrapping_mul(10).wrapping_add((line[k] - b'0') as u64);
                    any = true;
                    k += 1;
                }
                if any { Some(v * 1024) } else { None }
            } else {
                None
            }
        };
        if let Some(v) = field(b"MemTotal:") {
            total = v;
        } else if let Some(v) = field(b"MemAvailable:") {
            avail = v;
        }
        i = line_end + 1;
    }
    if total == 0 { None } else { Some((total, avail)) }
}

/// MemAvailable con cache corto (50 ms si `fresh`, 250 ms si no).
unsafe fn mem_available(fresh: bool) -> u64 {
    let now = mono_ms();
    let max_age = if fresh { 50 } else { 250 };
    let last = AVAIL_MS.load(Ordering::Relaxed);
    if last != 0 && now.wrapping_sub(last) < max_age {
        return AVAIL_BYTES.load(Ordering::Relaxed);
    }
    match read_meminfo() {
        Some((_, avail)) => {
            AVAIL_BYTES.store(avail, Ordering::Relaxed);
            AVAIL_MS.store(now.max(1), Ordering::Relaxed);
            avail
        }
        None => u64::MAX,
    }
}

unsafe fn ensure_cfg() {
    if CFG_READY.load(Ordering::Acquire) != 0 {
        return;
    }
    let enabled = match env_u64(b"COLE_VK_GOVERNOR\0") {
        Some(0) => 0,
        _ => 1,
    };
    let user_cap = env_u64(b"COLE_VK_MAX_MB\0").unwrap_or(0) * MIB;
    let total = read_meminfo().map(|t| t.0).unwrap_or(0);
    let reserve = match env_u64(b"COLE_VK_RESERVE_MB\0") {
        Some(mb) if mb > 0 => mb * MIB,
        _ => (total / 8).max(GIB),
    };
    // Pool de RAM del sistema que la GPU puede ocupar: 50% de MemTotal (minimo 1.5 GiB),
    // nunca mas de lo que deja la reserva del SO.
    let mut sys_cap = if user_cap > 0 {
        user_cap
    } else if total > 0 {
        (total / 2).max(GIB + GIB / 2).min(total.saturating_sub(reserve).max(256 * MIB))
    } else {
        4 * GIB
    };
    if sys_cap < 256 * MIB {
        sys_cap = 256 * MIB;
    }
    CFG_ENABLED.store(enabled, Ordering::Relaxed);
    CFG_USER_CAP.store(user_cap, Ordering::Relaxed);
    CFG_RESERVE.store(reserve, Ordering::Relaxed);
    CFG_MEM_TOTAL.store(total, Ordering::Relaxed);
    CFG_SYS_CAP.store(sys_cap, Ordering::Relaxed);
    CFG_READY.store(1, Ordering::Release);

    let mut lb = LogBuf::new();
    if enabled == 0 {
        lb.s(b"[vkmem] gobernador DESACTIVADO (COLE_VK_GOVERNOR=0)");
    } else {
        lb.s(b"[vkmem] gobernador activo: RAM=").u(total / MIB)
            .s(b" MB tope-sistema=").u(sys_cap / MIB)
            .s(b" MB reserva-SO=").u(reserve / MIB).s(b" MB");
        if user_cap > 0 {
            lb.s(b" (COLE_VK_MAX_MB)");
        }
    }
    lb.emit();
}

// ---------------------------------------------------------------------------
// Topologia de memoria del driver
// ---------------------------------------------------------------------------
// VkPhysicalDeviceMemoryProperties:
//   +0   memoryTypeCount u32
//   +4   memoryTypes[32] { propertyFlags u32, heapIndex u32 }   (8 bytes c/u)
//   +260 memoryHeapCount u32
//   +264 memoryHeaps[16] { size u64, flags u32, pad }           (16 bytes c/u)
unsafe fn record_topology(props: *const u8) {
    if props.is_null() {
        return;
    }
    let tc = (core::ptr::read_unaligned(props as *const u32) as usize).min(MAX_TYPES);
    let hc = (core::ptr::read_unaligned(props.add(260) as *const u32) as usize).min(MAX_HEAPS);
    for t in 0..tc {
        let heap = core::ptr::read_unaligned(props.add(4 + t * 8 + 4) as *const u32);
        TYPE_HEAP[t].store(heap.min(MAX_HEAPS as u32 - 1), Ordering::Relaxed);
    }
    for h in 0..hc {
        let hp = props.add(264 + h * 16);
        HEAP_RAW_SIZE[h].store(core::ptr::read_unaligned(hp as *const u64), Ordering::Relaxed);
        HEAP_FLAGS[h].store(core::ptr::read_unaligned(hp.add(8) as *const u32), Ordering::Relaxed);
    }
    TYPE_COUNT.store(tc as u32, Ordering::Relaxed);
    HEAP_COUNT.store(hc as u32, Ordering::Release);
    TOPO_READY.store(1, Ordering::Release);
}

/// Detecta iGPU/APU (memoria compartida con la RAM) via VkPhysicalDeviceProperties.deviceType.
unsafe fn detect_uma(phys: *mut c_void) {
    if phys.is_null() || IS_UMA.load(Ordering::Relaxed) != 0 {
        return;
    }
    let raw = lookup_raw_vk_instance(ptr::null_mut(), b"vkGetPhysicalDeviceProperties\0".as_ptr());
    if raw == 0 {
        return;
    }
    let mut buf = [0u64; 128]; // 1024 bytes >= sizeof(VkPhysicalDeviceProperties) = 824
    let f: unsafe extern "C" fn(*mut c_void, *mut u64) = core::mem::transmute(raw);
    f(phys, buf.as_mut_ptr());
    let device_type = core::ptr::read_unaligned((buf.as_ptr() as *const u8).add(16) as *const u32);
    // 1 = INTEGRATED_GPU, 4 = CPU
    let uma = device_type == 1 || device_type == 4;
    IS_UMA.store(if uma { 1 } else { -1 }, Ordering::Relaxed);
    let mut lb = LogBuf::new();
    lb.s(b"[vkmem] GPU tipo=").u(device_type as u64)
        .s(if uma { b" -> UMA (memoria compartida con la RAM)" as &[u8] } else { b" -> dGPU" as &[u8] });
    lb.emit();
}

/// Garantiza topologia + tipo de GPU aunque DXVK aun no haya consultado las propiedades.
unsafe fn ensure_topology(phys: *mut c_void) {
    if !phys.is_null() {
        PHYS_DEV.store(phys as usize, Ordering::Release);
    }
    let phys = PHYS_DEV.load(Ordering::Acquire) as *mut c_void;
    if phys.is_null() {
        return;
    }
    detect_uma(phys);
    if TOPO_READY.load(Ordering::Acquire) == 0 {
        let raw = lookup_raw_vk_instance(
            ptr::null_mut(),
            b"vkGetPhysicalDeviceMemoryProperties\0".as_ptr(),
        );
        if raw != 0 {
            let mut big = [0u64; 80]; // 640 bytes >= sizeof(VkPhysicalDeviceMemoryProperties) = 520
            let f: unsafe extern "C" fn(*mut c_void, *mut u64) = core::mem::transmute(raw);
            f(phys, big.as_mut_ptr());
            record_topology(big.as_ptr() as *const u8);
        }
    }
}

#[inline]
fn is_uma() -> bool {
    IS_UMA.load(Ordering::Relaxed) >= 0 // desconocido => asumir lo mas seguro (UMA)
}

#[inline]
fn heap_flags(heap: usize) -> u32 {
    HEAP_FLAGS[heap.min(MAX_HEAPS - 1)].load(Ordering::Relaxed)
}

/// La memoria de este heap sale de la RAM del sistema (UMA: todo; dGPU: solo heaps no locales).
#[inline]
fn heap_is_sys(heap: usize) -> bool {
    is_uma() || (heap_flags(heap) & HEAP_FLAG_DEVICE_LOCAL) == 0
}

#[inline]
fn type_to_heap(mtype: u32) -> usize {
    if TOPO_READY.load(Ordering::Acquire) == 0 || mtype as usize >= MAX_TYPES {
        return 0;
    }
    TYPE_HEAP[mtype as usize].load(Ordering::Relaxed) as usize
}

/// Tope del pool de RAM del sistema (UMA: todo; dGPU: heaps host).
fn sys_pool_cap() -> u64 {
    let cap = CFG_SYS_CAP.load(Ordering::Relaxed);
    let user = CFG_USER_CAP.load(Ordering::Relaxed);
    if user > 0 && !is_uma() {
        (user / 2).max(256 * MIB)
    } else {
        cap
    }
}

/// Tamano maximo que se le anuncia a DXVK para este heap.
fn heap_report_cap(heap: usize) -> u64 {
    let raw = HEAP_RAW_SIZE[heap.min(MAX_HEAPS - 1)].load(Ordering::Relaxed);
    let user = CFG_USER_CAP.load(Ordering::Relaxed);
    if is_uma() {
        let def_cap = if (heap_flags(heap) & HEAP_FLAG_DEVICE_LOCAL) != 0 {
            1536 * MIB
        } else {
            1024 * MIB
        };
        let cap = if user > 0 { user } else { def_cap.min(sys_pool_cap()) };
        raw.min(cap)
    } else if heap_is_sys(heap) {
        raw.min(sys_pool_cap())
    } else if user > 0 {
        raw.min(user)
    } else {
        raw
    }
}

/// Tope duro de admision para este heap (en UMA permitimos hasta sys_pool_cap para chunks chicos).
fn heap_admit_cap(heap: usize) -> u64 {
    let raw = HEAP_RAW_SIZE[heap.min(MAX_HEAPS - 1)].load(Ordering::Relaxed);
    if heap_is_sys(heap) {
        raw.min(sys_pool_cap())
    } else {
        heap_report_cap(heap) / 100 * 97
    }
}

// ---------------------------------------------------------------------------
// Reserva atomica con rollback (RAII)
// ---------------------------------------------------------------------------
struct Reservation {
    heap: usize,
    size: u64,
    sys: bool,
    armed: bool,
}

impl Reservation {
    /// La alocacion del driver salio bien: la reserva pasa a ser memoria viva.
    fn commit(mut self) -> (usize, u64, bool) {
        self.armed = false;
        (self.heap, self.size, self.sys)
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if self.armed {
            release(self.heap, self.size, self.sys);
        }
    }
}

fn release(heap: usize, size: u64, sys: bool) {
    HEAP_LIVE[heap.min(MAX_HEAPS - 1)].fetch_sub(size, Ordering::AcqRel);
    if sys {
        SYS_LIVE.fetch_sub(size, Ordering::AcqRel);
    }
    VM_LIVE.fetch_sub(size, Ordering::AcqRel);
}

/// Suma `size` a `ctr` solo si el resultado no pasa de `limit`.
fn try_add(ctr: &AtomicU64, size: u64, limit: u64) -> bool {
    ctr.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
        let n = cur.checked_add(size)?;
        if n > limit { None } else { Some(n) }
    })
    .is_ok()
}

#[derive(Copy, Clone)]
enum Deny {
    HeapFull,
    PoolFull,
    SystemRam,
}

impl Deny {
    fn text(self) -> &'static [u8] {
        match self {
            Deny::HeapFull => b"tope del heap",
            Deny::PoolFull => b"tope de RAM compartida",
            Deny::SystemRam => b"reserva de RAM del sistema",
        }
    }
}

/// Decide si una alocacion de `size` bytes en `heap` puede ir al driver y, si puede, la reserva.
unsafe fn admit(heap: usize, size: u64) -> Result<Reservation, Deny> {
    ensure_cfg();
    let heap = heap.min(MAX_HEAPS - 1);
    let sys = heap_is_sys(heap);
    let enabled = CFG_ENABLED.load(Ordering::Relaxed) != 0;
    // Consideramos <= 16 MiB como bloque pequeno para que el fallback minimo de DXVK (16 MiB)
    // nunca falle por tope artificial y provoque SIGSEGV en d3d11.dll.
    let tiny = size <= 16 * MIB;

    if enabled {
        // En UMA rechazamos chunks > 64 MiB (128/256 MiB) para forzar a DXVK a subalocar
        // en bloques de <= 64 MiB sin desperdiciar cientos de MB por pool.
        if is_uma() && size > 64 * MIB {
            return Err(Deny::HeapFull);
        }
        // Escalon de corte para chunks medianos (32..64 MiB):
        let pct: u64 = if size >= 64 * MIB { 65 } else if size >= 32 * MIB { 80 } else { 100 };

        if sys {
            let avail = mem_available(!tiny);
            let reserve = CFG_RESERVE.load(Ordering::Relaxed);
            // Piso duro: los bloques <= 16 MiB solo se rechazan si el SO realmente se queda sin RAM.
            let need = if tiny { 256 * MIB } else { reserve.saturating_add(size) };
            if avail < need {
                return Err(Deny::SystemRam);
            }
        }
        if !tiny {
            let hcap = heap_admit_cap(heap);
            let heap_ok = if hcap == 0 {
                HEAP_LIVE[heap].fetch_add(size, Ordering::AcqRel);
                true
            } else {
                try_add(&HEAP_LIVE[heap], size, hcap / 100 * pct)
            };
            if !heap_ok {
                return Err(Deny::HeapFull);
            }
            if sys && !try_add(&SYS_LIVE, size, sys_pool_cap() / 100 * pct) {
                HEAP_LIVE[heap].fetch_sub(size, Ordering::AcqRel);
                return Err(Deny::PoolFull);
            }
            VM_LIVE.fetch_add(size, Ordering::AcqRel);
            return Ok(Reservation { heap, size, sys, armed: true });
        }
    }
    // Bloques <= 16 MiB (o gobernador apagado): se contabilizan siempre que haya RAM fisica.
    HEAP_LIVE[heap].fetch_add(size, Ordering::AcqRel);
    if sys {
        SYS_LIVE.fetch_add(size, Ordering::AcqRel);
    }
    VM_LIVE.fetch_add(size, Ordering::AcqRel);
    Ok(Reservation { heap, size, sys, armed: true })
}

// ---------------------------------------------------------------------------
// Log periodico
// ---------------------------------------------------------------------------
static VK_LOG_ENABLED: AtomicI32 = AtomicI32::new(0);

fn vk_periodic_log_enabled() -> bool {
    let st = VK_LOG_ENABLED.load(Ordering::Relaxed);
    if st != 0 {
        return st > 0;
    }
    let on = unsafe {
        let e1 = sysx::getenv(b"COLE_VK_LOG\0".as_ptr());
        let e2 = sysx::getenv(b"COLE_TRACE\0".as_ptr());
        (!e1.is_null() && *e1 != 0 && *e1 != b'0')
            || (!e2.is_null() && *e2 != 0 && *e2 != b'0')
    };
    VK_LOG_ENABLED.store(if on { 1 } else { -1 }, Ordering::Relaxed);
    on
}

fn vm_tick() {
    if !vk_periodic_log_enabled() {
        return;
    }
    let now = mono_ms();
    let last = VM_LAST_LOG_MS.load(Ordering::Relaxed);
    if now.wrapping_sub(last) < 1000 {
        return;
    }
    if VM_LAST_LOG_MS
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let live = VM_LIVE.load(Ordering::Relaxed);
    let avail = unsafe { mem_available(true) };
    let mut lb = LogBuf::new();
    lb.s(b"[vkmem] live=").u(live >> 20)
        .s(b"MB sys=").u(SYS_LIVE.load(Ordering::Relaxed) >> 20)
        .s(b"MB peak=").u(VM_PEAK.load(Ordering::Relaxed) >> 20)
        .s(b"MB ramLibre=").u(if avail == u64::MAX { 0 } else { avail >> 20 })
        .s(b"MB alloc=").u(VM_ALLOC_N.load(Ordering::Relaxed))
        .s(b" free=").u(VM_FREE_N.load(Ordering::Relaxed))
        .s(b" rechazadas=").u(VM_REJECTED.load(Ordering::Relaxed))
        .s(b" img=").u(IMG_NEW.load(Ordering::Relaxed))
        .s(b"/").u(IMG_DEL.load(Ordering::Relaxed))
        .s(b" buf=").u(BUF_NEW.load(Ordering::Relaxed))
        .s(b"/").u(BUF_DEL.load(Ordering::Relaxed))
        .s(b" bufMB=").u(BUF_BYTES.load(Ordering::Relaxed) >> 20)
        .s(b" submit=").u(SUBMIT_N.load(Ordering::Relaxed))
        .s(b" waitF=").u(WAITF_N.load(Ordering::Relaxed))
        .s(b" waitS=").u(WAITS_N.load(Ordering::Relaxed))
        .s(b" present=").u(SW_PRESENT_N.load(Ordering::Relaxed));
    lb.emit();
    let hc = HEAP_COUNT.load(Ordering::Relaxed) as usize;
    let mut lb2 = LogBuf::new();
    lb2.s(b"[vkmem] heaps:");
    for h in 0..hc.min(MAX_HEAPS) {
        lb2.s(b" h").u(h as u64).s(b"=").u(HEAP_LIVE[h].load(Ordering::Relaxed) >> 20)
            .s(b"/").u(heap_report_cap(h) >> 20).s(b"MB");
    }
    lb2.emit();
}

static RAW_SUBMIT: AtomicUsize = AtomicUsize::new(0);
static RAW_SUBMIT2: AtomicUsize = AtomicUsize::new(0);
static RAW_WAITF: AtomicUsize = AtomicUsize::new(0);
static RAW_WAITS: AtomicUsize = AtomicUsize::new(0);
static RAW_CREATE_IMAGE: AtomicUsize = AtomicUsize::new(0);
static RAW_DESTROY_IMAGE: AtomicUsize = AtomicUsize::new(0);
static RAW_CREATE_BUFFER: AtomicUsize = AtomicUsize::new(0);
static RAW_DESTROY_BUFFER: AtomicUsize = AtomicUsize::new(0);
static RAW_ALLOC_MEM: AtomicUsize = AtomicUsize::new(0);
static RAW_FREE_MEM: AtomicUsize = AtomicUsize::new(0);
static RAW_DESTROY_DEVICE: AtomicUsize = AtomicUsize::new(0);
static RAW_ACQUIRE: AtomicUsize = AtomicUsize::new(0);
static RAW_PRESENT: AtomicUsize = AtomicUsize::new(0);
static RAW_CREATE_SEM: AtomicUsize = AtomicUsize::new(0);
static RAW_CMD_LINEW: AtomicUsize = AtomicUsize::new(0);
static RAW_CMD_DBIAS: AtomicUsize = AtomicUsize::new(0);
static RAW_CMD_DBOUNDS: AtomicUsize = AtomicUsize::new(0);
static RAW_CMD_OVEREST: AtomicUsize = AtomicUsize::new(0);
static RAW_MEM_PRIO: AtomicUsize = AtomicUsize::new(0);

// ---------------------------------------------------------------------------
// VkPhysicalDeviceMemoryProperties(2): tamanos de heap recortados + presupuesto dinamico
// ---------------------------------------------------------------------------
unsafe fn cap_vk_memory_properties(
    phys: *mut c_void,
    props: *mut u8,
    p_next_head: *mut VkBaseHeader,
) {
    if props.is_null() {
        return;
    }
    // La topologia se registra con los tamanos ORIGINALES del driver (antes de recortar).
    record_topology(props);
    ensure_cfg();
    ensure_topology(phys);
    if CFG_ENABLED.load(Ordering::Relaxed) == 0 {
        return;
    }
    let heap_count = (core::ptr::read_unaligned(props.add(260) as *const u32) as usize).min(MAX_HEAPS);

    // Margen que queda en el pool de RAM compartida (acotado tambien por MemAvailable - reserva).
    let sys_cap = sys_pool_cap();
    let mut pool_room = sys_cap.saturating_sub(SYS_LIVE.load(Ordering::Relaxed));
    let avail = mem_available(true);
    if avail != u64::MAX {
        pool_room = pool_room.min(avail.saturating_sub(CFG_RESERVE.load(Ordering::Relaxed)));
    }

    let mut reported = [0u64; MAX_HEAPS];
    for i in 0..heap_count {
        let hp = props.add(264 + i * 16);
        let sz = core::ptr::read_unaligned(hp as *const u64);
        let new_sz = sz.min(heap_report_cap(i));
        core::ptr::write_unaligned(hp as *mut u64, new_sz);
        reported[i] = new_sz;
    }

    let mut cur = p_next_head;
    let mut guard = 0usize;
    while !cur.is_null() && guard < 32 {
        guard += 1;
        // VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_BUDGET_PROPERTIES_EXT = 1000237000
        // heapBudget[16] en +16, heapUsage[16] en +144
        if (*cur).s_type == 1000237000 {
            let bp = cur as *mut u8;
            for i in 0..heap_count {
                let live = HEAP_LIVE[i].load(Ordering::Relaxed);
                let heap_room = heap_admit_cap(i).saturating_sub(live);
                let room = if heap_is_sys(i) { heap_room.min(pool_room) } else { heap_room };
                let b_ptr = bp.add(16 + i * 8) as *mut u64;
                let u_ptr = bp.add(144 + i * 8) as *mut u64;
                let drv_budget = core::ptr::read_unaligned(b_ptr);
                let drv_usage = core::ptr::read_unaligned(u_ptr);
                // Presupuesto = lo que ya tenemos vivo + el margen real que queda (90%).
                let ours = live.saturating_add(room / 10 * 9);
                core::ptr::write_unaligned(b_ptr, drv_budget.min(ours).min(reported[i]));
                core::ptr::write_unaligned(u_ptr, drv_usage.max(live));
            }
        }
        cur = (*cur).p_next;
    }
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetPhysicalDeviceMemoryProperties(
    physical_device: *mut c_void,
    p_memory_properties: *mut u8,
) {
    let raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkGetPhysicalDeviceMemoryProperties\0".as_ptr(),
    );
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, *mut u8) = core::mem::transmute(raw);
        f(physical_device, p_memory_properties);
        cap_vk_memory_properties(physical_device, p_memory_properties, ptr::null_mut());
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetPhysicalDeviceMemoryProperties2(
    physical_device: *mut c_void,
    p_memory_properties: *mut u8,
) {
    let mut raw = lookup_raw_vk_instance(
        ptr::null_mut(),
        b"vkGetPhysicalDeviceMemoryProperties2\0".as_ptr(),
    );
    if raw == 0 {
        raw = lookup_raw_vk_instance(
            ptr::null_mut(),
            b"vkGetPhysicalDeviceMemoryProperties2KHR\0".as_ptr(),
        );
    }
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, *mut u8) = core::mem::transmute(raw);
        f(physical_device, p_memory_properties);
        if !p_memory_properties.is_null() {
            let p_next = (*(p_memory_properties as *mut VkBaseHeader)).p_next;
            cap_vk_memory_properties(physical_device, p_memory_properties.add(16), p_next);
        }
    }
}
}

// ---------------------------------------------------------------------------
// Imagenes / buffers
// ---------------------------------------------------------------------------
cole_sys::cole_winapi! {
pub unsafe fn cole_vkCreateImage(
    device: *mut c_void,
    p_create_info: *mut c_void,
    _p_allocator: *const c_void,
    p_image: *mut u64,
) -> i32 {
    let r_ext = strip_win32_external_pnext(p_create_info as *mut VkBaseHeader);
    let raw = cached_raw!(RAW_CREATE_IMAGE, device, b"vkCreateImage\0");
    if raw == 0 {
        r_ext.restore();
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if !p_create_info.is_null() {
        let b = p_create_info as *const u8;
        let w = core::ptr::read_unaligned(b.add(28) as *const u32) as u64;
        let h = core::ptr::read_unaligned(b.add(32) as *const u32) as u64;
        let d = core::ptr::read_unaligned(b.add(36) as *const u32) as u64;
        let layers = core::ptr::read_unaligned(b.add(44) as *const u32) as u64;
        let fmt = core::ptr::read_unaligned(b.add(24) as *const u32) as u64;
        let mips = (core::ptr::read_unaligned(b.add(40) as *const u32) as u64).max(1);
        let samples = (core::ptr::read_unaligned(b.add(48) as *const u32) as u64).max(1);
        let px = w * h * d.max(1) * layers.max(1);
        let est = px * 4 * samples * if mips > 1 { 4 } else { 3 } / 3;
        IMG_EST_BYTES.fetch_add(est, Ordering::Relaxed);
        if px >= (1 << 20) {
            IMG_BIG_N.fetch_add(1, Ordering::Relaxed);
        }
        if samples > 1 {
            IMG_MSAA_N.fetch_add(1, Ordering::Relaxed);
        }
        // Diagnostico: toda imagen >= 4 Mpixel (o >= 32 MB estimados), hasta 160 lineas.
        if (px >= (1 << 22) || est >= 32 * MIB) && BIG_LOGS.fetch_add(1, Ordering::Relaxed) < 160 {
            let mut lb = LogBuf::new();
            lb.s(b"[vkmem] vkCreateImage GRANDE ").u(w).s(b"x").u(h).s(b"x").u(d)
                .s(b" capas=").u(layers).s(b" mips=").u(mips).s(b" msaa=").u(samples)
                .s(b" formato=").u(fmt).s(b" ~").u(est >> 20).s(b"MB");
            lb.emit();
        }
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut u64) -> i32 =
        core::mem::transmute(raw);
    let r = f(device, p_create_info, ptr::null(), p_image);
    r_ext.restore();
    if r == 0 {
        IMG_NEW.fetch_add(1, Ordering::Relaxed);
    }
    vm_tick();
    r
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkDestroyImage(
    device: *mut c_void,
    image: u64,
    _p_allocator: *const c_void,
) {
    let raw = cached_raw!(RAW_DESTROY_IMAGE, device, b"vkDestroyImage\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, u64, *const c_void) = core::mem::transmute(raw);
        f(device, image, ptr::null());
        if image != 0 {
            IMG_DEL.fetch_add(1, Ordering::Relaxed);
        }
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkCreateBuffer(
    device: *mut c_void,
    p_create_info: *mut c_void,
    _p_allocator: *const c_void,
    p_buffer: *mut u64,
) -> i32 {
    let r_ext = strip_win32_external_pnext(p_create_info as *mut VkBaseHeader);
    let raw = cached_raw!(RAW_CREATE_BUFFER, device, b"vkCreateBuffer\0");
    if raw == 0 {
        r_ext.restore();
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let mut size = 0u64;
    if !p_create_info.is_null() {
        size = core::ptr::read_unaligned((p_create_info as *const u8).add(24) as *const u64);
        if size >= (16 << 20) && BIG_LOGS.fetch_add(1, Ordering::Relaxed) < 160 {
            let mut lb = LogBuf::new();
            lb.s(b"[vkmem] vkCreateBuffer GRANDE ").u(size >> 20).s(b" MB");
            lb.emit();
        }
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut u64) -> i32 =
        core::mem::transmute(raw);
    let r = f(device, p_create_info, ptr::null(), p_buffer);
    r_ext.restore();
    if r == 0 {
        BUF_NEW.fetch_add(1, Ordering::Relaxed);
        BUF_BYTES.fetch_add(size, Ordering::Relaxed);
    }
    vm_tick();
    r
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkDestroyBuffer(
    device: *mut c_void,
    buffer: u64,
    _p_allocator: *const c_void,
) {
    let raw = cached_raw!(RAW_DESTROY_BUFFER, device, b"vkDestroyBuffer\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, u64, *const c_void) = core::mem::transmute(raw);
        f(device, buffer, ptr::null());
        if buffer != 0 {
            BUF_DEL.fetch_add(1, Ordering::Relaxed);
        }
    }
}
}

// ---------------------------------------------------------------------------
// vkAllocateMemory / vkFreeMemory
// ---------------------------------------------------------------------------
/// ¿El pNext trae una importacion (fd / host pointer)? Esas no consumen memoria nueva.
unsafe fn alloc_is_import(p_allocate_info: *const u8) -> bool {
    let mut cur = core::ptr::read_unaligned(p_allocate_info.add(8) as *const *const VkBaseHeader);
    let mut guard = 0usize;
    while !cur.is_null() && guard < 32 {
        guard += 1;
        match (*cur).s_type {
            // IMPORT_MEMORY_WIN32 (ya convertido a FD in-place), IMPORT_MEMORY_FD, HOST_POINTER
            1000073000 | 1000074000 | 1000178000 => return true,
            _ => {}
        }
        cur = (*cur).p_next;
    }
    false
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkAllocateMemory(
    device: *mut c_void,
    p_allocate_info: *mut c_void,
    _p_allocator: *const c_void,
    p_memory: *mut u64,
) -> i32 {
    let r_ext = strip_win32_external_pnext(p_allocate_info as *mut VkBaseHeader);
    let raw = cached_raw!(RAW_ALLOC_MEM, device, b"vkAllocateMemory\0");
    if raw == 0 {
        r_ext.restore();
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut u64) -> i32 =
        core::mem::transmute(raw);

    if p_allocate_info.is_null() {
        let r = f(device, p_allocate_info, ptr::null(), p_memory);
        r_ext.restore();
        return r;
    }

    let b = p_allocate_info as *const u8;
    let size = core::ptr::read_unaligned(b.add(16) as *const u64);
    let mtype = core::ptr::read_unaligned(b.add(24) as *const u32);

    // Importaciones: no suman memoria, pasan directo.
    if alloc_is_import(b) {
        let r = f(device, p_allocate_info, ptr::null(), p_memory);
        r_ext.restore();
        return r;
    }

    ensure_topology(ptr::null_mut());
    let heap = type_to_heap(mtype);

    let resv = match admit(heap, size) {
        Ok(r) => r,
        Err(why) => {
            r_ext.restore();
            let n = VM_REJECTED.fetch_add(1, Ordering::Relaxed);
            if DIAG_DUMPED.swap(1, Ordering::Relaxed) == 0 {
                let mut d = LogBuf::new();
                d.s(b"[vkmem] DIAGNOSTICO 1er rechazo: imagenes=").u(IMG_NEW.load(Ordering::Relaxed))
                    .s(b" (>=1Mpx: ").u(IMG_BIG_N.load(Ordering::Relaxed))
                    .s(b", msaa: ").u(IMG_MSAA_N.load(Ordering::Relaxed))
                    .s(b") estimado=").u(IMG_EST_BYTES.load(Ordering::Relaxed) >> 20)
                    .s(b"MB buffers=").u(BUF_NEW.load(Ordering::Relaxed))
                    .s(b" (").u(BUF_BYTES.load(Ordering::Relaxed) >> 20).s(b"MB)")
                    .s(b" submit=").u(SUBMIT_N.load(Ordering::Relaxed))
                    .s(b" waitFence=").u(WAITF_N.load(Ordering::Relaxed))
                    .s(b" waitSem=").u(WAITS_N.load(Ordering::Relaxed))
                    .s(b" present=").u(SW_PRESENT_N.load(Ordering::Relaxed));
                d.emit();
            }
            // Los primeros 32 rechazos y luego 1 de cada 256: no inundar el log.
            if n < 32 || n % 256 == 0 {
                let mut lb = LogBuf::new();
                lb.s(b"[vkmem] RECHAZADA vkAllocateMemory ").u(size >> 20).s(b" MB tipo=").u(mtype as u64)
                    .s(b" heap=").u(heap as u64).s(b" motivo=").s(why.text())
                    .s(b" (vivo=").u(VM_LIVE.load(Ordering::Relaxed) >> 20)
                    .s(b" MB, sys=").u(SYS_LIVE.load(Ordering::Relaxed) >> 20)
                    .s(b" MB, tope=").u(sys_pool_cap() >> 20).s(b" MB)");
                lb.emit();
            }
            return VK_ERROR_OUT_OF_DEVICE_MEMORY;
        }
    };

    if size >= (64 << 20) && BIG_LOGS.fetch_add(1, Ordering::Relaxed) < 64 {
        let mut lb = LogBuf::new();
        lb.s(b"[vkmem] vkAllocateMemory GRANDE ").u(size >> 20).s(b" MB tipo=").u(mtype as u64);
        lb.emit();
    }

    let r = f(device, p_allocate_info, ptr::null(), p_memory);
    r_ext.restore();
    if r != 0 || p_memory.is_null() {
        drop(resv); // rollback automatico de la reserva
        vm_tick();
        return r;
    }
    let (h, sz, sys) = resv.commit();
    if !vm_insert(*p_memory, pk_pack(sz, h, sys)) {
        // Tabla llena: no podremos descontar en vkFreeMemory; se pierde precision pero no seguridad.
        VM_TABLE_FULL.fetch_add(1, Ordering::Relaxed);
    }
    let now = VM_LIVE.load(Ordering::Relaxed);
    VM_PEAK.fetch_max(now, Ordering::Relaxed);
    VM_ALLOC_N.fetch_add(1, Ordering::Relaxed);
    vm_tick();
    r
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkFreeMemory(
    device: *mut c_void,
    memory: u64,
    _p_allocator: *const c_void,
) {
    if memory == 0 {
        return;
    }
    let raw = cached_raw!(RAW_FREE_MEM, device, b"vkFreeMemory\0");
    if raw == 0 {
        return;
    }
    let packed = vm_remove(memory);
    let f: unsafe extern "C" fn(*mut c_void, u64, *const c_void) = core::mem::transmute(raw);
    f(device, memory, ptr::null());
    if packed != 0 {
        let size = packed & PK_SIZE_MASK;
        let heap = ((packed >> PK_HEAP_SHIFT) & 0xF) as usize;
        release(heap, size, (packed & PK_SYS_BIT) != 0);
        VM_FREE_N.fetch_add(1, Ordering::Relaxed);
    }
}
}

// vkDestroyDevice: cuando no queda ningun dispositivo vivo, cualquier memoria que DXVK no haya
// liberado explicitamente ya no existe; se resetea la contabilidad para no rechazar de mas.
cole_sys::cole_winapi! {
pub unsafe fn cole_vkDestroyDevice(device: *mut c_void, _p_allocator: *const c_void) {
    let raw = cached_raw!(RAW_DESTROY_DEVICE, device, b"vkDestroyDevice\0");
    if raw != 0 {
        let f: unsafe extern "C" fn(*mut c_void, *const c_void) = core::mem::transmute(raw);
        f(device, ptr::null());
    }
    let left = DEVICE_N.fetch_sub(1, Ordering::AcqRel) - 1;
    if left <= 0 {
        DEVICE_N.store(0, Ordering::Release);
        gov_reset_accounting();
        if LAST_VK_DEVICE.load(Ordering::Acquire) == device as usize {
            LAST_VK_DEVICE.store(0, Ordering::Release);
        }
    }
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkQueueSubmit(
    queue: *mut c_void,
    submit_count: u32,
    p_submits: *const c_void,
    fence: u64,
) -> i32 {
    let raw = cached_raw!(RAW_SUBMIT, ptr::null_mut(), b"vkQueueSubmit\0");
    if raw == 0 {
        return -3;
    }
    SUBMIT_N.fetch_add(1, Ordering::Relaxed);
    vm_tick();
    let f: unsafe extern "C" fn(*mut c_void, u32, *const c_void, u64) -> i32 = core::mem::transmute(raw);
    f(queue, submit_count, p_submits, fence)
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkQueueSubmit2(
    queue: *mut c_void,
    submit_count: u32,
    p_submits: *const c_void,
    fence: u64,
) -> i32 {
    let raw = cached_raw!(RAW_SUBMIT2, ptr::null_mut(), b"vkQueueSubmit2\0");
    if raw == 0 {
        return -3;
    }
    SUBMIT_N.fetch_add(1, Ordering::Relaxed);
    vm_tick();
    let f: unsafe extern "C" fn(*mut c_void, u32, *const c_void, u64) -> i32 = core::mem::transmute(raw);
    f(queue, submit_count, p_submits, fence)
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkWaitForFences(
    device: *mut c_void,
    fence_count: u32,
    p_fences: *const u64,
    wait_all: u32,
    timeout: u64,
) -> i32 {
    let raw = cached_raw!(RAW_WAITF, device, b"vkWaitForFences\0");
    if raw == 0 {
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, u32, *const u64, u32, u64) -> i32 = core::mem::transmute(raw);
    let r = f(device, fence_count, p_fences, wait_all, timeout);
    if r == 0 {
        WAITF_N.fetch_add(1, Ordering::Relaxed);
    }
    r
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkWaitSemaphores(
    device: *mut c_void,
    p_wait_info: *const c_void,
    timeout: u64,
) -> i32 {
    let raw = cached_raw!(RAW_WAITS, device, b"vkWaitSemaphores\0");
    if raw == 0 {
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, u64) -> i32 = core::mem::transmute(raw);
    let r = f(device, p_wait_info, timeout);
    if r == 0 {
        WAITS_N.fetch_add(1, Ordering::Relaxed);
    }
    r
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkCreateSemaphore(
    device: *mut c_void,
    p_create_info: *mut c_void,
    _p_allocator: *const c_void,
    p_semaphore: *mut u64,
) -> i32 {
    let r_ext = strip_win32_external_pnext(p_create_info as *mut VkBaseHeader);
    let raw = cached_raw!(RAW_CREATE_SEM, device, b"vkCreateSemaphore\0");
    if raw == 0 {
        r_ext.restore();
        return -3;
    }
    let f: unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut u64) -> i32 =
        core::mem::transmute(raw);
    let r = f(device, p_create_info, ptr::null(), p_semaphore);
    r_ext.restore();
    r
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetMemoryWin32HandleKHR(
    _device: *mut c_void,
    p_get_win32_handle_info: *const u8,
    p_handle: *mut usize,
) -> i32 {
    if p_get_win32_handle_info.is_null() || p_handle.is_null() {
        return -3;
    }
    let idx = NEXT_VK_SHARED_IDX.fetch_add(1, Ordering::Relaxed) & 0x0FFF_FFFF;
    *p_handle = 0x4000_0000 | idx;
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetMemoryWin32HandlePropertiesKHR(
    _device: *mut c_void,
    _handle_type: u32,
    _handle: usize,
    p_memory_win32_handle_properties: *mut u8,
) -> i32 {
    if !p_memory_win32_handle_properties.is_null() {
        // memoryTypeBits: todos los tipos (el driver filtrara al importar por fd)
        core::ptr::write_unaligned(
            p_memory_win32_handle_properties.add(16) as *mut u32,
            0xFFFF_FFFF,
        );
    }
    0 // VK_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkImportMemoryWin32HandleKHR(
    device: *mut c_void,
    p_import_memory_win32_handle_info: *const u8,
) -> i32 {
    // Traducir a vkAllocateMemory no: esto es pNext de AllocateMemory normalmente.
    // Algunos paths llaman Import como funcion suelta; construir ImportMemoryFdInfo.
    if p_import_memory_win32_handle_info.is_null() {
        return -3;
    }
    // Esta entrada es el pNext embebido; DXVK suele pasar AllocateMemory con pNext.
    // Si nos llaman directo, no hay memoria que llenar: devolver success no-op peligroso.
    // Registrar para AllocateMemory: el convert ya mapea handle types; el handle (fd)
    // viaja en ImportMemoryWin32HandleInfo. Convertir struct in-place a Fd.
    let st = core::ptr::read_unaligned(p_import_memory_win32_handle_info as *const u32);
    if st == 1000073000 {
        // Convertir in-place a VkImportMemoryFdInfoKHR (1000074000)
        let handle = core::ptr::read_unaligned(
            p_import_memory_win32_handle_info.add(24) as *const u64,
        );
        core::ptr::write_unaligned(p_import_memory_win32_handle_info as *mut u32, 1000074000);
        core::ptr::write_unaligned(p_import_memory_win32_handle_info.add(16) as *mut u32, 0x1);
        core::ptr::write_unaligned(
            p_import_memory_win32_handle_info.add(20) as *mut i32,
            handle as i32,
        );
    }
    0
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetSemaphoreWin32HandleKHR(
    _device: *mut c_void,
    p_get_win32_handle_info: *const u8,
    p_handle: *mut usize,
) -> i32 {
    if !p_handle.is_null() {
        let handle_type = if !p_get_win32_handle_info.is_null() {
            core::ptr::read_unaligned(p_get_win32_handle_info.add(24) as *const u32)
        } else {
            0x4
        };
        let idx = NEXT_VK_SHARED_IDX.fetch_add(1, Ordering::Relaxed) & 0x0FFF_FFFF;
        if (handle_type & 0x4) != 0 {
            *p_handle = 0x4000_0000 | idx;
        } else {
            *p_handle = 0x0000_7000 | idx;
        }
    }
    0 // VK_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkImportSemaphoreWin32HandleKHR(
    _device: *mut c_void,
    _p_import_semaphore_win32_handle_info: *const c_void,
) -> i32 {
    0 // VK_SUCCESS
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vk_noop_stub() -> i32 {
    0 // VK_SUCCESS
}
}

unsafe fn lookup_vk_custom_interceptor(name: &[u8]) -> usize {
    match name {
        b"vkGetInstanceProcAddr" => fn_addr(cole_vkGetInstanceProcAddr as *const ()),
        b"vkGetDeviceProcAddr" => fn_addr(cole_vkGetDeviceProcAddr as *const ()),
        b"vkGetPhysicalDeviceMemoryProperties" => {
            fn_addr(cole_vkGetPhysicalDeviceMemoryProperties as *const ())
        }
        b"vkGetPhysicalDeviceMemoryProperties2"
        | b"vkGetPhysicalDeviceMemoryProperties2KHR" => {
            fn_addr(cole_vkGetPhysicalDeviceMemoryProperties2 as *const ())
        }
        b"vkGetPhysicalDeviceSurfaceCapabilitiesKHR" => {
            fn_addr(cole_vkGetPhysicalDeviceSurfaceCapabilitiesKHR as *const ())
        }
        b"vkEnumerateInstanceVersion" => fn_addr(cole_vkEnumerateInstanceVersion as *const ()),
        b"vkEnumerateInstanceLayerProperties" => {
            fn_addr(cole_vkEnumerateInstanceLayerProperties as *const ())
        }
        b"vkEnumerateInstanceExtensionProperties" => {
            fn_addr(cole_vkEnumerateInstanceExtensionProperties as *const ())
        }
        b"vkCreateInstance" => fn_addr(cole_vkCreateInstance as *const ()),
        b"vkEnumerateDeviceExtensionProperties" => {
            fn_addr(cole_vkEnumerateDeviceExtensionProperties as *const ())
        }
        b"vkCreateDevice" => fn_addr(cole_vkCreateDevice as *const ()),
        b"vkDestroyDevice" => fn_addr(cole_vkDestroyDevice as *const ()),
        b"vkGetPhysicalDeviceWin32PresentationSupportKHR" => {
            fn_addr(cole_vkGetPhysicalDeviceWin32PresentationSupportKHR as *const ())
        }
        b"vkCreateWin32SurfaceKHR" => fn_addr(cole_vkCreateWin32SurfaceKHR as *const ()),
        b"vkAcquireFullScreenExclusiveModeEXT" => {
            fn_addr(cole_vkAcquireFullScreenExclusiveModeEXT as *const ())
        }
        b"vkReleaseFullScreenExclusiveModeEXT" => {
            fn_addr(cole_vkReleaseFullScreenExclusiveModeEXT as *const ())
        }
        b"vkGetDeviceGroupSurfacePresentModes2EXT" => {
            fn_addr(cole_vkGetDeviceGroupSurfacePresentModes2EXT as *const ())
        }
        b"vkGetPhysicalDeviceSurfacePresentModes2EXT" => {
            fn_addr(cole_vkGetPhysicalDeviceSurfacePresentModes2EXT as *const ())
        }
        b"vkGetPhysicalDeviceSurfaceCapabilities2KHR"
        | b"vkGetPhysicalDeviceSurfaceCapabilities2EXT" => {
            fn_addr(cole_vkGetPhysicalDeviceSurfaceCapabilities2KHR as *const ())
        }
        b"vkCreateSwapchainKHR" => fn_addr(cole_vkCreateSwapchainKHR as *const ()),
        b"vkAcquireNextImageKHR" => fn_addr(cole_vkAcquireNextImageKHR as *const ()),
        b"vkQueuePresentKHR" => fn_addr(cole_vkQueuePresentKHR as *const ()),
        b"vkGetPhysicalDeviceImageFormatProperties2"
        | b"vkGetPhysicalDeviceImageFormatProperties2KHR" => {
            fn_addr(cole_vkGetPhysicalDeviceImageFormatProperties2 as *const ())
        }
        b"vkGetPhysicalDeviceExternalBufferProperties"
        | b"vkGetPhysicalDeviceExternalBufferPropertiesKHR" => {
            fn_addr(cole_vkGetPhysicalDeviceExternalBufferProperties as *const ())
        }
        b"vkGetPhysicalDeviceExternalSemaphoreProperties"
        | b"vkGetPhysicalDeviceExternalSemaphorePropertiesKHR" => {
            fn_addr(cole_vkGetPhysicalDeviceExternalSemaphoreProperties as *const ())
        }
        b"vkCreateImage" => fn_addr(cole_vkCreateImage as *const ()),
        b"vkDestroyImage" => fn_addr(cole_vkDestroyImage as *const ()),
        b"vkCreateBuffer" => fn_addr(cole_vkCreateBuffer as *const ()),
        b"vkDestroyBuffer" => fn_addr(cole_vkDestroyBuffer as *const ()),
        b"vkAllocateMemory" => fn_addr(cole_vkAllocateMemory as *const ()),
        b"vkFreeMemory" => fn_addr(cole_vkFreeMemory as *const ()),
        b"vkQueueSubmit" => fn_addr(cole_vkQueueSubmit as *const ()),
        b"vkQueueSubmit2" | b"vkQueueSubmit2KHR" => fn_addr(cole_vkQueueSubmit2 as *const ()),
        b"vkWaitForFences" => fn_addr(cole_vkWaitForFences as *const ()),
        b"vkWaitSemaphores" | b"vkWaitSemaphoresKHR" => fn_addr(cole_vkWaitSemaphores as *const ()),
        b"vkCreateSemaphore" => fn_addr(cole_vkCreateSemaphore as *const ()),
        b"vkCmdSetLineWidth" => fn_addr(cole_vkCmdSetLineWidth as *const ()),
        b"vkCmdSetDepthBias" => fn_addr(cole_vkCmdSetDepthBias as *const ()),
        b"vkCmdSetDepthBounds" => fn_addr(cole_vkCmdSetDepthBounds as *const ()),
        b"vkCmdSetExtraPrimitiveOverestimationSizeEXT" => {
            fn_addr(cole_vkCmdSetExtraPrimitiveOverestimationSizeEXT as *const ())
        }
        b"vkSetDeviceMemoryPriorityEXT" => fn_addr(cole_vkSetDeviceMemoryPriorityEXT as *const ()),
        b"vkGetMemoryWin32HandleKHR" => fn_addr(cole_vkGetMemoryWin32HandleKHR as *const ()),
        b"vkGetMemoryWin32HandlePropertiesKHR" => {
            fn_addr(cole_vkGetMemoryWin32HandlePropertiesKHR as *const ())
        }
        b"vkImportMemoryWin32HandleKHR" => {
            fn_addr(cole_vkImportMemoryWin32HandleKHR as *const ())
        }
        b"vkGetSemaphoreWin32HandleKHR" => fn_addr(cole_vkGetSemaphoreWin32HandleKHR as *const ()),
        b"vkImportSemaphoreWin32HandleKHR" => {
            fn_addr(cole_vkImportSemaphoreWin32HandleKHR as *const ())
        }
        b"vkSetDebugUtilsObjectNameEXT"
        | b"vkSetDebugUtilsObjectTagEXT"
        | b"vkCreateDebugUtilsMessengerEXT"
        | b"vkDestroyDebugUtilsMessengerEXT"
        | b"vkSubmitDebugUtilsMessageEXT"
        | b"vkQueueBeginDebugUtilsLabelEXT"
        | b"vkQueueEndDebugUtilsLabelEXT"
        | b"vkQueueInsertDebugUtilsLabelEXT"
        | b"vkCmdBeginDebugUtilsLabelEXT"
        | b"vkCmdEndDebugUtilsLabelEXT"
        | b"vkCmdInsertDebugUtilsLabelEXT"
        | b"vkAcquireKeyedMutex"
        | b"vkReleaseKeyedMutex" => fn_addr(cole_vk_noop_stub as *const ()),
        _ => 0,
    }
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetInstanceProcAddr(
    instance: *mut c_void,
    p_name: *const u8,
) -> *mut c_void {
    if p_name.is_null() {
        return ptr::null_mut();
    }
    let name = cstr_slice(p_name);
    if name.is_empty() || name.len() >= 127 {
        return ptr::null_mut();
    }
    let custom = lookup_vk_custom_interceptor(name);
    if custom != 0 {
        return custom as *mut c_void;
    }
    let mut cbuf = [0u8; 128];
    cbuf[..name.len()].copy_from_slice(name);
    cbuf[name.len()] = 0;
    let sysv = lookup_raw_vk_instance(instance, cbuf.as_ptr());
    if sysv != 0 {
        return wrap_sysv64_to_win64(sysv) as *mut c_void;
    }
    ptr::null_mut()
}
}

cole_sys::cole_winapi! {
pub unsafe fn cole_vkGetDeviceProcAddr(
    device: *mut c_void,
    p_name: *const u8,
) -> *mut c_void {
    if p_name.is_null() {
        return ptr::null_mut();
    }
    let name = cstr_slice(p_name);
    if name.is_empty() || name.len() >= 127 {
        return ptr::null_mut();
    }
    let custom = lookup_vk_custom_interceptor(name);
    if custom != 0 {
        return custom as *mut c_void;
    }
    let mut cbuf = [0u8; 128];
    cbuf[..name.len()].copy_from_slice(name);
    cbuf[name.len()] = 0;
    let sysv = lookup_raw_vk_device(device, cbuf.as_ptr());
    if sysv != 0 {
        return wrap_sysv64_to_win64(sysv) as *mut c_void;
    }
    ptr::null_mut()
}
}

