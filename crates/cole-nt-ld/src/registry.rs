use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

const CONFIG_DIR: &str = "/windows/Windows/System32/config";
const HBIN_BASE: usize = 0x1000;

#[derive(Clone)]
pub struct RegValue {
    pub name: String,
    pub data_type: u32,
    pub data: Vec<u8>,
}

pub struct KeyInfo {
    pub name: String,
    pub last_write: u64,
    pub subkey_count: u32,
    pub max_subkey_name_bytes: u32,
    pub value_count: u32,
    pub max_value_name_bytes: u32,
    pub max_value_data_bytes: u32,
}

struct Hive {
    data: Vec<u8>,
    root_cell: u32,
}

impl Hive {
    fn load(filename_lower: &str) -> Option<Self> {
        let entries = fs::read_dir(Path::new(CONFIG_DIR)).ok()?;
        let mut found = None;
        for e in entries.flatten() {
            if let Some(n) = e.file_name().to_str() {
                if n.to_ascii_lowercase() == filename_lower {
                    found = Some(e.path());
                    break;
                }
            }
        }
        let path = found?;
        let data = fs::read(&path).ok()?;
        if data.len() < 0x2000 || &data[0..4] != b"regf" {
            return None;
        }
        let root_cell = u32::from_le_bytes(data[0x24..0x28].try_into().ok()?);
        println!(
            "[reg] Hive {} cargado ({} KB, root=0x{:x})",
            path.display(),
            data.len() / 1024,
            root_cell
        );
        Some(Self { data, root_cell })
    }

    fn cell_payload(&self, cell_off: u32) -> Option<&[u8]> {
        if cell_off == 0xFFFF_FFFF {
            return None;
        }
        let off = HBIN_BASE.checked_add(cell_off as usize)?;
        if off + 4 > self.data.len() {
            return None;
        }
        let raw_size = i32::from_le_bytes(self.data[off..off + 4].try_into().ok()?);
        let size = raw_size.unsigned_abs() as usize;
        if size < 4 || off + size > self.data.len() {
            return None;
        }
        Some(&self.data[off + 4..off + size])
    }

    fn read_u16(b: &[u8], o: usize) -> u16 {
        u16::from_le_bytes(b[o..o + 2].try_into().unwrap_or([0, 0]))
    }

    fn read_u32(b: &[u8], o: usize) -> u32 {
        u32::from_le_bytes(b[o..o + 4].try_into().unwrap_or([0, 0, 0, 0]))
    }

    fn read_u64(b: &[u8], o: usize) -> u64 {
        u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or([0; 8]))
    }

    fn decode_name(bytes: &[u8], compressed: bool) -> String {
        if compressed {
            bytes.iter().map(|&c| c as char).collect()
        } else {
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
    }

    fn nk_name(&self, cell_off: u32) -> Option<String> {
        let p = self.cell_payload(cell_off)?;
        if p.len() < 0x4C || &p[0..2] != b"nk" {
            return None;
        }
        let flags = Self::read_u16(p, 0x02);
        let name_len = Self::read_u16(p, 0x48) as usize;
        if 0x4C + name_len > p.len() {
            return None;
        }
        Some(Self::decode_name(&p[0x4C..0x4C + name_len], (flags & 0x0020) != 0))
    }

    fn collect_subkeys_from_list(&self, list_off: u32, out: &mut Vec<u32>) {
        let Some(p) = self.cell_payload(list_off) else {
            return;
        };
        if p.len() < 4 {
            return;
        }
        let sig = &p[0..2];
        let count = Self::read_u16(p, 2) as usize;
        match sig {
            b"lf" | b"lh" => {
                for i in 0..count {
                    let o = 4 + i * 8;
                    if o + 4 <= p.len() {
                        out.push(Self::read_u32(p, o));
                    }
                }
            }
            b"li" => {
                for i in 0..count {
                    let o = 4 + i * 4;
                    if o + 4 <= p.len() {
                        out.push(Self::read_u32(p, o));
                    }
                }
            }
            b"ri" => {
                for i in 0..count {
                    let o = 4 + i * 4;
                    if o + 4 <= p.len() {
                        let sub = Self::read_u32(p, o);
                        self.collect_subkeys_from_list(sub, out);
                    }
                }
            }
            _ => {}
        }
    }

    fn subkeys(&self, nk_cell: u32) -> Vec<u32> {
        let Some(p) = self.cell_payload(nk_cell) else {
            return Vec::new();
        };
        if p.len() < 0x4C || &p[0..2] != b"nk" {
            return Vec::new();
        }
        let count = Self::read_u32(p, 0x14);
        let list_off = Self::read_u32(p, 0x1C);
        if count == 0 || list_off == 0xFFFF_FFFF {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(count as usize);
        self.collect_subkeys_from_list(list_off, &mut out);
        out
    }

    fn find_path(&self, components: &[&str]) -> Option<u32> {
        let mut cur = self.root_cell;
        for &comp in components {
            if comp.is_empty() {
                continue;
            }
            let target = comp.to_ascii_lowercase();
            let mut next = None;
            for sub in self.subkeys(cur) {
                if let Some(name) = self.nk_name(sub) {
                    if name.to_ascii_lowercase() == target {
                        next = Some(sub);
                        break;
                    }
                }
            }
            cur = next?;
        }
        Some(cur)
    }

    fn read_vk(&self, vk_cell: u32) -> Option<RegValue> {
        let p = self.cell_payload(vk_cell)?;
        if p.len() < 0x14 || &p[0..2] != b"vk" {
            return None;
        }
        let name_len = Self::read_u16(p, 0x02) as usize;
        let raw_data_len = Self::read_u32(p, 0x04);
        let data_off = Self::read_u32(p, 0x08);
        let data_type = Self::read_u32(p, 0x0C);
        let flags = Self::read_u16(p, 0x10);

        let name = if name_len == 0 || 0x14 + name_len > p.len() {
            String::new()
        } else {
            Self::decode_name(&p[0x14..0x14 + name_len], (flags & 0x0001) != 0)
        };

        let inline = (raw_data_len & 0x8000_0000) != 0;
        let data_len = (raw_data_len & 0x7FFF_FFFF) as usize;

        let data = if data_len == 0 {
            Vec::new()
        } else if inline {
            let bytes = data_off.to_le_bytes();
            bytes[..data_len.min(4)].to_vec()
        } else if let Some(dp) = self.cell_payload(data_off) {
            if dp.len() >= 8 && &dp[0..2] == b"db" && data_len > 16344 {
                // Big Data cell
                let seg_count = Self::read_u16(dp, 2) as usize;
                let seg_list_off = Self::read_u32(dp, 4);
                let mut acc = Vec::with_capacity(data_len);
                if let Some(sl) = self.cell_payload(seg_list_off) {
                    for i in 0..seg_count {
                        if 4 * (i + 1) <= sl.len() {
                            let seg_cell = Self::read_u32(sl, i * 4);
                            if let Some(seg) = self.cell_payload(seg_cell) {
                                let rem = data_len.saturating_sub(acc.len());
                                acc.extend_from_slice(&seg[..seg.len().min(rem)]);
                            }
                        }
                    }
                }
                acc
            } else {
                dp[..dp.len().min(data_len)].to_vec()
            }
        } else {
            Vec::new()
        };

        Some(RegValue {
            name,
            data_type,
            data,
        })
    }

    fn values(&self, nk_cell: u32) -> Vec<RegValue> {
        let Some(p) = self.cell_payload(nk_cell) else {
            return Vec::new();
        };
        if p.len() < 0x4C || &p[0..2] != b"nk" {
            return Vec::new();
        }
        let count = Self::read_u32(p, 0x24) as usize;
        let list_off = Self::read_u32(p, 0x28);
        if count == 0 || list_off == 0xFFFF_FFFF {
            return Vec::new();
        }
        let Some(lp) = self.cell_payload(list_off) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let o = i * 4;
            if o + 4 <= lp.len() {
                let vk = Self::read_u32(lp, o);
                if let Some(v) = self.read_vk(vk) {
                    out.push(v);
                }
            }
        }
        out
    }

    fn key_info(&self, nk_cell: u32) -> Option<KeyInfo> {
        let p = self.cell_payload(nk_cell)?;
        if p.len() < 0x4C || &p[0..2] != b"nk" {
            return None;
        }
        let name = self.nk_name(nk_cell).unwrap_or_default();
        let last_write = Self::read_u64(p, 0x04);
        let subs = self.subkeys(nk_cell);
        let vals = self.values(nk_cell);

        let max_subkey_name_bytes = subs
            .iter()
            .filter_map(|&c| self.nk_name(c))
            .map(|s| (s.encode_utf16().count() * 2) as u32)
            .max()
            .unwrap_or(0);
        let max_value_name_bytes = vals
            .iter()
            .map(|v| (v.name.encode_utf16().count() * 2) as u32)
            .max()
            .unwrap_or(0);
        let max_value_data_bytes = vals.iter().map(|v| v.data.len() as u32).max().unwrap_or(0);

        Some(KeyInfo {
            name,
            last_write,
            subkey_count: subs.len() as u32,
            max_subkey_name_bytes,
            value_count: vals.len() as u32,
            max_value_name_bytes,
            max_value_data_bytes,
        })
    }
}

#[derive(Clone)]
struct OpenKey {
    hive_name: Option<String>,
    cell: Option<u32>,
    full_path: String,
}

struct Registry {
    hives: HashMap<String, Hive>,
    current_control_set: String,
    handles: HashMap<u64, OpenKey>,
    /// Overlay en memoria: key_path_lower -> (val_name_lower -> Some(RegValue) | None si borrado)
    overlay: HashMap<String, HashMap<String, Option<RegValue>>>,
    next_handle: u64,
}

impl Registry {
    fn new() -> Self {
        let mut hives = HashMap::new();
        for name in ["system", "software", "sam", "security"] {
            if let Some(h) = Hive::load(name) {
                hives.insert(name.to_owned(), h);
            }
        }

        // Detectar CurrentControlSet desde SYSTEM\Select\Current
        let mut ccs = "ControlSet001".to_owned();
        if let Some(sys) = hives.get("system") {
            if let Some(sel_cell) = sys.find_path(&["Select"]) {
                for v in sys.values(sel_cell) {
                    if v.name.eq_ignore_ascii_case("Current") && v.data.len() >= 4 {
                        let num = u32::from_le_bytes(v.data[0..4].try_into().unwrap());
                        ccs = format!("ControlSet{num:03}");
                        break;
                    }
                }
            }
        }
        println!("[reg] CurrentControlSet resuelto -> {ccs}");

        let mut overlay: HashMap<String, HashMap<String, Option<RegValue>>> = HashMap::new();
        let utf16_bytes = |s: &str| -> Vec<u8> {
            let mut out = Vec::with_capacity((s.len() + 1) * 2);
            for u in s.encode_utf16().chain(core::iter::once(0)) {
                out.extend_from_slice(&u.to_le_bytes());
            }
            out
        };
        let mut cpu0 = HashMap::new();
        cpu0.insert(
            "identifier".to_owned(),
            Some(RegValue {
                name: "Identifier".to_owned(),
                data_type: 1, // REG_SZ
                data: utf16_bytes("Intel64 Family 6 Model 58 Stepping 9"),
            }),
        );
        cpu0.insert(
            "vendoridentifier".to_owned(),
            Some(RegValue {
                name: "VendorIdentifier".to_owned(),
                data_type: 1,
                data: utf16_bytes("GenuineIntel"),
            }),
        );
        cpu0.insert(
            "processornamestring".to_owned(),
            Some(RegValue {
                name: "ProcessorNameString".to_owned(),
                data_type: 1,
                data: utf16_bytes("Coletitas x64 CPU"),
            }),
        );
        overlay.insert(
            r"\registry\machine\hardware\description\system\centralprocessor\0".to_owned(),
            cpu0,
        );

        Self {
            hives,
            current_control_set: ccs,
            handles: HashMap::new(),
            overlay,
            next_handle: 0x8000_0100,
        }
    }

    fn open_key(&mut self, root_handle: u64, raw_path: &str) -> Option<(u64, String)> {
        let normalized = if root_handle != 0 {
            let parent = self.handles.get(&root_handle)?;
            if raw_path.is_empty() {
                parent.full_path.clone()
            } else {
                format!("{}\\{}", parent.full_path, raw_path.trim_start_matches('\\'))
            }
        } else {
            raw_path.to_owned()
        };

        let trimmed = normalized.trim_start_matches('\\');
        let parts: Vec<&str> = trimmed.split('\\').filter(|s| !s.is_empty()).collect();

        // Esperamos Registry\Machine\<Hive>\...
        if parts.len() < 3
            || !parts[0].eq_ignore_ascii_case("registry")
            || !parts[1].eq_ignore_ascii_case("machine")
        {
            return None;
        }

        let full_canonical = format!("\\{}", parts.join("\\"));
        let full_lower = full_canonical.to_ascii_lowercase();
        let hive_key = parts[2].to_ascii_lowercase();
        if !self.hives.contains_key(&hive_key) {
            if self.overlay.contains_key(&full_lower) {
                let handle = self.next_handle;
                self.next_handle += 4;
                self.handles.insert(
                    handle,
                    OpenKey {
                        hive_name: None,
                        cell: None,
                        full_path: full_canonical.clone(),
                    },
                );
                return Some((handle, full_canonical));
            }
            return None;
        }
        let hive = self.hives.get(&hive_key)?;

        let mut sub_parts: Vec<&str> = Vec::new();
        for (idx, &comp) in parts[3..].iter().enumerate() {
            if idx == 0 && hive_key == "system" && comp.eq_ignore_ascii_case("currentcontrolset") {
                sub_parts.push(self.current_control_set.as_str());
            } else {
                sub_parts.push(comp);
            }
        }

        let cell = hive.find_path(&sub_parts)?;
        let handle = self.next_handle;
        self.next_handle += 4;
        self.handles.insert(
            handle,
            OpenKey {
                hive_name: Some(hive_key),
                cell: Some(cell),
                full_path: format!("\\{}", parts.join("\\")),
            },
        );
        Some((handle, format!("\\{}", parts.join("\\"))))
    }

    fn resolve_full_path(&self, root_handle: u64, raw_path: &str) -> Option<String> {
        let normalized = if root_handle != 0 {
            let parent = self.handles.get(&root_handle)?;
            if raw_path.is_empty() {
                parent.full_path.clone()
            } else {
                format!("{}\\{}", parent.full_path, raw_path.trim_start_matches('\\'))
            }
        } else {
            raw_path.to_owned()
        };
        let parts: Vec<&str> = normalized.split('\\').filter(|s| !s.is_empty()).collect();
        Some(format!("\\{}", parts.join("\\")))
    }

    fn create_key(&mut self, root_handle: u64, raw_path: &str) -> Option<(u64, String, u32)> {
        if let Some((h, resolved)) = self.open_key(root_handle, raw_path) {
            return Some((h, resolved, 2)); // REG_OPENED_EXISTING_KEY
        }
        let full_path = self.resolve_full_path(root_handle, raw_path)?;
        self.overlay.entry(full_path.to_ascii_lowercase()).or_default();
        let handle = self.next_handle;
        self.next_handle += 4;
        self.handles.insert(
            handle,
            OpenKey {
                hive_name: None,
                cell: None,
                full_path: full_path.clone(),
            },
        );
        Some((handle, full_path, 1)) // REG_CREATED_NEW_KEY
    }

    fn set_value(&mut self, handle: u64, name: String, data_type: u32, data: Vec<u8>) -> bool {
        let Some(open) = self.handles.get(&handle) else {
            return false;
        };
        let key_lower = open.full_path.to_ascii_lowercase();
        let val_lower = name.to_ascii_lowercase();
        self.overlay.entry(key_lower).or_default().insert(
            val_lower,
            Some(RegValue {
                name,
                data_type,
                data,
            }),
        );
        true
    }

    fn delete_value(&mut self, handle: u64, name: &str) -> bool {
        let Some(open) = self.handles.get(&handle) else {
            return false;
        };
        let key_lower = open.full_path.to_ascii_lowercase();
        let val_lower = name.to_ascii_lowercase();
        self.overlay.entry(key_lower).or_default().insert(val_lower, None);
        true
    }

    fn merged_values(&self, handle: u64) -> Vec<RegValue> {
        let Some(open) = self.handles.get(&handle) else {
            return Vec::new();
        };
        let mut out = if let (Some(hn), Some(cell)) = (&open.hive_name, open.cell) {
            self.hives.get(hn).map(|h| h.values(cell)).unwrap_or_default()
        } else {
            Vec::new()
        };
        if let Some(ov) = self.overlay.get(&open.full_path.to_ascii_lowercase()) {
            // Eliminar borrados o sobrescritos
            out.retain(|v| !ov.contains_key(&v.name.to_ascii_lowercase()));
            for val in ov.values().flatten() {
                out.push(val.clone());
            }
        }
        out
    }

}

static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn reg() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| Mutex::new(Registry::new()))
}

pub fn init() {
    let _ = reg();
}

pub fn open_key(root_handle: u64, path: &str) -> Option<(u64, String)> {
    reg().lock().ok()?.open_key(root_handle, path)
}

#[allow(dead_code)]
pub fn is_reg_handle(handle: u64) -> bool {
    reg()
        .lock()
        .ok()
        .map(|r| r.handles.contains_key(&handle))
        .unwrap_or(false)
}

pub fn close_key(handle: u64) -> bool {
    reg()
        .lock()
        .ok()
        .map(|mut r| r.handles.remove(&handle).is_some())
        .unwrap_or(false)
}

pub fn create_key(root_handle: u64, path: &str) -> Option<(u64, String, u32)> {
    reg().lock().ok()?.create_key(root_handle, path)
}

pub fn set_value(handle: u64, name: String, data_type: u32, data: Vec<u8>) -> bool {
    reg()
        .lock()
        .ok()
        .map(|mut r| r.set_value(handle, name, data_type, data))
        .unwrap_or(false)
}

pub fn delete_value(handle: u64, name: &str) -> bool {
    reg()
        .lock()
        .ok()
        .map(|mut r| r.delete_value(handle, name))
        .unwrap_or(false)
}

pub fn query_value(handle: u64, value_name: &str) -> Option<RegValue> {
    let r = reg().lock().ok()?;
    let target = value_name.to_ascii_lowercase();
    r.merged_values(handle)
        .into_iter()
        .find(|v| v.name.to_ascii_lowercase() == target)
}

pub fn enumerate_value(handle: u64, index: usize) -> Option<RegValue> {
    let r = reg().lock().ok()?;
    r.merged_values(handle).into_iter().nth(index)
}

pub fn enumerate_subkey(handle: u64, index: usize) -> Option<(String, u64)> {
    let r = reg().lock().ok()?;
    let open = r.handles.get(&handle)?;
    let hive = r.hives.get(open.hive_name.as_ref()?)?;
    let subs = hive.subkeys(open.cell?);
    let cell = *subs.get(index)?;
    let info = hive.key_info(cell)?;
    Some((info.name, info.last_write))
}

pub fn query_key_info(handle: u64) -> Option<KeyInfo> {
    let r = reg().lock().ok()?;
    let open = r.handles.get(&handle)?;
    let vals = r.merged_values(handle);
    let max_value_name_bytes = vals
        .iter()
        .map(|v| (v.name.encode_utf16().count() * 2) as u32)
        .max()
        .unwrap_or(0);
    let max_value_data_bytes = vals.iter().map(|v| v.data.len() as u32).max().unwrap_or(0);

    if let (Some(hn), Some(cell)) = (&open.hive_name, open.cell) {
        if let Some(mut info) = r.hives.get(hn).and_then(|h| h.key_info(cell)) {
            info.value_count = vals.len() as u32;
            info.max_value_name_bytes = max_value_name_bytes;
            info.max_value_data_bytes = max_value_data_bytes;
            return Some(info);
        }
    }

    Some(KeyInfo {
        name: open.full_path.rsplit('\\').next().unwrap_or_default().to_owned(),
        last_write: 0,
        subkey_count: 0,
        max_subkey_name_bytes: 0,
        value_count: vals.len() as u32,
        max_value_name_bytes,
        max_value_data_bytes,
    })
}
