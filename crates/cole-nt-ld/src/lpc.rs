use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use rustix::mm::{mmap, mmap_anonymous, MapFlags, ProtFlags};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

const STATUS_SUCCESS: i32 = 0x0000_0000;
const STATUS_INVALID_HANDLE: i32 = 0xC000_0008_u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
const STATUS_PORT_DISCONNECTED: i32 = 0xC000_0037_u32 as i32;
const STATUS_PORT_CONNECTION_REFUSED: i32 = 0xC000_0041_u32 as i32;

const PORT_MESSAGE_HEADER_SIZE: usize = 40; // x64 PORT_MESSAGE
const LPC_REQUEST: u16 = 1;
const LPC_REPLY: u16 = 2;
const LPC_CONNECTION_REQUEST: u16 = 10;

// Wire protocol framing over AF_UNIX stream:
// [kind: u8][pid: u32 LE][tid: u32 LE][msg_id: u32 LE][payload_len: u32 LE][payload...]
const WIRE_CONN_REQ: u8 = 1;
const WIRE_CONN_REPLY: u8 = 2;
const WIRE_REQUEST: u8 = 3;
const WIRE_REPLY: u8 = 4;

static NEXT_MSG_ID: AtomicU32 = AtomicU32::new(1);

fn sanitize_name(nt_name: &str) -> String {
    nt_name
        .trim_start_matches('\\')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

pub fn port_socket_path(nt_name: &str) -> PathBuf {
    PathBuf::from(format!("/tmp/coletitas-port-{}.sock", sanitize_name(nt_name)))
}

pub fn named_section_path(nt_name: &str) -> PathBuf {
    PathBuf::from(format!("/tmp/coletitas-obj-{}.bin", sanitize_name(nt_name)))
}

fn write_frame(
    stream: &mut UnixStream,
    kind: u8,
    pid: u32,
    tid: u32,
    msg_id: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut hdr = [0u8; 17];
    hdr[0] = kind;
    hdr[1..5].copy_from_slice(&pid.to_le_bytes());
    hdr[5..9].copy_from_slice(&tid.to_le_bytes());
    hdr[9..13].copy_from_slice(&msg_id.to_le_bytes());
    hdr[13..17].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    stream.write_all(&hdr)?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    Ok(())
}

fn read_frame(stream: &mut UnixStream) -> std::io::Result<(u8, u32, u32, u32, Vec<u8>)> {
    let mut hdr = [0u8; 17];
    stream.read_exact(&mut hdr)?;
    let kind = hdr[0];
    let pid = u32::from_le_bytes(hdr[1..5].try_into().unwrap());
    let tid = u32::from_le_bytes(hdr[5..9].try_into().unwrap());
    let msg_id = u32::from_le_bytes(hdr[9..13].try_into().unwrap());
    let len = u32::from_le_bytes(hdr[13..17].try_into().unwrap()) as usize;
    if len > 2 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "LPC frame too large",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut payload)?;
    }
    Ok((kind, pid, tid, msg_id, payload))
}

struct IncomingMsg {
    is_conn_req: bool,
    port_context: u64,
    client_pid: u32,
    client_tid: u32,
    msg_id: u32,
    payload: Vec<u8>,
}

struct PendingConn {
    stream: UnixStream,
    listen_port: Arc<ServerPort>,
    server_view_base: u64,
}

struct ServerPort {
    name: String,
    queue: Mutex<VecDeque<IncomingMsg>>,
    cv: Condvar,
    iocp: Mutex<Option<(u64, u64)>>, // (CompletionPort, CompletionKey)
}

impl ServerPort {
    fn push(&self, msg: IncomingMsg) {
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(msg);
            self.cv.notify_one();
        }
        if let Ok(g) = self.iocp.lock() {
            if let Some((iocp_h, comp_key)) = *g {
                crate::syscall::post_iocp_completion(iocp_h, comp_key, 0);
            }
        }
    }

    fn pop_blocking(&self) -> Option<IncomingMsg> {
        let mut q = self.queue.lock().ok()?;
        loop {
            if let Some(m) = q.pop_front() {
                return Some(m);
            }
            q = self.cv.wait(q).ok()?;
        }
    }
}

struct ClientPort {
    name: String,
    stream: Mutex<UnixStream>,
}

enum PortHandle {
    ServerListen(Arc<ServerPort>),
    ServerComm {
        listen_port: Arc<ServerPort>,
        #[allow(dead_code)]
        port_context: u64,
    },
    Client(Arc<ClientPort>),
}

fn ports() -> &'static Mutex<HashMap<u64, PortHandle>> {
    static PORTS: OnceLock<Mutex<HashMap<u64, PortHandle>>> = OnceLock::new();
    PORTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pending_conns() -> &'static Mutex<HashMap<u32, PendingConn>> {
    static PC: OnceLock<Mutex<HashMap<u32, PendingConn>>> = OnceLock::new();
    PC.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pending_replies() -> &'static Mutex<HashMap<u32, Arc<Mutex<UnixStream>>>> {
    static PR: OnceLock<Mutex<HashMap<u32, Arc<Mutex<UnixStream>>>>> = OnceLock::new();
    PR.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn create_port(handle: u64, nt_name: &str) -> i32 {
    if nt_name.is_empty() {
        // Puerto anónimo (interno)
        let sp = Arc::new(ServerPort {
            name: "<unnamed>".to_string(),
            queue: Mutex::new(VecDeque::new()),
            cv: Condvar::new(),
            iocp: Mutex::new(None),
        });
        if let Ok(mut map) = ports().lock() {
            map.insert(handle, PortHandle::ServerListen(sp));
        }
        return STATUS_SUCCESS;
    }

    let sock_path = port_socket_path(nt_name);
    let _ = fs::remove_file(&sock_path);
    let listener = match UnixListener::bind(&sock_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[lpc] Error bind {}: {e}", sock_path.display());
            return STATUS_PORT_DISCONNECTED;
        }
    };

    let sp = Arc::new(ServerPort {
        name: nt_name.to_string(),
        queue: Mutex::new(VecDeque::new()),
        cv: Condvar::new(),
        iocp: Mutex::new(None),
    });
    if let Ok(mut map) = ports().lock() {
        map.insert(handle, PortHandle::ServerListen(Arc::clone(&sp)));
    }

    let sp_bg = Arc::clone(&sp);
    let name_bg = nt_name.to_string();
    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else { continue };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            match read_frame(&mut stream) {
                Ok((WIRE_CONN_REQ, cpid, ctid, _, conn_payload)) => {
                    let _ = stream.set_read_timeout(None);
                    let mid = NEXT_MSG_ID.fetch_add(1, Ordering::Relaxed);
                    println!(
                        "[lpc] {name_bg}: conexión entrante de pid={cpid} tid={ctid} (msg_id={mid}, len={})",
                        conn_payload.len()
                    );
                    if let Ok(mut pc) = pending_conns().lock() {
                        pc.insert(
                            mid,
                            PendingConn {
                                stream,
                                listen_port: Arc::clone(&sp_bg),
                                server_view_base: 0,
                            },
                        );
                    }
                    sp_bg.push(IncomingMsg {
                        is_conn_req: true,
                        port_context: 0,
                        client_pid: cpid,
                        client_tid: ctid,
                        msg_id: mid,
                        payload: conn_payload,
                    });
                }
                Ok(_) | Err(_) => {}
            }
        }
    });

    println!(
        "[lpc] Puerto real escuchando: \"{nt_name}\" -> {} (handle=0x{handle:x})",
        sock_path.display()
    );
    STATUS_SUCCESS
}

/// Conecta como cliente a un puerto LPC/ALPC real sobre AF_UNIX.
/// `conn_payload_in` son los bytes de ConnectionInformation (sin header PORT_MESSAGE).
/// Devuelve Ok((accepted, reply_conn_payload)) o Err(NTSTATUS).
pub fn connect_port(
    handle: u64,
    nt_name: &str,
    conn_payload_in: &[u8],
) -> Result<(bool, Vec<u8>, u64), i32> {
    let sock_path = port_socket_path(nt_name);
    let mut stream_opt = None;
    for attempt in 0..10 {
        match UnixStream::connect(&sock_path) {
            Ok(s) => {
                stream_opt = Some(s);
                break;
            }
            Err(_) => {
                if attempt < 9 && (nt_name.to_ascii_lowercase().contains("apiport")) {
                    std::thread::sleep(Duration::from_millis(25));
                } else {
                    break;
                }
            }
        }
    }
    let Some(mut stream) = stream_opt else {
        println!(
            "[lpc] connect(\"{nt_name}\"): no existe socket {} -> OBJECT_NAME_NOT_FOUND",
            sock_path.display()
        );
        return Err(STATUS_OBJECT_NAME_NOT_FOUND);
    };

    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let pid = std::process::id();
    let tid = pid;
    if write_frame(&mut stream, WIRE_CONN_REQ, pid, tid, 0, conn_payload_in).is_err() {
        return Err(STATUS_PORT_DISCONNECTED);
    }

    match read_frame(&mut stream) {
        Ok((WIRE_CONN_REPLY, sv_lo, sv_hi, accepted, reply_payload)) => {
            let server_view_base = ((sv_hi as u64) << 32) | (sv_lo as u64);
            if accepted == 0 {
                println!("[lpc] connect(\"{nt_name}\"): rechazado por servidor");
                return Err(STATUS_PORT_CONNECTION_REFUSED);
            }
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let cp = Arc::new(ClientPort {
                name: nt_name.to_string(),
                stream: Mutex::new(stream),
            });
            if let Ok(mut map) = ports().lock() {
                map.insert(handle, PortHandle::Client(cp));
            }
            println!(
                "[lpc] connect(\"{nt_name}\") -> handle=0x{handle:x} ACEPTADO (reply_len={})",
                reply_payload.len()
            );
            Ok((true, reply_payload, server_view_base))
        }
        Ok(_) => {
            println!("[lpc] connect(\"{nt_name}\"): frame inesperado esperando accept");
            Err(STATUS_PORT_DISCONNECTED)
        }
        Err(e) => {
            println!("[lpc] connect(\"{nt_name}\"): timeout/error esperando accept: {e}");
            Err(STATUS_PORT_DISCONNECTED)
        }
    }
}

pub fn accept_connect_port(
    comm_handle: u64,
    port_context: u64,
    conn_req_msg: *const u8,
    accept: bool,
) -> i32 {
    if conn_req_msg.is_null() {
        return STATUS_INVALID_HANDLE;
    }
    let (msg_id, data_len) = unsafe {
        let dlen = ptr::read_unaligned(conn_req_msg as *const u16) as usize;
        let mid = ptr::read_unaligned(conn_req_msg.add(0x18) as *const u32);
        (mid, dlen.min(0x2000))
    };
    let reply_payload = if data_len > 0 {
        unsafe { core::slice::from_raw_parts(conn_req_msg.add(PORT_MESSAGE_HEADER_SIZE), data_len).to_vec() }
    } else {
        Vec::new()
    };

    let Some(mut pc) = pending_conns().lock().ok().and_then(|mut m| m.remove(&msg_id)) else {
        println!("[lpc] accept(msg_id={msg_id}) -> no encontrado (SUCCESS fallback)");
        return STATUS_SUCCESS;
    };

    let acc_u32 = if accept { 1 } else { 0 };
    let sv_lo = (pc.server_view_base & 0xFFFF_FFFF) as u32;
    let sv_hi = (pc.server_view_base >> 32) as u32;
    if write_frame(&mut pc.stream, WIRE_CONN_REPLY, sv_lo, sv_hi, acc_u32, &reply_payload).is_err() {
        return STATUS_PORT_DISCONNECTED;
    }

    if !accept {
        println!("[lpc] {} rechazó msg_id={msg_id}", pc.listen_port.name);
        return STATUS_SUCCESS;
    }

    let listen_port = Arc::clone(&pc.listen_port);
    if let Ok(mut map) = ports().lock() {
        map.insert(
            comm_handle,
            PortHandle::ServerComm {
                listen_port: Arc::clone(&listen_port),
                port_context,
            },
        );
    }

    // Lanzar lector dedicado para solicitudes futuras de este cliente
    let stream_arc = Arc::new(Mutex::new(pc.stream));
    let reader_stream = match stream_arc.lock().ok().and_then(|s| s.try_clone().ok()) {
        Some(s) => s,
        None => return STATUS_PORT_DISCONNECTED,
    };
    let lp_bg = Arc::clone(&listen_port);
    let write_arc = Arc::clone(&stream_arc);
    std::thread::spawn(move || {
        let mut rs = reader_stream;
        let _ = rs.set_read_timeout(None);
        loop {
            match read_frame(&mut rs) {
                Ok((WIRE_REQUEST, cpid, ctid, _, mut pm_bytes)) => {
                    let mid = NEXT_MSG_ID.fetch_add(1, Ordering::Relaxed);
                    // Actualizar MessageId (+0x18) y ClientId (+0x08/+0x10) en el PORT_MESSAGE recibido
                    if pm_bytes.len() >= PORT_MESSAGE_HEADER_SIZE {
                        pm_bytes[0x08..0x10].copy_from_slice(&(cpid as u64).to_le_bytes());
                        pm_bytes[0x10..0x18].copy_from_slice(&(ctid as u64).to_le_bytes());
                        pm_bytes[0x18..0x1C].copy_from_slice(&mid.to_le_bytes());
                    }
                    if let Ok(mut pr) = pending_replies().lock() {
                        pr.insert(mid, Arc::clone(&write_arc));
                    }
                    lp_bg.push(IncomingMsg {
                        is_conn_req: false,
                        port_context,
                        client_pid: cpid,
                        client_tid: ctid,
                        msg_id: mid,
                        payload: pm_bytes,
                    });
                }
                Ok(_) | Err(_) => break,
            }
        }
    });

    println!(
        "[lpc] {} aceptó msg_id={msg_id} -> comm_h=0x{comm_handle:x} ctx=0x{port_context:x} (reply_len={})",
        listen_port.name,
        reply_payload.len()
    );
    STATUS_SUCCESS
}

pub fn complete_connect_port(comm_handle: u64) -> i32 {
    println!("[lpc] NtCompleteConnectPort(h=0x{comm_handle:x}) -> SUCCESS");
    STATUS_SUCCESS
}

fn read_port_message(ptr_msg: *const u8) -> Vec<u8> {
    if ptr_msg.is_null() {
        return Vec::new();
    }
    unsafe {
        let dlen = ptr::read_unaligned(ptr_msg as *const u16) as usize;
        let tlen = ptr::read_unaligned(ptr_msg.add(2) as *const u16) as usize;
        let total = tlen.max(PORT_MESSAGE_HEADER_SIZE + dlen).min(0x4000);
        core::slice::from_raw_parts(ptr_msg, total).to_vec()
    }
}

pub fn send_reply_message(reply_msg: *const u8) -> i32 {
    if reply_msg.is_null() {
        return STATUS_SUCCESS;
    }
    let pm = read_port_message(reply_msg);
    if pm.len() < PORT_MESSAGE_HEADER_SIZE {
        return STATUS_SUCCESS;
    }
    let msg_id = u32::from_le_bytes(pm[0x18..0x1C].try_into().unwrap());
    let api = if pm.len() >= 0x2C { u32::from_le_bytes(pm[0x28..0x2C].try_into().unwrap()) } else { 0 };
    let st = if pm.len() >= 0x30 { u32::from_le_bytes(pm[0x2C..0x30].try_into().unwrap()) } else { 0 };
    println!("[lpc] REP msg_id={msg_id} len={} api=0x{api:x} st=0x{st:08x}", pm.len());
    if let Some(stream_arc) = pending_replies().lock().ok().and_then(|mut m| m.remove(&msg_id)) {
        if let Ok(mut s) = stream_arc.lock() {
            let _ = write_frame(&mut s, WIRE_REPLY, 0, 0, msg_id, &pm);
        }
    }
    STATUS_SUCCESS
}

fn write_incoming_to_buf(msg: &IncomingMsg, out_msg: *mut u8, max_buf_len: usize) {
    if out_msg.is_null() {
        return;
    }
    unsafe {
        if msg.is_conn_req {
            let dlen = msg.payload.len().min(max_buf_len.saturating_sub(PORT_MESSAGE_HEADER_SIZE));
            let tlen = PORT_MESSAGE_HEADER_SIZE + dlen;
            ptr::write_bytes(out_msg, 0, PORT_MESSAGE_HEADER_SIZE);
            ptr::write_unaligned(out_msg as *mut u16, dlen as u16);
            ptr::write_unaligned(out_msg.add(2) as *mut u16, tlen as u16);
            ptr::write_unaligned(out_msg.add(4) as *mut u16, LPC_CONNECTION_REQUEST);
            ptr::write_unaligned(out_msg.add(0x08) as *mut u64, msg.client_pid as u64);
            ptr::write_unaligned(out_msg.add(0x10) as *mut u64, msg.client_tid as u64);
            ptr::write_unaligned(out_msg.add(0x18) as *mut u32, msg.msg_id);
            if dlen > 0 {
                ptr::copy_nonoverlapping(
                    msg.payload.as_ptr(),
                    out_msg.add(PORT_MESSAGE_HEADER_SIZE),
                    dlen,
                );
            }
        } else {
            let n = msg.payload.len().min(max_buf_len);
            if n > 0 {
                ptr::copy_nonoverlapping(msg.payload.as_ptr(), out_msg, n);
            }
        }
    }
}

pub fn reply_wait_receive(
    port_h: u64,
    port_ctx_out: *mut u64,
    reply_msg: *const u8,
    recv_msg: *mut u8,
) -> i32 {
    if !reply_msg.is_null() {
        let _ = send_reply_message(reply_msg);
    }
    let listen_port = {
        let Ok(map) = ports().lock() else {
            return STATUS_INVALID_HANDLE;
        };
        match map.get(&port_h) {
            Some(PortHandle::ServerListen(sp)) => Arc::clone(sp),
            Some(PortHandle::ServerComm { listen_port, .. }) => Arc::clone(listen_port),
            _ => return STATUS_INVALID_HANDLE,
        }
    };
    println!("[lpc] LPC_WAIT \"{}\" (h=0x{port_h:x})", listen_port.name);
    let Some(msg) = listen_port.pop_blocking() else {
        return STATUS_PORT_DISCONNECTED;
    };
    println!("[lpc] LPC_GOT \"{}\" msg_id={} conn={} len={}", listen_port.name, msg.msg_id, msg.is_conn_req, msg.payload.len());
    if !port_ctx_out.is_null() {
        unsafe { ptr::write_unaligned(port_ctx_out, msg.port_context) };
    }
    write_incoming_to_buf(&msg, recv_msg, 0x2000);
    STATUS_SUCCESS
}

pub fn request_wait_reply(
    port_h: u64,
    req_msg: *const u8,
    rep_msg: *mut u8,
) -> i32 {
    let client = {
        let Ok(map) = ports().lock() else {
            return STATUS_INVALID_HANDLE;
        };
        match map.get(&port_h) {
            Some(PortHandle::Client(cp)) => Arc::clone(cp),
            _ => return STATUS_INVALID_HANDLE,
        }
    };
    let mut pm = read_port_message(req_msg);
    if pm.len() < PORT_MESSAGE_HEADER_SIZE {
        return STATUS_PORT_DISCONNECTED;
    }
    // Asegurar Type = LPC_REQUEST (1) si viene en 0
    if u16::from_le_bytes(pm[4..6].try_into().unwrap()) == 0 {
        pm[4..6].copy_from_slice(&LPC_REQUEST.to_le_bytes());
    }
    let pid = std::process::id();
    let tid = pid;

    let Ok(mut stream) = client.stream.lock() else {
        return STATUS_PORT_DISCONNECTED;
    };
    let api = if pm.len() >= 0x2C { u32::from_le_bytes(pm[0x28..0x2C].try_into().unwrap()) } else { 0 };
    let w0 = if pm.len() >= 0x34 { u32::from_le_bytes(pm[0x30..0x34].try_into().unwrap()) } else { 0 };
    let w1 = if pm.len() >= 0x38 { u32::from_le_bytes(pm[0x34..0x38].try_into().unwrap()) } else { 0 };
    let w2 = if pm.len() >= 0x4C { u32::from_le_bytes(pm[0x48..0x4C].try_into().unwrap()) } else { 0 };
    println!("[lpc] REQ \"{}\" len={} api=0x{api:x} w0=0x{w0:x} w1=0x{w1:x} off48=0x{w2:x}", client.name, pm.len());
    if write_frame(&mut stream, WIRE_REQUEST, pid, tid, 0, &pm).is_err() {
        return STATUS_PORT_DISCONNECTED;
    }
    match read_frame(&mut stream) {
        Ok((WIRE_REPLY, _, _, _, mut rep_bytes)) => {
            if rep_bytes.len() >= PORT_MESSAGE_HEADER_SIZE {
                rep_bytes[4..6].copy_from_slice(&LPC_REPLY.to_le_bytes());
            }
            if !rep_msg.is_null() && !rep_bytes.is_empty() {
                let n = rep_bytes.len().min(0x4000);
                unsafe { ptr::copy_nonoverlapping(rep_bytes.as_ptr(), rep_msg, n) };
            }
            STATUS_SUCCESS
        }
        Ok(_) => STATUS_PORT_DISCONNECTED,
        Err(e) => {
            println!("[lpc] request_wait_reply(\"{}\") timeout/error: {e}", client.name);
            STATUS_PORT_DISCONNECTED
        }
    }
}

pub fn alpc_send_wait_receive(
    port_h: u64,
    send_msg: *const u8,
    recv_msg: *mut u8,
    buf_len_ptr: *mut usize,
    recv_attrs: *mut u8,
) -> i32 {
    let kind = {
        let Ok(map) = ports().lock() else {
            return STATUS_INVALID_HANDLE;
        };
        match map.get(&port_h) {
            Some(PortHandle::ServerListen(sp)) => Ok(Arc::clone(sp)),
            Some(PortHandle::ServerComm { listen_port, .. }) => Ok(Arc::clone(listen_port)),
            Some(PortHandle::Client(cp)) => Err(Arc::clone(cp)),
            None => return STATUS_INVALID_HANDLE,
        }
    };

    match kind {
        Ok(listen_port) => {
            // Servidor ALPC
            if !send_msg.is_null() {
                let _ = send_reply_message(send_msg);
            }
            if recv_msg.is_null() {
                return STATUS_SUCCESS;
            }
            let max_len = if !buf_len_ptr.is_null() {
                unsafe { ptr::read_unaligned(buf_len_ptr) }.clamp(PORT_MESSAGE_HEADER_SIZE, 0x4000)
            } else {
                0x2000
            };
            println!("[lpc] ALPC_WAIT \"{}\" (h=0x{port_h:x})", listen_port.name);
            let Some(msg) = listen_port.pop_blocking() else {
                return STATUS_PORT_DISCONNECTED;
            };
            println!("[lpc] ALPC_GOT \"{}\" msg_id={} conn={} len={}", listen_port.name, msg.msg_id, msg.is_conn_req, msg.payload.len());
            write_incoming_to_buf(&msg, recv_msg, max_len);
            if !buf_len_ptr.is_null() {
                let tlen = unsafe { ptr::read_unaligned(recv_msg.add(2) as *const u16) as usize };
                unsafe { ptr::write_unaligned(buf_len_ptr, tlen) };
            }
            if !recv_attrs.is_null() {
                unsafe {
                    let alloc_attrs = ptr::read_unaligned(recv_attrs as *const u32);
                    let mut valid_attrs = 0u32;
                    let mut off = 8usize;
                    if (alloc_attrs & 0x8000_0000) != 0 {
                        off += 0x18; // ALPC_SECURITY_ATTR
                    }
                    if (alloc_attrs & 0x4000_0000) != 0 {
                        // ALPC_DATA_VIEW_ATTR (+0x00 Flags, +0x08 SectionHandle, +0x10 ViewBase, +0x18 ViewSize)
                        if msg.is_conn_req {
                            let vpath = PathBuf::from(format!("/tmp/coletitas-lpcview-{}.bin", msg.client_pid));
                            let mapped: Option<(*mut core::ffi::c_void, usize)> = if vpath.exists() {
                                fs::OpenOptions::new().read(true).write(true).open(&vpath).ok().and_then(|file| {
                                    let vsz = file.metadata().map(|m| m.len() as usize).unwrap_or(0x1_0000).max(0x1_0000);
                                    mmap(ptr::null_mut(), vsz, ProtFlags::READ | ProtFlags::WRITE, MapFlags::SHARED, &file, 0)
                                        .ok()
                                        .map(|p| (p, vsz))
                                })
                            } else {
                                mmap_anonymous(ptr::null_mut(), 0x1_0000, ProtFlags::READ | ProtFlags::WRITE, MapFlags::PRIVATE)
                                    .ok()
                                    .map(|p| (p, 0x1_0000))
                            };
                            if let Some((vptr, vsz)) = mapped {
                                ptr::write_unaligned(recv_attrs.add(off) as *mut u32, 0);
                                ptr::write_unaligned(recv_attrs.add(off + 8) as *mut u64, 0x7000_0000u64 | (msg.msg_id as u64));
                                ptr::write_unaligned(recv_attrs.add(off + 16) as *mut u64, vptr as u64);
                                ptr::write_unaligned(recv_attrs.add(off + 24) as *mut usize, vsz);
                                valid_attrs |= 0x4000_0000;
                                if let Ok(mut pc_map) = pending_conns().lock() {
                                    if let Some(pc) = pc_map.get_mut(&msg.msg_id) {
                                        pc.server_view_base = vptr as u64;
                                    }
                                }
                                println!("[lpc] ALPC_DATA_VIEW_ATTR mapeado para pid={} @ 0x{:x} (size=0x{vsz:x}, shared={})", msg.client_pid, vptr as usize, vpath.exists());
                            }
                        }
                        off += 0x20;
                    }
                    if (alloc_attrs & 0x2000_0000) != 0 {
                        // ALPC_CONTEXT_ATTR: +0x00 PortContext, +0x08 MessageContext, +0x10 Sequence, +0x14 MessageId, +0x18 CallbackId
                        ptr::write_unaligned(recv_attrs.add(off) as *mut u64, msg.port_context);
                        ptr::write_unaligned(recv_attrs.add(off + 8) as *mut u64, 0);
                        ptr::write_unaligned(recv_attrs.add(off + 16) as *mut u32, 0);
                        ptr::write_unaligned(recv_attrs.add(off + 20) as *mut u32, msg.msg_id);
                        ptr::write_unaligned(recv_attrs.add(off + 24) as *mut u32, 0);
                        valid_attrs |= 0x2000_0000;
                    }
                    ptr::write_unaligned(recv_attrs.add(4) as *mut u32, valid_attrs);
                }
            }
            STATUS_SUCCESS
        }
        Err(_client) => {
            // Cliente ALPC
            if !send_msg.is_null() && !recv_msg.is_null() {
                let st = request_wait_reply(port_h, send_msg, recv_msg);
                if st == STATUS_SUCCESS && !buf_len_ptr.is_null() {
                    let tlen = unsafe { ptr::read_unaligned(recv_msg.add(2) as *const u16) as usize };
                    unsafe { ptr::write_unaligned(buf_len_ptr, tlen) };
                }
                st
            } else if !send_msg.is_null() {
                // Send-only
                let _ = request_wait_reply(port_h, send_msg, ptr::null_mut());
                STATUS_SUCCESS
            } else {
                STATUS_SUCCESS
            }
        }
    }
}

pub fn associate_completion(port_h: u64, iocp_h: u64, comp_key: u64) {
    let sp = {
        let Ok(map) = ports().lock() else { return; };
        match map.get(&port_h) {
            Some(PortHandle::ServerListen(sp)) => Arc::clone(sp),
            Some(PortHandle::ServerComm { listen_port, .. }) => Arc::clone(listen_port),
            _ => return,
        }
    };
    if let Ok(mut g) = sp.iocp.lock() {
        *g = Some((iocp_h, comp_key));
    }
    // Si ya había mensajes en cola antes de asociar, despachar notificación
    let has_pending = sp.queue.lock().ok().map(|q| !q.is_empty()).unwrap_or(false);
    if has_pending {
        crate::syscall::post_iocp_completion(iocp_h, comp_key, 0);
    }
    println!(
        "[lpc] Asociado puerto \"{}\" (h=0x{port_h:x}) -> IOCP=0x{iocp_h:x} key=0x{comp_key:x}",
        sp.name
    );
}

/// Arranca el puente del Security Reference Monitor (ntoskrnl!SeRmInitPhase1) para lsass.exe:
/// 1) Escucha en \SeRmCommandPort y responde STATUS_SUCCESS a los comandos SRM de lsass.exe.
/// 2) Se conecta de vuelta a \SeLsaCommandPort para completar el handshake NtListenPort/NtAcceptConnectPort.
pub fn start_srm_kernel_bridge() {
    static STARTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let rm_sock = port_socket_path(r"\SeRmCommandPort");
    let _ = fs::remove_file(&rm_sock);
    let listener = match UnixListener::bind(&rm_sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[srm] Error creando \\SeRmCommandPort: {e}");
            return;
        }
    };
    println!("[srm] Kernel SRM escuchando en \\SeRmCommandPort -> {}", rm_sock.display());

    // Hilo servidor de \SeRmCommandPort
    std::thread::spawn(move || {
        for stream_res in listener.incoming() {
            let Ok(mut stream) = stream_res else { break };
            std::thread::spawn(move || {
                while let Ok((kind, _a, _b, msg_id, mut payload)) = read_frame(&mut stream) {
                    match kind {
                        WIRE_CONN_REQ => {
                            let _ = write_frame(&mut stream, WIRE_CONN_REPLY, 0, 0, 1, &[]);
                            println!("[srm] \\SeRmCommandPort aceptó conexión de lsass.exe");
                            // Conectar de vuelta a \SeLsaCommandPort como ntoskrnl!SeRmInitPhase1
                            std::thread::spawn(|| {
                                std::thread::sleep(Duration::from_millis(15));
                                let lsa_sock = port_socket_path(r"\SeLsaCommandPort");
                                for _ in 0..20 {
                                    if let Ok(mut ls) = UnixStream::connect(&lsa_sock) {
                                        if write_frame(&mut ls, WIRE_CONN_REQ, 4, 4, 0, &[]).is_ok() {
                                            let _ = read_frame(&mut ls);
                                            println!("[srm] Conectado a \\SeLsaCommandPort (handshake SRM completo)");
                                            loop {
                                                std::thread::sleep(Duration::from_secs(60));
                                            }
                                        }
                                    }
                                    std::thread::sleep(Duration::from_millis(20));
                                }
                            });
                        }
                        WIRE_REQUEST => {
                            // Responder con STATUS_SUCCESS (0) en ReturnedStatus (+0x04 del cuerpo RM_COMMAND_MESSAGE si existe)
                            if payload.len() >= 8 {
                                payload[4..8].copy_from_slice(&0u32.to_le_bytes());
                            }
                            let _ = write_frame(&mut stream, WIRE_REPLY, 0, 0, msg_id, &payload);
                        }
                        _ => {}
                    }
                }
            });
        }
    });
}
