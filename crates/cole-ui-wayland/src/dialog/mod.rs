//! texto seteado se dibuja como encabezado en negrita y los demás debajo, en orden.
//! NO parsea todavía la plantilla DIALOG del recurso del PE (posiciones/controles originales): el primer
//!
//!   * atiende clic en OK / cerrar, y Enter / Escape.
//!     si no se negocia xdg-decoration), texto con ajuste de línea y un botón "OK",
//!   * dibuja barra de título propia (decoración del lado del cliente; en Wayland el compositor no la pone
//!   * guarda el texto que la app pone con `SetDlgItemTextW` (por id de control),
//! log y la ventana era un buffer gris vacío. Aquí hay un sistema MÍNIMO pero real:
//! Hasta ahora `DialogBoxParamW` ignoraba por completo el contenido: `SetDlgItemTextW` solo escribía en el
//!
//! Diálogos de error/aviso dibujados por software (buffer `wl_shm`) para `DialogBoxParamW`.

use super::*;
use crate::font::FONT8X16;

pub const DLG_W: i32 = 480;
const TITLE_H: i32 = 28;
const PAD: i32 = 16;
const LINE_H: i32 = 18;
const ITEM_GAP: i32 = 10;
const BTN_W: i32 = 84;
const BTN_H: i32 = 28;
const MAX_ITEMS: usize = 8;
const ITEM_BYTES: usize = 768;

#[derive(Copy, Clone)]
struct DlgItem {
    used: bool,
    id: i32,
    len: usize,
    text: [u8; ITEM_BYTES],
}

const EMPTY_ITEM: DlgItem = DlgItem { used: false, id: 0, len: 0, text: [0; ITEM_BYTES] };
static ITEMS: SyncCell<[DlgItem; MAX_ITEMS]> = SyncCell::new([EMPTY_ITEM; MAX_ITEMS]);

/// Índice (en `WINDOWS`) del diálogo modal activo; 0 = ninguno.
pub static DIALOG_IDX: AtomicUsize = AtomicUsize::new(0);

pub enum Hit {
    Nothing,
    Ok,
    Close,
}

pub unsafe fn reset() {
    *ITEMS.get() = [EMPTY_ITEM; MAX_ITEMS];
}

/// Guarda el texto de un control del diálogo (UTF-16 → bytes; fuera de ASCII se muestra como '?').
pub unsafe fn set_item_text(id: i32, text: *const u16) {
    let items = &mut *ITEMS.get();
    let mut slot = MAX_ITEMS;
    for i in 0..MAX_ITEMS {
        if items[i].used && items[i].id == id {
            slot = i;
            break;
        }
    }
    if slot == MAX_ITEMS {
        for i in 0..MAX_ITEMS {
            if !items[i].used {
                slot = i;
                break;
            }
        }
    }
    if slot == MAX_ITEMS {
        return;
    }
    let it = &mut items[slot];
    it.used = true;
    it.id = id;
    it.len = 0;
    if text.is_null() {
        return;
    }
    let mut k = 0usize;
    while it.len + 1 < ITEM_BYTES {
        let w = *text.add(k);
        if w == 0 {
            break;
        }
        k += 1;
        if w == b'\r' as u16 {
            continue;
        }
        it.text[it.len] = if w == b'\n' as u16 || (w >= 32 && w < 127) { w as u8 } else { b'?' };
        it.len += 1;
    }
    // sin saltos de línea al final
    while it.len > 0 && it.text[it.len - 1] == b'\n' {
        it.len -= 1;
    }
}

/// Fin de la línea que empieza en `pos` y comienzo de la siguiente (ajuste por palabras a `cols` columnas).
fn line_break(t: &[u8], pos: usize, cols: usize) -> (usize, usize) {
    let mut i = pos;
    let mut last_space: Option<usize> = None;
    while i < t.len() {
        let c = t[i];
        if c == b'\n' {
            return (i, i + 1);
        }
        if i - pos >= cols {
            if c == b' ' {
                return (i, i + 1);
            }
            if let Some(s) = last_space {
                return (s, s + 1);
            }
            return (i, i);
        }
        if c == b' ' {
            last_space = Some(i);
        }
        i += 1;
    }
    (t.len(), t.len() + 1)
}

fn cols_for(w: i32) -> usize {
    (((w - 2 * PAD) / 8).max(8)) as usize
}

fn count_lines(t: &[u8], cols: usize) -> i32 {
    let mut n = 0;
    let mut pos = 0usize;
    while pos <= t.len() {
        let (_, next) = line_break(t, pos, cols);
        n += 1;
        pos = next;
    }
    n
}

/// Alto total que necesita el diálogo para el ancho `w`.
pub unsafe fn measure(w: i32) -> i32 {
    let items = &*ITEMS.get();
    let cols = cols_for(w);
    let mut h = TITLE_H + PAD;
    for it in items.iter() {
        if it.used && it.len > 0 {
            h += count_lines(&it.text[..it.len], cols) * LINE_H + ITEM_GAP;
        }
    }
    h + PAD + BTN_H + PAD
}

/// Ajusta la ventana a lo que necesita el contenido (se llama tras WM_INITDIALOG).
pub unsafe fn fit_window(win_idx: usize) {
    let w = &mut (*WINDOWS.get())[win_idx];
    w.w = DLG_W;
    w.h = measure(DLG_W).max(TITLE_H + PAD + BTN_H + 2 * PAD + 40);
}

fn btn_rect(w: i32, h: i32) -> (i32, i32, i32, i32) {
    (w - PAD - BTN_W, h - PAD - BTN_H, BTN_W, BTN_H)
}

fn close_rect(w: i32) -> (i32, i32, i32, i32) {
    (w - 26, 3, 22, TITLE_H - 6)
}

fn inside(r: (i32, i32, i32, i32), x: i32, y: i32) -> bool {
    x >= r.0 && x < r.0 + r.2 && y >= r.1 && y < r.1 + r.3
}

pub unsafe fn hit(win_idx: usize, x: i32, y: i32) -> Hit {
    let w = &(*WINDOWS.get())[win_idx];
    if inside(btn_rect(w.w, w.h), x, y) {
        Hit::Ok
    } else if inside(close_rect(w.w), x, y) {
        Hit::Close
    } else {
        Hit::Nothing
    }
}

// ---------------------------------------------------------------------------
// Primitivas de dibujo (XRGB8888)
// ---------------------------------------------------------------------------

unsafe fn fill_rect(px: *mut u32, bw: i32, bh: i32, x: i32, y: i32, w: i32, h: i32, color: u32) {
    let x0 = x.max(0);
    let y0 = y.max(0);
    let x1 = (x + w).min(bw);
    let y1 = (y + h).min(bh);
    let mut yy = y0;
    while yy < y1 {
        let mut xx = x0;
        while xx < x1 {
            *px.add((yy * bw + xx) as usize) = color;
            xx += 1;
        }
        yy += 1;
    }
}

unsafe fn draw_char(px: *mut u32, bw: i32, bh: i32, x: i32, y: i32, ch: u8, color: u32) {
    let c = if ch >= 32 && ch < 127 { ch } else { b'?' };
    let glyph = &FONT8X16[(c - 32) as usize];
    for (row, bits) in glyph.iter().enumerate() {
        let yy = y + row as i32;
        if yy < 0 || yy >= bh {
            continue;
        }
        for col in 0..8 {
            if bits & (0x80 >> col) != 0 {
                let xx = x + col;
                if xx >= 0 && xx < bw {
                    *px.add((yy * bw + xx) as usize) = color;
                }
            }
        }
    }
}

unsafe fn draw_text(px: *mut u32, bw: i32, bh: i32, x: i32, y: i32, s: &[u8], color: u32, bold: bool) {
    let mut cx = x;
    for &ch in s {
        draw_char(px, bw, bh, cx, y, ch, color);
        if bold {
            draw_char(px, bw, bh, cx + 1, y, ch, color);
        }
        cx += 8;
    }
}

unsafe fn bevel_button(px: *mut u32, bw: i32, bh: i32, r: (i32, i32, i32, i32), label: &[u8]) {
    fill_rect(px, bw, bh, r.0, r.1, r.2, r.3, 0xFFE1E1E1);
    fill_rect(px, bw, bh, r.0, r.1, r.2, 1, 0xFFFFFFFF);
    fill_rect(px, bw, bh, r.0, r.1, 1, r.3, 0xFFFFFFFF);
    fill_rect(px, bw, bh, r.0, r.1 + r.3 - 1, r.2, 1, 0xFF696969);
    fill_rect(px, bw, bh, r.0 + r.2 - 1, r.1, 1, r.3, 0xFF696969);
    let tx = r.0 + (r.2 - label.len() as i32 * 8) / 2;
    let ty = r.1 + (r.3 - 16) / 2;
    draw_text(px, bw, bh, tx, ty, label, 0xFF000000, false);
}

/// Dibuja el diálogo completo en el buffer `px` de `bw` x `bh`.
pub unsafe fn paint(px: *mut u32, bw: i32, bh: i32, win_idx: usize) {
    // fondo del cuerpo + borde exterior
    fill_rect(px, bw, bh, 0, 0, bw, bh, 0xFFF0F0F0);
    fill_rect(px, bw, bh, 0, 0, bw, 1, 0xFF555555);
    fill_rect(px, bw, bh, 0, bh - 1, bw, 1, 0xFF555555);
    fill_rect(px, bw, bh, 0, 0, 1, bh, 0xFF555555);
    fill_rect(px, bw, bh, bw - 1, 0, 1, bh, 0xFF555555);

    // barra de título (decoración del lado del cliente)
    fill_rect(px, bw, bh, 1, 1, bw - 2, TITLE_H - 1, 0xFF2D3A55);
    let win = &(*WINDOWS.get())[win_idx];
    let mut title = [0u8; 64];
    let mut tl = 0usize;
    while tl + 1 < title.len() && tl < win.title.len() && win.title[tl] != 0 {
        let c = win.title[tl];
        title[tl] = if c >= 32 && c < 127 { c as u8 } else { b'?' };
        tl += 1;
    }
    if tl == 0 {
        let d = b"Coletitas";
        title[..d.len()].copy_from_slice(d);
        tl = d.len();
    }
    draw_text(px, bw, bh, 10, (TITLE_H - 16) / 2, &title[..tl], 0xFFFFFFFF, false);
    let cr = close_rect(bw);
    fill_rect(px, bw, bh, cr.0, cr.1, cr.2, cr.3, 0xFFC0392B);
    draw_text(px, bw, bh, cr.0 + (cr.2 - 8) / 2, cr.1 + (cr.3 - 16) / 2, b"X", 0xFFFFFFFF, true);

    // textos
    let items = &*ITEMS.get();
    let cols = cols_for(bw);
    let mut y = TITLE_H + PAD;
    let mut first = true;
    for it in items.iter() {
        if !it.used || it.len == 0 {
            continue;
        }
        let t = &it.text[..it.len];
        let mut pos = 0usize;
        while pos <= t.len() {
            let (end, next) = line_break(t, pos, cols);
            draw_text(px, bw, bh, PAD, y, &t[pos..end], 0xFF000000, first);
            y += LINE_H;
            pos = next;
        }
        y += ITEM_GAP;
        first = false;
    }

    bevel_button(px, bw, bh, btn_rect(bw, bh), b"OK");
}

/// Redibuja el diálogo `win_idx` en su superficie.
pub unsafe fn redraw(win_idx: usize) {
    present_shm(win_idx, &|px, w, h| paint(px, w, h, win_idx));
}

type DlgProc = cole_sys::cole_winapi_ty!(unsafe fn(hwnd: *mut c_void, msg: u32, wp: usize, lp: isize) -> isize);
const WM_COMMAND: u32 = 0x0111;

/// Equivale a que el usuario pulse un botón: manda WM_COMMAND al dlgproc y, si la app no cerró el
/// diálogo por su cuenta, lo cierra con ese id.
unsafe fn command(hwnd: *mut c_void, proc: usize, id: i32) {
    let f: DlgProc = core::mem::transmute(proc);
    f(hwnd, WM_COMMAND, id as usize, 0);
    if DIALOG_ACTIVE.load(Ordering::Acquire) != 0 {
        EndDialog(hwnd, id as isize);
    }
}

/// Procesa un mensaje del bucle modal. Devuelve `true` si ya fue consumido.
pub unsafe fn handle_msg(hwnd: *mut c_void, win_idx: usize, msg: &Msg, proc: usize) -> bool {
    match msg.message {
        WM_PAINT | WM_SIZE => {
            redraw(win_idx);
            true
        }
        WM_LBUTTONUP => {
            match hit(win_idx, msg.pt_x, msg.pt_y) {
                Hit::Ok => command(hwnd, proc, IDOK),
                Hit::Close => command(hwnd, proc, IDCANCEL),
                Hit::Nothing => {}
            }
            true
        }
        WM_KEYDOWN => {
            if msg.wparam == 0x0D {
                command(hwnd, proc, IDOK);
            } else if msg.wparam == VK_ESCAPE as usize {
                command(hwnd, proc, IDCANCEL);
            }
            true
        }
        WM_CLOSE => {
            command(hwnd, proc, IDCANCEL);
            true
        }
        _ => false,
    }
}

