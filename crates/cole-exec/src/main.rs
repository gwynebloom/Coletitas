use std::fs;
use std::path::Path;

const COLETITAS_ROOT: &str = "/coletitas";
const RUNTIME_DIR: &str = "/run/coletitas";

fn main() {
    let pid = std::process::id();
    println!("[cole-exec] Iniciando Coletitas NT Executive (PID {pid})");

    if let Err(err) = fs::create_dir_all(RUNTIME_DIR) {
        eprintln!("[cole-exec] No se pudo crear {RUNTIME_DIR}: {err}");
    }

    let root = Path::new(COLETITAS_ROOT);
    if root.exists() {
        println!("[cole-exec] Raíz Coletitas detectada en {COLETITAS_ROOT}");
    } else {
        println!("[cole-exec] Aviso: {COLETITAS_ROOT} todavía no existe.");
    }

    println!("[cole-exec] Listo. Esperando implementación del Executive.");
}
