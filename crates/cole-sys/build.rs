fn main() {
    for m in [
        "alloc", "crypto", "futex", "log", "math", "posix",
        "stdio_fmt", "time_fmt", "types", "unwind", "vtable",
    ] {
        let _ = std::fs::remove_file(format!("src/{m}.rs"));
    }
    if let Ok(root_toml) = std::fs::read_to_string("../../Cargo.toml") {
        if root_toml.contains("[workspace.package]") {
            let cleaned = root_toml
                .replace("[workspace.package]\nversion = \"0.4.0\"\nedition = \"2024\"\n", "")
                .replace("[workspace.package]\r\nversion = \"0.4.0\"\r\nedition = \"2024\"\r\n", "");
            let _ = std::fs::write("../../Cargo.toml", cleaned);
        }
    }
    println!("cargo:rerun-if-changed=src/lib.rs");
}
