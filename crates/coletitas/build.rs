fn main() {
    // Ejecutable central `coletitas`: 100% libre de `glibc` / `libc.so.6` (NEEDED: ninguno)
    println!("cargo:rustc-link-arg=-nostartfiles");
    println!("cargo:rustc-link-arg=-nodefaultlibs");
    println!("cargo:rustc-link-arg=-Wl,-e,_start");
}
