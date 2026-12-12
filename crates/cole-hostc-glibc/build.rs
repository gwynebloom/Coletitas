fn main() {
    // Único puente autorizado hacia la libc del host (glibc): NEEDED: libc.so.6 / ld-musl
    println!("cargo:rustc-link-arg=-Wl,-Bsymbolic");
    println!("cargo:rustc-link-arg=-Wl,-soname,libcole-hostc-glibc.so");
    println!("cargo:rustc-link-arg=-lc");
    println!("cargo:rustc-link-arg=-ldl");
    println!("cargo:rustc-link-arg=-lpthread");
}
