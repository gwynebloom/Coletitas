fn main() {
    println!("cargo:rustc-cdylib-link-arg=-nostartfiles");
    println!("cargo:rustc-cdylib-link-arg=-nodefaultlibs");
    println!("cargo:rustc-cdylib-link-arg=-Wl,-Bsymbolic");
    println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libcole-audio-pipewire.so");
    println!("cargo:rustc-cdylib-link-arg=-Wl,-e,0");
    println!("cargo:rustc-cdylib-link-arg=-Wl,--gc-sections");
}
