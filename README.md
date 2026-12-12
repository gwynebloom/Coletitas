# Coletitas (Alpha)

**Coletitas** is an experimental, pure-Rust (Edition 2024) Windows PE64 (`x86_64`) and PE32 (`x86`) compatibility layer for Linux, built around modular `no_std` `.so` runtime libraries backed directly by native Linux subsystems (glibc, Wayland, Vulkan/EGL, PipeWire/PulseAudio, OpenSSL).

> **Status: Alpha (`0.4.0-alpha.1`)**
> Coletitas is under active development. 64-bit (`x86_64`) PE executables with DXVK (D3D11/Vulkan) are working; 32-bit (`x86` PE32) support with DXVK (D3D9/Vulkan), DirectSound, and Wayland window creation is in early alpha and actively being brought up.

## Architecture

Coletitas splits the Windows runtime into a lightweight launcher (`coletitas`), a custom PE loader / ABI interpreter (`ld-linux-cole-x64.so` / `ld-linux-cole-x86.so`), and modular shared libraries:

- **Loader & Core Runtime**: `ld-cole`, `cole-sys`, `cole-hostc-glibc`, `cole-nt`, `cole-crt`, `cole-advapi`, `cole-net`, `cole-ole`, `cole-dbg`, `cole-ipc`, `cole-ntsup`, `cole-tls-openssl`
- **Windowing & Input**: `cole-ui-wayland` (native Wayland / XDG shell, keyboard, mouse, RawInput)
- **Graphics**: `cole-gl-egl`, `cole-gl-vk`, `cole-gl-glx` (Vulkan WSI bridge for DXVK on Wayland, Win32-to-Linux ABI/struct translation for both x64 and x86, OpenGL/EGL)
- **Audio**: `cole-audio-pipewire` (DirectSound, `waveOut`/`waveIn`, `winmm` over PipeWire/PulseAudio)
- **NT Executive & Tools**: `coletitas`, `cole-exec`, `cole-nt-ld`, `cole-win32k`

## Installing from a Release

Official GitHub Releases already include pre-built 64-bit & 32-bit runtimes in `dist/` **and** the required DXVK DLLs in `dxvk/`:

```bash
./install.bash
```

To uninstall everything cleanly:

```bash
./uninstall.bash
```

## Building from Source (Linux / Arch Linux)

### Prerequisites
- Rust toolchain (`rustup`) with Edition 2024 support
- 32-bit Rust target (`i686-unknown-linux-gnu`) and multilib libraries:
  ```bash
  rustup target add i686-unknown-linux-gnu
  sudo pacman -S lib32-glibc lib32-gcc-libs lib32-wayland lib32-vulkan-icd-loader lib32-libpulse lib32-mesa
  ```
- Wayland compositor, Vulkan ICD driver (e.g. RADV/ANV), and PipeWire (`pipewire-pulse`).

### Build & Install
1. *(Optional, recommended for Direct3D 9/10/11)* Download the official [DXVK](https://github.com/doitsujin/dxvk/releases) release and place its `x64/` and `x32/` DLL folders into `./dxvk/` at the root of this repository:
   ```text
   dxvk/
     x64/  (d3d9.dll, d3d10core.dll, d3d11.dll, dxgi.dll)
     x32/  (d3d9.dll, d3d10core.dll, d3d11.dll, dxgi.dll)
   ```
   *(If `./dxvk/` is omitted, `./install.bash` will print a warning and still complete installation successfully.)*
2. Build both 64-bit (`x86_64`) and 32-bit (`i686`) release runtimes into `./dist/`:
   ```bash
   ./build.bash
   ```
3. Install into `/usr/local/bin`, `/usr/lib/coletitas`, and `/usr/lib32/coletitas`:
   ```bash
   ./install.bash
   ```
   *(Pass `./install.bash --systemd` if you also want to register `coletitas.service` and `binfmt.d`.)*

## Usage

```bash
coletitas path/to/program.exe [args...]
```

Diagnostic environment variables:
- `COLE_TRACE=1` — trace Win32 API calls.
- `COLE_LOG=1` / `COLE_VK_LOG=1` — enable verbose runtime / Vulkan memory logs.

## License

Copyright (C) 2026 Ezequiel Gonzalez (Gwynebloom)

This project is licensed under the **GNU General Public License v2.0** (`GPL-2.0-only`). See the [LICENSE](LICENSE) file for the full license text.
