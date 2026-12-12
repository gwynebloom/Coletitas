#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_X64="x86_64-unknown-linux-gnu"
TARGET_X86="i686-unknown-linux-gnu"
TARGET_DIR_X64="$ROOT_DIR/target/release"
TARGET_DIR_X86="$ROOT_DIR/target/$TARGET_X86/release"
OUT_DIR="$ROOT_DIR/dist"

LD_PKG="$(grep -m1 '^name = ' "$ROOT_DIR/crates/ld-cole/Cargo.toml" 2>/dev/null | sed 's/.*"\(.*\)".*/\1/' || echo ld-cole)"

X86_CRATES=(
  cole-sys
  cole-hostc-glibc
  "$LD_PKG"
  cole-nt
  cole-crt
  cole-advapi
  cole-net
  cole-ole
  cole-dbg
  cole-ipc
  cole-ntsup
  cole-tls-openssl
  cole-ui-wayland
  cole-gl-egl
  cole-gl-vk
  cole-audio-pipewire
)

declare -A CORE_LIBS=(
  ["libcole_hostc_glibc.so"]="libcole-hostc-glibc.so"
  ["libcole_nt.so"]="libcole-nt.so"
  ["libcole_crt.so"]="libcole-crt.so"
  ["libcole_advapi.so"]="libcole-advapi.so"
  ["libcole_net.so"]="libcole-net.so"
  ["libcole_ole.so"]="libcole-ole.so"
  ["libcole_dbg.so"]="libcole-dbg.so"
  ["libcole_ipc.so"]="libcole-ipc.so"
  ["libcole_ntsup.so"]="libcole-ntsup.so"
  ["libcole_tls_openssl.so"]="libcole-tls-openssl.so"
)

declare -A BACKEND_LIBS=(
  ["libcole_ui_wayland.so"]="libcole-ui-wayland.so"
  ["libcole_gl_egl.so"]="libcole-gl-egl.so"
  ["libcole_gl_vk.so"]="libcole-gl-vk.so"
  ["libcole_audio_pipewire.so"]="libcole-audio-pipewire.so"
  ["libcole_noaudio.so"]="libcole-noaudio.so"
)

# ---------------------------------------------------------------------------
# 1. Compilación 64 bits (x86_64-unknown-linux-gnu)
# ---------------------------------------------------------------------------
echo "[build] Compilando Coletitas 64-bit ($TARGET_X64, --release)..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml"

mkdir -p "$OUT_DIR/backends" "$OUT_DIR/x86/backends" "$OUT_DIR/systemd"

echo "[build] Empaquetando binarios y runtime x64 en $OUT_DIR..."
for bin in cole-exec cole-nt-ld cole-win32k coletitas; do
  if [[ -f "$TARGET_DIR_X64/$bin" ]]; then
    cp -f "$TARGET_DIR_X64/$bin" "$OUT_DIR/$bin"
    chmod 0755 "$OUT_DIR/$bin"
  fi
done

if [[ -f "$TARGET_DIR_X64/ld-linux-cole" ]]; then
  cp -f "$TARGET_DIR_X64/ld-linux-cole" "$OUT_DIR/ld-linux-cole-x64.so"
  chmod 0755 "$OUT_DIR/ld-linux-cole-x64.so"
elif [[ -f "$TARGET_DIR_X64/libld_cole.so" ]]; then
  cp -f "$TARGET_DIR_X64/libld_cole.so" "$OUT_DIR/ld-linux-cole-x64.so"
  chmod 0755 "$OUT_DIR/ld-linux-cole-x64.so"
fi

for src in "${!CORE_LIBS[@]}"; do
  if [[ -f "$TARGET_DIR_X64/$src" ]]; then
    cp -f "$TARGET_DIR_X64/$src" "$OUT_DIR/${CORE_LIBS[$src]}"
  fi
done

for src in "${!BACKEND_LIBS[@]}"; do
  if [[ -f "$TARGET_DIR_X64/$src" ]]; then
    cp -f "$TARGET_DIR_X64/$src" "$OUT_DIR/backends/${BACKEND_LIBS[$src]}"
  fi
done

# ---------------------------------------------------------------------------
# 2. Compilación 32 bits (i686-unknown-linux-gnu)
# ---------------------------------------------------------------------------
if ! rustup target list --installed | grep -qx "$TARGET_X86"; then
  echo "[build] Instalando target Rust $TARGET_X86..."
  rustup target add "$TARGET_X86"
fi

X86_ARGS=()
for c in "${X86_CRATES[@]}"; do
  X86_ARGS+=(-p "$c")
done

echo "[build] Compilando runtime Coletitas 32-bit ($TARGET_X86, --release)..."
RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-m32" \
  cargo build --release --target "$TARGET_X86" --manifest-path "$ROOT_DIR/Cargo.toml" "${X86_ARGS[@]}"

echo "[build] Empaquetando runtime x86 en $OUT_DIR/x86..."
if [[ -f "$TARGET_DIR_X86/ld-linux-cole" ]]; then
  cp -f "$TARGET_DIR_X86/ld-linux-cole" "$OUT_DIR/x86/ld-linux-cole-x86.so"
  chmod 0755 "$OUT_DIR/x86/ld-linux-cole-x86.so"
elif [[ -f "$TARGET_DIR_X86/libld_cole.so" ]]; then
  cp -f "$TARGET_DIR_X86/libld_cole.so" "$OUT_DIR/x86/ld-linux-cole-x86.so"
  chmod 0755 "$OUT_DIR/x86/ld-linux-cole-x86.so"
fi

for src in "${!CORE_LIBS[@]}"; do
  if [[ -f "$TARGET_DIR_X86/$src" ]]; then
    cp -f "$TARGET_DIR_X86/$src" "$OUT_DIR/x86/${CORE_LIBS[$src]}"
  fi
done

for src in "${!BACKEND_LIBS[@]}"; do
  if [[ -f "$TARGET_DIR_X86/$src" ]]; then
    cp -f "$TARGET_DIR_X86/$src" "$OUT_DIR/x86/backends/${BACKEND_LIBS[$src]}"
  fi
done

# ---------------------------------------------------------------------------
# 3. Archivos auxiliares (systemd)
# ---------------------------------------------------------------------------
if [[ -f "$ROOT_DIR/systemd/coletitas.service" ]]; then
  cp -f "$ROOT_DIR/systemd/coletitas.service" "$OUT_DIR/systemd/coletitas.service"
fi
if [[ -f "$ROOT_DIR/systemd/coletitas-binfmt.conf" ]]; then
  cp -f "$ROOT_DIR/systemd/coletitas-binfmt.conf" "$OUT_DIR/systemd/coletitas-binfmt.conf"
fi

echo "[build] Compilación completa en $OUT_DIR (x64 + x86)."
echo "[build] Ejecutá './install.bash' para instalar Coletitas en el sistema."
