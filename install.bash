#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST_DIR="$ROOT_DIR/dist"
INSTALL_SYSTEMD=0

for arg in "$@"; do
  case "$arg" in
    --systemd) INSTALL_SYSTEMD=1 ;;
    -h|--help)
      echo "Uso: ./install.bash [--systemd]"
      echo "  Instala Coletitas (x64 + x86) desde ./dist/ en /usr/local/bin, /usr/lib/coletitas y /usr/lib32/coletitas."
      echo "  Si existe ./dxvk/{x64,x32}, también instala las DLLs de DXVK."
      echo "  --systemd  Instala y activa coletitas.service y binfmt.d."
      exit 0
      ;;
    *)
      echo "[install] Opción desconocida: $arg" >&2
      exit 1
      ;;
  esac
done

if [[ ! -d "$DIST_DIR" || ! -f "$DIST_DIR/coletitas" ]]; then
  echo "[install] ERROR: No se encontró la compilación en '$DIST_DIR'." >&2
  echo "[install] Ejecutá './build.bash' primero (o usá un paquete de release)." >&2
  exit 1
fi

SUDO=""
if [[ "$EUID" -ne 0 ]]; then
  SUDO="sudo"
fi

echo "[install] Instalando binarios en /usr/local/bin..."
$SUDO mkdir -p \
  /usr/local/bin \
  /usr/lib/coletitas/backends \
  /usr/lib/coletitas/dxvk \
  /usr/lib32/coletitas/backends \
  /usr/lib32/coletitas/dxvk

for bin in cole-exec cole-nt-ld cole-win32k coletitas; do
  if [[ -f "$DIST_DIR/$bin" ]]; then
    $SUDO install -m 0755 "$DIST_DIR/$bin" "/usr/local/bin/$bin"
  fi
done

echo "[install] Instalando runtime 64-bit en /usr/lib/coletitas..."
for so in "$DIST_DIR"/*.so; do
  [[ -e "$so" ]] && $SUDO install -m 0755 "$so" "/usr/lib/coletitas/$(basename "$so")"
done
for so in "$DIST_DIR"/backends/*.so; do
  [[ -e "$so" ]] && $SUDO install -m 0755 "$so" "/usr/lib/coletitas/backends/$(basename "$so")"
done

echo "[install] Instalando runtime 32-bit en /usr/lib32/coletitas..."
for so in "$DIST_DIR"/x86/*.so; do
  [[ -e "$so" ]] && $SUDO install -m 0755 "$so" "/usr/lib32/coletitas/$(basename "$so")"
done
for so in "$DIST_DIR"/x86/backends/*.so; do
  [[ -e "$so" ]] && $SUDO install -m 0755 "$so" "/usr/lib32/coletitas/backends/$(basename "$so")"
done

# ---------------------------------------------------------------------------
# DXVK (opcional en compilación manual; incluido en los releases bajo ./dxvk/)
# ---------------------------------------------------------------------------
DXVK_ROOT=""
if [[ -d "$ROOT_DIR/dxvk" ]]; then
  DXVK_ROOT="$ROOT_DIR/dxvk"
elif [[ -d "$DIST_DIR/dxvk" ]]; then
  DXVK_ROOT="$DIST_DIR/dxvk"
fi

DXVK_FOUND=0
if [[ -n "$DXVK_ROOT" ]]; then
  if [[ -d "$DXVK_ROOT/x64" ]]; then
    for dll in "$DXVK_ROOT"/x64/*.dll; do
      if [[ -e "$dll" ]]; then
        $SUDO install -m 0644 "$dll" "/usr/lib/coletitas/dxvk/$(basename "$dll")"
        DXVK_FOUND=1
      fi
    done
  fi
  for dir32 in "$DXVK_ROOT/x32" "$DXVK_ROOT/x86"; do
    if [[ -d "$dir32" ]]; then
      for dll in "$dir32"/*.dll; do
        if [[ -e "$dll" ]]; then
          $SUDO install -m 0644 "$dll" "/usr/lib32/coletitas/dxvk/$(basename "$dll")"
          DXVK_FOUND=1
        fi
      done
    fi
  done
fi

if [[ "$DXVK_FOUND" == "1" ]]; then
  echo "[install] DLLs de DXVK instaladas en /usr/lib/coletitas/dxvk y /usr/lib32/coletitas/dxvk."
else
  echo "[install][WARNING] No se encontraron DLLs de DXVK en '$ROOT_DIR/dxvk/{x64,x32}'." >&2
  echo "[install][WARNING] Coletitas se instalará correctamente, pero los juegos Direct3D (D3D9/D3D10/D3D11)" >&2
  echo "[install][WARNING] necesitarán las DLLs oficiales de DXVK en './dxvk/{x64,x32}' o junto al .exe." >&2
fi

if [[ "$INSTALL_SYSTEMD" == "1" ]]; then
  echo "[install] Instalando servicio systemd y regla binfmt..."
  $SUDO mkdir -p /etc/systemd/system /etc/binfmt.d
  if [[ -f "$DIST_DIR/systemd/coletitas.service" ]]; then
    $SUDO install -m 0644 "$DIST_DIR/systemd/coletitas.service" /etc/systemd/system/coletitas.service
  fi
  if [[ -f "$DIST_DIR/systemd/coletitas-binfmt.conf" ]]; then
    $SUDO install -m 0644 "$DIST_DIR/systemd/coletitas-binfmt.conf" /etc/binfmt.d/coletitas.conf
  fi
  $SUDO systemctl daemon-reload || true
  $SUDO systemctl restart systemd-binfmt || true
  $SUDO systemctl enable --now coletitas.service || $SUDO systemctl restart coletitas.service || true
fi

echo "[install] Coletitas instalado correctamente."
