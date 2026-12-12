#!/usr/bin/env bash
set -euo pipefail

SUDO=""
if [[ "$EUID" -ne 0 ]]; then
  SUDO="sudo"
fi

echo "[uninstall] Eliminando binarios de /usr/local/bin..."
for bin in cole-exec cole-nt-ld cole-win32k coletitas; do
  $SUDO rm -f "/usr/local/bin/$bin"
done

echo "[uninstall] Eliminando runtimes y DXVK de /usr/lib/coletitas y /usr/lib32/coletitas..."
$SUDO rm -rf /usr/lib/coletitas /usr/lib32/coletitas

if [[ -f /etc/systemd/system/coletitas.service || -f /etc/binfmt.d/coletitas.conf ]]; then
  echo "[uninstall] Eliminando servicio systemd y regla binfmt..."
  $SUDO systemctl disable --now coletitas.service 2>/dev/null || true
  $SUDO rm -f /etc/systemd/system/coletitas.service /etc/binfmt.d/coletitas.conf
  $SUDO systemctl daemon-reload 2>/dev/null || true
  $SUDO systemctl restart systemd-binfmt 2>/dev/null || true
fi

echo "[uninstall] Coletitas desinstalado correctamente."
