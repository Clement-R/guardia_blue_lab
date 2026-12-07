#!/usr/bin/env bash
# Install the lab-mirror libvirt hook on the libvirt host (run once, as root):
#   sudo bash provision/host/install-mirror-hook.sh
# libvirt runs every executable in /etc/libvirt/hooks/qemu.d/ on VM lifecycle events (libvirt >= 6.5).
set -euo pipefail
cd "$(dirname "$0")"
command -v tc >/dev/null || { echo "tc (iproute2) is required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
install -d -m 755 /etc/libvirt/hooks/qemu.d
install -m 755 lab-mirror.py /etc/libvirt/hooks/qemu.d/lab-mirror
ln -sf /etc/libvirt/hooks/qemu.d/lab-mirror /usr/local/sbin/lab-mirror
# libvirt only discovers new hook scripts at daemon start
for svc in virtqemud libvirtd; do
  if systemctl is-active --quiet "$svc"; then systemctl restart "$svc"; echo "restarted $svc"; fi
done
lab-mirror apply || true
echo "Installed. Check with: sudo lab-mirror status ; log in /var/log/lab-mirror.log"
