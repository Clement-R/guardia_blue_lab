#!/usr/bin/env bash
# One-time: install an SSH key for passwordless admin SSH to the lab Windows guests.
# Run on the Proxmox host:  bash scripts/setup-ssh-keys.sh
# You'll be asked for each guest's Administrator password once (default: vagrant).
# Windows OpenSSH checks C:\ProgramData\ssh\administrators_authorized_keys for admin accounts,
# so one key there covers Administrator AND lab\Administrator on that host.
set -euo pipefail
KEY="$HOME/.ssh/lab_ed25519"
HOSTS=(10.77.77.20 10.77.77.30)        # dc01, ws01

[ -f "$KEY" ] || ssh-keygen -t ed25519 -f "$KEY" -N '' -C guardia-lab
B64="$(base64 -w0 < "$KEY.pub")"       # the public key, base64 (no special chars on the wire)

# PowerShell installer; single-quoted so $vars stay literal for PowerShell, then inject the key b64.
tmpl='$k=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("B64PLACEHOLDER")).Trim();'
tmpl+='$f=Join-Path $env:ProgramData "ssh\administrators_authorized_keys";'
tmpl+='if(-not(Test-Path $f)){New-Item -ItemType File -Path $f -Force|Out-Null};'
tmpl+='if(-not(Select-String -Path $f -SimpleMatch $k -Quiet)){Add-Content -Path $f -Value $k};'
tmpl+='icacls $f /inheritance:r /grant "Administrators:F" /grant "SYSTEM:F"|Out-Null;'
tmpl+='Write-Host ("installed on "+$env:COMPUTERNAME)'
install_ps="${tmpl/B64PLACEHOLDER/$B64}"
ENC="$(printf '%s' "$install_ps" | iconv -f utf-8 -t utf-16le | base64 -w0)"   # -EncodedCommand wants UTF-16LE b64

for H in "${HOSTS[@]}"; do
  echo ">>> $H  (type the Administrator password if prompted)"
  ssh "Administrator@$H" powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand "$ENC"
done

# ssh client config so the key is used automatically for these hosts
CFG="$HOME/.ssh/config"; mkdir -p "$HOME/.ssh"
if ! grep -q 'guardia-lab-hosts' "$CFG" 2>/dev/null; then
  printf '\n# guardia-lab-hosts\nHost 10.77.77.20 10.77.77.30\n    IdentityFile ~/.ssh/lab_ed25519\n    IdentitiesOnly yes\n    StrictHostKeyChecking accept-new\n' >> "$CFG"
fi

echo "=== test (all three should be passwordless) ==="
ssh Administrator@10.77.77.20 hostname
ssh Administrator@10.77.77.30 hostname
ssh 'lab\Administrator@10.77.77.30' whoami
