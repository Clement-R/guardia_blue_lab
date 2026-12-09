#!/usr/bin/env bash
# stage-run.sh — stage the emulation harness, per-host run plans and custom atomics onto
# the lab guests, so a timed run can start from a reproducible `art-primed` snapshot.
#
# Run from the repo root on the Proxmox host, AFTER installing the official atomics:
#     vagrant provision dc   --provision-with art
#     vagrant provision ws01 --provision-with art
#     bash scripts/stage-run.sh
#     # then snapshot: vagrant snapshot save dc art-primed ; vagrant snapshot save ws01 art-primed
#
# Idempotent and re-runnable. Reverting a run does NOT need a re-stage (the snapshot holds the
# staged state); re-run only if a guest is rebuilt from scratch.
set -euo pipefail

DC="${DC:-10.77.77.20}"            # dc01
WS="${WS:-10.77.77.30}"            # ws01
WINUSER="${WINUSER:-Administrator}"
ART='C:/AtomicRedTeam'            # PowerShell accepts forward slashes

cd "$(dirname "$0")/.."            # repo root

echo "== build per-host plans =="
python3 scripts/split-plans.py

echo "== harness -> both hosts =="
for H in "$DC" "$WS"; do
  scp provision/win-emulate.ps1 "$WINUSER@$H:$ART/win-emulate.ps1"
done

echo "== plan files (dc-pass -> dc, ws01-pass -> ws01) =="
for H in "$DC" "$WS"; do
  ssh "$WINUSER@$H" "powershell -c New-Item -Force -ItemType Directory $ART/plans, C:/Temp" >/dev/null
done
scp emulation/medusa-dc01.csv emulation/apt5-dc01.csv "$WINUSER@$DC:$ART/plans/"
scp emulation/medusa-ws01.csv emulation/apt5-ws01.csv "$WINUSER@$WS:$ART/plans/"

echo "== custom atomics -> ws01 (every custom step runs there) =="
# all custom technique folders except the T0000 template
mapfile -t CUSTOM < <(find emulation/custom-atomics -mindepth 1 -maxdepth 1 -type d ! -name 'T0000' | sort)
scp -r "${CUSTOM[@]}" "$WINUSER@$WS:$ART/atomics/"

echo "== verify (ws01) =="
ssh "$WINUSER@$WS" "powershell -c \"dir $ART/plans; dir $ART/atomics/T1071.001\""
echo "staging done — now snapshot both hosts as art-primed."
