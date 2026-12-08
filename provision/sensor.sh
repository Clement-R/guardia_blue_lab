#!/usr/bin/env bash
# Network sensor (Debian 13): capture NIC without IP, Zeek (JSON logs) and Suricata (EVE JSON,
# community ID, JA4, rotating pcap ring capped at 2 GB), then Elastic Agent enrolled in the
# "lab-sensor" Fleet policy. Safe to re-run.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
CAP_MAC="${1:-52:54:00:77:78:40}"
HOME_NET="${2:-10.77.77.0/24}"
LAB=/tmp/lab        # bundle copied by the Vagrant file provisioners
ZEEK=/opt/zeek

# --- 0. Disk + packages ---
apt-get update
apt-get install -y curl jq gnupg ethtool tcpdump python3-yaml ca-certificates cloud-guest-utils \
  suricata suricata-update
growpart /dev/vda 1 || true
resize2fs /dev/vda1 || true

# --- 1. Capture NIC: up, promiscuous, no IP, no offloads (mirrored virtio frames can exceed MTU) ---
CAP_IF=""
for d in /sys/class/net/*; do
  [ "$(cat "$d/address")" = "$CAP_MAC" ] && CAP_IF=$(basename "$d")
done
[ -n "$CAP_IF" ] || { echo "capture NIC with MAC $CAP_MAC not found" >&2; exit 1; }
echo "capture interface: $CAP_IF"
cat > /usr/local/sbin/capture-nic.sh <<SH
#!/bin/sh
ip addr flush dev $CAP_IF
sysctl -qw net.ipv6.conf.$CAP_IF.disable_ipv6=1
ip link set dev $CAP_IF up promisc on
ethtool -K $CAP_IF rx off tx off sg off tso off gso off gro off lro off 2>/dev/null || true
ethtool -K $CAP_IF rx-gro-hw off || true
ethtool -k $CAP_IF | grep -q 'rx-gro-hw: off' || echo "WARNING: rx-gro-hw still on, capture will have gaps" >&2
SH
chmod 755 /usr/local/sbin/capture-nic.sh
cat > /etc/systemd/system/capture-nic.service <<UNIT
[Unit]
Description=Lab capture NIC ($CAP_IF): up, promiscuous, no IP, no offloads
After=network.target
Before=suricata.service zeek.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/capture-nic.sh
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now capture-nic.service
echo "$CAP_IF" > /etc/lab-capture-if

# --- 2. Zeek (official binary packages, openSUSE Build Service) ---
if [ ! -x "$ZEEK/bin/zeek" ]; then
  for rel in Debian_13 Debian_12; do
    url="https://download.opensuse.org/repositories/security:/zeek/${rel}"
    if curl -fsSL "${url}/Release.key" -o /tmp/zeek.key; then
      gpg --dearmor < /tmp/zeek.key > /etc/apt/trusted.gpg.d/security_zeek.gpg
      echo "deb ${url}/ /" > /etc/apt/sources.list.d/zeek.list
      apt-get update && apt-get install -y zeek && break
      rm -f /etc/apt/sources.list.d/zeek.list
    fi
  done
fi
"$ZEEK/bin/zeek" --version
# zeek tools on PATH for login shells (incl. sudo -i) and for sudo
echo "export PATH=\$PATH:$ZEEK/bin" > /etc/profile.d/zeek.sh
echo "Defaults secure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$ZEEK/bin\"" > /etc/sudoers.d/zeek
chmod 440 /etc/sudoers.d/zeek
visudo -cf /etc/sudoers.d/zeek || rm -f /etc/sudoers.d/zeek
cat > "$ZEEK/etc/node.cfg" <<CFG
[zeek]
type=standalone
host=localhost
interface=$CAP_IF
CFG
echo "$HOME_NET    Lab network detlab" > "$ZEEK/etc/networks.cfg"
sed -i 's/^LogExpireInterval.*/LogExpireInterval = 2day/' "$ZEEK/etc/zeekctl.cfg"
grep -q '^LogExpireInterval' "$ZEEK/etc/zeekctl.cfg" || echo 'LogExpireInterval = 2day' >> "$ZEEK/etc/zeekctl.cfg"
LOCAL="$ZEEK/share/zeek/site/local.zeek"
grep -q 'lab sensor settings' "$LOCAL" || cat >> "$LOCAL" <<'ZK'

# --- lab sensor settings ---
# JSON logs: the format the Elastic Zeek integration parses
@load policy/tuning/json-logs.zeek
# Community ID: the same flow ID as Suricata (network.community_id), to join both sources
@load policy/protocols/conn/community-id-logging
# Mirrored frames carry offloaded (unset) checksums
redef ignore_checksums = T;
ZK
SENSOR_IP=$(ip -4 route get 10.77.77.10 | grep -oP 'src \K\S+')
grep -q 'lab capture filters' "$LOCAL" || cat >> "$LOCAL" <<ZK

# --- lab capture filters ---
redef restrict_filters += {
    ["ignore_sensor"] = "not host $SENSOR_IP",
    ["ignore_bridge_hellos"] = "not stp"
};
ZK
cat > /etc/systemd/system/zeek.service <<UNIT
[Unit]
Description=Zeek network security monitor (zeekctl)
After=network.target capture-nic.service
Requires=capture-nic.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$ZEEK/bin/zeekctl deploy
ExecStop=$ZEEK/bin/zeekctl stop
[Install]
WantedBy=multi-user.target
UNIT
echo "*/5 * * * * root $ZEEK/bin/zeekctl cron" > /etc/cron.d/zeekctl
systemctl daemon-reload
systemctl enable zeek.service
systemctl restart zeek.service
"$ZEEK/bin/zeekctl" status

# --- 3. Suricata: af-packet on the capture NIC, EVE JSON with community ID and JA4, pcap ring ---
echo "== Suricata build features"; suricata --build-info | grep -iE '^ *(version|.*ja4|.*ja3)' || true
python3 - "$CAP_IF" "$HOME_NET" "$SENSOR_IP" <<'PY'
import sys, yaml
cap, home, sensor_ip = sys.argv[1], sys.argv[2], sys.argv[3]
path = "/etc/suricata/suricata.yaml"
text = open(path).read()
body = text.split("---", 1)[1] if text.startswith("%YAML") else text
c = yaml.safe_load(body)
c["vars"]["address-groups"]["HOME_NET"] = "[%s]" % home
c["af-packet"] = [{"interface": cap, "bpf-filter": "not host %s and not stp" % sensor_ip, "cluster-id": 99, "cluster-type": "cluster_flow",
                   "defrag": True}, {"interface": "default"}]
c.setdefault("stream", {})["checksum-validation"] = False
c.setdefault("app-layer", {}).setdefault("protocols", {}).setdefault("tls", {})["ja4-fingerprints"] = True
for o in c["outputs"]:
    if "eve-log" in o:
        e = o["eve-log"]
        e["enabled"] = True
        e["community-id"] = True
        types = []
        for t in e.get("types", []):
            # No flow records: Zeek conn.log covers sessions, and they were 57 % of network
            # documents (SIEM disk on a host with no room to grow, 8 Dec)
            if t == "flow" or (isinstance(t, dict) and "flow" in t):
                continue
            if t == "tls" or (isinstance(t, dict) and "tls" in t):
                t = {"tls": {"extended": True, "ja4": True}}
            types.append(t)
        e["types"] = types
    if "pcap-log" in o:
        # Rotating ring: 20 files x 100 MB = 2 GB cap on the sensor's disk (brief A6)
        o["pcap-log"].update({"enabled": True, "filename": "log.pcap", "limit": "100mb",
                              "max-files": 20, "compression": "none", "mode": "normal",
                              "dir": "/var/log/suricata/pcap", "use-stream-depth": False,
                              "honor-pass-rules": False})
open(path, "w").write("%YAML 1.1\n---\n" + yaml.safe_dump(c, sort_keys=False))
PY
mkdir -p /var/log/suricata/pcap
id suricata >/dev/null 2>&1 && chown -R suricata:suricata /var/log/suricata || true
suricata-update --no-test || suricata-update
suricata -T -c /etc/suricata/suricata.yaml -v | tail -3
systemctl enable suricata
systemctl restart suricata
sleep 10; systemctl --no-pager --lines=3 status suricata || true

# --- 4. Elastic Agent, enrolled in the lab-sensor policy ---
install -d -m 700 /etc/lab
for f in ca.crt sensor-enrollment-token stack-version fleet-url; do
  [ -f "$LAB/$f" ] && install -m 600 "$LAB/$f" "/etc/lab/$f"
done
install -m 644 /etc/lab/ca.crt /usr/local/share/ca-certificates/lab-ca.crt && update-ca-certificates
if ! systemctl is-active --quiet elastic-agent; then
  VER=$(cat /etc/lab/stack-version); TOKEN=$(cat /etc/lab/sensor-enrollment-token); FLEET=$(cat /etc/lab/fleet-url)
  [ -n "$TOKEN" ] && [ "$TOKEN" != "null" ] || { echo "no sensor enrollment token: run 'vagrant provision siem --provision-with fleet-sensor' first" >&2; exit 1; }
  cd /opt
  name="elastic-agent-${VER}-linux-x86_64"
  [ -d "$name" ] || { curl -fsSL -o "$name.tar.gz" "https://artifacts.elastic.co/downloads/beats/elastic-agent/$name.tar.gz"; tar xzf "$name.tar.gz"; }
  "./$name/elastic-agent" install --non-interactive --url="$FLEET" \
    --enrollment-token="$TOKEN" --certificate-authorities=/etc/lab/ca.crt
fi
sleep 20; elastic-agent status || true

echo "== Evidence"
ip -br link show "$CAP_IF"
ls -l "$ZEEK/logs/current/" 2>/dev/null | head
ls -l /var/log/suricata/ | head
