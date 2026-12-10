# Report 1 — evidence log (Week 2, 7–8 Dec 2026)

Raw evidence recorded during the build, verbatim, with ID, UTC capture time and the command that produced it.
The IDs are the ones Report 1 cites. Three parts, in the order they were written. The 10 Dec A4 re-validation
evidence is in `screenshots/week2/` (W2-A4-01 to 09, see its `INDEX.md`).

---

# Part 1 (Mon 7 Dec, evening)

| ID | Req. / section | What it shows | Captured (UTC) |
|---|---|---|---|
| E-11 | §3 | `lab-mirror status`: 4 mirror points → new sensor capture tap vnet11, dropped 0 | 2026-12-07 22:41 |
| E-13 | §3 | Hook log: mirror re-pointed automatically from vnet6 to vnet11 when the sensor was rebuilt | 2026-12-07 22:41 |
| E-16 | A1 / §3 | Capture smoke test on the new sensor: full dc01 ↔ siem:9200 TCP exchange, both directions, 0 dropped | 2026-12-07 22:44 |
| E-17 | A2 / §4 | Zeek running, logs present (conn, dns, http, ssl, x509, kerberos, smb_mapping, ldap, dce_rpc), services active | 2026-12-07 22:47 |
| E-15 | §8 / §9 | Capture-gap diagnosis and fix: oversized frames (rx-gro-hw) → Zeek truncation; 38 affected connections before, 0 after | 2026-12-07 22:49–22:59 |
| E-18 | §4 / §8 | Zeek capture filter: sensor's own IP and STP excluded (`packet_filter.log`) | 2026-12-07 23:26 |
| E-19 | §4 / §8 | Suricata af-packet `bpf-filter`: same exclusion; no sensor traffic in EVE after restart | 2026-12-07 23:37–23:39 |

## E-11 — `lab-mirror status` (host, 22:41 UTC)

Command: `sudo lab-mirror status`

```
== vnet1 ingress
filter protocol all pref 49152 matchall chain 0
filter protocol all pref 49152 matchall chain 0 handle 0x1
  not_in_hw (rule hit 1860)
        action order 1: mirred (Egress Mirror to device vnet11) pipe
        index 1 ref 1 bind 1 installed 788 sec used 5 sec firstused 787 sec
        Action statistics:
        Sent 2179974 bytes 1291 pkt (dropped 0, overlimits 12 requeues 0)
        backlog 0b 0p requeues 0

== vnet8 ingress
filter protocol all pref 49152 matchall chain 0
filter protocol all pref 49152 matchall chain 0 handle 0x1
  not_in_hw (rule hit 1939)
        action order 1: mirred (Egress Mirror to device vnet11) pipe
        index 2 ref 1 bind 1 installed 788 sec used 0 sec firstused 785 sec
        Action statistics:
        Sent 2325964 bytes 1376 pkt (dropped 0, overlimits 22 requeues 0)
        backlog 0b 0p requeues 0

== vnet3 ingress
filter protocol all pref 49152 matchall chain 0
filter protocol all pref 49152 matchall chain 0 handle 0x1
  not_in_hw (rule hit 3736)
        action order 1: mirred (Egress Mirror to device vnet11) pipe
        index 5 ref 1 bind 1 installed 788 sec used 0 sec firstused 787 sec
        Action statistics:
        Sent 2369853 bytes 3158 pkt (dropped 0, overlimits 21 requeues 0)
        backlog 0b 0p requeues 0

== virbr2 egress
filter protocol all pref 49152 matchall chain 0
filter protocol all pref 49152 matchall chain 0 handle 0x1
  not_in_hw (rule hit 480)
        action order 1: mirred (Egress Mirror to device vnet11) pipe
        index 6 ref 1 bind 1 installed 788 sec used 10 sec firstused 784 sec
        Action statistics:
        Sent 88070 bytes 482 pkt (dropped 0, overlimits 0 requeues 0)
        backlog 0b 0p requeues 0
```

Reading: vnet1 = dc01, vnet8 = ws01, vnet3 = siem (ingress); virbr2 egress = inbound N–S. All copy to vnet11 (sensor capture tap). dropped 0 everywhere. overlimits 12/22/21 = copies not delivered, probably during sensor boot (to confirm against the morning re-check).

## E-13 — Hook log (host, 22:41 UTC)

Command: `sudo tail -n 20 /var/log/lab-mirror.log`

```
2026-12-07T22:15:07Z mirror -> vnet6 (guardia_blue_lab_sensor): ingress vnet8(guardia_blue_lab_ws01), vnet1(guardia_blue_lab_dc), vnet3(guardia_blue_lab_siem); egress virbr2
2026-12-07T22:15:09Z mirror -> vnet6 (guardia_blue_lab_sensor): ingress vnet1(guardia_blue_lab_dc), vnet8(guardia_blue_lab_ws01), vnet3(guardia_blue_lab_siem); egress virbr2
2026-12-07T22:15:09Z mirror -> vnet6 (guardia_blue_lab_sensor): ingress vnet1(guardia_blue_lab_dc), vnet8(guardia_blue_lab_ws01), vnet3(guardia_blue_lab_siem); egress virbr2
2026-12-07T22:15:09Z mirror -> vnet6 (guardia_blue_lab_sensor): ingress vnet1(guardia_blue_lab_dc), vnet8(guardia_blue_lab_ws01), vnet3(guardia_blue_lab_siem); egress virbr2
2026-12-07T22:15:09Z mirror -> vnet6 (guardia_blue_lab_sensor): ingress vnet1(guardia_blue_lab_dc), vnet8(guardia_blue_lab_ws01), vnet3(guardia_blue_lab_siem); egress virbr2
2026-12-07T22:27:53Z mirror -> vnet11 (guardia_blue_lab_sensor): ingress vnet1(guardia_blue_lab_dc), vnet8(guardia_blue_lab_ws01), vnet3(guardia_blue_lab_siem); egress virbr2
```

Reading: 22:15 = hook install (libvirt restart and reconnect events, idempotent re-applies). 22:27:53 = sensor destroyed and recreated; the hook found its new capture tap (vnet11) with no manual step. This replaces the planned `vagrant reload dc` proof.

## E-16 — Capture smoke test on the new sensor (22:44 UTC)

Command (host): `vagrant ssh sensor -c 'sudo tcpdump -ni $(cat /etc/lab-capture-if) -c 20 not host 10.77.77.40'`

```
listening on ens7, link-type EN10MB (Ethernet), snapshot length 262144 bytes
22:44:00.894769 IP 10.77.77.20.62167 > 10.77.77.10.9200: Flags [SEW], seq 1703429051, win 65535, options [mss 1460,nop,wscale 8,nop,nop,sackOK], length 0
22:44:00.895026 IP 10.77.77.10.9200 > 10.77.77.20.62167: Flags [S.], seq 2559783072, ack 1703429052, win 64240, options [mss 1460,nop,nop,sackOK,nop,wscale 7], length 0
22:44:00.895356 IP 10.77.77.20.62167 > 10.77.77.10.9200: Flags [.], ack 1, win 255, length 0
22:44:00.896785 IP 10.77.77.20.62167 > 10.77.77.10.9200: Flags [P.], seq 1:1484, ack 1, win 255, length 1483
22:44:00.896959 IP 10.77.77.10.9200 > 10.77.77.20.62167: Flags [.], ack 1484, win 491, length 0
22:44:00.900416 IP 10.77.77.10.9200 > 10.77.77.20.62167: Flags [P.], seq 1:2480, ack 1484, win 491, length 2479
22:44:00.901004 IP 10.77.77.20.62167 > 10.77.77.10.9200: Flags [.], ack 2480, win 255, length 0
22:44:00.917844 IP 10.77.77.20.62167 > 10.77.77.10.9200: Flags [P.], seq 1484:1564, ack 2480, win 255, length 80
22:44:00.918380 IP 10.77.77.20.62167 > 10.77.77.10.9200: Flags [P.], seq 1564:2081, ack 2480, win 255, length 517
22:44:00.918653 IP 10.77.77.10.9200 > 10.77.77.20.62167: Flags [.], ack 2081, win 487, length 0
22:44:00.919922 IP 10.77.77.20.62167 > 10.77.77.10.9200: Flags [P.], seq 2081:3559, ack 2480, win 255, length 1478
22:44:00.920120 IP 10.77.77.10.9200 > 10.77.77.20.62167: Flags [.], ack 3559, win 476, length 0
22:44:00.927635 IP 10.77.77.10.9200 > 10.77.77.20.62167: Flags [P.], seq 2480:2720, ack 3559, win 476, length 240
22:44:00.946860 IP 10.77.77.20.62167 > 10.77.77.10.9200: Flags [.], ack 2720, win 255, length 0
22:44:01.586541 STP 802.1d, Config, Flags [none], bridge-id 8000.52:54:00:51:be:28.8001, length 35
22:44:01.701260 IP 10.77.77.20.62166 > 10.77.77.10.9200: Flags [P.], seq 1290188514:1290188538, ack 573151341, win 255, length 24
22:44:01.701432 IP 10.77.77.10.9200 > 10.77.77.20.62166: Flags [P.], seq 1:41, ack 24, win 356, length 40
22:44:01.701512 IP 10.77.77.10.9200 > 10.77.77.20.62166: Flags [F.], seq 41, ack 24, win 356, length 0
22:44:01.701661 IP 10.77.77.20.62166 > 10.77.77.10.9200: Flags [F.], seq 24, ack 1, win 255, length 0
22:44:01.701726 IP 10.77.77.10.9200 > 10.77.77.20.62166: Flags [.], ack 25, win 356, length 0
20 packets captured
21 packets received by filter
0 packets dropped by kernel
```

Reading: complete east–west TCP exchange dc01 (.20) ↔ siem (.10): handshake, data both ways, clean close. dc01's frames come from its tap (vnet1), siem's from vnet3. STP = bridge hello every 2 s (filtered out since, E-18/E-19).

## E-17 — Sensor stack status (22:47 UTC)

Command (host): `vagrant ssh sensor -c 'sudo /opt/zeek/bin/zeekctl status; sudo ls /opt/zeek/logs/current/; systemctl is-active zeek suricata elastic-agent'`

```
Name         Type       Host          Status    Pid    Started
zeek         standalone localhost     running   12715  07 Dec 22:32:48
capture_loss.log  files.log     known_hosts.log     notice.log         software.log  stderr.log  x509.log
conn.log          http.log      known_services.log  packet_filter.log  ssl.log       stdout.log
dns.log           kerberos.log  loaded_scripts.log  smb_mapping.log    stats.log     weird.log
active
active
active
```

Later listing (22:49 UTC) also shows `dce_rpc.log`, `ldap.log`, `ldap_search.log`.

Reading: Zeek running since 22:32 UTC; Kerberos, SMB, LDAP and DCE-RPC decoded = domain east–west traffic seen at protocol level. Zeek, Suricata and Elastic Agent active.

## E-15 — Capture gaps: diagnosis and fix (22:49–22:59 UTC)

### E-15a — Before: loss, affected connections, weird events (22:49 UTC)

Commands (sensor, root, in `/opt/zeek/logs/current`):

```
tail -n 3 capture_loss.log
jq -c 'select(.missed_bytes > 0) | {ts, "id.orig_h", "id.resp_h", "id.resp_p", orig_bytes, resp_bytes, missed_bytes, history}' conn.log | head
jq -r '.name' weird.log | sort | uniq -c | sort -rn | head
```

```
{"ts":1796682829.59109,"ts_delta":60.00105690956116,"peer":"zeek","gaps":2,"acks":130,"percent_lost":1.5384615384615385}

{"ts":1796682784.080476,"id.orig_h":"10.77.77.30","id.resp_h":"10.77.77.10","id.resp_p":9200,"orig_bytes":50001,"resp_bytes":14149,"missed_bytes":10696,"history":"ShADadGFfR"}
{"ts":1796682796.08087,"id.orig_h":"10.77.77.30","id.resp_h":"10.77.77.10","id.resp_p":9200,"orig_bytes":31550,"resp_bytes":12355,"missed_bytes":11680,"history":"ShADadGfF"}
{"ts":1796682838.547892,"id.orig_h":"10.77.77.30","id.resp_h":"10.77.77.10","id.resp_p":9200,"orig_bytes":49598,"resp_bytes":14175,"missed_bytes":10696,"history":"ShADadGFfR"}
{"ts":1796682871.426189,"id.orig_h":"10.77.77.20","id.resp_h":"10.77.77.10","id.resp_p":9200,"orig_bytes":40142,"resp_bytes":11732,"missed_bytes":16961,"history":"ShADadGFfR"}
{"ts":1796682902.259663,"id.orig_h":"10.77.77.30","id.resp_h":"10.77.77.10","id.resp_p":9200,"orig_bytes":50397,"resp_bytes":14175,"missed_bytes":27740,"history":"ShADadGFfR"}
{"ts":1796682902.786143,"id.orig_h":"10.77.77.20","id.resp_h":"10.77.77.10","id.resp_p":9200,"orig_bytes":34146,"resp_bytes":9340,"missed_bytes":16917,"history":"ShADadGFfR"}
{"ts":1796682946.084401,"id.orig_h":"10.77.77.30","id.resp_h":"10.77.77.10","id.resp_p":9200,"orig_bytes":31522,"resp_bytes":12355,"missed_bytes":14293,"history":"ShADadGFfR"}
{"ts":1796682966.402791,"id.orig_h":"10.77.77.30","id.resp_h":"10.77.77.10","id.resp_p":9200,"orig_bytes":49058,"resp_bytes":14123,"missed_bytes":9647,"history":"ShADadGFfR"}
{"ts":1796682999.869818,"id.orig_h":"10.77.77.20","id.resp_h":"10.77.77.10","id.resp_p":9200,"orig_bytes":49540,"resp_bytes":15475,"missed_bytes":10299,"history":"ShADadGfF"}
{"ts":1796683018.554622,"id.orig_h":"10.77.77.30","id.resp_h":"10.77.77.10","id.resp_p":9200,"orig_bytes":49687,"resp_bytes":14175,"missed_bytes":10608,"history":"ShADadGfF"}

    142 data_before_established
    133 inappropriate_FIN
     35 truncated_tcp_payload
      1 connection_originator_SYN_ack
      1 above_hole_data_without_any_acks
```

Reading: 1.5 % loss. Every gap is a Windows host (ws01 .30, dc01 .20) uploading to siem:9200, missing 9.6–27.7 KB of ~30–50 KB. `truncated_tcp_payload` = packets bigger than what Zeek captured. `data_before_established` / `inappropriate_FIN` = the two directions of a flow are copied from two different taps and can arrive slightly out of order (tap design side effect, harmless for detection → §9).

### E-15b — Root cause: oversized frames reach the sensor (22:50 UTC)

Commands (sensor):

```
tcpdump -ni ens7 -c 10 'greater 1600' -e
ethtool -k ens7 | grep -E 'large-receive|generic-receive|rx-gro'
```

```
22:50:43.755706 52:54:00:ae:50:54 > 52:54:00:77:77:40, ethertype IPv4 (0x0800), length 2545: 10.77.77.10.9200 > 10.77.77.40.38114: Flags [P.], seq 3066526503:3066528982, ack 866842035, win 498, options [nop,nop,TS val 295454760 ecr 824594283], length 2479
22:50:43.855335 52:54:00:ae:50:54 > 52:54:00:77:77:40, ethertype IPv4 (0x0800), length 1686: 10.77.77.10.9200 > 10.77.77.40.38114: Flags [P.], seq 2479:4099, ack 12538, win 401, options [nop,nop,TS val 295454863 ecr 824594294], length 1620
22:50:44.358128 52:54:00:ae:50:54 > 52:54:00:77:77:20, ethertype IPv4 (0x0800), length 2533: 10.77.77.10.9200 > 10.77.77.20.62251: Flags [P.], seq 809283449:809285928, ack 469477074, win 491, length 2479
22:50:44.379430 52:54:00:77:77:20 > 52:54:00:ae:50:54, ethertype IPv4 (0x0800), length 2448: 10.77.77.20.62251 > 10.77.77.10.9200: Flags [P.], seq 603:2997, ack 2479, win 255, length 2394
22:50:44.379551 52:54:00:77:77:20 > 52:54:00:ae:50:54, ethertype IPv4 (0x0800), length 3634: 10.77.77.20.62251 > 10.77.77.10.9200: Flags [P.], seq 2997:6577, ack 2479, win 255, length 3580
22:50:44.379678 52:54:00:77:77:20 > 52:54:00:ae:50:54, ethertype IPv4 (0x0800), length 4820: 10.77.77.20.62251 > 10.77.77.10.9200: Flags [P.], seq 6577:11343, ack 2479, win 255, length 4766
22:50:44.379885 52:54:00:77:77:20 > 52:54:00:ae:50:54, ethertype IPv4 (0x0800), length 4434: 10.77.77.20.62251 > 10.77.77.10.9200: Flags [.], seq 11343:15723, ack 2479, win 255, length 4380
22:50:44.384053 52:54:00:77:77:20 > 52:54:00:ae:50:54, ethertype IPv4 (0x0800), length 22377: 10.77.77.20.62251 > 10.77.77.10.9200: Flags [P.], seq 15723:38046, ack 2479, win 255, length 22323
22:50:44.396714 52:54:00:77:77:20 > 52:54:00:ae:50:54, ethertype IPv4 (0x0800), length 1788: 10.77.77.20.61558 > 10.77.77.10.9200: Flags [P.], seq 4113195399:4113197133, ack 1439886392, win 255, length 1734
22:50:44.544330 52:54:00:ae:50:54 > 52:54:00:77:77:20, ethertype IPv4 (0x0800), length 7354: 10.77.77.10.9200 > 10.77.77.20.62251: Flags [P.], seq 2479:9779, ack 38046, win 348, length 7300
10 packets captured
11 packets received by filter
0 packets dropped by kernel

generic-receive-offload: off
large-receive-offload: off [fixed]
rx-gro-hw: on
rx-gro-list: off
```

Reading: frames far above the 1,514-byte wire maximum reach the capture NIC — up to 22,377 bytes from dc01 (Windows send offload), up to 7,354 from siem (Linux). Zeek's default snapshot length is 9,216 bytes, so Windows super-frames were cut (= missed bytes); the Linux ones fitted, which is why only Windows uploads had gaps. Cause: `rx-gro-hw: on` on the sensor's virtio capture NIC, the one offload provisioning did not disable, so the host delivers unsplit frames.

### E-15c — Fix applied live (22:52 UTC)

```
root@sensor:/opt/zeek/logs/current# ethtool -K ens7 rx-gro-hw off
root@sensor:/opt/zeek/logs/current# ethtool -k ens7 | grep rx-gro-hw
rx-gro-hw: off
root@sensor:/opt/zeek/logs/current# tcpdump -ni ens7 -c 10 'greater 1600'
listening on ens7, link-type EN10MB (Ethernet), snapshot length 262144 bytes
^C
0 packets captured
0 packets received by filter
0 packets dropped by kernel
```

Reading: with rx-gro-hw off, the host splits frames to wire size before delivery; no frame above 1,600 bytes in ~30 s of agent traffic.

Persisted in `provision/sensor.sh` (capture-nic setup), commit `9da4b01`:

```shellscript
ethtool -K $CAP_IF rx off tx off sg off tso off gso off gro off lro off 2>/dev/null || true
ethtool -K $CAP_IF rx-gro-hw off || true
ethtool -k $CAP_IF | grep -q 'rx-gro-hw: off' || echo "WARNING: rx-gro-hw still on, capture will have gaps" >&2
```

### E-15d — After: recent uploads complete (22:55 UTC)

Command: `jq -c 'select(.["id.resp_p"]==9200 and .ts > (now - 120)) | {ts, "id.orig_h", orig_bytes, missed_bytes}' conn.log | tail -5`

```
{"ts":1796684107.410084,"id.orig_h":"10.77.77.30","orig_bytes":10436,"missed_bytes":0}
{"ts":1796684107.470866,"id.orig_h":"10.77.77.20","orig_bytes":3766,"missed_bytes":0}
{"ts":1796684110.618928,"id.orig_h":"10.77.77.40","orig_bytes":0,"missed_bytes":0}
{"ts":1796684112.202888,"id.orig_h":"10.77.77.20","orig_bytes":33140,"missed_bytes":0}
{"ts":1796684113.870458,"id.orig_h":"10.77.77.30","orig_bytes":18999,"missed_bytes":0}
```

`capture_loss.log` at that time only had pre-fix entries:

```
{"ts":1796682829.59109,"ts_delta":60.00105690956116,"peer":"zeek","gaps":2,"acks":130,"percent_lost":1.5384615384615385}
{"ts":1796683729.591652,"ts_delta":900.0005619525909,"peer":"zeek","gaps":34,"acks":2049,"percent_lost":1.6593460224499756}
```

(22:33:49 UTC: first minute after start, 1.54 %; 22:48:49 UTC: 15-minute window, 34 gaps / 2,049 acks = 1.66 %. Next entry after the fix to record.)

### E-15e — Before/after count (22:59 UTC)

```
FIX=$(date -d '2026-12-07 22:52:00Z' +%s)
echo "before: $(jq -c "select(.missed_bytes > 0 and .ts < $FIX)" conn.log | wc -l)  after: $(jq -c "select(.missed_bytes > 0 and .ts >= $FIX)" conn.log | wc -l)"
```

```
before: 38  after: 0
```

Reading: 38 connections with missing bytes in the ~20 min before the fix, 0 in the ~7 min after.

## E-18 — Zeek capture filter (23:26 UTC)

Why: the sensor's management NIC is not mirrored, but replies sent to it by the SIEM are (they leave via the siem tap), so Zeek logged one-sided sensor connections (`OTH`/`SHR`, `orig_bytes: 0`, e.g. the 10.77.77.40 line in E-15d). STP = bridge hello every 2 s (E-16). Both are noise.

Added to `/opt/zeek/share/zeek/site/local.zeek`, then `zeekctl check` and `zeekctl deploy`:

```
redef restrict_filters += {
    ["ignore_sensor"] = "not host 10.77.77.40",
    ["ignore_bridge_hellos"] = "not stp"
};
```

Before: Zeek default filter `ip or not ip` (capture everything), in the archived `packet_filter.log` of the 22:32 UTC start.

After — `/opt/zeek/logs/current/packet_filter.log`:

```
{"ts":1796685965.243126,"node":"zeek","filter":"(ip or not ip) and ((not host 10.77.77.40) and (not stp))","init":true,"success":true}
```

Reading: filter installed (`success: true`); Zeek combines the default with both entries by AND.

Persisted in `provision/sensor.sh` (commit `62db302`) as a separate block with its own marker; the sensor IP is derived, not hard-coded:

```bash
SENSOR_IP=$(ip -4 route get 10.77.77.10 | grep -oP 'src \K\S+')
grep -q 'lab capture filters' "$LOCAL" || cat >> "$LOCAL" <<ZK

# --- lab capture filters ---
redef restrict_filters += {
    ["ignore_sensor"] = "not host $SENSOR_IP",
    ["ignore_bridge_hellos"] = "not stp"
};
ZK
```

## E-19 — Suricata capture filter (23:37–23:39 UTC)

Added to the `ens7` entry of `af-packet` in `/etc/suricata/suricata.yaml`, then `suricata -T` and `systemctl restart suricata`:

```
- interface: ens7
  bpf-filter: "not host 10.77.77.40 and not stp"
  cluster-id: 99
  cluster-type: cluster_flow
  defrag: true
```

Check (sensor):

```
systemctl show suricata -p ActiveEnterTimestamp
tail -n 5000 /var/log/suricata/eve.json | jq -r 'select(.src_ip=="10.77.77.40" or .dest_ip=="10.77.77.40") | "\(.timestamp) \(.event_type)"' | tail -5
```

```
ActiveEnterTimestamp=Mon 2026-12-07 23:38:50 UTC
2026-12-07T23:38:48.597249+0000 flow
2026-12-07T23:38:48.597254+0000 flow
2026-12-07T23:38:48.597260+0000 flow
2026-12-07T23:38:48.597266+0000 flow
2026-12-07T23:38:48.597275+0000 flow
```

Reading: the last records involving 10.77.77.40 are `flow` events stamped 23:38:48 — the flows Suricata flushes when it stops. It restarted at 23:38:50 and wrote no sensor record after that.

Persisted in `provision/sensor.sh` (Suricata YAML patch): the sensor IP is passed to the Python block as a third argument and the filter is built from it:

```python
python3 - "$CAP_IF" "$HOME_NET" "$SENSOR_IP" <<'PY'
cap, home, sensor_ip = sys.argv[1], sys.argv[2], sys.argv[3]
c["af-packet"] = [{"interface": cap, "bpf-filter": "not host %s and not stp" % sensor_ip, "cluster-id": 99, "cluster-type": "cluster_flow",
                   "defrag": True}, {"interface": "default"}]
```

---

# Part 2 (Mon 7 – Tue 8 Dec, around midnight)

| ID | Req. / section | What it shows | Captured (UTC) |
|---|---|---|---|
| E-15f | §8 | First `capture_loss.log` window after the gap fix: 0 gaps, 0.0 % loss | 2026-12-07 23:57 |
| E-18b | §4 / §8 | Zeek filter re-installed at restart; 0 of 61 connections involve the sensor IP | 2026-12-07 23:58 |
| E-20 | §10 | Zeek stopped by systemd after a manual `zeekctl deploy` (~23:26–23:51 UTC outage); unit fixed | 2026-12-07 23:51–23:57 |
| E-21 | A1 | dc01 default route via the lab gateway (mirrored bridge) | 2026-12-08 00:03 |
| E-01 | A1 | Three required flows in Zeek: ws01 → internet, ws01 → DC, DC → internet | 2026-12-08 00:04–00:06 |

## E-15f — Capture loss after the fix (23:57 UTC)

Command (sensor): `cat /opt/zeek/logs/current/capture_loss.log`

```
{"ts":1796687829.071529,"ts_delta":60.000547885894775,"peer":"zeek","gaps":0,"acks":95,"percent_lost":0.0}
```

Reading: 23:57:09 UTC, first minute after the 23:56 restart: 0 gaps / 95 acks. Before the fix: 1.54 % (22:33:49) and 1.66 % (22:48:49), see E-15d.

## E-18b — Zeek filter after restart (23:58 UTC)

Commands (sensor, in `/opt/zeek/logs/current`):

```
wc -l conn.log
jq -c 'select(.["id.orig_h"]=="10.77.77.40" or .["id.resp_h"]=="10.77.77.40")' conn.log | wc -l
cat packet_filter.log
```

```
61 conn.log
0
{"ts":1796687768.062944,"node":"zeek","filter":"(ip or not ip) and ((not host 10.77.77.40) and (not stp))","init":true,"success":true}
```

Reading: filter installed at the 23:56:08 UTC start; no record with the sensor's IP among 61 connections.

## E-20 — Zeek stopped by its own systemd unit (23:26–23:57 UTC)

Symptom (23:46 UTC): `/opt/zeek/logs/current` empty; `zeekctl status` = `stopped`; `zeekctl diag` = no reporter, stderr or stdout log (clean stop, not a crash).

Cause: `zeek.service` was `Type=forking` with `ExecStart=zeekctl deploy` and `ExecStop=zeekctl stop`. The manual `zeekctl deploy` at 23:26 UTC (E-18) replaced the Zeek process systemd was tracking; systemd took the exit as the service ending, ran `zeekctl stop`, and the zeekctl cron does not restart a node stopped on purpose. Network records missing for about 25 minutes (~23:26–23:51 UTC).

Fix: unit changed to `Type=oneshot` + `RemainAfterExit=yes` (systemd no longer tracks the Zeek process; crash recovery stays with `zeekctl cron`). Applied live, then:

```
Dec 07 23:51:24 sensor zeekctl[19306]: stopping zeek ...
Dec 07 23:51:24 sensor zeekctl[19306]: starting ...
Dec 07 23:51:24 sensor zeekctl[19306]: starting zeek ...
Dec 07 23:51:24 sensor systemd[1]: Finished zeek.service - Zeek network security monitor (zeekctl).
Warning: zeekctl config has changed (run the zeekctl "deploy" command)
Name         Type       Host          Status    Pid    Started
zeek         standalone localhost     running   20610  07 Dec 23:55:11
```

Verified with a manual deploy afterwards: `zeekctl status` = running, PID 21128, started 23:56:07 UTC, unit still active. Persisted in `provision/sensor.sh` (commit "sensor: zeek.service as oneshot so a manual zeekctl deploy no longer stops Zeek").

Side lesson: `logs/current` points to a folder that `zeekctl` deletes and recreates at every deploy; a shell left inside it sees an empty, deleted folder. Use full paths or `cd` again after a deploy.

## E-21 — dc01 routes through the lab gateway (00:03 UTC)

Command (host): `vagrant provision dc --provision-with route`, then:

```
vagrant winrm dc -c "Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Format-Table ifIndex,NextHop,RouteMetric,InterfaceMetric -AutoSize; Test-NetConnection 1.1.1.1 -TraceRoute -Hops 2 | Select-Object -ExpandProperty TraceRoute"
```

```
ifIndex NextHop       RouteMetric InterfaceMetric
------- -------       ----------- ---------------
      3 10.77.77.1              1               5
      7 192.168.121.1           0             500

Warning: Trace route to destination 1.1.1.1 did not complete. Trace terminated :: 10.253.197.254
10.77.77.1
10.253.197.254
```

Reading: Windows uses the lowest total metric (route + interface): 1 + 5 = 6 via 10.77.77.1 (lab NIC, mirrored bridge) against 0 + 500 via the Vagrant management NIC. First hop 10.77.77.1. Trace stopped at 2 hops on purpose; 10.253.197.254 is the host's upstream gateway.

## E-01 — A1: the three required flows in Zeek (00:04–00:06 UTC)

Traffic generated (host), each command printing its UTC start time:

```
vagrant winrm ws01 -c "(Get-Date).ToUniversalTime().ToString('u'); (Invoke-WebRequest https://example.com -UseBasicParsing).StatusCode"
2026-12-08 00:04:19Z
200

vagrant winrm dc -c "(Get-Date).ToUniversalTime().ToString('u'); (Invoke-WebRequest https://example.org -UseBasicParsing).StatusCode"
2026-12-08 00:04:38Z
200

vagrant winrm ws01 -c "(Get-Date).ToUniversalTime().ToString('u'); Get-ChildItem \\\\dc01.lab.local\\SYSVOL | Select-Object -First 1 Name"
2026-12-08 00:05:11Z
Cannot find path '\\dc01.lab.local\SYSVOL' because it does not exist.

vagrant winrm ws01 -c "(Get-Date).ToUniversalTime().ToString('u'); Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.lab.local | Select-Object -First 1 NameTarget; Test-NetConnection dc01.lab.local -Port 445 | Select-Object ComputerName,RemoteAddress,TcpTestSucceeded"
2026-12-08 00:05:47Z
NameTarget
----------
dc01.lab.local
```

Zeek (sensor):

```
jq -c 'select((.["id.orig_h"]=="10.77.77.30" and (.["id.resp_p"]==443 or .["id.resp_p"]==445)) or (.["id.orig_h"]=="10.77.77.20" and .["id.resp_p"]==443)) | {ts: (.ts|todate), src: .["id.orig_h"], dst: .["id.resp_h"], port: .["id.resp_p"], service, conn_state, community_id}' /opt/zeek/logs/current/conn.log | tail -8
```

```
{"ts":"2026-12-07T23:58:00Z","src":"10.77.77.30","dst":"98.66.133.186","port":443,"service":null,"conn_state":"SF","community_id":"1:Enmv1JQzLpvSChlLC+JeByctmP4="}
{"ts":"2026-12-08T00:04:19Z","src":"10.77.77.30","dst":"104.20.23.154","port":443,"service":"ssl","conn_state":"RSTO","community_id":"1:XEYyqJxdhEQWCG+mL2uvQBiOJVU="}
{"ts":"2026-12-08T00:04:38Z","src":"10.77.77.20","dst":"172.66.157.237","port":443,"service":"ssl","conn_state":"RSTO","community_id":"1:99vwyPzsWjmeIlFYMwr0/+aE2Jk="}
{"ts":"2026-12-08T00:05:11Z","src":"10.77.77.30","dst":"10.77.77.20","port":445,"service":"gssapi,smb,ntlm","conn_state":"RSTO","community_id":"1:x6SeA8uTcQSV5IZ/siKaR3DWO2k="}
{"ts":"2026-12-08T00:05:49Z","src":"10.77.77.30","dst":"10.77.77.20","port":445,"service":null,"conn_state":"RSTR","community_id":"1:Fb4yx1tXw4ybUUsiT1JiQ44KCjQ="}
```

Reading: every generated flow appears at the second it was started.
- ws01 → internet: 00:04:19, 10.77.77.30 → 104.20.23.154:443, TLS (`ssl`).
- DC → internet: 00:04:38, 10.77.77.20 → 172.66.157.237:443, TLS.
- ws01 → DC: 00:05:11, 10.77.77.30 → 10.77.77.20:445, SMB with NTLM authentication (`gssapi,smb,ntlm`); 00:05:49, the TCP test to 445.
- `RSTO` / `RSTR` = closed by a reset from the client / server, normal for Windows ending TLS and for a port test. The SYSVOL listing failed because WinRM runs as ws01's local `vagrant` account: Zeek shows it falling back to NTLM, which the DC refused — the attempt is still on the wire.
- Each record carries a `community_id` to join with Suricata and host telemetry.

---

# Part 3 (Tue 8 Dec)

| ID | Req. | What it shows | UTC |
|---|---|---|---|
| E-22 | §8 | `tc mirred` overlimits unchanged after 13 h (12/22/21/0): losses only in the sensor boot window | 8 Dec 10:42 |
| E-23 | A5 | Suricata 7.0.10 build: `HAVE_JA4`, JA4 support yes | 10:42 |
| E-01b | A1 | Kibana: the three A1 flows, community IDs identical to Zeek on the sensor | 10:47 |
| E-03 | A2 | 10 datasets in 1 h (suricata.eve, zeek.connection/ssl/dns/http/ntp, health logs); zeek.dns and suricata.eve documents with ECS fields; ingest delay 7 s and 13 s | 10:49–12:56 |
| E-10a | A9 | GPOs LAB-Audit-Baseline + LAB-Hardening linked at domain root, applied on dc01 | 13:25 |
| E-24 | Hardening | LSASS protected process level 4: dc01 13:27:59, ws01 15:39:27 | 13:28 / 15:42 |
| E-13b | §3 | Mirror hook followed every VM restart of the day without intervention | 13:25–15:39 |
| E-25 | §10 | Elasticsearch OOM-killed (6 GB VM) at first abuse.ch sync; siem raised to 10 GB | 13:41–13:51 |
| E-26 | §10 | Fleet Server's agent could not ship (x509 unknown authority); CA added to the Fleet output | 13:55–14:06 |
| E-05 | A4 | ~34k abuse.ch indicators; DNS lookup of a ThreatFox domain from dc01 → 2 alerts in 4 min 43 s | 14:06–14:23 |
| E-04 | A3 | 97 prebuilt network rules, 31 enabled; 0 anomaly ML rules on Basic; 5 ML-package rules can't run | 14:45 |
| E-06 | A5 | JA4 on 618 TLS sessions/h; 8 distinct client fingerprints excluding agent traffic | 14:52 |
| E-07 | A6 | pcap ring 1.9 GB / 2 GB cap; A4 lookup retrieved (A + AAAA, ports = the 2 alerts) | 14:54–14:56 |
| E-08 | A7 | Silent-source rule: Zeek stopped 15:10:33, 2 alerts 15:23:55, restarted 15:27:04, data back 15:27:09 | 15:08–15:27 |
| E-09 | A8 | 3 Sigma Zeek rules converted, fixed, imported; DNS TOR fired; spoolss tested and explained | 15:13–15:52 |
| E-10b | A9 | Audit events per host (3 h) + account test timeline 4720→4726 | 15:54–15:58 |
| E-27 | §10 | ws01 disk full (labpool) → VM paused; rebuilt from base volume with a stand-in box | 12:58–15:31 |

## E-22 — Mirror overlimits after 13 h (10:42 UTC)

```
== vnet8 ingress
        Sent 27683793 bytes 56653 pkt (dropped 0, overlimits 22 requeues 0)
== vnet1 ingress
        Sent 132918148 bytes 77145 pkt (dropped 0, overlimits 12 requeues 0)
== vnet3 ingress
        Sent 99927575 bytes 149846 pkt (dropped 0, overlimits 21 requeues 0)
== virbr2 egress
        Sent 1665087701 bytes 1130841 pkt (dropped 0, overlimits 0 requeues 0)
```

Reading: same overlimits as the 22:41 baseline (12/22/21/0) after ~1.4 M more copies: the 55 undelivered copies all date from the sensor boot; no loss since.

## E-23 — Suricata JA4 build (10:42 UTC)

```
This is Suricata version 7.0.10 RELEASE
Features: NFQ PCAP_SET_BUFF AF_PACKET HAVE_PACKET_FANOUT LIBCAP_NG LIBNET1.1 HAVE_HTP_URI_NORMALIZE_HOOK PCRE_JIT HAVE_NSS HTTP2_DECOMPRESSION HAVE_LUA HAVE_JA3 HAVE_JA4 HAVE_LUAJIT HAVE_LIBJANSSON TLS TLS_C11 MAGIC RUST POPCNT64
  JA4 support:                             yes
```

## E-03 — A2 ECS documents (11:54–11:55 UTC)

zeek.dns: `source.ip` 10.77.77.20:56395 → `destination.ip` 10.77.77.1:53, `dns.question.name` 20.77.77.10.in-addr.arpa, `dns.response_code` NXDOMAIN, `network.protocol` dns, `network.community_id` 1:l9u7u4d0RpAaUR8+7SDVZBqKaYI=, `event.category` network; @timestamp 11:54:13.552, ingested 11:54:20 (7 s).

suricata.eve (flow): 10.77.77.20:55781 → 10.77.77.10:9200, `network.protocol` tls, source 42,476 B / 40 pkt, destination 12,563 B / 20 pkt, `observer.product` Suricata, `observer.type` ids, `network.community_id` 1:DoWSnZTpx5xA99qN1/GkXn+13H4=; flow ended 11:54:35, ingested 11:55:55 (13 s after the flow record was written).

Dataset mix (1 h, 2,997 docs): suricata.eve 57 %, zeek.connection 21.1 %, zeek.ssl 19.9 %, zeek.dns 1.1 %, zeek.stats, zeek.ntp, zeek.capture_loss, zeek.notice, zeek.http, zeek.weird.

## E-10a — GPOs (13:25 UTC)

```
LAB-Audit-Baseline: 24 subcategories in C:\WINDOWS\SYSVOL\domain\Policies\{3897DF9C-2319-4BCA-BFB8-E847EA488CD5}\Machine\Microsoft\Windows NT\Audit\audit.csv
LAB-Hardening: registry policies set
DisplayName           Enabled Enforced Order
Default Domain Policy    True    False     1
LAB-Audit-Baseline       True    False     2
LAB-Hardening            True    False     3
  Logon                                   Success and Failure
  File Share                              Success and Failure
  Detailed File Share                     Success and Failure
  Directory Service Access                Success and Failure
      Applied Group Policy Objects
          Default Domain Controllers Policy
          Default Domain Policy
          LAB-Audit-Baseline
          LAB-Hardening
```

ws01 (15:31 UTC, after rebuild): Applied Group Policy Objects = Default Domain Policy, LAB-Audit-Baseline, LAB-Hardening; RunAsPPL = 1.

## E-24 — LSA protection

```
dc01  TimeCreated : 12/8/2026 1:27:59 PM   Message : LSASS.exe was started as a protected process with level: 4.
ws01  TimeCreated : 12/8/2026 3:39:27 PM   Message : LSASS.exe was started as a protected process with level: 4.
ws01  WUServer : http://127.0.0.1:8530
```

Decision recorded: RunAsPPL kept on; kill-chain steps reading LSASS memory are scored "Prevented".

## E-13b — Mirror hook through the day's restarts

```
2026-12-08T13:25:54Z mirror -> vnet11 (guardia_blue_lab_sensor): ingress vnet13(guardia_blue_lab_dc), vnet8(guardia_blue_lab_ws01), vnet3(guardia_blue_lab_siem); egress virbr2
2026-12-08T15:39:15Z mirror -> vnet11 (guardia_blue_lab_sensor): ingress vnet19(guardia_blue_lab_ws01), vnet15(guardia_blue_lab_siem), vnet13(guardia_blue_lab_dc); egress virbr2
```

| VM | Tap 7 Dec | Tap 8 Dec 15:39 | Restart cause |
|---|---|---|---|
| dc01 | vnet1 | vnet13 | reboot for RunAsPPL |
| siem | vnet3 | vnet15 | RAM 6 → 10 GB |
| ws01 | vnet8 | vnet19 | rebuild, then reboot for RunAsPPL |

## E-25 — Elasticsearch out of memory (13:41 UTC)

```
OOMKilled=false Restarts=1 Started=2026-12-08T13:41:19.957149419Z
[Tue Dec  8 13:41:18 2026] Out of memory: Killed process 3495 (java) total-vm:10829912kB, anon-rss:4022584kB ...
Mem: total 5.8Gi used 5.7Gi free 130Mi available 73Mi   Swap: 0B
ES_JAVA_OPTS=-Xms3g -Xmx3g
Cluster after restart: red, 54 unassigned primaries -> yellow 64.9 % in ~1 min (91 unassigned = replicas, single node)
libvirt: Max memory 8388608 KiB, Used memory 6291456 KiB  ->  setmaxmem/setmem 10G --config
After: Mem total 9.7Gi, available 2.7Gi; elasticsearch, fleet-server, kibana up; yellow
```

Reading: the kernel (not Docker) killed Elasticsearch: 3 GB heap + Kibana + Fleet Server in a 6 GB guest, at the first abuse.ch sync. The Vagrantfile asked for 8 GB but the domain's current memory was 6 GB (a failed redefinition). Commit e4d9ce2 sets 10 GB.

## E-26 — Fleet output CA (13:55–14:06 UTC)

```
component cel-default  state 3  'Recoverable: Elasticsearch request failed: x509: certificate signed by unknown authority'
  streams ti_abusech.{ja3_fingerprints,malware,malwarebazaar,sslblacklist,threatfox,url}: HEALTHY
curl --cacert /certs/ca/ca.crt https://10.77.77.10:9200 -> 401
After CA in output + docker restart fleet-server:
.ds-logs-ti_abusech.ja3_fingerprints  97 | malware 1000 | malwarebazaar 26 | sslblacklist 11413 | threatfox 20325 | url 1000
logs-ti_abusech_latest.dest_threatfox-6   20325
```

Reading: feeds fetched fine; shipping failed because Elasticsearch sends only its own certificate, so fingerprint pinning fails on hosts that don't trust the lab CA (the Fleet Server container). CA added to the Fleet output as PEM (commit db9545b).

## E-05 — A4 controlled lookup (14:18 UTC)

Rule `LAB - DNS lookup of an abuse.ch ThreatFox domain`: indicator match, `logs-zeek.dns-*` (`dns.question.name:*`) vs `logs-ti_abusech_latest.dest_threatfox-*` (`threat.indicator.type:"domain-name"`), `dns.question.name` MATCHES `threat.indicator.url.domain`, every 5 m + 1 m, High 73.

```
vagrant winrm dc -c "(Get-Date).ToUniversalTime().ToString('u'); Resolve-DnsName reklamruyasibursa.com.tr ..."
2026-12-08 14:18:54Z          (no answer: domain no longer resolves)
Zeek dns.log: 14:18:56.955 (2 records)
Alerts: 14:23:37.007 and 14:23:37.010, 10.77.77.20:64304 and :63880 -> 10.77.77.1:53, threat.enrichments.matched.atomic = reklamruyasibursa.com.tr
```

Time to detect 4 min 43 s. Two alerts = Windows asks A and AAAA (two queries). `host.name` empty: detection is network-only.

## E-04 — A3 prebuilt network rules (14:45 UTC)

`scripts/a3-network-rules.sh` (Kibana API, prebuilt rules tagged Domain: Network / Zeek / Suricata):

```
Prebuilt network rules: 97
DATA SOURCE                     RULES  ENABLED  ML
Network Packet Capture          61     20       0
Zeek                            18     18       0
Network Traffic                 28     17       0
PAN-OS                          21     12       0
Fortinet                        24     10       0
Suricata                        9      9        0
pfSense                         10     8        0
Elastic Defend                  17     7        0
Corelight                       7      7        0
... (sources with 0 enabled: GoFlow2, NetFlow, Network Traffic HTTP Logs, Citrix ADC, Google SecOps, IBM QRadar, Splunk)
Machine-learning rules: 0 installed in all
```

Enabled (31): Abnormally Large DNS Response; Accepted Default Telnet Port Connection; ...; RDP/RPC/SMB from/to the Internet; Potential DNS Tunneling via NULL or Long DNS Queries; Newly Observed High Severity Suricata Alert; Suricata and Elastic Defend Network Correlation; Threat Intel IP Address / URL Indicator Match (full list in script output). Indicator Match family (5, incl. hash, registry, email) enabled.

Can't run:
- Anomaly-detection ML rules: none installed on the Basic licence.
- ML-package rules (DGA ×3, Problem Child ×2): `verification_exception: Unknown column [problemchild.prediction] / [problemchild.prediction_probability] / [blocklist_label]` (inference needs Platinum). Two that were enabled since Week 1 disabled.
- Rules reading only sources absent from the lab (Fortinet, PAN-OS, NetFlow, Splunk, QRadar…): no data.

## E-06 — A5 JA4 (14:52 UTC)

618 TLS records with `suricata.eve.tls.ja4` in 1 h. Excluding port 9200: 53 records, 8 distinct JA4:

```
t12d1909h2_d83cc789557e_7af1ed941c26   32 (60.4 %)   Windows TLS stack, Microsoft services
t13d201300_2b729b4bf6f3_1ea369dc5faa    5            mobile.events.data.microsoft.com, ecs.office.com
t12d1809h2_4b22cbed5bed_7af1ed941c26    4
t13d3013h1_1d37bd780c83_e10b9050f4c9    3
t13i131000_f57a46bbacb6_ab7e3b40a677    3            Elastic Agent -> Fleet Server 8220 (no SNI)
t13i1616h2_86a278354501_e6dcd7ae0a9e    3            10.77.77.1 -> Kibana: the analyst's browser through NAT
t13d201200_2b729b4bf6f3_e24568c0d440    2
t12d190800_d83cc789557e_7af1ed941c26    1
```

## E-07 — A6 retrieval (14:54–14:56 UTC)

```
-rw-r--r-- 1 root root 100M Dec  8 12:59 log.pcap.1796734758
-rw-r--r-- 1 root root 100M Dec  8 12:59 log.pcap.1796734776
-rw-r--r-- 1 root root 100M Dec  8 13:00 log.pcap.1796734795
-rw-r--r-- 1 root root 100M Dec  8 14:07 log.pcap.1796734817
-rw-r--r-- 1 root root  29M Dec  8 14:54 log.pcap.1796738830
1.9G    /var/log/suricata/pcap/

tcpdump -nr - -w - 'host 10.77.77.20 and udp port 53' < log.pcap.1796738830 > /tmp/A6-ti-lookup.pcap
tcpdump -nr - < /tmp/A6-ti-lookup.pcap | grep -i reklam
14:18:56.955677 IP 10.77.77.20.64304 > 10.77.77.1.53: 14151+ [1au] A? reklamruyasibursa.com.tr. (53)
14:18:56.957629 IP 10.77.77.20.63880 > 10.77.77.1.53: 41463+ [1au] AAAA? reklamruyasibursa.com.tr. (53)
-rw-r--r-- 1 root root 6.3K Dec  8 14:56 /tmp/A6-ti-lookup.pcap
```

Readings: ring within its cap; 300 MB written in ~1 min at 12:59–13:00 (ws01 Windows Update) → under load the ring holds minutes, so extract a step's packets soon after the step. Debian's AppArmor profile lets tcpdump read only `*.pcap` names: read via stdin. Source ports 64304/63880 = the two A4 alerts.

## E-08 — A7 silent source (15:08–15:27 UTC)

Rule `LAB - Log source silent for 10 minutes` (ES|QL, every 5 m + 55 m look-back, High 73):

```
FROM logs-zeek.connection-*, logs-zeek.dns-*, logs-suricata.eve-*, logs-system.security-*, logs-windows.sysmon_operational-*
| STATS last_seen = MAX(@timestamp), docs = COUNT(*) BY agent.name, data_stream.dataset
| EVAL silent_minutes = DATE_DIFF("minute", last_seen, NOW())
| WHERE silent_minutes >= 10 AND silent_minutes < 15
| KEEP agent.name, data_stream.dataset, last_seen, silent_minutes, docs
```

The 10–15 band gives one alert per outage (alert suppression is Platinum-only).

| UTC | Event |
|---|---|
| 15:08:53 | first run, no alert (all sources flowing) |
| 15:10:33 | `zeekctl stop` on the sensor |
| 15:18:54 | run: silent ~8 min, no alert |
| 15:23:55 | run: 2 alerts, sensor/zeek.connection and sensor/zeek.dns (last_seen 15:09:07, silent_minutes 14) |
| 15:27:04 | `systemctl restart zeek` |
| 15:27:09 | first zeek.connection record again |

Time to detect 13 min 22 s. Limit: zeek.dns's last record predated the stop by 1.5 min; a sparser source could fall past the band → one-alert trick suits chatty sources only.

## E-09 — A8 Sigma rules for Zeek (15:13–15:52 UTC)

Toolchain from Week 1 on siem: sigma-cli 3.1.0, pySigma 1.5.1, backend elasticsearch 2.1.1, SigmaHQ r2026-07-01 (16 Zeek rules).

```
sigma convert -t lucene -p ecs_zeek_beats -f siem_rule_ndjson zeek_susp_kerberos_rc4.yml zeek_dce_rpc_smb_spoolss_named_pipe.yml zeek_dns_torproxy.yml
```

Fixes before import: `zeek.\*.cipher|service|path` (literal asterisk from the pipeline) → `zeek.kerberos.cipher`, `zeek.kerberos.service`, `zeek.smb_files.path`; index → `logs-zeek.*`; tag `sigma-zeek-a8`. All 6 fields present (`_field_caps`). Import: success_count 3, no errors.

| Rule | Result |
|---|---|
| DNS TOR Proxies | Lookup `a8-test.onion.ws` from dc01 15:29:07 → 2 alerts 15:33:12 (4 min 5 s), 10.77.77.20:62810/62230 → 10.77.77.1:53 |
| SMB Spoolss named pipe | Can't fire here: no Spooler service on the DC (Server Core); `Get-Printer` from ws01 15:42:55 used RPC/TCP (only `ept_map`, `LsarLookupNames4` in dce_rpc); `rpcclient enumprinters` to ws01 15:51:31 got no answer (ws01 firewall, conn 0 B / 0 pkt back) |
| Kerberos RC4 TGS | Expected in the kill chains; note: upstream rule excludes services that *start* with `$` (computer accounts *end* with `$`) |

## E-10b — A9 events per host (3 h to 15:54 UTC) and account test

```
FROM logs-system.security-* | WHERE @timestamp >= NOW() - 3 hours AND event.code IN (...)
| STATS events = COUNT(*) BY host.name, event.code
```

| event.code | dc01 | ws01 |
|---|---|---|
| 4624 logon | 914 | 947 |
| 4662 object access | 66 | 34 |
| 4688 process + cmdline | 314 | 603 |
| 4732 local group change | — | 2 |
| 4768 / 4769 Kerberos | 304 / 340 | — |
| 5140 / 5145 file share | 75 / 529 | — |

Account test (dc01 then ws01), last_seen UTC: 4720 15:56:22 → 4727 15:56:23 → 4728 15:56:23 → 4771 15:56:29 (wrong password, Kerberos pre-auth) → 4729 15:57:11 → 4730 15:57:11 → 4726 15:57:12. Test user and group deleted.

Noise noted for C5: 102 × 4776 on ws01 in 30 min = each WinRM command validating the local `vagrant` account.

## E-27 — ws01 disk and rebuild (12:58–15:31 UTC)

```
/dev/sda3  30G  30G  0  100% /srv/labpool   -> ws01 paused, domblkerror vda: no space
guardia_blue_lab_ws01.img  50 GiB capacity, 8.43 GiB allocation (3.4 GiB on 7 Dec)
tune2fs -m 0 -> +193 MB only; Windows Update stopped/disabled; still filling -> no extra disk available
vagrant destroy ws01 -> 10 GB free; vagrant up tried to re-download the 20 GB box (box removed 7 Dec)
Stand-in box: Vagrantfile from the first MB of the archive, metadata.json, empty 50 GB qcow2 with mtime 1706783405
-> vagrant-libvirt reused the existing base volume in labpool, no download
After provisioning: 6.6 GB free; WU off by win-ws.ps1 + GPO (NoAutoUpdate, WUServer 127.0.0.1:8530)
```

## E-28 — A2 Suricata signature alerts (16:04 UTC)

Screenshot only, placed in Report 1 §7 (A2): a controlled HTTP request from ws01 at 16:04:49 UTC raised three ET Open alerts within a second; 45 Suricata alerts in the three hours before.

## Not captured

E-02 (tc counters for A1) and E-12 (mirror counters before and after a test) were planned at the start and replaced by better evidence: E-11 and E-22.
