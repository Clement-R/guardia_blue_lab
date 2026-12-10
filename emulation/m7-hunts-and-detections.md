# Week 2 — M7: hunts, tuning and new network detections

Companion to Report 2 §9. Every query below is the version that ran (Kibana Discover, ES|QL unless marked KQL).
Evidence images: `screenshots/week2/` (see `INDEX.md`).

**Conventions.** `WHERE` time literals are UTC. Discover displays Paris time (UTC+1). The Discover time picker also
filters ES|QL, so set it wide (Last 3 days) and let `WHERE` do the windowing. `FIRST`/`LAST` are reserved words in
ES|QL; `destination.port` is a long, so cast it (`TO_INTEGER`) before an `IN` list of integers.

| Run | Host | T0–T1 (UTC, 9 Dec) |
|---|---|---|
| Medusa | ws01 | 14:24:48–14:58:21 (first attempt, hung on LSASS: ~13:2x–14:0x) |
| Medusa | dc01 | 15:32:17–15:33:39 |
| APT5 | ws01 | 16:29:54–16:41:39 |
| APT5 | dc01 | 18:19:44–18:21:04 |

Baseline (lab running, no attack): 9 Dec 19:00 → 10 Dec 07:00 UTC.

---

## 1. Hunts (PEAK, framed with ABLE)

### H1 — Process discovery (T1057), host gap in both chains

- **Hypothesis.** An operator with domain-admin rights enumerates processes without a technique-specific alert.
- **ABLE.** Actor: hands-on-keyboard operator (Medusa, APT5). Behaviour: `tasklist`, `Get-Process`. Location: ws01. Evidence: Sysmon EID 1, PowerShell 4104, building-block alerts.

```
FROM logs-windows.sysmon_operational-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T14:00:00Z") AND @timestamp < TO_DATETIME("2026-12-10T07:00:00Z")
  AND event.code == "1"
  AND TO_LOWER(process.name) IN ("tasklist.exe", "qprocess.exe", "query.exe", "wmic.exe")
| STATS hits = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, process.name, process.parent.name, user.name
| SORT first_seen
```
```
FROM .alerts-security.alerts-default
| WHERE @timestamp >= TO_DATETIME("2026-12-09T14:00:00Z") AND kibana.alert.rule.name == "Process Discovery Using Built-in Tools"
| STATS alerts = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, kibana.alert.building_block_type
```
KQL (data view `logs-*`): `event.code : "4104" and host.name : "ws01" and powershell.file.script_block_text : ("Get-Process" or "Win32_Process") and not powershell.file.script_block_text : "Invoke-KillProcessTree"`

- **Result.** 9 `tasklist.exe` runs on ws01 (parent `cmd.exe`, user Administrator), 14:34:19–16:32:51 UTC, all inside attack windows; none in the 14-h baseline. *Process Discovery Using Built-in Tools* fired 18 times (first 14:34:32, 13 s after the first run) as a building block only. In 4104, the only operator-relevant block is `Get-Process | Where-Object { $_.ProcessName -eq 'Sysmon' }` at 14:38:40 UTC; nothing specific fired on it. The other 4104 hits are the Atomic Red Team harness (`Invoke-KillProcessTree`, AtomicTestHarnesses source), which loads in every PowerShell session on ws01.
- **Outcome.** Triage gap, not telemetry gap. Correlate discovery building blocks per host; candidate rule: PowerShell process enumeration filtered on security-product names (Sysmon, MsMpEng, elastic-agent, osqueryd).

### H2 — Tool and artefact deletion (T1070.004), host gap in both chains

- **Hypothesis.** The operator deletes staged files and nothing fires.
- **ABLE.** Actor: both. Behaviour: `del`, `Remove-Item`. Location: ws01 temp/staging paths. Evidence: Sysmon EID 23/26, EID 1, 4104.

```
FROM logs-windows.sysmon_operational-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T14:00:00Z") AND @timestamp < TO_DATETIME("2026-12-10T07:00:00Z")
  AND event.code IN ("23", "26")
| STATS hits = COUNT(*) BY host.name, process.name, file.extension
| SORT hits DESC
```
```
FROM logs-windows.sysmon_operational-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T16:40:40Z") AND @timestamp < TO_DATETIME("2026-12-09T16:41:20Z")
  AND host.name == "ws01" AND event.code IN ("1", "23", "26")
| KEEP @timestamp, event.code, process.name, process.command_line, file.path
| SORT @timestamp
```
- **Result.** 109 delete events, all runtime churn: PowerShell's `__PSScriptPolicyTest_*.ps1` (ws01 83, dc01 8) and Add-Type temporary `.dll`/`.cmdline` files. APT5's `Remove-Item -path $env:TEMP\deleteme_T1551.004` (EID 1, 16:40:49 UTC) left no delete event for the file — it falls outside Sysmon's FileDelete extension filter.
- **Outcome.** Logging gap. Extend Sysmon `FileDeleteDetected` (EID 26, log only) to `%TEMP%`, `C:\Temp`, `ProgramData` regardless of extension, excluding `__PSScriptPolicyTest_*`; candidate EQL sequence: create (EID 11) then delete (EID 26) of the same `file.path` within 10 minutes under a staging path.

### H3 — Web C2 beaconing (T1071.001)

- **Hypothesis.** The beacon appears as regular connections from ws01 to one destination.
- **ABLE.** Actor: both (custom beacon atomics). Behaviour: periodic HTTP to one host. Location: ws01 → C2 stand-in. Evidence: Zeek `conn`, Sysmon EID 3.

```
FROM logs-zeek.connection-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T14:00:00Z") AND @timestamp < TO_DATETIME("2026-12-09T18:30:00Z")
  AND source.ip == TO_IP("10.77.77.30")
  AND NOT TO_INTEGER(destination.port) IN (53, 88, 123, 135, 389, 445, 5601, 8220, 9200)
| STATS conns = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY destination.ip, destination.port
| WHERE conns >= 5
| EVAL span_s = DATE_DIFF("seconds", first_seen, last_seen), avg_gap_s = span_s / (conns - 1)
| SORT conns DESC
```
```
FROM logs-zeek.connection-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T14:00:00Z") AND @timestamp < TO_DATETIME("2026-12-09T18:30:00Z")
  AND destination.ip == TO_IP("10.77.77.40")
| STATS conns = COUNT(*) BY source.ip, destination.port
```
```
FROM logs-windows.sysmon_operational-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T14:00:00Z") AND @timestamp < TO_DATETIME("2026-12-09T18:30:00Z")
  AND event.code == "3" AND destination.ip == TO_IP("10.77.77.40")
| STATS conns = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY process.name, destination.port
```
```
FROM logs-zeek.connection-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T13:00:00Z") AND @timestamp < TO_DATETIME("2026-12-09T18:30:00Z")
  AND destination.ip == TO_IP("10.77.77.10") AND destination.port == 8081
| STATS conns = COUNT(*), first_seen = MIN(@timestamp) BY source.ip, zeek.connection.state
```
- **Result.** The beacons (and APT5's T1041 exfil and T1554 callback) targeted the sensor, 10.77.77.40:8080/8443. Zeek holds **zero** connections to 10.77.77.40 in the run window: the capture filter `not host 10.77.77.40` (Report 1 E-18/E-19) drops them. Sysmon has only one EID 3 to the sensor (the Medusa sweep reaching SSH, 14:42:13 UTC): nothing listened on 8080/8443, so the beacons were refused and not logged. Medusa's exfil stand-in aimed at the SIEM (10.77.77.10:8081) **is** visible: 5 `REJ` from ws01 at 14:56:25 UTC. ws01's repeated destinations otherwise are DC RPC, LLMNR/mDNS/NetBIOS and Microsoft 80/443.
- **Outcome.** Measurement blind spot. Narrow the sensor filters to `not (host 10.77.77.40 and host 10.77.77.10)` (drops only mirrored SIEM replies to the sensor's management NIC) and point C2 stand-ins at a host the sensor can see. The beacons were detected on the host only, by PowerShell script-block rules.

### H4 — Privileged group change (T1098.007)

- **Hypothesis.** The change shows on the DC (4728/4732) and as SAMR on the wire.
- **ABLE.** Actor: APT5 (and Medusa account activity). Behaviour: account creation, group membership change. Location: ws01 → dc01. Evidence: Security events, Zeek `dce_rpc`.

```
FROM logs-zeek.dce_rpc-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T14:00:00Z") AND @timestamp < TO_DATETIME("2026-12-09T18:30:00Z")
  AND TO_LOWER(zeek.dce_rpc.endpoint) == "samr"
| STATS calls = COUNT(*), first_seen = MIN(@timestamp) BY zeek.dce_rpc.operation, source.ip, destination.ip
| SORT first_seen
```
```
FROM logs-system.security-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T14:00:00Z") AND @timestamp < TO_DATETIME("2026-12-09T18:30:00Z")
  AND event.code IN ("4720", "4726", "4728", "4729", "4732", "4733", "4756")
| KEEP @timestamp, host.name, event.code, event.action, winlog.event_data.*
| SORT @timestamp
```
```
FROM logs-zeek.dce_rpc-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T16:35:30Z") AND @timestamp < TO_DATETIME("2026-12-09T16:37:30Z")
| STATS calls = COUNT(*), first_seen = MIN(@timestamp) BY zeek.dce_rpc.endpoint, zeek.dce_rpc.operation, source.ip, destination.ip
| SORT first_seen
```
Exit codes (host): `awk '/ start \(UTC\):/{step=$0} /Exit code: /&&!/Exit code: 0/{print FILENAME": "step"  ==> "$0}' evidence/run-apt5-ws01/*-transcript.txt evidence/run-medusa-ws01/*-transcript.txt`

- **Result.** Medusa: SAMR user/group enumeration ws01 → dc01 at 14:31:17 UTC; domain account `T1136.002_Admin` created and deleted on dc01 (4720/4726, 14:47:01–02 UTC). APT5: T1098.007 exited 1 — its 15-character password makes `net user /add` ask an interactive Y/N question, no account was created, `net group` failed ("There is no such user"). The wire shows `SamrLookupNamesInDomain` and `SamrOpenGroup` at 16:36:16 UTC with no `SamrAddMemberToGroup`; the DC logged nothing.
- **Outcome.** Scoring correction (APT5 T1098.007 → Not executed; APT5 = 15 of 20 executed steps detected). Network records privileged-group intent even when the change fails; candidate detection: SAMR group operations on privileged groups from workstations.

---

## 2. Tuning — before/after

```
FROM .alerts-security.alerts-default
| WHERE @timestamp >= TO_DATETIME("2026-12-09T14:00:00Z") AND @timestamp < TO_DATETIME("2026-12-09T18:30:00Z")
| EVAL noise = kibana.alert.rule.name IN ("Potential PowerShell HackTool Script by Author", "SIGMA - Potential In-Memory Execution Using Reflection.Assembly", "SIGMA - PowerShell Write-EventLog Usage", "SIGMA - Usage Of Web Request Commands And Cmdlets - ScriptBlock")
| STATS alerts = COUNT(*) BY noise
```
```
FROM .alerts-security.alerts-default
| WHERE @timestamp >= TO_DATETIME("2026-12-09T19:00:00Z") AND kibana.alert.rule.name == "External Alerts"
| STATS alerts = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY rule.name, source.ip, destination.ip
| SORT alerts DESC
```
```
FROM .alerts-security.alerts-default
| WHERE @timestamp >= TO_DATETIME("2026-12-10T07:13:14Z") AND rule.name == "SSL::Invalid_Server_Cert"
| STATS alerts = COUNT(*)
```

| Tuning | Before | After | True positives kept |
|---|---|---|---|
| Framework-noise exclusion — scoring (Medusa ws01) | 33/33 Alerted | 27 Alerted, 5 gaps, 1 Prevented | yes |
| Framework-noise exclusion — alert volume (run window) | 1,895 | 1,590 (−305) | yes |
| External Alerts exception: `rule.name` IS `SSL::Invalid_Server_Cert` AND `destination.as.organization.name` IS `Microsoft Corporation` (saved 07:13:14 UTC, 10 Dec) | 70 in 12 h (5.8/h), 72/72 Microsoft | 0 alerts in 4.4 h (07:13:14–11:37 UTC, 10 Dec) while Zeek logged 26 SSL::Invalid_Server_Cert notices, all Microsoft Corporation: the exception removed exactly those (≈5.9/h → 0/h) | yes |
| D2 threshold | ≥20 distinct ports misses the sweep (ws01 max 15) | TCP pairs ≥20 AND rejected ≥12 | yes |

---

## 3. New network detections

### D1 — NET - Workstation RDP to domain controller

Custom query (KQL), index `logs-zeek.connection-*`, every 5 min + 5 min look-back, Medium, severity override `zeek.connection.state` = `SF` → High, risk 47, ATT&CK T1021.001:
```
event.dataset : "zeek.connection" and destination.port : 3389 and destination.ip : "10.77.77.20"
```
**ADS.**
- **Goal:** detect RDP sessions from a workstation to a domain controller.
- **Categorization:** Lateral Movement, T1021.001.
- **Strategy abstract:** Zeek records every TCP connection; match connections to the DC on 3389.
- **Technical context:** RDP runs inside TLS with NLA, so Zeek writes no `zeek.rdp` records in this lab (both chains); detection relies on `conn.log`.
- **Blind spots and assumptions:** non-standard port, RDP tunnelled in another protocol, traffic the sensor does not see (including anything addressed to the sensor itself).
- **False positives:** admin or helpdesk RDP from workstations (allow-list), monitoring probes, sweeps that include 3389 (also D2).
- **Validation:** 10 Dec 07:34 UTC from ws01, `Test-NetConnection 10.77.77.20 -Port 3389` → High alert 07:34:53 UTC (completed session); the sweep's 3389 probe → Medium alert 07:40:01 UTC.
- **Priority:** medium; high for a completed session or after credential-access alerts on the source.
- **Response:** find the logon (4624 type 10 on dc01), confirm with the owner, check the source for credential-access alerts, isolate if unsanctioned.

### D2 — NET - Internal TCP sweep from single host

ES|QL, every 5 min + 1 min look-back, Medium, risk 47, ATT&CK T1046:
```
FROM logs-zeek.connection-*
| WHERE CIDR_MATCH(source.ip, "10.77.77.0/24") AND network.transport == "tcp"
| EVAL pair = CONCAT(TO_STRING(destination.ip), ":", TO_STRING(destination.port)),
       rej = CASE(zeek.connection.state IN ("S0", "REJ"), 1, 0)
| STATS pairs = COUNT_DISTINCT(pair), rejected = SUM(rej), targets = COUNT_DISTINCT(destination.ip), ports = COUNT_DISTINCT(destination.port) BY source.ip
| WHERE pairs >= 20 AND rejected >= 12
```
Threshold analysis (5-min buckets, 9 Dec 13:00 → 10 Dec 06:00 UTC):
```
FROM logs-zeek.connection-*
| WHERE @timestamp >= TO_DATETIME("2026-12-09T13:00:00Z") AND @timestamp < TO_DATETIME("2026-12-10T06:00:00Z")
  AND CIDR_MATCH(source.ip, "10.77.77.0/24") AND network.transport == "tcp"
| EVAL pair = CONCAT(TO_STRING(destination.ip), ":", TO_STRING(destination.port)),
       rej = CASE(zeek.connection.state IN ("S0", "REJ"), 1, 0)
| STATS pairs = COUNT_DISTINCT(pair), rejected = SUM(rej), targets = COUNT_DISTINCT(destination.ip), ports = COUNT_DISTINCT(destination.port)
  BY source.ip, b = BUCKET(@timestamp, 5 minutes)
| SORT pairs DESC
| LIMIT 15
```
| 5-min bucket (UTC) | Host | pairs | rejected | Reading |
|---|---|---|---|---|
| 14:40 | ws01 | 33 | 19 | Medusa sweep |
| 13:30 | ws01 | 30 | 17 | Medusa sweep (first attempt) |
| 16:25 | ws01 | 28 | 5 | revert/reboot |
| all others | — | ≤15 | ≤10 | normal |

Distinct ports alone peaked at 15 for the sweep (a "≥20 ports" rule would miss it); with all protocols a reboot reached 32 pairs because UDP broadcasts (LLMNR/NBNS) are logged as one-way `S0`.

**ADS.**
- **Goal:** detect network service discovery — one internal host probing many host:port pairs.
- **Categorization:** Discovery, T1046.
- **Strategy abstract:** per source in Zeek `conn.log`, distinct TCP host:port pairs plus rejected/unanswered attempts in the rule window.
- **Technical context:** a connect-sweep yields many short TCP connections (`REJ`/`S0`), logged even when ports are closed; Medusa's sweep was a no-install PowerShell sweep with no tool signature for host rules.
- **Blind spots and assumptions:** slow or distributed scans, a few targeted ports, traffic the sensor does not see.
- **False positives:** vulnerability scanners, inventory tools (allow-list their IPs).
- **Validation:** 10 Dec 07:34 UTC from ws01, 12 ports × 4 hosts (.1, .10, .20, .40) with `TcpClient.ConnectAsync` → Medium alert 07:36:10 UTC; prebuilt *Accepted Default Telnet Port Connection* and *SMB Connections via LOLBin or Untrusted Process* also fired.
- **Priority:** medium; high from a workstation or alongside other discovery.
- **Response:** find the process behind the sweep (Sysmon EID 3), check for other discovery and credential-access alerts, contain if not a sanctioned scanner.

### Validation replay (ws01, interactive PowerShell)

```powershell
Test-NetConnection 10.77.77.20 -Port 3389
foreach ($t in '10.77.77.1','10.77.77.10','10.77.77.20','10.77.77.40') { foreach ($p in 21,22,23,25,80,135,139,443,445,3389,5985,8080) { (New-Object Net.Sockets.TcpClient).ConnectAsync($t, $p) | Out-Null } }
Start-Sleep 10; (Get-Date).ToUniversalTime()
```

### T-B after count (10 Dec, 11:37 UTC)

```
FROM .alerts-security.alerts-default
| WHERE @timestamp >= TO_DATETIME("2026-12-10T07:13:14Z") AND rule.name == "SSL::Invalid_Server_Cert"
| STATS alerts = COUNT(*), last_seen = MAX(@timestamp)
-> alerts 0, last_seen null

FROM .alerts-security.alerts-default
| WHERE @timestamp >= TO_DATETIME("2026-12-10T07:13:14Z") AND kibana.alert.rule.name == "External Alerts"
| STATS alerts = COUNT(*) BY rule.name
-> no rows

FROM logs-zeek.notice-*
| WHERE @timestamp >= TO_DATETIME("2026-12-10T07:13:14Z") AND zeek.notice.note == "SSL::Invalid_Server_Cert"
| STATS notices = COUNT(*) BY destination.as.organization.name
-> Microsoft Corporation 26
```

Screenshots: W2-M7-TB-04, -05, -06, and -07 (execution log: rule runs every minute, all succeeded, no gaps).

