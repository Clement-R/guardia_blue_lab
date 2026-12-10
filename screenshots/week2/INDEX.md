# Week 2 evidence screenshots — index

Captured 10 Dec 2026. Kibana displays Paris time (UTC+1); times below are UTC unless noted.
Checked: no elastic password or `.env` content visible in any image.

| File | What it shows | Report |
|---|---|---|
| W2-A4-01_threat-intel-rules-enabled.png | All 5 Elastic *Threat Intel … Indicator Match* rules (Email, URL, Hash, IP, Registry) enabled and succeeding | R1 §A4 |
| W2-A4-02_threatfox-lookup-oz-concept-33-fr_0638Z.png | Controlled lookup from ws01 of ThreatFox domain `oz-concept-33.fr` at 06:38 UTC (DNS only) | R1 §A4 |
| W2-M7-T0a_run-window-alerts-by-rule.png | Alerts per rule during the runs (09 Dec 14:00–18:30): ~1.9K across 112 rules | R2 §9 tuning (before) |
| W2-M7-T0b_baseline-alerts-by-rule.png | Alerts per rule over the baseline (09 Dec 19:00 → 10 Dec 07:00): 86, of which External Alerts 70 | R2 §9 tuning (before) |
| W2-M7-T0c_framework-noise-split.png | Run window split: 4 framework-noise rules = 305 alerts vs 1.59k others | R2 §9 tuning T-A |
| W2-M7-T0d_baseline-external-alerts-invalid-cert.png | Baseline External Alerts are Zeek `SSL::Invalid_Server_Cert` from dc01/ws01 to Microsoft/Azure ranges | R2 §9 tuning T-B |
| W2-M7-TB-01_alert-destination-asn-microsoft.png | Alert detail: `destination.as.organization.name` = Microsoft Corporation (AS8075), dataset `zeek.notice` | R2 §9 tuning T-B |
| W2-M7-TB-02_invalid-cert-alerts-all-microsoft.png | 72/72 `SSL::Invalid_Server_Cert` alerts since 09 Dec 19:00 go to Microsoft Corporation | R2 §9 tuning T-B |
| W2-M7-TB-03_external-alerts-exception-saved-0713Z.png | Exception on *External Alerts* (rule.name IS SSL::Invalid_Server_Cert AND destination.as.organization.name IS Microsoft Corporation), saved 07:13:14 UTC | R2 §9 tuning T-B |
| W2-M7-D1-01_precheck-zeek-3389-to-dc.png | Zeek `conn` records ws01 → dc01/.10/.1 on 3389 (REJ/RSTO) — pre-check for D1 (time picker overlay hides part of the table) | R2 §9 D1 |
| W2-M7-D2-01_threshold-distinct-ports.png | Max distinct ports per host per 5 min: ws01 15, dc01 10, siem 5 — a "≥20 ports" rule would miss the Medusa sweep | R2 §9 D2 tuning |
| W2-M7-D2-02_pairs-rejected-all-protocols.png | Distinct ip:port pairs + rejected per 5 min, all protocols: sweeps 35–38 pairs, but a reboot reaches 32 (UDP broadcast `S0`) | R2 §9 D2 tuning |
| W2-M7-D2-03_pairs-rejected-tcp-only.png | TCP only: sweeps 30–33 pairs / 17–19 rejected; reboot 28 / 5; everything else ≤15 / ≤10 → threshold pairs ≥20 AND rejected ≥12 | R2 §9 D2 tuning |
| W2-M7-D2-04_rule-definition-internal-tcp-sweep.png | D2 rule page: *NET - Internal TCP sweep from single host* (ES\|QL, pairs >= 20 AND rejected >= 12, Medium, risk 47), created 07:31 UTC, description fixed rev 1 07:36 UTC | R2 §9 D2 |
| W2-M7-D1-02_rule-definition-workstation-rdp-to-dc.png | D1 rule page: *NET - Workstation RDP to domain controller* (KQL on logs-zeek.connection-*, dst 10.77.77.20:3389, Medium with severity override zeek.connection.state SF -> High, risk 47, every 5m + 5m look-back), created 07:19 UTC, renamed rev 1 07:38 UTC | R2 §9 D1 |

Still to capture: A4 indicator-match alert; D1/D2 validation alerts (+ replay UTC time); T-B "after" count (~11:15 UTC); hunt results H1–H4.
