# Adversary emulation — runs and scoring

Two runs, one per adversary, on `dc01`:
- **run-ec** — Evil Corp / Indrik Spider (G0119), plan `evilcorp-plan.csv`
- **run-ws** — Wizard Spider (G0102), plan `wizardspider-plan.csv`

The Evil Corp plan reuses the reference build's verified Atomic GUIDs where the chains overlap,
so run 1 is directly comparable to the instructor reference. The Wizard Spider plan adds
Active-Directory techniques (Kerberoasting, domain/DC discovery, NTDS dump) that the single-host
reference put out of scope; several GUIDs are left blank and resolved on the box (atomics test
numbers drift between releases, so plans are keyed by GUID and name hint).

## Outcome scale (per test; technique success recorded separately)

| Outcome | Definition |
|---|---|
| Alerted | At least one visible (non building-block) alert attributable to the test |
| Building-block only | Only building-block alerts (hidden from the default Alerts view) |
| Telemetry only | No alert, but raw events of the activity exist in at least one source |
| Not observed | No alert and no raw events |
| Not executed | The test failed to run (error, missing prerequisite) |

Time to detect = first visible alert creation time − test start time.

## Attribution

A test's window runs from its start time (execlog / markers) to the next test's start; the last
window ends at T1. Alerts map by the triggering event time (`kibana.alert.original_time`), not
alert creation time. Framework noise (the harness's own `whoami`/host-info, WinRM/SSH execution
rules, provisioning `curl` downloads) is excluded before scoring.

## Procedure (per run)

On the host:
1. `vagrant snapshot restore dc art-primed --no-provision`, then `vagrant up dc --no-provision` — the libvirt snapshot is disk-only, so the restore reverts the disk but leaves the DC powered off
2. `vagrant winrm dc -c 'w32tm /resync /force; w32tm /stripchart /computer:pool.ntp.org /samples:2 /dataonly'` — proceed only if offset < 1 s
3. `vagrant ssh siem -c 'sudo bash /vagrant/scripts/health.sh 3 10'` — confirm no late rules / no breaker trips before starting
4. Run the plan over SSH to the DC (session 0: sshd -> cmd -> powershell), e.g.:
   `ssh Administrator@10.77.77.20 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\AtomicRedTeam\win-emulate.ps1 -Plan evilcorp -RunId run-ec-1'`
5. Note T0/T1 from `C:\AtomicRedTeam\results\<RunId>\<RunId>-markers.txt`, then pull the evidence
   off the DC: `scripts/pull-evidence.sh <RunId>` (scp over SSH -> `evidence/<RunId>/`). Do this
   **before** restoring the snapshot — the results live only on the VM.
6. Wait T1 + 15 min (beyond the Sigma 13-min lookback), then score:
   `vagrant ssh siem -c 'sudo bash /vagrant/scripts/score-run.sh C:\AtomicRedTeam\results\<RunId>\<RunId>-execlog.csv <T0> <T1>'`

Preparation (once): install atomics and fetch prerequisites, then snapshot:
   `vagrant provision dc --provision-with art`
   `ssh Administrator@10.77.77.20 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\AtomicRedTeam\win-emulate.ps1 -Plan evilcorp -RunId prep -GetPrereqs'`
   `ssh Administrator@10.77.77.20 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\AtomicRedTeam\win-emulate.ps1 -Plan wizardspider -RunId prep -GetPrereqs'`
   `vagrant snapshot save dc art-primed`

## ADS validation (gap closure)

The ADS rules for findings F-01 and F-02 live in `detections/ads-rules.json` (ADS-1 archiver, ADS-2
recon/staging burst). To show a gap is closed, deploy them and re-run only the gap tests:

1. `vagrant ssh siem -c 'sudo bash /vagrant/scripts/ads-rules.sh'` (expect `created:` for both rules)
2. Restore the DC as for a run (`snapshot restore` + `vagrant up dc --no-provision`), resync the clock
3. `scp emulation/adsval-plan.csv Administrator@10.77.77.20:C:/AtomicRedTeam/plans/adsval.csv`
4. `ssh Administrator@10.77.77.20 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\AtomicRedTeam\win-emulate.ps1 -Plan adsval -RunId run-adsval-1'`
5. `scripts/pull-evidence.sh run-adsval-1`, then wait T1 + 25 min (Sigma 10-min interval + ADS-2's 20-min lookback)
6. `vagrant rsync siem` and `vagrant ssh siem -c 'sudo bash /vagrant/scripts/validate-ads.sh <T0> <T1>'`

Closed = ADS-1 shows a visible alert on the 7-Zip command line, and ADS-2 shows a visible threshold alert
for dc01 with four or more distinct building-block rules. The second block of the output lists the building
blocks ADS-2 counted, which is the evidence if it did not fire.

## Defender decision

Record whether Microsoft Defender is on or off for the runs. The reference disabled it to measure
detection without prevention. Keeping it in **Detect/audit** (not block) is an alternative that
preserves detection measurement while showing what a defended host would flag; decide and document.

## Rules of engagement

Lab only. Exfiltration tests (Rclone) point at a lab-internal target; nothing leaves the lab.
No real encryption. Snapshot before each run; revert after.

## Week 2 run plans (`medusa-plan.csv`, `apt5-plan.csv`)

Same first eight columns as the Week 1 plans, so `win-emulate.ps1` reads them unchanged; four columns added for Week 2:

| Column | Content |
|---|---|
| Order | Step number, 1..n, in run order |
| Technique | ATT&CK ID, e.g. `T1003.003` |
| Tactic | ATT&CK tactic (count distinct values: at least 7) |
| Phase | Short label of the kill-chain phase |
| TestGuid | Atomic Red Team test GUID, or the GUID of a custom atomic |
| Name | Test name |
| NameHint | Part of the name, used to find the GUID when it is empty |
| Notes | Why this step, shared-with-other-chain marker, prevention expected (e.g. RunAsPPL) |
| Host | `ws01` or `dc01` (both hosts must appear) |
| Source | `ART`, or `custom:<path to YAML>`, plus the ATT&CK procedure or report it reproduces |
| PredictedHost | Expected host evidence: event IDs, Sysmon/Defend event, rule name if one should fire |
| PredictedNetwork | Expected network evidence: Zeek log and fields, Suricata signature, or "none (local)" |

Brief checks before the run: >= 15 steps (target 30+), >= 7 tactics, both hosts, network C2 with
repeated automated communication, domain credential access, lateral movement or remote execution,
network exfiltration, >= 5 steps with a PredictedNetwork value, and at most 1/3 of TestGuids shared
between the two plans.

Custom atomics: `custom-atomics/<Technique>/<Technique>.yaml`, copied from `custom-atomics/T0000`.

## Week 2 preparation and run (two-pass, per host)

Week 2 chains touch both hosts, so each plan is split by `Host` into a ws01 pass and a dc01 pass
(`scripts/split-plans.py`): rows with `Host` `ws01` or `ws01 -> dc01` run from ws01, rows with
`Host` `dc01` run on dc01. `win-emulate.ps1` runs every resolved row in the file it is given, so
the split is what keeps each step on its host.

Prepare once, then snapshot both hosts:

    vagrant provision dc   --provision-with art
    vagrant provision ws01 --provision-with art
    bash scripts/stage-run.sh          # harness + per-host plans onto both; custom atomics onto ws01
    # confirm every runnable row resolves to a GUID (fills name hints, flags misses):
    ssh Administrator@10.77.77.30 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\AtomicRedTeam\win-emulate.ps1 -Plan medusa-ws01 -RunId prep -Resolve'
    ssh Administrator@10.77.77.30 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\AtomicRedTeam\win-emulate.ps1 -Plan apt5-ws01   -RunId prep -Resolve'
    ssh Administrator@10.77.77.20 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\AtomicRedTeam\win-emulate.ps1 -Plan medusa-dc01 -RunId prep -Resolve'
    ssh Administrator@10.77.77.20 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\AtomicRedTeam\win-emulate.ps1 -Plan apt5-dc01   -RunId prep -Resolve'
    # fetch prerequisites (one pass, separate from the timed run):
    ssh Administrator@10.77.77.30 'powershell ... -Plan medusa-ws01 -RunId prep -GetPrereqs'
    ssh Administrator@10.77.77.30 'powershell ... -Plan apt5-ws01   -RunId prep -GetPrereqs'
    ssh Administrator@10.77.77.20 'powershell ... -Plan medusa-dc01 -RunId prep -GetPrereqs'
    ssh Administrator@10.77.77.20 'powershell ... -Plan apt5-dc01   -RunId prep -GetPrereqs'
    vagrant snapshot save ws01 art-primed
    vagrant snapshot save dc   art-primed

Run (per actor: restore `art-primed` on both, resync the DC clock, health check, then both passes
back-to-back; the dc01 pass is short — Medusa = NTDS dump, APT5 = staging + archive on the DC):

    ssh Administrator@10.77.77.30 'powershell ... -Plan <actor>-ws01 -RunId run-<actor>-ws01'
    ssh Administrator@10.77.77.20 'powershell ... -Plan <actor>-dc01 -RunId run-<actor>-dc01'
    # pull evidence from BOTH hosts before reverting, then: vagrant snapshot restore ws01/dc art-primed

Custom atomics: `stage-run.sh` copies `custom-atomics/<Technique>/` onto ws01 (every custom step
runs there); the dc01 passes resolve from the official atomics only.
