#!/usr/bin/env python3
"""Check the two Week 2 run plans against the brief's Part B rules.
Usage: python3 scripts/check-plans.py emulation/medusa-plan.csv emulation/apt5-plan.csv"""
import csv, sys

def load(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return [r for r in csv.DictReader(f) if (r.get("Order") or "").strip()]

def has(rows, words):
    return any(any(w in (r.get(c) or "").lower() for c in ("Tactic", "Phase", "Notes", "Name")) for r in rows
               for w in words)

plans = {p: load(p) for p in sys.argv[1:3]}
for path, rows in plans.items():
    tactics = {r["Tactic"].strip() for r in rows if r.get("Tactic")}
    hosts = {r["Host"].strip().lower() for r in rows if r.get("Host")}
    net = [r for r in rows if (r.get("PredictedNetwork") or "").strip() and not r["PredictedNetwork"].lower().startswith("none")]
    missing_guid = [r["Order"] for r in rows if not (r.get("TestGuid") or r.get("NameHint"))]
    checks = [
        ("steps >= 15 (target 30+)", len(rows) >= 15, len(rows)),
        ("tactics >= 7", len(tactics) >= 7, ", ".join(sorted(tactics))),
        ("both hosts (ws01, dc01)", {"ws01", "dc01"} <= hosts, ", ".join(sorted(hosts))),
        ("steps with predicted network evidence >= 5", len(net) >= 5, len(net)),
        ("command and control present", has(rows, ["command and control"]), ""),
        ("credential access present", has(rows, ["credential access"]), ""),
        ("lateral movement / remote execution present", has(rows, ["lateral movement", "remote execution"]), ""),
        ("exfiltration present", has(rows, ["exfiltration"]), ""),
        ("every step has a TestGuid or NameHint", not missing_guid, ", ".join(missing_guid)),
    ]
    print(f"== {path}")
    for name, ok, detail in checks:
        print(f"  [{'ok' if ok else '!!'}] {name}" + (f": {detail}" if detail != "" else ""))

if len(plans) == 2:
    a, b = (list(plans.values())[i] for i in (0, 1))
    ga = {r["TestGuid"].strip() for r in a if (r.get("TestGuid") or "").strip()}
    gb = {r["TestGuid"].strip() for r in b if (r.get("TestGuid") or "").strip()}
    shared = ga & gb
    limit = min(len(a), len(b)) / 3 if a and b else 0
    print(f"== shared tests: {len(shared)} (limit {limit:.0f}, a third of the shorter plan) "
          f"[{'ok' if len(shared) <= limit else '!!'}]")
