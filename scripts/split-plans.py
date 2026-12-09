#!/usr/bin/env python3
# Split each Week-2 run plan into per-host passes for the two-pass execution:
#   <plan>-ws01.csv  — steps run from ws01 (Host "ws01" or "ws01 -> dc01")
#   <plan>-dc01.csv  — steps run on dc01 (Host "dc01")
# Documentation rows (blank Order) are dropped; rows are sorted by Order.
# Run from the repo root: python3 scripts/split-plans.py
import csv, os
HERE = os.path.dirname(os.path.abspath(__file__))
EMU  = os.path.join(HERE, "..", "emulation")
def read(p):
    with open(p, newline="", encoding="utf-8") as f:
        r = list(csv.reader(f)); return r[0], r[1:]
def write(path, header, rows):
    rows = sorted(rows, key=lambda x: int(x[0]))
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(header); w.writerows(rows)
    return len(rows)
for plan in ["medusa", "apt5"]:
    header, data = read(os.path.join(EMU, f"{plan}-plan.csv"))
    runnable = [x for x in data if x[0].strip() != ""]
    ws = [x for x in runnable if x[8].strip().lower().startswith("ws01")]
    dc = [x for x in runnable if x[8].strip().lower() == "dc01"]
    n1 = write(os.path.join(EMU, f"{plan}-ws01.csv"), header, ws)
    n2 = write(os.path.join(EMU, f"{plan}-dc01.csv"), header, dc)
    print(f"{plan}: ws01-pass={n1}  dc01-pass={n2}")
