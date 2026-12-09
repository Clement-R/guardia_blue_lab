#!/usr/bin/env bash
# Score an emulation run: classify each test's outcome and time-to-detect from alerts in Elasticsearch.
# Run on the siem VM:
#   sudo bash /vagrant/scripts/score-run.sh <markers file> <T0_iso> <T1_iso> [host]
#
# A test's window runs start->next start (last ends at T1). For each window we split the visible
# (non building-block) alerts into:
#   - technique-specific : visible alerts whose rule is NOT in the framework-noise list
#   - framework-noise    : visible alerts whose rule IS in that list (the ART/PowerShell harness
#                          signature that fires on nearly every step - excluded per the RoE/README)
# Outcome: Prevented (technique in $PREVENTED) | Alerted (>=1 technique-specific) |
#          Framework-noise only | Building-block only | Telemetry/Not observed | Not executed(exit!=0)
#
# Tunables (env):
#   NOISE_RULES_FILE  path to a file of rule names to treat as framework noise (one per line);
#                     defaults to the built-in list below.
#   PREVENTED         comma-separated technique IDs forced to "Prevented" (default T1003.001 - RunAsPPL).
set -euo pipefail
cd /opt/elk; set -a; . ./.env; set +a
CA=/opt/elk/certs/ca/ca.crt; ES="https://localhost:9200"
HOST="${4:-dc01}"
MARKERS="$1"; T0="$2"; T1="$3"
PREVENTED="${PREVENTED:-T1003.001}"
[ -f "$MARKERS" ] || { echo "Provide the run's markers/execlog file (copy it off the host first): $MARKERS" >&2; exit 1; }

es() { curl -sS --fail-with-body --cacert $CA -u "elastic:${ELASTIC_PASSWORD}" -H 'Content-Type: application/json' "$@"; }

# Framework-noise rules: the ART/PowerShell harness signature that fires on ~every step.
# Override with a file via NOISE_RULES_FILE (one rule name per line).
NOISE=(
  "Potential PowerShell HackTool Script by Author"
  "SIGMA - Potential In-Memory Execution Using Reflection.Assembly"
  "SIGMA - PowerShell Write-EventLog Usage"
  "SIGMA - Usage Of Web Request Commands And Cmdlets - ScriptBlock"
)
if [ -n "${NOISE_RULES_FILE:-}" ] && [ -f "$NOISE_RULES_FILE" ]; then
  mapfile -t NOISE < "$NOISE_RULES_FILE"
fi
# Build the JSON term clauses for the noise rule names.
NOISE_TERMS=""
for r in "${NOISE[@]}"; do
  [ -z "$r" ] && continue
  esc=$(printf '%s' "$r" | sed 's/\\/\\\\/g; s/"/\\"/g')
  NOISE_TERMS+="{\"term\":{\"kibana.alert.rule.name\":\"$esc\"}},"
done
NOISE_TERMS="${NOISE_TERMS%,}"
[ -n "$NOISE_TERMS" ] || NOISE_TERMS='{"term":{"kibana.alert.rule.name":"__none__"}}'

is_prevented() { case ",$PREVENTED," in *",$1,"*) return 0;; *) return 1;; esac; }

# Parse "N start (UTC): <iso>  <tech> <name>" lines into: start<TAB>end<TAB>tech<TAB>name
python3 - "$MARKERS" "$T1" > /tmp/windows.tsv <<'PY'
import sys, re
raw=open(sys.argv[1],'rb').read()
if raw[:2] in (b'\xff\xfe', b'\xfe\xff'): text=raw.decode('utf-16')
elif raw[:3]==b'\xef\xbb\xbf': text=raw.decode('utf-8-sig')
else: text=raw.decode('utf-8','replace')
lines=text.splitlines(); T1=sys.argv[2]
rows=[]
for l in lines:
    m=re.match(r'\s*(\d+)\s+start \(UTC\):\s*(\S+)\s+(T\S+)\s+(.*)', l)
    if m: rows.append([m.group(2), m.group(3), m.group(4).strip()])
for i,r in enumerate(rows):
    end = rows[i+1][0] if i+1<len(rows) else T1
    print("\t".join([r[0], end, r[1], r[2]]))
PY
n=$(wc -l < /tmp/windows.tsv)
[ "$n" -gt 0 ] || { echo "No test-start markers parsed from $MARKERS" >&2; exit 1; }

echo "host=$HOST  noise-rules-excluded=${#NOISE[@]}  prevented=[$PREVENTED]"
echo -e "tech\tname\toutcome\tspecific\tnoise\tbb\tTTD_s\ttop_specific_rules"
BB='kibana.alert.building_block_type'
declare -A tally
total=0
while IFS=$'\t' read -r start end tech name; do
  total=$((total+1))
  q=$(cat <<JSON
{"size":0,"query":{"bool":{"filter":[
  {"term":{"host.name":"$HOST"}},
  {"range":{"kibana.alert.original_time":{"gte":"$start","lt":"$end"}}}]}},
"aggs":{
  "specific":{"filter":{"bool":{"must_not":[{"exists":{"field":"$BB"}}, $NOISE_TERMS ]}},
             "aggs":{"rules":{"terms":{"field":"kibana.alert.rule.name","size":5}},
                     "first":{"min":{"field":"@timestamp"}}}},
  "noise":{"filter":{"bool":{"must_not":[{"exists":{"field":"$BB"}}],"should":[ $NOISE_TERMS ],"minimum_should_match":1}}},
  "bb":{"filter":{"exists":{"field":"$BB"}}}}}
JSON
)
  r=$(es "$ES/.alerts-security.alerts-default/_search" -d "$q")
  spec=$(jq -r '.aggregations.specific.doc_count' <<<"$r")
  noise=$(jq -r '.aggregations.noise.doc_count' <<<"$r")
  bb=$(jq -r '.aggregations.bb.doc_count' <<<"$r")
  first=$(jq -r '.aggregations.specific.first.value_as_string // empty' <<<"$r")
  rules=$(jq -r '[.aggregations.specific.rules.buckets[].key] | join("; ")' <<<"$r")
  ttd="-"
  if is_prevented "$tech"; then
    outcome="Prevented"
  elif [ "$spec" -gt 0 ]; then
    outcome="Alerted"
    ttd=$(python3 -c "from datetime import datetime as d;a=d.fromisoformat('$first'.replace('Z','+00:00'));b=d.fromisoformat('$start'.replace('Z','+00:00'));print(int((a-b).total_seconds()))" 2>/dev/null || echo "?")
  elif [ "$noise" -gt 0 ]; then outcome="Framework-noise only"
  elif [ "$bb" -gt 0 ]; then outcome="Building-block only"
  else outcome="Telemetry/Not observed"; fi
  tally[$outcome]=$(( ${tally[$outcome]:-0} + 1 ))
  echo -e "$tech\t$name\t$outcome\t$spec\t$noise\t$bb\t$ttd\t${rules:--}"
done < /tmp/windows.tsv

echo "---"
echo -n "tests: $total"
for k in "Alerted" "Framework-noise only" "Building-block only" "Telemetry/Not observed" "Prevented"; do
  echo -n "  |  $k: ${tally[$k]:-0}"
done
echo
echo "(Framework-noise-only = only the harness PowerShell signature fired; treat as a host-side gap and check the network side.)"
