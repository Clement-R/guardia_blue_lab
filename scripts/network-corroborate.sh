#!/usr/bin/env bash
# network-corroborate.sh — per-test network footprint from Zeek/Suricata, to pair with score-run.sh
# for the host-vs-host+network coverage matrix. Run on the siem VM:
#   sudo bash /vagrant/scripts/network-corroborate.sh <markers file> <T1_iso> <host-ip> [index]
# Per test window it reports the Suricata IDS alert count and the Zeek datasets (with doc counts)
# that involve <host-ip>. A step is network-corroborated if any non-trivial network dataset or a
# Suricata alert shows up in its window.
set -euo pipefail
cd /opt/elk; set -a; . ./.env; set +a
CA=/opt/elk/certs/ca/ca.crt; ES="https://localhost:9200"
MARKERS="$1"; T1="$2"; IP="$3"; IDX="${4:-logs-*}"
es() { curl -sS --fail-with-body --cacert $CA -u "elastic:${ELASTIC_PASSWORD}" -H 'Content-Type: application/json' "$@"; }

python3 - "$MARKERS" "$T1" > /tmp/netwin.tsv <<'PY'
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
[ -s /tmp/netwin.tsv ] || { echo "No markers parsed from $MARKERS" >&2; exit 1; }

echo "host-ip=$IP  index=$IDX"
echo -e "tech\tname\tsuricata_alerts\tzeek_datasets(count)"
while IFS=$'\t' read -r start end tech name; do
  q=$(cat <<JSON
{"size":0,"query":{"bool":{"filter":[
  {"term":{"related.ip":"$IP"}},
  {"range":{"@timestamp":{"gte":"$start","lt":"$end"}}}]}},
"aggs":{
  "datasets":{"terms":{"field":"event.dataset","size":25}},
  "suricata_alerts":{"filter":{"bool":{"filter":[
     {"term":{"event.dataset":"suricata.eve"}},{"term":{"event.kind":"alert"}}]}}}}}
JSON
)
  r=$(es "$ES/$IDX/_search" -d "$q")
  sur=$(jq -r '.aggregations.suricata_alerts.doc_count' <<<"$r")
  ds=$(jq -r '[.aggregations.datasets.buckets[] | "\(.key):\(.doc_count)"] | join(", ")' <<<"$r")
  echo -e "$tech\t$name\t$sur\t${ds:--}"
done < /tmp/netwin.tsv
