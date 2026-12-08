#!/usr/bin/env bash
# A3 evidence: Elastic prebuilt network rules, grouped by data source, with how many are enabled.
# Run on the siem host as root:  vagrant ssh siem -c 'sudo bash -s' < scripts/a3-network-rules.sh
set -euo pipefail
. /opt/elk/.env
KB=https://localhost:5601
CA=/opt/elk/certs/ca/ca.crt
filter='alert.attributes.params.immutable: true and alert.attributes.tags:("Domain: Network" or "Data Source: Zeek" or "Data Source: Suricata" or "Rule Type: Indicator Match")'
curl -sS --fail-with-body --cacert "$CA" -u "elastic:${ELASTIC_PASSWORD}" -H 'kbn-xsrf: true' \
  -G "$KB/api/detection_engine/rules/_find" --data-urlencode "per_page=1000" \
  --data-urlencode "filter=$filter" > /tmp/a3-rules.json

jq -r '"Prebuilt network rules: \(.total)  (UTC \(now|todate))"' /tmp/a3-rules.json
echo
echo "By data source (a rule with several sources counts once per source):"
jq -r '
  [ .data[]
    | . as $r
    | ([.tags[] | select(startswith("Data Source: ")) | sub("Data Source: "; "")] | if length == 0 then ["(no source tag)"] else . end)[]
    | {source: ., enabled: $r.enabled, ml: ($r.type == "machine_learning")} ]
  | group_by(.source)
  | map({source: .[0].source, rules: length, enabled: (map(select(.enabled)) | length), ml: (map(select(.ml)) | length)})
  | sort_by(-.enabled, -.rules)
  | (["DATA SOURCE", "RULES", "ENABLED", "ML"], (.[] | [.source, .rules, .enabled, .ml])) | @tsv' /tmp/a3-rules.json | { command -v column >/dev/null && column -t -s $'\t' || cat; }
echo
echo "Machine-learning rules (need a Platinum/Enterprise licence; the lab runs Basic):"
jq -r '.data[] | select(.type == "machine_learning") | "  - \(.name)"' /tmp/a3-rules.json | sort
echo
echo "Enabled rules:"
jq -r '.data[] | select(.enabled) | "  + \(.name)"' /tmp/a3-rules.json | sort
