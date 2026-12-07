#!/usr/bin/env bash
# Fleet agent policy for the network sensor: Zeek + Suricata integrations (default log paths:
# /opt/zeek/logs/current/*.log and /var/log/suricata/eve.json) + System. Safe to re-run.
# Exports the sensor enrollment token next to the Windows bundle (/opt/elk/windows/), which the
# siem Vagrant trigger copies to .lab/ on the host.
#   vagrant provision siem --provision-with fleet-sensor
set -euo pipefail
cd /opt/elk
set -a; . ./.env; set +a
CA="/opt/elk/certs/ca/ca.crt"
KB="https://localhost:5601"
kb() { curl -sS --fail-with-body --cacert "$CA" -u "elastic:${ELASTIC_PASSWORD}" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' "$@"; }
POLICY="lab-sensor"

if ! kb "$KB/api/fleet/agent_policies/${POLICY}" >/dev/null 2>&1; then
  kb -X POST "$KB/api/fleet/agent_policies?sys_monitoring=true" \
    -d "{\"id\":\"${POLICY}\",\"name\":\"Network sensor\",\"namespace\":\"default\",\"monitoring_enabled\":[\"logs\",\"metrics\"]}" >/dev/null
  echo "created policy ${POLICY}"
fi

existing=$(kb "$KB/api/fleet/package_policies?perPage=1000" | jq -r '.items[].name')
for pkg in zeek suricata; do
  name="${pkg}-sensor"
  if grep -qx "$name" <<<"$existing"; then echo "${name} present"; continue; fi
  ver=$(kb "$KB/api/fleet/epm/packages/${pkg}" | jq -r '.item.version // .response.version')
  kb -X POST "$KB/api/fleet/package_policies" \
    -d "{\"name\":\"${name}\",\"namespace\":\"default\",\"policy_ids\":[\"${POLICY}\"],\"package\":{\"name\":\"${pkg}\",\"version\":\"${ver}\"}}" >/dev/null \
    && echo "added ${name} (${pkg} ${ver})" \
    || echo "WARN: could not add ${pkg}; add it once in Kibana (Fleet > Network sensor)" >&2
done

mkdir -p /opt/elk/windows
kb "$KB/api/fleet/enrollment_api_keys?perPage=100" \
  | jq -r "[.items[] | select(.policy_id==\"${POLICY}\" and .active)][0].api_key" > /opt/elk/windows/sensor-enrollment-token
chmod 600 /opt/elk/windows/sensor-enrollment-token
test -s /opt/elk/windows/sensor-enrollment-token && echo "sensor enrollment token exported"
