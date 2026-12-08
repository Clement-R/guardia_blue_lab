#!/usr/bin/env bash
# Deploy Elasticsearch + Kibana + Fleet Server with Docker Compose. Safe to re-run.
set -euo pipefail

SIEM_IP="10.77.77.10"
ES="https://localhost:9200"
KB="https://localhost:5601"
CA="/opt/elk/certs/ca/ca.crt"   # lab CA, created by the compose "setup" service

mkdir -p /opt/elk
cp /vagrant/elk/docker-compose.yml /vagrant/elk/instances.yml /opt/elk/
sed -i 's/\r$//' /opt/elk/docker-compose.yml /opt/elk/instances.yml
mkdir -p /opt/elk/certs
cd /opt/elk

# .env: keep the existing one (the Elasticsearch volume holds matching passwords),
# else use the repo's copy, else generate random secrets from .env.example.
if [ ! -f .env ]; then
  if [ -f /vagrant/elk/.env ]; then
    cp /vagrant/elk/.env .env
  else
    cp /vagrant/elk/.env.example .env
    sed -i "s|^ELASTIC_PASSWORD=.*|ELASTIC_PASSWORD=$(openssl rand -hex 12)|" .env
    sed -i "s|^KIBANA_PASSWORD=.*|KIBANA_PASSWORD=$(openssl rand -hex 12)|"   .env
    sed -i "s|^KIBANA_KEY=.*|KIBANA_KEY=$(openssl rand -hex 32)|"             .env
  fi
  sed -i 's/\r$//' .env
  chmod 600 .env
fi

set_env() {   # set_env KEY VALUE
  if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else echo "$1=$2" >> .env; fi
}
load_env() { set -a; . ./.env; set +a; }
es() { curl -sS --fail-with-body --cacert "$CA" -u "elastic:${ELASTIC_PASSWORD}" "$@"; }
kb() { curl -sS --fail-with-body --cacert "$CA" -u "elastic:${ELASTIC_PASSWORD}" -H 'kbn-xsrf: true' -H 'Content-Type: application/json' "$@"; }
wait_for() {  # wait_for LABEL COMMAND...
  local label="$1"; shift
  for _ in $(seq 1 90); do "$@" >/dev/null 2>&1 && return 0; sleep 5; done
  echo "Timeout waiting for ${label}" >&2; exit 1
}

load_env

# --- Certificates (setup service) + Elasticsearch ---
docker compose up -d elasticsearch
wait_for "Elasticsearch" es "$ES"

# Password of the internal user Kibana connects as
es -X POST -H 'Content-Type: application/json' \
  "$ES/_security/user/kibana_system/_password" \
  -d "{\"password\":\"${KIBANA_PASSWORD}\"}" >/dev/null

# --- Kibana ---
docker compose up -d kibana
wait_for "Kibana" bash -c "curl -sf --cacert $CA -u 'elastic:${ELASTIC_PASSWORD}' $KB/api/status | jq -e '.status.overall.level==\"available\"'"

# --- Fleet configuration in Kibana ---
kb -X POST "$KB/api/fleet/setup" >/dev/null

# Fleet Server policy with a fixed ID, referenced by the container
if ! kb "$KB/api/fleet/agent_policies/fleet-server-policy" >/dev/null 2>&1; then
  kb -X POST "$KB/api/fleet/agent_policies?sys_monitoring=false" \
    -d '{"id":"fleet-server-policy","name":"Fleet Server Policy","namespace":"default","has_fleet_server":true}' >/dev/null
fi
# has_fleet_server=true already adds the integration on recent versions; add it only if missing
if ! kb "$KB/api/fleet/agent_policies/fleet-server-policy" | jq -e '[.item.package_policies[]?.package.name] | index("fleet_server")' >/dev/null; then
  ver=$(kb "$KB/api/fleet/epm/packages/fleet_server" | jq -r '.item.version // .response.version')
  kb -X POST "$KB/api/fleet/package_policies" \
    -d "{\"name\":\"fleet_server-1\",\"namespace\":\"default\",\"policy_ids\":[\"fleet-server-policy\"],\"package\":{\"name\":\"fleet_server\",\"version\":\"${ver}\"}}" >/dev/null \
    || echo "WARN: could not add the Fleet Server integration; add it once in Kibana (Fleet > Agent policies)" >&2
fi

# URLs that agents use to reach the SIEM from outside Docker
body="{\"name\":\"default\",\"host_urls\":[\"https://${SIEM_IP}:8220\"],\"is_default\":true}"
host_id=$(kb "$KB/api/fleet/fleet_server_hosts" | jq -r '[.items[]|select(.is_default)][0].id // empty')
if [ -n "$host_id" ]; then kb -X PUT  "$KB/api/fleet/fleet_server_hosts/${host_id}" -d "$body" >/dev/null
else                       kb -X POST "$KB/api/fleet/fleet_server_hosts"            -d "$body" >/dev/null; fi

# Agents verify Elasticsearch with the lab CA carried in the output itself (PEM), so it works
# whatever the agent's OS trust store holds. The fingerprint alone is not enough: Elasticsearch
# sends only its own certificate, not the CA, so pinning fails on hosts that do not trust the CA
# (the Fleet Server container's agent could not ship abuse.ch data, 8 Dec).
CA_FP=$(openssl x509 -in "$CA" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':')
out_id=$(kb "$KB/api/fleet/outputs" | jq -r '[.items[]|select(.is_default)][0].id')
out_body=$(jq -n --arg host "https://${SIEM_IP}:9200" --arg fp "$CA_FP" --rawfile ca "$CA" \
  '{name:"default", type:"elasticsearch", hosts:[$host], ca_trusted_fingerprint:$fp,
    ssl:{certificate_authorities:[$ca]}, is_default:true, is_default_monitoring:true}')
kb -X PUT "$KB/api/fleet/outputs/${out_id}" -d "$out_body" >/dev/null

# --- Service token: reuse it if Elasticsearch accepts it, else create a new one ---
if [ -z "${SERVICE_TOKEN:-}" ] || ! curl -sf --cacert "$CA" -H "Authorization: Bearer ${SERVICE_TOKEN}" "$ES/_security/_authenticate" >/dev/null; then
  token=$(es -X POST "$ES/_security/service/elastic/fleet-server/credential/token/fleet-$(date +%s)" | jq -r '.token.value')
  set_env SERVICE_TOKEN "$token"
  load_env
fi

# --- Agent policy for the Windows endpoint (System integration added by sys_monitoring) ---
if ! kb "$KB/api/fleet/agent_policies/windows-endpoint" >/dev/null 2>&1; then
  kb -X POST "$KB/api/fleet/agent_policies?sys_monitoring=true" \
    -d '{"id":"windows-endpoint","name":"Windows endpoint","namespace":"default","monitoring_enabled":["logs","metrics"]}' >/dev/null
  ver=$(kb "$KB/api/fleet/epm/packages/windows" | jq -r '.item.version // .response.version')
  kb -X POST "$KB/api/fleet/package_policies" \
    -d "{\"name\":\"windows-1\",\"namespace\":\"default\",\"policy_ids\":[\"windows-endpoint\"],\"package\":{\"name\":\"windows\",\"version\":\"${ver}\"}}" >/dev/null \
    || echo "WARN: could not add the Windows integration; add it once in Kibana (Fleet > Agent policies)" >&2
fi

# --- Extra Windows event channels (enabled on the DC by win-telemetry.ps1), one
#     "Custom Windows Event Logs" integration per channel, each with its own dataset ---
winlog_ver=$(kb "$KB/api/fleet/epm/packages/winlog" | jq -r '.item.version // .response.version')
kb -X POST "$KB/api/fleet/epm/packages/winlog/${winlog_ver}" >/dev/null 2>&1 || true   # install (no-op if present)
existing=$(kb "$KB/api/fleet/package_policies?perPage=1000" | jq -r '.items[].name')
while IFS='|' read -r dataset channel; do
  name="winlog-${dataset#winlog.}"
  grep -qx "$name" <<<"$existing" && continue
  kb -X POST "$KB/api/fleet/package_policies" -d "{
    \"name\":\"${name}\",\"namespace\":\"default\",\"policy_ids\":[\"windows-endpoint\"],
    \"package\":{\"name\":\"winlog\",\"version\":\"${winlog_ver}\"},
    \"inputs\":{\"winlogs-winlog\":{\"enabled\":true,\"streams\":{\"winlog.winlogs\":{\"enabled\":true,
      \"vars\":{\"channel\":\"${channel}\",\"data_stream.dataset\":\"${dataset}\"}}}}}
  }" >/dev/null && echo "added ${name} (${channel})" \
    || echo "WARN: could not add ${name}; add it once in Kibana (Custom Windows Event Logs)" >&2
done <<'EOF'
winlog.taskscheduler|Microsoft-Windows-TaskScheduler/Operational
winlog.bits_client|Microsoft-Windows-Bits-Client/Operational
winlog.codeintegrity|Microsoft-Windows-CodeIntegrity/Operational
winlog.wmi_activity|Microsoft-Windows-WMI-Activity/Operational
winlog.winrm|Microsoft-Windows-WinRM/Operational
winlog.rdp_lsm|Microsoft-Windows-TerminalServices-LocalSessionManager/Operational
winlog.rdp_rcm|Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational
winlog.rdp_corets|Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational
winlog.firewall|Microsoft-Windows-Windows Firewall With Advanced Security/Firewall
winlog.kernel_pnp|Microsoft-Windows-Kernel-PnP/Configuration
winlog.dns_server|Microsoft-Windows-DNSServer/Audit
winlog.grouppolicy|Microsoft-Windows-GroupPolicy/Operational
EOF

# --- Osquery Manager on the Windows policy: live and scheduled queries from Kibana,
#     including YARA scans of files with the rules deployed by win-yara.ps1 ---
if ! kb "$KB/api/fleet/package_policies?perPage=1000" | jq -e '.items[] | select(.package.name=="osquery_manager" and (.policy_ids | index("windows-endpoint")))' >/dev/null; then
  ver=$(kb "$KB/api/fleet/epm/packages/osquery_manager" | jq -r '.item.version // .response.version')
  kb -X POST "$KB/api/fleet/package_policies" -d "{
    \"name\":\"osquery-windows\",\"namespace\":\"default\",\"policy_ids\":[\"windows-endpoint\"],
    \"package\":{\"name\":\"osquery_manager\",\"version\":\"${ver}\"}}" >/dev/null && echo "added osquery-windows" \
    || echo "WARN: could not add Osquery Manager; add it once in Kibana (Fleet > Windows endpoint)" >&2
fi

# --- Elastic Defend on the Windows policy: Complete EDR preset, malware in Detect mode,
#     not registered as the Windows antivirus (Microsoft Defender stays active) ---
defend_id=$(kb "$KB/api/fleet/package_policies?perPage=100&kuery=ingest-package-policies.package.name:endpoint" \
  | jq -r '[.items[] | select(.policy_ids | index("windows-endpoint"))][0].id // empty')
if [ -z "$defend_id" ]; then
  ver=$(kb "$KB/api/fleet/epm/packages/endpoint" | jq -r '.item.version // .response.version')
  # Step 1: create with the preset; Fleet generates the full default configuration
  defend_id=$(kb -X POST "$KB/api/fleet/package_policies" -d "{
    \"name\":\"defend-windows\",\"namespace\":\"default\",\"policy_ids\":[\"windows-endpoint\"],
    \"package\":{\"name\":\"endpoint\",\"version\":\"${ver}\"},
    \"inputs\":[{\"type\":\"endpoint\",\"enabled\":true,\"streams\":[],\"config\":{
      \"integration_config\":{\"value\":{\"type\":\"endpoint\",\"endpointConfig\":{\"preset\":\"EDRComplete\"}}}}}]
  }" | jq -r '.item.id')
fi
# Step 2 (every run): enforce the lab settings on the generated configuration
kb "$KB/api/fleet/package_policies/${defend_id}" | jq '.item | {
    name, description, namespace, policy_ids, enabled, package,
    inputs: [ .inputs[0] | {type, enabled, streams,
      config: (.config
        | .policy.value.windows.malware.mode = "detect"
        | .policy.value.windows.antivirus_registration.enabled = false
        | .policy.value.windows.antivirus_registration.mode = "disabled")} ]
  }' > /tmp/defend.json
kb -X PUT "$KB/api/fleet/package_policies/${defend_id}" -d @/tmp/defend.json >/dev/null \
  || echo "WARN: could not apply the Elastic Defend settings; check them in Kibana (Fleet > Windows endpoint)" >&2
rm -f /tmp/defend.json
kb "$KB/api/fleet/package_policies/${defend_id}" | jq -c '.item.inputs[0].config.policy.value.windows
  | {malware: .malware.mode, antivirus_registration: .antivirus_registration}'

# Bundle for the Windows provisioners, copied to .lab/ on the host by a Vagrant trigger
mkdir -p /opt/elk/windows
cp "$CA" /opt/elk/windows/ca.crt
kb "$KB/api/fleet/enrollment_api_keys?perPage=100" \
  | jq -r '[.items[] | select(.policy_id=="windows-endpoint" and .active)][0].api_key' > /opt/elk/windows/enrollment-token
echo "${STACK_VERSION}" > /opt/elk/windows/stack-version
echo "https://${SIEM_IP}:8220" > /opt/elk/windows/fleet-url
chmod 600 /opt/elk/windows/*

# --- Fleet Server ---
docker compose up -d fleet-server

echo "Kibana:       https://${SIEM_IP}:5601 (user: elastic, password in /opt/elk/.env)"
echo "Fleet Server: https://${SIEM_IP}:8220"
echo "CA SHA-256:   ${CA_FP}"
