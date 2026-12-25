#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNTIME="$ROOT/runtime"
RELEASE="v5.0.0"
for cmd in git curl docker; do command -v "$cmd" >/dev/null || { echo "Missing dependency: $cmd"; exit 1; }; done
docker compose version >/dev/null
docker info >/dev/null
if [[ "$(uname -s)" == Linux ]]; then
  count="$(sysctl -n vm.max_map_count 2>/dev/null || echo 0)"
  if (( count < 262144 )); then echo "Run: sudo sysctl -w vm.max_map_count=262144"; exit 1; fi
fi
read -r -p "Private/LAN Docker host IP reachable from Windows endpoint: " MANAGER_IP
if [[ -z "$MANAGER_IP" || "$MANAGER_IP" == "127.0.0.1" || "$MANAGER_IP" == "localhost" ]]; then echo "Enter a reachable host IP, not localhost."; exit 1; fi
mkdir -p "$RUNTIME"
if [[ ! -d "$RUNTIME/wazuh-docker/.git" ]]; then git clone --depth 1 --branch "$RELEASE" https://github.com/wazuh/wazuh-docker.git "$RUNTIME/wazuh-docker"; fi
cd "$RUNTIME/wazuh-docker/single-node"
if [[ ! -f config.yml ]]; then
cat > config.yml <<'YAML'
nodes:
  indexer:
    - name: wazuh.indexer
      dns: "wazuh.indexer"
  manager:
    - name: wazuh.manager
      dns: "wazuh.manager"
  dashboard:
    - name: wazuh.dashboard
      dns: "wazuh.dashboard"
YAML
fi
if [[ ! -f wazuh-certs-tool.sh ]]; then curl -fsS -o wazuh-certs-tool.sh https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-certs-tool-5.0.0.sh; fi
if [[ ! -d wazuh-certificates && ! -d config/wazuh_manager/certs ]]; then bash ../tools/utils/deployment/certificates-conf.sh --cert --copy --priv --agent-san "$MANAGER_IP" --api-san "$MANAGER_IP"; fi
if [[ ! -f config/credentials/indexer.env || ! -f config/credentials/manager.env || ! -f config/credentials/dashboard.env ]]; then bash ../tools/utils/deployment/credentials-conf.sh; fi
chmod 600 config/credentials/*.env 2>/dev/null || true
docker compose up -d
echo "Wait until all three services are healthy:"
docker compose ps
echo "Dashboard: https://$MANAGER_IP"
echo "Admin password (do not share):"
grep '^WAZUH_INDEXER_ADMIN_PASSWORD=' config/credentials/indexer.env | cut -d= -f2-
echo "Runtime credentials and certificates are local secrets; never commit them."