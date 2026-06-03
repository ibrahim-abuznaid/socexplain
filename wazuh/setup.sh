#!/usr/bin/env bash
# wazuh/setup.sh â€” One-time setup for Wazuh Docker stack.
# Run this from the project root (c:\ttu\socexplain) inside WSL2:
#   bash wazuh/setup.sh

set -euo pipefail

echo "=== SocExplain Ã— Wazuh Setup ==="

# 1. Set vm.max_map_count for OpenSearch (required)
echo "Setting vm.max_map_count=262144..."
sudo sysctl -w vm.max_map_count=262144
echo "vm.max_map_count=262144" | sudo tee -a /etc/sysctl.conf > /dev/null

# 2. Generate SSL certificates
echo "Generating SSL certificates..."
docker compose -f docker-compose.wazuh.yml run --rm cert-generator

# 3. Fix permissions on cert folder so containers can read them
echo "Fixing certificate permissions..."
sudo chmod -R 755 wazuh/config/wazuh_indexer_ssl_certs/

echo ""
echo "=== Setup complete. Start the stack with: ==="
echo "  docker compose -f docker-compose.wazuh.yml up -d"
echo ""
echo "Services:"
echo "  Wazuh Dashboard:  https://localhost           (admin / SecretPassword)"
echo "  Wazuh Manager API: https://localhost:55000    (wazuh-wui / MyS3cr37P450r.*-)"
echo "  OpenSearch:        https://localhost:9200     (admin / SecretPassword)"
echo ""
echo "SocExplain .env variables to set:"
echo "  WAZUH_API_URL=https://localhost:55000"
echo "  WAZUH_API_USER=wazuh-wui"
echo "  WAZUH_API_PASSWORD=MyS3cr37P450r.*-"
echo "  WAZUH_INDEXER_URL=https://localhost:9200"
echo "  WAZUH_INDEXER_USER=admin"
echo "  WAZUH_INDEXER_PASSWORD=SecretPassword"
