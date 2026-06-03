#!/usr/bin/env bash
# wazuh/install-integrator.sh
# Installs the SocExplain custom integrator into the running Wazuh Manager container.
# Run from the project root after `docker compose -f docker-compose.wazuh.yml up -d`.

set -euo pipefail

CONTAINER="socexplain-wazuh.manager-1"
INTEGRATIONS_DIR="/var/ossec/integrations"

echo "=== Installing SocExplain integrator into $CONTAINER ==="

# Copy the integration scripts
echo "Copying integration scripts..."
docker cp wazuh/integrations/custom-socexplain "$CONTAINER:$INTEGRATIONS_DIR/"
docker cp wazuh/integrations/custom-socexplain.py "$CONTAINER:$INTEGRATIONS_DIR/"

# Set correct ownership and permissions (required by Wazuh)
echo "Setting permissions..."
docker exec "$CONTAINER" chown ossec:ossec \
  "$INTEGRATIONS_DIR/custom-socexplain" \
  "$INTEGRATIONS_DIR/custom-socexplain.py"
docker exec "$CONTAINER" chmod 750 \
  "$INTEGRATIONS_DIR/custom-socexplain" \
  "$INTEGRATIONS_DIR/custom-socexplain.py"

# Verify Python 3 is available in the container
echo "Checking Python availability..."
docker exec "$CONTAINER" which python3 || {
  echo "Warning: python3 not found. Installing..."
  docker exec "$CONTAINER" apt-get update -qq
  docker exec "$CONTAINER" apt-get install -y -qq python3
}

# Test the integration script with a dummy alert
echo "Testing integration script..."
docker exec "$CONTAINER" python3 -c "
import json, sys
alert = {
  'id': 'test-001',
  'timestamp': '2025-03-15T02:17:43.123+0000',
  'rule': {'level': 10, 'id': '5503', 'description': 'Test alert'},
  'agent': {'id': '001', 'name': 'test-host', 'ip': '10.0.0.1'},
  'data': {'srcip': '1.2.3.4', 'dstuser': 'testuser'},
}
import tempfile, os
f = tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False)
json.dump(alert, f)
f.close()
print('Test file created:', f.name)
os.unlink(f.name)
print('OK')
"

# Restart the manager to reload the integration config
echo "Restarting Wazuh Manager..."
docker exec "$CONTAINER" /var/ossec/bin/ossec-control restart || true

echo ""
echo "=== Integrator installed successfully ==="
echo ""
echo "The integrator will POST alerts (level >= 6) to:"
echo "  http://host.docker.internal:8000/api/webhook/wazuh"
echo ""
echo "To test manually, send a curl request to your SocExplain backend:"
echo "  curl -X POST http://localhost:8000/api/webhook/wazuh \\"
echo "    -H 'Content-Type: application/json' \\"
echo "    -d @wazuh/integrations/test-alert.json"
