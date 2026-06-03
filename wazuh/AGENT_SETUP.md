# Wazuh Agent Setup for SocExplain Live Mode

## Quick Test (No Agent Needed)

You can test the live mode immediately without installing an agent.
Just send a test alert directly to the webhook:

```powershell
# From the project root in PowerShell
$alert = Get-Content "wazuh\integrations\test-alert.json" -Raw
Invoke-RestMethod -Uri "http://localhost:8000/api/webhook/wazuh" `
  -Method POST -ContentType "application/json" -Body $alert
```

Then open the **Live** tab in the SocExplain UI to see the alert appear.

---

## Option A: Windows Agent (Monitors Your Machine)

### 1. Download the Wazuh Windows Agent

```
https://packages.wazuh.com/4.x/windows/wazuh-agent-4.7.5-1.msi
```

### 2. Install (Run in PowerShell as Administrator)

```powershell
msiexec.exe /i wazuh-agent-4.7.5-1.msi /q `
  WAZUH_MANAGER="localhost" `
  WAZUH_REGISTRATION_SERVER="localhost" `
  WAZUH_AGENT_GROUP="default"
```

### 3. Start the Agent

```powershell
NET START WazuhSvc
```

The agent will enroll with the local Wazuh Manager and start sending
Windows Event Log data (login attempts, process creation, etc.).

---

## Option B: Docker Agent (Isolated Container)

Add this to `docker-compose.wazuh.yml` under `services:`:

```yaml
wazuh.agent:
  image: wazuh/wazuh-agent:4.7.5
  hostname: wazuh.agent
  environment:
    WAZUH_SERVER: wazuh.manager
    WAZUH_AGENT_NAME: docker-agent
  depends_on:
    - wazuh.manager
```

---

## Option C: Log Injection (No Agent, Realistic Alerts)

Inject log lines directly into the Wazuh Manager to trigger detection rules:

```bash
# Simulate multiple SSH failures (triggers rule 5551, level 10)
docker exec socexplain-wazuh.manager-1 bash -c '
for i in $(seq 1 10); do
  echo "Mar 15 02:1${i}:00 CORP-DC01 sshd[1234]: Failed password for j.morrison from 185.220.101.47 port 22 ssh2" \
    >> /var/ossec/logs/archives/archives.log
done
'
```

---

## Enabling Sysmon (Best Endpoint Visibility)

For rich endpoint log data (process creation, file writes, registry changes),
install Sysmon on Windows:

```powershell
# Download Sysmon
Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile Sysmon.zip
Expand-Archive Sysmon.zip

# Install with default config
.\Sysmon\Sysmon64.exe -accepteula -i
```

Wazuh automatically collects Sysmon events via the Windows Event Log channel.

---

## Verifying the Integration

1. Start Wazuh stack: `docker compose -f docker-compose.wazuh.yml up -d`
2. Install integrator: `bash wazuh/install-integrator.sh`
3. Open SocExplain UI → **Live** tab
4. Generate an alert (SSH failure, Windows login failure, etc.)
5. Watch the alert appear in the Live panel
6. Click **Investigate** to start AI-powered analysis against real Wazuh logs
