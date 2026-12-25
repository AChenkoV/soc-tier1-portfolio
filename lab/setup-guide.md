# Lab Setup and Validation Guide

> Training guide only. The commands below are examples; adapt versions and resource sizing to the official vendor documentation.

## 1. Prerequisites
- A host with virtualization enabled.
- One Windows evaluation VM and one Ubuntu VM.
- At least 8 GB RAM available for a small two-VM exercise; a full SIEM stack may require more.
- Isolated virtual network and snapshots.
- No production credentials or customer data.

## 2. Start the existing local CyberChef service

```bash
cd lab-deployment
docker compose config
docker compose up -d
docker compose ps
```

Browse to http://127.0.0.1:8080. Confirm the service is bound to loopback. Stop it with `docker compose down`.

## 3. Wazuh deployment planning
Use the official Wazuh installation guide for the currently supported release. Do not copy old commands from third-party tutorials without checking compatibility.

Suggested sequence:
1. Select a supported single-node or distributed architecture.
2. Verify host requirements and free disk space.
3. Install manager, indexer, and dashboard using the official deployment method.
4. Restrict dashboard and agent ports to the isolated lab network.
5. Create an agent enrollment key using the official workflow.
6. Install the Windows/Linux agent using official packages.
7. Confirm the agent appears as active before generating test events.

Official documentation: https://documentation.wazuh.com/current/installation-guide/

## 4. Windows telemetry
- Install Sysmon from Microsoft Sysinternals.
- Apply a reviewed configuration appropriate for the lab.
- Confirm Sysmon service state.
- Confirm events are present in Event Viewer under Microsoft-Windows-Sysmon/Operational.
- Record the Sysmon version and configuration hash in the lab notes.

Official reference: https://learn.microsoft.com/sysinternals/downloads/sysmon

## 5. Linux telemetry
- Confirm authentication logging is enabled.
- Review /var/log/auth.log on Debian/Ubuntu or the relevant journal on the installed distribution.
- Do not publish real usernames, public IPs, or host identifiers.

## 6. Validation worksheet

| Check | Expected proof | Status |
|---|---|---|
| Windows agent active | Agent status in manager | Not yet evidenced |
| Linux agent active | Agent status in manager | Not yet evidenced |
| Windows event received | Raw event searchable | Not yet evidenced |
| Linux auth event received | Raw event searchable | Not yet evidenced |
| Detection rule matched | Alert with rule ID | Not yet evidenced |
| Benign control tested | No unexpected alert / documented reason | Not yet evidenced |
| Screenshot redacted | No secrets or personal data | Not yet evidenced |

## 7. Evidence capture
For each run, record date/time in UTC, software versions, exact test action, expected result, observed result, and screenshot filename. Redact usernames, hostnames, tokens, internal IPs, and organization names before publishing.

## 8. Cleanup
Stop services, revert VM snapshots where appropriate, remove test accounts, revoke temporary tokens, and confirm no test services remain exposed.