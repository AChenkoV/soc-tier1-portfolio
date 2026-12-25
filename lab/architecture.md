# SOC Home Lab — Architecture

> Status: reference design. This document describes a reproducible learning topology; it does not claim that the full stack is currently deployed.

## Objectives
- Collect Windows endpoint telemetry and Linux authentication events.
- Generate benign, controlled test events.
- Validate ingestion before interpreting detections.
- Investigate alerts with a UTC timeline and evidence references.
- Keep lab traffic isolated from production networks.

## Logical topology

```text
 Windows 10/11 VM                         Ubuntu VM
 Sysmon + Windows Security                auth.log / journald
          |                                    |
          +---------------+--------------------+
                          |
                 Wazuh Agent / Log shipper
                          |
                          v
                Wazuh Manager + Indexer
                          |
                          v
                Dashboard / Alert review
                          |
             +------------+-------------+
             |                          |
             v                          v
      Detection validation       Case documentation
      Sigma / Wazuh rules        Timeline / disposition
             |                          |
             +-------------+------------+
                           v
                  IOC enrichment utility
                  (manual, approved lookups)
```

## Components and responsibilities

| Component | Purpose | Evidence to capture |
|---|---|---|
| Windows endpoint | Security events and Sysmon process/network telemetry | Event Viewer export, Sysmon event |
| Linux endpoint | Authentication and service logs | Redacted auth.log/journal excerpt |
| Wazuh manager | Central collection and rule evaluation | Agent status, received event, alert |
| Wazuh indexer/dashboard | Search and alert review | Query, alert details, timestamp |
| Analyst workstation | Review, notes, enrichment | Query text, case record |

## Network and safety boundaries
- Use host-only or isolated virtual networking where practical.
- Do not expose management ports to the public internet.
- Use snapshots before testing and revert after exercises.
- Use synthetic accounts and non-sensitive test data.
- Never test against systems without explicit authorization.
- Do not upload private logs, customer data, or internal indicators to public services.

## Validation gates
1. Confirm endpoint clock and timezone.
2. Confirm the agent is enrolled and connected.
3. Generate one benign event.
4. Verify the raw event arrived before testing a rule.
5. Verify rule match and inspect the full event fields.
6. Test a benign/negative case to identify false positives.
7. Save redacted evidence and document exact versions/configuration.

## Current implementation boundary
The repository currently includes a local CyberChef Compose service and detection/documentation artifacts. A working Wazuh deployment, enrolled endpoints, and SIEM screenshots must be added only after the owner runs and verifies that lab.