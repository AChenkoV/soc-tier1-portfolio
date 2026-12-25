# Incident Report 01 — Suspected RDP Password Spraying / Brute Force

> **Exercise type:** Simulated lab scenario · **Status:** Training artifact, not a real incident

## 1. Alert summary

| Field | Value |
|---|---|
| Case | LAB-SOC-001 |
| Alert | Repeated failed remote logons |
| Priority | Medium pending validation |
| Initial disposition | Suspicious activity — investigate |
| ATT&CK | T1110 (Brute Force); T1021.001 (Remote Desktop Protocol), only if RDP use is confirmed |

An endpoint or domain controller reports a burst of failed authentication attempts against one or more accounts. The analyst must determine whether the pattern is user error, a misconfigured service, password spraying, or targeted brute force.

## 2. Evidence to collect

- Windows Security Event ID **4625**: failed logon; review `LogonType`, `IpAddress`, `TargetUserName`, `Status`, and `SubStatus`.
- Event ID **4624**: successful logon; correlate account, source address, logon type, and timestamp.
- For RDP, validate logon type **10** where present; do not infer RDP from failed logons alone.
- Review relevant Terminal Services operational logs if available.
- Check endpoint telemetry and process/network context; Sysmon Event ID 1 is process creation, not proof of an RDP login.
- Normalize timestamps to UTC and preserve original timezone information.

## 3. Triage procedure

1. Confirm alert source, event completeness, host identity, and time window.
2. Group failures by source IP, target account, and time interval.
3. Look for breadth (many accounts from one source) versus depth (many guesses against one account).
4. Correlate any successful logon after failures. Verify logon type and source.
5. Enrich the source IP with approved reputation services. Treat reputation as context, not attribution.
6. Check whether the source belongs to VPN, jump-host, vulnerability scanner, or approved administration infrastructure.
7. Review account privilege, asset criticality, and evidence of subsequent activity.
8. Escalate if there is a successful suspicious logon, privileged-account targeting, lateral movement, or continuing attempts.

## 4. Example synthetic observations

The following are illustrative placeholders, not collected telemetry:

```text
2026-01-14T09:10:00Z 4625 user=analyst1 src=203.0.113.25 logon_type=10
2026-01-14T09:10:12Z 4625 user=analyst1 src=203.0.113.25 logon_type=10
2026-01-14T09:10:24Z 4625 user=finance1 src=203.0.113.25 logon_type=10
```

`203.0.113.0/24` is reserved for documentation; it is not a real threat indicator.

## 5. Assessment and response

**Provisional verdict:** Suspicious / inconclusive until successful authentication and source legitimacy are checked.

Recommended actions under the organization's playbook:
- Notify Tier 2 / incident response if a suspicious successful logon or privileged account is involved.
- Request identity-team validation of account lockouts and approved remote-access sources.
- Apply blocking or account-protection actions only with authorization.
- Preserve relevant event logs and case timestamps.

## 6. Case closure requirements

Record the event IDs and query window, source and destination assets, affected accounts, enrichment timestamps, analyst confidence, false-positive checks, containment owner, and escalation ticket. Do not label the event a confirmed compromise without supporting evidence.
