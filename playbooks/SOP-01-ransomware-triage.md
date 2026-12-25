# SOP-01 — Ransomware Alert: Tier 1 Triage and Escalation

**Document type:** Training playbook · **Alignment:** NIST incident-response lifecycle concepts (Preparation; Detection & Analysis; Containment, Eradication & Recovery; Post-Incident Activity)  
**Audience:** SOC Tier 1 · **Authority:** Follow local policy and incident commander direction

## 1. Purpose

Provide a repeatable first-response workflow for a suspected ransomware alert while preserving evidence and avoiding unauthorized disruptive actions.

## 2. Trigger conditions

Examples include mass file renames or writes, ransom-note creation, shadow-copy deletion attempts, suspicious encryption behavior, endpoint protection detections, or correlated alerts from multiple hosts.

A single signal is not sufficient to declare ransomware. Validate telemetry and correlate evidence.

## 3. Immediate triage

1. Acknowledge the alert and record case ID, detection source, first-seen time (UTC), host, user, and severity.
2. Validate asset identity, business criticality, user context, and telemetry health.
3. Review process tree, command line, signer, file paths, hashes, parent/child relationships, and recent logons.
4. Look for mass file modifications, suspicious script execution, backup/shadow-copy interference, lateral movement, and outbound connections.
5. Identify potentially affected hosts and shared resources using approved queries.
6. Preserve relevant EDR/SIEM events and volatile evidence according to policy.

## 4. Containment — authorization required

- **Do not** power off or reboot the endpoint unless the incident commander or approved playbook directs it.
- Request endpoint isolation through the authorized EDR workflow when indicators support active compromise.
- Coordinate with identity, network, IT operations, and business owners.
- Do not delete files, kill processes, disable accounts, or block broad network ranges without authorization.
- Protect backups and recovery infrastructure; do not access or modify backup systems outside assigned permissions.

## 5. Escalation criteria

Escalate immediately to Tier 2 / Incident Response when any of the following is present:

- Active encryption or destructive behavior is suspected.
- Multiple endpoints or servers are affected.
- A privileged account or critical business system is involved.
- Backup infrastructure, domain controllers, or shared storage may be impacted.
- Evidence suggests lateral movement, credential theft, or data exfiltration.
- The analyst cannot confidently determine scope or safely contain the activity.

## 6. Required case notes

| Field | Required information |
|---|---|
| Detection | Rule name, alert ID, source, timestamp |
| Scope | Hosts, users, shares, business services |
| Evidence | Process tree, hashes, event IDs, network indicators |
| Timeline | UTC timestamps with source timezone retained |
| Assessment | Confirmed / suspected / inconclusive, confidence and rationale |
| Actions | Who authorized each action, when, and result |
| Escalation | Recipient, ticket/reference, outstanding questions |

## 7. Recovery and post-incident

Tier 1 does not independently restore systems. Confirm that recovery is owned by authorized teams, that evidence retention requirements are met, and that the case records lessons learned and detection gaps.

## 8. References

- NIST SP 800-61 Rev. 2, *Computer Security Incident Handling Guide* (use the organization's currently adopted revision and policy).
- MITRE ATT&CK techniques should be mapped only when supported by observed behavior.
