# Incident Report 02 — Suspected Phishing Email with Office Macro

> **Exercise type:** Simulated lab scenario · **Status:** Training artifact, not a real incident

## 1. Alert summary

| Field | Value |
|---|---|
| Case | LAB-SOC-002 |
| Alert | User-reported suspicious email / attachment |
| Priority | Medium; raise if execution or credential theft is evidenced |
| Initial disposition | Suspicious email — triage |
| ATT&CK | T1566.001 (Spearphishing Attachment); T1059.005 (Visual Basic), only if macro execution is confirmed |

## 2. Safe handling

- Do not open the attachment on a production workstation.
- Preserve the original message as an `.eml` or approved forensic export.
- Calculate a hash of the attachment in an isolated analysis environment.
- Do not upload confidential files to public scanning services without authorization.
- Disable active content in the analysis environment and use snapshots.

## 3. Triage checklist

1. Inspect `From`, `Reply-To`, `Return-Path`, `Received`, `Message-ID`, and authentication results.
2. Review SPF, DKIM, and DMARC results in context; passing authentication does not guarantee benign content.
3. Extract URLs without visiting them. Defang indicators in notes (`hxxps://`, `[.]`).
4. Identify attachment type by file signature, not filename alone.
5. For Office documents, inspect macro presence and behavior with approved static-analysis tools (for example, `olevba`) in an isolated environment.
6. Review endpoint telemetry for document-process child processes, script interpreters, dropped files, persistence, and outbound connections.
7. Enrich hashes and domains using approved threat-intelligence sources.
8. Determine scope: recipients, clicks, attachment opens, execution, and related endpoint alerts.

## 4. Evidence table template

| Evidence | Observation | Source / timestamp |
|---|---|---|
| Sender / Reply-To | To be populated from sample message | Email headers |
| SPF / DKIM / DMARC | To be populated; retain raw result | Authentication headers |
| Attachment SHA-256 | To be calculated | Isolated analysis host |
| Macro behavior | To be established; presence alone is not execution | Static analysis |
| Endpoint execution | To be correlated | EDR / Sysmon |
| Network indicators | To be correlated | DNS / proxy / firewall |

## 5. Decision

**Verdict:** Inconclusive until a sample message and endpoint evidence are reviewed. A macro-enabled file alone is not proof of malware or execution.

Escalate when the user executed the file, a suspicious child process was created, credentials may have been exposed, or malicious network activity is observed. Follow the organization's approved process for mailbox purge, endpoint isolation, password reset, and evidence preservation.

## 6. Closure notes

Document affected users, message identifiers, hashes, URLs, execution evidence, scope, confidence, actions taken by authorized teams, and residual risk. Keep all indicators defanged in public portfolio material.
