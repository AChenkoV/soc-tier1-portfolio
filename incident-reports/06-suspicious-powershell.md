# Incident Report 06 — Suspicious PowerShell Process Activity

> **SIMULATED LAB** · Synthetic scenario · No payload execution performed.

| Field | Value |
|---|---|
| Case ID | LAB-SOC-006 |
| Severity | Medium pending process and script validation |
| Verdict | Inconclusive |
| Confidence | Low |
| Data sources | Sysmon Event ID 1, PowerShell 4104 if enabled, Windows Security 4688 |
| ATT&CK | T1059.001 PowerShell; technique mapping describes behavior, not intent |

## Executive summary
An alert identifies PowerShell launched with a hidden or encoded command-line option. These switches can be used by administrators and attackers. The command line alone is insufficient to determine intent.

## Evidence checklist
- Image path, original filename, signer, hash, parent process, parent command line.
- User, integrity level, host role, event timestamp and timezone.
- PowerShell script-block logging (4104) where policy and configuration allow.
- Network connections and DNS events around process start.
- File, registry, scheduled-task, and service changes.
- Approved change ticket, software deployment job, and script repository hash.

## Synthetic event
```json
{
  "EventID": 1,
  "UtcTime": "2026-01-14 10:15:30.000",
  "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "CommandLine": "powershell.exe -NoProfile -EncodedCommand <REDACTED>",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "User": "LAB\\analyst",
  "Note": "Fictional training record; command intentionally omitted."
}
```

## Investigation steps
1. Confirm the event source and whether command-line auditing is complete.
2. Validate parent-child lineage, signer, path, and prevalence.
3. Decode content only in an approved isolated analysis environment; do not execute it.
4. Inspect script content for download, credential access, persistence, defense evasion, and unusual child processes.
5. Correlate 4104 records and network telemetry.
6. Validate the business owner and approved change.
7. Search for matching hashes/commands on peer endpoints.

## Disposition
Escalate if the script is unapproved, retrieves remote content, accesses credentials, creates persistence, or produces unexplained network activity. Close as benign only when the exact script, signer/hash, host, user, parent, and change window are independently verified.

## Limitations
No real endpoint telemetry or script content is included. This is a procedure demonstration, not proof that a detection fired.