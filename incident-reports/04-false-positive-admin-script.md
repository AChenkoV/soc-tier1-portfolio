# Incident Report 04 — Encoded PowerShell from Approved Administration Tool

> **Exercise type:** Simulated false-positive case · **Status:** Training artifact, not a real incident

## 1. Alert summary

| Field | Value |
|---|---|
| Case | LAB-SOC-004 |
| Alert | PowerShell launched with an encoded command |
| Priority | Medium until validated |
| Proposed disposition | Benign positive / false positive only after verification |
| ATT&CK | T1059.001 (PowerShell) describes the technique, not malicious intent |

## 2. Scenario

A detection fires on `powershell.exe` with `-EncodedCommand`. The process appears to originate from an endpoint-management agent during an approved maintenance window. This context is a hypothesis to test, not a reason to suppress the alert automatically.

## 3. Validation checklist

- Confirm the parent process path, signer, file hash, and process tree.
- Confirm the endpoint-management job/change ticket and maintenance window with IT.
- Decode the Base64 command in a safe environment; determine the expected encoding and inspect the decoded script.
- Validate script signature and hash against an independently trusted internal repository.
- Review user context, host role, execution time, network connections, and file/registry changes.
- Search for the same command and hash across endpoints.
- Confirm that the observed activity matches the approved deployment exactly.

## 4. Example context (fictional)

```text
Host: LAB-WIN-11
Parent: C:\Windows\CCM\CcmExec.exe
Child: powershell.exe -EncodedCommand <REDACTED>
User: NT AUTHORITY\SYSTEM
Change: CHG-LAB-000 (fictional)
```

A parent process name alone is not proof of legitimacy; attackers can abuse trusted binaries and management tools.

## 5. Disposition

Close as benign only if the change owner, signature/hash, decoded behavior, process lineage, and execution timing all match an approved activity. Otherwise keep the case open and escalate.

## 6. Detection tuning

Prefer narrow, auditable exceptions based on verified signer, exact script hash or managed deployment context, expected host group, and change window. Do not globally exclude all PowerShell launched by `CcmExec.exe`; that could hide abuse of the management agent. Retain telemetry and periodically review exclusions.
