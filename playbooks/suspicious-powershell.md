# Playbook — Suspicious PowerShell Triage

## Intake
Record host, user, alert ID, process GUID, image path, command line, parent process, and UTC timestamp.

## Validate
1. Confirm event source and process-creation telemetry.
2. Review parent-child process tree, signer, file hash, and image path.
3. Review PowerShell 4104 script-block events if enabled.
4. Decode encoded content only in an isolated approved environment; never execute it.
5. Look for download cradle, remote script retrieval, credential access, persistence, defense evasion, and unexpected child processes.
6. Correlate DNS, proxy, firewall, and EDR events.
7. Verify approved scripts and change tickets with the owner.

## Disposition
Encoded PowerShell is suspicious context, not proof of malicious intent. Close as benign only with independent validation of exact script, signer/hash, host, user, and change window.

## Escalation
Escalate unknown scripts, remote content retrieval, credential access, persistence, or suspicious network activity. Use narrow exclusions only after detection-owner review.