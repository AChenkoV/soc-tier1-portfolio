# MITRE ATT&CK Coverage — Training Mapping

> Mapping is illustrative and conditional. A technique is not confirmed merely because a related alert exists.

| Technique | Name | Related artifact | Evidence needed before confirming |
|---|---|---|---|
| T1110 | Brute Force | Report 01 | Repeated authentication failures with source/account correlation |
| T1021.001 | Remote Desktop Protocol | Report 01 | Confirmed RDP logon context, such as relevant logon type and service evidence |
| T1566.001 | Spearphishing Attachment | Report 02 | Suspicious attachment delivered via phishing message |
| T1059.005 | Visual Basic | Report 02 | Macro/VBA execution evidence, not merely a macro-enabled file |
| T1059.001 | PowerShell | Reports 04, 06; Sigma rule | PowerShell process/script evidence; malicious intent requires more context |
| T1071.001 | Web Protocols | Report 03 | HTTP(S) application-layer C2 evidence |
| T1071.004 | DNS | Report 07 | DNS used as an application-layer communication channel |

## Coverage limitations
- This is a small Tier 1 learning set, not comprehensive ATT&CK coverage.
- No technique is marked “detected in production”.
- Detection logic and telemetry requirements vary by product and schema.
- Keep ATT&CK mappings narrow; avoid mapping solely from a process name or alert label.