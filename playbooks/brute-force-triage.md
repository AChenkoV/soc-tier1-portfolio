# Playbook — Brute Force / Password Spraying Triage

## Intake
Capture alert ID, source IP, destination, target accounts, event count, time range, and detection rule version.

## Validate
1. Inspect Windows 4625 / Linux sshd failures and confirm event completeness.
2. Group by source, account, destination, and interval.
3. Distinguish one-account brute force from multi-account spraying.
4. Check successful logons (Windows 4624 / Linux Accepted events) and logon method.
5. Validate VPN, NAT, jump host, scanner, and service-account context.
6. Check account privilege, MFA/IdP events, and post-authentication activity.

## Severity guidance
- Low: small isolated burst, no success, known user context.
- Medium: sustained failures or multiple accounts, unknown source.
- High: suspicious success, privileged account, MFA fatigue, or follow-on activity.
- Critical: confirmed compromise with broad impact or active lateral movement, per local policy.

## Response boundaries
Escalate suspicious success and privileged-account targeting. Do not block IPs, disable accounts, or reset credentials without authorization. Preserve evidence and note timezone.