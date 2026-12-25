# Incident Report 05 — Suspected Account Compromise

> **SIMULATED LAB** · Synthetic observations only · Not a production incident.

| Field | Assessment |
|---|---|
| Case ID | LAB-SOC-005 |
| Alert | Failed logons followed by a successful authentication |
| Severity | High if the success is confirmed unauthorized; otherwise Medium pending validation |
| Verdict | Inconclusive in this exercise until identity and source context are confirmed |
| Confidence | Low |
| Escalation | Tier 2 / identity team if suspicious success or privileged account is validated |
| Data sources | Windows Security 4625, 4624, 4672 where available; VPN/IdP logs |

## Executive summary
A synthetic sequence models repeated authentication failures followed by a successful logon. The analyst must verify whether the successful event is related to the failed attempts and whether the source, account, and logon type are legitimate.

## Synthetic evidence (documentation-only)
```text
2026-01-14T09:10:00Z EventID=4625 user=lab.user source=203.0.113.44
2026-01-14T09:10:12Z EventID=4625 user=lab.user source=203.0.113.44
2026-01-14T09:11:03Z EventID=4624 user=lab.user source=203.0.113.44 logon_type=10
```
203.0.113.0/24 is reserved for documentation. These lines are not captured logs.

## Tier 1 analysis
1. Validate event host, timestamp, timezone, account SID, source address, and logon type.
2. Correlate 4625 and 4624 by account, source, destination, and a defensible time window.
3. Check whether the source belongs to VPN, corporate egress, jump host, or approved remote access.
4. Check account privilege and whether 4672 or other privileged activity followed.
5. Review subsequent process, share, remote-service, and network activity.
6. Ask the identity owner to validate expected user activity through the approved channel.
7. Preserve original event records and query details.

## Timeline
All timestamps above are synthetic and illustrative. No real system clock was queried.

## False-positive assessment
Possible causes include a user mistyping a password, stale saved credentials, VPN address reuse, service misconfiguration, or an approved administrator session. A successful logon after failures is not alone proof of compromise.

## Recommended actions
- Escalate promptly if user denies the activity, a privileged account is involved, or suspicious follow-on activity exists.
- Request identity team to apply approved session revocation/password reset/MFA review.
- Do not disable accounts or isolate hosts without authority and impact assessment.
- Search for the same source/account pattern across the environment.

## Lessons and limitations
The synthetic sample omits domain controller topology, IdP context, endpoint process telemetry, and asset criticality. Final disposition cannot be made from this evidence alone.