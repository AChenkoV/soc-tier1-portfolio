# Case study: RDP authentication burst with a correlated success

> **Exercise:** synthetic, reproducible training case. No production data or real compromise is claimed. All IPs are documentation-only addresses. Run locally; no API keys or external lookups are used.

## Executive disposition

**Disposition:** suspicious / inconclusive — escalate for identity and asset-owner validation under the local playbook.  
**Confidence:** medium that the pattern merits investigation; low that this evidence alone establishes compromise.

Five failed remote-interactive logons from one source targeted four accounts in 88 seconds. A successful logon from that source followed 37 seconds later. This is consistent with a possible password-spray pattern, but same-source correlation does not prove a common actor or causal relationship. No account disablement, host isolation, IP block, or password reset is performed by this exercise.

## Reproduce

From the repository root (Python 3.10+, standard library only):

```bash
python automation-scripts/analyze_auth_events.py sample-data/auth-triage-case.jsonl \
  --min-failures 3 --window-minutes 5 --min-distinct-users 3 \
  --success-lookback-minutes 10
python -m unittest discover -s tests -v
```

Expected output includes `POSSIBLE_PASSWORD_SPRAY` and `SUCCESS_AFTER_FAILURES_SAME_SOURCE` for `203.0.113.44`. The two-failure control pattern from `198.51.100.27` does not meet the threshold. These are triage signals, not incident verdicts.

## Evidence timeline (UTC)

| Time | Event | Account | Analyst interpretation |
|---|---:|---|---|
| 09:10:00 | 4625 | `svc-backup` | Failed remote-interactive logon |
| 09:10:18 | 4625 | `maria.ivanova` | Second target account |
| 09:10:41 | 4625 | `oleh.petrenko` | Third target account |
| 09:11:05 | 4625 | `finance.shared` | Fourth target account |
| 09:11:28 | 4625 | `maria.ivanova` | Fifth failure |
| 09:12:05 | 4624 | `finance.shared` | Success 37 seconds later; correlate, do not assume causation |
| 10:00:00–10:00:12 | 4625 × 2 | `lab.user` | Separate low-volume control pattern |

The primary source `203.0.113.44` is in TEST-NET-3; the control source `198.51.100.27` is in TEST-NET-2. Neither is a real IOC. The eight records are synthetic Windows Security examples; they do not include VPN/NAT ownership, identity-provider telemetry, endpoint process activity, or business context.

## Tier 1 triage

1. Validate raw event fields, host, UTC timestamps, source, target account, and LogonType.
2. Ask identity/network owners whether the source is a VPN, NAT gateway, jump host, scanner, or approved service.
3. Review the successful 4624 record, logon ID, authentication package, workstation, account status, and available MFA/IdP evidence.
4. Check account criticality and whether service/shared accounts should permit interactive logon.
5. Scope endpoint activity after the success: process creation, privileged group changes, remote services, unusual access, and related alerts.
6. Preserve raw events and escalate if ownership is unverified or follow-on behavior is suspicious.

## Detection hypotheses

- Possible password spraying (ATT&CK T1110.003): a hypothesis based on multiple accounts targeted from one source.
- Remote interactive logon (T1021.001): LogonType 10 supports an RDP investigation path; validate endpoint and Terminal Services telemetry before asserting the access path.
- Successful authentication after failures: prioritize validation, but it does not prove the failures caused or enabled the success.

## What would change the disposition?

Escalate with higher urgency if the success belongs to a privileged account, the source is unapproved, MFA was bypassed, or endpoint evidence shows suspicious follow-on activity. Consider benign activity only after an accountable owner confirms the source, user action, change record, and timing. If telemetry is incomplete, retain an inconclusive disposition.

## Limitations

- Synthetic events and reserved documentation IP ranges only.
- The analyzer is offline JSONL processing, not a SIEM, EDR, identity platform, or streaming detector.
- Fixed windows can miss slow attacks and can create false positives on shared egress.
- No real account owner, source owner, business impact, or containment authority is represented.
- Sigma/SPL/KQL examples require target-product schema mapping and runtime validation.

## Interview discussion

Be prepared to reproduce the signals, explain LogonType 10, identify benign explanations (VPN/NAT, approved remote administration, mistyped credentials), explain same-source correlation limits, and state what evidence is required before declaring a true positive or taking containment action.
