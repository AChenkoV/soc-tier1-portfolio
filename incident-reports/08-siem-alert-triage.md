# Incident Report 08 — SIEM Alert Validation and Disposition

> **SIMULATED LAB** · Analyst workflow exercise; no live SIEM alert is claimed.

| Field | Value |
|---|---|
| Case ID | LAB-SOC-008 |
| Alert | Multiple failed logons from a single source |
| Severity | Low to Medium based on volume, asset, and account context |
| Verdict | Benign Positive if approved scanner/change is independently verified; otherwise Inconclusive |
| Confidence | Medium only after source owner validation |
| Data sources | SIEM alert, Windows 4625, asset inventory, change calendar |

## Alert intake
Capture alert ID, rule name/version, first/last seen, source and destination, affected identity, event count, suppression state, and original query. Preserve raw events before changing filters.

## Validation workflow
1. Confirm the alert is not duplicated or stale.
2. Verify event timestamps and ingestion delay.
3. Check whether the host and account exist and are correctly enriched.
4. Compare activity with a baseline and peer systems.
5. Check approved scanners, scheduled tasks, change windows, and known service accounts.
6. Search for successful authentication or related endpoint activity.
7. Determine whether rule logic is too broad or fields are incorrectly mapped.
8. Record a disposition and rationale.

## Example disposition matrix

| Evidence | Disposition | Action |
|---|---|---|
| Approved scanner, matching change, expected targets | Benign Positive | Document scope; propose narrow tuning |
| Known user typo, no suspicious success, isolated | False Positive or benign activity per policy | Close with rationale |
| Unknown source and repeated failures | Inconclusive / suspicious | Continue investigation |
| Suspicious success plus privileged follow-on activity | True Positive suspected | Escalate immediately |

## Case note
```text
Alert ID: LAB-ALERT-008
Observed: Synthetic failed-logon burst
Validation: No real environment or scanner inventory available
Verdict: INCONCLUSIVE
Confidence: LOW
Escalation: Not applicable to synthetic example; in production follow local on-call policy
```

## Limitations
A real disposition requires raw events, source ownership, asset criticality, and change records. This report deliberately does not invent those facts.