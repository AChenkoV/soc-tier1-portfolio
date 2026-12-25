# SOC Tier 1 Technical Interview Lab

A self-assessment pack for Junior SOC / Tier 1 candidates. It is not a certification. Complete it without AI assistance first, then review gaps. Scenarios are synthetic.

**Suggested time:** 75–90 minutes. Explain your reasoning aloud. Do not claim certainty when evidence is incomplete.

## Exercise 1 — Windows authentication

Synthetic events:

| Time (UTC) | Event ID | User | Source IP | Logon type | Result |
|---|---:|---|---|---:|---|
| 09:10:00 | 4625 | analyst.a | 203.0.113.44 | 10 | Failure |
| 09:10:18 | 4625 | analyst.b | 203.0.113.44 | 10 | Failure |
| 09:10:41 | 4625 | analyst.c | 203.0.113.44 | 10 | Failure |
| 09:11:05 | 4625 | analyst.d | 203.0.113.44 | 10 | Failure |
| 09:11:28 | 4625 | analyst.a | 203.0.113.44 | 10 | Failure |
| 09:12:05 | 4624 | analyst.d | 203.0.113.44 | 10 | Success |

Answer:
1. What do 4624 and 4625 represent?
2. What does LogonType 10 indicate?
3. What pattern is suggested by failures against multiple users?
4. Does the later success prove compromise? Why not?
5. Name five corroborating evidence sources you would request.
6. What would make you escalate immediately?
7. Which response actions require authorization?

**Expected reasoning:** suspicious pattern consistent with possible password spraying followed by a same-source success. It does not establish actor identity, causation, or compromise. Validate source ownership, VPN/NAT, account context, endpoint telemetry, and whether the success was expected.

## Exercise 2 — SPL

Assume fields EventCode, src_ip, user, and _time. Write a query to count failures by source and user, sort descending, and show 20 rows.

One acceptable starting point:

~~~spl
index=windows EventCode=4625
| stats count as failures by src_ip user
| sort - failures
| head 20
~~~

Explain which index and fields must be confirmed in the target Splunk environment.

## Exercise 3 — KQL

Assume Sentinel table SecurityEvent and columns EventID, IpAddress, TargetUserName.

~~~kusto
SecurityEvent
| where EventID == 4625
| summarize Failures=count() by IpAddress, TargetUserName
| sort by Failures desc
| take 20
~~~

Explain table, column, workspace, time-range, and ingestion assumptions. Verify the actual schema before relying on it.

## Exercise 4 — IOC enrichment

A reputation provider returns no report for a SHA-256 hash.

- Is the file clean? No conclusion can be drawn from a missing report.
- What else is needed? Origin, signer, prevalence, endpoint behavior, authorized sandbox results, related telemetry.
- What privacy concern exists? Submitting a hash discloses that indicator to the third-party provider.

Run the local tests for the IOC enrichment tool and explain how external HTTP requests are mocked.

## Exercise 5 — Ticket writing

Use the [SOC ticket template](./SOC-TICKET-TEMPLATE.md) to document Exercise 1. Include summary, severity rationale, UTC timeline, facts vs interpretation, three benign explanations, confidence, missing evidence, escalation request, and approval boundaries.

## Exercise 6 — Detection review

Open a Sigma rule in detection-rules/sigma and explain:
- logsource and field assumptions;
- condition and threshold;
- positive and negative test events;
- likely false positives;
- target-engine validation;
- how to measure alert quality after deployment.

## Scoring rubric

| Area | Points |
|---|---:|
| Windows authentication concepts | 20 |
| Evidence correlation and uncertainty | 20 |
| SPL / KQL fundamentals | 15 |
| Ticket quality and escalation | 15 |
| IOC and privacy reasoning | 10 |
| Detection logic and false positives | 10 |
| Communication and role boundaries | 10 |
| **Total** | **100** |

Suggested self-assessment only: 85–100 strong junior-screen fundamentals; 70–84 plausible junior foundation with gaps; 50–69 more guided practice needed; below 50 revisit fundamentals. These are not hiring thresholds or externally verified credentials.

## Rehearse aloud

- “Here is what I know, what I do not know, and the next evidence I need.”
- “This is suspicious, but current telemetry does not prove compromise.”
- “I would preserve evidence and escalate; I would not isolate or disable anything without authorization.”
- “This query assumes these fields exist; I would verify the schema first.”
