# SOC Incident Ticket Template

Use for training and authorized operational work. Replace bracketed fields. Never invent evidence or publish sensitive data.

## 1. Ticket metadata

| Field | Value |
|---|---|
| Ticket ID | [ID or LAB-YYYYMMDD-##] |
| Alert / rule | [Name and ID] |
| Opened (UTC) | [YYYY-MM-DD HH:MM UTC] |
| Analyst | [Name / initials] |
| Severity | [Informational / Low / Medium / High / Critical] |
| Status | [New / In progress / Escalated / Monitoring / Closed] |
| SLA / due time | [Per policy] |
| Environment | [Lab / Production — only if true] |

## 2. Executive summary

**What happened:** [Factual summary.]

**Why it matters:** [Potential impact and affected service, user, or asset.]

**Assessment:** [True Positive / False Positive / Benign Positive / Inconclusive.]

**Confidence:** [Low / Medium / High] — [Evidence and limitations.]

## 3. Alert context

- Detection source and data source:
- Trigger condition / threshold:
- First seen and last seen (UTC):
- Hostname / asset ID:
- Username / identity:
- Source and destination IP / port:
- Process / file / URL / domain:
- Related alerts or tickets:

Use Unknown or Not available when a field is missing. Do not infer it.

## 4. Evidence and timeline

| Time (UTC) | Source | Observed event | Interpretation | Evidence reference |
|---|---|---|---|---|
| [Time] | [Log / EDR / SIEM] | [Fact] | [Meaning / uncertainty] | [Redacted reference] |

Separate observed facts from analyst interpretation. Preserve original timestamps and timezone context.

## 5. Investigation performed

- [ ] Validated alert source, rule, time range, and parsing.
- [ ] Identified affected asset and identity.
- [ ] Reviewed related authentication, process, and network telemetry.
- [ ] Checked asset/account criticality with an approved source.
- [ ] Considered VPN, NAT, shared egress, scanners, admin activity, service accounts.
- [ ] Reviewed threat-intelligence context where policy permits.
- [ ] Preserved evidence and recorded collection details.
- [ ] Checked related activity across hosts, accounts, and time ranges.

**Queries / commands executed:**

~~~text
[Paste query with secrets, personal data, and internal identifiers removed.]
~~~

## 6. Findings and alternatives

**Supporting evidence:**
- [Fact 1]
- [Fact 2]

**Evidence against / missing evidence:**
- [Missing log source, unconfirmed ownership, no endpoint corroboration, etc.]

**Benign explanations considered:**
- [Expected admin activity]
- [VPN / NAT / proxy]
- [User error / stale credentials]
- [Approved scanner / service account]
- [Other context]

## 7. Disposition

Choose one:
- **True Positive:** evidence supports malicious activity.
- **False Positive:** detection logic or data was incorrect for this event.
- **Benign Positive:** activity occurred and matched the detection, but was authorized/expected.
- **Inconclusive:** evidence is insufficient to decide.

**Rationale:** [Tie disposition to evidence; reputation scores alone are insufficient.]

## 8. Impact and severity

- Confidentiality:
- Integrity:
- Availability:
- Scope / affected assets or identities:
- Business criticality:
- Severity rationale:

Do not inflate severity solely because alert wording is alarming.

## 9. Actions and escalation

**Actions taken:** [Read-only investigation steps unless separately authorized.]

**Recommended next actions:** [Prioritized, specific, owner-aware actions.]

**Escalated to:** [Team / role / queue]

**Reason:** [Unresolved risk, required privileges, owner validation, or scope.]

**Authorization:** Account disablement, password reset, endpoint isolation, blocking, deletion, and evidence modification must follow approval and change-control procedures.

## 10. Closure / handover

- Final status:
- Closure reason:
- Outstanding questions:
- Next owner:
- Next review time (UTC):
- Related ticket / incident:
- Evidence retention location (approved system only):

## Analyst quality checklist

- [ ] Every factual claim has a source or is marked as an assumption.
- [ ] Timeline is UTC and ordered.
- [ ] Confidence is justified.
- [ ] Plausible benign explanations were considered.
- [ ] Scope and impact are not overstated.
- [ ] Queries are reproducible and secrets removed.
- [ ] Escalation requests a concrete decision or action.
- [ ] No unauthorized containment or remediation was performed.
