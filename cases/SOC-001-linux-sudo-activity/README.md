# SOC-001 — Linux sudo activity triage

> **Disposition:** Benign positive / authorized administrative activity  
> **Severity:** Low (source rule) · **Status:** Closed lab exercise  
> **Telemetry:** Wazuh 5.0.0 · Linux Mint 27 endpoint `soc-pc`

## Executive summary

Wazuh recorded four successful commands executed through `sudo` on the monitored endpoint. The commands were reviewed against the known lab build, agent-health verification, and temporary enrollment-token cleanup performed during this exercise.

The available records support a **benign administrative-activity** disposition. The generic ATT&CK mapping on the source rule is not evidence that the activity was malicious. No confirmed security impact was identified in these four events.

This is a real-telemetry lab exercise, not a production incident, customer engagement, or full endpoint compromise assessment.

## Environment and scope

| Field | Observed value |
|---|---|
| SIEM | Wazuh 5.0.0, self-hosted Docker single-node |
| Endpoint | `soc-pc` |
| OS | Linux Mint 27 (Adrien), x86_64 |
| Agent | `001`, version `v5.0.0` |
| Event integration | `system-auth` |
| Source location | `journald` |
| Executing user | `amosoc` |
| Effective user | `root` |
| Events reviewed | 4 successful sudo events |

Only the four supplied findings were in scope. No claim is made about unreviewed telemetry, persistence, malware absence, or overall host integrity.

## Alert and detection context

All four records shared:

- Rule title: `Sudo command executed - amosoc`
- Rule ID: `f8564539-588a-50aa-8c25-99bcba397629`
- Rule level: `low`
- `event.action=sudo`
- `event.category=authentication, process`
- `event.dataset=system-auth`
- `event.outcome=success`
- MITRE ATT&CK: `TA0004` / `T1548` / `T1548.003`

**Analyst interpretation:** the ATT&CK labels describe the behavior category matched by the rule. A sudo event is not automatically malicious; intent and risk must be assessed using command, identity, endpoint, timing, and operational context.

## Event timeline

Dashboard timestamps are reproduced as displayed in the supplied evidence. The dashboard display and the original journal/syslog timestamps appear to use different time representations; do not treat them as UTC-normalized without confirming the source timezone.

| Dashboard timestamp | Command | Result | Analyst interpretation |
|---|---|---|---|
| 2026-12-25 17:53:21 | `grep ^status /var/ossec/var/run/wazuh-agentd.state` | Success | Read agent connection state |
| 2026-12-25 17:54:12 | `systemctl is-active wazuh-agent` | Success | Check agent service state |
| 2026-12-25 17:54:12 | `systemctl status wazuh-agent --no-pager` | Success | Inspect agent service diagnostics |
| 2026-12-25 17:54:22 | `rm -f /root/wazuh-token` | Success | Remove temporary enrollment-token file |

Machine-readable version: [event-timeline.csv](event-timeline.csv).

## Investigation and triage

1. **Validate the alert:** confirmed the source rule, low severity, event dataset, and successful outcome.
2. **Scope the asset:** confirmed hostname `soc-pc` and Wazuh agent ID `001`.
3. **Review identity context:** the commands were run by `amosoc` with effective user `root`.
4. **Inspect command lines:** each command maps to an observable lab-administration task.
5. **Correlate sequence:** agent-state checks and service diagnostics align with validation of the newly enrolled endpoint; token-file removal aligns with post-enrollment cleanup.
6. **Assess ATT&CK carefully:** the rule mapping to privilege escalation is a behavioral classification, not proof of abuse.
7. **Record disposition and limits:** no malicious intent or impact was established from the four records.

## Analyst verdict

**Classification:** Benign positive — authorized administrative activity.

**Confidence:** Moderate, bounded by the four records and the known lab workflow. The command lines and timing are consistent with the setup sequence, but this small event set is not sufficient to certify the endpoint as clean.

**Impact:** No confirmed security impact in the reviewed records.

**Escalation:** Not required for this lab exercise. In a production environment, confirm the change was authorized and correlate with surrounding authentication, process, and endpoint telemetry before closure.

**Recommended closure note:** “Reviewed four successful sudo events on `soc-pc`. Commands correspond to Wazuh agent-state/service verification and cleanup of the temporary enrollment-token file during authorized lab setup. No malicious behavior was established in the reviewed scope. Closed as benign administrative activity.”

## What would change the verdict?

Escalate for further investigation if any of the following are found:

- The user denies executing the commands or the activity falls outside an approved change window.
- The command line contains unexpected download, execution, persistence, account, or security-control changes.
- Similar privileged activity appears from an unknown account, unusual parent process, or unexpected remote session.
- Correlated authentication failures, new accounts, suspicious processes, or outbound connections provide additional evidence.
- The token file is found to have been exposed, copied, or used outside the intended enrollment workflow.

## Lessons learned

- Triage the actual command and operational context, not just the alert title.
- Successful privileged execution is a useful audit signal, not an automatic incident.
- ATT&CK mapping supports classification; it does not establish intent.
- Preserve exact timestamps and timezone provenance when building a timeline.
- Keep conclusions proportional to the evidence and explicitly state scope.

## Evidence and reproducibility

See [evidence/README.md](evidence/README.md) for the evidence inventory. The companion ZIP prepared from the lab session contains the supplied dashboard screenshots. The text evidence and event details are documented here; screenshots should be added to this folder when binary upload is available.

## Portfolio integrity statement

This case uses genuine telemetry from the author's self-hosted training lab. It is not a real-world breach, customer incident, paid SOC engagement, or claim of production security operations experience.
