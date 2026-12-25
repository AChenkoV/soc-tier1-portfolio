# 90-Day SOC Analyst Challenge — Tier 1 to Tier 2 foundations

> A structured practice plan, not a certification or a promise of employment. Use only synthetic data and systems you own or are authorized to test.

## How to use it

Suggested pace: 60–120 minutes per day, 5–6 days per week. Keep a daily journal with objective, commands/queries, evidence, result, limitations, and next step. Save a genuine artifact for each practical task. Do not mark a task complete until you have run and reviewed it yourself.

## Days 1–15 — Foundations and telemetry

| Day | Focus | Deliverable |
|---:|---|---|
| 1 | Lab safety | Scope, asset list, authorization boundary, data-handling rules |
| 2 | TCP/IP | Packet-path diagram; explain IP, ports, TCP, UDP |
| 3 | DNS | Analyze DNS query/response, TTL, NXDOMAIN patterns |
| 4 | HTTP/TLS | Explain status codes, SNI, certificates, encryption visibility limits |
| 5 | Linux CLI | grep, awk, sed, journalctl, permissions cheat sheet |
| 6 | Linux authentication | Parse failed/successful SSH events; UTC timeline |
| 7 | Review | Explain one network and one Linux event aloud |
| 8 | Windows logging | Identify channel, provider, Event ID, host, account |
| 9 | Event 4624 | Explain successful logon fields and LogonType |
| 10 | Event 4625 | Explain failed logon fields, status/substatus, possible causes |
| 11 | Sysmon | Analyze process creation and parent/child relationships |
| 12 | PowerShell logging | Explain script-block/process telemetry and visibility gaps |
| 13 | Windows timeline | Correlate 4625, 4624, process events; list alternatives |
| 14 | Evidence handling | Hash a sample log; record source, collection time, integrity |
| 15 | Checkpoint | One-page authentication triage report with confidence |

## Days 16–30 — SIEM and search

| Day | Focus | Deliverable |
|---:|---|---|
| 16 | SIEM concepts | Explain ingestion, parsing, normalization, indexing, retention |
| 17 | Wazuh architecture | Diagram manager, indexer, dashboard, agent; mark deployed vs planned |
| 18 | Wazuh rules | Explain rule ID, level, groups, if_sid, field matching |
| 19 | Wazuh validation | Validate XML; if lab exists, test a harmless controlled event |
| 20 | Splunk data model | Explain index, sourcetype, fields, time picker |
| 21 | SPL basics | Searches with search, stats, table, sort, dedup, timechart |
| 22 | SPL authentication | Count failed logons by source/account in a defined window |
| 23 | KQL basics | Practice where, project, summarize, bin, join |
| 24 | KQL authentication | Write aggregation; document table/column assumptions |
| 25 | Normalization | Map user, host, source IP, Event ID, timestamp across formats |
| 26 | Alert anatomy | Document rule, severity, trigger, entities, time range, source |
| 27 | False positives | List five benign explanations for an auth burst |
| 28 | Query tuning | Justify narrow exclusions and describe blind-spot risks |
| 29 | Search comparison | Implement one idea in SPL and KQL; note differences |
| 30 | Checkpoint | Query pack, sample data, expected result, analyst interpretation |

## Days 31–45 — Identity and endpoint triage

| Day | Focus | Deliverable |
|---:|---|---|
| 31 | Active Directory | Explain domain, DC, Kerberos, NTLM, LDAP, GPO |
| 32 | Kerberos | Describe TGT/TGS and relevant telemetry |
| 33 | Account context | Checklist for privileged, service, shared, disabled accounts |
| 34 | Password spraying | Distinguish spray, brute force, user error |
| 35 | RDP | Analyze LogonType 10 and correlated events; document uncertainty |
| 36 | Process trees | Interpret image, command line, parent, user, integrity level |
| 37 | PowerShell triage | Compare benign and suspicious-looking commands; encoded is not automatically malicious |
| 38 | Tasks and services | Identify persistence telemetry and legitimate admin explanations |
| 39 | Endpoint scope | Host/user/process/network scoping checklist |
| 40 | EDR concepts | Explain detection, prevention, isolation, live response, permissions |
| 41 | Identity incident | Synthetic account-compromise timeline and evidence matrix |
| 42 | Privilege context | Explain owner validation for admin/service activity |
| 43 | Detection validation | Positive, negative, and edge-case test events |
| 44 | Escalation | Concise escalation with impact, confidence, evidence, requested action |
| 45 | Checkpoint | Simulated identity incident ticket and handover |

## Days 46–60 — Detection engineering

| Day | Focus | Deliverable |
|---:|---|---|
| 46 | Sigma structure | Explain logsource, detection, condition, fields, modifiers |
| 47 | Authentication rule | Write/refine failed-logon burst logic and assumptions |
| 48 | Process rule | Create narrowly scoped process detection and benign alternatives |
| 49 | ATT&CK | Map only behavior supported by observed evidence |
| 50 | Rule testing | Positive and negative fixtures with expected outcomes |
| 51 | SPL translation | Implement detection; document field mappings |
| 52 | KQL translation | Implement detection; document table/column assumptions |
| 53 | Wazuh translation | Implement only with known event schema; otherwise label draft |
| 54 | Thresholds | Explain aggregation key, window, threshold, suppression trade-offs |
| 55 | Baseline | Describe normal admin/service activity and owner validation |
| 56 | False-positive review | Analyze benign activity and propose safe tuning |
| 57 | Metrics | Define precision, recall, alert volume, coverage, time-to-triage |
| 58 | Detection-as-code | Add metadata, version notes, tests, review checklist |
| 59 | Peer review | Critique blind spots, noisy logic, unsupported claims |
| 60 | Checkpoint | Rule, test events, query, rationale, limitations |

## Days 61–75 — Network triage and hunting

| Day | Focus | Deliverable |
|---:|---|---|
| 61 | Wireshark | Identify DNS, TCP, TLS, HTTP metadata in authorized PCAP |
| 62 | DNS investigation | Analyze query volume, NXDOMAIN, rare domains |
| 63 | Beaconing | Explain periodicity; regular traffic alone is not proof of C2 |
| 64 | TLS metadata | Document what encrypted traffic does and does not reveal |
| 65 | Suricata | Explain signatures, alerts, flow records, EVE JSON |
| 66 | EVE JSON | Parse sample events and write a triage note |
| 67 | Network scope | Correlate endpoints, DNS, source/destination, and time |
| 68 | IOC enrichment | Use public test indicators; record provider and lookup time |
| 69 | Threat hunting | Turn a hypothesis into data requirements and a query |
| 70 | Hunt validation | Search benign baseline; explain why no hit is not proof of absence |
| 71 | PCAP timeline | Build UTC timeline from benign or authorized capture |
| 72 | Communication | Write a concise non-technical stakeholder update |
| 73 | Evidence integrity | Hash collected files; record source, time, handling |
| 74 | Case review | Identify telemetry needed to raise confidence in an earlier case |
| 75 | Checkpoint | Reproducible network investigation with limitations |

## Days 76–90 — Automation, response, capstone

| Day | Focus | Deliverable |
|---:|---|---|
| 76 | Python parsing | Parse JSONL safely; handle malformed records and missing fields |
| 77 | Time handling | Normalize timezone-aware timestamps; test boundaries |
| 78 | IOC validation | Validate IPv4/IPv6 and SHA-256; classify non-public IPs |
| 79 | API safety | Timeouts, errors, rate limits, secret hygiene |
| 80 | Unit tests | Mock HTTP; test errors, no-report, empty and malformed responses |
| 81 | Automation limits | Explain why enrichment is not a verdict and containment needs approval |
| 82 | Incident response | Map triage through recovery to role boundaries |
| 83 | Ransomware tabletop | Safe tabletop; never execute malware |
| 84 | Phishing tabletop | Analyze sanitized headers/URLs and assess impact |
| 85 | Ticket quality | Complete ticket using the repository template |
| 86 | Shift handover | Handover with open questions, owners, deadlines, next actions |
| 87 | Capstone build | Correlate identity, endpoint, and network evidence |
| 88 | Capstone validation | Run tests, validate queries, document alternatives and limitations |
| 89 | Interview rehearsal | Explain capstone in five minutes without reading |
| 90 | Final review | Publish completed artifacts, genuine evidence, gaps, next steps |

## Progress checkpoints

| Checkpoint | Evidence required | Initial status |
|---|---|---|
| Day 15 | Windows/Linux/network triage report | Not started |
| Day 30 | SIEM query pack and schema notes | Not started |
| Day 45 | Identity incident ticket and handover | Not started |
| Day 60 | Detection rule with positive/negative tests | Not started |
| Day 75 | Reproducible network investigation | Not started |
| Day 90 | Capstone, test results, interview walkthrough | Not started |

## Interview-ready exit criteria

- Interpret common Windows authentication events and identify missing context.
- Write and explain basic SPL/KQL searches against a stated schema.
- Give at least three plausible benign explanations before concluding malicious activity.
- Produce a ticket with evidence, confidence, impact, and escalation rationale.
- Explain every script and test you claim as your work.
- State accurately which tools you deployed and which are only documented examples.

**Completion is demonstrated by your evidence, not by checking boxes.**
