# Skills Matrix — SOC Tier 1

This matrix describes evidence present in this repository. It is not a certification, employment history, or independent proficiency assessment. “Demonstrated” means the artifact can be run or inspected here; it does not imply production experience.

| Domain | Skill | Portfolio evidence | Status |
|---|---|---|---|
| Triage | Authentication parsing, time-window signals, success correlation | [Analyzer](../automation-scripts/analyze_auth_events.py), [case study](../projects/auth-triage/README.md), [synthetic JSONL](../sample-data/auth-triage-case.jsonl) | Implemented and tested against synthetic fixtures; not a production detector |
| Windows | Security 4624/4625, LogonType 10 | Case data and case note | Synthetic examples and documented workflow; no live enterprise telemetry |
| Linux | Failed password authentication events | Analyzer tests and sample JSONL | Parser exercise; no production monitoring claim |
| Investigation | Timeline, benign alternatives, confidence, escalation | Case study and incident reports 01–09 | Documented training cases; no customer incident response |
| Detection | Sigma YAML | detection-rules/sigma | Rule examples authored; target-engine validation pending |
| SIEM | Wazuh XML | lab docs / rules | Rule example; working Wazuh deployment not evidenced |
| SIEM | Splunk SPL / Sentinel KQL | query examples | Query examples; schema mapping and platform execution pending |
| Threat intel | VirusTotal / AbuseIPDB APIs | Python CLI and tests | Code and mocked tests; live lookups require keys and policy approval |
| Automation | Python, JSONL parsing, input validation, unit tests | automation-scripts and tests | Repository code with offline unit tests |
| Infrastructure | Docker Compose, GitHub Actions | lab-deployment, workflow | Reference setup; full SIEM runtime pending |
| CI | GitHub Actions | .github/workflows/validate.yml | Workflow configured; validation limited to its defined checks |
| Response | Evidence preservation, escalation | playbooks | Documented procedures; follow employer authority matrix |
| Network | DNS, HTTP/TLS metadata, PCAP triage | Reports 03 and 07 | Documented training workflow; no real PCAP analysis evidence |
| Email | Header, attachment, URL triage | Report 02 and phishing playbook | Procedure documented; no real email sample analyzed |
| Identity | Failed/successful authentication correlation, VPN/IdP context | Authentication case and reports 01/05 | Synthetic examples; no live IdP/Entra tenant demonstrated |
| Endpoint | Process lineage, suspicious PowerShell, malware alert triage | Cases 04, 06, 09 | Training cases; no deployed EDR console demonstrated |
| SIEM operations | Alert intake, rule validation, query tuning | Case 08 and detection examples | Workflow documented; no real SIEM deployment or query execution evidenced |
| Communication | UTC timelines, confidence, escalation notes | Case reports and investigation template | Written examples; English level and live shift-handover experience not supplied |
| Ticketing / shift work | SLA handling, case queues, handover | No operational ticketing artifact | Not evidenced; learn the employer's ticketing and on-call process |
| Cloud / identity platforms | Entra ID, cloud sign-ins, SaaS audit logs | No platform artifact | Not evidenced; learn if required by target vacancies |
| Candidate credentials | Education, certifications, language levels, work authorization | Not supplied in this repository | Add only accurately; no certification is implied |

## Interview honesty rule

Use “implemented” and “tested” only for the exact artifact and conditions a reviewer can reproduce. Say “learning” or “example” for tools/platforms that have not been run. Never describe synthetic cases as real incidents.

## Before applying

Run every project personally, verify each technical claim, and be able to explain or change the code. The current portfolio contains AI-assisted writing and code edits. Disclose that honestly if asked, and do not present generated work as independently authored without review and understanding.
