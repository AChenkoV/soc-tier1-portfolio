# Candidate Brief — A. ChenkoV

**Target roles:** Junior SOC Analyst · SOC Tier 1 Analyst · Security Operations Analyst  
**Location:** Odesa, Ukraine · Open to remote opportunities  
**Portfolio:** [SOC Tier 1 Analyst Portfolio](https://github.com/AChenkoV/soc-tier1-portfolio)  
**Contact:** [Telegram @A_ChenkoV](https://t.me/A_ChenkoV)

## Candidate summary

Entry-level SOC analyst candidate building practical blue-team skills through documented, reproducible learning exercises. The portfolio focuses on alert validation, Windows/Linux authentication telemetry, phishing triage, network investigation, IOC enrichment, detection logic, and incident documentation.

The work emphasizes a repeatable analyst method: validate the alert, correlate independent evidence, assess confidence and impact, document a defensible disposition, and escalate according to procedure.

**Integrity note:** case studies and included event records are synthetic training material. They are not production incidents or commercial SOC experience.

## Selected evidence

| Artifact | Demonstrated workflow |
|---|---|
| [Reproducible authentication triage case](./projects/auth-triage/README.md) | Offline Python analysis of synthetic Windows events, time-window signals, tests, timeline, and escalation rationale |
| [Nine incident case studies](./incident-reports/) | Triage, evidence requirements, benign alternatives, confidence, and escalation |
| [SOC lab architecture](./lab/architecture.md) | Endpoint telemetry and SIEM reference design |
| [Sigma detections](./detection-rules/sigma/) | Windows process and authentication event logic; target-engine validation pending |
| [Wazuh XML](./detection-rules/wazuh/local_rules.xml) | Rule structure; runtime validation pending |
| [Splunk SPL](./detection-rules/splunk/failed_logons.spl) / [Sentinel KQL](./detection-rules/kql/failed_logons.kql) | Query examples requiring environment schema validation |
| [Python IOC enrichment](./automation-scripts/soc_auto_triage.py) | API requests, local hashing, validation, privacy boundaries, and mocked tests |
| [Tier 1 playbooks](./playbooks/) | Ransomware, phishing, brute force, suspicious PowerShell |
| [Skills matrix](./docs/skills-matrix.md) | Honest distinction between demonstrated and learning areas |

## Technical focus

- **Windows:** Security Event IDs 4624/4625, Sysmon process telemetry, process lineage concepts.
- **Linux:** authentication-log review concepts.
- **Network:** DNS, HTTP/TLS metadata, PCAP investigation workflow.
- **Email:** header review, SPF/DKIM/DMARC context, safe attachment handling.
- **Detection:** Sigma, introductory Wazuh XML, SPL and KQL examples.
- **Threat intelligence:** VirusTotal and AbuseIPDB enrichment concepts.
- **Automation:** Python, REST APIs, JSON/JSONL, input validation, unit testing.
- **Operations:** evidence preservation, UTC timelines, confidence assessment, escalation notes.

## Working approach

A case note should capture alert source, affected asset and identity, time window, relevant evidence, alternative explanations, enrichment source and lookup time, confidence, impact, recommended actions, and escalation rationale.

Tier 1 actions must follow the organization's playbooks and authorization boundaries. Containment, account disablement, password resets, and blocking decisions are not assumed to be independently authorized.

## Short cover-letter template

Dear Hiring Team,

I am applying for the Junior SOC Analyst / SOC Tier 1 Analyst position. I am developing practical blue-team capabilities through structured learning exercises covering alert triage, Windows telemetry, phishing analysis, network investigation, threat-intelligence enrichment, and detection engineering.

My portfolio contains reproducible training projects, documented investigation scenarios, analyst playbooks, detection examples, and Python utilities. Each case study explains the evidence, alternative explanations, limitations, and escalation criteria. The scenarios are clearly identified as simulated training work.

I would welcome the opportunity to discuss how my analytical approach, documentation discipline, and commitment to continuous learning could support your security operations team.

Kind regards,  
**A. ChenkoV**

## Before an interview

- Be ready to explain each event ID, query, detection condition, and limitation.
- Add education, certifications, language proficiency, and employment history only when accurate.
- Do not describe synthetic scenarios as real incidents.
- Mark tools as deployed only after a reproducible lab run and genuine evidence have been added.
