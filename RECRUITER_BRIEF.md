# Candidate Brief — A. ChenkoV

**Target roles:** Junior SOC Analyst · SOC Tier 1 Analyst · Security Operations Analyst  
**Location:** Odesa, Ukraine · Open to remote opportunities  
**Portfolio:** [GitHub — SOC Tier 1 Analyst Portfolio](https://github.com/AChenkoV/soc-tier1-portfolio)  
**Contact:** Telegram [@A_ChenkoV](https://t.me/A_ChenkoV) *(verify this handle is current before sending)*

## Professional summary

Entry-level SOC analyst candidate developing practical blue-team skills through documented, reproducible lab exercises. The portfolio focuses on alert triage, Windows Security and Sysmon telemetry, phishing investigation, network traffic analysis, threat-intelligence enrichment, Sigma detection logic, and incident-response documentation.

The work emphasizes a repeatable analyst method: validate the alert, correlate evidence, assess confidence and impact, document the disposition, and escalate when required. All case studies are explicitly presented as simulated training scenarios—not commercial employment experience or production incident response.

## Technical areas demonstrated

- **Endpoint and logs:** Windows Security Event IDs 4624/4625, Sysmon process telemetry, Linux authentication-log concepts.
- **Triage and investigation:** alert validation, event correlation, process lineage, timeline construction, false-positive assessment.
- **Email security:** header and authentication review, safe attachment handling, execution-scope checks.
- **Network analysis:** DNS/HTTP/TLS metadata, PCAP review workflow, connection periodicity.
- **Threat intelligence:** VirusTotal SHA-256 and AbuseIPDB public-IP enrichment.
- **Detection engineering:** Sigma YAML, ATT&CK mapping discipline, false-positive tuning considerations.
- **Automation:** Python CLI, REST API requests, input validation, timeouts, environment-based secrets, unit tests.

## Selected portfolio work

| Project | Evidence of practical workflow |
|---|---|
| [RDP authentication investigation](./incident-reports/01-rdp-bruteforce-sysmon.md) | Failed/successful logon correlation and escalation logic |
| [Phishing/VBA investigation](./incident-reports/02-phishing-vba-dropper.md) | Safe email and attachment triage |
| [Possible C2 investigation](./incident-reports/03-c2-beaconing-wireshark.md) | Network periodicity and endpoint correlation |
| [Encoded PowerShell false positive](./incident-reports/04-false-positive-admin-script.md) | Business-context validation and narrow detection tuning |
| [Ransomware Tier 1 SOP](./playbooks/SOP-01-ransomware-triage.md) | Evidence preservation and authorization-aware escalation |
| [Sigma detection rule](./detection-rules/sigma_encoded_powershell.yml) | Experimental Windows process-creation detection |
| [Python IOC utility](./automation-scripts/soc_auto_triage.py) | API enrichment with explicit handling of unknown results |

## Working approach

I aim to produce concise case notes containing the alert summary, affected asset, UTC timeline, evidence, enrichment sources, confidence, impact, recommended action, and escalation rationale. I understand that Tier 1 analysts must follow approved playbooks and must not take disruptive containment actions without the required authorization.

## Cover letter template

Dear Hiring Team,

I am applying for the Junior SOC Analyst / SOC Tier 1 Analyst position. I am developing practical blue-team capabilities through hands-on lab exercises covering alert triage, Windows telemetry, phishing analysis, network investigation, IOC enrichment, and detection engineering.

My portfolio includes documented investigation scenarios, a ransomware triage playbook, a Sigma detection rule, and a Python IOC-enrichment utility. Each case study explains the evidence considered, the limitations of the available telemetry, and the reasoning behind the triage outcome. The scenarios are clearly identified as simulated lab work rather than production incidents.

I would welcome the opportunity to discuss how my analytical approach, documentation habits, and commitment to continuous learning could support your security operations team.

Kind regards,  
**A. ChenkoV**

---

## Before applying

- Confirm the Telegram username and add a professional email address if you want recruiters to contact you directly.
- Add education, certifications, language proficiency, and employment history only when accurate.
- Be prepared to explain each listed tool, event ID, detection condition, and limitation in a technical interview.
- Do not describe simulated scenarios as real incidents or claim production experience that you have not had.
