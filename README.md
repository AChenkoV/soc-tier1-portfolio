# SOC Tier 1 Analyst Portfolio | A. ChenkoV

[![Role](https://img.shields.io/badge/Role-SOC%20Tier%201-1f6feb)](https://github.com/AChenkoV)
[![Focus](https://img.shields.io/badge/Focus-Blue%20Team-0a7f5a)](https://github.com/AChenkoV)
[![Detection](https://img.shields.io/badge/Detection-Sigma-6f42c1)](./detection-rules/sigma_encoded_powershell.yml)
[![Automation](https://img.shields.io/badge/Automation-Python-3776ab)](./automation-scripts/soc_auto_triage.py)
[![Status](https://img.shields.io/badge/Portfolio-Lab%20Projects-orange)](#portfolio-scope)

**Junior SOC Analyst / SOC Tier 1 | Odesa, Ukraine | Remote opportunities**

> Recruiters: start with the [Recruiter Brief](./RECRUITER_BRIEF.md).  
> Contact: Telegram **@A_ChenkoV** — [t.me/A_ChenkoV](https://t.me/A_ChenkoV) *(confirm this username is yours before publishing).*

## Profile

Blue-team portfolio focused on the practical Tier 1 workflow: alert validation, event and process-log analysis, network investigation, IOC enrichment, detection logic, concise incident reporting, and escalation decisions.

This repository is a **training portfolio**. The scenarios and sample evidence are synthetic unless a project explicitly identifies independently verifiable evidence. Do not interpret lab exercises as employment history or production incident response.

## Skills demonstrated by the artifacts

| SOC workflow | Evidence in this repository |
|---|---|
| Alert triage | True-positive and false-positive investigation write-ups |
| Windows telemetry | Event ID interpretation, Sysmon process lineage, command-line review |
| Phishing triage | Sender/header review, URL and attachment handling, safe analysis workflow |
| Network analysis | DNS/HTTP metadata, periodicity, destination reputation, PCAP workflow |
| Threat intelligence | VirusTotal file-hash and AbuseIPDB IP enrichment |
| Detection engineering | Sigma rule for encoded PowerShell with tuning notes |
| Incident response | Ransomware triage checklist aligned to NIST incident-response principles |
| Automation | Python CLI with input validation, timeouts, API error handling, and tests-ready structure |

## Portfolio map

1. [RDP brute-force investigation](./incident-reports/01-rdp-bruteforce-sysmon.md)
2. [Phishing and VBA investigation](./incident-reports/02-phishing-vba-dropper.md)
3. [Possible C2 beaconing investigation](./incident-reports/03-c2-beaconing-wireshark.md)
4. [Administrative PowerShell false positive](./incident-reports/04-false-positive-admin-script.md)
5. [Ransomware triage SOP](./playbooks/SOP-01-ransomware-triage.md)
6. [Encoded PowerShell Sigma rule](./detection-rules/sigma_encoded_powershell.yml)
7. [IOC enrichment CLI](./automation-scripts/soc_auto_triage.py)
8. [Lab services](./lab-deployment/docker-compose.yml)

## Investigation method

For each alert, the intended analyst workflow is:

1. Validate alert context, asset criticality, user, timestamp, and telemetry quality.
2. Build a timeline and identify related authentication, process, file, DNS, and network events.
3. Enrich indicators using approved sources; record source, query time, and limitations.
4. Map observed behavior to MITRE ATT&CK only where evidence supports the mapping.
5. Decide whether the alert is a true positive, false positive, benign positive, or inconclusive.
6. Document evidence, confidence, impact, containment recommendation, and escalation rationale.

## Lab architecture

```text
Windows endpoint + Sysmon       Linux endpoint + auth logs
            \\                         /
             \\                       /
              --> SIEM / log analysis
                       |
                Alert validation
                       |
          +------------+-------------+
          |                          |
   Threat intelligence          Network review
   VT / AbuseIPDB               Wireshark / PCAP
          |                          |
          +------------+-------------+
                       |
             Case notes & escalation
                       |
             Python IOC enrichment
```

The Compose file provides an optional local CyberChef service for safe, offline transformation and decoding exercises. It is not a complete enterprise SOC stack.

## Run the IOC enrichment tool

```bash
cd automation-scripts
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt

export ABUSEIPDB_API_KEY="your_key" # PowerShell: $env:ABUSEIPDB_API_KEY="..."
export VT_API_KEY="your_key"        # PowerShell: $env:VT_API_KEY="..."

python soc_auto_triage.py 8.8.8.8
python soc_auto_triage.py <64-character-sha256>
python soc_auto_triage.py ./sample.bin
```

**Privacy note:** Hash and IP lookups disclose indicators to third-party services. Do not submit confidential, personal, customer, or otherwise restricted indicators unless policy permits it. Never commit API keys.

## Quality and limitations

- Reputation results are enrichment signals, not proof that an indicator is malicious or safe.
- A zero detection count is not a clean bill of health.
- A Sigma rule must be tested against the target product's field mappings and telemetry.
- A Docker service starting successfully does not prove a complete or secure SOC deployment.
- All sample hostnames, users, timestamps, and incident identifiers in the reports are fictional.

## Contact

**A. ChenkoV** · Odesa, Ukraine · Remote roles  
Telegram: [@A_ChenkoV](https://t.me/A_ChenkoV) *(verify username before publishing)*

Timezone: **Europe/Kyiv** (UTC+2 in winter, UTC+3 in summer).
