# 🛡️ SOC Tier 1 Analyst Portfolio

<p align="center">
<strong>BLUE TEAM · ALERT TRIAGE · WINDOWS TELEMETRY · NETWORK ANALYSIS · DETECTION · PYTHON</strong><br>
<sub>Evidence-led Tier 1 investigations and reproducible learning artifacts</sub>
</p>

<p align="center">
<a href="https://github.com/AChenkoV/soc-tier1-portfolio/actions/workflows/validate.yml"><img alt="CI" src="https://github.com/AChenkoV/soc-tier1-portfolio/actions/workflows/validate.yml/badge.svg"></a>
<img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
<img alt="Detection" src="https://img.shields.io/badge/Detection-Sigma%20%7C%20Wazuh%20%7C%20SPL%20%7C%20KQL-6f42c1">
<img alt="Focus" src="https://img.shields.io/badge/Focus-SOC%20Tier%201-087f5b">
<img alt="Scope" src="https://img.shields.io/badge/Scenarios-Simulated%20Training-orange">
</p>

**A. ChenkoV** · Odesa, Ukraine · Open to remote Junior SOC / SOC Tier 1 opportunities  
**Recruiters:** start with the [Recruiter Brief](./RECRUITER_BRIEF.md).  
**Contact:** [Telegram @A_ChenkoV](https://t.me/A_ChenkoV) · **Timezone:** Europe/Kyiv

---

## TryHackMe learning progress

<p align="center">
<a href="https://tryhackme.com/p/skitalec">
<img src="./assets/tryhackme-stats.svg" alt="TryHackMe profile statistics: GURU rank, Level 12, 50,361 points, 169 rooms completed and 15 badges" width="285">
</a>
</p>

**Profile:** [TryHackMe — skitalec](https://tryhackme.com/p/skitalec) · **Rank:** GURU · **Level:** 12  
**Snapshot shown:** 50,361 points · 169 rooms · 15 badges.

These figures document platform learning progress; they are not a professional certification, employment record, or substitute for the investigation artifacts below. Statistics may change as the profile is updated.

## Portfolio mission

This repository demonstrates a structured Tier 1 workflow: validate an alert, identify affected assets and identities, correlate independent telemetry, assess confidence and impact, document a defensible disposition, and escalate under an approved playbook.

## Live lab investigation: Linux sudo activity

The [SOC-001 case study](./cases/SOC-001-linux-sudo-activity/README.md) documents four real Wazuh findings from the self-hosted Linux lab, including event fields, a timestamped CSV timeline, ATT&CK interpretation, analyst disposition, and scope limitations. The reviewed activity was classified as benign authorized administration; the case explicitly avoids treating a generic sudo rule mapping as proof of compromise.

## Reproducible technical case: authentication triage

Start with the [RDP authentication case study](./projects/auth-triage/README.md). It pairs eight synthetic Windows events with an offline Python analyzer, configurable time windows, unit tests, an analyst timeline, and explicit limitations. The exercise identifies a possible multi-account failure burst and a later same-source success; it does **not** declare a compromise.

```bash
python automation-scripts/analyze_auth_events.py sample-data/auth-triage-case.jsonl \\
  --min-failures 3 --window-minutes 5 --min-distinct-users 3
python -m unittest discover -s tests -v
```

The bundled IPs are reserved documentation ranges, not real indicators. Validate source ownership, account context, VPN/NAT, and endpoint/identity telemetry before making a real disposition.

> **Integrity statement:** Incident narratives and bundled sample events are synthetic training material. They are not customer data, production incidents, or claims of commercial SOC employment. Platform-specific queries are starter examples and require validation in the target environment.

## Start here

| Audience | Recommended entry point |
|---|---|
| Recruiter / hiring manager | [Recruiter Brief](./RECRUITER_BRIEF.md) |
| SOC team lead | [Investigation template](./docs/investigation-template.md) · [MITRE coverage](./docs/mitre-coverage.md) |
| Technical reviewer | [Wazuh live lab deployment](./lab-deployment/wazuh/README.md) · [Lab architecture](./lab/architecture.md) · [Detection rules](./detection-rules/) |
| Learner | [Lab setup guide](./lab/setup-guide.md) · [Skills matrix](./docs/skills-matrix.md) · [90-day SOC challenge](./docs/90-DAY-SOC-CHALLENGE.md) |
| Candidate preparing for interviews | [Technical interview lab](./docs/TECHNICAL-INTERVIEW-LAB.md) · [SOC ticket template](./docs/SOC-TICKET-TEMPLATE.md) |

## Portfolio map

| Domain | Artifacts | What they demonstrate |
|---|---|---|
| Investigations | [01 RDP](./incident-reports/01-rdp-bruteforce-sysmon.md), [02 phishing](./incident-reports/02-phishing-vba-dropper.md), [03 possible C2](./incident-reports/03-c2-beaconing-wireshark.md), [04 benign PowerShell](./incident-reports/04-false-positive-admin-script.md), [05 account compromise](./incident-reports/05-account-compromise-investigation.md), [06 PowerShell](./incident-reports/06-suspicious-powershell.md), [07 DNS](./incident-reports/07-dns-anomaly.md), [08 SIEM](./incident-reports/08-siem-alert-triage.md), [09 malware](./incident-reports/09-malware-alert-triage.md) | Evidence, timeline, verdict, confidence, escalation |
| Detection | [Sigma](./detection-rules/sigma/), [Wazuh](./detection-rules/wazuh/), [Splunk SPL](./detection-rules/splunk/), [Sentinel KQL](./detection-rules/kql/) | Starter logic requiring platform validation |
| Response | [Ransomware](./playbooks/SOP-01-ransomware-triage.md), [Phishing](./playbooks/phishing-triage.md), [Brute force](./playbooks/brute-force-triage.md), [PowerShell](./playbooks/suspicious-powershell.md) | Tier 1 decision points and escalation boundaries |
| Lab | [Wazuh SOC lab](./lab-deployment/wazuh/README.md), [Architecture](./lab/architecture.md), [Setup guide](./lab/setup-guide.md), [CyberChef Compose](./lab-deployment/docker-compose.yml) | Official Wazuh Manager/Indexer/Dashboard deployment and Windows Sysmon endpoint enrollment; CyberChef remains a separate utility |
| Automation | [IOC enrichment CLI](./automation-scripts/soc_auto_triage.py), [authentication analyzer](./automation-scripts/analyze_auth_events.py), [tool guide](./automation-scripts/README.md), [tests](./tests/) | Python, offline event analysis, REST APIs, validation, mocked tests |
| Sample data | [Windows](./sample-data/windows-auth-events.jsonl), [Linux](./sample-data/linux-auth-events.jsonl), [Network](./sample-data/README.md) | Synthetic data for practice |
| Analyst docs | [Skills matrix](./docs/skills-matrix.md), [MITRE map](./docs/mitre-coverage.md), [Case template](./docs/investigation-template.md), [CV template](./docs/CV-TEMPLATE.md), [interview prep](./docs/INTERVIEW-PREP.md), [2027 roadmap](./docs/CAREER-PREP-2027.md) | Transparent scope, consistent notes, career preparation |

## Analyst workflow

```text
ALERT
  |
  v
Validate source, rule, time range and telemetry quality
  |
  v
Scope host, user, process, network and related alerts
  |
  v
Correlate independent evidence and build a UTC timeline
  |
  v
Check business context and threat-intelligence signals
  |
  v
Assess severity, confidence, impact and false-positive paths
  |
  v
Document TP / FP / Benign Positive / Inconclusive
  |
  v
Escalate or close under the approved playbook
```

## Run the Python IOC enrichment tool

Requires Python 3.10+ and provider API keys for public lookups. Supports IPv4/IPv6, SHA-256, or a local file hashed locally.

~~~bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r automation-scripts/requirements.txt
export ABUSEIPDB_API_KEY="your_key"
export VT_API_KEY="your_key"
python automation-scripts/soc_auto_triage.py 8.8.8.8
python automation-scripts/soc_auto_triage.py <64-character-sha256>
python automation-scripts/soc_auto_triage.py ./sample.bin
python automation-scripts/analyze_auth_events.py sample-data/auth-triage-case.jsonl --min-failures 3 --window-minutes 5 --min-distinct-users 3
~~~

PowerShell environment variables:
~~~powershell
$env:ABUSEIPDB_API_KEY = "your_key"
$env:VT_API_KEY = "your_key"
~~~

**Privacy:** external lookups disclose the queried public IP or hash to the provider. Never submit confidential, personal, customer, or restricted indicators unless policy permits it. A missing report or zero detections is not a clean verdict.

## Deploy the Wazuh SOC lab

The [Wazuh lab guide](./lab-deployment/wazuh/README.md) documents the official single-node stack and both the verified Linux endpoint and the separate Windows/Sysmon extension. The Linux lab was executed with Wazuh 5.0.0; [SOC-001](./cases/SOC-001-linux-sudo-activity/README.md) records four genuine findings and their analyst disposition. The Windows/Sysmon workflow remains documented but unverified on the author's machine.

## Run local CyberChef

~~~bash
cd lab-deployment
docker compose up -d
~~~

Open http://127.0.0.1:8080. The service is loopback-bound for local practice. Stop it with docker compose down. This is an analysis utility, not a complete SIEM stack.

## Validate locally

~~~bash
python -m pip install -r automation-scripts/requirements.txt pyyaml
python -m unittest discover -s tests -v
python -m py_compile automation-scripts/*.py tests/*.py
python -c "import yaml; yaml.safe_load(open('detection-rules/sigma/windows_suspicious_powershell.yml', encoding='utf-8'))"
~~~

GitHub Actions runs unit tests, compiles all Python scripts and tests, and validates repository YAML, JSONL, and XML artifacts. These checks do not prove external APIs, Docker runtime, Wazuh, Splunk, or Sentinel have been deployed or tested.

## Tool and skill transparency

The [skills matrix](./docs/skills-matrix.md) separates implemented artifacts from learning topics and integrations that still require hands-on validation. Wazuh/Splunk/KQL examples are query and rule artifacts—not proof of a live SIEM deployment. No commercial experience, certifications, or proficiency is implied beyond linked evidence.

## Evidence gallery

The [screenshots guide](./screenshots/README.md) explains what genuine, privacy-safe evidence to capture. No fabricated screenshots are included. Add only images from an actually executed lab, with credentials, tokens, personal data, and sensitive addresses redacted.

## Safety and quality

- Follow authorization and change-control requirements.
- Never execute suspicious files on production systems.
- Preserve evidence and record source, collection time, and integrity hashes where applicable.
- Reputation scores are contextual signals, not attribution or proof of compromise.
- Do not block IPs, disable accounts, isolate endpoints, or purge mail without required authorization.
- Tune detections narrowly; broad exclusions create blind spots.
- Map ATT&CK only when observed behavior supports the technique.
- See [SECURITY.md](./SECURITY.md) and [LICENSE](./LICENSE).

---
<sub>Evidence quality, safe handling, reproducibility, and honest representation take priority over tool-name collecting.</sub>
