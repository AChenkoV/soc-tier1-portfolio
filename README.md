# 🛡️ SOC Tier 1 Analyst Portfolio | A. ChenkoV

<p align="center">
  <strong>Blue Team · Alert Triage · Windows Telemetry · Network Analysis · Detection · Python Automation</strong><br/>
  <sub>Portfolio of reproducible, simulated SOC investigations and practical analyst tooling</sub>
</p>

<p align="center">
  <a href="https://github.com/AChenkoV/soc-tier1-portfolio/actions/workflows/validate.yml"><img alt="CI" src="https://github.com/AChenkoV/soc-tier1-portfolio/actions/workflows/validate.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Detection" src="https://img.shields.io/badge/Detection-Sigma-6f42c1">
  <img alt="Focus" src="https://img.shields.io/badge/Focus-Blue%20Team-0a7f5a">
  <img alt="Portfolio" src="https://img.shields.io/badge/Work-Simulated%20Labs-orange">
</p>

**A. ChenkoV** · Odesa, Ukraine · Open to remote Junior SOC / SOC Tier 1 opportunities

> **Recruiters:** start with the [Recruiter Brief](./RECRUITER_BRIEF.md).  
> **Contact:** Telegram [@A_ChenkoV](https://t.me/A_ChenkoV)

---

## At a glance

This repository demonstrates a structured Tier 1 workflow: validate an alert, correlate endpoint and network evidence, enrich indicators, assess confidence, document a defensible disposition, and escalate when required.

**Important scope note:** all incident scenarios and example telemetry in this repository are synthetic training exercises. They are not production incidents, customer work, or claims of commercial SOC experience.

## Portfolio contents

| Area | Artifact | What it demonstrates |
|---|---|---|
| Incident analysis | [RDP authentication investigation](./incident-reports/01-rdp-bruteforce-sysmon.md) | Windows logon events, source/account correlation, escalation criteria |
| Email security | [Phishing and VBA triage](./incident-reports/02-phishing-vba-dropper.md) | Header review, safe attachment handling, execution validation |
| Network security | [Possible C2 beaconing](./incident-reports/03-c2-beaconing-wireshark.md) | PCAP workflow, periodicity analysis, endpoint correlation |
| Alert validation | [Encoded PowerShell false positive](./incident-reports/04-false-positive-admin-script.md) | Parent/child process validation, change context, safe tuning |
| Incident response | [Ransomware Tier 1 SOP](./playbooks/SOP-01-ransomware-triage.md) | Evidence preservation, authorization boundaries, escalation |
| Detection engineering | [Sigma encoded PowerShell rule](./detection-rules/sigma_encoded_powershell.yml) | Windows process-creation detection and tuning notes |
| Automation | [IOC enrichment CLI](./automation-scripts/soc_auto_triage.py) | Python, REST APIs, validation, timeouts, explicit uncertainty |
| Lab environment | [CyberChef Compose service](./lab-deployment/docker-compose.yml) | Local-only container deployment |
| Evidence guidance | [Screenshot evidence folder](./screenshots/) | Checklist for adding genuine, privacy-safe lab screenshots |

## Skills and workflow

- **Alert triage:** validate source, host, user, timestamps, asset criticality, and telemetry quality.
- **Windows telemetry:** interpret Security Event IDs 4624/4625 and correlate Sysmon process events.
- **Phishing:** inspect message headers, authentication results, URLs, attachment metadata, and endpoint execution evidence.
- **Network analysis:** review DNS, HTTP/TLS metadata, connection patterns, and PCAP context.
- **Threat intelligence:** enrich public IPs and SHA-256 hashes with VirusTotal and AbuseIPDB.
- **Detection:** author and tune Sigma rules; map ATT&CK techniques only when evidence supports the mapping.
- **Case documentation:** record evidence, confidence, impact, disposition, actions, and escalation rationale.

## Quick start

### 1. Run the IOC enrichment utility

Requires Python 3.10+ and API keys for the relevant provider.

```bash
cd automation-scripts
python -m venv .venv
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

export ABUSEIPDB_API_KEY="your_abuseipdb_key"
export VT_API_KEY="your_virustotal_key"
# Windows PowerShell:
# $env:ABUSEIPDB_API_KEY = "..."
# $env:VT_API_KEY = "..."

python soc_auto_triage.py 8.8.8.8
python soc_auto_triage.py <64-character-sha256>
python soc_auto_triage.py ./sample.bin
```

The utility accepts an IPv4/IPv6 address, a SHA-256 digest, or a local file (hashed locally). Private/reserved IPs are not sent to AbuseIPDB.

### 2. Start the local CyberChef service

Requires Docker Compose:

```bash
cd lab-deployment
docker compose up -d
```

Open [http://127.0.0.1:8080](http://127.0.0.1:8080). The service is bound to loopback and is intended for local lab use. Stop it with `docker compose down`.

### 3. Run automated checks locally

```bash
python -m pip install -r automation-scripts/requirements.txt
python -m pip install pyyaml
python -m unittest discover -s tests -v
python -m py_compile automation-scripts/soc_auto_triage.py
```

## Investigation workflow

The diagram below is a **conceptual analyst workflow**, not a claim that every source or platform is currently deployed in this repository.

```text
 Windows endpoint telemetry       Linux authentication logs
 (Security / Sysmon events)        (auth.log / journal)
              \                         /
               \                       /
                v                     v
             +---------------------------+
             |      Alert validation     |
             |  source · host · identity |
             +-------------+-------------+
                           |
              +------------+------------+
              |                         |
              v                         v
    +---------------------+   +----------------------+
    | Endpoint / log      |   | Network / PCAP review|
    | event correlation   |   | DNS · HTTP · TLS     |
    +----------+----------+   +-----------+----------+
               |                          |
               +------------+-------------+
                            |
                            v
                 +----------------------+
                 | Threat-intel context |
                 | VT / AbuseIPDB       |
                 +----------+-----------+
                            |
                            v
                 +----------------------+
                 | Case notes & decision|
                 | confidence · impact  |
                 | escalation / closure |
                 +----------------------+
```

## Lab investigation method

1. **Validate** the alert, data source, asset, identity, and time range.
2. **Scope** related hosts, accounts, processes, files, and network activity.
3. **Correlate** independent telemetry and build a UTC timeline.
4. **Enrich** indicators using approved sources; record lookup time and limitations.
5. **Assess** true positive, false positive, benign positive, or inconclusive with explicit confidence.
6. **Document and escalate** evidence, business impact, recommended action, and authorization owner.

## Safety, privacy, and limitations

- Reputation scores and vendor detections are enrichment signals, not proof of compromise or safety.
- A zero detection count or missing report must never be treated as a clean verdict.
- External lookups disclose the queried IP/hash to third-party services. Do not submit confidential, personal, customer, or restricted indicators unless policy permits it.
- Never commit API keys, credentials, real customer data, or unredacted incident evidence.
- Do not execute suspicious files on a production endpoint. Use an isolated, authorized lab.
- The Sigma rule is marked **experimental** and requires validation against the target SIEM/EDR field mappings and telemetry.
- Docker Compose provides one local analysis utility; it is not a complete enterprise SOC stack.
- Example hostnames, users, timestamps, case IDs, and IPs in the reports are fictional or documentation-only.

## Repository quality

A GitHub Actions workflow runs Python unit tests, bytecode compilation, and Sigma YAML parsing on pushes and pull requests. Passing CI validates these checks only; it does not replace live API, Docker runtime, or SIEM-specific testing.

## Contact

**A. ChenkoV** · Odesa, Ukraine · Remote opportunities  
Telegram: [@A_ChenkoV](https://t.me/A_ChenkoV)  
Timezone: **Europe/Kyiv** (UTC+2 in winter, UTC+3 in summer).

---

<sub>Built as a learning portfolio. Accuracy, evidence quality, safe handling, and honest representation take priority over claiming tools or experience not demonstrated here.</sub>
