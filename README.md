# 🛡️ SOC Tier 1 Analyst Portfolio | A. ChenkoV

<p align="center">
  <strong>Blue Team · Alert Triage · Windows & Linux Telemetry · Network Analysis · Detection · Python</strong><br/>
  <sub>Reproducible learning portfolio with synthetic case studies, analyst playbooks, detection examples and automation</sub>
</p>

<p align="center">
  <a href="https://github.com/AChenkoV/soc-tier1-portfolio/actions/workflows/validate.yml"><img alt="CI" src="https://github.com/AChenkoV/soc-tier1-portfolio/actions/workflows/validate.yml/badge.svg"></a>
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="Detection" src="https://img.shields.io/badge/Detection-Sigma%20%7C%20Wazuh-6f42c1">
  <img alt="Focus" src="https://img.shields.io/badge/Focus-SOC%20Tier%201-0a7f5a">
  <img alt="Scenarios" src="https://img.shields.io/badge/Case%20Studies-9-orange">
</p>

**A. ChenkoV** · Odesa, Ukraine · Open to remote Junior SOC / SOC Tier 1 opportunities

> **Recruiters:** start with the [Recruiter Brief](./RECRUITER_BRIEF.md).  
> **Contact:** [Telegram @A_ChenkoV](https://t.me/A_ChenkoV)

---

## Portfolio at a glance

This repository demonstrates a structured Tier 1 workflow: validate an alert, correlate endpoint and network evidence, enrich indicators where authorized, assess confidence and impact, document a defensible disposition, and escalate when required.

> **Scope and integrity statement:** every incident scenario and event record in this repository is synthetic training material unless explicitly identified otherwise. These artifacts are not production incidents, customer engagements, or claims of commercial SOC experience. A query or rule example is not represented as deployed until runtime evidence is added.

## Start here

| Track | Artifact | What it demonstrates |
|---|---|---|
| Candidate overview | [Recruiter Brief](./RECRUITER_BRIEF.md) | Role focus, evidence links and honest skills scope |
| Lab design | [Architecture](./lab/architecture.md) · [Setup guide](./lab/setup-guide.md) | Endpoints, telemetry flow, safety boundaries and validation gates |
| Alert triage | [Investigation template](./docs/investigation-template.md) | Consistent case documentation |
| Skills | [Skills matrix](./docs/skills-matrix.md) | Demonstrated artifacts vs. learning / pending validation |
| ATT&CK | [Coverage map](./docs/mitre-coverage.md) | Evidence-based technique mapping |

## Incident investigations

All nine case studies are simulated and intentionally include uncertainty, benign explanations, and escalation criteria.

| # | Case | Focus |
|---|---|---|
| 01 | [RDP brute force investigation](./incident-reports/01-rdp-bruteforce-sysmon.md) | Windows 4625/4624, source/account correlation |
| 02 | [Phishing and VBA triage](./incident-reports/02-phishing-vba-dropper.md) | Email headers, safe attachment analysis |
| 03 | [Possible C2 beaconing](./incident-reports/03-c2-beaconing-wireshark.md) | PCAP, DNS, periodicity, endpoint correlation |
| 04 | [Encoded PowerShell false positive](./incident-reports/04-false-positive-admin-script.md) | Business context and narrow tuning |
| 05 | [Suspected account compromise](./incident-reports/05-account-compromise-investigation.md) | Failed-to-successful logon correlation |
| 06 | [Suspicious PowerShell](./incident-reports/06-suspicious-powershell.md) | Process lineage, script-block evidence |
| 07 | [DNS anomaly](./incident-reports/07-dns-anomaly.md) | NXDOMAIN, query patterns, DNS tunneling hypotheses |
| 08 | [SIEM alert validation](./incident-reports/08-siem-alert-triage.md) | Alert quality, dispositions, false-positive checks |
| 09 | [Malware alert triage](./incident-reports/09-malware-alert-triage.md) | Hash context, execution evidence, escalation |

## Detection engineering

| Platform / format | Artifact | Validation status |
|---|---|---|
| Sigma | [Encoded PowerShell](./detection-rules/sigma_encoded_powershell.yml) | YAML syntax checked in CI; backend test pending |
| Sigma | [Windows failed logons](./detection-rules/sigma/windows_failed_logons_burst.yml) | Single-event match; threshold correlation must be configured in SIEM |
| Sigma | [Suspicious PowerShell](./detection-rules/sigma/windows_suspicious_powershell.yml) | YAML syntax checked; backend test pending |
| Wazuh | [Local XML rule example](./detection-rules/wazuh/local_rules.xml) | XML well-formedness checked; Wazuh runtime test pending |
| Splunk | [Failed logon SPL](./detection-rules/splunk/failed_logons.spl) | Query example; requires Authentication data model |
| Microsoft Sentinel | [Failed logon KQL](./detection-rules/kql/failed_logons.kql) | Query example; workspace schema validation pending |

Rules are starting points, not drop-in production content. Validate product versions, field mappings, event collection, thresholds, and false-positive behavior in the target environment.

## Playbooks

- [Ransomware Tier 1 triage](./playbooks/SOP-01-ransomware-triage.md)
- [Phishing triage](./playbooks/phishing-triage.md)
- [Brute force / password spraying](./playbooks/brute-force-triage.md)
- [Suspicious PowerShell](./playbooks/suspicious-powershell.md)

Playbooks define analyst checks and escalation boundaries. They do not authorize disruptive actions outside the organization's authority matrix.

## Sample data

Synthetic JSON Lines are available for repeatable parsing and query exercises:

- [Windows authentication and process events](./sample-data/windows-auth-events.jsonl)
- [Linux authentication events](./sample-data/linux-auth-events.jsonl)

All IPs use documentation-only ranges (RFC 5737) and hostnames/users are fictional. These records are not packet captures or actual endpoint exports.

## Python automation

[IOC enrichment CLI](./automation-scripts/soc_auto_triage.py) supports public IPv4/IPv6 lookup through AbuseIPDB and SHA-256/file hashing with VirusTotal enrichment. It uses environment-based API keys, input validation, timeouts, and explicit unknown/no-report states.

```bash
python -m pip install -r automation-scripts/requirements.txt
python automation-scripts/soc_auto_triage.py 8.8.8.8
python automation-scripts/soc_auto_triage.py <64-character-sha256>
python automation-scripts/soc_auto_triage.py ./sample.bin\npython automation-scripts/analyze_auth_events.py sample-data/windows-auth-events.jsonl --threshold 2
```

External lookups disclose the submitted indicator to the provider. Do not submit private, customer, or otherwise restricted indicators unless policy permits it. A low score, no report, or zero detections is not a clean verdict.

## Lab environment

The repository includes a local-only [CyberChef Docker Compose service](./lab-deployment/docker-compose.yml). A broader Wazuh/Windows/Linux topology is documented in [lab architecture](./lab/architecture.md) and [setup guide](./lab/setup-guide.md); full deployment and endpoint ingestion are **not claimed as completed** until evidence is committed.

## Quality checks

GitHub Actions validates Python compilation, unit tests, YAML/JSON/XML syntax. A green workflow means those automated checks passed; it does not prove live API behavior, Docker runtime, Sigma backend compatibility, Wazuh ingestion, or SIEM detection effectiveness.

- [Workflow runs](https://github.com/AChenkoV/soc-tier1-portfolio/actions)
- [Screenshot evidence policy](./screenshots/README.md)

## Skills and tools

See the [skills matrix](./docs/skills-matrix.md) for the distinction between artifacts in this repository and platforms still requiring hands-on validation. Tool names are not presented as commercial experience.

## Safety, privacy and limitations

- Run exercises only on systems you own or are explicitly authorized to test.
- Keep lab management interfaces private and use isolated virtual networks.
- Never commit API keys, credentials, real customer data, or unredacted incident evidence.
- Do not execute suspicious files on production endpoints.
- Threat-intelligence results are contextual signals, not proof of compromise or safety.
- Preserve timestamps, query windows, source provenance, and known telemetry gaps.
- See [SECURITY.md](./SECURITY.md) and [MITRE coverage](./docs/mitre-coverage.md).

## Contact

**A. ChenkoV** · Odesa, Ukraine · Remote opportunities  
Telegram: [@A_ChenkoV](https://t.me/A_ChenkoV)  
Timezone: **Europe/Kyiv** (UTC+2 in winter, UTC+3 in summer).

---

<sub>Built as a learning portfolio. Evidence quality, safe handling, reproducibility, and honest representation take priority over claiming unverified tools or experience.</sub>
