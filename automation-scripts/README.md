# Python tools for SOC Tier 1 practice

This directory contains two training utilities. The authentication analyzer processes synthetic or authorized JSONL offline. The IOC utility optionally queries public threat-intelligence APIs. Neither tool is a SIEM or a standalone incident verdict.

## Setup

Python 3.10+. The authentication analyzer uses only the standard library; the IOC tool uses `requests`.

```bash
python -m pip install -r automation-scripts/requirements.txt
python -m unittest discover -s tests -v
```

## Authentication event analyzer

```bash
python automation-scripts/analyze_auth_events.py sample-data/auth-triage-case.jsonl \
  --min-failures 3 --window-minutes 5 --min-distinct-users 3 \
  --success-lookback-minutes 10
```

Input is UTF-8 JSON Lines. Records need a timezone-aware ISO-8601 `timestamp`, a Windows `event_id` of `4625` or `4624` or Linux event text such as `Failed password` / `Accepted password`. Source fields supported: `source_ip`, `IpAddress`, `src_ip`; account fields: `target_user`, `user`.

The analyzer groups by source, calculates a sliding failure window, identifies possible spray/single-account patterns, and correlates success after failures from the same source. Same-source correlation is not proof of the same actor or account-specific causation; VPN, NAT, and shared egress can mislead. Review raw records and context.

## IOC enrichment CLI

```bash
export ABUSEIPDB_API_KEY="your_key"
export VT_API_KEY="your_key"
python automation-scripts/soc_auto_triage.py 8.8.8.8
python automation-scripts/soc_auto_triage.py <64-character-sha256>
python automation-scripts/soc_auto_triage.py ./sample.bin
```

Public IPs are sent to AbuseIPDB; SHA-256 hashes are sent to VirusTotal. Local files are hashed locally and are not uploaded by this script. Private, reserved, and loopback IPs are classified locally without a request. A missing report or zero detections is not proof that an indicator is benign. Automated provider tests mock HTTP responses; live API behavior is not claimed.

Only process logs you are authorized to access. Do not publish customer data, credentials, or restricted indicators.
