# Junior SOC / Tier 1 interview preparation

Use these prompts to test understanding, not to memorize scripted answers. Be ready to explain the evidence and limitations in your own words.

## Core triage questions

1. What do you validate first when a SIEM alert arrives?
2. How do Windows Security Event IDs 4624 and 4625 differ?
3. What does LogonType 10 suggest, and what additional telemetry would confirm an RDP path?
4. Why can a burst of failed logons be benign?
5. How can VPN, NAT, jump hosts, and shared egress distort source-IP correlation?
6. What is the difference between a true positive, false positive, benign positive, and inconclusive result?
7. What evidence would you preserve before escalating?
8. Why is a threat-intelligence score not proof of maliciousness?
9. What should a Tier 1 analyst do when an account appears compromised?
10. Which containment actions require approval under an authority matrix?

## Practical walkthroughs

### Authentication burst
- Reproduce: `python automation-scripts/analyze_auth_events.py sample-data/auth-triage-case.jsonl --min-failures 3 --window-minutes 5 --min-distinct-users 3`
- Explain the sliding window, distinct account count, and later success correlation.
- State why same-source does not mean same actor or causal relationship.
- Name the next evidence sources: identity provider, VPN/NAT, endpoint telemetry, account owner, and change records.

### IOC enrichment
- Explain local SHA-256 hashing versus sending a hash to an external provider.
- Explain why private/reserved IPs are not queried.
- Distinguish no report, zero detections, suspicious detections, and malicious detections.
- Describe API-key handling, timeouts, and the privacy implications of lookups.

### Detection engineering
- Explain what the Sigma/SPL/KQL/Wazuh artifact detects and what it does not.
- Identify the required field mappings and likely false positives.
- Describe a positive test and a benign negative control.
- Do not claim a rule was deployed or tested in a SIEM unless you actually did so.

## Scenario response structure

Use this order: **alert → validation → scope → evidence → timeline → alternatives → severity/confidence → disposition → escalation**.

A strong Tier 1 answer is precise, evidence-led, calm, and explicit about uncertainty. It does not jump from an alert name to a compromise verdict.

## Questions to ask the employer

- Which SIEM, EDR, ticketing, and identity platforms are used?
- What is the Tier 1 authority boundary for containment?
- How are severity, SLAs, shift handovers, and escalations defined?
- What onboarding, shadowing, and detection-tuning processes are available?
