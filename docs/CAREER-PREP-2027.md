# Junior SOC Analyst preparation roadmap — 2027

This is a practical learning plan, not a promise of employment or a substitute for vacancy-specific requirements. Prioritize fundamentals and evidence you can reproduce.

## 10-week roadmap

| Weeks | Focus | Practical output |
|---|---|---|
| 1–2 | Networking, DNS, TCP/IP, HTTP/TLS, common ports | Short notes and benign packet-analysis exercise |
| 3–4 | Windows Security logs, Sysmon, Linux auth logs | Event field reference and authentication timeline |
| 5 | SIEM fundamentals | Ingest sample logs in a local lab; document data source and parsing |
| 6 | Alert triage and incident notes | Two complete cases with evidence, alternatives, confidence, escalation |
| 7 | Detection logic | One Sigma rule with positive and negative test cases |
| 8 | Phishing and endpoint triage | Header/URL review workflow and safe evidence checklist |
| 9 | Python and automation | Small parser with unit tests, input validation, and clear limitations |
| 10 | Interview and CV | Rehearse case walkthroughs; tailor CV to actual vacancy requirements |

## Core knowledge checklist

- TCP/IP, DNS resolution, HTTP methods/statuses, TLS basics, VPN and NAT concepts.
- Windows Security Event IDs 4624/4625, logon types, Sysmon process creation, and timestamps.
- Linux authentication logs and SSH failure/success patterns.
- Alert severity versus confidence; false positives and benign positives.
- Evidence preservation, UTC normalization, scope, impact, and escalation.
- Phishing indicators, email authentication concepts, URL/attachment safety.
- Basic Sigma, SIEM query logic, and validation using positive and negative examples.
- Python fundamentals, JSON/JSONL, regular expressions, APIs, and unit testing.

## Portfolio quality gates

Before publishing a project, ensure that:
1. A reviewer can reproduce the result from documented commands.
2. Test data is synthetic or explicitly authorized and sanitized.
3. The report separates observed facts, hypotheses, and unknowns.
4. Queries identify required fields and target-platform assumptions.
5. Positive and benign negative tests are documented.
6. Screenshots are genuine, redacted, and captured from an executed lab.
7. Skills are labelled accurately: implemented, tested, learning, or not evidenced.

## Application workflow

- Read the vacancy and extract required tools, shift pattern, language, and authorization constraints.
- Tailor the CV only with verifiable skills and experience.
- Link one or two relevant artifacts rather than overwhelming the recruiter.
- Prepare a concise walkthrough of the evidence, trade-offs, and limitations.
- Track applications and follow up professionally.
- After interviews, record knowledge gaps and update the learning plan.

## Honest positioning

A training room, course completion, synthetic incident report, and working local script are useful evidence of learning. They are not equivalent to a professional certification, commercial SOC shift, production SIEM deployment, or customer incident response.
