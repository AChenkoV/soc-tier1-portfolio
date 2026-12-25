# Playbook — Phishing Email Triage (Tier 1)

> Follow the organization's approved process. Do not click links or open attachments on production endpoints.

## Intake
- Record alert/ticket ID, recipient, sender, subject, received time (UTC), and reporting method.
- Preserve the original email as an approved forensic export (.eml where policy permits).
- Identify all recipients and related reports.

## Analyze
1. Review From, Reply-To, Return-Path, Received, Message-ID, SPF, DKIM, and DMARC.
2. Defang URLs in notes and inspect domain/redirect context using approved tools.
3. Record attachment name, true file type, size, and SHA-256.
4. Do not submit sensitive content to public scanning services without approval.
5. Correlate click, download, document-open, child-process, and network telemetry.
6. Determine whether credentials were entered or MFA prompts were abused.

## Disposition
- **Likely benign:** sender and content verified through an independent trusted channel; no suspicious indicators.
- **Suspicious / inconclusive:** unresolved sender, URL, or attachment behavior.
- **True positive suspected:** confirmed malicious delivery or execution evidence.

## Escalation
Escalate immediately for execution, credential submission, suspicious OAuth consent, multiple recipients, or endpoint alerts. Mailbox purge, URL blocking, session revocation, and password reset require authorized teams.

## Closeout
Record scope, hashes, URLs (defanged), evidence sources, confidence, actions performed by whom, and residual risk.