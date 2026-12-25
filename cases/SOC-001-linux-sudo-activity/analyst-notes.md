# Analyst notes — SOC-001

## Triage checklist

- [x] Confirm source rule and severity
- [x] Identify endpoint and Wazuh agent
- [x] Identify user and effective user
- [x] Review process, command line, and outcome
- [x] Compare activity with the known lab workflow
- [x] Interpret ATT&CK mapping as classification, not proof
- [x] Document disposition, confidence, and scope limitations

## Key observed fields

| Field | Value |
|---|---|
| `host.hostname` | `soc-pc` |
| `wazuh.agent.id` | `001` |
| `wazuh.agent.version` | `v5.0.0` |
| `user.name` | `amosoc` |
| `user.effective.name` | `root` |
| `process.name` | `sudo` |
| `event.action` | `sudo` |
| `event.dataset` | `system-auth` |
| `event.outcome` | `success` |
| `wazuh.rule.id` | `f8564539-588a-50aa-8c25-99bcba397629` |
| `wazuh.rule.level` | `low` |
| `wazuh.rule.title` | `Sudo command executed - amosoc` |

## ATT&CK context

- Tactic: TA0004 — Privilege Escalation
- Technique: T1548 — Abuse Elevation Control Mechanism
- Sub-technique: T1548.003 — Sudo and Sudo Caching

The mapping comes from the generic sudo detection rule. It must not be interpreted as confirmation of malicious privilege escalation.

## Event identifiers

- Agent-state check: `4d2da272-8b46-4a6e-b225-d11cf3119dd4`
- Agent service active check: `441c6e54-4bc0-4f6d-a88b-58bed45da246`
- Agent service status check: `46f5a6b8-735e-4b4f-9219-b8462812ecfa`
- Temporary token-file cleanup: `73020e71-a2e5-452e-a121-50fe072f491e`

## Conclusion

The four reviewed commands align with agent connectivity/service validation and removal of the temporary enrollment-token file during the documented lab workflow. Disposition: **Benign positive / authorized administrative activity**. No broader endpoint-cleanliness conclusion is supported.
