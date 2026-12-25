# Detection examples and validation scope

These are learning artifacts, not deployed production detections. YAML/XML parsing checks syntax only; it does not validate a Sigma backend, Wazuh manager, Splunk data model, Sentinel schema, ingestion, alert fidelity, or false-positive rate.

| Artifact | Purpose | Validate before use |
|---|---|---|
| [Sigma failed logons](./sigma/windows_failed_logons_burst.yml) | Windows Event ID 4625 | Backend correlation support, grouping keys, threshold, time window, false positives |
| [Sigma PowerShell](./sigma/windows_suspicious_powershell.yml) | Encoded PowerShell command-line signal | Field mapping, normalization, benign admin/deployment activity |
| [Splunk SPL](./splunk/failed_logons.spl) | Authentication failure hunt | CIM compliance, actual field values, time-bin boundaries |
| [Sentinel KQL](./kql/failed_logons.kql) | Failed logon aggregation | Table/column names, ingestion, address normalization, shared egress |
| [Wazuh XML](./wazuh/local_rules.xml) | Example failed-logon rule | Decoder fields, rule ID collision, manager validation, threshold correlation |

## Safe validation workflow

1. Confirm the authorized lab, product version, and event source.
2. Verify raw event ingestion before testing a rule.
3. Run one positive case and one benign negative control.
4. Record rule/query version, test conditions, raw event IDs, and observed alert output.
5. Tune narrow exceptions only after confirming ownership and expected activity.
6. Publish only redacted evidence from an actually executed environment.

Repository CI validates code and artifact syntax. It does not execute these detections in their target products.
