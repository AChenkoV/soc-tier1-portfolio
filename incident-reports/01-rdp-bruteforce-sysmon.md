# Incident Report 01 — RDP Brute-Force Pattern and Session Correlation

> **Exercise type:** Synthetic SOC lab scenario · **Case:** LAB-SOC-001 · **Status:** Training artifact  
> All hostnames, accounts, timestamps, event records, and indicators below are fictional examples. No production system was accessed, no account was disabled, and no firewall change was made.

## 1. Executive summary

A simulated detection identifies repeated failed remote logons followed by a successful Remote Desktop interactive logon on `WIN-LAB-01`. The example sequence contains 54 failed authentication events (Windows Security **4625**) followed by a successful logon (**4624**, `LogonType=10`) for the same account and source address.

A subsequent Sysmon **Event ID 1** process-creation record shows `whoami.exe /all` running under the same Windows logon session identifier. Matching the host, account, time window, and logon ID strengthens the hypothesis that the process ran in the authenticated session. It does not, by itself, prove who controlled the session or establish malicious intent.

**Illustrative assessment:** High priority for investigation if the pattern is observed in a real environment; confidence remains dependent on validating the raw events, account ownership, remote-access architecture, and source reputation. This is not a claim of a real compromise.

## 2. Scenario and ATT&CK mapping

| Field | Synthetic value |
|---|---|
| Case ID | `LAB-SOC-001` |
| Host | `WIN-LAB-01.corp.example` |
| Account | `CORP\\svc_backup` |
| Source | `198.51.100.77` (documentation-only TEST-NET address) |
| Failed logons | 54 simulated Event ID 4625 records |
| Successful logon | Event ID 4624, LogonType 10 |
| Session correlation | `TargetLogonId=0x18A4F2` ↔ Sysmon `LogonId=0x18A4F2` |
| Provisional disposition | Suspicious; escalate for validation |

Relevant ATT&CK techniques, only where supported by observed behavior:

- **T1110.001 — Password Guessing:** repeated password failures against an account.
- **T1021.001 — Remote Services: Remote Desktop Protocol:** successful remote interactive logon consistent with RDP.
- **T1078 — Valid Accounts:** consider only if unauthorized use of valid credentials is established.
- **T1033 — System Owner/User Discovery:** `whoami /all` can support user/account discovery context.

## 3. Windows telemetry and correlation logic

### Step A — Failed authentication (Security Event ID 4625)

Illustrative event fields:

```json
{
  "TimeCreated": "2026-12-24T11:41:58.112Z",
  "EventID": 4625,
  "Computer": "WIN-LAB-01.corp.example",
  "TargetUserName": "svc_backup",
  "LogonType": 10,
  "IpAddress": "198.51.100.77",
  "Status": "0xC000006D",
  "SubStatus": "0xC000006A"
}
```

`0xC000006A` commonly indicates an incorrect password. Validate the full status/substatus pair and provider rendering against the raw event; do not rely on a rendered message alone.

### Step B — Successful remote interactive logon (Security Event ID 4624)

```json
{
  "TimeCreated": "2026-12-24T11:42:05.840Z",
  "EventID": 4624,
  "Computer": "WIN-LAB-01.corp.example",
  "TargetUserName": "svc_backup",
  "TargetLogonId": "0x18A4F2",
  "LogonType": 10,
  "IpAddress": "198.51.100.77",
  "AuthenticationPackageName": "Negotiate"
}
```

The example follows the failure burst by seven seconds. Confirm that the source address is not a VPN concentrator, NAT gateway, jump host, or approved management service before treating it as an external origin.

### Step C — Process creation (Sysmon Event ID 1)

```json
{
  "UtcTime": "2026-12-24 11:42:19.402",
  "EventID": 1,
  "Computer": "WIN-LAB-01.corp.example",
  "Image": "C:\\Windows\\System32\\whoami.exe",
  "CommandLine": "whoami /all",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "User": "CORP\\svc_backup",
  "LogonId": "0x18A4F2",
  "ProcessGuid": "{A1B2C3D4-1122-3344-5566-778899AABBCC}"
}
```

The matching logon ID ties the process record to the same local logon session represented in the 4624 event, assuming both sources refer to the same endpoint and boot/session context. The process record is supporting context—not standalone proof of compromise.

## 4. SIEM hunting examples

These are starter queries. Field names, index/sourcetype names, table availability, and parsing vary by deployment; validate against the actual data model before operational use.

### Splunk SPL — failed logons followed by remote success

```spl
index=wineventlog host="WIN-LAB-01"
(EventCode=4625 OR EventCode=4624)
| eval src=coalesce(IpAddress, Source_Network_Address, src_ip)
| eval user=coalesce(TargetUserName, Account_Name, user)
| eval logon_type=tonumber(coalesce(LogonType, Logon_Type))
| stats
    count(eval(EventCode=4625)) as failed_logons
    count(eval(EventCode=4624 AND logon_type=10)) as rdp_successes
    min(_time) as first_seen
    max(_time) as last_seen
    values(EventCode) as event_ids
    values(TargetLogonId) as logon_ids
    by host user src
| where failed_logons >= 10 AND rdp_successes >= 1
| convert ctime(first_seen) ctime(last_seen)
| sort - failed_logons
```

### Microsoft Sentinel KQL — authentication sequence

```kql
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID in (4624, 4625)
| extend SourceIP = tostring(IpAddress),
         UserName = tostring(TargetUserName),
         SessionId = tostring(TargetLogonId),
         LType = toint(LogonType)
| summarize
    FailedLogons = countif(EventID == 4625),
    RemoteSuccesses = countif(EventID == 4624 and LType == 10),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    SessionIds = make_set_if(SessionId, EventID == 4624 and LType == 10)
  by Computer, UserName, SourceIP, bin(TimeGenerated, 5m)
| where FailedLogons >= 10 and RemoteSuccesses >= 1
| order by LastSeen desc
```

### Correlate Sysmon process activity by logon ID (Sentinel example)

This separate query assumes Sysmon events are collected in the `Event` table and `EventData` is parsed as a dynamic object. Adapt parsing if your connector stores XML strings instead.

```kql
Event
| where TimeGenerated > ago(24h)
| where Source == "Microsoft-Windows-Sysmon"
| where EventID == 1
| extend Data = todynamic(EventData)
| extend SessionId = tostring(Data.LogonId),
         ImagePath = tostring(Data.Image),
         CmdLine = tostring(Data.CommandLine),
         ProcessUser = tostring(Data.User)
| where ImagePath endswith "\\whoami.exe"
| project TimeGenerated, Computer, ProcessUser, SessionId, ImagePath, CmdLine
| order by TimeGenerated desc
```

Correlate the resulting `SessionId` with the 4624 `TargetLogonId` on the same computer and within the investigation window. Do not assume every Sentinel connector exposes Sysmon fields in this exact shape.

## 5. Detection validation plan

No live SIEM rule execution is claimed here. The following are repeatable test cases to run in an isolated lab and document with screenshots or exported event evidence.

| Test | Input pattern | Expected result |
|---|---|---|
| Positive | 10+ 4625 failures from one source/account, then 4624 LogonType 10 within 5 minutes | Alert / investigation candidate |
| Negative — ordinary typo | 1–2 failures followed by 4624 LogonType 2 | No brute-force alert |
| Negative — approved source | Failure burst from documented VPN/jump-host range | Suppress or lower priority only if allowlist ownership is verified |
| Boundary | 9 failures followed by RDP success | No threshold alert at threshold 10; retain for tuning review |
| Correlation | Sysmon process event with a different LogonId | Must not be joined to the RDP session |

For each run, record the rule version, test timestamp, generated event IDs, expected versus actual result, and any tuning changes. A query existing in the repository is not evidence that it has been executed successfully.

## 6. Tier 1 triage and escalation

1. Preserve the original 4625, 4624, and Sysmon records; record collection source and UTC time range.
2. Confirm host identity, account owner, account type, privilege level, and whether the service account is permitted to log on interactively.
3. Validate source IP ownership and check VPN, NAT, jump-host, and remote administration records.
4. Correlate the 4624 `TargetLogonId` with Sysmon `LogonId` on the same endpoint; review process tree, command line, network connections, and adjacent events.
5. Check for additional discovery, credential access, persistence, lateral movement, and suspicious outbound traffic.
6. Escalate promptly to Tier 2 / incident response if the successful logon is unauthorized or post-logon activity is suspicious.

**Actions outside Tier 1 authority:** disabling accounts, terminating sessions, blocking IPs, isolating endpoints, and changing firewall policy require the organization's approval and change-control process. Record the request, approver, execution owner, and outcome; do not write these actions as completed unless verified.

## 7. Closure criteria

Close as benign only when the source, user activity, and business context are verified and the observed behavior is explained. Keep the case suspicious/inconclusive if telemetry is incomplete or ownership cannot be established. A confirmed compromise requires corroborating evidence and the organization's incident declaration process.

Record: alert ID, host, account, source, event IDs, time window, logon type, session ID, query version, false-positive checks, evidence references, analyst confidence, escalation ticket, and authorized response actions.
