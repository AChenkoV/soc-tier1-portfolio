# Incident Report 03 — Possible Command-and-Control Beaconing

> **Exercise type:** Simulated lab scenario · **Status:** Training artifact, not a real incident

## 1. Alert summary

| Field | Value |
|---|---|
| Case | LAB-SOC-003 |
| Alert | Repeated outbound connections to an uncommon destination |
| Priority | Medium pending host and destination validation |
| Initial disposition | Possible beaconing — investigate |
| ATT&CK | T1071.001 (Web Protocols) only if HTTP(S) C2 behavior is supported |

## 2. Analysis objective

Determine whether repeated connections represent malware beaconing, legitimate telemetry, software updates, monitoring, or another benign scheduled process. Periodicity is a clue, not a verdict.

## 3. Wireshark workflow

1. Confirm PCAP provenance, capture point, time range, and clock accuracy.
2. Identify top talkers and unusual external destinations.
3. Review DNS queries, resolved IPs, TLS SNI (if visible), HTTP host/URI (if unencrypted), ports, and connection outcomes.
4. Examine inter-arrival times for repeated connections and jitter.
5. Correlate the destination with proxy, firewall, DNS, and endpoint process telemetry.
6. Check whether the process, signer, software owner, and scheduled task are expected.
7. Enrich domain/IP indicators with approved services and record query time.
8. Avoid decrypting TLS or accessing payloads unless authorized and technically supported.

## 4. Example synthetic pattern

```text
Time (UTC)          Source       Destination       Observation
10:00:00            10.0.0.15    198.51.100.40     TCP connection
10:05:02            10.0.0.15    198.51.100.40     TCP connection
10:10:01            10.0.0.15    198.51.100.40     TCP connection
```

`198.51.100.0/24` is reserved for documentation and does not represent a real C2 server.

## 5. Findings template

- Destination/domain:
- First seen / last seen (UTC):
- Connection interval and observed jitter:
- DNS and TLS metadata:
- Process responsible (if endpoint telemetry exists):
- Reputation sources and lookup time:
- Known-good software / change validation:
- Related alerts or hosts:

## 6. Assessment

**Verdict:** Possible beaconing; insufficient evidence for confirmed C2 without endpoint/process correlation and destination validation.

Escalate if the destination is confirmed malicious, the originating process is unexpected, multiple endpoints show matching behavior, or additional execution/persistence evidence exists. Preserve PCAP and related logs according to retention policy.
