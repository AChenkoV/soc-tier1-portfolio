# Incident Report 07 — DNS Anomaly and Possible Tunneling

> **SIMULATED LAB** · Synthetic investigation exercise.

| Field | Value |
|---|---|
| Case ID | LAB-SOC-007 |
| Severity | Medium pending validation |
| Verdict | Inconclusive |
| Confidence | Low |
| Data sources | DNS resolver logs, endpoint telemetry, firewall/proxy, packet capture |
| ATT&CK | T1071.004 DNS only if DNS is evidenced as an application-layer C2 channel |

## Executive summary
A host generates a high volume of unusual DNS queries, including long labels and repeated NXDOMAIN responses. This can result from misconfiguration, telemetry/advertising software, service discovery, or malicious tunneling.

## Synthetic indicators
```text
10:00:00Z host=lab-ws-01 qname=api.example.test qtype=A rcode=NOERROR
10:00:03Z host=lab-ws-01 qname=long-label-<SYNTHETIC>.example.test qtype=TXT rcode=NXDOMAIN
10:00:06Z host=lab-ws-01 qname=long-label-<SYNTHETIC>.example.test qtype=TXT rcode=NXDOMAIN
```
The .test namespace is reserved for testing. These are invented records.

## Analysis
1. Identify the client, resolver, query type, response code, and time window.
2. Measure query volume, unique domains, label length, entropy-like characteristics, and NXDOMAIN ratio.
3. Compare with peer hosts and known software behavior.
4. Check domain age/reputation only through approved services and record lookup time.
5. Correlate the process responsible for DNS requests using endpoint/network telemetry.
6. Review TXT volume and encoded-looking labels as clues, not conclusive evidence.
7. Determine whether the behavior is isolated or widespread.

## Benign explanations
Misconfigured search suffixes, endpoint protection, browser extensions, service discovery, software updates, and captive portal checks.

## Escalation criteria
Escalate when DNS anomalies correlate with an unknown process, suspicious persistence, unusual outbound traffic, multiple affected hosts, or confirmed malicious infrastructure. Do not block a domain based on query shape alone.

## Limitations
No PCAP, resolver export, or endpoint process evidence is supplied. The sample is illustrative only.