#!/usr/bin/env python3
"""SOC Tier 1 IOC enrichment CLI.

Enrichment is contextual evidence, not a definitive malware verdict.
Only public indicators are sent to third-party providers; non-global IPs
are classified locally and never queried.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import os
import re
import sys
from pathlib import Path
from typing import Any

import requests

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
VT_FILE_URL = "https://www.virustotal.com/api/v3/files/{file_hash}"
TIMEOUT_SECONDS = 15
SHA256_RE = re.compile(r"^[A-Fa-f0-9]{64}$")


class EnrichmentError(RuntimeError):
    """Raised when an enrichment provider cannot return usable data."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise EnrichmentError(f"Cannot read file: {exc}") from exc
    return digest.hexdigest()


def check_ip(ip_text: str, api_key: str = "") -> dict[str, Any]:
    try:
        address = ipaddress.ip_address(ip_text)
    except ValueError as exc:
        raise EnrichmentError("Invalid IP address (IPv4 or IPv6 expected).") from exc

    if not address.is_global:
        return {
            "target": str(address),
            "type": "IP address",
            "verdict": "NOT_PUBLIC",
            "confidence": "N/A",
            "details": "Private, reserved, loopback, or otherwise non-global address; not queried.",
        }

    if not api_key:
        raise EnrichmentError("Set ABUSEIPDB_API_KEY for public IP lookups.")

    try:
        response = requests.get(
            ABUSEIPDB_URL,
            headers={"Accept": "application/json", "Key": api_key},
            params={"ipAddress": str(address), "maxAgeInDays": 90},
            timeout=TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        data = response.json()["data"]
        score = int(data["abuseConfidenceScore"])
    except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
        raise EnrichmentError(f"AbuseIPDB lookup failed: {exc}") from exc

    if not 0 <= score <= 100:
        raise EnrichmentError("AbuseIPDB returned an out-of-range confidence score.")
    if score >= 50:
        verdict = "ELEVATED_ABUSE_SIGNAL"
    elif score > 0:
        verdict = "LOW_ABUSE_SIGNAL"
    else:
        verdict = "NO_ABUSE_REPORTED"

    return {
        "target": str(address),
        "type": "IP address",
        "verdict": verdict,
        "confidence": f"Abuse confidence {score}%",
        "details": (
            f"Country={data.get('countryCode') or 'unknown'}; "
            f"ISP={data.get('isp') or 'unknown'}; "
            f"Tor={data.get('isTor', 'unknown')}"
        ),
        "source": "AbuseIPDB",
    }


def check_hash(file_hash: str, api_key: str) -> dict[str, Any]:
    if not SHA256_RE.fullmatch(file_hash):
        raise EnrichmentError("Expected a 64-character SHA-256 hash.")
    if not api_key:
        raise EnrichmentError("Set VT_API_KEY for file/hash lookups.")

    try:
        response = requests.get(
            VT_FILE_URL.format(file_hash=file_hash.lower()),
            headers={"x-apikey": api_key},
            timeout=TIMEOUT_SECONDS,
        )
        if response.status_code == 404:
            return {
                "target": file_hash.lower(),
                "type": "SHA-256",
                "verdict": "NO_REPORT",
                "confidence": "Unknown",
                "details": "No VirusTotal file report found; this does not mean the file is safe.",
                "source": "VirusTotal",
            }
        response.raise_for_status()
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
    except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
        raise EnrichmentError(f"VirusTotal lookup failed: {exc}") from exc

    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    total = sum(int(value) for value in stats.values() if isinstance(value, (int, float)))
    if malicious > 0:
        verdict = "MALICIOUS_DETECTIONS_REPORTED"
    elif suspicious > 0:
        verdict = "SUSPICIOUS_DETECTIONS_REPORTED"
    else:
        verdict = "NO_MALICIOUS_DETECTIONS_REPORTED"

    return {
        "target": file_hash.lower(),
        "type": "SHA-256",
        "verdict": verdict,
        "confidence": f"{malicious} malicious / {suspicious} suspicious / {total} total",
        "details": "Vendor detections vary; review the report, file context, and analysis date.",
        "source": "VirusTotal",
    }


def resolve_indicator(value: str) -> tuple[str, str]:
    """Return (kind, normalized_value) for IP, SHA-256, or a local file."""
    try:
        return "ip", str(ipaddress.ip_address(value))
    except ValueError:
        pass

    candidate = Path(value).expanduser()
    if candidate.is_file():
        return "hash", sha256_file(candidate)

    if SHA256_RE.fullmatch(value):
        return "hash", value.lower()

    raise EnrichmentError(
        "Input must be an IPv4/IPv6 address, a 64-character SHA-256, or an existing file."
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Enrich an IP, SHA-256 hash, or local file using threat-intelligence APIs."
    )
    parser.add_argument("indicator", help="IPv4/IPv6, SHA-256, or path to a file")
    args = parser.parse_args(argv)

    try:
        kind, normalized = resolve_indicator(args.indicator)
        if kind == "ip":
            # Non-global addresses are handled locally and need no API key.
            address = ipaddress.ip_address(normalized)
            api_key = os.getenv("ABUSEIPDB_API_KEY", "")
            result = check_ip(normalized, api_key if address.is_global else "")
        else:
            result = check_hash(normalized, os.getenv("VT_API_KEY", ""))

        print("\n=== SOC IOC ENRICHMENT REPORT ===")
        for key, value in result.items():
            print(f"{key.upper():<12}: {value}")
        print("\nNOTE: Enrichment is contextual evidence, not a standalone incident verdict.")
        return 0
    except EnrichmentError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
