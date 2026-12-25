#!/usr/bin/env python3
"""Summarize synthetic or authorized authentication JSONL events for Tier 1 triage."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


def load_events(path: Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON on line {line_no}: {exc.msg}") from exc
            if not isinstance(item, dict):
                raise ValueError(f"Line {line_no} must contain a JSON object")
            events.append(item)
    return events


def summarize(events: list[dict[str, Any]], threshold: int = 5) -> dict[str, Any]:
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    failures = [
        event for event in events
        if str(event.get("event_id", "")) == "4625"
        or str(event.get("event", "")).lower() == "failed password"
    ]
    by_source = Counter(str(event.get("source_ip", "unknown")) for event in failures)
    by_user = Counter(str(event.get("target_user", event.get("user", "unknown"))) for event in failures)
    return {
        "total_events": len(events),
        "failed_auth_events": len(failures),
        "threshold": threshold,
        "sources_over_threshold": {
            source: count for source, count in sorted(by_source.items())
            if count >= threshold
        },
        "users_over_threshold": {
            user: count for user, count in sorted(by_user.items())
            if count >= threshold
        },
        "limitations": [
            "Counts are event totals, not proof of brute force or compromise.",
            "Correlate successful logons, asset context, NAT/VPN, and time windows manually.",
            "Input must be authorized and sanitized before publication."
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl_file", type=Path)
    parser.add_argument("--threshold", type=int, default=5)
    args = parser.parse_args()
    result = summarize(load_events(args.jsonl_file), args.threshold)
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
