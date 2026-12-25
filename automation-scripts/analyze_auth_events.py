#!/usr/bin/env python3
"""Analyze synthetic or authorized Windows/Linux authentication JSONL for Tier 1 triage.

Signals are investigation leads, not proof of brute force or account compromise.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def load_events(path: Path) -> list[dict[str, Any]]:
    """Load JSON Lines and report malformed input with its line number."""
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


def _event_type(event: dict[str, Any]) -> str | None:
    event_id = str(event.get("event_id", "")).strip()
    message = str(event.get("event", "")).strip().lower()
    if event_id == "4625" or message == "failed password":
        return "failure"
    if event_id == "4624" or message in {"accepted password", "successful logon", "logon success"}:
        return "success"
    return None


def _timestamp(event: dict[str, Any]) -> datetime:
    value = event.get("timestamp")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("authentication event is missing an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid ISO-8601 timestamp: {value!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"timestamp must include a timezone: {value!r}")
    return parsed.astimezone(timezone.utc)


def _source(event: dict[str, Any]) -> str:
    return str(event.get("source_ip", event.get("IpAddress", event.get("src_ip", "")))).strip()


def _user(event: dict[str, Any]) -> str:
    return str(event.get("target_user", event.get("user", "unknown"))).strip() or "unknown"


def summarize(
    events: list[dict[str, Any]],
    threshold: int = 5,
    window_minutes: int = 5,
    min_distinct_users: int = 3,
    success_lookback_minutes: int = 10,
) -> dict[str, Any]:
    """Summarize authentication signals by source within configurable time windows."""
    if threshold < 1 or window_minutes < 1 or min_distinct_users < 1 or success_lookback_minutes < 1:
        raise ValueError("threshold, window, distinct-user count, and lookback must all be at least 1")

    classified = [(event, kind) for event in events if (kind := _event_type(event)) is not None]
    failures = [(event, kind) for event, kind in classified if kind == "failure"]
    by_source = Counter(_source(event) or "unknown" for event, _ in failures)
    by_user = Counter(_user(event) for event, _ in failures)
    grouped: dict[str, list[tuple[datetime, str, str]]] = defaultdict(list)

    for event, kind in classified:
        source = _source(event)
        if not source or source in {"-", "::", "0.0.0.0"}:
            continue
        try:
            timestamp = _timestamp(event)
        except ValueError as exc:
            raise ValueError(f"invalid {kind} event for source {source!r}: {exc}") from exc
        grouped[source].append((timestamp, kind, _user(event)))

    findings: list[dict[str, Any]] = []
    window = timedelta(minutes=window_minutes)
    lookback = timedelta(minutes=success_lookback_minutes)

    for source in sorted(grouped):
        timeline = sorted(grouped[source], key=lambda item: item[0])
        failed = [item for item in timeline if item[1] == "failure"]
        successful = [item for item in timeline if item[1] == "success"]
        left = 0
        active_users: Counter[str] = Counter()
        peak: dict[str, Any] = {"count": 0, "distinct_users": 0}

        for right, (timestamp, _, user) in enumerate(failed):
            active_users[user] += 1
            while timestamp - failed[left][0] > window:
                old_user = failed[left][2]
                active_users[old_user] -= 1
                if active_users[old_user] == 0:
                    del active_users[old_user]
                left += 1
            count, distinct = right - left + 1, len(active_users)
            if (count, distinct) > (peak["count"], peak["distinct_users"]):
                peak = {
                    "count": count,
                    "distinct_users": distinct,
                    "start_utc": failed[left][0].isoformat().replace("+00:00", "Z"),
                    "end_utc": timestamp.isoformat().replace("+00:00", "Z"),
                    "target_users": sorted(active_users),
                }

        signals: list[str] = []
        if peak["count"] >= threshold:
            signals.append("FAILED_LOGON_BURST")
            if peak["distinct_users"] >= min_distinct_users:
                signals.append("POSSIBLE_PASSWORD_SPRAY")
            elif peak["distinct_users"] == 1:
                signals.append("POSSIBLE_SINGLE_ACCOUNT_BRUTE_FORCE")

        correlation = None
        for success_time, _, success_user in successful:
            preceding = [item for item in failed if timedelta(0) <= success_time - item[0] <= lookback]
            if len(preceding) >= threshold:
                correlation = {
                    "timestamp_utc": success_time.isoformat().replace("+00:00", "Z"),
                    "target_user": success_user,
                    "preceding_failures": len(preceding),
                    "lookback_minutes": success_lookback_minutes,
                }
        if correlation:
            signals.append("SUCCESS_AFTER_FAILURES_SAME_SOURCE")

        findings.append({
            "source": source,
            "failed_events": by_source[source],
            "unique_failed_accounts": len({_user(event) for event, _ in failures if _source(event) == source}),
            "peak_window": peak,
            "signals": signals,
            "correlated_success": correlation,
        })

    return {
        "analysis": "authentication_triage",
        "total_events": len(events),
        "authentication_events": len(classified),
        "failed_auth_events": len(failures),
        "parameters": {
            "window_minutes": window_minutes,
            "minimum_failures": threshold,
            "minimum_distinct_accounts_for_spray": min_distinct_users,
            "success_lookback_minutes": success_lookback_minutes,
        },
        "legacy_counts": {
            "sources_at_or_above_threshold": {s: n for s, n in sorted(by_source.items()) if n >= threshold},
            "users_at_or_above_threshold": {u: n for u, n in sorted(by_user.items()) if n >= threshold},
        },
        "sources": findings,
        "interpretation": [
            "Signals are triage leads, not proof of brute force or compromise.",
            "Same-source correlation may reflect NAT, VPN, shared egress, or unrelated users.",
            "Validate identity, asset criticality, logon type, source ownership, and endpoint activity.",
            "Input must be authorized and sanitized before publication.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("jsonl_file", type=Path, help="Windows/Linux authentication JSONL")
    parser.add_argument("--threshold", "--min-failures", dest="threshold", type=int, default=5)
    parser.add_argument("--window-minutes", type=int, default=5)
    parser.add_argument("--min-distinct-users", type=int, default=3)
    parser.add_argument("--success-lookback-minutes", type=int, default=10)
    args = parser.parse_args(argv)
    try:
        result = summarize(
            load_events(args.jsonl_file), args.threshold, args.window_minutes,
            args.min_distinct_users, args.success_lookback_minutes,
        )
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
