"""Regression tests for the offline authentication-event analyzer."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "automation-scripts"))
from analyze_auth_events import load_events, summarize


class AuthEventAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.events = [
            {"timestamp":"2026-01-14T09:10:00Z","event_id":4625,"source_ip":"203.0.113.44","target_user":"a"},
            {"timestamp":"2026-01-14T09:10:18Z","event_id":4625,"source_ip":"203.0.113.44","target_user":"b"},
            {"timestamp":"2026-01-14T09:10:41Z","event_id":4625,"source_ip":"203.0.113.44","target_user":"c"},
            {"timestamp":"2026-01-14T09:11:05Z","event_id":4625,"source_ip":"203.0.113.44","target_user":"d"},
            {"timestamp":"2026-01-14T09:11:28Z","event_id":4625,"source_ip":"203.0.113.44","target_user":"a"},
            {"timestamp":"2026-01-14T09:12:05Z","event_id":4624,"source_ip":"203.0.113.44","target_user":"d"},
        ]

    def test_detects_spray_candidate_and_correlates_later_success(self):
        result = summarize(self.events, threshold=3, min_distinct_users=3)
        finding = result["sources"][0]
        self.assertIn("POSSIBLE_PASSWORD_SPRAY", finding["signals"])
        self.assertIn("SUCCESS_AFTER_FAILURES_SAME_SOURCE", finding["signals"])
        self.assertEqual(finding["correlated_success"]["target_user"], "d")

    def test_detects_single_account_pattern_without_calling_it_compromise(self):
        events = [dict(e, target_user="same") for e in self.events[:4]]
        finding = summarize(events, threshold=3)["sources"][0]
        self.assertIn("POSSIBLE_SINGLE_ACCOUNT_BRUTE_FORCE", finding["signals"])
        self.assertNotIn("COMPROMISED", " ".join(finding["signals"]))

    def test_events_outside_window_do_not_form_burst(self):
        events = [
            dict(self.events[0], timestamp="2026-01-14T09:00:00Z"),
            dict(self.events[1], timestamp="2026-01-14T09:20:00Z"),
        ]
        self.assertEqual(summarize(events, threshold=2)["sources"][0]["peak_window"]["count"], 1)

    def test_success_without_prior_failures_is_not_correlated(self):
        result = summarize([self.events[-1]], threshold=1)
        self.assertIsNone(result["sources"][0]["correlated_success"])

    def test_linux_failed_password_is_supported(self):
        events = [
            {"timestamp":"2026-01-14T09:00:00Z","event":"Failed password","source_ip":"198.51.100.2","user":"lab"},
            {"timestamp":"2026-01-14T09:00:10Z","event":"Accepted password","source_ip":"198.51.100.2","user":"lab"},
        ]
        self.assertEqual(summarize(events, threshold=1)["failed_auth_events"], 1)

    def test_non_auth_event_is_counted_but_not_analyzed(self):
        result = summarize([{"timestamp":"2026-01-14T09:00:00Z","event_id":1}])
        self.assertEqual(result["total_events"], 1)
        self.assertEqual(result["authentication_events"], 0)

    def test_rejects_timestamp_without_timezone(self):
        bad = [dict(self.events[0], timestamp="2026-01-14T09:00:00")]
        with self.assertRaises(ValueError):
            summarize(bad)

    def test_rejects_invalid_parameters(self):
        with self.assertRaises(ValueError):
            summarize([], threshold=0)

    def test_rejects_non_object_jsonl(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.jsonl"
            path.write_text('[]\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "JSON object"):
                load_events(path)

    def test_loads_jsonl_and_ignores_blank_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            path.write_text(json.dumps(self.events[0]) + "\n\n", encoding="utf-8")
            self.assertEqual(len(load_events(path)), 1)


if __name__ == "__main__":
    unittest.main()
