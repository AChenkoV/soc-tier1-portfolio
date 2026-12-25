import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "automation-scripts"))

from analyze_auth_events import load_events, summarize


class AuthEventAnalysisTests(unittest.TestCase):
    def test_summarizes_windows_failed_logons(self):
        events = [
            {"event_id": 4625, "source_ip": "203.0.113.10", "target_user": "alice"},
            {"event_id": 4625, "source_ip": "203.0.113.10", "target_user": "bob"},
            {"event_id": 4624, "source_ip": "203.0.113.10", "target_user": "alice"},
        ]
        result = summarize(events, threshold=2)
        self.assertEqual(result["failed_auth_events"], 2)
        self.assertEqual(result["sources_over_threshold"]["203.0.113.10"], 2)
        self.assertNotIn("alice", result["users_over_threshold"])

    def test_summarizes_linux_failed_password(self):
        events = [
            {"event": "Failed password", "source_ip": "198.51.100.5", "user": "lab"},
            {"event": "Failed password", "source_ip": "198.51.100.5", "user": "lab"},
        ]
        self.assertEqual(summarize(events, 2)["failed_auth_events"], 2)

    def test_rejects_zero_threshold(self):
        with self.assertRaises(ValueError):
            summarize([], 0)

    def test_loads_jsonl(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "events.jsonl"
            path.write_text(json.dumps({"event_id": 4625}) + "\n", encoding="utf-8")
            self.assertEqual(len(load_events(path)), 1)


if __name__ == "__main__":
    unittest.main()
