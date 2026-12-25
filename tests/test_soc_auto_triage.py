"""Unit tests for the SOC IOC enrichment CLI (network calls are mocked)."""
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

MODULE_PATH = Path(__file__).parents[1] / "automation-scripts" / "soc_auto_triage.py"
SPEC = importlib.util.spec_from_file_location("soc_auto_triage", MODULE_PATH)
soc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(soc)


class IndicatorTests(unittest.TestCase):
    def test_ipv4_is_recognized(self):
        self.assertEqual(soc.resolve_indicator("8.8.8.8"), ("ip", "8.8.8.8"))

    def test_ipv6_is_recognized(self):
        self.assertEqual(soc.resolve_indicator("2001:4860:4860::8888")[0], "ip")

    def test_sha256_is_recognized(self):
        digest = "a" * 64
        self.assertEqual(soc.resolve_indicator(digest), ("hash", digest))

    def test_file_is_hashed(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.bin"
            path.write_bytes(b"training sample")
            expected = hashlib.sha256(b"training sample").hexdigest()
            self.assertEqual(soc.resolve_indicator(str(path)), ("hash", expected))

    def test_invalid_indicator_is_rejected(self):
        with self.assertRaises(soc.EnrichmentError):
            soc.resolve_indicator("not-an-indicator")

    def test_private_ip_is_not_queried(self):
        result = soc.check_ip("192.168.1.10", "unused")
        self.assertEqual(result["verdict"], "NOT_PUBLIC")


class ProviderTests(unittest.TestCase):
    @patch.object(soc.requests, "get")
    def test_virus_total_no_report_is_not_clean(self, mock_get):
        response = Mock(status_code=404)
        mock_get.return_value = response
        result = soc.check_hash("a" * 64, "test-key")
        self.assertEqual(result["verdict"], "NO_REPORT")
        self.assertNotEqual(result["verdict"], "CLEAN")

    @patch.object(soc.requests, "get")
    def test_abuseipdb_score_is_reported_as_signal(self, mock_get):
        response = Mock()
        response.json.return_value = {"data": {
            "abuseConfidenceScore": 75, "countryCode": "US",
            "isp": "Example ISP", "isTor": False
        }}
        response.raise_for_status.return_value = None
        mock_get.return_value = response
        result = soc.check_ip("8.8.8.8", "test-key")
        self.assertEqual(result["verdict"], "ELEVATED_ABUSE_SIGNAL")
        self.assertIn("75%", result["confidence"])


if __name__ == "__main__":
    unittest.main()
