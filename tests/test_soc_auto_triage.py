"""CLI and provider tests; all external HTTP calls are mocked."""
import hashlib
import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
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

    def test_sha256_is_recognized_case_insensitively(self):
        digest = "A" * 64
        self.assertEqual(soc.resolve_indicator(digest), ("hash", digest.lower()))

    def test_file_is_hashed_in_chunks(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.bin"
            path.write_bytes(b"training sample")
            expected = hashlib.sha256(b"training sample").hexdigest()
            self.assertEqual(soc.resolve_indicator(str(path)), ("hash", expected))

    def test_invalid_indicator_is_rejected(self):
        with self.assertRaises(soc.EnrichmentError):
            soc.resolve_indicator("not-an-indicator")


class ProviderTests(unittest.TestCase):
    @patch.object(soc.requests, "get")
    def test_private_ip_is_not_sent_to_provider(self, mock_get):
        result = soc.check_ip("192.168.1.10")
        self.assertEqual(result["verdict"], "NOT_PUBLIC")
        mock_get.assert_not_called()

    @patch.object(soc.requests, "get")
    def test_abuseipdb_score_is_contextual_signal(self, mock_get):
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
        mock_get.assert_called_once()
        self.assertEqual(mock_get.call_args.args[0], soc.ABUSEIPDB_URL)

    @patch.object(soc.requests, "get")
    def test_virus_total_no_report_is_not_clean(self, mock_get):
        mock_get.return_value = Mock(status_code=404)
        result = soc.check_hash("a" * 64, "test-key")
        self.assertEqual(result["verdict"], "NO_REPORT")
        self.assertNotEqual(result["verdict"], "CLEAN")

    @patch.object(soc.requests, "get")
    def test_virus_total_zero_detections_is_not_called_clean(self, mock_get):
        response = Mock(status_code=200)
        response.json.return_value = {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 0, "suspicious": 0, "undetected": 70}
        }}}
        response.raise_for_status.return_value = None
        mock_get.return_value = response
        result = soc.check_hash("b" * 64, "test-key")
        self.assertEqual(result["verdict"], "NO_MALICIOUS_DETECTIONS_REPORTED")


class CliTests(unittest.TestCase):
    def run_cli(self, indicator, environment):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.dict("os.environ", environment, clear=True):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = soc.main([indicator])
        return code, stdout.getvalue(), stderr.getvalue()

    @patch.object(soc.requests, "get")
    def test_private_ip_cli_runs_without_api_key(self, mock_get):
        code, output, error = self.run_cli("192.168.1.50", {})
        self.assertEqual(code, 0)
        self.assertIn("NOT_PUBLIC", output)
        self.assertEqual(error, "")
        mock_get.assert_not_called()

    @patch.object(soc.requests, "get")
    def test_loopback_ip_cli_runs_without_api_key(self, mock_get):
        code, output, _ = self.run_cli("127.0.0.1", {})
        self.assertEqual(code, 0)
        self.assertIn("NOT_PUBLIC", output)
        mock_get.assert_not_called()

    def test_public_ip_fails_clearly_without_api_key(self):
        code, _, error = self.run_cli("8.8.8.8", {})
        self.assertEqual(code, 2)
        self.assertIn("ABUSEIPDB_API_KEY", error)

    @patch.object(soc.requests, "get")
    def test_public_ip_success_with_mocked_provider(self, mock_get):
        response = Mock()
        response.json.return_value = {"data": {
            "abuseConfidenceScore": 95, "countryCode": "NL",
            "isp": "Example Hosting", "isTor": True
        }}
        response.raise_for_status.return_value = None
        mock_get.return_value = response
        code, output, error = self.run_cli("8.8.8.8", {"ABUSEIPDB_API_KEY": "dummy"})
        self.assertEqual(code, 0)
        self.assertIn("ELEVATED_ABUSE_SIGNAL", output)
        self.assertEqual(error, "")
        mock_get.assert_called_once()

    def test_hash_fails_clearly_without_api_key(self):
        code, _, error = self.run_cli("a" * 64, {})
        self.assertEqual(code, 2)
        self.assertIn("VT_API_KEY", error)


if __name__ == "__main__":
    unittest.main()
