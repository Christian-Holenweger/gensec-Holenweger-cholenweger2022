"""Threat intelligence validation and provider behavior tests (network mocked)."""

from __future__ import annotations

import json
import urllib.error
import unittest
from unittest.mock import Mock, patch

from threat_intel import (
    OFFLINE_INTELLIGENCE,
    correlate_log_findings,
    enrich_ip,
    lookup_ip_reputation,
    validate_ip,
)


class ThreatIntelTests(unittest.TestCase):
    def test_valid_and_invalid_ip_inputs(self) -> None:
        self.assertTrue(validate_ip("8.8.8.8")["valid"])
        self.assertTrue(validate_ip("2001:4860:4860::8888")["valid"])
        self.assertFalse(validate_ip("not-an-ip")["valid"])
        self.assertFalse(validate_ip("999.1.1.1")["valid"])
        self.assertFalse(validate_ip("")["valid"])

    def test_ipv4_ipv6_and_special_address_classifications(self) -> None:
        public_v4 = validate_ip("8.8.8.8")
        public_v6 = validate_ip("2001:4860:4860::8888")
        self.assertEqual(public_v4["version"], 4)
        self.assertEqual(public_v6["version"], 6)
        self.assertEqual(public_v4["address_type"], "public")
        self.assertEqual(public_v6["address_type"], "public")
        cases = {
            "10.0.0.1": "private", "127.0.0.1": "loopback", "169.254.1.1": "link_local",
            "192.0.2.1": "documentation", "224.0.0.1": "multicast", "240.0.0.1": "reserved",
            "2001:db8::1": "documentation", "::1": "loopback", "fc00::1": "private",
        }
        for address, expected in cases.items():
            with self.subTest(address=address):
                self.assertEqual(validate_ip(address)["address_type"], expected)
                self.assertFalse(validate_ip(address)["eligible_for_external_lookup"])

    def test_offline_reputation_is_explicitly_simulated(self) -> None:
        result = lookup_ip_reputation("192.0.2.77", api_key="must-not-be-used")
        self.assertEqual(result["intelligence_type"], "simulated_offline")
        self.assertEqual(result["status"], "available")
        self.assertIn("fictional", result["data_source"].lower())
        self.assertNotIn("must-not-be-used", json.dumps(result))

    def test_unknown_ip_without_key_is_unavailable_not_safe(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            result = lookup_ip_reputation("8.8.4.4")
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["classification"], "unknown")
        self.assertIn("not evidence", " ".join(result["limitations"]))

    def test_missing_key_is_reported_without_request(self) -> None:
        with patch.dict("os.environ", {}, clear=True), patch("threat_intel.urllib.request.urlopen") as request:
            result = lookup_ip_reputation("1.1.1.1")
        self.assertEqual(result["status"], "unavailable")
        request.assert_not_called()

    def test_mocked_virustotal_success(self) -> None:
        payload = {"data": {"attributes": {"reputation": -8, "last_analysis_stats": {
            "malicious": 4, "suspicious": 1, "harmless": 2, "undetected": 3,
        }}}}
        response = Mock()
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        response.read.return_value = json.dumps(payload).encode()
        with patch("threat_intel.urllib.request.urlopen", return_value=response) as request:
            result = lookup_ip_reputation("8.8.4.4", api_key="mock-secret")
        self.assertEqual(result["intelligence_type"], "live_virustotal")
        self.assertEqual(result["classification"], "malicious")
        self.assertEqual(result["reputation"]["malicious"], 4)
        self.assertNotIn("mock-secret", json.dumps(result))
        sent_request = request.call_args.args[0]
        self.assertEqual(sent_request.get_header("X-apikey"), "mock-secret")
        self.assertEqual(request.call_args.kwargs["timeout"], 5.0)

    def test_rate_limit_authentication_and_provider_failures(self) -> None:
        for code, status in ((401, "authentication_failed"), (429, "rate_limited"), (503, "service_unavailable")):
            error = urllib.error.HTTPError("https://example.invalid", code, "hidden details", {}, None)
            with self.subTest(code=code), patch("threat_intel.urllib.request.urlopen", side_effect=error):
                result = lookup_ip_reputation("8.8.4.4", api_key="do-not-return")
                self.assertEqual(result["status"], status)
                self.assertNotIn("do-not-return", json.dumps(result))
                self.assertNotIn("hidden details", json.dumps(result))
        with patch("threat_intel.urllib.request.urlopen", side_effect=TimeoutError()):
            result = lookup_ip_reputation("8.8.4.4", api_key="secret")
        self.assertEqual(result["status"], "service_unavailable")
        with patch("threat_intel.urllib.request.urlopen", return_value=_response(b"not-json")):
            result = lookup_ip_reputation("8.8.4.4", api_key="secret")
        self.assertEqual(result["status"], "malformed_response")

    def test_non_public_addresses_never_trigger_external_request(self) -> None:
        addresses = ["10.0.0.2", "127.0.0.1", "192.0.2.77", "224.0.0.1", "2001:db8::5"]
        with patch("threat_intel.urllib.request.urlopen") as request:
            for address in addresses:
                lookup_ip_reputation(address, api_key="test-key")
        request.assert_not_called()

    def test_offline_only_correlation_does_not_query_public_ip_even_with_key(self) -> None:
        with patch("threat_intel.urllib.request.urlopen") as request:
            result = correlate_log_findings(
                [{"type": "ssh_brute_force", "source_ip": "8.8.8.8"}],
                api_key="test-key", offline_only=True,
            )
        request.assert_not_called()
        intel = result["correlations"][0]["threat_intelligence"]
        self.assertEqual(intel["status"], "unavailable")
        self.assertIn("disabled", " ".join(intel["limitations"]))

    def test_correlation_enriches_suspicious_finding(self) -> None:
        result = correlate_log_findings([
            {"type": "ssh_brute_force", "source_ip": "192.0.2.77", "severity": "high"},
            {"type": "invalid", "source_ip": "bad-address"},
            {"type": "missing-address"},
        ])
        self.assertEqual(result["correlation_count"], 2)
        self.assertEqual(result["correlations"][0]["threat_intelligence"]["intelligence_type"], "simulated_offline")
        self.assertEqual(result["correlations"][1]["threat_intelligence"]["status"], "invalid_input")


def _response(body: bytes) -> Mock:
    response = Mock()
    response.__enter__ = Mock(return_value=response)
    response.__exit__ = Mock(return_value=False)
    response.read.return_value = body
    return response


if __name__ == "__main__":
    unittest.main()
