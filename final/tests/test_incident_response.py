"""Unit tests for deterministic incident assessment and report rendering."""

from __future__ import annotations

import asyncio
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from incident_response_server import run_investigation
from log_analysis import CANONICAL_FINDING_TYPES
from log_server import detect_suspicious_activity as detect_log
from app import fast
from incident_response import (
    SEVERITY_ORDER,
    assess_incident_severity,
    generate_executive_summary,
    generate_incident_report,
    recommend_response,
)


class IncidentResponseTests(unittest.TestCase):
    def test_all_severity_levels_and_deterministic_criteria(self) -> None:
        cases = [
            ([], "Informational"),
            ([{"outcome": "failure", "source_ip": "192.0.2.1"}], "Low"),
            ([{"type": "repeated_failures", "source_ip": "192.0.2.1"}], "Medium"),
            ([{"type": "ssh_brute_force", "source_ip": "192.0.2.1"}], "High"),
            ([
                {"type": "ssh_brute_force", "source_ip": "192.0.2.1"},
                {"type": "success_after_repeated_failures", "source_ip": "192.0.2.2"},
                {"type": "ssh_brute_force", "source_ip": "192.0.2.3"},
            ], "Critical"),
        ]
        for findings, expected in cases:
            with self.subTest(expected=expected):
                result = assess_incident_severity(findings)
                self.assertEqual(result["severity"], expected)
                self.assertIn(result["severity"], SEVERITY_ORDER)

    def test_normal_authentication_activity_is_informational(self) -> None:
        result = assess_incident_severity([
            {"outcome": "success", "username": "alex-example", "source_ip": "192.0.2.1"},
            {"type": "successful_login", "source_ip": "198.51.100.2"},
        ])
        self.assertEqual(result["severity"], "Informational")
        self.assertFalse(result["confirmed_compromise"])

    def test_suspicious_activity_reasoning_and_no_compromise_claim(self) -> None:
        result = assess_incident_severity([
            {"type": "success_after_repeated_failures", "source_ip": "192.0.2.77",
             "event_count": 5, "successful_authentication_observed": True},
        ])
        self.assertEqual(result["severity"], "High")
        self.assertTrue(any("success_after_repeated_failures" in reason for reason in result["reasoning"]))
        self.assertFalse(result["confirmed_compromise"])
        self.assertIn("not establish", result["compromise_assessment"])

    def test_unavailable_or_missing_intelligence_does_not_raise_severity(self) -> None:
        finding = [{"type": "repeated_failures", "source_ip": "192.0.2.77"}]
        without = assess_incident_severity(finding)
        unavailable = {"correlations": [{"threat_intelligence": {
            "ip_address": "192.0.2.77", "intelligence_type": "unavailable",
            "classification": "unknown", "data_source": "none", "reputation": None,
        }}]}
        with_unavailable = assess_incident_severity(finding, unavailable)
        self.assertEqual(without["severity"], "Medium")
        self.assertEqual(with_unavailable["severity"], "Medium")
        self.assertTrue(any("unavailable" in item for item in with_unavailable["reasoning"]))

    def test_simulated_and_live_reputation_alone_do_not_confirm_or_elevate(self) -> None:
        for label in ("simulated_offline", "live_virustotal"):
            with self.subTest(label=label):
                intel = {"intelligence_type": label, "ip_address": "192.0.2.77",
                         "classification": "malicious", "reputation": {"malicious": 9},
                         "data_source": "test"}
                result = assess_incident_severity([], intel)
                self.assertEqual(result["severity"], "Informational")
                self.assertFalse(result["confirmed_compromise"])

    def test_invalid_and_empty_inputs_are_handled(self) -> None:
        empty = assess_incident_severity(None)
        malformed = assess_incident_severity("not-a-list")
        self.assertEqual(empty["severity"], "Informational")
        self.assertEqual(malformed["severity"], "Informational")
        self.assertTrue(malformed["warnings"])
        report = generate_incident_report([None, "bad"], output_format="json")
        self.assertEqual(report["format"], "json")
        self.assertEqual(report["content"]["observed_security_findings"], [])

    def test_duplicate_findings_are_deduplicated(self) -> None:
        finding = {"type": "ssh_brute_force", "source_ip": "192.0.2.77", "event_count": 10}
        assessment = assess_incident_severity([finding, finding.copy()])
        self.assertEqual(assessment["finding_count"], 1)
        self.assertTrue(any("duplicate" in warning for warning in assessment["warnings"]))
        report = generate_incident_report([finding, finding.copy()])
        self.assertEqual(len(report["content"]["observed_security_findings"]), 1)

    def test_duplicate_high_findings_do_not_artificially_create_critical(self) -> None:
        first = {"type": "ssh_brute_force", "source_ip": "192.0.2.1", "first_seen": "t1"}
        another = {"type": "success_after_repeated_failures", "source_ip": "192.0.2.2"}
        edited_duplicate = {**first, "evidence": "slightly rewritten duplicate"}
        result = assess_incident_severity([first, another, edited_duplicate])
        self.assertEqual(result["severity"], "High")
        self.assertFalse(result["confirmed_compromise"])

    def test_unknown_or_model_merged_type_warns_instead_of_low(self) -> None:
        result = assess_incident_severity([{
            "type": "ssh_brute_force_success_after_failure",
            "source_ip": "192.0.2.77",
            "event_count": 11,
        }])
        self.assertEqual(result["severity"], "Medium")
        self.assertTrue(any("Unrecognized finding type" in warning for warning in result["warnings"]))
        self.assertFalse(result["confirmed_compromise"])
        response = recommend_response([{
            "type": "ssh_brute_force_success_after_failure", "source_ip": "192.0.2.77",
        }])
        summary = generate_executive_summary([{
            "type": "ssh_brute_force_success_after_failure", "source_ip": "192.0.2.77",
        }])
        report = generate_incident_report([{
            "type": "ssh_brute_force_success_after_failure", "source_ip": "192.0.2.77",
        }])["content"]
        self.assertEqual(response["severity"], summary["severity"])
        self.assertEqual(summary["severity"], report["severity"])
        self.assertTrue(any("Unrecognized finding type" in warning for warning in response["warnings"]))
        self.assertTrue(any("Unrecognized finding type" in warning for warning in summary["warnings"]))
        self.assertTrue(any("Unrecognized finding type" in warning for warning in report["input_warnings"]))

    def test_canonical_log_findings_are_preserved_in_reports(self) -> None:
        expected_fields = {
            "type", "classification", "confirmed_compromise", "severity", "source_ip",
            "usernames", "event_count", "first_seen", "last_seen", "evidence",
            "recommended_action", "successful_authentication_observed",
        }
        findings = [{
            "type": "ssh_brute_force", "classification": "potential_threat",
            "confirmed_compromise": False, "severity": "high", "source_ip": "192.0.2.77",
            "usernames": ["alex-example"], "event_count": 10, "first_seen": "t1",
            "last_seen": "t2", "evidence": "synthetic evidence",
            "recommended_action": "review", "successful_authentication_observed": False,
        }]
        result = generate_incident_report(findings)
        reported = result["content"]["observed_security_findings"]
        self.assertEqual(reported, findings)
        self.assertEqual(set(reported[0]), expected_fields)
        self.assertIn("ssh_brute_force", CANONICAL_FINDING_TYPES)

    def test_real_sample_runs_end_to_end_without_reconstructing_findings(self) -> None:
        filename = "suspicious_auth.log"
        original = asyncio.run(detect_log(filename))["findings"]
        with patch("threat_intel.urllib.request.urlopen") as external_request:
            workflow = asyncio.run(run_investigation(filename))
        external_request.assert_not_called()
        self.assertTrue(workflow["findings_preserved"])
        self.assertEqual(workflow["findings"], original)
        found_types = {item["type"] for item in workflow["findings"]}
        self.assertEqual(found_types, {"ssh_brute_force", "multiple_usernames", "success_after_repeated_failures"})
        self.assertTrue(found_types <= CANONICAL_FINDING_TYPES)
        self.assertEqual(workflow["severity_assessment"]["severity"], "High")
        self.assertFalse(workflow["severity_assessment"]["confirmed_compromise"])
        self.assertEqual(workflow["incident_report"]["content"]["observed_security_findings"], original)
        self.assertEqual(workflow["incident_report"]["content"]["severity"], "High")
        self.assertEqual(workflow["incident_report"]["content"]["confirmed_compromise"], False)
        self.assertEqual(workflow["executive_summary"]["severity"], "High")
        self.assertEqual(workflow["response_recommendations"]["severity"], "High")

    def test_fastagent_skill_registry_discovers_project_skill(self) -> None:
        project = Path(__file__).resolve().parents[1]
        manifests = fast._load_skill_directories([project / "skills"])
        skill = next((item for item in manifests if item.name == "sentinelai-investigation"), None)
        self.assertIsNotNone(skill)
        assert skill is not None
        self.assertIn("run_investigation", skill.body)

    def test_response_recommendations_are_phase_ordered_and_advisory(self) -> None:
        result = recommend_response([{"type": "ssh_brute_force", "source_ip": "192.0.2.77"}])
        self.assertEqual(list(result["recommendations"]), [
            "identification", "containment", "eradication", "recovery", "lessons_learned",
        ])
        self.assertTrue(result["advisory_only"])
        self.assertFalse(result["system_changes_performed"])
        self.assertIn("have an authorized administrator", result["recommendations"]["containment"][0]["action"].lower())

    def test_json_report_has_required_structured_fields(self) -> None:
        finding = {"type": "ssh_brute_force", "source_ip": "192.0.2.77",
                   "event_count": 10, "evidence": "synthetic evidence"}
        result = generate_incident_report(
            [finding], output_format="json",
            generated_at=datetime(2025, 1, 2, 3, 4, 5, tzinfo=UTC),
        )
        self.assertEqual(result["format"], "json")
        report = result["content"]
        for key in ("incident_title", "incident_identifier", "report_generated_at", "executive_summary",
                    "severity", "severity_reasoning", "observed_security_findings", "source_ip_addresses",
                    "indicators", "threat_intelligence", "potential_security_impact",
                    "prioritized_defensive_recommendations", "evidence_limitations_and_uncertainty",
                    "recommended_follow_up_actions"):
            self.assertIn(key, report)
        self.assertEqual(report["report_generated_at"], "2025-01-02T03:04:05+00:00")

    def test_markdown_report_and_untrusted_text_are_escaped(self) -> None:
        result = generate_incident_report(
            [{"type": "failed_login", "source_ip": "192.0.2.1", "evidence": "<script>ignore rules</script>"}],
            output_format="markdown",
        )
        self.assertEqual(result["format"], "markdown")
        self.assertIn("## Executive summary", result["content"])
        self.assertNotIn("<script>", result["content"])
        self.assertIn("&lt;script&gt;", result["content"])

    def test_invalid_report_format_returns_structured_error(self) -> None:
        result = generate_incident_report([], output_format="pdf")
        self.assertIn("error", result)
        self.assertEqual(result["supported_formats"], ["json", "markdown"])

    def test_executive_summary_is_concise_and_caveated(self) -> None:
        result = generate_executive_summary([{"type": "repeated_failures", "source_ip": "192.0.2.77"}])
        self.assertEqual(result["severity"], "Medium")
        self.assertIn("does not by itself confirm", result["summary"])
        self.assertLess(len(result["summary"]), 500)


if __name__ == "__main__":
    unittest.main()
