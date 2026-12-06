"""Automated tests for SSH authentication parsing, heuristics, and file boundaries."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import log_server
from log_analysis import DetectionThresholds, detect_suspicious_activity, parse_auth_log, summarize_events


class LogAnalysisTests(unittest.TestCase):
    def test_normal_authentication_activity(self) -> None:
        parsed = parse_auth_log(
            "Dec  1 08:00:01 host sshd[1]: Accepted publickey for alex-example from 192.0.2.1 port 22 ssh2\n"
            "Dec  1 08:02:01 host sshd[2]: Failed password for sam-example from 198.51.100.2 port 22 ssh2\n",
            year=2025,
        )
        self.assertEqual([event.outcome for event in parsed.events], ["success", "failure"])
        self.assertEqual(parsed.events[0].source_ip, "192.0.2.1")
        self.assertEqual(parsed.events[1].username, "sam-example")
        self.assertEqual(detect_suspicious_activity(parsed), [])
        self.assertEqual(summarize_events(parsed)["successful_logins"], 1)

    def test_suspicious_activity_and_success_after_failures(self) -> None:
        sample = (Path(__file__).parents[1] / "samples" / "suspicious_auth.log").read_text()
        parsed = parse_auth_log(sample, year=2025)
        findings = detect_suspicious_activity(parsed)
        types = {finding["type"] for finding in findings}
        self.assertTrue({"ssh_brute_force", "multiple_usernames", "success_after_repeated_failures"} <= types)
        success = next(f for f in findings if f["type"] == "success_after_repeated_failures")
        self.assertFalse(success["confirmed_compromise"])
        self.assertTrue(success["successful_authentication_observed"])
        self.assertTrue(success["source_ip"])
        self.assertTrue(success["usernames"])

    def test_malformed_and_ignored_lines(self) -> None:
        parsed = parse_auth_log("not a log line\nDec 99 25:61:00 host sshd[1]: Accepted password for x from 192.0.2.1\n")
        self.assertEqual(len(parsed.events), 0)
        self.assertEqual(parsed.malformed_lines, 1)
        self.assertEqual(parsed.ignored_lines, 1)

    def test_empty_log(self) -> None:
        parsed = parse_auth_log("")
        self.assertEqual(summarize_events(parsed)["total_events"], 0)
        self.assertEqual(detect_suspicious_activity(parsed), [])

    def test_configurable_thresholds(self) -> None:
        parsed = parse_auth_log(
            "Dec  1 08:00:01 host sshd[1]: Failed password for alex-example from 192.0.2.1 port 22 ssh2\n"
            "Dec  1 08:00:02 host sshd[2]: Failed password for alex-example from 192.0.2.1 port 22 ssh2\n"
        )
        self.assertEqual(detect_suspicious_activity(parsed), [])
        findings = detect_suspicious_activity(parsed, DetectionThresholds(2, 3, 2, 2, 10))
        self.assertEqual(findings[0]["type"], "repeated_failures")

    def test_multiple_usernames_is_an_independent_signal(self) -> None:
        parsed = parse_auth_log(
            "Dec  1 08:00:01 host sshd[1]: Invalid user alex-example from 192.0.2.1 port 22\n"
            "Dec  1 08:00:02 host sshd[2]: Invalid user sam-example from 192.0.2.1 port 22\n"
            "Dec  1 08:00:03 host sshd[3]: Invalid user taylor-example from 192.0.2.1 port 22\n"
        )
        findings = detect_suspicious_activity(parsed)
        self.assertEqual([finding["type"] for finding in findings], ["multiple_usernames"])

    def test_rejects_unauthorized_paths_and_files(self) -> None:
        for filename in ("../secret.log", "/etc/passwd.log", "subdir/file.log", "notes.txt"):
            with self.subTest(filename=filename), self.assertRaises(ValueError):
                log_server.read_sample_log(filename)

    def test_rejects_symbolic_link_escape_and_reads_empty_sample(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "empty.log").write_text("")
            (root / "escape.log").symlink_to(Path(__file__))
            with patch.object(log_server, "SAMPLES_DIR", root):
                self.assertEqual(log_server.read_sample_log("empty.log"), "")
                with self.assertRaises(ValueError):
                    log_server.read_sample_log("escape.log")

    def test_rejects_oversized_sample(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "large.log").write_bytes(b"x" * (log_server.MAX_LOG_BYTES + 1))
            with patch.object(log_server, "SAMPLES_DIR", root):
                with self.assertRaises(ValueError):
                    log_server.read_sample_log("large.log")


if __name__ == "__main__":
    unittest.main()
