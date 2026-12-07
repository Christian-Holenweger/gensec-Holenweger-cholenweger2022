"""Parsing and heuristic analysis for Linux SSH authentication logs.

Log text is treated only as data. These functions never execute or interpret
instructions contained in log messages.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any

_SSH_LINE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sshd(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)
_AUTH = re.compile(
    r"^(?P<action>Accepted|Failed)\s+(?P<method>\S+)\s+for\s+"
    r"(?:(?P<invalid>invalid user)\s+)?(?P<username>\S+)\s+from\s+"
    r"(?P<ip>\S+)(?:\s+port\s+\d+)?(?:\s+.*)?$"
)
_INVALID_USER = re.compile(r"^Invalid user\s+(?P<username>\S+)\s+from\s+(?P<ip>\S+)(?:\s+.*)?$")
CANONICAL_FINDING_TYPES = frozenset({
    "ssh_brute_force",
    "repeated_failures",
    "multiple_usernames",
    "success_after_repeated_failures",
})
_MONTHS = {name: index for index, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
)}


@dataclass(frozen=True, slots=True)
class AuthEvent:
    """One recognized SSH authentication event."""

    timestamp: str
    outcome: str
    username: str
    source_ip: str
    method: str
    invalid_username: bool
    line_number: int


@dataclass(frozen=True, slots=True)
class ParseResult:
    """Recognized events and counts of lines that could not be parsed."""

    events: tuple[AuthEvent, ...]
    malformed_lines: int
    ignored_lines: int


@dataclass(frozen=True, slots=True)
class DetectionThresholds:
    """Configurable heuristic thresholds (defaults cover a 10-minute window)."""

    repeat_failure_threshold: int = 5
    brute_force_threshold: int = 10
    multi_username_threshold: int = 3
    success_after_failures_threshold: int = 3
    window_minutes: int = 10

    def __post_init__(self) -> None:
        if min(asdict(self).values()) < 1:
            raise ValueError("Detection thresholds must all be positive integers.")


DEFAULT_THRESHOLDS = DetectionThresholds()


def parse_auth_log(text: str, *, year: int | None = None) -> ParseResult:
    """Parse classic syslog-style OpenSSH authentication messages.

    Syslog records omit the year; callers can supply it for reproducible
    analysis. Otherwise the current UTC year is used.
    """
    log_year = year if year is not None else datetime.now(UTC).year
    events: list[AuthEvent] = []
    malformed = ignored = 0
    for line_number, line in enumerate(text.splitlines(), start=1):
        match = _SSH_LINE.match(line)
        if not match:
            if "sshd" in line:
                malformed += 1
            else:
                ignored += 1
            continue
        message = match.group("message")
        auth = _AUTH.match(message)
        invalid_match = _INVALID_USER.match(message)
        if auth:
            try:
                timestamp = datetime.strptime(
                    f"{log_year} {_MONTHS[match.group('month')]} {match.group('day')} {match.group('clock')}",
                    "%Y %m %d %H:%M:%S",
                ).replace(tzinfo=UTC).isoformat()
            except ValueError:
                malformed += 1
                continue
            events.append(AuthEvent(
                timestamp, "success" if auth.group("action") == "Accepted" else "failure",
                auth.group("username"), auth.group("ip"), auth.group("method"),
                bool(auth.group("invalid")), line_number,
            ))
        elif invalid_match:
            try:
                timestamp = datetime.strptime(
                    f"{log_year} {_MONTHS[match.group('month')]} {match.group('day')} {match.group('clock')}",
                    "%Y %m %d %H:%M:%S",
                ).replace(tzinfo=UTC).isoformat()
            except ValueError:
                malformed += 1
                continue
            events.append(AuthEvent(timestamp, "failure", invalid_match.group("username"),
                                    invalid_match.group("ip"), "invalid_user", True, line_number))
        else:
            ignored += 1
    return ParseResult(tuple(events), malformed, ignored)


def summarize_events(parsed: ParseResult) -> dict[str, Any]:
    """Return a structured count and time-range summary."""
    events = parsed.events
    counts = Counter(event.outcome for event in events)
    return {
        "total_events": len(events), "successful_logins": counts["success"],
        "failed_logins": counts["failure"], "invalid_username_events": sum(e.invalid_username for e in events),
        "unique_source_ips": sorted({e.source_ip for e in events}),
        "unique_usernames": sorted({e.username for e in events}),
        "first_event": min((e.timestamp for e in events), default=None),
        "last_event": max((e.timestamp for e in events), default=None),
        "malformed_lines": parsed.malformed_lines, "ignored_lines": parsed.ignored_lines,
    }


def detect_suspicious_activity(
    parsed: ParseResult, thresholds: DetectionThresholds = DEFAULT_THRESHOLDS
) -> list[dict[str, Any]]:
    """Detect repeated failures and success-after-failure patterns by source IP."""
    by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for event in parsed.events:
        by_ip[event.source_ip].append(event)
    findings: list[dict[str, Any]] = []
    window_seconds = thresholds.window_minutes * 60
    for ip, events in by_ip.items():
        events.sort(key=lambda item: item.timestamp)
        # Sliding windows are anchored at each event to handle sparse logs.
        windows: list[list[AuthEvent]] = []
        for start_index, start in enumerate(events):
            start_time = datetime.fromisoformat(start.timestamp)
            window = [event for event in events[start_index:] if
                      (datetime.fromisoformat(event.timestamp) - start_time).total_seconds() <= window_seconds]
            if window:
                windows.append(window)
        failure_windows = [w for w in windows if any(e.outcome == "failure" for e in w)]
        if failure_windows:
            # Username spread is a separate signal; it does not depend on the
            # repeated-failure threshold being met first.
            username_windows = [w for w in failure_windows if len({e.username for e in w if e.outcome == "failure"})
                                >= thresholds.multi_username_threshold]
            if username_windows:
                window = max(username_windows, key=lambda w: len({e.username for e in w if e.outcome == "failure"}))
                failure_events = [e for e in window if e.outcome == "failure"]
                names = sorted({e.username for e in failure_events})
                findings.append(_finding(
                    "multiple_usernames", "medium", ip, failure_events, len(failure_events), names,
                    f"Authentication failures targeted {len(names)} distinct usernames.",
                    "Review targeted accounts and consider SSH allowlisting or rate limiting.",
                ))
        repeated_windows = [w for w in windows if sum(e.outcome == "failure" for e in w) >= thresholds.repeat_failure_threshold]
        if repeated_windows:
            window = max(repeated_windows, key=lambda w: sum(e.outcome == "failure" for e in w))
            failure_events = [e for e in window if e.outcome == "failure"]
            count = len(failure_events)
            names = sorted({e.username for e in failure_events})
            findings.append(_finding(
                "ssh_brute_force" if count >= thresholds.brute_force_threshold else "repeated_failures",
                "high" if count >= thresholds.brute_force_threshold else "medium", ip, window,
                count, names, f"{count} failed authentication events from one IP in {thresholds.window_minutes} minutes.",
                "Review the source and account activity; apply rate limits or block the source if verified.",
            ))
        for success in (event for event in events if event.outcome == "success"):
            success_time = datetime.fromisoformat(success.timestamp)
            preceding = [event for event in events if event.outcome == "failure" and
                         event.timestamp <= success.timestamp and
                         (success_time - datetime.fromisoformat(event.timestamp)).total_seconds() <= window_seconds]
            if len(preceding) >= thresholds.success_after_failures_threshold:
                evidence = preceding + [success]
                findings.append(_finding(
                    "success_after_repeated_failures", "high", ip, evidence, len(preceding),
                    sorted({event.username for event in evidence}),
                    f"Successful authentication followed {len(preceding)} failures from this IP.",
                    "Validate the login with the account owner and review session and host audit records.",
                    successful_authentication_observed=True,
                ))
    return findings


def _finding(kind: str, severity: str, ip: str, events: list[AuthEvent], count: int,
             usernames: list[str], evidence: str, action: str,
             successful_authentication_observed: bool = False) -> dict[str, Any]:
    """Build a consistent, explicitly non-confirmatory finding record."""
    return {
        "type": kind, "classification": "potential_threat", "confirmed_compromise": False,
        "severity": severity, "source_ip": ip, "usernames": usernames,
        "event_count": count, "first_seen": min(e.timestamp for e in events),
        "last_seen": max(e.timestamp for e in events), "evidence": evidence,
        "recommended_action": action,
        "successful_authentication_observed": successful_authentication_observed,
    }
