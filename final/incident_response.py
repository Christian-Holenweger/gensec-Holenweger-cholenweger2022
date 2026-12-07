"""Deterministic defensive incident assessment and report generation.

All input records are untrusted evidence. This module summarizes their
contents but never executes instructions, writes files, or changes systems.
"""

from __future__ import annotations

import hashlib
import html
import json
from datetime import UTC, datetime
from typing import Any, Literal

from log_analysis import CANONICAL_FINDING_TYPES

Severity = Literal["Informational", "Low", "Medium", "High", "Critical"]
SEVERITY_ORDER: tuple[Severity, ...] = ("Informational", "Low", "Medium", "High", "Critical")
MAX_FINDINGS = 100
MAX_TEXT_LENGTH = 2_000

_HIGH_RISK_TYPES = {"ssh_brute_force", "success_after_repeated_failures"}
_MEDIUM_RISK_TYPES = {"repeated_failures", "multiple_usernames"}
_NORMAL_TYPES = {"normal_authentication", "successful_login", "accepted_login"}


def _clean_text(value: Any, *, limit: int = MAX_TEXT_LENGTH) -> str:
    """Convert untrusted values to bounded, printable text."""
    if not isinstance(value, (str, int, float, bool)):
        return ""
    return str(value).replace("\x00", "")[:limit]


def _normalize_findings(findings: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate, bound, and exact-deduplicate a findings list."""
    warnings: list[str] = []
    if findings is None:
        return [], warnings
    if not isinstance(findings, list):
        return [], ["Findings input was not a list; no findings were assessed."]
    if len(findings) > MAX_FINDINGS:
        warnings.append(f"Findings were limited to the first {MAX_FINDINGS} entries.")
    unique: list[dict[str, Any]] = []
    fingerprints: set[str] = set()
    duplicate_count = 0
    for raw in findings[:MAX_FINDINGS]:
        if not isinstance(raw, dict):
            warnings.append("A malformed finding was skipped.")
            continue
        # Whitelist useful scalar fields to prevent arbitrary nested data from
        # bloating reports or being treated as control instructions.
        item: dict[str, Any] = {}
        for key in ("type", "finding_type", "classification", "confirmed_compromise", "severity",
                    "source_ip", "timestamp", "first_seen", "last_seen", "event_count", "username",
                    "usernames", "evidence", "recommended_action",
                    "successful_authentication_observed", "outcome"):
            if key not in raw:
                continue
            value = raw[key]
            if key == "usernames" and isinstance(value, list):
                item[key] = [_clean_text(user, limit=128) for user in value[:100] if _clean_text(user, limit=128)]
            elif key == "event_count":
                item[key] = value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0
            elif key in {"confirmed_compromise", "successful_authentication_observed"}:
                item[key] = value if isinstance(value, bool) else _clean_text(value).lower() == "true"
            elif isinstance(value, (str, int, float, bool)) or value is None:
                item[key] = _clean_text(value) if value is not None else None
        canonical = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        if canonical in fingerprints:
            duplicate_count += 1
            continue
        fingerprints.add(canonical)
        unique.append(item)
    if duplicate_count:
        warnings.append(f"Removed {duplicate_count} exact duplicate finding(s).")
    unknown_types = _unknown_finding_types(unique)
    if unknown_types:
        warnings.append("Unrecognized finding type(s) require manual review: " + ", ".join(unknown_types[:20]) + ".")
    return unique, warnings


def _finding_kind(finding: dict[str, Any]) -> str:
    """Return a normalized finding type."""
    return _clean_text(finding.get("type", finding.get("finding_type", "unknown"))).strip()


def _unknown_finding_types(findings: list[dict[str, Any]]) -> list[str]:
    """List noncanonical types while allowing untyped raw auth-event records."""
    known_types = CANONICAL_FINDING_TYPES | _NORMAL_TYPES
    return sorted({
        _finding_kind(f) for f in findings
        if _finding_kind(f) not in known_types
        and not (not f.get("type") and not f.get("finding_type")
                 and _clean_text(f.get("outcome", "")).lower() in {"success", "failure"})
    })


def assess_incident_severity(findings: Any, threat_intelligence: Any = None) -> dict[str, Any]:
    """Assign a deterministic severity with evidence-based reasoning.

    Simulated and third-party reputation can add context but never elevate the
    severity by themselves. Critical requires at least three distinct
    high-risk observed log findings spanning at least two source IPs.
    """
    normalized, warnings = _normalize_findings(findings)
    unknown_types = _unknown_finding_types(normalized)
    high_findings = [f for f in normalized if _finding_kind(f) in _HIGH_RISK_TYPES]
    high_ips = {f.get("source_ip") for f in high_findings if f.get("source_ip")}
    medium_findings = [f for f in normalized if _finding_kind(f) in _MEDIUM_RISK_TYPES]
    normal_only = bool(normalized) and all(
        _finding_kind(f) in _NORMAL_TYPES or _clean_text(f.get("outcome", "")).lower() == "success"
        for f in normalized
    )
    isolated_failures_only = bool(normalized) and all(
        not f.get("type") and not f.get("finding_type")
        and _clean_text(f.get("outcome", "")).lower() == "failure"
        for f in normalized
    )
    # Severity counts unique high-risk type/source pairs so repeated copies
    # cannot manufacture a Critical assessment.
    distinct_high_pairs = {
        (_finding_kind(f), f.get("source_ip", ""))
        for f in high_findings
    }

    if len(distinct_high_pairs) >= 3 and len(high_ips) >= 2:
        severity: Severity = "Critical"
        reasoning = [
            f"{len(distinct_high_pairs)} distinct high-risk finding type/source pairs span {len(high_ips)} source IP addresses.",
            "The combined observed activity meets the project's critical coordination threshold; this is a risk rating, not proof of compromise.",
        ]
    elif high_findings:
        severity = "High"
        kinds = sorted({_finding_kind(f) for f in high_findings})
        reasoning = [f"Observed log findings include high-risk pattern(s): {', '.join(kinds)}.",
                     "This indicates elevated authentication risk but does not establish unauthorized access or compromise."]
    elif medium_findings:
        severity = "Medium"
        reasoning = [f"Observed log findings include {len(medium_findings)} repeated-failure or multi-username pattern(s).",
                     "These patterns warrant investigation but do not establish successful access."]
    elif normal_only:
        severity = "Informational"
        reasoning = ["Supplied authentication records contain successful logins only and no recognized suspicious pattern.",
                     "Routine success records do not indicate an incident by themselves."]
    elif isolated_failures_only:
        severity = "Low"
        reasoning = ["Only isolated failed authentication events were supplied, with no recognized repeated pattern.",
                     "A failed login alone does not establish successful or unauthorized access."]
    elif unknown_types:
        severity = "Medium"
        reasoning = ["Unrecognized finding types are not silently mapped to low risk.",
                     "Manual review is required to map the supplied evidence to SentinelAI's canonical finding types."]
    elif normalized:
        severity = "Low"
        reasoning = [f"{len(normalized)} non-duplicate finding(s) were supplied, with no recognized high-risk pattern.",
                     "The available evidence is limited and does not establish compromise."]
    else:
        severity = "Informational"
        reasoning = ["No suspicious authentication findings were supplied.",
                     "An empty or normal result is not a guarantee that the environment is secure."]

    intelligence = _normalize_intelligence(threat_intelligence)
    if intelligence:
        kinds = sorted({item["intelligence_type"] for item in intelligence})
        reasoning.append(f"Threat intelligence sources present: {', '.join(kinds)}; intelligence alone does not determine severity.")
    if warnings:
        reasoning.append("Input validation raised warnings; review them before relying on this assessment.")
    return {
        "severity": severity,
        "severity_order": list(SEVERITY_ORDER),
        "reasoning": reasoning,
        "confirmed_compromise": False,
        "compromise_assessment": "The supplied findings do not establish a confirmed compromise. Reputation data or failed logins alone cannot confirm compromise.",
        "finding_count": len(normalized),
        "warnings": warnings,
    }


def _normalize_intelligence(value: Any) -> list[dict[str, Any]]:
    """Extract bounded intelligence records while preserving provenance labels."""
    if not isinstance(value, dict):
        return []
    records: list[dict[str, Any]] = []
    correlations = value.get("correlations")
    if isinstance(correlations, list):
        for correlation in correlations[:MAX_FINDINGS]:
            if not isinstance(correlation, dict):
                continue
            intelligence = correlation.get("threat_intelligence")
            if isinstance(intelligence, dict):
                records.append(_intel_record(intelligence))
    # Also accept one direct enrichment result or a mapping of IP to result.
    if isinstance(value.get("intelligence_type"), str):
        records.append(_intel_record(value))
    elif not isinstance(correlations, list):
        for item in list(value.values())[:MAX_FINDINGS]:
            if isinstance(item, dict) and isinstance(item.get("intelligence_type"), str):
                records.append(_intel_record(item))
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records:
        unique[(record["ip_address"], record["intelligence_type"])] = record
    return list(unique.values())


def _intel_record(value: dict[str, Any]) -> dict[str, Any]:
    """Normalize an intelligence record without upgrading its trust level."""
    label = value.get("intelligence_type")
    if label not in {"simulated_offline", "live_virustotal", "unavailable"}:
        label = "unavailable"
    raw_reputation = value.get("reputation")
    if isinstance(raw_reputation, dict):
        reputation: Any = {
            _clean_text(key, limit=64): item
            for key, item in list(raw_reputation.items())[:20]
            if isinstance(key, str) and isinstance(item, (str, int, float, bool))
        }
    elif isinstance(raw_reputation, (int, float, str)):
        reputation = raw_reputation
    else:
        reputation = None
    return {
        "ip_address": _clean_text(value.get("ip_address", "unknown"), limit=128),
        "intelligence_type": label,
        "classification": _clean_text(value.get("classification", "unknown"), limit=128),
        "data_source": _clean_text(value.get("data_source", "unknown"), limit=256),
        "reputation": reputation,
        "limitations": [_clean_text(x, limit=500) for x in value.get("limitations", [])[:10]]
        if isinstance(value.get("limitations"), list) else [],
    }


def recommend_response(findings: Any, severity: str | None = None) -> dict[str, Any]:
    """Return prioritized advisory actions across incident response phases."""
    normalized, warnings = _normalize_findings(findings)
    assessed_severity = assess_incident_severity(normalized)["severity"]
    if severity is not None and severity != assessed_severity:
        warnings.append("Provided severity did not match the deterministic assessment and was ignored.")
    severity = assessed_severity
    if severity in {"Critical", "High"}:
        priority = "immediate"
        identify = "Preserve relevant authentication logs and validate the timeline, source addresses, and affected accounts with the system owner."
        contain = "Have an authorized administrator assess proportionate, reversible access controls; SentinelAI does not apply changes."
    elif severity == "Medium":
        priority = "high"
        identify = "Review repeated failures, targeted usernames, and related authentication events in the relevant time window."
        contain = "Consider temporary, policy-approved rate limits or access restrictions after validating the activity."
    elif severity == "Low":
        priority = "normal"
        identify = "Validate the isolated event and check for related authentication activity."
        contain = "No containment action is indicated from this evidence alone; follow local policy if new evidence emerges."
    else:
        priority = "routine"
        identify = "Retain routine authentication monitoring and confirm log collection is functioning."
        contain = "No containment action is indicated by the supplied findings."

    observed_access = any(
        f.get("successful_authentication_observed") in ("True", True)
        for f in normalized
    )
    phases = {
        "identification": [{"priority": priority, "action": identify}],
        "containment": [{"priority": priority, "action": contain}],
        "eradication": [{"priority": "follow-up", "action": "If investigation confirms unauthorized access, follow the organization's approved credential and persistence-removal procedures; do not infer this need from failed attempts alone."}],
        "recovery": [{"priority": "follow-up", "action": "After the system owner verifies remediation, restore normal service under change control and monitor authentication activity."}],
        "lessons_learned": [{"priority": "follow-up", "action": "Document the timeline, detection gaps, response decisions, and tuning opportunities; retain evidence according to policy."}],
    }
    if observed_access:
        phases["identification"].append({"priority": "high", "action": "Verify the observed successful authentication with the account owner and review session, host, and audit records."})
    return {
        "severity": severity,
        "recommendations": phases,
        "advisory_only": True,
        "system_changes_performed": False,
        "warnings": warnings,
    }


def generate_executive_summary(findings: Any, threat_intelligence: Any = None) -> dict[str, Any]:
    """Create a short nontechnical summary without overstating certainty."""
    normalized, warnings = _normalize_findings(findings)
    assessment = assess_incident_severity(normalized, threat_intelligence)
    if not normalized:
        text = (f"Severity is {assessment['severity']}. No suspicious authentication findings were provided. "
                "This result does not guarantee that systems are secure.")
    else:
        count = len(normalized)
        ips = sorted({f.get("source_ip") for f in normalized if f.get("source_ip")})
        text = (f"Severity is {assessment['severity']}. The review includes {count} distinct security finding(s)"
                + (f" involving {len(ips)} source IP address(es)." if ips else ".")
                + " The evidence indicates activity requiring review, but does not by itself confirm a compromise.")
    intelligence = _normalize_intelligence(threat_intelligence)
    if intelligence:
        labels = sorted({item["intelligence_type"] for item in intelligence})
        text += " Intelligence available: " + ", ".join(labels) + "; simulated records are fictional, and unavailable data is inconclusive."
    return {"summary": text, "severity": assessment["severity"], "finding_count": len(normalized), "warnings": warnings}


def generate_incident_report(
    findings: Any,
    threat_intelligence: Any = None,
    *,
    output_format: str = "json",
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Build a structured incident report as JSON data or Markdown text."""
    fmt = output_format.lower().strip() if isinstance(output_format, str) else ""
    if fmt not in {"json", "markdown"}:
        return {"error": "output_format must be 'json' or 'markdown'.", "supported_formats": ["json", "markdown"]}
    normalized, warnings = _normalize_findings(findings)
    intelligence = _normalize_intelligence(threat_intelligence)
    assessment = assess_incident_severity(normalized, threat_intelligence)
    recommendations = recommend_response(normalized, assessment["severity"])
    summary = generate_executive_summary(normalized, threat_intelligence)["summary"]
    timestamp = (generated_at or datetime.now(UTC)).astimezone(UTC).isoformat()
    fingerprint = hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:10]
    incident_id = f"SNT-{timestamp[:10].replace('-', '')}-{fingerprint.upper()}"
    source_ips = sorted({f["source_ip"] for f in normalized if f.get("source_ip")})
    observed = [{key: value for key, value in item.items()} for item in normalized]
    potential_impact = _potential_impact(assessment["severity"], normalized)
    report = {
        "incident_title": _incident_title(assessment["severity"], normalized),
        "incident_identifier": incident_id,
        "report_generated_at": timestamp,
        "executive_summary": summary,
        "severity": assessment["severity"],
        "severity_reasoning": assessment["reasoning"],
        "confirmed_compromise": False,
        "observed_security_findings": observed,
        "source_ip_addresses": source_ips,
        "indicators": [{"type": "source_ip", "value": ip, "provenance": "observed in supplied log finding"} for ip in source_ips],
        "threat_intelligence": intelligence,
        "potential_security_impact": potential_impact,
        "prioritized_defensive_recommendations": recommendations["recommendations"],
        "evidence_limitations_and_uncertainty": _limitations(intelligence, warnings),
        "recommended_follow_up_actions": [action["action"] for action in recommendations["recommendations"]["identification"]],
        "input_warnings": warnings,
        "advisory_only": True,
    }
    if fmt == "json":
        return {"format": "json", "content": report}
    return {"format": "markdown", "content": _render_markdown(report)}


def _incident_title(severity: str, findings: list[dict[str, Any]]) -> str:
    """Build a bounded title from normalized finding types."""
    types = sorted({_finding_kind(f) for f in findings if _finding_kind(f) != "unknown"})
    label = ", ".join(types[:3]) if types else "Authentication activity review"
    return f"{severity} severity: {label}"[:240]


def _potential_impact(severity: str, findings: list[dict[str, Any]]) -> str:
    """Describe plausible impact without claiming that it occurred."""
    if any(f.get("successful_authentication_observed") in ("True", True) for f in findings):
        return "An authentication succeeded after observed failures. Account access may require validation; the supplied evidence does not establish unauthorized use."
    if severity in {"High", "Critical"}:
        return "The observed patterns may indicate elevated risk to account availability or access controls. No successful unauthorized access is established by these findings."
    if severity == "Medium":
        return "Repeated attempts may increase account lockout or credential-guessing risk. No successful access is established."
    if severity == "Low":
        return "A limited authentication event was observed; material impact is not established."
    return "No suspicious impact is indicated by the supplied findings; evidence is incomplete and this is not assurance of security."


def _limitations(intelligence: list[dict[str, Any]], warnings: list[str]) -> list[str]:
    """List evidence and provenance limitations for the report."""
    limits = [
        "Assessment is based only on user-supplied structured findings and was not independently validated against host records.",
        "Failed authentication attempts, simulated intelligence, and third-party reputation do not establish compromise.",
        "Unavailable or missing intelligence is inconclusive and is not evidence that an indicator is safe.",
    ]
    for item in intelligence:
        if item["intelligence_type"] == "simulated_offline":
            limits.append(f"{item['ip_address']}: offline intelligence is fictional and must not be treated as real-world evidence.")
        elif item["intelligence_type"] == "live_virustotal":
            limits.append(f"{item['ip_address']}: VirusTotal is third-party reputation context, not proof of activity or attribution.")
        else:
            limits.append(f"{item['ip_address']}: intelligence is unavailable or unverified.")
    if warnings:
        limits.append("Input validation raised warnings; consult the report's input_warnings field for details.")
    return limits


def _render_markdown(report: dict[str, Any]) -> str:
    """Render the structured report safely as human-readable Markdown."""
    def safe(value: Any) -> str:
        """Escape markup and flatten newlines in untrusted evidence text."""
        text = html.escape(str(value), quote=True).replace("\r", " ").replace("\n", " ")
        for marker in ("\\", "`", "*", "_", "[", "]", "(", ")", "#", "+", "-", "!", "|", ">"):
            text = text.replace(marker, "\\" + marker)
        return text
    lines = [
        f"# {safe(report['incident_title'])}", "",
        f"**Incident ID:** {safe(report['incident_identifier'])}  ",
        f"**Generated:** {safe(report['report_generated_at'])}  ",
        f"**Severity:** {safe(report['severity'])}  ",
        "**Confirmed compromise:** No", "",
        "## Executive summary", "", safe(report["executive_summary"]), "",
        "## Severity reasoning", "",
    ]
    lines.extend(f"- {safe(reason)}" for reason in report["severity_reasoning"])
    lines.extend(["", "## Observed findings", ""])
    if report["observed_security_findings"]:
        for finding in report["observed_security_findings"]:
            lines.append(f"- **{safe(_finding_kind(finding))}** — source `{safe(finding.get('source_ip', 'unknown'))}`; "
                         f"events: {safe(finding.get('event_count', 'not provided'))}; evidence: {safe(finding.get('evidence', 'not provided'))}")
    else:
        lines.append("- No suspicious findings provided.")
    lines.extend(["", "## Source IPs and threat intelligence", ""])
    if not report["threat_intelligence"]:
        lines.append("- No threat intelligence was supplied.")
    for item in report["threat_intelligence"]:
        lines.append(f"- `{safe(item['ip_address'])}` — **{safe(item['intelligence_type'])}**; "
                     f"classification: {safe(item['classification'])}; source: {safe(item['data_source'])}")
    lines.extend(["", "## Potential impact", "", safe(report["potential_security_impact"]), "",
                  "## Defensive recommendations", ""])
    for phase, actions in report["prioritized_defensive_recommendations"].items():
        lines.append(f"### {safe(phase.replace('_', ' ').title())}")
        lines.extend(f"- **{safe(action['priority'])}:** {safe(action['action'])}" for action in actions)
        lines.append("")
    lines.extend(["## Evidence limitations", ""])
    lines.extend(f"- {safe(item)}" for item in report["evidence_limitations_and_uncertainty"])
    return "\n".join(lines).rstrip() + "\n"
