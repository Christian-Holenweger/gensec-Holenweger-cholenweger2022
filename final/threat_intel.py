"""Defensive IP validation and threat-intelligence enrichment.

Offline records are fictional examples tied to reserved documentation IPs.
Live VirusTotal lookups use only globally routable IPs and never imply that an
IP is safe when the service has no usable information.
"""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.request
from typing import Any

REQUEST_TIMEOUT_SECONDS = 5.0
VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/ip_addresses/{}"

# These fictional entries deliberately use documentation-only address blocks.
OFFLINE_INTELLIGENCE: dict[str, dict[str, Any]] = {
    "192.0.2.77": {
        "classification": "simulated_suspicious",
        "reputation": {"malicious": 4, "suspicious": 1, "harmless": 0},
        "description": "Fictional repeated SSH authentication attempts in a teaching dataset.",
    },
    "198.51.100.88": {
        "classification": "simulated_suspicious",
        "reputation": {"malicious": 2, "suspicious": 2, "harmless": 0},
        "description": "Fictional username enumeration pattern in a teaching dataset.",
    },
}


def validate_ip(value: str) -> dict[str, Any]:
    """Validate an IPv4/IPv6 literal and classify its address properties."""
    if not isinstance(value, str) or not value.strip():
        return {"valid": False, "input": value, "error": "Provide an IP address literal."}
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return {"valid": False, "input": value, "error": "Invalid IPv4 or IPv6 address."}
    classification = _classify_address(address)
    return {
        "valid": True,
        "ip_address": str(address),
        "version": address.version,
        **classification,
        "eligible_for_external_lookup": classification["address_type"] == "public",
    }


def _classify_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> dict[str, Any]:
    """Describe address properties with explicit special-use precedence."""
    if address.is_loopback:
        kind = "loopback"
    elif address.is_link_local:
        kind = "link_local"
    elif address.is_multicast:
        kind = "multicast"
    elif address.is_reserved:
        kind = "reserved"
    elif address.is_private:
        kind = "private"
    elif not address.is_global:
        kind = "non_public"
    else:
        kind = "public"
    # Documentation ranges may be considered global by some Python releases.
    # Explicitly mark them non-public so they can never reach a provider.
    if address in ipaddress.ip_network("192.0.2.0/24") or address in ipaddress.ip_network("198.51.100.0/24") \
            or address in ipaddress.ip_network("203.0.113.0/24") \
            or address in ipaddress.ip_network("2001:db8::/32"):
        kind = "documentation"
    return {
        "address_type": kind,
        "is_global": bool(address.is_global and kind == "public"),
        "is_private": address.is_private,
        "is_loopback": address.is_loopback,
        "is_link_local": address.is_link_local,
        "is_multicast": address.is_multicast,
        "is_reserved": address.is_reserved,
    }


def lookup_ip_reputation(
    value: str,
    *,
    api_key: str | None = None,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
    offline_only: bool = False,
) -> dict[str, Any]:
    """Look up fictional offline records or optionally query VirusTotal.

    ``urlopen`` is kept as a module-level reference to make the external call
    straightforward to mock in tests. The key is read from the environment by
    default and is never included in returned data or errors.
    """
    validated = validate_ip(value)
    if not validated["valid"]:
        return _unavailable(str(value), "invalid_input", validated["error"])
    ip = validated["ip_address"]
    offline = OFFLINE_INTELLIGENCE.get(ip)
    if offline:
        return {
            "ip_address": ip,
            "status": "available",
            "intelligence_type": "simulated_offline",
            "classification": offline["classification"],
            "reputation": offline["reputation"],
            "data_source": "SentinelAI fictional offline teaching dataset",
            "limitations": ["Simulated fictional data; not a real-world reputation assessment."],
            "description": offline["description"],
        }
    if not validated["eligible_for_external_lookup"]:
        return _unavailable(ip, "unavailable", "Non-public addresses are not submitted to external services.")
    if offline_only:
        return _unavailable(ip, "unavailable", "No offline record is available; live lookups are disabled for this workflow.")
    key = api_key if api_key is not None else os.environ.get("VIRUSTOTAL_API_KEY")
    if not key:
        return _unavailable(ip, "unavailable", "No offline record is available and VirusTotal credentials are not configured.")
    if timeout <= 0:
        return _unavailable(ip, "unavailable", "The external request timeout must be positive.")

    request = urllib.request.Request(
        VIRUSTOTAL_API_URL.format(ip),
        headers={"x-apikey": key, "Accept": "application/json", "User-Agent": "SentinelAI/0.3"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            payload = json.loads(response.read(1_000_001))
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return _unavailable(ip, "authentication_failed", "VirusTotal rejected the configured credentials.", "VirusTotal")
        if exc.code == 429:
            return _unavailable(ip, "rate_limited", "VirusTotal rate limit was reached; retry later.", "VirusTotal")
        return _unavailable(ip, "service_unavailable", f"VirusTotal returned HTTP {exc.code}.", "VirusTotal")
    except (urllib.error.URLError, TimeoutError, OSError):
        return _unavailable(ip, "service_unavailable", "VirusTotal could not be reached before the request timed out.", "VirusTotal")
    except (json.JSONDecodeError, UnicodeDecodeError):
        return _unavailable(ip, "malformed_response", "VirusTotal returned malformed JSON.", "VirusTotal")
    if not isinstance(payload, dict):
        return _unavailable(ip, "malformed_response", "VirusTotal returned an unexpected response structure.", "VirusTotal")
    try:
        attributes = payload["data"]["attributes"]
        reputation = attributes["reputation"]
        stats = attributes["last_analysis_stats"]
        if not isinstance(reputation, int) or not isinstance(stats, dict):
            raise KeyError("invalid fields")
        normalized_stats = {name: int(stats.get(name, 0)) for name in ("malicious", "suspicious", "harmless", "undetected")}
    except (KeyError, TypeError, ValueError):
        return _unavailable(ip, "malformed_response", "VirusTotal response lacked valid reputation fields.", "VirusTotal")
    malicious = normalized_stats["malicious"]
    suspicious = normalized_stats["suspicious"]
    classification = "malicious" if malicious else "suspicious" if suspicious else "no_detections_reported"
    return {
        "ip_address": ip,
        "status": "available",
        "intelligence_type": "live_virustotal",
        "classification": classification,
        "reputation": {"score": reputation, **normalized_stats},
        "data_source": "VirusTotal API v3 IP address report",
        "limitations": ["Aggregated third-party detections can be incomplete or stale.",
                        "No detections reported does not establish that an IP is safe."],
    }


def _unavailable(ip: str, status: str, reason: str, source: str = "none") -> dict[str, Any]:
    """Represent unavailable information without implying a benign verdict."""
    return {
        "ip_address": ip,
        "status": status,
        "intelligence_type": "unavailable",
        "classification": "unknown",
        "reputation": None,
        "data_source": source,
        "limitations": [reason, "Unavailable intelligence is not evidence that the IP address is safe."],
    }


def enrich_ip(
    value: str,
    *,
    api_key: str | None = None,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
    offline_only: bool = False,
) -> dict[str, Any]:
    """Combine IP address classification with available reputation data."""
    validation = validate_ip(value)
    if not validation["valid"]:
        return {**validation, **_unavailable(str(value), "invalid_input", validation["error"])}
    return {**validation, **lookup_ip_reputation(value, api_key=api_key, timeout=timeout,
                                                  offline_only=offline_only)}


def correlate_log_findings(
    findings: list[dict[str, Any]], *, api_key: str | None = None,
    timeout: float = REQUEST_TIMEOUT_SECONDS,
    offline_only: bool = False,
) -> dict[str, Any]:
    """Enrich unique source IPs from structured suspicious log findings."""
    correlated: list[dict[str, Any]] = []
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        source = finding.get("source_ip")
        if not isinstance(source, str):
            continue
        correlated.append({
            "finding_index": index,
            "finding_type": finding.get("type", finding.get("finding_type", "unknown")),
            "log_finding": finding,
            "threat_intelligence": enrich_ip(source, api_key=api_key, timeout=timeout,
                                              offline_only=offline_only),
        })
    return {
        "correlation_count": len(correlated),
        "correlations": correlated,
        "limitations": ["Correlations provide context only and do not confirm compromise or attribution."],
    }
