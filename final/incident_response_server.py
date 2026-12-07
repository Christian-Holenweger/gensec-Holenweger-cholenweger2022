"""Read-only incident assessment and reporting MCP server."""

from __future__ import annotations

import asyncio
import logging
import sys
from typing import Any

import anyio
from mcp import types
from mcp.server import MCPServer
from mcp.shared.message import SessionMessage

from log_analysis import CANONICAL_FINDING_TYPES
from log_server import analyze_log as analyze_log_file
from log_server import detect_suspicious_activity as detect_log_findings
from threat_intel_server import correlate_log_findings as correlate_threat_intelligence
from incident_response import (
    assess_incident_severity as assess,
    generate_executive_summary as summarize,
    generate_incident_report as build_report,
    recommend_response as recommend,
)

# MCP SDK 2.3.0 uses MCPServer, the supported successor to FastMCP.
server = MCPServer("SentinelAI Incident Response Server")


@server.tool()
async def health_check() -> str:
    """Confirm that the incident response server is available."""
    return "SentinelAI incident_response_server is healthy and ready."


@server.tool()
async def assess_incident_severity(
    findings: list[dict[str, Any]],
    threat_intelligence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assess findings using transparent deterministic severity criteria."""
    return assess(findings, threat_intelligence)


@server.tool()
async def recommend_response(
    findings: list[dict[str, Any]],
    severity: str | None = None,
) -> dict[str, Any]:
    """Return advisory actions grouped by incident response phase."""
    return recommend(findings, severity)


@server.tool()
async def generate_incident_report(
    findings: list[dict[str, Any]],
    threat_intelligence: dict[str, Any] | None = None,
    output_format: str = "json",
) -> dict[str, Any]:
    """Return a structured JSON or human-readable Markdown incident report."""
    return build_report(findings, threat_intelligence, output_format=output_format)


@server.tool()
async def generate_executive_summary(
    findings: list[dict[str, Any]],
    threat_intelligence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate a concise nontechnical incident summary."""
    return summarize(findings, threat_intelligence)


@server.tool()
async def run_investigation(filename: str, output_format: str = "json") -> dict[str, Any]:
    """Run log detection through offline correlation and reporting deterministically.

    Original finding dictionaries flow directly from log detection to
    correlation, assessment, recommendations, summary, and report. No LLM is
    asked to recreate or paraphrase the evidence between these steps.
    """
    log_summary = await analyze_log_file(filename)
    if not isinstance(log_summary, dict) or log_summary.get("error"):
        return {"error": log_summary.get("error", "Log analysis returned an invalid result.")
                if isinstance(log_summary, dict) else "Log analysis returned an invalid result."}
    detection = await detect_log_findings(filename)
    if not isinstance(detection, dict) or detection.get("error"):
        return {"error": detection.get("error", "Activity detection returned an invalid result.")
                if isinstance(detection, dict) else "Activity detection returned an invalid result."}
    findings = detection.get("findings")
    if not isinstance(findings, list):
        return {"error": "Log analysis did not return a structured findings list."}

    # Offline-only is deliberate: integrated no-key investigations never
    # transmit evidence to an external reputation provider.
    intelligence = await correlate_threat_intelligence(findings, offline_only=True)
    assessment = assess(findings, intelligence)
    response = recommend(findings, assessment["severity"])
    executive_summary = summarize(findings, intelligence)
    report = build_report(findings, intelligence, output_format=output_format)
    return {
        "workflow": ["log_discovery", "log_analysis", "suspicious_activity_detection",
                     "threat_intelligence_correlation", "severity_assessment",
                     "defensive_recommendations", "executive_summary", "incident_report"],
        "source_log": filename,
        "canonical_finding_types": sorted(CANONICAL_FINDING_TYPES),
        "findings_preserved": True,
        "findings": findings,
        "log_analysis_summary": log_summary.get("summary", {}),
        "detection_settings": {key: value for key, value in detection.items() if key != "findings"},
        "threat_intelligence": intelligence,
        "severity_assessment": assessment,
        "response_recommendations": response,
        "executive_summary": executive_summary,
        "incident_report": report,
    }


async def serve_stdio() -> None:
    """Serve MCP JSON-RPC over native asyncio stdio pipes."""
    incoming_send, incoming_receive = anyio.create_memory_object_stream(0)
    outgoing_send, outgoing_receive = anyio.create_memory_object_stream(0)
    loop = asyncio.get_running_loop()
    stdin_reader = asyncio.StreamReader()
    stdin_protocol = asyncio.StreamReaderProtocol(stdin_reader)
    await loop.connect_read_pipe(lambda: stdin_protocol, sys.stdin.buffer)
    stdout_protocol = asyncio.streams.FlowControlMixin(loop=loop)
    stdout_transport, _ = await loop.connect_write_pipe(lambda: stdout_protocol, sys.stdout.buffer)
    stdout_writer = asyncio.StreamWriter(stdout_transport, stdout_protocol, stdin_reader, loop)

    async def read_requests() -> None:
        async with incoming_send:
            while line := await stdin_reader.readline():
                try:
                    message = types.jsonrpc_message_adapter.validate_json(line, by_name=False)
                except Exception as exc:
                    await incoming_send.send(exc)
                    continue
                await incoming_send.send(SessionMessage(message))

    async def write_responses() -> None:
        async with outgoing_receive:
            async for session_message in outgoing_receive:
                payload = session_message.message.model_dump_json(by_alias=True, exclude_unset=True)
                stdout_writer.write(payload.encode("utf-8") + b"\n")
                await stdout_writer.drain()

    async with anyio.create_task_group() as task_group:
        task_group.start_soon(read_requests)
        task_group.start_soon(write_responses)
        try:
            await server._lowlevel_server.run(
                incoming_receive,
                outgoing_send,
                server._lowlevel_server.create_initialization_options(),
            )
        finally:
            task_group.cancel_scope.cancel()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    logging.getLogger(__name__).info("Starting SentinelAI incident response MCP server over stdio")
    anyio.run(serve_stdio)
