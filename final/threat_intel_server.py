"""Read-only threat-intelligence MCP server (MCP SDK 2.x FastMCP successor)."""

from __future__ import annotations

import asyncio
import logging
import sys
from typing import Any

import anyio
from mcp import types
from mcp.server import MCPServer
from mcp.shared.message import SessionMessage

from threat_intel import (
    REQUEST_TIMEOUT_SECONDS,
    correlate_log_findings as correlate_findings,
    enrich_ip as enrich,
    lookup_ip_reputation as lookup_reputation,
    validate_ip as validate_address,
)

# In MCP SDK 2.3, FastMCP was renamed MCPServer. This is the supported v2 API.
server = MCPServer("SentinelAI Threat Intelligence Server")


@server.tool()
async def health_check() -> str:
    """Confirm the separate threat-intelligence MCP server is responsive."""
    return "SentinelAI threat_intel_server is healthy and ready."


@server.tool()
async def validate_ip(ip_address: str) -> dict[str, Any]:
    """Validate an IP literal and classify it without making network requests."""
    return validate_address(ip_address)


@server.tool()
async def lookup_ip_reputation(ip_address: str) -> dict[str, Any]:
    """Return offline or optional VirusTotal reputation for an IP address."""
    return lookup_reputation(ip_address, timeout=REQUEST_TIMEOUT_SECONDS)


@server.tool()
async def enrich_ip(ip_address: str) -> dict[str, Any]:
    """Return IP classification, available reputation, source, and limitations."""
    return enrich(ip_address, timeout=REQUEST_TIMEOUT_SECONDS)


@server.tool()
async def correlate_log_findings(
    findings: list[dict[str, Any]],
    offline_only: bool = False,
) -> dict[str, Any]:
    """Enrich structured log findings using available offline or live data."""
    return correlate_findings(findings, timeout=REQUEST_TIMEOUT_SECONDS, offline_only=offline_only)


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
    # The protocol owns stdout; all human-readable diagnostics go to stderr.
    logging.basicConfig(level=logging.INFO, stream=sys.stderr)
    logging.getLogger(__name__).info("Starting SentinelAI threat intelligence MCP server over stdio")
    anyio.run(serve_stdio)
