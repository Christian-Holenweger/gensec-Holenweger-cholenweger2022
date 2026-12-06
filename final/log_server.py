"""Read-only MCP tools for synthetic SentinelAI SSH authentication logs."""

from __future__ import annotations

import asyncio
import logging
import os
import stat
import sys
from pathlib import Path
from typing import Any

import anyio
from mcp import types
from mcp.server import MCPServer
from mcp.shared.message import SessionMessage
from log_analysis import (
    DEFAULT_THRESHOLDS,
    DetectionThresholds,
    detect_suspicious_activity as detect_events,
    parse_auth_log,
    summarize_events,
)

server = MCPServer("SentinelAI Log Server")
SAMPLES_DIR = Path(__file__).resolve().parent / "samples"
MAX_LOG_BYTES = 1_000_000


@server.tool()
async def health_check() -> str:
    """Return a status message confirming the MCP server is responsive."""
    return "SentinelAI log_server is healthy and ready."


def read_sample_log(filename: str) -> str:
    """Read a bounded regular file directly beneath samples, rejecting links."""
    if (not filename or filename in {".", ".."} or Path(filename).is_absolute()
            or "/" in filename or "\\" in filename or "\x00" in filename):
        raise ValueError("Provide a log filename located directly in the samples directory.")
    if Path(filename).suffix != ".log":
        raise ValueError("Only .log files in the samples directory can be read.")
    directory_fd = _open_samples_dir()
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            file_fd = os.open(filename, flags, dir_fd=directory_fd)
        except OSError as exc:
            raise ValueError("The requested sample log is unavailable or is a symbolic link.") from exc
        with os.fdopen(file_fd, "rb") as stream:
            file_stat = os.fstat(stream.fileno())
            if not stat.S_ISREG(file_stat.st_mode):
                raise ValueError("Only regular sample log files can be read.")
            if file_stat.st_size > MAX_LOG_BYTES:
                raise ValueError(f"Sample log exceeds the {MAX_LOG_BYTES}-byte limit.")
            data = stream.read(MAX_LOG_BYTES + 1)
            if len(data) > MAX_LOG_BYTES:
                raise ValueError(f"Sample log exceeds the {MAX_LOG_BYTES}-byte limit.")
    finally:
        os.close(directory_fd)
    return data.decode("utf-8", errors="replace")


def _open_samples_dir() -> int:
    """Open the samples directory without following a replacement symlink."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        directory_fd = os.open(SAMPLES_DIR, flags)
    except OSError as exc:
        raise ValueError("The project's samples directory is unavailable or is a symbolic link.") from exc
    if not stat.S_ISDIR(os.fstat(directory_fd).st_mode):
        os.close(directory_fd)
        raise ValueError("The project's samples path is not a directory.")
    return directory_fd


def _load_parsed(filename: str):
    """Load and parse one permitted sample log."""
    return parse_auth_log(read_sample_log(filename))


@server.tool()
async def list_log_files() -> dict[str, Any]:
    """List available regular .log files in the project's synthetic samples directory."""
    files: list[dict[str, Any]] = []
    try:
        directory_fd = _open_samples_dir()
        try:
            for filename in sorted(os.listdir(directory_fd)):
                if Path(filename).suffix != ".log":
                    continue
                try:
                    item_stat = os.stat(filename, dir_fd=directory_fd, follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(item_stat.st_mode) and item_stat.st_size <= MAX_LOG_BYTES:
                    files.append({"filename": filename, "size_bytes": item_stat.st_size})
        finally:
            os.close(directory_fd)
    except (OSError, ValueError) as exc:
        return {"error": str(exc), "files": []}
    return {"files": files, "maximum_file_size_bytes": MAX_LOG_BYTES}


@server.tool()
async def analyze_log(filename: str) -> dict[str, Any]:
    """Parse a sample log and return its authentication events and parse summary."""
    try:
        parsed = _load_parsed(filename)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}
    return {
        "filename": filename,
        "events": [event.__dict__ if hasattr(event, "__dict__") else {
            "timestamp": event.timestamp, "outcome": event.outcome, "username": event.username,
            "source_ip": event.source_ip, "method": event.method,
            "invalid_username": event.invalid_username, "line_number": event.line_number,
        } for event in parsed.events],
        "summary": summarize_events(parsed),
    }


@server.tool()
async def detect_suspicious_activity(
    filename: str,
    repeat_failure_threshold: int = DEFAULT_THRESHOLDS.repeat_failure_threshold,
    brute_force_threshold: int = DEFAULT_THRESHOLDS.brute_force_threshold,
    multi_username_threshold: int = DEFAULT_THRESHOLDS.multi_username_threshold,
    success_after_failures_threshold: int = DEFAULT_THRESHOLDS.success_after_failures_threshold,
    window_minutes: int = DEFAULT_THRESHOLDS.window_minutes,
) -> dict[str, Any]:
    """Apply configurable heuristics and return potential authentication threats."""
    try:
        parsed = _load_parsed(filename)
        thresholds = DetectionThresholds(repeat_failure_threshold, brute_force_threshold,
                                         multi_username_threshold, success_after_failures_threshold,
                                         window_minutes)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}
    return {"filename": filename, "thresholds": thresholds.__dict__ if hasattr(thresholds, "__dict__") else {
        "repeat_failure_threshold": thresholds.repeat_failure_threshold,
        "brute_force_threshold": thresholds.brute_force_threshold,
        "multi_username_threshold": thresholds.multi_username_threshold,
        "success_after_failures_threshold": thresholds.success_after_failures_threshold,
        "window_minutes": thresholds.window_minutes,
    }, "findings": detect_events(parsed, thresholds),
            "confirmed_compromise": False}


@server.tool()
async def summarize_log(filename: str) -> dict[str, Any]:
    """Return event counts, distinct sources and users, and log time range."""
    try:
        parsed = _load_parsed(filename)
    except (OSError, ValueError) as exc:
        return {"error": str(exc)}
    return {"filename": filename, **summarize_events(parsed)}


async def serve_stdio() -> None:
    """Serve MCP JSON-RPC over stdio and delegate protocol handling to the SDK."""
    # The SDK's default stdio wrapper reads pipes through file wrappers that
    # stalled in this Python 3.13 subprocess environment. Native asyncio pipe
    # transports feed the same SDK dispatcher without worker-thread pipe reads.
    incoming_send, incoming_receive = anyio.create_memory_object_stream(0)
    outgoing_send, outgoing_receive = anyio.create_memory_object_stream(0)
    loop = asyncio.get_running_loop()
    stdin_reader = asyncio.StreamReader()
    stdin_protocol = asyncio.StreamReaderProtocol(stdin_reader)
    await loop.connect_read_pipe(lambda: stdin_protocol, sys.stdin.buffer)
    stdout_protocol = asyncio.streams.FlowControlMixin(loop=loop)
    stdout_transport, _ = await loop.connect_write_pipe(
        lambda: stdout_protocol,
        sys.stdout.buffer,
    )
    stdout_writer = asyncio.StreamWriter(
        stdout_transport,
        stdout_protocol,
        stdin_reader,
        loop,
    )

    async def read_requests() -> None:
        """Read one JSON-RPC message per line from stdin."""
        async with incoming_send:
            while True:
                line = await stdin_reader.readline()
                if not line:
                    return
                try:
                    message = types.jsonrpc_message_adapter.validate_json(line, by_name=False)
                except Exception as exc:
                    await incoming_send.send(exc)
                    continue
                await incoming_send.send(SessionMessage(message))

    async def write_responses() -> None:
        """Write MCP JSON-RPC messages to stdout without diagnostic output."""
        async with outgoing_receive:
            async for session_message in outgoing_receive:
                payload = session_message.message.model_dump_json(
                    by_alias=True,
                    exclude_unset=True,
                )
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
    # Keep diagnostics on stderr; stdout is reserved for MCP protocol messages.
    logging.basicConfig(level=logging.INFO)
    logging.getLogger(__name__).info("Starting SentinelAI MCP server over stdio")
    anyio.run(serve_stdio)
