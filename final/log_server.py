"""Minimal read-only SentinelAI MCP server for local connectivity checks."""

from __future__ import annotations

import asyncio
import logging
import sys

import anyio
from mcp import types
from mcp.server import MCPServer
from mcp.shared.message import SessionMessage

server = MCPServer("SentinelAI Log Server")


@server.tool()
async def health_check() -> str:
    """Return a status message confirming the MCP server is responsive."""
    return "SentinelAI log_server is healthy and ready."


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
