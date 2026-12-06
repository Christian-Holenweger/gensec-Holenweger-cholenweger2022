"""SentinelAI command-line entry point."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Sequence

from fast_agent.core.fastagent import FastAgent
from mcp import Client, StdioServerParameters

from log_server import server as log_server

PROJECT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = PROJECT_DIR / "fastagent.config.yaml"

# The MCP server is declared in fastagent.config.yaml and attached to the agent.
fast = FastAgent(
    "SentinelAI",
    config_path=str(CONFIG_PATH),
    parse_cli_args=False,
)


@fast.agent(
    name="sentinel",
    instruction=(
        "You are SentinelAI, a defensive cybersecurity assistant. This is the "
        "initial project foundation: explain your capabilities clearly and do "
        "not claim to analyze logs or perform threat intelligence or incident "
        "response. You may use the read-only health_check tool to verify the "
        "local MCP connection."
    ),
    servers=["log_server"],
    tools={"log_server": ["health_check"]},
)
async def run_interactive() -> None:
    """Show the welcome message and run the FastAgent interactive session."""
    print("=" * 60)
    print(" SentinelAI — Security Log Analysis and Threat Intelligence Agent")
    print(" Initial foundation | Type /exit or press Ctrl+C to quit")
    print("=" * 60)
    async with fast.run() as agent:
        await agent.interactive()


async def check_mcp_health() -> int:
    """Call the MCP health tool without starting an LLM provider."""
    try:
        # This check uses the MCP SDK's in-process transport. Normal agent
        # orchestration uses the configured stdio connection in fastagent.config.yaml.
        async with Client(log_server, mode="legacy") as client:
            result = await client.call_tool("health_check", {})
        for content in result.content:
            if hasattr(content, "text"):
                print(content.text)
        if result.is_error:
            print("MCP health check failed.")
            return 1
        print("MCP health check passed (MCP client/server tool call succeeded).")
        return 0
    except Exception as exc:
        print(f"MCP health check failed: {exc}")
        return 1


async def check_stdio_health() -> int:
    """Initialize, discover tools, and invoke health_check over local stdio."""
    params = StdioServerParameters(
        command=sys.executable,
        args=["-u", str(PROJECT_DIR / "log_server.py")],
        cwd=str(PROJECT_DIR),
    )
    try:
        async with asyncio.timeout(10):
            async with Client(
                params,
                read_timeout_seconds=5,
            ) as client:
                print(f"MCP stdio initialized ({client.protocol_version}).")
                tools = await client.list_tools()
                tool_names = [tool.name for tool in tools.tools]
                print(f"Discovered tools: {', '.join(tool_names)}")
                if "health_check" not in tool_names:
                    raise RuntimeError("The MCP server did not advertise health_check.")
                result = await client.call_tool("health_check", {})
                for content in result.content:
                    if hasattr(content, "text"):
                        print(content.text)
                if result.is_error:
                    raise RuntimeError("The MCP health_check tool returned an error.")
        print("MCP stdio check passed (initialize, tools/list, and tools/call).")
        return 0
    except TimeoutError:
        print("MCP stdio check failed: timed out after 10 seconds.")
        return 1
    except Exception as exc:
        print(f"MCP stdio check failed: {exc}")
        return 1


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse application-specific command-line options."""
    parser = argparse.ArgumentParser(description="SentinelAI defensive security CLI")
    parser.add_argument(
        "--check-mcp",
        action="store_true",
        help="call the local MCP health_check tool without an API key",
    )
    parser.add_argument(
        "--check-stdio",
        action="store_true",
        help="test local stdio MCP initialization, tool discovery, and invocation",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the health check or start the interactive agent."""
    args = parse_args(argv)
    try:
        if args.check_mcp:
            return asyncio.run(check_mcp_health())
        if args.check_stdio:
            return asyncio.run(check_stdio_health())
        asyncio.run(run_interactive())
    except KeyboardInterrupt:
        print("\nSentinelAI session ended safely.")
    except Exception as exc:  # FastAgent surfaces provider/configuration errors here.
        print(f"SentinelAI could not start: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
