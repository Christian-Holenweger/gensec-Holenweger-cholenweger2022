# SentinelAI

SentinelAI (Security Log Analysis and Threat Intelligence Agent) is a Python
3.13 university project foundation demonstrating FastAgent orchestration and a
custom Model Context Protocol (MCP) client/server connection. This stage only
provides an interactive defensive-security assistant shell and a read-only MCP
health check. Log analysis, threat intelligence, and incident response are
future work.

## Initial architecture

- `app.py` defines the FastAgent assistant and an interactive terminal session.
- `fastagent.config.yaml` configures FastAgent's named `log_server` MCP client
  connection.
- `log_server.py` starts a small Python MCP server over local stdio and exposes
  only the read-only `health_check` tool. Its JSON-RPC messages use stdout;
  startup diagnostics go to stderr.
- The assistant is attached to that server and can call `health_check` over
  stdio. Independently, `app.py --check-mcp` creates an MCP SDK client and calls
  the same tool using the SDK's in-process transport. That path exercises MCP
  client/server tool invocation without starting a subprocess, contacting an
  LLM provider, or requiring an API key. `app.py --check-stdio` starts the
  server as a separate process and checks initialization, tool discovery, and
  tool invocation over stdio, also without an API key.

## Requirements

- Python 3.13
- A provider/model supported by FastAgent, plus its API credentials, for agent
  conversations. The MCP connectivity check does not need a provider or key.

## Installation

From this project directory, activate the existing project virtual environment
and install the dependencies with `uv`:

```bash
source .venv/bin/activate
uv pip install -r requirements.txt
uv pip check
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1` instead.
Do not recreate `.venv` if it already exists.

## Configuration

Copy `.env.example` to `.env` and set `OPENAI_API_KEY` to a key for the provider
you choose. Keep `.env` private; it is ignored by Git. FastAgent can also use its
supported provider/model settings and environment variables. No key is needed
for the MCP-only check.

The stdio server configuration uses `python log_server.py` with the project
directory as its working directory. Activate `.venv` before running the app so
the configured `python` command uses the installed project dependencies.

## Run

Start the interactive FastAgent terminal application:

```bash
python app.py
```

Use `/exit` in the interactive interface or press Ctrl+C to exit safely. Run
the in-process MCP health check without a model or API key:

```bash
python app.py --check-mcp
```

Test the actual stdio client/server connection, including initialization,
`tools/list`, and `tools/call`, without a model or API key:

```bash
python app.py --check-stdio
```

The server can also be started directly for manual inspection (its stdio is
reserved for MCP protocol messages):

```bash
python log_server.py
```

## Dependencies

`fast-agent-mcp` provides FastAgent orchestration; `mcp` is the Python MCP SDK
used directly by the custom server and no-key client health check.
