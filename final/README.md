# SentinelAI

SentinelAI (Security Log Analysis and Threat Intelligence Agent) is a Python
3.13 university project demonstrating FastAgent orchestration, a custom MCP
client, and a custom MCP server. This stage provides defensive analysis of
synthetic Linux SSH authentication logs using local, read-only tools.

## Architecture and safety boundaries

- `app.py` configures the FastAgent assistant and provides no-key diagnostics.
- `fastagent.config.yaml` launches `log_server.py` as a local stdio MCP server.
- `log_server.py` exposes `health_check`, `list_log_files`, `analyze_log`,
  `detect_suspicious_activity`, and `summarize_log`.
- `log_analysis.py` contains reusable parsing, summary, and heuristic detection
  functions.
- `samples/` holds synthetic examples. Tools can read only direct `.log` files
  in this directory, reject symlinks and path traversal, and enforce a 1 MB
  per-file limit. They do not access host logs or modify files.

MCP protocol messages use stdout; server diagnostics use stderr. The local MCP
tools are read-only. Log content is untrusted data and is never interpreted as
instructions or executed.

## Detection logic and limits

Defaults use a 10-minute window: 5 failures trigger repeated-failure findings,
10 trigger a potential SSH brute-force finding, 3 distinct attempted usernames
trigger a multiple-usernames finding, and 3 failures followed by a success from
the same source IP trigger a success-after-failures finding. The tool accepts
positive integer overrides for all thresholds. Findings include source IP,
usernames, event counts, timestamps, severity, evidence, and suggested
defensive actions.

Findings are heuristic potential threats, not proof of compromise. A successful
authentication after failures is explicitly recorded, but no rule marks a
confirmed compromise. Logs use classic syslog timestamps without a year, so the
parser assumes the current UTC year unless a caller supplies one. This initial
stage does not integrate threat intelligence, inspect system logs, validate
whether a login was authorized, or perform incident response.

## Requirements and installation

- Python 3.13
- FastAgent `0.10.78` and MCP SDK `2.3.0` (pinned in `requirements.txt`)
- A FastAgent supported model and provider credentials only for interactive
  conversations. Parsing tests and MCP diagnostics do not require API keys.

Use the existing project virtual environment; do not recreate it if present:

```bash
source .venv/bin/activate
uv pip install -r requirements.txt
uv pip check
```

Copy `.env.example` to `.env` and set the provider key required by your chosen
FastAgent provider for interactive conversations. Keep `.env` private. No key
is needed for the local diagnostics or unit tests.

## Run

Start the interactive assistant:

```bash
python app.py
```

Example requests include “List available logs”, “Summarize `normal_auth.log`”,
or “Check `suspicious_auth.log` for suspicious activity.” Exit with `/exit` or
Ctrl+C.

Run the in-process MCP health check:

```bash
python app.py --check-mcp
```

Test the separate-process stdio connection without an API key. This initializes
the MCP session, discovers all five tools, then invokes each tool against the
synthetic samples:

```bash
python app.py --check-stdio
```

Run automated tests:

```bash
python -m unittest discover -s tests -v
```

To start the MCP server directly for manual client testing:

```bash
python log_server.py
```

## Samples

- `samples/normal_auth.log` contains routine successes and an isolated failure.
- `samples/suspicious_auth.log` contains repeated failures, invalid usernames,
  attempts across several usernames, and a subsequent successful login.

All usernames are fictional and source addresses use reserved documentation
ranges.
