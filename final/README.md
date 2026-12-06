# SentinelAI

SentinelAI (Security Log Analysis and Threat Intelligence Agent) is a Python
3.13 defensive security project demonstrating FastAgent orchestration, custom
MCP clients and servers, SSH log analysis, and IP reputation enrichment.

## Architecture

- `app.py` configures the interactive FastAgent and provides no-key diagnostics.
- `fastagent.config.yaml` launches two independent local stdio MCP servers.
- `log_server.py` and `log_analysis.py` provide read-only analysis of the
  project's synthetic Linux SSH authentication logs.
- `threat_intel_server.py` exposes read-only IP intelligence tools.
- `threat_intel.py` holds IP validation, fictional offline records, optional
  VirusTotal API integration, and log-finding correlation logic.
- `samples/` contains synthetic logs using fictional usernames and reserved
  documentation addresses.

MCP JSON-RPC uses stdout; startup diagnostics use stderr. The local tools do
not modify system state. Because this project pins MCP SDK 2.3.0, the SDK's
former `FastMCP` class is named `MCPServer`; the threat server uses that
supported v2 API.

## MCP tools

The log server provides `health_check`, `list_log_files`, `analyze_log`,
`detect_suspicious_activity`, and `summarize_log`. It reads only direct `.log`
files under `samples/`, rejects traversal and symlinks, and limits each file to
1 MB.

The threat intelligence server provides:

- `validate_ip`: validate IPv4/IPv6 literals and classify public, private,
  loopback, link-local, multicast, reserved, and documentation addresses.
- `lookup_ip_reputation`: query fictional offline records, or optionally
  VirusTotal for a public IP when configured.
- `enrich_ip`: combine the address classification and available reputation.
- `correlate_log_findings`: enrich structured findings containing `source_ip`.

Threat results distinguish `simulated_offline`, `live_virustotal`, and
`unavailable` intelligence. Missing records, unavailable services, and zero
reported detections are not evidence that an IP is safe. Offline records for
`192.0.2.77` and `198.51.100.88` are explicitly fictional teaching examples.

## VirusTotal configuration and data handling

Live lookups use the VirusTotal API v3 IP report endpoint over HTTPS. Export
`VIRUSTOTAL_API_KEY` in the environment inherited by the server process. Never
add real keys to source control or paste them into logs. `.env.example` lists
the supported variable names; the server reads the process environment and
does not itself load `.env` files. When the variable is missing, offline
analysis still works and unknown addresses return `unavailable`.

Only globally routable IP addresses are sent to VirusTotal. Private, loopback,
link-local, reserved, documentation, multicast, and other non-global addresses
are never submitted. VirusTotal documents that queried indicators can be added
to its dataset and made available to its community; consider this before
requesting a live lookup. The API key is sent only in the `x-apikey` request
header and is not included in tool results or error messages. Requests have a
5-second timeout, and authentication failures, rate limits, service failures,
and malformed responses are returned as unavailable structured results.

VirusTotal report documentation: [Get an IP address report](https://docs.virustotal.com/reference/ip-info).

## Detection logic and limitations

Log analysis uses a 10-minute window by default: 5 failures trigger a repeated
failure finding, 10 a potential brute-force finding, 3 distinct usernames a
multiple-usernames finding, and 3 failures followed by a successful login a
success-after-failures finding. These heuristic findings do not prove
compromise. Classic syslog timestamps omit a year, so parsing assumes the
current UTC year unless a caller supplies another year.

Offline intelligence is fictional and is not a real reputation source. Live
reputation is aggregated third-party reporting that can be incomplete or
stale. Correlation does not establish attribution, intent, or compromise. This
stage does not scan networks, exploit systems, block addresses, modify logs, or
perform incident response.

## Install

Requirements are Python 3.13, FastAgent `0.10.78`, and MCP SDK `2.3.0` (pinned
in `requirements.txt`). Use the existing project environment:

```bash
source .venv/bin/activate
uv pip install -r requirements.txt
uv pip check
```

Set the credentials for your chosen FastAgent model only when using interactive
conversations. `VIRUSTOTAL_API_KEY` is optional; no API key or network access is
required for unit tests or the local diagnostics.

## Run and test

Start the interactive assistant:

```bash
python app.py
```

Example requests: “Analyze `suspicious_auth.log`”, “Enrich source IP
192.0.2.77”, or “Correlate the suspicious log findings with available
intelligence.” The documentation IP returns a clearly labeled simulated
record. A configured VirusTotal lookup should only be requested for a public
IP, and the user should be told the indicator is sent to VirusTotal.

Check both in-process server health tools:

```bash
python app.py --check-mcp
```

Initialize both separate-process stdio servers, discover all tools, and call
representative offline tools without an API key:

```bash
python app.py --check-stdio
```

Run the automated suite (VirusTotal HTTP requests are mocked):

```bash
python -m unittest discover -s tests -v
```

To launch either server directly for manual MCP client testing, run
`python log_server.py` or `python threat_intel_server.py` from the project
directory.
