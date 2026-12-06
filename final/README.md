# SentinelAI

SentinelAI (Security Log Analysis and Threat Intelligence Agent) is a Python
3.13 defensive security project demonstrating FastAgent orchestration, custom
MCP clients and servers, SSH authentication log analysis, IP intelligence,
incident assessment, and security reporting.

## Architecture

- `app.py` configures the integrated FastAgent workflow and no-key diagnostics.
- `fastagent.config.yaml` launches three local stdio MCP servers.
- `log_server.py` and `log_analysis.py` provide read-only analysis of synthetic
  Linux SSH authentication logs.
- `threat_intel_server.py` and `threat_intel.py` validate and enrich IP
  addresses using a fictional offline dataset and optional VirusTotal API.
- `incident_response_server.py` and `incident_response.py` assess severity,
  recommend defensive actions, and generate reports without writing files.
- `samples/` contains synthetic logs using fictional usernames and reserved
  documentation IP addresses.

MCP protocol messages use stdout; server diagnostics use stderr. With MCP SDK
2.3.0, the former `FastMCP` class is named `MCPServer`; the servers use that
supported v2 API. All tools are read-only. Log files are limited to direct
`.log` children of `samples/`, reject path traversal and symlinks, and are
limited to 1 MB.

## Incident response tools

The incident response server exposes:

- `assess_incident_severity`: deterministic severity and evidence reasoning.
- `recommend_response`: prioritized advisory recommendations grouped into
  identification, containment, eradication, recovery, and lessons learned.
- `generate_incident_report`: structured JSON or human-readable Markdown.
- `generate_executive_summary`: a concise, nontechnical summary.
- `health_check`: server connectivity check.

Reports include an incident identifier and timestamp, summary, severity and
reasoning, observed findings, source IP indicators, intelligence provenance,
potential impact, response recommendations, and uncertainty limitations.
Reports are returned through MCP and are never written automatically.

## Severity criteria

The levels are ordered **Informational**, **Low**, **Medium**, **High**, and
**Critical**:

- **Informational:** no findings, or only routine successful authentication
  records.
- **Low:** an isolated or otherwise unclassified finding without a recognized
  repeated or high-risk pattern.
- **Medium:** repeated failures or attempts against multiple usernames.
- **High:** an SSH brute-force pattern or successful authentication following
  repeated failures.
- **Critical:** at least three distinct high-risk authentication findings
  spanning at least two source IPs.

Each assessment returns reasoning. Critical describes coordinated risk; it does
not itself prove compromise. Simulated offline intelligence, third-party
reputation, and failed authentication attempts never establish compromise or
raise severity on their own. The assessment reports `confirmed_compromise` as
false because the supplied findings are not independently verified against
host records. Recommendations are advisory only; SentinelAI never applies
containment, eradication, or recovery changes.

## Threat intelligence and limitations

Threat intelligence is labeled `simulated_offline`, `live_virustotal`, or
`unavailable`. Fictional offline records use documentation IPs and are not
real-world reputation. Missing intelligence or zero detections do not mean an
IP is safe. Live VirusTotal lookups require `VIRUSTOTAL_API_KEY` in the server
process environment, use a bounded timeout, and are allowed only for globally
routable IPs. Private, loopback, link-local, reserved, documentation,
multicast, and other non-global addresses are never submitted. VirusTotal
states that queried indicators can be added to its dataset and made available
to its community; consider that before requesting a live lookup. The key is
sent in the `x-apikey` header and is never included in results or error text.

VirusTotal API documentation: [Get an IP address report](https://docs.virustotal.com/reference/ip-info).

The report reflects only the structured findings and intelligence provided to
it. It does not independently validate host records, establish attribution, or
determine whether a login was authorized. External API behavior and live
VirusTotal data are not tested by the local unit suite.

## Install and configure

Requirements are Python 3.13, FastAgent `0.10.78`, and MCP SDK `2.3.0` (pinned
in `requirements.txt`). Use the existing project virtual environment:

```bash
source .venv/bin/activate
uv pip install -r requirements.txt
uv pip check
```

Set credentials for your selected FastAgent provider only if using interactive
LLM conversations. `VIRUSTOTAL_API_KEY` is optional. `.env.example` lists the
environment variable names; the MCP server reads the inherited process
environment and does not itself load `.env` files. No API keys or network
access are required for tests or local MCP diagnostics.

## Example workflow

Run the interactive application:

```bash
python app.py
```

Ask SentinelAI to list and analyze `suspicious_auth.log`, correlate its
findings with available intelligence, assess severity, request response
recommendations, and generate a JSON or Markdown report. The documentation IP
`192.0.2.77` returns a clearly fictional offline record. For live VirusTotal
lookups, the agent should disclose that the public IP is sent to VirusTotal.
Exit with `/exit` or Ctrl+C.

Check all three in-process health tools:

```bash
python app.py --check-mcp
```

Initialize all three separate stdio server processes, discover their tools,
and execute representative log, offline intelligence, severity, response,
and report calls without API keys:

```bash
python app.py --check-stdio
```

Run the complete local suite (VirusTotal responses are mocked):

```bash
python -m unittest discover -s tests -v
```

The servers can be launched individually from this directory with
`python log_server.py`, `python threat_intel_server.py`, or
`python incident_response_server.py`.
