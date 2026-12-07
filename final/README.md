# SentinelAI

SentinelAI (Security Log Analysis and Threat Intelligence Agent) is a Python
3.13 defensive security project demonstrating FastAgent orchestration, custom
MCP clients and servers, SSH authentication log analysis, IP intelligence,
incident assessment, and reporting.

## Architecture

- `app.py` configures the interactive FastAgent, discovers the project skill,
  and provides no-key diagnostics.
- `fastagent.config.yaml` registers three local stdio MCP servers and the
  `skills/` discovery directory.
- `log_server.py` and `log_analysis.py` provide read-only analysis of synthetic
  Linux SSH authentication logs.
- `threat_intel_server.py` and `threat_intel.py` validate and enrich IP
  addresses using fictional offline records and optional VirusTotal API data.
- `incident_response_server.py` and `incident_response.py` provide severity
  assessment, advisory recommendations, executive summaries, and JSON or
  Markdown reports.
- `skills/sentinelai-investigation/SKILL.md` defines the reusable defensive
  investigation workflow in the FastAgent 0.10.78 skill format.
- `samples/` contains synthetic logs using fictional usernames and reserved
  documentation IP addresses.

MCP protocol messages use stdout and diagnostics use stderr. With MCP SDK
2.3.0, the former `FastMCP` class is named `MCPServer`; these servers use that
supported v2 API. The log server reads only direct `.log` files in `samples/`,
rejects traversal and symlinks, and enforces a 1 MB file limit. All tools are
read-only and do not modify system state.

## Integrated workflow and evidence integrity

For a complete investigation, call `incident_response_server.run_investigation`
with a sample filename. It invokes log detection, offline-only threat
intelligence correlation, severity assessment, recommendations, an executive
summary, and report generation in one deterministic server-side workflow. The
original structured finding objects flow directly between those steps; the
model does not reconstruct them from prose. The result returns the original
findings, intelligence provenance, assessment, recommendations, summary, and
report together. Integrated investigations do not make external API requests.

Canonical finding types emitted by log analysis are:

- `ssh_brute_force`
- `repeated_failures`
- `multiple_usernames`
- `success_after_repeated_failures`

Preserve those names and each complete finding object exactly. Assessment
warns about unknown types and assigns at least Medium for manual review rather
than silently treating them as low risk. Repeated copies of a high-risk
type/source pair do not raise the severity.

## Severity criteria

Severity levels are **Informational**, **Low**, **Medium**, **High**, and
**Critical**. Each assessment explains its reasoning:

- **Informational:** no findings or only routine successful authentication.
- **Low:** isolated failed authentication without a recognized repeated pattern.
- **Medium:** repeated failures or attempts against multiple usernames; unknown
  finding types also require review at this level.
- **High:** SSH brute-force activity or successful authentication following
  repeated failures.
- **Critical:** at least three distinct high-risk finding type/source pairs
  spanning at least two source IPs.

Critical is a risk classification, not proof of compromise. Failed logins,
fictional offline records, and third-party reputation alone never confirm
compromise. Reports explicitly describe evidence uncertainty. Recommendations
are advisory only and are grouped into identification, containment,
eradication, recovery, and lessons learned. SentinelAI never applies them.

Reports contain an incident title and identifier, generation timestamp,
executive summary, severity and reasoning, complete observed findings, source
IP indicators, intelligence source and limitations, potential impact,
prioritized recommendations, uncertainty, and follow-up actions. JSON and
human-readable Markdown are supported. Reports are returned through MCP; they
are not written to files.

## Threat intelligence and limitations

Intelligence is labeled `simulated_offline`, `live_virustotal`, or
`unavailable`. Fictional records use documentation IPs and are not real-world
reputation. Missing data and zero detections are inconclusive. Live VirusTotal
lookup is optional and requires `VIRUSTOTAL_API_KEY`; only globally routable IPs
can be sent. Private, loopback, link-local, reserved, documentation,
multicast, and other non-global addresses are never submitted. VirusTotal
states that queried indicators may be added to its dataset and shared with its
community. The agent discloses this and proceeds only when the user requests a
live lookup. The API key is sent in the `x-apikey` header and is not included in
results. Requests have a five-second timeout.

The report assesses only supplied structured findings and intelligence. It
does not independently validate host records, establish attribution, or
determine whether a login was authorized. No live VirusTotal request is made
during automated tests or integrated offline investigations.

## Model configuration

FastAgent 0.10.78 supports the model alias `gemini3.1flashlite` for the Gemini
3.1 Flash-Lite preview model. Configure it with `GOOGLE_API_KEY` and
`FAST_AGENT_MODEL`. Optional OpenAI use is retained by setting
`OPENAI_API_KEY` and a FastAgent model specification such as
`openai.gpt-4.1`.

Copy `.env.example` to `.env` and replace the chosen provider key locally. Keep
`.env` private; it is ignored by Git. Never paste or print API keys. For
VirusTotal, export `VIRUSTOTAL_API_KEY` into the environment inherited by the
MCP subprocess as well. The project does not log or return keys.

The project `.gitignore` excludes FastAgent's `.fast-agent/` runtime data and
logs while retaining the custom skill source in `skills/`.

## Install, run, and test

Use the existing project environment with Python 3.13, FastAgent `0.10.78`,
and MCP SDK `2.3.0`:

```bash
source .venv/bin/activate
uv pip install -r requirements.txt
uv pip check
```

Start the interactive app:

```bash
python app.py
```

Example request: “Run a complete investigation of `suspicious_auth.log` and
return a Markdown report.” Use `/exit` or Ctrl+C to quit.

Check all three in-process MCP health tools:

```bash
python app.py --check-mcp
```

Initialize all three separate stdio servers, discover their tools, and execute
representative log, offline intelligence, incident response, and report calls
without an external API key:

```bash
python app.py --check-stdio
```

Run all automated tests. VirusTotal HTTP calls are mocked:

```bash
python -m unittest discover -s tests -v
```

FastAgent runtime data and caches are ignored; the `skills/` source remains
available to FastAgent and version control. Do not commit or push local changes
without review.
