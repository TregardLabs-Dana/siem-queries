# siem-splunk MCP server

Exposes Splunk search over MCP: two tools, `run_query` and `list_indexes`.
No ATT&CK mapping or note-writing — that stays in `/query`; this just
executes searches and returns structured results for an MCP client to use.

## Setup

```
pip install -r requirements.txt
```

Set `SPLUNK_HOST` (e.g. `https://your-splunk-instance:8089`) and
`SPLUNK_TOKEN` in the environment the server runs under.

## Register with Claude Code

```
claude mcp add siem-splunk -- python "C:/users/trega/ai-defense-labs/siem-queries/mcp-server/server.py"
```

Env vars must be visible to that process — either export them in the
shell before running `claude`, or pass them via `--env` on `claude mcp add`.

## Tools

- `run_query(query, earliest_time="-24h", latest_time="now", max_wait_seconds=60)`
  — dispatches an SPL search, polls until done, returns results plus
  `result_count`, `sid`, and `state`. `search`/`|` prefix is added
  automatically if missing.
- `list_indexes()` — name, total event count, min/max time, and size for
  every index. Useful for confirming data is actually being ingested
  before querying it.

## Notes

- TLS verification is disabled (`verify=False`) to match this repo's
  self-signed internal Splunk certs — same tradeoff as the `-k` flag
  used in `/query`.
- Elasticsearch and browser-mode support (as detected in `/query`) are
  out of scope for this first version.
