# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Repository purpose

SIEM investigation tooling. The `/query` slash command (`.claude/commands/query.md`) runs a query file against a configured SIEM, analyzes results, maps findings to MITRE ATT&CK, and writes an Obsidian-compatible investigation note under `investigations/`.

## SIEM Configuration

Our SIEM is **Splunk**. When the user says `/query`, use the Splunk workflow.

- Connection: `SPLUNK_HOST` (base URL incl. scheme + management port, e.g. `https://tregardlabs:8089`) and `SPLUNK_TOKEN` (bearer JWT) must be set in the environment.
- `/query` also supports Elasticsearch (`ELASTIC_HOST`/`ELASTIC_API_KEY`) and a manual "browser" mode (`SIEM_TYPE=browser`) via the same detection logic, but this repo's live instance is Splunk — default to that workflow and those query files (`.spl`) unless the user says otherwise.
- Query files live in `queries/` (`.spl` for Splunk, `.json` Query DSL for Elasticsearch).

## Directory layout

- `queries/` — saved query files (`.spl`, `.json`).
- `investigations/` — generated Obsidian-style investigation notes (YAML frontmatter + `[[wikilink]]` cross-references), written by `/query`.
- `mcp-server/` — standalone Python MCP server (`siem-splunk`) exposing `run_query`/`list_indexes` tools directly over Splunk's REST API, independent of `/query`.
- `.claude/commands/query.md` — the `/query` command definition; source of truth for its exact argument/validation/execution behavior.

## Known open issue

Sysmon is installed locally and Splunk's `Microsoft-Windows-Sysmon/Operational` input is configured and enabled, but events are still not landing in the `sysmon` index (confirmed 0 events via both REST calls and `/query` runs). Root cause not yet found — treat any `index=sysmon` query returning 0 results as this known ingestion gap, not a clean negative, until it's resolved.
