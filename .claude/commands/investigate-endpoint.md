---
description: Full endpoint investigation combining a live SIEM query with a local Hayabusa EVTX scan, correlated into one unified investigation note.
argument-hint: <siem-query-file-path> [--evtx <path>] [--timerange -24h] [--title "..."] [--severity info|low|medium|high|critical] [--assignee "..."] [--case-id ...] [--output-dir ...]
allowed-tools: Bash(curl:*), Bash(mkdir:*), Bash(date:*), Read, Write, Glob, mcp__siem-splunk__run_query, mcp__hayabusa__scan_evtx, mcp__hayabusa__analyze_coverage
---

# Workflow

1. Run the SIEM query for the endpoint.
2. If EVTX files are available, run a Hayabusa scan against them.
3. Correlate findings between the SIEM results and the Hayabusa detections.
4. Generate one unified investigation note covering both sources.

This command combines the two data sources into a single note; it does not replace `/query` or a standalone Hayabusa scan for single-source work.

## Inputs

Parse `$ARGUMENTS` (the full raw argument string) into these fields:

- **siem query file path** — the first token, always positional (it can't be a flag). Required. If missing or the file doesn't exist, stop and tell the user.
- **evtx_path** — `--evtx <value>`, else the 1st remaining positional token. Optional. May be a single `.evtx` file or a directory of them. If given but the path doesn't exist, stop and tell the user rather than silently skipping the EVTX side.
- **timerange** — `--timerange`/`--time <value>`, else the 2nd remaining positional token, e.g. `-24h`, `-7d`, `-1h`. Optional, default `-24h`. Applies to the SIEM query only (Hayabusa scans whatever is in the EVTX file(s) as-is — EVTX has no independent time-window parameter here).
- **title** — `--title <value>`, else the 3rd remaining positional token. Optional; if omitted, derive a title from the SIEM query file's basename (without extension).
- **severity** — `--severity <value>`, else the 4th remaining positional token. Optional. Must be one of `info`, `low`, `medium`, `high`, `critical` (case-insensitive) — if given and it isn't one of these five, stop and tell the user the valid options rather than guessing which one they meant.
- **assignee** — `--assignee <value>`, else the 5th remaining positional token. Optional, the analyst's name for this investigation.
- **case_id** — `--case-id`/`--case_id <value>`, else the 6th remaining positional token. Optional, a link to an existing case/ticket number.
- **output_dir** — `--output-dir`/`--output_dir <value>`, else the 7th remaining positional token. Optional, default `investigations/` in the repo root.

Parsing rule: walk the tokens after the file path left to right. Whenever a token matches one of the `--flag` names above, consume it and the token immediately after it as that field's value (respecting quoted multi-word values). Any token that isn't a recognized flag and wasn't already consumed as a flag's value fills the next not-yet-set field in the positional order listed above (evtx_path, timerange, title, severity, assignee, case_id, output_dir). Flags can appear in any order and be mixed freely with positional values; a field set by a flag is never overwritten by a later positional token.

## Input Validation

Same rules as `/query`'s Input Validation section: timerange must match `-<number><unit>` (`h`/`d`/`m`); severity must be one of the five listed values; case_id is a soft `<PREFIX>-<NUMBER>` check (warn, don't block); SPL syntax (Splunk mode only) must be validated via the parser endpoint before dispatch, per `/query`'s Step described in that file. Additionally: if `evtx_path` is given, confirm it exists (file or directory) before proceeding — this is a hard check, not a soft one, since a typo'd path silently produces an empty "no detections" result that looks like a clean negative.

## Step 0: Detect the configured SIEM

Identical logic to `/query`'s Step 0 (check `SPLUNK_HOST`/`SPLUNK_TOKEN`, then `ELASTIC_HOST`/`ELASTIC_API_KEY`, then `SIEM_TYPE=browser`, else stop and report what to export). If in browser mode, the SIEM side of this investigation can't be executed automatically — present the query and time range for the user to run manually (as `/query` does), then continue on to Step 2 with the EVTX side alone if `evtx_path` was given; note in the final output that the SIEM portion is pending manual results.

## Step 1: Run the SIEM query

Read the SIEM query file and execute it using the same dispatch logic as `/query`'s Step 1 (Splunk via `mcp__siem-splunk__run_query`, falling back to the raw REST job/poll/results flow if that MCP server isn't connected; Elasticsearch via a single `_search` POST; browser mode per Step 0 above). Record the result count and the raw results/documents returned.

## Step 2: Run the Hayabusa EVTX scan

If `evtx_path` was not given, skip this step entirely and note in the final output that no EVTX scan was performed (not a gap — just out of scope for this run).

Otherwise, scan it:

```
mcp__hayabusa__scan_evtx(evtx_path=<evtx_path>, min_severity="informational", output_format="summary")
```

Use `min_severity="informational"` so nothing is filtered out at this stage — filter for relevance yourself in Step 3 rather than letting the tool call drop borderline detections. If the result set is large and you need full event detail for a specific detection to understand it, a follow-up call with `output_format="full"` and a `rule_filter` narrowed to that rule's title is fine. If the `hayabusa` MCP server isn't connected in this session, skip this step, and say so plainly in the note rather than reporting "no detections" (a missing server and a clean scan are not the same thing and must not look identical in the output).

## Step 3: Correlate findings

Look at the SIEM results and the Hayabusa detections side by side:

- **Real signal in each source** — apply the same judgment as `/query`'s Step 2 (suspicious process chains, encoded PowerShell, credential access, lateral movement, persistence, etc.) to both sources independently. Only report patterns actually present — don't invent findings to fill out the template.
- **Overlap** — a finding is "correlated" when both sources point at the same underlying activity: matching timestamps (within a few minutes), matching host/user, or the same ATT&CK technique surfaced by both. Call these out explicitly as corroborated findings — they're stronger evidence than either source alone.
- **Source-only findings** — findings present in only one source are still worth reporting, just labeled with which source saw them (SIEM only / EVTX only), since the other source may simply lack that visibility rather than the activity being absent.

## Step 3.5: ATT&CK mapping and detection coverage

For each real finding (from either source), identify the relevant ATT&CK technique ID, name, and tactic, same as `/query`'s Step 3 — omit the mapping if genuinely unsure rather than guessing.

Then check detection coverage for each unique technique the same way as `/query`'s Step 3.5:

```
mcp__hayabusa__analyze_coverage(target=<technique_id>)
```

Record `covered`/`partial`/`gap` per technique; skip and note "not checked" if the `hayabusa` MCP server isn't connected, rather than failing the whole command or guessing.

## Step 4: Generate the unified Obsidian note

Build markdown in this shape (fill in `{{...}}`; omit sections that would otherwise be empty; omit `severity`/`assignee`/`case_id` frontmatter lines individually when not given; normalize a given severity to lowercase). Redact anything that looks like a credential, secret, or token before pasting raw event data into the note.

```markdown
---
date: {{current_date}}
tags:
  - investigation
  - endpoint-investigation
  - {{tactic_tags}}
techniques:
  - {{technique_ids}}
status: in-progress
severity: {{severity}}
assignee: {{assignee}}
case_id: {{case_id}}
---

# Investigation: {{title}}

## Sources

- **SIEM query:** {{original query as run, including search/timerange prefix, in a code block}} — **Time Range:** {{timerange}} — **Results:** {{result_count}} events (or: not executed — browser mode / MCP unavailable, as applicable)
- **EVTX scan:** {{evtx_path}} — **Detections:** {{detection_count}} (or: not performed — no evtx_path given / hayabusa MCP unavailable, as applicable)

## Correlated Findings

### {{Finding Title}}

**Sources:** {{SIEM + EVTX | SIEM only | EVTX only}}
**Technique:** [[{{technique_id}}]] - {{technique_name}}
**Tactic:** {{tactic}}

{{Description of what was found, including the corroborating detail from each source if correlated}}

(repeat per finding)

## ATT&CK Coverage

This investigation touches:
- [[{{technique_id}}]] - {{technique_name}} — detection: {{covered|partial|gap|not checked}}

(repeat per unique technique)

## Analyst Notes



## Related Investigations


```

## Step 5: Save output

Same as `/query`'s Step 5: create the output directory if needed (parsed `output_dir` or `investigations/`), save to `{{output_dir}}/{{date}}-{{title_slug}}.md` (title_slug from parsed title, else kebab-cased SIEM query file basename), appending `-2`, `-3`, etc. if the name is taken rather than overwriting.

Report the saved file path along with a one-line summary covering both sources (event count + detection count) and severity/assignee/case_id if given.
