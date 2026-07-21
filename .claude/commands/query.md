---
description: Run a SIEM query file against whichever SIEM is configured (Splunk, Elasticsearch, or manual/browser), analyze results for suspicious activity, map findings to MITRE ATT&CK, and save an Obsidian-compatible investigation note.
argument-hint: <query-file-path> [--timerange -24h] [--title "..."] [--severity info|low|medium|high|critical] [--assignee "..."] [--case-id ...] [--output-dir ...]
allowed-tools: Bash(curl:*), Bash(mkdir:*), Bash(date:*), Read, Write, Glob, mcp__siem-splunk__run_query, mcp__hayabusa__analyze_coverage
---

## Inputs

Parse `$ARGUMENTS` (the full raw argument string) into these fields:

- **query file path** — the first token, always positional (it can't be a flag). Required. If missing or the file doesn't exist, stop and tell the user.
- **timerange** — `--timerange`/`--time <value>`, else the 1st remaining positional token, e.g. `-24h`, `-7d`, `-1h`. Optional, default `-24h`. Used as Splunk's `earliest_time` (with `latest_time=now`) or folded into the Elasticsearch query as appropriate; not applicable in browser mode.
- **title** — `--title <value>`, else the 2nd remaining positional token. Optional; if omitted, derive a title from the query file's basename (without extension).
- **severity** — `--severity <value>`, else the 3rd remaining positional token. Optional. Must be one of `info`, `low`, `medium`, `high`, `critical` (case-insensitive) — if given and it isn't one of these five, stop and tell the user the valid options rather than guessing which one they meant.
- **assignee** — `--assignee <value>`, else the 4th remaining positional token. Optional, the analyst's name for this investigation.
- **case_id** — `--case-id`/`--case_id <value>`, else the 5th remaining positional token. Optional, a link to an existing case/ticket number.
- **output_dir** — `--output-dir`/`--output_dir <value>`, else the 6th remaining positional token. Optional, default `investigations/` in the repo root.

Parsing rule: walk the tokens after the file path left to right. Whenever a token matches one of the `--flag` names above, consume it and the token immediately after it as that field's value (respecting quoted multi-word values). Any token that isn't a recognized flag and wasn't already consumed as a flag's value fills the next not-yet-set field in the positional order listed above (timerange, title, severity, assignee, case_id, output_dir) — this keeps plain positional invocations from before flag support existed working unchanged. Flags can appear in any order and be mixed freely with positional values; a field set by a flag is never overwritten by a later positional token.

## Input Validation

Before executing the query, validate the parsed inputs:

1. **Timerange format** — must match `-<number><unit>` where unit is `h` (hours), `d` (days), or `m` (minutes), e.g. `-24h`, `-7d`, `-30m`. If the parsed timerange doesn't match this pattern, stop and tell the user the expected format rather than guessing what they meant.
2. **Severity** — already covered under Inputs above: if given, must be one of `info`, `low`, `medium`, `high`, `critical` (case-insensitive), or stop and report the valid options.
3. **Case ID format** — if given, expected to look like `<PREFIX>-<NUMBER>` (e.g. `CASE-1234`, `INC-42`). This is a soft check: if it doesn't match that shape, don't stop — warn the user it doesn't look like a typical case ID and proceed anyway, since ticketing systems vary.
4. **SPL syntax (Splunk mode only)** — before dispatching, validate the query via Splunk's parser endpoint (`POST`, not `GET`) rather than finding out only after a job fails:
   ```bash
   curl -sk -X POST "$SPLUNK_HOST/services/search/parser" \
     -H "Authorization: Bearer $SPLUNK_TOKEN" \
     --data-urlencode "q=<the search, with search/| prefix already applied>" \
     --data-urlencode "output_mode=json"
   ```
   A non-2xx response (e.g. `400` with a `FATAL`-type entry in `messages`, such as `Unknown search command '...'`) means the SPL is invalid — stop and report that error rather than dispatching a broken search. A `200` with a `commands` array back means it parsed fine. Not applicable in Elasticsearch mode (its query file is a JSON Query DSL body, not SPL) or browser mode (nothing is executed).

## Step 0: Detect the configured SIEM

Check environment variables in this order and use the first match — do not prompt for secret values or echo them anywhere:

1. **`SPLUNK_HOST` is set** → Splunk mode. Also require `SPLUNK_TOKEN`; if missing, stop and tell the user to export it. `SPLUNK_HOST` is expected to be the full base URL including scheme and management port, e.g. `https://your-splunk-instance:8089` — use it as-is, don't prepend a scheme or append a port.
2. **`ELASTIC_HOST` is set** → Elasticsearch mode. Also require `ELASTIC_API_KEY`; if missing, stop and tell the user to export it. `ELASTIC_HOST` is expected to be the full base URL including scheme and port, e.g. `https://your-elastic-instance:9200` — use it as-is. `ELASTIC_INDEX` is optional (default `*`) and selects the index/index pattern to search.
3. **`SIEM_TYPE` is set to `browser`** → Browser mode. No credentials required.
4. **None of the above** → stop and tell the user none of `SPLUNK_HOST`, `ELASTIC_HOST`, or `SIEM_TYPE=browser` are set, and list what to export for whichever platform they intend to use.

## Step 1: Read and execute the query

Read the contents of the query file path with the Read tool.

### Splunk mode

Execute via the `mcp__siem-splunk__run_query` MCP tool rather than raw REST calls — it handles job dispatch, polling, and results fetch internally:

```
mcp__siem-splunk__run_query(query=<query file contents>, earliest_time=<timerange, default -24h>, latest_time="now")
```

The tool adds the `search`/`|` prefix automatically if the query lacks one, so pass the file contents as-is. It returns `state` (`DONE`/`FAILED`), `result_count`, `sid`, and `results`. If `state` is `FAILED`, stop and report whatever error detail the tool returned rather than treating it as zero results.

If the `siem-splunk` MCP server isn't connected in this session (tool call errors as unavailable), fall back to the raw REST API instead of failing the whole command:

```bash
curl -sk -X POST "$SPLUNK_HOST/services/search/jobs" \
  -H "Authorization: Bearer $SPLUNK_TOKEN" \
  --data-urlencode "search@<query file path>" \
  --data-urlencode "earliest_time=<timerange, default -24h>" \
  --data-urlencode "latest_time=now" \
  --data-urlencode "output_mode=json"
```

Extract `sid` from the response, then poll `GET $SPLUNK_HOST/services/search/jobs/<sid>?output_mode=json` every couple of seconds until `entry[0].content.dispatchState` is `DONE` (or `FAILED` — stop and report the `messages` field to the user).

Fetch results with `GET $SPLUNK_HOST/services/search/jobs/<sid>/results?output_mode=json&count=0` (same headers/`-k`). Note the total result count.

### Elasticsearch mode

The query file is expected to contain a JSON request body for Elasticsearch's Query DSL (`_search` API) — passed through as-is, the same way Splunk mode passes SPL through as-is. If the file's query needs a time bound and doesn't already have a `range` clause, note that in your findings rather than guessing at a timestamp field name to inject one.

Dispatch synchronously (no job/polling step in this mode). Read the query body from the file via `--data-binary @<file>` rather than interpolating it, and pass the API key as a header — never print it.

```bash
curl -sk -X POST "$ELASTIC_HOST/${ELASTIC_INDEX:-*}/_search" \
  -H "Authorization: ApiKey $ELASTIC_API_KEY" \
  -H "Content-Type: application/json" \
  --data-binary "@<query file path>"
```

Note the total result count from `hits.total.value`, and the returned documents from `hits.hits[]._source`.

### Browser mode

There is no API to call. Read the query file and present its contents back to the user clearly (in a code block), along with the requested time range (parsed timerange, default `-24h`) restated in plain language, so they can paste it into their SIEM's UI themselves. Then stop — skip Steps 2 through 5 entirely, since there are no results to analyze or save. Tell the user to come back with the exported results (e.g. as a file) if they want them analyzed and written up.

## Step 2: Analyze results

Review the returned events for real signal, e.g.: suspicious process executions (unusual parent/child chains, encoded/obfuscated PowerShell), unusual network connections (beaconing, unexpected egress), credential access patterns (LSASS access, SAM/NTDS reads), lateral movement (PsExec, WMI, WinRM), and persistence mechanisms (scheduled tasks, run keys, new services). Only report patterns actually present in the data — don't invent findings to fill out the template.

## Step 3: ATT&CK mapping

For each real finding, identify the relevant ATT&CK technique ID (e.g. `T1003.001`), its name, and its tactic category, using your own knowledge. If genuinely unsure of a technique ID, omit the mapping for that finding rather than guessing.

## Step 3.5: Check detection coverage

For each unique technique ID identified in Step 3, check whether we have detection rules for it via the `mcp__hayabusa__analyze_coverage` MCP tool:

```
mcp__hayabusa__analyze_coverage(target=<technique_id>)
```

This returns one of three states per technique, based on our Sigma rules in `rules/`:
- **`covered`** — a matching rule exists and has graduated to `status: stable`.
- **`partial`** — matching rule(s) exist but are still `experimental`.
- **`gap`** — no matching rule exists at all.

Record each technique's coverage state; carry it into the note in Step 4. If the `hayabusa` MCP server isn't connected in this session (tool call errors as unavailable), skip this step and note in the output that coverage wasn't checked rather than failing the whole command or guessing at coverage.

This step is purely informational — it does not create or modify rules. If you want a starting point for a `gap` technique, that's a separate, explicit ask (the `mcp__hayabusa__suggest_rule` tool), not something this command does on its own.

## Step 4: Generate the Obsidian note

Build markdown in this shape (fill in the `{{...}}` placeholders; omit sections that would otherwise be empty, e.g. no ATT&CK Coverage list if nothing mapped). Likewise, omit the `severity`, `assignee`, and `case_id` frontmatter lines individually for whichever of those fields weren't given — don't write empty or placeholder values for them. Normalize a given severity to lowercase.

```markdown
---
date: {{current_date}}
tags:
  - investigation
  - {{tactic_tags}}
techniques:
  - {{technique_ids}}
status: in-progress
severity: {{severity}}
assignee: {{assignee}}
case_id: {{case_id}}
---

# Investigation: {{title}}

## Query

{{original query as run, including search/timerange prefix, in a code block}}

**Time Range:** {{timerange}}
**Results:** {{result_count}} events

## Findings

### {{Finding Title}}

**Technique:** [[{{technique_id}}]] - {{technique_name}}
**Tactic:** {{tactic}}

{{Description of what was found}}

(repeat per finding)

## ATT&CK Coverage

This investigation touches:
- [[{{technique_id}}]] - {{technique_name}} — detection: {{covered|partial|gap|not checked}}

(repeat per unique technique)

## Analyst Notes



## Related Investigations


```

If a finding's raw event data contains anything that looks like a credential, secret, or token, redact it before pasting it into the note.

## Step 5: Save output

Create the output directory if it doesn't exist: the parsed output_dir if given, else `investigations/` in the repo root. Save to `{{output_dir}}/{{date}}-{{title_slug}}.md`, where `title_slug` is the parsed title if given, else the kebab-cased basename of the query file path. If that filename already exists, append `-2`, `-3`, etc. rather than overwriting.

Report the saved file path to the user along with a one-line summary of what was found, including severity/assignee/case_id if any were given.
