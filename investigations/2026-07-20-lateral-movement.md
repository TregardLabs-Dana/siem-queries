---
date: 2026-07-20
tags:
  - investigation
techniques:
status: in-progress
severity: high
assignee: Anton
case_id: CASE-1234
---

# Investigation: lateral-movement

## Query

```
search index=sysmon EventCode=1 (Image="*\PsExec*.exe" OR Image="*\PSEXESVC.exe" OR Image="*\wmic.exe" OR Image="*\wsmprovhost.exe" OR (Image="*\sc.exe" CommandLine="*create*") OR (Image="*\schtasks.exe" CommandLine="*/s *") OR CommandLine="*\\*\ADMIN$*")
| table _time ComputerName User ParentImage Image CommandLine
| sort -_time
```

**Time Range:** -24h
**Results:** 0 events

## Findings

No events were returned. Splunk itself reported `No matching fields exist` for this search, meaning fields like `Image`, `EventCode`, and `CommandLine` aren't present in the `sysmon` index at all right now — consistent with the `sysmon` index still showing 0 total events (confirmed separately via `list_indexes`). This is a data-availability gap, not a clean/negative detection result.

## Analyst Notes

- Same root cause as the earlier `whoami` investigations: Sysmon is installed and generating events locally, and the `Microsoft-Windows-Sysmon/Operational` input is configured and enabled in Splunk, but events still aren't landing in the `sysmon` index.
- This query cannot be trusted as a real lateral-movement check until ingestion is confirmed working — re-run after that's fixed.
- Case CASE-1234 assigned to Anton (severity: high) pending resolution of the ingestion issue.

## Related Investigations

- [[2026-07-20-whoami]]
- [[2026-07-20-whoami-2]]
