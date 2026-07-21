"""MCP server exposing Splunk search over the Model Context Protocol.

Requires SPLUNK_HOST (e.g. https://your-splunk-instance:8089) and
SPLUNK_TOKEN in the environment. Uses TLS verification disabled to match
self-signed internal Splunk certs, mirroring the -k flag used elsewhere
in this repo's /query command.
"""

import os
import time

import requests
import urllib3
from mcp.server.fastmcp import FastMCP

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

mcp = FastMCP("siem-splunk")


def _splunk_config() -> tuple[str, str]:
    host = os.environ.get("SPLUNK_HOST")
    token = os.environ.get("SPLUNK_TOKEN")
    if not host:
        raise RuntimeError("SPLUNK_HOST is not set in the server's environment")
    if not token:
        raise RuntimeError("SPLUNK_TOKEN is not set in the server's environment")
    return host, token


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@mcp.tool()
def run_query(
    query: str,
    earliest_time: str = "-24h",
    latest_time: str = "now",
    max_wait_seconds: int = 60,
) -> dict:
    """Run a Splunk search query and return the results.

    Args:
        query: SPL search query. If it doesn't already start with "search" or "|",
            "search " is prepended automatically.
        earliest_time: Splunk earliest_time, e.g. "-24h", "-7d". Default "-24h".
        latest_time: Splunk latest_time. Default "now".
        max_wait_seconds: how long to poll for job completion before giving up.
    """
    host, token = _splunk_config()
    q = query if query.lstrip().startswith(("search", "|")) else f"search {query}"

    dispatch = requests.post(
        f"{host}/services/search/jobs",
        headers=_headers(token),
        data={
            "search": q,
            "earliest_time": earliest_time,
            "latest_time": latest_time,
            "output_mode": "json",
        },
        verify=False,
        timeout=30,
    )
    dispatch.raise_for_status()
    sid = dispatch.json()["sid"]

    deadline = time.time() + max_wait_seconds
    state = None
    messages = None
    while time.time() < deadline:
        status = requests.get(
            f"{host}/services/search/jobs/{sid}",
            headers=_headers(token),
            params={"output_mode": "json"},
            verify=False,
            timeout=30,
        )
        status.raise_for_status()
        content = status.json()["entry"][0]["content"]
        state = content["dispatchState"]
        if state in ("DONE", "FAILED"):
            messages = content.get("messages")
            break
        time.sleep(2)

    if state == "FAILED":
        return {"query": q, "sid": sid, "state": state, "error": messages}
    if state != "DONE":
        return {
            "query": q,
            "sid": sid,
            "state": state or "TIMEOUT",
            "error": "search did not complete within max_wait_seconds",
        }

    results = requests.get(
        f"{host}/services/search/jobs/{sid}/results",
        headers=_headers(token),
        params={"output_mode": "json", "count": 0},
        verify=False,
        timeout=60,
    )
    results.raise_for_status()
    events = results.json().get("results", [])

    return {
        "query": q,
        "sid": sid,
        "state": state,
        "earliest_time": earliest_time,
        "latest_time": latest_time,
        "result_count": len(events),
        "results": events,
    }


@mcp.tool()
def list_indexes() -> list[dict]:
    """List Splunk indexes with their event counts and time ranges.

    Useful for checking whether an index exists and has data before
    querying it (e.g. confirming a forwarder/input is actually ingesting).
    """
    host, token = _splunk_config()
    resp = requests.get(
        f"{host}/services/data/indexes",
        headers=_headers(token),
        params={"output_mode": "json", "count": 0},
        verify=False,
        timeout=30,
    )
    resp.raise_for_status()
    entries = resp.json().get("entry", [])
    return [
        {
            "name": e.get("name"),
            "total_event_count": e.get("content", {}).get("totalEventCount"),
            "min_time": e.get("content", {}).get("minTime") or None,
            "max_time": e.get("content", {}).get("maxTime") or None,
            "current_db_size_mb": e.get("content", {}).get("currentDBSizeMB"),
        }
        for e in entries
    ]


if __name__ == "__main__":
    mcp.run()
