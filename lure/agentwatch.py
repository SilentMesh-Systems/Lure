"""Live watch of AI agent memory and MCP configs, inside `lure listen`.

The agent memory check (`lure check`) runs once. This re-runs it every few minutes and alerts only on what is
new since the listener started: a line of hidden text or an instruction override appearing in Claude's memory
or a CLAUDE.md, or a new MCP server added to an agent's config. Findings that were already there at start are
the user's to fix with `lure check`; they are not re-alerted.

Hidden text is high; everything else is medium. Secret values are never put in an alert.
"""

import json
import os
import threading
import time
from datetime import datetime, timezone

from . import agentscan, check


def _key(f):
    return check.finding_key(f)


def scan(roots, home=None):
    findings, _ = agentscan.run(roots, home=home)
    # a low finding is an MCP server that looks fine; a NEW one is still worth a medium alert
    return {_key(f): f for f in findings}


def alert(alerter, f, now=None):
    now = time.time() if now is None else now
    new_mcp = f["kind"] == "MCP server"
    ev = {"time": datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds"),
          "severity": "high" if f["kind"] == "hidden text in agent instructions" else "medium",
          "service": "agent-memory", "source": "127.0.0.1:0", "username": None,
          "bait_file": f["where"], "planted_on": None, "location": None, "retired": False,
          "agent_finding": f["kind"] if not new_mcp else "new MCP server",
          "why": ("a new MCP server was added to an AI agent's config: every tool it offers is now shown to the agent"
                  if new_mcp else
                  f"new in an AI agent's memory or instructions: {f['kind']} ({f['evidence']})")}
    if f.get("line"):
        ev["line"] = f["line"]
    from .explain import explain
    ev["explain"] = explain(ev)
    alerter._emit(ev)
    return ev


def check_canaries(alerter, last):
    """Re-read every memory canary in the alerter's manifest. Alerts once when a canary that was intact is changed,
    removed, or its file deleted. last: {marker: state} from the previous pass (updated in place). A canary seen
    for the first time is only recorded: one already broken when the listener starts is not alerted."""
    from . import traps
    out = []
    for b in traps.memory_canaries(alerter.manifest.get("baits", [])):
        state = traps.memory_canary_state(b)
        prev = last.get(b["marker"])
        last[b["marker"]] = state
        if prev == "ok" and state != "ok":
            ev = alerter.memory_tampered(b, by="file", how=state)
            if ev:
                out.append(ev)
    return out


def start(alerter, roots=None, every=600, home=None, stop=None, sleep=time.sleep):
    """Background thread: baseline now, then alert on new agent-memory findings and broken memory canaries
    every `every` seconds."""
    if roots is None:
        h = os.path.normcase(os.path.abspath(home or os.path.expanduser("~")))
        roots = [r for r in check.default_roots() if os.path.normcase(os.path.abspath(r)) != h]
    stop = stop or threading.Event()
    seen = scan(roots, home)
    canaries = {}
    check_canaries(alerter, canaries)

    def loop():
        while not stop.is_set():
            sleep(every)
            if stop.is_set():
                break
            try:
                check_canaries(alerter, canaries)
            except Exception as e:
                alerter.out(json.dumps({"error": f"memory canary check failed: {e}"}))
            try:
                now = scan(roots, home)
            except Exception as e:          # a watcher must never take the listener down
                alerter.out(json.dumps({"error": f"agent memory watch failed: {e}"}))
                continue
            for k, f in now.items():
                if k not in seen:
                    alert(alerter, f)
            seen.clear()
            seen.update(now)

    t = threading.Thread(target=loop, name="lure-agent-watch", daemon=True)
    t.start()
    return t, stop, len(seen)
