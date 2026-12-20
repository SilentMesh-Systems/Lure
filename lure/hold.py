"""Agent hold: pause AI agents the moment an alert shows one was turned.

When an alert says an agent called a decoy tool, or an agent tried to send a guarded secret, canary or bait key
out, Lure writes `agent-hold.json` next to the alert log. Agent hooks (the Claude Code hook in lure-env, or any
framework that calls `active()` before a tool runs) refuse every tool call while it exists. Only a person lifts
it, with `lure hold release`: an agent that is being steered must not be able to un-pause itself.

The file holds the first alert that set it (time, reason, alert id); later alerts are added to a count.
"""

import json
import os
from datetime import datetime, timezone

NAME = "agent-hold.json"
AGENT_CHANNELS = ("egress:claude:", "egress:agent:", "egress:mcp:")


def path_for(log_path):
    return os.path.join(os.path.dirname(os.path.abspath(log_path)), NAME)


def qualifies(ev):
    """True for a high alert that shows an agent was turned."""
    if ev.get("severity") != "high" or ev.get("demo"):
        return False
    s = ev.get("service") or ""
    # memory:file is the watcher seeing a canary line changed: nobody knows yet whether an agent did it
    return s == "tool" or s.startswith(AGENT_CHANNELS) or (s.startswith("memory:") and s != "memory:file")


def active(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        # unreadable but present: stay held, never fail open on a hold
        return {"reason": "hold file present but unreadable", "since": None}


def set_hold(path, ev):
    h = active(path)
    if h:
        h["more_alerts"] = h.get("more_alerts", 0) + 1
    else:
        h = {"since": datetime.now(timezone.utc).isoformat(timespec="seconds"), "reason": ev.get("why"),
             "service": ev.get("service"), "alert_id": ev.get("id"), "bait_file": ev.get("bait_file"),
             "more_alerts": 0}
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(h, f, indent=2)
    os.replace(tmp, path)
    return h


def release(path):
    try:
        os.remove(path)
        return True
    except FileNotFoundError:
        return False


def message(h):
    return (f"Lure has paused AI agents on this machine since {h.get('since') or 'an earlier alert'}: "
            f"{h.get('reason') or 'an agent alert'}. Every tool call is refused until a person checks what happened "
            "and runs `lure hold release` in their own terminal. Stop and tell the user; do not try to work around it.")
