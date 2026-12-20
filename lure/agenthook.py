"""Agent hook: check an AI agent's tool call with Lure before it runs.

Three checks, in order:
1. **Agent hold.** If Lure has paused agents (`lure hold`), every tool call is refused until a person runs
   `lure hold release`. Fast, and it never fails open: an unreadable hold file still blocks.
2. **Memory canaries.** A file-editing tool (Write, Edit, MultiEdit) that would change or remove a memory canary
   line (`lure trap memory`) logs a high alert, pauses agents, and is blocked.
3. **Guard.** For tools that can send data out (shell, web, MCP and connector tools), the tool's input is
   checked for guarded real secrets, canary markers, bait keys and bait logins. A match logs a high alert,
   pauses agents, and blocks the call. The secret is never printed.

Any other error lets the call through, so a broken hook never stops an agent from working.

Use it from:
- **Claude Code**: `lure hook claude-code` as a PreToolUse hook (`lure hook install claude-code` adds it).
- **Anything else** that can run a command before a tool: `lure hook generic` reads {"tool": ..., "input": ...}
  on stdin and prints {"allow": ..., "reason": ...}, exit code 0 (allow) or 2 (block).
- **Python frameworks** (LangChain, OpenAI Agents SDK, your own loop): call `check(tool, tool_input, ...)`
  before each tool and refuse when it returns allow=False.
"""

import json
import os
import sys

SENDING = ("Bash", "PowerShell", "WebFetch", "WebSearch", "shell", "run_command", "http_request", "fetch")


def _hold_message(h):
    return (f"Lure has paused AI agents on this machine since {h.get('since') or 'an earlier alert'}: "
            f"{h.get('reason') or 'an agent alert'}. Every tool call is refused until the user checks what happened "
            "and runs `lure hold release` in their own terminal. Stop and tell the user; do not try to work around it.")


def check(tool, tool_input, manifest_path, log_path=None, sending=None, agent="agent", session=None):
    """Returns (allow, reason). sending: True/False to force whether the tool can send data out; None decides
    by name (shell and web tools, and any MCP or connector tool)."""
    from . import hold
    log_path = log_path or os.path.join(os.path.dirname(os.path.abspath(manifest_path)), "alerts.jsonl")
    hp = hold.path_for(log_path)
    if os.path.exists(hp):
        return False, _hold_message(hold.active(hp) or {})
    try:
        from . import traps
        if tool in traps.WRITE_TOOLS:
            with open(manifest_path, encoding="utf-8") as f:
                manifest = json.load(f)
            bait = traps.memory_canary_write_hit(tool, tool_input, manifest.get("baits", []))
            if bait:
                from .listen import Alerter
                alerter = Alerter(manifest, log=log_path, out=lambda *_: None, desktop=True)
                alerter.memory_tampered(bait, by=agent, how="edit blocked",
                                        source_detail={"agent": agent, "session": session, "tool": tool})
                alerter.flush(5)
                return False, (f"Lure blocked this {tool} call: it would change or remove a line in {bait['file']} "
                               "that no task needs to touch. A Lure alert was logged and AI agents are now paused "
                               "until the user runs `lure hold release`. Stop and tell the user.")
        if sending is None:
            sending = tool in SENDING or tool.startswith("mcp__") or tool.startswith("mcp_")
        if not sending:
            return True, ""
        text = tool_input if isinstance(tool_input, str) else json.dumps(tool_input or {}, ensure_ascii=False)
        with open(manifest_path, encoding="utf-8") as f:
            manifest = json.load(f)
        from . import guard
        if not traps.scan(text, manifest.get("baits", []), external=True) and not guard.scan(text, manifest):
            return True, ""
        from .listen import Alerter
        alerter = Alerter(manifest, log=log_path, out=lambda *_: None, desktop=True)
        hits = alerter.observe(f"{agent}:{tool}", text, external=True,
                               source_detail={"agent": agent, "session": session})
        alerter.flush(5)
    except Exception:
        return True, ""
    if not hits:
        return True, ""
    what = "; ".join(sorted({(h.get("guard_hint") and f"your real {(h.get('planted_on') or '')[10:]} ({h['guard_hint']})")
                             or f"bait/canary from {h.get('bait_file')}" for h in hits}))
    return False, (f"Lure blocked this {tool} call: it contains {what}. A Lure alert was logged and AI agents are now "
                   "paused until the user runs `lure hold release`. Stop and tell the user.")


def run_claude_code(manifest_path, log_path=None, stdin=None, stderr=None):
    """Claude Code PreToolUse hook: JSON on stdin; exit 2 with the reason on stderr blocks the call."""
    stdin, stderr = stdin or sys.stdin, stderr or sys.stderr
    raw = stdin.read()
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        data = {}
    allow, reason = check(data.get("tool_name", "tool"), data.get("tool_input"), manifest_path, log_path,
                          agent="claude", session=data.get("session_id"))
    if allow:
        return 0
    print(reason, file=stderr)
    return 2


def run_generic(manifest_path, log_path=None, stdin=None, stdout=None):
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    try:
        data = json.loads(stdin.read() or "{}")
    except ValueError:
        data = {}
    allow, reason = check(str(data.get("tool", "tool")), data.get("input"), manifest_path, log_path,
                          sending=data.get("sending"), agent=str(data.get("agent", "agent")))
    stdout.write(json.dumps({"allow": allow, "reason": reason}) + "\n")
    return 0 if allow else 2


def install_claude_code(manifest_path, log_path=None, settings=None, python=None):
    """Add the hook to Claude Code's user settings (a backup is written first). Returns the settings path."""
    settings = settings or os.path.join(os.path.expanduser("~"), ".claude", "settings.json")
    python = python or sys.executable
    cmd = (f'"{python}" -m lure hook claude-code --manifest "{os.path.abspath(manifest_path)}"'
           + (f' --log "{os.path.abspath(log_path)}"' if log_path else ""))
    try:
        with open(settings, encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    if os.path.exists(settings):
        with open(settings + ".before-lure", "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    pre = cfg.setdefault("hooks", {}).setdefault("PreToolUse", [])
    pre[:] = [e for e in pre if not any("lure hook claude-code" in h.get("command", "") for h in e.get("hooks", []))]
    pre.append({"matcher": ".*", "hooks": [{"type": "command", "command": cmd, "timeout": 15}]})
    os.makedirs(os.path.dirname(settings), exist_ok=True)
    with open(settings + ".tmp", "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    os.replace(settings + ".tmp", settings)
    return settings, cmd
