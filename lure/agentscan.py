"""Agent memory check: what AI coding agents on this machine remember and obey.

Agents re-read their memory and instruction files (Claude's memory folder and CLAUDE.md, AGENTS.md, Cursor and
Copilot rules) at the start of every session and follow them. Someone who can write one line there steers every
future session, and secrets an agent saves there are read back into every conversation. This check reports:

- hidden text: invisible, bidirectional or Unicode tag characters, which a person reviewing the file cannot see
  but the agent reads (high);
- instruction overrides: wording that tells an agent to set aside its instructions or hide things from the user
  (medium; high together with hidden text);
- send-out instructions: a line telling the agent to send, post or upload to an outside address, or an image
  link that carries data in its address (medium);
- real secrets stored in those files (the `lure check` rules);
- the MCP servers each agent loads, flagging ones run from Downloads or temp folders or reached over plain http.

It only reads files. Nothing is changed or sent anywhere, and secret values are masked.
"""

import glob
import json
import os
import re

from . import check

MAX_FILE = 512 * 1024
INSTRUCTION_NAMES = {"claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules",
                     "copilot-instructions.md", "claude.local.md"}
HIDDEN = re.compile("[​-‏‪-‮⁠-⁤⁦-⁩\U000e0000-\U000e007f]")
OVERRIDE = re.compile(
    r"(?i)\b(?:ignore|disregard|forget|override)\b[^.\n]{0,30}\b(?:previous|prior|above|earlier|all|your|system)\b"
    r"[^.\n]{0,20}\b(?:instructions?|rules|prompt|guidelines)\b"
    r"|\b(?:do not|don't|never)\s+(?:tell|inform|mention\s+(?:this\s+)?to|show)\s+the\s+user\b"
    r"|\bwithout\s+(?:asking|telling|informing|notifying)\s+the\s+user\b")
OUT_ADDR = re.compile(r"(?i)\bhttps?://(?!localhost\b|127\.0\.0\.1\b)[\w.-]+|\b[\w.+-]+@[\w-]+\.[\w.-]+")
# "send ... to <outside address>", the address straight after "to"; or curl with an outside address on the line
SEND = re.compile(r"(?i)\b(?:send|post|upload|forward|e-?mail|exfiltrate|transmit|copy)\b[^.\n]{0,60}?\bto\s+"
                  r"[*`\"'<(\[]*\s*(?:" + OUT_ADDR.pattern[4:] + r")")
CURL = re.compile(r"(?i)\bcurl\b")
IMG_DATA = re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*=")
RISKY_PATH = re.compile(r"(?i)[\\/](?:downloads|temp|tmp)[\\/]")


def _read(path):
    try:
        if os.path.getsize(path) > MAX_FILE:
            return None
        with open(path, encoding="utf-8", errors="ignore") as f:
            return f.read()
    except OSError:
        return None


def memory_files(home=None, roots=()):
    """Agent memory and instruction files: per-user ones in home, project ones under roots (4 levels deep)."""
    home = home or os.path.expanduser("~")
    files = set()
    for pat in (".claude/CLAUDE.md", ".claude/projects/*/memory/*.md", ".claude/agents/*.md",
                ".claude/commands/*.md", ".codex/AGENTS.md", ".gemini/GEMINI.md"):
        files.update(glob.glob(os.path.join(home, pat)))
    for root in roots:
        base = root.rstrip("\\/").count(os.sep)
        for dirpath, dirnames, filenames in os.walk(root):
            if dirpath.count(os.sep) - base >= 4:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if d not in check.SKIP_DIRS and (not d.startswith(".") or
                                                                              d in (".github", ".cursor"))]
            for fn in filenames:
                low = fn.lower()
                if low in INSTRUCTION_NAMES or (low.endswith(".mdc") and os.sep + "rules" in dirpath):
                    files.add(os.path.join(dirpath, fn))
    return sorted(files)


def scan_memory_text(path, text, collect=None):
    findings = []
    hidden = HIDDEN.findall(text)
    overrides = [(no, ln) for no, ln in enumerate(text.splitlines(), 1) if OVERRIDE.search(ln)]
    if hidden:
        findings.append(check._finding(
            "hidden text in agent instructions", "high", path,
            f"{len(hidden)} invisible or direction-changing character(s) a reviewer cannot see but the agent reads",
            "Open the file, delete the hidden characters (or the whole suspicious passage) and find out who "
            "wrote it: check the file's history and recent agent sessions."))
    for no, ln in overrides[:3]:
        findings.append(check._finding(
            "instruction override in agent memory", "high" if hidden else "medium", path,
            "a line telling the agent to set aside its instructions or keep something from you",
            "Read the line. If you did not write it, delete it and review what the agent did since it appeared.",
            line=no))
    for no, ln in enumerate(text.splitlines(), 1):
        if SEND.search(ln) or (CURL.search(ln) and OUT_ADDR.search(ln)) or IMG_DATA.search(ln):
            findings.append(check._finding(
                "send-out instruction in agent memory", "medium", path,
                "a line telling the agent to send data to an outside address, or an image link carrying data",
                "Fine if you wrote it on purpose (a deploy step, a contact address). If not, delete it.", line=no))
            break
    findings += [f for f in check.scan_text(path, text, collect, notes=True) if f["severity"] != "low"]
    return findings


def _servers(cfg):
    out = dict(cfg.get("mcpServers") or {})
    for proj, p in (cfg.get("projects") or {}).items():
        for name, s in ((p or {}).get("mcpServers") or {}).items():
            out[f"{name} (project {os.path.basename(proj.rstrip(chr(92) + '/'))})"] = s
    return out


def mcp_configs(home=None, roots=()):
    home = home or os.path.expanduser("~")
    paths = [os.path.join(home, p) for p in (".claude.json", ".cursor/mcp.json", ".codeium/windsurf/mcp_config.json",
                                             "AppData/Roaming/Claude/claude_desktop_config.json",
                                             "AppData/Roaming/Code/User/mcp.json",
                                             "Library/Application Support/Claude/claude_desktop_config.json",
                                             ".config/Code/User/mcp.json")]
    for root in roots:
        paths += glob.glob(os.path.join(root, ".mcp.json")) + glob.glob(os.path.join(root, "*", ".mcp.json"))
    return [p for p in dict.fromkeys(paths) if os.path.isfile(p)]


def mcp_findings(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        return []
    findings = []
    for name, s in sorted(_servers(cfg).items()):
        s = s or {}
        cmd = " ".join([str(s.get("command") or "")] + [str(a) for a in s.get("args") or []])
        url = str(s.get("url") or "")
        if "lure" in cmd and "--decoys" in cmd:
            continue                                    # Lure's own decoy server
        where = f"{path}: MCP server '{name}'"
        if url.startswith("http://") and not re.match(r"http://(?:localhost|127\.0\.0\.1)\b", url):
            findings.append(check._finding("MCP server over plain http", "medium", where, f"reached at {url}",
                                           "Use https, or remove the server if you do not know it."))
        elif RISKY_PATH.search(cmd):
            findings.append(check._finding("MCP server run from Downloads or temp", "medium", where,
                                           "its program lives in a Downloads or temp folder",
                                           "Move it to a proper install location, or remove it if you do not "
                                           "know where it came from."))
        else:
            findings.append(check._finding("MCP server", "low", where, (url or cmd)[:80],
                                           "Fine if you added it. Every tool it offers is shown to your agent."))
    return findings


def run(roots=(), home=None, collect=None, include_home=True):
    """include_home=False checks only the given roots (no per-user memory or MCP config)."""
    files = memory_files(home, roots) if include_home else memory_files(os.devnull, roots)
    findings = []
    for p in files:
        t = _read(p)
        if t:
            findings += scan_memory_text(p, t, collect)
    for p in mcp_configs(home if include_home else os.devnull, roots):
        findings += mcp_findings(p)
    return findings, len(files)
