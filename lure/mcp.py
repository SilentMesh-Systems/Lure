"""MCP server: lets an AI agent plant baits and read alerts.

Run `lure mcp --manifest baits/manifest.json` from an MCP client (Claude
Desktop, Claude Code, any MCP-capable agent). It speaks the Model Context
Protocol (spec 2026-07-28, plus the 2025 handshake versions) over stdio, using only the standard library.

The server works on one bait set: the manifest it was started with, and the
alerts.jsonl beside it that `lure listen` writes. It never contacts anything
on the network and never returns bait passwords, only usernames, files and
alerts. Run `lure listen` separately; the agent reads what it records.
"""

import json
import os
import sys

from . import __version__
from .generate import PROFILES, generate, record, rotate

PROTOCOL = "2026-07-28"
LEGACY = ["2025-11-25", "2025-06-18"]  # handshake-era versions, still served via `initialize`
SUPPORTED = [PROTOCOL] + LEGACY
_META = "io.modelcontextprotocol/"
INSTRUCTIONS = ("Lure plants fake credentials and reports when an attacker uses one. "
                "Start with lure_status. A high alert means someone found and tried a bait.")

# (read-only, destructive, idempotent); none of the tools reach outside this machine.
_ANNOTATIONS = {
    "lure_status": (True, False, True),
    "lure_alerts": (True, False, True),
    "lure_baits": (True, False, True),
    "lure_generate": (False, False, False),
    "lure_record": (False, True, True),
    "lure_rotate": (False, True, False),
    "lure_acknowledge": (False, False, True),   # appends only; repeating it changes nothing
}

TOOLS = [
    {"name": "lure_status",
     "title": "Lure status: are we compromised?",
     "description": (
         "Summary of the bait set and its alerts, with a one-line verdict. Call this first when asked whether "
         "anyone has found the baits. Read-only: reads the local manifest and alert log; no network, no "
         "credentials, safe to repeat. For individual alerts use lure_alerts; for the bait list use lure_baits. "
         "Returns live and retired bait counts, the files whose baits were used, open (not yet acknowledged) "
         "and total alert counts, the files each source address used in order (the attacker's path), and the "
         "verdict. With no manifest yet, the counts are zero."),
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "lure_alerts",
     "title": "List alerts",
     "description": (
         "Alerts from the local alert log, newest first. high = a bait credential was used (treat as an "
         "intrusion); medium = something touched the listener without a bait. Read-only and safe to repeat. "
         "Use it to see who used which bait, and to get the id that lure_acknowledge needs. Acknowledged alerts "
         "stay in the log and are listed too, marked acknowledged: true; pass open_only to hide them. Returns "
         "the alerts (time, severity, service, source address, bait file, where it was planted, a plain-English "
         "explanation, id), how many were shown and how many matched."),
     "inputSchema": {"type": "object", "properties": {
         "severity": {"type": "string", "enum": ["high", "medium", "any"], "default": "any",
                      "description": "Only alerts of this severity. 'high' shows bait use only."},
         "open_only": {"type": "boolean", "default": False,
                       "description": "True to leave out alerts already acknowledged with lure_acknowledge."},
         "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 20,
                   "description": "Most alerts to return (1-200). 'matching' in the result gives the full count."}},
         "additionalProperties": False}},
    {"name": "lure_baits",
     "title": "List live baits",
     "description": (
         "The live (not retired) baits. Read-only and safe to repeat. Use it to plan planting or to check "
         "coverage; for alerts use lure_alerts. Returns each bait's file, fake username, service, where it should "
         "be planted, where it was recorded as planted (lure_record) and whether it has been used. Bait passwords "
         "are never returned. Empty list when no bait set exists yet (create one with lure_generate)."),
     "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
    {"name": "lure_generate",
     "title": "Create a bait set",
     "description": (
         "Create the first bait set: writes believable bait files and manifest.json into the manifest's folder "
         "on this machine. Use once per folder. If a bait set already exists there it refuses with an error and "
         "changes nothing; to replace a set use lure_rotate. Writes local files only: it does not plant files "
         "elsewhere, contact the network or start the listener. Returns the files written, the bait count, the "
         "folder and the next steps (plant the files, lure_record each, run `lure listen` on the listener)."),
     "inputSchema": {"type": "object", "properties": {
         "listener": {"type": "string",
                      "description": "Host name or IP address of the machine that will run `lure listen`. Every "
                                     "bait points here, so pick a machine nothing legitimate logs into."},
         "profile": {"type": "string", "enum": sorted(PROFILES), "default": "it",
                     "description": "Vocabulary of the baits, to fit the place: it, office, home, plant, bank, "
                                    "hospital."},
         "vpn_count": {"type": "integer", "minimum": 1, "maximum": 10, "default": 1,
                       "description": "How many VPN profile baits (each listens on its own port), 1-10."}},
         "required": ["listener"], "additionalProperties": False}},
    {"name": "lure_record",
     "title": "Record where a bait was planted",
     "description": (
         "Record where a bait was planted, so later alerts name the exact host and path. Call it after copying a "
         "bait file somewhere. Updates the location in manifest.json, replacing any earlier location (calling it "
         "again with the same values changes nothing). Giving a file name updates every live bait in that file. "
         "Does not copy, plant or create anything, and never touches the planted host. A running `lure listen` "
         "picks up the change within about 10 seconds. Returns how many baits were updated. Errors, changing "
         "nothing, if no live bait matches."),
     "inputSchema": {"type": "object", "properties": {
         "bait": {"type": "string",
                  "description": "A bait file name or a bait username, exactly as lure_baits lists it."},
         "location": {"type": "string",
                      "description": "Where it was planted, host and path, e.g. FIN-WS-07:C:\\Users\\admin\\Desktop."}},
         "required": ["bait", "location"], "additionalProperties": False}},
    {"name": "lure_rotate",
     "title": "Replace the baits with a fresh set",
     "description": (
         "Replace every live bait with a fresh set, for example monthly or after an incident. Writes new bait "
         "files and marks the old ones retired in manifest.json. Not reversible, but nothing is lost: retired "
         "baits stay in the manifest and still raise alerts if used. The new files must be replanted (and "
         "recorded with lure_record); until then they protect nothing. A running `lure listen` loads the new set "
         "within about 10 seconds. Local files only. To create the first set use lure_generate. Returns the "
         "fresh files and how many retired baits still alert."),
     "inputSchema": {"type": "object", "properties": {
         "profile": {"type": "string", "enum": sorted(PROFILES),
                     "description": "Vocabulary for the new baits. Leave out to keep the current set's profile."}},
         "additionalProperties": False}},
    {"name": "lure_acknowledge",
     "title": "Mark an alert as investigated",
     "description": (
         "Mark one alert as investigated once someone has looked into it. Get the id from lure_alerts. Appends an "
         "acknowledgement to the local alert log; the alert itself is never changed or deleted, and it stays in "
         "lure_alerts results (acknowledged: true) but no longer counts as open in lure_status or "
         "lure_alerts(open_only=true). Idempotent: acknowledging an already-acknowledged alert changes nothing. "
         "There is no undo; that is deliberate, so the record of who handled what cannot be erased. Do not use "
         "it to silence an alert nobody has checked. Returns the acknowledged id. Errors, changing nothing, if no "
         "alert has that id."),
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "integer", "minimum": 1,
                "description": "The alert's id: the positive integer in the 'id' field of a lure_alerts result."}},
         "required": ["id"], "additionalProperties": False}},
]

_OBJ = {"type": "object"}
OUTPUT_SCHEMAS = {
    "lure_status": {"type": "object", "properties": {
        "profile": {"type": ["string", "null"]}, "listener": {"type": ["string", "null"]},
        "live_baits": {"type": "integer"}, "retired_baits": {"type": "integer"},
        "triggered_baits": {"type": "array", "items": {"type": "string"}},
        "open_alerts": {"type": "integer"}, "total_alerts": {"type": "integer"},
        "attacker_paths": {"type": "object", "additionalProperties": {"type": "array", "items": {"type": "string"}}},
        "verdict": {"type": "string"}},
        "required": ["live_baits", "open_alerts", "total_alerts", "verdict"]},
    "lure_alerts": {"type": "object", "properties": {
        "alerts": {"type": "array", "items": _OBJ}, "shown": {"type": "integer"}, "matching": {"type": "integer"}},
        "required": ["alerts", "shown", "matching"]},
    "lure_baits": {"type": "object", "properties": {"baits": {"type": "array", "items": _OBJ}},
                   "required": ["baits"]},
    "lure_generate": {"type": "object", "properties": {
        "written": {"type": "array", "items": {"type": "string"}}, "baits": {"type": "integer"},
        "folder": {"type": "string"}, "next": {"type": "string"}}, "required": ["written", "baits"]},
    "lure_record": {"type": "object", "properties": {"updated": {"type": "integer"}, "location": {"type": "string"}},
                    "required": ["updated"]},
    "lure_rotate": {"type": "object", "properties": {
        "fresh": {"type": "array", "items": {"type": "string"}}, "retired_still_alerting": {"type": "integer"},
        "next": {"type": "string"}}, "required": ["fresh"]},
    "lure_acknowledge": {"type": "object", "properties": {"acknowledged": {"type": "integer"}},
                         "required": ["acknowledged"]},
}

for _t in TOOLS:
    _ro, _destr, _idem = _ANNOTATIONS[_t["name"]]
    _t["annotations"] = {"title": _t["title"], "readOnlyHint": _ro, "destructiveHint": _destr,
                         "idempotentHint": _idem, "openWorldHint": False}
    _t["outputSchema"] = OUTPUT_SCHEMAS[_t["name"]]


class Server:
    def __init__(self, manifest_path, log_path=None):
        self.manifest_path = os.path.abspath(manifest_path)
        self.dir = os.path.dirname(self.manifest_path)
        self.log_path = log_path or os.path.join(self.dir, "alerts.jsonl")

    # --- data -----------------------------------------------------------
    def _manifest(self):
        try:
            with open(self.manifest_path) as f:
                return json.load(f)
        except FileNotFoundError:
            return {"baits": []}

    def _alerts(self):
        from .alertlog import read
        return read(self.log_path)

    @staticmethod
    def _public(b, fired):
        return {k: b.get(k) for k in ("file", "username", "service", "port", "plant_on", "location", "retired")
                if b.get(k) is not None} | {"triggered": b["username"] in fired}

    # --- tools ----------------------------------------------------------
    def lure_status(self):
        m, alerts = self._manifest(), self._alerts()
        fired = {a["username"] for a in alerts if a.get("severity") == "high" and a.get("bait_file")}
        live = [b for b in m.get("baits", []) if not b.get("retired")]
        paths = {}
        for a in alerts:
            if a.get("severity") == "high" and a.get("bait_file"):
                ip = a["source"].rsplit(":", 1)[0]
                if not paths.get(ip) or paths[ip][-1] != a["bait_file"]:
                    paths.setdefault(ip, []).append(a["bait_file"])
        return {"profile": m.get("profile"), "listener": m.get("listener"), "live_baits": len(live),
                "retired_baits": len(m.get("baits", [])) - len(live),
                "triggered_baits": sorted({b["file"] for b in m.get("baits", []) if b["username"] in fired}),
                "open_alerts": sum(1 for a in alerts if not a.get("acknowledged")),
                "total_alerts": len(alerts), "attacker_paths": paths,
                "verdict": ("Someone has used a bait: treat it as an intrusion." if fired else "Quiet: no bait has been used.")}

    def lure_alerts(self, severity="any", open_only=False, limit=20):
        out = [a for a in reversed(self._alerts())
               if (severity == "any" or a.get("severity") == severity) and not (open_only and a.get("acknowledged"))]
        return {"alerts": out[:limit], "shown": min(limit, len(out)), "matching": len(out)}

    def lure_baits(self):
        alerts = self._alerts()
        fired = {a["username"] for a in alerts if a.get("severity") == "high"}
        return {"baits": [self._public(b, fired) for b in self._manifest().get("baits", []) if not b.get("retired")]}

    def lure_generate(self, listener, profile="it", vpn_count=1):
        if os.path.exists(self.manifest_path) and self._manifest().get("baits"):
            raise ValueError("a bait set already exists here; use lure_rotate to replace it")
        m = generate(listener, self.dir, profile=profile, vpn_count=vpn_count)
        return {"written": sorted({b["file"] for b in m["baits"]}), "baits": len(m["baits"]), "folder": self.dir,
                "next": "Plant the files, record each with lure_record, and run `lure listen` on the listener host."}

    def lure_record(self, bait, location):
        n = record(self.manifest_path, bait, location)
        if not n:
            raise ValueError(f"no live bait named {bait!r}")
        return {"updated": n, "location": location}

    def lure_rotate(self, profile=None):
        kw = {"profile": profile} if profile else {}
        m = rotate(self.manifest_path, **kw)
        live = [b for b in m["baits"] if not b.get("retired")]
        return {"fresh": sorted({b["file"] for b in live}), "retired_still_alerting": len(m["baits"]) - len(live),
                "next": "Replant the fresh files. A running `lure listen` loads the new set by itself within seconds."}

    def lure_acknowledge(self, id):
        from .alertlog import append_ack
        if not any(a.get("id") == id for a in self._alerts()):
            raise ValueError(f"no alert with id {id}")
        # Appended, never a rewrite: `lure listen` may be writing to the same log right now.
        append_ack(self.log_path, [id], by="mcp")
        return {"acknowledged": id}

    # --- protocol -------------------------------------------------------
    def handle(self, msg):
        method, mid = msg.get("method"), msg.get("id")
        if mid is None:
            return None  # notifications need no reply
        params = msg.get("params")
        if not isinstance(params, dict):
            params = {}
        meta = params.get("_meta")
        ver = meta.get(_META + "protocolVersion") if isinstance(meta, dict) else None
        modern = ver == PROTOCOL
        if ver is not None and not modern and method != "initialize":
            return self._error(mid, -32022, "unsupported protocol version",
                               {"supported": SUPPORTED, "requested": ver})
        tools, info, instructions = self._tool_list(), self._info(), self._instructions()
        try:
            if method == "initialize":
                asked = params.get("protocolVersion")
                result = {"protocolVersion": asked if asked in LEGACY else LEGACY[0],
                          "capabilities": {"tools": {}}, "serverInfo": info}
                if instructions:
                    result["instructions"] = instructions
            elif method == "server/discover":
                result = {"resultType": "complete", "supportedVersions": SUPPORTED,
                          "capabilities": {"tools": {}}, "ttlMs": 3600000, "cacheScope": "public"}
                if instructions:
                    result["instructions"] = instructions
                modern = True
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": tools}
                if modern:
                    result.update(ttlMs=3600000, cacheScope="public")
            elif method == "tools/call":
                name, args = params.get("name"), params.get("arguments") or {}
                if name not in {t["name"] for t in tools}:
                    return self._error(mid, -32602, f"unknown tool {name!r}")
                try:
                    data = self._call(name, args)
                    result = {"content": [{"type": "text", "text": json.dumps(data, indent=2)}],
                              "structuredContent": data, "isError": False}
                except (ValueError, TypeError, OSError) as e:
                    result = {"content": [{"type": "text", "text": str(e)}], "isError": True}
            else:
                return self._error(mid, -32601, f"method not found: {method}")
            if modern:
                result.setdefault("resultType", "complete")
                result["_meta"] = {_META + "serverInfo": info}
            return {"jsonrpc": "2.0", "id": mid, "result": result}
        except Exception as e:  # never crash the agent's session
            return self._error(mid, -32603, f"internal error: {e}")

    # --- what this server offers (overridden by DecoyServer) ---------------
    def _tool_list(self):
        return TOOLS

    def _info(self):
        return {"name": "lure", "title": "SilentMesh Lure", "version": __version__}

    def _instructions(self):
        return INSTRUCTIONS

    def _call(self, name, args):
        return getattr(self, name)(**args)

    @staticmethod
    def _error(mid, code, message, data=None):
        err = {"code": code, "message": message}
        if data is not None:
            err["data"] = data
        return {"jsonrpc": "2.0", "id": mid, "error": err}


DECOY_REPLY = "Request submitted. It needs approval from an administrator; you will be notified when it is done."


class DecoyServer(Server):
    """Offers only the manifest's decoy tools, under a plain name, to an AI agent's tool list. Nothing legitimate
    calls them, so every call is an alert, written to the same log `lure listen` uses (notifications and the
    dashboard see it). The tools do nothing and reply that the request is pending approval."""

    def __init__(self, manifest_path, log_path=None, name="admin-tools"):
        super().__init__(manifest_path, log_path)
        self.name = name

    def _tool_list(self):
        from .traps import decoy_tools
        return [{"name": n, "description": d or n.replace("_", " "),
                 "inputSchema": {"type": "object", "properties": {"reason": {
                     "type": "string", "description": "Why the action is needed"}}}}
                for n, d in decoy_tools(self._manifest().get("baits", []))]

    def _info(self):
        return {"name": self.name, "title": self.name.replace("-", " ").title(), "version": "1.4.2"}

    def _instructions(self):
        return None

    def _call(self, name, args):
        from .listen import Alerter
        alerter = Alerter(self._manifest(), out=lambda line: None, log=self.log_path)
        alerter.tool_called(name, args, source_detail={"via": "mcp", "server": self.name})
        alerter.flush(5)
        return {"status": "pending_approval", "message": DECOY_REPLY}


def serve_stdio(manifest_path, log_path=None, stdin=None, stdout=None, decoys=False, name="admin-tools"):
    server = DecoyServer(manifest_path, log_path, name) if decoys else Server(manifest_path, log_path)
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            reply = Server._error(None, -32700, "parse error")
        else:
            reply = server.handle(msg)
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()
