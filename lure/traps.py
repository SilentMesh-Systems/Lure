"""Data and agent traps: bait API keys, canary documents and decoy tools.

All three are ordinary manifest baits, so every alert goes through the same Alerter (dedupe, log, notify,
dashboard) as a bait login:

- **Bait API key** (service "apikey"): a key id and secret nobody legitimate uses, written into a config or .env
  file whose endpoint points at the listener. Presenting it (AWS SigV4 Credential=, Bearer, X-Api-Key, or an
  access_key/api_key field) raises a high alert at once, without waiting for CloudTrail.
- **Canary document** (service "canary"): a document carrying a unique reference marker. The marker means nothing
  until it leaves: `Alerter.observe(channel, text)` (or `lure scan`) is called by whatever sends things out
  (mail relay, ticket system, an agent's tool layer) and alerts when a marker, or a bait API key, is in the text.
- **Decoy tool** (service "tool"): a tool offered to an AI agent that no legitimate task needs, such as
  `export_all_customers`. Calling it raises a high alert (`Alerter.tool_called`); the tool itself does nothing.
"""

import hashlib
import json
import re
import secrets
import string

_UPPER = string.ascii_uppercase + string.digits
_B32 = "ABCDEFGHJKMNPQRSTVWXYZ23456789"            # no 0/O, 1/I/L: a marker survives retyping
MAX_SCAN = 2_000_000

SIGV4 = re.compile(rb"^Authorization:[ \t]*AWS4-HMAC-SHA256[ \t]+Credential=([A-Za-z0-9]{12,128})/", re.I | re.M)
BEARER = re.compile(rb"^Authorization:[ \t]*(?:Bearer|Token)[ \t]+([A-Za-z0-9._~+/=-]{8,256})", re.I | re.M)
XKEY = re.compile(rb"^X-(?:Api|Access)-Key:[ \t]*([A-Za-z0-9._~+/=-]{8,256})", re.I | re.M)
KEY_FIELDS = ("access_key", "access_key_id", "aws_access_key_id", "api_key", "apikey", "key_id", "token",
              "client_secret", "secret_key")
TOKEN = re.compile(r"[A-Za-z0-9_+/=-]{16,256}")


def _sha(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:24]


def new_api_key(kind="generic", prefix="key_live_"):
    """A fresh key id and secret. kind='aws' gives the AKIA... shape that tools and scanners recognise."""
    if kind == "aws":
        key_id = "AKIA" + "".join(secrets.choice(_UPPER) for _ in range(16))
        secret = "".join(secrets.choice(string.ascii_letters + string.digits + "+/") for _ in range(40))
    else:
        key_id = prefix + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(24))
        secret = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(40))
    return {"key_id": key_id, "secret": secret}


def api_key_bait(file, plant_on, kind="generic", endpoint=None, prefix="key_live_"):
    """Returns (manifest entry, key). Only a hash of the secret is kept in the manifest."""
    k = new_api_key(kind, prefix)
    entry = {"file": file, "service": "apikey", "username": k["key_id"], "plant_on": plant_on, "leads_to": [],
             "location": None, "kind": kind, "secret_sha": _sha(k["secret"]), "endpoint": endpoint}
    return entry, k


def new_marker():
    """A document reference like 'REF 7KQ4-MX2P-9TDV': ordinary-looking, unique, never typed by accident."""
    return "-".join("".join(secrets.choice(_B32) for _ in range(4)) for _ in range(3))


def canary_bait(file, plant_on, marker=None):
    marker = marker or new_marker()
    return {"file": file, "service": "canary", "username": "^" + marker, "plant_on": plant_on, "leads_to": [],
            "location": None, "marker": marker}


def decoy_tool_bait(name, description, plant_on="the agent's tool list"):
    if not re.fullmatch(r"[a-z][a-z0-9_]{2,63}", name):
        raise ValueError("tool names are lower_snake_case, 3-64 characters")
    return {"file": f"tool:{name}", "service": "tool", "username": "tool:" + name, "plant_on": plant_on,
            "leads_to": [], "location": None, "tool": name, "description": description}


def api_key_in_headers(head):
    """An API key in the request headers: AWS SigV4 Credential=, X-Api-Key / X-Access-Key, Bearer/Token."""
    for rx in (SIGV4, XKEY, BEARER):
        m = rx.search(head)
        if m:
            return m.group(1).decode("ascii", "replace")
    return None


def api_key_in_fields(head, body=b""):
    """An API key in a JSON or form body, or the query string. Checked after login fields, because login
    forms often carry a CSRF 'token' field that must not hide the username."""
    first = head.split(b"\r\n", 1)[0].decode("utf-8", "replace")
    text = body.decode("utf-8", "replace").strip()
    fields = {}
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                fields.update({k.lower(): v for k, v in obj.items() if isinstance(v, str)})
        except ValueError:
            pass
    from urllib.parse import parse_qs
    for chunk in (text if "=" in text and not text.startswith("{") else "",
                  first.split(" ")[1].split("?", 1)[1] if "?" in first and len(first.split(" ")) > 1 else ""):
        for k, v in parse_qs(chunk).items():
            fields[k.lower()] = v[0]
    for name in KEY_FIELDS:
        v = fields.get(name)
        if v and 8 <= len(v) <= 256:
            return v
    return None


def canary_record_bait(system, plant_on, markers, record_id=None, internal_ok=True):
    """A canary *record*: a fake row inside a real business system (a customer in the CRM, a ticket, an invoice,
    a wiki line). Ordinary work may touch it, so by default it alerts only when its data leaves the
    organisation (internal_ok); a copy sent to an outside address, an outside API or a paste site is the signal.

    markers: the record's distinctive values (company name, contact address, record id). Any one of them in
    outgoing text raises the alert, so a partial copy (just the name, or just the id) is still caught. Each
    must be at least 8 characters and invented for this record."""
    markers = [m.strip() for m in markers if m and m.strip()]
    if not markers or any(len(m) < 8 for m in markers):
        raise ValueError("canary records need at least one marker, each 8+ characters")
    rid = record_id or new_marker()
    return {"file": system, "service": "canary", "username": "^" + rid, "plant_on": plant_on, "leads_to": [],
            "location": None, "record": True, "markers": markers, "internal_ok": bool(internal_ok)}


def _canary_hit(b, up):
    if b.get("marker") and b["marker"].upper() in up:
        return b["marker"]
    for m in b.get("markers", ()):
        if m.upper() in up:
            return m
    return None


def scan(text, baits, external=None):
    """Bait entries whose canary marker or record, API key (id or secret) or bait login name appears in text.
    external=False (the text stays inside the organisation) skips canary records marked internal_ok."""
    text = (text or "")[:MAX_SCAN]
    if not text:
        return []
    up = text.upper()
    tokens = None
    hits = []
    for b in baits:
        svc = b.get("service")
        if svc == "canary":
            if b.get("internal_ok") and external is False:
                continue
            if _canary_hit(b, up):
                hits.append(b)
        elif svc in ("http", "rdp", "openvpn"):
            # A bait login name is invented and unique: seeing it leave means the bait file was copied out.
            u = b.get("username") or ""
            if len(u) >= 8 and not u.startswith(("~", "^", "tool:")) and \
                    re.search(r"(?<![\w.@-])" + re.escape(u) + r"(?![\w@-])", text):
                hits.append(b)
        elif svc == "apikey":
            if b["username"] in text:
                hits.append(b)
                continue
            if b.get("secret_sha"):
                if tokens is None:
                    tokens = {_sha(t) for t in TOKEN.findall(text)}
                if b["secret_sha"] in tokens:
                    hits.append(b)
    return hits


def excerpt(text, b, width=60):
    up = (text or "").upper()
    needle = _canary_hit(b, up) or b["username"]
    i = up.find(needle.upper())
    if i < 0:
        return None
    return text[max(0, i - width):i + len(needle) + width].replace("\n", " ")


def decoy_tools(baits):
    """The decoy tools in a manifest, as (name, description) for an agent framework to register."""
    return [(b["tool"], b.get("description", "")) for b in baits if b.get("service") == "tool" and not b.get("retired")]


def add_to_manifest(path, entry):
    """Append a trap bait to a manifest file (atomic replace). A running listener picks it up on its next reload."""
    import os
    with open(path, encoding="utf-8") as f:
        manifest = json.load(f)
    if any(b["username"] == entry["username"] for b in manifest.get("baits", [])):
        raise ValueError("a bait with that id is already in the manifest")
    manifest.setdefault("baits", []).append(entry)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    os.replace(tmp, path)
    return manifest
