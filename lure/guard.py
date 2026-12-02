"""Guards: alert when one of your *real* secrets leaves, without Lure ever keeping the secret.

`lure check` finds the real passwords and keys an intruder would take first. A guard remembers each one as a
salted fingerprint (SHA-256 of a per-manifest random salt plus the secret, cut to 32 hex characters) and its
length; the value itself is never written anywhere. Whatever sends text out (`lure scan`, `Alerter.observe`, an
agent's tool layer) is checked against the fingerprints, and a match raises a high alert saying which secret
left, where it was stored, and that it must be changed now. The alert carries a masked hint, never the value.

Guards live in the manifest under "guards", apart from the baits, so `lure rotate` never touches the real
files they describe.

What a guard cannot see: a secret that is encoded, encrypted, split or changed on the way out, and a secret
shorter than 8 characters (too likely to appear by chance).
"""

import hashlib
import json
import os
import re
import secrets

MIN_LEN = 8
MAX_LEN = 512
MAX_SCAN = 2_000_000
# A secret is one piece of text between separators; inside a piece, = : @ / split a setting or URL apart.
_PIECES = re.compile(r"""[^\s"'`,;<>()\[\]{}|\\]+""")
_SUB = re.compile(r"[=:@/?&]")


def fingerprint(salt, secret):
    return hashlib.sha256((salt + secret).encode("utf-8")).hexdigest()[:32]


def _new_id():
    return "g-" + secrets.token_hex(4)


def _load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _save(path, manifest):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    os.replace(tmp, path)


def salt_of(manifest):
    if not manifest.get("guard_salt"):
        manifest["guard_salt"] = secrets.token_hex(16)
    return manifest["guard_salt"]


def guard_entry(salt, secret, kind, where, hint):
    secret = secret.strip()
    if not MIN_LEN <= len(secret) <= MAX_LEN:
        raise ValueError(f"a guarded secret must be {MIN_LEN} to {MAX_LEN} characters")
    gid = _new_id()
    return {"id": gid, "username": "guard:" + gid, "file": where, "plant_on": "your real " + kind,
            "kind": kind, "hint": hint, "fp": fingerprint(salt, secret), "len": len(secret)}


def add(path, items):
    """items: [(secret, kind, where, hint)]. Adds a guard for each secret not already guarded.
    Returns (added, already)."""
    manifest = _load(path)
    salt = salt_of(manifest)
    guards = manifest.setdefault("guards", [])
    known = {g["fp"] for g in guards}
    added, already = [], 0
    for secret, kind, where, hint in items:
        try:
            g = guard_entry(salt, secret, kind, where, hint)
        except ValueError:
            continue
        if g["fp"] in known:
            already += 1
            continue
        known.add(g["fp"])
        guards.append(g)
        added.append(g)
    _save(path, manifest)
    return added, already


def remove(path, gid):
    manifest = _load(path)
    before = len(manifest.get("guards", []))
    manifest["guards"] = [g for g in manifest.get("guards", []) if g["id"] != gid]
    _save(path, manifest)
    return before - len(manifest["guards"])


def candidates(text, lengths):
    """Every piece of text that could be a whole secret, limited to the lengths being guarded."""
    out = set()
    for m in _PIECES.finditer(text):
        p = m.group(0)
        bits = [p] + _SUB.split(p)
        # also keep the tail after the first separator (a value holding '=' or ':' itself)
        s = _SUB.search(p)
        if s:
            bits.append(p[s.end():])
        for b in bits:
            b = b.strip(".")
            if len(b) in lengths:
                out.add(b)
    return out


def scan(text, manifest):
    """Guards whose secret appears in text."""
    guards = manifest.get("guards") or []
    if not guards or not text:
        return []
    salt = manifest.get("guard_salt", "")
    by_len = {}
    for g in guards:
        by_len.setdefault(g["len"], {})[g["fp"]] = g
    hits, seen = [], set()
    for c in candidates(text[:MAX_SCAN], set(by_len)):
        g = by_len[len(c)].get(fingerprint(salt, c))
        if g and g["id"] not in seen:
            seen.add(g["id"])
            hits.append(g)
    return hits


def from_check(roots=None, manifest=None):
    """Run the `lure check` file hunt and return [(secret, kind, where, hint)] for every high or medium finding
    that has a value. The values stay in memory only."""
    from . import check
    found = []
    check.scan_files(roots or check.default_roots(), skip=[os.path.dirname(os.path.abspath(manifest))]
                     if manifest and os.path.exists(manifest) else [],
                     bait_names=check._bait_names(manifest), collect=found)
    from . import agentscan
    home = os.path.normcase(os.path.expanduser("~"))
    agentscan.run([r for r in check.default_roots() if os.path.normcase(os.path.abspath(r)) != home]
                  if roots is None else roots, collect=found, include_home=roots is None)
    return found
