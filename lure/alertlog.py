"""The alert log (alerts.jsonl): append-only, shared safely by every Lure process.

`lure listen`, `lure watch`, `lure aws watch` and the MCP server can all write to the same file. Earlier versions
numbered alerts 1, 2, 3 per process (ids collided) and acknowledged an alert by rewriting the whole file (which
erased lines another process had just appended). Now:

- every alert line gets an id from the clock, unique across processes and restarts;
- acknowledging appends a small record {"type": "ack", "ids": [...]} instead of rewriting anything;
- marking alerts as your own test appends {"type": "mark", "ids": [...], "as": "test"} ("as": "none" undoes it);
- readers apply those records, and skip lines they cannot parse.

Lines are written with one write() call in append mode, so concurrent writers do not interleave within a line.
"""

import json
import os
import threading
import time

_lock = threading.Lock()
_last_id = 0


def new_id():
    """A positive integer id, increasing, unique across processes (microseconds since 1970).
    Fits exactly in a JavaScript number, so the dashboard can use it."""
    global _last_id
    with _lock:
        candidate = time.time_ns() // 1000
        _last_id = max(candidate, _last_id + 1)
        return _last_id


# ---- tamper evidence: each line carries a hash of the one before it -------------------------------------
# chain = sha256(previous chain + this record without "chain", canonical JSON), first 32 hex characters.
# Editing or deleting a line in the middle breaks every chain value after it (`lure log verify`). Deleting
# lines from the end leaves a valid chain, so the weekly digest carries the current head as an outside anchor.

def _canonical(record):
    return json.dumps({k: v for k, v in record.items() if k != "chain"}, sort_keys=True, separators=(",", ":"))


def chain_value(prev, record):
    import hashlib
    return hashlib.sha256((prev + _canonical(record)).encode("utf-8")).hexdigest()[:32]


def _prev_of(raw_line):
    """The chain value a new line continues from: the last line's chain, or a hash of an older unchained line."""
    import hashlib
    if not raw_line:
        return ""
    try:
        rec = json.loads(raw_line)
        if isinstance(rec, dict) and rec.get("chain"):
            return rec["chain"]
    except ValueError:
        pass
    return hashlib.sha256(raw_line.encode("utf-8")).hexdigest()[:32]


def _last_line(path):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 65536))
            tail = f.read().decode("utf-8", "replace")
    except FileNotFoundError:
        return ""
    lines = [ln for ln in tail.splitlines() if ln.strip()]
    return lines[-1] if lines else ""


class _FileLock:
    """Inter-process lock on path + '.lock', so two Lure processes never read the same chain head."""

    def __init__(self, path):
        self.path = path + ".lock"

    def __enter__(self):
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            import msvcrt
            while True:
                try:
                    msvcrt.locking(self.fd, msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    time.sleep(0.01)
        except ImportError:
            import fcntl
            fcntl.flock(self.fd, fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc):
        try:
            try:
                import msvcrt
                os.lseek(self.fd, 0, 0)
                msvcrt.locking(self.fd, msvcrt.LK_UNLCK, 1)
            except ImportError:
                import fcntl
                fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)
        return False


def _append(path, record):
    with _lock, _FileLock(path):
        record = dict(record)
        record["chain"] = chain_value(_prev_of(_last_line(path)), record)
        line = (json.dumps(record) + "\n").encode("utf-8")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)


def head(path):
    """The current chain head (fingerprint of the whole log so far), or None."""
    last = _last_line(path)
    return _prev_of(last) if last else None


def verify(path):
    """(lines checked, chained lines, first broken line number or None, reason). Unchained lines from older
    Lure versions are accepted and continue the chain by their own hash."""
    prev, n, chained = "", 0, 0
    try:
        f = open(path, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return 0, 0, None, "no log"
    with f:
        for no, raw in enumerate(f, 1):
            raw = raw.rstrip("\r\n")
            if not raw.strip():
                continue
            n += 1
            try:
                rec = json.loads(raw)
            except ValueError:
                return n, chained, no, "a line is not valid JSON"
            if isinstance(rec, dict) and rec.get("chain"):
                if rec["chain"] != chain_value(prev, rec):
                    return n, chained, no, "this line, or one before it, was changed or removed"
                chained += 1
            elif chained:
                return n, chained, no, "an unchained line appears after chained ones"
            prev = _prev_of(raw)
    return n, chained, None, "intact"


def append_alert(path, ev):
    _append(path, ev)


def append_ack(path, ids, by="lure"):
    _append(path, {"type": "ack", "ids": sorted(set(ids)), "time": int(time.time()), "by": by})


def append_mark(path, ids, label="test", by="lure", note=""):
    """Mark alerts as the person's own test ("test") or clear that mark ("none"). The alerts stay in the log."""
    if label not in ("test", "none"):
        raise ValueError("label must be 'test' or 'none'")
    rec = {"type": "mark", "ids": sorted(set(ids)), "as": label, "time": int(time.time()), "by": by}
    if note:
        rec["note"] = str(note)[:200]
    _append(path, rec)


def parse_lines(lines):
    """Alerts (with acknowledgements and test marks applied) and the lines that could not be read."""
    alerts, acked, bad, marks = [], set(), [], {}
    for line in lines:
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            bad.append(line)
            continue
        if not isinstance(rec, dict):
            bad.append(line)
        elif rec.get("type") == "ack":
            acked.update(i for i in rec.get("ids", []) if isinstance(i, int))
        elif rec.get("type") == "mark":
            for i in rec.get("ids", []):
                if isinstance(i, int):
                    marks[i] = rec  # the latest mark for an id wins
        else:
            alerts.append(rec)
    for a in alerts:
        if a.get("id") in acked:
            a["acknowledged"] = True
        m = marks.get(a.get("id"))
        if m and m.get("as") == "test":
            a["test"] = True
            a["marked_by"] = m.get("by", "lure")
            if m.get("note"):
                a["mark_note"] = m["note"]
    return alerts, acked, bad


def read(path):
    """All alerts in the log with acknowledgements applied. Missing file: empty list."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            alerts, _, _ = parse_lines(f)
    except FileNotFoundError:
        return []
    return alerts


class Tail:
    """Reads what other processes appended since the last call."""

    def __init__(self, path, offset=0):
        self.path, self.offset = path, offset

    def new_lines(self):
        try:
            with open(self.path, "rb") as f:
                f.seek(self.offset)
                data = f.read()
        except FileNotFoundError:
            return []
        end = data.rfind(b"\n") + 1          # only whole lines; a half-written line is read next time
        self.offset += end
        return data[:end].decode("utf-8", "replace").splitlines(True)
