"""Knock classifier and weekly digest: make a quiet week read as protection, honestly.

Every recorded touch is put in one category, with the MITRE ATT&CK technique and what it means for the
person reading. Most of it is truthfully background noise; the digest says so and never inflates it.

Categories, from most to least serious:
  real secret left     a guarded real secret was sent out                    (T1567 / T1048)
  agent turned         an AI agent called a decoy tool or sent a bait out    (AML.T0053)
  bait used            someone used a bait credential or key                 (T1078 Valid Accounts)
  password guessing    one source tried several logins on the listener       (T1110 Brute Force)
  login try            a single unknown login                                (T1110)
  scanner              connections that never tried a login                  (T1595 / T1046)
  alert flood          the low-value alert budget ran out                    (T1562 Impair Defenses)
  test                 Lure's own demo or tests

The digest counts what is in the alert log. Repeats of a knock from the same address within the alert
window are merged there, so it counts sources and attempts that were recorded, not every packet.
"""

import ipaddress
import json
import os
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from . import alertlog

CATS = {
    "real secret left": ("T1567 Exfiltration Over Web Service", "Change that secret now, then find what sent it."),
    "agent turned": ("AML.T0053 LLM Plugin Compromise",
                     "An AI agent was steered, often by hidden instructions in something it read. Check what it "
                     "read and did; `lure hold status` says whether agents are paused."),
    "agent memory changed": ("AML.T0051 LLM Prompt Injection",
                             "New text in an AI agent's memory or a new MCP server. If you did not add it, delete it "
                             "and check what the agent did since."),
    "bait used": ("T1078 Valid Accounts", "Someone found a bait and tried it. Treat it as an intrusion: find the "
                                          "device at that address."),
    "password guessing": ("T1110 Brute Force",
                          "Something is guessing logins. Lure's port is fake, so nothing was at risk there; make "
                          "sure your real services use strong passwords and are not exposed."),
    "login try": ("T1110 Brute Force", "One unknown login attempt. Usually a scanner or a mistyped address."),
    "scanner": ("T1595 Active Scanning", "Background noise: something checked which ports are open. No action."),
    "alert flood": ("T1562 Impair Defenses",
                    "Many junk attempts at once, sometimes used to hide a real login. Bait uses are still alerted."),
    "test": (None, "Lure's own demo or self-test."),
}
ORDER = list(CATS)


def _ip(ev):
    return (ev.get("source") or "").rsplit(":", 1)[0]


OWN_IPS = None      # this machine's own addresses, looked up once


def _own_ips():
    import socket
    try:
        return set(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        return set()


def _where(ip):
    global OWN_IPS
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if OWN_IPS is None:
        OWN_IPS = _own_ips()
    if a.is_loopback or ip in OWN_IPS:
        return "this computer"
    if a.is_private or a.is_link_local:
        return "your network"
    return "internet"


def classify(events):
    """[(event, category)] for alert-log events. Password guessing is decided per source: three or more
    different unknown usernames, or five or more unknown logins, from one address."""
    users, tries = defaultdict(set), Counter()
    for ev in events:
        if ev.get("severity") != "high" and ev.get("username") and ev.get("service") != "flood":
            users[_ip(ev)].add(ev["username"])
            tries[_ip(ev)] += 1 + int(ev.get("repeat") or 0)
    out = []
    for ev in events:
        s = ev.get("service") or ""
        if ev.get("demo") or ev.get("drill") or ev.get("test") or ev.get("acknowledged_by") == "setup-test":
            cat = "test"
        elif s == "flood":
            cat = "alert flood"
        elif ev.get("bait_kind") == "guard":
            cat = "real secret left"
        elif s == "agent-memory":
            cat = "agent memory changed"
        elif s == "tool" or s.startswith(("egress:claude:", "egress:agent:", "egress:mcp:")):
            cat = "agent turned"
        elif ev.get("severity") == "high":
            cat = "bait used"
        elif ev.get("username"):
            ip = _ip(ev)
            cat = "password guessing" if len(users[ip]) >= 3 or tries[ip] >= 5 else "login try"
        else:
            cat = "scanner"
        out.append((ev, cat))
    return out


def _parse_time(t):
    try:
        return datetime.fromisoformat(t)
    except (TypeError, ValueError):
        return None


def build(log_path, manifest=None, days=7, now=None, check_report=None, hold_info=None):
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    all_events = alertlog.read(log_path)
    events = [e for e in all_events if (_parse_time(e.get("time")) or now) >= since]
    classified = classify(events)
    by_cat = Counter(c for _, c in classified)
    handled = Counter(c for e, c in classified if e.get("acknowledged"))
    sources = defaultdict(lambda: {"count": 0, "cats": Counter()})
    for ev, c in classified:
        if c == "test":
            continue
        src = sources[_ip(ev)]
        src["count"] += 1
        src["cats"][c] += 1
    first = min((t for t in (_parse_time(e.get("time")) for e in all_events) if t), default=None)
    baits = [b for b in (manifest or {}).get("baits", []) if not b.get("retired")]
    open_high = [e for e, c in classified if c not in ("test", "scanner", "login try") and
                 e.get("severity") == "high" and not e.get("acknowledged")]
    return {
        "period_days": days, "since": since.isoformat(timespec="seconds"), "until": now.isoformat(timespec="seconds"),
        "guarding_days": (now - first).days if first else None,
        "baits_live": len(baits), "decoy_tools": sum(b.get("service") == "tool" for b in baits),
        "guards": len((manifest or {}).get("guards") or []),
        "counts": {c: by_cat.get(c, 0) for c in ORDER},
        "handled": {c: handled.get(c, 0) for c in ORDER},
        "sources": sorted(({"ip": ip, "where": _where(ip), "count": v["count"],
                            "mostly": v["cats"].most_common(1)[0][0]} for ip, v in sources.items()),
                          key=lambda s: (ORDER.index(s["mostly"]), -s["count"]))[:8],
        "needs_attention": [{"id": e.get("id"), "time": e.get("time"), "category": c, "source": e.get("source"),
                             "bait": e.get("bait_file")} for e, c in classified if e in open_high][:10],
        "agents_paused": hold_info,
        "last_drill": load_drill(log_path),
        "log_fingerprint": alertlog.head(log_path),
        "exposure": check_report and {"high": check_report["counts"]["high"],
                                      "medium": check_report["counts"]["medium"],
                                      "new": check_report.get("new_since_last")},
    }


SERIOUS = ("real secret left", "agent turned", "agent memory changed", "bait used")


def _period(d):
    return "this week" if d["period_days"] == 7 else f"in the last {d['period_days']} days"


def headline(d):
    c, h = d["counts"], d.get("handled") or {}
    open_ = sum(c[k] - h.get(k, 0) for k in SERIOUS)
    done = sum(h.get(k, 0) for k in SERIOUS)
    if d["agents_paused"]:
        return "AI agents are paused after an agent alert: action needed."
    if open_:
        return f"{open_} real alarm(s) {_period(d)} not yet handled: action needed."
    noise = c["password guessing"] + c["login try"] + c["scanner"]
    quiet = (f"All quiet: {noise} knock(s), all background noise; no new bait use." if noise else
             "All quiet: nothing touched the baits, and nothing knocked.") if not done else \
            (f"All quiet: {noise} knock(s), all background noise." if noise else "All quiet: nothing new knocked.")
    return quiet + (f" {done} alarm(s) {_period(d)}, all marked handled." if done else "")


def render(d):
    c = d["counts"]
    title = "Lure weekly digest" if d["period_days"] == 7 else f"Lure digest, last {d['period_days']} days"
    lines = [f"{title} ({d['since'][:10]} to {d['until'][:10]})", "", headline(d), ""]
    guard = (f"Guarding {d['baits_live']} bait(s)" + (f", {d['decoy_tools']} of them decoy AI tools" if d["decoy_tools"] else "")
             + (f", and {d['guards']} real secret(s) by fingerprint" if d["guards"] else "") + ".")
    if d["guarding_days"] is not None:
        guard += f" On watch for {d['guarding_days']} day(s)."
    lines.append(guard)
    dr = d.get("last_drill")
    if dr and dr.get("ok"):
        lines.append(f"Fire drill passed {dr['time'][:10]}: a test login reached the listener and was recorded in "
                     f"{dr['ms']} ms. Your alarm works.")
    elif dr:
        lines.append(f"Fire drill FAILED {dr['time'][:10]}: {dr.get('error') or 'the test login was not recorded'}. "
                     "Check that `lure listen` is running and its ports are open.")
    if d["exposure"]:
        e = d["exposure"]
        lines.append(f"Exposure check: {e['high']} high and {e['medium']} medium finding(s) still to fix"
                     + (f", {e['new']} new since the last check" if e.get("new") else "")
                     + " (run `lure check --since-last`)." if e["high"] or e["medium"] else "Exposure check: nothing found.")
    lines += ["", f"What touched Lure {_period(d)}:"]
    shown = False
    for cat in ORDER:
        if c[cat] and cat != "test":
            tech, meaning = CATS[cat]
            done = (d.get("handled") or {}).get(cat, 0)
            lines.append(f"  {c[cat]:>4}  {cat}" + (f"  [{tech}]" if tech else "")
                         + (f"  ({done} marked handled)" if done else ""))
            lines.append(f"        {meaning}")
            shown = True
    if not shown:
        lines.append("     0  nothing. A quiet tripwire is a working tripwire; `lure test` proves it fires.")
    if c["test"]:
        lines.append(f"  ({c['test']} test or demo alert(s) not counted.)")
    if d["sources"]:
        lines += ["", "Busiest sources:"]
        lines += [f"  {s['ip']:<18} {s['where']:<13} {s['count']:>4}  mostly {s['mostly']}" for s in d["sources"]]
    if d.get("log_fingerprint"):
        lines += ["", f"Alert log fingerprint: {d['log_fingerprint'][:16]}. Keep this message: `lure log verify` "
                      "shows the same value unless lines were removed."]
    if d["needs_attention"]:
        lines += ["", "Still open (not marked handled):"]
        lines += [f"  #{a['id']}  {a['time'][:16]}  {a['category']}  from {a['source']}"
                  + (f"  ({a['bait']})" if a["bait"] else "") for a in d["needs_attention"]]
        lines.append("  Review each with `lure explain` or the dashboard, then mark it handled.")
    return "\n".join(lines)


def slack_payload(d):
    return {"text": render(d)}


def send(d, notify_cfg=None, webhook=None, out=print):
    """Print the digest, and send it by email and/or to a webhook (Slack, Teams or any JSON endpoint)."""
    text = render(d)
    out(text)
    sent = []
    if webhook:
        import urllib.request
        req = urllib.request.Request(webhook, data=json.dumps(slack_payload(d)).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=15).read()
        sent.append("webhook")
    if notify_cfg and notify_cfg.get("to"):
        from . import notify
        notify.email(notify_cfg, "Lure weekly digest: " + headline(d), text)
        sent.append("email")
    return sent


def _drill_path(log_path):
    return os.path.join(os.path.dirname(os.path.abspath(log_path)), "drill.json")


def save_drill(log_path, result):
    p = _drill_path(log_path)
    with open(p + ".tmp", "w", encoding="utf-8") as f:
        json.dump(result, f)
    os.replace(p + ".tmp", p)


def load_drill(log_path):
    try:
        with open(_drill_path(log_path), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def run_drill(alerter, host, port, wait=5.0, send=None):
    """Fire drill: send a one-time test login to our own HTTP listener and confirm the alerter recorded it.
    Recorded as a drill (never delivered as an alarm). Returns the result, also saved next to the log."""
    import time
    from datetime import datetime, timezone
    user = alerter.start_drill()
    send = send or _send_http
    err = None
    try:
        send(host, port, user)
    except OSError as e:
        err = f"could not reach the listener at {host}:{port} ({e})"
    deadline = time.time() + wait
    while err is None and alerter.drill_result is None and time.time() < deadline:
        time.sleep(0.05)
    result = alerter.drill_result or {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "ok": False,
                                      "error": err or "the test login reached no listener within 5 seconds"}
    alerter.drill_user = None
    if alerter.log:
        save_drill(alerter.log, result)
    return result


def _send_http(host, port, user):
    from .selftest import _http
    _http(host, port, user)


def default_log(manifest_path):
    return os.path.join(os.path.dirname(os.path.abspath(manifest_path)), "alerts.jsonl")
