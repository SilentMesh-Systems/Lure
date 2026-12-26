import argparse
import asyncio
import json
import sys

from . import __version__
from .generate import PROFILES, generate, record, rotate
from .listen import Alerter, run


def _ports(manifest_path):
    try:
        with open(manifest_path) as f:
            ports = json.load(f).get("ports") or {}
    except (OSError, ValueError):
        ports = {}
    return {"rdp": ports.get("rdp", 3389), "http": ports.get("http", 8080)}


def main():
    p = argparse.ArgumentParser(prog="lure", description="Credential lures for everyone: planted credentials that give the attacker away.")
    p.add_argument("--version", action="version", version=f"lure v{__version__} by SilentMesh")
    sub = p.add_subparsers(dest="cmd", required=True)

    ini = sub.add_parser("init", help="first install on this machine: write baits pointing here and say what to do next")
    ini.add_argument("--no-check", action="store_true", help="skip the exposure check of this machine after writing baits")
    ini.add_argument("--out", default="baits")
    ini.add_argument("--listener", help="use this address instead of this machine's own")
    ini.add_argument("--profile", help="home, it, office, plant, bank, hospital, or a JSON profile file (asked if not given)")
    ini.add_argument("--yes", action="store_true", help="ask nothing; use the defaults")

    g = sub.add_parser("generate", help="write a set of bait files")
    g.add_argument("--listener", required=True, help="host or IP that runs `lure listen`")
    g.add_argument("--out", default="baits")
    g.add_argument("--site", default="site")
    g.add_argument("--profile", default="it",
                   help="it (default), office, home, plant, bank, hospital, or a JSON profile file such as profiles/legal.json")
    g.add_argument("--dns-zone", help="a subdomain delegated to the listener (NS record); adds a DNS bait hostname")
    g.add_argument("--email-domain", help="your organisation's email domain, used in the bait email (default corp.local)")
    g.add_argument("--vpn-port", type=int, default=1194, help="first VPN bait port (the next baits use the following ports)")
    g.add_argument("--vpn-count", type=int, default=1, help="one VPN bait per placement; each gets its own listener port")

    ro = sub.add_parser("rotate", help="replace the baits with fresh ones; old ones keep alerting")
    ro.add_argument("--manifest", default="baits/manifest.json")
    ro.add_argument("--profile", help="built-in profile name or a JSON profile file")

    r = sub.add_parser("record", help="record where a bait was actually planted")
    r.add_argument("bait", help="bait username or file name")
    r.add_argument("location", help='for example "ENG-WS-07:C:\\Users\\eng\\Desktop"')
    r.add_argument("--manifest", default="baits/manifest.json")

    w = sub.add_parser("watch", help="watch real authentication logs for bait usernames")
    w.add_argument("logs", nargs="+", metavar="LOGFILE")
    w.add_argument("--manifest", default="baits/manifest.json")
    w.add_argument("--webhook")
    w.add_argument("--syslog")
    w.add_argument("--from-start", action="store_true", help="scan existing lines too, not only new ones")

    aw = sub.add_parser("aws", help="AWS bait keys: create one, or watch CloudTrail for their use")
    aw.add_argument("action", choices=["create", "watch"])
    aw.add_argument("--manifest", default="baits/manifest.json")
    aw.add_argument("--aws-profile", help="AWS credentials profile used to create and watch (not the bait)")
    aw.add_argument("--region", default="us-east-1", help="CloudTrail region to watch (IAM and most console calls land in us-east-1)")
    aw.add_argument("--interval", type=int, default=300)
    aw.add_argument("--user-name", help="IAM user name for the bait (default svc-backup-sync)")
    aw.add_argument("--webhook")
    aw.add_argument("--once", action="store_true", help="check once and exit")

    de = sub.add_parser("demo", help="see Lure catch a simulated attacker on this machine in under a minute "
                                     "(no setup; nothing leaves this machine; everything is cleaned up)")
    de.add_argument("--ui", action="store_true", help="also open the dashboard and keep it up until Ctrl+C")
    de.add_argument("--keep", action="store_true", help=argparse.SUPPRESS)        # older releases: same as --ui
    de.add_argument("--no-browser", action="store_true", help=argparse.SUPPRESS)  # with --ui: do not open a browser

    mc = sub.add_parser("mcp", help="run an MCP server over stdio so AI agents can use Lure")
    mc.add_argument("--manifest", default="baits/manifest.json")
    mc.add_argument("--log", help="alert log written by `lure listen` (default: alerts.jsonl next to the manifest)")
    mc.add_argument("--decoys", action="store_true",
                    help="serve only the manifest's decoy tools (see `lure trap tool`); every call is an alert")
    mc.add_argument("--name", default="admin-tools", help="with --decoys: the server name the agent sees")

    t = sub.add_parser("test", help="fire a real bait login at the listener and confirm the alert arrives")
    t.add_argument("--manifest", default="baits/manifest.json")
    t.add_argument("--listener", help="override the listener host from the manifest")
    t.add_argument("--rdp", type=int, help="default: the port written in the manifest, else 3389")
    t.add_argument("--http", type=int, help="default: the port written in the manifest, else 8080")

    up = sub.add_parser("update", help="see what changed in a newer Lure and install it only if you say yes")
    up.add_argument("--yes", action="store_true", help="install without asking (for scripts)")

    tr = sub.add_parser("trap", help="add a bait API key, canary document marker, decoy agent tool or agent memory "
                                     "canary to a manifest")
    tr.add_argument("kind", choices=["apikey", "canary", "tool", "memory"])
    tr.add_argument("--manifest", default="baits/manifest.json")
    tr.add_argument("--file", help="where the key or marker will be written (recorded in the alert)")
    tr.add_argument("--plant-on", default="", help="where it is planted, in words")
    tr.add_argument("--aws", action="store_true", help="apikey: make an AKIA... AWS-shaped key")
    tr.add_argument("--endpoint", help="apikey: the URL the planted config points at (normally the listener)")
    tr.add_argument("--name", help="tool: the decoy tool's name, e.g. export_all_customers")
    tr.add_argument("--description", default="", help="tool: what the decoy tool claims to do")
    tr.add_argument("--record", nargs="+", metavar="VALUE",
                    help="canary: make a canary *record* instead of a document marker; give its distinctive values "
                         "(company name, contact address, record id). Alerts only when they leave the organisation")
    tr.add_argument("--note", help="memory: your own canary line; put {m} where the marker goes")
    sc = sub.add_parser("scan", help="alert if outgoing text (stdin or files) carries a canary marker or bait key")
    sc.add_argument("files", nargs="*")
    sc.add_argument("--manifest", default="baits/manifest.json")
    sc.add_argument("--channel", default="scan", help="what the text is: email, ticket, http, chat ...")
    sc.add_argument("--internal", action="store_true",
                    help="the text stays inside the organisation (canary records do not alert)")
    sc.add_argument("--log", help="append alerts to this JSON-lines file (default: alerts.jsonl next to the manifest)")
    ck = sub.add_parser("check", help="find real passwords and keys an intruder would find here, and open ports "
                                      "(runs locally; nothing is sent; secrets are masked)")
    ck.add_argument("paths", nargs="*", help="folders to check (default: Desktop, Documents, Downloads and well-known "
                                             "credential files in your home folder)")
    ck.add_argument("--manifest", default="baits/manifest.json", help="your bait set, so baits are not reported")
    ck.add_argument("--no-ports", action="store_true", help="skip the open-port check")
    ck.add_argument("--no-agents", action="store_true",
                    help="skip the AI agent memory check (Claude memory, CLAUDE.md, AGENTS.md, Cursor/Copilot rules, MCP servers)")
    ck.add_argument("--json", action="store_true", help="print the report as JSON")
    ck.add_argument("--since-last", action="store_true",
                    help="report only what is new or fixed since the previous check (fingerprints of findings are "
                         "saved next to the manifest; never secret values)")

    gu = sub.add_parser("guard", help="alert when one of your REAL secrets leaves (keeps only a salted fingerprint)")
    gu.add_argument("action", choices=["add", "secret", "list", "remove"],
                    help="add: guard every secret `lure check` finds; secret: type one in; list; remove ID")
    gu.add_argument("args", nargs="*", help="add: folders to check; remove: the guard id")
    gu.add_argument("--manifest", default="baits/manifest.json")
    gu.add_argument("--kind", default="password", help="secret: what it is, e.g. 'database password'")
    gu.add_argument("--where", default="typed in", help="secret: where it is stored, for the alert")

    ho = sub.add_parser("hold", help="AI agents are paused after an agent alert: see why, or release them")
    ho.add_argument("action", choices=["status", "release"])
    ho.add_argument("--log", default="alerts.jsonl", help="the alert log; the hold file sits next to it")

    dg = sub.add_parser("digest", help="the weekly digest: what touched Lure, classified, with what it means")
    dg.add_argument("--manifest", default="baits/manifest.json")
    dg.add_argument("--log", help="alert log (default: alerts.jsonl next to the manifest)")
    dg.add_argument("--days", type=int, default=7)
    dg.add_argument("--check", action="store_true", help="also run `lure check` and include its counts")
    dg.add_argument("--email", action="store_true", help="also email it (uses the `lure notify` email settings)")
    dg.add_argument("--webhook", help="also post it to this Slack/Teams/JSON webhook URL")
    dg.add_argument("--json", action="store_true", help="print the digest as JSON")

    ai = sub.add_parser("triage", help="an AI read of recent alerts: what they add up to and what to check first "
                                         "(optional; set LURE_AI=ollama or LURE_AI=anthropic)")
    ai.add_argument("--manifest", default="baits/manifest.json")
    ai.add_argument("--log", help="alert log (default: alerts.jsonl next to the manifest)")
    ai.add_argument("--hours", type=float, default=24, help="look back this many hours (default 24)")
    ai.add_argument("--all", action="store_true", help="include alerts already marked handled")
    ai.add_argument("--json", action="store_true", help="print exactly what would be sent to the model, then stop")

    lg = sub.add_parser("log", help="check the alert log has not been edited (hash chain), or mark your own tests")
    lg.add_argument("action", choices=["verify", "head", "mark-test", "unmark-test"],
                    help="mark-test: label alerts you caused yourself (a test run, a demo you gave) so triage, "
                         "the digest and the AI read treat them as tests; unmark-test undoes it. The alerts stay "
                         "in the log; the mark is an appended, hash-chained line")
    lg.add_argument("ids", nargs="*", type=int, help="alert ids, as shown in brackets by lure triage")
    lg.add_argument("--source", help="mark-test: every alert from this address (a real-secret alert is never "
                                     "included this way; name it by id)")
    lg.add_argument("--hours", type=float, help="with --source: only alerts in the last N hours")
    lg.add_argument("--note", default="", help="why, kept with the mark (for example 'agent test suite')")
    lg.add_argument("--yes", action="store_true", help="write the mark (without it, only show what would change)")
    lg.add_argument("--log", default="alerts.jsonl")

    cb = sub.add_parser("clipboard", help="alert when a bait or canary is copied to this computer's clipboard")
    cb.add_argument("--manifest", default="baits/manifest.json")
    cb.add_argument("--log", help="alert log (default: alerts.jsonl next to the manifest)")
    cb.add_argument("--guards", action="store_true", help="also alert when one of your guarded real secrets is copied")
    cb.add_argument("--every", type=float, default=1.0, help="seconds between checks (default 1)")

    rl = sub.add_parser("relay", help="local mail relay that refuses mail carrying your secrets or Lure's traps")
    rl.add_argument("--manifest", default="baits/manifest.json")
    rl.add_argument("--log", help="alert log (default: alerts.jsonl next to the manifest)")
    rl.add_argument("--port", type=int, default=2525, help="port on 127.0.0.1 (default 2525)")
    rl.add_argument("--upstream", default="smtp.gmail.com:587", help="your real mail server, host:port (TLS)")
    rl.add_argument("--user", help="your mail login; the password comes from LURE_SMTP_PASSWORD (an app password)")
    rl.add_argument("--check-only", action="store_true", help="check mail but send nothing on (for trying it out)")

    hk = sub.add_parser("hook", help="check an AI agent's tool call before it runs (agent hold and secret guard)")
    hk.add_argument("mode", choices=["claude-code", "generic", "install"],
                    help="claude-code: Claude Code PreToolUse hook; generic: JSON {tool, input} on stdin; "
                         "install: add the claude-code hook to ~/.claude/settings.json (backup written first)")
    hk.add_argument("--manifest", default="baits/manifest.json")
    hk.add_argument("--log", help="alert log (default: alerts.jsonl next to the manifest)")

    l = sub.add_parser("listen", help="alert when a bait credential is used")
    l.add_argument("--manifest", default="baits/manifest.json")
    l.add_argument("--webhook", help="POST each alert as JSON to this URL")
    l.add_argument("--syslog", help="host[:port] for UDP syslog")
    l.add_argument("--ui", action="store_true", help="serve a local dashboard (default http://127.0.0.1:8765)")
    l.add_argument("--desktop", action="store_true", help="also show each alert as a popup on this computer")
    l.add_argument("--email-to", help="also email each alert here, sent from this address (needs LURE_SMTP_PASSWORD, an app password)")
    l.add_argument("--no-update-check", action="store_true", help="do not ask PyPI once a day whether a newer Lure exists")
    l.add_argument("--heartbeat-days", type=float, default=7,
                   help="send a 'still listening' message to your alert channels this often (default 7 days; 0 turns it off)")
    l.add_argument("--alive-url", help="tamper alarm: ping this dead-man URL (healthchecks.io, Cronitor, ...) every "
                                       "few minutes; that service alerts you if the pings stop")
    l.add_argument("--alive-file", help="tamper alarm: rewrite this small JSON file every few minutes, for local monitoring")
    l.add_argument("--alive-minutes", type=float, default=5, help="how often to check in (default 5 minutes)")
    l.add_argument("--agent-watch-minutes", type=float, default=10,
                   help="re-check AI agent memory and MCP configs this often and alert on anything new since start "
                        "(default 10 minutes; 0 turns it off)")
    l.add_argument("--drill-days", type=float, default=30,
                   help="fire drill: one minute after start and then this often, Lure sends itself a test login and "
                        "confirms it is recorded; never delivered as an alarm (default 30 days; 0 turns it off)")
    l.add_argument("--ui-host", default="127.0.0.1", help="dashboard address; keep 127.0.0.1 unless you know why")
    l.add_argument("--ui-port", type=int, default=8765)
    l.add_argument("--log", help="append alerts to this JSON-lines file (default: alerts.jsonl next to the manifest)")
    l.add_argument("--dns-port", type=int, default=53, help="UDP port for DNS baits (needs --dns-zone in the manifest)")
    l.add_argument("--watch", nargs="+", metavar="LOGFILE", help="also watch these real auth logs for bait usernames")
    l.add_argument("--rdp", type=int, help="default: the port written in the manifest, else 3389")
    l.add_argument("--http", type=int, help="default: the port written in the manifest, else 8080")
    l.add_argument("--openvpn", type=int, default=1194, help="only used for a manifest without VPN ports; otherwise the ports written into the VPN baits are used")

    if len(sys.argv) == 1:
        from .init import guide
        print(f"lure v{__version__} by SilentMesh: planted credentials that give the attacker away." + guide())
        return
    a = p.parse_args()
    from . import telemetry
    if a.cmd != "demo":  # the demo makes no network calls and writes nothing outside its temp folder
        telemetry.notice()
        telemetry.send("command", {"command": a.cmd, "profile": getattr(a, "profile", None)},
                       wait=a.cmd in ("init", "generate", "rotate", "test", "update", "record"))
    if a.cmd == "init":
        from .init import init
        ask = input if sys.stdin.isatty() and not a.yes else None
        if init(a.out, a.listener, a.profile, ask=ask, look=not a.no_check) is None:
            raise SystemExit(1)
        return
    if a.cmd == "generate":
        m = generate(a.listener, a.out, a.site, a.vpn_count, a.vpn_port, profile=a.profile, dns_zone=a.dns_zone,
                     email_domain=a.email_domain)
        files = sorted({b["file"] for b in m["baits"]})
        print(f"wrote {len(m['baits'])} bait credentials in {len(files)} files to {a.out}/ (see manifest.json for where to plant each)")
        for name in files:
            print(f"  {name}")
        print(f"prove it works: lure test --manifest {a.out}/manifest.json")
    elif a.cmd == "rotate":
        kw = {"profile": a.profile} if a.profile else {}
        m = rotate(a.manifest, **kw)
        live = [b for b in m["baits"] if not b.get("retired")]
        print(f"rotated: {len(live)} fresh baits written; {len(m['baits']) - len(live)} retired baits still alert")
    elif a.cmd == "watch":
        import os
        from .watch import Watcher
        with open(a.manifest) as f:
            manifest = json.load(f)
        log = os.path.join(os.path.dirname(os.path.abspath(a.manifest)), "alerts.jsonl")
        alerter = Alerter(manifest, webhook=a.webhook, syslog=a.syslog, log=log)
        from .listen import watch_manifest
        watch_manifest(alerter, a.manifest)
        print(f"watching {len(a.logs)} log file(s) for {len(alerter.by_user)} bait usernames", flush=True)
        Watcher(alerter, a.logs, from_start=a.from_start).run()
    elif a.cmd == "aws":
        import os
        from . import aws
        if a.action == "create":
            r = aws.create_bait_key(os.path.dirname(os.path.abspath(a.manifest)), a.manifest, a.aws_profile, a.user_name)
            print(f"created IAM user {r['iam_user']} (no permissions) and bait key {r['access_key_id']}")
            print(f"  wrote {r['file']}; plant it, then run: lure aws watch --manifest {a.manifest}")
        else:
            with open(a.manifest) as f:
                manifest = json.load(f)
            log = os.path.join(os.path.dirname(os.path.abspath(a.manifest)), "alerts.jsonl")
            alerter = Alerter(manifest, webhook=a.webhook, log=log)
            print(f"watching CloudTrail ({a.region}) every {a.interval}s for AWS bait keys", flush=True)
            aws.watch(alerter, a.aws_profile, a.region, a.interval, once=a.once)
    elif a.cmd == "demo":
        from .demo import demo
        ui = a.ui or a.keep
        demo(open_browser=ui and not a.no_browser, keep=ui)
    elif a.cmd == "mcp":
        from .mcp import serve_stdio
        serve_stdio(a.manifest, a.log, decoys=a.decoys, name=a.name)
    elif a.cmd == "update":
        from .update import run as update
        raise SystemExit(update(yes=a.yes))
    elif a.cmd == "test":
        from .selftest import run as selftest
        ports = _ports(a.manifest)
        if not selftest(a.manifest, a.listener, a.rdp or ports["rdp"], a.http or ports["http"]):
            raise SystemExit(1)
    elif a.cmd in ("trap", "scan"):
        from . import traps
        if a.cmd == "trap":
            if a.kind == "apikey":
                entry, key = traps.api_key_bait(a.file or "api key", a.plant_on, "aws" if a.aws else "generic", a.endpoint)
                print(json.dumps(key))
            elif a.kind == "canary" and a.record:
                entry = traps.canary_record_bait(a.file or "canary record", a.plant_on, a.record)
                print(entry["username"][1:])
            elif a.kind == "canary":
                entry = traps.canary_bait(a.file or "canary document", a.plant_on)
                print(entry["marker"])
            elif a.kind == "memory":
                if not a.file:
                    raise SystemExit("lure: trap memory needs --file, the agent memory file to plant it in "
                                     "(for example CLAUDE.md, AGENTS.md or a memory note)")
                try:
                    entry = traps.memory_canary_bait(a.file, a.plant_on, note=a.note)
                except (ValueError, KeyError, IndexError) as e:
                    raise SystemExit(f"lure: {e}")
                traps.add_to_manifest(a.manifest, entry)
                traps.plant_memory_canary(entry)
                print(f"planted in {entry['file']}: {entry['line']}")
                print("It alerts if this line leaves the machine, if an agent edits or deletes it (with `lure hook`), "
                      "or if it changes while `lure listen` runs.")
                return
            else:
                if not a.name:
                    raise SystemExit("lure: trap tool needs --name")
                entry = traps.decoy_tool_bait(a.name, a.description, a.plant_on or "the agent's tool list")
                print(entry["tool"])
            traps.add_to_manifest(a.manifest, entry)
            return
        import os
        with open(a.manifest, encoding="utf-8") as f:
            manifest = json.load(f)
        log = a.log or os.path.join(os.path.dirname(os.path.abspath(a.manifest)), "alerts.jsonl")
        texts = [sys.stdin.read()] if not a.files else [open(p, encoding="utf-8", errors="replace").read() for p in a.files]
        alerter = Alerter(manifest, log=log)
        hits = [ev for t in texts for ev in alerter.observe(a.channel, t, external=not a.internal)]
        alerter.flush(5)
        raise SystemExit(1 if hits else 0)
    elif a.cmd == "guard":
        from . import guard, check
        if a.action == "add":
            items = guard.from_check(a.args or None, manifest=a.manifest)
            added, already = guard.add(a.manifest, items)
            for g in added:
                print(f"guarding {g['kind']} {g['hint']}  in {g['file']}  ({g['id']})")
            print(f"{len(added)} new guard(s), {already} already guarded. Only salted fingerprints were saved; "
                  "a running listener picks them up on its next reload.")
        elif a.action == "secret":
            import getpass
            value = getpass.getpass("Secret to guard (not shown, not saved): ")
            added, already = guard.add(a.manifest, [(value, a.kind, a.where, check.mask(value))])
            print("already guarded" if already else
                  f"guarding {added[0]['kind']} {added[0]['hint']} ({added[0]['id']})" if added else
                  f"not guarded: a secret must be {guard.MIN_LEN} to {guard.MAX_LEN} characters")
        elif a.action == "list":
            with open(a.manifest, encoding="utf-8") as f:
                gs = json.load(f).get("guards") or []
            for g in gs:
                print(f"{g['id']}  {g['kind']} {g['hint']}  in {g['file']}")
            print(f"{len(gs)} guard(s).")
        else:
            if not a.args:
                raise SystemExit("lure: guard remove needs the guard id (see lure guard list)")
            print(f"removed {guard.remove(a.manifest, a.args[0])} guard(s)")
    elif a.cmd == "digest":
        import os
        from . import digest, hold, notify
        log = a.log or digest.default_log(a.manifest)
        try:
            with open(a.manifest, encoding="utf-8") as f:
                manifest = json.load(f)
        except (OSError, ValueError):
            manifest = {}
        report = None
        if a.check:
            from . import check
            report = check.run(manifest=a.manifest)
            bp = check.baseline_path(a.manifest)
            old = check.load_baseline(bp)
            report["new_since_last"] = len(check.drift(old, report)[0]) if old else None
            check.save_baseline(bp, report)
        d = digest.build(log, manifest, days=a.days, check_report=report, hold_info=hold.active(hold.path_for(log)))
        if a.json:
            print(json.dumps(d, indent=2))
        else:
            sent = digest.send(d, notify.load_config().get("email") if a.email else None, a.webhook)
            if sent:
                print("\nSent by " + " and ".join(sent) + ".")
    elif a.cmd == "triage":
        import time
        from . import ai, alertlog, digest
        log = a.log or digest.default_log(a.manifest)
        cutoff = time.time() - a.hours * 3600
        from .explain import explain as explain_event

        if hasattr(sys.stdout, "reconfigure"):  # model text has dashes and quotes; a cp1252 pipe must not crash
            sys.stdout.reconfigure(errors="replace")
        events, untimed = [], 0
        for e in alertlog.read(log):
            if not (a.all or not e.get("acknowledged")):
                continue
            t = digest._parse_time(e.get("time"))
            if t is None:
                untimed += 1
            elif t.timestamp() >= cutoff:
                events.append(e)
        chosen, left_out, high_left_out = ai.select(events)
        if a.json:
            print(json.dumps([ai.redact(e, r) for e, r in zip(chosen, ai.refs(chosen))], indent=2))
            return
        if untimed:
            print(f"({untimed} alert(s) in {log} have no readable time and are left out.)")
        if not events:
            print(f"No {'' if a.all else 'open '}alerts in the last {a.hours:g} hours in {log}.")
            return
        tests = sum(1 for e in events if ai.is_test(e))
        print(f"{len(events) - tests} {'' if a.all else 'open '}alert(s)"
              + (f", plus {tests} test event(s)" if tests else "") + f" in the last {a.hours:g} hours. Lure's verdicts:")
        if left_out:
            print(f"  ({left_out} older alert(s) not shown, {high_left_out} of them high.)")
        actions = []
        for e, ref in zip(chosen, ai.refs(chosen)):
            r = explain_event(e)
            tag = " DRILL" if e.get("drill") else " DEMO" if e.get("demo") else " TEST" if e.get("test") else ""
            print(ai.safe(f"  [{ref}] {e.get('time', '?')}  {e.get('severity', '?').upper():6}{tag} "
                          f"from {ai.host(e)}: {r['what']}"))
            if e.get("bait_kind") == "guard":
                actions.append("Change this real secret now at its provider, then find what sent it: " + r["what"])
            elif e.get("service") in ("agent-memory", "tool") and r.get("next") and not ai.is_test(e):
                actions.append(f"[{ref}] {r['next'][0]}")
        by_host = {}
        for e in chosen:
            if ai.bait_used(e) and e.get("bait_file"):
                by_host.setdefault(ai.host(e), set()).add(e["bait_file"])
        for h, baits in by_host.items():
            if len(baits) >= 2 and h != "local file change":
                actions.insert(0, f"Device {h} touched {len(baits)} different baits: likely one intruder moving "
                                  "between them. Cut it off the network (leave it powered on), then find it in "
                                  "your router's device list.")
        if actions:
            print("\nLure's actions:")
            for x in dict.fromkeys(actions):
                print(ai.safe("  - " + x))
        if tests == len(events):
            print("\nOnly Lure's own demo or fire drill: nothing to do except mark them handled.")
            return
        try:
            if ai.provider() is None:
                print("\nAI triage is off. Turn it on with LURE_AI=ollama (local model) or LURE_AI=anthropic.")
                return
            backend, text = ai.triage(chosen, left_out=left_out, high_left_out=high_left_out)
        except ai.AIError as err:
            raise SystemExit(f"\nlure triage: {err}")
        print(f"\nAI read ({backend}; advisory, the verdicts and actions above come from Lure's rules):\n")
        print(ai.safe(text))
        for w in ai.checks(chosen, text):
            print(ai.safe(f"\n(Lure: {w}.)"))
    elif a.cmd == "log":
        from . import alertlog
        if a.action == "head":
            print(alertlog.head(a.log) or "empty log")
            return
        if a.action in ("mark-test", "unmark-test"):
            raise SystemExit(_mark_tests(a))
        n, chained, broken, why = alertlog.verify(a.log)
        if broken:
            print(f"BROKEN at line {broken} of {a.log}: {why}. {chained} line(s) verified before it.")
            raise SystemExit(1)
        print(f"Intact: {n} line(s), {chained} chained. Fingerprint {alertlog.head(a.log) or '-'}. "
              "Compare it with the one in your last weekly digest to also catch lines deleted from the end.")
    elif a.cmd == "clipboard":
        import os
        from .clipwatch import main as clip_main
        clip_main(a.manifest, a.log or os.path.join(os.path.dirname(os.path.abspath(a.manifest)), "alerts.jsonl"),
                  a.guards, a.every)
    elif a.cmd == "relay":
        from .relay import Relay, serve
        r = Relay(a.manifest, a.log, a.upstream, a.user, a.check_only, out=lambda l: print(l, flush=True))
        srv = serve(r, port=a.port)
        print(f"lure relay on 127.0.0.1:{a.port}: point your mail app here (SMTP, no login). "
              + ("Check-only: nothing is sent on." if a.check_only else f"Clean mail goes on to {a.upstream}."),
              flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
    elif a.cmd == "hook":
        from . import agenthook
        if a.mode == "claude-code":
            raise SystemExit(agenthook.run_claude_code(a.manifest, a.log))
        if a.mode == "generic":
            raise SystemExit(agenthook.run_generic(a.manifest, a.log))
        path, cmd = agenthook.install_claude_code(a.manifest, a.log)
        print(f"Added to {path} (backup: {path}.before-lure):\n  {cmd}\nIt applies to new Claude Code sessions.")
    elif a.cmd == "hold":
        from . import hold
        p = hold.path_for(a.log)
        h = hold.active(p)
        if a.action == "status":
            print(hold.message(h) if h else "No hold: AI agents are running normally.")
            if h and h.get("more_alerts"):
                print(f"{h['more_alerts']} more agent alert(s) since then. See the dashboard or `lure explain`.")
            raise SystemExit(1 if h else 0)
        print("Released: AI agents can run again." if hold.release(p) else "There was no hold.")
    elif a.cmd == "check":
        from . import check
        report = check.run(a.paths or None, manifest=a.manifest, ports=not a.no_ports, agents=not a.no_agents)
        from datetime import datetime, timezone
        report["time"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        if a.since_last:
            bp = check.baseline_path(a.manifest)
            old = check.load_baseline(bp)
            new, fixed = check.drift(old, report)
            check.save_baseline(bp, report)
            if a.json:
                print(json.dumps({"since": (old or {}).get("time"), "new": new, "fixed": fixed}, indent=2))
            else:
                print(check.render_drift(old, new, fixed) if old else
                      check.render(report) + "\n\nSaved as the baseline: next time `--since-last` shows only changes.")
            raise SystemExit(1 if any(f["severity"] == "high" for f in new) else 0)
        print(json.dumps(report, indent=2) if a.json else check.render(report))
        raise SystemExit(1 if report["counts"]["high"] else 0)
    elif a.cmd == "record":
        n = record(a.manifest, a.bait, a.location)
        if not n:
            raise SystemExit(f"no bait named {a.bait!r} in {a.manifest}")
        print(f"recorded location for {n} bait(s): {a.location}")
    else:
        with open(a.manifest) as f:
            manifest = json.load(f)
        import os
        log = a.log or os.path.join(os.path.dirname(os.path.abspath(a.manifest)), "alerts.jsonl")
        from .notify import load_config
        cfg = load_config()
        email = None
        if a.email_to:
            dom = a.email_to.rsplit("@", 1)[-1].lower()
            email = {"to": a.email_to, "user": a.email_to, "port": 587,
                     "host": "smtp.office365.com" if dom in ("outlook.com", "hotmail.com", "live.com") else "smtp.gmail.com"}
        email = email or cfg.get("email")
        alerter = Alerter(manifest, webhook=a.webhook or cfg.get("webhook"), syslog=a.syslog, log=log, merge_window=8,
                          desktop=a.desktop or bool(cfg.get("desktop")), email=email)
        # Pick up `lure rotate` and `lure record` without a restart.
        from .listen import watch_manifest
        watch_manifest(alerter, a.manifest)
        ports = manifest.get("ports") or {}
        a.rdp, a.http = a.rdp or ports.get("rdp", 3389), a.http or ports.get("http", 8080)
        vpn_list = sorted({b["port"] for b in manifest.get("baits", []) if b.get("service") == "openvpn" and b.get("port")} or {a.openvpn})
        alerter.listen_info["ports"] = {"rdp": a.rdp, "http": a.http, "openvpn": vpn_list}
        told = [n for n, on in (("dashboard", a.ui), ("popup", alerter.desktop), ("email " + (email or {}).get("to", ""), email),
                                ("webhook", alerter.webhook), ("syslog", a.syslog)) if on]
        print("alerts go to: " + (", ".join(told) or "this terminal only (add --desktop, --email-to or --webhook)"), flush=True)
        if email and not __import__("os").environ.get("LURE_SMTP_PASSWORD"):
            print("warning: email alerts need LURE_SMTP_PASSWORD (an app password); none is set, so email will fail", flush=True)
        if not a.no_update_check:
            import threading
            from .update import check

            def _check():
                newer = check()
                if newer:
                    alerter.update_available = newer
                    print(f"Lure {newer} is available. Nothing is installed without you: run `lure update` to review it.", flush=True)
            threading.Thread(target=_check, daemon=True).start()
        if a.heartbeat_days < 0:
            raise SystemExit("lure: --heartbeat-days must be 0 (off) or more")
        if a.heartbeat_days and (alerter.desktop or alerter.email or alerter.webhook):
            import threading
            try:
                alerter.heartbeat(started=True, every_days=a.heartbeat_days)
            except Exception as e:
                print(json.dumps({"error": f"heartbeat failed: {e}"}), flush=True)

            def _beat():
                import time as _t
                while True:
                    _t.sleep(a.heartbeat_days * 86400)
                    try:
                        alerter.heartbeat(every_days=a.heartbeat_days)
                    except Exception as e:
                        print(json.dumps({"error": f"heartbeat failed: {e}"}), flush=True)
            threading.Thread(target=_beat, daemon=True).start()
            print(f"heartbeat: a 'still listening' message every {a.heartbeat_days:g} day(s)", flush=True)
        if a.agent_watch_minutes and a.agent_watch_minutes > 0:
            try:
                from . import agentwatch
                _, _, n = agentwatch.start(alerter, every=a.agent_watch_minutes * 60)
                print(f"agent memory watch: every {a.agent_watch_minutes:g} minute(s); {n} existing finding(s) "
                      "noted, only new ones alert (see `lure check`)", flush=True)
            except Exception as e:
                print(json.dumps({"error": f"agent memory watch could not start: {e}"}), flush=True)
        if a.drill_days and a.drill_days > 0:
            import threading

            def _drills():
                import time as _t
                from .digest import run_drill
                _t.sleep(60)
                while True:
                    try:
                        r = run_drill(alerter, "127.0.0.1", a.http)
                        print(json.dumps({"drill": "passed" if r.get("ok") else "FAILED",
                                          **{k: v for k, v in r.items() if k != "ok"}}), flush=True)
                    except Exception as e:
                        print(json.dumps({"error": f"fire drill failed: {e}"}), flush=True)
                    _t.sleep(a.drill_days * 86400)
            threading.Thread(target=_drills, daemon=True).start()
            print(f"fire drill: one minute after start, then every {a.drill_days:g} day(s)", flush=True)
        if a.alive_url or a.alive_file:
            from . import alive
            if a.alive_minutes <= 0:
                raise SystemExit("lure: --alive-minutes must be more than 0")
            alive.start(a.alive_url, a.alive_file, a.alive_minutes,
                        info=lambda: {"alerts": len(alerter.history), "listening": True},
                        out=lambda line: print(line, flush=True))
            print(f"tamper alarm: checking in every {a.alive_minutes:g} minute(s)"
                  + (" with the dead-man URL" if a.alive_url else "")
                  + (f", alive file {a.alive_file}" if a.alive_file else ""), flush=True)
        if a.ui:
            from .ui import serve
            from .selftest import run as selftest
            serve(alerter, a.ui_host, a.ui_port,
                  tester=lambda: selftest(a.manifest, "127.0.0.1", a.rdp, a.http, out=lambda line: None))
            print(f"dashboard: http://{a.ui_host}:{a.ui_port}/", flush=True)
        vpn_ports = [b["port"] for b in manifest.get("baits", []) if b.get("service") == "openvpn" and b.get("port")]
        ports = ", ".join(str(p) for p in sorted(set(vpn_ports or [a.openvpn])))
        print(f"listening: rdp {a.rdp}, http {a.http}, openvpn {ports}", flush=True)
        if a.watch:
            import threading
            from .watch import Watcher
            threading.Thread(target=Watcher(alerter, a.watch).run, daemon=True).start()
            print(f"watching logs: {', '.join(a.watch)}", flush=True)
        zone = manifest.get("dns_zone")
        if zone:
            print(f"dns: answering *.{zone} on udp {a.dns_port}", flush=True)
        asyncio.run(run(alerter, a.rdp, a.http, a.openvpn, vpn_ports, dns_zone=zone, dns_port=a.dns_port))



def _mark_tests(a):
    """lure log mark-test / unmark-test. Shows what would change unless --yes."""
    import time
    from . import ai, alertlog, digest
    alerts = alertlog.read(a.log)
    if not alerts:
        print(f"No alerts in {a.log}.")
        return 1
    want = a.action == "mark-test"
    by_id = {e.get("id"): e for e in alerts if isinstance(e.get("id"), int)}
    chosen, skipped = [], []
    missing = [i for i in a.ids if i not in by_id]
    chosen += [by_id[i] for i in a.ids if i in by_id]
    if a.source:
        cutoff = time.time() - a.hours * 3600 if a.hours else None
        for e in alerts:
            if ai.host(e) != a.source or e in chosen or not isinstance(e.get("id"), int):
                continue
            if want and (e.get("demo") or e.get("drill")):
                continue  # already a test by Lure's own flag
            t = digest._parse_time(e.get("time"))
            if cutoff and (t is None or t.timestamp() < cutoff):
                continue
            if want and e.get("bait_kind") == "guard":
                skipped.append(e)  # a real secret leaving is never waved off by address
                continue
            chosen.append(e)
    if not a.ids and not a.source:
        print("Name alert ids (as lure triage shows them) or --source ADDRESS.")
        return 2
    for i in missing:
        print(f"  no alert with id {i} in {a.log}")
    chosen = [e for e in chosen if bool(e.get("test")) != want]
    for e in skipped:
        print(f"  [{e['id']}] left out: a real secret left. Mark it by id if you are sure it was you.")
    if not chosen:
        print("Nothing to change.")
        return 0
    verb = "Marking as your own test" if want else "Removing the test mark from"
    print(f"{verb} ({len(chosen)}):")
    for e in chosen:
        print(ai.safe(f"  [{e['id']}] {e.get('time', '?')}  {str(e.get('severity', '?')).upper():6} "
                      f"{e.get('service', '?')} from {ai.host(e)}"))
    if not a.yes:
        print("Nothing written. Run again with --yes to write the mark.")
        return 0
    alertlog.append_mark(a.log, [e["id"] for e in chosen], "test" if want else "none", by="cli", note=a.note)
    print(f"Written to {a.log}. Triage, the digest and the AI read now treat "
          + ("these as your own tests." if want else "these as real alerts again."))
    return 0

if __name__ == "__main__":
    main()
