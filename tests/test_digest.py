import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from lure import alertlog, digest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)


def ev(sev, service, src, user=None, ago_h=1, **kw):
    return dict({"time": (NOW - timedelta(hours=ago_h)).isoformat(timespec="seconds"), "severity": sev,
                 "service": service, "source": f"{src}:5000", "username": user, "bait_file": kw.pop("bait", None)},
                **kw)


def log_with(events):
    d = tempfile.mkdtemp()
    path = os.path.join(d, "alerts.jsonl")
    for e in events:
        alertlog.append_alert(path, dict(e, id=alertlog.new_id(), acknowledged=False))
    return path


class ClassifyTest(unittest.TestCase):
    def test_categories(self):
        events = [ev("medium", "http", "203.0.113.9"),                                    # connect only
                  ev("medium", "rdp", "198.51.100.4", "administrator"),                    # one login
                  *[ev("medium", "rdp", "192.0.2.7", u) for u in ("admin", "root", "test")],   # guessing
                  ev("high", "rdp", "10.0.0.8", "j.rao_testonly", bait="test-server.rdp"),
                  ev("high", "tool", "127.0.0.1", "tool:get_admin_token"),
                  ev("high", "egress:claude:mcp__gmail__send", "127.0.0.1", "guard:g-1", bait_kind="guard"),
                  ev("high", "flood", "203.0.113.9"),
                  ev("high", "http", "127.0.0.1", "svc_x", demo=True)]
        cats = [c for _, c in digest.classify(events)]
        self.assertEqual(cats, ["scanner", "login try", "password guessing", "password guessing",
                                "password guessing", "bait used", "agent turned", "real secret left",
                                "alert flood", "test"])

    def test_repeats_count_towards_guessing(self):
        cats = [c for _, c in digest.classify([ev("medium", "http", "192.0.2.1", "admin", repeat=4)])]
        self.assertEqual(cats, ["password guessing"])


class DigestTest(unittest.TestCase):
    def test_quiet_week_reads_as_protection(self):
        path = log_with([ev("high", "rdp", "10.0.0.8", "x_adm", ago_h=24 * 30, bait="old.rdp")])
        d = digest.build(path, {"baits": [{"service": "rdp"}, {"service": "tool"}], "guards": [{}, {}]}, now=NOW)
        text = digest.render(d)
        self.assertIn("All quiet: nothing touched the baits", text)
        self.assertIn("Guarding 2 bait(s), 1 of them decoy AI tools, and 2 real secret(s)", text)
        self.assertIn("On watch for 30 day(s)", text)
        self.assertNotIn("Still open", text)

    def test_noise_is_called_noise_and_real_alarms_are_called_out(self):
        path = log_with([ev("medium", "http", "203.0.113.9"), ev("medium", "rdp", "203.0.113.9", "admin")])
        self.assertIn("all background noise", digest.render(digest.build(path, {}, now=NOW)))
        path = log_with([ev("medium", "http", "203.0.113.9"),
                         ev("high", "rdp", "10.0.0.8", "j.rao_testonly", bait="test-server.rdp")])
        d = digest.build(path, {}, now=NOW)
        text = digest.render(d)
        self.assertIn("1 real alarm(s) this week not yet handled: action needed.", text)
        self.assertIn("T1078 Valid Accounts", text)
        self.assertIn("Still open", text)
        self.assertEqual(d["sources"][0]["mostly"], "bait used")

    def test_handled_alarms_do_not_need_action(self):
        path = log_with([ev("high", "rdp", "10.0.0.8", "j.rao_testonly", bait="test-server.rdp")])
        alertlog.append_ack(path, [e["id"] for e in alertlog.read(path)])
        text = digest.render(digest.build(path, {}, now=NOW, days=30))
        self.assertIn("1 alarm(s) in the last 30 days, all marked handled", text)
        self.assertIn("(1 marked handled)", text)
        self.assertIn("Lure digest, last 30 days", text)
        self.assertNotIn("Still open", text)

    def test_own_addresses_are_this_computer(self):
        digest.OWN_IPS = {"192.0.2.50"}
        try:
            self.assertEqual(digest._where("192.0.2.50"), "this computer")
            self.assertEqual(digest._where("192.168.1.9"), "your network")
            self.assertEqual(digest._where("8.8.8.8"), "internet")
        finally:
            digest.OWN_IPS = None

    def test_hold_and_exposure(self):
        path = log_with([])
        d = digest.build(path, {}, now=NOW, hold_info={"since": "x"},
                         check_report={"counts": {"high": 2, "medium": 1}, "new_since_last": 1})
        text = digest.render(d)
        self.assertTrue(text.splitlines()[2].startswith("AI agents are paused"))
        self.assertIn("2 high and 1 medium finding(s) still to fix, 1 new since the last check", text)

    def test_only_the_period_is_counted(self):
        path = log_with([ev("medium", "http", "203.0.113.9", ago_h=24 * 8), ev("medium", "http", "203.0.113.8")])
        self.assertEqual(digest.build(path, {}, now=NOW)["counts"]["scanner"], 1)

    def test_webhook_and_email(self):
        posted, mailed = [], []
        import urllib.request
        real = urllib.request.urlopen

        class R:
            def read(self):
                return b"ok"
        urllib.request.urlopen = lambda req, timeout=0: posted.append(json.loads(req.data)) or R()
        from lure import notify
        real_mail = notify.email
        notify.email = lambda cfg, subject, body: mailed.append(subject)
        try:
            d = digest.build(log_with([]), {}, now=NOW)
            sent = digest.send(d, {"to": "me@example.com"}, "https://hooks.example.com/x", out=lambda *_: None)
        finally:
            urllib.request.urlopen, notify.email = real, real_mail
        self.assertEqual(sent, ["webhook", "email"])
        self.assertIn("Lure weekly digest", posted[0]["text"])
        self.assertTrue(mailed[0].startswith("Lure weekly digest: All quiet"))

    def test_cli(self):
        d = tempfile.mkdtemp()
        mp = os.path.join(d, "manifest.json")
        with open(mp, "w") as f:
            json.dump({"baits": [{"service": "rdp", "username": "a", "file": "x"}]}, f)
        r = subprocess.run([sys.executable, "-m", "lure", "digest", "--manifest", mp], cwd=ROOT,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("All quiet", r.stdout)
        r = subprocess.run([sys.executable, "-m", "lure", "digest", "--manifest", mp, "--json"], cwd=ROOT,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(json.loads(r.stdout)["baits_live"], 1)


if __name__ == "__main__":
    unittest.main()
