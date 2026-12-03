import asyncio
import json
import os
import socket
import tempfile
import threading
import time
import unittest

from lure import alertlog, digest
from lure.generate import generate
from lure.listen import Alerter, run


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class DrillTest(unittest.TestCase):
    def test_drill_end_to_end_is_recorded_but_never_delivered(self):
        rdp, http, vpn = free(), free(), free()
        with tempfile.TemporaryDirectory() as d:
            generate("127.0.0.1", d, http_port=http, rdp_port=rdp, vpn_port=vpn)
            log = os.path.join(d, "alerts.jsonl")
            printed = []
            with open(os.path.join(d, "manifest.json")) as f:
                alerter = Alerter(json.load(f), out=printed.append, log=log)
            loop = asyncio.new_event_loop()

            def serve():
                try:
                    loop.run_until_complete(run(alerter, rdp, http, openvpn_ports=[vpn]))
                except RuntimeError:
                    pass
            threading.Thread(target=serve, daemon=True).start()
            time.sleep(1)
            try:
                r = digest.run_drill(alerter, "127.0.0.1", http)
            finally:
                loop.call_soon_threadsafe(loop.stop)
            self.assertTrue(r["ok"], r)
            self.assertLess(r["ms"], 5000)
            recs = alertlog.read(log)
            self.assertEqual([(e["severity"], e.get("drill")) for e in recs], [("info", True)])
            self.assertEqual(printed, [], "a drill is never printed or delivered as an alarm")
            self.assertEqual(digest.load_drill(log)["ok"], True)
            d7 = digest.build(log, {})
            self.assertEqual(d7["counts"]["test"], 1)
            self.assertIn("Fire drill passed", digest.render(d7))
            self.assertIn("All quiet", digest.headline(d7))

    def test_failed_drill_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "alerts.jsonl")
            a = Alerter({"baits": []}, out=lambda *_: None, log=log)
            r = digest.run_drill(a, "127.0.0.1", free(), wait=0.5)
            self.assertFalse(r["ok"])
            self.assertIn("Fire drill FAILED", digest.render(digest.build(log, {})))
            self.assertIsNone(a.drill_user, "the drill username is disarmed after a failed drill")

    def test_drill_username_is_one_time(self):
        a = Alerter({"baits": []}, out=lambda *_: None)
        user = a.start_drill()
        a.event("http", "127.0.0.1", 1, user)
        ev = a.event("http", "10.0.0.9", 1, user)
        self.assertEqual(ev["severity"], "medium", "after the drill, the same name is just an unknown login")


class WeeklyDigestTest(unittest.TestCase):
    def test_weekly_message_carries_the_digest(self):
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.0.5", d)
            log = os.path.join(d, "alerts.jsonl")
            sent = []
            a = Alerter(m, out=lambda *_: None, log=log)
            a.event("http", "198.51.100.4", 1, "administrator")
            from lure import notify
            real = notify.email
            notify.email = lambda cfg, subject, body: sent.append((subject, body))
            a.email = {"to": "me@example.com"}
            try:
                title, text = a.heartbeat()
            finally:
                notify.email = real
            self.assertIn("still listening", title)
            self.assertIn("Lure weekly digest", text)
            self.assertIn("login try", text)
            weekly = [body for subject, body in sent if "still listening" in subject]
            self.assertIn("Lure weekly digest", weekly[0])

    def test_no_log_keeps_the_short_message(self):
        with tempfile.TemporaryDirectory() as d:
            a = Alerter(generate("10.0.0.5", d), out=lambda *_: None)
            self.assertNotIn("digest", a.heartbeat()[1])


if __name__ == "__main__":
    unittest.main()
