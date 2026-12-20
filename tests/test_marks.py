import contextlib
import io
import os
import tempfile
import unittest
from types import SimpleNamespace

from lure import ai, alertlog, digest
from lure.__main__ import _mark_tests


def _ev(i, source, service="ssh", severity="high", **kw):
    ev = {"id": i, "time": "2026-12-20T07:00:00+00:00", "severity": severity, "service": service,
          "source": f"{source}:5000", "bait_file": f"bait{i}.txt", "username": f"u{i}"}
    ev.update(kw)
    return ev


class MarkTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.log = os.path.join(self.dir, "alerts.jsonl")
        for ev in (_ev(1, "127.0.0.1"), _ev(2, "127.0.0.1"), _ev(3, "10.0.4.23"),
                   _ev(4, "127.0.0.1", bait_kind="guard")):
            alertlog.append_alert(self.log, ev)

    def run_cli(self, action, ids=(), source=None, yes=True, hours=None, note=""):
        a = SimpleNamespace(action=action, ids=list(ids), source=source, hours=hours, note=note, yes=yes,
                            log=self.log)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = _mark_tests(a)
        return code, out.getvalue()

    def by_id(self):
        return {e["id"]: e for e in alertlog.read(self.log)}

    def test_mark_by_id_makes_it_a_test_everywhere(self):
        self.run_cli("mark-test", ids=[1], note="agent test suite")
        e = self.by_id()[1]
        self.assertTrue(e["test"])
        self.assertEqual(e["mark_note"], "agent test suite")
        self.assertTrue(ai.is_test(e))
        self.assertFalse(ai.bait_used(e))
        self.assertIn("test", ai.redact(e))
        self.assertNotIn("test", self.by_id()[2])

    def test_source_skips_real_secret_alerts_and_other_hosts(self):
        _, out = self.run_cli("mark-test", source="127.0.0.1")
        alerts = self.by_id()
        self.assertTrue(alerts[1].get("test") and alerts[2].get("test"))
        self.assertNotIn("test", alerts[3])
        self.assertNotIn("test", alerts[4])
        self.assertIn("real secret left", out)

    def test_dry_run_writes_nothing(self):
        with open(self.log, encoding="utf-8") as f:
            before = f.read()
        _, out = self.run_cli("mark-test", source="127.0.0.1", yes=False)
        with open(self.log, encoding="utf-8") as f:
            self.assertEqual(before, f.read())
        self.assertIn("--yes", out)

    def test_unmark_restores_and_chain_stays_intact(self):
        self.run_cli("mark-test", ids=[1, 2])
        self.run_cli("unmark-test", ids=[1])
        alerts = self.by_id()
        self.assertNotIn("test", alerts[1])
        self.assertTrue(alerts[2]["test"])
        n, chained, broken, _ = alertlog.verify(self.log)
        self.assertIsNone(broken)
        self.assertEqual(n, chained)

    def test_marked_alerts_no_longer_escalate(self):
        self.run_cli("mark-test", source="127.0.0.1")
        events = alertlog.read(self.log)
        self.assertNotIn("ESCALATE: 127.0.0.1", ai.facts(events, ai.refs(events)))

    def test_digest_classifies_marked_alerts_as_tests(self):
        self.run_cli("mark-test", ids=[3])
        cats = dict((e.get("id"), c) for e, c in digest.classify(alertlog.read(self.log)))
        self.assertEqual(cats[3], "test")

    def test_no_missing_name_warning_for_a_marked_decoy_tool_call(self):
        alertlog.append_alert(self.log, _ev(6, "127.0.0.1", service="tool", username="tool:get_admin_token"))
        self.run_cli("mark-test", ids=[6])
        events = alertlog.read(self.log)
        self.assertFalse([w for w in ai.checks(events, "nothing here") if "get_admin_token" in w])

    def test_source_leaves_drills_alone(self):
        alertlog.append_alert(self.log, _ev(5, "127.0.0.1", severity="info", drill=True))
        self.run_cli("mark-test", source="127.0.0.1")
        self.assertNotIn("test", self.by_id()[5])

    def test_unknown_id_and_nothing_named(self):
        code, out = self.run_cli("mark-test", ids=[99])
        self.assertIn("no alert with id 99", out)
        code, out = self.run_cli("mark-test")
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
