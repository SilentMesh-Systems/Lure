import json
import os
import subprocess
import sys
import tempfile
import unittest

from lure import hold, traps
from lure.listen import Alerter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def setup():
    d = tempfile.mkdtemp()
    canary = traps.canary_bait("Board deck.docx", "finance share")
    tool = traps.decoy_tool_bait("export_all_customers", "Export every customer")
    m = {"baits": [{"username": "svc_backup_adm", "file": "passwords.xlsx", "plant_on": "share", "service": "http"},
                   canary, tool]}
    mp = os.path.join(d, "manifest.json")
    with open(mp, "w", encoding="utf-8") as f:
        json.dump(m, f)
    return d, m, mp, canary, os.path.join(d, "alerts.jsonl")


class HoldTest(unittest.TestCase):
    def setUp(self):
        self.d, self.m, self.mp, self.canary, self.log = setup()
        self.hp = hold.path_for(self.log)

    def alerter(self):
        return Alerter(self.m, out=[].append, log=self.log)

    def test_decoy_tool_call_pauses_agents(self):
        self.alerter().tool_called("export_all_customers", {"reason": "x"})
        h = hold.active(self.hp)
        self.assertTrue(h and h["service"] == "tool" and h["alert_id"])

    def test_agent_egress_pauses_but_user_scan_and_bait_logins_do_not(self):
        a = self.alerter()
        a.observe("scan", "ref " + self.canary["marker"])
        a.event("http", "10.0.0.9", 5, "svc_backup_adm")
        self.assertIsNone(hold.active(self.hp))
        a.observe("claude:mcp__gmail__send_message", "ref " + self.canary["marker"], external=True)
        self.assertEqual(hold.active(self.hp)["service"], "egress:claude:mcp__gmail__send_message")

    def test_later_alerts_counted_first_reason_kept(self):
        a = self.alerter()
        a.tool_called("export_all_customers", {"reason": "1"}, src_ip="10.0.0.1")
        a.tool_called("export_all_customers", {"reason": "2"}, src_ip="10.0.0.2")
        h = hold.active(self.hp)
        self.assertEqual((h["service"], h["more_alerts"]), ("tool", 1))

    def test_no_log_no_hold_and_opt_out(self):
        Alerter(self.m, out=[].append).tool_called("export_all_customers")
        Alerter(self.m, out=[].append, log=self.log, hold=False).tool_called("export_all_customers")
        self.assertIsNone(hold.active(self.hp))

    def test_unreadable_hold_stays_held(self):
        with open(self.hp, "w") as f:
            f.write("{not json")
        self.assertTrue(hold.active(self.hp))

    def test_decoy_mcp_server_pauses_agents(self):
        from lure.mcp import DecoyServer
        s = DecoyServer(self.mp, self.log)
        s.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": "export_all_customers", "arguments": {"reason": "audit"}}})
        self.assertTrue(hold.active(self.hp))

    def test_cli_status_and_release(self):
        def lure(*args):
            return subprocess.run([sys.executable, "-m", "lure", *args], cwd=ROOT, capture_output=True, text=True,
                                  timeout=60)
        r = lure("hold", "status", "--log", self.log)
        self.assertEqual(r.returncode, 0)
        self.alerter().tool_called("export_all_customers")
        r = lure("hold", "status", "--log", self.log)
        self.assertEqual(r.returncode, 1)
        self.assertIn("lure hold release", r.stdout)
        self.assertIn("Released", lure("hold", "release", "--log", self.log).stdout)
        self.assertIsNone(hold.active(self.hp))


class ClaudeHookTest(unittest.TestCase):
    """The lure-env hook script, when present on this machine."""
    HOOK = os.path.expanduser("~/lure-env/lure-claude-guard.py")

    def run_hook(self, d, payload):
        env = dict(os.environ, LURE_GUARD_MANIFEST=os.path.join(d, "manifest.json"),
                   LURE_GUARD_LOG=os.path.join(d, "alerts.jsonl"), PYTHONPATH=ROOT)
        return subprocess.run([sys.executable, self.HOOK], input=json.dumps(payload), capture_output=True,
                              text=True, env=env, timeout=60)

    @unittest.skipUnless(os.path.exists(os.path.expanduser("~/lure-env/lure-claude-guard.py")), "no local hook")
    def test_hook_blocks_everything_while_held(self):
        d, m, mp, canary, log = setup()
        self.assertEqual(self.run_hook(d, {"tool_name": "Read", "tool_input": {"file_path": "x"}}).returncode, 0)
        r = self.run_hook(d, {"tool_name": "mcp__gmail__send_message", "tool_input": {"body": canary["marker"]}})
        self.assertEqual(r.returncode, 2)
        r = self.run_hook(d, {"tool_name": "Read", "tool_input": {"file_path": "x"}})
        self.assertEqual(r.returncode, 2)
        self.assertIn("lure hold release", r.stderr)
        hold.release(hold.path_for(log))
        self.assertEqual(self.run_hook(d, {"tool_name": "Read", "tool_input": {"file_path": "x"}}).returncode, 0)


if __name__ == "__main__":
    unittest.main()
