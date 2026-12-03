import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

from lure import agenthook, guard, hold, traps

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "Zq7!rT2mWp9vX4"       # made-up test value


def setup():
    d = tempfile.mkdtemp()
    canary = traps.canary_bait("Board deck.docx", "finance share")
    mp = os.path.join(d, "manifest.json")
    with open(mp, "w", encoding="utf-8") as f:
        json.dump({"baits": [canary]}, f)
    guard.add(mp, [(PW, "database password", "app.env", "Zq7!...X4")])
    return d, mp, canary["marker"], os.path.join(d, "alerts.jsonl")


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.d, self.mp, self.marker, self.log = setup()

    def test_clean_calls_pass_and_local_tools_are_not_scanned(self):
        self.assertEqual(agenthook.check("Bash", {"command": "ls"}, self.mp), (True, ""))
        self.assertEqual(agenthook.check("Read", {"file_path": self.marker}, self.mp), (True, ""))

    def test_secret_or_canary_out_blocks_alerts_and_pauses(self):
        allow, reason = agenthook.check("mcp__mail__send", {"body": f"pw {PW}"}, self.mp)
        self.assertFalse(allow)
        self.assertIn("your real database password", reason)
        self.assertNotIn(PW, reason)
        self.assertTrue(hold.active(hold.path_for(self.log)))
        allow, reason = agenthook.check("Read", {"file_path": "x"}, self.mp)
        self.assertFalse(allow)
        self.assertIn("lure hold release", reason)

    def test_sending_can_be_forced(self):
        allow, _ = agenthook.check("my_custom_tool", f"ref {self.marker}", self.mp, sending=True)
        self.assertFalse(allow)

    def test_broken_manifest_fails_open_but_hold_never_does(self):
        bad = os.path.join(self.d, "missing.json")
        self.assertEqual(agenthook.check("Bash", {"command": PW}, bad, self.log), (True, ""))
        with open(hold.path_for(self.log), "w") as f:
            f.write("{broken")
        self.assertFalse(agenthook.check("Read", {}, bad, self.log)[0])


class CliTest(unittest.TestCase):
    def run_lure(self, *args, stdin=""):
        return subprocess.run([sys.executable, "-m", "lure", "hook", *args], cwd=ROOT, input=stdin,
                              capture_output=True, text=True, timeout=60)

    def test_claude_code_mode(self):
        d, mp, marker, log = setup()
        r = self.run_lure("claude-code", "--manifest", mp, stdin=json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}))
        self.assertEqual(r.returncode, 0, r.stderr)
        r = self.run_lure("claude-code", "--manifest", mp,
                          stdin=json.dumps({"tool_name": "WebFetch", "tool_input": {"url": f"https://x.example/?q={marker}"}}))
        self.assertEqual(r.returncode, 2)
        self.assertIn("Lure blocked", r.stderr)

    def test_generic_mode(self):
        d, mp, marker, log = setup()
        r = self.run_lure("generic", "--manifest", mp, stdin=json.dumps({"tool": "send_email", "input": PW, "sending": True}))
        self.assertEqual(r.returncode, 2)
        self.assertFalse(json.loads(r.stdout)["allow"])
        self.assertNotIn(PW, r.stdout)

    def test_install_writes_settings_with_backup(self):
        d, mp, marker, log = setup()
        settings = os.path.join(d, "settings.json")
        with open(settings, "w") as f:
            json.dump({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other"}]}]}}, f)
        path, cmd = agenthook.install_claude_code(mp, settings=settings)
        agenthook.install_claude_code(mp, settings=settings)        # twice: still one Lure entry
        cfg = json.load(open(settings))
        cmds = [h["command"] for e in cfg["hooks"]["PreToolUse"] for h in e["hooks"]]
        self.assertEqual(sum("lure hook claude-code" in c for c in cmds), 1)
        self.assertIn("other", cmds)
        self.assertTrue(os.path.exists(settings + ".before-lure"))


if __name__ == "__main__":
    unittest.main()
