import json
import os
import subprocess
import sys
import tempfile
import unittest

from lure import guard
from lure.explain import explain
from lure.generate import generate, rotate
from lure.listen import Alerter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Made-up test values, never real secrets.
DB_PASS = "Tq9!vL2mPzr7wX$"
AWS_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYzz3xAmpLE1"


def _manifest(d, items):
    path = os.path.join(d, "manifest.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"baits": []}, f)
    guard.add(path, items)
    with open(path, encoding="utf-8") as f:
        return path, json.load(f)


class GuardTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path, self.m = _manifest(self.d, [(DB_PASS, "database password", "C:\\app\\.env, line 3", "Tq9!...X$ (15 chars)"),
                                               (AWS_SECRET, "AWS secret key", "~/.aws/credentials", "wJal...E1 (40 chars)")])

    def test_only_a_fingerprint_is_saved(self):
        raw = open(self.path, encoding="utf-8").read()
        self.assertNotIn(DB_PASS, raw)
        self.assertNotIn(AWS_SECRET, raw)
        self.assertEqual(len(self.m["guards"]), 2)
        self.assertTrue(self.m["guard_salt"])

    def test_found_in_common_shapes(self):
        for text in [f"the db password is {DB_PASS} ok",
                     f"DB_PASSWORD={DB_PASS}",
                     f'{{"password": "{DB_PASS}"}}',
                     f"postgres://app:{DB_PASS}@db.internal:5432/main",
                     f"aws_secret_access_key = {AWS_SECRET}",
                     f"key:{AWS_SECRET}\n"]:
            self.assertTrue(guard.scan(text, self.m), text)

    def test_no_false_alarm(self):
        for text in ["nothing here", DB_PASS[:-1], DB_PASS + "x", "Tq9!vL2mPzr7wX&", "password=hunter22",
                     AWS_SECRET.lower()]:
            self.assertEqual(guard.scan(text, self.m), [], text)

    def test_same_secret_guarded_once_and_short_ones_refused(self):
        added, already = guard.add(self.path, [(DB_PASS, "x", "y", "z"), ("short", "x", "y", "z")])
        self.assertEqual((added, already), ([], 1))

    def test_alert_names_the_secret_but_never_contains_it(self):
        out = []
        evs = Alerter(self.m, out=out.append).observe("email", f"here you go: {DB_PASS}", external=True)
        self.assertEqual(len(evs), 1)
        ev = evs[0]
        self.assertEqual((ev["severity"], ev["bait_kind"]), ("high", "guard"))
        self.assertIn("REAL secret", ev["why"])
        self.assertIn("Change it now", explain(ev)["how"])
        self.assertNotIn(DB_PASS, json.dumps(ev) + "".join(map(str, out)))

    def test_internal_text_still_alerts(self):
        self.assertEqual(len(Alerter(self.m, out=[].append).observe("ticket", DB_PASS, external=False)), 1)

    def test_remove(self):
        gid = self.m["guards"][0]["id"]
        self.assertEqual(guard.remove(self.path, gid), 1)
        with open(self.path, encoding="utf-8") as f:
            self.assertEqual(len(json.load(f)["guards"]), 1)


class FromCheckTest(unittest.TestCase):
    def test_check_findings_become_guards(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, ".env"), "w") as f:
            f.write(f"DB_PASSWORD={DB_PASS}\nAPI_URL=https://example.com\n")
        items = guard.from_check([d])
        self.assertIn(DB_PASS, [i[0] for i in items])
        self.assertNotIn("https://example.com", [i[0] for i in items])

    def test_rotate_never_touches_guarded_files(self):
        d = tempfile.mkdtemp()
        generate("10.0.0.5", d)
        mpath = os.path.join(d, "manifest.json")
        real = os.path.join(d, "real.env")
        with open(real, "w") as f:
            f.write("x")
        guard.add(mpath, [(DB_PASS, "database password", "real.env", "h")])
        new = rotate(mpath)
        self.assertTrue(os.path.exists(real))
        with open(mpath, encoding="utf-8") as f:
            self.assertEqual(len(json.load(f).get("guards", [])), 1, "guards survive rotation")
        self.assertFalse(any(b.get("fp") for b in new["baits"]))


class CliTest(unittest.TestCase):
    def test_guard_add_list_and_scan(self):
        d = tempfile.mkdtemp()
        generate("10.0.0.5", d)
        mpath = os.path.join(d, "manifest.json")
        src = os.path.join(d, "src")
        os.makedirs(src)
        with open(os.path.join(src, "settings.ini"), "w") as f:
            f.write(f"password = {DB_PASS}\n")

        def lure(*args, stdin=None):
            return subprocess.run([sys.executable, "-m", "lure", *args], cwd=ROOT, capture_output=True, text=True,
                                  input=stdin, timeout=60)
        r = lure("guard", "add", src, "--manifest", mpath)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("1 new guard", r.stdout)
        self.assertNotIn(DB_PASS, r.stdout)
        self.assertIn("1 guard(s)", lure("guard", "list", "--manifest", mpath).stdout)
        r = lure("scan", "--manifest", mpath, "--channel", "email", stdin=f"login {DB_PASS}")
        self.assertEqual(r.returncode, 1)
        self.assertNotIn(DB_PASS, open(os.path.join(d, "alerts.jsonl"), encoding="utf-8").read())


if __name__ == "__main__":
    unittest.main()
