import json
import os
import subprocess
import sys
import tempfile
import unittest

from lure import check

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PW = "Zq7!rT2mWp9vX4"           # made-up test value


def f(kind="password or secret setting", sev="medium", where="a.env", line=1, ev="DB = Zq7!...X4 (14 chars)"):
    return {"kind": kind, "severity": sev, "where": where, "line": line, "evidence": ev, "fix": "change it"}


class DriftTest(unittest.TestCase):
    def test_new_and_fixed(self):
        d = tempfile.mkdtemp()
        bp = os.path.join(d, "check-baseline.json")
        check.save_baseline(bp, {"time": "2026-11-25T10:00:00+00:00", "findings": [f(), f(where="old.env")]})
        old = check.load_baseline(bp)
        new, fixed = check.drift(old, {"findings": [f(), f(sev="high", where="new.env")]})
        self.assertEqual([x["where"] for x in new], ["new.env"])
        self.assertEqual([x["where"] for x in fixed], ["old.env"])
        text = check.render_drift(old, new, fixed)
        self.assertIn("1 new and 1 fixed", text)
        self.assertIn("NEW   [HIGH]", text)

    def test_baseline_holds_no_values(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "app.env"), "w") as fh:
            fh.write(f"DB_PASSWORD={PW}\n")
        r = check.run([d], ports=False, agents=False)
        bp = os.path.join(d, "check-baseline.json")
        check.save_baseline(bp, r)
        self.assertNotIn(PW, open(bp, encoding="utf-8").read())

    def test_cli_since_last(self):
        d = tempfile.mkdtemp()
        proj = os.path.join(d, "proj")
        os.makedirs(proj)
        mp = os.path.join(d, "manifest.json")
        with open(mp, "w") as fh:
            json.dump({"baits": []}, fh)

        def lure(*args):
            return subprocess.run([sys.executable, "-m", "lure", "check", proj, "--manifest", mp, "--no-ports",
                                   "--no-agents", "--since-last", *args], cwd=ROOT, capture_output=True, text=True,
                                  timeout=60)
        r = lure()
        self.assertIn("Saved as the baseline", r.stdout)
        with open(os.path.join(proj, "app.env"), "w") as fh:
            fh.write(f"DB_PASSWORD={PW}\n")
        r = lure()
        self.assertIn("1 new and 0 fixed", r.stdout)
        self.assertNotIn(PW, r.stdout)
        os.remove(os.path.join(proj, "app.env"))
        r = lure()
        self.assertIn("0 new and 1 fixed", r.stdout)
        r = lure()
        self.assertIn("Nothing changed", r.stdout)


if __name__ == "__main__":
    unittest.main()
