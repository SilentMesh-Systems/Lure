import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest

from lure import alertlog

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def make(n=5, old_lines=0):
    d = tempfile.mkdtemp()
    p = os.path.join(d, "alerts.jsonl")
    with open(p, "w") as f:
        for i in range(old_lines):          # lines written by an older Lure, without a chain
            f.write(json.dumps({"id": i + 1, "severity": "high", "service": "rdp"}) + "\n")
    for i in range(n):
        alertlog.append_alert(p, {"id": alertlog.new_id(), "severity": "medium", "service": "http", "n": i})
    return p


class ChainTest(unittest.TestCase):
    def test_intact_log_verifies_and_acks_are_chained(self):
        p = make(4)
        alertlog.append_ack(p, [1])
        self.assertEqual(alertlog.verify(p), (5, 5, None, "intact"))
        self.assertEqual(len(alertlog.read(p)), 4)

    def test_older_unchained_lines_are_accepted(self):
        p = make(3, old_lines=2)
        self.assertEqual(alertlog.verify(p)[2:], (None, "intact"))

    def test_edit_and_deletion_in_the_middle_are_caught(self):
        p = make(5)
        lines = open(p).read().splitlines()
        rec = json.loads(lines[2])
        rec["severity"] = "low"
        lines[2] = json.dumps(rec)
        open(p, "w").write("\n".join(lines) + "\n")
        self.assertEqual(alertlog.verify(p)[2], 3)
        p = make(5)
        lines = open(p).read().splitlines()
        del lines[1]
        open(p, "w").write("\n".join(lines) + "\n")
        self.assertEqual(alertlog.verify(p)[2], 2)

    def test_deleting_from_the_end_changes_the_fingerprint(self):
        p = make(5)
        before = alertlog.head(p)
        lines = open(p).read().splitlines()[:-1]
        open(p, "w").write("\n".join(lines) + "\n")
        self.assertIsNone(alertlog.verify(p)[2], "the chain alone cannot see it...")
        self.assertNotEqual(alertlog.head(p), before, "...but the fingerprint in the last digest no longer matches")

    def test_concurrent_writers_keep_the_chain(self):
        p = make(0)

        def w(k):
            for i in range(40):
                alertlog.append_alert(p, {"id": alertlog.new_id(), "w": k, "i": i})
        ts = [threading.Thread(target=w, args=(k,)) for k in range(4)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        procs = [subprocess.Popen([sys.executable, "-c",
                                   "import sys;sys.path.insert(0,sys.argv[2]);from lure import alertlog\n"
                                   "for i in range(40): alertlog.append_alert(sys.argv[1], {'id': alertlog.new_id(), 'p': i})",
                                   p, ROOT]) for _ in range(3)]
        for pr in procs:
            pr.wait(timeout=60)
        self.assertEqual(alertlog.verify(p), (280, 280, None, "intact"))

    def test_cli(self):
        p = make(3)
        r = subprocess.run([sys.executable, "-m", "lure", "log", "verify", "--log", p], cwd=ROOT,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Intact: 3 line(s)", r.stdout)


if __name__ == "__main__":
    unittest.main()
