import os
import platform
import tempfile
import unittest

from lure import alertlog, clipwatch, guard, traps

PW = "Zq7!rT2mWp9vX4"           # made-up test value


class ClipTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.canary = traps.canary_bait("Board deck.docx", "finance share")
        self.manifest = {"baits": [self.canary]}
        mp = os.path.join(d, "m.json")
        import json
        with open(mp, "w") as f:
            json.dump(self.manifest, f)
        guard.add(mp, [(PW, "database password", "app.env", "Zq7!...X4")])
        with open(mp) as f:
            self.manifest = json.load(f)
        self.log = os.path.join(d, "alerts.jsonl")

    def run_clip(self, clips, guards=False):
        it = iter(clips)
        return clipwatch.watch(self.manifest, self.log, guards=guards, read=lambda: next(it, None),
                               sleep=lambda s: None, out=lambda *_: None, max_checks=len(clips))

    def test_copied_canary_alerts_once_without_clipboard_text(self):
        private = "my private note"
        clip = f"{private} ref {self.canary['marker']}"
        evs = self.run_clip([clip, clip, "something else"])
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["service"], "egress:clipboard")
        self.assertNotIn(private, open(self.log, encoding="utf-8").read())

    def test_own_secrets_only_with_guards(self):
        self.assertEqual(self.run_clip([f"pw {PW}"]), [])
        evs = self.run_clip([f"pw {PW}"], guards=True)
        self.assertEqual([e.get("bait_kind") for e in evs], ["guard"])
        self.assertNotIn(PW, open(self.log, encoding="utf-8").read())

    @unittest.skipUnless(platform.system() == "Windows", "Windows clipboard API")
    def test_reading_the_real_clipboard_does_not_crash(self):
        clipwatch.read_clipboard()


if __name__ == "__main__":
    unittest.main()
