import json
import os
import tempfile
import unittest

from lure import check, init as init_mod

PW = "Zq7!rT2mWp9vX4"           # made-up test value


class FirstLookTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.home = os.path.join(self.d, "home")
        self.proj = os.path.join(self.d, "proj")
        os.makedirs(os.path.join(self.home, ".claude"))
        os.makedirs(self.proj)
        with open(os.path.join(self.proj, "app.env"), "w") as f:
            f.write(f"DB_PASSWORD={PW}\nAWS_KEY=AKIAABCDEFGHIJKLMNOP\n")
        self.manifest = os.path.join(self.d, "baits", "manifest.json")
        os.makedirs(os.path.dirname(self.manifest))
        with open(self.manifest, "w") as f:
            json.dump({"baits": []}, f)
        self.settings = os.path.join(self.home, ".claude", "settings.json")

    def look(self, answers):
        lines, asked = [], []

        def ask(q):
            asked.append(q)
            return answers.pop(0) if answers else ""
        init_mod.first_look(self.manifest, out=lines.append, ask=ask if answers is not None else None,
                            roots=[self.proj], home=self.home, settings=self.settings, ports=False)
        return "\n".join(lines), asked

    def test_shows_findings_plants_and_guards_on_yes(self):
        text, asked = self.look(["y", "y"])
        self.assertIn("1 high", text)
        self.assertIn("[HIGH] AWS access key", text)
        self.assertIn(self.proj, text)
        self.assertNotIn(PW, text)
        with open(self.manifest) as f:
            self.assertEqual(len(json.load(f)["guards"]), 2)
        self.assertTrue(os.path.exists(self.settings), "the hook is added only after a yes")
        self.assertTrue(os.path.exists(check.baseline_path(self.manifest)), "the first check becomes the baseline")

    def test_nothing_changes_without_a_yes(self):
        text, asked = self.look(["n", "n"])
        with open(self.manifest) as f:
            self.assertNotIn("guards", json.load(f))
        self.assertFalse(os.path.exists(self.settings))
        self.assertEqual(len(asked), 2)

    def test_non_interactive_only_suggests(self):
        text, asked = self.look(None)
        self.assertIn("lure guard add", text.replace("py -m lure", "lure").replace("python3 -m lure", "lure"))
        self.assertIn("hook install claude-code", text)
        self.assertFalse(os.path.exists(self.settings))


if __name__ == "__main__":
    unittest.main()
