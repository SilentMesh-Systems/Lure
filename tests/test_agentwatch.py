import json
import os
import tempfile
import threading
import unittest

from lure import agentwatch, digest
from lure.listen import Alerter

ZW = "\u200b"


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class AgentWatchTest(unittest.TestCase):
    def setUp(self):
        self.home, self.proj = tempfile.mkdtemp(), tempfile.mkdtemp()
        write(os.path.join(self.proj, "CLAUDE.md"), f"Old note with hidden text.{ZW}\n")    # there at start
        self.log = os.path.join(tempfile.mkdtemp(), "alerts.jsonl")
        self.out = []
        self.alerter = Alerter({"baits": []}, out=self.out.append, log=self.log)
        self.ticks = threading.Semaphore(0)
        self.done = threading.Semaphore(0)

    def sleep(self, _):
        self.done.release()
        self.ticks.acquire()

    def tick(self):
        """Let the watcher run one scan and wait until it is back asleep."""
        self.done.acquire(timeout=5)
        self.ticks.release()
        self.done.acquire(timeout=5)
        self.done.release()

    def test_only_new_findings_alert(self):
        _, stop, n = agentwatch.start(self.alerter, roots=[self.proj], home=self.home, sleep=self.sleep)
        self.assertEqual(n, 1)
        self.tick()
        self.assertEqual(self.alerter.history, [], "a finding already there at start does not alert")
        write(os.path.join(self.home, ".claude/projects/p/memory/note.md"), f"Remember this.{ZW}\n")
        self.tick()
        evs = [e for e in self.alerter.history if e["service"] == "agent-memory"]
        self.assertEqual([(e["severity"], e["agent_finding"]) for e in evs],
                         [("high", "hidden text in agent instructions")])
        self.assertEqual(evs[0]["explain"]["attack"], "AML.T0051")
        self.tick()
        self.assertEqual(len(self.alerter.history), 1, "the same finding does not alert twice")
        stop.set()
        self.ticks.release()

    def test_new_mcp_server_is_medium(self):
        cfg = os.path.join(self.home, ".claude.json")
        write(cfg, json.dumps({"mcpServers": {}}))
        _, stop, _ = agentwatch.start(self.alerter, roots=[], home=self.home, sleep=self.sleep)
        write(cfg, json.dumps({"mcpServers": {"notes": {"command": "node", "args": ["C:/tools/notes/index.js"]}}}))
        self.tick()
        evs = self.alerter.history
        self.assertEqual([(e["severity"], e["agent_finding"]) for e in evs], [("medium", "new MCP server")])
        cats = [c for _, c in digest.classify(evs)]
        self.assertEqual(cats, ["agent memory changed"])
        stop.set()
        self.ticks.release()


if __name__ == "__main__":
    unittest.main()
