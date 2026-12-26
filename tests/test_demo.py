"""`lure demo`: one command, a full catch, nothing left behind and nothing sent anywhere."""

import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["LURE_NO_TELEMETRY"] = "1"  # tests never send usage stats

from lure import demo as demo_mod  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOOPBACK = ("127.0.0.1", "::1", "localhost")


def run_demo(**kw):
    lines = []
    result = demo_mod.demo(pause=0, out=lambda text="": lines.append(text), **kw)
    return result, "\n".join(lines)


class DemoTest(unittest.TestCase):
    def test_full_catch_through_the_real_listener(self):
        result, text = run_demo()
        ev = result["alert"]
        self.assertIsNotNone(ev, text)
        # The real HTTP listener parsed a real SigV4 request and matched the planted AWS bait key.
        self.assertEqual(ev["severity"], "high")
        self.assertEqual(ev["service"], "http")
        self.assertEqual(ev["bait_kind"], "apikey")
        self.assertEqual(ev["bait_file"], ".aws/credentials")
        self.assertTrue(ev["username"].startswith("AKIA"))
        self.assertTrue(ev["demo"])
        for n in range(1, 5):
            self.assertIn(f"[{n}/4]", text)
        # Reading the file fired nothing; only using the key did.
        self.assertIn("Nothing fired yet (0 alerts)", text)
        # The alert is shown as Lure's own alert text, the one sent to webhooks, email and popups.
        self.assertIn("| Bait used: .aws/credentials", text)
        self.assertIn("| Who: ", text)
        self.assertIn("What happened:", text)
        self.assertIn("Why it matters:", text)
        self.assertRegex(text.splitlines()[-1], r"^Next, for real protection: .*\binit$")

    def test_everything_it_created_is_removed(self):
        result, text = run_demo()
        self.assertTrue(result["cleaned"], text)
        self.assertFalse(os.path.exists(result["folder"]))
        self.assertTrue(os.path.basename(result["folder"]).startswith("lure-demo-"))
        self.assertTrue(os.path.abspath(result["folder"]).startswith(os.path.abspath(tempfile.gettempdir())))

    def test_cleans_up_on_ctrl_c(self):
        seen = {}
        real_alerter = demo_mod.Alerter

        def alerter(manifest, **kw):
            seen["port"] = manifest["ports"]["http"]
            return real_alerter(manifest, **kw)

        with mock.patch.object(demo_mod, "Alerter", alerter), \
                mock.patch.object(demo_mod, "_use_key", side_effect=KeyboardInterrupt):
            result, text = run_demo()
        self.assertIn("Stopped. Cleaning up...", text)
        self.assertTrue(result["cleaned"])
        self.assertFalse(os.path.exists(result["folder"]))
        self.assertIn("Next, for real protection:", text.splitlines()[-1])
        # The listener is gone too.
        time.sleep(0.2)
        with self.assertRaises(OSError):
            socket.create_connection(("127.0.0.1", seen["port"]), timeout=1).close()

    def test_no_network_calls_and_nothing_written_to_home(self):
        home = tempfile.mkdtemp()
        connects = []
        real_connect = socket.socket.connect

        def connect(sock, address):
            connects.append(address)
            return real_connect(sock, address)

        env = {k: home for k in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME")}
        posted = []
        saved = os.environ.pop("LURE_NO_TELEMETRY", None)  # prove the demo itself turns usage stats off
        try:
            with mock.patch.dict(os.environ, env), mock.patch.object(socket.socket, "connect", connect), \
                    mock.patch("lure.telemetry._post", side_effect=posted.append):
                result, text = run_demo()
            self.assertNotIn("LURE_NO_TELEMETRY", os.environ)  # restored afterwards
        finally:
            if saved is not None:
                os.environ["LURE_NO_TELEMETRY"] = saved
        self.assertIsNotNone(result["alert"], text)
        self.assertEqual(posted, [])
        self.assertTrue(connects)
        for address in connects:
            self.assertIn(address[0], LOOPBACK, f"demo connected to {address}")
        self.assertEqual(os.listdir(home), [])
        os.rmdir(home)

    def test_listener_binds_to_loopback_only(self):
        from lure.listen import Alerter
        port = demo_mod._free_port()
        a = Alerter({"baits": []}, out=lambda line: None, demo=True, hold=False)
        listener = demo_mod._Listener(a, port)
        try:
            hosts = {s.getsockname()[0] for s in listener.server.sockets}
            self.assertEqual(hosts, {"127.0.0.1"})
        finally:
            listener.stop()

    def test_next_command_matches_how_it_was_run(self):
        uv_win = r"C:\Users\a\AppData\Local\uv\cache\archive-v0\ZC2QwXSwhqK_NW2-"
        self.assertEqual(demo_mod._next_command(uv_win), "uvx silentmesh-lure init")
        self.assertEqual(demo_mod._next_command("/home/a/.cache/uv/archive-v0/abc"), "uvx silentmesh-lure init")
        self.assertEqual(demo_mod._next_command("/home/a/.local/pipx/.cache/abc"), "pipx run silentmesh-lure init")
        with mock.patch.object(sys, "argv", [os.path.join("bin", "lure")]):
            self.assertEqual(demo_mod._next_command("/home/a/.local/pipx/venvs/silentmesh-lure"), "lure init")

    def test_command_line_needs_no_flags(self):
        p = subprocess.run([sys.executable, "-m", "lure", "demo"], cwd=ROOT, capture_output=True, text=True,
                           timeout=60, env=dict(os.environ, PYTHONIOENCODING="utf-8"))
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("| Bait used: .aws/credentials", p.stdout)
        folder = re.search(r"^\s+(\S.*lure-demo-[^\\/]+)", p.stdout, re.M).group(1)
        self.assertFalse(os.path.exists(folder))

    @unittest.skipIf(sys.platform == "win32", "SIGINT to a child process is POSIX-only")
    def test_real_ctrl_c_cleans_up(self):
        import signal
        p = subprocess.Popen([sys.executable, "-u", "-m", "lure", "demo"], cwd=ROOT, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        out = []
        for line in p.stdout:
            out.append(line)
            if "[2/4]" in line:
                p.send_signal(signal.SIGINT)
                break
        rest, _ = p.communicate(timeout=30)
        text = "".join(out) + rest
        self.assertIn("Stopped. Cleaning up...", text)
        folder = re.search(r"^\s+(\S.*lure-demo-[^\\/]+)", text, re.M).group(1)
        self.assertFalse(os.path.exists(folder), text)


if __name__ == "__main__":
    unittest.main()
