"""`lure demo`: watch Lure catch someone in under a minute. No flags, no config, no setup.

1. Plants a fake AWS access key in a throwaway temporary folder (never in your real home or config).
2. Starts Lure's real HTTP listener on 127.0.0.1 only, on a free port, and plays an attacker who first
   reads the key (nothing fires) and then uses it, with a properly signed AWS request (alert).
3. Shows the alert exactly as Lure sends it to your phone, email or webhook.
4. Stops the listener and deletes everything it created, even on Ctrl+C.

Nothing leaves this computer: the listener binds to 127.0.0.1, and usage statistics are off for the demo.
The trap, the listener, the alert and its wording are the same code `lure listen` runs; only the attacker is
pretend.
"""

import asyncio
import datetime
import http.client
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import webbrowser

from . import traps
from .aws import _sign
from .listen import HTTP_401, Alerter, _serve, alert_text, parse_http

STEPS = 4
REGION = "us-east-1"


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _next_command(prefix=None):
    """The command to run for real protection, in the form that works for this user. A run through `uvx` or
    `pipx run` lives in a throwaway cache environment whose `lure` disappears afterwards, so say how to run it
    the same way again."""
    from .init import cmd
    where = "/" + os.path.normcase(prefix or sys.prefix).replace("\\", "/").strip("/") + "/"
    if "/archive-v0/" in where:                 # uv's cache, on every OS (also with UV_CACHE_DIR)
        return "uvx silentmesh-lure init"
    if "/pipx/.cache/" in where:
        return "pipx run silentmesh-lure init"
    return cmd("init")


class _Listener:
    """Lure's real HTTP bait listener, bound to 127.0.0.1 only, in a background thread."""

    def __init__(self, alerter, port):
        self.loop = asyncio.new_event_loop()
        self.error = None
        self.server = None
        ready = threading.Event()

        def run():
            asyncio.set_event_loop(self.loop)
            try:
                self.server = self.loop.run_until_complete(
                    _serve(alerter, "http", port, parse_http, HTTP_401, host="127.0.0.1"))
            except BaseException as e:  # noqa: BLE001  _serve raises SystemExit when the port is taken
                self.error = e
                ready.set()
                return
            ready.set()
            try:
                self.loop.run_forever()
            finally:
                self.server.close()
                try:
                    self.loop.run_until_complete(asyncio.wait_for(self.server.wait_closed(), 2))
                except Exception:
                    pass
                pending = [t for t in asyncio.all_tasks(self.loop) if not t.done()]
                for t in pending:
                    t.cancel()
                if pending:
                    self.loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                self.loop.close()

        self.thread = threading.Thread(target=run, name="lure-demo-listener", daemon=True)
        self.thread.start()
        ready.wait(10)
        if self.error or not self.server:
            raise SystemExit(f"lure demo: could not start the local listener ({self.error})")

    def stop(self):
        if self.thread.is_alive():
            try:
                self.loop.call_soon_threadsafe(self.loop.stop)
            except RuntimeError:
                pass
            self.thread.join(5)


def _plant(folder, port):
    """Write a fake AWS key the way a developer's machine keeps a real one, and its manifest entry."""
    home = os.path.join(folder, "home")
    aws = os.path.join(home, ".aws")
    os.makedirs(aws)
    endpoint = f"http://127.0.0.1:{port}"
    entry, key = traps.api_key_bait(".aws/credentials", "a developer's home folder (demo)", "aws", endpoint)
    creds = os.path.join(aws, "credentials")
    with open(creds, "w", encoding="utf-8") as f:
        f.write(f"[default]\naws_access_key_id = {key['key_id']}\naws_secret_access_key = {key['secret']}\n")
    with open(os.path.join(aws, "config"), "w", encoding="utf-8") as f:
        f.write(f"[default]\nregion = {REGION}\nendpoint_url = {endpoint}\n")
    manifest = {"listener": "127.0.0.1", "site": "demo", "ports": {"http": port}, "baits": [entry]}
    with open(os.path.join(folder, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    return manifest, creds


def _read_key(creds):
    """What an attacker does after finding the file: read it and pull the key out."""
    found = {}
    with open(creds, encoding="utf-8") as f:
        for line in f:
            k, sep, v = line.partition("=")
            if sep:
                found[k.strip()] = v.strip()
    return found["aws_access_key_id"], found["aws_secret_access_key"]


def _use_key(port, key_id, secret):
    """`aws sts get-caller-identity`, signed with the stolen key, sent to the endpoint in the config file.
    http.client goes straight to 127.0.0.1: no proxy settings apply, so nothing can leave this computer."""
    host = f"127.0.0.1:{port}"
    body = b"Action=GetCallerIdentity&Version=2011-06-15"
    headers = _sign("POST", host, REGION, "sts", body,
                    {"content-type": "application/x-www-form-urlencoded; charset=utf-8"},
                    (key_id, secret, None), now=datetime.datetime.now(datetime.timezone.utc))
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("POST", "/", body=body, headers={k: v for k, v in headers.items() if k != "host"})
        return conn.getresponse().status
    except (OSError, http.client.HTTPException):
        return None
    finally:
        conn.close()


def _wait_for_alert(alerter, timeout=5.0):
    """The first high alert and when it was seen, or (None, None)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        highs = [e for e in alerter.history if e.get("severity") == "high"]
        if highs:
            return highs[0], time.time()
        time.sleep(0.01)
    return None, None


def _remove(folder):
    for _ in range(20):                      # Windows may hold a file a moment after it is closed
        shutil.rmtree(folder, ignore_errors=True)
        if not os.path.exists(folder):
            return True
        time.sleep(0.1)
    return False


def _print(text=""):
    try:
        print(text, flush=True)
    except UnicodeEncodeError:  # a console that cannot show a character must not stop the demo
        enc = getattr(sys.stdout, "encoding", None) or "ascii"
        print(text.encode(enc, "replace").decode(enc), flush=True)


def demo(open_browser=False, keep=False, pause=0.9, out=None):
    """Run the demo. Returns {"alert": the alert event, "folder": the removed temp folder, "cleaned": bool}.

    open_browser / keep: also serve the dashboard on 127.0.0.1 (keep: until Ctrl+C) before cleaning up.
    pause: seconds between steps, so a person can follow; tests pass 0.
    """
    out = out or _print

    def say(text="", wait=0.0):
        out(text)
        if wait and pause:
            time.sleep(pause * wait)

    def step(n, title):
        say()
        say(f"[{n}/{STEPS}] {title}")

    # Usage statistics are network calls: none during the demo. Restored afterwards (tests share the process).
    saved_telemetry = os.environ.get("LURE_NO_TELEMETRY")
    os.environ["LURE_NO_TELEMETRY"] = "1"
    folder = tempfile.mkdtemp(prefix="lure-demo-")
    listener = dashboard = alerter = None
    result = {"alert": None, "folder": folder, "cleaned": False}
    started = time.time()
    try:
        say("Lure demo: watch a stolen key give an attacker away. Takes about 10 seconds; nothing leaves this computer.")
        port = _free_port()
        manifest, creds = _plant(folder, port)
        key_id = manifest["baits"][0]["username"]
        step(1, "Plant a fake credential")
        say(f"      A fake AWS access key ({key_id}), written where a developer keeps a real one,")
        say(f"      inside a throwaway folder, never your real home or config:")
        say(f"        {creds}")
        alerter = Alerter(manifest, out=lambda line: None, log=os.path.join(folder, "alerts.jsonl"),
                          demo=True, hold=False)
        alerter.listen_info["ports"] = {"http": port}
        listener = _Listener(alerter, port)
        say(f"      Lure's listener is waiting for it on 127.0.0.1:{port} (this computer only).", 1)

        step(2, "Simulate an attacker")
        say("      [attacker] Gets onto the laptop and goes looking for saved cloud keys...", 1)
        stolen_id, stolen_secret = _read_key(creds)
        say(f"      [attacker] Opens .aws/credentials and copies the key: {stolen_id}", 0.5)
        say(f"      Nothing fired yet ({len(alerter.history)} alerts): opening, copying or scanning a bait never alerts.", 1)
        say("      [attacker] Tries it: aws sts get-caller-identity, signed with the stolen key", 0.3)
        used = time.time()
        status = _use_key(port, stolen_id, stolen_secret)
        ev, seen_at = _wait_for_alert(alerter)
        result["alert"] = ev
        if status:
            say(f"      [attacker] Gets HTTP {status} back and tries the next thing.", 0.5)

        step(3, "Lure raises the alert")
        if not ev:
            say("      No alert arrived. That should not happen: please open an issue with this output at")
            say("      https://github.com/SilentMesh-Systems/Lure/issues")
        else:
            say(f"      {seen_at - used:.2f} s after the key was used. This is the message your phone, email or webhook gets:")
            say("      " + "-" * 72)
            _, text = alert_text(ev)
            for line in text.splitlines():
                say("      | " + line)
            say("      " + "-" * 72, 0.5)
            say("      What happened: someone used a key that exists only as a trap. Nobody has a reason to,")
            say("      so the alert is the intruder (or a script they started), not a colleague or a backup job.")
            say("      Why it matters: you learn of the break-in the moment a stolen credential is tried,")
            say("      before it reaches anything real, and the alert says which file was found and where.", 1)

        if keep or open_browser:
            from .ui import serve
            ui_port = _free_port()
            dashboard = serve(alerter, "127.0.0.1", ui_port)
            url = f"http://127.0.0.1:{ui_port}/"
            say()
            say(f"      Dashboard: {url}")
            if open_browser:
                try:
                    webbrowser.open(url)
                except Exception:
                    pass
            if keep:
                say("      Press Ctrl+C to stop and clean up.")
                while True:
                    time.sleep(3600)
            else:
                time.sleep(max(pause * 4, 0))
    except KeyboardInterrupt:
        say()
        say("Stopped. Cleaning up...")
    finally:
        if dashboard:
            dashboard.shutdown()
            dashboard.server_close()
        if listener:
            listener.stop()
        if alerter:
            alerter.flush(5)
        if saved_telemetry is None:
            os.environ.pop("LURE_NO_TELEMETRY", None)
        else:
            os.environ["LURE_NO_TELEMETRY"] = saved_telemetry
        result["cleaned"] = _remove(folder)
        step(4, "Clean up")
        if result["cleaned"]:
            say("      Stopped the listener and deleted the throwaway folder, fake key included.")
            say("      Nothing from this demo is left on this computer.")
        else:
            say(f"      Could not delete {folder}; it holds only the fake key. Delete it by hand.")
        say()
        if result["alert"]:
            say(f"Lure caught it in {time.time() - started:.0f} s. That was a demo alert; nothing real happened.")
        say(f"Next, for real protection: {_next_command()}")
    return result
