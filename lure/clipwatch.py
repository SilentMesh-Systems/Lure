"""`lure clipboard`: alert when a bait or canary is copied to this computer's clipboard.

An intruder collecting credentials, or a script reading files and copying values out, often goes through the
clipboard. Copying a Lure bait login, bait key or canary marker is something no honest user does, so it
raises a high alert (once per copy).

Copying your *own* passwords is normal, so guarded real secrets are ignored unless you ask for them with
`--guards` (then a copied real secret alerts too, which is useful on a shared or kiosk machine).

The clipboard is read every second or so and never stored or logged: only the alert, with the bait's name.
Windows (built in), macOS (pbpaste) and Linux (wl-paste or xclip).
"""

import json
import platform
import subprocess
import time


def read_clipboard():
    """The clipboard's text, or None if it holds no text or cannot be read."""
    system = platform.system()
    if system == "Windows":
        import ctypes
        from ctypes import wintypes
        user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
        user32.GetClipboardData.restype = wintypes.HANDLE
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
        kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
        if not user32.OpenClipboard(None):
            return None
        try:
            h = user32.GetClipboardData(13)          # CF_UNICODETEXT
            if not h:
                return None
            p = kernel32.GlobalLock(h)
            if not p:
                return None
            try:
                return ctypes.wstring_at(p)
            finally:
                kernel32.GlobalUnlock(h)
        finally:
            user32.CloseClipboard()
    cmds = [["pbpaste"]] if system == "Darwin" else [["wl-paste", "--no-newline"], ["xclip", "-o", "-selection", "clipboard"]]
    for cmd in cmds:
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=3)
            if r.returncode == 0:
                return r.stdout
        except (OSError, subprocess.SubprocessError):
            continue
    return None


def watch(manifest, log, guards=False, every=1.0, read=read_clipboard, sleep=time.sleep, out=print, stop=None,
          max_checks=None):
    """Poll the clipboard; alert on each new copy that carries a trap. Returns the alerts raised."""
    from .listen import Alerter
    m = dict(manifest)
    if not guards:
        m.pop("guards", None)
    alerter = Alerter(m, log=log, out=out, desktop=True)
    last, raised, n = None, [], 0
    while not (stop and stop.is_set()) and (max_checks is None or n < max_checks):
        n += 1
        try:
            text = read()
        except Exception:
            text = None
        if text and text != last:
            raised += alerter.observe("clipboard", text[:200000],
                                      source_detail={"via": "clipboard", "note": "copied on this computer"},
                                      excerpt=False)
        last = text
        sleep(every)
    alerter.flush(5)
    return raised


def main(manifest_path, log_path, guards=False, every=1.0):
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    if read_clipboard() is None and platform.system() != "Windows":
        print("lure clipboard: cannot read the clipboard here (install wl-clipboard or xclip on Linux)")
    print("lure clipboard: watching for copied baits and canaries" + (" and your guarded secrets" if guards else "")
          + ". Nothing copied is stored. Ctrl+C to stop.", flush=True)
    try:
        watch(manifest, log_path, guards, every, out=lambda l: print(l, flush=True))
    except KeyboardInterrupt:
        pass
