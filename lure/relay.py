"""`lure relay`: a local mail relay that refuses mail carrying your secrets or Lure's traps.

Point a mail app, script or AI agent's mail tool at the relay (SMTP, 127.0.0.1:2525, no login). For each
message it checks the whole text for guarded real secrets, canary markers and records, bait keys and bait
logins:

- **match**: the message is refused (SMTP 550), a high alert is logged with the usual explanation, and
  nothing is sent;
- **no match**: the message is passed on to your real mail server over TLS with your own login
  (password from LURE_SMTP_PASSWORD, never saved), exactly as sent.

It listens on this computer only. It never accepts connections from the network, so it cannot become an
open relay. `--check-only` accepts and checks mail without sending it anywhere, for trying it out.

What it cannot see: mail sent another way (webmail, a phone, an app that ignores the relay).
"""

import json
import os
import smtplib
import socketserver
import threading

MAX_MESSAGE = 25 * 1024 * 1024


class _Handler(socketserver.StreamRequestHandler):
    def reply(self, line):
        self.wfile.write((line + "\r\n").encode("ascii", "replace"))
        self.wfile.flush()

    def handle(self):
        relay = self.server.relay
        self.reply("220 lure relay ready")
        sender, rcpts = None, []
        while True:
            raw = self.rfile.readline(4096)
            if not raw:
                return
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            verb = line[:4].upper()
            if verb in ("HELO", "EHLO"):
                if verb == "EHLO":
                    self.reply("250-lure relay")
                    self.reply(f"250 SIZE {MAX_MESSAGE}")
                else:
                    self.reply("250 lure relay")
            elif line.upper().startswith("MAIL FROM:"):
                sender, rcpts = line[10:].strip().strip("<>").split(" ")[0].strip("<>"), []
                self.reply("250 ok")
            elif line.upper().startswith("RCPT TO:"):
                rcpts.append(line[8:].strip().strip("<>").split(" ")[0].strip("<>"))
                self.reply("250 ok")
            elif verb == "DATA":
                if not sender or not rcpts:
                    self.reply("503 need MAIL FROM and RCPT TO first")
                    continue
                self.reply("354 end with <CRLF>.<CRLF>")
                chunks, size = [], 0
                while True:
                    part = self.rfile.readline(65536)
                    if not part or part in (b".\r\n", b".\n"):
                        break
                    if part.startswith(b".."):
                        part = part[1:]
                    size += len(part)
                    if size <= MAX_MESSAGE:
                        chunks.append(part)
                if size > MAX_MESSAGE:
                    self.reply("552 message too large")
                else:
                    self.reply(relay.deliver(sender, rcpts, b"".join(chunks)))
                sender, rcpts = None, []
            elif verb == "RSET":
                sender, rcpts = None, []
                self.reply("250 ok")
            elif verb == "NOOP":
                self.reply("250 ok")
            elif verb == "QUIT":
                self.reply("221 bye")
                return
            else:
                self.reply("502 not supported")


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def verify_request(self, request, client_address):
        return client_address[0] in ("127.0.0.1", "::1")


class Relay:
    def __init__(self, manifest_path, log_path=None, upstream=None, user=None, check_only=False, out=print,
                 smtp=smtplib.SMTP):
        self.manifest_path = manifest_path
        self.log_path = log_path or os.path.join(os.path.dirname(os.path.abspath(manifest_path)), "alerts.jsonl")
        self.upstream, self.user, self.check_only, self.out, self.smtp = upstream, user, check_only, out, smtp
        self.lock = threading.Lock()

    def _manifest(self):
        with open(self.manifest_path, encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def readable(data):
        """The message as text, plus every part decoded (base64 and quoted-printable bodies and attachments)."""
        import email
        from email import policy
        text = [data.decode("utf-8", "replace")]
        try:
            msg = email.message_from_bytes(data, policy=policy.default)
            for part in msg.walk():
                if part.is_multipart():
                    continue
                body = part.get_payload(decode=True)
                if body:
                    text.append(body.decode(part.get_content_charset() or "utf-8", "replace"))
        except Exception:
            pass
        return "\n".join(text)

    def deliver(self, sender, rcpts, data):
        text = self.readable(data)
        try:
            from .listen import Alerter
            with self.lock:
                alerter = Alerter(self._manifest(), log=self.log_path, out=lambda *_: None, desktop=True)
                hits = alerter.observe("email", text, external=True,
                                       source_detail={"via": "lure relay", "from": sender, "to": rcpts[:5]})
                alerter.flush(5)
        except Exception as e:
            # fail closed for mail: a relay that cannot check must not pass mail on unchecked
            self.out(json.dumps({"error": f"relay could not check a message: {e}"}))
            return "451 Lure could not check this message; try again"
        if hits:
            self.out(json.dumps({"relay": "refused", "to": rcpts, "alerts": [h.get("id") for h in hits]}))
            return "550 refused by Lure: this message carries a secret or a trap. See the Lure alert."
        if self.check_only:
            self.out(json.dumps({"relay": "checked (not sent: --check-only)", "to": rcpts}))
            return "250 checked by Lure (check-only: not sent)"
        try:
            host, _, port = (self.upstream or "smtp.gmail.com:587").partition(":")
            password = os.environ.get("LURE_SMTP_PASSWORD")
            with self.smtp(host, int(port or 587), timeout=30) as s:
                s.starttls()
                if self.user:
                    if not password:
                        raise OSError("set LURE_SMTP_PASSWORD (an app password for your mail account)")
                    s.login(self.user, password)
                s.sendmail(sender, rcpts, data)
        except (OSError, smtplib.SMTPException) as e:
            self.out(json.dumps({"error": f"relay could not pass the message on: {e}"}))
            return "451 Lure checked it, but your mail server did not take it; try again"
        self.out(json.dumps({"relay": "sent", "to": rcpts}))
        return "250 sent"


def serve(relay, host="127.0.0.1", port=2525):
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise SystemExit("lure relay listens on this computer only (127.0.0.1), so it can never be an open relay")
    srv = _Server((host, port), _Handler)
    srv.relay = relay
    return srv
