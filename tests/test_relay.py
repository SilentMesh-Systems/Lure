import json
import os
import smtplib
import socket
import tempfile
import threading
import unittest
from email.message import EmailMessage

from lure import alertlog, guard, traps
from lure.relay import Relay, serve

PW = "Zq7!rT2mWp9vX4"           # made-up test value


def free():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FakeUpstream:
    sent = []

    def __init__(self, host, port, timeout=None):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        pass

    def login(self, user, password):
        pass

    def sendmail(self, sender, rcpts, data):
        FakeUpstream.sent.append((sender, rcpts, data))


class RelayTest(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.canary = traps.canary_bait("Board deck.docx", "finance share")
        self.mp = os.path.join(d, "manifest.json")
        with open(self.mp, "w", encoding="utf-8") as f:
            json.dump({"baits": [self.canary]}, f)
        guard.add(self.mp, [(PW, "database password", "app.env", "Zq7!...X4")])
        self.log = os.path.join(d, "alerts.jsonl")
        FakeUpstream.sent = []
        self.port = free()
        self.srv = serve(Relay(self.mp, self.log, "mail.example.com:587", None, out=lambda *_: None,
                               smtp=FakeUpstream), port=self.port)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def send(self, body, attach=None):
        m = EmailMessage()
        m["From"], m["To"], m["Subject"] = "me@example.com", "them@example.org", "hello"
        m.set_content(body)
        if attach:
            m.add_attachment(attach.encode(), maintype="application", subtype="octet-stream", filename="notes.txt")
        with smtplib.SMTP("127.0.0.1", self.port, timeout=10) as s:
            s.send_message(m)

    def test_clean_mail_is_passed_on(self):
        self.send("See you at ten.")
        self.assertEqual(len(FakeUpstream.sent), 1)
        self.assertEqual(alertlog.read(self.log), [])

    def test_secret_is_refused_and_alerted_without_the_value(self):
        with self.assertRaises(smtplib.SMTPDataError) as cm:
            self.send(f"the db password is {PW}")
        self.assertEqual(cm.exception.smtp_code, 550)
        self.assertEqual(FakeUpstream.sent, [])
        recs = alertlog.read(self.log)
        self.assertEqual([(r["severity"], r.get("bait_kind")) for r in recs], [("high", "guard")])
        self.assertNotIn(PW, open(self.log, encoding="utf-8").read())

    def test_canary_in_a_base64_attachment_is_refused(self):
        with self.assertRaises(smtplib.SMTPDataError):
            self.send("notes attached", attach=f"ref {self.canary['marker']}")
        self.assertEqual(FakeUpstream.sent, [])

    def test_network_bind_is_refused(self):
        with self.assertRaises(SystemExit):
            serve(Relay(self.mp), host="0.0.0.0", port=free())


if __name__ == "__main__":
    unittest.main()
