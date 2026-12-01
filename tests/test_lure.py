import asyncio
import base64
import json
import os
import socket
import sys
import tempfile
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["LURE_NO_TELEMETRY"] = "1"  # tests never send usage stats

from lure.generate import generate
from lure.listen import Alerter, parse_http, parse_rdp, run


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port():
    """A UDP port the OS just handed out, bound the way the DNS listener binds (all interfaces). A TCP-free port
    is not necessarily usable for UDP: Windows reserves UDP port ranges (e.g. for Hyper-V), which made the DNS test
    fail at random in CI with 'access forbidden'."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


class GenerateTest(unittest.TestCase):
    def test_link_tokens_never_reuse_a_retired_one(self):
        """Regression: after rotate, the QR or bookmark token could equal a retired one (seen in CI as
        '~firewall-ui-94'). With every token but one retired, the new set must pick the free one."""
        qr = ["vpn-setup", "wifi-guest", "helpdesk", "mfa-reset"]
        bm = ["admin-console", "backup-portal", "firewall-ui", "hypervisor"]
        retired = [{"username": f"~{b}-{n}", "file": "old", "plant_on": "x", "retired": True}
                   for b in qr + bm for n in range(10, 100) if (b, n) not in {("helpdesk", 42), ("hypervisor", 17)}]
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d, retired=retired)
        tokens = {b["username"] for b in m["baits"] if b["username"].startswith("~") and not b.get("retired")}
        self.assertEqual(tokens, {"~helpdesk-42", "~hypervisor-17"})

    def test_link_tokens_still_generate_when_every_short_token_is_retired(self):
        words = ["vpn-setup", "wifi-guest", "helpdesk", "mfa-reset", "admin-console", "backup-portal",
                 "firewall-ui", "hypervisor"]
        retired = [{"username": f"~{w}-{n}", "file": "old", "plant_on": "x"} for w in words for n in range(10, 100)]
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d, retired=retired)
        new = [b["username"] for b in m["baits"] if b["username"].startswith("~") and not b.get("retired")]
        self.assertEqual(len(new), 2)
        self.assertTrue(all(int(t.rsplit("-", 1)[1]) >= 100 for t in new), new)

    def test_bait_set_is_complete_unique_and_valid(self):
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d)
            names = [b["username"] for b in m["baits"]]
            self.assertEqual(len(names), len(set(names)))
            files = {b["file"] for b in m["baits"]}
            for f in files | {"manifest.json"}:
                self.assertTrue(os.path.exists(os.path.join(d, f)), f)
            sheet = next(f for f in files if f.endswith(".xlsx"))
            with zipfile.ZipFile(os.path.join(d, sheet)) as z:
                self.assertIsNone(z.testzip())
                xml = z.read("xl/worksheets/sheet1.xml").decode() + z.read("xl/worksheets/sheet2.xml").decode()
                self.assertIn("IT Support", z.read("docProps/core.xml").decode())
            for b in m["baits"]:
                if b["file"] == sheet:
                    self.assertIn(b["username"], xml)
            rdp = next(b for b in m["baits"] if b["service"] == "rdp")
            with open(os.path.join(d, rdp["file"])) as f:
                self.assertIn("10.0.5.20:3389", f.read())

    def test_baits_look_real(self):
        import re
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d)
            for b in m["baits"]:
                # No random hex tails, the classic tell of generated accounts.
                self.assertIsNone(re.search(r"[0-9a-f]{6}$", b["username"]), b["username"])
                # Files are backdated weeks or months.
                age = time.time() - os.path.getmtime(os.path.join(d, b["file"]))
                self.assertGreater(age, 30 * 86400, b["file"])

    def test_baits_point_at_each_other(self):
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d)
            rdp = next(b for b in m["baits"] if b["service"] == "rdp")["file"]
            vpn = next(b for b in m["baits"] if b["service"] == "openvpn")["file"]
            with open(os.path.join(d, vpn)) as f:
                self.assertIn("RDP file", f.read())
            eml = next(b for b in m["baits"] if b["file"].endswith(".eml"))["file"]
            with open(os.path.join(d, eml)) as f:
                self.assertIn(vpn, f.read())
            self.assertIn(rdp, next(b for b in m["baits"] if b["service"] == "openvpn")["leads_to"])

    def test_profiles(self):
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d, profile="bank")
            sheet = next(b["file"] for b in m["baits"] if b["file"].endswith(".xlsx"))
            with zipfile.ZipFile(os.path.join(d, sheet)) as z:
                self.assertIn("Core banking", z.read("xl/worksheets/sheet1.xml").decode())
            with self.assertRaises(ValueError):
                generate("10.0.5.20", d, profile="nope")
        for prof in ("it", "office", "home", "plant", "bank", "hospital"):
            with tempfile.TemporaryDirectory() as d:
                m = generate("10.0.5.20", d, profile=prof)
                self.assertEqual(m["profile"], prof)
                self.assertGreaterEqual(len(m["baits"]), 12)

    def test_rotate_keeps_old_baits_alerting(self):
        from lure.generate import rotate
        with tempfile.TemporaryDirectory() as d:
            old = generate("10.0.5.20", d)
            new = rotate(os.path.join(d, "manifest.json"))
            live = [b for b in new["baits"] if not b.get("retired")]
            retired = [b for b in new["baits"] if b.get("retired")]
            self.assertEqual(len(retired), len(old["baits"]))
            self.assertFalse({b["username"] for b in live} & {b["username"] for b in retired})
            ev = Alerter(new, out=[].append).event("http", "10.9.9.9", 1, retired[0]["username"], now=0)
            self.assertEqual((ev["severity"], ev["retired"]), ("high", True))


class ParseTest(unittest.TestCase):
    def test_rdp_cookie(self):
        self.assertEqual(parse_rdp(b"\x03\x00\x00\x2aCookie: mstshash=eng_maint_abc123\r\n"), "eng_maint_abc123")
        self.assertIsNone(parse_rdp(b"\x03\x00"))

    def test_http_basic(self):
        h = b"GET / HTTP/1.1\r\nAuthorization: Basic " + base64.b64encode(b"scada_ro_x:pw") + b"\r\n\r\n"
        self.assertEqual(parse_http(h), "scada_ro_x")
        self.assertIsNone(parse_http(b"GET / HTTP/1.1\r\n\r\n"))


class AlerterTest(unittest.TestCase):
    def setUp(self):
        self.out = []
        m = {"baits": [{"username": "u1", "file": "passwords.xlsx", "plant_on": "share"}]}
        self.a = Alerter(m, out=self.out.append, window=600, max_per_window=3)

    def test_known_bait_is_high(self):
        ev = self.a.event("http", "10.1.1.1", 5000, "u1", now=0)
        self.assertEqual(ev["severity"], "high")
        self.assertEqual(ev["bait_file"], "passwords.xlsx")

    def test_unknown_touch_is_medium(self):
        self.assertEqual(self.a.event("openvpn", "10.1.1.1", 5000, None, now=0)["severity"], "medium")

    def test_dedupe_and_rate_limit(self):
        self.assertIsNotNone(self.a.event("rdp", "10.1.1.1", 1, "u1", now=0))
        self.assertIsNone(self.a.event("rdp", "10.1.1.1", 2, "u1", now=10))
        self.assertIsNotNone(self.a.event("rdp", "10.1.1.1", 3, "u1", now=700))
        # The budget (3 per window) covers only events without a bait.
        self.a.event("rdp", "10.2.2.2", 1, None, now=701)
        self.a.event("rdp", "10.3.3.3", 1, None, now=702)
        self.a.event("rdp", "10.5.5.5", 1, None, now=702)
        self.assertIsNone(self.a.event("rdp", "10.4.4.4", 1, None, now=703))

    def test_junk_logins_cannot_hide_a_bait_login(self):
        """Regression: junk logins used to use up the shared budget so a real bait login raised no alert."""
        for i in range(25):
            self.a.event("http", "10.9.9.9", 1000 + i, f"probe{i}", now=10 + i)
        ev = self.a.event("http", "10.9.9.9", 2000, "u1", now=40)
        self.assertIsNotNone(ev)
        self.assertEqual(ev["severity"], "high")
        floods = [json.loads(x) for x in self.out if '"flood"' in x]
        self.assertEqual(len(floods), 1)
        self.assertEqual(floods[0]["severity"], "high")


class DemonstratedIntentTest(unittest.TestCase):
    def setUp(self):
        m = {"baits": [{"username": "u1", "file": "passwords.xlsx", "plant_on": "share"},
                       {"username": "u2", "file": "JUMP-SRV-01.rdp", "plant_on": "desktop"}]}
        self.a = Alerter(m, out=[].append)

    def test_http_bait_reentered_after_warning_is_flagged_once(self):
        first = self.a.event("http", "10.1.1.1", 1, "u1", now=0)
        self.assertNotIn("after_warning", first)
        again = self.a.event("http", "10.1.1.1", 2, "u1", now=5)
        self.assertTrue(again["after_warning"])
        self.assertIn("warning", again["why"])
        self.assertTrue(again["depth"]["after_warning"])
        self.assertIsNone(self.a.event("http", "10.1.1.1", 3, "u1", now=9))

    def test_other_source_is_not_after_warning(self):
        self.a.event("http", "10.1.1.1", 1, "u1", now=0)
        self.assertNotIn("after_warning", self.a.event("http", "10.9.9.9", 1, "u1", now=5))

    def test_depth_and_evidence_count_distinct_baits_per_source(self):
        self.a.event("http", "10.1.1.1", 1, "u1", now=0)
        ev = self.a.event("rdp", "10.1.1.1", 2, "u2", now=5)
        self.assertEqual(ev["depth"]["baits_used"], 2)
        self.assertEqual(ev["depth"]["order"], ["passwords.xlsx", "JUMP-SRV-01.rdp"])
        self.assertIn("cannot_conclude", ev["evidence"])
        self.assertEqual(self.a.state()["depth"]["10.1.1.1"]["baits_used"], 2)

    def test_medium_touch_has_no_depth(self):
        self.assertNotIn("depth", self.a.event("rdp", "10.1.1.1", 1, None, now=0))

    def test_http_reply_shows_warning(self):
        from lure.listen import HTTP_401
        self.assertIn(b"authorised personnel only", HTTP_401.lower())
        head, body = HTTP_401.split(b"\r\n\r\n", 1)
        self.assertIn(b"Content-Length: %d" % len(body), head)


class EndToEndTest(unittest.TestCase):
    def test_http_login_with_bait_raises_alert(self):
        out = []
        m = {"baits": [{"username": "scada_ro_e2e", "file": "passwords.xlsx", "plant_on": "share"}]}
        alerter = Alerter(m, out=out.append)
        ports = [free_port() for _ in range(3)]

        async def scenario():
            task = asyncio.create_task(run(alerter, *ports))
            await asyncio.sleep(0.2)
            r, w = await asyncio.open_connection("127.0.0.1", ports[1])
            w.write(b"GET / HTTP/1.1\r\nAuthorization: Basic " +
                    base64.b64encode(b"scada_ro_e2e:x") + b"\r\n\r\n")
            await w.drain()
            reply = await r.read(100)
            w.close()
            await asyncio.sleep(0.1)
            task.cancel()
            return reply

        reply = asyncio.run(scenario())
        self.assertIn(b"401", reply)
        ev = json.loads(out[0])
        self.assertEqual((ev["severity"], ev["username"]), ("high", "scada_ro_e2e"))


if __name__ == "__main__":
    unittest.main()


class PlacementTest(unittest.TestCase):
    def test_record_sets_location_and_alert_carries_it(self):
        from lure.generate import record
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d)
            rdp = next(b for b in m["baits"] if b["service"] == "rdp")
            sheet = next(b["file"] for b in m["baits"] if b["file"].endswith(".xlsx"))
            n_sheet = sum(1 for b in m["baits"] if b["file"] == sheet)
            path = os.path.join(d, "manifest.json")
            self.assertEqual(record(path, rdp["file"], "ENG-WS-07:Desktop"), 1)
            self.assertEqual(record(path, sheet, "\\\\files\\eng"), n_sheet)
            self.assertEqual(record(path, "nope", "x"), 0)
            with open(path) as f:
                saved = json.load(f)
            out = []
            ev = Alerter(saved, out=out.append).event("rdp", "10.1.1.1", 1, rdp["username"], now=0)
            self.assertEqual(ev["location"], "ENG-WS-07:Desktop")


class VpnPortTest(unittest.TestCase):
    def test_each_vpn_bait_gets_its_own_port(self):
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d, vpn_count=3)
            vpns = [b for b in m["baits"] if b["service"] == "openvpn"]
            self.assertEqual([b["port"] for b in vpns], [1194, 1195, 1196])
            for b in vpns:
                with open(os.path.join(d, b["file"])) as f:
                    self.assertIn(f"remote 10.0.5.20 {b['port']}", f.read())
            ev = Alerter(m, out=[].append).event("openvpn", "10.1.1.1", 1, None, now=0, local_port=1195)
            self.assertEqual((ev["severity"], ev["bait_file"]), ("high", vpns[1]["file"]))

    def test_openvpn_connection_end_to_end_names_the_file(self):
        out = []
        p_rdp, p_http, p_vpn = free_port(), free_port(), free_port()
        m = {"baits": [{"username": "vendor_sup_x", "file": "a.ovpn", "service": "openvpn",
                        "port": p_vpn, "plant_on": "jump host"}]}
        alerter = Alerter(m, out=out.append)

        async def scenario():
            task = asyncio.create_task(run(alerter, p_rdp, p_http, openvpn_ports=[p_vpn]))
            await asyncio.sleep(0.2)
            r, w = await asyncio.open_connection("127.0.0.1", p_vpn)
            w.write(b"\x00\x0e\x38")
            await w.drain()
            w.close()
            await asyncio.sleep(5.3)
            task.cancel()

        asyncio.run(scenario())
        ev = json.loads(out[0])
        self.assertEqual((ev["severity"], ev["bait_file"]), ("high", "a.ovpn"))


class DashboardTest(unittest.TestCase):
    def test_state_ack_and_csrf_guard(self):
        import urllib.request, urllib.error
        from lure.ui import serve
        with tempfile.TemporaryDirectory() as d:
            m = {"baits": [{"username": "u1", "file": "passwords.xlsx", "service": "http", "plant_on": "share"}]}
            log = os.path.join(d, "alerts.jsonl")
            a = Alerter(m, out=[].append, log=log)
            a.event("http", "10.1.1.1", 1, "u1", now=0)
            port = free_port()
            srv = serve(a, "127.0.0.1", port)
            try:
                base = f"http://127.0.0.1:{port}"
                page = urllib.request.urlopen(base + "/", timeout=5).read().decode()
                self.assertIn("Lure console", page)
                st = json.loads(urllib.request.urlopen(base + "/api/state", timeout=5).read())
                self.assertTrue(st["baits"][0]["triggered"])
                self.assertEqual(st["alerts"][0]["severity"], "high")

                alert_id = st["alerts"][0]["id"]

                def post(ctype, origin):
                    req = urllib.request.Request(base + "/api/ack", data=json.dumps({"id": alert_id}).encode(),
                                                 method="POST",
                                                 headers={"Content-Type": ctype, "Origin": origin})
                    try:
                        return urllib.request.urlopen(req, timeout=5).status
                    except urllib.error.HTTPError as e:
                        return e.code

                self.assertEqual(post("text/plain", base), 403)
                self.assertEqual(post("application/json", "https://evil.example"), 403)
                self.assertEqual(post("application/json", base), 200)
                st = json.loads(urllib.request.urlopen(base + "/api/state", timeout=5).read())
                self.assertTrue(st["alerts"][0]["acknowledged"])
            finally:
                srv.shutdown()
                srv.server_close()
            # History survives a restart through the log file.
            again = Alerter(m, out=[].append, log=log)
            self.assertEqual(len(again.history), 1)
            self.assertTrue(again.history[0]["acknowledged"])


class PathTest(unittest.TestCase):
    def test_attacker_path_in_order(self):
        m = {"baits": [{"username": "a", "file": "sheet.xlsx", "service": "http", "plant_on": "s"},
                       {"username": "b", "file": "jump.rdp", "service": "rdp", "plant_on": "d"}]}
        al = Alerter(m, out=[].append)
        al.event("http", "10.1.1.7", 1, "a", now=100)
        al.event("rdp", "10.1.1.7", 2, "b", now=200)
        path = al.state()["paths"]["10.1.1.7"]
        self.assertEqual([s["file"] for s in path], ["sheet.xlsx", "jump.rdp"])


class GitCredentialTest(unittest.TestCase):
    def test_git_credential_url_is_well_formed(self):
        from urllib.parse import urlsplit, unquote
        with tempfile.TemporaryDirectory() as d:
            for _ in range(20):
                m = generate("10.0.5.20", d)
                b = next(b for b in m["baits"] if b["file"] == ".git-credentials")
                with open(os.path.join(d, ".git-credentials")) as f:
                    u = urlsplit(f.read().strip())
                self.assertEqual((u.hostname, u.port, unquote(u.username)), ("10.0.5.20", 8080, b["username"]))


class MergeTest(unittest.TestCase):
    def test_bare_probe_folds_into_bait_use(self):
        out = []
        m = {"baits": [{"username": "u", "file": ".git-credentials", "service": "http", "plant_on": "home"}]}
        a = Alerter(m, out=out.append, merge_window=0.5)
        a.event("http", "10.2.2.2", 1, None)
        a.event("http", "10.2.2.2", 2, "u")
        time.sleep(0.8)
        self.assertEqual([json.loads(x)["severity"] for x in out], ["high"])

    def test_bare_probe_alone_still_alerts(self):
        out = []
        a = Alerter({"baits": []}, out=out.append, merge_window=0.3)
        a.event("http", "10.3.3.3", 1, None)
        time.sleep(0.6)
        self.assertEqual([json.loads(x)["severity"] for x in out], ["medium"])


    def test_unknown_login_is_never_folded_away(self):
        out = []
        m = {"baits": [{"username": "u", "file": "a.rdp", "service": "rdp", "plant_on": "desk"}]}
        a = Alerter(m, out=out.append, merge_window=0.3)
        a.event("http", "10.4.4.4", 1, "admin")
        a.event("rdp", "10.4.4.4", 2, "u")
        time.sleep(0.6)
        sev = sorted(json.loads(x)["severity"] for x in out)
        self.assertEqual(sev, ["high", "medium"])


class McpTest(unittest.TestCase):
    def test_protocol_and_tools(self):
        import io
        from lure.mcp import serve_stdio
        with tempfile.TemporaryDirectory() as d:
            man = os.path.join(d, "manifest.json")
            msgs = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lure_generate", "arguments": {"listener": "10.0.5.20"}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lure_status", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "lure_generate", "arguments": {"listener": "x"}}},
                {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "lure_baits", "arguments": {}}},
                {"jsonrpc": "2.0", "id": 7, "method": "nope"},
            ]
            out = io.StringIO()
            serve_stdio(man, stdin=io.StringIO("\n".join(json.dumps(m) for m in msgs) + "\n"), stdout=out)
            replies = {r["id"]: r for r in map(json.loads, out.getvalue().splitlines())}
            self.assertEqual(replies[1]["result"]["serverInfo"]["name"], "lure")
            self.assertNotIn(None, replies)  # the notification got no reply
            self.assertEqual(len(replies[2]["result"]["tools"]), 7)
            self.assertFalse(replies[3]["result"]["isError"])
            self.assertGreaterEqual(replies[4]["result"]["structuredContent"]["live_baits"], 14)
            self.assertTrue(replies[5]["result"]["isError"])  # refuses to overwrite a set
            baits = replies[6]["result"]["structuredContent"]["baits"]
            self.assertTrue(all("password" not in b for b in baits))
            self.assertEqual(replies[7]["error"]["code"], -32601)

    def test_2026_stateless_and_discover(self):
        from lure.mcp import Server, PROTOCOL, SUPPORTED
        with tempfile.TemporaryDirectory() as d:
            s = Server(os.path.join(d, "manifest.json"))
            k = "io.modelcontextprotocol/"
            meta = {k + "protocolVersion": PROTOCOL, k + "clientCapabilities": {}}
            r = s.handle({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": meta}})["result"]
            self.assertEqual(r["supportedVersions"], SUPPORTED)
            self.assertEqual(r["_meta"][k + "serverInfo"]["name"], "lure")
            self.assertIn("tools", r["capabilities"])
            self.assertEqual(s.handle({"jsonrpc": "2.0", "id": 2, "method": "server/discover"})["result"]["resultType"], "complete")
            r = s.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {"_meta": meta}})["result"]
            self.assertEqual(len(r["tools"]), 7)
            self.assertIn("ttlMs", r)
            bad = {k + "protocolVersion": "2099-01-01"}
            e = s.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {"_meta": bad}})["error"]
            self.assertEqual(e["code"], -32022)
            self.assertEqual(e["data"], {"supported": SUPPORTED, "requested": "2099-01-01"})
            old = s.handle({"jsonrpc": "2.0", "id": 5, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})["result"]
            self.assertEqual(old["protocolVersion"], "2025-11-25")
            old = s.handle({"jsonrpc": "2.0", "id": 6, "method": "initialize", "params": {"protocolVersion": "2099-01-01"}})["result"]
            self.assertEqual(old["protocolVersion"], "2025-11-25")
            self.assertNotIn("_meta", old)
            for junk in ([], "x", {"_meta": []}, {"_meta": "x"}):
                r = s.handle({"jsonrpc": "2.0", "id": 7, "method": "ping", "params": junk})
                self.assertEqual(r["result"], {})

    def test_alerts_and_acknowledge(self):
        import io
        from lure.mcp import Server
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d)
            u = m["baits"][0]["username"]
            a = Alerter(m, out=[].append, log=os.path.join(d, "alerts.jsonl"))
            a.event("rdp", "10.1.1.9", 1, u, now=0)
            s = Server(os.path.join(d, "manifest.json"))
            self.assertEqual(s.lure_status()["open_alerts"], 1)
            aid = s.lure_alerts(severity="high")["alerts"][0]["id"]
            s.lure_acknowledge(aid)
            self.assertEqual(s.lure_alerts(open_only=True)["matching"], 0)


class WatchTest(unittest.TestCase):
    def test_bait_username_in_real_logs(self):
        from lure.watch import Watcher
        m = {"baits": [{"username": "r.patil_adm", "file": "x.rdp", "service": "rdp", "plant_on": "desk"}]}
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "auth.log")
            with open(log, "w") as f:
                f.write("Nov  7 10:00:01 vpn sshd[1]: Failed password for alice from 10.0.0.5 port 2 ssh2\n")
            out = []
            w = Watcher(Alerter(m, out=out.append), [log])
            with open(log, "a") as f:
                f.write("Nov  7 10:00:09 vpn sshd[1]: Failed password for r.patil_adm from 10.9.8.7 port 5 ssh2\n")
                f.write("An account failed to log on. Account Name: CORP\\\\R.PATIL_ADM Source Network Address: 10.9.8.8\n")
                f.write("Failed login for r.patil_adm2 from 10.1.1.1\n")
            hits = w.poll()
            self.assertEqual([h["source"] for h in hits], ["10.9.8.7:0", "10.9.8.8:0"])
            self.assertTrue(all(h["severity"] == "high" and "real system" in h["why"] for h in hits))


class DnsTest(unittest.TestCase):
    def test_dns_bait_lookup_alerts(self):
        from lure.dnstoken import serve, parse_qname
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d, dns_zone="backup.example.com")
            b = next(b for b in m["baits"] if b["service"] == "dns")
            out = []
            a = Alerter(m, out=out.append)
            port = free_udp_port()

            def query(name):
                q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
                for part in name.split("."):
                    q += bytes([len(part)]) + part.encode()
                return q + b"\x00\x00\x01\x00\x01"

            async def scenario():
                nonlocal port
                for attempt in range(5):     # another process may take the port between picking and binding it
                    try:
                        t = await serve(a, "backup.example.com", port)
                        break
                    except SystemExit:
                        if attempt == 4:
                            raise
                        port = free_udp_port()
                loop = asyncio.get_running_loop()
                cli, _ = await loop.create_datagram_endpoint(asyncio.DatagramProtocol, remote_addr=("127.0.0.1", port))
                cli.sendto(query(f"{b['dns_label']}.backup.example.com"))
                cli.sendto(query("google.com"))
                await asyncio.sleep(0.3)
                cli.close(); t.close()

            asyncio.run(scenario())
            self.assertEqual(parse_qname(query("A.Example.com"))[1], "a.example.com")
            evs = [json.loads(x) for x in out]
            self.assertEqual(len(evs), 1)
            self.assertEqual((evs[0]["severity"], evs[0]["service"]), ("high", "dns"))


class WebhookFormatTest(unittest.TestCase):
    def test_platform_payloads(self):
        from lure.listen import webhook_payload
        ev = {"severity": "high", "bait_file": "a.rdp", "location": "WS-1", "source": "1.2.3.4:5",
              "service": "rdp", "username": "u", "time": "t", "why": "w"}
        self.assertIn("blocks", webhook_payload("https://hooks.slack.com/services/x", ev))
        self.assertEqual(webhook_payload("https://outlook.office.com/webhook/x", ev)["@type"], "MessageCard")
        self.assertIn("content", webhook_payload("https://discord.com/api/webhooks/x", ev))
        self.assertEqual(webhook_payload("https://example.com/hook", ev), ev)


class RotateFolderTest(unittest.TestCase):
    def test_rotate_moves_old_files_aside(self):
        from lure.generate import rotate
        with tempfile.TemporaryDirectory() as d:
            old = generate("10.0.5.20", d)
            old_files = {b["file"] for b in old["baits"]}
            new = rotate(os.path.join(d, "manifest.json"))
            new_files = {b["file"] for b in new["baits"] if not b.get("retired")}
            here = set(os.listdir(d)) - {"manifest.json", "retired"}
            self.assertEqual(here, new_files)
            moved = set(os.listdir(os.path.join(d, "retired", os.listdir(os.path.join(d, "retired"))[0])))
            self.assertTrue(old_files - new_files <= moved)


class PathTokenTest(unittest.TestCase):
    def test_qr_and_bookmark_baits(self):
        from lure.listen import parse_http
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", d)
            qrb = next(b for b in m["baits"] if b.get("path_token") and b["file"].endswith(".png"))
            bmb = next(b for b in m["baits"] if b["file"] == "bookmarks.html")
            with open(os.path.join(d, qrb["file"]), "rb") as f:
                self.assertEqual(f.read(8), b"\x89PNG\r\n\x1a\n")
            with open(os.path.join(d, "bookmarks.html")) as f:
                self.assertIn("/go/" + bmb["path_token"], f.read())
            req = f"GET /q/{qrb['path_token']} HTTP/1.1\r\nHost: x\r\n\r\n".encode()
            self.assertEqual(parse_http(req), qrb["username"])
            self.assertIsNone(parse_http(b"GET /index.html HTTP/1.1\r\n\r\n"))
            ev = Alerter(m, out=[].append).event("http", "10.5.5.5", 1, parse_http(req), now=0)
            self.assertEqual((ev["severity"], ev["bait_file"]), ("high", qrb["file"]))


class QrTest(unittest.TestCase):
    def test_matrix_shapes(self):
        from lure.qr import encode
        self.assertEqual(len(encode("HELLO")), 21)
        self.assertEqual(len(encode("y" * 150)), 17 + 4 * 8)
        with self.assertRaises(ValueError):
            encode("z" * 400)


class ProfileFileTest(unittest.TestCase):
    def test_gallery_profiles_work(self):
        here = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "profiles")
        for name in sorted(os.listdir(here)):
            with tempfile.TemporaryDirectory() as d:
                m = generate("10.0.5.20", d, profile=os.path.join(here, name))
                self.assertGreaterEqual(len(m["baits"]), 14, name)

    def test_bad_profile_file(self):
        with tempfile.TemporaryDirectory() as d:
            bad = os.path.join(d, "bad.json")
            with open(bad, "w") as f:
                json.dump({"systems": []}, f)
            with self.assertRaises(ValueError):
                generate("10.0.5.20", d, profile=bad)


class AwsSigningTest(unittest.TestCase):
    def test_sigv4_matches_aws_documented_example(self):
        # The IAM ListUsers example from the AWS Signature Version 4 documentation.
        import datetime
        from lure.aws import _sign
        h = _sign("GET", "iam.amazonaws.com", "us-east-1", "iam", b"",
                  {"content-type": "application/x-www-form-urlencoded; charset=utf-8"},
                  ("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", None),
                  query="Action=ListUsers&Version=2010-05-08",
                  now=datetime.datetime(2015, 8, 30, 12, 36, 0, tzinfo=datetime.timezone.utc))
        self.assertTrue(h["Authorization"].endswith(
            "Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"), h["Authorization"])


class DemoTest(unittest.TestCase):
    def test_demo_catches_the_simulated_attacker(self):
        import io, contextlib
        from lure.demo import demo
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            st = demo(open_browser=False)
        highs = [a for a in st["alerts"] if a["severity"] == "high"]
        self.assertEqual(len(highs), 4)
        self.assertEqual(len(next(iter(st["paths"].values()))), 4)


class SelfTestTest(unittest.TestCase):
    def test_fires_bait_and_sees_alert(self):
        import asyncio, io, socket, threading, time
        from lure.generate import generate
        from lure.listen import Alerter, run
        from lure.selftest import run as selftest

        def free():
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                return s.getsockname()[1]
        rdp, http, vpn = free(), free(), free()
        with tempfile.TemporaryDirectory() as d:
            generate("127.0.0.1", d, http_port=http, rdp_port=rdp, vpn_port=vpn)
            log = os.path.join(d, "alerts.jsonl")
            with open(os.path.join(d, "manifest.json")) as f:
                alerter = Alerter(json.load(f), out=lambda l: None, log=log, merge_window=8)
            loop = asyncio.new_event_loop()

            def serve():
                try:
                    loop.run_until_complete(run(alerter, rdp, http, openvpn_ports=[vpn]))
                except RuntimeError:
                    pass
            t = threading.Thread(target=serve, daemon=True)
            t.start()
            time.sleep(1)
            out = io.StringIO()
            ok = selftest(os.path.join(d, "manifest.json"), rdp=rdp, http=http, out=lambda s: out.write(s + "\n"))
            loop.call_soon_threadsafe(loop.stop)
            self.assertTrue(ok, out.getvalue())
            self.assertIn("alert written: high", out.getvalue())
            with open(log) as f:
                self.assertGreaterEqual(sum(1 for _ in f), 1)

    def test_reports_unreachable_listener(self):
        import io
        from lure.generate import generate
        from lure.selftest import run as selftest
        with tempfile.TemporaryDirectory() as d:
            generate("127.0.0.1", d)
            out = io.StringIO()
            ok = selftest(os.path.join(d, "manifest.json"), rdp=1, http=1, out=lambda s: out.write(s + "\n"))
            self.assertFalse(ok)
            self.assertIn("FAIL", out.getvalue())


class InitTest(unittest.TestCase):
    def test_init_writes_baits_and_refuses_overwrite(self):
        import io
        from lure.init import init, my_ip
        self.assertRegex(my_ip(), r"^\d+\.\d+\.\d+\.\d+$")
        with tempfile.TemporaryDirectory() as d:
            out = io.StringIO()
            m = init(os.path.join(d, "baits"), listener="10.0.0.9", out=lambda s: out.write(s + "\n"))
            self.assertEqual(m["listener"], "10.0.0.9")
            self.assertTrue(os.path.exists(os.path.join(d, "baits", "manifest.json")))
            self.assertIn("lure listen", out.getvalue())
            self.assertIn("lure test", out.getvalue())
            self.assertIsNone(init(os.path.join(d, "baits"), listener="10.0.0.9", out=lambda s: None))


class FounderFixesTest(unittest.TestCase):
    """15 Nov 2026: demo alerts looked real, alerts did not say who or how, real brand names in baits."""

    def _alerter(self, d, **kw):
        m = generate("127.0.0.1", d)
        return m, Alerter(m, out=lambda l: None, log=os.path.join(d, "alerts.jsonl"), **kw)

    def test_every_alert_says_who_what_how_next(self):
        with tempfile.TemporaryDirectory() as d:
            m, a = self._alerter(d)
            rdp = next(b for b in m["baits"] if b["service"] == "rdp")
            ev = a.event("rdp", "192.168.1.40", 5000, rdp["username"])
            x = ev["explain"]
            self.assertIn("192.168.1.40", x["who"])
            self.assertIn("own network", x["who"])
            self.assertIn(rdp["file"], x["what"])
            self.assertIn("Remote Desktop", x["how"])
            self.assertTrue(x["next"])
            self.assertIn("this computer", a.event("http", "127.0.0.1", 1, None)["explain"]["who"].lower())

    def test_demo_alerts_are_marked_and_say_nothing_real_happened(self):
        with tempfile.TemporaryDirectory() as d:
            m, a = self._alerter(d, demo=True)
            ev = a.event("rdp", "127.0.0.1", 1, m["baits"][0]["username"])
            self.assertTrue(ev["demo"])
            self.assertIn("demo", ev["explain"]["next"][0].lower())
            st = a.state()
            self.assertTrue(st["demo"])
            self.assertTrue(st["incidents"][0]["demo"])

    def test_one_incident_per_source_and_one_click_handles_it(self):
        with tempfile.TemporaryDirectory() as d:
            m, a = self._alerter(d)
            users = [b["username"] for b in m["baits"] if b["service"] == "http" and not b["username"].startswith("~")]
            for i, u in enumerate(users[:3]):
                a.event("http", "10.0.0.7", 100 + i, u)
            a.event("http", "10.0.0.8", 1, users[3])
            inc = a.state()["incidents"]
            self.assertEqual(len(inc), 2)
            big = next(i for i in inc if i["source"] == "10.0.0.7")
            self.assertEqual(len(big["steps"]), 3)
            self.assertTrue(a.acknowledge(big["ids"]))
            inc = a.state()["incidents"]
            self.assertFalse(inc[0]["handled"])
            self.assertTrue(next(i for i in inc if i["source"] == "10.0.0.7")["handled"])

    def test_bait_files_are_grouped(self):
        with tempfile.TemporaryDirectory() as d:
            m, a = self._alerter(d)
            files = a.state()["files"]
            self.assertEqual(len(files), len({b["file"] for b in m["baits"]}))
            sheet = next(f for f in files if f["file"].endswith(".xlsx"))
            self.assertGreater(sheet["logins"], 1)

    def test_no_real_company_names_in_any_profile(self):
        import glob
        from lure.generate import PROFILES
        brands = ["infosys", "tcs", "wipro", "accenture", "airtel", "jio", "siemens", "abb", "honeywell", "schneider",
                  "zoho", "freshworks", "hcl", "finacle", "fis", "temenos", "ncr", "philips", "ge healthcare", "agfa",
                  "lexisnexis", "pine labs", "shopify", "fedena", "manupatra", "scc online", "tata"]
        vendors = [v for p in PROFILES.values() for v in p["vendors"]]
        for f in glob.glob(os.path.join(os.path.dirname(__file__), "..", "profiles", "*.json")):
            with open(f) as fh:
                vendors += json.load(fh)["vendors"]
        for v in vendors:
            self.assertNotIn(v.lower().split()[0], brands, v)
            self.assertNotIn(v.lower(), brands, v)

    def test_home_profile_writes_a_plain_notes_file_not_a_spreadsheet(self):
        with tempfile.TemporaryDirectory() as d:
            m = generate("192.168.1.2", d, profile="home")
            files = {b["file"] for b in m["baits"]}
            self.assertFalse(any(f.endswith(".xlsx") for f in files))
            note = next(f for f in files if f.endswith(".txt"))
            with open(os.path.join(d, note)) as fh:
                text = fh.read()
            for b in m["baits"]:
                if b["file"] == note and not b.get("dns_label"):
                    self.assertIn(b["username"], text)

    def test_rotate_keeps_custom_ports(self):
        from lure.generate import rotate
        with tempfile.TemporaryDirectory() as d:
            generate("10.0.0.2", d, rdp_port=13389, http_port=8081)
            m = rotate(os.path.join(d, "manifest.json"))
            self.assertEqual(m["ports"], {"http": 8081, "rdp": 13389})

    def test_ntfy_gets_a_readable_message(self):
        from lure.listen import _ntfy, webhook_payload
        ev = {"severity": "high", "bait_file": "a.rdp", "source": "10.0.0.9:5", "service": "rdp", "username": "u", "time": "t"}
        self.assertEqual(_ntfy("https://ntfy.sh/my-secret-topic"), ("https://ntfy.sh/", "my-secret-topic"))
        body = webhook_payload("https://ntfy.sh/my-secret-topic", ev)
        self.assertEqual(body["topic"], "my-secret-topic")
        self.assertIn("Who:", body["message"])
        self.assertIsNone(_ntfy("https://example.com/hook"))

    def test_desktop_popup_command_per_platform(self):
        from unittest import mock
        from lure import notify
        seen, envs = [], []
        for plat in ("win32", "darwin", "linux"):
            with mock.patch.object(notify.sys, "platform", plat), mock.patch.object(notify.shutil, "which", return_value="/usr/bin/notify-send"):
                self.assertTrue(notify.desktop("Lure: Bait used", "It's from 10.0.0.9",
                                               run=lambda c, **k: (seen.append(c), envs.append(k.get("env")))))
        self.assertEqual(seen[0][0], "powershell")
        # The alert text must never be inside the PowerShell script, only in the environment.
        self.assertNotIn("It's from", seen[0][-1])
        self.assertEqual(envs[0]["LURE_TOAST_BODY"], "It's from 10.0.0.9")
        self.assertEqual(seen[1][0], "osascript")
        self.assertEqual(seen[2][0], "notify-send")

    def test_desktop_popup_text_cannot_inject_powershell(self):
        """Regression: curly quotes (U+2018/U+2019) used to end the PowerShell string and run commands."""
        import shutil, tempfile, unittest
        from lure import notify
        if sys.platform != "win32" or not shutil.which("powershell"):
            raise unittest.SkipTest("needs Windows PowerShell")
        marker = os.path.join(tempfile.mkdtemp(), "injected.txt")
        os.environ["LURE_TEST_MARKER"] = marker
        try:
            # No ASCII quotes in the payload, so the old escaping (doubling ') cannot neutralise it.
            payload = "x’; Set-Content -Path $env:LURE_TEST_MARKER -Value pwned; ’"
            for text in (payload, payload.replace("’", "‘")):
                notify.desktop("Lure: " + text, "Unknown login " + text)
        finally:
            os.environ.pop("LURE_TEST_MARKER", None)
        self.assertFalse(os.path.exists(marker), "alert text was executed as PowerShell")

    def test_email_needs_app_password_and_sends(self):
        from unittest import mock
        from lure import notify
        cfg = {"to": "me@gmail.com", "user": "me@gmail.com", "host": "smtp.gmail.com", "port": 587}
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(OSError):
                notify.email(cfg, "s", "b")
        sent = []

        class FakeSMTP:
            def __init__(self, *a, **k): pass
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def starttls(self): pass
            def login(self, u, p): sent.append(("login", u, p))
            def send_message(self, m): sent.append(("msg", m["To"], m["Subject"]))
        with mock.patch.dict(os.environ, {"LURE_SMTP_PASSWORD": "app-pw"}):
            notify.email(cfg, "Lure alert", "body", smtp=FakeSMTP)
        self.assertEqual(sent, [("login", "me@gmail.com", "app-pw"), ("msg", "me@gmail.com", "Lure alert")])

    def test_notify_config_lives_outside_the_bait_folder(self):
        from lure import notify
        with tempfile.TemporaryDirectory() as d:
            p = notify.save_config({"desktop": True}, os.path.join(d, "cfg", "notify.json"))
            self.assertEqual(notify.load_config(p), {"desktop": True})
        self.assertNotIn("baits", notify.config_path())

    def test_init_asks_home_or_work_and_how_to_be_told(self):
        from lure.init import init
        answers = iter(["home", "2"])
        with tempfile.TemporaryDirectory() as d:
            cfg = os.path.join(d, "notify.json")
            m = init(os.path.join(d, "baits"), listener="10.0.0.9", out=lambda s: None,
                     ask=lambda q: next(answers), notify_path=cfg)
            self.assertEqual(m["profile"], "home")
            with open(cfg) as f:
                self.assertEqual(json.load(f), {"desktop": True})


class UpdateTest(unittest.TestCase):
    def test_version_order(self):
        from lure.update import parse
        order = ["0.1.0a1", "0.1.0b2", "0.1.0b3", "0.1.0rc1", "0.1.0", "0.1.1", "0.2.0"]
        self.assertEqual(sorted(order, key=parse), order)
        self.assertIsNone(parse("not-a-version"))

    def test_offers_only_newer_and_respects_prerelease_choice(self):
        from lure.update import newest
        rel = {"0.1.0b2": [{}], "0.1.0b3": [{}], "0.1.0b4": [{"yanked": True}], "0.0.9": [{}]}
        self.assertEqual(newest(rel, "0.1.0b2"), "0.1.0b3")
        self.assertIsNone(newest(rel, "0.1.0b3"))
        self.assertIsNone(newest({"0.2.0b1": [{}]}, "0.1.0"))
        self.assertEqual(newest({"0.2.0": [{}]}, "0.1.0"), "0.2.0")

    def test_nothing_installs_without_yes(self):
        from lure import update
        data = {"releases": {"9.9.9": [{}]}}
        installs = []
        out = []
        fetch = lambda url: data if "pypi" in url else {"body": "Fixed the dashboard."}
        code = update.run(ask=lambda q: "no", out=out.append, fetch=fetch, install=lambda c: installs.append(c) or 0)
        self.assertEqual(code, 0)
        self.assertEqual(installs, [])
        self.assertIn("Fixed the dashboard.", "\n".join(out))

    def test_yes_installs_the_exact_version(self):
        from unittest import mock
        from lure import update
        installs = []
        fetch = lambda url: {"releases": {"9.9.9": [{}]}} if "pypi" in url else {"body": "x"}
        with mock.patch.object(update, "__file__", "/usr/lib/python3/site-packages/lure/update.py"):
            update.run(ask=lambda q: "yes", out=lambda s: None, fetch=fetch, install=lambda c: installs.append(c) or 0)
        self.assertEqual(installs[0][-1], "silentmesh-lure==9.9.9")

    def test_daily_check_is_cached_and_can_be_turned_off(self):
        from unittest import mock
        from lure import update
        calls = []
        fetch = lambda url: calls.append(url) or {"releases": {"9.9.9": [{}]}}
        with tempfile.TemporaryDirectory() as d:
            c = os.path.join(d, "u.json")
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(update.check(fetch, now=1000, cache=c), "9.9.9")
                self.assertEqual(update.check(fetch, now=2000, cache=c), "9.9.9")
                self.assertEqual(len(calls), 1)
            with mock.patch.dict(os.environ, {"LURE_NO_UPDATE_CHECK": "1"}):
                self.assertIsNone(update.check(fetch, now=999999, cache=c))
            self.assertIsNone(update.check(lambda u: 1 / 0, now=10 ** 9, cache=os.path.join(d, "x.json")))


class ConsoleTest(unittest.TestCase):
    def test_test_now_endpoint_runs_the_tester_and_refuses_cross_site(self):
        import threading, urllib.request
        from lure.ui import serve
        with tempfile.TemporaryDirectory() as d:
            m = generate("127.0.0.1", d)
            a = Alerter(m, out=lambda l: None)
            fired = threading.Event()
            port = free_port()
            srv = serve(a, "127.0.0.1", port, tester=fired.set)
            try:
                def post(origin):
                    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/test", data=b"{}", method="POST",
                                                 headers={"Content-Type": "application/json", "Origin": origin})
                    try:
                        return urllib.request.urlopen(req, timeout=3).status
                    except urllib.error.HTTPError as e:
                        return e.code
                self.assertEqual(post("http://evil.example"), 403)
                self.assertFalse(fired.is_set())
                self.assertEqual(post(f"http://127.0.0.1:{port}"), 200)
                self.assertTrue(fired.wait(3))
                page = urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3).read().decode()
                self.assertIn("Run test", page)
                self.assertIn("Live feed", page)
                self.assertIn("why this was flagged", page)
                self.assertIn("cannot tell you", page)
            finally:
                srv.shutdown()


class FontsTest(unittest.TestCase):
    def test_bundled_fonts_are_served_and_nothing_else(self):
        import urllib.request, urllib.error
        from lure.ui import serve, FONTS
        a = Alerter({"baits": []}, out=lambda l: None)
        port = free_port()
        srv = serve(a, "127.0.0.1", port)
        try:
            base = f"http://127.0.0.1:{port}"
            for name in FONTS:
                r = urllib.request.urlopen(base + "/fonts/" + name, timeout=5)
                self.assertEqual(r.status, 200)
                self.assertEqual(r.headers["Content-Type"], "font/woff2")
                self.assertEqual(r.read()[:4], b"wOF2")
            for bad in ("/fonts/nope.woff2", "/fonts/../ui.py", "/fonts/..%2Fui.py", "/fonts/", "/fonts/OFL.txt"):
                try:
                    code = urllib.request.urlopen(base + bad, timeout=5).status
                except urllib.error.HTTPError as e:
                    code = e.code
                self.assertEqual(code, 404, bad)
            r = urllib.request.urlopen(base + "/", timeout=5)
            self.assertIn("font-src 'self'", r.headers["Content-Security-Policy"])
            page = r.read().decode()
            self.assertNotIn("googleapis", page)
            self.assertNotIn("\u2014", page)
        finally:
            srv.shutdown()


class AwsTagTest(unittest.TestCase):
    def test_bait_user_tag_passes_iam_pattern(self):
        import re
        src = open(os.path.join(os.path.dirname(__file__), "..", "lure", "aws.py")).read()
        value = re.search(r'"Tags\.member\.1\.Value": "([^"]+)"', src).group(1)
        self.assertRegex(value, r"^[\w\s.:/=+\-@]{0,256}$")


class McpToolDescriptionTest(unittest.TestCase):
    def test_every_tool_declares_behaviour_annotations(self):
        from lure.mcp import TOOLS
        for t in TOOLS:
            a = t["annotations"]
            self.assertEqual(set(a), {"title", "readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"},
                             t["name"])
            self.assertTrue(a["title"] and a["title"] == t["title"], t["name"])
            self.assertFalse(a["openWorldHint"], t["name"])
            if a["readOnlyHint"]:
                self.assertFalse(a["destructiveHint"], t["name"])

    def test_every_parameter_is_described_and_every_tool_says_what_it_returns(self):
        """Directory graders (Glama TDQS) and agents need the parameter meaning, the result and the side
        effects in the definition itself."""
        from lure.mcp import TOOLS
        for t in TOOLS:
            for name, prop in t["inputSchema"]["properties"].items():
                self.assertTrue(prop.get("description"), f"{t['name']}.{name} has no description")
            self.assertIn("Returns", t["description"], t["name"])
            self.assertIn("outputSchema", t, t["name"])
            if not t["annotations"]["readOnlyHint"]:
                self.assertRegex(t["description"], r"[Ee]rror|refuses|[Nn]ot reversible", t["name"])

    def test_results_match_the_declared_output_schemas(self):
        import io
        from lure.mcp import TOOLS, serve_stdio
        with tempfile.TemporaryDirectory() as d:
            mp = os.path.join(d, "manifest.json")
            calls = [("lure_generate", {"listener": "10.0.5.20"}), ("lure_status", {}), ("lure_baits", {}),
                     ("lure_alerts", {}), ("lure_record", {"bait": "passwords.csv", "location": "WS-1:C:\\x"}),
                     ("lure_rotate", {})]
            msgs = [{"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": {"name": n, "arguments": a}}
                    for i, (n, a) in enumerate(calls, 1)]
            out = io.StringIO()
            serve_stdio(mp, stdin=io.StringIO("\n".join(map(json.dumps, msgs))), stdout=out)
            schemas = {t["name"]: t["outputSchema"] for t in TOOLS}
            for (name, _), line in zip(calls, out.getvalue().splitlines()):
                res = json.loads(line)["result"]
                self.assertFalse(res["isError"], (name, res))
                data = res["structuredContent"]
                for key in schemas[name].get("required", []):
                    self.assertIn(key, data, name)


class TelemetryTest(unittest.TestCase):
    def test_off_without_key_and_when_opted_out(self):
        from unittest import mock
        from lure import telemetry
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(telemetry, "BUILTIN_KEY", ""):
            self.assertFalse(telemetry.enabled())
        with mock.patch.dict(os.environ, {"LURE_POSTHOG_KEY": "phc_x", "LURE_NO_TELEMETRY": "1"}, clear=True):
            self.assertFalse(telemetry.enabled())
        with mock.patch.dict(os.environ, {"LURE_POSTHOG_KEY": "phc_x", "DO_NOT_TRACK": "1"}, clear=True):
            self.assertFalse(telemetry.enabled())
        with mock.patch.dict(os.environ, {"LURE_POSTHOG_KEY": "phc_x"}, clear=True):
            self.assertTrue(telemetry.enabled())

    def test_payload_never_carries_private_fields(self):
        from unittest import mock
        from lure import telemetry
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"LURE_POSTHOG_KEY": "phc_x", "XDG_CONFIG_HOME": d, "APPDATA": d}, clear=True):
            body = telemetry.payload("alert", {"severity": "high", "service": "rdp", "demo": False,
                                               "source": "10.0.0.9:5", "username": "a.patil_adm", "bait_file": "x.rdp",
                                               "webhook": "https://hooks.slack.com/x"})
            props = body["properties"]
            for k in ("source", "username", "bait_file", "webhook"):
                self.assertNotIn(k, props)
            self.assertEqual(props["severity"], "high")
            self.assertEqual(body["event"], "lure_alert")
            self.assertRegex(body["distinct_id"], r"^[0-9a-f-]{36}$")
            self.assertEqual(telemetry.install_id(), body["distinct_id"])

    def test_send_posts_once_and_swallows_errors(self):
        from unittest import mock
        from lure import telemetry
        sent = []
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"LURE_POSTHOG_KEY": "phc_x", "XDG_CONFIG_HOME": d, "APPDATA": d}, clear=True):
            telemetry.send("command", {"command": "demo"}, post=sent.append, wait=True)
            telemetry.send("command", {"command": "demo"}, post=lambda b: 1 / 0, wait=True)
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["properties"]["command"], "demo")

    def test_notice_shows_once(self):
        from unittest import mock
        from lure import telemetry
        shown = []
        with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {"LURE_POSTHOG_KEY": "phc_x", "XDG_CONFIG_HOME": d, "APPDATA": d}, clear=True):
            telemetry.notice(shown.append)
            telemetry.notice(shown.append)
        self.assertEqual(len(shown), 1)
        self.assertIn("LURE_NO_TELEMETRY", shown[0])


class HeartbeatTest(unittest.TestCase):
    def test_heartbeat_says_quiet_or_counts_new_bait_use(self):
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.0.5", d)
            a = Alerter(m, out=lambda l: None)
            title, text = a.heartbeat(started=True, now=1000)
            self.assertEqual(title, "Lure is listening")
            title, text = a.heartbeat(now=2000)
            self.assertIn("All quiet", text)
            a.event("rdp", "10.0.0.7", 1, next(b for b in m["baits"] if b["service"] == "rdp")["username"])
            title, text = a.heartbeat()
            self.assertIn("1 bait login(s)", text)

    def test_heartbeat_payload_shapes(self):
        from lure.listen import text_payload
        self.assertIn("Lure", text_payload("https://hooks.slack.com/services/x", "Lure", "ok")["text"])
        self.assertEqual(text_payload("https://ntfy.sh/topic-x", "Lure", "ok")["topic"], "topic-x")
        self.assertEqual(text_payload("https://example.com/hook", "Lure", "ok")["type"], "heartbeat")


class EmailDomainTest(unittest.TestCase):
    def test_bait_email_uses_given_domain_and_rotate_keeps_it(self):
        from lure.generate import rotate
        with tempfile.TemporaryDirectory() as d:
            generate("10.0.0.2", d, email_domain="acme.co.in")
            eml = next(f for f in os.listdir(d) if f.endswith(".eml"))
            with open(os.path.join(d, eml)) as f:
                text = f.read()
            self.assertIn("@acme.co.in", text)
            self.assertNotIn("-it.local", text)
            self.assertNotIn(".example", text)
            m = rotate(os.path.join(d, "manifest.json"))
            self.assertEqual(m["email_domain"], "acme.co.in")

    def test_default_domain_has_no_profile_echo(self):
        with tempfile.TemporaryDirectory() as d:
            generate("10.0.0.2", d, profile="plant")
            eml = next(f for f in os.listdir(d) if f.endswith(".eml"))
            with open(os.path.join(d, eml)) as f:
                self.assertNotIn("plant-it", f.read())


class ReviewFixesTest(unittest.TestCase):
    def test_telemetry_send_never_raises_even_if_config_dir_breaks(self):
        from unittest import mock
        from lure import telemetry
        with mock.patch.dict(os.environ, {"LURE_POSTHOG_KEY": "phc_x"}, clear=True), \
                mock.patch.object(telemetry, "_dir", side_effect=KeyError("HOME")):
            telemetry.send("command", {"command": "demo"}, post=lambda b: None, wait=True)
            telemetry.notice(lambda m: None)

    def test_heartbeat_survives_odd_times_and_bad_webhook(self):
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.0.5", d)
            a = Alerter(m, out=lambda l: None, webhook="not a url")
            a.history.append({"severity": "high", "time": "2026-11-16T10:00:00Z"})
            a.history.append({"severity": "high"})
            a.heartbeat(started=True, every_days=3)
            title, text = a.heartbeat()
            self.assertIn("still listening", title)

    def test_start_message_states_the_real_interval(self):
        with tempfile.TemporaryDirectory() as d:
            a = Alerter(generate("10.0.0.5", d), out=lambda l: None)
            self.assertIn("every 3 day(s)", a.heartbeat(started=True, every_days=3)[1])
            self.assertIn("every week", a.heartbeat(started=True)[1])


class FloodAlertTest(unittest.TestCase):
    def test_flood_alert_does_not_pollute_attacker_paths(self):
        m = {"baits": [{"username": "u1", "file": "passwords.xlsx", "plant_on": "share"}]}
        out = []
        a = Alerter(m, out=out.append, window=600, max_per_window=2)
        for i in range(5):
            a.event("http", "10.9.9.9", 1000 + i, f"probe{i}", now=10 + i)
        a.event("http", "10.9.9.9", 2000, "u1", now=40)
        st = a.state()
        self.assertEqual([s["file"] for s in st["paths"]["10.9.9.9"]], ["passwords.xlsx"])
        self.assertEqual(st["depth"]["10.9.9.9"]["baits_used"], 1)
        self.assertTrue(any(x["service"] == "flood" for x in st["alerts"]))
        self.assertIn("burst", explain_flood_text(st))


def explain_flood_text(state):
    return next(x["explain"]["what"] for x in state["alerts"] if x["service"] == "flood")


class BackgroundDeliveryTest(unittest.TestCase):
    """Regression: webhook, email, popup and syslog used to run inside the connection handler."""

    def _slow_server(self, delay):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        got = []

        class H(BaseHTTPRequestHandler):
            def do_POST(self):
                got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                time.sleep(delay)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}/hook", got

    def test_slow_webhook_does_not_hold_up_the_listener(self):
        url, got = self._slow_server(delay=3)
        m = {"baits": [{"username": "u1", "file": "passwords.xlsx", "plant_on": "share"}]}
        a = Alerter(m, out=lambda l: None, webhook=url)
        t0 = time.time()
        self.assertIsNotNone(a.event("http", "10.1.1.1", 1, "u1"))
        self.assertIsNotNone(a.event("http", "10.2.2.2", 1, "u1"))
        # Old code waited about 6 s here (two 3 s webhooks); 2 s leaves room for a busy machine.
        self.assertLess(time.time() - t0, 2.0, "event() waited for the webhook")
        self.assertTrue(a.flush(timeout=15))
        self.assertEqual(len(got), 2)

    def test_bad_syslog_and_webhook_settings_never_raise(self):
        m = {"baits": [{"username": "u1", "file": "passwords.xlsx", "plant_on": "share"}]}
        out = []
        a = Alerter(m, out=out.append, webhook="not a url", syslog="no-such-host.invalid:notaport")
        self.assertIsNotNone(a.event("http", "10.1.1.1", 1, "u1"))
        self.assertTrue(a.flush(timeout=15))
        errors = [json.loads(x)["error"] for x in out if '"error"' in x]
        self.assertTrue(any("webhook failed" in e for e in errors))
        self.assertTrue(any("syslog failed" in e for e in errors))


class ChatInjectionTest(unittest.TestCase):
    """Regression: attacker-chosen login names went into chat alerts as live markup."""

    def setUp(self):
        m = {"baits": [{"username": "u1", "file": "passwords.xlsx", "plant_on": "share"}]}
        self.a = Alerter(m, out=lambda l: None)
        evil = "<!channel> <https://evil.example/reset|Reset your password> @everyone [Reset](https://evil.example)"
        self.ev = self.a.event("http", "10.1.1.1", 1, evil + "x" * 3000)

    def test_slack_has_no_live_links_or_mentions(self):
        from lure.listen import webhook_payload
        p = webhook_payload("https://hooks.slack.com/services/T/B/x", self.ev)
        self.assertNotIn("<!channel>", p["text"])
        self.assertNotIn("<https://evil", p["text"])
        self.assertIn("&lt;!channel&gt;", p["text"])
        self.assertLess(len(p["text"]), 2500)

    def test_discord_never_pings(self):
        from lure.listen import webhook_payload
        p = webhook_payload("https://discord.com/api/webhooks/1/x", self.ev)
        self.assertEqual(p["allowed_mentions"], {"parse": []})

    def test_teams_markdown_is_escaped(self):
        from lure.listen import webhook_payload
        p = webhook_payload("https://example.webhook.office.com/x", self.ev)
        user = next(f["value"] for f in p["sections"][0]["facts"] if f["name"] == "Username")
        self.assertNotIn("[Reset](", user)
        self.assertIn(r"\[Reset\]", user)


class HttpLoginFormatsTest(unittest.TestCase):
    """Regression: only 'Authorization: Basic' was recognised, so other login styles were just 'medium'."""

    def req(self, head, body=b""):
        return head.replace(b"\n", b"\r\n") + b"\r\n" + body

    def test_formats(self):
        b64 = base64.b64encode(b"nas.admin_rw:x")
        cases = {
            "basic": self.req(b"GET / HTTP/1.1\nAuthorization:  basic   " + b64 + b"\n"),
            "form": self.req(b"POST /login HTTP/1.1\nContent-Type: application/x-www-form-urlencoded\n",
                             b"username=nas.admin_rw&password=x"),
            "json": self.req(b"POST /api/login HTTP/1.1\nContent-Type: application/json\n",
                             b'{"email": "nas.admin_rw", "password": "x"}'),
            "nested json": self.req(b"POST /api HTTP/1.1\nContent-Type: application/json\n",
                                    b'{"credentials": {"login": "nas.admin_rw", "pass": "x"}}'),
            "digest": self.req(b'GET / HTTP/1.1\nAuthorization: Digest realm="x", username="nas.admin_rw", nonce="1"\n'),
            "query": self.req(b"GET /login?user=nas.admin_rw&pw=x HTTP/1.1\n"),
        }
        for name, data in cases.items():
            self.assertEqual(parse_http(data), "nas.admin_rw", name)

    def test_basic_in_body_is_not_a_header(self):
        data = self.req(b"POST /x HTTP/1.1\nContent-Type: text/plain\n", b"Authorization: Basic " + base64.b64encode(b"u1:x"))
        self.assertIsNone(parse_http(data))

    def test_padded_and_split_requests_reach_the_parser(self):
        from lure.listen import _serve, HTTP_401
        m = {"baits": [{"username": "nas.admin_rw", "file": "passwords.csv", "plant_on": "share"}]}
        a = Alerter(m, out=lambda l: None)
        b64 = base64.b64encode(b"nas.admin_rw:x")

        async def scenario():
            srv = await _serve(a, "http", 0, parse_http, HTTP_401)
            port = srv.sockets[0].getsockname()[1]
            padded = b"GET / HTTP/1.1\r\nCookie: " + b"a" * 6000 + b"\r\nAuthorization: Basic " + b64 + b"\r\n\r\n"
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(padded)
            await w.drain()
            await r.read()
            w.close()
            r, w = await asyncio.open_connection("127.0.0.1", port + 0)
            for piece in (b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n",
                          b"Content-Length: 30\r\n\r\n", b"username=nas.admin_rw&", b"password=x"):
                w.write(piece)
                await w.drain()
                await asyncio.sleep(0.1)
            await r.read()
            w.close()
            srv.close()

        asyncio.run(scenario())
        highs = [h for h in a.history if h["severity"] == "high"]
        self.assertEqual(len(highs), 2)


class CorruptLogTest(unittest.TestCase):
    def test_a_corrupt_line_does_not_stop_start_up(self):
        """Regression: one unreadable line in alerts.jsonl raised at start and Lure would not run."""
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "alerts.jsonl")
            with open(log, "w") as f:
                f.write(json.dumps({"severity": "high", "id": 1}) + "\n{not json\n[1, 2]\n")
            out = []
            a = Alerter({"baits": []}, out=out.append, log=log)
            self.assertEqual(len(a.history), 1)
            self.assertEqual(a.repaired, 2)
            self.assertTrue(os.path.exists(log + ".corrupt"))
            # The log itself is never rewritten (other processes may be appending to it).
            with open(log) as f:
                self.assertEqual(len([l for l in f if l.strip()]), 3)
            self.assertTrue(any("unreadable" in x for x in out))
            # A second start does not copy the same bad lines out again.
            Alerter({"baits": []}, out=[].append, log=log)
            with open(log + ".corrupt") as f:
                self.assertEqual(len([l for l in f if l.strip()]), 2)


class SharedAlertLogTest(unittest.TestCase):
    """Regression: per-process ids collided and acknowledging rewrote the file, erasing other processes' alerts."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.log = os.path.join(self.d, "alerts.jsonl")
        self.m = {"baits": [{"username": "u1", "file": "a.csv", "plant_on": "x"},
                            {"username": "u2", "file": "b.csv", "plant_on": "y"}]}

    def test_two_processes_share_one_log_without_losing_alerts(self):
        listener = Alerter(self.m, out=[].append, log=self.log)
        watcher = Alerter(self.m, out=[].append, log=self.log)      # e.g. `lure watch` in another process
        listener.event("http", "10.1.1.1", 1, "u1")
        watcher.event("log:auth", "10.2.2.2", 1, "u2")
        ids = [e["id"] for e in listener.history] + [e["id"] for e in watcher.history]
        self.assertEqual(len(set(ids)), 2, "alert ids collided")
        # The dashboard (listener) sees the watcher's alert without a restart.
        self.assertEqual(len(listener.state()["alerts"]), 2)
        # Acknowledging in the listener keeps the watcher's line in the file.
        listener.acknowledge(listener.history[0]["id"])
        from lure.alertlog import read
        alerts = read(self.log)
        self.assertEqual(len(alerts), 2)
        self.assertEqual(sum(1 for a in alerts if a.get("acknowledged")), 1)

    def test_mcp_acknowledge_appends(self):
        from lure.alertlog import read
        from lure.mcp import Server
        a = Alerter(self.m, out=[].append, log=self.log)
        a.event("http", "10.1.1.1", 1, "u1")
        manifest = os.path.join(self.d, "manifest.json")
        with open(manifest, "w") as f:
            json.dump(self.m, f)
        s = Server(manifest, self.log)
        s.lure_acknowledge(a.history[0]["id"])
        a.event("http", "10.3.3.3", 1, "u2")                      # written after the MCP acknowledgement
        alerts = read(self.log)
        self.assertEqual(len(alerts), 2)
        self.assertTrue(alerts[0]["acknowledged"])
        self.assertFalse(alerts[1].get("acknowledged"))


class ConcurrencyTest(unittest.TestCase):
    def test_many_threads_never_exceed_the_budget_or_lose_bait_alerts(self):
        import threading
        m = {"baits": [{"username": f"b{i}", "file": "f.csv", "plant_on": "x"} for i in range(50)]}
        out = []
        a = Alerter(m, out=out.append, window=600, max_per_window=20)

        def junk(n):
            for i in range(50):
                a.event("http", f"10.{n}.0.{i}", 1, f"junk{n}_{i}", now=100)

        def baits():
            for i in range(50):
                a.event("http", "10.99.0.1", i, f"b{i}", now=100)

        ts = [threading.Thread(target=junk, args=(n,)) for n in range(8)] + [threading.Thread(target=baits)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        mediums = sum(1 for h in a.history if h["severity"] == "medium")
        baits_seen = sum(1 for h in a.history if h["severity"] == "high" and h.get("bait_file"))
        floods = sum(1 for h in a.history if h.get("service") == "flood")
        self.assertEqual(mediums, 20)
        self.assertEqual(baits_seen, 50)
        self.assertEqual(floods, 1)


class TamperAlarmTest(unittest.TestCase):
    def test_check_in_pings_url_and_writes_file(self):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from lure import alive
        hits = []

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "alive.json")
            ok = alive.beat(f"http://127.0.0.1:{srv.server_address[1]}/ping/abc", path, {"alerts": 3})
            self.assertTrue(ok)
            self.assertEqual(hits, ["/ping/abc"])
            with open(path) as f:
                self.assertEqual(json.load(f)["alerts"], 3)

    def test_failures_are_reported_not_raised(self):
        from lure import alive
        out = []
        self.assertFalse(alive.beat("not a url", os.path.join("no", "such", "dir", "a.json"), out=out.append))
        self.assertEqual(len(out), 2)

    def test_loop_keeps_checking_in(self):
        import threading
        from lure import alive
        calls = []
        sleeps = []
        stop = threading.Event()

        def fake_sleep(s):
            sleeps.append(s)
            if len(sleeps) > 3:
                stop.set()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "alive.json")
            t = alive.start(None, path, every_minutes=2, info=lambda: calls.append(1) or {}, sleep=fake_sleep,
                            stop=stop)
            t.join(timeout=5)
        self.assertEqual(sleeps[0], 120)
        self.assertGreaterEqual(len(calls), 3)


class RepeatAttemptsTest(unittest.TestCase):
    """Regression: repeat bait uses from one address vanished for 10 minutes (a second intruder behind NAT too)."""

    def test_repeats_are_recorded_but_not_notified(self):
        out = []
        m = {"baits": [{"username": "u1", "file": "a.csv", "plant_on": "x"}]}
        a = Alerter(m, out=out.append, window=600)
        for i in range(5):
            a.event("rdp", "10.1.1.1", 100 + i, "u1", now=10 + i)
        notified = [json.loads(x) for x in out if x.startswith("{") and '"severity"' in x]
        self.assertEqual(len(notified), 1)                       # one notification ...
        self.assertEqual(len(a.history), 5)                      # ... but every attempt is on record
        self.assertEqual([e.get("repeat") for e in a.history], [None, 1, 2, 3, 4])
        self.assertEqual(a.state()["depth"]["10.1.1.1"]["attempts"], 5)

    def test_repeat_logging_is_capped(self):
        m = {"baits": [{"username": "u1", "file": "a.csv", "plant_on": "x"}]}
        a = Alerter(m, out=[].append, window=600)
        for i in range(Alerter.MAX_REPEATS_LOGGED + 30):
            a.event("rdp", "10.1.1.1", i, "u1", now=10)
        self.assertEqual(len(a.history), Alerter.MAX_REPEATS_LOGGED + 1)

    def test_new_window_notifies_again(self):
        out = []
        m = {"baits": [{"username": "u1", "file": "a.csv", "plant_on": "x"}]}
        a = Alerter(m, out=out.append, window=600)
        a.event("rdp", "10.1.1.1", 1, "u1", now=0)
        a.event("rdp", "10.1.1.1", 2, "u1", now=10)
        a.event("rdp", "10.1.1.1", 3, "u1", now=700)
        self.assertEqual(sum(1 for x in out if '"severity"' in x), 2)


class ReloadAfterRotateTest(unittest.TestCase):
    """Regression: after `lure rotate` a running listener still knew only the old baits until restarted."""

    def test_running_listener_picks_up_rotated_baits(self):
        import threading
        from lure.generate import rotate
        from lure.listen import watch_manifest
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.0.5", d)
            path = os.path.join(d, "manifest.json")
            old_user = next(b["username"] for b in m["baits"] if b["service"] == "http")
            a = Alerter(m, out=[].append)
            ticks = threading.Event()
            stop = threading.Event()

            def fake_sleep(_):
                ticks.wait(5)
                ticks.clear()
            t = watch_manifest(a, path, every=0, sleep=fake_sleep, stop=stop)
            time.sleep(0.05)                       # let the watcher record the first modification time
            new = rotate(path)
            os.utime(path, None)
            new_user = next(b["username"] for b in new["baits"] if b["service"] == "http" and not b.get("retired"))
            for _ in range(50):
                ticks.set()
                time.sleep(0.05)
                if new_user in a.by_user:
                    break
            stop.set()
            ticks.set()
            t.join(timeout=5)
            self.assertEqual(a.event("http", "10.9.9.1", 1, new_user, now=0)["severity"], "high")
            old = a.event("http", "10.9.9.2", 1, old_user, now=0)
            self.assertEqual(old["severity"], "high")
            self.assertTrue(old["retired"])

    def test_log_watcher_follows_a_reload(self):
        from lure.watch import Watcher
        a = Alerter({"baits": [{"username": "old_user", "file": "a.csv", "plant_on": "x"}]}, out=[].append)
        w = Watcher(a, [])
        a.reload_manifest({"baits": [{"username": "new_user", "file": "b.csv", "plant_on": "y"}]})
        ev = w.scan_line("/var/log/auth.log", "Failed password for new_user from 10.1.1.9 port 22")
        self.assertIsNotNone(ev)
        self.assertEqual(ev["severity"], "high")
