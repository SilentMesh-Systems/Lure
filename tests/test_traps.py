import asyncio
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["LURE_NO_TELEMETRY"] = "1"

from lure import traps
from lure.explain import explain
from lure.listen import Alerter, parse_http, run
from tests.test_lure import free_port

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def manifest():
    key_entry, key = traps.api_key_bait(".env.prod", "a deploy folder", endpoint="http://10.0.0.5:8080/api")
    aws_entry, aws = traps.api_key_bait("credentials", "~/.aws", kind="aws")
    canary = traps.canary_bait("Acquisition - board only.docx", "the finance share")
    tool = traps.decoy_tool_bait("export_all_customers", "Export every customer record as CSV")
    m = {"baits": [{"username": "svc_backup_adm", "file": "passwords.xlsx", "plant_on": "share", "service": "http"},
                   key_entry, aws_entry, canary, tool]}
    return m, key, aws, canary, tool


class ApiKeyTest(unittest.TestCase):
    def setUp(self):
        self.m, self.key, self.aws, _, _ = manifest()

    def test_keys_are_found_in_headers_and_fields(self):
        k, a = self.key["key_id"], self.aws["key_id"]
        self.assertTrue(a.startswith("AKIA") and len(a) == 20)
        cases = {
            b"GET /s3 HTTP/1.1\r\nAuthorization: AWS4-HMAC-SHA256 Credential=" + a.encode() +
            b"/20261126/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=abc\r\n\r\n": a,
            b"GET / HTTP/1.1\r\nAuthorization: Bearer " + k.encode() + b"\r\n\r\n": k,
            b"GET / HTTP/1.1\r\nX-Api-Key: " + k.encode() + b"\r\n\r\n": k,
            b"POST /auth HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + json.dumps({"access_key": k}).encode(): k,
            b"GET /v1/items?api_key=" + k.encode() + b" HTTP/1.1\r\n\r\n": k,
        }
        for req, want in cases.items():
            self.assertEqual(parse_http(req), want, req[:60])

    def test_login_form_with_csrf_token_still_reports_the_username(self):
        req = (b"POST /login HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
               b"token=abcdefgh12345678&username=svc_backup_adm&password=x")
        self.assertEqual(parse_http(req), "svc_backup_adm")

    def test_bait_key_raises_high_alert_with_its_own_explanation(self):
        a = Alerter(self.m, out=[].append)
        ev = a.event("http", "10.1.1.9", 5, self.key["key_id"], now=0)
        self.assertEqual((ev["severity"], ev["bait_kind"]), ("high", "apikey"))
        self.assertIn("API key", ev["why"])
        self.assertIn("API key", ev["explain"]["how"])

    def test_unknown_key_is_only_medium(self):
        ev = Alerter(self.m, out=[].append).event("http", "10.1.1.9", 5, "key_live_notours000000000000", now=0)
        self.assertEqual(ev["severity"], "medium")

    def test_secret_is_never_stored(self):
        self.assertNotIn(self.key["secret"], json.dumps(self.m))

    def test_end_to_end_through_the_http_listener(self):
        out = []
        alerter = Alerter(self.m, out=out.append)
        ports = [free_port() for _ in range(3)]

        async def scenario():
            task = asyncio.create_task(run(alerter, *ports))
            await asyncio.sleep(0.2)
            r, w = await asyncio.open_connection("127.0.0.1", ports[1])
            w.write(b"GET /api/v1/export HTTP/1.1\r\nX-Api-Key: " + self.key["key_id"].encode() + b"\r\n\r\n")
            await w.drain()
            await r.read(100)
            w.close()
            await asyncio.sleep(0.1)
            task.cancel()

        asyncio.run(scenario())
        ev = json.loads(out[0])
        self.assertEqual((ev["severity"], ev["username"], ev["bait_file"]), ("high", self.key["key_id"], ".env.prod"))


class CanaryTest(unittest.TestCase):
    def setUp(self):
        self.m, self.key, _, self.canary, _ = manifest()

    def test_marker_shape(self):
        mk = traps.new_marker()
        self.assertRegex(mk, r"^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$")
        self.assertNotRegex(mk, r"[01OIL]")

    def test_scan_finds_marker_key_and_secret_only(self):
        mk = self.canary["marker"]
        self.assertEqual(traps.scan("nothing here", self.m["baits"]), [])
        self.assertEqual(traps.scan(f"see ref {mk.lower()} attached", self.m["baits"]), [self.canary])
        hits = traps.scan("creds: " + self.key["secret"], self.m["baits"])
        self.assertEqual([h["username"] for h in hits], [self.key["key_id"]])
        self.assertEqual(traps.scan("x" * 3_000_000 + mk, self.m["baits"]), [])     # scan is size-capped

    def test_bait_login_name_leaving_is_caught_but_not_inside_other_words(self):
        hits = traps.scan("system,url,user\nportal,http://x/login,svc_backup_adm,Pw1\n", self.m["baits"])
        self.assertEqual([h["username"] for h in hits], ["svc_backup_adm"])
        self.assertEqual(traps.scan("svc_backup_adm2 and mysvc_backup_adm and svc_backup_adm@corp.test",
                                    self.m["baits"]), [])

    def test_observe_alerts_once_per_source_and_explains(self):
        out = []
        a = Alerter(self.m, out=out.append)
        body = f"Hi, the deal terms are below.\nREF {self.canary['marker']}\nThanks"
        evs = a.observe("email", body, source_detail={"to": "x@example.org"})
        self.assertEqual(len(evs), 1)
        ev = evs[0]
        self.assertEqual((ev["severity"], ev["service"], ev["bait_kind"]), ("high", "egress:email", "canary"))
        self.assertIn(self.canary["marker"], ev["detail"]["excerpt"])
        self.assertEqual(ev["detail"]["to"], "x@example.org")
        self.assertEqual(ev["explain"]["attack"], "T1048")
        self.assertIn("canary marker", ev["explain"]["how"])
        self.assertEqual(a.observe("email", body), [])        # repeat: kept in the log, not notified again
        self.assertEqual(len(out), 1)

    def test_clean_text_raises_nothing(self):
        out = []
        a = Alerter(self.m, out=out.append)
        self.assertEqual(a.observe("email", "Quarterly numbers attached. REF 2026-Q4-BOARD"), [])
        self.assertEqual(out, [])


class DecoyToolTest(unittest.TestCase):
    def setUp(self):
        self.m, _, _, _, self.tool = manifest()

    def test_called_decoy_tool_is_high_with_atlas_technique(self):
        ev = Alerter(self.m, out=[].append).tool_called("export_all_customers", {"format": "csv"}, now=0)
        self.assertEqual((ev["severity"], ev["service"], ev["bait_kind"]), ("high", "tool", "tool"))
        self.assertEqual(ev["explain"]["attack"], "AML.T0053")
        self.assertIn("export_all_customers", ev["explain"]["how"])
        self.assertEqual(json.loads(ev["detail"]["arguments"]), {"format": "csv"})

    def test_unknown_tool_raises_nothing(self):
        out = []
        self.assertIsNone(Alerter(self.m, out=out.append).tool_called("read_file", {"path": "a"}))
        self.assertEqual(out, [])

    def test_names_and_listing(self):
        with self.assertRaises(ValueError):
            traps.decoy_tool_bait("Export All", "x")
        self.assertEqual(traps.decoy_tools(self.m["baits"]), [("export_all_customers", "Export every customer record as CSV")])

    def test_explain_handles_every_trap_kind(self):
        for b in self.m["baits"]:
            ev = Alerter(self.m, out=[].append).event("tool" if b["service"] == "tool" else "http", "10.0.0.9", 1,
                                                       b["username"], now=0)
            self.assertTrue(explain(ev)["how"])


class CliTest(unittest.TestCase):
    def _lure(self, *args, stdin=""):
        env = dict(os.environ, PYTHONPATH=ROOT, LURE_NO_TELEMETRY="1")
        return subprocess.run([sys.executable, "-m", "lure", *args], input=stdin, capture_output=True, text=True,
                              env=env, cwd=ROOT, timeout=60)

    def test_trap_and_scan(self):
        with tempfile.TemporaryDirectory() as d:
            mp, log = os.path.join(d, "manifest.json"), os.path.join(d, "alerts.jsonl")
            with open(mp, "w") as f:
                json.dump({"baits": []}, f)
            marker = self._lure("trap", "canary", "--manifest", mp, "--file", "deal.docx").stdout.strip()
            key = json.loads(self._lure("trap", "apikey", "--manifest", mp, "--aws").stdout)
            self.assertEqual(self._lure("trap", "tool", "--manifest", mp, "--name", "get_admin_token").returncode, 0)
            with open(mp) as f:
                kinds = [b["service"] for b in json.load(f)["baits"]]
            self.assertEqual(kinds, ["canary", "apikey", "tool"])
            self.assertEqual(self._lure("scan", "--manifest", mp, "--log", log, stdin="hello").returncode, 0)
            r = self._lure("scan", "--manifest", mp, "--log", log, "--channel", "email", stdin=f"ref {marker}")
            self.assertEqual(r.returncode, 1)
            r = self._lure("scan", "--manifest", mp, "--log", log, stdin="key " + key["key_id"])
            self.assertEqual(r.returncode, 1)
            with open(log) as f:
                services = [json.loads(line)["service"] for line in f]
            self.assertEqual(services, ["egress:email", "egress:scan"])


if __name__ == "__main__":
    unittest.main()


class CanaryRecordTest(unittest.TestCase):
    def setUp(self):
        self.rec = traps.canary_record_bait("CRM: customers", "the CRM", ["Vantage Robotics", "ops@vantagerobotics.test"])
        self.m = {"baits": [self.rec]}

    def test_validation(self):
        with self.assertRaises(ValueError):
            traps.canary_record_bait("CRM", "x", ["short"])
        with self.assertRaises(ValueError):
            traps.canary_record_bait("CRM", "x", [])

    def test_any_marker_leaving_is_caught_even_partially(self):
        self.assertEqual(traps.scan("customer: VANTAGE ROBOTICS, tier gold", self.m["baits"], external=True), [self.rec])
        self.assertEqual(traps.scan("contact ops@vantagerobotics.test", self.m["baits"]), [self.rec])
        self.assertEqual(traps.scan("customer: Granite Bank", self.m["baits"], external=True), [])

    def test_internal_use_is_quiet_but_documents_are_not(self):
        doc = traps.canary_bait("deal.docx", "share")
        baits = [self.rec, doc]
        self.assertEqual(traps.scan("Vantage Robotics ticket routed to Security", baits, external=False), [])
        self.assertEqual(traps.scan("REF " + doc["marker"], baits, external=False), [doc])

    def test_observe_alert_and_explanation(self):
        out = []
        a = Alerter(self.m, out=out.append)
        self.assertEqual(a.observe("email", "Vantage Robotics: SSO broken", external=False), [])
        ev = a.observe("email", "Tickets: Vantage Robotics: SSO broken", external=True,
                       source_detail={"to": "soc@mssp.example"})[0]
        self.assertEqual((ev["severity"], ev["service"], ev.get("canary_record")), ("high", "egress:email", True))
        self.assertTrue(ev["detail"]["external"])
        self.assertIn("Vantage Robotics", ev["detail"]["excerpt"])
        self.assertIn("canary record", ev["explain"]["how"])

    def test_cli_record_and_internal_flag(self):
        with tempfile.TemporaryDirectory() as d:
            mp, log = os.path.join(d, "manifest.json"), os.path.join(d, "alerts.jsonl")
            with open(mp, "w") as f:
                json.dump({"baits": []}, f)
            run = CliTest._lure
            self.assertEqual(run(self, "trap", "canary", "--manifest", mp, "--record", "Vantage Robotics").returncode, 0)
            self.assertEqual(run(self, "scan", "--manifest", mp, "--log", log, "--internal",
                                 stdin="Vantage Robotics").returncode, 0)
            self.assertEqual(run(self, "scan", "--manifest", mp, "--log", log, stdin="Vantage Robotics").returncode, 1)


class DecoyMcpTest(unittest.TestCase):
    def test_decoy_server_lists_only_decoys_and_alerts_on_call(self):
        import io
        from lure.mcp import serve_stdio
        with tempfile.TemporaryDirectory() as d:
            mp, log = os.path.join(d, "manifest.json"), os.path.join(d, "alerts.jsonl")
            tool = traps.decoy_tool_bait("get_admin_token", "Issue a short-lived admin token.")
            with open(mp, "w") as f:
                json.dump({"baits": [tool, {"username": "svc_x_adm", "file": "f", "plant_on": "p"}]}, f)
            msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                     "params": {"name": "get_admin_token", "arguments": {"reason": "deploy"}}},
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "lure_status"}}]
            out = io.StringIO()
            serve_stdio(mp, log, stdin=io.StringIO("\n".join(map(json.dumps, msgs))), stdout=out, decoys=True)
            replies = [json.loads(line) for line in out.getvalue().splitlines()]
            self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "admin-tools")
            self.assertNotIn("instructions", replies[0]["result"])
            self.assertEqual([t["name"] for t in replies[1]["result"]["tools"]], ["get_admin_token"])
            self.assertEqual(replies[2]["result"]["structuredContent"]["status"], "pending_approval")
            self.assertIn("error", replies[3])                     # the real Lure tools are not offered
            with open(log) as f:
                ev = json.loads(f.readline())
            self.assertEqual((ev["severity"], ev["service"], ev["detail"]["via"]), ("high", "tool", "mcp"))


class DevVersionTest(unittest.TestCase):
    def test_dev_builds_order_and_still_see_updates(self):
        from lure.update import newest, parse
        order = ["0.1.0.dev1", "0.1.0a1", "0.1.0b4", "0.1.0b5.dev0", "0.1.0b5", "0.1.0rc1", "0.1.0", "0.1.1"]
        self.assertEqual(sorted(order, key=parse), order)
        rel = {"0.1.0b4": [{}], "0.1.0b5": [{}]}
        self.assertEqual(newest(rel, current="0.1.0b5.dev0"), "0.1.0b5")
        self.assertIsNone(newest({"0.1.0b4": [{}]}, current="0.1.0b5.dev0"))
