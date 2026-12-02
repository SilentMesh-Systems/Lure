import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["LURE_NO_TELEMETRY"] = "1"

from lure import check
from lure.generate import generate

SECRETS = {
    "aws": "AKIAQWERTYUIOPASDFGH",
    "db": "Sup3r-Secret-DB-pw!",
    "gh": "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
    "env": "s3cr3t-value-123456",
}


class _Fake:
    def __init__(self, out):
        self.stdout = out


def _plant(root):
    os.makedirs(os.path.join(root, "proj"), exist_ok=True)
    with open(os.path.join(root, "proj", ".env"), "w") as f:
        f.write(f"DEBUG=true\nAPI_KEY={SECRETS['env']}\nPASSWORD=changeme\nTOKEN=${{TOKEN}}\n")
    with open(os.path.join(root, "proj", "settings.yaml"), "w") as f:
        f.write(f"db: postgres://app:{SECRETS['db']}@db.internal:5432/main\naws: {SECRETS['aws']}\n")
    with open(os.path.join(root, "notes.txt"), "w") as f:
        f.write(f"github {SECRETS['gh']}\n")
    with open(os.path.join(root, "chrome passwords.csv"), "w") as f:
        f.write("name,url,username,password\nbank,https://bank.example,me,hunter2\nmail,https://m.example,me,x\n")
    with open(os.path.join(root, "id_rsa"), "w") as f:
        f.write("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----\n")
    with open(os.path.join(root, "server.rdp"), "w") as f:
        f.write("full address:s:fin-01\nusername:s:admin\npassword 51:b:01000000D08C9DDF\n")


class CheckTest(unittest.TestCase):
    def test_finds_the_real_secrets_and_never_prints_them(self):
        with tempfile.TemporaryDirectory() as d:
            _plant(d)
            report = check.run([d], manifest=None, ports=False)
            kinds = {f["kind"] for f in report["findings"]}
            for k in ("AWS access key", "connection string with password", "GitHub token",
                      "password or secret setting", "browser password export", "private key", "saved RDP login"):
                self.assertIn(k, kinds)
            text, js = check.render(report), json.dumps(report)
            for secret in list(SECRETS.values()) + ["hunter2"]:
                self.assertNotIn(secret, text)
                self.assertNotIn(secret, js)
            self.assertIn("AKIA...GH (20 chars)", text)
            # placeholders are not findings
            self.assertNotIn("changeme", js)
            self.assertNotIn("${TOKEN}", js)
            self.assertEqual(report["plant_baits_near"][:2], [d, os.path.join(d, "proj")])   # most findings first

    def test_lure_baits_are_not_reported(self):
        with tempfile.TemporaryDirectory() as d:
            m = generate("10.0.5.20", os.path.join(d, "baits"))
            report = check.run([d], manifest=os.path.join(d, "baits", "manifest.json"), ports=False)
            self.assertEqual(report["findings"], [], [f["where"] for f in report["findings"]])
            self.assertTrue(m["baits"])

    def test_encrypted_key_and_clean_folder_are_quiet(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "id_ed25519"), "w") as f:
                f.write("-----BEGIN OPENSSH PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n-----END\n")
            with open(os.path.join(d, "readme.md"), "w") as f:
                f.write("Set PASSWORD=<your password> in .env\n")
            report = check.run([d], ports=False)
            self.assertEqual(report["findings"], [])
            self.assertIn("good result", check.render(report))

    def test_open_ports_from_windows_and_linux_output(self):
        netstat = ("  TCP    0.0.0.0:3389    0.0.0.0:0    LISTENING    1200\n"
                   "  TCP    127.0.0.1:5432  0.0.0.0:0    LISTENING    1300\n"
                   "  TCP    0.0.0.0:8080    0.0.0.0:0    LISTENING    1400\n"
                   "  TCP    0.0.0.0:445     0.0.0.0:0    LISTENING    4\n")
        tasklist = '"svchost.exe","1200","Services","0","10 K"\n"python.exe","1400","Console","1","20 K"\n"System","4","Services","0","1 K"\n'

        def fake_run(cmd, **kw):
            return _Fake(netstat if cmd[0] == "netstat" else tasklist)
        import platform
        real = platform.system
        platform.system = lambda: "Windows"
        try:
            ports = check.listening_ports(fake_run)
        finally:
            platform.system = real
        self.assertEqual(sorted(p for p, _, _ in ports), [445, 3389, 8080])       # loopback 5432 excluded
        fs = check.port_findings(ports, lure_ports={8080})
        where = {f["where"]: f for f in fs}
        self.assertEqual(where["port 3389 (Remote Desktop)"]["severity"], "high")
        self.assertIn("svchost.exe", where["port 3389 (Remote Desktop)"]["evidence"])
        self.assertNotIn("port 8080 (web service)", where)                         # Lure's own listener

        ss = 'LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))\nLISTEN 0 128 127.0.0.1:6379 0.0.0.0:* users:(("redis",pid=2,fd=3))\n'
        platform.system = lambda: "Linux"
        try:
            ports = check.listening_ports(lambda cmd, **kw: _Fake(ss))
        finally:
            platform.system = real
        self.assertEqual(ports, [(22, "0.0.0.0", "sshd")])

    def test_cli_exit_code_and_json(self):
        import subprocess
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            _plant(d)
            r = subprocess.run([sys.executable, "-m", "lure", "check", d, "--no-ports", "--json"], cwd=root,
                               capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=root), timeout=60)
            self.assertEqual(r.returncode, 1)
            self.assertGreater(json.loads(r.stdout)["counts"]["high"], 0)
            for secret in SECRETS.values():
                self.assertNotIn(secret, r.stdout + r.stderr)



class HashInPasswordTest(unittest.TestCase):
    def test_hash_inside_a_password_is_kept_and_comments_are_not_values(self):
        got = []
        check.scan_text("app.env", "DB_PASSWORD=Ab#9xQ2!kz\nAPI_KEY= # set later\nSECRET=Zq7rT2mWp9  # rotated\n", got)
        vals = [g[0] for g in got]
        self.assertIn("Ab#9xQ2!kz", vals)
        self.assertIn("Zq7rT2mWp9", vals)
        self.assertEqual(len(vals), 2)


if __name__ == "__main__":
    unittest.main()


class CodeFalseAlarmTest(unittest.TestCase):
    def test_variables_in_code_are_not_secrets_but_literals_are(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "auth.js"), "w") as f:
                f.write("user.password = tempPassword;\nconst password = hashedPassword;\n"
                        "const apiKey = process.env.OPENAI_API;\nconst secret = resolveSecret();\n"
                        "const tok = findOne({ password: req.body.password });\n"
                        "const ADMIN_PASSWORD = 'Sar4lbuy-Adm1n-26';\n")
            with open(os.path.join(d, "app.py"), "w") as f:
                f.write("api_key = os.environ.get('KEY')\nDB_PASSWORD = \"r00t-really-secret\"\n")
            with open(os.path.join(d, "settings.env"), "w") as f:
                f.write("JWT_SECRET=RBUsQ9z2kq7LpX4m\n")
            found = sorted((os.path.basename(f["where"]), f["line"]) for f in check.run([d], ports=False)["findings"])
            self.assertEqual(found, [("app.py", 2), ("auth.js", 6), ("settings.env", 1)])

    def test_templates_are_code_and_test_files_are_low(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "tests"))
            with open(os.path.join(d, "a.js"), "w") as f:
                f.write("const password = `SB_${rand()}!`;\n")
            with open(os.path.join(d, "tests", "login.test.js"), "w") as f:
                f.write("const password = 'correct-password-1';\n")
            fs = check.run([d], ports=False)["findings"]
            self.assertEqual([(os.path.basename(f["where"]), f["severity"]) for f in fs], [("login.test.js", "low")])
