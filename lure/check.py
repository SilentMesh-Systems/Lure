"""`lure check`: find the real credentials an intruder would find on this machine, and what it exposes.

The same hunt an attacker does after getting in (saved passwords in plain files, keys, tokens, saved Remote
Desktop logins, browser password exports) plus the ports this machine opens to the network. Every finding has
evidence (file and line, or port and program), a severity and a fix, and the report says where baits would
fit best.

Privacy: runs on this machine only. Nothing is sent anywhere, findings never go into usage statistics, and
secret values are never printed: only a masked hint (first and last characters and the length).
Lure's own bait files are skipped, so baits are never reported as exposure.
"""

import json
import os
import platform
import re
import socket
import subprocess

MAX_FILE = 512 * 1024          # bytes read per file
MAX_FILES = 20000              # files looked at per run
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "site-packages", "AppData", ".cache",
             "Library", "$Recycle.Bin", ".npm", ".cargo", ".rustup", "go", ".gradle", ".m2", "Program Files"}
TEXT_EXT = {".env", ".txt", ".csv", ".ini", ".cfg", ".conf", ".config", ".json", ".yaml", ".yml", ".toml",
            ".properties", ".xml", ".ps1", ".sh", ".bat", ".cmd", ".py", ".js", ".ts", ".md", ".eml", ".rdp",
            ".ovpn", ".tf", ".tfvars", ".sql", ".netrc", ".pgpass", ".npmrc", ".pypirc", ""}

# (kind, severity, regex on a line, which group holds the secret)
LINE_RULES = [
    ("AWS access key", "high", re.compile(r"\b((?:AKIA|ASIA)[A-Z0-9]{16})\b"), 1),
    ("private key", "high", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), 0),
    ("GitHub token", "high", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), 1),
    ("Slack token", "high", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), 1),
    ("Stripe secret key", "high", re.compile(r"\b(sk_live_[A-Za-z0-9]{16,})\b"), 1),
    ("Google API key", "medium", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), 1),
    ("connection string with password", "high",
     re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:([^\s@/]{4,})@[^\s/]+", re.I), 1),
    ("password or secret setting", "medium",
     re.compile(r"""(?i)\b[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)"""
                r"""[\w.-]*\s*[:=]\s*["'`]?([^\s"'`#;,][^\s"'`;,]{5,})"""), 1),
]
CODE_EXT = {".js", ".ts", ".jsx", ".tsx", ".py", ".ps1", ".sh", ".bat", ".cmd", ".md", ".java", ".go", ".rb",
            ".php", ".cs"}
# A value that is code, not a secret: a call, a property or env lookup, a function.
CODE_VALUE = re.compile(r"[()]|\$\{|^(?:process\.env|os\.environ|os\.getenv|env\.|getenv|import\b|require\b|function\b|"
                        r"this\.|self\.|req\.|request\.|config\.|settings\.)")


def looks_like_code(value):
    return bool(CODE_VALUE.search(value.strip().strip("\"'`")))


def _quoted_value(line, m):
    """True when the matched value is a quoted literal ("...", '...' or `...`) in the line."""
    start = m.start(1)
    return start > 0 and line[start - 1] in "\"'`"


# Values that are clearly not secrets (placeholders, variable references).
PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|changeme|password|secret|example|your[_-].*|<.*>|\$\{?.*\}?|%.*%|"
                         r"none|null|true|false|redacted|todo|xxx.*|dummy|test|placeholder|\.\.\.)$")

FIXES = {
    "AWS access key": "Delete the file or move the key into a secrets manager; rotate the key in AWS IAM.",
    "private key": "Protect the key with a passphrase (ssh-keygen -p) or move it off shared folders.",
    "GitHub token": "Revoke it in GitHub settings and use a credential manager instead.",
    "Slack token": "Revoke it in Slack app settings; store tokens in a secrets manager.",
    "Stripe secret key": "Roll the key in the Stripe dashboard; never keep live keys in files.",
    "Google API key": "Restrict or regenerate the key in Google Cloud console.",
    "connection string with password": "Move the password into an environment variable or secrets manager and change it.",
    "password or secret setting": "Move the value into a password manager or secrets manager, then change it.",
    "browser password export": "Delete the export; passwords belong in the browser or a password manager.",
    "git saved credentials": "Use a credential manager (git credential-manager) and revoke the stored token.",
    "AWS credentials file": "Use short-lived credentials (aws sso login) or a credential process; rotate the keys.",
    "saved RDP login": "Remove saved credentials from the .rdp file and the Windows Credential Manager.",
}

RISKY_PORTS = {21: ("FTP", "high"), 23: ("Telnet", "high"), 445: ("SMB file sharing", "high"),
               3389: ("Remote Desktop", "high"), 5900: ("VNC remote desktop", "high"), 22: ("SSH", "medium"),
               3306: ("MySQL", "high"), 5432: ("PostgreSQL", "high"), 6379: ("Redis", "high"),
               27017: ("MongoDB", "high"), 9200: ("Elasticsearch", "high"), 1433: ("SQL Server", "high"),
               139: ("NetBIOS", "medium"), 135: ("Windows RPC", "medium"), 5985: ("WinRM", "high"),
               8080: ("web service", "low"), 80: ("web service", "low"), 443: ("web service", "low")}


def mask(value):
    """A hint that lets the owner recognise a secret without revealing it."""
    v = value.strip()
    if len(v) <= 8:
        return f"{v[:1]}... ({len(v)} chars)"
    return f"{v[:4]}...{v[-2:]} ({len(v)} chars)"


def _finding(kind, severity, where, evidence, fix=None, line=None):
    f = {"kind": kind, "severity": severity, "where": where, "evidence": evidence,
         "fix": fix or FIXES.get(kind, "Remove it or move it into a password manager, then change it.")}
    if line:
        f["line"] = line
    return f


def scan_text(path, text, collect=None, notes=False):
    """collect: a list that receives (secret, kind, where, hint) for each high or medium finding with a value,
    for `lure guard`. Values only ever stay in memory."""
    findings, seen = [], set()
    name = os.path.basename(path).lower()
    if name.endswith(".csv") and re.match(r"(?i)\W*name\W*,\W*url\W*,\W*username\W*,\W*password", text) or \
            re.match(r"(?i)\W*url\W*,\W*username\W*,\W*password", text):
        rows = max(0, text.count("\n") - 1)
        findings.append(_finding("browser password export", "high", path, f"a browser password export with {rows} rows"))
        return findings
    if name == ".git-credentials":
        n = sum(1 for ln in text.splitlines() if "://" in ln and "@" in ln)
        if n:
            findings.append(_finding("git saved credentials", "high", path, f"{n} saved login(s) with tokens"))
            if collect is not None:
                for t in re.findall(r"://[^:/@\s]+:([^@\s]+)@", text):
                    collect.append((t, "git saved credentials", path, mask(t)))
        return findings
    if name == "credentials" and os.path.basename(os.path.dirname(path)) == ".aws":
        n = len(re.findall(r"(?im)^\s*aws_secret_access_key\s*=", text))
        if n:
            findings.append(_finding("AWS credentials file", "high", path, f"{n} AWS secret key(s)"))
            if collect is not None:
                for t in re.findall(r"(?im)^\s*aws_secret_access_key\s*=\s*(\S+)", text):
                    collect.append((t, "AWS secret key", path, mask(t)))
        return findings
    if name.endswith(".rdp"):
        if re.search(r"(?im)^password 51:b:", text):
            findings.append(_finding("saved RDP login", "high", path, "an encrypted saved password in the .rdp file"))
        m = re.search(r"(?im)^username:s:(.+)$", text)
        if m:
            findings.append(_finding("saved RDP login", "low", path, f"a saved username for {_rdp_host(text)}",
                                     "Fine if the password is not saved; keep the file out of shared folders."))
        return findings
    is_code = os.path.splitext(name)[1] in CODE_EXT and not notes   # notes: memory files are prose, not code
    norm = path.replace("\\", "/").lower()
    is_test = bool(re.search(r"(?:^|/)(?:tests?|__tests__|spec|fixtures?)/|\.(?:test|spec)\.", norm))
    for no, line in enumerate(text.splitlines()[:20000], 1):
        for kind, sev, rx, grp in LINE_RULES:
            val = None
            m = rx.search(line)
            if not m:
                continue
            if kind == "private key":
                if "ENCRYPTED" in text[:4000]:
                    break
                ev = "an unencrypted private key"
            else:
                val = m.group(grp)
                if PLACEHOLDER.match(val.strip().strip("\"'")) or looks_like_code(val):
                    break
                if kind == "password or secret setting" and is_code and not _quoted_value(line, m):
                    break
                if kind == "password or secret setting" and notes and val.isalpha():
                    break               # in notes, "secrets = incident" is prose, not a password               # in source code only a written-out "literal" is a stored secret
                key = re.match(r"\s*([\w.-]+)\s*[:=]", line)
                ev = (f"{key.group(1)} = " if key and kind == "password or secret setting" else "") + mask(val)
            if (kind, ev) not in seen:
                seen.add((kind, ev))
                if is_test and kind == "password or secret setting":
                    findings.append(_finding(kind, "low", path, ev + " (in a test file)",
                                             "Fine if it is made-up test data; if it is a real password, change it.",
                                             line=no))
                else:
                    findings.append(_finding(kind, sev, path, ev, line=no))
                    if collect is not None and val:
                        collect.append((val.strip().strip("\"'`"), kind, f"{path}, line {no}", ev))
            break
    return findings


def _rdp_host(text):
    m = re.search(r"(?im)^full address:s:(.+)$", text)
    return m.group(1).strip() if m else "a remote machine"


def default_roots():
    home = os.path.expanduser("~")
    roots = [os.path.join(home, d) for d in ("Desktop", "Documents", "Downloads", "OneDrive")]
    roots = [r for r in roots if os.path.isdir(r)]
    return roots + [home]


def _bait_names(manifest_path):
    """File names of Lure's own baits, so they are never reported as exposure."""
    try:
        with open(manifest_path, encoding="utf-8") as f:
            m = json.load(f)
    except (OSError, ValueError, TypeError):
        return frozenset()
    return frozenset(os.path.normcase(os.path.basename(str(b["file"]))) for b in m.get("baits", []) if b.get("file"))


def scan_files(roots, skip=(), bait_names=frozenset(), collect=None):
    """Walk roots (home itself only one level deep) and return findings."""
    findings, looked, home = [], 0, os.path.normcase(os.path.expanduser("~"))
    skip = {os.path.normcase(os.path.abspath(s)) for s in skip}
    done = set()
    for root in roots:
        top = os.path.normcase(os.path.abspath(root))
        for dirpath, dirnames, filenames in os.walk(root):
            here = os.path.normcase(os.path.abspath(dirpath))
            if here in skip or here in done:
                dirnames[:] = []
                continue
            done.add(here)
            if top == home and here == home:
                # the home folder itself: only the well-known credential files and dot-folders
                dirnames[:] = [d for d in dirnames if d in (".aws", ".ssh", ".docker", ".kube")]
            else:
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") or
                               d in (".aws", ".ssh", ".docker", ".kube")]
            for fn in filenames:
                if looked >= MAX_FILES:
                    return findings, looked
                ext = os.path.splitext(fn)[1].lower()
                if fn.lower() not in (".git-credentials", "credentials", "config", ".netrc", "id_rsa", "id_ed25519",
                                      "id_ecdsa", ".pgpass") and ext not in TEXT_EXT:
                    continue
                if os.path.normcase(fn) in bait_names:
                    continue
                path = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(path) > MAX_FILE:
                        continue
                    with open(path, encoding="utf-8", errors="ignore") as f:
                        text = f.read(MAX_FILE)
                except OSError:
                    continue
                looked += 1
                findings.extend(scan_text(path, text, collect))
    return findings, looked


# ---- ports --------------------------------------------------------------------------------------------
def listening_ports(run=subprocess.run):
    """[(port, address, program)] for TCP sockets listening on a non-loopback address."""
    out = []
    try:
        if platform.system() == "Windows":
            ns = run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True, timeout=20).stdout
            tl = run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True, text=True, timeout=20).stdout
            names = {}
            for row in tl.splitlines():
                parts = [p.strip('"') for p in row.split('","')]
                if len(parts) > 1 and parts[1].isdigit():
                    names[parts[1]] = parts[0].strip('"')
            for line in ns.splitlines():
                cols = line.split()
                if len(cols) >= 5 and cols[0] == "TCP" and cols[3] == "LISTENING":
                    addr, port = cols[1].rsplit(":", 1)
                    out.append((int(port), addr, names.get(cols[4], f"pid {cols[4]}")))
        else:
            ss = run(["ss", "-ltnpH"], capture_output=True, text=True, timeout=20).stdout
            for line in ss.splitlines():
                cols = line.split()
                if len(cols) >= 4:
                    addr, port = cols[3].rsplit(":", 1)
                    prog = re.search(r'"([^"]+)"', line)
                    out.append((int(port), addr.strip("[]"), prog.group(1) if prog else "unknown"))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    return [(p, a, n) for p, a, n in out if not (a.startswith("127.") or a in ("::1", "localhost"))]


def port_findings(ports, lure_ports=frozenset()):
    findings, seen = [], set()
    for port, addr, prog in sorted(ports or []):
        if (port, prog) in seen:
            continue
        seen.add((port, prog))
        if port in lure_ports and "python" in prog.lower() or (port in lure_ports and prog.lower().startswith("lure")):
            continue
        name, sev = RISKY_PORTS.get(port, (None, None))
        if not name:
            if port >= 49152:
                continue                    # ephemeral system ports
            name, sev = "a service", "low"
        everyone = addr in ("0.0.0.0", "::", "*", "[::]")
        findings.append(_finding(
            "open port", sev if everyone else "low", f"port {port} ({name})",
            f"{prog} listens on {'every network interface' if everyone else addr}",
            f"If you don't need {name} reachable from other devices, turn it off or allow only trusted addresses "
            f"in the firewall." if sev in ("high", "medium") else "Fine if you meant to share it on your network."))
    return findings


# ---- report ---------------------------------------------------------------------------------------------
ORDER = {"high": 0, "medium": 1, "low": 2}


def run(roots=None, manifest=None, ports=True, run_cmd=subprocess.run, agents=True, home=None):
    bait_names = _bait_names(manifest)
    skip = [os.path.dirname(os.path.abspath(manifest))] if manifest and os.path.exists(manifest) else []
    files, looked = scan_files(roots or default_roots(), skip=skip, bait_names=bait_names)
    lure_ports = set()
    if manifest and os.path.exists(manifest):
        try:
            with open(manifest, encoding="utf-8") as f:
                m = json.load(f)
            lure_ports = {v for v in (m.get("ports") or {}).values() if isinstance(v, int)} | \
                {b["port"] for b in m.get("baits", []) if b.get("port")} | {3389, 8080, 1194}
        except (OSError, ValueError):
            pass
    open_ports = listening_ports(run_cmd) if ports else []
    pf = port_findings(open_ports, lure_ports) if open_ports is not None else []
    agent, agent_files = [], 0
    if agents:
        from . import agentscan
        home_n = os.path.normcase(os.path.abspath(home or os.path.expanduser("~")))
        project_roots = [r for r in (roots or default_roots()) if os.path.normcase(os.path.abspath(r)) != home_n]
        # named folders mean "check only these"; the per-user agent memory is checked by default or with home=
        agent, agent_files = agentscan.run(project_roots, home=home, include_home=roots is None or home is not None)
        known = {(f["where"], f.get("line"), f["kind"]) for f in files}
        agent = [f for f in agent if (f["where"], f.get("line"), f["kind"]) not in known]
    findings = sorted(files + pf + agent, key=lambda f: (ORDER[f["severity"]], f["kind"], f["where"]))
    folders = {}
    for f in files:
        if f["severity"] in ("high", "medium"):
            d = os.path.dirname(f["where"])
            folders[d] = folders.get(d, 0) + 1
    return {"host": socket.gethostname(), "files_checked": looked, "ports_checked": open_ports is not None,
            "agent_files_checked": agent_files,
            "findings": findings,
            "counts": {s: sum(f["severity"] == s for f in findings) for s in ("high", "medium", "low")},
            "plant_baits_near": [d for d, _ in sorted(folders.items(), key=lambda x: -x[1])[:3]]}


def render(report):
    c = report["counts"]
    out = [f"Lure check on {report['host']}: {report['files_checked']} files"
           + (f" and {report['agent_files_checked']} AI agent memory/instruction files"
              if report.get("agent_files_checked") else "") + " checked"
           + ("" if report["ports_checked"] else " (open ports could not be listed)") + ".",
           f"Found {c['high']} high, {c['medium']} medium and {c['low']} low. Secret values are masked; nothing left "
           "this machine.", ""]
    if not report["findings"]:
        out.append("Nothing an intruder would want was found in the usual places. That is a good result.")
    for f in report["findings"]:
        where = f["where"] + (f", line {f['line']}" if f.get("line") else "")
        out += [f"[{f['severity'].upper()}] {f['kind']}: {where}", f"    found: {f['evidence']}", f"    fix:   {f['fix']}"]
    if report["plant_baits_near"]:
        out += ["", "Where an intruder would look first, so where baits catch them best:"]
        out += [f"    {d}" for d in report["plant_baits_near"]]
        out.append("    Put a bait file there with `lure init` / `lure generate`, then `lure record` it.")
    return "\n".join(out)


# ---- drift: what changed since the last check -----------------------------------------------------------
def finding_key(f):
    """A stable id for a finding: kind, place and masked evidence. Never contains a secret value."""
    import hashlib
    raw = "|".join(str(f.get(k) or "") for k in ("kind", "where", "line", "evidence"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def baseline_path(manifest):
    return os.path.join(os.path.dirname(os.path.abspath(manifest or "baits/manifest.json")), "check-baseline.json")


def load_baseline(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def save_baseline(path, report):
    data = {"time": report.get("time"), "findings": {finding_key(f): {"kind": f["kind"], "severity": f["severity"],
                                                                      "where": f["where"]}
                                                     for f in report["findings"]}}
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1)
    os.replace(path + ".tmp", path)


def drift(old, report):
    """(new findings, fixed findings) against a saved baseline. old None: everything is new."""
    before = (old or {}).get("findings") or {}
    now = {finding_key(f): f for f in report["findings"]}
    new = [f for k, f in now.items() if k not in before]
    fixed = [v for k, v in before.items() if k not in now]
    return new, fixed


def render_drift(old, new, fixed):
    when = (old or {}).get("time") or "the last check"
    out = [f"Since {when[:16]}: {len(new)} new and {len(fixed)} fixed."]
    for f in sorted(new, key=lambda f: ORDER[f["severity"]]):
        out.append(f"  NEW   [{f['severity'].upper()}] {f['kind']}: {f['where']}" + (f", line {f['line']}" if f.get("line") else ""))
        out.append(f"        fix: {f['fix']}")
    for f in fixed:
        out.append(f"  FIXED [{f['severity'].upper()}] {f['kind']}: {f['where']}")
    if not new and not fixed:
        out.append("  Nothing changed.")
    return "\n".join(out)
