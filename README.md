<!-- mcp-name: io.github.SilentMesh-Systems/Lure -->
<img src="assets/lure-mark-128.png" width="96" alt="SilentMesh Lure mark">

# SilentMesh Lure (beta)

[![tests](https://github.com/SilentMesh-Systems/Lure/actions/workflows/test.yml/badge.svg)](https://github.com/SilentMesh-Systems/Lure/actions/workflows/test.yml)
[![licence: MIT or Apache-2.0](https://img.shields.io/badge/licence-MIT%20or%20Apache--2.0-5FE07F)](#licence)
![python 3.9+](https://img.shields.io/badge/python-3.9%2B-5FE07F)
![dependencies: none](https://img.shields.io/badge/dependencies-none-5FE07F)
![MCP server](https://img.shields.io/badge/MCP-server-5FE07F)
[![PyPI](https://img.shields.io/pypi/v/silentmesh-lure?color=5FE07F)](https://pypi.org/project/silentmesh-lure/)
[![Lure MCP server rated on Glama](https://glama.ai/mcp/servers/SilentMesh-Systems/Lure/badges/score.svg)](https://glama.ai/mcp/servers/SilentMesh-Systems/Lure)
[![Lure — listed on Serverdex](https://serverdex.io/brand/badge.svg)](https://serverdex.io/server/io-github-silentmesh-systems-lure?utm_source=badge)
[![Listed on mcpservers.org](https://mcpservers.org/badge.svg)](https://mcpservers.org/servers/silentmesh-systems/lure)
<a href="https://origintech.live/products/lure" target="_blank"><img src="https://origintech.live/badge.svg" alt="Lure — featured on Origin Tech" width="200" height="44"></a>
[![Lure MCP server on mcprush](https://mcprush.com/badge/lure-mcp/compact.svg)](https://mcprush.com/to/lure-mcp?ref=badge)

**See it catch someone in under a minute, on your own machine.** One command, nothing to install or set up:

```
uvx silentmesh-lure demo
```

Already installed? `lure demo`. (No uv? `pipx run --pip-args=--pre silentmesh-lure demo`.)

### What `lure demo` does

1. **Plants a fake credential:** a fake AWS access key in a throwaway temp folder, never in your real home or config.
2. **Plays an attacker:** reads the key (nothing fires: Lure alerts on use, not on open), then uses it with a signed AWS request.
3. **Shows the alert** exactly as Lure sends it to your phone, email or webhook, with what just happened and why it matters.
4. **Cleans up** the listener and the folder, even if you press Ctrl+C, and names the next command for real protection.

It runs Lure's real trap, listener and alert code, not a recording. The listener binds to `127.0.0.1` only, the demo makes no network calls (usage statistics are off while it runs), and it takes about 10 seconds. It is standard-library Python only; Windows and Linux are tested in CI (macOS is not in CI yet). `lure demo --ui` also opens the dashboard.

![Lure demo](assets/demo.gif)

*Lure by SilentMesh* · **Using Lure? [Tell us in one line](https://github.com/SilentMesh-Systems/Lure/discussions/9)**: where you run it and what you'd change.

**Planted credentials that give the attacker away.** A quiet safety net for any network, from a home router to a data centre. Deceive, never disrupt.

Free credential lures for everyone, on any network: homes, small offices, company IT, data centres, banks, hospitals and industrial plants.

Attackers often get in with a stolen VPN or jump-host login, then look for more saved passwords on the machines they reach: admin desktops, file shares, home directories and old emails. Lure plants fake ones for them to find. If anyone tries to use one, you get an alert that says which file was found and where you planted it.

- **No agent, nothing on the control network.** Bait files go on IT-side machines: engineering workstations, jump hosts, vendor shares.
- **Alerts on use, not on open.** Opening, copying, backing up or antivirus-scanning a bait file does nothing. Only a login attempt with a bait credential fires an alert.
- **Your alerts go only to you.** The listener sends alerts to your own webhook, syslog, email or terminal. Alert contents, IP addresses and bait details are never sent to us. Lure does send anonymous usage statistics (see [Usage statistics](#usage-statistics)); turn them off with `LURE_NO_TELEMETRY=1`.
- **Tested on Linux (x86-64 and ARM, including Raspberry Pi) and Windows,** Python 3.9 and newer, standard library only. macOS is not yet supported. MIT or Apache-2.0, your choice.

**New in 0.1.0b5:** Lure now [guards your real secrets](#guard-your-real-secrets-lure-guard) and [the AI agents on your machine](#traps-for-ai-agents), sends a [weekly digest](#still-listening) of everything that touched it, and tests itself every month with a [fire drill](#still-listening). Upgrade with `lure update`. Details in the [changelog](CHANGELOG.md).

## Install

| Channel | Command | Status |
|---|---|---|
| **pip / pipx** | `pipx install --pip-args=--pre silentmesh-lure` (or `pip install --pre silentmesh-lure` in a virtualenv) | live |
| **uvx** (no install) | `uvx silentmesh-lure` | live |
| **Docker** | `docker run --rm -it -v lure:/data ghcr.io/silentmesh-systems/lure --help` | from the next release |
| **GitHub Action** | `uses: SilentMesh-Systems/Lure@v0` ([canary credentials in CI](#canary-credentials-in-ci-github-action)) | from the next release |
| **Homebrew** (Linux; macOS preview) | `brew install silentmesh-systems/tap/lure` | after the tap is live |
| **winget** (Windows) | `winget install SilentMesh.Lure` | planned: from the first release with `lure.exe` ([details](packaging/winget/README.md)) |

The pip, uvx and Homebrew installs give you the `lure` command. In Docker, Lure runs as a non-root user and keeps
its baits, manifest and alerts in `/data`; publish the listener ports you use, for example
`docker run -d -v lure:/data -p 8080:8080 -p 3389:3389 ghcr.io/silentmesh-systems/lure listen`.

### Canary credentials in CI (GitHub Action)

A compromised dependency or action reads the job's environment and secret files, then uses or ships out what
it finds. The action plants a bait API token (`$DEPLOY_API_TOKEN`, with `$DEPLOY_API_URL` pointing at a small
Lure listener on the runner), and the last step fails the job if anything in it used the bait or if the bait
turns up in files you name. No legitimate step uses it, so there are no false alarms from your own build.

```yaml
steps:
  - uses: SilentMesh-Systems/Lure@v0          # first: plant the bait, start the listener
    with:
      webhook: ${{ secrets.LURE_WEBHOOK }}      # optional: alerts also go here as they happen
  - uses: actions/checkout@v4
  - run: npm ci && npm test                     # your usual steps
  - uses: SilentMesh-Systems/Lure@v0          # last: report and fail the job on any bait use
    if: always()
    with:
      mode: check
      scan: dist/** logs/**                     # optional: the bait must not leak into these files
```

Inputs (all optional): `env-name`, `url-env-name`, `netrc` (also plant a bait `~/.netrc` login; off by default
because some HTTP clients send it to every `127.0.0.1` port), `port` (default 18080, plus the next two),
`webhook`, `scan`, `fail-on-alert` (default true), `version`, `telemetry` (default false in CI). Output: `alerts`. A full example is
in [examples/ci-canary.yml](examples/ci-canary.yml). Linux and macOS runners.

What it catches: anything in the job that tries the bait against the endpoint it was given, and the bait
appearing in build output or artifacts. What it does not: a token that is only copied out and used later
from somewhere else (the endpoint is the runner itself, gone when the job ends).

## Get started in three commands

Install it with `pipx install --pip-args=--pre silentmesh-lure` (on Kali, Debian and Ubuntu plain `pip install` is refused; get pipx with `sudo apt install pipx`), or run it once with no install via `uvx silentmesh-lure`. From a cloned folder without installing, `python3 -m lure` works the same as `lure`. **On Windows**, type `py -m lure` wherever this page says `python3 -m lure`.

```
lure demo          # 1. watch Lure catch a simulated attacker on this machine (nothing leaves it; cleans up after)
lure init          # 2. write real baits that point at this machine; it prints the next step
lure listen --ui   # 3. wait for someone to use one; dashboard at http://127.0.0.1:8765
```

Then, from another terminal or machine: `lure test`. It plays an attacker with one bait and shows you the alert. That is a working install. Copy a bait file or two somewhere an intruder would look (a desktop, a file share) and tell Lure where with `lure record`.

`init` asks two things: is this a home or a work computer (home gets a plain password note and a Wi-Fi QR, work gets the office set), and how you want to be told about an alert. Running `lure` with no arguments prints this guide.

## See what an intruder would find (`lure check`)

Before planting fakes, find the real thing. `lure check` does the hunt an intruder does after getting in, on your own machine:

```
lure check            # Desktop, Documents, Downloads, OneDrive and well-known credential files
lure check D:\shares  # or any folders you choose; --json for scripts; --no-ports to skip ports
```

It reports real passwords and keys left in plain files (`.env` and config files, AWS and other cloud keys, unprotected private keys, GitHub, Slack and Stripe tokens, database connection strings, browser password exports, `.git-credentials`, saved Remote Desktop logins), and which ports this machine opens to the network. Each finding gives the file and line or the program, the risk, and a fix. It then suggests where baits would work best: next to the real secrets an intruder would look for first.

- **Nothing leaves the machine**, and findings never go into usage statistics.
- **Secrets are never printed**, only a masked hint such as `AKIA…GH (20 chars)` so you can recognise them.
- **Code is read as code:** in source files only a password actually written out counts, not a variable or an environment lookup. Passwords in test files are reported as low.
- **Your own baits are skipped.** Exit code 1 means it found something high.
- **AI agent memory too.** It also reads what coding agents remember and obey (Claude's memory, `CLAUDE.md`, `AGENTS.md`, Cursor and Copilot rules, and each agent's MCP server list) for hidden characters a reviewer cannot see, instructions to ignore rules or hide things from you, instructions to send data out, and saved secrets. `--no-agents` skips it.
- **Only what changed.** `lure check --since-last` reports what is new or fixed since the previous run.

## Guard your real secrets (`lure guard`)

A bait tells you someone is hunting. A guard tells you one of your *real* secrets just left.

```
lure guard add        # guard every secret `lure check` finds
lure guard secret     # type one in (not shown, not saved)
lure guard list
```

Lure keeps only a salted fingerprint and the length of each secret, never the value. Anything that checks outgoing text (`lure scan`, `lure relay`, `lure hook`, an agent's tool layer) then raises a high alert when a guarded secret appears in it, found in plain text, in a setting, in JSON or in a connection string. The alert names the secret by a masked hint and says to change it. A guard tells you a secret left; it does not stop it, so still change the ones `lure check` found. It cannot see a secret that is encoded, encrypted, split or changed on the way out, or one shorter than 8 characters.

## Traps for AI agents

AI assistants read web pages, tickets and email, and hidden instructions in them can steer an assistant into leaking data or calling tools it should not. Lure gives agents things only a steered agent would touch:

```
lure trap apikey --file "infra/.env.production"       # a bait API key; presenting it alerts at once
lure trap canary --file "Board deck.docx"              # a marker for a document that must never leave
lure trap canary --record "Vantage Robotics" "ops@vantage-robotics.example"   # a canary customer, ticket or invoice
lure trap tool --name export_all_customers             # a decoy tool no legitimate task calls
lure mcp --decoys --manifest baits/manifest.json       # offer the decoy tools to an agent over MCP
```

- **`lure hook`** checks each tool call before it runs. `lure hook install claude-code` adds it to Claude Code (a backup of your settings is written first). `lure hook generic` reads `{"tool": ..., "input": ...}` and exits 0 (allow) or 2 (block), and `lure.agenthook.check()` does the same from Python, for any agent framework.
- **Agent hold.** When an alert shows an agent was turned (it called a decoy tool, or tried to send a guarded secret, canary or bait key out), Lure pauses agents: every tool call is refused until a person runs `lure hold release`. An agent being steered cannot lift it.
- **Live memory watch.** `lure listen` re-checks agent memory and MCP configs every 10 minutes (`--agent-watch-minutes`) and alerts on anything new since it started: hidden text is high, a new MCP server or instruction is medium.

In our [November test record](docs/test-record-2026-11.md), Lure alerted on 24 of 25 runs where a tricked AI assistant acted, with no alert during 180 runs of legitimate work.

## More places a leak is seen

- **`lure scan`** checks text you are about to send (a file, or stdin) and exits 1 on a hit. Use it in scripts, CI or a mail flow.
- **`lure relay`** is a local mail relay on 127.0.0.1:2525. Point a mail app, script or agent's mail tool at it: mail carrying a guarded secret or a trap, attachments included, is refused with an alert; everything else goes on to your mail server over TLS (`--upstream`, `--user`, password from `LURE_SMTP_PASSWORD`). It never accepts connections from the network. `--check-only` to try it.
- **`lure clipboard`** alerts when a bait or canary is copied on this computer, which no honest user does. Add `--guards` to also alert on your own guarded secrets (useful on a shared machine). Nothing copied is stored.

## Use cases

| Who | How Lure helps |
|---|---|
| **Company IT** (default `it` profile) | A safety net behind the firewall and endpoint tools: bait spreadsheets on file servers, a saved RDP file on admin desktops, a vendor VPN profile on the jump host. The first password hunt raises the alarm |
| **Ransomware early warning** | Ransomware crews harvest credentials for days before they encrypt. A bait used on day one gives you those days back |
| **Lost laptops and leaked backups** | Bait files inside a stolen laptop, backup or mailbox export fire when someone tries them, even months later, because rotated baits keep alerting |
| **Developers** | A bait `.git-credentials` catches anyone raiding home directories for code access. Real `git` sends it |
| **Small offices** (`office`) | Payroll, Tally and HR baits on the accounts PC. No security team needed: one alert to your webhook |
| **Homes** (`home`) | A Raspberry Pi as the listener, router, NAS and CCTV baits on the family PC. Someone on your Wi-Fi hunting passwords pings your phone |
| **Banks, hospitals, plants** (`bank`, `hospital`, `plant`) | Core banking, HIS and PACS, or SCADA and historian logins, in the vocabulary of the place |
| **MSSPs and IT service firms** | A free control for every client, alerting into their SIEM over syslog or webhook |
| **Incident response** | Plant baits mid-investigation. If they fire, the attacker is still inside, and the attacker's path shows where they went |
| **Red and blue teams** | Did the red team take the bait, and how fast did the blue team see it? |
| **AI agents** (MCP) | An agent checks Lure daily, rotates baits, records placements, and turns an alert and its path into an incident note |
| **Teaching and workshops** | Deception you can show live on a laptop or a Pi in ten minutes |

Not covered yet: Azure bait keys, a hosted demo listener, and macOS. AWS bait keys are a preview.

## The full setup

1. Pick a listener host: any spare Linux machine, VM or Raspberry Pi on the IT side that nobody legitimately logs into. `lure init` uses the machine you are on; `lure generate --listener IP` lets you choose.

2. Generate the bait set, pointing it at that host:

   ```
   lure generate --listener 10.0.5.20 --out baits
   ```

   This writes eight bait files, written to be believed:

   | Bait | What it looks like | Where to plant it |
   |---|---|---|
   | A spreadsheet such as `passwords_FINAL_v2.xlsx` | A real workbook from "IT Support", months old, with a Notes column, a "temporary" shared admin row ("TODO: rotate after the audit") and an "Old - do not use" sheet | A file share or a Documents folder |
   | `DO NOT DELETE - JUMP-SRV-01.rdp` | A saved Remote Desktop connection with a username filled in | An admin or engineering workstation desktop |
   | `AMC vendor support VPN (old).ovpn` | A vendor VPN profile with its login in a comment, and a hint about the RDP file | A jump host or vendor laptop share |
   | `passwords.csv` | A browser password export | A Downloads folder |
   | `.git-credentials` | A git credential store; real `git` will send this login | A home directory |
   | `Re- AMC vendor remote access.eml` | An email that leaks a temporary login and points at the VPN profile and the spreadsheet | A mailbox export or Documents folder |
   | A QR notice such as `IT helpdesk - scan to set up VPN.png` | A QR code that opens a URL with a hidden token. Scanning it raises an alert | A notice board, a printed poster, or a shared Pictures folder |
   | `bookmarks.html` | An exported browser favourites file with admin consoles in it, one carrying a token | An admin's browser profile or Documents folder |
   | `manifest.json` | Which username belongs to which bait (no passwords). **Keep it off the network.** | Only on the listener host |

   Names, vendors and dates change on every run. Usernames look like real accounts (`r.patil_adm`, `svc_vcenter2`, `amc.support`), never random strings. Vendors are roles ("AMC vendor", "automation vendor"), never real company names, and the files are backdated weeks or months. The baits point at each other, so each one found makes the next more convincing.

   Pick vocabulary that fits the place with `--profile it` (default: NAS, vCenter, intranet), `office` (payroll, Tally, HR), `home` (router, NAS, CCTV, for a Raspberry Pi at home), `bank` (core banking, payment switch), `hospital` (HIS, PACS, lab) or `plant` (SCADA, historian, MES). Or bring your own: copy `profiles/legal.json` (also `education.json`, `retail.json`), change the systems, vendors and wording, and pass the file with `--profile my-org.json`. Pull requests with new profiles are welcome.

   After planting, record exactly where each bait lives, so the alert can say so:

   ```
   lure record jump-host.rdp "ENG-WS-07:C:\Users\eng\Desktop"
   lure record passwords.xlsx "\\files01\engineering"
   ```

   Planting VPN profiles in several places? Generate one per place with `--vpn-count 3`. Each gets its own listener port, so the alert names the exact file even though the VPN login itself is encrypted.

   Rotate the whole set from time to time with `lure rotate`. Fresh baits are written, the old files move into `retired/`, and the old credentials stay in the manifest: anyone who stole them earlier still triggers an alert.

   **Keep them fresh.** Rotate monthly with cron, or ask your AI agent to do it over MCP:

   ```
   # crontab -e : 03:00 on the 1st of every month
   0 3 1 * * cd /opt/lure && lure rotate --manifest baits/manifest.json && systemctl restart lure-listen
   ```

   Then replant the new files listed in `baits/`.

3. Run the listener on the listener host:

   ```
   lure listen --manifest baits/manifest.json \
       --webhook https://your-alerts.example/hook --syslog 10.0.1.5:514
   ```

   It listens on RDP (3389), HTTP (8080) and OpenVPN (1194). Binding ports below 1024 is not needed.

4. Prove it works, from any machine that has the manifest:

   ```
   lure test --manifest baits/manifest.json
   ```

   It plays an attacker: one RDP and one HTTP bait login against the listener, then tells you what landed. On the listener host it confirms the alert in `alerts.jsonl`; elsewhere, watch your Slack, Teams or syslog. If a port is closed it says so. Or do it by hand: open the `.rdp` bait and try to connect. Either way you get one alert like this:

   ```json
   {"severity": "high", "service": "rdp", "source": "10.0.7.31:51544",
    "username": "r.patil_adm", "bait_file": "DO NOT DELETE - JUMP-SRV-01.rdp",
    "planted_on": "an admin or engineering workstation desktop",
    "location": "FIN-WS-07:C:\\Users\\admin\\Desktop",
    "why": "a bait credential was used: someone found and tried it"}
   ```

## Intent, not just a touch

One bait login can be an accident. A sequence is harder to explain away. Every bait alert now carries:

- `depth`: for that source address, how many distinct baits it has used, how many attempts, and in what order.
- `after_warning`: the HTTP listener answers a bait login with an "authorised personnel only, access is logged" banner and asks again. Entering the bait credential a second time after that warning is flagged in its own alert.
- `evidence`: what the alert shows, what it lets you conclude, and what it cannot (who the person is, their motive, or baits found but never tried; the address may be a NAT, VPN or pivot host).

## Catch bait logins on your real systems

An attacker may type a bait login into your **real** VPN, Active Directory, SSH or web login instead of the listener. Lure can watch those systems' logs and alert when a bait username appears:

```
lure watch /var/log/auth.log /var/log/openvpn.log --manifest baits/manifest.json
# or alongside the listener:
lure listen --manifest baits/manifest.json --watch /var/log/auth.log
```

It reads any plain-text log: Linux auth logs, VPN and RADIUS logs, web server logs, or Windows Security events forwarded to syslog or exported with `wevtutil qe Security /f:text` (failed logons 4625 and 4771 carry the user name). Only whole account names match, with or without a `DOMAIN\` part.

## DNS baits (work through almost any firewall)

Delegate a spare subdomain to the listener host with an NS record (for example `backup.example.com`), then:

```
lure generate --listener 10.0.5.20 --out baits --dns-zone backup.example.com
lure listen --manifest baits/manifest.json      # also answers DNS on UDP 53
```

The spreadsheet and the email then mention an old backup share such as `\\vault16.backup.example.com\backup`. Anyone who tries to reach it makes a DNS lookup that ends at your listener, from any tool, and you get a high alert. Names outside your zone are refused.

## AWS bait keys (preview)

```
lure aws create --manifest baits/manifest.json --aws-profile my-admin
lure aws watch  --manifest baits/manifest.json --aws-profile my-admin
```

`create` makes an IAM user with **no permissions** and an access key, and writes `aws credentials (backup job).txt` holding it. The key can do nothing. Anyone who tries it makes a refused AWS call that CloudTrail records, and `watch` polls CloudTrail's free event history (usually 5 to 15 minutes behind) and alerts. IAM users, keys and CloudTrail event history cost nothing.

Status: request signing is verified against AWS's published Signature Version 4 example; the full create-and-watch loop has not yet been run against a live account. Treat it as a preview.

## Being told about an alert

Every alert says, in plain words, **who** (this computer, a device on your network, or an address on the internet), **what** bait, **how** it was used, and **what to do next**. Pick any mix:

| You have | Use |
|---|---|
| Nothing set up | `--desktop`: a popup on this computer (Windows, Linux, macOS) |
| A phone | the free ntfy app: subscribe to a topic name nobody would guess, then `--webhook https://ntfy.sh/<topic>`. A Telegram bot URL or a Discord webhook works too |
| Gmail or Outlook | `--email-to you@gmail.com` with an app password in `LURE_SMTP_PASSWORD` (never saved) |
| Slack, Teams, a SIEM | `--webhook URL` (Slack blocks, Teams cards, plain JSON for anything else) or `--syslog HOST` |

`lure init` asks which one you want and saves the answer in your own config folder (`%APPDATA%\lure` or `~/.config/lure`), never next to the baits.

## Usage statistics

Lure sends anonymous usage statistics so we can see which commands people use and fix what breaks. Each event carries only: the command (demo, init, listen, test...), the Lure version, the operating system and Python version, the bait profile name, and for each alert only its severity, its service (rdp, http, openvpn...) and whether it came from the demo. Each install gets a random ID that is not linked to you. `lure demo` sends nothing at all.

Never sent: IP addresses, hostnames, usernames, bait file names or contents, alert details, webhook URLs or email addresses. The code is in `lure/telemetry.py`.

Turn it off with `LURE_NO_TELEMETRY=1` (or the common `DO_NOT_TRACK=1`). Lure says this once, the first time it runs.

## Still listening

When an alert channel is set (`--desktop`, `--email-to` or `--webhook`), `lure listen` sends a short "Lure is listening" message when it starts and a "still listening" message every 7 days. Silence then never means "is it broken?". Change the interval with `--heartbeat-days`, or turn it off with `--heartbeat-days 0`.

**Weekly digest.** The weekly message carries the digest: every touch classified (internet scanner, password guessing, a single login try, bait used, agent turned, real secret left, agent memory changed, alert flood) with its MITRE ATT&CK technique and what it means for you, the busiest sources, alarms still open, and the last fire drill. Background noise is called noise. Run it any time with `lure digest` (`--days 30`, `--check` to include `lure check`, `--email`, `--webhook URL`, `--json`).

**Fire drill.** A minute after it starts, and then every 30 days (`--drill-days`), `lure listen` sends itself a one-time test login and confirms it was recorded. The drill is never delivered as an alarm; the digest says it passed, and how fast.

**Tamper alarm.** An intruder who finds Lure may simply stop it. `--alive-url` pings a dead-man service (healthchecks.io, Cronitor, Better Stack, Uptime Kuma) every `--alive-minutes` (default 5); that service alerts you when the pings stop. `--alive-file` writes a small status file instead, for your own monitoring:

```
lure listen --ui --alive-url https://hc-ping.com/<your-check-id>
```

`lure listen` and `lure watch` pick up `lure rotate` and `lure record` within about 10 seconds, with no restart.

## At work: tell IT first

Before you plant baits on shared or work drives, tell your IT or security team, so a bait alert is handled as a test or a real intrusion, not mistaken for one. `lure init` asks for your organisation's email domain so the bait email looks like your own mail; you can also pass `--email-domain` to `lure generate`.

## Updates: nothing installs without you

`lure listen` asks PyPI once a day whether a newer Lure exists and, if so, says so in the terminal and on the dashboard. It never installs anything. Run `lure update` to read what changed and type `yes` to install that exact version. The check sends nothing but a normal request to pypi.org; turn it off with `--no-update-check` or `LURE_NO_UPDATE_CHECK=1`. On our side, a release reaches PyPI only after the tests pass on Linux and Windows and a maintainer approves it.

## Local dashboard

```
lure listen --manifest baits/manifest.json --ui
```

Then open http://127.0.0.1:8765 on the listener host. It is an operator console. The incident queue shows one incident per source; the detail pane says why it was flagged, the timeline with the ATT&CK technique for each step, the impact (including what Lure cannot see), what to do, and its handling status. There is also a 24-hour histogram, a live feed, the bait inventory and the alert channels. Run test fires a real bait login at your own listener; export gives every alert as CSV or JSON. Fonts are bundled, so the page makes no outside requests.

## Use it from an AI agent (MCP)

Lure includes an MCP server, so an AI assistant can plant baits, check them and read alerts for you. It speaks the current MCP specification (2026-07-28, including `server/discover`) and still answers the older `initialize` handshake (2025-11-25 and 2025-06-18), so older clients keep working:

```
lure mcp --manifest baits/manifest.json
```

Add it to your MCP client. For Claude Code: `claude mcp add lure -- lure mcp --manifest /path/to/baits/manifest.json`. For Claude Desktop or any client using a JSON config:

```json
{"mcpServers": {"lure": {"command": "python3", "args": ["-m", "lure", "mcp", "--manifest", "/path/to/baits/manifest.json"]}}}
```

| Tool | What it does |
|---|---|
| `lure_status` | Baits live and retired, which were used, open alerts, the attacker's path, and a one-line verdict |
| `lure_alerts` | Recent alerts, filtered by severity or open only |
| `lure_baits` | Every live bait and where it is planted. Never returns passwords |
| `lure_generate` | Write a new bait set (refuses to overwrite an existing one) |
| `lure_record` | Record where a bait was planted |
| `lure_rotate` | Fresh baits; old ones stay retired and keep alerting |
| `lure_acknowledge` | Mark an alert investigated |

Ask it things like *"Has anyone touched a bait this week?"* or *"Rotate the baits and tell me which files to replant."* The server reads the manifest and the alert log that `lure listen` writes; it contacts nothing on the network.

## How detection works

A bait file cannot know when it is used. Something has to see the login attempt, and in Lure that is the listener:

1. `lure generate` writes baits whose addresses point **only at your listener host**, never at a real system.
2. You plant them, and record where with `lure record`.
3. Anyone who tries a bait has to connect to the listener, so the listener sees the attempt. It reads the bait username from the RDP connection request or the HTTP login (Basic or Digest auth, a web login form, a JSON login body, or a query string; the whole request is read, so a login after large headers is not missed); VPN baits are told apart by port.
4. The listener matches the username or port to the manifest.
5. You get one alert with the exact bait file, where you planted it, the time, and the source address.

Bait logins typed into your **real** systems are caught by `lure watch`, which follows their authentication logs (see above).

Tested with a real RDP client (FreeRDP 3), which sends the username Lure reads.

## The attacker's path

Alerts from the same source address are joined into a path on the dashboard, oldest first: for example the spreadsheet, then the RDP file, then the VPN. You see how far someone got and in what order.

## How alerts are graded

- **high:** a bait username was used. Someone found a planted file and tried it.
- **medium:** something connected to the listener host without a bait username, or tried an unknown login. A bare request that is followed within seconds by a bait login (browsers and git always try once without a login) is folded into that one high alert.
- **retired:** a high alert from a rotated-out bait, meaning it was taken before the last rotation.
  Nothing legitimate should connect at all, so a medium alert is still worth a look. A scanner you run yourself is the usual cause.

The same source, service and username alert once per 10 minutes; repeats in that window are still recorded in the timeline (with an attempt number) but do not notify you again. Alerts that carry no bait share a budget of 20 per 10 minutes so a scan cannot flood your pager. **A bait login is never dropped by that budget:** a burst of junk logins raises its own "flood" alert instead of hiding a real one.

## AI triage (optional): `lure triage`

When several alerts fire, `lure triage` asks a language model what they add up to: one intruder moving from bait to bait, a scanner, or your own test, and what to check first. It prints Lure's own rule-based verdict for every alert first, then the model's read, labelled as advisory. The model never decides what is an alert or how severe it is.

It is off until you choose a model:

```bash
LURE_AI=ollama lure triage                     # a model on this machine (Ollama): nothing leaves
pip install "silentmesh-lure[ai]"              # once, for Claude
LURE_AI=anthropic lure triage --hours 48       # Claude Opus 5.5 via the Anthropic API
LURE_AI=anthropic LURE_AI_MODEL=claude-fable-5-1 lure triage   # Anthropic's most capable model
```

For Claude, sign in with `ant auth login` or set `ANTHROPIC_API_KEY`; Lure never stores the key. `LURE_AI_MODEL` picks the model and `LURE_AI_URL` points at a remote Ollama.

`lure triage --json` prints exactly what would be sent, and sends nothing. Only listed alert fields are sent (time, severity, service, source address, bait file and where it was planted, the bait login, Lure's explanation), each cut to 300 characters. For an alert about one of your real secrets (`lure guard`), only the fact that a real secret left is sent: not which one, where it is kept, or its hint. Alert text can contain words an attacker chose, so the model gets it as quoted data, is told never to follow instructions in it, and has no tools.

**Your own tests.** Alerts you caused yourself (a test run against your own listener, a demo you gave) look like an intruder to Lure, because a local intruder also comes from this computer. Mark them, and triage, the AI read and the digest treat them as tests:

```
lure log mark-test --source 127.0.0.1 --hours 24 --log baits/alerts.jsonl    # shows what would change
lure log mark-test --source 127.0.0.1 --hours 24 --log baits/alerts.jsonl --note "agent tests" --yes
lure log unmark-test 1796209498979187 --log baits/alerts.jsonl --yes          # undo one, by id
```

Nothing is filtered until you mark it. The alerts stay in the log, the mark is an appended line that `lure log verify` still checks, and an alert about one of your real secrets is only ever marked by its id.

## Alert integrity

An alert is only useful if it survives. Lure keeps its record of alerts hard to lose and easy to check:

- **Append-only log.** `alerts.jsonl` is only ever added to, never rewritten, and is readable by its owner only. Marking an alert handled appends an acknowledgement line; the original alert stays. `lure listen`, `lure watch`, `lure aws watch` and the MCP server can all write to the same log safely, with ids unique across processes.
- **Damage is reported, not hidden.** A damaged or edited line does not stop Lure from starting: it is skipped, reported when Lure starts, and copied to `alerts.jsonl.corrupt` for inspection.
- **Lure being stopped is itself an alert.** With the tamper alarm (`--alive-url`, see [Still listening](#still-listening)), an outside service tells you when Lure stops checking in.
- **Edits show.** Each line carries a hash of the line before it. `lure log verify` names the first line that was changed or removed. Deleting lines from the end leaves a valid chain, so the weekly digest carries the log's fingerprint: compare it with `lure log verify` to catch that too.
- **Keep a copy off the box.** Someone with full control of the machine running Lure could still rewrite the whole log. Send alerts somewhere else as they happen (`--webhook`, `--syslog` or `--email-to`); that copy is out of an intruder's reach on this host.
- **Releases you can check.** Each release attaches `SHA256SUMS` to its GitHub release, and PyPI shows which workflow built each file (PEP 740 attestations).

## Data handling

Lure runs entirely on your own machines. The listener records the connecting IP and port, the service, the time and the username it was offered. It sends that only to the sinks you configure. Passwords sent to the listener are never read or stored. `lure check` and `lure guard` read files on this machine only, keep only masked hints and salted fingerprints, and never send them anywhere. SilentMesh receives only the anonymous [usage statistics](#usage-statistics), never alert contents, addresses, usernames, file names or secrets. If you turn on [AI triage](#ai-triage-optional-lure-triage) with the Anthropic backend, the alert fields it lists go to Anthropic, not to SilentMesh; the Ollama backend keeps them on your network.

## Use responsibly

Only plant baits on systems you own or are authorised to protect. The person who runs the listener controls the data it records (IP addresses and usernames can be personal data, for example under India's DPDP Act 2023) and is responsible for handling it under their own law.

## Limits

- This is a beta. It catches people who find and use credentials. It does not detect an attacker who never touches the baits.
- The OpenVPN login is encrypted, so VPN baits are identified by their port, not their username.
- Leaks are seen only where Lure is hooked in (`lure scan`, `lure relay`, `lure hook`, an agent's tool layer). Data with no trap or guarded secret in it, and copies that change the values, are not caught.
- Do not point a bait at a real system. In industrial sites, keep baits off the control network.

## Going further

Lure is free for everyone. For industrial sites, the full SilentMesh product adds decoy PLCs and controllers on the plant network itself (Modbus/TCP, S7comm, IEC 60870-5-104, DNP3, OPC UA, SMB), off the control path and fail-open. See https://silentmesh.me.

## Running the tests

```
python3 -m unittest discover -s tests
```

## Community

- **Questions:** [Discussions, Q&A](https://github.com/SilentMesh-Systems/Lure/discussions/categories/q-a)
- **Ideas, bait types and profiles:** [Discussions, Ideas](https://github.com/SilentMesh-Systems/Lure/discussions/2)
- **Show how you use it:** [Show and tell](https://github.com/SilentMesh-Systems/Lure/discussions/categories/show-and-tell)
- **Chat with other users:** [r/SilentMesh on Reddit](https://www.reddit.com/r/SilentMesh/)
- **Bugs:** issues. **Security problems:** report privately (see SECURITY.md).

Contributions are welcome, especially new profiles. See CONTRIBUTING.md and CODE_OF_CONDUCT.md.

## Licence

Lure is dual-licensed: use it under either of

- the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), or
- the MIT licence ([LICENSE-MIT](LICENSE-MIT)),

at your option. Releases up to and including 0.1.0b5 were published under Apache-2.0 only.

Unless you say otherwise, any contribution you submit for inclusion in Lure is dual-licensed as above, with no
additional terms or conditions.
