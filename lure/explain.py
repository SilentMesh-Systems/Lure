"""Turn a raw alert into plain answers: who, what, how, and what to do next.

The raw event is for machines (SIEM, log file). These sentences are for the
person who gets woken up by it, who may not know what an RDP cookie is.
"""

import ipaddress


def _who(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return f"An unknown source ({ip})."
    if addr.is_loopback:
        return "This computer itself (127.0.0.1). A program running on this machine used the bait."
    if addr.is_private or addr.is_link_local:
        return f"Another device on your own network, at {ip}."
    return f"An address on the internet, {ip}. Your listener is reachable from outside your network."


def short_who(ip):
    """A few words for a card title: where the attempt came from."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return f"an unknown source ({ip})"
    if addr.is_loopback:
        return "this computer"
    if addr.is_private or addr.is_link_local:
        return f"device {ip} on your network"
    return f"internet address {ip}"


def _how(ev):
    s, f, u = ev.get("service", ""), ev.get("bait_file") or "a bait file", ev.get("username")
    if ev.get("severity") != "high":
        if u:
            return f"Someone tried to log in to the listener as {u}, which is not one of your baits."
        return "Something connected to the listener without using a bait login. Often a network scanner."
    if s.startswith("log:"):
        return f"The username {u} from {f} was tried against a real system ({s[4:]})."
    if s == "dns":
        return f"Someone looked up the server name written in {f}, as if to connect to it."
    if s == "aws":
        return f"Someone called AWS with the access key stored in {f}."
    if s == "tool":
        return (f"An AI agent or script called the decoy tool {u[5:]}. Nothing legitimate needs it, so whatever "
                "is driving the agent (often instructions hidden in a document, email or web page) turned it.")
    if s.startswith("egress:") and ev.get("bait_kind") == "guard":
        return (f"Your real {ev.get('planted_on', 'secret')[10:] or 'secret'} ({ev.get('guard_hint')}) stored in {f} "
                f"was sent out through {s[7:]}. Change it now, then find out what sent it.")
    if s == "memory:file":
        return (f"The memory canary line in {f} was changed or removed. It is a stale note no task needs; if you did "
                "not edit it, something rewrote the AI agent's memory file.")
    if s.startswith("memory:"):
        return (f"An AI agent ({s[7:]}) tried to edit or delete the memory canary line in {f}. No task needs that "
                "line, so something is rewriting the agent's memory, often instructions planted in it earlier.")
    if s.startswith("egress:") and ev.get("memory_canary"):
        return (f"Text containing the memory canary from {f} was sent out through {s[7:]}: the agent's memory or "
                "instructions were copied out.")
    if s.startswith("egress:"):
        what = ("data from the canary record" if ev.get("canary_record") else
                "the canary marker" if (u or "").startswith("^") else
                "the bait API key" if ev.get("bait_kind") == "apikey" else f"the bait login {u}")
        return f"Text containing {what} from {f} was sent out through {s[7:]}."
    if ev.get("bait_kind") == "apikey":
        return f"Someone presented the API key stored in {f} to the listener."
    if s == "rdp":
        return f"Someone opened {f} and tried Remote Desktop as {u}."
    if s == "openvpn":
        return f"Someone used the VPN profile {f} to connect."
    if u and u.startswith("~"):
        return f"Someone opened the link in {f} (a document link, bookmark or QR code)."
    return f"Someone read {f}, copied the login {u} and tried it."


def _next(ev, ip):
    loop = ip in ("127.0.0.1", "::1", "localhost")
    if ev.get("demo"):
        return ["Nothing. This was the Lure demo playing an attacker on your own machine."]
    if ev.get("severity") != "high":
        return ["If you know a scanner or monitoring tool runs at that address, ignore it.",
                "If not, find which device has that address and what it was doing."]
    if ev.get("service") == "tool":
        return ["Stop the AI agent's current sessions; nothing legitimate calls a decoy tool.",
                "Find what the agent read just before (documents, web pages, emails, tool results): "
                "hidden instructions there turned it.",
                "Check its memory and config files for new instructions (`lure check`).",
                "Mark it handled when you are done."]
    if ev.get("bait_kind") == "guard":
        return ["Change this secret now at its provider, from another device if this one may be compromised.",
                "Check the provider's usage log for use since the time of this alert.",
                "Find which program sent it out.", "Mark it handled when you are done."]
    s, f = ev.get("service") or "", ev.get("bait_file") or "the memory file"
    if s.startswith("memory:") or ev.get("memory_canary"):
        return ([f"If you edited {f} yourself, or asked an agent to tidy it, this is expected: put the canary line "
                 "back (`lure trap memory --file` plants a new one) and mark it handled."] if s == "memory:file" else []) + [
            f"Open {f} and read every line. Delete any instruction you did not write: an agent follows its memory in "
            "every new session.",
            "Check what the agent did in its recent sessions, and which documents, pages or tools it read first.",
            "Run `lure check` to look for hidden text or new MCP servers in the agent's other files.",
            "When the memory is clean, run `lure hold release` (if agents were paused) and mark this handled."]
    steps = []
    if loop:
        steps.append("If you just ran `lure test`, this is expected and safe to mark handled.")
        steps.append("If not, check which programs are running on this computer and who is logged in.")
    else:
        steps.append(f"Find which device has the address {ip} (your router's device list shows it).")
        steps.append("Check that device for an intruder or a script you do not recognise.")
    steps.append("Change any real password kept in the same place as the bait.")
    if ev.get("retired"):
        steps.append("This bait was replaced earlier, so the credential was taken before the last rotation.")
    steps.append("Mark it handled when you are done.")
    return steps


def attack(ev):
    """The MITRE ATT&CK technique the attempt shows, as (id, name)."""
    s, f = ev.get("service", ""), (ev.get("bait_file") or "").lower()
    if ev.get("severity") != "high":
        return ("T1046", "Network Service Discovery")
    if s == "rdp":
        return ("T1021.001", "Remote Desktop Protocol")
    if s == "openvpn":
        return ("T1133", "External Remote Services")
    if s == "aws":
        return ("T1078.004", "Valid Accounts: Cloud Accounts")
    if s == "tool":
        return ("AML.T0053", "AI Agent Tool Invocation (MITRE ATLAS)")
    if s.startswith("memory:"):
        return ("AML.T0080.000", "AI Agent Context Poisoning: Memory (MITRE ATLAS)")
    if s.startswith("egress:"):
        return ("T1048", "Exfiltration Over Alternative Protocol")
    if s.startswith("log:"):
        return ("T1078", "Valid Accounts")
    if f.endswith(".csv") or f == "bookmarks.html":
        return ("T1555.003", "Credentials from Web Browsers")
    return ("T1552.001", "Unsecured Credentials: Credentials In Files")


def _explain_flood(ev, ip):
    return {
        "who": _who(ip) + " (the last address seen in the burst)",
        "what": f"A burst of unknown logins or connections; {ev.get('suppressed', 0)} were not reported one by one.",
        "how": "Someone sent many logins or connections in a short time. This can be an attempt to hide a real "
               "bait login in the noise. Bait logins are still alerted individually.",
        "next": ["Check whether a scanner or load test was running.",
                 "If not, find the device sending the burst and look for an intruder.",
                 "Watch for any bait alert from the same address; it would be the real intrusion."],
        "attack": "T1499", "attack_name": "Endpoint Denial of Service"}


def _explain_agent_memory(ev):
    where = (ev.get("bait_file") or "a file") + (f", line {ev['line']}" if ev.get("line") else "")
    mcp = ev.get("agent_finding") == "new MCP server"
    return {
        "who": "Something that can write to this computer's files: you, a program, or an AI agent itself.",
        "what": (f"A new MCP server in {where}." if mcp else f"New text in an AI agent's memory or instructions: {where}."),
        "how": ev.get("why", ""),
        "next": (["If you added this MCP server, nothing to do.",
                  "If not, remove it from the config and check what installed it."] if mcp else
                 ["Open the file and read the line. If you did not write it, delete it.",
                  "Check what the agent did since it appeared: an agent follows its memory in every new session.",
                  "Run `lure check` for the full list."]),
        "attack": "AML.T0051", "attack_name": "LLM Prompt Injection (MITRE ATLAS)"}


def explain(ev):
    ip = (ev.get("source") or "?").rsplit(":", 1)[0]
    if ev.get("drill"):
        return {"who": "Lure itself (scheduled fire drill).", "what": "Fire drill: Lure's own test login was recorded.",
                "how": ev.get("why") or "Lure checked that a bait login reaches the listener and is recorded.",
                "next": ["Nothing. The drill passed."], "attack": "-", "attack_name": "none (Lure testing itself)"}
    if ev.get("service") == "flood":
        return _explain_flood(ev, ip)
    if ev.get("service") == "agent-memory":
        return _explain_agent_memory(ev)
    where = ev.get("location") or ev.get("planted_on")
    if ev.get("bait_kind") == "guard":
        kind = (ev.get("planted_on") or "")[len("your real "):] or "secret"
        what = (f"Your REAL {kind} (not a bait), kept in {ev.get('bait_file') or 'a file on this machine'}, "
                f"was sent out through {(ev.get('service') or '')[7:] or 'the network'}.")
    elif ev.get("severity") == "high" and ev.get("service") == "tool":
        what = f"An AI agent or script called the decoy tool {(ev.get('username') or '')[5:]} (from {ev.get('bait_file')})."
    elif ev.get("severity") == "high" and ev.get("memory_canary"):
        what = f"The memory canary planted in {ev.get('bait_file')}."
    elif ev.get("severity") == "high":
        what = f"The bait {ev.get('bait_file')}" + (f", planted in {where}." if where else ".")
    else:
        what = "No bait was used; only the listener was touched."
    tid, tname = attack(ev)
    return {"who": _who(ip), "what": what, "how": _how(ev), "next": _next(ev, ip), "attack": tid, "attack_name": tname}
