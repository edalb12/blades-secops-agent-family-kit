"""Parts of triage.logon_summary: an event's group
key, its time and logon ID under that key, and _hosts set again.
Behaviour unchanged; triage imports every name back. Every triage name
they read goes through _T, so a patch on triage reaches them.
"""

_T = None


def _logon_key(eid, s, d):
    """A 4624 or 4648 event's group key in logon_summary; None for a
    machine account, anonymous or system logon, a logon type not
    counted, or a 4648 to localhost."""
    user = str(d.get("TargetUserName") or "-")
    dom = str(d.get("TargetDomainName") or "")
    if user.endswith("$") or user.upper() in ("-", "ANONYMOUS LOGON") \
            or dom.upper() in _T.SYS_DOMAINS:
        return None
    host = str(s.get("Computer") or "?")
    ip = str(d.get("IpAddress") or "-").replace("::ffff:", "")
    if eid == 4624:
        lt = str(d.get("LogonType"))
        if lt not in _T.LOGON_TYPES:
            return None
        key = (eid, host, ip, f"{dom}\\{user}", lt,
               str(d.get("AuthenticationPackageName") or "?"))
    else:
        srv = str(d.get("TargetServerName") or "-")
        if srv.lower() == "localhost":
            return None
        proc = str(d.get("ProcessName") or "-").split("\\")[-1]
        how = (f"by {proc}" if proc != "-"
               else f"for {d.get('TargetInfo') or '?'}")
        key = (eid, host, f"{srv} ({ip})", f"{dom}\\{user}", "", how)
    return key


def _logon_add(g, key, eid, s, d):
    """One event's time, and a 4624's logon ID, under its group key."""
    t = (s.get("TimeCreated_attributes") or {}).get("SystemTime", "")
    v = g.setdefault(key, {"times": [], "ids": []})
    v["times"].append(t)
    lid = d.get("TargetLogonId")
    if eid == 4624 and lid and lid not in v["ids"]:
        v["ids"].append(lid)


def _logon_hosts(ips, seen):
    """_hosts set again: every host in the evidence, each with the
    source IPs only it was seen using."""
    _T._hosts.clear()
    _T._hosts.update({h: set() for h in seen})
    for ip, hs in ips.items():
        if len(hs) == 1:
            _T._hosts[next(iter(hs))].add(ip)
