"""LSASS memory read by a person's process: OS Credential Dumping,
LSASS Memory (T1003.001).
"""
import re

import rows as R

SYSMON = "Microsoft-Windows-Sysmon/Operational"
VM_READ = 0x10
WALK = 3
SERVICE_SID = re.compile(r"S-1-5-(?:18|19|20)$|S-1-5-(?:90|96)-", re.I)
SERVICE_NAME = {"system", "local service", "network service"}
SERVICE_DOMAIN = {"window manager", "font driver host"}


def number(x):
    """An event's number field: hex with 0x, else decimal; None
    when it is neither."""
    s = str(x if x is not None else "").strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None


def base(path):
    """A path's file name, lower case."""
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def person(who):
    """The account is a person's (or an attacker's): not empty,
    not SYSTEM, LOCAL SERVICE, NETWORK SERVICE, a window manager or
    font driver account, or a machine account (NAME$)."""
    w = str(who or "").strip()
    if w in ("", "-", "?"):
        return False
    if w.upper().startswith("S-1-"):
        return not SERVICE_SID.match(w)
    dom, _, name = w.replace("/", "\\").rpartition("\\")
    return not (name.lower() in SERVICE_NAME or name.endswith("$")
                or dom.lower() in SERVICE_DOMAIN)


def access(eid, d):
    """(target path, source path, pid, rights, account, rights
    as written) of a process-handle event, or None."""
    if eid == 10:
        return (d.get("TargetImage"), d.get("SourceImage"),
                number(d.get("SourceProcessId")),
                number(d.get("GrantedAccess")), d.get("SourceUser"),
                str(d.get("GrantedAccess") or ""))
    if eid in (4656, 4663):
        return (d.get("ObjectName"), d.get("ProcessName"),
                number(d.get("ProcessId")), number(d.get("AccessMask")),
                d.get("SubjectUserSid") or d.get("SubjectUserName"),
                str(d.get("AccessMask") or ""))
    return None


def _target_id(d):
    """One target process of a Sysmon 10: its ID, else its path."""
    return d.get("TargetProcessGUID") or d.get("TargetProcessId") or (
        str(d.get("TargetImage") or "").lower())


def _who(eid, d):
    """The account as the event names it, for the row."""
    if eid == 10:
        return str(d.get("SourceUser") or "")
    dom, name = d.get("SubjectDomainName"), d.get("SubjectUserName")
    return f"{dom}\\{name}" if dom and name else str(
        name or d.get("SubjectUserSid") or "")


def _add(g, key, t, eid, mask, who, path):
    x = g.setdefault(key, {"time": t, "time_last": t, "count": 0,
                           "eids": set(), "masks": [], "who": who,
                           "path": str(path or "")})
    x["time"], x["time_last"] = min(x["time"], t), max(x["time_last"], t)
    x["count"] += 1
    x["eids"].add(eid)
    if mask not in x["masks"]:
        x["masks"].append(mask)


def reads(events, fields):
    """The lsass reads by a person's process that is not walking
    the process list, one dict per host, pid, process and account:
    host, pid, src (file name), path, who, time, time_last, count,
    eids (sorted), masks (as written). fields: (eid, time, host,
    EventData) of one event."""
    others, g = {}, {}
    for e in events:
        eid, t, host, d = fields(e)
        got = access(eid, d)
        if got is None:
            continue
        tgt, src, pid, rights, acct, mask = got
        if eid == 10 and base(tgt) != "lsass.exe":
            others.setdefault((host, pid), set()).add(_target_id(d))
            continue
        if (base(tgt) != "lsass.exe" or rights is None
                or not rights & VM_READ or not person(acct)):
            continue
        _add(g, (host, pid, base(src), _who(eid, d)), t, eid, mask,
             _who(eid, d), src)
    out = []
    for (host, pid, src, who), x in sorted(g.items(),
                                           key=lambda kv: kv[1]["time"]):
        if len(others.get((host, pid), ())) > WALK:
            continue
        out.append(dict(x, host=host, pid=pid, src=src,
                        eids=sorted(x["eids"])))
    return out


MARK = "<- LSASS memory read by"
HEAD = ("\n\nProcesses that read LSASS memory (auto-attached, "
        "Sysmon 10 or Security 4656/4663; each is a numbered "
        "finding: the process, account, host and time; OS "
        "Credential Dumping: LSASS Memory, T1003.001):\n")


def _hunt_rows(src):
    """LSASS memory read by a person's process that is not walking
    the process list: one marked row per host, process and
    account."""
    return [R.Row(
        "LSASS reads",
        "{time} to {time_last}  {host}  {path} (pid {pid}) as {who} "
        "opened lsass.exe to read its memory (access {masks}): "
        "{count} events ({eids})",
        {"time": x["time"], "time_last": x["time_last"],
         "host": x["host"], "path": x["path"], "pid": x["pid"],
         "who": x["who"] or "?", "masks": ", ".join(x["masks"]),
         "count": x["count"],
         "eids": ", ".join(str(i) for i in x["eids"])},
        (R.Mark("LSASS_READ", MARK + " {src}", {"src": x["src"]}),))
        for x in reads(src.events(SYSMON, "Security"), src.fields)]


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 10)
