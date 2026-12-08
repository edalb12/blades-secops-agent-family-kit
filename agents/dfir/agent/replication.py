"""Directory secrets replicated by a non-machine account (the
REPLICATION mark).
"""
import rows as R

MARK = "<- directory secrets replicated by a non-machine account:"
CONTROL_ACCESS = 0x100
RIGHTS = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2": "Get-Changes",
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2": "Get-Changes-All",
    "89e95b76-444d-4c62-991a-0facbeda640c": "Get-Changes-In-Filtered-Set",
}
SECRETS = {"Get-Changes-All", "Get-Changes-In-Filtered-Set"}
HEAD = ("\n\nDirectory replication by accounts that are not domain "
        "controllers (Security 4662, auto-attached; each is a numbered "
        "finding: the account, the rights, the host, the times and the "
        "source when shown; OS Credential Dumping: DCSync, T1003.006):\n")


def _mask(d):
    try:
        return int(str(d.get("AccessMask") or "0"), 16)
    except ValueError:
        return 0


def rights(eid, d):
    """The replication rights one event exercised, as names; an
    empty set when it is not a replication request."""
    if eid != 4662 or str(d.get("ObjectServer") or "") != "DS":
        return set()
    if not _mask(d) & CONTROL_ACCESS:
        return set()
    props = str(d.get("Properties") or "").lower()
    return {name for guid, name in RIGHTS.items() if guid in props}


def _machine(d):
    return str(d.get("SubjectUserName") or "").endswith("$")


def _who(d):
    dom = str(d.get("SubjectDomainName") or "")
    user = str(d.get("SubjectUserName") or "-")
    return f"{dom}\\{user}" if dom else user


def _sources(events, fields):
    """(host, logon ID) -> source address, from 4624."""
    out = {}
    for e in events:
        eid, _, host, d = fields(e)
        ip = str(d.get("IpAddress") or "")
        if eid == 4624 and d.get("TargetLogonId") and ip not in ("", "-"):
            out[(host, str(d["TargetLogonId"]).lower())] = ip
    return out


def _groups(events, fields):
    """(host, account) -> [first, last, count, rights, logon IDs]
    for every replication request by a non-machine account."""
    g = {}
    for e in events:
        eid, t, host, d = fields(e)
        got = rights(eid, d)
        if not got or _machine(d):
            continue
        x = g.setdefault((host, _who(d)), [t, t, 0, set(), set()])
        x[0], x[1] = min(x[0], t), max(x[1], t)
        x[2] += 1
        x[3] |= got
        x[4].add(str(d.get("SubjectLogonId") or "").lower())
    return g


def _row(host, who, x, src):
    first, last, n, got, _ = x
    order = [name for name in RIGHTS.values() if name in got]
    return R.Row(
        "Directory replication",
        "{time} to {time_last}  {host}  {who}: {count} requests for "
        "{rights} (Security 4662, Control Access) from {src}",
        {"time": first, "time_last": last, "host": host, "who": who,
         "count": n, "rights": ", ".join(order), "src": src},
        (R.Mark("REPLICATION", MARK + " {who}", {"who": who}),))


def rows(events, fields):
    """One marked row per host and account that replicated
    secrets; an account that only read changes gets none."""
    events = list(events)
    src = _sources(events, fields)
    out = []
    for (host, who), x in sorted(_groups(events, fields).items(),
                                 key=lambda kv: kv[1][0]):
        if not x[3] & SECRETS:
            continue
        ips = sorted({src[(host, i)] for i in x[4] if (host, i) in src})
        out.append(_row(host, who, x, ", ".join(ips) or "a source not shown"))
    return out


def _hunt_rows(src):
    """Directory secrets replicated by a non-machine account
    (Security 4662): DCSync, T1003.006."""
    return rows(src.events("Security"), src.fields)


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 10)
