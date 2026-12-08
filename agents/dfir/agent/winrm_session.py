"""Processes started in an incoming WinRM session. A row with no
verdict weight: no mark, no need, no must-name."""
import datetime

import rows as R

HOSTS = {"wsmprovhost.exe": "PowerShell remoting",
         "winrshost.exe": "winrs"}
CONSOLE = "conhost.exe"
PORTS = {"5985", "5986"}
SYSMON = "microsoft-windows-sysmon/operational"
INBOUND_5156 = "%%14592"
SOURCE_WINDOW = 600
HEAD = ("\n\nProcesses started in incoming WinRM sessions (Sysmon 1 or "
        "Security 4688 under wsmprovhost.exe or winrshost.exe, "
        "auto-attached; each is a numbered finding: the account, the "
        "host, what was started, the times and the source when shown; "
        "Remote Services: Windows Remote Management, T1021.006):\n")


def _base(path):
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _secs(t):
    """Seconds since the epoch of a record's UTC time, to the
    second; None when it does not parse."""
    try:
        return datetime.datetime.strptime(
            str(t)[:19], "%Y-%m-%dT%H:%M:%S").replace(
                tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        return None


def _loopback(ip):
    ip = str(ip).lower()
    return ip.startswith("127.") or ip in ("::1", "::ffff:127.0.0.1")


def _who_4688(d):
    user = str(d.get("SubjectUserName") or "-")
    dom = str(d.get("SubjectDomainName") or "")
    return f"{dom}\\{user}" if dom else user


def start(eid, d):
    """(plugin host, child, account) when this event is a process
    the WinRM plugin host started; None otherwise."""
    if eid == 1:
        par, img, who = (d.get("ParentImage"), d.get("Image"),
                         str(d.get("User") or "-"))
    elif eid == 4688:
        par, img, who = (d.get("ParentProcessName"),
                         d.get("NewProcessName"), _who_4688(d))
    else:
        return None
    par, img = _base(par), _base(img)
    if par not in HOSTS or not img or img == CONSOLE or img in HOSTS:
        return None
    return par, img, who


def source(eid, d):
    """The source address of an inbound WinRM connection; None
    when this event is not one."""
    if eid == 3:
        if (str(d.get("Initiated") or "").lower() == "false"
                and str(d.get("DestinationPort") or "") in PORTS):
            return str(d.get("SourceIp") or "") or None
    elif eid == 5156:
        if (str(d.get("Direction") or "") == INBOUND_5156
                and str(d.get("DestPort") or "") in PORTS):
            return str(d.get("SourceAddress") or "") or None
    return None


def _read(events, fields):
    """(starts by (host, source of the start), inbound sources):
    starts as (time, plugin host, child, account), sources as
    (host, time, address)."""
    starts, srcs = {}, []
    for e in events:
        eid, t, host, d = fields(e)
        got = start(eid, d)
        if got:
            starts.setdefault((host, eid), []).append((t,) + got)
            continue
        ip = source(eid, d)
        if ip:
            srcs.append((host, t, ip))
    return starts, srcs


def _one_source(starts):
    """Per host, Sysmon's starts when it shows any, else 4688's:
    the same start in both is counted once."""
    out = {}
    for (host, eid), xs in starts.items():
        if eid == 1 or (host, 1) not in starts:
            out.setdefault(host, []).extend(xs)
    return out


def _groups(per_host):
    """(host, account, plugin host) -> [first, last, count, children]."""
    g = {}
    for host, xs in per_host.items():
        for t, par, img, who in xs:
            x = g.setdefault((host, who, par), [t, t, 0, set()])
            x[0], x[1] = min(x[0], t), max(x[1], t)
            x[2] += 1
            x[3].add(img)
    return g


def _sources_for(host, first, last, srcs):
    """Addresses of inbound WinRM connections to host in the
    window; None when every one seen is loopback (a local
    session)."""
    lo, hi = _secs(first), _secs(last)
    got = set()
    for h, t, ip in srcs:
        s = _secs(t)
        if h == host and None not in (lo, hi, s) and \
                lo - SOURCE_WINDOW <= s <= hi:
            got.add(ip)
    remote = sorted(ip for ip in got if not _loopback(ip))
    if got and not remote:
        return None
    return remote


def _row(host, who, par, x, src):
    first, last, n, kids = x
    return R.Row(
        "WinRM sessions",
        "{time} to {time_last}  {host}  {who}: {parent} ({how}) started "
        "{children}, process starts: {count}, in an incoming WinRM "
        "session from {src}",
        {"time": first, "time_last": last, "host": host, "who": who,
         "parent": par, "how": HOSTS[par], "children": ", ".join(sorted(kids)),
         "count": n, "src": src},
        ())


def rows(events, fields):
    """One row (no mark) per host, account and plugin host that
    started a process in a remote WinRM session."""
    starts, srcs = _read(events, fields)
    out = []
    for (host, who, par), x in sorted(
            _groups(_one_source(starts)).items(), key=lambda kv: kv[1][0]):
        src = _sources_for(host, x[0], x[1], srcs)
        if src is None:
            continue
        out.append(_row(host, who, par, x, ", ".join(src)
                        or "a source not shown"))
    return out


def _hunt_rows(src):
    """Processes started in an incoming WinRM session (Sysmon 1 or
    Security 4688): T1021.006."""
    return rows(src.events(SYSMON, "Security"), src.fields)


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 10)
