"""Network connections and DNS queries by process, including ones
no rule hits. A row with no verdict weight: no mark, no need, no
must-name."""
from collections import Counter

import rows as R
import small_case

CAP = 15
TOP = 3
SYSMON = "microsoft-windows-sysmon/operational"
SECTION = "Network by process"
WINDOWS = "c:\\windows\\"
KERNEL = "system"
FIRST = set(small_case.PROXY) | small_case.SHELLS
HEAD = ("\n\nNetwork connections and DNS queries by process "
        "(auto-attached, Sysmon 3 and 22, per host and image: the "
        "destinations and the names queried, with counts and the first "
        "and last times; programs outside the Windows folder, with no "
        "path, proxy-execution binaries, shells and script hosts first, "
        "then Windows' own binaries, fewest events first; at most "
        f"{CAP} processes, {TOP} destinations and {TOP} names each; each "
        "line is evidence to weigh, not a finding by itself):\n")


def _channel(e):
    return str(((e.get("Event") or {}).get("System") or {})
               .get("Channel") or "").lower()


def _peer(d):
    """A connection's other end, as Sysmon 3 logged it."""
    port = str(d.get("DestinationPort") or "-")
    if str(d.get("Initiated") or "").lower() == "false":
        return f"in from {d.get('SourceIp') or '-'} to port {port}"
    return f"{d.get('DestinationIp') or '-'}:{port}"


def _tier(image):
    """0: outside the Windows folder, no path, or a first-tier
    binary; 1: Windows' own."""
    path = str(image or "").replace("/", "\\").lower()
    if path == KERNEL:
        return 1
    if not path.startswith(WINDOWS):
        return 0
    return 0 if small_case._base(path) in FIRST else 1


def _top(c):
    """The TOP most frequent with counts, then how many more."""
    got = sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))
    text = ", ".join(f"{k} x{n}" for k, n in got[:TOP])
    return text + (f", {len(got) - TOP} more" if len(got) > TOP else "")


def _groups(events, fields):
    """(host, image) -> [first, last, peers, names]."""
    g = {}
    for e in events:
        eid, t, host, d = fields(e)
        if eid not in (3, 22) or _channel(e) != SYSMON:
            continue
        x = g.setdefault((host, str(d.get("Image") or "-")),
                         [t, t, Counter(), Counter()])
        x[0], x[1] = min(x[0], t), max(x[1], t)
        if eid == 3:
            x[2][_peer(d)] += 1
        else:
            x[3][str(d.get("QueryName") or "-").rstrip(".")] += 1
    return g


def _row(host, image, x, cut):
    first, last, peers, names = x
    n3, n22 = sum(peers.values()), sum(names.values())
    form = "{time} to {time_last}  {host}  {image}: {count} events"
    cols = {"time": first, "time_last": last, "host": host,
            "image": cut(image), "count": n3 + n22}
    if n3:
        form += "; {conns} connections to {peers}"
        cols.update(conns=n3, peers=cut(_top(peers)))
    if n22:
        form += "; {queries} DNS queries for {names}"
        cols.update(queries=n22, names=cut(_top(names)))
    return R.Row(SECTION, form, cols)


def rows(events, fields, cut):
    """One row (no mark) per host and image, in the gate's order."""
    g = _groups(events, fields)
    order = sorted(g.items(), key=lambda kv: (
        _tier(kv[0][1]), sum(kv[1][2].values()) + sum(kv[1][3].values()),
        str(kv[1][0]), str(kv[0][0]), kv[0][1]))
    return [_row(host, image, x, cut) for (host, image), x in order]


def _hunt_rows(src):
    """Sysmon 3 and 22 per host and image."""
    return rows(src.events(SYSMON), src.fields, src.cut)


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, CAP, "dns_client")
