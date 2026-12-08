"""Share access beyond ADMIN$ and drive shares (events 5140 and
5145). A row with no verdict weight: no mark, no need, no must-name."""
import re

import rows as R

CAP = 20
NAMES = 5
SECTION = "Share access"
ADMIN = re.compile(r"^(?:ADMIN|[A-Z])\$$", re.I)
LOCAL = {"", "-", "127.0.0.1", "::1"}
BITS = ((0x1, "read"), (0x2, "write"), (0x4, "append"),
        (0x20, "execute"), (0x40, "delete"), (0x10000, "delete"),
        (0x40000, "change permissions"), (0x80000, "change owner"))
FORM = ("{time} to {time_last}  {src} -> {host} {share}: {count} accesses "
        "by {acct} ({events}); access {access}; names {names}; {logon}")
HEAD = ("\n\nShare access beyond ADMIN$ and drive shares (auto-attached, "
        "Security 5140 and 5145, machine accounts left out: per share, "
        "account and source, the access kinds, the names asked for and "
        "the 4624 logon with the same logon ID")
TECH = ("; IPC$ opened from another address is SMB/Windows Admin "
        "Shares, T1021.002: remote service control and other named "
        "pipes go through it")
TAIL = "; each line is evidence to weigh, not a finding by itself):\n"


def _share(d):
    return str(d.get("ShareName") or "").rsplit("\\", 1)[-1]


def access(mask):
    """Code's words for an access mask, in BITS' order."""
    try:
        m = int(str(mask or "0"), 16)
    except ValueError:
        return []
    out = []
    for bit, word in BITS:
        if m & bit and word not in out:
            out.append(word)
    return out


def _logons(events, fields):
    """(host, logon ID) -> the 4624's words."""
    out = {}
    for e in events:
        eid, t, host, d = fields(e)
        lid = str(d.get("TargetLogonId") or "").lower()
        if eid == 4624 and lid:
            out.setdefault((host, lid), (
                f"4624 type {d.get('LogonType') or '?'} at {t} by "
                f"{d.get('AuthenticationPackageName') or '?'} from "
                f"{d.get('WorkstationName') or '-'} "
                f"({d.get('IpAddress') or '-'})"))
    return out


def _groups(events, fields):
    """(host, share, account, source) -> [first, last, counts by
    event, access words, names, logon IDs]."""
    g = {}
    for e in events:
        eid, t, host, d = fields(e)
        if eid not in (5140, 5145):
            continue
        share, user = _share(d), str(d.get("SubjectUserName") or "-")
        if not share or ADMIN.match(share) or user.endswith("$"):
            continue
        dom = str(d.get("SubjectDomainName") or "")
        key = (host, share, f"{dom}\\{user}" if dom else user,
               str(d.get("IpAddress") or "-"))
        x = g.setdefault(key, [t, t, {5140: 0, 5145: 0}, [], [], []])
        x[0], x[1] = min(x[0], t), max(x[1], t)
        x[2][eid] += 1
        for k, v in ((3, access(d.get("AccessMask"))),
                     (4, [str(d.get("RelativeTargetName") or "")]),
                     (5, [str(d.get("SubjectLogonId") or "").lower()])):
            x[k] += [w for w in v if w and w not in x[k]]
    return g


def _logon_text(lids, logons, host):
    if not lids:
        return "no logon ID"
    got = [f"logon {lid}: {logons[(host, lid)]}" if (host, lid) in logons
           else f"logon {lid}: no 4624 for it in the evidence"
           for lid in lids[:2]]
    return "; ".join(got) + (f"; {len(lids) - 2} more logon IDs"
                             if len(lids) > 2 else "")


def rows(events, fields, cut):
    """One row (no mark) per host, share, account and source, in
    time order."""
    events = list(events)
    logons, out = _logons(events, fields), []
    for (host, share, acct, src), x in _groups(events, fields).items():
        first, last, n, words, names, lids = x
        out.append(R.Row(SECTION, FORM, {
            "time": first, "time_last": last, "src": src, "host": host,
            "share": share, "count": n[5140] + n[5145], "acct": acct,
            "events": f"5140 x{n[5140]}, 5145 x{n[5145]}",
            "access": ", ".join(words) or "none shown",
            "names": cut(", ".join(names[:NAMES])
                         + (", ..." if len(names) > NAMES else "")) or "-",
            "logon": cut(_logon_text(lids, logons, host))}))
    return sorted(out, key=lambda r: (str(r.cols["time"]),
                                      R.render_row(r)))


def heads(found):
    """The head for the rows found: the technique only when a row
    is IPC$ from a remote source."""
    remote = any(r.cols["share"].upper() == "IPC$" and r.cols["src"] not in LOCAL
                 for r in found)
    return HEAD + (TECH if remote else "") + TAIL


def _hunt_rows(src):
    """Every share but ADMIN$ and drive shares (5140, 5145)."""
    return rows(src.events("Security"), src.fields, src.cut)


HUNT_SECTION = R.HuntSection(heads(()), _hunt_rows, CAP, heads=heads)
