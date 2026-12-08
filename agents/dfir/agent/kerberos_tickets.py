"""Kerberos service tickets. A row with no verdict weight: no mark,
no need, no must-name."""
from collections import Counter

import rows as R

EID = 4769
SPREAD = 5
ENC = {"0x17": "RC4", "0x18": "RC4", "0x1": "DES", "0x3": "DES",
       "0x11": "AES", "0x12": "AES"}
WEAK = {"RC4", "DES"}
ORDER = ("AES", "RC4", "DES", "other")
COUNTED = "\n\nKerberos service tickets, counted:\n"
HEAD = ("\n\nKerberos service tickets (Security 4769, auto-attached; a row "
        "per account and source that asked for RC4 or DES tickets for "
        f"{SPREAD} or more user-style service names, not ending in \"$\": "
        "the request pattern of Steal or Forge Kerberos Tickets: "
        "Kerberoasting, T1558.003; every other ticket counted in one "
        "line per host):\n")


def _enc(v):
    """(code's word for the encryption, the value as logged)."""
    v = str(v or "").strip().lower()
    return ENC.get(v, "other"), v


def _src(ip):
    ip = str(ip or "").strip() or "-"
    return ip[7:] if ip.lower().startswith("::ffff:") else ip


def _read(events, fields):
    """Each 4769 as (host, account, source, encryption word, logged
    value, service, status, time)."""
    out = []
    for e in events:
        eid, t, host, d = fields(e)
        if eid != EID:
            continue
        word, val = _enc(d.get("TicketEncryptionType"))
        out.append((host, str(d.get("TargetUserName") or "-"),
                    _src(d.get("IpAddress")), word, val,
                    str(d.get("ServiceName") or "-"),
                    str(d.get("Status") or "-").lower(), t))
    return out


def _user_style(svc):
    return not svc.endswith("$") and svc.lower() != "krbtgt"


def _machine(svc):
    return svc.endswith("$")


def _bursts(tickets):
    """(host, account, source, word) whose weak tickets name SPREAD
    or more user-style services."""
    names = {}
    for host, who, src, word, _, svc, _, _ in tickets:
        if word in WEAK and _user_style(svc):
            names.setdefault((host, who, src, word), set()).add(svc)
    return {k for k, v in names.items() if len(v) >= SPREAD}


def _fails(xs):
    """Failure codes and their counts, or None for no failures."""
    c = Counter(x[6] for x in xs if x[6] != "0x0")
    return ", ".join(f"{k}: {n}" for k, n in sorted(c.items())) or None


def _tail(xs, cols):
    """The failures part of a row's form, its column set in cols."""
    f = _fails(xs)
    if f is None:
        return "no failures"
    cols["fails"] = f
    return "failures: {fails}"


def _burst_row(key, xs):
    host, who, src, word = key
    svcs = {x[5] for x in xs}
    vals = sorted({x[4] for x in xs})
    cols = {"time": min(x[7] for x in xs), "time_last": max(x[7] for x in xs),
            "host": host, "who": who, "src": src, "count": len(xs),
            "services": len(svcs),
            "machine": sum(1 for s in svcs if _machine(s))}
    tail = _tail(xs, cols)
    return R.Row(
        "Kerberos tickets",
        "{time} to {time_last}  {host}  {who} from {src}: {count} tickets "
        f"in {word} ({', '.join(vals)}) for {{services}} service names, "
        "machine ($) names: {machine}; " + tail, cols, ())


def _line(host, xs):
    svcs = {x[5] for x in xs}
    by = Counter(x[3] for x in xs)
    cols = {"time": min(x[7] for x in xs), "time_last": max(x[7] for x in xs),
            "host": host, "count": len(xs),
            "accounts": len({x[1] for x in xs}),
            "sources": len({x[2] for x in xs}), "services": len(svcs),
            "machine": sum(1 for s in svcs if _machine(s))}
    kinds = []
    for w in ORDER:
        if by[w]:
            cols["n_" + w] = by[w]
            kinds.append(f"{w} {{n_{w}}}")
    tail = _tail(xs, cols)
    return R.Row(
        "Kerberos tickets",
        "{time} to {time_last}  {host}  other service tickets: {count} "
        "tickets by {accounts} accounts from {sources} sources for "
        "{services} service names, machine ($) names: {machine}; "
        + ", ".join(kinds) + "; " + tail, cols, ())


def rows(events, fields):
    """One row (no mark) per account and source with a burst of
    weak tickets for user-style services; one line per host for
    the rest."""
    tickets = _read(events, fields)
    hot = _bursts(tickets)
    burst, rest = {}, {}
    for x in tickets:
        k = x[:4]
        if k in hot:
            burst.setdefault(k, []).append(x)
        else:
            rest.setdefault(x[0], []).append(x)
    out = [_burst_row(k, xs) for k, xs in burst.items()]
    out += [_line(h, xs) for h, xs in rest.items()]
    return sorted(out, key=lambda r: (r.cols["time"], r.cols["host"]))


def _hunt_rows(src):
    """Kerberos service tickets (Security 4769): T1558.003."""
    return rows(src.events("Security"), src.fields)


def _head(rows):
    """The pattern's heading when a burst row is there; else the
    plain count heading."""
    return HEAD if any("who" in r.cols for r in rows) else COUNTED


HUNT_SECTION = R.HuntSection(COUNTED, _hunt_rows, 10, heads=_head)
