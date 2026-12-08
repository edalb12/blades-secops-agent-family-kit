"""Logon events to observed edges (code only; no model, no network)."""
from collections import defaultdict
from datetime import datetime

LATERAL = {"Network", "RemoteInteractive", "NetworkCleartext"}
STRENGTH = {"exact": 0, "mapped": 1, "weak": 2}
LOCAL = {"127.0.0.1", "::1", "-", ""}


def host_key(name):
    """The profile's host form here: the first label, case-folded."""
    return name.split(".", 1)[0].strip().lower() if isinstance(name, str) else None


def account_key(ident):
    """(key, strength): name and realm, case-folded; short name alone is weak."""
    if not isinstance(ident, dict) or not ident.get("name"):
        return None, None
    name = str(ident["name"]).lower()
    realm = ident.get("realm")
    if realm:
        return f"{str(realm).split('.', 1)[0].lower()}\\{name}", "exact"
    return name, "weak"


def _time(s):
    return datetime.fromisoformat(str(s).replace("Z", "+00:00"))


def _weakest(*s):
    return max(s, key=STRENGTH.__getitem__)


def _source(ev, known, addresses):
    by_name = host_key(ev.get("source.domain"))
    if by_name and by_name in known:
        return by_name, "exact"
    ip = ev.get("source.ip")
    if ip and ip not in LOCAL and ip in addresses:
        return addresses[ip], "mapped"
    return None, None


def acts(events, known, addresses, start, end):
    """(acts, gaps): one act per lateral event in the half-open window.
    known: host keys that can be named; addresses: ip -> host key."""
    out, gaps = [], defaultdict(int)
    seen = set()
    for ev in events:
        action, ref = ev.get("secops.action"), ev.get("secops.ref")
        if action not in ("logon", "explicit_creds"):
            continue
        if not ref:
            gaps["source_unreadable"] += 1
            continue
        if ref in seen:
            continue
        seen.add(ref)
        t = _time(ev["@timestamp"])
        if not start <= t < end:
            continue
        if ev.get("event.outcome") != "success":
            continue
        if action == "logon":
            ltype = ev.get("secops.logon.type")
            if not (ltype in LATERAL or (ltype is None and ev.get("source.ip"))):
                continue
            dst = host_key(ev.get("host.name"))
            src, s1 = _source(ev, known, addresses)
            acct, s2 = account_key(ev.get("user"))
        else:
            ltype = None
            src, s1 = host_key(ev.get("host.name")), "exact"
            dst = host_key(ev.get("destination.domain"))
            if dst not in known:
                dst = None
            acct, s2 = account_key(ev.get("user.target"))
        if not src or not dst:
            gaps["source_unreadable"] += 1
            continue
        if src == dst or not acct:
            continue
        out.append({"kind": action, "from": src, "to": dst, "via": acct, "time": t,
                    "join": _weakest(s1, s2), "ref": ref,
                    "logon_type": ltype})
    return out, dict(gaps)
