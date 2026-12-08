"""Hunt: logons from unusual sources, per account."""
from collections import defaultdict

from .common import Lead, Result, cut, row, ts

from secops_agent_core.readers.correlate import (
    HOST_ACCOUNT, NOT_PEOPLE, SESSION_ACCOUNT, ip_ok, short_user)

NAME = "logons"
TITLE = "Logons from unusual sources per account"
ATTACK = ["T1078", "T1021.001", "T1021.002", "T1110"]
HYPOTHESIS = ("An account is being used from somewhere it "
              "isn't normally used from: another workstation, a "
              "new address, or after failed guesses.")
NEEDS = ["logon / logon_failed with a source (4624/4625 types "
         "3, 8, 10; Okta, Entra sign-ins)"]
BENIGN = ("An account's own habit: the admin's desk or jump "
          "box, the VPN pool, a file server everyone maps. A "
          "new laptop or a travel address, with no other lead "
          "on the account.")
ESCALATE = ("The source is a workstation that itself has "
            "leads, the account then made services, tasks or "
            "accounts on the target, or failures came before "
            "the success.")
KQL = """DeviceLogonEvents
| where LogonType in ("Network", "RemoteInteractive")
| summarize n=count(), first=min(Timestamp), hosts=make_set(DeviceName)
    by AccountName, RemoteIP, RemoteDeviceName, ActionType
| order by AccountName, n asc"""
SIGMA = ("(none for stacking. Sigma's lateral-movement rules, "
         "e.g. 'Admin share access', match single events.)")

REMOTE_TYPES = {"3", "8", "10"}
LOCAL = {"", "-", "127.0.0.1", "::1"}
SETTLED = 3
SMALL = 0.25
FAILS = 3


def _source(e, estate):
    """(label, ip) of where a logon came from, or None."""
    ip = str(e.src_ip or "").strip()
    ws = str((e.raw or {}).get("WorkstationName") or "").strip()
    if e.source == "windows" or e.source == "mde":
        if e.logon_type not in REMOTE_TYPES:
            return None
    if ip in LOCAL or not ip_ok(ip):
        ip = ""
    host = estate.host_of(ip) if ip else ""
    if not ip and ws and ws.upper() in {h.upper() for h in
                                        estate.hosts}:
        host = ws.upper()
    if host and host.upper() == str(e.host).upper():
        return None
    if host:
        return host, ip
    if ip:
        return ip, ip
    if ws and ws not in ("-",):
        return f"workstation {ws}", ""
    return None


def run(estate):
    res = Result()
    evs = [e for e in estate.events
           if e.action in ("logon", "logon_failed")]
    acct = defaultdict(lambda: defaultdict(list))
    forms = defaultdict(set)
    for e in evs:
        u = short_user(e.user)
        if (not u or u in NOT_PEOPLE or HOST_ACCOUNT.search(u)
                or SESSION_ACCOUNT.match(u)):
            continue
        s = _source(e, estate)
        if not s:
            continue
        dom = str(e.user).split("\\")[0] if "\\" in str(e.user) else ""
        if dom and dom.upper() == str(e.host).upper():
            u = f"{e.host}\\{u}"
        acct[u][s[0]].append(e)
        forms[u].add(e.user)
    res.read = sum(len(x) for a in acct.values() for x in a.values())
    if not acct:
        res.notes.append("No remote logons or sign-ins with a "
                         "source: this hunt could not run.")
        return res
    own = {h.upper() for h in estate.hosts}
    for u, srcs in acct.items():
        ok = lambda xs: [e for e in xs if e.action == "logon"]
        total = sum(len(ok(xs)) for xs in srcs.values())
        for label, xs in srcs.items():
            xs.sort(key=lambda e: str(e.time))
            ips = {e.src_ip for e in xs if e.src_ip and ip_ok(e.src_ip)}
            ip = sorted(ips)[0] if ips else ""
            good, bad = ok(xs), [e for e in xs
                                 if e.action == "logon_failed"]
            pts, why = 0, []
            if label.upper() in own:
                tgt = {e.host for e in xs}
                pts += 3
                why.append(f"from {label}, one of the estate's own "
                           f"hosts, to {', '.join(sorted(tgt))}: "
                           "host to host, how lateral movement "
                           "looks")
            t0 = ts(xs[0].time)
            before = sum(1 for l2, ys in srcs.items()
                         if l2 != label
                         for y in ok(ys)
                         if ts(y.time) and t0 and ts(y.time) < t0)
            if before >= SETTLED:
                pts += 1
                why.append(f"new: {before} logons from its usual "
                           "source(s) came first")
            if total and len(good) / total <= SMALL and len(srcs) > 1:
                pts += 1
                why.append(f"{len(good)} of the account's {total} "
                           "logons")
            if len(bad) >= FAILS:
                pts += 1
                why.append(f"{len(bad)} failed logons from it")
                if good and ts(good[-1].time) and ts(bad[0].time) \
                        and ts(good[-1].time) > ts(bad[0].time):
                    pts += 2
                    why.append("then a success")
            if not pts:
                continue
            types = sorted({e.logon_type for e in xs if e.logon_type})
            auth = sorted({e.auth_method for e in xs if e.auth_method})
            meta = (f" (types {', '.join(types)}" if types else " (") + \
                (f"; {', '.join(auth)})" if auth else ")")
            ev = [row(e, f"{e.action} type {e.logon_type or '-'} "
                         f"from {e.src_ip or '-'} "
                         f"{(e.raw or {}).get('WorkstationName') or ''}"
                         f" {e.auth_method or ''}".rstrip())
                  for e in xs[:10]]
            if len(xs) > 10:
                ev.append(f"... {len(xs) - 10} more to "
                          f"{xs[-1].time}")
            title = (f"{u} from {label} to "
                     f"{', '.join(sorted({e.host for e in xs}))}"
                     f": {len(good)} logon(s), {len(bad)} failed"
                     + meta)
            if pts >= 4:
                res.leads.append(Lead(
                    hunt=NAME, title=title, score=pts, reasons=why,
                    evidence=ev, hosts={e.host for e in xs}
                    | ({label} if label.upper() in own else set()),
                    users={u.split("\\")[-1]}, ips=ips,
                    first=str(xs[0].time), last=str(xs[-1].time),
                    pivot=(f'DeviceLogonEvents | where AccountName =~'
                           f' "{u}" and (RemoteIP == "{ip}" or '
                           f'RemoteDeviceName =~ "{label}")')))
            else:
                res.benign.append(f"{cut(title, 140)}: "
                                  + "; ".join(why))
    n = sum(len(s) for s in acct.values())
    res.notes.append(f"{len(acct)} account(s), {n} (account, "
                     "source) pairs with remote logons.")
    return res
