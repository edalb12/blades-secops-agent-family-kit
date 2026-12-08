"""Connect the dots across sources: one
UTC timeline of the events that tie people, machines and
addresses together, and the entities (accounts, IPs, hosts)
seen in more than one source or on more than one host.
"""
import ipaddress
import re
from collections import defaultdict

from .. import rows as R

KEEP = {"logon", "logon_failed", "explicit_creds", "account_create",
        "group_add", "service_install", "task_create", "log_clear",
        "conn",
        "api_call", "mfa_response", "mfa_enroll", "mfa_remove"}
NOT_PEOPLE = {"", "?", "-", "system", "local service",
              "network service", "anonymous logon", "dwm-1", "umfd-0",
              "umfd-1", "font driver host", "window manager",
              "$", "nt authority"}
HOST_ACCOUNT = re.compile(r"\$$")
SESSION_ACCOUNT = re.compile(r"^(?:umfd|dwm)-\d+$")
LOCAL_IPS = {"-", "", "127.0.0.1", "::1"}


def short_user(u):
    u = str(u or "").strip().lower()
    u = u.split("\\")[-1].split("@")[0]
    return u


def ip_ok(ip):
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    return not (a.is_loopback or a.is_link_local or a.is_unspecified
                or a.is_multicast)


def gather(sources):
    """sources: (name, iterable of Event). (The events worth
    joining, sorted by time; {ip: host} learned from each
    host's own connections.)"""
    out, host_ip = [], {}
    for name, evs in sources:
        for e in evs:
            if (e.action == "conn" and e.src_ip and ip_ok(e.src_ip)
                    and e.host not in ("?", "")
                    and str((e.raw or {}).get("Initiated")).lower()
                    == "true"):
                host_ip.setdefault(e.src_ip, e.host)
            if e.action not in KEEP:
                continue
            if (e.action in ("logon", "logon_failed", "explicit_creds")
                    and name in ("windows", "defender")
                    and str(e.src_ip) in LOCAL_IPS):
                continue
            if e.action == "conn" and not (ip_ok(e.dst_ip)
                                           and not ipaddress.ip_address(
                                               e.dst_ip).is_private):
                continue
            if e.action == "api_call" and name == "windows":
                continue
            out.append((name, e))
    out.sort(key=lambda x: str(x[1].time))
    return out, host_ip


def entities(evs):
    """{(kind, key): {sources: {name: n}, hosts, forms, first,
    last, rows}}."""
    ent = defaultdict(lambda: {"sources": defaultdict(int),
                               "hosts": set(), "forms": set(),
                               "first": None, "last": None,
                               "rows": []})

    def add(kind, key, form, name, e):
        x = ent[(kind, key)]
        x["sources"][name] += 1
        if e.host and e.host not in ("?", "entra", "okta", "m365"):
            x["hosts"].add(e.host)
        x["forms"].add(form)
        t = str(e.time)
        x["first"] = min(x["first"] or t, t)
        x["last"] = max(x["last"] or t, t)
        x["rows"].append((name, e))

    for name, e in evs:
        for ip in (e.src_ip, e.dst_ip):
            if ip and ip_ok(ip):
                add("ip", ip, ip, name, e)
        u = short_user(e.user)
        if (u and u not in NOT_PEOPLE and not HOST_ACCOUNT.search(u)
                and not SESSION_ACCOUNT.match(u)):
            add("account", u, str(e.user), name, e)
        r = short_user(e.resource) if e.action in (
            "account_create", "group_add") else ""
        if r and r not in NOT_PEOPLE:
            add("account", r, str(e.resource), name, e)
    return ent


_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z")
_T = ("a time as events.utc wrote it; bare only in that form", _TIME)
_N = ("a count code made", None)
CODE_MADE = {
    "Correlate": {"n": _N, "sources": (
        "the source names code gave the readers", None)},
    "Correlate entities": {"kind": ("ip or account: code's word", None),
                           "t0": _T, "t1": _T},
    "Correlate timeline": {"time": _T, "action": (
        "the action from the closed list (events.ACTIONS)", None),
        "source": ("the source name code gave the reader", None),
        "cap": _N, "n": _N},
}


def _text(section, text):
    """A line of code's own words, as a row."""
    return R.Row(section, text.replace("{", "{{").replace("}", "}}"))


def _event_row(name, e, host_ip):
    """One event of the timeline, as a Row."""
    def at(ip):
        h = host_ip.get(ip)
        return f"{ip} (= {h})" if h and h != e.host else ip
    cols = {"time": e.time, "source": name,
            "where": e.host if e.host not in ("?",) else name,
            "who": e.user or "?", "action": e.action,
            "what": e.ref + (f" {e.resource}" if e.resource else "")
            + (f" type {e.logon_type}" if e.logon_type else ""),
            "net": (f" from {at(e.src_ip)}" if e.src_ip else "") + (
                f" to {at(e.dst_ip)}:{e.dst_port}" if e.dst_ip else "")}
    form = "{time}  [{source}] {where}  {who}  {action}: {what}{net}"
    if e.outcome and e.outcome not in ("success", "?"):
        cols["outcome"] = e.outcome
        form += " ({outcome})"
    return R.Row("Correlate timeline", form, cols)


def _entity_row(kind, key, v, host_ip):
    cols = {"kind": kind, "key": key, "t0": v["first"], "t1": v["last"],
            "sources": ", ".join(f"{n} {c}" for n, c in
                                 sorted(v["sources"].items()))}
    form = "- {kind} {key}"
    if kind == "ip" and key in host_ip:
        cols["host"] = host_ip[key]
        form += " (= {host})"
    form += ": {sources}"
    if v["hosts"]:
        cols["hosts"] = ", ".join(sorted(v["hosts"]))
        form += "; hosts {hosts}"
    if kind == "account" and len(v["forms"]) > 1:
        cols["forms"] = ", ".join(sorted(v["forms"])[:4])
        form += "; seen as {forms}"
    return R.Row("Correlate entities", form + "; {t0} to {t1}", cols)


def _joined(evs, host_ip):
    ent = entities(evs)
    for (kind, key), v in ent.items():
        if kind == "ip" and key in host_ip:
            v["hosts"].add(host_ip[key])
    joined = {k: v for k, v in ent.items()
              if len(v["sources"]) >= 2 or len(v["hosts"]) >= 2}
    return sorted(joined.items(),
                  key=lambda kv: (-len(kv[1]["sources"]),
                                  -len(kv[1]["hosts"]), kv[1]["first"]))


def _timeline(order, host_ip):
    rows, seen = [], set()
    for _, v in order[:15]:
        for name, e in v["rows"]:
            k = (str(e.time), name, e.ref, e.user, e.src_ip, e.dst_ip)
            if k not in seen:
                seen.add(k)
                rows.append((k[0], _event_row(name, e, host_ip)))
    rows.sort(key=lambda tr: tr[0])
    return [r for _, r in rows]


def report_rows(sources, cap=60):
    """The joins as Rows: the sources read, the entities seen in more
    than one source or on more than one host, and their events on one
    timeline."""
    evs, host_ip = gather(sources)
    if not evs:
        return [_text("Correlate", "Nothing to join: no logons, sign-ins "
                      "or changes.")]
    out = [R.Row("Correlate", "Sources read: {sources}; {n} events that "
                 "join people, machines and addresses.",
                 {"sources": ", ".join(sorted({n for n, _ in evs})),
                  "n": len(evs)})]
    order = _joined(evs, host_ip)
    if not order:
        return out + [_text("Correlate", "No account or address is seen in "
                            "more than one source or on more than one "
                            "host.")]
    out += [_text("Correlate entities", ""), _text(
        "Correlate entities", "Seen in more than one source or on more "
        "than one host (kind, name, where, first to last):")]
    out += [_entity_row(kind, key, v, host_ip)
            for (kind, key), v in order[:40]]
    tl = _timeline(order, host_ip)
    out += [_text("Correlate timeline", ""), R.Row(
        "Correlate timeline", "Their events, one timeline (UTC; first {cap} "
        "of {n}):", {"cap": cap, "n": len(tl)})]
    return out + tl[:cap]


def report(sources, cap=60):
    """report_rows(sources, cap) as text."""
    return R.render(report_rows(sources, cap))
