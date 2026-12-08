"""Microsoft Entra ID and Microsoft 365: sign-ins (Graph beta
auditLogs/signIns), directory audits and the unified audit log,
one record per line, as a case holds them
(entra-signins.jsonl, entra-audits.jsonl, m365-audit.jsonl)."""
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from ...cuts import note_lines

from ...event import Problem, time_text
from ..canonical import Builder, content_ref, jsonl, precision_of
from ..events import Event
from ... import rows as R

NAME = "entra"

SPRAY_MARK = "<- password spray from"
FATIGUE_MARK = "<- MFA push fatigue:"
METHOD_MARK = "<- security method added by"
RULE_MARK = "<- mailbox rule by"
SPRAY_MIN, SPRAY_WINDOW = 3, 1800
FATIGUE_MIN, FATIGUE_WINDOW = 3, 900
AFTER_FATIGUE = 3600
SIGNIN_BEFORE = 1800
BAD_PASSWORD = {50126, 50053, 50055, 50056}
PUSH = re.compile(r"notification|authenticator app|mobile app|"
                  r"phone app", re.I)
RULE_OPS = {"new-inboxrule", "set-inboxrule", "updateinboxrules",
            "new-transportrule", "set-mailbox"}
RULE_WHAT = re.compile(r"movetofolder|deletemessage|forwardto|"
                       r"redirectto|forwardingsmtpaddress|"
                       r"forwardingaddress|markasread", re.I)


def _first(f):
    try:
        with open(f) as fh:
            return json.loads(fh.readline())
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def kind(f, r=None):
    """'signin', 'audit', 'ual' or None."""
    r = r if r is not None else _first(f)
    if not isinstance(r, dict):
        return None
    if "createdDateTime" in r and "userPrincipalName" in r \
            and "appDisplayName" in r and "status" in r:
        return "signin"
    if "activityDateTime" in r and "activityDisplayName" in r:
        return "audit"
    if "auditLogRecordType" in r or (
            "operation" in r and "service" in r
            and "createdDateTime" in r):
        return "ual"
    return None


def files(p):
    p = Path(p)
    cands = [p] if p.is_file() else sorted(p.rglob("*.jsonl"))
    return [f for f in cands if kind(f)]


def detect(p):
    return bool(files(p))


def records(p, want, problems=None):
    out = []
    for f in files(p):
        if kind(f) != want:
            continue
        out += list(jsonl(f, problems, NAME))
    tf = "activityDateTime" if want == "audit" else "createdDateTime"
    return sorted(out, key=lambda r: str(r.get(tf) or ""))


def hunt(p, sigma):
    """No Sigma rules read Graph's fields: the marks carry it."""
    return []


def _t(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def _code(r):
    try:
        return int((r.get("status") or {}).get("errorCode") or 0)
    except (TypeError, ValueError):
        return -1


def _why(r):
    st = r.get("status") or {}
    return str(st.get("additionalDetails") or st.get("failureReason")
               or "")


def _user(r):
    return str(r.get("userPrincipalName") or "?")


def _place(r):
    loc = r.get("location") or {}
    bits = [x for x in (loc.get("city"), loc.get("countryOrRegion"))
            if x]
    return ", ".join(bits)


def _device(r):
    d = r.get("deviceDetail") or {}
    return " on ".join(x for x in (d.get("browser"),
                                   d.get("operatingSystem")) if x)


def _steps(r):
    return [(str(s.get("authenticationMethod") or ""),
             s.get("succeeded"),
             str(s.get("authenticationStepResultDetail") or ""))
            for s in r.get("authenticationDetails") or []]


def _push(r):
    """This sign-in's push steps: [(succeeded, detail)]."""
    return [(ok, det) for m, ok, det in _steps(r)
            if PUSH.search(m) and "previously" not in m.lower()]


def _policies(r):
    return [f"{p.get('displayName')} {p.get('result')}"
            for p in r.get("appliedConditionalAccessPolicies") or []
            if p.get("result") not in ("notEnabled", None)]


_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z")
_T = ("a time as the record gives it; bare only in time form", _TIME)
_N = ("a count code made", None)
CODE_MADE = {
    "Entra": {"n": _N, "t0": _T, "t1": _T},
    "Entra sign-ins": {},
    "Entra addresses": {"t0": _T, "t1": _T},
    "Entra failures": {"code": ("Entra's numeric error code", re.compile(r"-?\d+")),
                       "n": _N},
    "Entra findings": {"t0": _T, "t1": _T, "time": _T, "n": _N,
                       "ok_at": _T, "ok": _T, "mins": _N, "mins_ip": _N},
    "Entra directory changes": {"time": _T, "n": _N, "total": _N},
    "Microsoft 365 audit log": {"n": _N},
}
MARKS = {"SPRAY": SPRAY_MARK, "FATIGUE": FATIGUE_MARK,
         "METHOD": METHOD_MARK, "RULE": RULE_MARK}


def _mark(kind, value):
    """A Mark of kind on value; need is the value's first word, lower
    case (and before any @, but for a spray's address), as need()
    reads the text."""
    v = str(value)
    words = v.strip().lower().split()
    first = words[0] if words else None
    if first is not None and kind != "SPRAY":
        first = first.split("@")[0]
    return R.Mark(kind, MARKS[kind] + " {value}", {"value": v},
                  need=(first,) if first is not None else ())


def _text(section, text):
    """A line of code's own words, as a row."""
    return R.Row(section, text.replace("{", "{{").replace("}", "}}"))


def _spray_row(ip, first, win, users, hit):
    cols = {"t0": first["createdDateTime"],
            "t1": win[-1]["createdDateTime"], "ip": str(ip),
            "place": _place(first), "n": len(users),
            "users": ", ".join(users)}
    form = ("{t0} to {t1}  {ip} ({place})  passwords failed for {n} "
            "accounts: {users}")
    if hit:
        cols.update(ok_user=_user(hit[0]), ok_at=hit[0]["createdDateTime"])
        form += ("; a sign-in succeeded from the same address for "
                 "{ok_user} at {ok_at}")
    return R.Row("Entra findings", form, cols, (_mark("SPRAY", ip),))


def _spray_rows(rs):
    """An address whose passwords failed for SPRAY_MIN or more
    accounts within SPRAY_WINDOW."""
    fails = defaultdict(list)
    oks = defaultdict(list)
    for r in rs:
        if _code(r) in BAD_PASSWORD:
            fails[r.get("ipAddress")].append(r)
        elif _code(r) == 0:
            oks[r.get("ipAddress")].append(r)
    out = []
    for ip, fs in fails.items():
        for i, first in enumerate(fs):
            t0 = _t(first["createdDateTime"])
            win = [r for r in fs[i:]
                   if (_t(r["createdDateTime"]) - t0).total_seconds()
                   <= SPRAY_WINDOW]
            users = list(dict.fromkeys(_user(r) for r in win))
            if len(users) < SPRAY_MIN:
                continue
            hit = [r for r in oks[ip]
                   if _t(r["createdDateTime"]) >= t0
                   and _user(r) not in users]
            out.append(_spray_row(ip, first, win, users, hit))
            break
    return out


def _fatigue_row(user, win, ok):
    how = Counter(_why(r) or _push(r)[0][1] for r in win)
    ips = list(dict.fromkeys(r.get("ipAddress") for r in win))
    cols = {"t0": win[0]["createdDateTime"],
            "t1": win[-1]["createdDateTime"], "user": user, "n": len(win),
            "how": "; ".join(f"{n}x {w[:90]}" for w, n in how.items())}
    form = ("{t0} to {t1}  {user}  {n} sign-ins with the push denied or "
            "unanswered ({how})")
    if ok:
        cols["ok"] = ok["createdDateTime"]
        form += ", then one approved at {ok}"
    else:
        form += ", none approved"
    cols.update(ips=", ".join(map(str, ips)), place=_place(win[0]),
                device=_device(win[0]))
    form += "; sign-ins from {ips} ({place}; {device})"
    return R.Row("Entra findings", form, cols, (_mark("FATIGUE", user),))


def _fatigue_one(user, ps):
    failed = [r for r in ps if not all(ok for ok, _ in _push(r))
              and _code(r) != 0]
    for i, first in enumerate(failed):
        t0 = _t(first["createdDateTime"])
        win = [r for r in failed[i:]
               if (_t(r["createdDateTime"]) - t0).total_seconds()
               <= FATIGUE_WINDOW]
        if len(win) < FATIGUE_MIN:
            continue
        last = _t(win[-1]["createdDateTime"])
        ok = next((r for r in ps if _code(r) == 0
                   and any(o for o, _ in _push(r))
                   and _t(r["createdDateTime"]) > last
                   and (_t(r["createdDateTime"]) - last)
                   .total_seconds() <= FATIGUE_WINDOW), None)
        return _fatigue_row(user, win, ok)
    return None


def _fatigue_rows(rs):
    """A user's sign-ins with FATIGUE_MIN or more failed push
    steps within FATIGUE_WINDOW: how many, how each failed (as
    Entra worded it), the address the sign-ins came from, and
    whether a push was then approved."""
    by = defaultdict(list)
    for r in rs:
        if _push(r):
            by[_user(r)].append(r)
    out = []
    for user, ps in by.items():
        row = _fatigue_one(user, ps)
        if row:
            out.append(row)
    return out


def _approved(rs):
    """{user, lower case: [time a push was approved after fatigue]},
    from the fatigue rows' columns. Lower case, as _method_why looks a
    user up: Entra spells a name as the tenant wrote it."""
    out = defaultdict(list)
    for row in _fatigue_rows(rs):
        if "ok" in row.cols:
            out[row.cols["user"].lower()].append(_t(row.cols["ok"]))
    return out


def _target_upn(a):
    for t in a.get("targetResources") or []:
        if t.get("userPrincipalName"):
            return str(t["userPrincipalName"])
    return ""


def _initiator(a):
    u = (a.get("initiatedBy") or {}).get("user") or {}
    return str(u.get("userPrincipalName") or ""), str(
        u.get("ipAddress") or "")


def _details(a):
    return {d.get("key"): d.get("value")
            for d in a.get("additionalDetails") or []}


def _good(rs):
    """{user, lower case: [(time, ip, sign-in)]} of good sign-ins."""
    good = defaultdict(list)
    for r in rs:
        if _code(r) == 0:
            good[_user(r).lower()].append(
                (_t(r["createdDateTime"]), r.get("ipAddress"), r))
    return good


def _method_why(a, took, good):
    """(target, reason, time, after, last sign-in from a new address)
    for a registration that earns a mark, else None."""
    if a.get("activityDisplayName") not in (
            "User registered security info",
            "Admin registered security info"):
        return None
    reason = str(a.get("resultReason") or "")
    if reason.lower() in ("user registered security info",
                          "admin registered security info"):
        return None
    user, _ = _initiator(a)
    target = (_target_upn(a) or user).lower()
    t = _t(a.get("activityDateTime"))
    if not t:
        return None
    after = [x for x in took.get(target, [])
             if x and 0 <= (t - x).total_seconds() <= AFTER_FATIGUE]
    last = _new_address(good.get(target, []), t)
    if not (after or last):
        return None
    return target, reason, t, after, last


def _new_address(good, t):
    """The user's last good sign-in within SIGNIN_BEFORE of t, when
    it came from an address none of their earlier ones used."""
    prior = [(w, ip, r) for w, ip, r in good if w and w <= t]
    last = next((x for x in reversed(prior)
                 if (t - x[0]).total_seconds() <= SIGNIN_BEFORE), None)
    older = {ip for w, ip, _ in prior if last and w < last[0]}
    return last if (last and older and last[1] not in older) else None


def _method_rows(audits, rs):
    """A security method registered within AFTER_FATIGUE of a
    fatigue push approved, or just after a sign-in from an
    address that user had not signed in from before. The audit's
    own IP is often Microsoft's (a backend), so the address is
    the user's last good sign-in within SIGNIN_BEFORE of the
    registration. A user's first methods, at their first sign-in,
    are how an account starts: no earlier address, no mark."""
    out, done = [], set()
    took, good = _approved(rs), _good(rs)
    for a in audits:
        why = _method_why(a, took, good)
        if not why:
            continue
        once = (why[0], str(a.get("activityDateTime"))[:16])
        if once in done:
            continue
        done.add(once)
        out.append(_method_row(a, *why))
    return out


def _method_row(a, target, reason, t, after, last):
    cols = {"time": a.get("activityDateTime"), "user": target,
            "reason": reason}
    form = "{time}  {user}  {reason}"
    if after:
        cols["mins"] = int((t - after[0]).total_seconds() // 60)
        form += ", {mins} min after the fatigue push was approved"
    if last:
        cols.update(mins_ip=int((t - last[0]).total_seconds() // 60),
                    ip=str(last[1]), place=_place(last[2]),
                    device=_device(last[2]))
        form += (", {mins_ip} min after a sign-in from {ip} ({place}; "
                 "{device}), an address this user had not signed in from "
                 "before")
    return R.Row("Entra findings", form, cols, (_mark("METHOD", target),))


def _rule_rows(ual):
    """Mailbox rules that move, delete, forward or mark mail
    read: how a mailbox thief hides replies and alerts."""
    out = []
    for r in ual:
        op = str(r.get("operation") or "").lower()
        if op not in RULE_OPS:
            continue
        data = json.dumps(r.get("auditData") or r)
        if op == "set-mailbox" and "forward" not in data.lower():
            continue
        if not RULE_WHAT.search(data):
            continue
        who = str(r.get("userPrincipalName") or r.get("userId") or "?")
        params = {}
        for p in (r.get("auditData") or {}).get("Parameters") or []:
            if isinstance(p, dict):
                params[p.get("Name")] = p.get("Value")
        shown = "; ".join(f"{k}={str(v)[:60]}" for k, v in params.items()
                          if k and k.lower() not in ("identity",))
        ip = str((r.get("auditData") or {}).get("ClientIP")
                 or r.get("clientIp") or "")
        out.append(_rule_row(r, who, shown, ip))
    return out


def _rule_row(r, who, shown, ip):
    cols = {"time": r.get("createdDateTime"), "user": who,
            "op": str(r.get("operation"))}
    form = "{time}  {user}  {op}"
    if shown:
        cols["shown"] = shown
        form += " ({shown})"
    if ip:
        cols["ip"] = ip
        form += " from {ip}"
    return R.Row("Entra findings", form, cols, (_mark("RULE", who),))


def marks_rows(rs, audits, ual):
    """Every marked row, as Rows."""
    return (_spray_rows(rs) + _fatigue_rows(rs) + _method_rows(audits, rs)
            + _rule_rows(ual))


def marks(rs, audits, ual):
    return [R.render_row(r) for r in marks_rows(rs, audits, ual)]


def marked_rows(p):
    """The marked rows alone, as Rows."""
    return marks_rows(records(p, "signin"), records(p, "audit"),
                      records(p, "ual"))


def marked(p):
    return [R.render_row(r) for r in marked_rows(p)]


def need(line):
    """What a report must name for one of these marks."""
    low = line.lower()
    if SPRAY_MARK.lower() in low:
        return [low.split(SPRAY_MARK.lower(), 1)[1].strip().split()[0]]
    for mark in (FATIGUE_MARK, METHOD_MARK, RULE_MARK):
        if mark.lower() in low:
            return [low.split(mark.lower(), 1)[1].strip()
                    .split()[0].split("@")[0]]
    return None


def _signin_old(r):
    ok = _code(r) == 0
    steps = [m for m, okk, _ in _steps(r) if m]
    return Event(
        time=str(r.get("createdDateTime") or "?"), host="entra",
        source=NAME, action="logon" if ok else "logon_failed",
        ref=f"sign-in {_code(r)}", user=_user(r),
        src_ip=str(r.get("ipAddress") or ""),
        outcome="success" if ok else f"failure {_code(r)}",
        auth_method=", ".join(steps),
        resource=str(r.get("appDisplayName") or ""), raw=r)


def _audit_old(r):
    who, ip = _initiator(r)
    act = str(r.get("activityDisplayName") or "")
    a = ("account_create" if act == "Add user"
         else "group_add" if "member to" in act.lower()
         or "role" in act.lower() and "add" in act.lower()
         else "api_call")
    return Event(
        time=str(r.get("activityDateTime") or "?"), host="entra",
        source=NAME, action=a, ref=act, user=who, src_ip=ip,
        resource=_target_upn(r), raw=r)


def _ual_old(r):
    return Event(
        time=str(r.get("createdDateTime") or "?"), host="m365",
        source=NAME, action="api_call",
        ref=str(r.get("operation") or ""),
        user=str(r.get("userPrincipalName") or r.get("userId") or ""),
        src_ip=str((r.get("auditData") or {}).get("ClientIP")
                   or r.get("clientIp") or ""), raw=r)


def legacy_event(r, kind):
    """A sign-in, directory audit or audit-log record as an Event, in the
    older shape."""
    if kind == "signin":
        return _signin_old(r)
    return _audit_old(r) if kind == "audit" else _ual_old(r)


_DATASETS = {"signin": "entra.signin", "audit": "entra.audit",
             "ual": "m365.ual"}
_KINDS = {v: k for k, v in _DATASETS.items()}
_HOSTS = {"signin": "entra", "audit": "entra", "ual": "m365"}
_TIMES = {"signin": "createdDateTime", "audit": "activityDateTime",
          "ual": "createdDateTime"}


def _audit_action(act):
    return ("account_create" if act == "Add user"
            else "group_add" if "member to" in act.lower()
            or "role" in act.lower() and "add" in act.lower()
            else "api_call")


def canonical(r, kind, tally=None):
    """One record as a canonical event; raw is the whole record."""
    t = r.get(_TIMES[kind]) or "?"
    rid = r.get("id") or r.get("Id")
    b = Builder(tally)
    b.vals.update({
        "secops.ref": (f"{_DATASETS[kind]}:{rid}" if rid
                       else content_ref(_DATASETS[kind], r)),
        "@timestamp": t, "event.dataset": _DATASETS[kind]})
    b.put("secops.time.precision", precision_of(t))
    if kind == "signin":
        code = _code(r)
        b.vals["secops.action"] = "logon"
        b.vals["event.outcome"] = "success" if code == 0 else "failure"
        b.vals["event.code"] = str(code)
        b.identity("user", _user(r) if r.get("userPrincipalName") else "")
        b.put("source.ip", str(r.get("ipAddress") or ""))
        b.put("secops.auth.method",
              ", ".join(m for m, okk, _ in _steps(r) if m))
        b.put("secops.resource.name", str(r.get("appDisplayName") or ""))
    elif kind == "audit":
        who, ip = _initiator(r)
        act = str(r.get("activityDisplayName") or "")
        b.vals["secops.action"] = _audit_action(act)
        b.put("event.action", act)
        b.identity("user", who)
        b.put("source.ip", ip)
        b.identity("user.target", _target_upn(r))
    else:
        b.vals["secops.action"] = "api_call"
        b.put("event.action", str(r.get("operation") or ""))
        b.identity("user", str(r.get("userPrincipalName")
                               or r.get("userId") or ""))
        b.put("source.ip", str((r.get("auditData") or {}).get("ClientIP")
                               or r.get("clientIp") or ""))
    return b.finish(r)


def as_old(ev, kind=None):
    """Today's Event from a canonical one (see windows.as_old). A Problem
    carries no dataset, so the caller names the kind."""
    if isinstance(ev, Problem):
        return legacy_event(ev.raw, kind)
    kind = _KINDS[ev.get("event.dataset")]
    if ev.invalid:
        return legacy_event(ev.raw, kind)
    g = ev.get
    u, tg = g("user"), g("user.target")
    common = dict(time=time_text(ev.time), host=_HOSTS[kind], source=NAME,
                  raw=ev.raw)
    if kind == "signin":
        ok = g("event.outcome") == "success"
        code = g("event.code")
        return Event(
            action="logon" if ok else "logon_failed",
            ref=f"sign-in {code}", user=u.name if u else "?",
            src_ip=g("source.ip", ""),
            outcome="success" if ok else f"failure {code}",
            auth_method=g("secops.auth.method", ""),
            resource=g("secops.resource.name", ""), **common)
    if kind == "audit":
        return Event(action=g("secops.action"), ref=g("event.action", ""),
                     user=u.name if u else "", src_ip=g("source.ip", ""),
                     resource=tg.name if tg else "", **common)
    return Event(action="api_call", ref=g("event.action", ""),
                 user=u.name if u else "", src_ip=g("source.ip", ""),
                 **common)


def to_event(r, kind):
    """A sign-in, directory audit or audit-log record as an Event: the
    canonical event, rendered back."""
    return as_old(canonical(r, kind), kind)


def events(p, problems=None):
    for kind in ("signin", "audit", "ual"):
        for r in records(p, kind, problems):
            yield to_event(r, kind)


def canonical_events(p, problems=None, coverage=None):
    """Every record of the folder as a canonical event. A Coverage
    gets each event counted under "entra"."""
    tally = coverage.mapping("entra") if coverage else None
    for kind in ("signin", "audit", "ual"):
        for r in records(p, kind, problems):
            yield canonical(r, kind, tally)


AUDIT_KEEP = re.compile(
    r"security info|conditional access|policy|role|consent|"
    r"application|service principal|password|delete user|add user|"
    r"disable|enable|federation|domain|member", re.I)


APP_KEEP = re.compile(r"consent|role|conditional access|security info|"
                      r"credential|certificate|federation|password",
                      re.I)


def _signin_tally(rs):
    """({user: Counter}, {ip: [users, devices, first, last]})."""
    users = defaultdict(Counter)
    where = defaultdict(lambda: [set(), set(), None, None])
    for r in rs:
        u = _user(r)
        c = _code(r)
        users[u]["ok" if c == 0 else f"failed {c}"] += 1
        for m, ok, _ in _steps(r):
            if m and m.lower() != "previously satisfied":
                users[u][f"{m} {'ok' if ok else 'failed'}"] += 1
        if r.get("authenticationProtocol") == "deviceCode" or \
                r.get("originalTransferMethod") == "deviceCodeFlow":
            users[u]["device code flow"] += 1
        w = where[r.get("ipAddress")]
        w[0].add(u)
        w[1].add(_device(r))
        w[2] = w[2] or r["createdDateTime"]
        w[3] = r["createdDateTime"]
    return users, where


def _signin_rows(rs):
    users, where = _signin_tally(rs)
    out = [R.Row("Entra", "{n} Entra sign-ins, {t0} to {t1}.",
                 {"n": len(rs), "t0": rs[0]["createdDateTime"],
                  "t1": rs[-1]["createdDateTime"]}),
           _text("Entra sign-ins", ""),
           _text("Entra sign-ins", "Sign-ins by user (results and MFA "
                 "steps):")]
    for u, c in sorted(users.items()):
        out.append(R.Row("Entra sign-ins", "- {user}: {counts}", {
            "user": u, "counts": ", ".join(f"{k} {n}" for k, n in
                                           sorted(c.items()))}))
    out += [_text("Entra addresses", ""), _text(
        "Entra addresses", "Addresses (place, users, browsers, first to "
        "last):")]
    first_of = {r.get("ipAddress"): r for r in reversed(rs)}
    for ip, (us, devs, t0, t1) in sorted(where.items(),
                                         key=lambda kv: kv[1][2]):
        out.append(R.Row("Entra addresses",
                         "- {ip} ({place}): {users}; {devices}; {t0} to {t1}",
                         {"ip": str(ip), "place": _place(first_of[ip]),
                          "users": ", ".join(sorted(us)),
                          "devices": ", ".join(sorted(d for d in devs if d)),
                          "t0": t0, "t1": t1}))
    return out + _failure_rows(rs)


def _failure_rows(rs):
    S = "Entra failures"
    out = []
    fails = Counter((_code(r), _why(r)[:110]) for r in rs
                    if _code(r) not in (0, 50140))
    if fails:
        out += [_text(S, ""), _text(
            S, "Failures by code (50140 'keep me signed in' and "
            "50072/50074 'MFA required' are steps of a normal sign-in):")]
        out += [R.Row(S, "- {code}: {why} ({n})",
                      {"code": str(c), "why": w, "n": n})
                for (c, w), n in fails.most_common(15)]
    pol = Counter(x for r in rs for x in _policies(r))
    if pol:
        out += [_text(S, ""), R.Row(S, "Conditional Access results: {results}", {
            "results": ", ".join(f"{k} {n}" for k, n in pol.most_common())})]
    return out


def _audit_row(a):
    who, ip = _initiator(a)
    app = ((a.get("initiatedBy") or {}).get("app") or {}).get("displayName")
    tg = ", ".join(str(t.get("userPrincipalName") or t.get("displayName")
                       or "") for t in a.get("targetResources") or [])[:80]
    reason = str(a.get("resultReason") or "")
    act = a.get("activityDisplayName")
    cols = {"time": a.get("activityDateTime"),
            "who": str(who or app or "?"), "act": str(act)}
    form = "{time}  {who}  {act}"
    if reason and reason != act:
        cols["reason"] = reason[:80]
        form += ": {reason}"
    if tg:
        cols["targets"] = tg
        form += "  on {targets}"
    if ip:
        cols["ip"] = ip
        form += "  from {ip}"
    return R.Row("Entra directory changes", form, cols)


def _audit_rows(audits, cap):
    keep = [a for a in audits if AUDIT_KEEP.search(
        str(a.get("activityDisplayName") or "")) and (
        _initiator(a)[0] or APP_KEEP.search(
            str(a.get("activityDisplayName") or "")))]
    if not keep:
        return []
    S = "Entra directory changes"
    out = [_text(S, ""), R.Row(S, "Directory changes ({n} of {total} "
                               "audits; who, what, target):",
                               {"n": len(keep), "total": len(audits)})]
    out += [_audit_row(a) for a in keep[:cap]]
    return out + [_text(S, x) for x in note_lines(min(cap, len(keep)),
                                                  len(keep))]


def _ual_rows(ual):
    if not ual:
        return []
    S = "Microsoft 365 audit log"
    ops = Counter(str(r.get("operation")) for r in ual)
    return [_text(S, ""), R.Row(
        S, "Microsoft 365 audit log: {n} records, {t0} to {t1}; "
        "operations: {ops}",
        {"n": len(ual), "t0": ual[0].get("createdDateTime"),
         "t1": ual[-1].get("createdDateTime"),
         "ops": ", ".join(f"{k} {n}" for k, n in ops.most_common(25))})]


def summary_rows(p, cap=60):
    """Sign-ins by user, addresses, failures, the marked rows,
    directory changes and the Microsoft 365 audit log. As Rows."""
    rs = records(p, "signin")
    audits = records(p, "audit")
    ual = records(p, "ual")
    if not (rs or audits or ual):
        return [_text("Entra", "No Entra or Microsoft 365 records in the "
                      "evidence.")]
    out = _signin_rows(rs) if rs else []
    m = marks_rows(rs, audits, ual)
    if m:
        out += [_text("Entra findings", ""), _text(
            "Entra findings", "Marked (each is a numbered finding: the "
            "accounts, address, times and what Entra recorded):")]
        out += R.capped(m, cap)
    return out + _audit_rows(audits, cap) + _ual_rows(ual)


def summary(p, cap=60):
    """summary_rows(p, cap) as text."""
    return R.render(summary_rows(p, cap))
