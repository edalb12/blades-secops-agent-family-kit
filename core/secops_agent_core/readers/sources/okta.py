"""Okta System Log: one event per line, as /api/v1/logs gives them."""
import fcntl
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from ...cuts import note_lines

from ...event import Problem, time_text
from ..canonical import Builder, content_ref, jsonl, precision_of
from ..events import Event
from ... import rows as R

NAME = "okta"
HERE = Path(__file__).resolve().parent
MAPPING = HERE / "okta-sigma.yml"
CACHE = Path.home() / ".cache" / "dfir-agent" / "okta"
RULES = "identity/okta"

SPRAY_MARK = "<- password spray from"
FATIGUE_MARK = "<- MFA fatigue:"
FACTOR_MARK = "<- MFA factor added from"
RISK_NOTE = "Okta rated these HIGH risk"
SPRAY_MIN, SPRAY_WINDOW = 3, 1800
FATIGUE_MIN, FATIGUE_WINDOW = 3, 900
AFTER_FATIGUE = 3600


def _is_okta_file(f):
    try:
        with open(f) as fh:
            line = fh.readline()
        e = json.loads(line)
    except (OSError, ValueError, UnicodeDecodeError):
        return False
    return (isinstance(e, dict) and "eventType" in e
            and "published" in e and "actor" in e)


def files(p):
    p = Path(p)
    cands = [p] if p.is_file() else sorted(p.rglob("*.jsonl"))
    return [f for f in cands if _is_okta_file(f)]


def detect(p):
    return bool(files(p))


def records(p, problems=None):
    for f in files(p):
        yield from jsonl(f, problems, NAME)


def hunt(p, sigma):
    """Sigma hits, tagged with this source; cached."""
    rules = Path(sigma) / RULES
    h = hashlib.sha256(MAPPING.read_bytes())
    for f in files(p):
        st = f.stat()
        h.update(f"{f}|{st.st_size}|{st.st_mtime_ns}".encode())
    for f in sorted(rules.rglob("*.yml")):
        h.update(f.read_bytes())
    CACHE.mkdir(parents=True, exist_ok=True)
    hit = CACHE / f"hunt-{h.hexdigest()[:16]}.json"
    with open(str(hit) + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not hit.exists():
            with tempfile.NamedTemporaryFile(suffix=".json") as out:
                cmd = ["chainsaw", "hunt", *map(str, files(p)),
                       "-s", str(rules), "--mapping", str(MAPPING),
                       "--load-unknown", "--skip-errors", "--json",
                       "--output", out.name]
                r = subprocess.run(cmd, capture_output=True,
                                   text=True)
                if r.returncode != 0:
                    raise RuntimeError(r.stderr[-500:])
                tmp = Path(str(hit) + ".tmp")
                shutil.copyfile(out.name, tmp)
                os.replace(tmp, hit)
    try:
        hits = json.load(open(hit))
    except json.JSONDecodeError:
        hits = []
    for x in hits:
        x["source"] = NAME
    return hits


def _dd(r):
    return ((r.get("debugContext") or {}).get("debugData") or {})


def _factor(r):
    return str(_dd(r).get("factor") or "")


def _result(r):
    return str((r.get("outcome") or {}).get("result") or "")


def _ip(r):
    return str((r.get("client") or {}).get("ipAddress") or "")


def _who(r):
    return str((r.get("actor") or {}).get("alternateId") or "?")


def _target_user(r):
    for t in r.get("target") or []:
        if t.get("type") == "User":
            return str(t.get("alternateId") or "")
    return ""


ACTIONS = {"user.session.start": "session_start",
           "user.session.end": "session_end",
           "system.push.send_factor_verify_push": "mfa_challenge",
           "user.mfa.factor.activate": "mfa_enroll",
           "user.mfa.factor.deactivate": "mfa_remove",
           "user.mfa.factor.reset_all": "mfa_remove",
           "user.lifecycle.create": "account_create",
           "user.account.privilege.grant": "group_add",
           "group.user_membership.add": "group_add"}


def action(r):
    """What happened. A password check is the logon (Okta logs
    user.session.start SUCCESS after the password alone,
    before MFA); a push answer is mfa_response, and a denied
    push is FAILURE INVALID_CREDENTIALS like a bad password,
    told apart only by its factor."""
    et = str(r.get("eventType") or "")
    if et == "user.authentication.auth_via_mfa":
        f = _factor(r)
        if f == "PASSWORD_AS_FACTOR":
            return {"SUCCESS": "logon", "FAILURE": "logon_failed"}.get(
                _result(r), "other")
        return "mfa_response"
    return ACTIONS.get(et, "other")


def legacy_event(r):
    """One record as an Event, in the older shape."""
    sc = r.get("securityContext") or {}
    return Event(
        time=str(r.get("published") or "?"), host="okta",
        source=NAME, action=action(r), ref=str(r.get("eventType")),
        user=_who(r), src_ip=_ip(r),
        outcome=_result(r).lower() or "?",
        auth_method=_factor(r),
        resource=_target_user(r),
        domain=str(sc.get("asOrg") or ""), raw=r)


_CANON = {"user.session.start": "logon", "user.session.end": "logoff",
          "system.push.send_factor_verify_push": "mfa_challenge",
          "user.mfa.factor.activate": "mfa_enroll",
          "user.mfa.factor.deactivate": "mfa_remove",
          "user.mfa.factor.reset_all": "mfa_remove",
          "user.lifecycle.create": "account_create",
          "user.account.privilege.grant": "group_add",
          "group.user_membership.add": "group_add"}
_OUTCOME = {"SUCCESS": "success", "FAILURE": "failure"}


def _canonical_action(r):
    et = str(r.get("eventType") or "")
    if et == "user.authentication.auth_via_mfa":
        if _factor(r) == "PASSWORD_AS_FACTOR":
            return "logon" if _result(r) in _OUTCOME else "other"
        return "mfa_response"
    return _CANON.get(et, "other")


def canonical(r, tally=None):
    """One record as a canonical event; raw is the whole record."""
    sc = r.get("securityContext") or {}
    t = r.get("published") or "?"
    uuid = r.get("uuid")
    b = Builder(tally)
    b.vals.update({
        "secops.ref": f"okta:{uuid}" if uuid else content_ref("okta", r),
        "@timestamp": t, "secops.action": _canonical_action(r),
        "event.dataset": "okta.system"})
    b.put("secops.time.precision", precision_of(t))
    b.put("event.action", str(r.get("eventType") or ""))
    res = _result(r)
    b.put("event.reason", res)
    b.put("event.outcome", _OUTCOME.get(res, "unknown") if res else None)
    who = (r.get("actor") or {}).get("alternateId")
    if who:
        b.identity("user", str(who))
    b.identity("user.target", _target_user(r))
    b.put("source.ip", _ip(r))
    b.put("secops.auth.method", _factor(r))
    b.put("source.as.organization.name", str(sc.get("asOrg") or ""))
    return b.finish(r)


def _old_action(ev):
    """Today's action(): the six Okta names the closed list does not
    have come back from the verb, the factor and the result."""
    et = ev.get("event.action", "")
    if et == "user.authentication.auth_via_mfa":
        if ev.get("secops.auth.method") == "PASSWORD_AS_FACTOR":
            return {"SUCCESS": "logon", "FAILURE": "logon_failed"}.get(
                ev.get("event.reason", ""), "other")
        return "mfa_response"
    return ACTIONS.get(et, "other")


def as_old(ev):
    """Today's Event from a canonical one (see windows.as_old)."""
    if isinstance(ev, Problem) or ev.invalid or ev.get("event.action") is None:
        return legacy_event(ev.raw)
    g = ev.get
    u, t = g("user"), g("user.target")
    return Event(
        time=time_text(ev.time), host="okta", source=NAME,
        action=_old_action(ev), ref=g("event.action"),
        user=u.name if u else "?", src_ip=g("source.ip", ""),
        outcome=g("event.reason", "").lower() or "?",
        auth_method=g("secops.auth.method", ""),
        resource=t.name if t else "",
        domain=g("source.as.organization.name", ""), raw=ev.raw)


def to_event(r):
    """One record as an Event: the canonical event, rendered back."""
    return as_old(canonical(r))


def _data(det):
    d = (det.get("document") or {}).get("data") or {}
    return d if isinstance(d, dict) else {}


def brief(det):
    r = _data(det)
    o = r.get("outcome") or {}
    return {"timestamp": det.get("timestamp"),
            "event": r.get("eventType"),
            "message": r.get("displayMessage"),
            "actor": _who(r),
            "targets": [str(t.get("alternateId") or t.get("displayName"))
                        for t in r.get("target") or []][:4],
            "outcome": f"{o.get('result')} {o.get('reason') or ''}"
                       .strip(),
            "source_ip": _ip(r), "where": _place(r)}


def digest(det, host=True):
    r = _data(det)
    tg = ", ".join(str(t.get("displayName"))
                   for t in r.get("target") or [])[:80]
    return (f"{'okta ' if host else ''}{det.get('timestamp', '?')} "
            f"{r.get('eventType')} by {_who(r)} from {_ip(r)}"
            + (f" on {tg}" if tg else "")
            + f" ({_result(r)})")


def _t(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def _place(r):
    sc = r.get("securityContext") or {}
    g = (r.get("client") or {}).get("geographicalContext") or {}
    bits = [x for x in (g.get("city"), g.get("country")) if x]
    asn = sc.get("asNumber")
    org = sc.get("asOrg") or sc.get("isp")
    if asn or org:
        bits.append(f"AS{asn} {org}" if asn else str(org))
    if sc.get("isProxy"):
        bits.append("Okta: proxy")
    return ", ".join(bits)


def _risk(r):
    """Okta's risk rating on the event: (level, reasons)."""
    s = str(_dd(r).get("risk") or "")
    lvl = re.search(r"level=(\w+)", s)
    why = re.search(r"reasons=([^=]+?)(?:, level=|\}$)", s)
    return ((lvl.group(1).upper() if lvl else ""),
            (why.group(1).strip() if why else ""))


_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z")
_T = ("a time as the record gives it; bare only in time form", _TIME)
_N = ("a count code made", None)
CODE_MADE = {
    "Okta": {"n": _N, "t0": _T, "t1": _T},
    "Okta sign-ins": {},
    "Okta addresses": {"t0": _T, "t1": _T},
    "Okta findings": {"t0": _T, "t1": _T, "time": _T, "n": _N, "ok": _T,
                      "ok_at": _T, "mins": _N},
    "Okta risk": {"t0": _T, "t1": _T, "n": _N},
    "Okta admin changes": {"time": _T, "n": _N, "t0": _T, "t1": _T},
}
MARKS = {"SPRAY": SPRAY_MARK, "FATIGUE": FATIGUE_MARK,
         "FACTOR": FACTOR_MARK}


def _mark(kind, value, at=False):
    """A Mark of kind on value; need is the value's first word, lower
    case (and before any @, for a user), as need() reads the text."""
    v = str(value)
    words = v.strip().lower().split()
    first = words[0].split("@")[0] if at and words else (
        words[0] if words else None)
    return R.Mark(kind, MARKS[kind] + " {value}", {"value": v},
                  need=(first,) if first is not None else ())


def _text(section, text):
    """A line of code's own words, as a row."""
    return R.Row(section, text.replace("{", "{{").replace("}", "}}"))


def _spray_row(ip, win, hit, users):
    first = win[0]
    ok = list(dict.fromkeys(_who(r) for r in hit))
    cols = {"t0": first["published"], "t1": win[-1]["published"],
            "ip": ip, "place": _place(first), "n": len(users),
            "users": ", ".join(users)}
    form = ("{t0} to {t1}  {ip} ({place})  passwords failed for {n} "
            "accounts: {users}")
    if ok:
        cols.update(ok_users=", ".join(ok), ok_at=hit[0]["published"])
        form += ("; password accepted from the same address for "
                 "{ok_users} at {ok_at}")
    return R.Row("Okta findings", form, cols, (_mark("SPRAY", ip),))


def _sign_ins(rs):
    """({ip: failed password sign-ins}, {ip: good ones})."""
    fails, oks = defaultdict(list), defaultdict(list)
    for r in rs:
        a = action(r)
        if a == "logon_failed":
            fails[_ip(r)].append(r)
        elif a == "logon":
            oks[_ip(r)].append(r)
    return fails, oks


def _spray_rows(rs):
    """Rows for an address whose passwords failed for SPRAY_MIN
    or more accounts within SPRAY_WINDOW."""
    fails, oks = _sign_ins(rs)
    out = []
    for ip, fs in fails.items():
        fs.sort(key=lambda r: r["published"])
        for i, first in enumerate(fs):
            t0 = _t(first["published"])
            win = [r for r in fs[i:]
                   if (_t(r["published"]) - t0).total_seconds()
                   <= SPRAY_WINDOW]
            users = list(dict.fromkeys(_who(r) for r in win))
            if len(users) < SPRAY_MIN:
                continue
            end = _t(win[-1]["published"])
            hit = [r for r in oks[ip]
                   if t0 <= _t(r["published"])
                   and (_t(r["published"]) - end).total_seconds()
                   <= SPRAY_WINDOW and _who(r) not in users]
            out.append(_spray_row(ip, win, hit, users))
            break
    return out


def _sprays(rs):
    return [R.render_row(r) for r in _spray_rows(rs)]


def _pushes(rs):
    """({user: push responses}, {user: push challenges})."""
    by, asked = defaultdict(list), defaultdict(list)
    for r in rs:
        if (action(r) == "mfa_response"
                and "PUSH" in _factor(r).upper()):
            by[_who(r)].append(r)
        elif action(r) == "mfa_challenge":
            asked[_who(r)].append(r)
    return by, asked


def _fatigue_row(user, win, ok, src, answered):
    cols = {"t0": win[0]["published"], "t1": win[-1]["published"],
            "user": user, "n": len(win)}
    form = "{t0} to {t1}  {user}  {n} pushes denied"
    if ok:
        cols["ok"] = ok["published"]
        form += ", then one accepted at {ok}"
    else:
        form += ", none accepted"
    if src:
        cols["asked"] = ", ".join(src)
        form += "; pushes asked for from {asked}"
    cols["answered"] = ", ".join(answered)
    form += "; answered from {answered}"
    return R.Row("Okta findings", form, cols,
                 (_mark("FATIGUE", user, at=True),))


def _fatigue_one(user, ps, asked):
    """The fatigue row for one user, or None."""
    ps.sort(key=lambda r: r["published"])
    denied = [r for r in ps if _result(r) == "FAILURE"]
    for i, first in enumerate(denied):
        t0 = _t(first["published"])
        win = [r for r in denied[i:]
               if (_t(r["published"]) - t0).total_seconds()
               <= FATIGUE_WINDOW]
        if len(win) < FATIGUE_MIN:
            continue
        last = _t(win[-1]["published"])
        ok = next((r for r in ps if _result(r) == "SUCCESS"
                   and _t(r["published"]) > last
                   and (_t(r["published"]) - last)
                   .total_seconds() <= FATIGUE_WINDOW), None)
        lo = t0 - timedelta(seconds=120)
        hi = _t(ok["published"]) if ok else last
        src = Counter(_ip(r) for r in asked[user]
                      if lo <= _t(r["published"]) <= hi)
        return _fatigue_row(user, win, ok, src, Counter(_ip(r) for r in win))
    return None


def _fatigue_rows(rs):
    """Rows for a user with FATIGUE_MIN or more denied pushes
    within FATIGUE_WINDOW: who, how many, from where the pushes
    were asked for, and whether one was then accepted."""
    by, asked = _pushes(rs)
    out = []
    for user, ps in by.items():
        row = _fatigue_one(user, ps, asked)
        if row:
            out.append(row)
    return out


def _fatigue(rs):
    return [R.render_row(r) for r in _fatigue_rows(rs)]


def _accepted(rs):
    """{user: [time a push was accepted after fatigue]}, from the
    fatigue rows' columns."""
    out = defaultdict(list)
    for row in _fatigue_rows(rs):
        if "ok" in row.cols:
            out[row.cols["user"]].append(_t(row.cols["ok"]))
    return out


def _factor_rows(rs):
    """An MFA factor enrolled from an address Okta flagged as
    a proxy or rated HIGH risk. A password isn't one: setting
    it is how an account starts (an admin is rated HIGH in a
    brand-new org). Or one added within AFTER_FATIGUE of an
    MFA-fatigue push accepted: an attacker can come from an
    address Okta didn't flag."""
    out = []
    took = _accepted(rs)
    for r in rs:
        if (action(r) != "mfa_enroll"
                or _factor(r) == "PASSWORD_AS_FACTOR"
                or "PASSWORD_AS_FACTOR" in str(
                    (r.get("outcome") or {}).get("reason") or "")):
            continue
        sc = r.get("securityContext") or {}
        lvl, why = _risk(r)
        t = _t(r["published"])
        after = [a for a in took.get(_who(r), [])
                 if t and 0 <= (t - a).total_seconds() <= AFTER_FATIGUE]
        if not (sc.get("isProxy") or lvl == "HIGH" or after):
            continue
        what = str((r.get("outcome") or {}).get("reason") or
                   r.get("displayMessage") or "")
        names = [str(t.get("displayName")) for t in r.get("target") or []
                 if t.get("type") != "User"]
        out.append(_factor_row(r, what, names, (lvl, why), t, after))
    return out


def _factor_row(r, what, names, risk, t, after):
    cols = {"time": r["published"], "user": _who(r), "what": what}
    form = "{time}  {user}  {what}"
    if names:
        cols["names"] = ", ".join(names)
        form += " ({names})"
    cols.update(ip=_ip(r), place=_place(r))
    form += "  {ip} ({place})"
    lvl, why = risk
    if why:
        cols.update(level=lvl, why=why)
        form += ", Okta risk {level}: {why}"
    if after:
        cols["mins"] = int((t - after[0]).total_seconds() // 60)
        form += ", {mins} min after the MFA-fatigue push was accepted"
    return R.Row("Okta findings", form, cols, (_mark("FACTOR", _ip(r)),))


def _factors(rs):
    return [R.render_row(r) for r in _factor_rows(rs)]


def _risky_rows(rs):
    """Per address, events Okta rated HIGH risk, and why."""
    by = defaultdict(list)
    for r in rs:
        if _risk(r)[0] == "HIGH":
            by[_ip(r)].append(r)
    out = []
    for ip, xs in by.items():
        why = Counter(_risk(r)[1] for r in xs).most_common(1)[0][0]
        users = list(dict.fromkeys(_who(r) for r in xs))
        out.append(R.Row("Okta risk", "{t0} to {t1}  {ip} ({place})  {n} "
                         "events for {users}: {why}",
                         {"t0": xs[0]["published"], "t1": xs[-1]["published"],
                          "ip": ip, "place": _place(xs[0]), "n": len(xs),
                          "users": ", ".join(users), "why": why}))
    return out


def _risky(rs):
    return [R.render_row(r) for r in _risky_rows(rs)]


def _tally(rs):
    """({user: Counter of sign-in results}, {ip: [place, users,
    first, last]})."""
    users = defaultdict(Counter)
    ips = {}
    for r in rs:
        a = action(r)
        u = _who(r)
        if a == "logon":
            users[u]["password ok"] += 1
        elif a == "logon_failed":
            users[u]["password failed"] += 1
        elif a == "mfa_response":
            users[u][f"{_factor(r).lower() or 'mfa'} "
                     f"{_result(r).lower()}"] += 1
        elif a in ("mfa_enroll", "mfa_remove"):
            users[_target_user(r) or u][a.replace("_", " ")] += 1
        ip = _ip(r)
        if ip and a in ("logon", "logon_failed", "mfa_response",
                        "mfa_enroll", "mfa_challenge"):
            ips.setdefault(ip, [_place(r), set(), r["published"], ""])
            ips[ip][1].add(u)
            ips[ip][3] = r["published"]
    return users, ips


def _head_rows(rs, users, ips):
    out = [R.Row("Okta", "{n} Okta events, {t0} to {t1}.",
                 {"n": len(rs), "t0": rs[0]["published"],
                  "t1": rs[-1]["published"]}),
           _text("Okta", ""), _text("Okta", "Sign-ins by user:")]
    for u, c in sorted(users.items()):
        out.append(R.Row("Okta sign-ins", "- {user}: {counts}", {
            "user": u, "counts": ", ".join(f"{k} {n}" for k, n in
                                           sorted(c.items()))}))
    out += [_text("Okta addresses", ""),
            _text("Okta addresses", "Addresses that signed in or answered "
                  "MFA (place, users, first to last):")]
    for ip, (where, us, t0, t1) in sorted(ips.items(),
                                         key=lambda kv: kv[1][2]):
        out.append(R.Row("Okta addresses",
                         "- {ip} ({place}): {users}; {t0} to {t1}",
                         {"ip": ip, "place": where,
                          "users": ", ".join(sorted(us)), "t0": t0,
                          "t1": t1}))
    return out


ADMIN_EVENTS = ("user.mfa.factor.deactivate", "user.mfa.factor.reset",
                "user.account.privilege", "policy.rule.", "user.lifecycle")


def _admin_rows(rs):
    admin = [r for r in rs if r.get("eventType", "").startswith(ADMIN_EVENTS)]
    own = [r for r in admin if _who(r) == "system@okta.com"]
    admin = [r for r in admin if _who(r) != "system@okta.com"]
    S = "Okta admin changes"
    out = []
    if own:
        out += [_text(S, ""), R.Row(
            S, "Okta itself (system@okta.com) made {n} of these changes, "
            "setting up the org: {t0} to {t1}.",
            {"n": len(own), "t0": own[0]["published"],
             "t1": own[-1]["published"]})]
    if admin:
        out += [_text(S, ""),
                _text(S, "Admin changes to users, factors and policies:")]
        for r in admin[:20]:
            out.append(R.Row(S, "{time}  {who}  {message}  {targets}  from "
                             "{ip}", {
                                 "time": r["published"], "who": _who(r),
                                 "message": str(r.get("displayMessage")),
                                 "targets": ", ".join(
                                     str(t.get("displayName"))
                                     for t in r.get("target") or [])[:80],
                                 "ip": _ip(r)}))
        out += _left_out(S, min(20, len(admin)), len(admin))
    return out


def _left_out(section, shown, total):
    return [_text(section, x) for x in note_lines(shown, total)]


def summary_rows(p, cap=60):
    """Sign-ins by user, then addresses, then marked rows, Okta's own
    risk ratings and admin changes. As Rows."""
    rs = sorted(records(p), key=lambda r: r.get("published", ""))
    if not rs:
        return [_text("Okta", "No Okta events in the evidence.")]
    users, ips = _tally(rs)
    out = _head_rows(rs, users, ips)
    marked_ = marks_rows(rs)
    if marked_:
        out += [_text("Okta findings", ""), _text(
            "Okta findings", "Marked (each is a numbered finding: the "
            "accounts, address, times and what Okta recorded):")]
        out += R.capped(marked_, cap)
    risky = _risky_rows(rs)
    if risky:
        out += [_text("Okta risk", ""), _text(
            "Okta risk", f"{RISK_NOTE} (Okta's own rating, a lead: say "
            "what else shows at that address):")] + risky
    return out + _admin_rows(rs)


def summary(p, cap=60):
    """summary_rows(p, cap) as text."""
    return R.render(summary_rows(p, cap))


def marks_rows(rs):
    """Every marked row, from records sorted by time, as Rows."""
    return _spray_rows(rs) + _fatigue_rows(rs) + _factor_rows(rs)


def marks(rs):
    """Every marked row, from records sorted by time."""
    return [R.render_row(r) for r in marks_rows(rs)]


def marked_rows(p):
    """The marked rows alone, for the hunt to attach, as Rows."""
    rs = sorted(records(p), key=lambda r: r.get("published", ""))
    return marks_rows(rs)


def marked(p):
    """The marked rows alone, for the hunt to attach."""
    return [R.render_row(r) for r in marked_rows(p)]


def need(line):
    """What a report must name for one of these marks."""
    low = line.lower()
    for mark in (SPRAY_MARK, FACTOR_MARK):
        if mark.lower() in low:
            return [low.split(mark.lower(), 1)[1].strip().split()[0]]
    if FATIGUE_MARK.lower() in low:
        return [low.split(FATIGUE_MARK.lower(), 1)[1].strip()
                .split()[0].split("@")[0]]
    return None


def canonical_events(p, problems=None, coverage=None):
    """Every record of the evidence as a canonical event. A Coverage
    gets each event counted under "okta"."""
    tally = coverage.mapping("okta") if coverage else None
    for r in records(p, problems):
        yield canonical(r, tally)
