"""AWS CloudTrail: the .json.gz (or .json) files a trail
delivers to S3, each {"Records": [...]}, kept as delivered."""
import fcntl
import gzip
import hashlib
import json
from datetime import datetime
import re
import os
import shutil
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from ...event import Problem, time_text
from ..canonical import Builder, content_ref, precision_of, unreadable
from ..events import Event
from ... import rows as R

NAME = "cloudtrail"
HERE = Path(__file__).resolve().parent
MAPPING = HERE / "cloudtrail-sigma.yml"
CACHE = Path.home() / ".cache" / "dfir-agent" / "cloudtrail"
RULES = "cloud/aws"


def _open(f):
    f = Path(f)
    return gzip.open(f, "rt") if f.suffix == ".gz" else open(f)


def _is_trail_file(f):
    """A delivered CloudTrail file: an object with Records,
    each with eventVersion and eventSource."""
    try:
        with _open(f) as fh:
            head = fh.read(4096)
    except (OSError, EOFError, UnicodeDecodeError):
        return False
    return ('"Records"' in head and '"eventVersion"' in head
            and '"eventSource"' in head)


def files(p):
    """CloudTrail files under p, sorted."""
    p = Path(p)
    cands = [p] if p.is_file() else sorted(
        x for x in p.rglob("*")
        if x.is_file() and (x.name.endswith(".json.gz")
                            or x.suffix == ".json"))
    return [f for f in cands if _is_trail_file(f)]


def detect(p):
    return bool(files(p))


def records(p, problems=None):
    """Every record, in file order. A file that cannot be read is
    counted (problems, or a note on stderr), never skipped in silence."""
    for f in files(p):
        try:
            with _open(f) as fh:
                data = json.load(fh)
        except (OSError, EOFError, json.JSONDecodeError) as x:
            unreadable(f, f"{type(x).__name__}", problems, NAME)
            continue
        yield from data.get("Records") or []


def _key(fs):
    h = hashlib.sha256()
    for f in fs:
        st = f.stat()
        h.update(f"{f}|{st.st_size}|{st.st_mtime_ns}\n".encode())
    return h.hexdigest()[:16]


def flat(p):
    """A folder holding one JSONL of every record, for
    Chainsaw (it reads one event per line)."""
    fs = files(p)
    out = CACHE / f"flat-{_key(fs)}"
    if (out / "trail.jsonl").exists():
        return out
    out.mkdir(parents=True, exist_ok=True)
    tmp = out / "trail.jsonl.tmp"
    with open(tmp, "w") as fh:
        for r in records(p):
            fh.write(json.dumps(r) + "\n")
    os.replace(tmp, out / "trail.jsonl")
    return out


def hunt(p, sigma):
    """Sigma hits as Chainsaw gives them, each tagged with
    this source. Cached on the files, rules and mapping;
    parallel runs share one hunt."""
    d = flat(p)
    rules = Path(sigma) / RULES
    h = hashlib.sha256((str(d) + MAPPING.read_text()).encode())
    for f in sorted(rules.rglob("*.yml")):
        h.update(f.read_bytes())
    hit = CACHE / f"hunt-{h.hexdigest()[:16]}.json"
    with open(str(hit) + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not hit.exists():
            with tempfile.NamedTemporaryFile(suffix=".json") as out:
                cmd = ["chainsaw", "hunt", str(d), "-s", str(rules),
                       "--mapping", str(MAPPING), "--load-unknown",
                       "--skip-errors", "--json", "--output",
                       out.name]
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


def _who(r):
    u = r.get("userIdentity") or {}
    arn = str(u.get("arn") or "")
    if arn:
        return arn.split(":", 5)[-1]
    return str(u.get("invokedBy") or u.get("type") or "?")


def service_role(r):
    """AWS acting for itself: a service, or a service-linked
    role. Its calls are the platform's, not a person's."""
    u = r.get("userIdentity") or {}
    return (u.get("type") == "AWSService"
            or "AWSServiceRole" in str(u.get("arn") or ""))


def _resource(r):
    req = r.get("requestParameters") or {}
    if not isinstance(req, dict):
        return ""
    for k in ("name", "trailName", "userName", "roleName",
              "bucketName", "policyArn", "groupName",
              "functionName", "instanceId", "keyId",
              "secretId", "snapshotId", "imageId"):
        if req.get(k):
            return str(req[k])
    return ""


LOG_STOP = {"StopLogging", "DeleteTrail", "PutEventSelectors",
            "UpdateTrail", "DeleteFlowLogs",
            "DeleteResolverQueryLogConfig"}
NEW_KEY = {"CreateAccessKey", "CreateLoginProfile",
           "UpdateLoginProfile"}


def legacy_event(r):
    """One record as an Event. action: logon or logon_failed
    for console sign-ins, log_clear for turning logging off,
    account_create for CreateUser, api_call otherwise."""
    name = str(r.get("eventName") or "")
    resp = r.get("responseElements") or {}
    act = "api_call"
    if name == "ConsoleLogin":
        ok = isinstance(resp, dict) and resp.get(
            "ConsoleLogin") == "Success"
        act = "logon" if ok else "logon_failed"
    elif name in LOG_STOP:
        act = "log_clear"
    elif name == "CreateUser":
        act = "account_create"
    return Event(
        time=str(r.get("eventTime") or "?"),
        host=str(r.get("recipientAccountId") or "?"),
        source=NAME, action=act, ref=name,
        user=_who(r), src_ip=str(r.get("sourceIPAddress") or ""),
        outcome=str(r.get("errorCode") or "success"),
        cloud_account=str(r.get("recipientAccountId") or ""),
        region=str(r.get("awsRegion") or ""),
        api=f"{str(r.get('eventSource') or '').split('.')[0]}:"
            f"{name}",
        resource=_resource(r), raw=r)


def canonical(r, tally=None):
    """One record as a canonical event; raw is the whole record."""
    name = str(r.get("eventName") or "")
    resp = r.get("responseElements") or {}
    act = "api_call"
    ok = True
    if name == "ConsoleLogin":
        act = "logon"
        ok = isinstance(resp, dict) and resp.get("ConsoleLogin") == "Success"
    elif name in LOG_STOP:
        act = "log_clear"
    elif name == "CreateUser":
        act = "account_create"
    t = r.get("eventTime") or "?"
    eid = r.get("eventID")
    err = str(r.get("errorCode") or "")
    b = Builder(tally)
    b.vals.update({
        "secops.ref": f"cloudtrail:{eid}" if eid else content_ref("cloudtrail", r),
        "@timestamp": t, "secops.action": act,
        "event.dataset": "aws.cloudtrail",
        "event.outcome": ("success" if ok else "failure") if act == "logon"
        else "failure" if err else "success"})
    b.put("secops.time.precision", precision_of(t))
    b.put("event.action", name)
    b.put("event.provider", str(r.get("eventSource") or ""))
    b.put("event.reason", err)
    who = _who(r)
    if who != "?":
        b.identity("user", who)
    b.put("source.ip", str(r.get("sourceIPAddress") or ""))
    b.put("cloud.account.id", str(r.get("recipientAccountId") or ""))
    b.put("cloud.region", str(r.get("awsRegion") or ""))
    b.put("secops.resource.name", _resource(r))
    return b.finish(r)


def as_old(ev):
    """Today's Event from a canonical one (see windows.as_old)."""
    if isinstance(ev, Problem) or ev.invalid:
        return legacy_event(ev.raw)
    g = ev.get
    act = g("secops.action")
    if act == "logon" and g("event.outcome") == "failure":
        act = "logon_failed"
    u = g("user")
    acct = g("cloud.account.id", "")
    return Event(
        time=time_text(ev.time), host=acct or "?", source=NAME, action=act,
        ref=g("event.action", ""), user=u.name if u else "?",
        src_ip=g("source.ip", ""), outcome=g("event.reason") or "success",
        cloud_account=acct, region=g("cloud.region", ""),
        api=f"{g('event.provider', '').split('.')[0]}:{g('event.action', '')}",
        resource=g("secops.resource.name", ""), raw=ev.raw)


def to_event(r):
    """One record as an Event: the canonical event, rendered back."""
    return as_old(canonical(r))


def _data(det):
    d = (det.get("document") or {}).get("data") or {}
    return d if isinstance(d, dict) else {}


def brief(det):
    """One Sigma hit for get_detections."""
    r = _data(det)
    u = r.get("userIdentity") or {}
    out = {"timestamp": det.get("timestamp"),
           "account": r.get("recipientAccountId"),
           "event": f"{r.get('eventSource')} {r.get('eventName')}",
           "who": _who(r), "identity_type": u.get("type"),
           "source_ip": r.get("sourceIPAddress"),
           "region": r.get("awsRegion"),
           "user_agent": str(r.get("userAgent") or "")[:120],
           "request": json.dumps(r.get("requestParameters"),
                                 default=str)[:300]}
    if r.get("errorCode"):
        out["error"] = (f"{r.get('errorCode')}: "
                        f"{str(r.get('errorMessage') or '')[:120]}")
    if service_role(r):
        out["note"] = ("AWS acting for itself (a service or "
                       "service-linked role), not a person.")
    return out


def digest(det, host=True):
    """One line per hit, for the coverage message."""
    r = _data(det)
    where = f"{r.get('recipientAccountId', '?')} " if host else ""
    err = f" FAILED {r.get('errorCode')}" if r.get("errorCode") else ""
    res = _resource(r)
    return (f"{where}{det.get('timestamp', '?')} "
            f"{r.get('eventName', '?')} by {_who(r)} from "
            f"{r.get('sourceIPAddress', '?')}"
            + (f" on {res}" if res else "") + err)


ADMIN_MARK = "<- admin rights granted:"
OPEN_MARK = "<- opened to another account or everyone:"
LOGGING_MARK = "<- logging turned off or narrowed:"
SECRETS_MARK = "<- bulk secret reads by"
ADMIN_POLICY = re.compile(r"AdministratorAccess|PowerUserAccess"
                          r"|IAMFullAccess", re.I)
SECRET_READS = {"GetSecretValue", "BatchGetSecretValue",
                "GetParameter", "GetParameters",
                "GetParametersByPath"}
BULK_MIN, BULK_WINDOW = 5, 900


def _req(r):
    q = r.get("requestParameters") or {}
    return q if isinstance(q, dict) else {}


def _policy_doc(x):
    if isinstance(x, str):
        try:
            return json.loads(x)
        except ValueError:
            return {}
    return x if isinstance(x, dict) else {}


def _principals(doc, own):
    """Principals a policy allows that aren't this account."""
    out = []
    for st in _policy_doc(doc).get("Statement") or []:
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        p = st.get("Principal")
        vals = []
        if p == "*":
            vals = ["*"]
        elif isinstance(p, dict):
            for k, v in p.items():
                if k == "Service":
                    continue
                vals += v if isinstance(v, list) else [v]
        for v in vals:
            v = str(v)
            if v.endswith(".amazonaws.com"):
                continue
            if v == "*" or (own and own not in v):
                acts = st.get("Action")
                acts = acts if isinstance(acts, list) else [acts]
                out.append((v, [str(a) for a in acts if a]))
    return out


MARKS = {"ADMIN": ADMIN_MARK, "OPEN": OPEN_MARK,
         "LOGGING": LOGGING_MARK, "SECRETS": SECRETS_MARK}
NEED_APIS = ("getsecretvalue", "getparameters", "getparameter",
             "batchgetsecretvalue")
_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z")
CODE_MADE = {
    "CloudTrail": {},
    "CloudTrail findings": {
        "time": ("the record's own time; bare only in time form", _TIME)},
    "CloudTrail principals": {
        "calls": ("a count code made", None),
        "writes": ("a count code made", None),
        "failed": ("a count code made", None),
        "t0": ("the first call's time; bare only in time form", _TIME),
        "t1": ("the last call's time; bare only in time form", _TIME)},
    "CloudTrail write calls": {
        "time": ("the time as code parsed it (events.utc)", _TIME),
        "n": ("a count code made", None)},
    "CloudTrail secret reads": {
        "t0": ("the first read's time; bare only in time form", _TIME),
        "t1": ("the last read's time; bare only in time form", _TIME),
        "count": ("a count code made", None),
        "dec": ("a count code made", None)},
    "CloudTrail read calls": {},
}


def _mark(kind, value):
    """A Mark of kind, its value the column `value`; need is the
    value's first word, as need() reads it from the text."""
    v = str(value)
    words = v.strip().split()
    return R.Mark(kind, MARKS[kind] + " {value}", {"value": v},
                  need=(words[0].lower(),) if words else ())


def _attach(name, q, own):
    pol = str(q.get("policyArn") or "?").rsplit("/", 1)[-1]
    mark = _mark("ADMIN", pol) if ADMIN_POLICY.search(pol) else None
    return f"policy {pol}", mark


def _inline(name, q, own):
    doc = _policy_doc(q.get("policyDocument"))
    star = any(isinstance(st, dict) and st.get("Effect") == "Allow"
               and st.get("Action") in ("*", ["*"])
               for st in doc.get("Statement") or [])
    return (f"inline policy {q.get('policyName')}"
            + (" allowing every action" if star else ""),
            _mark("ADMIN", q.get("policyName")) if star else None)


def _grant(name, q, own):
    """Lambda, SNS, SQS: the grant is in 'principal', and the
    API name carries a version (AddPermission20150331v2)."""
    who = str(q.get("principal") or q.get("Principal") or "")
    org = q.get("principalOrgID")
    if who and not who.endswith(".amazonaws.com") and (
            who == "*" or not own or own not in who):
        acct = re.search(r"\d{12}", who)
        act = str(q.get("action") or q.get("Action") or "invoke")
        return (f"{who} may {act}" + (f" (org {org})" if org else ""),
                _mark("OPEN", acct.group(0) if acct else who))
    return "", None


def _resource_policy(name, q, own):
    doc = (q.get("bucketPolicy") or q.get("policyDocument")
           or q.get("resourcePolicy") or q.get("policy"))
    who = _principals(doc, own)
    if not who:
        return "", None
    shown = "; ".join(f"{p} may {', '.join(a[:4])}" for p, a in who[:3])
    first = who[0][0]
    acct = re.search(r"\d{12}", first)
    return shown, _mark("OPEN", acct.group(0) if acct else first)


def _bucket_acl(name, q, own):
    g = json.dumps(q)
    if "AllUsers" in g or "AuthenticatedUsers" in g:
        return "ACL grants everyone", _mark("OPEN", "everyone")
    return "", None


def _selectors(sels):
    """(the words for PutEventSelectors, management events kept)."""
    mgmt = any(isinstance(x, dict) and x.get(
        "includeManagementEvents") for x in sels)
    what = ("event selectors: management events "
            + ("kept" if mgmt else "off")
            + (", " + ", ".join(sorted({str(x.get('readWriteType'))
                                        for x in sels if isinstance(x, dict)}))
               if sels else ""))
    return what, mgmt


def _logging(name, q, own):
    what = name
    if name == "PutEventSelectors":
        what, mgmt = _selectors(q.get("eventSelectors") or [])
        if mgmt and q.get("advancedEventSelectors") is None:
            return what, None
    trail = q.get("trailName") or q.get("name") or ""
    return what, _mark("LOGGING", trail or name)


_ATTACH = ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy")
_INLINE = ("PutUserPolicy", "PutRolePolicy", "PutGroupPolicy")
_RESOURCE = ("PutBucketPolicy", "UpdateAssumeRolePolicy",
             "PutResourcePolicy", "PutKeyPolicy")


def _detail_for(name):
    """The function that reads a call of this name, or None."""
    if name in _ATTACH:
        return _attach
    if name in _INLINE:
        return _inline
    if name.startswith(("AddPermission", "AddLayerVersionPermission")):
        return _grant
    if name in _RESOURCE:
        return _resource_policy
    if name == "PutBucketAcl":
        return _bucket_acl
    return _logging if name in LOG_STOP else None


def detail(r):
    """What a write call did, in a few words, and its Mark (None
    for none)."""
    name = str(r.get("eventName") or "")
    read = _detail_for(name)
    if read is None:
        return "", None
    return read(name, _req(r), str(r.get("recipientAccountId") or ""))


def _reads_by(rs):
    """{(principal, family): [(time, api, name, ip, decrypted)]}."""
    by = defaultdict(list)
    for r in rs:
        if (r.get("eventName") in SECRET_READS
                and not service_role(r) and not r.get("errorCode")):
            q = _req(r)
            names = (q.get("names") or q.get("secretIdList")
                     or [q.get("secretId") or q.get("name")
                         or q.get("path")])
            for n in names if isinstance(names, list) else [names]:
                if n in (None, "", "None"):
                    continue
                fam = str(r.get("eventSource")).split(".")[0]
                by[(_who(r), fam)].append((str(r.get("eventTime")),
                                    str(r.get("eventName")),
                                    str(n).rsplit(":", 1)[-1],
                                    str(r.get("sourceIPAddress")),
                                    bool(q.get("withDecryption"))))
    return by


def _bulk(xs):
    """True when BULK_MIN or more distinct names were read in
    BULK_WINDOW (one app reading its own secret is routine)."""
    for i, x in enumerate(xs):
        t0 = _ts(x[0])
        win = {y[2] for y in xs[i:]
               if t0 and _ts(y[0]) and (_ts(y[0]) - t0)
               .total_seconds() <= BULK_WINDOW}
        if len(win) >= BULK_MIN:
            return True
    return False


def _read_row(who, xs):
    names = list(dict.fromkeys(x[2] for x in xs))
    apis = Counter(x[1] for x in xs)
    dec = sum(1 for x in xs if x[4])
    cols = {"t0": xs[0][0], "t1": xs[-1][0], "who": who,
            "apis": ", ".join(f"{a} {n}" for a, n in apis.items()),
            "count": len(names), "names": ", ".join(names[:5]),
            "ips": ", ".join(sorted({x[3] for x in xs}))}
    form = ("{t0} to {t1}  {who}  {apis}: {count} distinct ({names}"
            + (", ..." if len(names) > 5 else "") + ")")
    if dec:
        cols["dec"] = dec
        form += ", {dec} with decryption"
    form += " from {ips}"
    marks = ()
    if _bulk(xs):
        low = [a for a in NEED_APIS if any(a in x.lower() for x in apis)]
        marks = (R.Mark("SECRETS", SECRETS_MARK + " {value}", {"value": who},
                        need=tuple(low[:1] or ["secret"])),)
    return R.Row("CloudTrail secret reads", form, cols, marks)


def _secret_rows(rs):
    """Per principal and family (Secrets Manager, SSM apart): secret
    and parameter reads, with a SECRETS Mark on a bulk read."""
    out = []
    for (who, _fam), xs in _reads_by(rs).items():
        xs.sort()
        out.append(_read_row(who, xs))
    return out


def _secret_reads(rs):
    """The secret-read lines, as text."""
    return [R.render_row(r) for r in _secret_rows(rs)]


def _ts(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None


def _call_row(section, cols, what, mark, tail=""):
    """A write call: time, who, API, resource, what it did, address."""
    form = "{time}  {who}  {api}"
    if cols.get("resource") is not None:
        form += " on {resource}"
    if what:
        cols["what"] = what
        form += " ({what})"
    form += "  from {ip}" + tail
    return R.Row(section, form, cols, (mark,) if mark else ())


def marked_rows(p):
    """The marked rows alone, as Rows."""
    timed = [(str(r.get("eventTime")), r) for r in records(p)]
    timed.sort(key=lambda tr: tr[0])
    rs = [r for _, r in timed]
    out = []
    for t, r in timed:
        if service_role(r) or r.get("readOnly") is not False:
            continue
        what, mark = detail(r)
        if mark:
            out.append(_call_row("CloudTrail findings", {
                "time": t, "who": _who(r),
                "api": f"{str(r.get('eventSource')).split('.')[0]}:"
                       f"{r.get('eventName')}",
                "resource": str(_resource(r)),
                "ip": str(r.get("sourceIPAddress"))}, what, mark))
    return out + [x for x in _secret_rows(rs)
                  if any(m.kind == "SECRETS" for m in x.marks)]


def marked(p):
    """The marked rows alone."""
    return [R.render_row(r) for r in marked_rows(p)]


def need(line):
    """What a report must name for one of these marks."""
    for mark in (ADMIN_MARK, OPEN_MARK, LOGGING_MARK):
        if mark in line:
            return [line.split(mark, 1)[1].strip().split()[0].lower()]
    if SECRETS_MARK in line:
        body = line.split("  <- ")[0].lower()
        apis = [a for a in ("getsecretvalue", "getparameters",
                            "getparameter", "batchgetsecretvalue")
                if a in body]
        return apis[:1] or ["secret"]
    return None


def _text(section, text):
    """A line of code's own words, as a row."""
    return R.Row(section, text.replace("{", "{{").replace("}", "}}"))


def _principals_rows(by, svc, accts):
    S = "CloudTrail"
    out = [R.Row(S, "The records belong to account"
                 + ("s" if len(accts) > 1 else "")
                 + " {accts} (the case's own; any other account named "
                 "below is outside it).", {"accts": ", ".join(accts)}),
           _text(S, ""),
           _text(S, "Principals (calls, writes, failed calls, source "
                    "IPs, first to last):")]
    for k, s in sorted(by.items(), key=lambda kv: -kv[1]["n"]):
        t = sorted(s["t"])
        out.append(R.Row("CloudTrail principals",
                         "- {who}: {calls} calls, {writes} writes, {failed} "
                         "failed; from {ips}; {t0} to {t1}",
                         {"who": k, "calls": s["n"], "writes": s["w"],
                          "failed": s["err"], "t0": t[0], "t1": t[-1],
                          "ips": ", ".join(f"{ip} ({n})" for ip, n in
                                           s["ips"].most_common(3))}))
    if svc:
        out.append(R.Row("CloudTrail principals",
                         "- AWS service roles (the platform, not a person): "
                         "{calls} calls by {n_roles}: {roles}",
                         {"calls": sum(svc.values()), "n_roles": len(svc),
                          "roles": ", ".join(f"{k} ({n})" for k, n in
                                             svc.most_common(4))}))
    return out


def _write_rows(writes, cap):
    S = "CloudTrail write calls"
    writes.sort(key=lambda e: e.time)
    out = [_text(S, ""),
           R.Row(S, "Write calls, oldest first ({n}"
                 + (f", first {cap} shown" if len(writes) > cap else "")
                 + "):", {"n": len(writes)})]
    for e in writes[:cap]:
        what, mark = detail(e.raw)
        cols = {"time": e.time, "who": e.user, "api": e.api,
                "resource": e.resource or None, "ip": e.src_ip}
        tail = ""
        if e.outcome != "success":
            cols["outcome"] = e.outcome
            tail = " FAILED {outcome}"
        if cols["resource"] is None:
            del cols["resource"]
        out.append(_call_row(S, cols, what, mark, tail))
    return out


def _read_rows(rs):
    reads = defaultdict(Counter)
    for r in rs:
        if (not service_role(r) and r.get("readOnly") is not False
                and r.get("eventName") not in SECRET_READS):
            reads[_who(r)][f"{str(r.get('eventSource')).split('.')[0]}:"
                           f"{r.get('eventName')}"] += 1
    if not reads:
        return []
    S = "CloudTrail read calls"
    out = [_text(S, ""), _text(S, "Read calls by a person or tool (API, "
                                  "count; enumeration shows here):")]
    for who, c in reads.items():
        out.append(R.Row(S, "- {who}: {calls}", {
            "who": who, "calls": ", ".join(f"{k} {n}" for k, n in
                                           c.most_common(25))}))
    return out


def _tally(p):
    """(per principal, service roles, write calls as events)."""
    by = defaultdict(lambda: {"n": 0, "w": 0, "err": 0,
                              "ips": Counter(), "t": []})
    svc, writes = Counter(), []
    for r in records(p):
        if service_role(r):
            svc[_who(r)] += 1
            continue
        s = by[_who(r)]
        s["n"] += 1
        s["t"].append(str(r.get("eventTime")))
        s["ips"][str(r.get("sourceIPAddress"))] += 1
        if r.get("errorCode"):
            s["err"] += 1
        if r.get("readOnly") is False or r.get("eventName") in (
                "ConsoleLogin",):
            s["w"] += 1
            writes.append(to_event(r))
    return by, svc, writes


def summary_rows(p, cap=40):
    """Who did what: per principal, calls, writes, errors, source
    IPs and time span; then each write call by a person or tool
    (not AWS's own service roles), oldest first; then secret and
    read calls. As Rows."""
    by, svc, writes = _tally(p)
    if not by and not svc:
        return [_text("CloudTrail", "No CloudTrail records in the evidence.")]
    accts = sorted({str(r.get("recipientAccountId")) for r in records(p)
                    if r.get("recipientAccountId")})
    out = _principals_rows(by, svc, accts) + _write_rows(writes, cap)
    rs = sorted(records(p), key=lambda r: str(r.get("eventTime")))
    sec = _secret_rows(rs)
    if sec:
        S = "CloudTrail secret reads"
        out += [_text(S, ""), _text(S, "Secret and parameter reads by a "
                                       "person or tool (a bulk read is "
                                       "marked):")] + sec
    return out + _read_rows(rs)


def summary(p, cap=40):
    """summary_rows(p, cap) as text."""
    return R.render(summary_rows(p, cap))


def canonical_events(p, problems=None, coverage=None):
    """Every record of the evidence as a canonical event. A Coverage
    gets each event counted under "cloudtrail"."""
    tally = coverage.mapping("cloudtrail") if coverage else None
    for r in records(p, problems):
        yield canonical(r, tally)
