#!/usr/bin/env python3
"""Every record against its format.

  python3 -I ci/check_records.py [ROOT]"""
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

import jsonschema
import yaml

HERE = Path(__file__).resolve().parent.parent
HUNT, QUERY = "secops-hunt-record/1", "secops-hunt-query/1"


def schema_file(root, fmt):
    return root / "formats" / f"{fmt.replace('/', '-')}.schema.json"


def validator(root, fmt, cache):
    if fmt not in cache:
        p = schema_file(root, fmt)
        if not p.is_file():
            cache[fmt] = None
        else:
            s = json.loads(p.read_text())
            jsonschema.Draft202012Validator.check_schema(s)
            cache[fmt] = jsonschema.Draft202012Validator(
                s, format_checker=jsonschema.FormatChecker())
    return cache[fmt]


def errors(v, doc, where):
    return [f"{where}: {'/'.join(map(str, e.absolute_path)) or '(top)'}: {e.message[:200]}"
            for e in v.iter_errors(doc)]


def canon(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def sha(doc):
    return hashlib.sha256(canon(doc)).hexdigest()


REQUEST_MUTABLE = ("body_sha256", "status", "status_at", "reply")


def meaning_request(doc):
    body = {k: v for k, v in doc.items() if k not in REQUEST_MUTABLE}
    return [] if doc.get("body_sha256") == sha(body) else [
        "body_sha256 is not the body's sha256"]


def meaning_incident(doc):
    out, prev = [], "0" * 64
    for i, e in enumerate(doc.get("entries", []), 1):
        if e.get("seq") != i:
            out.append(f"entries/{i - 1}: seq {e.get('seq')!r}, want {i}")
        if e.get("prev_sha256") != prev:
            out.append(f"entries/{i - 1}: prev_sha256 breaks the chain")
        s = e.get("supersedes")
        if isinstance(s, int) and not 1 <= s < i:
            out.append(f"entries/{i - 1}: supersedes {s}, not an earlier entry")
        h = e.get("host")
        if isinstance(h, dict) and {"kind": "event", "ref": h.get("event")} not in [
                {"kind": r.get("kind"), "ref": r.get("ref")} for r in e.get("refs", [])]:
            out.append(f"entries/{i - 1}: host is not from one of its event refs")
        prev = sha(e)
    return out


def meaning_attack_path(doc):
    out = []
    nodes = {x.get("id") for x in doc.get("nodes", [])}
    edges = {x.get("id"): x for x in doc.get("edges", [])}
    if len(edges) != len(doc.get("edges", [])):
        out.append("edges: an ID is used twice")
    for e in edges.values():
        for end in ("from", "to", "via"):
            if end in e and e[end] not in nodes:
                out.append(f"edge {e.get('id')}: {end} {e[end]!r} is not a node")
    for n in doc.get("seed", {}).get("nodes", []):
        if n not in nodes:
            out.append(f"seed: {n!r} is not a node")
    for key, state in (("path", "observed"), ("reachable", "possible")):
        for eid in doc.get(key, []):
            e = edges.get(eid)
            if e is None:
                out.append(f"{key}: {eid!r} names no edge")
            elif e.get("state") != state:
                out.append(f"{key}: {eid!r} is {e.get('state')!r}, not {state}")
    c = doc.get("counts", {})
    want = {"observed": sum(e.get("state") == "observed" for e in edges.values()),
            "possible": sum(e.get("state") == "possible" for e in edges.values()),
            "on_path": len(doc.get("path", [])),
            "weak_on_path": sum(edges.get(i, {}).get("join") == "weak"
                                for i in doc.get("path", []))}
    for k, v in want.items():
        if c.get(k) != v:
            out.append(f"counts/{k}: {c.get(k)!r}, the edges say {v}")
    return out


GATE_STEPS = ("package", "conversion", "fire_quiet", "mutations", "parity", "backtest")


def meaning_rule_draft(doc):
    out = []
    text = doc.get("rule_text")
    if not isinstance(text, str) or hashlib.sha256(text.encode()).hexdigest() != \
            doc.get("package", {}).get("rule_sha256"):
        out.append("rule_text is not the package's rule.yml (rule_sha256)")
    gate = doc.get("gate", {})
    steps = gate.get("steps", [])
    if sorted(x.get("name") for x in steps) != sorted(GATE_STEPS):
        out.append("gate: the six steps, each once")
    every = bool(steps) and all(x.get("state") == "passed" for x in steps)
    if (gate.get("state") == "passed") != every:
        out.append(f"gate: state {gate.get('state')!r}, but every step passed is {every}")
    if gate.get("state") == "not_run" and any(x.get("state") != "not_run" for x in steps):
        out.append("gate: not run, but a step has a result")
    w = doc.get("twin_backtest", {}).get("window", {})
    try:
        ok = utc_time(w["start"]) < utc_time(w["end"])
    except (KeyError, TypeError, ValueError):
        ok = False
    if not ok:
        out.append("twin_backtest: the window's start is not before its end")
    return out


def utc_time(s):
    """A record's UTC text as a time; fractions of a second kept."""
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


PATH_ORDER = {"observed": 0, "reachable": 1, "no": 2, "unknown": 3}


def meaning_exposure(doc):
    out = []
    fs = doc.get("findings", [])
    if [f.get("rank") for f in fs] != list(range(1, len(fs) + 1)):
        out.append("findings: ranks are not 1..n in list order")
    states = [PATH_ORDER.get(f.get("on_path"), 9) for f in fs]
    if states != sorted(states):
        out.append("findings: a path state ranks above a better one")
    for f in fs:
        if f.get("rank_reason", {}).get("path_state") != f.get("on_path"):
            out.append(f"findings/{f.get('rank')}: rank_reason's path state is not its own")
    for h in doc.get("hosts", []):
        mine = [f for f in fs if f.get("host") == h.get("host")]
        if h.get("findings") != len(mine):
            out.append(f"hosts/{h.get('host')}: {h.get('findings')} findings, the list has "
                       f"{len(mine)}")
        if any(f.get("on_path") != h.get("on_path") for f in mine):
            out.append(f"hosts/{h.get('host')}: its path state differs from its findings'")
        if not h.get("covered") and mine:
            out.append(f"hosts/{h.get('host')}: not covered, yet has findings")
    asked = {h.get("host") for h in doc.get("hosts", [])}
    if {f.get("host") for f in fs} - asked:
        out.append("findings: a host the run did not ask about")
    nc = sorted(x.get("host") for x in doc.get("not_covered", []))
    if nc != sorted(h.get("host") for h in doc.get("hosts", []) if not h.get("covered")):
        out.append("not_covered is not exactly the hosts not covered")
    return out


BODY_CAP = 1024 * 1024
BODY_FILE_KEYS = {"format", "path", "sha256", "size"}

KIND_BODY = {"path": "secops-attack-path/1", "exposure": "secops-exposure/1",
             "rule": "secops-rule-draft/1", "hunt": ("secops-hunt-record/1", "secops-hunt-record/2"),
             "investigate": {"triage-agent": "secops-verdict/1", "dfir-agent": None},
             "deep_dive": ("secops-dfir-report/1", "secops-dfir-report/2")}


def kind_body(kind, to):
    """The body format a reply to (kind, to) must carry, or None. A kind
    that takes more than one (hunt: /1 and /2) gives a tuple."""
    want = KIND_BODY.get(kind)
    return want.get(to) if isinstance(want, dict) else want


def meaning_reply(doc, root=HERE, cache=None):
    cache = {} if cache is None else cache
    out = []
    try:
        if utc_time(doc["created"]) < utc_time(doc["as_of"]):
            out.append("as_of is after created")
    except (KeyError, TypeError, ValueError):
        out.append("as_of or created is not a time")
    fmt, body = doc.get("body_format"), doc.get("body")
    if not isinstance(body, dict):
        return out
    if set(body) == BODY_FILE_KEYS:
        if body.get("format") != fmt:
            out.append(f"body file: format {body.get('format')!r} is not body_format {fmt!r}")
        return out
    if len(canon(body)) > BODY_CAP:
        out.append("body: over 1 MiB embedded; it must be a body file")
    if "format" in body and body["format"] != fmt:
        out.append(f"body: format {body['format']!r} is not body_format {fmt!r}")
    v = validator(root, fmt, cache) if isinstance(fmt, str) else None
    if v is None:
        return out + [f"body_format {fmt!r}: no schema in formats/"]
    out += errors(v, body, "body")
    if not out and fmt in MEANING:
        out += [f"body: {m}" for m in MEANING[fmt](body)]
    nc = body.get("not_covered")
    if doc.get("status") == "not_covered" and not (isinstance(nc, list) and nc):
        out.append("not_covered: the body has no non-empty not_covered list")
    if doc.get("status") == "ok" and isinstance(nc, list) and nc:
        out.append("ok: the body has a non-empty not_covered list; it is a not_covered reply")
    if fmt in DFIR_REPORT and not out:
        if doc.get("status") == "ok" and body.get("problems"):
            out.append("body: problems is not empty on an ok reply")
        try:
            if utc_time(body["as_of"]) > utc_time(doc["created"]):
                out.append("body: as_of is after created")
        except (KeyError, TypeError, ValueError):
            out.append("body: as_of or created is not a time")
    if fmt == "secops-verdict/1" and body.get("verdict") == "undetermined" and any(
            isinstance(p, dict) and p.get("code") == "budget" for p in body.get("problems", [])):
        out.append("body: an undetermined verdict capped by its budget; the reply is "
                   "refused, reason budget, with no body")
    return out


def body_file(body, data):
    """What the runner checks once it has read a body file's bytes
    (b): the real length is the stated size and over 1 MiB,
    and the sha256 is the stated one. The schema sees only the stated
    size; this is the check on the real one."""
    out = []
    if len(data) != body.get("size"):
        out.append(f"body file: {len(data)} bytes, the reply says {body.get('size')!r}")
    if len(data) <= BODY_CAP:
        out.append("body file: 1 MiB or under; it must be embedded")
    if hashlib.sha256(data).hexdigest() != body.get("sha256"):
        out.append("body file: sha256 is not the reply's")
    return out


def meaning_reply_request(reply, raw, req):
    """A reply beside its request (plan check 3 and 4). raw: the reply
    file's bytes; req: the request record, or None when none is there."""
    if req is None:
        return [f"request {reply.get('request', {}).get('id')!r}: not in requests/"]
    out = []
    if reply.get("request", {}).get("body_sha256") != req.get("body_sha256"):
        out.append("request.body_sha256 is not the request's")
    if reply.get("agent") != req.get("to"):
        out.append(f"agent {reply.get('agent')!r} is not the request's to {req.get('to')!r}")
    if reply.get("incident") != req.get("incident"):
        out.append("incident is not the request's")
    try:
        if utc_time(reply["as_of"]) < utc_time(req["as_of"]):
            out.append("as_of is before the request's as_of")
    except (KeyError, TypeError, ValueError):
        out.append("as_of: not comparable with the request's")
    r = req.get("reply")
    if not isinstance(r, dict) or r.get("sha256") != hashlib.sha256(raw).hexdigest():
        out.append("the request's reply does not name this file's hash")
    if reply.get("status") in ("ok", "not_covered"):
        want = kind_body(req.get("kind"), req.get("to"))
        ok = reply.get("body_format") in (want if isinstance(want, tuple) else (want,))
        if want is None or not ok:
            out.append(f"body_format {reply.get('body_format')!r}: kind "
                       f"{req.get('kind')!r} to {req.get('to')!r} gives {want!r}")
    return out


def meaning_verdict(doc):
    """Triage's own write-time rules (triage_agent/verdict.py) that a
    schema cannot say. The close rule itself is in the schema."""
    out = []
    ev = doc.get("deciding_evidence", [])
    want = "verdict-" + sha([doc.get("alert_id"), doc.get("as_of"), doc.get("verdict"),
                             ev])[:16]
    if doc.get("id") != want:
        out.append("id is not the hash of [alert_id, as_of, verdict, deciding_evidence]")
    if doc.get("alert_id") != doc.get("alert_ref", {}).get("id"):
        out.append("alert_id is not alert_ref's id")
    kg = {e["known_good"] for e in ev if "known_good" in e}
    named = (doc.get("benign_explanation") or {}).get("known_good")
    if kg and kg != {named}:
        out.append("deciding_evidence names a known-good entry the explanation does not")
    if named is not None and named not in kg:
        out.append("benign_explanation's entry is not in deciding_evidence")
    return out


def meaning_hunt2(doc):
    """secops-hunt-record/2: not_covered is non-empty exactly
    when the hunt stopped at its data check (state gap, verdict
    visibility_gap). A finished hunt never says it did not look."""
    nc = doc.get("not_covered")
    stop = doc.get("state") == "gap" and \
        (doc.get("verdict") or {}).get("kind") == "visibility_gap"
    if stop and not nc:
        return ["a stop (state gap, verdict visibility_gap) has no non-empty not_covered"]
    if nc and not stop:
        return ["not_covered on a hunt that did not stop at its data check"]
    return []


def meaning_dfir_report(doc):
    """secops-dfir-report/1: the id is the hash code takes;
    finding numbers run 1..n; a compromise has at least one finding."""
    out = []
    fs = doc.get("findings", [])
    ns = [f.get("n") for f in fs]
    want = "dfir-" + sha([(doc.get("case") or {}).get("name"), doc.get("as_of"),
                          doc.get("verdict"), ns])[:16]
    if doc.get("id") != want:
        out.append("id is not the hash of [case.name, as_of, verdict, finding numbers]")
    if ns != list(range(1, len(ns) + 1)):
        out.append("finding n runs 1..n in order, with no gap or repeat")
    if doc.get("verdict") == "compromise" and not fs:
        out.append("a compromise verdict has no finding")
    return out


DFIR_REPORT = ("secops-dfir-report/1", "secops-dfir-report/2")

MEANING = {"secops-dfir-report/1": meaning_dfir_report,
           "secops-dfir-report/2": meaning_dfir_report,
           "secops-hunt-record/2": meaning_hunt2,
           "secops-request/1": meaning_request,
           "secops-verdict/1": meaning_verdict,
           "secops-exposure/1": meaning_exposure,
           "secops-rule-draft/1": meaning_rule_draft,
           "secops-incident/1": meaning_incident,
           "secops-incident/2": meaning_incident,
           "secops-incident/3": meaning_incident,
           "secops-incident/4": meaning_incident,
           "secops-attack-path/1": meaning_attack_path}


def problems_of(v, doc, where, root=HERE, cache=None):
    """Schema errors; and when there are none, the format's meaning."""
    errs = errors(v, doc, where)
    if errs or not isinstance(doc, dict):
        return errs
    if doc.get("format") == "secops-reply/1":
        return [f"{where}: {m}" for m in meaning_reply(doc, root, cache)]
    if doc.get("format") not in MEANING:
        return errs
    return [f"{where}: {m}" for m in MEANING[doc["format"]](doc)]


def check_examples(root, cache, n):
    """Every schema is valid and has an ok example; each ok example
    passes, each bad one fails."""
    out = []
    for sf in sorted((root / "formats").glob("*.schema.json")):
        n["formats"] += 1
        try:
            s = json.loads(sf.read_text())
            jsonschema.Draft202012Validator.check_schema(s)
        except (ValueError, jsonschema.SchemaError) as x:
            out.append(f"{sf.name}: not a valid schema: {type(x).__name__}")
            continue
        fmt = s.get("$id")
        stem = sf.name[: -len(".schema.json")]
        if not isinstance(fmt, str) or fmt.replace("/", "-") != stem:
            out.append(f"{sf.name}: $id {fmt!r} is not its file's format")
            continue
        exdir = root / "formats" / "examples" / stem
        oks = sorted(exdir.glob("ok-*.json"))
        if not oks and exdir.parent.is_dir():
            out.append(f"{sf.name}: no ok example in formats/examples/{stem}/")
        v = validator(root, fmt, cache)
        for p in oks + sorted(exdir.glob("bad-*.json")):
            where = str(p.relative_to(root))
            try:
                doc = json.loads(p.read_text())
            except ValueError:
                out.append(f"{where}: not JSON")
                continue
            got = problems_of(v, doc, where, root, cache)
            if p.name.startswith("ok-"):
                n["ok examples"] += 1
                out += got
            else:
                n["bad examples"] += 1
                if not got:
                    out.append(f"{where}: a bad example passed")
    return out


def check_hunt(root, d, cache, n):
    out = []
    rec = d / "hunt.yaml"
    if not rec.is_file():
        return [f"{d.name}: no hunt.yaml"]
    try:
        doc = yaml.safe_load(rec.read_text())
    except (yaml.YAMLError, UnicodeDecodeError) as x:
        return [f"{d.name}/hunt.yaml: unreadable: {type(x).__name__}"]
    if not isinstance(doc, dict):
        return [f"{d.name}/hunt.yaml: not a mapping"]
    n["hunt records"] += 1
    fmt = doc.get("format")
    if fmt is None:
        n["hunt records without a format field"] += 1
        fmt = HUNT
    v = validator(root, fmt, cache)
    if v is None:
        return [f"{d.name}/hunt.yaml: no schema for format {fmt!r}"]
    errs = errors(v, doc, f"{d.name}/hunt.yaml")
    out += errs
    if not errs and fmt in MEANING:
        out += [f"{d.name}/hunt.yaml: {m}" for m in MEANING[fmt](doc)]
    if doc.get("id") != d.name:
        out.append(f"{d.name}/hunt.yaml: id {doc.get('id')!r} is not its folder")
    if not (d / "hunt.md").is_file():
        out.append(f"{d.name}: no hunt.md")
    q = d / "queries.jsonl"
    if q.is_file():
        out += check_queries(q, validator(root, QUERY, cache), n)
    return out


def check_queries(q, v, n):
    out = []
    for i, line in enumerate(q.read_text().splitlines(), 1):
        try:
            doc = json.loads(line)
        except ValueError:
            out.append(f"{q.parent.name}/queries.jsonl:{i}: not JSON")
            continue
        n["query lines"] += 1
        out += errors(v, doc, f"{q.parent.name}/queries.jsonl:{i}")
    return out


def check_requests(root, cache, n):
    """Every record in requests/; a reply there is also checked
    against the request it names, found by ID in the same folder."""
    out, replies, reqs = [], [], {}
    for p in sorted((root / "requests").glob("**/*.json")):
        where = str(p.relative_to(root))
        try:
            raw = p.read_bytes()
            doc = json.loads(raw)
        except (ValueError, OSError):
            out.append(f"{where}: not JSON")
            continue
        fmt = doc.get("format") if isinstance(doc, dict) else None
        n["replies" if fmt == "secops-reply/1" else "requests"] += 1
        v = validator(root, fmt, cache) if isinstance(fmt, str) else None
        if v is None:
            out.append(f"{where}: no format, or no schema for {fmt!r}")
            continue
        got = problems_of(v, doc, where, root, cache)
        out += got
        if fmt == "secops-reply/1" and not got:
            replies.append((p, raw, doc))
        elif fmt == "secops-request/1":
            reqs[(p.parent, doc.get("id"))] = doc
    for p, raw, doc in replies:
        req = reqs.get((p.parent, doc.get("request", {}).get("id")))
        out += [f"{p.relative_to(root)}: {m}" for m in meaning_reply_request(doc, raw, req)]
    return out


def check(root):
    root = Path(root)
    cache, problems = {}, []
    n = {"hunt records": 0, "hunt records without a format field": 0,
         "query lines": 0, "requests": 0, "replies": 0, "formats": 0, "ok examples": 0,
         "bad examples": 0}
    hunts = root / "hunts"
    for d in sorted(p for p in hunts.iterdir() if p.is_dir()) if hunts.is_dir() else []:
        problems += check_hunt(root, d, cache, n)
    problems += check_requests(root, cache, n)
    problems += check_examples(root, cache, n)
    return problems, n


def main(argv):
    problems, n = check(argv[1] if len(argv) > 1 else HERE)
    for p in problems:
        print(f"FAIL  {p}")
    print("records: " + ", ".join(f"{v} {k}" for k, v in n.items())
          + f"; {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
