"""The record formats this agent writes, validated on write."""
import hashlib
import json
from datetime import datetime
from importlib import resources

import jsonschema

from ..canon import sha

SOURCE = {"repo": "secops-agent-records"}
FORMATS = ("secops-request/1", "secops-incident/1", "secops-incident/2", "secops-incident/3",
           "secops-incident/4", "secops-directory/1",
           "secops-attack-path/1", "secops-rule-draft/1", "secops-exposure/1")
_CACHE = {}


class RecordError(ValueError):
    """A record that does not hold its format: .problems lists why."""

    def __init__(self, fmt, problems):
        self.format, self.problems = fmt, list(problems)
        super().__init__(f"{fmt}: {len(self.problems)} problems")


def schema(fmt):
    if fmt not in FORMATS:
        raise RecordError(fmt, ["not a format this agent writes"])
    name = fmt.replace("/", "-") + ".schema.json"
    return json.loads(resources.files(__name__).joinpath(name).read_text())


def validator(fmt):
    if fmt not in _CACHE:
        s = schema(fmt)
        jsonschema.Draft202012Validator.check_schema(s)
        _CACHE[fmt] = jsonschema.Draft202012Validator(s)
    return _CACHE[fmt]


REQUEST_MUTABLE = ("body_sha256", "status", "status_at", "reply")


def request_body(doc):
    return {k: v for k, v in doc.items() if k not in REQUEST_MUTABLE}


def _request(doc):
    return [] if doc.get("body_sha256") == sha(request_body(doc)) else [
        "body_sha256 is not the body's sha256"]


def _incident(doc):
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


def _attack_path(doc):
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


def _utc(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _rule_draft(doc):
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
        ok = _utc(w["start"]) < _utc(w["end"])
    except (KeyError, TypeError, ValueError):
        ok = False
    if not ok:
        out.append("twin_backtest: the window's start is not before its end")
    return out


PATH_ORDER = {"observed": 0, "reachable": 1, "no": 2, "unknown": 3}


def _exposure_ranks(fs):
    out = []
    if [f.get("rank") for f in fs] != list(range(1, len(fs) + 1)):
        out.append("findings: ranks are not 1..n in list order")
    states = [PATH_ORDER.get(f.get("on_path"), 9) for f in fs]
    if states != sorted(states):
        out.append("findings: a path state ranks above a better one")
    for f in fs:
        if f.get("rank_reason", {}).get("path_state") != f.get("on_path"):
            out.append(f"findings/{f.get('rank')}: rank_reason's path state is not its own")
    return out


def _exposure(doc):
    fs = doc.get("findings", [])
    out = _exposure_ranks(fs)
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


MEANING = {"secops-request/1": _request, "secops-exposure/1": _exposure, "secops-rule-draft/1": _rule_draft, "secops-incident/1": _incident,
           "secops-incident/2": _incident,
           "secops-incident/3": _incident,
           "secops-incident/4": _incident,
           "secops-attack-path/1": _attack_path}


def problems(doc):
    if not isinstance(doc, dict) or doc.get("format") not in FORMATS:
        return ["no format this agent writes"]
    fmt = doc["format"]
    errs = [f"{'/'.join(map(str, e.absolute_path)) or '(top)'}: {e.message[:200]}"
            for e in validator(fmt).iter_errors(doc)]
    return errs or MEANING.get(fmt, lambda d: [])(doc)


def check(doc):
    """doc, or RecordError: every record is checked before it is written."""
    bad = problems(doc)
    if bad:
        raise RecordError(doc.get("format") if isinstance(doc, dict) else None, bad)
    return doc
