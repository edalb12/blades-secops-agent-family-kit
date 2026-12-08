"""secops-request/1: one hand-off between agents."""
import re
from datetime import UTC, datetime, timedelta

from . import schemas
from .canon import sha

TEMPLATES = {
    "investigate/1": "What happened on {hosts} between {start} and {end}, and is it malicious?",
    "hunt/1": "Is the activity seen on {hosts} between {start} and {end} anywhere else?",
    "deep_dive/1": "What is the timeline on {hosts} between {start} and {end}, host by host?",
    "path/1": "Which hosts and accounts did the activity from {hosts} reach between {start} "
              "and {end}, and what was reachable next by rights?",
    "exposure/1": "Which known vulnerabilities do {hosts} carry, ranked by the attack path?",
    "rule/1": "Draft a rule for the behaviour on {hosts} between {start} and {end}, "
              "and backtest it on the twin.",
}
KIND_OF = {"investigate/1": "investigate", "hunt/1": "hunt", "deep_dive/1": "deep_dive",
           "path/1": "path", "exposure/1": "exposure", "rule/1": "rule", "hunt_ioc/1": "hunt"}
HUNT_IOC = re.compile(r"^Which hosts show the attached indicators(?: and the account "
                      r"([A-Za-z0-9][A-Za-z0-9._-]{0,62}))? between "
                      r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ) and "
                      r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\?$")
FILE_REF = re.compile(r"^(?!/)(?!.*(^|/)\.\.(/|$))[A-Za-z0-9._/-]{1,300}$")
CASE_QUESTION = "Give a verdict and cited findings for case {case}."
CASE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
CASE_REF = re.compile(r"^[A-Za-z0-9._/-]{1,300}$")
SHA_FORM = re.compile(r"^[0-9a-f]{64}$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
UTC_FORM = "%Y-%m-%dT%H:%M:%SZ"


def utc(t):
    """A datetime in UTC as the records' one text form."""
    if t.tzinfo is None:
        raise ValueError("a naive time: every time here is UTC-aware")
    return t.astimezone(UTC).strftime(UTC_FORM)


def parse_utc(s):
    return datetime.strptime(s[:19] + "Z", UTC_FORM).replace(tzinfo=UTC)


def question(template, hosts, start=None, end=None):
    if template not in TEMPLATES:
        raise ValueError(f"no question template {template!r}")
    for h in hosts:
        if not NAME.match(h):
            raise ValueError("a host name not in its strict form")
    if not hosts or len(hosts) > 8:
        raise ValueError("a question names 1 to 8 hosts")
    vals = {"hosts": ", ".join(hosts),
            "start": utc(start) if start else "", "end": utc(end) if end else ""}
    return TEMPLATES[template].format(**vals)


def case_parts(case):
    """(question, evidence) for a case {case, ref, sha256}, each value in
    its strict form: the ref is exactly indexes/<case>.json (the wrapper
    refuses a ref inside a case folder)."""
    name, ref, h = case["case"], case["ref"], case["sha256"]
    if not (isinstance(name, str) and CASE.match(name)):
        raise ValueError("a case name not in its strict form")
    if not (isinstance(ref, str) and CASE_REF.match(ref) and ref == f"indexes/{name}.json"):
        raise ValueError("a case ref not exactly indexes/<case>.json")
    if not (isinstance(h, str) and SHA_FORM.match(h)):
        raise ValueError("a case sha256 not 64 lower-case hex")
    return CASE_QUESTION.format(case=name), [{"kind": "file", "ref": ref, "sha256": h}]


ELASTIC = re.compile(r"^elastic:[a-z0-9][a-z0-9.-]{0,62}@\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ"
                     r"\.\.\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ(?:@ingested)?$")


DOC_REF = re.compile(r"^\.?[a-z0-9][a-z0-9._-]{0,200}:[A-Za-z0-9_-]{1,128}$")


def event_ref(ref):
    """INDEX:ID, one document in the lab Elastic, in strict form; else ValueError."""
    if not (isinstance(ref, str) and DOC_REF.match(ref)):
        raise ValueError("an event reference not INDEX:ID in its strict form")
    return ref


def elastic_parts(spec):
    """The evidence of DFIR's Elastic run (dfir_wrap
    --elastic-run): one event reference, the run's own spec, in strict form."""
    if not (isinstance(spec, str) and ELASTIC.match(spec)):
        raise ValueError("an Elastic spec not in its strict form")
    return [{"kind": "event", "ref": spec}]


LIVE_IOC = "Which hosts show the attached indicators between {start} and {end}?"


def copy_parts(copy):
    """(question, evidence) copied from a recorded request whose replay must
    see exactly them: hunt_ioc/1's sentence in its strict form and one file
    reference with its sha256. ValueError otherwise."""
    q, ev = copy.get("question"), copy.get("evidence")
    if not (isinstance(q, str) and HUNT_IOC.match(q)):
        raise ValueError("a recorded question not in hunt_ioc/1's form")
    one = ev[0] if isinstance(ev, list) and len(ev) == 1 and isinstance(ev[0], dict) else {}
    if not (set(one) == {"kind", "ref", "sha256"} and one["kind"] == "file"
            and isinstance(one["ref"], str) and FILE_REF.match(one["ref"])
            and isinstance(one["sha256"], str) and SHA_FORM.match(one["sha256"])):
        raise ValueError("a recorded evidence reference not one file with its sha256")
    return q, [dict(one)]


def make(*, rid, incident, parent, frm, to, template, hosts, start, end, now, as_of, due_s,
         evidence=(), case=None):
    if case is not None and case.get("live_ioc"):
        if template != "hunt_ioc/1":
            raise ValueError("only hunt_ioc/1 takes a live IOC hunt")
        q, evidence, case = LIVE_IOC.format(start=utc(start), end=utc(end)), [], None
    elif case is not None and "copy" in case:
        if template != "hunt_ioc/1":
            raise ValueError("only hunt_ioc/1 takes a copied request")
        q, evidence = copy_parts(case["copy"])
        case = None
    else:
        q = question(template, hosts, start, end)
    if case is not None and template == "rule/1":
        evidence = list(evidence) + [{"kind": "event", "ref": event_ref(case.get("event"))}]
        case = None
    if case is not None:
        if template != "deep_dive/1":
            raise ValueError("only deep_dive/1 takes a case")
        if "elastic" in case:
            name = case.get("case")
            if not (isinstance(name, str) and CASE.match(name)):
                raise ValueError("a case name not in its strict form")
            q, evidence = CASE_QUESTION.format(case=name), elastic_parts(case["elastic"])
        else:
            q, evidence = case_parts(case)
    r = {"format": "secops-request/1", "id": rid, "parent": parent, "incident": incident,
         "from": frm, "to": to, "kind": KIND_OF[template],
         "question": q, "question_template": template,
         "evidence": list(evidence), "created": utc(now), "as_of": utc(as_of),
         "due": utc(now + timedelta(seconds=due_s)), "status": "open",
         "status_at": utc(now), "reply": None}
    r["body_sha256"] = sha(schemas.request_body(r))
    return schemas.check(r)


def settle(req, *, status, at, reply=None):
    """A new copy with its status (and reply) set; the body is unchanged,
    and its hash is checked again."""
    out = dict(req, status=status, status_at=utc(at), reply=reply)
    return schemas.check(out)
