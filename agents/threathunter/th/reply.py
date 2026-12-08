"""The hunter's reply to one request: `secops-reply/1` (records repo,
formats/)."""
import hashlib
import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

import jsonschema
import yaml

from .record import read_text

FORMAT = "secops-reply/1"
AGENT = "threathunter-agent"
KIND = "hunt"
BODY_FORMAT = "secops-hunt-record/1"
BODY_V2 = "secops-hunt-record/2"
BODY_FORMATS = (BODY_FORMAT, BODY_V2)
BODY_FILE = "hunt-record.json"

RECORDS_COMMIT = "3ea42d9c253991de9db6bb3a12c56320f604db7c"
PINS = {
    "secops-reply/1": "0eb36a04d9c9dc23496cb8f525f35f95672395bd62953b8c62492d3df4236f19",
    "secops-hunt-record/1": "093cd4f52650d426d747250757f0f56ee9e1fbaa692ca6d5f5a1d8a9458da423",
    "secops-hunt-record/2": "6e831b01547f9bacf857c97eadccf896bd5989d3efe4f71e3cf5f58e3f0c68fd",
    "secops-request/1": "d1ffa8a4700ff2e5cb814b3f99acbedb711ab09527c38cb0e68f6001ff1fa5b9",
}
BODY_CAP = 1024 * 1024
BODY_FILE_KEYS = {"format", "path", "sha256", "size"}
REQUEST_MUTABLE = ("body_sha256", "status", "status_at", "reply")
READ_STEPS = ("data_check", "execute")

OUTCOMES = {
    "bad_request": ("refused", "bad_request"),
    "budget": ("refused", "budget"),
    "internal": ("error", "internal"),
    "not_covered": ("not_covered", "source_missing"),
    "rule_refused": ("refused", "rule_refused"),
}


class PinError(Exception):
    """A records schema is missing or off its pin."""


class ReplyError(Exception):
    def __init__(self, problems):
        super().__init__("the reply is not valid: " + "; ".join(problems))
        self.problems = problems


class Unanswerable(Exception):
    """The request cannot be named, so no envelope can answer it."""


class BudgetReached(Exception):
    """The hunt callable's own budget (code-held) was reached."""


class BadRequest(Exception):
    """The hunt callable found the request off its template or its
    forms (th/hunt_request.py): refused bad_request, nothing hunted."""


class RuleRefused(Exception):
    """A request in its forms that left no indicator once the class
    rule had read DFIR's list (th/indicators.class_rule):
    refused rule_refused, nothing hunted. not_indicators: what the rule
    left out, {kind, value, why}; dropped: rows off their form."""

    def __init__(self, not_indicators=(), dropped=0):
        super().__init__("no indicator left: nothing hunted")
        self.not_indicators, self.dropped = list(not_indicators), dropped


def _json_bytes(doc, **kw):
    """UTF-8 JSON bytes. A record's model text can hold a lone surrogate
    (stored runs before core 0.4.4's text_safe do): UTF-8 cannot carry
    it, so that one document is written with \\u escapes. The body is
    never changed to make it fit."""
    try:
        return json.dumps(doc, ensure_ascii=False, **kw).encode()
    except UnicodeEncodeError:
        return json.dumps(doc, ensure_ascii=True, **kw).encode()


def canon(doc):
    return _json_bytes(doc, sort_keys=True, separators=(",", ":"))


def request_body_sha256(req):
    return hashlib.sha256(canon({k: v for k, v in req.items()
                                 if k not in REQUEST_MUTABLE})).hexdigest()


def dumps(doc):
    return _json_bytes(doc, indent=1, sort_keys=True) + b"\n"


def _utc(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class Reply:
    def __init__(self, doc, body_bytes=None):
        self.doc = doc
        self.raw = dumps(doc)
        self.sha256 = hashlib.sha256(self.raw).hexdigest()
        self.body_bytes = body_bytes


def body_file(body, data):
    """records check_records.py's body_file: the real length is the
    stated size and over 1 MiB, and the sha256 is the stated one."""
    out = []
    if len(data) != body.get("size"):
        out.append(f"body file: {len(data)} bytes, the reply says {body.get('size')!r}")
    if len(data) <= BODY_CAP:
        out.append("body file: 1 MiB or under; it must be embedded")
    if hashlib.sha256(data).hexdigest() != body.get("sha256"):
        out.append("body file: sha256 is not the reply's")
    return out


class Checker:
    """The records repo's reply rules, on the pinned schemas."""

    def __init__(self, records_root):
        self.v = {}
        for fmt, pin in PINS.items():
            p = Path(records_root) / "formats" / (fmt.replace("/", "-") + ".schema.json")
            try:
                b = p.read_bytes()
            except OSError:
                raise PinError(f"{fmt}: no schema in the records checkout") from None
            if hashlib.sha256(b).hexdigest() != pin:
                raise PinError(f"{fmt}: the schema is not the pinned one")
            s = json.loads(b)
            jsonschema.Draft202012Validator.check_schema(s)
            self.v[fmt] = jsonschema.Draft202012Validator(s)

    @staticmethod
    def _errors(v, doc, where):
        return [f"{where}: {'/'.join(map(str, e.absolute_path)) or '(top)'}: {e.message[:200]}"
                for e in v.iter_errors(doc)]

    def request_problems(self, req):
        out = self._errors(self.v["secops-request/1"], req, "request")
        if not out and req.get("body_sha256") != request_body_sha256(req):
            out.append("request: body_sha256 is not the body's hash")
        return out

    def body_problems(self, rec, fmt=None):
        fmt = fmt or body_format_of(rec)
        out = self._errors(self.v[fmt], rec, "body")
        if not out and fmt == BODY_V2 and is_stop(rec) != bool(rec.get("not_covered")):
            out.append("body: not_covered is non-empty exactly on a data-check stop")
        return out

    def problems(self, doc):
        """A reply on its own: schema, then meaning (check_records.py's
        meaning_reply)."""
        out = self._errors(self.v[FORMAT], doc, "reply")
        if out or not isinstance(doc, dict):
            return out
        try:
            if _utc(doc["created"]) < _utc(doc["as_of"]):
                out.append("as_of is after created")
        except (KeyError, TypeError, ValueError):
            out.append("as_of or created is not a time")
        fmt, body = doc.get("body_format"), doc.get("body")
        if not isinstance(body, dict):
            return out
        if set(body) == BODY_FILE_KEYS:
            if body.get("format") != fmt:
                out.append("body file: format is not body_format")
            return out
        if len(canon(body)) > BODY_CAP:
            out.append("body: over 1 MiB embedded; it must be a body file")
        if "format" in body and body["format"] != fmt:
            out.append("body: format is not body_format")
        if fmt not in BODY_FORMATS:
            return out + [f"body_format {fmt!r}: not the hunter's body"]
        out += self.body_problems(body, fmt)
        nc = body.get("not_covered")
        if doc.get("status") == "not_covered" and not (isinstance(nc, list) and nc):
            out.append("not_covered: the body has no non-empty not_covered list")
        if doc.get("status") == "ok" and isinstance(nc, list) and nc:
            out.append("ok: the body has a non-empty not_covered list")
        return out

    def against_request(self, rep, req):
        """A reply beside its request (meaning_reply_request), less the
        request's `reply` hash, which the runner sets after the write."""
        out = []
        if rep.get("request", {}).get("id") != req.get("id"):
            out.append("request.id is not the request's")
        if rep.get("request", {}).get("body_sha256") != req.get("body_sha256"):
            out.append("request.body_sha256 is not the request's")
        if rep.get("agent") != req.get("to"):
            out.append("agent is not the request's to")
        if rep.get("incident") != req.get("incident"):
            out.append("incident is not the request's")
        try:
            if _utc(rep["as_of"]) < _utc(req["as_of"]):
                out.append("as_of is before the request's as_of")
        except (KeyError, TypeError, ValueError):
            out.append("as_of: not comparable with the request's")
        if rep.get("status") in ("ok", "not_covered") and (
                (req.get("kind"), req.get("to")) != (KIND, AGENT)
                or rep.get("body_format") not in BODY_FORMATS):
            out.append(f"body_format {rep.get('body_format')!r}: kind {req.get('kind')!r} "
                       f"to {req.get('to')!r} gives {BODY_FORMATS!r}")
        return out


def load_record(folder):
    """The record as the hunter stores it: hunt.yaml through the same
    JSON round trip th.record.Record.save makes. Nothing is added."""
    d = yaml.safe_load(read_text(Path(folder) / "hunt.yaml"))
    return json.loads(json.dumps(d, default=str))


def body_format_of(rec):
    """The format a record names; none means /1."""
    return BODY_V2 if rec.get("format") == BODY_V2 else BODY_FORMAT


def is_stop(rec):
    """A hunt that stopped at its data check."""
    return rec.get("state") == "gap" and (rec.get("verdict") or {}).get("kind") == \
        "visibility_gap"


def body_of(rec):
    """(body, body file bytes or None): embedded up to 1 MiB, else a
    body file beside the reply (b)."""
    raw = canon(rec)
    if len(raw) <= BODY_CAP:
        return rec, None
    return ({"format": body_format_of(rec), "path": BODY_FILE,
             "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}, raw)


def as_of_of(rec):
    """The latest time the record's evidence was read: its last step
    that reads (data check, execute); else its creation."""
    ats = [s["at"] for s in rec.get("steps", []) if s.get("step") in READ_STEPS and s.get("at")]
    return max(ats) if ats else rec.get("created")


def _envelope(req, created, status, reason, *, as_of=None, references=None, body=None,
              body_format=None):
    return {"format": FORMAT, "agent": AGENT,
            "request": {"id": req["id"], "body_sha256": req["body_sha256"]},
            "incident": req["incident"], "status": status, "reason": reason,
            "as_of": as_of or req["as_of"], "created": created,
            "references": references or [],
            "body_format": body_format if body is not None else None, "body": body}


def _when(created):
    return created() if callable(created) else created


def answer(req, *, hunt, checker, created):
    """The Reply to one request. hunt(req) -> the finished hunt's folder
    (hunt.yaml in it), or raises BudgetReached, BadRequest or anything
    else. created: a UTC time, or a function giving one, called when the
    envelope is made (after the hunt: a hunt run here reads its evidence
    after the call began). Nothing is written; see write()."""
    if not isinstance(req, dict) or not all(
            isinstance(req.get(k), str) for k in ("id", "body_sha256", "incident", "as_of")):
        raise Unanswerable("the request has no id, body hash, incident or as_of")

    def stop_(outcome):
        return Reply(_envelope(req, _when(created), *OUTCOMES[outcome]))

    if checker.request_problems(req) or req.get("to") != AGENT or req.get("kind") != KIND:
        return stop_("bad_request")
    try:
        folder = hunt(req)
    except BudgetReached:
        return stop_("budget")
    except BadRequest:
        return stop_("bad_request")
    except RuleRefused:
        return stop_("rule_refused")
    except Exception:
        return stop_("internal")
    try:
        rec = load_record(folder)
        sha = hashlib.sha256((Path(folder) / "hunt.yaml").read_bytes()).hexdigest()
    except (OSError, ValueError, yaml.YAMLError):
        return stop_("internal")
    if not isinstance(rec, dict) or rec.get("error"):
        return stop_("internal")
    fmt = body_format_of(rec)
    stop = is_stop(rec)
    if stop and not rec.get("not_covered"):
        return stop_("internal")
    body, raw = body_of(rec)
    refs = [{"kind": "record", "ref": f"hunts/{rec.get('id')}/hunt.yaml", "sha256": sha}]
    status, reason = OUTCOMES["not_covered"] if stop else ("ok", None)
    rep = Reply(_envelope(req, _when(created), status, reason, as_of=as_of_of(rec), references=refs,
                          body=body, body_format=fmt), raw)
    if raw is not None and (body_file(body, raw) or checker.body_problems(rec, fmt)):
        return stop_("internal")
    if checker.problems(rep.doc) or checker.against_request(rep.doc, req):
        return stop_("internal")
    return rep


def write(path, rep, checker):
    """Check, then write the reply's bytes atomically (a body file
    first: a reply never names a missing one). Raises ReplyError and
    writes nothing when the check finds a problem."""
    bad = checker.problems(rep.doc)
    if rep.body_bytes is not None:
        bad += body_file(rep.doc["body"], rep.body_bytes)
    if bad:
        raise ReplyError(bad)
    path = Path(path)
    if rep.body_bytes is not None:
        _atomic(path.parent / rep.doc["body"]["path"], rep.body_bytes)
    _atomic(path, rep.raw)
    return rep.sha256


def _atomic(path, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".reply-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def answer_file(request_path, reply_path, *, records_root, hunt, created):
    """Read one request file, answer it, check and write the reply file.
    Returns the Reply (its sha256 is what the runner puts in the
    request's `reply`). A file that is not JSON is Unanswerable."""
    checker = Checker(records_root)
    try:
        req = json.loads(Path(request_path).read_bytes())
    except ValueError:
        raise Unanswerable("the request file is not JSON") from None
    rep = answer(req, hunt=hunt, checker=checker, created=created)
    write(reply_path, rep, checker)
    return rep
