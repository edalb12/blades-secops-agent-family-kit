"""Triage's reply to one request: `secops-reply/1` (records repo,
formats/)."""
import hashlib
import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

import jsonschema

from . import alert as _alert
from . import records
try:
    from .reader import ReadError
except ImportError:
    ReadError = ()

FORMAT = "secops-reply/1"
AGENT = "triage-agent"
KIND = "investigate"
BODY_FORMAT = "secops-verdict/1"

RECORDS_COMMIT = "3ea42d9c253991de9db6bb3a12c56320f604db7c"
PINS = {
    "secops-reply/1": "0eb36a04d9c9dc23496cb8f525f35f95672395bd62953b8c62492d3df4236f19",
    "secops-verdict/1": "309cfda603501d96013298186fc2b8d43a976f25ce54c811002d0c3846759017",
    "secops-request/1": "d1ffa8a4700ff2e5cb814b3f99acbedb711ab09527c38cb0e68f6001ff1fa5b9",
}
BODY_CAP = 1024 * 1024
BODY_FILE_KEYS = {"format", "path", "sha256", "size"}
BODY_FILE = "verdict.json"
REQUEST_MUTABLE = ("body_sha256", "status", "status_at", "reply")

OUTCOMES = {
    "bad_request": ("refused", "bad_request"),
    "out_of_scope": ("refused", "not_in_scope"),
    "not_read": ("refused", "source_missing"),
    "internal": ("error", "internal"),
    "budget": ("refused", "budget"),
}
READ_CODES = ("not_found", "incomplete")


class PinError(Exception):
    """A records schema is missing or off its pin."""


class ReplyError(Exception):
    def __init__(self, problems):
        super().__init__("the reply is not valid: " + "; ".join(problems))
        self.problems = problems


class Unanswerable(Exception):
    """The request cannot be named (no id, body hash or incident), so no
    envelope can answer it. The caller logs it; nothing is written."""


def canon(doc):
    return records.canon(doc).encode()


def sha(doc):
    return hashlib.sha256(canon(doc)).hexdigest()


def request_body_sha256(req):
    return sha({k: v for k, v in req.items() if k not in REQUEST_MUTABLE})


def dumps(doc):
    """The reply file's bytes, as the records examples are written."""
    return (records.dumps(doc, indent=1, sort_keys=True) + "\n").encode()


def _utc(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class Reply:
    def __init__(self, doc, body_bytes=None):
        self.doc = doc
        self.raw = dumps(doc)
        self.sha256 = hashlib.sha256(self.raw).hexdigest()
        self.body_bytes = body_bytes


def body_file(body, data):
    """The records checker's body_file, the same rules: the real length
    is the stated size and over 1 MiB, and the sha256 is the stated
    one."""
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
            self.v[fmt] = jsonschema.Draft202012Validator(
                s, format_checker=jsonschema.FormatChecker())

    @staticmethod
    def _errors(v, doc, where):
        return [f"{where}: {'/'.join(map(str, e.absolute_path)) or '(top)'}: {e.message[:200]}"
                for e in v.iter_errors(doc)]

    def request_problems(self, req):
        out = self._errors(self.v["secops-request/1"], req, "request")
        if not out and req.get("body_sha256") != request_body_sha256(req):
            out.append("request: body_sha256 is not the body's hash")
        return out

    def problems(self, doc):
        """A reply on its own: schema, then meaning (check_records.py's
        problems_of and meaning_reply)."""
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
        if fmt != BODY_FORMAT:
            return out + [f"body_format {fmt!r}: not Triage's body"]
        v = self.v[BODY_FORMAT]
        out += self._errors(v, body, "body")
        if not out:
            out += [f"body: {m}" for m in meaning_verdict(body)]
        return out + _status_rules(doc.get("status"), body)

    def body_problems(self, v):
        """A body file's record, checked as an embedded one would be."""
        out = self._errors(self.v[BODY_FORMAT], v, "body")
        return out or [f"body: {m}" for m in meaning_verdict(v)]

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
        if rep.get("status") in ("ok", "not_covered"):
            want = BODY_FORMAT if (req.get("kind"), req.get("to")) == (KIND, AGENT) else None
            if want is None or rep.get("body_format") != want:
                out.append(f"body_format {rep.get('body_format')!r}: kind {req.get('kind')!r} "
                           f"to {req.get('to')!r} gives {want!r}")
        return out


def meaning_verdict(doc):
    """check_records.py's meaning_verdict, the same rules."""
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


def _status_rules(status, body):
    """The records checker's rules on a reply's status and body."""
    out = []
    nc = body.get("not_covered")
    has = isinstance(nc, list) and bool(nc)
    if status == "not_covered" and not has:
        out.append("not_covered: the body has no non-empty not_covered list")
    if status == "ok" and has:
        out.append("ok: the body has a non-empty not_covered list; it is a not_covered reply")
    if _budget_capped(body):
        out.append("body: an undetermined verdict capped by its budget; the reply is "
                   "refused, reason budget, with no body")
    return out


def _budget_capped(v):
    return v.get("verdict") == "undetermined" and any(
        isinstance(p, dict) and p.get("code") == "budget" for p in v.get("problems", []))


def _body(v):
    """(body, body file bytes or None): embedded up to 1 MiB, else a
    body file named BODY_FILE, beside the reply (b)."""
    raw = canon(v)
    if len(raw) <= BODY_CAP:
        return v, None
    return ({"format": BODY_FORMAT, "path": BODY_FILE,
             "sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw)}, raw)


def _alert_id(req):
    alerts = [e.get("ref", "") for e in req.get("evidence", []) if e.get("kind") == "alert"]
    if len(alerts) != 1 or not alerts[0].startswith("alert:") or len(alerts[0]) == 6:
        return None
    return alerts[0][len("alert:"):]


def _envelope(req, created, status, reason, *, as_of=None, references=None, body=None):
    return {"format": FORMAT, "agent": AGENT,
            "request": {"id": req["id"], "body_sha256": req["body_sha256"]},
            "incident": req["incident"], "status": status, "reason": reason,
            "as_of": as_of or req["as_of"], "created": created,
            "references": references if references is not None else
            [e for e in req.get("evidence", []) if e.get("kind") == "alert"][:1],
            "body_format": BODY_FORMAT if body is not None else None, "body": body}


def _run(triage, aid, incident):
    """(verdict, onward, None) or (None, None, outcome) for a stop."""
    try:
        v, onward = triage(aid, incident)
    except _alert.AlertError as e:
        return None, None, "out_of_scope" if e.code == "out_of_scope" else "internal"
    except ReadError as e:
        return None, None, "not_read" if e.code in READ_CODES else "internal"
    except Exception:
        return None, None, "internal"
    return v, onward, None


def _is_bad(req, checker, aid):
    return bool(checker.request_problems(req) or req.get("to") != AGENT
                or req.get("kind") != KIND or aid is None)


def answer(req, *, triage, checker, created):
    """The Reply to one request. triage(alert_id, incident) -> (verdict
    record, onward request or None); incident is the request's, which
    an onward request to DFIR names. Nothing is written; see write()."""
    if not isinstance(req, dict) or not all(
            isinstance(req.get(k), str) for k in ("id", "body_sha256", "incident", "as_of")):
        raise Unanswerable("the request has no id, body hash, incident or as_of")

    def stop(outcome):
        return Reply(_envelope(req, created, *OUTCOMES[outcome]))

    aid = _alert_id(req)
    if _is_bad(req, checker, aid):
        return stop("bad_request")
    v, onward, outcome = _run(triage, aid, req["incident"])
    if outcome:
        return stop(outcome)
    refs = [e for e in (onward or {}).get("evidence", [])
            if e.get("kind") in ("alert", "event", "record")]
    refs = refs or [{"kind": "alert", "ref": "alert:" + aid}]
    if _budget_capped(v):
        rep = Reply(_envelope(req, created, *OUTCOMES["budget"], as_of=v.get("as_of"),
                              references=refs))
    else:
        status = "not_covered" if v.get("not_covered") else "ok"
        reason = "source_missing" if status == "not_covered" else None
        body, raw = _body(v)
        rep = Reply(_envelope(req, created, status, reason, as_of=v.get("as_of"),
                              references=refs, body=body), raw)
        if raw is not None and (body_file(body, raw) or checker.body_problems(v)):
            return stop("internal")
    if checker.problems(rep.doc) or checker.against_request(rep.doc, req):
        return stop("internal")
    return rep


def write(path, rep, checker):
    """Check, then write the reply's bytes atomically. Raises ReplyError
    and writes nothing when the check finds a problem."""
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


def answer_file(request_path, reply_path, *, records_root, triage, created):
    """Read one request file, answer it, check and write the reply file.
    Returns the Reply (its sha256 is what the runner puts in the
    request's `reply`). A file that is not JSON is Unanswerable."""
    checker = Checker(records_root)
    try:
        req = json.loads(Path(request_path).read_bytes())
    except ValueError:
        raise Unanswerable("the request file is not JSON") from None
    rep = answer(req, triage=triage, checker=checker, created=created)
    write(reply_path, rep, checker)
    return rep
