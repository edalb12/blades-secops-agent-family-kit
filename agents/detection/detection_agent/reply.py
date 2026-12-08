"""Detection's reply to one request: `secops-reply/1` (records repo,
formats/)."""
import hashlib
import json
import os
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import jsonschema

from . import draft as _draft

FORMAT = "secops-reply/1"
AGENT = "detection-agent"
KIND = "rule"
BODY_FORMAT = _draft.FORMAT

RECORDS_COMMIT = "3ea42d9c253991de9db6bb3a12c56320f604db7c"
PINS = {
    "secops-reply/1": "0eb36a04d9c9dc23496cb8f525f35f95672395bd62953b8c62492d3df4236f19",
    "secops-request/1": "d1ffa8a4700ff2e5cb814b3f99acbedb711ab09527c38cb0e68f6001ff1fa5b9",
    "secops-rule-draft/1": "e589d4cba907688f2a0e0a088bfa27630a7aaf6c43bf12c1e1fd3ee6f67f1526",
}
BODY_CAP = 1024 * 1024
REQUEST_MUTABLE = ("body_sha256", "status", "status_at", "reply")

OUTCOMES = {
    "bad_request": ("refused", "bad_request"),
    "out_of_scope": ("refused", "not_in_scope"),
    "source_missing": ("error", "source_missing"),
    "internal": ("error", "internal"),
}


class PinError(Exception):
    """A records schema is missing or off its pin."""


class ReplyError(Exception):
    def __init__(self, problems):
        super().__init__("the reply is not valid: " + "; ".join(problems))
        self.problems = problems


class Unanswerable(Exception):
    """The request cannot be named (no id, body hash, incident or
    as_of), so no envelope can answer it. Nothing is written."""


@dataclass(frozen=True)
class DraftInput:
    """What the draft callable returns: the body's sources, no envelope."""
    pkg: Path
    pkg_path: str
    as_of: str
    gate: dict
    twin: dict


def canon(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def sha(doc):
    return hashlib.sha256(canon(doc)).hexdigest()


def request_body_sha256(req):
    return sha({k: v for k, v in req.items() if k not in REQUEST_MUTABLE})


def dumps(doc):
    """The reply file's bytes, as the records examples are written."""
    return (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def _utc(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


class Reply:
    def __init__(self, doc):
        self.doc = doc
        self.raw = dumps(doc)
        self.sha256 = hashlib.sha256(self.raw).hexdigest()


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

    def body_problems(self, body):
        """The draft: schema, then meaning (meaning_rule_draft)."""
        out = self._errors(self.v[BODY_FORMAT], body, "body")
        return out or [f"body: {m}" for m in meaning_rule_draft(body)]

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
        if len(canon(body)) > BODY_CAP:
            out.append("body: over 1 MiB embedded; Detection writes no body file")
        if "format" in body and body["format"] != fmt:
            out.append("body: format is not body_format")
        if fmt != BODY_FORMAT:
            return out + [f"body_format {fmt!r}: not Detection's body"]
        return out + self.body_problems(body)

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
        if rep.get("body") is not None and rep["body"].get("request") != req.get("id"):
            out.append("body: request is not the request's id")
        return out


def meaning_rule_draft(doc):
    """check_records.py's meaning_rule_draft, the same rules."""
    out = []
    text = doc.get("rule_text")
    if not isinstance(text, str) or hashlib.sha256(text.encode()).hexdigest() != \
            doc.get("package", {}).get("rule_sha256"):
        out.append("rule_text is not the package's rule.yml (rule_sha256)")
    gate = doc.get("gate", {})
    steps = gate.get("steps", [])
    if sorted(x.get("name") for x in steps) != sorted(_draft.STEPS):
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


def _envelope(req, created, status, reason, *, as_of=None, body=None):
    refs = [e for e in req.get("evidence", []) if e.get("kind") in
            ("alert", "event", "record", "file")]
    return {"format": FORMAT, "agent": AGENT,
            "request": {"id": req["id"], "body_sha256": req["body_sha256"]},
            "incident": req["incident"], "status": status, "reason": reason,
            "as_of": as_of or req["as_of"], "created": created, "references": refs,
            "body_format": BODY_FORMAT if body is not None else None, "body": body}


def _is_bad(req, checker):
    return bool(checker.request_problems(req) or req.get("to") != AGENT
                or req.get("kind") != KIND)


def answer(req, *, draft, checker, created):
    """The Reply to one request. draft(request) -> DraftInput, or raises
    draft.DraftError. Nothing is written; see write()."""
    if not isinstance(req, dict) or not all(
            isinstance(req.get(k), str) for k in ("id", "body_sha256", "incident", "as_of")):
        raise Unanswerable("the request has no id, body hash, incident or as_of")

    def stop(outcome):
        return Reply(_envelope(req, created, *OUTCOMES[outcome]))

    if _is_bad(req, checker):
        return stop("bad_request")
    try:
        d = draft(req)
        body = _draft.build_body(request_id=req["id"], as_of=d.as_of, pkg=d.pkg,
                                 pkg_path=d.pkg_path, gate=d.gate, twin=d.twin)
    except _draft.DraftError as e:
        return stop("out_of_scope" if e.code == "out_of_scope" else "source_missing")
    except Exception:
        return stop("internal")
    rep = Reply(_envelope(req, created, "ok", None, as_of=d.as_of, body=body))
    if checker.problems(rep.doc) or checker.against_request(rep.doc, req):
        return stop("internal")
    return rep


def write(path, rep, checker):
    """Check, then write the reply's bytes atomically. Raises ReplyError
    and writes nothing when the check finds a problem."""
    bad = checker.problems(rep.doc)
    if bad:
        raise ReplyError(bad)
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".reply-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(rep.raw)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return rep.sha256


def answer_file(request_path, reply_path, *, records_root, draft, created):
    """Read one request file, answer it, check and write the reply file.
    Returns the Reply (its sha256 is what the runner puts in the
    request's `reply`). A file that is not JSON is Unanswerable."""
    checker = Checker(records_root)
    try:
        req = json.loads(Path(request_path).read_bytes())
    except ValueError:
        raise Unanswerable("the request file is not JSON") from None
    rep = answer(req, draft=draft, checker=checker, created=created)
    write(reply_path, rep, checker)
    return rep
