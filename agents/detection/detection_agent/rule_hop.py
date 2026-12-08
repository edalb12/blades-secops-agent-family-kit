"""The rule hop: a Sigma rule drafted from one DFIR finding.

  data_check  the event and its fields, read from Elastic
  research    public process-creation rules that match the event, by
              the Sigma reading (sigma_ref), so the model sees what is
              already written and what the alerting rule keys on
  write       the model writes the Sigma rule and its note (one call,
              through the core's model.Client, recorded on the tape)
  convert     validation and the Lucene query (convert.py)
  fire        the query on the finding's own event
  quiet       the query on the visible twin windows (run_rule)
  backtest    the query over the index's history (backtest.py)"""
import copy
import fnmatch
import json
import re
import time
from pathlib import Path

from sigma.collection import SigmaCollection

from . import draft, package, reply, sigma_ref
from .pipeline import lab_windows

FORMAT = "detection-rule-hop/1"
SRC = "detection.rule_hop"
STEPS = ("data_check", "research", "write", "convert", "fire", "quiet", "backtest")
TEXT = {
    "research": "Read the public Sigma rules for this kind of event",
    "data_check": "Checked the finding's event and its fields in Elastic",
    "write": "The model wrote the Sigma rule and its note",
    "repair": "The model corrected its rule once, after the parser refused its first draft",
    "convert": "Validated the rule and converted it to the lab's query",
    "fire": "Ran the rule on the finding's own event",
    "quiet": "Ran the rule on benign twin windows",
    "backtest": "Ran the rule over the lab's history",
}
OUTCOME = {"passed": "drafted, passed its gate, not deployed",
           "failed": "drafted, failed its gate, not proposed"}
NOTE_KEYS = ("what_it_detects", "why_it_matters", "first_three_checks",
             "known_benign_causes", "what_it_cannot_see", "suggested_response")
NOTE_HEADS = dict(zip(NOTE_KEYS, package.NOTE_SECTIONS))
FAILED = {
    "no_valid_rule": ("Detection's model wrote no valid rule: the parser refused its first "
                      "draft and its one correction."),
    "bad_request": "Detection refused the request: it does not name one finding's event.",
    "not_in_scope": "Detection has no recorded draft for this finding.",
    "source_missing": "Detection's recorded draft is incomplete.",
    "internal": "Detection could not answer the request.",
}
MODEL_FIELDS = ("model", "tokens_in", "tokens_out", "cost")
PUBLIC_SUBDIR = "rules/windows/process_creation"
REF = re.compile(r"^([^:/\s]+):([A-Za-z0-9_-]{1,128})$")
PACE_MAX_S = 3.0


class HopError(Exception):
    """code: bad_request, out_of_scope, source_missing, refused, internal."""

    def __init__(self, msg, code):
        super().__init__(msg)
        self.code = code


def event_ref(req, pattern):
    """(index, _id) of the request's one `event` ref, INDEX:ID, whose index
    is inside the profile's pattern (a data stream's backing index too)."""
    refs = [e for e in req.get("evidence") or [] if e.get("kind") == "event"]
    if len(refs) != 1:
        raise HopError(f"{len(refs)} event refs; the finding is one", "bad_request")
    m = REF.match(str(refs[0].get("ref", "")))
    if not m:
        raise HopError("the event ref is not INDEX:ID", "bad_request")
    index, doc_id = m.groups()
    name = index[len(".ds-"):] if index.startswith(".ds-") else index
    if not fnmatch.fnmatchcase(name, pattern):
        raise HopError("the event is not in the profile's index", "out_of_scope")
    return index, doc_id


def _flat(d, prefix, out):
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict):
            _flat(v, key + ".", out)
        else:
            out[key] = v


def row_of(source):
    """A flat {ECS field: value} row; every string field also as
    `<field>.caseless`, lower-cased, as the lab backend's fields are."""
    flat = {}
    _flat(source, "", flat)
    row = dict(flat)
    for k, v in flat.items():
        if isinstance(v, str):
            row[k + ".caseless"] = v.lower()
    return row


def _is_process_creation(rule):
    ls = rule.logsource
    return ls.category == "process_creation" and ls.product == "windows"


def _reads(rule, row):
    """True or False by the Sigma reading; None when it cannot read it."""
    r = copy.deepcopy(rule)
    try:
        lab_windows().apply(r)
        return bool(sigma_ref.match(r, row))
    except Exception:
        return None


def research(row, root):
    """{read, unreadable, match: [{id, title}]} over ROOT's public
    process-creation rules, in path order."""
    out = {"read": 0, "unreadable": 0, "match": []}
    for p in sorted((Path(root) / PUBLIC_SUBDIR).rglob("*.yml")):
        try:
            coll = SigmaCollection.from_yaml(p.read_text(encoding="utf-8"))
            rules = [] if coll.errors else coll.rules
        except Exception:
            out["read"] += 1
            out["unreadable"] += 1
            continue
        for rule in rules:
            if not _is_process_creation(rule):
                continue
            out["read"] += 1
            got = _reads(rule, row)
            if got is None:
                out["unreadable"] += 1
            elif got:
                out["match"].append({"id": str(rule.id), "title": str(rule.title)})
    return out


RESPONSE_FORMAT = {"type": "json_schema", "json_schema": {
    "name": "rule_draft", "strict": True, "schema": {
        "type": "object", "additionalProperties": False,
        "required": ["rule_yaml", "note", "blind_spots", "severity_reason"],
        "properties": {
            "rule_yaml": {"type": "string"},
            "note": {"type": "object", "additionalProperties": False,
                     "required": list(NOTE_KEYS),
                     "properties": {k: {"type": "string"} for k in NOTE_KEYS}},
            "blind_spots": {"type": "array", "items": {"type": "string"}},
            "severity_reason": {"type": "string"}}}}}


def _text_ok(v, least=10):
    return isinstance(v, str) and len(v.strip()) >= least


WHY_MAX = 600


def sigma_refusal(text):
    """pySigma's reason in a line when the answer's rule is not one Sigma
    rule it reads (the error's class and message, cut short); None when the
    answer has no rule to read or its rule parses. parse_authored stays the
    judge; this only says why it refused."""
    try:
        rule_yaml = json.loads(text)["rule_yaml"]
        if not isinstance(rule_yaml, str):
            return None
    except (TypeError, ValueError, KeyError):
        return None
    try:
        coll = SigmaCollection.from_yaml(rule_yaml)
    except Exception as e:
        return f"{type(e).__name__}: {e}"[:WHY_MAX]
    if coll.errors:
        e = coll.errors[0]
        return f"{type(e).__name__}: {e}"[:WHY_MAX]
    if len(coll.rules) != 1:
        return f"{len(coll.rules)} rules where one is asked for"
    return None


REPAIR = ("pySigma, the Sigma parser the next steps use, refused that rule: {why}\n"
          "Answer again in the same JSON form. The rule must be one Sigma rule that "
          "pySigma parses; keep the rest as it was unless the fix needs it to change.")


def repair_turn(why):
    """The one user turn that sends pySigma's reason back."""
    return REPAIR.format(why=str(why)[:WHY_MAX])


def parse_authored(text):
    """The model's answer, read by code; anything short is refused."""
    try:
        d = json.loads(text)
    except (TypeError, ValueError):
        raise HopError("the model's answer is not JSON", "internal") from None
    if not isinstance(d, dict) or not isinstance(d.get("rule_yaml"), str):
        raise HopError("the model's answer has no rule", "internal")
    try:
        coll = SigmaCollection.from_yaml(d["rule_yaml"])
        n = len(coll.rules) if not coll.errors else 0
    except Exception:
        n = 0
    if n != 1:
        raise HopError("the model's rule is not one Sigma rule", "internal")
    note = d.get("note")
    if not isinstance(note, dict) or not all(_text_ok(note.get(k)) for k in NOTE_KEYS):
        raise HopError("the model's note lacks a section", "internal")
    spots = d.get("blind_spots")
    if not isinstance(spots, list) or not spots or not all(_text_ok(s) for s in spots):
        raise HopError("the model gave no blind spots", "internal")
    if not _text_ok(d.get("severity_reason")):
        raise HopError("the model gave no severity reason", "internal")
    return {"rule_yaml": d["rule_yaml"], "note": {k: note[k] for k in NOTE_KEYS},
            "blind_spots": list(spots), "severity_reason": d["severity_reason"]}


def note_md(title, note):
    parts = [f"# {title}", ""]
    for k in NOTE_KEYS:
        parts += [NOTE_HEADS[k], "", note[k].strip(), ""]
    return "\n".join(parts)


class ModelAuthor:
    """The write step's one model call. Nothing is sent without a
    never-send list for the core's guard, or when DFIR's never-list sweep
    finds a value in the messages or cannot run (cannot see is never
    clean). client is the core's model.Client (its tape records the call)."""

    def __init__(self, client, *, never_file, sweeper, model):
        self.c, self.never_file, self.sweeper, self.model = client, never_file, sweeper, model

    def __call__(self, messages):
        if self.never_file is None:
            raise HopError("no never-send list for the model's guard", "refused")
        hit = self.sweeper({f"m{i}": m["content"] for i, m in enumerate(messages)})
        if hit is None:
            raise HopError("the never-list sweep could not run", "refused")
        if hit:
            raise HopError(f"the never-list sweep found {len(hit)} values", "refused")
        from secops_agent_core import model as core_model
        try:
            _, rep = self.c.complete(messages, RESPONSE_FORMAT, {"step": "write"})
        except core_model.Refused:
            raise HopError("the model's guard refused the request", "refused") from None
        except (core_model.ModelError, core_model.DeadlineError):
            raise HopError("the model call failed", "internal") from None
        tin, tout, cost, _ = core_model.usage(rep)
        return {"text": rep["choices"][0]["message"].get("content") or "",
                "tokens_in": tin, "tokens_out": tout, "cost": cost, "model": self.model}


def _home_free(s):
    return str(s).replace(str(Path.home()), "~")


def gate_view(gate):
    """(state, problems, steps [[name, state]], reason) from a recorded
    gate report: the gate's own first problem, the home folder as ~."""
    by = {s["step"]: s["problems"] for s in gate["steps"]}
    steps = [[n, "failed" if by.get(n) else "passed"] for n in draft.STEPS]
    n = sum(len(p) for p in by.values())
    first = next(((s, p[0]) for s in draft.STEPS for p in [by.get(s) or []] if p), None)
    reason = _home_free(f"{first[0]}: {first[1]}") if first else None
    return ("passed" if not n else "failed"), n, steps, reason


NOT_PROPOSED = "."
GATE_FALLBACK = "It failed one of its gate's tests"
GATE_KIND = {
    "package": "The rule's files are not complete",
    "conversion": "It does not convert to the lab's query",
    "fire_quiet": "It failed its tests on the attack's events and on ordinary activity",
    "mutations": "Its tests do not check every part of the rule",
    "parity": "Its query was not checked against the rule as written",
    "backtest": "It was not checked against the lab's history",
}
_QUIET_HITS = re.compile(r"^(?:external )?quiet \S+: fail \((\d+) hits\)$")
_FIRE_FAIL = re.compile(r"^fire \S+: fail ")
_CLAIM = re.compile(r"^claim .+ has no fire case")
_CAP = re.compile(r"^backtest: (\d+(?:\.\d+)?) alerts a day between runs, "
                  r"over the cap of (\d+(?:\.\d+)?)$")
_NO_RESULT = re.compile(r"^backtest: no (?:stored )?result")
_STALE = re.compile(r"^backtest: stale")


def _times(n):
    return {1: "once", 2: "twice"}.get(n, f"{n} times")


def _fire_quiet_words(problems):
    if any(_FIRE_FAIL.match(p) for p in problems):
        return "It did not fire on the attack's own events"
    hits = [int(m.group(1)) for m in map(_QUIET_HITS.match, problems) if m]
    if len(hits) == 1:
        return f"It fired {_times(hits[0])} on ordinary activity in a test window"
    if hits:
        each = "once in each" if sum(hits) == len(hits) else f"{sum(hits)} times in all"
        return f"It fired on ordinary activity in {len(hits)} test windows, {each}"
    if any(_CLAIM.match(p) for p in problems):
        return "Part of the rule is not tested by any attack event"
    return None


def _backtest_words(problems):
    for p in problems:
        m = _CAP.match(p)
        if m:
            return (f"It raised {m.group(1)} alerts a day over the lab's history; "
                    f"the cap is {m.group(2)}")
    if any(_NO_RESULT.match(p) for p in problems):
        return "It was not run over the lab's history"
    if any(_STALE.match(p) for p in problems):
        return "Its run over the lab's history is for an older version of the rule"
    return None


_KIND_WORDS = {"fire_quiet": _fire_quiet_words, "backtest": _backtest_words}


def gate_words(gate):
    """The gate's reason in plain words, from its report's own problems:
    the first failing step in draft.STEPS order, then any other kind;
    None when the gate passed."""
    by = {s["step"]: [str(p) for p in s["problems"]] for s in gate["steps"]}
    order = [k for k in draft.STEPS if by.get(k)] + \
        [k for k in by if k not in draft.STEPS and by[k]]
    if not order:
        return None
    kind = order[0]
    fn = _KIND_WORDS.get(kind)
    words = (fn(by[kind]) if fn else None) or GATE_KIND.get(kind) or GATE_FALLBACK
    return words + NOT_PROPOSED


GATE_TEXT = "Ran the gate's tests on the rule"


def gate_step(gate, n):
    """(state, f) of the gate's own rule/step: the raw first problem as its
    detail, so the walk-through's step list keeps it."""
    state, _, steps, raw = gate_view(gate)
    detail = raw if raw else f"All {len(steps)} tests passed."
    return ("failed" if raw else "done"), {"n": n, "step": "gate", "text": GATE_TEXT,
                                           "detail": detail, "took_s": None}


ENDED_BY = {
    "data_check": "Detection could not read the finding's event",
    "research": "Detection could not read the public Sigma rules",
    "write": "Detection's model did not write a usable rule",
    "convert": "Detection's model wrote a rule that does not convert",
}
CONVERT_PREFIX = "The rule does not convert: "
WORDS_MAX = 200


def _short(s, most=WORDS_MAX):
    """s cut at a word's end near `most` characters, with an ellipsis."""
    s = " ".join(str(s).split())
    if len(s) <= most:
        return s
    cut = s[:most].rsplit(" ", 1)[0].rstrip(" ,;:.")
    return cut + "\u2026"


def no_draft_words(steps):
    """The failed line's words for this finding's recorded draft with no
    rule: a refused correction's own words; else the step that ended the
    draft, in its own words; else None (the record truly lacks parts)."""
    for s in steps:
        if s.get("state") != "failed":
            continue
        if s["step"] == "repair":
            return FAILED["no_valid_rule"]
        head = ENDED_BY.get(s["step"])
        if head is None:
            return None
        why = str(s.get("detail") or "")
        if s["step"] == "convert" and why.startswith(CONVERT_PREFIX):
            why = why[len(CONVERT_PREFIX):]
        why = _short(why)
        return f"{head}: {why}" + ("" if why.endswith(("\u2026", ".")) else ".")
    return None


def step_events(steps):
    """[(kind, state, f)]: rule/step for each recorded step."""
    out = []
    for s in steps:
        f = {k: s[k] for k in ("n", "step", "text", "detail", "took_s")}
        f.update({k: s[k] for k in MODEL_FIELDS if k in s})
        out.append(("rule/step", s["state"], f))
    return out


def events(record, rule_text, *, draft_id, status):
    """[(kind, state, f)]: rule/step for each step and the gate's own
    rule/step, then rule/gate (reason in plain words, raw the gate's own
    line) and rule/reply, with the plan's fields and nothing else."""
    out = step_events(record["steps"])
    state, n, steps, raw = gate_view(record["gate"])
    gst, gf = gate_step(record["gate"], len(record["steps"]) + 1)
    out.append(("rule/step", gst, gf))
    out.append(("rule/gate", "done",
                {"state": state, "problems": n, "steps": steps,
                 "reason": gate_words(record["gate"]), "raw": raw}))
    p, bt = record["package"], record.get("backtest") or {}
    out.append(("rule/reply", "done", {
        "id": draft_id, "status": status, "outcome": OUTCOME[state],
        "rule_id": p["rule_id"], "title": p["title"], "rule_text": rule_text,
        "query": p["query"], "alerts": bt.get("alerts"), "days": bt.get("days")}))
    return out


def request_event(req, record=None):
    """("rule/request", "running", f): the hop's first line, as the hunter's
    hunt/request is. f holds the request's id, to and template; with
    record (the draft run that answered it), the finding's host and event
    time and when that run was recorded. A field the request or record
    lacks is left out. The mode is write_events' to add."""
    req = req if isinstance(req, dict) else {}
    f = {"id": req.get("id"), "to": req.get("to"), "template": req.get("question_template")}
    if record is not None:
        ev = record.get("event") or {}
        f.update(host=ev.get("host"), event_at=ev.get("at"), recorded=record.get("as_of"))
    return ("rule/request", "running", {k: v for k, v in f.items() if v is not None})


def write_events(ev, items, pace=PACE_MAX_S, mode=None):
    """Each event through demo_launch.Events (swept); a step waits its
    recorded time, at most `pace` seconds (None: no wait). mode, when
    given ("replay" or "live"), goes in every line's f."""
    for kind, state, f in items:
        if pace and "took_s" in f:
            time.sleep(min(float(f["took_s"] or 0), pace))
        stage, k = kind.split("/")
        ev.write(stage, k, state, dict(f, mode=mode) if mode else f)


class Drafter:
    """IncidentLead's DetectionHop calls draft(request) -> DraftInput.
    It answers only the recorded run's finding, from the recorded package
    and gate report; it runs nothing and calls no model."""

    def __init__(self, run_dir):
        self.dir = Path(run_dir)
        self.record = json.loads((self.dir / "record.json").read_text())

    def __call__(self, req):
        ev = self.record["event"]
        refs = [e.get("ref") for e in req.get("evidence") or [] if e.get("kind") == "event"]
        if refs != [f"{ev['index']}:{ev['id']}"]:
            raise draft.DraftError("not the recorded finding", code="out_of_scope")
        g = self.record["gate"]
        if g is None or self.record["package"] is None:
            raise draft.DraftError("the recorded run made no rule", code="source_missing")
        return reply.DraftInput(
            pkg=self.dir / "package", pkg_path=self.record["package"]["path"],
            as_of=self.record["as_of"],
            gate=draft.gate_block({"steps": g["steps"], "at": g["at"]}, g["commit"]),
            twin=self.record["twin"])


class HopModule:
    """What DetectionHop's `module` takes: answer_file and Unanswerable.
    It answers through reply.answer_file, then writes the rule/* events
    for the reply it wrote (when an event stream is given)."""
    Unanswerable = reply.Unanswerable

    def __init__(self, events_out=None, pace=PACE_MAX_S):
        self.events_out, self.pace = events_out, pace

    def answer_file(self, request_path, reply_path, *, records_root, draft, created):
        rep = reply.answer_file(request_path, reply_path, records_root=records_root,
                                draft=draft, created=created)
        if self.events_out is None or not isinstance(draft, Drafter):
            return rep
        body = rep.doc["body"]
        if body is None:
            self.events_out.write("rule", "failed", "failed", {"reason": FAILED.get(
                rep.doc["reason"], FAILED["internal"])}, fixed=True)
            return rep
        write_events(self.events_out,
                     events(draft.record, body["rule_text"], draft_id=body["id"],
                            status=rep.doc["status"]), self.pace)
        return rep
