"""The chain the watcher runs on its one alert: plan A as
the rehearsal runs it, with the demo's event stream."""
import json
import re
import time
from datetime import datetime, timedelta
from pathlib import Path

from . import (demohops, events, hops, intake, livesteps, mdview, pir, pirfront, pirlive, pirtech,
               rehearsal,
               replyhop, report, runfacts, runner, walk, watch)
from . import request as rq
from .canon import file_sha
from .record import Incident

RUNNER_SRC, DFIR_SRC, PIR_SRC = "incidentlead.runner", "incidentlead.dfir_hop", "incidentlead.pir"


def _dfir_reply(run_dir):
    p = Path(run_dir) / "replies" / "dfir" / "reply.json"
    return json.loads(p.read_text()) if p.is_file() else None


def stored_log(reply, cases):
    """(path, folder) of the stored run's agent-log that DFIR's reply names,
    or (None, folder) when the file is missing or not that sha256."""
    refs = [r for r in reply.get("references", [])
            if r.get("kind") == "file" and r.get("ref", "").endswith("/agent-log.jsonl")]
    if len(refs) != 1:
        return None, None
    folder = refs[0]["ref"].split("/")[0]
    p = Path(cases) / refs[0]["ref"]
    if not p.is_file() or file_sha(p) != refs[0]["sha256"]:
        return None, folder
    return p, folder


def walk_lines(log, steps):
    """[(n, text, detail)] per stored step: the walk's number and title for
    the same entry (the console and the walk-through
    say the same thing), and the console's own count (step_line: never a
    count of result lines, never result text). None when the walk's steps
    do not line up one for one with steps (then the console's own lines)."""
    ws = [s for s in walk.steps(log, walk.context(log))
          if s["kind"] in ("model", "tool", "report")]
    kind = {"model": "model", "report": "report"}
    if len(ws) != len(steps) or any(kind.get(c["tool"], "tool") != w["kind"]
                                    for c, w in zip(steps, ws)):
        return None
    return [(w["n"], w["title"], watch.step_line(c)[1]) for c, w in zip(steps, ws)]


def step_fields(log):
    """Each stored step's line (n, tool, text, recorded_t, detail): the
    walk's words when its steps line up (walk_lines), else the console's own."""
    steps = watch.steps_of(log)
    lines = walk_lines(log, steps) or [(s["n"], *watch.step_line(s)) for s in steps]
    out = []
    for s, (n, text, detail) in zip(steps, lines, strict=True):
        f = {"n": n, "tool": s["tool"], "text": text, "recorded_t": s["recorded_t"]}
        if detail:
            f["detail"] = detail
        out.append(f)
    return out


def emit_steps(ev, log, pace_s, sleep=time.sleep, skip=0):
    """Each stored step as an event, from step_fields, after the first skip
    (the live track's steps already sent as they happened); the recorded gaps
    compressed by one factor so the whole takes about pace_s seconds (0: no
    wait). Returns the factor (None with no wait)."""
    fields = step_fields(log)[skip:]
    if not fields:
        return None
    t = [watch._parse_t(f["recorded_t"]) for f in fields]
    span = (t[-1] - t[0]).total_seconds()
    factor = round(span / pace_s, 1) if pace_s and span > 0 else None
    for i, f in enumerate(fields):
        if factor and i:
            sleep((t[i] - t[i - 1]).total_seconds() / factor)
        ev.emit("investigation", "step", "done", **(dict(f, factor=factor) if factor else f))
    return factor


HAND_NAMES = {"hunt": "hunt", "rule": "rule draft"}
UPSTREAM_NAMES = {"dfir": "DFIR's step", "hunt": "the hunt"}


def hand_failure(f):
    """The words of a hunt or rule hop line that did not finish: failed, with
    its reason (report.REASON); not run because a step it needs did not
    finish (the runner's upstream field). None for any other line."""
    stage = stage_of(f.get("hop"))
    if stage not in HAND_NAMES:
        return None
    if f.get("result") == "failed":
        why = report.REASON.get(f.get("reason")) or "its step failed"
        return f"The {HAND_NAMES[stage]} did not finish: {why}."
    if f.get("result") == "not_run" and f.get("upstream"):
        return f"Skipped because {UPSTREAM_NAMES.get(f['upstream'], 'a step it needs')} failed."
    return None


NO_REPLY = "DFIR's step gave no reply"
PROVIDER_LIMITED = "DFIR's step gave no reply: the model's provider is limiting requests."


def _jsonl(path):
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, TypeError):
        return []
    out = []
    for line in text.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


def dfir_no_reply_words(case_dir):
    """Why DFIR gave no reply, in plain words: the model's provider limiting
    requests when DFIR says so itself (its agent-log's provider_limiting line,
    its model-log's stop line with why provider_limiting) or
    its last model call ended on HTTP 429; else
    the plain line. Only kinds, events, whys and statuses are read."""
    if case_dir is None:
        return NO_REPLY
    agent = _jsonl(Path(case_dir) / "agent-log.jsonl")
    model = _jsonl(Path(case_dir) / "model-log.jsonl")
    outcomes = [e for e in model if e.get("event") == "outcome"]
    limited = (any(e.get("kind") == "provider_limiting" for e in agent)
               or any(e.get("event") == "stop" and e.get("why") == "provider_limiting"
                      for e in model)
               or (outcomes and outcomes[-1].get("status") == 429))
    return PROVIDER_LIMITED if limited else NO_REPLY


def agent_failed(path, stage, own_src):
    """Whether the agent itself wrote a failed line on STAGE since that hop
    started (its own words, Detection's rule/failed): then the runner's
    generic line is not written over it."""
    try:
        lines = [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines()
                 if x.strip()]
    except (OSError, ValueError):
        return False
    starts = [i for i, e in enumerate(lines) if e.get("stage") == stage
              and e.get("kind") == "hop" and e.get("state") == "running"]
    after = lines[starts[-1] + 1:] if starts else lines
    return any(e.get("stage") == stage and e.get("kind") == "failed" and e.get("src") != own_src
               for e in after)


REPORT_FAILED = {"no_reply": "DFIR's step did not finish",
                 "no_window": "the recording's window is not known",
                 "reply_changed": "a reply changed after it was checked",
                 "no_reference": "DFIR's reply names no single report",
                 "report_md_hash": "DFIR's report is not the one its reply names",
                 "pdf": "the PDF could not be made"}


def report_failed_words(code):
    return f"The report was not written: {REPORT_FAILED.get(code, 'a check of its inputs failed')}."


class Hooks:
    """The runner's on_event for the chain: each request and hop line to the
    stream; when DFIR's hop is done, its stored run's steps before its line,
    then the mode line and the verdict after it, so both
    are written before any hand-off starts."""

    def __init__(self, *, rev, dev, run_dir, cases, md_path, how, pace_s, mode_extra=None,
                 live_log=None, live_poll_s=2.0):
        self.rev, self.dev, self.run_dir, self.cases = rev, dev, Path(run_dir), Path(cases)
        self.md_path, self.how, self.pace_s = md_path, how, pace_s
        self.live_log, self.live_poll_s, self.tail = live_log, live_poll_s, None
        self.mode_extra = mode_extra
        self.factor, self.written = None, False
        self.kind = None

    def __call__(self, kind, state, **f):
        dfir = kind == "hop" and f.get("hop") == "dfir"
        dfir_done = dfir and f.get("result") == "done"
        if dfir and f.get("result"):
            self._dfir_ended(dfir_done)
        if kind == "request":
            f = {"id": f["request_id"], "incident": f["incident_id"]}
        self.rev.emit(stage_of(f.get("hop")) if kind == "hop" else "investigation", kind, state,
                      **{k: v for k, v in f.items() if v is not None})
        if dfir and not f.get("result") and self.live_log:
            self.tail = livesteps.Tail(self.live_log, self.dev, poll_s=self.live_poll_s,
                                       workdir=self.run_dir)
            self.tail.start()
        words = hand_failure(f) if kind == "hop" else None
        stage = stage_of(f.get("hop"))
        if words and not agent_failed(self.rev.path, stage, self.rev.src):
            self.rev.fail(stage, words)
        if dfir_done:
            self.write_outcome()

    def _dfir_ended(self, done):
        """DFIR's hop has ended: the live tail stops; when it is done, its
        stored run's steps (on the live track only those not yet sent, at
        once; else paced)."""
        if self.tail:
            self.tail.stop()
        if not done:
            return
        log, _ = stored_log(_dfir_reply(self.run_dir) or {}, self.cases)
        if log is None:
            self.dev.fail("investigation", "the stored run's log is not the one DFIR's reply names")
        elif self.tail:
            self.factor = emit_steps(self.dev, log, 0, skip=self.tail.sent)
        else:
            self.factor = emit_steps(self.dev, log, self.pace_s)

    def write_outcome(self):
        """The mode line and the verdict from DFIR's reply, once. True when
        they are written (now or before), False when there is no reply."""
        if self.written:
            return True
        reply = _dfir_reply(self.run_dir)
        if not (reply and reply.get("body")):
            return False
        _, folder = stored_log(reply, self.cases)
        extra = self.mode_extra(reply) if self.mode_extra else {}
        self.rev.emit("investigation", "mode", "done", **mode_fields(
            watch.mode_of(reply["body"], folder, how=self.how), self.factor, **extra))
        try:
            reason = first_sentence(Path(self.md_path).read_text(encoding="utf-8"))
        except OSError:
            reason = None
        f = verdict_fields(reply["body"], reason)
        self.rev.emit("investigation", "verdict", "done", **f)
        self.written, self.kind = True, f["kind"]
        return True

    def benign(self):
        """Whether DFIR's verdict, as written, is benign (its own class
        clean, pir.verdict_kind)."""
        return self.written and self.kind == "benign"

    def hold(self, hop):
        """The runner's hold: on a benign verdict from DFIR
        the hunt and the rule are not run, (verdict_benign, its note in plain
        words); anything else runs as it would."""
        return ("verdict_benign", HELD[hop]) if self.benign() and hop in HELD else None


HELD = {"hunt": "Nothing to hunt: no attacker was found.",
        "rule": "No rule to draft: there is no attack behaviour to detect."}


def run(c, seed, t0, hosts, alert, w):
    out, path, sweep = w.out, w.events_path, w.sweep
    rev = events.Writer(path, RUNNER_SRC, sweep=sweep)
    dev = events.Writer(path, DFIR_SRC, sweep=sweep)
    cfg = demohops.load(c.path("hops"))
    run_dir, recs = out / "run", out / "records"
    tr = _track(c, cfg, alert, out, t0, events_path=path)
    if isinstance(tr, str):
        rev.fail("investigation", tr)
        return None
    el, refs, start, end, md_path = tr["el"], tr["refs"], tr["start"], tr["end"], tr["md"]
    (out / "seed.json").write_text(json.dumps(seed, indent=1, sort_keys=True,
                                              ensure_ascii=False) + "\n")

    py = dfir_python(c, alert)

    def mode_extra(reply):
        """elastic_only on the mode line: DFIR's own check of its run folder;
        recorded: the facts of the run whose model answers were used (the
        recorded Elastic run on that track, else the run itself)."""
        log, _ = stored_log(reply, c.path("cases"))
        used = (Path(c.dfir_elastic["recorded"]).expanduser()
                if tr["how"] == "rerun_recorded_answers" else log.parent if log else None)
        return {"elastic_only": hops.elastic_only(py, log.parent) if log else None,
                "recorded": runfacts.of(used)}

    live_case = (tr["refs"].get("dfir") or {}).get("case") if tr["how"] == "live_run" else None
    on_event = Hooks(rev=rev, dev=dev, run_dir=run_dir, cases=c.path("cases"), md_path=md_path,
                     how=tr["how"], pace_s=c.step_pace_s, mode_extra=mode_extra,
                     live_log=c.path("cases") / live_case / "agent-log.jsonl" if live_case else None)
    cmds = cfg.commands({"DfirHop": tr["dfir"]})
    notes = {**cfg.notes(), **tr["notes"]}
    for h in tr["notes"]:
        cmds.pop(h, None)
    if tr.get("hunt"):
        cmds["hunt"] = tr["hunt"]
        notes.pop("hunt", None)
    if el and c.hunt_replay:
        hop, ref, why = hunt_parts(c.hunt_replay, run_dir, path)
        if hop:
            cmds["hunt"], refs["hunt"] = hop, ref
            notes.pop("hunt", None)
        else:
            notes["hunt"] = why
    if el:
        hop, ref, why = rule_parts(c.rule_replay, run_dir, path, records=c.path("records"))
        if hop:
            cmds["rule"], refs["rule"] = hop, ref
            notes.pop("rule", None)
        else:
            notes["rule"] = why
    hold = on_event.hold if tr["how"] != "live_run" else None
    r = runner.Runner(CHAIN_ELASTIC if tr["elastic"] else rehearsal.CHAIN, cmds, run_dir, recs,
                      clock=rehearsal.Clock(t0), records_root=c.path("records"),
                      case_refs=refs, not_run_notes=notes, on_event=on_event, hold=hold)
    inc, results, _ = r.go(out / "seed.json", (hosts, start, end))
    if not on_event.write_outcome():
        rev.fail("investigation", dfir_no_reply_words(Path(md_path).parent if md_path else None))
    if alert.get("related") is not None:
        last = rq.parse_utc(inc.entries[-1]["recorded"])
        Incident.load(run_dir / "incident.json").add(
            kind="note", at=last + timedelta(seconds=1),
            text=f"Other alerts of the same replay, counted and not investigated: "
                 f"{alert['related']}.")
    if hold and on_event.benign():
        return close_run(c, out, path, sweep, run_dir, alert, md_path=md_path)
    return write_report(c, out, path, sweep, run_dir, recs, alert, md_path=md_path)


CHAIN_ELASTIC = {"hops": [
    {"name": "dfir", "agent": "dfir-agent", "template": "deep_dive/1",
     "reply_format": "secops-reply/1"},
    {"name": "hunt", "agent": "threathunter-agent", "template": "hunt_ioc/1", "needs": ["dfir"],
     "reply_format": "secops-reply/1"},
    *[h for h in rehearsal.CHAIN["hops"] if h["name"] in ("path", "exposure", "rule")],
]}
STAGE_OF = {"hunt": "hunt", "rule": "rule"}


def stage_of(hop):
    """The stream stage of a hop's lines: the hunt's and the rule's own, else
    the investigation's."""
    return STAGE_OF.get(hop, "investigation")


def hunt_parts(hr, run_dir, events_path):
    """(HuntHop, its case ref, None) from the watch config's hunt_replay, or
    (None, None, why) when the hunter's recorded request is not in form."""
    ref = hunt_copy(hr["request"])
    if ref is None:
        return None, None, "the hunter's recorded request is not in hunt_ioc/1's form"
    hop = replyhop.HuntHop(python=hr["python"], checkout=hr["checkout"],
                           evidence_root=hr["evidence_root"], records_root=hr["records_root"],
                           replay=hr["replay"], run_dir=run_dir, events_path=events_path)
    return hop, ref, None


NO_DRAFT = "no recorded draft"
NO_DRAFT_DOC = "the recorded draft names no document"


def draft_event(run):
    """INDEX:ID from Detection's RUN/record.json event {index, id}: the one
    document its Drafter answers for; None when it names none in form."""
    try:
        ev = json.loads((Path(run) / "record.json").read_text()).get("event") or {}
        return rq.event_ref(f"{ev['index']}:{ev['id']}")
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        return None


def rule_parts(rr, run_dir, events_path, *, records=None):
    """(RuleHop, its case ref, None) from the watch config's rule_replay when
    its recorded draft's run folder is there and names its document; else
    (None, None, why): the hop is not run, never a stand-in. records is not
    handed to Detection: it answers against its own pinned records."""
    run = Path(rr["run"]).expanduser() if rr else None
    if run is None or not run.is_dir():
        return None, None, NO_DRAFT
    ev = draft_event(run)
    if ev is None:
        return None, None, NO_DRAFT_DOC
    hop = replyhop.RuleHop(python=rr["python"], run=run, run_dir=run_dir, records=None,
                           events_path=events_path)
    return hop, {"event": ev}, None


RULE_GATE = "incidentlead-rule-gate/1"


RULE_GATE_KEYS = {"format", "draft_id", "reason", "backtest"}


def rule_gate(*, reply_path, out, sweep):
    """OUT/rule-gate.json: Detection's own rule-gate.json (written beside the
    reply), copied when it is incidentlead-rule-gate/1
    with exactly its keys and its draft is the reply's; swept. Else None."""
    try:
        g = json.loads((Path(reply_path).parent / "rule-gate.json").read_text())
        body = json.loads(Path(reply_path).read_text()).get("body") or {}
    except (OSError, ValueError, AttributeError):
        return None
    if not (isinstance(g, dict) and set(g) == RULE_GATE_KEYS and g["format"] == RULE_GATE
            and isinstance(g["draft_id"], str) and body.get("id") == g["draft_id"]):
        return None
    walk.sweep_all(g, sweep)
    p = Path(out) / "rule-gate.json"
    p.write_text(json.dumps(g, indent=1, ensure_ascii=False) + "\n")
    return p

NO_SPEND = "Live run not started: no spend window for {agent}."
RULE_NOT_LIVE = "Not run on the live track"
NO_HUNT_LIVE = "no live hunt started"


def live_parts(dl, alert, stamp, *, cases_dir, spend=hops.spend_ok, hunt_live=None,
               run_dir=None, events_path=None):
    """(DfirLiveHop or None, case refs, case, not-run notes, HuntLiveHop or
    None) for the live track. Each spend check comes first (DFIR's, then the
    hunter's); refused, that hop does not run and says so in fixed words.
    The rule is not run on the live track: its hand-off is not wired."""
    notes = {"hunt": NO_HUNT_LIVE, "rule": RULE_NOT_LIVE}
    case = f"{dl['case']}-{stamp}"
    if not spend("dfir", dl["spend_usd"]):
        return None, {}, case, {**notes, "dfir": NO_SPEND.format(agent="dfir-agent")}, None
    host = alert["host"].lower()
    w0, w1 = alert["live_window"]
    hop = replyhop.DfirLiveHop(python=Path(dl["python"]).expanduser(),
                               checkout=Path(dl["checkout"]).expanduser(), host=host,
                               start=w0, end=w1, case=case, cases_dir=cases_dir)
    refs = {"dfir": {"elastic": hop.spec, "case": case}}
    hunt = None
    if hunt_live and not spend("hunter", hunt_live["spend_usd"]):
        notes["hunt"] = NO_SPEND.format(agent="threathunter-agent")
    elif hunt_live:
        hunt = replyhop.HuntLiveHop(
            python=Path(hunt_live["python"]).expanduser(),
            checkout=Path(hunt_live["checkout"]).expanduser(),
            evidence_root=Path(hunt_live["evidence_root"]).expanduser(),
            records_root=Path(hunt_live["records_root"]).expanduser(),
            alert_at=str(alert["time"])[:19] + "Z", end=w1, cases_dir=cases_dir, case=case,
            run_dir=run_dir, events_path=events_path)
        refs["hunt"] = {"live_ioc": True, "case": "hunt"}
        notes.pop("hunt")
    return hop, refs, case, notes, hunt


def _track(c, cfg, alert, out, t0, events_path=None):
    """What the track runs DFIR on: {el, elastic, refs, start, end, md, dfir
    (the DfirHop builder), notes, how}; or the reason, in fixed words, it
    cannot start. The live track (dfir_live and the alert's live window),
    DFIR's recorded Elastic run (dfir_elastic), or the stored file run."""
    el, dl = c.dfir_elastic, c.dfir_live
    if dl and alert.get("live_window"):
        hop, refs, case, notes, hunt = live_parts(
            dl, alert, t0.strftime("%Y%m%dt%H%M%Sz"), cases_dir=c.path("cases"),
            hunt_live=c.hunt_live, run_dir=out / "run", events_path=events_path)
        w0, w1 = alert["live_window"]
        return {"el": None, "elastic": True, "refs": refs, "start": rq.parse_utc(w0),
                "end": rq.parse_utc(w1), "md": c.path("cases") / case / "report.md",
                "dfir": lambda: hop, "notes": notes, "how": "live_run", "hunt": hunt}
    if el:
        recorded = Path(el["recorded"]).expanduser()
        why = elastic_precheck(recorded, alert)
        if why:
            return why
        _, w0, w1 = replyhop.elastic_window(recorded / "agent-log.jsonl")
        case = "demo-" + out.parent.name.lower()
        return {"el": el, "elastic": True, "refs": elastic_refs(recorded, el["case"]),
                "start": rq.parse_utc(w0), "end": rq.parse_utc(w1),
                "md": c.path("cases") / case / "report.md", "notes": {},
                "dfir": lambda: replyhop.ElasticDfirHop(
                    python=Path(el["python"]).expanduser(),
                    checkout=Path(el["checkout"]).expanduser(), recorded=recorded, case=case,
                    cases_dir=c.path("cases")), "how": "rerun_recorded_answers"}
    start, end = cfg.window()
    return {"el": None, "elastic": False, "refs": demohops.case_refs(cfg, Path.home() / "lab"),
            "start": start, "end": end, "md": c.path("report_md"), "notes": {},
            "dfir": lambda: replyhop.DfirHop(c.path("wrapper") / "agent" / "dfir_wrap.py",
                                             python=c.path("wrapper_python"), timeout_s=600),
            "how": "replayed_run"}


def hunt_copy(recorded_request):
    """{"copy": {question, evidence}, "case": "hunt"} from the hunter's recorded
    request (its replay refuses any other words), or None when it is not in
    hunt_ioc/1's form."""
    try:
        r = json.loads(Path(recorded_request).read_text())
        q, ev = rq.copy_parts({"question": r.get("question"), "evidence": r.get("evidence")})
    except (OSError, ValueError, AttributeError):
        return None
    return {"copy": {"question": q, "evidence": ev}, "case": "hunt"}


def elastic_refs(recorded, case):
    """{"dfir": {"elastic": spec, "case": case}}: the DFIR request asks DFIR's
    case question and its evidence is the recorded Elastic run's own spec (its
    host and window), so the replay asks exactly it."""
    w = replyhop.elastic_window(Path(recorded) / "agent-log.jsonl")
    if w is None:
        return {}
    return {"dfir": {"elastic": f"elastic:{w[0]}@{w[1]}..{w[2]}", "case": case}}


def elastic_precheck(recorded, alert):
    """None when the alert fits the recorded Elastic run (its host and its
    original time inside the run's own window); else the reason, in fixed
    words, before anything runs."""
    w = replyhop.elastic_window(Path(recorded) / "agent-log.jsonl")
    if w is None:
        return "the recorded run names no Elastic window"
    return replyhop.window_fits(w, alert.get("host") or "", alert.get("original_time"))


def verdict_fields(body, reason=None):
    """The verdict as DFIR's reply holds it, its kind from DFIR's own verdict
    class, and reason: the first sentence of DFIR's Summary,
    as written, when there is one."""
    f = {"verdict": body["verdict"], "kind": pir.verdict_kind(body["verdict"])}
    if reason:
        f["reason"] = reason
    return f


SENTENCE = re.compile(r"^(.+?[.!?])(?=\s|$)", re.S)
LEAD = re.compile(r"^\*\*[^*]*[^*.!?\s]\*\*\.(?=\s|$)")
REASON_MAX = 400


def _cut(s, n=REASON_MAX):
    """s, or its first n characters cut back to a word's end and marked."""
    if len(s) <= n:
        return s
    head = s[:n]
    sp = head.rfind(" ")
    return (head[:sp] if sp > n // 2 else head).rstrip(" ,;:-") + "…"


def first_sentence(md_text):
    """The first sentence of DFIR's Summary section, as written: its text with
    the Markdown marks (** and `) left off, up to the first . ! or ? that
    ends a word; when that sentence is only the Summary's bold lead-in, the
    next sentence with it. None when the report has no Summary. Over 400
    characters, cut at a word's end and marked with an ellipsis."""
    for name, lines in mdview.sections(md_text):
        if name and re.match(r"(?i)^(\d+[.)]\s*)?summary", name):
            raw = " ".join(x.strip() for x in lines[1:] if x.strip())
            text = re.sub(r"\*\*|`", "", raw).strip()
            m = SENTENCE.match(text)
            s = m.group(1) if m else text
            rest = text[m.end():].strip() if m else ""
            if LEAD.match(raw) and rest:
                n = SENTENCE.match(rest)
                s = f"{s} {n.group(1) if n else rest}"
            return _cut(s) or None
    return None


def ready_fields(incident_id, pages, facts):
    """report/ready as the page reads it: url is report.pdf,
    which the console's server maps to the run's PIR."""
    return {"id": incident_id, "pages": pages, "url": "report.pdf", "facts": facts}


def mode_fields(m, factor, elastic_only=None, recorded=None):
    """The mode line in the console reference's names (mode, run, model,
    calls, factor), keeping the schema's names beside them.
    elastic_only: DFIR's own check of the run (hops.elastic_only), written
    only when it said yes or no. recorded: what the
    folder of the run whose answers were used holds (runfacts.of): its
    date, cost and duration, which then stand for run, cost and
    recorded_duration_s."""
    m = dict(m)
    rec = recorded or {}
    if "run_date" in rec:
        m["run_date"] = rec["run_date"]
    f = dict(m)
    if elastic_only is not None:
        f["elastic_only"] = elastic_only
    f["mode"] = "replayed" if m.get("how") == "replayed_run" else "rerun"
    if "run_date" in m:
        t = datetime.strptime(m["run_date"], "%Y-%m-%d %H:%M UTC")
        f["run"] = f"{t.day} {t.strftime('%b %Y, %H:%M')} UTC"
    if "model_calls" in m:
        f["calls"] = m["model_calls"]
    if "duration_s" in m:
        f["recorded_duration_s"] = round(m["duration_s"])
    if "duration_s" in rec:
        f["recorded_duration_s"] = round(rec["duration_s"])
    if "cost" in rec:
        f["cost"] = rec["cost"]
    if factor:
        f["factor"] = factor
    return f


def side_files(*, out, alert, report_md, log, reply, sweep, kibana, gaps=None, dfir_run=None,
               dfir_python=None, rule=None, live=False):
    """docs.json beside alert.json (read by the PIR) and walk.json in the run
    folder (served by the console), both swept.
    dfir_run: DFIR's own run folder; its docs.json names each finding's
    documents and its gaps.json is taken when gaps is not
    given. dfir_python: the python of the DFIR install that ran it, for
    DFIR's own elastic_only check of the run (walk.json's source.only);
    rule: the rule's own file, read (walk.rule_from). Returns their paths."""
    md = Path(report_md).read_text(encoding="utf-8")
    cited = walk.cited_from(Path(dfir_run) / "docs.json") if dfir_run else {}
    times = walk.times_from(Path(dfir_run) / "docs.json") if dfir_run else {}
    if gaps is None and dfir_run and (Path(dfir_run) / "gaps.json").is_file():
        gaps = Path(dfir_run) / "gaps.json"
    index = walk.cited_pattern(cited) or (alert.get("replay_index") if alert else None)
    host = (alert or {}).get("host")
    dated = walk.rows(md, times, host, reply=reply)
    d = walk.docs(rows=dated, index=index,
                  kibana=kibana, view=None, alert=alert, cited=cited,
                  cited_view=walk.LOGS_VIEW, times=times)
    walk.sweep_docs(d, sweep)
    dp = Path(out) / "docs.json"
    dp.write_text(json.dumps(d, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
    g = None
    paths = {"docs": dp}
    if gaps is not None and Path(gaps).is_file():
        g = json.loads(Path(gaps).read_text(encoding="utf-8"))
        walk.sweep_all(g, sweep)
        gp = Path(out) / "gaps.json"
        gp.write_text(json.dumps(g, indent=1, ensure_ascii=False) + "\n")
        paths["gaps"] = gp
    only = hops.elastic_only(dfir_python, dfir_run) if dfir_python and dfir_run else None
    w = walk.build(log=log, report_md=report_md, alert=alert, docs=d, sweep=sweep,
                   reply=reply, gaps=g, times=times, kibana=kibana, elastic_only=only,
                   rule=rule, rows=dated, whole_titles=live)
    wp = walk.path_for(out)
    wp.write_text(json.dumps(w, indent=1, ensure_ascii=False) + "\n")
    paths["walk"] = wp
    return paths


def dfir_python(c, alert):
    """The python of the DFIR install the track ran (as _track picks it):
    the live run's, else the recorded Elastic run's; None for the stored
    file run, which is not an Elastic run."""
    dl, el = c.dfir_live, c.dfir_elastic
    blk = dl if dl and (alert or {}).get("live_window") else el
    return Path(blk["python"]).expanduser() if blk else None


def rule_of(c, alert):
    """The rule's own file (the intake config's rule_file), read for the
    alert's rule when the alert holds no query; None otherwise."""
    if not alert or alert.get("rule_query") is not None:
        return None
    try:
        rf = intake.load_conf(c.path("intake")).rule_file
    except (intake.IntakeError, KeyError, TypeError):
        return None
    return walk.rule_from(Path(rf).expanduser(), alert.get("rule_id")) if rf else None


def walk_files(c, out, sweep, run_dir, alert, md_path):
    """docs.json and walk.json (side_files) from DFIR's reply and its stored
    run, when there is an alert and the run's log is the one the reply
    names. A sweep that cannot run leaves them out and says so."""
    reply = _dfir_reply(run_dir)
    log, _ = stored_log(reply or {}, c.path("cases"))
    if alert and log is not None:
        try:
            side_files(out=out, alert=alert, report_md=(md_path or c.path("report_md")), log=log,
                       reply=(reply or {}).get("body"), sweep=sweep, kibana=watch.kibana_base(),
                       dfir_run=Path(log).parent, dfir_python=dfir_python(c, alert),
                       rule=rule_of(c, alert), live=pirlive.live_facts(out) is not None)
        except walk.WalkError:
            print("walk: not written (the never-list sweep could not run)")


CLOSED_REASON = ("DFIR-Agent found no compromise, so nothing was handed on and no report "
                 "was written.")
CLOSED_NOTE = "The close note is kept in the incident record."
CLOSE_TEXT = ("Closed with no incident report: DFIR-Agent's verdict was clean (no compromise "
              "found), so the hunt and the rule draft were not run and no post-incident report "
              "was written. Whether to close the alert is the incident commander's decision.")
FLAGS_SECTION = "Analyst flags (auto-generated)"
AUTH_FLAG = "The verdict rests on marked activity being authorised or routine"
FLAGGED_NOTE = ("The logs do not show whether this use was authorised: DFIR-Agent's report "
                "says its verdict cites no record of approval. A person confirms that and "
                "closes the alert.")
FLAGGED_TEXT = (" DFIR-Agent's report flags that its verdict cites no record that the activity "
                "was authorised; a person confirms that and closes the alert.")


def auth_flag(md_text):
    """Whether DFIR's report holds its authorisation flag: a line of its
    Analyst flags section that starts with the template's words."""
    for name, lines in mdview.sections(md_text or ""):
        if name == FLAGS_SECTION:
            return any(x.lstrip("-* ").startswith(AUTH_FLAG) for x in lines[1:])
    return False


def closed_fields(flagged):
    """report/closed's fields: the reason, and the note (the flag in plain
    words when DFIR's report holds it)."""
    return {"reason": CLOSED_REASON, "note": FLAGGED_NOTE if flagged else CLOSED_NOTE}


def close_run(c, out, path, sweep, run_dir, alert=None, md_path=None):
    """The end of a run whose DFIR verdict was benign, in place of
    write_report: walk.json as for a report (walk_files), the close note in
    the incident record, then report/closed with its reason and note (DFIR's
    authorisation flag in plain words when its report holds it). No PIR, no PDF, no export, no report/writing. Returns {closed, id, writer}."""
    rev = events.Writer(path, RUNNER_SRC, sweep=sweep)
    walk_files(c, out, sweep, run_dir, alert, md_path)
    try:
        flagged = auth_flag(Path(md_path or c.path("report_md")).read_text(encoding="utf-8"))
    except OSError:
        flagged = False
    inc = Incident.load(run_dir / "incident.json")
    last = rq.parse_utc(inc.entries[-1]["recorded"])
    inc.add(kind="note", at=last + timedelta(seconds=1),
            text=CLOSE_TEXT + (FLAGGED_TEXT if flagged else ""))
    rev.emit("report", "closed", "done", **closed_fields(flagged))
    return {"closed": True, "id": inc.doc["id"], "writer": rev}


def write_report(c, out, path, sweep, run_dir, recs, alert=None, md_path=None):
    """The export and the PIR (HTML, PDF and page 1 by Chromium); report
    writing, or failed. report/ready is not written here: demo/watch_run.py
    writes it after the report scan. Returns {html, pdf, png, id, pages,
    facts} or None."""
    pev = events.Writer(path, PIR_SRC, sweep=sweep)
    pev.emit("report", "writing", "running")
    walk_files(c, out, sweep, run_dir, alert, md_path)
    if (run_dir / "replies" / "rule" / "reply.json").is_file():
        try:
            rule_gate(reply_path=run_dir / "replies" / "rule" / "reply.json", out=out,
                      sweep=sweep)
        except walk.WalkError:
            print("rule-gate: not written (the never-list sweep could not run)")
    folder, _ = rehearsal.export_summary(c.path("export_root") / out.parent.name, run_dir, recs,
                                         allowed=c.path("export_root"))
    try:
        html, pdf, png = pir.write(out, (md_path or c.path("report_md")), c.path("hops"), export_dir=folder,
                                   pdf=True, tactics_of=pirfront.core_tactics(),
                                   describe_of=pirtech.core_describe())
    except pir.PirError as x:
        pev.fail("report", report_failed_words(x.code))
        return None
    import pypdf
    d = pir.load(out, (md_path or c.path("report_md")), c.path("hops"), tactics_of=pirfront.core_tactics(),
                 describe_of=pirtech.core_describe())
    return {"html": html, "pdf": pdf, "png": png, "id": d["inc"].doc["id"],
            "pages": len(pypdf.PdfReader(str(pdf)).pages), "facts": pir.facts(d),
            "writer": pev}
