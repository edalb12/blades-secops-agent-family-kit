"""The rule hop's draft path, run once with the model and recorded, then
replayed (rule_hop.py has the parts without I/O).

  python -I -m detection_agent.rule_hop_run record REQUEST.json
  python -I -m detection_agent.rule_hop_run record --from-tape RUN_DIR
  python -I -m detection_agent.rule_hop_run replay RUN_DIR
  python -I -m detection_agent.rule_hop_run answer REQUEST REPLY --run RUN_DIR
      [--records DIR] [--pace S]"""
import contextlib
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from secops_agent_core.errors import ToolError
from sigma.collection import SigmaCollection

from . import backtest, config, convert, draft, gate, parity, reply, rule_hop, run_rule
from .pipeline import lab_windows
from .rule_hop import HopError

FIELDS_TO_MODEL = ("event.code", "data_stream.dataset", "process.executable",
                   "process.command_line", "process.parent.executable",
                   "process.pe.original_file_name")
SYSTEM = (
    "You are a detection engineer. Write one Sigma rule, in YAML, for the "
    "behaviour the event shows, so that it detects that behaviour wherever it "
    "runs. Use logsource category process_creation, product windows. Key on what "
    "the command does: not on where its parent process sits, and not on a host, "
    "user, folder or file name that belongs to this one run. Use only the fields "
    "Image, OriginalFileName, CommandLine and ParentImage. Use the rule id you are "
    "given, status experimental, a level of low, medium or high, and tags for the "
    "ATT&CK tactic and technique. The public rules listed already match this "
    "event; write the rule they do not make. Then write the analyst note's six "
    "sections in plain words, the rule's blind spots (one sentence each), and the "
    "reason for its level. For each value the rule looks for that this event "
    "does not show (another program name, another flag), add a blind spot that "
    "names that value and says it is untested. Answer with the JSON object only.")


def _utc(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class ElasticLab:
    """The draft path's reads of the lab Elastic, through run_rule.Runner
    (its key checked read-only first; the core client's allowlist)."""

    def __init__(self, runner):
        self.r = runner
        self.index = runner.index

    def _search(self, body, tag):
        return self.r.c.call("POST", f"/{self.index}/_search", body,
                             f"{config.AGENT}/rule-hop/{tag}")

    def event(self, index, doc_id):
        res = self._search({"size": 5, "query": {"ids": {"values": [doc_id]}}}, "event")
        hits = [h for h in res["hits"]["hits"] if h["_index"] == index]
        return hits[0] if len(hits) == 1 else None

    def _count(self, host, frm, to, field=None):
        f = [{"term": {"host.name": host}}, {"range": {"@timestamp": {"gte": frm, "lt": to}}},
             {"term": {"event.category": "process"}}]
        f += [{"exists": {"field": field}}] if field else []
        body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": f}}}
        return self._search(body, "fields")["hits"]["total"]["value"]

    def fields(self, host, frm, to):
        return {"process_events": self._count(host, frm, to),
                "with_command_line": self._count(host, frm, to, "process.command_line")}

    def fire(self, query, index, doc_id, host, at):
        t = _utc(at)
        frm, to = _iso(t - timedelta(hours=1)), _iso(t + timedelta(hours=1))
        near = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
            {"query_string": {"query": query}}, {"term": {"host.name": host}},
            {"range": {"@timestamp": {"gte": frm, "lt": to}}}]}}}
        own = {"size": 5, "_source": False, "query": {"bool": {"filter": [
            {"query_string": {"query": query}}, {"ids": {"values": [doc_id]}}]}}}
        hits = self._search(own, "fire")["hits"]["hits"]
        return {"hit": any(h["_index"] == index for h in hits),
                "near": self._search(near, "fire-near")["hits"]["total"]["value"]}

    def quiet(self, pkg, twins, query_sha):
        return [run_rule.run_window(pkg, t["case"], t["host"], t["from"], t["to"],
                                    field=t["field"], source=t["source"], runner=self.r)[0]
                for t in twins]

    def run_cases(self, pkg, paths):
        return run_rule.run(pkg, paths, runner=self.r)[1]

    def parity(self, pkg, candidates, frm, to):
        return parity.run(pkg, candidates, frm, to, runner=self.r, store=True)[0]

    def first_day(self, datasets):
        return _iso(backtest.first_event(self.r, datasets))

    def backtest(self, pkg, frm, to):
        return backtest.run(pkg, frm, to, runner=self.r)[0]


def _fields(node, out):
    if hasattr(node, "field") and getattr(node, "field", None):
        out.add(node.field.removesuffix(".caseless"))
    for a in getattr(node, "args", None) or []:
        _fields(a, out)
    return out


def rule_fields(rule_yaml):
    rule = SigmaCollection.from_yaml(rule_yaml).rules[0]
    lab_windows().apply(rule)
    return sorted(_fields(rule.detection.parsed_condition[0].parsed, set()))


def case_entry(cases, ref):
    """The demo cases and parity candidates cases.json names for a finding."""
    e = ((cases or {}).get("findings") or {}).get(ref)
    return e if isinstance(e, dict) and {"fire", "quiet"} <= set(e) else None


def case_path(name):
    return config.EVALS / "cases" / f"{name}.json"


def _caseref(name):
    c = json.loads(case_path(name).read_text())
    sha = [f["sha256"] for f in c["extract"]["files"] if f["path"] == "events.jsonl"]
    return {"case": name, "events_sha256": sha[0]}


def write_package(pkg, authored, src, req, ref, entry=None):
    """rule.yml (the model's, whole), note.md, package.json (by code)."""
    pkg.mkdir(parents=True)
    rule = SigmaCollection.from_yaml(authored["rule_yaml"]).rules[0]
    title = str(rule.title)
    (pkg / "rule.yml").write_text(authored["rule_yaml"], encoding="utf-8")
    (pkg / "note.md").write_text(rule_hop.note_md(title, authored["note"]), encoding="utf-8")
    level = str(rule.level.name).lower() if rule.level else "medium"
    meta = {
        "schema": "detection-agent/rule-package/1", "id": str(rule.id), "version": 1,
        "family": title, "title": title, "techniques": convert.techniques(rule),
        "rule_type": "single_event",
        "data_sources": [{"dataset": src.get("data_stream.dataset") or "",
                          "event_codes": [str(src.get("event.code") or "")],
                          "fields": rule_fields(authored["rule_yaml"])}],
        "severity": {"level": level, "reason": authored["severity_reason"]},
        "backends": [{"name": convert.backend(), "file": f"backends/{convert.backend()}.txt",
                      "pipeline": "detection_agent.pipeline.lab_windows"}],
        "tests": {"fire": [_caseref(entry["fire"])] if entry else [],
                  "quiet": [_caseref(entry["quiet"])] if entry else [], "variation": []},
        "robustness": None, "blind_spots": authored["blind_spots"], "backtest": None,
        "external_quiet": [], "coverage_change": None, "native": None,
        "provenance": {"origin": "agent",
                       "source": f"request {req['id']}, finding {ref[0]}:{ref[1]}"}}
    (pkg / "package.json").write_text(json.dumps(meta, indent=1, sort_keys=True) + "\n")
    return meta


def add_external(pkg, results):
    p = pkg / "package.json"
    meta = json.loads(p.read_text())
    meta["external_quiet"] = [
        {"case": r["case"], "source": r["source"], "host": r["host"], "window": r["window"],
         "result": f"results/{r['case']}.json", "outcome": r["outcome"]} for r in results]
    p.write_text(json.dumps(meta, indent=1, sort_keys=True) + "\n")


def messages(src, found, rule_id):
    ev = {k: src[k] for k in FIELDS_TO_MODEL if src.get(k) not in (None, "")}
    user = {"rule_id": rule_id, "event": ev,
            "public_rules_that_match_this_event": found["match"]}
    return [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": json.dumps(user, indent=1, sort_keys=True)}]


class _Run:
    def __init__(self, clock):
        self.clock, self.steps, self.failed = clock, [], None

    def step(self, name, fn):
        """Run one step: (detail, extra) or HopError. A refusal from
        Detection's own search (the core's ToolError: the backtest cap, an
        Elastic error) fails the step in its own words, as a HopError does.
        After a failure the rest are not run."""
        n = len(self.steps) + 1
        s = {"n": n, "step": name, "text": rule_hop.TEXT[name]}
        if self.failed:
            s.update(state="not_run", detail=f"Not run: {self.failed} failed", took_s=0.0)
            self.steps.append(s)
            return
        t0 = self.clock()
        try:
            detail, extra, ok = fn()
            s.update(state="done" if ok else "failed", detail=detail, **extra)
        except (HopError, ToolError) as e:
            s.update(state="failed", detail=rule_hop._home_free(e))
            self.failed = name
        s["took_s"] = round(self.clock() - t0, 1)
        self.steps.append(s)


def _data_check(lab, ref, ctx):
    hit = lab.event(*ref)
    if hit is None:
        raise HopError("The finding's event is not in Elastic", "source_missing")
    src = rule_hop.row_of(hit["_source"])
    if not src.get("process.command_line") or not src.get("host.name"):
        raise HopError("The event is not a process start with a command line",
                       "out_of_scope")
    ctx["src"], ctx["row"] = src, src
    day = _utc(src["@timestamp"]).replace(hour=0, minute=0, second=0, microsecond=0)
    c = lab.fields(src["host.name"], _iso(day), _iso(day + timedelta(days=1)))
    return (f"{src.get('data_stream.dataset')} event {src.get('event.code')} on "
            f"{src['host.name']}; {c['with_command_line']} of {c['process_events']} process "
            "events on that host that day carry a command line"), {}, True


def _research(root, local, ctx):
    found = local("research", {"root": str(root)},
                  lambda: rule_hop.research(ctx["row"], root))
    ctx["found"] = found
    names = "; ".join(m["title"] for m in found["match"][:3])
    extra = f"; {found['unreadable']} the reading cannot read" if found["unreadable"] else ""
    return (f"{found['read']} public rules read, {len(found['match'])} match this event"
            + (f": {names}" if names else "") + extra), {}, True


REFUSED_FIRST = "The parser refused the model's first draft: {why}"
NO_VALID_RULE = "The parser refused the corrected draft too: the model wrote no valid rule"


def _drafted(a):
    lines = len(a["rule_yaml"].strip().splitlines())
    return f"One rule, {lines} lines; {len(a['blind_spots'])} blind spots named"


def _write(author, params, ctx):
    """The model's draft. When the parser refuses its rule (and only then),
    the step says so and keeps the refusal for the repair step; any other
    fault fails the step."""
    msgs = messages(ctx["src"], ctx["found"], params["rule_id"])
    got = author(msgs)
    extra = {k: got[k] for k in rule_hop.MODEL_FIELDS}
    try:
        a = rule_hop.parse_authored(got["text"])
    except HopError:
        why = rule_hop.sigma_refusal(got["text"])
        if why is None:
            raise
        ctx["refused"] = {"why": why, "messages": msgs, "text": got["text"]}
        return REFUSED_FIRST.format(why=why[:200]), extra, True
    ctx["authored"] = a
    return _drafted(a), extra, True


def _repair(author, params, ctx):
    """The one correction: the same messages, the
    model's refused answer, and the parser's own reason, sent once; the
    answer is read exactly as strictly. Refused again: the model wrote no
    valid rule, and the draft stops here."""
    r = ctx["refused"]
    got = author(r["messages"] + [{"role": "assistant", "content": r["text"]},
                                  {"role": "user", "content": rule_hop.repair_turn(r["why"])}])
    extra = {k: got[k] for k in rule_hop.MODEL_FIELDS}
    try:
        a = rule_hop.parse_authored(got["text"])
    except HopError:
        if rule_hop.sigma_refusal(got["text"]) is None:
            raise
        raise HopError(NO_VALID_RULE, "internal") from None
    ctx["authored"] = a
    return "The corrected rule parses: " + _drafted(a), extra, True


def _convert(req, ref, ctx):
    try:
        ctx["meta"] = write_package(ctx["pkg"], ctx["authored"], ctx["src"], req, ref,
                                    ctx.get("entry"))
        q = convert.write(ctx["pkg"])
    except (ValueError, KeyError) as e:
        raise HopError(f"The rule does not convert: {e}", "internal") from None
    ctx["query"], ctx["qsha"] = q, hashlib.sha256(q.encode()).hexdigest()
    return f"Valid; one Lucene query, {len(q)} characters", {}, True


def _own_case(lab, ctx, kind):
    """(passed, words) for the demo case of this kind, or (True, '') with none."""
    e = ctx.get("entry")
    if not e:
        return True, ""
    r = lab.run_cases(ctx["pkg"], [case_path(e[kind])])[0]
    why = f" ({r['why']})" if r.get("why") else ""
    return r["outcome"] == "pass", f"; case {r['case']}: {r['outcome']}{why}"


def _fire(lab, ref, ctx):
    src = ctx["src"]
    f = lab.fire(ctx["query"], ref[0], ref[1], src["host.name"], src["@timestamp"])
    line = (f"Fires on the finding's event: {'yes' if f['hit'] else 'no'}; {f['near']} hits "
            "on that host within an hour of it")
    ok, said = _own_case(lab, ctx, "fire")
    return line + said, {}, bool(f["hit"]) and ok


def _quiet(lab, twins, ctx):
    res = lab.quiet(ctx["pkg"], twins, ctx["qsha"])
    add_external(ctx["pkg"], res)
    host = ctx["src"]["host.name"]
    mine = sorted((r for r in res if r["host"] == host), key=lambda r: r["case"])
    if not mine:
        raise HopError("No visible twin window on the finding's host", "source_missing")
    ctx["twin"] = draft.twin_from_result(mine[0], ctx["meta"]["id"], ctx["qsha"])
    hits = sum(r["hits"] for r in res)
    ok, said = _own_case(lab, ctx, "quiet")
    return (f"{len(res)} twin windows, {hits} hits; {mine[0]['case']} on that host: "
            f"{mine[0]['hits']}" + said), {}, hits == 0 and ok


def _backtest(lab, params, ctx):
    ds = sorted({d["dataset"] for d in ctx["meta"]["data_sources"]})
    frm = lab.first_day(ds)
    out = lab.backtest(ctx["pkg"], frm, params["now"])
    ctx["backtest"] = {k: out.get(k) for k in ("alerts", "days", "per_day_mean",
                                               "alerts_outside_runs", "from", "to")}
    line = (f"{out['alerts']} alerts over {out['days']} days ({out['per_day_mean']}/day); "
            f"{out['alerts_outside_runs']} outside the lab's own runs")
    cand = (ctx.get("entry") or {}).get("parity_candidates")
    if not cand:
        return line, {}, True
    p = lab.parity(ctx["pkg"], cand, frm, params["now"])
    said = (f"; parity held on {p['candidates']} candidates" if p["parity"]
            else f"; parity did not hold on {p['candidates']} candidates")
    return line + said, {}, bool(p["parity"])


def run(req, *, lab, author, public_root, out, params, twins, commit, local=None,
        clock=time.monotonic, cases=None):
    """The draft path; the record (also written as OUT/record.json)."""
    local = local or (lambda name, args, fn: fn())
    ref = rule_hop.event_ref(req, lab.index)
    out = Path(out)
    ctx = {"pkg": out / "package", "entry": case_entry(cases, f"{ref[0]}:{ref[1]}")}
    r = _Run(clock)
    r.step("data_check", lambda: _data_check(lab, ref, ctx))
    r.step("research", lambda: _research(public_root, local, ctx))
    r.step("write", lambda: _write(author, params, ctx))
    if "refused" in ctx:
        r.step("repair", lambda: _repair(author, params, ctx))
    r.step("convert", lambda: _convert(req, ref, ctx))
    r.step("fire", lambda: _fire(lab, ref, ctx))
    r.step("quiet", lambda: _quiet(lab, twins, ctx))
    r.step("backtest", lambda: _backtest(lab, params, ctx))
    rec = {"format": rule_hop.FORMAT, "run": params["run"], "as_of": params["now"],
           "request": {k: req.get(k) for k in ("id", "incident", "as_of")},
           "event": {"index": ref[0], "id": ref[1],
                     "host": (ctx.get("src") or {}).get("host.name"),
                     "at": (ctx.get("src") or {}).get("@timestamp")},
           "steps": r.steps, "package": None, "gate": None, "twin": ctx.get("twin"),
           "backtest": ctx.get("backtest")}
    if "query" in ctx:
        rec["package"] = {"path": f"rule-hop/{params['run']}/package",
                          "rule_id": ctx["meta"]["id"], "title": ctx["meta"]["title"],
                          "query": ctx["query"], "query_sha256": ctx["qsha"]}
        rep = gate.run(ctx["pkg"], expected_external=[t["case"] for t in twins])
        rec["gate"] = {"at": rep["at"], "commit": commit, "steps": rep["steps"]}
    out.mkdir(parents=True, exist_ok=True)
    (out / "record.json").write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
    return rec


def differences(a, b, path=""):
    """Where two records differ, but for times (took_s, at)."""
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            if k in ("took_s", "at"):
                continue
            out += differences(a.get(k), b.get(k), f"{path}/{k}" if path else str(k))
        return out
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        out = []
        for i, (x, y) in enumerate(zip(a, b)):
            out += differences(x, y, f"{path}/{i}" if path else str(i))
        return out
    return [] if a == b else [path or "(top)"]


def _new_params():
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return {"run": "RH-" + now.strftime("%Y%m%dT%H%M%SZ"), "rule_id": str(uuid.uuid4()),
            "now": _iso(now)}


def _twins():
    return json.loads(config.RULE_HOP_TWINS.read_text())["twins"]


def _cases():
    return json.loads(config.RULE_HOP_CASES.read_text())


def _model_client(profile, run_dir, tape):
    from secops_agent_core import model as core_model
    s = core_model.Settings(
        url=config.OPENROUTER_URL, key_file=config.MODEL_KEY, model=config.MODEL,
        provider=config.PROVIDER, reasoning=config.REASONING,
        max_tokens={"write": config.MAX_TOKENS_WRITE}, never_file=config.NEVER_FILE,
        data_class=profile.data_class)
    return core_model.Client(s, run_dir / "model.jsonl", tape=tape)


def _wire(run_dir, tape, live):
    from secops_agent_core.elastic import Client, HTTPTransport, TapedTransport

    from .demo_launch import DfirSweep
    profile = config.approved()
    client = Client(transport=TapedTransport(HTTPTransport() if live else None, tape),
                    index=profile.index)
    runner = run_rule.Runner(client=client, profile=profile)
    author = rule_hop.ModelAuthor(_model_client(profile, run_dir, tape),
                                  never_file=config.NEVER_FILE, sweeper=DfirSweep(),
                                  model=config.MODEL)
    return profile, ElasticLab(runner), author


def record(request_path):
    from secops_agent_core import tape as core_tape

    from . import pin
    pin.require()
    req = json.loads(Path(request_path).read_text())
    params = _new_params()
    run_dir = config.RULE_HOP_RUNS / params["run"]
    run_dir.mkdir(parents=True)
    (run_dir / "request.json").write_text(json.dumps(req, indent=1, sort_keys=True) + "\n")
    profile = config.approved()
    rec = core_tape.Recorder({**profile.header(), "run": params["run"], "params": params})
    rec.attach(run_dir / "tape.jsonl")
    _, lab, author = _wire(run_dir, rec, live=True)
    out = run(req, lab=lab, author=author, public_root=config.PUBLIC_SIGMA, out=run_dir,
              params=params, twins=_twins(), commit=run_rule.commit(config.REPO),
              local=rec.local, cases=_cases())
    return run_dir, out


def replay(run_dir):
    from secops_agent_core import tape as core_tape
    run_dir = Path(run_dir)
    player = core_tape.Player(run_dir / "tape.jsonl")
    params = player.header["params"]
    stored = json.loads((run_dir / "record.json").read_text())
    req = json.loads((run_dir / "request.json").read_text())
    with tempfile.TemporaryDirectory(prefix="rule-hop-replay-") as tmp:
        _, lab, author = _wire(Path(tmp), player, live=False)
        out = run(req, lab=lab, author=author, public_root=config.PUBLIC_SIGMA,
                  out=Path(tmp) / "run", params=params, twins=_twins(),
                  commit=stored["gate"]["commit"] if stored["gate"] else None,
                  local=player.local, cases=_cases())
        player.finish()
        shutil.rmtree(Path(tmp) / "run", ignore_errors=True)
    return differences(stored, out)


_DEFAULT = object()


def from_tape(run_dir, *, wire=None, public_root=None, commit=None, twins=_DEFAULT,
              cases=_DEFAULT):
    """-> (exit code, the record or why not). The draft of RUN_DIR re-run
    from its own tape (its request.json, the tape's params): the tape
    answers every Elastic, research and model call, so no model is asked
    and nothing live is sent (the tape's transport has no live side). On
    success record.json and package/ are written into RUN_DIR. It refuses,
    writing nothing, when RUN_DIR already holds a record.json, or when the
    tape does not cover every call the draft makes, or holds a call it
    never makes (the core's ReplayError)."""
    from secops_agent_core import tape as core_tape
    run_dir = Path(run_dir)
    if (run_dir / "record.json").exists():
        return 1, "RUN_DIR already holds a record.json: nothing written"
    try:
        player = core_tape.Player(run_dir / "tape.jsonl")
        params = player.header["params"]
        req = json.loads((run_dir / "request.json").read_text())
        with tempfile.TemporaryDirectory(prefix="rule-hop-from-tape-", dir=run_dir) as tmp:
            _, lab, author = (wire or _wire)(Path(tmp), player, False)
            out = run(req, lab=lab, author=author,
                      public_root=public_root or config.PUBLIC_SIGMA, out=Path(tmp) / "run",
                      params=params, twins=_twins() if twins is _DEFAULT else twins,
                      commit=commit or run_rule.commit(config.REPO), local=player.local,
                      cases=_cases() if cases is _DEFAULT else cases)
            player.finish()
            if (Path(tmp) / "run" / "package").is_dir():
                shutil.rmtree(run_dir / "package", ignore_errors=True)
                shutil.copytree(Path(tmp) / "run" / "package", run_dir / "package")
            shutil.copyfile(Path(tmp) / "run" / "record.json", run_dir / "record.json")
    except core_tape.ReplayError as e:
        return 2, f"the tape does not cover the draft: {e}"
    return 0, out


GATE_FORMAT = "incidentlead-rule-gate/1"
NO_DRAFT = 3


@contextlib.contextmanager
def _records(path):
    """The records checkout: --records, else the formats at the pinned
    commit from the records repo (git archive into a scratch folder)."""
    if path:
        yield Path(path)
        return
    with tempfile.TemporaryDirectory(prefix="det-records-") as d:
        tar = subprocess.run(["git", "-C", str(config.RECORDS_GIT), "archive",
                              reply.RECORDS_COMMIT, "formats"],
                             capture_output=True, check=True).stdout
        with tarfile.open(fileobj=io.BytesIO(tar)) as t:
            t.extractall(d, filter="data")
        yield Path(d)


def _read_json(path):
    """The file's JSON, or None when it cannot be read as JSON (the reply
    already says why: bad_request)."""
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


def _no_run(req):
    raise draft.DraftError("no recorded draft run", code="source_missing")


def answer(request_path, reply_path, run_dir, *, records_root, events_out=None,
           pace=rule_hop.PACE_MAX_S, created=None):
    """-> (exit code, the rule-gate object). Writes REPLY and rule-gate.json."""
    run_dir = Path(run_dir)
    drafter = rule_hop.Drafter(run_dir) if (run_dir / "record.json").is_file() else None
    created = created or _iso(datetime.now(timezone.utc))
    rep = reply.answer_file(request_path, reply_path, records_root=records_root,
                            draft=drafter or _no_run, created=created)
    body = rep.doc["body"]
    if events_out is not None:
        rule_hop.write_events(events_out, [rule_hop.request_event(
            _read_json(request_path), drafter.record if body is not None else None)],
            None, mode="replay")
    if body is not None:
        items = rule_hop.events(drafter.record, body["rule_text"], draft_id=body["id"],
                                status=rep.doc["status"])
        bt = drafter.record.get("backtest") or {}
        gate = {"draft_id": body["id"], "reason": items[-2][2]["raw"],
                "backtest": {"alerts": bt.get("alerts"), "days": bt.get("days")}}
        if events_out is not None:
            rule_hop.write_events(events_out, items, pace, mode="replay")
    else:
        why = rule_hop.FAILED.get(rep.doc["reason"], rule_hop.FAILED["internal"])
        own = drafter is not None and rep.doc["reason"] == "source_missing"
        steps = drafter.record["steps"] if own else []
        why = rule_hop.no_draft_words(steps) or why
        gate = {"draft_id": None, "reason": why, "backtest": {"alerts": None, "days": None}}
        if events_out is not None:
            if steps:
                rule_hop.write_events(events_out, rule_hop.step_events(steps), pace,
                                      mode="replay")
            events_out.write("rule", "failed", "failed", {"reason": why, "mode": "replay"},
                             fixed=True)
    gate = {"format": GATE_FORMAT, **gate}
    (Path(reply_path).parent / "rule-gate.json").write_text(
        json.dumps(gate, indent=1, sort_keys=True) + "\n")
    return (0 if body is not None else NO_DRAFT), gate


def _answer_main(argv, env, sweeper):
    if "--help" in argv or "-h" in argv:
        print(__doc__)
        return 0
    args = {"--run": None, "--records": None, "--pace": str(rule_hop.PACE_MAX_S)}
    pos, it = [], iter(argv)
    for a in it:
        if a in args:
            args[a] = next(it, None)
        else:
            pos.append(a)
    if len(pos) != 2 or not args["--run"]:
        print(__doc__)
        return 2
    events_out = None
    if env.get("DEMO_EVENTS"):
        from .demo_launch import DfirSweep, Events
        events_out = Events(Path(env["DEMO_EVENTS"]), sweeper or DfirSweep(), src=rule_hop.SRC)
    with _records(args["--records"]) as root:
        code, gate = answer(pos[0], pos[1], args["--run"], records_root=root,
                            events_out=events_out, pace=float(args["--pace"]))
    print(json.dumps(gate, sort_keys=True))
    return code


def _summary(rec):
    print("run", rec["run"], "request", rec["request"]["id"])
    for s in rec["steps"]:
        print(f"  {s['n']} {s['step']:10} {s['state']:8} {s['took_s']} s")
    if rec["gate"]:
        state, n, _, _ = rule_hop.gate_view(rec["gate"])
        print("gate", state, "problems", n)
    else:
        print("gate not run: no rule")


def main(argv, env=None, sweeper=None):
    if argv[:1] == ["answer"]:
        return _answer_main(argv[1:], os.environ if env is None else env, sweeper)
    if len(argv) == 2 and argv[0] == "record":
        run_dir, rec = record(argv[1])
        print("folder", run_dir.name)
        _summary(rec)
        return 0
    if len(argv) == 3 and argv[:2] == ["record", "--from-tape"]:
        code, out = from_tape(argv[2])
        if code:
            print("from-tape refused:", out)
            return code
        print("folder", Path(argv[2]).name, "(rebuilt from its tape, no model call)")
        _summary(out)
        return 0
    if len(argv) == 2 and argv[0] == "replay":
        diff = replay(argv[1])
        print("replay:", "same" if not diff else f"{len(diff)} differences: "
              + ", ".join(diff[:10]))
        return 0 if not diff else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
