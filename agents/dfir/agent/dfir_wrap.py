"""The DFIR reply wrapper: a secops-request/1 in, one secops-reply/1
envelope out, built by code from a run's own folder. No model call.

  python3 -I -m dfir_wrap REQUEST.json REPLY.json [--cases DIR]
      [--lab DIR] [--created UTC] [--run NAME] [--keys DIR]
  python3 -I -m dfir_wrap --as-of CASE RUN_DIR [--keys DIR]
  python3 -I -m dfir_wrap --latest-run CASE [--cases DIR]
  python3 -I -m dfir_wrap REQUEST.json REPLY.json --elastic-run DIR
      [--created UTC]
"""
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
import dfir_reply  # noqa: E402

RECORDS_PIN = "3ea42d9c253991de9db6bb3a12c56320f604db7c"
MUTABLE = ("body_sha256", "status", "status_at", "reply")
BODY_CAP = 1024 * 1024
INDEX_DIR = "indexes"
QUESTION = re.compile(r"^Give a verdict and cited findings for case "
                      r"([a-z0-9][a-z0-9_-]{0,63})\.$")
UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
ID_RE = re.compile(r"^[A-Z]{2,6}-[0-9]{8}T[0-9]{6}Z(-[a-z0-9]+){0,6}$")
HOST_RE = re.compile(r"^[A-Za-z0-9_-]{1,63}$")
NOT_COVERED_SLUG = {
    "Microsoft-Windows-Sysmon/Operational": "sysmon_missing",
    "Microsoft-Windows-Windows Defender/Operational": "defender_missing",
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall":
        "firewall_missing",
    "Microsoft-Windows-TaskScheduler/Operational": "taskscheduler_missing",
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational":
        "rdp_missing",
}
RUN_FILES = ("report.md", "agent-log.jsonl", "recording.jsonl", "model-log.jsonl")
NOT_CHECKED = ["memory", "mail"]
ELASTIC_NOT_CHECKED = ["memory", "mail", "disk", "network_capture"]
SPEC_RE = re.compile(r"^elastic:[a-z0-9][a-z0-9.-]{0,62}"
                     r"@([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)"
                     r"\.\.([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)"
                     r"(?:@ingested)?$")


class Internal(Exception):
    """An error internal with a fixed plain reason, no value in it."""


class Stop(Exception):
    def __init__(self, status, reason):
        super().__init__(f"{status} {reason}")
        self.status, self.reason = status, reason


def canon(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def sha(d):
    return hashlib.sha256(canon(d)).hexdigest()


KEYS = ROOT / "tests" / "cases"


def known_cases(keys_dir=None):
    """The closed list: the cases DFIR holds a key for."""
    return {p.stem for p in Path(keys_dir or KEYS).glob("*.json")}


def _head(run):
    """The first line of the run's recording: its header, as a dict."""
    with (Path(run) / "recording.jsonl").open() as f:
        return json.loads(f.readline())


def replay_as_of(case, run, keys_dir=None):
    """The one source of a replay's as_of: the stored run's
    own recorded as_of (a UTC time in its recording header), else the
    end of the case window in the key (`window_end`, a UTC time). Both
    sides of a replay take it from here, so the request's and the
    reply's are equal by construction. The last event time the run read
    is not used. Internal, a plain reason, when neither says one."""
    if not re.fullmatch(r"eval-" + re.escape(case) + r"-\d{8}-\d{4}-r\d+", Path(run).name):
        raise Internal("the run folder is not one of the case's stored runs")
    t = elastic_as_of(run)
    if t:
        return t
    try:
        t = _head(run).get("as_of")
        if _time(t):
            return t
        key = json.loads((Path(keys_dir or KEYS) / (case + ".json")).read_text())
    except (OSError, ValueError, AttributeError):
        key = {}
    t = key.get("window_end") if isinstance(key, dict) else None
    if _time(t):
        return t
    raise Internal("the run recorded no as_of and the case's key has no window_end")


def elastic_as_of(run):
    """An Elastic run's as_of: the `to` of its own last elastic_export
    spec, the time up to which its evidence was read (any window
    field). None for a run with no Elastic export."""
    try:
        es = [json.loads(ln) for ln in (Path(run) / "agent-log.jsonl")
              .read_text().splitlines() if ln.strip()]
    except (OSError, ValueError):
        return None
    ex = [e for e in es if isinstance(e, dict) and e.get("kind") == "elastic_export"]
    m = SPEC_RE.match(str(ex[-1].get("spec") or "")) if ex else None
    return m.group(2) if m else None


def latest_run(cases_dir, case):
    """The case's latest stored run folder, eval-<case>-<stamp>-r<n>,
    or None. Newest stamp, then highest n."""
    pat = re.compile(r"^eval-" + re.escape(case) + r"-(\d{8}-\d{4})-r(\d+)$")
    best = None
    for p in Path(cases_dir).iterdir():
        m = pat.match(p.name)
        if m and p.is_dir():
            k = (m.group(1), int(m.group(2)))
            if best is None or k > best[0]:
                best = (k, p)
    return best[1] if best else None


def _named_run(cases_dir, case, name):
    """A stored run folder by name, only if it is one of the case's."""
    ok = re.fullmatch(r"eval-" + re.escape(case) + r"-\d{8}-\d{4}-r\d+", name or "")
    p = Path(cases_dir) / name if ok else None
    return p if p is not None and p.is_dir() else None


def _head_ok(req):
    return (req.get("format") == "secops-request/1" and req.get("kind") == "deep_dive"
            and req.get("to") == "dfir-agent"
            and req.get("question_template") == "deep_dive/1")


def _evidence(req, case):
    """(ref, sha256) of the one file ref, the case's index under
    indexes/ in the lab folder, or None."""
    ev = req.get("evidence")
    if not (isinstance(ev, list) and len(ev) == 1 and isinstance(ev[0], dict)
            and ev[0].get("kind") == "file"):
        return None
    ref, h = ev[0].get("ref"), ev[0].get("sha256")
    if (ref == INDEX_DIR + "/" + case + ".json"
            and isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h)):
        return ref, h
    return None


def check_request(req):
    """(case, index ref, index sha256) of a good request, else a
    Stop(refused, bad_request)."""
    bad = Stop("refused", "bad_request")
    try:
        m = QUESTION.match(req.get("question") or "")
        ev = _evidence(req, m.group(1)) if m else None
        body = {k: v for k, v in req.items() if k not in MUTABLE}
        if not (_head_ok(req) and m and ev and req.get("body_sha256") == sha(body)):
            raise bad
    except (AttributeError, TypeError):
        raise bad
    return m.group(1), ev[0], ev[1]


def _first_word(cell, words):
    m = re.search(r"\b(" + "|".join(words) + r")\b", cell.lower())
    return m.group(1) if m else None


_SKIP = ("evidence", "event id", "att&ck", "technique", "confidence", "host",
         "time", "account")
_OBS = ("observed", "behaviour", "finding", "action", "interpretation", "artefact")


def _clean(text):
    return re.sub(r"\s+", " ", re.sub(r"[|`]|\*\*", "", text)).strip()


_DASHES = re.compile(r"[-–—]+")


def _words(cell):
    """A cell's words, cleaned; a cell of only dashes ("-", the table's
    "nothing here") has none."""
    t = _clean(cell)
    return "" if _DASHES.fullmatch(t) else t


def _observed(row, ev):
    """The row's own words for what was seen: the first column by
    priority, else the first free column, else the evidence cell."""
    cells = {}
    for h, c in row:
        cells.setdefault(h, c)
    for key in _OBS:
        h = next((h for h in cells if key in h and "evidence" not in h), None)
        if h and _words(cells[h]):
            return _words(cells[h])
    free = next((_words(c) for h, c in row[1:]
                 if _words(c) and not any(s in h for s in _SKIP)), "")
    return free or _words(ev) or "no text in the row"


def _techniques(row):
    out = []
    for h, c in row:
        if "att&ck" in h or "technique" in h:
            out += [t for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", c) if t not in out]
    return out


def _confidence(row):
    for h, c in row:
        w = _first_word(c, ("low", "medium", "high")) if "confidence" in h else None
        if w:
            return w
    return "unstated"


def _finding(n, agent_n, row, tools):
    ev = dfir_reply.cite_cell(row) or ""
    return {"n": n, "agent_n": agent_n, "cites": [dfir_reply.cite(ev, tools)] if ev.strip() else [],
            "observed": _observed(row, ev)[:600], "techniques": _techniques(row),
            "confidence": _confidence(row)}


def _hosts(report):
    m = re.search(r"^## Hosts \(auto-generated\)\n(.*?)(?=\n## |\Z)", report, re.S | re.M)
    out = set()
    for ln in (m.group(1).splitlines() if m else []):
        h = re.match(r"^- ([^:\s]+):", ln)
        if h and HOST_RE.match(h.group(1).split(".")[0]):
            out.add(h.group(1).split(".")[0])
    return sorted(out)


PROVIDER_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,80}$")


def _provider(model):
    """The run's provider, only when its header recorded one: the part
    of the model string after its one `@`. None otherwise, and none
    for a part the format would refuse."""
    if not isinstance(model, str) or model.count("@") != 1:
        return None
    p = model.split("@")[1]
    return p if PROVIDER_RE.match(p) else None


def numbering(findings):
    """Counts of how the agent's own row numbers sit against the
    positions: {rows, differ, skips, repeats}. differ: rows whose
    agent_n is not their position. skips: numbers missing between 1
    and the highest the agent wrote. repeats: rows that reuse a
    number an earlier row wrote."""
    ns = [f["agent_n"] for f in findings if "agent_n" in f]
    return {"rows": len(findings),
            "differ": sum(1 for f in findings if f.get("agent_n") != f["n"]),
            "skips": len(set(range(1, max(ns, default=0) + 1)) - set(ns)),
            "repeats": len(ns) - len(set(ns))}


def _core_of_commit(commit):
    try:
        r = subprocess.run(["git", "-C", str(ROOT), "show",
                            f"{commit}:agent/requirements-core.txt"],
                           capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        raise Internal("the wrapper needs a git checkout of dfir-agent that holds "
                       "the run's commit: git show of agent/requirements-core.txt "
                       "failed") from None
    m = re.findall(r"^secops-agent-core(?:\[[\w,]+\])?==(\S+)\s*$", r.stdout, re.M)
    if len(m) != 1:
        raise Internal("agent/requirements-core.txt at the run's commit does not "
                       "pin exactly one core")
    return m[0]


def _not_covered(lab_case):
    """The channels the case's Elastic export did not collect, as
    triage._coverage reads them: only an export-meta.json that lists
    `channels` says anything."""
    for meta in (lab_case / "export-meta.json", lab_case / "logs" / "export-meta.json"):
        if not meta.is_file():
            continue
        try:
            m = json.loads(meta.read_text())
        except (OSError, ValueError):
            return []
        if "channels" not in m:
            return []
        have = m.get("channels") or {}
        return [{"source": s} for ch, s in NOT_COVERED_SLUG.items() if ch not in have]
    return []


def _time(t):
    """A UTC text, YYYY-MM-DDTHH:MM:SS[.fraction]Z, as a datetime; None
    when it is not one."""
    if not (isinstance(t, str) and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z", t)):
        return None
    try:
        return datetime.fromisoformat(t[:-1] + "+00:00")
    except ValueError:
        return None


def build_body(run, case, evidence_sha, lab_case, core_of, keys_dir=None,
               as_of=None, not_checked=NOT_CHECKED):
    """as_of: given (the Elastic form: the window's end), else
    replay_as_of(). lab_case: the folder whose export-meta.json says
    which channels the export held."""
    report = (run / "report.md").read_text()
    import triage
    verdict = triage._verdict(report)
    if verdict not in ("compromise", "attempted", "suspicious", "clean"):
        raise ValueError("no verdict")
    tools = dfir_reply.tool_text(run)
    as_of = as_of or replay_as_of(case, run, keys_dir)
    es = [json.loads(ln) for ln in (run / "agent-log.jsonl").read_text().splitlines()
          if ln.strip()]
    seg = es[max(i for i, e in enumerate(es) if e["kind"] == "start"):]
    t0 = datetime.fromisoformat(seg[0]["time"])
    t1 = datetime.fromisoformat(seg[-1]["time"])
    head = _head(run)
    calls = sum(1 for ln in (run / "model-log.jsonl").read_text().splitlines()
                if ln.strip() and "outcome" in json.loads(ln))
    findings = [_finding(i, an, row, tools)
                for i, (an, row) in enumerate(dfir_reply.finding_rows(report), 1)]
    body = {
        "format": "secops-dfir-report/2", "id": "",
        "case": {"name": case, "evidence_sha256": evidence_sha},
        "run": {"commit": head["commit"], "core": core_of(head["commit"]),
                "model": head["model"].split("@")[0], "model_calls_used": calls,
                "tool_calls": sum(1 for e in seg if e["kind"] == "tool_call"),
                "time_s": round((t1 - t0).total_seconds(), 1)},
        "verdict": verdict,
        "verdict_set_by_code": "Verdict set by code" in report,
        "hosts": _hosts(report), "findings": findings,
        "not_checked": list(not_checked), "as_of": as_of, "problems": [],
    }
    prov = _provider(head["model"])
    if prov:
        body["run"]["provider"] = prov
    nc = _not_covered(lab_case)
    if nc:
        body["not_covered"] = nc
    body["id"] = "dfir-" + sha([case, as_of, verdict, [f["n"] for f in findings]])[:16]
    if len(canon(body)) > BODY_CAP:
        raise Internal("the body is over 1 MiB and the body-file mode is not built")
    return body


def default_sweep():
    """A callable(text) -> 1 on a hit, 0 on none, from the batch
    sweep's own command (tests/sweep_sent.py: exit 0 none, 1 found,
    2 cannot run). Cannot see raises, and the reply is refused."""
    def look(text):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "reply.json"
            f.write_text(text)
            r = subprocess.run([sys.executable, "-I", str(ROOT / "tests" / "sweep_sent.py"),
                                str(f)], capture_output=True, text=True)
        if r.returncode not in (0, 1):
            raise RuntimeError("the sweep cannot run")
        return r.returncode
    return look


def _stopped():
    import llm
    return llm.stopped()


def _created(created):
    """The reply's time: as given, else now; UTC text or ValueError."""
    if created is None:
        created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not (isinstance(created, str) and UTC_RE.match(created)):
        raise ValueError("created is not a UTC time, YYYY-MM-DDTHH:MM:SSZ")
    return created


def _locate(req, cases_dir, lab_dir, known, stopped, run, keys_dir):
    """(case, index sha256, lab folder, run folder), or a Stop."""
    if (stopped or _stopped)():
        raise Stop("refused", "rule_refused")
    case, ref, idx_sha = check_request(req)
    if case not in (known_cases(keys_dir) if known is None else known):
        raise Stop("refused", "not_in_scope")
    idx = Path(lab_dir) / ref
    if not idx.is_file() or hashlib.sha256(idx.read_bytes()).hexdigest() != idx_sha:
        raise Stop("error", "source_missing")
    folder = latest_run(cases_dir, case) if run is None else _named_run(cases_dir, case, run)
    if folder is None:
        raise Stop("error", "source_missing")
    if not all((folder / f).is_file() for f in RUN_FILES):
        raise Stop("error", "internal")
    return case, idx_sha, Path(lab_dir) / case, folder


def check_elastic_request(req):
    """(case, spec, window end) of a good Elastic-form request: the
    deep_dive head, the case question, and one evidence ref, the
    alert's window as DFIR's spec (kind event). Else Stop(refused,
    bad_request)."""
    bad = Stop("refused", "bad_request")
    try:
        m = QUESTION.match(req.get("question") or "")
        ev = req.get("evidence")
        one = ev[0] if isinstance(ev, list) and len(ev) == 1 else {}
        sm = (SPEC_RE.match(one.get("ref") or "")
              if isinstance(one, dict) and one.get("kind") == "event"
              and set(one) == {"kind", "ref"} else None)
        body = {k: v for k, v in req.items() if k not in MUTABLE}
        if not (_head_ok(req) and m and sm and req.get("body_sha256") == sha(body)
                and _time(sm.group(1)) < _time(sm.group(2))):
            raise bad
    except (AttributeError, TypeError, KeyError):
        raise bad
    return m.group(1), one["ref"], sm.group(2)


ELASTIC_RUN_FILES = ("report.md", "agent-log.jsonl", "recording.jsonl",
                     "model-log.jsonl")


def _locate_elastic(req, run, stopped):
    """(case, spec, export folder, window end) for an Elastic run, or a
    Stop. The run must be of the request's window and Elastic-only by
    its own record (elastic_only)."""
    import elastic_only
    if (stopped or _stopped)():
        raise Stop("refused", "rule_refused")
    case, spec, end = check_elastic_request(req)
    run = Path(run)
    if not all((run / f).is_file() for f in ELASTIC_RUN_FILES):
        raise Stop("error", "internal")
    es = [json.loads(ln) for ln in (run / "agent-log.jsonl").read_text().splitlines()
          if ln.strip()]
    ex = [e for e in es if e.get("kind") == "elastic_export"]
    if not ex or ex[-1].get("spec") != spec:
        raise Stop("error", "source_missing")
    if elastic_only.problems(run):
        raise Internal("the run is not Elastic-only")
    return case, spec, Path(str(ex[-1].get("out"))).expanduser(), end


def build_reply_elastic(req, run, *, created=None, stopped=None, sweep=None,
                        core_of=None, why=None, counts=None):
    """The secops-reply/1 for a deep_dive answered by an Elastic-only
    run in the folder `run` (elastic_run's), not a stored case run.
    The body is secops-dfir-report/2 as it is: case.evidence_sha256 is
    the sha256 of the window's spec, as_of the window's end. The rest
    as build_reply."""
    def make():
        case, spec, export, end = _locate_elastic(req, run, stopped)
        body = build_body(Path(run), case, hashlib.sha256(spec.encode()).hexdigest(),
                          export, core_of or _core_of_commit,
                          as_of=elastic_as_of(run) or end,
                          not_checked=ELASTIC_NOT_CHECKED)
        return Path(run), body
    return _reply(req, created, make, sweep, why, counts)


def _check_as_of(as_of, created):
    """A reply cannot know the future: its as_of may not be
    after its created. Internal, a plain reason."""
    if _time(as_of) > _time(created):
        raise Internal("the reply's as_of is after its created")


def build_reply(req, *, cases_dir, lab_dir, created=None, known=None, stopped=None,
                sweep=None, core_of=None, run=None, why=None, counts=None,
                keys_dir=None):
    """The secops-reply/1 for one deep_dive request. ValueError when
    the request has no usable id, incident or body_sha256: no envelope
    can name it. run: the name of a stored run folder of the case, in
    place of its latest. created: the reply's time as UTC text, else
    now; given, the same inputs give the same bytes. why: a list that
    gets one plain sentence, no value, when the reply is error internal.
    counts: a dict that gets numbering(findings) for a reply with a
    body. keys_dir: the folder of the keys (default tests/cases)."""
    def make():
        case, idx_sha, lab_case, folder = _locate(req, cases_dir, lab_dir, known,
                                                  stopped, run, keys_dir)
        return folder, build_body(folder, case, idx_sha, lab_case,
                                  core_of or _core_of_commit, keys_dir)
    return _reply(req, created, make, sweep, why, counts)


def _reply(req, created, make, sweep, why, counts):
    """The envelope around make() -> (run folder, body), or a Stop."""
    created = _created(created)
    rid, inc, rsha = (req.get("id"), req.get("incident"), req.get("body_sha256"))
    if not (isinstance(rid, str) and ID_RE.match(rid) and isinstance(inc, str)
            and ID_RE.match(inc) and isinstance(rsha, str)
            and re.fullmatch(r"[0-9a-f]{64}", rsha)):
        raise ValueError("the request has no usable id, incident or body_sha256")
    env = {"format": "secops-reply/1", "agent": "dfir-agent",
           "request": {"id": rid, "body_sha256": rsha}, "incident": inc,
           "status": "ok", "reason": None, "as_of": created, "created": created,
           "references": [], "body_format": None, "body": None}

    def done(status, reason):
        env.update(status=status, reason=reason, as_of=created, references=[],
                   body_format=None, body=None)
        return env

    try:
        folder, body = make()
        _check_as_of(body["as_of"], created)
        if counts is not None:
            counts.update(numbering(body["findings"]))
        gap = bool(body.get("not_covered"))
        env.update(status="not_covered" if gap else "ok",
                   reason="source_missing" if gap else None, as_of=body["as_of"],
                   references=[{"kind": "file", "ref": f"{folder.name}/{f}",
                                "sha256": hashlib.sha256((folder / f).read_bytes()).hexdigest()}
                               for f in ("report.md", "agent-log.jsonl")],
                   body_format="secops-dfir-report/2", body=body)
        try:
            hit = (sweep or default_sweep())(json.dumps(env, sort_keys=True))
        except Exception:
            hit = 1
        return done("refused", "rule_refused") if hit else env
    except Stop as s:
        return done(s.status, s.reason)
    except Exception as x:
        if why is not None:
            why.append(str(x) if isinstance(x, Internal) else
                       f"internal: {type(x).__name__} while building the reply")
        return done("error", "internal")


def as_of_main(argv):
    """python3 -I -m dfir_wrap --as-of CASE RUN_DIR [--keys DIR]: print
    the replay's as_of, the time and nothing else; exit 2 and a plain
    reason on stderr when there is none."""
    import argparse
    ap = argparse.ArgumentParser(prog="dfir_wrap --as-of")
    ap.add_argument("case")
    ap.add_argument("run_dir")
    ap.add_argument("--keys")
    a = ap.parse_args(argv)
    try:
        print(replay_as_of(a.case, a.run_dir, a.keys))
    except Internal as x:
        print(str(x), file=sys.stderr)
        return 2
    return 0


def latest_run_main(argv):
    """python3 -I -m dfir_wrap --latest-run CASE [--cases DIR]: print the
    folder name of the stored run a reply build would choose, by the same
    latest_run(), and nothing else; exit 2 and a plain reason on stderr
    when there is none."""
    import argparse
    ap = argparse.ArgumentParser(prog="dfir_wrap --latest-run")
    ap.add_argument("case")
    ap.add_argument("--cases", default=str(Path.home() / "cases"))
    a = ap.parse_args(argv)
    run = None
    if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", a.case) and Path(a.cases).is_dir():
        run = latest_run(a.cases, a.case)
    if run is None:
        print("no stored run of that case", file=sys.stderr)
        return 2
    print(run.name)
    return 0


def main(argv):
    import argparse
    if argv and argv[0] == "--as-of":
        return as_of_main(argv[1:])
    if argv and argv[0] == "--latest-run":
        return latest_run_main(argv[1:])
    ap = argparse.ArgumentParser(description="DFIR reply wrapper, replay mode")
    ap.add_argument("request")
    ap.add_argument("reply")
    ap.add_argument("--cases", default=str(Path.home() / "cases"))
    ap.add_argument("--lab", default=str(Path.home() / "lab"))
    ap.add_argument("--created")
    ap.add_argument("--run")
    ap.add_argument("--keys")
    ap.add_argument("--elastic-run", help="an Elastic-only run's folder "
                    "(elastic_run's); the request's evidence is its window")
    a = ap.parse_args(argv)
    why, counts = [], {}
    req = json.loads(Path(a.request).read_text())
    if a.elastic_run:
        reply = build_reply_elastic(req, Path(a.elastic_run), created=a.created,
                                    why=why, counts=counts)
    else:
        reply = build_reply(req, cases_dir=Path(a.cases), lab_dir=Path(a.lab),
                            created=a.created, run=a.run, why=why, counts=counts,
                            keys_dir=a.keys)
    Path(a.reply).write_text(json.dumps(reply, indent=1, sort_keys=True) + "\n")
    print(reply["status"], reply["reason"])
    if counts and reply["body"] is not None:
        print("agent_n: " + " ".join(f"{k} {v}" for k, v in counts.items()))
    for line in why:
        print(line, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
