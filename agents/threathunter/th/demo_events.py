"""The run's hunt events, in the console's shape: hunt/request, one
hunt/step per step of the hunt, hunt/reply."""
import json
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from . import indicators as I

REQUEST_F = {"id", "to", "template", "indicators", "not_indicators",
             "account", "window", "hosts", "mode", "recorded", "model",
             "calls", "cost"}
STEP_F = {"n", "step", "text", "detail", "took_s"}
REPLY_F = {"id", "status", "hunt", "seen", "seen_counts", "not_seen",
           "no_data", "answer", "by_indicator", "as_of", "sha256"}
STEP_TEXT = {
    "select": "Took the request: the indicators, the hosts and the window",
    "research": "The model read up on what the indicators point to",
    "hypothesise": "The model wrote what a hit would mean and what would "
                   "rule it out",
    "data_check": "Checked which hosts sent events in the window",
    "plan": "Planned one exact search per indicator",
    "execute": "Searched every host for each indicator",
    "triage": "The model weighed each hit, and a second pass argued "
              "against it",
    "decide": "Code set the answer: where the indicators were seen",
    "act": "The model wrote the close-out",
    "escalated": "Handed the hits to a person",
    "closed": "Closed the hunt",
    "gap": "Stopped: the data in the window cannot answer it",
}
CODE_ONLY_TEXT = {
    "execute": "Searched every host for each indicator: exact searches by code",
    "decide": "Code set the answer: where each indicator was seen; no model graded "
              "the hits",
}
SHOWN_MAX = 10
SEEN_COUNTS = "how many of the hunt's {n} indicators the host's events show"
NOTHING_LEFT = ("No indicator left to hunt: DFIR's list held none that can "
                "identify the attack on another host. Nothing was hunted.")
SRC = "threathunter"
SWEEP_PYTHON = Path.home() / "lab" / "dfir-agent" / ".venv" / "bin" / "python3"
SWEEP_SCRIPT = Path.home() / "lab" / "dfir-agent" / "tests" / "sweep_sent.py"
SWEEP_TIMEOUT_S = 60
SWEEP_LINE = re.compile(r"^\s+(\S.*): (.+)$")


def _t(s):
    return datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")


def _left_out(xs):
    """[kind, shown, why in fixed words] for what the rule left out."""
    return [[x["kind"], I.shown(x), I.NOT_AN_INDICATOR[x["why"]]]
            for x in xs][:SHOWN_MAX]


def _request(rec, req, mode, refused=None):
    f = {"id": req["id"], "to": req["to"],
         "template": req["question_template"], "mode": mode}
    if refused is not None:
        f.update(indicators=[], not_indicators=_left_out(refused.not_indicators))
    if rec is None:
        return f
    sc, sp = rec["scope"], rec.get("spent") or {}
    inds = sc.get("indicators") or []
    f.update(
        indicators=[[i["kind"], I.shown(i)] for i in inds][:SHOWN_MAX],
        not_indicators=_left_out(sc.get("not_indicators") or []),
        account=next((i["value"] for i in inds if i["kind"] == "account"), None),
        window=[sc["window"]["from"], sc["window"]["to"]],
        hosts=len(sc["hosts"]), recorded=rec["created"],
        model=(None if sc.get("code_only") else (rec.get("model") or {}).get("name")),
        calls=sp.get("http_requests"), cost=sp.get("cost_usd"))
    return f


def _n(x):
    return len(x or [])


def _data_check(rec):
    dc = rec.get("data_check") or {}
    if "silent_hosts" not in dc:
        return None
    n, quiet = len(rec["scope"]["hosts"]), len(dc["silent_hosts"])
    return f"{n - quiet} of {n} hosts sent events; {quiet} sent none"


def _execute(rec):
    cf = rec.get("code_findings") or {}
    hit = [x for x in cf.get("indicators") or [] if x["hosts"]]
    return (f"{_n(rec.get('runs'))} searches; {len(hit)} indicators found on "
            f"{_n((cf.get('hosts') or {}).get('seen'))} hosts; "
            f"{_n(rec.get('pivots'))} sets of events fetched")


DETAIL = {
    "select": lambda r: (f"{_n(r['scope'].get('indicators'))} indicators, "
                         f"{len(r['scope']['hosts'])} hosts"),
    "data_check": _data_check,
    "plan": lambda r: f"{_n((r.get('plan') or {}).get('steps'))} exact searches",
    "execute": _execute,
    "triage": lambda r: f"{_n(r.get('leads'))} leads, each argued against",
    "decide": lambda r: I.where_counts((r.get("code_findings") or {}).get(
        "hosts") or {"seen": [], "not_seen": [], "no_data": []}),
}


def _steps(rec):
    out, steps = [], rec.get("steps") or []
    for n, s in enumerate(steps, 1):
        f = {"n": n, "step": s["step"], "text": (
            CODE_ONLY_TEXT.get(s["step"]) if rec["scope"].get("code_only") else None)
            or STEP_TEXT[s["step"]]}
        d = DETAIL[s["step"]](rec) if s["step"] in DETAIL else None
        if d:
            f["detail"] = d
        if n < len(steps):
            f["took_s"] = int((_t(steps[n]["at"]) - _t(s["at"])).total_seconds())
        out.append({"stage": "hunt", "kind": "step", "state": "done", "f": f})
    return out


def _reply(rep, sha256):
    f = {"id": rep["request"]["id"], "status": rep["status"],
         "as_of": rep["as_of"], "sha256": sha256}
    body = rep.get("body")
    if rep.get("reason") == "rule_refused":
        f.update(reason="rule_refused", answer=NOTHING_LEFT)
        return {"stage": "hunt", "kind": "reply", "state": "done", "f": f}
    if rep["status"] not in ("ok", "not_covered") or not isinstance(body, dict):
        f["reason"] = rep.get("reason")
        return {"stage": "hunt", "kind": "reply", "state": "failed", "f": f}
    cf = body.get("code_findings") or {}
    per = cf.get("indicators") or []
    hosts = {k: list((cf.get("hosts") or {}).get(k) or [])
             for k in ("seen", "not_seen", "no_data")}
    f.update(
        hunt=body.get("id"),
        seen=[[h, sum(1 for x in per if h in x["hosts"])] for h in hosts["seen"]],
        seen_counts=SEEN_COUNTS.format(n=len(per)),
        not_seen=hosts["not_seen"], no_data=hosts["no_data"],
        answer=I.where_seen(hosts),
        by_indicator=[[x["kind"], x["shown"], len(x["hosts"])] for x in per])
    return {"stage": "hunt", "kind": "reply", "state": "done", "f": f}


def events(rec, req, rep, sha256, *, mode="replay", refused=None):
    """[{stage, kind, state, f}] in order. rec: the recorded hunt's
    record (its steps and times are the recording's), or None when no
    hunt ran (a refused request). refused: the RuleRefused that left
    no indicator, when that is why."""
    out = [{"stage": "hunt", "kind": "request", "state": "running",
            "f": _request(rec, req, mode, refused)}]
    if rec is not None:
        out += _steps(rec)
    out.append(_reply(rep, sha256))
    return out


class SweepError(Exception):
    """The sweep could not run; what was asked is not known to be clean."""


class Sweeper:
    """DFIR's sweep as a command: look({name: text}) -> the names it
    flags. Exit 0 clean, 1 found, anything else (2: cannot run) or an
    output that does not name every file is a SweepError."""

    def __init__(self, python=SWEEP_PYTHON, script=SWEEP_SCRIPT):
        self.python, self.script = Path(python), Path(script)

    def look(self, texts):
        if not texts:
            return set()
        with tempfile.TemporaryDirectory(prefix="sweep-") as d:
            names = {}
            for i, (k, v) in enumerate(sorted(texts.items())):
                f = Path(d) / f"f{i:03d}.txt"
                f.write_text(v, encoding="utf-8")
                names[f.name] = k
            try:
                r = subprocess.run([str(self.python), "-I", str(self.script), d],
                                   capture_output=True, text=True,
                                   timeout=SWEEP_TIMEOUT_S, stdin=subprocess.DEVNULL)
            except (OSError, subprocess.TimeoutExpired):
                raise SweepError("the sweep did not run") from None
        if r.returncode not in (0, 1):
            raise SweepError(f"the sweep exited {r.returncode}")
        seen, hit = set(), set()
        for ln in r.stdout.splitlines():
            m = SWEEP_LINE.match(ln)
            if m and Path(m.group(1)).name in names:
                seen.add(Path(m.group(1)).name)
                if m.group(2).strip() != "0":
                    hit.add(names[Path(m.group(1)).name])
        if seen != set(names) or (r.returncode == 1) != bool(hit):
            raise SweepError("the sweep's output does not cover every field")
        return hit


def _strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, list):
        for x in v:
            yield from _strings(x)


def _utc_ms():
    t = datetime.now(timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def write(path, evs, *, sweep, clock=_utc_ms):
    """Append each event to path, swept; {written, dropped, unswept}."""
    out = {"written": 0, "dropped": 0, "unswept": 0}
    for e in evs:
        f = dict(e["f"])
        texts = {k: "\n".join(_strings(v)) for k, v in f.items()
                 if isinstance(v, (str, list))}
        try:
            hit = sweep.look(texts)
        except SweepError:
            out["unswept"] += 1
            continue
        if hit:
            f = {k: v for k, v in f.items() if k not in hit}
            f["dropped"] = len(hit)
            out["dropped"] += len(hit)
        out["written"] += 1
        line = {"at": clock(), "seq": out["written"], "stage": e["stage"],
                "kind": e["kind"], "state": e["state"], "src": SRC, "f": f}
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, ensure_ascii=False) + "\n")
            fh.flush()
    return out
