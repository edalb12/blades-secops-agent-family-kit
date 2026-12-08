#!/usr/bin/env python3
"""DFIR from an alert, Elastic only.

  python3 -I -m elastic_run --host H --from T0 --to T1 CASE
  python3 -I -m elastic_run --host H --alert-time T [--before M] [--after M] CASE
  python3 -I -m elastic_run ... --replay RECORDING CASE"""
import argparse
import json
import re
import runpy
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

AGENT = Path(__file__).resolve().parent
HOST = re.compile(r"^[a-z0-9][a-z0-9.-]{0,62}$")
TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$")
MAX_WINDOW = timedelta(hours=2)


def _t(s):
    if not TIME.match(s or ""):
        raise ValueError("a time is UTC ISO with a Z, "
                         "e.g. 2026-11-16T00:09:00Z")
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _iso(t):
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


FIELDS = {"@timestamp": "", "event.ingested": "@ingested"}


def spec(host, start, end, field="@timestamp"):
    """The elastic: spec for one host and a window; ValueError when
    the host is not one plain host name, the window is not a forward
    window of at most MAX_WINDOW, or field is not @timestamp (the
    event's own time) or event.ingested (when Elastic received it)."""
    if field not in FIELDS:
        raise ValueError("the window field is @timestamp or event.ingested")
    h = (host or "").lower()
    if not HOST.match(h):
        raise ValueError("one host name: letters, digits, dots, hyphens")
    a, b = _t(start), _t(end)
    if not a < b:
        raise ValueError("the window ends after it starts")
    if b - a > MAX_WINDOW:
        raise ValueError(f"the window is at most {MAX_WINDOW}")
    return f"elastic:{h}@{start}..{end}{FIELDS[field]}"


def window_field(s):
    """The field a spec's window is on, as triage.py reads it."""
    return parse(s)[3]


def around(alert_time, before=1, after=9):
    """(from, to): whole seconds, before and after minutes around the
    alert's source event's own time."""
    t = _t(alert_time).replace(microsecond=0)
    return (_iso(t - timedelta(minutes=before)),
            _iso(t + timedelta(minutes=after)))


def parse(s):
    """The spec as triage.py reads it (its own _elastic_spec)."""
    import triage
    return triage._elastic_spec(s)


def record_window(run_dir, s):
    """The run's own window, in its folder's case-window.json: from,
    to, field and the spec. llm.run_as_of reads it first, so the tape's
    header carries the run's as_of (the window's end)."""
    _, start, end, by = parse(s)
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "case-window.json").write_text(json.dumps(
        {"from": start, "to": end, "field": by, "spec": s}) + "\n")


def _run(evidence, case, replay=None):
    import llm
    player = None
    if replay:
        from secops_agent_core import tape
        player = tape.Player(replay)
        llm.make_client = lambda log_dir=None: llm.build(log_dir, tape=player)
    sys.argv = [str(AGENT / "triage.py"), evidence, case]
    code = 0
    try:
        runpy.run_path(str(AGENT / "triage.py"), run_name="__main__")
    except llm.ProviderLimiting as e:
        raise SystemExit(f"DFIR-Agent stopped: {e}") from None
    except SystemExit as e:
        code = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    if player is not None:
        player.finish()
        print(f"replay held: calls on tape {len(player.calls)}, "
              f"used {len(player.used)}")
    return code


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--host", required=True)
    p.add_argument("--from", dest="start")
    p.add_argument("--to", dest="end")
    p.add_argument("--alert-time")
    p.add_argument("--before", type=int, default=1)
    p.add_argument("--after", type=int, default=9)
    p.add_argument("--window-field", default="@timestamp",
                   choices=sorted(FIELDS))
    p.add_argument("--replay")
    p.add_argument("case")
    a = p.parse_args(argv)
    if bool(a.alert_time) == bool(a.start or a.end):
        p.error("give --from and --to, or --alert-time")
    start, end = (around(a.alert_time, a.before, a.after)
                  if a.alert_time else (a.start, a.end))
    try:
        ev = spec(a.host, start, end, a.window_field)
    except ValueError as e:
        p.error(str(e))
    if not re.match(r"^[\w.-]+$", a.case):
        p.error("a case name is letters, digits, dots, hyphens")
    print(f"evidence: {ev}", flush=True)
    run_dir = Path.home() / "cases" / a.case
    record_window(run_dir, ev)
    if a.replay:
        from secops_agent_core import tape
        try:
            code = _run(ev, a.case, a.replay)
        except tape.ReplayError as e:
            print(f"REPLAY FAILED: {e}")
            return 2
        shutil.copyfile(a.replay, run_dir / "recording.jsonl")
    else:
        code = _run(ev, a.case)
    import elastic_only
    bad = elastic_only.problems(run_dir, a.replay)
    print(f"triage exit {code}; Elastic-only: "
          f"{'yes' if not bad else 'NO: ' + '; '.join(bad)}")
    import elastic_gaps
    gaps_ok = True
    try:
        g = elastic_gaps.write(run_dir, a.host.lower(),
                               {"from": start, "to": end,
                                "field": a.window_field})
        print(f"gaps.json: {len(g['needs'])} needs, "
              f"{len(g['missing'])} missing, "
              f"{len(g['next_steps'])} next steps")
    except Exception as e:
        gaps_ok = False
        print(f"gaps.json not written: {type(e).__name__}")
    import elastic_docs
    try:
        f = elastic_docs.write(run_dir)
        print(f"docs.json: {len(f)} findings, "
              f"{sum(1 for x in f if x['docs'])} with documents")
    except Exception as e:
        gaps_ok = False
        print(f"docs.json not written: {type(e).__name__}")
    return 0 if code == 0 and not bad and gaps_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
