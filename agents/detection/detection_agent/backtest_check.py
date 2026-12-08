"""The backtest step of the gate, offline.

  python -I -m detection_agent.backtest_check <package-dir>"""
import hashlib
import json
import sys
from pathlib import Path

from secops_agent_core.errors import ToolError

from . import backtest, config, stored
from .run_rule import rule_id

D4_CAP_PER_DAY = 1.0


def _rows(path):
    text = Path(path).read_text()
    return (hashlib.sha256(text.encode()).hexdigest(),
            [json.loads(line) for line in text.splitlines() if line])


def _rows_problems(res, rows, excl):
    out = []
    inside = [r for r in rows if any(
        backtest.in_window(r["@timestamp"], s, e)
        for _, s, e in excl)]
    if inside:
        out.append(f"backtest: {len(inside)} stored rows lie in an "
                   "excluded window")
    if len(rows) != res.get("alerts"):
        out.append(f"backtest: {res.get('alerts')} alerts in the "
                   f"result, {len(rows)} stored rows")
        return out
    early = [r for r in rows if not backtest.in_window(
        r["@timestamp"], res["from"], res["to"])]
    if early:
        out.append(f"backtest: {len(early)} stored rows lie outside the "
                   "window the result names")
        return out
    got = backtest.summarise(rows, res["from"], res["to"])
    for k in ("days", "per_day", "by_host", "per_day_max"):
        if got[k] != res.get(k):
            out.append(f"backtest: {k} in the result is not what the "
                       "stored rows give")
    return out


def check(pkg, rows_dir=None, excl_path=None, enforce_cap=False):
    """-> list of problems; empty is a pass."""
    pkg = Path(pkg)
    rid = rule_id(pkg)
    res = stored.load(pkg, "backtest")
    if res is None:
        return ["backtest: no stored result: run the backtest"]
    if not str(res.get("opaque_id", "")).endswith(f"/{rid}/backtest"):
        return ["backtest: the result is for another rule"]
    if res.get("query_sha256") != stored.query_sha256(pkg):
        return ["backtest: stale, run at an older converted query: "
                "run the backtest again"]
    try:
        excl = backtest.exclusions(excl_path)
    except ToolError as e:
        return [f"backtest: {e}"]
    problems = []
    ex = res.get("excluded", {})
    if ex.get("sha256") != config.BACKTEST_EXCLUDE_SHA256:
        problems.append("backtest: run with another exclusion list than "
                        "the pinned one: run the backtest again")
    if ex.get("windows") != len(excl):
        problems.append(f"backtest: the result took out "
                        f"{ex.get('windows')} windows, the list has "
                        f"{len(excl)}")
    name = res.get("rows_file")
    if not name:
        return problems + ["backtest: the rows are not stored (no "
                           "rows_file), so the result cannot be "
                           "re-checked: run the backtest again"]
    path = Path(rows_dir or config.LOG / rid) / name
    if not path.exists():
        return problems + [f"backtest: stored rows {name} are missing"]
    sha, rows = _rows(path)
    if sha != res.get("rows_sha256"):
        return problems + [f"backtest: {name} is not the rows the "
                           "result names (sha256 differs)"]
    problems += _rows_problems(res, rows, excl)
    rate = res.get("per_day_mean_outside_runs", 0)
    if enforce_cap and rate > D4_CAP_PER_DAY:
        problems.append(f"backtest: {rate} alerts a day between runs, "
                        f"over the cap of {D4_CAP_PER_DAY}")
    return problems


def report(pkg):
    """Lines for the pull request: the volume and its classes."""
    res = stored.load(pkg, "backtest")
    if res is None:
        return ["backtest: no result"]
    lines = [f"backtest {res['from']} .. {res['to']}: {res['alerts']} "
             f"alerts over {res['days']} days ({res['per_day_mean']} a "
             f"day, max {res['per_day_max']}); "
             f"{res['alerts_outside_runs']} outside the agent's own "
             f"runs ({res['per_day_mean_outside_runs']} a day); the "
             f"cap of {D4_CAP_PER_DAY} a day is not enforced"]
    lines += [f"  {n:4} {label}" for label, n in sorted(
        res.get("by_label", {}).items(), key=lambda kv: -kv[1])]
    return lines


if __name__ == "__main__":
    for line in report(sys.argv[1]):
        print(line)
    probs = check(sys.argv[1])
    for p in probs:
        print("  ", p)
    print("PASS" if not probs else f"FAIL: {len(probs)} problems")
    sys.exit(1 if probs else 0)
