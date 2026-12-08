"""What a DFIR run's own folder records about it, for the console's mode
line (the page's fields): the run's date from its folder
name, its cost as the provider billed each model call (cost_usd on each
outcome line of its model-log; every call must carry one, else no cost),
and its duration from its agent-log (the first entry's time to the
report's). A field the folder does not hold is left out. Numbers and
times only; no prompt, answer or result is read."""
import json
from datetime import datetime
from pathlib import Path

from .watch import STORED


def _lines(p):
    try:
        text = Path(p).read_text(encoding="utf-8")
    except OSError:
        return None
    out = []
    for ln in text.splitlines():
        try:
            d = json.loads(ln)
        except ValueError:
            return None
        if isinstance(d, dict):
            out.append(d)
    return out


def cost(folder):
    """The run's model cost in USD, or None: the sum of cost_usd over its
    model-log's outcome lines, when there is at least one and each has a
    number there."""
    lines = _lines(Path(folder) / "model-log.jsonl")
    outs = [d for d in lines or [] if d.get("event") == "outcome"]
    vals = [d.get("cost_usd") for d in outs]
    if not outs or not all(type(v) in (int, float) and v >= 0 for v in vals):
        return None
    return round(sum(vals), 6)


def duration_s(folder):
    """Seconds from the agent-log's first entry to its report, or None."""
    lines = _lines(Path(folder) / "agent-log.jsonl")
    times = [d.get("time") for d in lines or []]
    rep = [d.get("time") for d in lines or [] if d.get("kind") == "report"]
    try:
        t0 = datetime.fromisoformat(str(times[0]))
        t1 = datetime.fromisoformat(str(rep[-1]))
    except (IndexError, ValueError):
        return None
    return round((t1 - t0).total_seconds(), 1)


def of(folder):
    """{run_date, cost, duration_s}, each only where the folder holds it."""
    if folder is None or not Path(folder).is_dir():
        return {}
    f = {}
    m = STORED.match(Path(folder).name)
    if m:
        f["run_date"] = f"{m[1]}-{m[2]}-{m[3]} {m[4]}:{m[5]} UTC"
    c, d = cost(folder), duration_s(folder)
    if c is not None:
        f["cost"] = c
    if d is not None:
        f["duration_s"] = d
    return f
