"""`demo check`'s "Config paths" line: every path the
track's files name exists."""
import json
import os
from pathlib import Path

import commands

NAME = "Config paths"
BESIDE = ("intake", "hops")
SHOWN_MAX = 8


def _strings(x, where=""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _strings(v, f"{where}.{k}" if where else str(k))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from _strings(v, f"{where}[{i}]")
    elif isinstance(x, str):
        yield where, x


def _path(v, vals):
    """The absolute path a string names, or None: not a path, or one only
    known at run time."""
    try:
        v = commands.fill([v], vals)[0]
    except commands.CommandsError:
        return None
    if v.startswith("~/") or v == "~":
        v = os.path.expanduser(v)
    return Path(v) if v.startswith("/") else None


def missing(s, cmds):
    """(paths checked, [(file name, field)] for each that is not there)."""
    vals = commands.base_values(s.python)
    miss, queue, seen, n = [], [], set(), 0

    def look(fname, where, p):
        nonlocal n
        n += 1
        if not p.exists():
            miss.append((fname, where))
        elif p.suffix == ".json" and p.is_file():
            queue.append(p)

    for where, v in _strings(cmds):
        p = _path(v, vals)
        if p is not None:
            look(Path(s.commands).name, where, p)
    while queue:
        f = queue.pop(0)
        if f.resolve() in seen or f.resolve() == Path(s.commands).resolve():
            continue
        seen.add(f.resolve())
        try:
            d = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            miss.append((f.name, "(not readable as JSON)"))
            continue
        for where, v in _strings(d):
            p = _path(v, vals)
            if p is None and where in BESIDE and v.endswith(".json"):
                p = f.parent / v
            if p is not None:
                look(f.name, where, p)
    return n, miss


def check(s, cmds):
    """(name, ok, detail, shown) for demo check."""
    n, miss = missing(s, cmds)
    if not miss:
        return NAME, True, f"{n} present", []
    shown = [f"missing: {f} {w}" for f, w in miss[:SHOWN_MAX]]
    if len(miss) > SHOWN_MAX:
        shown.append(f"and {len(miss) - SHOWN_MAX} more")
    return NAME, False, f"{len(miss)} missing", shown
