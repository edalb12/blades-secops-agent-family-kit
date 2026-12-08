"""Stable event IDs: one per event, derived from the evidence alone.

    python3 -I -m dfir_agent.event_ids EVIDENCE --out FILE
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

from dfir_agent import entry

FORMAT = "dfir-event-ids/1"
WIDTH = 16


class Collision(ValueError):
    """Two different refs share one ID."""


def event_id(ref, width=WIDTH):
    """The ID of one core ref."""
    return "ev-" + hashlib.sha256(ref.encode("utf-8")).hexdigest()[:width]


def _canonical(records):
    """(refs, problems) for Windows records, by the core's reader."""
    import core_pin  # noqa: F401
    from secops_agent_core.event import Problem
    from secops_agent_core.readers.sources import windows as win
    refs, problems = [], 0
    for r in records:
        ev = win.canonical(r)
        if isinstance(ev, Problem):
            problems += 1
        else:
            refs.append(ev.ref)
    return refs, problems


def ids_of(records):
    """(ID, ref) for each record that is an event, in record order."""
    refs, _ = _canonical(records)
    return [(event_id(ref), ref) for ref in refs]


def index_refs(refs, width=WIDTH):
    """The index of a list of refs: counts and ID -> ref, sorted."""
    ids = {}
    for ref in sorted(set(refs)):
        ids.setdefault(event_id(ref, width), []).append(ref)
    shared = [k for k, v in ids.items() if len(v) > 1]
    if shared:
        n = sum(len(ids[k]) for k in shared)
        raise Collision(f"{n} refs share {len(shared)} IDs at {width} hex")
    return {"format": FORMAT, "source": "windows", "width": width,
            "events": len(refs), "distinct": len(ids),
            "ids": {k: ids[k][0] for k in sorted(ids)}}


def index(records):
    """The index of Windows records."""
    refs, problems = _canonical(records)
    out = index_refs(refs)
    out["problems"] = problems
    return out


def dump(out):
    """The index's bytes: one form, so the same index is the same file."""
    return (json.dumps(out, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _args(argv):
    p = argparse.ArgumentParser(
        prog="python3 -I -m dfir_agent.event_ids",
        description="Write the stable event IDs of a case's Windows logs.")
    p.add_argument("evidence", help="an EVTX file, or a folder of EVTX or JSONL")
    p.add_argument("--out", required=True, help="the index file, outside the evidence")
    return p.parse_args(argv)


def _read(evidence):
    import core_pin  # noqa: F401
    from secops_agent_core.readers.sources import windows as win
    problems = []
    out = index(win.records(evidence, problems))
    out["problems"] += len(problems)
    return out


def _write(out_path, data):
    try:
        with open(out_path, "xb") as f:
            f.write(data)
    except FileExistsError:
        raise SystemExit(f"refused: {out_path.name} exists; an index is written once") from None


def main(argv=None):
    entry.require_own_checkout("event_ids")
    a = _args(argv)
    evidence, out_path = Path(a.evidence).resolve(), Path(a.out).resolve()
    if out_path.is_relative_to(evidence):
        raise SystemExit("refused: --out is inside the evidence; the index goes outside it")
    try:
        out = _read(evidence)
    except Collision as x:
        raise SystemExit(f"refused: {x}") from None
    data = dump(out)
    _write(out_path, data)
    print("events", out["events"], "distinct", out["distinct"], "problems", out["problems"],
          "sha256", hashlib.sha256(data).hexdigest())
    return 0


if __name__ == "__main__":
    sys.exit(main())
