#!/usr/bin/env python3
"""Is a stored run Elastic-only? The run is given the alert's window
and a read key for Elastic, nothing else, and its own record must
show it.

  python3 -I -m elastic_only RUN_DIR [RUN_DIR ...]"""
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ELASTIC_TOOLS = {"chainsaw_hunt", "get_detections", "auth_summary",
                 "decode_powershell", "elastic_search", "coverage_digest"}
LOOKUP = {"attack_lookup"}
ASKED = "at: "


def export_key(spec):
    """The export folder's name for a spec (triage._from_elastic)."""
    return hashlib.sha1(spec.encode()).hexdigest()[:12]


def _events(d):
    f = Path(d) / "agent-log.jsonl"
    if not f.exists():
        return None
    return [json.loads(x) for x in f.read_text().splitlines() if x.strip()]


def _first_ask(d, rec=None):
    """The text after "at: " in the first model request's first user
    message, or None. rec: the tape, when it is not in the run's
    folder (a replay's requests equal its recording's, call by call)."""
    f = Path(rec) if rec else Path(d) / "recording.jsonl"
    if not f.exists():
        return None
    for line in f.read_text().splitlines():
        e = json.loads(line) if line.strip() else {}
        if e.get("event") == "call" and e.get("kind") == "model":
            for m in (e.get("request") or {}).get("messages") or []:
                if m.get("role") == "user":
                    c = str(m.get("content") or "")
                    return c.split(ASKED, 1)[1] if ASKED in c else ""
            return ""
    return ""


def tools_called(events):
    return Counter(e.get("tool") for e in events
                   if e.get("kind") == "tool_call")


def problems(d, rec=None):
    out = []
    events = _events(d)
    ask = _first_ask(d, rec)
    if events is None:
        out.append("no agent-log.jsonl")
    if ask is None:
        out.append("no recording.jsonl")
    if out:
        return out
    if not ask.startswith("elastic:"):
        out.append("request names no Elastic window")
    exports = [e for e in events if e.get("kind") == "elastic_export"]
    if not exports:
        out.append("no elastic_export of the asked window")
    for ex in exports:
        p = Path(str(ex.get("out") or ""))
        if (p.name != export_key(str(ex.get("spec")))
                or p.parent.name != "elastic"):
            out.append("evidence is not this run's Elastic export")
            break
    for t in sorted(tools_called(events)):
        if t not in ELASTIC_TOOLS | LOOKUP:
            out.append(f"tool not Elastic: {t}")
    return out


def main(argv):
    if not argv:
        sys.exit(__doc__)
    bad = 0
    for d in argv:
        ev = _events(d) or []
        got = problems(d)
        calls = ", ".join(f"{t} {n}" for t, n in
                          sorted(tools_called(ev).items()))
        print(f"{Path(d).name}: {'ok' if not got else 'NOT Elastic-only'}"
              f"; tool calls: {calls or 'none'}")
        for p in got:
            print(f"  {p}")
        bad += bool(got)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
