"""The live track's facts for the report: whether a run is live, by its
own system/run_started line, with its operation, host and report/writing
time; and appendix I's note on its two clocks. Read from the run's own
events; no model reads them."""
import json
from pathlib import Path


def live_facts(out):
    """{operation, host, launched, writing} when the run is on the live
    track (its own system/run_started line says so, in the events file
    beside OUT): the live operation as its launched line names it, and the
    report/writing line's time. None for any other run, or with no events."""
    try:
        lines = (Path(out).parent / "events.jsonl").read_text(encoding="utf-8").splitlines()
        ev = [json.loads(x) for x in lines if x.strip()]
    except (OSError, ValueError):
        return None
    pick = lambda st, k: [e for e in ev if isinstance(e, dict) and e.get("stage") == st  # noqa: E731
                          and e.get("kind") == k]
    if not any((e.get("f") or {}).get("track") == "live" for e in pick("system", "run_started")):
        return None
    la = (pick("attack", "launched") or [{}])[0]
    wr = pick("report", "writing")
    return {"operation": (la.get("f") or {}).get("run"), "host": (la.get("f") or {}).get("host"),
            "launched": la.get("at"), "writing": wr[-1].get("at") if wr else None}


def clock_note(live):
    """Appendix I's note on its two clocks: on a live run, the record's own
    clock and the real times of DFIR's events; else the replay's."""
    if live:
        return ("Two clocks, kept apart: the incident's entries carry the record's own clock "
                "(it starts at the alert's raised time and steps a second an entry, so the same "
                "inputs give the same record); DFIR's events carry their real times, from the "
                "live operation. They are not merged into one order.")
    return ("Two clocks, kept apart: the incident's entries carry the replay's times; DFIR's "
            "events carry the recording's own times, before the replay shifted them. They are "
            "not merged into one order.")
