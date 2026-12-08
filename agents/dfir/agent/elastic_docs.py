"""The Elastic documents behind an Elastic-only run's findings.

  python3 -I -m elastic_docs RUN_DIR"""
import json
import re
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import dfir_reply

FORMAT = "dfir-docs/1"


def docs_dir(out):
    """The sidecar folder for an export folder: beside it."""
    out = Path(out)
    return out.with_name(out.name + ".docs")


def export_window(export, out, fresh):
    """(export-meta, cached) for triage._from_elastic: the cached export
    when it and its sidecar are there and the window names no "now",
    else both removed and export(docs_dir) run again. The sidecar is
    kept beside the export, never in it."""
    out = Path(out)
    docs = docs_dir(out)
    if not fresh and (out / "export-meta.json").exists() and docs.is_dir():
        return json.loads((out / "export-meta.json").read_text()), True
    for d in (out, docs):
        if d.exists():
            shutil.rmtree(d)
    return export(docs), False


def _last_export(run):
    es = [json.loads(x) for x in (Path(run) / "agent-log.jsonl").read_text()
          .splitlines() if x.strip()]
    ex = [e for e in es if e.get("kind") == "elastic_export"]
    return ex[-1] if ex else None


def _export_of(run):
    ex = _last_export(run)
    return Path(str(ex["out"])).expanduser() if ex else None


SPEC = re.compile(r"@(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)"
                  r"\.\.(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z)")
CLOCK = re.compile(r"(?<![\d:T-])(\d\d):(\d\d):(\d\d)(?![\d:])")


def _window(run, by=None):
    """(from, to), as datetimes, in which a cell's clock time is read:
    the run's window when it is on the events' own time; when it is on
    event.ingested (`@ingested`), the span of the exported events' own
    times (a restored host's clock need not be the receive time). None
    when neither is known."""
    ex = _last_export(run)
    spec = str(ex.get("spec") or "") if ex else ""
    f = lambda t: datetime.fromisoformat(t.replace(" ", "T").replace("Z", "") + "+00:00")
    if spec.endswith("@ingested"):
        ts = sorted(t for h in (by or {}).values() for t in h)
        return (f(ts[0]), f(ts[-1])) if ts else None
    m = SPEC.search(spec)
    return (f(m.group(1)), f(m.group(2))) if m else None


def clock_times(cell, window):
    """Each HH:MM:SS in the cell that is not part of a full time, as
    the one datetime in the window with that clock time: none when the
    window holds it twice or not at all."""
    if window is None:
        return set()
    a, b = window
    out = set()
    for m in CLOCK.finditer(cell):
        h, mi, se = map(int, m.groups())
        if h > 23 or mi > 59 or se > 59:
            continue
        hits = []
        day = a.date()
        while day <= b.date():
            t = datetime(day.year, day.month, day.day, h, mi, se, tzinfo=timezone.utc)
            if a <= t <= b:
                hits.append(t)
            day += timedelta(days=1)
        if len(hits) == 1:
            out.add(hits[0].strftime("%Y-%m-%d %H:%M:%S"))
    return out


def load(run):
    """{HOST: {"YYYY-MM-DD HH:MM:SS": [{_index, _id}]}} from the run's
    sidecar, or None when it has none."""
    out = _export_of(run)
    d = docs_dir(out) if out else None
    if d is None or not d.is_dir():
        return None
    by = {}
    for f in sorted(d.glob("*.docs.jsonl")):
        host = f.name[:-len(".docs.jsonl")]
        at = by.setdefault(host, {})
        for line in f.read_text().splitlines():
            if not line.strip():
                continue
            x = json.loads(line)
            t = str(x.get("time") or "")
            key = t[:10] + " " + t[11:19]
            at.setdefault(key, []).append({"_index": x["_index"], "_id": x["_id"]})
    return by


def _hosts_named(cell, hosts):
    named = [h for h in hosts if h.lower() in cell.lower()]
    return named or sorted(hosts)


def finding_docs(run):
    by = load(run)
    report = (Path(run) / "report.md").read_text()
    window = _window(run, by)
    out = []
    for n, row in dfir_reply.finding_rows(report):
        if dfir_reply.cite_cell(row) is None:
            continue
        cell = " | ".join(c for _, c in row)
        times = sorted(dfir_reply._times(cell) | clock_times(cell, window))
        if by is None:
            out.append({"n": n, "times": times, "docs": None,
                        "why": "the export kept no document IDs"})
            continue
        if not times:
            out.append({"n": n, "times": [], "docs": None,
                        "why": "no full time in the evidence cell"})
            continue
        docs = [d for h in _hosts_named(cell, by) for t in times
                for d in by[h].get(t, [])]
        if docs:
            out.append({"n": n, "times": times, "docs": docs})
        else:
            out.append({"n": n, "times": times, "docs": None,
                        "why": "no exported event at that second"})
    return out


def write(run):
    f = finding_docs(run)
    (Path(run) / "docs.json").write_text(json.dumps(
        {"format": FORMAT, "findings": f}, indent=1) + "\n")
    return f


def main(argv):
    if len(argv) != 1:
        sys.exit(__doc__)
    f = write(argv[0])
    print(f"docs.json: {len(f)} findings, "
          f"{sum(1 for x in f if x['docs'])} with documents, "
          f"{sum(len(x['docs'] or []) for x in f)} documents")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
