"""backtest: a package's converted query over all the history in the
profile's index, read-only, before the rule is proposed.

  python -I -m detection_agent.backtest <package-dir> [from] [to]"""
import csv
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from secops_agent_core import __version__ as core_version
from secops_agent_core.elastic import check_window, flat_get, parse_time
from secops_agent_core.errors import ToolError

from . import config, convert
from .run_rule import Runner, commit, rule_id

FIELDS = ["@timestamp", "host.name", "user.name", "event.code",
          "process.executable", "registry.path",
          "registry.data.strings"]


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def exclusions(path=None, sha256=None):
    """[(host, start, end)] from the exclusion list, after its
    sha256 is checked."""
    path = Path(path or config.BACKTEST_EXCLUDE)
    want = sha256 or config.BACKTEST_EXCLUDE_SHA256
    got = hashlib.sha256(path.read_bytes()).hexdigest()
    if got != want:
        raise ToolError(f"{path.name}: sha256 {got[:12]}... is not the "
                        f"pinned {want[:12]}...: the list changed; "
                        "re-pin it in config before backtesting")
    out = []
    with open(path, newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            a, b = parse_time(row["start"]), parse_time(row["end"])
            if not a or not b or b <= a:
                raise ToolError(f"{path.name}: bad window {row}")
            out.append((row["host"], row["start"], row["end"]))
    return out


def own_windows():
    """[(case, kind, host, from, to)] from the agent's own keys,
    superseded ones too: they name lab runs as well."""
    out = []
    for sub in ("cases", "gaps", "cases/superseded",
                "gaps/superseded"):
        for p in sorted((config.EVALS / sub).glob("*.json")):
            c = json.load(open(p))
            w = c.get("window") or {}
            if c.get("host") and w.get("from") and w.get("to"):
                out.append((c["case"], c.get("kind") or "gap",
                            c["host"], w["from"], w["to"]))
    return out


def chunks(a, b):
    """Windows of at most MAX_WINDOW_DAYS covering [a, b)."""
    step = timedelta(days=config.MAX_WINDOW_DAYS)
    while a < b:
        e = min(a + step, b)
        yield iso(a), iso(e)
        a = e


def body(query, frm, to, excl):
    return {
        "size": config.MAX_ROWS,
        "track_total_hits": True,
        "_source": FIELDS,
        "query": {"bool": {
            "filter": [
                {"query_string": {"query": query}},
                {"range": {"@timestamp": {"gte": frm, "lt": to}}}],
            "must_not": [
                {"prefix": {"data_stream.dataset": "elastic_agent"}}]
            + [{"range": {"@timestamp": {"gte": s, "lte": e}}}
               for _, s, e in excl]}},
        "sort": [{"@timestamp": "asc"}]}


def first_event(runner, datasets):
    """Midnight UTC of the first event of the rule's own data
    sources: days before that source existed are not quiet days."""
    res = runner.c.call(
        "POST", f"/{runner.index}/_search",
        {"size": 0, "query": {"terms": {"data_stream.dataset":
                                        datasets}},
         "aggs": {"m": {"min": {"field": "@timestamp"}}}},
        f"{config.AGENT}/backtest/first-event")
    s = res["aggregations"]["m"].get("value_as_string")
    if not s:
        raise ToolError(f"{runner.index} holds no {datasets} events")
    return datetime.fromisoformat(s.replace("Z", "+00:00")).replace(
        hour=0, minute=0, second=0, microsecond=0)


def in_window(ts, frm, to):
    t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return parse_time(frm) <= t <= parse_time(to)


def label(row, own):
    for case, kind, host, frm, to in own:
        if row["host.name"] == host and in_window(row["@timestamp"],
                                                  frm, to):
            return f"{case} ({kind})"
    return "outside"


def summarise(rows, frm, to):
    a = parse_time(frm).date()
    b = (parse_time(to) - timedelta(microseconds=1)).date()
    days = {}
    d = a
    while d <= b:
        days[d.isoformat()] = 0
        d += timedelta(days=1)
    for r in rows:
        days[r["@timestamp"][:10]] += 1
    n = len(days)
    outside = [r for r in rows if r["label"] == "outside"]
    by_proc = Counter((r["host.name"], r["process.executable"],
                       r["label"]) for r in rows)
    return {
        "days": n,
        "alerts": len(rows),
        "alerts_outside_runs": len(outside),
        "per_day_mean": round(len(rows) / n, 3) if n else 0,
        "per_day_max": max(days.values()) if days else 0,
        "per_day_mean_outside_runs":
            round(len(outside) / n, 3) if n else 0,
        "per_day": days,
        "by_host": dict(Counter(r["host.name"] for r in rows)),
        "by_label": dict(Counter(r["label"] for r in rows)),
        "by_host_process": [
            {"host": h, "process": p, "label": lab, "alerts": c}
            for (h, p, lab), c in sorted(by_proc.items())]}


def run(pkg, frm=None, to=None, runner=None, excl_path=None,
        excl_sha=None):
    pkg = Path(pkg)
    query = convert.write(pkg)
    rid = rule_id(pkg)
    excl = exclusions(excl_path, excl_sha)
    runner = runner or Runner()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    meta = json.loads((pkg / "package.json").read_text())
    ds = sorted({d["dataset"] for d in meta["data_sources"]})
    a = parse_time(frm) if frm else first_event(runner, ds)
    b = parse_time(to) if to else now
    tag = f"{config.AGENT}/{rid}/backtest"
    own = own_windows()
    rows = []
    for cf, ct in chunks(a, b):
        check_window({"from": cf, "to": ct})
        res = runner.c.call("POST", f"/{runner.index}/_search",
                            body(query, cf, ct, excl), tag)
        total = res["hits"]["total"]["value"]
        if total > len(res["hits"]["hits"]):
            raise ToolError(f"backtest {cf}..{ct}: {total} hits, over "
                            f"the cap of {config.MAX_ROWS}: the rule is "
                            "far too noisy to propose")
        for h in res["hits"]["hits"]:
            r = {f: flat_get(h["_source"], f) for f in FIELDS}
            r["_id"] = h["_id"]
            if any(in_window(r["@timestamp"], s, e) for _, s, e in excl):
                raise ToolError("an excluded window's event came back: "
                                "stopping before it is stored")
            r["label"] = label(r, own)
            rows.append(r)
    at = iso(now)
    ld = config.LOG / rid
    ld.mkdir(parents=True, exist_ok=True)
    rows_file = f"backtest-{at.replace(':', '')}.jsonl"
    text = "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)
    (ld / rows_file).write_text(text)
    out = {"at": at, "from": iso(a), "to": iso(b), "index": runner.index,
           "backend": convert.backend(), "opaque_id": tag,
           "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
           "rows_file": rows_file,
           "rows_sha256": hashlib.sha256(text.encode()).hexdigest(),
           "excluded": {"file": "~/lab/evals/backtest-exclude.tsv",
                        "sha256": hashlib.sha256(Path(
                            excl_path or config.BACKTEST_EXCLUDE
                        ).read_bytes()).hexdigest(),
                        "windows": len(excl), "scope": "all hosts"},
           "commits": {"package": commit(pkg),
                       "detection_agent": commit(config.REPO),
                       "core": core_version}}
    out.update(summarise(rows, iso(a), iso(b)))
    d = pkg / "results"
    d.mkdir(exist_ok=True)
    (d / "backtest.json").write_text(
        json.dumps(out, indent=1, sort_keys=True) + "\n")
    return out, rows


if __name__ == "__main__":
    o, rows = run(*sys.argv[1:4])
    print(f"{o['from']} .. {o['to']}: {o['alerts']} alerts over "
          f"{o['days']} days ({o['per_day_mean']}/day, max "
          f"{o['per_day_max']}); {o['alerts_outside_runs']} outside "
          "the agent's own runs")
    for g in o["by_host_process"]:
        print(f"  {g['alerts']:4} {g['host']:10} {g['label']:28} "
              f"{g['process']}")
