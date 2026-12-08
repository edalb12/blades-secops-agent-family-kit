"""Conversion parity: does the backend query select exactly the
events the Sigma rule describes?

  python -I -m detection_agent.parity <package-dir> <candidates> [from] [to]"""
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from secops_agent_core.elastic import parse_time
from secops_agent_core.errors import ToolError

from . import backtest, config, convert, sigma_ref
from .pipeline import lab_windows
from .run_rule import Runner, commit, rule_id


def stock_query(pkg):
    text = (pkg / "rule.yml").read_text(encoding="utf-8")
    rule = SigmaCollection.from_yaml(text).rules[0]
    return LuceneBackend(lab_windows()).convert_rule(rule)[0]


def days(a, b):
    while a < b:
        e = min(a + timedelta(days=1), b)
        yield backtest.iso(a), backtest.iso(e)
        a = e


def fetch(runner, query, frm, to, excl, tag, fields):
    body = backtest.body(query, frm, to, excl)
    body["_source"] = sigma_ref.source_fields(fields)
    res = runner.c.call("POST", f"/{runner.index}/_search", body, tag)
    total = res["hits"]["total"]["value"]
    if total > len(res["hits"]["hits"]):
        raise ToolError(f"{frm}: {total} rows, over the cap of "
                        f"{config.MAX_ROWS}: narrow the candidates")
    return {h["_id"]: {f: sigma_ref.field_value(h["_source"], f) for f in fields}
            for h in res["hits"]["hits"]}


def compare(rule, cand, ours, theirs):
    """The Sigma reading of the rule over the candidates against the
    converted and the stock queries' hits (sets of _ids).
    -> (result counts, set of _ids the Sigma reading selects)."""
    ref = {i for i, row in cand.items() if sigma_ref.match(rule, row)}
    out = {"candidates": len(cand), "sigma": len(ref),
           "converted": len(ours), "stock": len(theirs),
           "converted_not_in_candidates": sorted(ours - set(cand)),
           "converted_only": sorted(ours - ref),
           "sigma_only": sorted(ref - ours),
           "stock_missed": sorted(ref - theirs),
           "stock_extra": sorted(theirs - ref)}
    out["parity"] = (not out["converted_only"] and not out["sigma_only"]
                     and not out["converted_not_in_candidates"])
    return out, ref


def store_rows(rid, cand, ours, theirs, at):
    """The candidate rows with each query's verdict, one JSON line
    each, in the agent's run folder (never in git). The gate
    re-reads them offline. -> (file name, sha256)."""
    d = config.LOG / rid
    d.mkdir(parents=True, exist_ok=True)
    name = f"parity-{at.replace(':', '')}.jsonl"
    text = "".join(
        json.dumps({"_id": i, "row": cand[i], "converted": i in ours,
                    "stock": i in theirs}, sort_keys=True) + "\n"
        for i in sorted(cand))
    (d / name).write_text(text)
    return name, hashlib.sha256(text.encode()).hexdigest()


def run(pkg, candidates, frm=None, to=None, runner=None, store=False):
    pkg = Path(pkg)
    rid = rule_id(pkg)
    rule = sigma_ref.load(pkg, lab_windows())
    fields = sorted({c.field for c in _fields(rule)}
                    | {"@timestamp", "host.name"})
    query, stock = convert.convert(pkg), stock_query(pkg)
    excl = backtest.exclusions()
    runner = runner or Runner()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    a = parse_time(frm) if frm else parse_time("2026-11-06T00:00:00Z")
    b = parse_time(to) if to else now
    tag = f"{config.AGENT}/{rid}/parity"
    cand, ours, theirs = {}, set(), set()
    for df, dt in days(a, b):
        cand.update(fetch(runner, candidates, df, dt, excl, tag, fields))
        ours |= set(fetch(runner, query, df, dt, excl, tag, ["@timestamp"]))
        theirs |= set(fetch(runner, stock, df, dt, excl, tag,
                            ["@timestamp"]))
    out, ref = compare(rule, cand, ours, theirs)
    if store:
        at = backtest.iso(now)
        name, sha = store_rows(rid, cand, ours, theirs, at)
        meta = dict(out, at=at, **{"from": backtest.iso(a),
                                   "to": backtest.iso(b)})
        meta.update(
            backend=convert.backend(), candidates_query=candidates,
            query_sha256=hashlib.sha256(query.encode()).hexdigest(),
            excluded_sha256=config.BACKTEST_EXCLUDE_SHA256,
            rows_file=name, rows_sha256=sha, rule=rid,
            commits={"package": commit(pkg),
                     "detection_agent": commit(config.REPO)})
        d = pkg / "results"
        d.mkdir(exist_ok=True)
        (d / "parity.json").write_text(
            json.dumps(meta, indent=1, sort_keys=True) + "\n")
    return out, {i: cand[i] for i in (ref ^ theirs) & set(cand)}


def _fields(rule):
    from sigma.conditions import ConditionFieldEqualsValueExpression

    def walk(n):
        if isinstance(n, ConditionFieldEqualsValueExpression):
            yield n
        for a in getattr(n, "args", []) or []:
            yield from walk(a)
    for c in rule.detection.parsed_condition:
        yield from walk(c.parsed)


if __name__ == "__main__":
    o, diff = run(sys.argv[1], sys.argv[2], *sys.argv[3:5], store=True)
    for k in ("candidates", "sigma", "converted", "stock", "parity"):
        print(f"{k:12} {o[k]}")
    for k in ("converted_only", "sigma_only", "stock_missed",
              "stock_extra"):
        print(f"{k:20} {len(o[k])}")
