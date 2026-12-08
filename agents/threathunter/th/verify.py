"""The evidence verifier: the core's
(secops_agent_core.verify: query log, citations re-opened at
the source, entities, techniques), with the hunter's own
rules as hooks:

  per lead   it meets a testable confirm criterion; it had a
             skeptic pass; its grade follows the grade rule;
             the skeptic's benign evidence cites what exists;
             above suspicious only with a second source; a
             name code re-spelled is the evidence's own
  record     the Sigma draft's shape and tags; the coverage
             numbers equal the stored coverage results; the
             statement is the one code renders; the data
             check ran before any template query
  fields     a citation that names a field: the quote is
             that field's stored value, as code copies it; a
             cited event is re-opened at the source and the
             field holds the same value there; a counted row
             fact is counted again at the source
             (ElasticSource.recount) and the field holds the
             same value. Older records carry no field and
             get none of these checks."""
import json

from secops_agent_core import mappings
from secops_agent_core import verify as _core

from secops_agent_core import guard

from .elastic import event_row
from .loop import (RANK, _evidence_text, cite_errors, cite_target,
                   coverage_statement, grade, quote_of, sigma_errors)
from .templates import flat_get

ECS_OF = {col: f for f, col in mappings.sample_cols().items()}


def _same(a, b):
    return json.dumps(a, sort_keys=True, default=str) == json.dumps(
        b, sort_keys=True, default=str)


def _live_value(store, o, live, field):
    """The field as the stored row was derived from the event:
    an events query's rows by event_row, a template's samples
    by SAMPLE_COLS."""
    e = store.entry(o["query_id"])
    if e["kind"] == "events":
        return event_row({"_id": o["event_id"], "_index": "",
                          "_source": live}).get(field)
    return flat_get(live, ECS_OF[field]) if field in ECS_OF else None


def _fields(store, l, check, source, cache):
    items = [(f"{l['id']} obs {j}", o)
             for j, o in enumerate(l.get("observations", []), 1)]
    items += [(f"{l['id']} skeptic {j}", b) for j, b in enumerate(
        (l.get("skeptic") or {}).get("benign_evidence", []), 1)]
    for where, o in items:
        if "field" not in o:
            continue
        f = o["field"]
        if not f:
            check(o.get("quote") == "", f"{where}: no field but a quote")
            continue
        target, kind, errs = cite_target(store, o)
        check(not errs, f"{where}: " + "; ".join(errs))
        if errs:
            continue
        stored = target.get(f)
        q, cut = quote_of(stored), o.get("quote_full_length")
        check(stored not in (None, "", []) and (
            o.get("quote") == q if not cut else
            (cut == len(q) and q.startswith(o.get("quote") or "\0"))),
            f"{where}: the quote is not the stored value of {f}")
        if kind == "event":
            key = ("event", target["event_id"], target["index"])
            if key not in cache:
                cache[key] = source.reopen_event(*key[1:])
            live = cache[key]
            check(live is not None and _same(
                _live_value(store, o, live, f), stored),
                f"{where}: {f} of event {target['event_id']} is not "
                "what the source holds")
        else:
            key = ("row", o["query_id"], o["row_id"])
            if key not in cache:
                cache[key] = source.recount(o["query_id"], o["row_id"])
            now = cache[key]
            check(now is not None and _same(now.get(f), stored),
                  f"{where}: {f} of {o['query_id']} {o['row_id']} is "
                  "not what the source counts now")


def _lead(record, store, l, check):
    conf = (record.get("hypothesis") or {}).get("confirm", [])
    check(any(1 <= k <= len(conf) and conf[k - 1].get("testable", True)
              for k in l.get("meets_confirm", [])),
          f"{l['id']}: meets no testable confirm criterion")
    check("skeptic" in l, f"{l['id']}: no skeptic pass")
    if "skeptic" in l:
        g, _ = grade(l["triage"]["grade"], l["skeptic"],
                     (l.get("code_tests") or {}).get(
                         "second_source", {}).get("ok"))
        check(g == l.get("grade"), f"{l['id']}: grade {l.get('grade')}"
              f" doesn't follow the grade rule ({g})")
        for j, b in enumerate(l["skeptic"].get("benign_evidence", []), 1):
            o = {**b, "label": "observed" if b.get("event_id")
                 else "inferred"}
            errs = cite_errors(store, o, f"{l['id']} skeptic {j}")
            check(not errs, "; ".join(errs))
    text = _evidence_text(store, l) if l.get("names") else ""
    for n in l.get("names") or []:
        check(n["stored"] in l.get(n["kind"], [])
              and guard.norm(n["stored"]) in text,
              f"{l['id']}: {n['kind'][:-1]} {n['stored']!r} is not "
              "the evidence's spelling")
    ss = (l.get("code_tests") or {}).get("second_source", {})
    check(not (RANK.get(l.get("grade"), 0) > RANK["suspicious"]
               and not ss.get("ok")),
          f"{l['id']}: graded above suspicious with no second source")


def _record(record, store, log, check):
    d = (record.get("outputs") or {}).get("detection_draft")
    if d:
        errs = sigma_errors(d.get("sigma_yaml", ""))
        check(not errs, "detection draft: " + "; ".join(errs))
    for s in record.get("sources", []):
        for p in s["providers"]:
            q = p["query_ids"][0]
            rows = store.rows(q) or [{}]
            got = rows[0]
            check(got.get("docs") == p["docs"]
                  and got.get("per_host") == p["per_host"],
                  f"coverage {s['need']} {p['dataset']}: record "
                  f"differs from {q}")
    v = record.get("verdict") or {}
    if v.get("coverage"):
        check(v["coverage"] == coverage_statement(record),
              "the coverage statement differs from the numbers")
    steps = [s["step"] for s in record.get("steps", [])]
    check("data_check" in steps, "no data check in the history")
    first_t = next((i for i, e in enumerate(log)
                    if e["kind"] == "template"), None)
    first_c = next((i for i, e in enumerate(log)
                    if e["kind"] == "coverage"), None)
    check(first_t is None or (first_c is not None and first_c < first_t),
          "a template query ran before the data check")


def verify(record, store, source):
    cache = {}

    def lead(record, store, l, check):
        _lead(record, store, l, check)
        _fields(store, l, check, source, cache)
    return _core.verify(record, store, source, lead_checks=lead,
                        record_checks=_record)
