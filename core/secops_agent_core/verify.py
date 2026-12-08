"""The evidence verifier: re-opens every cited query ID and
event ID and checks the quoted value is there. A report that
fails is not final. An agent's own rules come in as hooks,
run in the order they are given."""
import json

from . import attack, guard
from .citations import _find_event, cite_errors, entity_errors
from .store import rows_hash


def verify(record, store, source, lead_checks=None, record_checks=None):
    fails, n = [], 0

    def check(ok, msg):
        nonlocal n
        n += 1
        if not ok:
            fails.append(msg)

    log = store.log()
    for e in log:
        rows = store.rows(e["id"])
        check(rows is not None, f"{e['id']}: result file missing")
        if rows is None:
            continue
        check(len(rows) == e["rows"], f"{e['id']}: {len(rows)} rows "
              f"stored, {e['rows']} logged")
        check(rows_hash(rows) == e["result_hash"],
              f"{e['id']}: result hash doesn't match the log")

    reopened = {}
    for l in record.get("leads", []):
        for j, o in enumerate(l["observations"], 1):
            where = f"{l['id']} obs {j}"
            errs = cite_errors(store, o, where)
            check(not errs, "; ".join(errs))
            if errs or not o.get("event_id"):
                continue
            _reopen(store, source, o, where, reopened, check)
        errs = entity_errors(store, l, l["id"])
        check(not errs, "; ".join(errs))
        if lead_checks:
            lead_checks(record, store, l, check)

    for t in record.get("techniques", []):
        ok, m = attack.check(t["id"])
        check(ok, f"technique {t['id']}: {m}")
    for c in record.get("technique_changes", []):
        if c["action"] == "rewritten":
            check(attack.normalise(c["from"]) == c["to"],
                  f"technique {c['from']} rewritten to {c['to']}, "
                  "not its successor")
        else:
            check(attack.normalise(c["from"]) is None,
                  f"technique {c['from']} dropped but it is current"
                  " or has a successor")
    for g in (record.get("outputs") or {}).get("gaps", []) or []:
        for t in g.get("techniques", []) + g.get("techniques_blinded", []):
            ok, m = attack.check(t)
            check(ok, f"gap technique {t}: {m}")

    if record_checks:
        record_checks(record, store, log, check)
    return {"ok": not fails, "checks": n, "failures": fails,
            "events_reopened": len(reopened)}


def _reopen(store, source, o, where, reopened, check):
    """Re-open the cited event at the source (once per event)
    and find the quote in what it holds now."""
    row = store.row(o["query_id"], o["row_id"])
    ev = _find_event(store, o["query_id"], row, o["event_id"])
    key = (ev["event_id"], ev["index"])
    if key not in reopened:
        reopened[key] = source.reopen_event(*key)
    live = reopened[key]
    check(live is not None, f"{where}: event {o['event_id']} "
          "is not at the source any more")
    if live is None or not o["quote"]:
        return
    held = [live]
    if hasattr(source, "event_as_row"):
        held.append(source.event_as_row(*key, live))
    q = guard.norm(o["quote"])
    check(any(q in guard.norm(json.dumps(
        h, default=str, ensure_ascii=False)) for h in held),
        f"{where}: the quote is not in event "
        f"{o['event_id']} as the source holds it")
