"""Citations: what a claim cites must exist and hold its
quote. The checks the loop runs when the model answers and
the verifier runs again."""
import json

from . import guard


def _find_event(store, qid, row, event_id):
    """The event a citation names, as stored in that result."""
    if row.get("event_id") == event_id:
        return row
    for s in row.get("samples", []):
        if s.get("event_id") == event_id:
            return s
    return None


def _evidence_text(store, lead):
    return guard.norm(json.dumps(
        [r for _, r in cited_rows(store, lead)], default=str,
        ensure_ascii=False))


def entity_errors(store, lead, where):
    """Hosts, users and programs a lead names must be in the
    evidence it cites ('fin\u2011ws01', U+2011, in
    every lead)."""
    text = _evidence_text(store, lead)
    out = []
    for kind in ("hosts", "users", "programs"):
        for x in lead.get(kind, []):
            if guard.norm(x) not in text:
                out.append(f"{where}: {kind[:-1]} {x!r} is not in the "
                           "evidence it cites; copy it exactly")
    return out


def cite_errors(store, o, where):
    errs = []
    e = store.entry(o["query_id"])
    if not e:
        return [f"{where}: {o['query_id']} is not in the query log"]
    row = store.row(o["query_id"], o["row_id"])
    if row is None:
        return [f"{where}: {o['query_id']} has no row {o['row_id']}"]
    if o["label"] == "observed" and not (o.get("event_id") and o["quote"]):
        return [f"{where}: an observed statement needs an event_id "
                "and a quote"]
    target = row
    if o.get("event_id"):
        target = _find_event(store, o["query_id"], row, o["event_id"])
        if target is None:
            return [f"{where}: event {o['event_id']} is not in "
                    f"{o['query_id']} {o['row_id']}"]
    if o["quote"] and guard.norm(o["quote"]) not in guard.norm(
            json.dumps(target, default=str, ensure_ascii=False)):
        errs.append(f"{where}: the quote is not in the cited "
                    f"{'event' if o.get('event_id') else 'row'}; copy "
                    "a value exactly")
    return errs


def cited_rows(store, lead):
    """(template query ID, row) for each row a lead cites;
    an events citation resolves to the row it came from."""
    out, seen = [], set()
    for o in lead["observations"]:
        e = store.entry(o["query_id"])
        if not e:
            continue
        q, rid = o["query_id"], o["row_id"]
        if e["kind"] == "events":
            q, rid = e["params"]["query_id"], e["params"]["row_id"]
        if (q, rid) in seen:
            continue
        seen.add((q, rid))
        row = store.row(q, rid)
        if row is not None:
            out.append((q, row))
    return out


