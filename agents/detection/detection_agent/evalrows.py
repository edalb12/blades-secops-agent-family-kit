"""A case's stored extract as rows for the Sigma reading (offline)."""
from . import score, sigma_ref


def fields_of(leaves):
    return sorted({f for f, _ in leaves} | {"@timestamp"})


def case_rows(case_path, fields):
    """-> (case, {_id: flat row}) for the case's events.jsonl."""
    case, files = score.load_case(case_path)
    out = {}
    for r in files["events.jsonl"]:
        src = r.get("_source", r)
        out[str(score.checkkey.get(r, "_id"))] = {
            f: sigma_ref.field_value(src, f) for f in fields}
    return case, out


def must_hit_ids(case_path):
    """_ids of the events the key says the rule must hit."""
    case, files = score.load_case(case_path)
    ids = score.fact_ids(case, files)
    return set().union(*[ids[f["id"]] for f in case["key"]["facts"]
                         if f["role"] == "must_hit" and f["id"] in ids])
