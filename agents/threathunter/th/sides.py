"""Side findings' query and row IDs. th/loop.py's Hunt._check_leads
calls check() on every leads reply."""
from . import config


def check(store, sides, last):
    """Side findings' query and row IDs, checked as the
    pivots are. On the last try a bad
    ID is blanked and its error kept as id_error."""
    errs = []
    if config.SIDE_IDS != "checked":
        return errs
    for k, sf in enumerate(sides, 1):
        q, rid = sf.get("query_id") or "", sf.get("row_id") or ""
        err, blank = None, ()
        if q and not store.entry(q):
            err, blank = (f"side finding {k}: {_short(q)} is not in "
                          "the query log", ("query_id", "row_id"))
        elif rid and not q:
            err, blank = (f"side finding {k}: row {_short(rid)} "
                          "names no query_id", ("row_id",))
        elif rid and store.row(q, rid) is None:
            ids = [x["row_id"] for x in store.rows(q) or []]
            err, blank = (f"side finding {k}: {q} has no row "
                          f"{_short(rid)}; its rows are "
                          f"{ids[:12] or 'none'}", ("row_id",))
        if not err:
            continue
        if last:
            for f in blank:
                sf[f] = ""
            sf["id_error"] = err
        else:
            errs.append(err)
    return errs


def _short(x, n=40):
    """An ID the model wrote, for an error: repr (a lone
    surrogate shows as its escape), cut at n characters."""
    x = str(x)
    return repr(x[:n]) + (f"...[+{len(x) - n} chars]" if len(x) > n else "")
