"""The probe: the playbook's bounded queries, one step back and one
forward, through the core's ElasticSource on the logs profile."""
import re
from datetime import timedelta

from secops_agent_core import elastic, guard
from secops_agent_core.errors import ToolError

from . import alert as _alert
from . import budget as _budget
from . import records
from . import times

AROUND = timedelta(minutes=15)
CAP = 20
_ENTITY = re.compile(r"^\{?[0-9A-Fa-f-]{8,64}\}?$")
CODE_MADE = ("query_id", "row_id", "event_id", "index", "time", "ingested")

TEMPLATES = {
    "lineage_back": {"field": "process.entity_id", "param": "parent_entity_id",
                     "keys": [("event_id", "_id")]},
    "lineage_forward": {"field": "process.parent.entity_id", "param": "entity_id",
                        "keys": [("event_id", "_id")]},
}


def check_params(t, params, from_evidence=False):
    v = (params or {}).get("entity_id")
    if not isinstance(v, str) or not _ENTITY.match(v):
        raise ToolError("entity_id is not in its form")
    return {"entity_id": v}


def build(t, params, w, hosts, cap, needs, schema):
    body = {"size": cap + 1, "track_total_hits": False,
            "query": {"bool": {"filter": [
                {"range": {w["field"]: {"gte": w["from"], "lt": w["to"]}}},
                {"terms": {"host.name": [h.lower() for h in hosts]}},
                {"term": {t["field"]: params["entity_id"]}}]}},
            "sort": [{"@timestamp": "asc"}], "_source": elastic.EVENT_FIELDS}
    return body, t["keys"]


def parse(t, res, keys, cap, w):
    if res.get("timed_out") or (res.get("_shards") or {}).get("failed"):
        raise ToolError("the source gave an incomplete reply")
    hits = res["hits"]["hits"]
    return [_plain(elastic.event_row(h)) for h in hits[:cap]], len(hits) > cap


def _plain(row):
    """The row with every lone surrogate in a string written as its \\u
    escape text: the core's store cannot hold one."""
    return {k: records.escape_lone(v) if isinstance(v, str) else v for k, v in row.items()}


def _window(a):
    t = times.parse(a.get("secops.alert.first_activity") or a["@timestamp"])
    return {"from": times.show(t - AROUND), "to": times.show(t + AROUND),
            "field": "@timestamp"}


def _reopen(src, a, b):
    cited = [e["ref"] for e in a["secops.alert.events"] if e["how"] == "cited"]
    if not cited:
        return {"step": "reopen_cited", "status": "skipped",
                "why": "the alert cites no event"}, []
    b.query()
    ref = cited[0]
    s = src.reopen_event(ref["id"], ref["index"])
    if s is None:
        return {"step": "reopen_cited", "status": "not_found", "query_id": "R001"}, []
    row = dict(src.event_as_row(ref["id"], ref["index"], s), query_id="R001", row_id="r1")
    return {"step": "reopen_cited", "status": "ok", "query_id": "R001", "rows": 1}, [row]


def _lineage(src, a, b, name):
    t = TEMPLATES[name]
    proc = _alert.entity(a, "process") or {}
    eid = proc.get(t["param"])
    if not isinstance(eid, str) or not _ENTITY.match(eid):
        return {"step": name, "status": "skipped", "why": "entity id not in its form"}, []
    b.query()
    host = _alert.entity(a, "host")
    try:
        e, rows = src.run_template(name, {"entity_id": eid}, [host], _window(a), cap=CAP,
                                   from_evidence=True)
    except ToolError:
        return {"step": name, "status": "error", "code": "tool_error"}, []
    rows = [dict(r, query_id=e["id"]) for r in rows]
    return {"step": name, "status": "ok", "query_id": e["id"], "rows": len(rows),
            "truncated": bool(e.get("truncated"))}, rows


def run(src, a, playbook, b, *, hosts):
    """The playbook's steps in order, within the budget."""
    if _alert.entity(a, "host") not in {h.lower() for h in hosts}:
        raise ToolError("the alert's host is not in the run's scope")
    out = {"steps": [], "rows": [], "not_run": [], "stopped": None}
    steps = list(playbook["steps"])
    for i, step in enumerate(steps):
        try:
            res, rows = (_reopen(src, a, b) if step == "reopen_cited"
                         else _lineage(src, a, b, step))
        except _budget.Spent:
            out["not_run"] = steps[i:]
            out["stopped"] = "budget"
            break
        out["steps"].append(res)
        out["rows"] += rows
    return out


def fenced(rows):
    """Rows as the model may see them: every string fenced but ids and times."""
    return [guard.fence_row(r, code_made=CODE_MADE) for r in rows]
