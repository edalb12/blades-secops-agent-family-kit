"""Six tested templates for the Elastic adapter. Aggregate
first: each returns grouped rows with counts, host counts,
first and last seen and a few sample events (with their
event IDs), never raw dumps."""
import re

from secops_agent_core import mappings

from . import indicators as I
from .errors import ToolError

TEMPLATES = {
    "process_pairs": {
        "need": "process_start",
        "about": "stack parent -> child process pairs; rare "
                 "pairs and odd parents rise",
        "keys": [("parent", "process.parent.executable"),
                 ("process", "process.executable")],
        "params": {"parent_patterns", "process_patterns",
                   "filters", "samples"},
        "sample": ["process.command_line", "user.name",
                   "process.parent.command_line"],
    },
    "autostarts": {
        "need": "autostart",
        "about": "services, scheduled tasks and Run/Services/"
                 "Winlogon/IFEO registry values made in the window",
        "keys": [("code", "event.code"),
                 ("service", "service.name"),
                 ("task", "winlog.event_data.TaskName"),
                 ("path", "registry.path"),
                 ("image", "winlog.event_data.ImagePath"),
                 ("actor", "process.executable")],
        "params": {"process_patterns", "filters", "samples"},
        "sample": ["registry.data.strings", "user.name"],
    },
    "process_counts": {
        "need": "process_start",
        "about": "process starts per host and program, with how "
                 "many parents started it: the long tail",
        "keys": [("host", "host.name"),
                 ("process", "process.executable")],
        "params": {"process_patterns", "filters", "samples"},
        "sample": ["process.command_line", "user.name",
                   "process.parent.executable"],
        "extra": {"parents": {"cardinality": {
            "field": "process.parent.executable"}}},
    },
    "logons_by_source": {
        "need": "logon",
        "about": "logons per account, type and source address",
        "keys": [("code", "event.code"),
                 ("user", "winlog.event_data.TargetUserName"),
                 ("logon_type", "winlog.logon.type"),
                 ("source_ip", "source.ip")],
        "params": {"filters", "samples"},
        "sample": ["winlog.event_data.WorkstationName",
                   "winlog.event_data.LogonProcessName"],
    },
    "outbound_by_process": {
        "need": "network_connection",
        "about": "connections per process and destination "
                 "address and port",
        "keys": [("process", "process.executable"),
                 ("destination_ip", "destination.ip"),
                 ("destination_port", "destination.port")],
        "params": {"process_patterns", "filters", "samples"},
        "sample": ["user.name", "network.direction"],
    },
    "indicator_hosts": {
        "need": None,
        "about": "one indicator from a request: the hosts whose "
                 "events hold it exactly, on any dataset",
        "keys": [("host", "host.name"), ("code", "event.code")],
        "params": {"indicator", "samples"},
        "sample": ["process.command_line", "user.name",
                   "process.executable", "process.parent.executable"],
    },
    "host_addresses": {
        "need": None,
        "about": "the addresses a host's own events carry (host.ip)",
        "keys": [("host", "host.name"), ("ip", "host.ip")],
        "params": {"samples"},
        "sample": [],
    },
}

AUTOSTART_KEYS = mappings.autostart_keys()

PATTERN = re.compile(r"^[\w\s\\/:.\-*?()$~%{}\[\]]{1,200}$")


LOOKALIKE = re.compile("[\u2010-\u2015\u2212\u2018\u2019"
                       "\u201c\u201d\u00a0]")


def _ascii(v, what):
    m = LOOKALIKE.search(v)
    if m:
        raise ToolError(f"{what} {v!r} has U+{ord(m.group(0)):04X}, a "
                        "typographic look-alike: type the plain ASCII "
                        "character (- ' \" or a space)")


def _pattern(p):
    p = re.sub(r"\\+", lambda m: "\\", str(p))
    _ascii(p, "pattern")
    if not PATTERN.match(p) or len(re.sub(r"[*?]", "", p)) < 3:
        raise ToolError(f"pattern {p!r}: use a path wildcard of at "
                        "least 3 literal characters, e.g. "
                        "*\\\\Users\\\\Public\\\\*")
    if not (p.startswith(("*", "?")) or re.match(r"^[a-z]:\\", p, re.I)):
        raise ToolError(f"pattern {p!r} matches a full path only from "
                        f"its start: write *\\\\{p.lstrip(chr(92))} "
                        "to match it anywhere")
    return p


def _indicator(t, params):
    """(the other params, {"indicator": checked}) for a template that
    takes one (th/indicators.py's strict forms); a template that does
    not take one refuses it with the other params' message."""
    params = dict(params or {})
    ind = params.pop("indicator", None)
    if ind is None:
        return params, {}
    if "indicator" not in t["params"]:
        raise ToolError(f"'indicator' is not a param of this template; "
                        f"it takes {sorted(t['params'])}")
    return params, {"indicator": I.check(ind)}


def check_params(t, params, from_evidence=False):
    """from_evidence: code copied the filter values from stored
    results (the adapter's run_template flag), so a look-alike in
    one is the data's own spelling, not the model's typing, and
    passes. A model's plan never sets it (a real path
    holding U+2011 couldn't be filtered on)."""
    params, out = _indicator(t, params)
    for k, v in params.items():
        if v in (None, [], ""):
            continue
        if k not in t["params"]:
            raise ToolError(f"{k!r} is not a param of this template; "
                            f"it takes {sorted(t['params'])}")
        if k in ("parent_patterns", "process_patterns"):
            if not isinstance(v, list) or len(v) > 10:
                raise ToolError(f"{k} is a list of up to 10 patterns")
            out[k] = [_pattern(p) for p in v]
        elif k == "filters":
            if not isinstance(v, list) or len(v) > 5:
                raise ToolError("filters is a list of up to 5 "
                                "{field, value}")
            fs = []
            for f in v:
                if not (isinstance(f, dict) and f.get("field")
                        and f.get("value") not in (None, "")):
                    raise ToolError("each filter is {field, value}")
                if len(str(f["value"])) > 200:
                    raise ToolError("a filter value is at most 200 "
                                    "characters")
                if str(f["field"]).split(".")[0] == "host":
                    raise ToolError(f"filter on {f['field']}: the hosts "
                                    "are the hunt's scope, set by code; "
                                    "drop this filter")
                if re.search(r"[*?]", str(f["value"])):
                    raise ToolError(f"filter {f['field']}={f['value']!r}"
                                    ": filters are exact values; use "
                                    "parent_patterns or process_patterns"
                                    " for wildcards, or drop it")
                if not from_evidence:
                    _ascii(str(f["value"]),
                           f"filter value for {f['field']}")
                fs.append({"field": str(f["field"]),
                           "value": str(f["value"])})
            out[k] = fs
            out["_fields"] = [f["field"] for f in fs]
        elif k == "samples":
            n = int(v)
            if not 1 <= n <= 10:
                raise ToolError("samples is 1-10")
            out[k] = n
    return out


def _wild(field, pats):
    """Wildcards on a keyword. A backslash escapes in an
    Elasticsearch wildcard, so a path's own are doubled."""
    return {"bool": {"should": [
        {"wildcard": {field: {"value": p.replace("\\", "\\\\"),
                              "case_insensitive": True}}}
        for p in pats], "minimum_should_match": 1}}


def _providers(t, need):
    """The data need's datasets and event codes, any one of them."""
    provs = []
    for ds, codes, _ in need["providers"]:
        f = [{"term": {"data_stream.dataset": ds}},
             {"terms": {"event.code": codes}}]
        if t is TEMPLATES["autostarts"] and ds.startswith("windows.sysmon"):
            f.append(_wild("registry.path", AUTOSTART_KEYS))
        provs.append({"bool": {"filter": f}})
    return {"bool": {"should": provs, "minimum_should_match": 1}}


def build(t, params, w, hosts, cap, needs, schema):
    """(body, keys used). Keys whose field the mapping lacks
    are dropped and said so in the row's notes. hosts are in the
    profile's host form already (the source applies it)."""
    flt = [{"range": {w["field"]: {"gte": w["from"], "lte": w["to"]}}},
           {"terms": {"host.name": list(hosts)}}]
    if t["need"] is not None:
        flt.append(_providers(t, needs[t["need"]]))
    if params.get("indicator"):
        should, _ = I.clauses(params["indicator"], schema)
        flt.append({"bool": {"should": should, "minimum_should_match": 1}})
    if params.get("parent_patterns"):
        flt.append(_wild("process.parent.executable",
                         params["parent_patterns"]))
    if params.get("process_patterns"):
        flt.append(_wild("process.executable",
                         params["process_patterns"]))
    for f in params.get("filters", []):
        flt.append({"term": {f["field"]: {"value": f["value"],
                                          "case_insensitive": True}}})
    keys = [(c, f) for c, f in t["keys"] if f in schema]
    src = [{c: {"terms": {"field": f, "missing_bucket": True}}}
           for c, f in keys]
    tf = w["field"]
    sub = {"first": {"min": {"field": tf}},
           "last": {"max": {"field": tf}},
           "hosts": {"cardinality": {"field": "host.name"}},
           "datasets": {"terms": {"field": "data_stream.dataset",
                                  "size": 5}},
           "users": {"terms": {"field": "user.name", "size": 5}},
           "sample": {"top_hits": {
               "size": params.get("samples", 5),
               "sort": [{tf: "asc"}],
               "_source": sorted({"@timestamp", "event.ingested",
                                  "host.name", "event.code",
                                  "data_stream.dataset"}
                                 | {f for _, f in keys}
                                 | set(t["sample"]))}}}
    sub.update(t.get("extra", {}))
    body = {"size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": flt}},
            "aggs": {"g": {"composite": {"size": cap, "sources": src},
                           "aggs": sub}}}
    return body, keys


SAMPLE_COLS = mappings.sample_cols()


def flat_get(src, field):
    if field in src:
        return src[field]
    head, _, rest = field.partition(".")
    if isinstance(src.get(head), dict) and rest:
        return flat_get(src[head], rest)
    return None


def parse(t, res, keys, cap, w):
    b = res["aggregations"]["g"]
    rows = []
    for k in b["buckets"]:
        row = {c: k["key"].get(c) for c, _ in keys}
        row.update(
            count=k["doc_count"], hosts=k["hosts"]["value"],
            first=k["first"].get("value_as_string"),
            last=k["last"].get("value_as_string"),
            datasets=[x["key"] for x in k["datasets"]["buckets"]],
            users=[x["key"] for x in k["users"]["buckets"]])
        if "parents" in k:
            row["parents"] = k["parents"]["value"]
        samples = []
        for h in k["sample"]["hits"]["hits"]:
            s = h["_source"]
            ev = {"event_id": h["_id"], "index": h["_index"]}
            for f, col in SAMPLE_COLS.items():
                v = flat_get(s, f)
                if v not in (None, "", []):
                    ev[col] = v
            samples.append(ev)
        row["samples"] = samples
        rows.append(row)
    truncated = len(b["buckets"]) >= cap and bool(b.get("after_key"))
    rows.sort(key=lambda r: (r["count"], str(r.get("first"))))
    return rows, truncated
