"""The Elastic adapter: read-only, bounded, logged. The agent
passes its templates and its name."""
import difflib
import json
import re
import ssl
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone

from . import mappings
from . import profile as _profile
from . import settings as config
from .errors import ToolError
from .pseudonym import Map

INDEX = "logs-*"
TIME_FIELDS = ("@timestamp", "event.ingested")

NEEDS = mappings.needs()

def _index_re(index):
    """An index pattern as it sits in a path regex. The profile's
    schema holds it to [a-z0-9._*-], so these two are all that need
    escaping."""
    return index.replace(".", r"\.").replace("*", r"\*")


def allowed(index=INDEX):
    """Read paths only. Anything else is refused before sending. The
    path shapes are code; the index part is the profile's scope."""
    ix = _index_re(index)
    return [
        ("POST", re.compile(rf"^/{ix}/_search$")),
        ("POST", re.compile(rf"^/{ix}/_field_caps\?fields=\*"
                            r"&ignore_unavailable=true$")),
        ("GET", re.compile(rf"^/_resolve/index/{ix}$")),
        ("POST", re.compile(r"^/_security/user/_has_privileges$")),
    ]


ALLOWED = allowed()

EVENT_FIELDS = mappings.event_fields()


def _settings():
    out = {}
    for line in config.ELASTIC_ENV.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    for k in ("ELASTIC_URL", "ELASTIC_API_KEY", "ELASTIC_CA"):
        if not out.get(k):
            raise ToolError(f"{k} missing from {config.ELASTIC_ENV}")
    return out


def get(d, path):
    for p in path.split("."):
        if not isinstance(d, dict):
            return None
        if p in d:
            d = d[p]
        else:
            return None
    return d


def flat_get(src, field):
    """A field from a _source that mixes dotted keys and
    nested objects."""
    if field in src:
        return src[field]
    v = get(src, field)
    if v is not None:
        return v
    head, _, rest = field.partition(".")
    if isinstance(src.get(head), dict) and rest:
        return flat_get(src[head], rest)
    return None


def parse_time(s):
    s = str(s or "").strip()
    if not re.match(r"^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?Z$", s):
        return None
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def check_window(window):
    """A window is {from, to, field}: absolute UTC times, so a
    query can be re-run by someone else."""
    if not isinstance(window, dict):
        raise ToolError("a time range is required: pass window="
                        "{from: ISO-Z, to: ISO-Z, field: "
                        "@timestamp|event.ingested}")
    a, b = parse_time(window.get("from")), parse_time(window.get("to"))
    if not a or not b:
        raise ToolError("window from and to must be absolute UTC "
                        "times like 2026-11-12T12:02:00Z (no 'now' "
                        "maths: a logged query must re-run the same)")
    if b <= a:
        raise ToolError("window to must be after from")
    if b - a > timedelta(days=config.MAX_WINDOW_DAYS):
        raise ToolError(f"window longer than {config.MAX_WINDOW_DAYS}"
                        " days: split it")
    f = window.get("field", "@timestamp")
    if f not in TIME_FIELDS:
        raise ToolError(f"window field must be one of {TIME_FIELDS}")
    return {"from": window["from"], "to": window["to"], "field": f}


class HTTPTransport:
    """The lab Elastic over HTTPS, verified against the lab CA.
    exchange() -> (status, raw reply text)."""

    def __init__(self):
        cfg = _settings()
        self.url = (config.ELASTIC_URL or cfg["ELASTIC_URL"]).rstrip("/")
        self._key = cfg["ELASTIC_API_KEY"]
        self.ctx = ssl.create_default_context(cafile=cfg["ELASTIC_CA"])

    def __repr__(self):
        return f"HTTPTransport({self.url})"

    def exchange(self, method, path, body, tag):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.url + path, method=method, data=data,
            headers={"Authorization": f"ApiKey {self._key}",
                     "Content-Type": "application/json",
                     "X-Opaque-Id": tag})
        try:
            with urllib.request.urlopen(req, context=self.ctx,
                                        timeout=120) as r:
                return r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode("utf-8", "replace")


class TapedTransport:
    """Records every request and its raw reply (th/tape.py),
    or replays them; inner is None in replay."""

    def __init__(self, inner, tape):
        self.inner, self.tape = inner, tape

    def exchange(self, method, path, body, tag):
        t = self.tape.begin("elastic", {"method": method, "path": path,
                                        "body": body, "tag": tag})
        if t.entry is not None:
            e = t.entry
            if e["outcome"] == "error":
                raise type(e.get("etype") or "OSError", (OSError,),
                           {})(e["error"])
            return e["status"], e["reply"]
        t0 = time.monotonic()
        try:
            status, text = self.inner.exchange(method, path, body, tag)
        except Exception as x:
            self.tape.end(t, "error", error=str(x),
                          etype=type(x).__name__,
                          ms=round((time.monotonic() - t0) * 1000))
            raise
        self.tape.end(t, "ok" if status < 400 else "http_error",
                      status=status, reply=text,
                      ms=round((time.monotonic() - t0) * 1000))
        return status, text


class Client:
    """The pseudonym map (config.PSEUDONYM_FILE) is
    applied here, the one place every request and reply passes:
    a reply is mapped real -> lab before anything parses, stores,
    shows or re-opens it; a request body is mapped lab -> real
    only as it is sent, so a filter on a lab name still finds the
    events. What the agent logs and stores is the lab form; the
    raw tape (outside every repo) keeps what went on the wire."""

    def __init__(self, transport=None, index=INDEX):
        self.t = transport or HTTPTransport()
        self.index = index
        self.allowed = allowed(index)
        self._map, self._map_path = None, object()

    def __repr__(self):
        return f"Client({self.t!r})"

    @property
    def pseudonyms(self):
        p = config.PSEUDONYM_FILE
        if p != self._map_path:
            self._map, self._map_path = Map.load(p), p
        return self._map

    def call(self, method, path, body=None, tag="secops-agent"):
        if not any(m == method and rx.match(path)
                   for m, rx in self.allowed):
            raise ToolError(f"{method} {path} is not a read path "
                            "this adapter allows")
        m = self.pseudonyms
        status, text = self.t.exchange(method, path,
                                       m.unswap(body), tag)
        if status >= 400:
            raise ToolError(f"Elasticsearch said HTTP {status}: "
                            f"{m.swap(text)[:400]}")
        return m.swap(json.loads(text))


class ElasticSource:
    name = "elastic"

    def __init__(self, store, hunt_id, client=None, templates=None,
                 agent="secops-agent", *, profile, model_endpoint=None):
        """templates: the agent's module of tested templates
        (TEMPLATES, check_params, build, parse); the adapter
        runs only those.

        profile (required): a loaded, approved profile
        (profile.Approved). The index, the allowlist's index part
        and the host form come from it. The run is refused (a
        ProfileError, before any request) when its data class is
        real, when the model is hosted and a sensitive profile
        value is not on the pseudonym map, or when a recording
        tape does not carry the profile's header. model_endpoint is
        the model's declaration, or None; no endpoint is local and
        pinned today, so the model is always taken as hosted."""
        self.profile = profile
        if not isinstance(profile, _profile.Approved):
            raise _profile.ProfileError(
                "the run was not given an approved profile")
        self.index = profile.index
        self.c = client or Client(index=self.index)
        if self.c.index != self.index:
            raise _profile.ProfileError(
                "the client's index is not the profile's scope")
        _profile.check_run(profile, self.c.pseudonyms, model_endpoint)
        self._check_tape()
        self.T = templates
        self.agent = agent
        self.store = store
        self.hunt = hunt_id
        self._schema = None

    def header(self):
        """What the run header carries: the profile's id, hash, mapping
        digests and data class."""
        return self.profile.header()

    def _check_tape(self):
        """A recording tape carries the profile's header; a tape that
        names a profile replays only into that profile. A tape that
        names none replays only into a lab or public run."""
        tape = getattr(self.c.t, "tape", None)
        if tape is None:
            return
        named = (tape.header or {}).get("profile")
        want = self.profile.header()["profile"]
        if getattr(tape, "replaying", False) and named is None:
            if self.profile.data_class == "real":
                raise _profile.ProfileError(
                    "an old tape does not replay into a real-data run")
            return
        if not named or named.get("sha256") != want["sha256"] \
                or named.get("data_class") != want["data_class"]:
            raise _profile.ProfileError(
                "the tape's header does not carry this profile")

    def _host(self, h):
        return h.lower() if self.profile.host_form == "lower" else h

    def _tag(self, qid):
        return f"{self.agent}/{self.hunt}/{qid}"

    def _budget(self):
        if self.store.count() >= config.MAX_QUERIES:
            raise ToolError(f"query budget spent ({config.MAX_QUERIES}"
                            " per hunt): close the hunt with what "
                            "you have")

    def _search(self, kind, body, window, parse, template=None,
                params=None, note=None, parent=None):
        self._budget()
        qid = self.store.next_id()
        t0 = time.monotonic()
        res = self.c.call("POST", f"/{self.index}/_search", body,
                          self._tag(qid))
        rows, truncated = parse(res)
        for i, r in enumerate(rows, 1):
            r.setdefault("row_id", f"r{i}")
        e = self.store.save(
            qid, kind, json.dumps(body, sort_keys=True), window,
            rows, t0, self.name, self._tag(qid), template=template,
            params=params, note=note, truncated=truncated,
            parent=parent)
        return e, rows

    def read_only(self):
        """The key's rights, checked: (ok, detail)."""
        body = {"cluster": ["all", "manage", "monitor"],
                "index": [{"names": [self.index], "privileges": [
                    "read", "write", "index", "delete", "manage"]}]}
        r = self.c.call("POST", "/_security/user/_has_privileges",
                        body, self._tag("privileges"))
        idx = r["index"][self.index]
        bad = [p for p in ("write", "index", "delete", "manage")
               if idx.get(p)]
        bad += [p for p, v in r["cluster"].items() if v]
        return (not bad and idx.get("read"),
                {"read": idx.get("read"), "can_change": bad})

    def list_sources(self):
        r = self.c.call("GET", f"/_resolve/index/{self.index}",
                        tag=self._tag("list_sources"))
        out = []
        for d in r.get("data_streams", []):
            parts = d["name"].split("-")
            out.append({"data_stream": d["name"],
                        "dataset": parts[1] if len(parts) > 2 else "",
                        "needs": sorted(
                            n for n, v in NEEDS.items()
                            if any(p[0] == (parts[1] if len(parts) > 2
                                            else "")
                                   for p in v["providers"]))})
        return out

    def get_schema(self):
        """{field: type} from the mapping (field_caps)."""
        if self._schema is None:
            r = self.c.call(
                "POST",
                f"/{self.index}/_field_caps?fields=*&ignore_unavailable=true",
                {}, self._tag("schema"))
            self._schema = {
                f: sorted(t for t in caps if not t.startswith("_"))[0]
                for f, caps in r["fields"].items()
                if not f.startswith("_") and any(
                    not t.startswith("_") and t != "object"
                    for t in caps)}
        return self._schema

    def check_fields(self, fields):
        """Raise with the closest valid names for any field the
        mapping doesn't have."""
        schema = self.get_schema()
        bad = [f for f in fields if f not in schema]
        if bad:
            names = list(schema)
            msg = "; ".join(
                f"unknown field {f!r}, closest: "
                + (", ".join(difflib.get_close_matches(f, names, 3, 0.5))
                   or "none")
                for f in bad)
            raise ToolError(msg + ". Use names get_schema returns.")

    def _hosts_clause(self, hosts):
        return {"terms": {"host.name": [self._host(h) for h in hosts]}}

    def _range(self, w):
        return {"range": {w["field"]: {"gte": w["from"],
                                       "lte": w["to"]}}}

    def _provider(self, ds, codes):
        return {"bool": {"filter": [
            {"term": {"data_stream.dataset": ds}},
            {"terms": {"event.code": codes}}]}}

    def check_coverage(self, need, hosts, window):
        """Numbers for one data need over the hunt's hosts and
        window: docs per provider and host, field population,
        retention and ingest lag. Code decides met or gap."""
        w = check_window(window)
        if need not in NEEDS:
            raise ToolError(f"unknown need {need!r}; one of "
                            f"{sorted(NEEDS)}")
        out = {"need": need, "what": NEEDS[need]["what"],
               "hosts_in_scope": sorted(self._host(h) for h in hosts),
               "window": w, "providers": []}
        for ds, codes, fields in NEEDS[need]["providers"]:
            present = [f for f in fields if f in self.get_schema()]
            missing_map = [f for f in fields if f not in present]
            flt = [self._range(w), self._hosts_clause(hosts),
                   self._provider(ds, codes)]
            aggs = {"hosts": {"terms": {"field": "host.name",
                                        "size": 100}}}
            for f in present:
                aggs["has:" + f] = {"filter": {"exists": {"field": f}}}
            body = {"size": 0, "track_total_hits": True,
                    "query": {"bool": {"filter": flt}}, "aggs": aggs}

            def parse(res, present=present):
                a = res["aggregations"]
                row = {"docs": res["hits"]["total"]["value"],
                       "per_host": {b["key"]: b["doc_count"]
                                    for b in a["hosts"]["buckets"]},
                       "populated": {f: a["has:" + f]["doc_count"]
                                     for f in present}}
                return [row], False
            e, rows = self._search(
                "coverage", body, w, parse,
                params={"need": need, "dataset": ds, "codes": codes},
                note=f"coverage of {need} in {ds} {codes}")
            r = rows[0]
            rbody = {"size": 0, "query": {"bool": {"filter": [
                {"range": {w["field"]: {"gte": "now-400d"}}},
                self._hosts_clause(hosts), self._provider(ds, codes)]}},
                "aggs": {"lo": {"min": {"field": w["field"]}},
                         "hi": {"max": {"field": w["field"]}}}}

            def rparse(res):
                a = res["aggregations"]
                return [{"oldest": a["lo"].get("value_as_string"),
                         "newest": a["hi"].get("value_as_string")}], False
            e2, rr = self._search(
                "coverage", rbody, {"from": "now-400d", "to": "now",
                                    "field": w["field"]}, rparse,
                params={"need": need, "dataset": ds, "codes": codes},
                note=f"retention of {ds} {codes}")
            docs = r["docs"]
            pop = {f: (round(n / docs, 3) if docs else 0.0)
                   for f, n in r["populated"].items()}
            for f in missing_map:
                pop[f] = 0.0
            out["providers"].append({
                "dataset": ds, "codes": codes, "docs": docs,
                "per_host": r["per_host"],
                "population": pop,
                "fields_not_in_mapping": missing_map,
                "oldest": rr[0]["oldest"], "newest": rr[0]["newest"],
                "query_ids": [e["id"], e2["id"]]})
        return out

    def host_activity(self, hosts, window):
        """Docs per host in the window, any dataset: a silent
        host is a gap whatever the need."""
        w = check_window(window)
        body = {"size": 0, "query": {"bool": {"filter": [
            self._range(w), self._hosts_clause(hosts)]}},
            "aggs": {"hosts": {"terms": {"field": "host.name",
                                         "size": 100}},
                     "ds": {"terms": {"field": "data_stream.dataset",
                                      "size": 50}}}}

        def parse(res):
            a = res["aggregations"]
            return [{"per_host": {b["key"]: b["doc_count"]
                                  for b in a["hosts"]["buckets"]},
                     "per_dataset": {b["key"]: b["doc_count"]
                                     for b in a["ds"]["buckets"]}}], False
        e, rows = self._search("coverage", body, w, parse,
                               note="events per host, any dataset")
        return e, rows[0]

    def run_template(self, name, params, hosts, window, cap=None,
                     note=None, from_evidence=False):
        """Run one tested template. Bounded: a time range and a
        row cap are required; an unbounded call is rejected.
        from_evidence: the filter values were copied by
        code from stored results, so a typographic look-alike in
        one is the data's own spelling and is not refused. Only
        code sets it; a model's params never reach it."""
        if name not in self.T.TEMPLATES:
            raise ToolError(f"unknown template {name!r}; one of "
                            f"{sorted(self.T.TEMPLATES)}")
        w = check_window(window)
        if cap is None:
            raise ToolError(f"a row cap is required (1-"
                            f"{config.MAX_ROWS}); pass cap=")
        cap = int(cap)
        if not 1 <= cap <= config.MAX_ROWS:
            raise ToolError(f"cap must be 1-{config.MAX_ROWS}, got {cap}")
        if not hosts:
            raise ToolError("hosts are required: the hunt's scope")
        t = self.T.TEMPLATES[name]
        params = (self.T.check_params(t, params or {},
                                      from_evidence=True)
                  if from_evidence else
                  self.T.check_params(t, params or {}))
        self.check_fields([f for f in params.get("_fields", [])])
        schema = self.get_schema()
        body, keys = self.T.build(t, params, w, hosts, cap, NEEDS, schema)

        def parse(res):
            return self.T.parse(t, res, keys, cap, w)
        pub = {k: v for k, v in params.items() if not k.startswith("_")}
        e, rows = self._search("template", body, w, parse,
                               template=name, params=pub, note=note)
        return e, rows

    def get_events(self, query_id, row_id, limit=10, cap=None):
        """The events behind one row of a template result, by
        query ID: the same filter plus the row's key values."""
        entry = self.store.entry(query_id)
        if not entry or entry["kind"] != "template":
            raise ToolError(f"{query_id} is not a template query in "
                            "this hunt's log")
        row = self.store.row(query_id, row_id)
        if row is None:
            raise ToolError(f"{query_id} has no row {row_id}")
        limit = int(limit)
        if not 1 <= limit <= config.MAX_EVENTS:
            raise ToolError(f"limit must be 1-{config.MAX_EVENTS}")
        sent = json.loads(entry["text"])
        t = self.T.TEMPLATES[entry["template"]]
        must = list(sent["query"]["bool"]["filter"])
        must_not = []
        for col, field in t["keys"]:
            v = row.get(col)
            if v is None:
                must_not.append({"exists": {"field": field}})
            else:
                must.append({"term": {field: v}})
        w = entry["window"]
        body = {"size": limit, "query": {"bool": {
            "filter": must, "must_not": must_not}},
            "sort": [{w["field"]: "asc"}, {"@timestamp": "asc"}],
            "_source": EVENT_FIELDS}

        def parse(res):
            return [event_row(h) for h in res["hits"]["hits"]], False
        return self._search("events", body, w, parse,
                            params={"query_id": query_id,
                                    "row_id": row_id, "limit": limit},
                            parent=query_id)

    def reopen_event(self, event_id, index):
        """One event by ID, for the verifier. Not logged as a
        hunt query (it doesn't count against the budget)."""
        body = {"size": 1, "query": {"bool": {"filter": [
            {"ids": {"values": [event_id]}},
            {"term": {"_index": index}}]}}}
        res = self.c.call("POST", f"/{self.index}/_search", body,
                          self._tag("verify"))
        hs = res["hits"]["hits"]
        return hs[0]["_source"] if hs else None

    def event_as_row(self, event_id, index, src):
        """A re-opened event's _source as event_row shows it: the verifier
        checks a quote of a joined field against what the source holds now. No
        request."""
        return event_row({"_id": event_id, "_index": index,
                          "_source": src})


def event_row(hit):
    s = hit["_source"]
    g = lambda f: flat_get(s, f)
    row = {"event_id": hit["_id"], "index": hit["_index"],
           "time": g("@timestamp"), "ingested": g("event.ingested"),
           "code": g("event.code"),
           "dataset": g("data_stream.dataset"),
           "host": g("host.name"), "user": g("user.name"),
           "process": g("process.executable"),
           "command_line": g("process.command_line"),
           "parent": g("process.parent.executable"),
           "parent_command_line": g("process.parent.command_line"),
           "pid": g("process.pid"),
           "entity_id": g("process.entity_id"),
           "parent_entity_id": g("process.parent.entity_id"),
           "sha256": g("process.hash.sha256"),
           "company": g("process.pe.company"),
           "destination": (f"{g('destination.ip')}:{g('destination.port')}"
                           if g("destination.ip") else None),
           "path": g("registry.path"),
           "value": g("registry.data.strings"),
           "service": g("service.name") or g("winlog.event_data.TaskName"),
           "record_id": g("winlog.record_id")}
    return {k: v for k, v in row.items() if v not in (None, "", [])}
