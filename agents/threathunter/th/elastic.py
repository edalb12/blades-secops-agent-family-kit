"""The Elastic adapter: the core's (secops_agent_core.elastic),
with the hunter's templates and its name in every X-Opaque-Id
("threathunter/<hunt>/<qid>")."""
from secops_agent_core import elastic as _core
from secops_agent_core.elastic import (ALLOWED, EVENT_FIELDS,  # noqa: F401
                                       INDEX, NEEDS, TIME_FIELDS,
                                       Client, HTTPTransport,
                                       TapedTransport, _settings,
                                       check_window, event_row,
                                       flat_get, get, parse_time)

from secops_agent_core import profile as _profile

from . import config
from . import templates as T


def approved():
    """The run's approved profile: found by name
    under config.ROOT; any refusal is a ProfileError and the run does
    not start."""
    return _profile.load_for_run(config.PROFILE, root=config.ROOT)


class _Templates:
    """The hunter's templates, with the host spelling from the
    profile's host form: the builder takes the
    hosts as the source spells them, not lower case by its own rule."""

    def __init__(self, host):
        self._host = host

    def __getattr__(self, name):
        return getattr(T, name)

    def build(self, t, params, w, hosts, cap, needs, schema):
        return T.build(t, params, w, [self._host(h) for h in hosts],
                       cap, needs, schema)


class ElasticSource(_core.ElasticSource):
    def __init__(self, store, hunt_id, client=None, *, profile=None):
        super().__init__(store, hunt_id, client, templates=T,
                         agent="threathunter", profile=profile or approved())
        self.T = _Templates(self._host)

    def recount(self, query_id, row_id):
        """One template row counted again at the source, for the
        verifier (a counted citation): the
        logged query narrowed to the row's key values, with the
        same aggregations. The row as the source gives it now,
        or None. Not logged as a hunt query (like reopen_event,
        it doesn't count against the budget)."""
        import json
        entry = self.store.entry(query_id)
        row = self.store.row(query_id, row_id)
        if not entry or entry["kind"] != "template" or row is None:
            return None
        sent = json.loads(entry["text"])
        t = T.TEMPLATES[entry["template"]]
        comp = sent["aggs"]["g"]["composite"]
        keys = [(c, v["terms"]["field"]) for s in comp["sources"]
                for c, v in s.items()]
        must = list(sent["query"]["bool"]["filter"])
        must_not = []
        for col, field in keys:
            v = row.get(col)
            if v is None:
                must_not.append({"exists": {"field": field}})
            else:
                must.append({"term": {field: v}})
        body = {**sent, "query": {"bool": {"filter": must,
                                           "must_not": must_not}}}
        res = self.c.call("POST", f"/{INDEX}/_search", body,
                          self._tag("verify"))
        rows, _ = T.parse(t, res, keys, comp["size"], entry["window"])
        for r in rows:
            if all(r.get(c) == row.get(c) for c, _ in keys):
                return r
        return None
