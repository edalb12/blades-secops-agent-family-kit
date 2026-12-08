"""Read one alert from the alerts index, read-only, through the core."""
import re

from secops_agent_core import profile as _profile

from . import alert as _alert

AGENT = "triage-agent"
_ID = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


class ReadError(Exception):
    def __init__(self, code, words):
        super().__init__(words)
        self.code = code


def _gate(client, approved):
    if not isinstance(approved, _profile.Approved):
        raise _profile.ProfileError("the run was not given an approved profile")
    if client.index != approved.index:
        raise _profile.ProfileError("the client's index is not the profile's scope")
    _profile.check_run(approved, client.pseudonyms)


def get_alert(client, approved, alert_id, *, hosts, as_of):
    """The alert with this kibana.alert.uuid, as a record."""
    _gate(client, approved)
    if not isinstance(alert_id, str) or not _ID.match(alert_id):
        raise ReadError("bad_id", "the alert id is not in its form")
    body = {"size": 2, "track_total_hits": True,
            "query": {"bool": {"filter": [{"term": {"kibana.alert.uuid": alert_id}}]}}}
    res = client.call("POST", f"/{approved.index}/_search", body,
                      tag=f"{AGENT}/{alert_id[:16]}/alert")
    if res.get("timed_out") or (res.get("_shards") or {}).get("failed"):
        raise ReadError("incomplete", "the alerts index gave an incomplete reply")
    hits = (res.get("hits") or {}).get("hits") or []
    if not hits:
        raise ReadError("not_found", "no alert has this id")
    if len(hits) > 1:
        raise ReadError("ambiguous", "more than one alert has this id")
    return _alert.from_elastic(hits[0], hosts=hosts, as_of=as_of)
