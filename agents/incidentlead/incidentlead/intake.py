"""The alert intake: Elastic is the first signal."""
import json
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import request as rq
from .canon import dump

FORMAT = "incidentlead-alert/1"
CONF_FORMAT = "incidentlead-intake/1"
CONF_KEYS = {"format", "recording", "host", "rule_id", "profile", "profile_root",
             "key_file", "map_file", "poll_s", "timeout_s", "lookback_s"}
OPTIONAL_KEYS = {"time_field", "rule_file"}
AGENT = "incidentlead-agent"
FIELDS = {
    "id": "kibana.alert.uuid",
    "time": "@timestamp",
    "start": "kibana.alert.start",
    "original_time": "kibana.alert.original_time",
    "rule_name": "kibana.alert.rule.name",
    "rule_id": "kibana.alert.rule.rule_id",
    "rule_uuid": "kibana.alert.rule.uuid",
    "severity": "kibana.alert.severity",
    "risk_score": "kibana.alert.risk_score",
    "host": "host.name",
    "user": "user.name",
    "rule_query": "kibana.alert.rule.parameters.query",
    "process": "process.name",
    "parent": "process.parent.name",
    "command_line": "process.command_line",
    "threat": "kibana.alert.rule.threat",
    "ancestors": "kibana.alert.ancestors",
}
TIME_FIELDS = ("@timestamp", "event.ingested")
ALERT_ID = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
RULE_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
INDEX = re.compile(r"^\.?[a-z0-9][a-z0-9._-]{0,200}$")
TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$")
SEVERITIES = ("informational", "low", "medium", "high", "critical")
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
TEXT = re.compile(r"^[^\x00-\x1f\x7f]{1,200}$")
LONG = re.compile(r"^[^\x00-\x08\x0b-\x1f\x7f]{1,2000}$")


class IntakeError(Exception):
    """The intake stopped. `code` is what control flow reads."""

    def __init__(self, code, words):
        super().__init__(words)
        self.code = code


@dataclass(frozen=True)
class Conf:
    doc: dict

    def __getattr__(self, k):
        try:
            return self.doc[k]
        except KeyError:
            raise AttributeError(k) from None


def load_conf(path):
    """The intake config (data, never code): the recording, its host, the
    demo rule's rule_id, the alerts profile and the key file by path."""
    try:
        d = json.loads(Path(path).read_text())
    except (OSError, ValueError) as x:
        raise IntakeError("conf", f"the intake config cannot be read ({type(x).__name__})") \
            from None
    if not isinstance(d, dict) or d.get("format") != CONF_FORMAT or \
            not CONF_KEYS <= set(d) <= CONF_KEYS | OPTIONAL_KEYS:
        raise IntakeError("conf", f"not a {CONF_FORMAT} document with exactly its keys")
    d.setdefault("time_field", "@timestamp")
    d.setdefault("rule_file", None)
    if d["rule_file"] is not None and not isinstance(d["rule_file"], str):
        raise IntakeError("conf", "rule_file is a path, or null")
    if d["time_field"] not in TIME_FIELDS:
        raise IntakeError("conf", "time_field is @timestamp or event.ingested")
    if not (isinstance(d["host"], str) and rq.NAME.match(d["host"])):
        raise IntakeError("conf", "host is not a host name in its strict form")
    if d["rule_id"] is not None and not (isinstance(d["rule_id"], str)
                                         and RULE_ID.match(d["rule_id"])):
        raise IntakeError("conf", "rule_id is not in its form")
    for k, low in (("poll_s", 1), ("timeout_s", 1), ("lookback_s", 0)):
        if type(d[k]) is not int or not low <= d[k] <= 3600:
            raise IntakeError("conf", f"{k} is a whole number of seconds, {low} to 3600")
    return Conf(d)


def _get(src, field):
    if field in src:
        return src[field]
    d = src
    for p in field.split("."):
        if not isinstance(d, dict) or p not in d:
            return None
        d = d[p]
    return d


def _techniques(threat):
    """The rule author's ATT&CK tags: technique and sub-technique IDs in
    their strict form, sorted. A tag out of form is left out and counted."""
    out, bad = set(), 0
    for t in threat if isinstance(threat, list) else []:
        for tech in (t.get("technique") or []) if isinstance(t, dict) else []:
            for x in [tech] + list(tech.get("subtechnique") or []):
                i = x.get("id") if isinstance(x, dict) else None
                if isinstance(i, str) and TECHNIQUE.match(i):
                    out.add(i)
                else:
                    bad += 1
    return sorted(out), bad


def extract(hit, *, host):
    """One Elastic hit as an incidentlead-alert/1 record: the closed field
    list only, each in its form. A bad optional field is null and named in
    `invalid` (a bad field costs the field, never the alert); a missing or
    bad ID, index, time or rule ID, or a host other than HOST, stops."""
    src = hit.get("_source") if isinstance(hit, dict) else None
    if not isinstance(src, dict):
        raise IntakeError("bad_alert", "the hit has no _source")
    index = hit.get("_index")
    if not (isinstance(index, str) and INDEX.match(index)):
        raise IntakeError("bad_alert", "the hit's index is not in its form")
    v = {k: _get(src, f) for k, f in FIELDS.items()}
    _required(v, host)
    invalid = _optional(v)
    tags, bad_tags = _techniques(v.pop("threat"))
    if bad_tags:
        invalid.append("threat")
    replay = _replay_index(v.pop("ancestors"))
    return {"format": FORMAT, "index": index, **v, "host": v["host"].lower(),
            "replay_index": replay, "rule_author_techniques": tags, "invalid": invalid}


def source_index(src):
    """The index of the document an alert was raised on: the lowest depth
    of kibana.alert.ancestors (a dotted key, nested objects, or a flattened
    .index field), as DFIR's export rule reads it, in its
    form; None when the alert names none."""
    anc = _get(src, "kibana.alert.ancestors")
    if isinstance(anc, dict):
        anc = [anc]
    if isinstance(anc, list):
        anc = [a for a in anc if isinstance(a, dict) and a.get("index")]
        if anc:
            i = min(anc, key=lambda a: a.get("depth") if type(a.get("depth")) is int else 0)
            i = i["index"]
            return i if isinstance(i, str) and INDEX.match(i) else None
    ix = _get(src, "kibana.alert.ancestors.index")
    if isinstance(ix, list):
        ix = ix[0] if ix else None
    return ix if isinstance(ix, str) and INDEX.match(ix) else None


def _replay_index(ancestors):
    """The index the alert was raised over (one replay, one
    incident): its source index, the lowest-depth ancestor's."""
    return source_index({"kibana.alert.ancestors": ancestors})


def _required(v, host):
    """The fields an alert cannot go without, in their forms, or stop."""
    if not (isinstance(v["id"], str) and ALERT_ID.match(v["id"])):
        raise IntakeError("bad_alert", "the alert's ID is not in its form")
    if not (isinstance(v["time"], str) and TIME.match(v["time"])):
        raise IntakeError("bad_alert", "the alert's time is not a UTC time")
    if not (isinstance(v["rule_id"], str) and RULE_ID.match(v["rule_id"])):
        raise IntakeError("bad_alert", "the alert's rule_id is not in its form")
    h = v["host"]
    if not (isinstance(h, str) and rq.NAME.match(h)) or h.lower() != host.lower():
        raise IntakeError("out_of_scope", "the alert's host is not the recording's host")


OPTIONAL = (("start", lambda x: isinstance(x, str) and TIME.match(x)),
            ("original_time", lambda x: isinstance(x, str) and TIME.match(x)),
            ("rule_name", lambda x: isinstance(x, str) and TEXT.match(x)),
            ("rule_uuid", lambda x: isinstance(x, str) and TEXT.match(x)),
            ("user", lambda x: isinstance(x, str) and TEXT.match(x)),
            ("process", lambda x: isinstance(x, str) and TEXT.match(x)),
            ("parent", lambda x: isinstance(x, str) and TEXT.match(x)),
            ("rule_query", lambda x: isinstance(x, str) and LONG.match(x)),
            ("command_line", lambda x: isinstance(x, str) and LONG.match(x)),
            ("severity", lambda x: x in SEVERITIES),
            ("risk_score", lambda x: type(x) in (int, float) and 0 <= x <= 100))


def _optional(v):
    """Each optional field kept in its form, else set to null and named."""
    invalid = []
    for k, ok in OPTIONAL:
        if v[k] is not None and not ok(v[k]):
            v[k] = None
            invalid.append(k)
    return invalid


def new_alert_query(rule_id, since):
    """The first alert of RULE_ID at or after SINCE, oldest first."""
    return {"size": 1, "track_total_hits": True, "_source": {"includes": sorted(FIELDS.values())},
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {"bool": {"filter": [
                {"term": {"kibana.alert.rule.rule_id": rule_id}},
                {"range": {"@timestamp": {"gte": rq.utc(since)}}}]}}}


def kept_query(rule_id, index):
    """The first alert, by time, of RULE_ID raised on the kept replay INDEX."""
    return {"size": 1, "track_total_hits": True, "_source": {"includes": sorted(FIELDS.values())},
            "sort": [{"@timestamp": {"order": "asc"}}],
            "query": {"bool": {"filter": [
                {"term": {"kibana.alert.rule.rule_id": rule_id}},
                {"term": {"kibana.alert.ancestors.index": index}}]}}}


def by_id_query(alert_id):
    return {"size": 2, "track_total_hits": True, "_source": {"includes": sorted(FIELDS.values())},
            "query": {"bool": {"filter": [{"term": {"kibana.alert.uuid": alert_id}}]}}}


def _hits(res):
    """The hits, or None for an incomplete reply (never 'no alert')."""
    if not isinstance(res, dict) or res.get("timed_out") or \
            (res.get("_shards") or {}).get("failed"):
        return None
    return (res.get("hits") or {}).get("hits") or []


def poll(search, conf, since, *, sleep=time.sleep, clock=time.monotonic, say=print):
    """Plan A. search(body) -> the reply. Asks every conf.poll_s seconds
    until conf.timeout_s is spent; returns (alert record, polls). Prints
    the poll count and counts of incomplete or failed asks, never a value."""
    if conf.rule_id is None:
        raise IntakeError("conf", "the intake config names no rule_id yet")
    body = new_alert_query(conf.rule_id, since)
    t_end = clock() + conf.timeout_s
    polls = incomplete = failed = 0
    while True:
        polls += 1
        try:
            hits = _hits(search(body))
            incomplete += hits is None
        except OSError:
            hits, failed = None, failed + 1
        if hits:
            say(f"intake: alert found on poll {polls} ({incomplete} incomplete, "
                f"{failed} failed)")
            return extract(hits[0], host=conf.host), polls
        if clock() + conf.poll_s > t_end:
            raise IntakeError("timeout", f"no alert of the rule in {conf.timeout_s} s "
                              f"({polls} polls, {incomplete} incomplete, {failed} failed)")
        if polls % 4 == 0:
            say(f"intake: waiting, poll {polls}")
        sleep(conf.poll_s)


def by_id(search, conf, alert_id):
    """Plan B: the one kept alert with this ID, of the demo's rule."""
    if not (isinstance(alert_id, str) and ALERT_ID.match(alert_id)):
        raise IntakeError("bad_id", "the alert ID is not in its form")
    try:
        hits = _hits(search(by_id_query(alert_id)))
    except OSError:
        raise IntakeError("unreachable", "the alerts index could not be read") from None
    if hits is None:
        raise IntakeError("incomplete", "the alerts index gave an incomplete reply")
    if not hits:
        raise IntakeError("not_found", "no alert has this ID")
    if len(hits) > 1:
        raise IntakeError("ambiguous", "more than one alert has this ID")
    a = extract(hits[0], host=conf.host)
    if conf.rule_id is not None and a["rule_id"] != conf.rule_id:
        raise IntakeError("wrong_rule", "the alert is not of the demo's rule")
    return a


def by_kept(search, conf, index):
    """Plan B by the kept replay index: the demo rule's first alert by time
    on that index (one replay raises many; the first is taken)."""
    if not (isinstance(index, str) and INDEX.match(index)):
        raise IntakeError("bad_index", "the kept index name is not in its form")
    if conf.rule_id is None:
        raise IntakeError("conf", "the intake config names no rule_id yet")
    try:
        hits = _hits(search(kept_query(conf.rule_id, index)))
    except OSError:
        raise IntakeError("unreachable", "the alerts index could not be read") from None
    if hits is None:
        raise IntakeError("incomplete", "the alerts index gave an incomplete reply")
    if not hits:
        raise IntakeError("not_found", "no alert of the rule on this kept index")
    return extract(hits[0], host=conf.host)


def alert_t0(alert):
    """The run's clock start: the alert's raised time (kibana.alert.start,
    else @timestamp), to the second, rounded up. From the alert alone, so
    two runs from one kept alert keep the same times."""
    s = alert["start"] or alert["time"]
    t = datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=UTC)
    fraction = s[20:-1] if s[19] == "." else ""
    return t + timedelta(seconds=1) if fraction.strip("0") else t


def to_request(alert, *, window, t0, due_s=1200):
    """The opening request from one alert: investigate/1 on the alert's
    host over the recording's window, as of the alert's raised time. The
    one evidence reference is alert:INDEX/ID."""
    start, end = window
    stamp = t0.strftime("%Y%m%dT%H%M%SZ")
    return rq.make(rid=f"REQ-{stamp}-alert", incident=f"INC-{stamp}", parent=None,
                   frm=AGENT, to=AGENT, template="investigate/1", hosts=[alert["host"]],
                   start=start, end=end,
                   evidence=[{"kind": "alert", "ref": f"alert:{alert['index']}/{alert['id']}"}],
                   now=t0, as_of=t0, due_s=due_s)


def write(alert, out):
    """alert.json in the run's out folder (lab, mode 600)."""
    p = Path(out) / "alert.json"
    p.write_text(dump(alert))
    p.chmod(0o600)
    return p


def elastic_search(conf):
    """search(body) over the core's Elastic client, behind the approved
    alerts profile's gate. The key file and the map are read by the core
    by path; nothing here reads them."""
    from types import SimpleNamespace

    from secops_agent_core import elastic, errors, profile, settings
    expand = (lambda p: str(Path(p).expanduser()) if p else None)
    settings.use(SimpleNamespace(ROOT=expand(conf.profile_root),
                                 ELASTIC_ENV=Path(expand(conf.key_file)),
                                 PSEUDONYM_FILE=expand(conf.map_file)))
    approved = profile.load_for_run(conf.profile)
    client = elastic.Client(index=approved.index)
    profile.check_run(approved, client.pseudonyms)

    def search(body):
        try:
            return client.call("POST", f"/{approved.index}/_search", body,
                               tag=f"{AGENT}/intake/alert")
        except errors.ToolError as x:
            raise OSError(type(x).__name__) from None
    return search
