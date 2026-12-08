"""An Elastic detection alert as a record (a draft shape)."""
import hashlib
import re

from . import records, times

FORMAT = "secops-alert/1-draft"

SEVERITIES = ("informational", "low", "medium", "high", "critical")
DETECTORS = ("eql", "query", "threshold", "esql", "new_terms", "saved_query",
             "machine_learning", "threat_match")
TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC = re.compile(r"^TA\d{4}$")

READ = frozenset({
    "kibana.alert.uuid", "kibana.alert.original_time", "kibana.alert.start",
    "kibana.alert.last_detected", "kibana.alert.reason", "kibana.alert.severity",
    "kibana.alert.risk_score", "kibana.alert.ancestors", "kibana.alert.depth",
    "kibana.alert.rule.name", "kibana.alert.rule.rule_id", "kibana.alert.rule.uuid",
    "kibana.alert.rule.version", "kibana.alert.rule.type", "kibana.alert.rule.immutable",
    "kibana.alert.rule.parameters.language", "kibana.alert.rule.parameters.query",
    "kibana.alert.rule.false_positives", "kibana.alert.rule.threat",
})


class AlertError(Exception):
    """The alert cannot be read. `code` is what control flow reads."""

    def __init__(self, code, words):
        super().__init__(words)
        self.code = code


def _get(src, field):
    """A field from a _source with flat dotted keys or nested objects."""
    if field in src:
        return src[field]
    d = src
    for p in field.split("."):
        if not isinstance(d, dict) or p not in d:
            return None
        d = d[p]
    return d


def _flat(src, prefix=""):
    """Every leaf key of a _source, dotted."""
    for k, v in src.items():
        key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict) and not k.startswith("kibana.alert."):
            yield from _flat(v, key)
        else:
            yield key, v


def _withheld(src):
    return {k: v for k, v in _flat(src)
            if k.startswith("kibana.alert.") and k not in READ}


def _scope(src, hosts):
    allowed = {h.lower() for h in hosts}
    if not allowed:
        raise AlertError("no_scope", "the run has no host scope")
    host = _get(src, "host.name")
    if not isinstance(host, str) or host.lower() not in allowed:
        raise AlertError("out_of_scope", "the alert's host is not in the run's scope")
    return host.lower()


def _severity(src, bad):
    s = _get(src, "kibana.alert.severity")
    if isinstance(s, str) and s.lower() in SEVERITIES:
        return s.lower(), s
    bad.append({"field": "secops.alert.severity", "code": "not_in_set"})
    return "unknown", s if isinstance(s, str) else None


def _threat(src, bad):
    """(technique ids, tactic ids) the rule claims, in order, deduped."""
    techs, tactics, wrong = [], [], False
    for t in _get(src, "kibana.alert.rule.threat") or []:
        if not isinstance(t, dict):
            wrong = True
            continue
        ta = (t.get("tactic") or {}).get("id")
        if ta is not None:
            if isinstance(ta, str) and TACTIC.match(ta):
                tactics.append(ta)
            else:
                wrong = True
        for te in t.get("technique") or []:
            ids = [te.get("id")] + [s.get("id") for s in te.get("subtechnique") or []]
            for i in ids:
                if isinstance(i, str) and TECHNIQUE.match(i):
                    techs.append(i)
                else:
                    wrong = True
    if wrong:
        bad.append({"field": "threat.technique.id", "code": "bad_form"})
    return list(dict.fromkeys(techs)), list(dict.fromkeys(tactics))


def _logic(src):
    """Where the rule's reasoning can be read (four kinds)."""
    rid = _get(src, "kibana.alert.rule.rule_id")
    if _get(src, "kibana.alert.rule.immutable") is True and rid:
        return {"kind": "package", "rule_id": rid,
                "version": _get(src, "kibana.alert.rule.version")}
    q = _get(src, "kibana.alert.rule.parameters.query")
    if isinstance(q, str) and q:
        return {"kind": "query",
                "language": _get(src, "kibana.alert.rule.parameters.language"),
                "sha256": hashlib.sha256(records.utf8(q)).hexdigest()}
    return {"kind": "unknown"}


def _entities(src, host):
    out = [{"role": "involved", "kind": "host", "value": host}]
    name = _get(src, "user.name")
    if isinstance(name, str) and name:
        out.append({"role": "involved", "kind": "identity",
                    "value": {"name": name, "realm": _get(src, "user.domain"),
                              "id": _get(src, "user.id")}})
    exe = _get(src, "process.executable")
    if isinstance(exe, str) and exe:
        out.append({"role": "involved", "kind": "process", "value": {
            "executable": exe,
            "command_line": _get(src, "process.command_line"),
            "entity_id": _get(src, "process.entity_id"),
            "parent_executable": _get(src, "process.parent.executable"),
            "parent_entity_id": _get(src, "process.parent.entity_id"),
            "sha256": _get(src, "process.hash.sha256")}})
    return out


def _events(src):
    """The events it cites, by reference (Elastic's ancestors)."""
    out = []
    for a in _get(src, "kibana.alert.ancestors") or []:
        if (isinstance(a, dict) and a.get("type") == "event"
                and isinstance(a.get("id"), str) and isinstance(a.get("index"), str)):
            out.append({"how": "cited", "ref": {"index": a["index"], "id": a["id"]}})
    return out or [{"how": "none"}]


def _times(src, as_of, bad):
    raised = times.parse(_get(src, "@timestamp"))
    if raised is None:
        raise AlertError("no_time", "the alert has no time it was raised")
    when = times.parse(as_of)
    if when is None or when < raised:
        raise AlertError("bad_as_of", "as_of must be a UTC time at or after the alert")
    out = {"@timestamp": times.show(raised), "secops.alert.as_of": times.show(when)}
    for key, field in (("secops.alert.first_activity", "kibana.alert.original_time"),
                       ("secops.alert.last_activity", "kibana.alert.last_detected")):
        v = _get(src, field)
        t = times.parse(v)
        if t is not None:
            out[key] = times.show(t)
        elif v is not None:
            bad.append({"field": key, "code": "bad_time"})
    return out


def from_elastic(hit, *, hosts, as_of):
    """One Elastic alert hit (_index, _id, _source) as a record."""
    src = hit.get("_source") or {}
    aid = _get(src, "kibana.alert.uuid")
    if not isinstance(aid, str) or not aid:
        raise AlertError("no_id", "the alert has no kibana.alert.uuid")
    host = _scope(src, hosts)
    bad = []
    rec = {"format": FORMAT,
           "secops.ref": {"source": "elastic", "index": hit.get("_index"), "id": aid},
           "secops.alert.id": aid, "secops.alert.source": "elastic"}
    rec.update(_times(src, as_of, bad))
    det = _get(src, "kibana.alert.rule.type")
    if det in DETECTORS:
        rec["secops.alert.detector"] = det
    else:
        bad.append({"field": "secops.alert.detector", "code": "not_in_set"})
    rec["rule.id"] = _get(src, "kibana.alert.rule.rule_id")
    rec["rule.name"] = _get(src, "kibana.alert.rule.name")
    rec["rule.version"] = _get(src, "kibana.alert.rule.version")
    rec["secops.rule.logic"] = _logic(src)
    rec["secops.rule.false_positives"] = [
        x for x in _get(src, "kibana.alert.rule.false_positives") or [] if isinstance(x, str)]
    rec["secops.alert.severity"], rec["secops.alert.severity_source"] = _severity(src, bad)
    risk = _get(src, "kibana.alert.risk_score")
    rec["secops.alert.risk_score"] = risk if isinstance(risk, (int, float)) else None
    rec["threat.technique.id"], rec["secops.alert.tactic.id"] = _threat(src, bad)
    rec["secops.alert.title"] = rec["rule.name"]
    rec["secops.alert.description"] = _get(src, "kibana.alert.reason")
    rec["secops.alert.entities"] = _entities(src, host)
    rec["secops.alert.events"] = _events(src)
    rec["secops.withheld"] = _withheld(src)
    rec["secops.invalid"] = bad
    rec["raw"] = src
    return rec


def view(rec):
    """What an agent may read of the record: no withheld, no raw."""
    return {k: v for k, v in rec.items() if k not in ("secops.withheld", "raw")}


def entity(rec, kind):
    """The first entity of a kind, or None."""
    return next((e["value"] for e in rec["secops.alert.entities"] if e["kind"] == kind), None)
