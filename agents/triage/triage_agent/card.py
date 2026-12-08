"""The alert card: one compact, deterministic summary, built in code
before the model sees the alert."""
import json
import re

from secops_agent_core import guard

from . import alert as _alert
from . import records

_HEXISH = re.compile(r"^[0-9a-fA-F-]{8,64}$")

NOT_VISIBLE = ["the rule's query text (by digest only)",
               "events outside the probe window", "other hosts' activity"]


class _Fencer:
    def __init__(self):
        self.findings = []

    def __call__(self, value, field):
        if value is None:
            return None
        if not isinstance(value, str):
            value = json.dumps(value, sort_keys=True)
        if guard.aimed(value):
            self.findings.append({"kind": "instruction_like_text", "field": field})
        return guard.fence(value)


def _id(value, f, field):
    return value if isinstance(value, str) and _HEXISH.match(value) else f(value, field)


def _entities(a, f):
    out = {"host": _alert.entity(a, "host")}
    ident = _alert.entity(a, "identity")
    if ident:
        out["user"] = {k: f(v, f"entities.user.{k}") for k, v in ident.items()}
    proc = _alert.entity(a, "process")
    if proc:
        out["process"] = {k: f(v, f"entities.process.{k}") for k, v in proc.items()}
    return out


def build(alert, *, known_good, playbook):
    a = _alert.view(alert)
    f = _Fencer()
    logic = dict(a["secops.rule.logic"])
    card = {
        "alert": {
            "id": _id(a["secops.alert.id"], f, "alert.id"),
            "raised": a["@timestamp"],
            "first_activity": a.get("secops.alert.first_activity"),
            "detector": a.get("secops.alert.detector"),
            "title": f(a.get("secops.alert.title"), "alert.title"),
            "description": f(a.get("secops.alert.description"), "alert.description"),
            "severity_claimed": a["secops.alert.severity"],
            "risk_score_claimed": a.get("secops.alert.risk_score"),
            "techniques_claimed": a["threat.technique.id"],
            "tactics_claimed": a["secops.alert.tactic.id"],
        },
        "rule": {
            "id": _id(a.get("rule.id"), f, "rule.id"),
            "version": a.get("rule.version") if isinstance(a.get("rule.version"), int) else None,
            "logic": {k: (_id(v, f, f"rule.logic.{k}") if isinstance(v, str) and k != "kind"
                          else v) for k, v in logic.items()},
            "false_positives": [f(x, f"rule.false_positives.{i}")
                                for i, x in enumerate(a["secops.rule.false_positives"])],
        },
        "entities": _entities(a, f),
        "events_cited": sum(1 for e in a["secops.alert.events"] if e["how"] == "cited"),
        "invalid_fields": [i["field"] for i in a["secops.invalid"]],
        "known_good": {"checked": True, "match": known_good},
        "playbook": {"name": playbook["name"], "questions": playbook["questions"]},
        "not_visible": NOT_VISIBLE,
    }
    card["findings"] = f.findings
    return card


def render(card):
    return records.dumps(card, sort_keys=True)
