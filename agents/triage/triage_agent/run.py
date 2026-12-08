"""One alert, end to end, in code order."""
import json
import time
from pathlib import Path

from secops_agent_core import model

from . import alert as _alert
from . import analyst, card, coverage, knowngood, playbooks, probe, reader, request, route, verdict
from . import budget as _budget

DUE_MINUTES = 30


def model_settings(approved, **kw):
    """The core's model Settings, with the run's data class from its
    approved profile."""
    return model.Settings(data_class=approved.data_class, **kw)


def _reason(decision, grade, playbook, no_rows=False):
    if decision["benign_explanation"]:
        return f"exact match with known-good entry {decision['benign_explanation']['known_good']}"
    if not playbook["model"]:
        return "no playbook in this slice grades this alert type: escalated for a person"
    if no_rows:
        return "the probe returned no events, so no model call was made: escalated for a person"
    if grade and grade.get("grade"):
        return grade["reason"]
    return "no valid grade within the alert's budget: escalated for a person"


def triage_hit(hit, *, hosts, as_of, **kw):
    """(verdict record, request record or None) for one alert hit."""
    return triage(_alert.from_elastic(hit, hosts=hosts, as_of=as_of), hosts=hosts, **kw)


def triage_alert(alert_id, *, alerts_client, alerts_profile, hosts, as_of, **kw):
    """The same, reading the alert by id from the alerts index (its own
    approved profile, read-only)."""
    a = reader.get_alert(alerts_client, alerts_profile, alert_id, hosts=hosts, as_of=as_of)
    return triage(a, hosts=hosts, **kw)


def reply_triager(**kw):
    """triage(alert_id, incident) for reply.answer: triage_alert with
    the request's incident, the rest (clients, profile, scope, register,
    source, model, created, as_of, checker) from the caller."""
    def triage(alert_id, incident):
        return triage_alert(alert_id, incident=incident, **kw)
    return triage


def load_scope(path):
    """The run's host scope: a JSON list of host names, in a file the
    settings name (the lab's lives under the state root, never in code)."""
    hosts = json.loads(Path(path).read_text())
    if not isinstance(hosts, list) or not hosts or not all(
            isinstance(h, str) and h for h in hosts):
        raise ValueError("the scope file is not a list of host names")
    return tuple(h.lower() for h in hosts)


def triage(a, *, hosts, register, source, model, incident, created, budget=None,
           checker, due_minutes=DUE_MINUTES, clock=time.monotonic):
    """(verdict record, request record or None) for one alert record.
    incident: the incident record the request belongs to (the caller's,
    e.g. the runner's); the request names it. checker: reply.Checker
    on a records checkout, for the request's pinned schema. clock: seconds, for
    time_s (a replay passes a fixed one, so its records are equal)."""
    t0 = clock()
    b = budget or _budget.Budget()
    kg = knowngood.match(a, register)
    pb = playbooks.pick(a)
    c = card.build(a, known_good=kg, playbook=pb)
    checks, not_checked, problems, grade, evidence = ["known-good register (exact)"], [], [], None, []
    uncovered, no_rows = [], False
    if kg:
        evidence = [{"known_good": kg}]
    else:
        pr = probe.run(source, a, pb, b, hosts=hosts)
        checks += [s["step"] for s in pr["steps"] if s["status"] == "ok"]
        uncovered = coverage.not_covered(_alert.entity(a, "host"), pr)
        not_checked += pr["not_run"] + [s["step"] for s in pr["steps"] if s["status"] != "ok"]
        no_rows = bool(pb["model"]) and not pr["rows"]
        if pb["model"] and not no_rows:
            grade = analyst.grade(model, c, probe.fenced(pr["rows"]), b)
            problems += grade["problems"]
            evidence = grade["evidence"]
    decision = route.decide(a, known_good=kg, grade=grade)
    v = verdict.make(a, verdict=decision["verdict"], confidence=decision["confidence"],
                     reason=_reason(decision, grade, pb, no_rows), evidence=evidence,
                     benign_explanation=decision["benign_explanation"], checks_run=checks,
                     not_checked=not_checked,
                     recommended_action=decision["recommended_action"],
                     playbook=pb["name"], used=b.used(), time_s=clock() - t0,
                     problems=problems, findings=c["findings"], not_covered=uncovered)
    verdict.validate(v)
    if v["recommended_action"] == "recommend_close":
        return v, None
    return v, request.make(a, v, incident=incident, created=created,
                           due_minutes=due_minutes, checker=checker)
