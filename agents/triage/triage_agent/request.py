"""A request to investigate, `secops-request/1`."""
import re
from datetime import timedelta

from . import records, times, verdict as _verdict

FORMAT = "secops-request/1"
TEMPLATE = "investigate/1"
QUESTION = ("Triage graded alert {alert} as {verdict} under the {playbook} playbook: "
            "from the cited events, is this an intrusion on the host and account it names?")
MUTABLE = ("body_sha256", "status", "status_at", "reply")
_INCIDENT = re.compile(r"^[A-Z]{2,6}-[0-9]{8}T[0-9]{6}Z(-[a-z0-9]+){0,6}$")


class RequestError(Exception):
    def __init__(self, problems):
        super().__init__("the request is not valid: " + "; ".join(
            f"{p} ({v})" for p, v in problems))
        self.problems = problems


def body_sha256(rec):
    return records.sha256({k: v for k, v in rec.items() if k not in MUTABLE})


def verdict_path(v):
    """Where the verdict record is written, relative to the run's folder."""
    return f"verdicts/{v['id']}.json"


def _evidence(alert, v):
    ev = [{"kind": "alert", "ref": "alert:" + alert["secops.alert.id"]}]
    ev += [{"kind": "event", "ref": f"event:{e['ref']['index']}/{e['ref']['id']}"}
           for e in alert["secops.alert.events"] if e["how"] == "cited"]
    ev.append({"kind": "record", "ref": verdict_path(v),
               "sha256": records.sha256_bytes(_verdict.dumps(v))})
    return ev


def make(alert, v, *, incident, created, due_minutes, checker):
    t = times.parse(created)
    if t is None:
        raise RequestError([("created", "not a UTC time")])
    if not isinstance(incident, str) or not _INCIDENT.match(incident):
        raise RequestError([("incident", "not an incident id")])
    tag = records.sha256(["triage-agent", alert["secops.alert.id"],
                          alert["secops.alert.as_of"]])[:12]
    rec = {"format": FORMAT,
           "id": f"REQ-{t.strftime('%Y%m%dT%H%M%SZ')}-investigate-{tag}",
           "parent": None, "incident": incident,
           "from": "triage-agent", "to": "dfir-agent", "kind": "investigate",
           "question": QUESTION.format(alert=alert["secops.alert.id"], verdict=v["verdict"],
                                       playbook=v["playbook"]),
           "question_template": TEMPLATE,
           "evidence": _evidence(alert, v),
           "created": times.show(t), "as_of": alert["secops.alert.as_of"],
           "due": times.show(t + timedelta(minutes=int(due_minutes))),
           "status": "open", "status_at": times.show(t), "reply": None}
    rec["body_sha256"] = body_sha256(rec)
    return validate(rec, checker)


def validate(rec, checker):
    """The pinned records schema and the body hash (checker: reply.Checker)."""
    bad = [(m, "records") for m in checker.request_problems(rec)]
    if bad:
        raise RequestError(bad)
    return rec
