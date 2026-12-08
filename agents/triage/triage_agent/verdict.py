"""The verdict record, `secops-verdict/1` (schema beside it)."""
from . import records

FORMAT = "secops-verdict/1"
VERDICTS = ("expected", "benign", "suspicious", "malicious", "undetermined")
NOT_COVERED = ("alerts_index_unreachable", "host_no_events")
NOT_IN_SLICE = ["related alerts", "prevalence", "change calendar", "asset and identity context"]


class VerdictError(Exception):
    def __init__(self, problems):
        super().__init__("the verdict record is not valid: " + "; ".join(
            f"{p} ({v})" for p, v in problems))
        self.problems = problems


def make(alert, *, verdict, confidence, reason, evidence, benign_explanation, checks_run,
         not_checked, recommended_action, playbook, used, time_s, problems, findings=(), not_covered=()):
    rec = {
        "format": FORMAT,
        "alert_id": alert["secops.alert.id"],
        "alert_ref": alert["secops.ref"],
        "rule": {"id": alert.get("rule.id"), "name": alert.get("rule.name"),
                 "version": alert.get("rule.version")},
        "verdict": verdict, "confidence": confidence, "reason": reason,
        "deciding_evidence": list(evidence),
        "benign_explanation": benign_explanation,
        "checks_run": list(checks_run),
        "not_checked": list(dict.fromkeys(list(not_checked) + NOT_IN_SLICE)),
        "related_alerts": [],
        "recommended_action": recommended_action,
        "playbook": playbook,
        "queries_used": used["queries"], "model_calls_used": used["model_calls"],
        "time_s": round(float(time_s), 3),
        "as_of": alert["secops.alert.as_of"],
        "findings": list(findings), "problems": list(problems),
    }
    if not_covered:
        rec["not_covered"] = [dict(x) for x in not_covered]
    rec["id"] = "verdict-" + records.sha256(
        [rec["alert_id"], rec["as_of"], rec["verdict"], rec["deciding_evidence"]])[:16]
    return rec


def dumps(rec):
    """The verdict record's bytes as written: canonical JSON, UTF-8.
    A request cites the verdict by the sha256 of these bytes."""
    return records.canon(rec).encode()


def validate(rec):
    bad = records.problems(rec, "secops-verdict-1")
    if not bad:
        closes = rec["recommended_action"] == "recommend_close"
        quiet = rec["verdict"] in ("expected", "benign")
        if closes != quiet:
            bad.append(("recommended_action", "close only for expected or benign"))
        if quiet and not rec["benign_explanation"]:
            bad.append(("benign_explanation", "required for expected or benign"))
    if bad:
        raise VerdictError(bad)
    return rec
