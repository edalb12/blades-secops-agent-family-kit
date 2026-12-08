"""Playbooks: the same questions in the same order, every time."""

CREDENTIAL_TECHNIQUES = ("T1003", "T1552", "T1555", "T1558")

PLAYBOOKS = {
    "credential_access": {
        "name": "credential_access",
        "model": True,
        "steps": ["reopen_cited", "lineage_back", "lineage_forward"],
        "questions": [
            "Does the cited event show what the rule claims?",
            "What launched the process, and from which session?",
            "What did the process start next?",
        ],
    },
    "generic": {
        "name": "generic",
        "model": False,
        "steps": ["reopen_cited"],
        "questions": ["Does the cited event show what the rule claims?"],
    },
}


def pick(alert):
    techs = alert.get("threat.technique.id") or []
    if ("TA0006" in (alert.get("secops.alert.tactic.id") or [])
            or any(t.split(".")[0] in CREDENTIAL_TECHNIQUES for t in techs)):
        return PLAYBOOKS["credential_access"]
    return PLAYBOOKS["generic"]
