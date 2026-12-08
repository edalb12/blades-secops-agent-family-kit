"""Detection's rule draft: the body of a `secops-reply/1` reply
(records formats/secops-rule-draft-1).
"""
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

FORMAT = "secops-rule-draft/1"
STEPS = ("package", "conversion", "fire_quiet", "mutations", "parity", "backtest")
RULE_TEXT_MAX = 20000


class DraftError(Exception):
    """code is source_missing (a file or result is not there, or not
    for this rule and query) or out_of_scope."""

    def __init__(self, msg, code="source_missing"):
        super().__init__(msg)
        self.code = code


def sha256(b):
    return hashlib.sha256(b).hexdigest()


def _utc(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def gate_block(report=None, commit=None):
    """The gate as it ended. No report is `not_run`; a report is
    `passed` exactly when no step has a problem."""
    if report is None:
        return {"state": "not_run", "at": None, "problems": 0, "commit": None,
                "steps": [{"name": n, "state": "not_run"} for n in STEPS]}
    by = {s["step"]: s["problems"] for s in report["steps"]}
    if sorted(by) != sorted(STEPS):
        raise DraftError("the gate report does not hold the six steps once each")
    n = sum(len(p) for p in by.values())
    state = "passed" if not n else "failed"
    if state == "passed" and not commit:
        raise DraftError("a passed gate names the commit it ran at")
    return {"state": state, "at": report["at"], "problems": n, "commit": commit,
            "steps": [{"name": s, "state": "failed" if by[s] else "passed"} for s in STEPS]}


def twin_from_result(res, rule_id, query_sha):
    """The twin block from a stored external-twin result: for this
    rule, at the rule's current query, with its window and its hits."""
    if not isinstance(res, dict) or res.get("rule") != rule_id:
        raise DraftError("the twin result is not for this rule")
    if res.get("query_sha256") != query_sha:
        raise DraftError("the twin result was run at an older query")
    w, hits = res.get("window") or {}, res.get("hits")
    if not (w.get("from") and w.get("to")) or not isinstance(hits, int):
        raise DraftError("the twin result has no window or no hit count")
    return {"window": {"start": w["from"], "end": w["to"]}, "alerts": hits,
            "outcome": "clean" if hits == 0 else "fired", "query_sha256": query_sha}


def _slug(family):
    words = re.findall(r"[a-z0-9]+", str(family).lower())[:3]
    return "-".join(w[:12] for w in words) or "rule"


def build_body(*, request_id, as_of, pkg, pkg_path, gate, twin):
    """The body, from the package dir `pkg` (named `pkg_path` in the
    record), a gate block and a twin block."""
    pkg = Path(pkg)
    try:
        pj, rule = (pkg / "package.json").read_bytes(), (pkg / "rule.yml").read_bytes()
        meta = json.loads(pj)
        text = rule.decode("utf-8")
    except (OSError, ValueError) as e:
        raise DraftError(f"the package is not readable: {type(e).__name__}") from None
    if text.encode("utf-8") != rule or not 0 < len(text) <= RULE_TEXT_MAX:
        raise DraftError("rule.yml is empty, too long or not plain UTF-8")
    stamp = _utc(as_of).strftime("%Y%m%dT%H%M%SZ")
    return {
        "format": FORMAT,
        "id": f"DRAFT-{stamp}-{_slug(meta.get('family') or meta.get('title'))}",
        "request": request_id,
        "as_of": as_of,
        "rule_id": meta["id"],
        "title": meta["title"],
        "rule_text": text,
        "package": {"path": pkg_path, "package_sha256": sha256(pj),
                    "rule_sha256": sha256(rule), "version": meta["version"]},
        "gate": gate,
        "twin_backtest": twin,
    }
