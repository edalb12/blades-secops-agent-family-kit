"""Stored runs: what a package's results/ say, read offline."""
import hashlib
import json
from pathlib import Path

from . import convert


def query_sha256(pkg):
    """sha256 of the rule's converted query now (not the committed
    backends file)."""
    return hashlib.sha256(convert.convert(pkg).encode()).hexdigest()


def load(pkg, name):
    p = Path(pkg) / "results" / f"{name}.json"
    if not p.exists():
        return None
    return json.loads(p.read_text())


def status(res, rule_id, qsha):
    """-> (status, why). Only status 'pass' is a pass."""
    if res is None:
        return "missing", "no stored result"
    if res.get("rule") != rule_id:
        return "stale", f"result is for rule {res.get('rule')}"
    if res.get("query_sha256") != qsha:
        return "stale", "run at an older query: re-run the test"
    out = res.get("outcome")
    if out == "pass":
        return "pass", ""
    if out in ("fail", "unscored"):
        return out, res.get("why") or f"{res.get('hits', '?')} hits"
    return "invalid", f"outcome {out!r}"
