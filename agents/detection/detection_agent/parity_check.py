"""The parity result of a package, checked offline.

  python -I -m detection_agent.parity_check <package-dir>"""
import hashlib
import json
import sys
from pathlib import Path

from . import config, parity, sigma_ref, stored
from .pipeline import lab_windows
from .run_rule import rule_id

COUNTS = ("candidates", "sigma", "converted", "stock")
LISTS = ("converted_only", "sigma_only", "converted_not_in_candidates",
         "stock_missed", "stock_extra")


def read_rows(path):
    """-> (sha256 of the file, [record, ...])."""
    text = Path(path).read_text()
    return (hashlib.sha256(text.encode()).hexdigest(),
            [json.loads(line) for line in text.splitlines() if line])


def recheck(rule, records):
    """The Sigma reading on stored rows against the stored verdicts.
    -> the parity result counts it gives."""
    cand = {r["_id"]: r["row"] for r in records}
    ours = {r["_id"] for r in records if r["converted"]}
    theirs = {r["_id"] for r in records if r["stock"]}
    return parity.compare(rule, cand, ours, theirs)[0]


def check(pkg, rows_dir=None):
    """-> list of problems; empty is a pass."""
    pkg = Path(pkg)
    rid = rule_id(pkg)
    res = stored.load(pkg, "parity")
    if res is None:
        return ["parity: no stored result: run parity"]
    problems = []
    if res.get("rule", rid) != rid:
        problems.append(f"parity: the result is for rule {res['rule']}")
    if res.get("query_sha256") != stored.query_sha256(pkg):
        return problems + ["parity: stale, run at an older converted "
                           "query: run parity again"]
    if res.get("excluded_sha256") != config.BACKTEST_EXCLUDE_SHA256:
        problems.append("parity: read history with another exclusion "
                        "list than the pinned one: run parity again")
    if not res.get("parity"):
        problems.append("parity: the converted query selects other "
                        "events than the Sigma reading "
                        f"({len(res.get('converted_only', []))} only "
                        f"converted, {len(res.get('sigma_only', []))} "
                        "only Sigma)")
    name = res.get("rows_file")
    if not name:
        return problems + ["parity: the rows are not stored (no "
                           "rows_file), so the result cannot be "
                           "re-checked: run parity again"]
    path = Path(rows_dir or config.LOG / rid) / name
    if not path.exists():
        return problems + [f"parity: stored rows {name} are missing"]
    sha, records = read_rows(path)
    if sha != res.get("rows_sha256"):
        return problems + [f"parity: {name} is not the rows the "
                           "result names (sha256 differs)"]
    got = recheck(sigma_ref.load(pkg, lab_windows()), records)
    for k in COUNTS:
        if got[k] != res.get(k):
            problems.append(f"parity: {k} is {res.get(k)} in the "
                            f"result, {got[k]} in the stored rows")
    for k in LISTS:
        if got[k] != res.get(k, []):
            problems.append(f"parity: {k} differs from the stored rows")
    if not got["parity"]:
        problems.append("parity: the Sigma reading on the stored rows "
                        "selects other events than the converted query "
                        f"did ({len(got['converted_only'])} only "
                        f"converted, {len(got['sigma_only'])} only Sigma)")
    return problems


if __name__ == "__main__":
    probs = check(sys.argv[1])
    for p in probs:
        print("  ", p)
    print("PASS" if not probs else f"FAIL: {len(probs)} problems")
    sys.exit(1 if probs else 0)
