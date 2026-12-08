"""Rule mutations for the test harness.

  python -I -m detection_agent.mutate case <package-dir> <case.json> ..."""
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

from . import run_rule


def swap(v):
    if isinstance(v, str):
        return v.swapcase()
    if isinstance(v, list):
        return [swap(x) for x in v]
    if isinstance(v, dict):
        return {k: swap(x) for k, x in v.items()}
    return v


def case_mutant(pkg, dest):
    """Copy pkg to dest with every detection string case-swapped
    (the condition line and field names are left alone)."""
    shutil.copytree(pkg, dest)
    p = Path(dest) / "rule.yml"
    rule = yaml.safe_load(p.read_text(encoding="utf-8"))
    det = rule["detection"]
    for k, v in det.items():
        if k != "condition":
            det[k] = swap(v)
    p.write_text(yaml.safe_dump(rule, sort_keys=False,
                                allow_unicode=True), encoding="utf-8")
    return Path(dest)


def check_case(pkg, case_paths, runner=None):
    """-> (same: bool, rows). Runs original and mutant on each
    case; same hits on every case is a pass."""
    runner = runner or run_rule.Runner()
    with tempfile.TemporaryDirectory() as d:
        orig = Path(d) / "orig"
        shutil.copytree(pkg, orig)
        mut = case_mutant(pkg, Path(d) / "mutant")
        q0, r0 = run_rule.run(orig, case_paths, runner)
        q1, r1 = run_rule.run(mut, case_paths, runner)
    rows = []
    for a, b in zip(r0, r1):
        same = (set(a["hit_facts"]) == set(b["hit_facts"])
                and a["outcome"] == b["outcome"])
        rows.append({"case": a["case"], "hits": a["hits"],
                     "mutant_hits": b["hits"], "outcome": a["outcome"],
                     "mutant_outcome": b["outcome"], "same": same})
    return all(r["same"] for r in rows), rows


if __name__ == "__main__":
    if sys.argv[1] != "case":
        sys.exit("mutations: case")
    ok, rows = check_case(sys.argv[2], sys.argv[3:])
    for r in rows:
        print(f"{'SAME' if r['same'] else 'DIFF':4} {r['case']}: "
              f"{r['hits']} hits ({r['outcome']}) vs mutant "
              f"{r['mutant_hits']} ({r['mutant_outcome']})")
    sys.exit(0 if ok else 1)
