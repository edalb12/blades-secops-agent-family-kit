"""The detection gate, run offline over a package's stored runs.

  python -I -m detection_agent.gate [--expect-external A,B]
         [--json FILE] [--status [OWNER/REPO] SHA]
         [--rules DIR | <package-dir> ...]"""
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import (backtest_check, convert, dropmut, fire_quiet, package,
               parity_check)

CONTEXT = "detection-gate"


def _conversion(pkg):
    meta = json.loads((Path(pkg) / "package.json").read_text())
    query = convert.convert(pkg)
    problems = []
    for b in meta.get("backends", []):
        if b["name"] != convert.backend():
            problems.append(f"backend {b['name']}: no converter here")
            continue
        f = Path(pkg) / b["file"]
        if not f.exists():
            problems.append(f"{b['file']}: missing")
        elif f.read_text(encoding="utf-8").strip() != query:
            problems.append(f"{b['file']} is not what rule.yml converts "
                            "to now: run convert")
    return problems


def steps(expected_external=None):
    return [
        ("package", package.check),
        ("conversion", _conversion),
        ("fire_quiet", lambda p: fire_quiet.check(
            p, expected_external)["problems"]),
        ("mutations", lambda p: dropmut.check(p)["problems"]),
        ("parity", parity_check.check),
        ("backtest", backtest_check.check)]


def run(pkg, expected_external=None):
    """-> {package, pass, steps: [{step, problems}], volume}."""
    out = []
    for name, fn in steps(expected_external):
        try:
            problems = list(fn(pkg))
        except Exception as e:
            problems = [f"the step raised {type(e).__name__}: {e}"]
        out.append({"step": name, "problems": problems})
    try:
        volume = backtest_check.report(pkg)
    except Exception as e:
        volume = [f"backtest report: {type(e).__name__}: {e}"]
    return {"package": str(pkg), "pass": not any(s["problems"] for s in out),
            "steps": out, "volume": volume,
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}


def summary(rep):
    bad = [s for s in rep["steps"] if s["problems"]]
    if not bad:
        return "all steps pass"
    n = sum(len(s["problems"]) for s in bad)
    return f"{n} problems: " + ", ".join(s["step"] for s in bad)


RULE_REPO = os.environ.get("DET_RULE_REPO", "")


def find_packages(rules_dir):
    """Package dirs under a rules/ folder: RULES/<family>/<uuid>/ with
    a package.json. A missing folder is the same as an empty one."""
    root = Path(rules_dir)
    if not root.is_dir():
        return []
    return sorted(p.parent for p in root.glob("*/*/package.json"))


def post_status(repo, sha, reports, run=subprocess.run):
    """Post the commit status for a run over one or more packages.
    The description holds step names and a count, nothing else."""
    if (not re.fullmatch(r"[\w.-]+/[\w.-]+", repo)
            or {".", ".."} & set(repo.split("/"))):
        raise ValueError(f"not OWNER/REPO: {repo!r}")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("SHA must be the full 40-hex commit id")
    ok = all(r["pass"] for r in reports)
    desc = ("0 packages" if not reports else "all steps pass" if ok else "; ".join(
        summary(r) for r in reports if not r["pass"]))[:140]
    run(["gh", "api", f"repos/{repo}/statuses/{sha}",
         "-f", f"state={'success' if ok else 'failure'}",
         "-f", f"context={CONTEXT}", "-f", f"description={desc}"],
        check=True, capture_output=True)
    return ok


def _parse(argv):
    ext, js, status, pkgs, rules = None, None, None, [], None
    a = list(argv)
    while a:
        x = a.pop(0)
        if x == "--expect-external":
            ext = [n for n in a.pop(0).split(",") if n]
        elif x == "--json":
            js = a.pop(0)
        elif x == "--rules":
            rules = a.pop(0)
        elif x == "--status":
            first = a.pop(0)
            status = ((RULE_REPO, first) if re.fullmatch(r"[0-9a-f]{40}", first)
                      else (first, a.pop(0)))
        else:
            pkgs.append(x)
    if rules is not None:
        if pkgs:
            sys.exit("--rules and package dirs do not mix")
        pkgs = find_packages(rules)
    elif not pkgs:
        sys.exit(__doc__)
    return ext, js, status, pkgs


def _print(reports):
    if not reports:
        print("PASS 0 packages")
    for r in reports:
        print(f"{'PASS' if r['pass'] else 'FAIL'} {r['package']}")
        for s in r["steps"]:
            print(f"  {s['step']:11} "
                  f"{'ok' if not s['problems'] else 'FAIL'}")
            for p in s["problems"]:
                print(f"      {p}")
        for line in r["volume"]:
            print("  " + line)


def main(argv):
    ext, js, status, pkgs = _parse(argv)
    reports = [run(p, ext) for p in pkgs]
    _print(reports)
    if js:
        Path(js).write_text(json.dumps(reports, indent=1) + "\n")
    if status:
        post_status(*status, reports)
    return 0 if all(r["pass"] for r in reports) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
