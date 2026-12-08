"""Rule package checks.

  python -I -m detection_agent.package <package-dir>"""
import json
import sys
from pathlib import Path

import jsonschema

from . import config, convert

SCHEMA = config.REPO / "schemas/rule-package.schema.json"
NOTE_SECTIONS = ["## What it detects", "## Why it matters",
                 "## First three checks", "## Known benign causes",
                 "## What it cannot see", "## Suggested response"]


def case_file(name):
    for sub in ("cases", "gaps"):
        p = config.EVALS / sub / f"{name}.json"
        if p.exists():
            return p
    return None


def check(pkg):
    pkg = Path(pkg)
    problems = []
    meta = json.loads((pkg / "package.json").read_text())
    v = jsonschema.Draft202012Validator(
        json.loads(SCHEMA.read_text()),
        format_checker=jsonschema.FormatChecker())
    problems += [f"package.json: {e.message}" for e in v.iter_errors(meta)]
    rule, rp = convert.validate(pkg)
    problems += rp
    if rule is not None:
        if str(rule.id) != meta.get("id"):
            problems.append(f"id {meta.get('id')} != rule.yml {rule.id}")
        if sorted(convert.techniques(rule)) != sorted(meta.get("techniques", [])):
            problems.append("techniques differ between rule.yml and package.json")
    for kind, refs in meta.get("tests", {}).items():
        for ref in refs:
            cf = case_file(ref["case"])
            if cf is None:
                problems.append(f"{kind} test: no case {ref['case']}")
                continue
            c = json.load(open(cf))
            want = {"fire": "fire", "quiet": "twin"}.get(kind)
            if want and c.get("kind") != want:
                problems.append(f"{kind} test: {ref['case']} is a "
                                f"{c.get('kind')} case")
            sha = [f["sha256"] for f in c["extract"]["files"]
                   if f["path"] == "events.jsonl"]
            if sha != [ref["events_sha256"]]:
                problems.append(f"{kind} test: {ref['case']} events "
                                "sha256 differs from the case manifest")
    note = (pkg / "note.md").read_text() if (pkg / "note.md").exists() else ""
    problems += [f"note.md: missing '{s}'" for s in NOTE_SECTIONS
                 if s not in note]
    return problems


if __name__ == "__main__":
    probs = check(sys.argv[1])
    for p in probs:
        print("  ", p)
    print("PASS" if not probs else f"FAIL: {len(probs)} problems")
    sys.exit(1 if probs else 0)
