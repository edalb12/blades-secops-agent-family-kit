"""The fire and quiet tests of a package, read from its stored runs.
Offline: no Elastic.

  python -I -m detection_agent.fire_quiet <package-dir>"""
import json
import sys
from pathlib import Path

from . import claims, evalrows, package, sigma_ref, stored
from .pipeline import lab_windows
from .run_rule import rule_id


def _refs(meta, kind):
    return [r["case"] for r in meta.get("tests", {}).get(kind, [])]


def _statuses(pkg, rid, qsha, names):
    return {n: stored.status(stored.load(pkg, n), rid, qsha)
            for n in names}


def _external(pkg, meta, rid, qsha, expected):
    ext = meta.get("external_quiet", [])
    out = _statuses(pkg, rid, qsha, [e["case"] for e in ext])
    problems = []
    for e in ext:
        res = stored.load(pkg, e["case"])
        if res and res.get("outcome") != e.get("outcome"):
            problems.append(
                f"external {e['case']}: package.json says "
                f"{e.get('outcome')}, the stored run says "
                f"{res.get('outcome')}")
    have = {e["case"] for e in ext}
    problems += [f"external {n}: a visible twin on a host with the "
                 "rule's data source is not in external_quiet"
                 for n in sorted(set(expected or []) - have)]
    return out, problems


def _fire_rows(rule, fire_status):
    """must-hit rows of the passing fire cases, for the claim proof."""
    cs = claims.positive_claims(rule)
    fields = evalrows.fields_of(
        [(c["field"], None) for c in cs])
    rows = {}
    for name, (st, _) in fire_status.items():
        if st != "pass":
            continue
        cf = package.case_file(name)
        if cf is None:
            continue
        _, all_rows = evalrows.case_rows(cf, fields)
        rows[name] = [all_rows[i] for i in evalrows.must_hit_ids(cf)
                      if i in all_rows]
    return cs, rows


def check(pkg, expected_external=None):
    """-> {problems, fire, quiet, external, claims}."""
    pkg = Path(pkg)
    meta = json.loads((pkg / "package.json").read_text())
    rid, qsha = rule_id(pkg), stored.query_sha256(pkg)
    fire = _statuses(pkg, rid, qsha, _refs(meta, "fire"))
    quiet = _statuses(pkg, rid, qsha, _refs(meta, "quiet"))
    ext, problems = _external(pkg, meta, rid, qsha, expected_external)
    problems += [f"fire {n}: no such case in evals/" for n in fire
                 if package.case_file(n) is None]
    if not fire:
        problems.append("no fire case: a rule needs one that it hits")
    if not quiet:
        problems.append("no own quiet case: a rule needs a twin it "
                        "stays quiet on")
    for kind, group in (("fire", fire), ("quiet", quiet),
                        ("external quiet", ext)):
        problems += [f"{kind} {n}: {st} ({why})"
                     for n, (st, why) in group.items() if st != "pass"]
    rule = sigma_ref.load(pkg, lab_windows())
    cs, rows = _fire_rows(rule, fire)
    proof = claims.proven_by(cs, rows)
    out = []
    for c in cs:
        by = proof[(c["field"], c["value"])]
        said = claims.listed(meta.get("blind_spots", []), c["token"])
        out.append({"field": c["field"], "value": c["value"],
                    "proven_by": by, "listed_untested": said})
        if not by and not said:
            problems.append(
                f"claim {c['field']}: {c['value']} has no fire case: "
                f"add one, or list '{c['token']}' as untested in "
                "blind_spots")
    return {"problems": problems, "fire": fire, "quiet": quiet,
            "external": ext, "claims": out}


if __name__ == "__main__":
    rep = check(sys.argv[1])
    for p in rep["problems"]:
        print("  ", p)
    print("PASS" if not rep["problems"]
          else f"FAIL: {len(rep['problems'])} problems")
    sys.exit(1 if rep["problems"] else 0)
