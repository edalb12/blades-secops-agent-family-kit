"""Drop mutations: are the tests strong enough?

  python -I -m detection_agent.dropmut <package-dir>"""
import json
import sys
from pathlib import Path

from sigma.conditions import (ConditionAND, ConditionFieldEqualsValueExpression,
                              ConditionNOT, ConditionOR)

from . import evalrows, package, score, sigma_ref
from .convert import EXACT_FIELDS
from .pipeline import lab_windows

GROUP = {ConditionAND: "and", ConditionOR: "or", ConditionNOT: "not"}


def build(node):
    """A condition node as a plain tree: ('leaf', node) or
    (kind, [children])."""
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return ("leaf", node)
    kind = GROUP.get(type(node))
    if kind is None:
        raise ValueError(f"unsupported condition {type(node).__name__}")
    return (kind, [build(a) for a in node.args])


def evaluate(t, row):
    kind = t[0]
    if kind == "leaf":
        return sigma_ref.match_node(t[1], row)
    if kind == "and":
        return all(evaluate(c, row) for c in t[1])
    if kind == "or":
        return any(evaluate(c, row) for c in t[1])
    return not evaluate(t[1][0], row)


def leaves(t):
    if t[0] == "leaf":
        yield t[1]
        return
    for c in t[1]:
        yield from leaves(c)


def key(t):
    if t[0] == "leaf":
        return f"{t[1].field}={t[1].value}"
    return f"{t[0]}({','.join(key(c) for c in t[1])})"


def describe(t):
    """The part, in words, for 'add a test for <part>'."""
    if t[0] == "leaf":
        return f"{t[1].field}: {t[1].value}"
    if t[0] == "not":
        return "NOT " + describe(t[1][0])
    ls = list(leaves(t))
    fields = {x.field for x in ls}
    if len(fields) == 1:
        vals = ", ".join(str(x.value) for x in ls[:3])
        more = f" (+{len(ls) - 3} more)" if len(ls) > 3 else ""
        return f"{fields.pop()} {'in' if t[0] == 'or' else 'all'} "\
               f"[{vals}{more}]"
    return f"{t[0].upper()} of {len(ls)} conditions"


def drops(t):
    """Every single removal from t: (removed subtree, t without it)
    where the second is None if t itself goes."""
    yield t, None
    if t[0] == "leaf":
        return
    for i, c in enumerate(t[1]):
        for gone, new in drops(c):
            rest = t[1][:i] + ([new] if new else []) + t[1][i + 1:]
            yield gone, ((t[0], rest) if rest else None)


def constant_only(t):
    return all(x.field in EXACT_FIELDS for x in leaves(t))


def mutants(tree):
    """[(part, mutant tree)]; one per distinct result, the root's
    own removal and constants-only parts left out."""
    seen, out = {key(tree)}, []
    for gone, new in drops(tree):
        if new is None or constant_only(gone) or key(new) in seen:
            continue
        seen.add(key(new))
        out.append((gone, new))
    return out


def _outcomes(tree, cases):
    """{case: outcome} of the tree on each case's extract rows."""
    out = {}
    for name, (path, rows) in cases.items():
        hits = sorted(i for i, r in rows.items() if evaluate(tree, r))
        out[name] = score.score(path, hits)["outcome"]
    return out


def _cases(meta, fields):
    cases = {}
    for kind in ("fire", "quiet"):
        for ref in meta.get("tests", {}).get(kind, []):
            path = package.case_file(ref["case"])
            if path is not None:
                cases[ref["case"]] = (path, evalrows.case_rows(
                    path, fields)[1])
    return cases


def check(pkg):
    """-> {problems, mutants, killed, survived}."""
    pkg = Path(pkg)
    meta = json.loads((pkg / "package.json").read_text())
    rule = sigma_ref.load(pkg, lab_windows())
    if len(rule.detection.parsed_condition) != 1:
        raise ValueError("one condition only")
    tree = build(rule.detection.parsed_condition[0].parsed)
    fields = evalrows.fields_of([(x.field, None) for x in leaves(tree)])
    cases = _cases(meta, fields)
    problems = []
    base = _outcomes(tree, cases)
    for name, o in base.items():
        if o != "pass":
            problems.append(f"the Sigma reading of the rule is {o} on "
                            f"{name}: the mutants mean nothing")
    rep = {"killed": [], "survived": []}
    muts = mutants(tree) if not problems else []
    for gone, mut in muts:
        by = [n for n, o in _outcomes(mut, cases).items() if o != "pass"]
        row = {"part": describe(gone), "failed": by}
        if by:
            rep["killed"].append(row)
        else:
            rep["survived"].append(row)
            problems.append(f"mutant survived, add a test for: "
                            f"{row['part']}")
    rep.update(problems=problems, mutants=len(muts))
    return rep


if __name__ == "__main__":
    rep = check(sys.argv[1])
    print(f"{rep['mutants']} mutants: {len(rep['killed'])} killed, "
          f"{len(rep['survived'])} survived")
    for p in rep["problems"]:
        print("  ", p)
    sys.exit(1 if rep["problems"] else 0)
