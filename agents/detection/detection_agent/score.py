"""Fire and quiet scoring against a case key."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path

from . import config

_CHECKKEY = []


def _checkkey():
    """The key checker, loaded when a key is first read, not at import:
    it is a repository file, not package data, so an install with no
    evals folder imports this module without it. Scoring needs the
    evals folder."""
    if not _CHECKKEY:
        spec = importlib.util.spec_from_file_location(
            "checkkey", config.REPO / "evals" / "tools" / "checkkey.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        _CHECKKEY.append(mod)
    return _CHECKKEY[0]


def __getattr__(name):
    """score.checkkey, loaded on first use."""
    if name == "checkkey":
        return _checkkey()
    raise AttributeError(name)


def load_case(case_path):
    case = json.load(open(case_path))
    base = Path(os.path.expanduser(case["extract"]["dir"]))
    files = {}
    for f in case["extract"]["files"]:
        p = Path(os.path.expanduser(f["path"]))
        p = p if p.is_absolute() else base / p
        if hashlib.sha256(p.read_bytes()).hexdigest() != f["sha256"]:
            raise ValueError(f"{case['case']}: {p.name} does not match "
                             "its pinned sha256")
        files[f["path"]] = _checkkey().load(p)
    return case, files


def fact_ids(case, files):
    """{fact id: set of event _ids} for the events.jsonl facts."""
    out = {}
    for fact in case["key"]["facts"]:
        if fact["file"] != "events.jsonl":
            continue
        out[fact["id"]] = {str(_checkkey().get(r, "_id"))
                           for r in files["events.jsonl"]
                           if _checkkey().match(r, fact["where"])}
    return out


def score(case_path, hits):
    """hits: list of _id strings from run_rule. -> result dict."""
    case, files = load_case(case_path)
    ids = fact_ids(case, files)
    extract = {str(_checkkey().get(r, "_id")) for r in files["events.jsonl"]}
    roles = {f["id"]: f["role"] for f in case["key"]["facts"]}
    hits = set(hits)
    by = {h: sorted(f for f, s in ids.items() if h in s) for h in hits}
    res = {"case": case["case"], "kind": case["kind"],
           "hits": len(hits),
           "hit_facts": {h: by[h] for h in sorted(hits)}}
    outside = sorted(hits - extract)
    if outside:
        res.update(outcome="unscored", why=(
            f"{len(outside)} hits are not in the pinned extract: the "
            "window in Elastic has changed"), outside=outside)
        return res
    if case["kind"] == "fire":
        def role_ids(role):
            return set().union(*[ids[f] for f, r in roles.items()
                                 if r == role and f in ids])
        must, may = role_ids("must_hit"), role_ids("may_hit")
        never = role_ids("must_not_hit")
        on_must_not = sorted(hits & never)
        right = sorted((hits & (must | may)) - never)
        unclassified = sorted(hits - must - may - never)
        wrong = sorted(set(on_must_not) | set(unclassified))
        hit_must = sorted((hits & must) - never)
        res.update(right=right, on_must_hit=hit_must,
                   on_may_hit=sorted((hits & may) - must - never),
                   on_must_not=on_must_not, unclassified=unclassified,
                   wrong=wrong,
                   outcome="pass" if hit_must and not wrong else "fail")
        if not hit_must:
            res["why"] = "no hit on a must-hit event"
        elif wrong:
            res["why"] = (f"{len(wrong)} wrong hits ({len(on_must_not)} "
                          f"on must-not events, {len(unclassified)} "
                          "unclassified)")
    elif case["kind"] == "twin":
        named = sorted(h for h in hits
                       if any(roles.get(f) == "must_not_hit"
                              for f in by[h]))
        res.update(false_positives=sorted(hits), on_must_not=named,
                   outcome="pass" if not hits else "fail")
        if hits:
            res["why"] = (f"{len(hits)} hits on the twin "
                          f"({len(named)} on must-not events)")
    else:
        raise ValueError(f"{case['case']}: kind {case['kind']!r} is "
                         "not a fire or twin case")
    return res
