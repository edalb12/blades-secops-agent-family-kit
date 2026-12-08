#!/usr/bin/env python3
"""checkkey.py: re-check a case key against its extract.

  python3 -I checkkey.py <case.json> [<case.json> ...]
"""
import hashlib
import json
import os
import sys
from pathlib import Path

import os as _os
_CORE = Path(_os.environ.get("SECOPS_AGENT_CORE", str(Path.home() / "lab/secops-agent-core")))
sys.path.insert(0, str(_CORE))
from secops_agent_core.cases.manifest import scan_case  # noqa: E402


def get(rec, path):
    for base in (rec.get("_source"), rec):
        if not isinstance(base, dict):
            continue
        v = _walk(base, path.split("."))
        if v is not None:
            return v
    if path in ("_id", "_index"):
        return rec.get(path)
    return None


def _walk(d, parts):
    if not parts:
        return d
    if not isinstance(d, dict):
        return None
    for i in range(len(parts), 0, -1):
        k = ".".join(parts[:i])
        if k in d:
            v = _walk(d[k], parts[i:])
            if v is not None:
                return v
    return None


def text(v):
    if isinstance(v, list):
        return " | ".join(text(x) for x in v)
    return str(v)


def match(rec, where):
    for k, want in where.items():
        if k.endswith("#sha256"):
            v = get(rec, k[:-7])
            if v is None or hashlib.sha256(text(v).encode("utf-8")).hexdigest() != want:
                return False
        elif k.endswith("~"):
            v = get(rec, k[:-1])
            if v is None or str(want).lower() not in text(v).lower():
                return False
        elif k.endswith(">="):
            v = get(rec, k[:-2])
            if v is None or str(v) < want:
                return False
        elif k.endswith("<"):
            v = get(rec, k[:-1])
            if v is None or not str(v) < want:
                return False
        else:
            v = get(rec, k)
            if isinstance(want, list):
                if v not in want and str(v) not in [str(w) for w in want]:
                    return False
            elif v != want and str(v) != str(want):
                return False
    return True


def load(path):
    rows = []
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except ValueError:
                rows.append({"_text": line})
    return rows


_OPEN = {None, "", "new", "open", "unknown", "unknownFutureValue"}
_TS = ("resolvedDateTime", "lastUpdateDateTime", "kibana.alert.workflow_status_updated_at")


def _iter(o, path=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from _iter(v, f"{path}.{k}" if path else k)
    elif isinstance(o, list):
        for v in o:
            yield from _iter(v, path)
    else:
        yield path, o


def window_end(case, base):
    """Latest end of the case's own windows: the key's window, the
    extract's query ranges and its MS pull windows (ms-meta.json)."""
    ends = []
    w = case.get("window")
    if isinstance(w, dict) and w.get("to"):
        ends.append(w["to"])
    for q in base.glob("*.query.json"):
        for k, v in _iter(json.load(open(q))):
            if k.endswith("@timestamp.lt") or k.endswith("@timestamp.lte"):
                ends.append(v)
    mm = base / "ms-meta.json"
    if mm.exists():
        ends += [e for _, e in json.load(open(mm)).get("windows", [])]
    return max((str(e)[:19] for e in ends), default=None)


def analyst_state(case, base):
    errs = []
    end = window_end(case, base)
    for f in case.get("agent_sees", []):
        p = Path(os.path.expanduser(f))
        p = p if p.is_absolute() else base / p
        if not p.exists() or p.suffix != ".jsonl":
            continue
        for i, r in enumerate(load(p), 1):
            flat = dict(_iter(r))
            src = {k.split("_source.", 1)[-1]: v for k, v in flat.items()}
            if any(k.split(".")[-1].lower() == "determination" and str(v).lower() == "securitytesting"
                   for k, v in src.items()):
                errs.append(f"{p.name} row {i}: determination securityTesting (an analyst's label)")
                continue
            set_ = [k for k in ("status", "classification", "determination", "kibana.alert.workflow_status",
                                "kibana.alert.workflow_reason")
                    if src.get(k) not in _OPEN and k in src]
            raw = r.get("_source", r) if isinstance(r, dict) else {}
            if isinstance(raw, dict) and raw.get("comments"):
                set_.append("comments")
            if src.get("kibana.alert.workflow_status") == "open":
                set_ = [k for k in set_ if not k.startswith("kibana.alert.workflow")]
            if not set_:
                continue
            ts = max((str(src[k])[:19] for k in _TS if src.get(k)), default=None)
            if end is None or ts is None or ts > end:
                errs.append(f"{p.name} row {i}: analyst state {set_} set at {ts or 'unknown'}, "
                            f"after the case window (ends {end or 'unknown'})")
    return errs


def check(case_path):
    case = json.load(open(case_path))
    base = Path(os.path.expanduser(case["extract"]["dir"]))
    errs, n = [], 0
    files = {}
    for f in case["extract"]["files"]:
        p = Path(os.path.expanduser(f["path"]))
        p = p if p.is_absolute() else base / p
        if not p.exists():
            errs.append(f"missing {p}")
            continue
        sha = hashlib.sha256(p.read_bytes()).hexdigest()
        if sha != f["sha256"]:
            errs.append(f"sha256 of {p.name} is {sha}, manifest says {f['sha256']}")
        files[f["path"]] = load(p)
    for fact in case["key"]["facts"]:
        n += 1
        rows = files.get(fact["file"])
        if rows is None:
            errs.append(f"fact {fact.get('id')}: file {fact['file']} not in extract")
            continue
        hit = [r for r in rows if match(r, fact["where"])]
        if "count" in fact and len(hit) != fact["count"]:
            errs.append(f"fact {fact.get('id')}: {len(hit)} records match, key says {fact['count']}")
        if "ids" in fact:
            got = sorted(str(get(r, "_id")) for r in hit)
            if got != sorted(fact["ids"]):
                errs.append(f"fact {fact.get('id')}: ids {got} != key {sorted(fact['ids'])}")
    if case.get("agent_sees"):
        leaks, allowed = scan_case(case, base)
        errs += leaks
        if allowed:
            print(f"   allowed in {case['case']}: " + "; ".join(f"{v!r} ({w})" for v, w in allowed))
        errs += analyst_state(case, base)
    print(f"{'PASS' if not errs else 'FAIL'} {case['case']}: {n} facts, "
          f"{len(files)} files")
    for e in errs:
        print("   ", e)
    return not errs


if __name__ == "__main__":
    ok = all([check(p) for p in sys.argv[1:]])
    sys.exit(0 if ok else 1)
