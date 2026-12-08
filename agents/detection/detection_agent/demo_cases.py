"""The rule hop's own cases: one fire case and one quiet case for a
drafted rule, set "demo". They are never counted and never an eval's
input; they exist so the gate can judge a draft on cases of its own.

  python -I -m detection_agent.demo_cases pull NAME HOST FROM TO
  python -I -m detection_agent.demo_cases fire NAME FINDING_ID FROM TO ATTACK ABOUT
      [--family F] [--token WORD]
  python -I -m detection_agent.demo_cases quiet NAME TWIN_OF FROM TO ATTACK ABOUT
      [--family F] [--marker PLACE ...]"""
import hashlib
import json
import os
import sys
from pathlib import Path

from . import config

CAP = 10000
STARTS = ["1", "4688"]
PUBLIC = "\\users\\public\\"
FAMILY = "Folder archived before exfil (demo)"
TOKEN = "compress-archive"
MARKERS = (PUBLIC,)


class CaseError(Exception):
    pass


def _get(d, path):
    for k in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def pull(out, host, frm, to, runner):
    """-> (documents, sha256 of events.jsonl). Nothing is written over the cap."""
    body = {"size": CAP, "track_total_hits": True,
            "query": {"bool": {"filter": [
                {"term": {"host.name": host}},
                {"range": {"@timestamp": {"gte": frm, "lt": to}}}],
                "must_not": [{"prefix": {"data_stream.dataset": "elastic_agent"}}]}},
            "sort": [{"@timestamp": "asc"},
                     {"event.ingested": {"order": "asc", "unmapped_type": "date"}}]}
    res = runner.c.call("POST", f"/{runner.index}/_search", body,
                        f"{config.AGENT}/demo-cases/pull")
    hits = res["hits"]["hits"]
    if res["hits"]["total"]["value"] > len(hits) or len(hits) >= CAP:
        raise CaseError(f"{res['hits']['total']['value']} documents: split the window")
    hits = sorted(hits, key=lambda h: (str(_get(h["_source"], "@timestamp")), h["_id"]))
    text = "".join(json.dumps({"_index": h["_index"], "_id": h["_id"],
                               "_source": h["_source"]}, sort_keys=True) + "\n" for h in hits)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "events.jsonl").write_text(text)
    (out / "events.query.json").write_text(
        json.dumps({"index": runner.index, "body": body}, indent=1) + "\n")
    return len(hits), hashlib.sha256(text.encode()).hexdigest()


def _cmd(r):
    return _get(r["_source"], "process.command_line") or ""


def _is_start(r):
    return str(_get(r["_source"], "event.code")) in STARTS and bool(_cmd(r))


def _fact(fid, role, ids, where, says):
    return {"id": fid, "role": role, "file": "events.jsonl", "where": where,
            "count": len(ids), "ids": sorted(ids), "says": says}


def _base(name, kind, docs_sha, host, window, attack, about, family=FAMILY):
    return {"case": name, "set": "demo", "kind": kind,
            "rule_family": family,
            "attack": {"ids": list(attack), "revoked": []}, "host": host,
            "window": {"from": window[0], "to": window[1]}, "about": about,
            "check": f"python3 -I evals/tools/checkkey.py evals/cases/{name}.json",
            "extract": {"dir": f"~/lab/evals/{name}",
                        "files": [{"path": "events.jsonl", "sha256": docs_sha,
                                   "role": "evidence"}]}}


def _fire_ids(docs, cmd, parent, token=TOKEN):
    """(must_hit, the implant's other children, the command's other events:
    those holding the command's word, case folded)."""
    must = [r["_id"] for r in docs if _is_start(r) and _cmd(r) == cmd]
    kids = [r["_id"] for r in docs if _is_start(r) and r["_id"] not in must
            and _get(r["_source"], "process.parent.executable") == parent]
    same = [r["_id"] for r in docs if r["_id"] not in must and not _is_start(r)
            and token in _cmd(r).lower()]
    return must, kids, same


def fire_case(name, docs, finding_id, *, host, window, sha, attack, about,
              family=FAMILY, token=TOKEN):
    finding = [r for r in docs if r["_id"] == finding_id]
    if len(finding) != 1 or not _is_start(finding[0]):
        raise CaseError("the finding is not one process start in the extract")
    cmd = _cmd(finding[0])
    cmd_sha = hashlib.sha256(cmd.encode()).hexdigest()
    parent = _get(finding[0]["_source"], "process.parent.executable")
    must, kids, same = _fire_ids(docs, cmd, parent, token)
    case = _base(name, "fire", sha, host, window, attack, about, family)
    facts = [_fact("m1", "must_hit", must,
                   {"event.code": STARTS, "process.command_line#sha256": cmd_sha},
                   "the finding's own command, each process start of it")]
    if kids:
        facts.append(_fact("y1", "may_hit", kids,
                           {"_id": sorted(kids), "process.parent.executable": parent},
                           "the attack's other commands: process starts under the implant"))
    if same:
        facts.append(_fact("y2", "may_hit", same,
                           {"_id": sorted(same), "process.command_line~": token},
                           "the same command's other events (script and pipeline logs)"))
    case["key"] = {"roles": {r: [f["id"] for f in facts if f["role"] == r]
                             for r in ("must_hit", "may_hit")}, "facts": facts}
    return case


def quiet_case(name, docs, *, host, window, sha, twin_of, attack, about,
               family=FAMILY, markers=MARKERS):
    markers = [m.lower() for m in markers]

    def implant(r):
        s = r["_source"]
        return any(m in (str(_get(s, f) or "")).lower() for m in markers
                   for f in ("process.executable", "process.parent.executable"))
    if any(implant(r) for r in docs):
        raise CaseError("a process in the window runs from the implant's place: not benign")
    ps = [r["_id"] for r in docs if _is_start(r)
          and str(_get(r["_source"], "process.executable") or "").lower()
          .endswith("powershell.exe")]
    case = _base(name, "twin", sha, host, window, attack, about, family)
    case["twin_of"] = twin_of
    facts = [_fact("n1", "must_not_hit", ps,
                   {"_id": sorted(ps), "process.executable~": "powershell.exe"},
                   "benign PowerShell process starts the rule must skip")]
    for i, m in enumerate(markers):
        place = "the Public folder" if m == PUBLIC else m
        facts += [_fact(f"c{2 * i + 1}", "context", [], {"process.parent.executable~": m},
                        f"no process starts under {place}: no implant in the window"),
                  _fact(f"c{2 * i + 2}", "context", [], {"process.executable~": m},
                        f"no process runs from {place}")]
    case["key"] = {"roles": {"must_not_hit": ["n1"],
                             "context": [f["id"] for f in facts[1:]]},
                   "facts": facts}
    return case


def _read(name):
    p = config.EXTRACTS / name / "events.jsonl"
    text = p.read_text()
    return [json.loads(x) for x in text.splitlines()], hashlib.sha256(text.encode()).hexdigest()


def _write_case(case):
    p = config.EVALS / "cases" / f"{case['case']}.json"
    p.write_text(json.dumps(case, indent=1) + "\n")
    print("wrote", p.name, "facts", len(case["key"]["facts"]),
          {f["id"]: f["count"] for f in case["key"]["facts"]})


def options(argv):
    """--family F, --token T, --marker M (again for each): the case's own
    family, its command's word and its implant's places."""
    out, it = {}, iter(argv)
    for a in it:
        v = next(it, None)
        if a not in ("--family", "--token", "--marker") or v is None:
            raise CaseError(f"unknown option {a}")
        if a == "--marker":
            out.setdefault("markers", []).append(v)
        else:
            out[a[2:]] = v
    return out


def main(argv):
    if argv[:1] == ["pull"] and len(argv) == 5:
        from .run_rule import Runner
        n, sha = pull(config.EXTRACTS / argv[1], argv[2], argv[3], argv[4], Runner())
        print(f"{n} docs  sha256 {sha}")
        return 0
    if argv[:1] in (["fire"], ["quiet"]) and len(argv) >= 7:
        name, ref, frm, to, attack, about = argv[1:7]
        opt = options(argv[7:])
        docs, sha = _read(name)
        host = {_get(r["_source"], "host.name") for r in docs}
        if len(host) != 1:
            raise CaseError(f"{len(host)} hosts in the extract")
        kw = {"host": host.pop(), "window": (frm, to), "sha": sha,
              "attack": attack.split(","), "about": about}
        if argv[0] == "fire":
            fopt = {k: v for k, v in opt.items() if k in ("family", "token")}
            _write_case(fire_case(name, docs, ref, **kw, **fopt))
        else:
            qopt = {k: v for k, v in opt.items() if k in ("family", "markers")}
            _write_case(quiet_case(name, docs, twin_of=ref, **kw, **qopt))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main(sys.argv[1:]))
