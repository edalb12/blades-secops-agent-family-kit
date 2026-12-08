"""run_rule: a package's converted query on the lab Elastic, over
one case's host and window, scored against the case key.

  python -I -m detection_agent.run_rule <package-dir> <case.json> ..."""
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from secops_agent_core import __version__ as core_version
from secops_agent_core.elastic import Client, ElasticSource, check_window
from secops_agent_core.errors import ToolError

from . import config, convert, pin, score

def commit(path):
    try:
        return subprocess.run(
            ["git", "-C", str(path), "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def body(query, case, field="@timestamp"):
    w = case["window"]
    return {
        "size": config.MAX_ROWS,
        "track_total_hits": True,
        "_source": ["@timestamp", "event.code"],
        "query": {"bool": {
            "filter": [
                {"query_string": {"query": query}},
                {"term": {"host.name": case["host"]}},
                {"range": {field: {"gte": w["from"],
                                   "lt": w["to"]}}}],
            "must_not": [{"prefix": {"data_stream.dataset":
                                     "elastic_agent"}}]}},
        "sort": [{"@timestamp": "asc"}]}


class Runner:
    def __init__(self, client=None, profile=None):
        if client is None:
            pin.require()
        self.profile = profile or config.approved()
        self.index = self.profile.index
        self.c = client or Client(index=self.index)
        ok, detail = ElasticSource(None, "start", client=self.c,
                                   agent=config.AGENT,
                                   profile=self.profile).read_only()
        if not ok:
            raise ToolError(f"the Elastic key is not read-only: {detail}")
        self.rights = detail

    def search(self, query, case, rule_id):
        check_window({"from": case["window"]["from"],
                      "to": case["window"]["to"]})
        tag = f"{config.AGENT}/{rule_id}/{case['case']}"
        res = self.c.call("POST", f"/{self.index}/_search",
                          body(query, case), tag)
        total = res["hits"]["total"]["value"]
        hits = [h["_id"] for h in res["hits"]["hits"]]
        if total > len(hits):
            raise ToolError(f"{case['case']}: {total} hits, over the "
                            f"cap of {config.MAX_ROWS}")
        return hits, tag


def rule_id(pkg):
    return json.loads((Path(pkg) / "package.json").read_text())["id"]


def run(pkg, case_paths, runner=None):
    pkg = Path(pkg)
    query = convert.write(pkg)
    rid = rule_id(pkg)
    runner = runner or Runner()
    out = []
    for cp in case_paths:
        case = json.load(open(cp))
        hits, tag = runner.search(query, case, rid)
        res = score.score(cp, hits)
        res.update(
            at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            backend=convert.backend(), rule=rid, opaque_id=tag,
            query_sha256=hashlib.sha256(query.encode()).hexdigest(),
            commits={"package": commit(pkg),
                     "detection_agent": commit(config.REPO),
                     "core": core_version})
        d = pkg / "results"
        d.mkdir(exist_ok=True)
        (d / f"{case['case']}.json").write_text(
            json.dumps(res, indent=1, sort_keys=True) + "\n")
        out.append(res)
    return query, out


WINDOW_FIELDS = ["@timestamp", "event.ingested", "host.name",
                 "process.executable", "registry.path",
                 "registry.data.strings", "event.code"]


def run_window(pkg, name, host, frm, to, field="@timestamp",
               source=None, runner=None):
    """A quiet test on a window with no key of this repo (another
    agent's visible twin): it passes with no hits. Hits are kept
    for a person to classify; the result file holds counts and
    _ids only."""
    pkg = Path(pkg)
    query = convert.write(pkg)
    rid = rule_id(pkg)
    runner = runner or Runner()
    check_window({"from": frm, "to": to, "field": field})
    case = {"case": name, "host": host,
            "window": {"from": frm, "to": to}}
    b = body(query, case, field)
    b["_source"] = WINDOW_FIELDS
    tag = f"{config.AGENT}/{rid}/{name}"
    res = runner.c.call("POST", f"/{runner.index}/_search", b, tag)
    hits = res["hits"]["hits"]
    if res["hits"]["total"]["value"] > len(hits):
        raise ToolError(f"{name}: over the cap of {config.MAX_ROWS}")
    out = {"case": name, "kind": "twin (external)", "source": source,
           "host": host, "window": {"from": frm, "to": to,
                                    "field": field},
           "hits": len(hits), "hit_ids": sorted(h["_id"] for h in hits),
           "outcome": "pass" if not hits else "fail",
           "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "backend": convert.backend(), "rule": rid, "opaque_id": tag,
           "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
           "commits": {"package": commit(pkg),
                       "detection_agent": commit(config.REPO),
                       "core": core_version}}
    d = pkg / "results"
    d.mkdir(exist_ok=True)
    (d / f"{name}.json").write_text(
        json.dumps(out, indent=1, sort_keys=True) + "\n")
    return out, [dict(_id=h["_id"], **h["_source"]) for h in hits]


if __name__ == "__main__":
    q, results = run(sys.argv[1], sys.argv[2:])
    print(q)
    for r in results:
        print(f"{r['outcome'].upper():9} {r['case']}: {r['hits']} hits"
              + (f" ({r['why']})" if r.get("why") else ""))
    sys.exit(0 if all(r["outcome"] == "pass" for r in results) else 1)
