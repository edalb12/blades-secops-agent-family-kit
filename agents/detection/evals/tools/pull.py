#!/usr/bin/env python3
"""pull.py: one case's event extract from Elastic,
read-only (a _search with the dfir-agent-read key).

  pull.py <out dir> --host lab-ws1 --from T0 --to T1
      [--index 'logs-*'] [--alerts]
"""
import argparse
import hashlib
import json
import os
import ssl
import urllib.request
from pathlib import Path


def env():
    e = {}
    for l in open(Path.home() / ".config/dfir-agent/elastic.env"):
        if "=" in l and not l.startswith("#"):
            k, v = l.strip().split("=", 1)
            e[k] = v.strip().strip('"').strip("'")
    return e


def search(index, body):
    e = env()
    ctx = ssl.create_default_context(cafile=os.path.expanduser(e["ELASTIC_CA"]))
    req = urllib.request.Request(
        f"{e['ELASTIC_URL']}/{index}/_search",
        data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"ApiKey {e['ELASTIC_API_KEY']}",
                 "Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=120) as r:
        return json.load(r)


def body_for(host, t0, t1, alerts):
    tf = "kibana.alert.original_time" if alerts else "@timestamp"
    q = {"bool": {"filter": [
        {"term": {"host.name": host}},
        {"range": {tf: {"gte": t0, "lt": t1}}}]}}
    if not alerts:
        q["bool"]["must_not"] = [
            {"prefix": {"data_stream.dataset": "elastic_agent"}}]
    return {"size": 10000, "track_total_hits": True, "query": q,
            "sort": [{tf: "asc"}, {"event.ingested": {"order": "asc", "unmapped_type": "date"}}]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--host", required=True)
    ap.add_argument("--from", dest="t0", required=True)
    ap.add_argument("--to", dest="t1", required=True)
    ap.add_argument("--index", default="logs-*")
    ap.add_argument("--alerts", action="store_true")
    a = ap.parse_args()
    index = ".alerts-security.alerts-*" if a.alerts else a.index
    body = body_for(a.host, a.t0, a.t1, a.alerts)
    d = search(index, body)
    total = d["hits"]["total"]["value"]
    if total > 10000:
        raise SystemExit(f"{total} documents: split the window")
    tf = "kibana.alert.original_time" if a.alerts else "@timestamp"
    if a.alerts:
        for h in d["hits"]["hits"]:
            for k in ("kibana.alert.rule.created_by", "kibana.alert.rule.updated_by"):
                if k in h["_source"]:
                    h["_source"][k] = "(removed)"
    hits = sorted(d["hits"]["hits"],
                  key=lambda h: (str(h["_source"].get(tf)), h["_id"]))
    name = "alerts" if a.alerts else "events"
    out = Path(os.path.expanduser(a.out))
    out.mkdir(parents=True, exist_ok=True)
    text = "".join(json.dumps({"_index": h["_index"], "_id": h["_id"],
                               "_source": h["_source"]}, sort_keys=True) + "\n"
                   for h in hits)
    (out / f"{name}.jsonl").write_text(text)
    (out / f"{name}.query.json").write_text(
        json.dumps({"index": index, "body": body}, indent=1) + "\n")
    sha = hashlib.sha256(text.encode()).hexdigest()
    print(f"{len(hits)} docs  sha256 {sha}  {out / (name + '.jsonl')}")


if __name__ == "__main__":
    main()
