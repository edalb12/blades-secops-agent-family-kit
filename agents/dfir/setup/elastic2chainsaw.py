#!/usr/bin/env python3
"""Export Windows events from Elasticsearch to
Chainsaw-readable JSONL, one file per host, so the agent
treats them like any other event log evidence.
"""
import argparse
import fnmatch
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

FIELDS = ["@timestamp", "host.name", "winlog", "process",
          "source", "powershell", "message", "rule",
          "event.ingested", "host.os.name", "host.os.build"]
PAGE = 2000
SYSMON = "Microsoft-Windows-Sysmon/Operational"
INDEX = "logs-*"

LABELS = {
    "New Process Name": "NewProcessName",
    "Creator Process Name": "ParentProcessName",
    "Process Command Line": "CommandLine",
    "Source Network Address": "IpAddress",
    "Source Port": "IpPort",
    "Workstation Name": "WorkstationName",
    "Process Name": "ProcessName",
}


def _get(d, path):
    for part in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(part)
    return d


def from_sysmon(message):
    """Sysmon's message is one "Field: value" per line."""
    out = {}
    for line in (message or "").splitlines()[1:]:
        m = re.match(r"(\w+):\s?(.*)$", line)
        if m:
            out[m.group(1)] = m.group(2).strip()
    return out


def from_labels(message):
    """Fields from a Security event's message."""
    out = {}
    for label, field in LABELS.items():
        m = re.search(rf"(?m)^\s*{label}:[ \t]*(.*?)\s*$",
                      message or "")
        if m and m.group(1):
            out[field] = m.group(1)
    return out


def from_ecs(src):
    """Fields the pipelines moved to ECS, for events whose
    message doesn't have them."""
    out = {}
    for path, field in (
            ("process.executable", "NewProcessName"),
            ("process.parent.executable", "ParentProcessName"),
            ("process.command_line", "CommandLine"),
            ("source.ip", "IpAddress"),
            ("source.port", "IpPort"),
            ("source.domain", "WorkstationName")):
        v = _get(src, path)
        if v not in (None, ""):
            out[field] = str(v)
    return out


def from_powershell(src, event_id, message):
    """4104 script blocks live under powershell.*; 4103 and
    the classic log keep their detail in the message."""
    ps = src.get("powershell") or {}
    f = ps.get("file") or {}
    out = {}
    if f.get("script_block_text") is not None:
        out["ScriptBlockText"] = f["script_block_text"]
        out["ScriptBlockId"] = f.get("script_block_id")
        out["MessageNumber"] = ps.get("sequence")
        out["MessageTotal"] = ps.get("total")
        out["Path"] = f.get("path") or ""
    elif event_id == 4103:
        out["ContextInfo"] = message
        out["Payload"] = message
    else:
        out["Data"] = message
    return out


def convert(src):
    """One Elastic _source as a Chainsaw-shaped event, or
    None if it has no Windows event to rebuild."""
    w = src.get("winlog") or {}
    try:
        event_id = int(w.get("event_id"))
    except (TypeError, ValueError):
        return None
    message = src.get("message") or ""
    channel = w.get("channel")
    user_data = dict(w.get("user_data") or {})
    data = {k: v for k, v in user_data.items()
            if k != "xml_name"}
    data.update(w.get("event_data") or {})
    if channel == SYSMON:
        extra = from_sysmon(message)
    elif "powershell" in str(channel).lower():
        extra = from_powershell(src, event_id, message)
    elif channel == "Security":
        extra = {**from_ecs(src), **from_labels(message)}
    else:
        extra = {}
    for k, v in extra.items():
        if data.get(k) in (None, ""):
            data[k] = v
    u = w.get("user") or {}
    user = (f"{u.get('domain', '')}\\{u['name']}"
            if u.get("name") else None)
    provider = w.get("provider_name")
    try:
        record = int(w.get("record_id"))
    except (TypeError, ValueError):
        record = None
    computer = w.get("computer_name")
    host = _get(src, "host.name")
    if host and str(computer).lower() != str(host).lower():
        data["OriginalComputer"] = computer
        computer = str(host).upper()
    system = {
        "Provider": provider,
        "Provider_attributes": {"Name": provider},
        "EventID": event_id,
        "EventRecordID": record,
        "Channel": channel,
        "Computer": computer,
        "TimeCreated_attributes": {
            "SystemTime": src.get("@timestamp")},
        "User": user,
        "UserID": u.get("identifier"),
    }
    event = {"System": system, "EventData": data}
    if user_data.get("xml_name"):
        event["UserData"] = {user_data["xml_name"]: {
            k: v for k, v in user_data.items()
            if k != "xml_name"}}
    return {"Event": event}


def _time(v):
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


def dated_after_ingest(src):
    """A wrong clock: stamped later than Elastic received
    it. Timelines can't trust these."""
    a = _time(src.get("@timestamp"))
    b = _time(_get(src, "event.ingested"))
    return bool(a and b and a > b + timedelta(minutes=5))


def settings():
    path = Path.home() / ".config/dfir-agent/elastic.env"
    out = dict(os.environ)
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                out.setdefault(k.strip(), v.strip())
    for k in ("ELASTIC_URL", "ELASTIC_API_KEY", "ELASTIC_CA"):
        if not out.get(k):
            sys.exit(f"{k} is not set: see {path}")
    return out


class Client:
    def __init__(self, cfg):
        self.url = cfg["ELASTIC_URL"].rstrip("/")
        self.key = cfg["ELASTIC_API_KEY"]
        self.ctx = ssl.create_default_context(
            cafile=os.path.expanduser(cfg["ELASTIC_CA"]))

    def post(self, path, body=None):
        req = urllib.request.Request(
            self.url + path, method="POST",
            data=json.dumps(body or {}).encode(),
            headers={"Authorization": f"ApiKey {self.key}",
                     "Content-Type": "application/json"})
        with urllib.request.urlopen(
                req, context=self.ctx, timeout=120) as r:
            return json.load(r)


def query(hosts, start, end, by="@timestamp"):
    flt = [{"exists": {"field": "winlog.event_id"}},
           {"range": {by: {"gte": start, "lte": end}}}]
    if hosts:
        flt.append({"terms": {"host.name": hosts}})
    return {"bool": {"filter": flt}}


def export(client, out, hosts, start, end, by="@timestamp", docs=None):
    """docs: a folder beside out (never in it: every .jsonl in out is
    read as logs) that gets <HOST>.docs.jsonl, one line per exported
    event, in the same order: line, channel, EventRecordID, time, and
    the document's _index and _id in Elastic."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    if docs is not None:
        docs = Path(docs)
        if docs.resolve().is_relative_to(out.resolve()):
            raise ValueError("the docs folder is inside the export")
        docs.mkdir(parents=True, exist_ok=True)
    dfiles = {}
    pit = client.post(f"/{INDEX}/_pit?keep_alive=2m")["id"]
    files, n, after = {}, Counter(), None
    channels = Counter()
    oses = {}
    late, skipped = 0, 0
    try:
        while True:
            body = {"size": PAGE,
                    "query": query(hosts, start, end, by),
                    "_source": FIELDS,
                    "pit": {"id": pit, "keep_alive": "2m"},
                    "sort": [{"@timestamp": "asc"},
                             {"_shard_doc": "asc"}]}
            if after:
                body["search_after"] = after
            hits = client.post("/_search", body)["hits"]["hits"]
            if not hits:
                break
            for h in hits:
                src = h["_source"]
                ev = convert(src)
                if ev is None:
                    skipped += 1
                    continue
                late += dated_after_ingest(src)
                host = str(_get(src, "host.name")
                           or "unknown").upper()
                if host not in files:
                    files[host] = open(out / f"{host}.jsonl", "w")
                files[host].write(json.dumps(ev) + "\n")
                n[host] += 1
                if docs is not None:
                    if host not in dfiles:
                        dfiles[host] = open(docs / f"{host}.docs.jsonl", "w")
                    sysd = ev["Event"]["System"]
                    dfiles[host].write(json.dumps({
                        "line": n[host], "channel": sysd["Channel"],
                        "EventRecordID": sysd["EventRecordID"],
                        "time": src.get("@timestamp"),
                        "_index": h.get("_index"), "_id": h.get("_id")}) + "\n")
                os_name = _get(src, "host.os.name")
                if os_name:
                    build = _get(src, "host.os.build")
                    oses[host] = (f"{os_name} (build {build})"
                                  if build else os_name)
                channels[ev["Event"]["System"]["Channel"]] += 1
            after = hits[-1]["sort"]
    finally:
        for fh in list(files.values()) + list(dfiles.values()):
            fh.close()
    counts = {}
    alerts = export_alerts(client, out, hosts, start, end, by, counts=counts)
    meta = {"hosts": hosts, "from": start, "to": end, "by": by,
            "events": dict(n), "channels": dict(channels),
            "alerts": alerts,
            "alerts_other_index": counts.get("other_index"),
            "alerts_no_source_index": counts.get("no_source_index"),
            "alerts_outside_window": counts.get("outside_window"),
            "alerts_no_source_time": counts.get("no_source_time"),
            "alerts_queried": datetime.now(timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%SZ"),
            "os": oses, "skipped": skipped,
            "dated_after_ingest": late}
    (out / "export-meta.json").write_text(
        json.dumps(meta, indent=1))
    return meta


ALERT_FIELDS = ["kibana.alert.rule.name",
                "kibana.alert.rule.rule_id",
                "kibana.alert.severity", "kibana.alert.risk_score",
                "kibana.alert.reason", "kibana.alert.rule.threat",
                "kibana.alert.workflow_status",
                "kibana.alert.original_time",
                "kibana.alert.building_block_type",
                "host.name", "user.name", "process.command_line",
                "winlog.event_id", "winlog.channel",
                "kibana.alert.ancestors", "kibana.alert.original_event.ingested"]
ALERT_CAP = 5000


def _flat(src, key):
    """Alerts mix dotted keys and nested objects."""
    return src[key] if key in src else _get(src, key)


def alert_ids(threat):
    out = []
    for t in threat or []:
        for tech in t.get("technique") or []:
            out.append(tech.get("id"))
            out += [x.get("id") for x in
                    tech.get("subtechnique") or []]
    return sorted({x for x in out if x})


def brief_alert(src):
    """The fields a report needs from one Elastic alert."""
    g = lambda k: _flat(src, k)
    return {"time": g("kibana.alert.original_time")
                    or g("@timestamp"),
            "rule": g("kibana.alert.rule.name"),
            "rule_id": g("kibana.alert.rule.rule_id"),
            "severity": g("kibana.alert.severity"),
            "risk": g("kibana.alert.risk_score"),
            "reason": g("kibana.alert.reason"),
            "status": g("kibana.alert.workflow_status"),
            "building_block": bool(
                g("kibana.alert.building_block_type")),
            "attack": alert_ids(g("kibana.alert.rule.threat")),
            "host": str(g("host.name") or "").upper() or None,
            "user": g("user.name"),
            "command_line": g("process.command_line"),
            "event_id": g("winlog.event_id"),
            "channel": g("winlog.channel")}


def alert_source_index(src):
    """The index of the document an alert was raised on: the lowest
    depth of kibana.alert.ancestors, as Elastic Security writes it (a
    dotted key, nested objects, or a flattened .index field), or None
    when the alert names none."""
    anc = _flat(src, "kibana.alert.ancestors")
    if isinstance(anc, dict):
        anc = [anc]
    if isinstance(anc, list):
        anc = [a for a in anc if isinstance(a, dict) and a.get("index")]
        if anc:
            return min(anc, key=lambda a: a.get("depth") or 0)["index"]
    ix = _flat(src, "kibana.alert.ancestors.index")
    if isinstance(ix, list):
        ix = ix[0] if ix else None
    return ix or None


def own_index(name):
    """True when the export's own pattern covers this index: by its name,
    or as a data stream's backing index (.ds-<name>)."""
    name = str(name or "")
    if name.startswith(".ds-"):
        name = name[len(".ds-"):]
    return fnmatch.fnmatchcase(name, INDEX)


ALERT_LAG = "+15m"


def export_alerts(client, out, hosts, start, end,
                  by="@timestamp", counts=None):
    """Elastic Security alerts for the same hosts and window,
    by the time of the event that raised them. By ingested,
    by when the alert was raised: the event's own time
    repeats across runs from one snapshot.

    Only the alerts raised on documents of the export's own
    pattern: a replay copies recorded events, with their own
    time and host, into replay indexes, and a rule's alert on
    such a copy is not evidence of this window. One whose
    source is another index is left out; one that names no
    source index is kept (nothing is known against it). By
    event.ingested, an alert counts only when the document it
    was raised on was received inside the window
    (kibana.alert.original_event.ingested); one received
    outside is left out, one that names no receive time is
    kept. counts, when given, gets other_index and
    outside_window (left out), no_source_index and
    no_source_time (kept)."""
    if by == "event.ingested":
        late = (f"{end}{ALERT_LAG}" if end.startswith("now")
                else f"{end}||{ALERT_LAG}")
        rng = {"@timestamp": {"gte": start, "lte": late}}
    else:
        rng = {"kibana.alert.original_time":
               {"gte": start, "lte": end}}
    flt = [{"range": rng}]
    if hosts:
        flt.append({"terms": {"host.name": hosts}})
    body = {"size": ALERT_CAP, "_source": ALERT_FIELDS,
            "query": {"bool": {"filter": flt}},
            "sort": [{"kibana.alert.original_time": "asc"}]}
    try:
        hits = client.post(
            "/.alerts-security.alerts-*/_search"
            "?ignore_unavailable=true", body)["hits"]["hits"]
    except urllib.error.HTTPError as e:
        print(f"Alerts not read: HTTP {e.code}", file=sys.stderr)
        return None
    rows, other, unsourced, outside, untimed = [], 0, 0, 0, 0
    lo = hi = None
    if by == "event.ingested":
        now = datetime.now(timezone.utc)
        lo, hi = _end_time(start, now), _end_time(end, now)
    for h in hits:
        ix = alert_source_index(h["_source"])
        if ix is None:
            unsourced += 1
        elif not own_index(ix):
            other += 1
            continue
        if lo is not None:
            got = _time(_flat(h["_source"], "kibana.alert.original_event.ingested") or "")
            if got is None:
                untimed += 1
            elif not lo <= got <= hi:
                outside += 1
                continue
        rows.append(brief_alert(h["_source"]))
    if counts is not None:
        counts.update(other_index=other, no_source_index=unsourced)
        if lo is not None:
            counts.update(outside_window=outside, no_source_time=untimed)
    (Path(out) / "elastic-alerts.json").write_text(
        json.dumps(rows, indent=1))
    return len(rows)


UNITS = {"m": "minutes", "h": "hours", "d": "days"}


def _lag():
    """ALERT_LAG ("+15m") as a timedelta."""
    m = re.fullmatch(r"\+(\d+)([mhd])", ALERT_LAG)
    return timedelta(**{UNITS[m.group(2)]: int(m.group(1))})


def _end_time(end, now):
    """The window's end as a time: ISO, or now / now-<n>m|h|d."""
    m = re.fullmatch(r"now(?:-(\d+)([mhd]))?", end.strip())
    if m:
        if not m.group(1):
            return now
        return now - timedelta(**{UNITS[m.group(2)]: int(m.group(1))})
    t = _time(end)
    if t is None:
        raise SystemExit(f"Can't read the window end: {end}")
    return t


def alerts_wait(end, now=None):
    """Seconds until the window's alerts are all in: Elastic's
    prebuilt rules run every 5 minutes with a lookback, so an
    alert can land up to ALERT_LAG after its event. 0 when it is safe to query."""
    now = now or datetime.now(timezone.utc)
    ready = _end_time(end, now) + _lag()
    return max(0.0, (ready - now).total_seconds())


BACK_MIN = 5


def group_sessions(buckets, gap_min=10):
    """Minute buckets of received events, as runs: a new run
    starts after gap_min minutes with nothing received, or
    when even the newest event in a minute is BACK_MIN
    behind the run (the clock went back: a rollback to a
    RAM snapshot). Each bucket is (received, count, first
    event time, last event time); each run is a dict."""
    runs = []
    for at, n, lo, hi in sorted(buckets):
        t = _time(at)
        new_hi = _time(hi)
        run_hi = _time(runs[-1]["event_to"]) if runs else None
        back = bool(new_hi and run_hi and new_hi
                    < run_hi - timedelta(minutes=BACK_MIN))
        if runs and t and not back and (t - _time(runs[-1]["to"])) \
                <= timedelta(minutes=gap_min):
            r = runs[-1]
            r["to"], r["events"] = at, r["events"] + n
            r["event_from"] = min(r["event_from"], lo)
            r["event_to"] = max(r["event_to"], hi)
        else:
            runs.append({"from": at, "to": at, "events": n,
                         "event_from": lo, "event_to": hi})
    return runs


def sessions(client, hosts, start, end, gap_min=10):
    """Runs on these hosts, by when Elastic received them."""
    body = {"size": 0,
            "query": query(hosts, start, end, "event.ingested"),
            "aggs": {"m": {
                "date_histogram": {"field": "event.ingested",
                                   "fixed_interval": "1m",
                                   "min_doc_count": 1},
                "aggs": {"lo": {"min": {"field": "@timestamp"}},
                         "hi": {"max": {"field": "@timestamp"}}}}}}
    res = client.post("/logs-*/_search", body)
    rows = [(b["key_as_string"], b["doc_count"],
             b["lo"].get("value_as_string") or "",
             b["hi"].get("value_as_string") or "")
            for b in res["aggregations"]["m"]["buckets"]]
    return group_sessions(rows, gap_min)


TWIN_CAP = 10000
SWEEP = Path(__file__).resolve().parent.parent / "tests" / "sweep_sent.py"
ENTRY = re.compile(r"(?:strings|ips|geo|never)\[\d+\]|mac\([^)\s]*\)")


def sweep_cmd(folder):
    return [sys.executable, "-I", str(SWEEP), str(folder)]


def entries_of(text):
    """Map entries in the sweep's output, by list and index only."""
    return sorted(set(ENTRY.findall(text)))


def sweep(folder):
    """(exit code, entries) of tests/sweep_sent.py over folder."""
    r = subprocess.run(sweep_cmd(folder), capture_output=True, text=True, check=False)
    return r.returncode, entries_of(r.stdout)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("out_dir", nargs="?")
    ap.add_argument("--host", action="append", default=[])
    ap.add_argument("--from", dest="start", required=True)
    ap.add_argument("--to", dest="end", required=True)
    ap.add_argument("--by", choices=["event", "ingested"],
                    default="event",
                    help="select by event time (default) or by "
                    "when Elastic received the event")
    ap.add_argument("--sessions", action="store_true",
                    help="list runs by when Elastic received "
                    "them, then stop")
    ap.add_argument("--gap", type=int, default=10,
                    help="minutes of quiet between runs "
                    "(--sessions; default 10)")
    ap.add_argument("--wait", action="store_true",
                    help="sleep until the window's alerts are all in "
                    "(window end + ALERT_LAG) instead of refusing")
    a = ap.parse_args()
    if a.sessions:
        for r in sessions(Client(settings()), a.host, a.start,
                          a.end, a.gap):
            print(f"received {r['from'][:16]} to {r['to'][:16]}"
                  f"  {r['events']:>6} events  event times "
                  f"{r['event_from'][:16]} to "
                  f"{r['event_to'][:16]}")
        return
    if not a.out_dir:
        ap.error("out_dir is needed to export")
    wait = alerts_wait(a.end)
    if wait and not a.wait:
        sys.exit(f"Too early for the alerts: Elastic's rules can "
                 f"raise one up to {ALERT_LAG[1:]} after the window "
                 f"ends. Run again in {int(wait // 60) + 1} min, or "
                 "pass --wait to sleep until then.")
    if wait:
        print(f"Waiting {int(wait)} s for the late alerts...",
              file=sys.stderr)
        time.sleep(wait)
    by = "event.ingested" if a.by == "ingested" else "@timestamp"
    meta = export(Client(settings()), a.out_dir, a.host,
                  a.start, a.end, by)
    print(json.dumps(meta, indent=1))
    if meta["dated_after_ingest"]:
        print("WARNING: some events are dated after Elastic "
              "received them. That host's clock was wrong, so "
              "their times can't be trusted.")


if __name__ == "__main__":
    main()
