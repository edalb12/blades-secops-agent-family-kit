r"""The replay's first signal: a recording's events replayed into a
fresh index with times shifted to now, so a rule in Elastic raises a
live alert on them.

  python -I -m detection_agent.demo_replay convert [--evidence DIR] [--out FILE]
  python -I -m detection_agent.demo_replay dry-run --docs FILE --out FILE [--keep]
  python -I -m detection_agent.demo_replay rule [--write] [--live | --scenario ID]
  python -I -m detection_agent.demo_replay lab-fields --docs FILE
  python -I -m detection_agent.demo_replay lab-parity
  python -I -m detection_agent.demo_replay intake"""
import argparse
import copy
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import demo_derive

CASE = "recording"
LAB = Path.home() / "lab"
EVIDENCE = LAB / CASE
WINDOW = ("2026-11-16T00:09:00Z", "2026-11-16T00:18:00Z")

PREFIX = "demo-replay-"
KEPT = PREFIX + "kept-"
PATTERN = PREFIX + "*"
_STAMP = r"\d{8}t\d{6}z"
FRESH_RE = re.compile(rf"^demo-replay-{_STAMP}$")
KEPT_RE = re.compile(rf"^demo-replay-kept-{_STAMP}$")

ALERTS_INDEX = ".alerts-security.alerts-default"
INTERVAL = "1m"
LOOKBACK_S = 900
SIGMA_ID = "69bd9b97-2be2-41b6-9816-fb08757a4d1a"
RULE_ID = "d45fe660-df30-5507-8062-d3f6661d019d"
REPO = Path(__file__).resolve().parent.parent


def demo_dir(repo=REPO):
    """The demo's data: the repo's demo/ folder in a checkout, else the
    installed package detection_agent.demo (a frozen,
    non-editable install carries it as package data)."""
    if (Path(repo) / "demo" / "scenarios.json").is_file():
        return Path(repo) / "demo"
    from importlib.resources import files
    return Path(str(files("detection_agent.demo")))


DEMO = demo_dir()
SIGMA_FILE = DEMO / "sigma" / "proc_creation_win_susp_execution_from_public_folder_as_parent.yml"
RULE_FILE = DEMO / "kibana-rule.json"
RULE_NDJSON = DEMO / "kibana-rule.ndjson"
LIVE_RULE_ID = "3cd9b07d-98bd-590c-bf05-f1ba09920415"
LIVE_RULE_FILE = DEMO / "kibana-rule-live.json"
LIVE_RULE_NDJSON = DEMO / "kibana-rule-live.ndjson"
LIVE_FIELDS = {"ParentImage": "process.parent.executable"}
LIVE_LOOKBACK_S = 300

CHANNELS = {
    "Microsoft-Windows-Sysmon/Operational": ("windows.sysmon_operational", "windows"),
    "Microsoft-Windows-PowerShell/Operational": ("windows.powershell_operational", "windows"),
    "Windows PowerShell": ("windows.powershell", "windows"),
    "Security": ("system.security", "system"),
    "System": ("system.system", "system"),
}
OTHER = ("windows.forwarded", "windows")

KW = {"type": "keyword", "ignore_above": 8191}
KW_CASELESS = dict(KW, fields={"caseless": dict(KW, normalizer="caseless")})
MAPPING = {
    "dynamic_templates": [{"strings": {"match_mapping_type": "string",
                                       "mapping": KW}}],
    "properties": {
        "@timestamp": {"type": "date"},
        "event": {"properties": {"ingested": {"type": "date"}}},
        "process": {"properties": {
            "executable": KW_CASELESS, "name": KW_CASELESS,
            "command_line": KW_CASELESS, "pid": {"type": "long"},
            "parent": {"properties": {
                "executable": KW_CASELESS, "name": KW_CASELESS,
                "command_line": KW_CASELESS, "pid": {"type": "long"}}}}},
        "powershell": {"properties": {"file": {"properties": {
            "script_block_text": {"type": "wildcard"}}}}},
        "labels": {"properties": {"replay_of": KW,
                                  "replay_original_time": {"type": "date"},
                                  "replay_source_channel": KW,
                                  "replay_source_record_id": KW}},
    },
}
SETTINGS = {"number_of_shards": 1, "number_of_replicas": 0,
            "analysis": {"normalizer": {"caseless": {
                "type": "custom", "filter": ["lowercase"]}}}}

TFMT = "%Y-%m-%dT%H:%M:%S.%fZ"


def index_name(now, kept=False):
    """demo-replay-<UTC stamp>, or demo-replay-kept-<stamp> for plan B."""
    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dt%H%M%Sz")
    return (KEPT if kept else PREFIX) + stamp


def is_replay(name):
    return bool(FRESH_RE.match(name) or KEPT_RE.match(name))


def cleanup_targets(names):
    """The replay indexes clean-up deletes: names this tool makes,
    never a kept one (plan B), never anything else."""
    return sorted(n for n in set(names) if FRESH_RE.match(n))


def _ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def shift(docs, now):
    """Copies of docs in time order, moved so the last is at `now`: every
    gap kept, the original time in labels.replay_original_time."""
    if not docs:
        return []
    order = sorted(docs, key=lambda d: _ts(d["@timestamp"]))
    delta = now - _ts(order[-1]["@timestamp"])
    out = []
    for d in order:
        c = copy.deepcopy(d)
        c.setdefault("labels", {})["replay_original_time"] = d["@timestamp"]
        c["@timestamp"] = (_ts(d["@timestamp"]) + delta).astimezone(
            timezone.utc).strftime(TFMT)
        out.append(c)
    return out


def bulk_body(docs, index):
    """The _bulk body: one create per document, only into a replay index."""
    if not is_replay(index):
        raise ValueError("not a replay index name this tool makes")
    act = json.dumps({"create": {"_index": index}})
    return "".join(f"{act}\n{json.dumps(d, sort_keys=True)}\n" for d in docs)


def flat(d, path):
    for p in path.split("."):
        if not isinstance(d, dict) or p not in d:
            return None
        d = d[p]
    return d


def _put(d, path, v):
    if v in (None, "", "-"):
        return
    *head, last = path.split(".")
    for p in head:
        d = d.setdefault(p, {})
    d[last] = v


def _pid(v):
    if v in (None, "", "-"):
        return None
    s = str(v)
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None


def _base(path):
    return re.split(r"[\\/]", path)[-1] if path else None


def event_data(ev):
    ed = ev.get("EventData") or {}
    data = ed.get("Data") if isinstance(ed, dict) else None
    if isinstance(data, dict) and "#text" in data:
        vals = data["#text"]
        vals = vals if isinstance(vals, list) else [vals]
        return {f"param{i}": str(v) for i, v in enumerate(vals, 1) if v is not None}
    if not isinstance(ed, dict):
        return {}
    return {k: (v if isinstance(v, str) else json.dumps(v) if isinstance(v, (dict, list))
                else str(v))
            for k, v in ed.items() if v is not None and not k.endswith("_attributes")}


def _user(doc, domain_user):
    if domain_user and "\\" in domain_user:
        dom, name = domain_user.split("\\", 1)
        _put(doc, "user.domain", dom)
        _put(doc, "user.name", name)
    else:
        _put(doc, "user.name", domain_user)


def _sysmon(doc, eid, ed):
    if "Image" in ed:
        _put(doc, "process.executable", ed["Image"])
        _put(doc, "process.name", _base(ed["Image"]))
        _put(doc, "process.pid", _pid(ed.get("ProcessId")))
        _put(doc, "process.entity_id", ed.get("ProcessGuid"))
    if eid == 1:
        _put(doc, "process.command_line", ed.get("CommandLine"))
        _put(doc, "process.working_directory", ed.get("CurrentDirectory"))
        _put(doc, "process.pe.original_file_name", ed.get("OriginalFileName"))
        _put(doc, "process.parent.executable", ed.get("ParentImage"))
        _put(doc, "process.parent.name", _base(ed.get("ParentImage")))
        _put(doc, "process.parent.command_line", ed.get("ParentCommandLine"))
        _put(doc, "process.parent.pid", _pid(ed.get("ParentProcessId")))
        _put(doc, "process.parent.entity_id", ed.get("ParentProcessGuid"))
        _user(doc, ed.get("User"))
        for part in (ed.get("Hashes") or "").split(","):
            k, _, v = part.partition("=")
            if v:
                _put(doc, f"process.hash.{k.strip().lower()}", v.strip().lower())
        doc["event"].update(category=["process"], type=["start"])
    elif eid == 5:
        doc["event"].update(category=["process"], type=["end"])
    elif eid == 3:
        _put(doc, "source.ip", ed.get("SourceIp"))
        _put(doc, "source.port", _pid(ed.get("SourcePort")))
        _put(doc, "destination.ip", ed.get("DestinationIp"))
        _put(doc, "destination.port", _pid(ed.get("DestinationPort")))
        _put(doc, "network.transport", ed.get("Protocol"))
        doc["event"].update(category=["network"])
    elif eid in (2, 11):
        _put(doc, "file.path", ed.get("TargetFilename"))
        _put(doc, "file.name", _base(ed.get("TargetFilename")))
        doc["event"].update(category=["file"])
    elif eid in (12, 13, 14):
        _put(doc, "registry.path", ed.get("TargetObject"))
        _put(doc, "registry.value", _base(ed.get("TargetObject")))
        if ed.get("Details"):
            _put(doc, "registry.data.strings", [ed["Details"]])
        doc["event"].update(category=["registry"])


def _security(doc, eid, ed):
    if eid == 4688:
        _put(doc, "process.executable", ed.get("NewProcessName"))
        _put(doc, "process.name", _base(ed.get("NewProcessName")))
        _put(doc, "process.pid", _pid(ed.get("NewProcessId")))
        _put(doc, "process.command_line", ed.get("CommandLine"))
        _put(doc, "process.parent.executable", ed.get("ParentProcessName"))
        _put(doc, "process.parent.name", _base(ed.get("ParentProcessName")))
        _put(doc, "process.parent.pid", _pid(ed.get("ProcessId")))
        _put(doc, "user.name", ed.get("SubjectUserName"))
        _put(doc, "user.domain", ed.get("SubjectDomainName"))
        doc["event"].update(category=["process"], type=["start"])
    elif eid in (4624, 4625):
        _put(doc, "user.name", ed.get("TargetUserName"))
        _put(doc, "user.domain", ed.get("TargetDomainName"))
        _put(doc, "source.ip", ed.get("IpAddress"))
        _put(doc, "winlog.logon.type", ed.get("LogonType"))
        doc["event"].update(category=["authentication"])
    elif eid == 4672:
        _put(doc, "user.name", ed.get("SubjectUserName"))
        _put(doc, "user.domain", ed.get("SubjectDomainName"))


def _powershell(doc, eid, ed):
    if eid == 4104:
        _put(doc, "powershell.file.script_block_text", ed.get("ScriptBlockText"))
        _put(doc, "powershell.file.script_block_id", ed.get("ScriptBlockId"))


EXTRAS = {"windows.sysmon_operational": _sysmon, "system.security": _security,
          "windows.powershell_operational": _powershell}


def to_ecs(rec, case=CASE):
    """One chainsaw dump record (evtx as JSON) -> one lab document."""
    ev = rec["Event"]
    s = ev["System"]
    eid = s["EventID"]
    eid = int(eid["#text"] if isinstance(eid, dict) else eid)
    channel = s.get("Channel") or ""
    ds, module = CHANNELS.get(channel, OTHER)
    prov = (s.get("Provider_attributes") or {}).get("Name")
    comp = s.get("Computer") or ""
    exe = s.get("Execution_attributes") or {}
    ed = event_data(ev)
    doc = {"@timestamp": s["TimeCreated_attributes"]["SystemTime"],
           "event": {"code": str(eid), "kind": "event", "provider": prov,
                     "module": module, "dataset": ds},
           "data_stream": {"type": "logs", "dataset": ds, "namespace": "default"},
           "host": {"name": comp.split(".")[0].lower()},
           "winlog": {"channel": channel, "event_id": str(eid),
                      "provider_name": prov, "computer_name": comp,
                      "record_id": str(s.get("EventRecordID")),
                      "event_data": ed},
           "labels": {"replay_of": case,
                      "replay_original_time": s["TimeCreated_attributes"]["SystemTime"],
                      "replay_source_channel": channel,
                      "replay_source_record_id": str(s.get("EventRecordID"))}}
    _put(doc, "winlog.process.pid", exe.get("ProcessID"))
    _put(doc, "winlog.process.thread.id", exe.get("ThreadID"))
    if ds in EXTRAS:
        EXTRAS[ds](doc, eid, ed)
    return doc


def in_window(doc, window=WINDOW):
    t = _ts(doc["@timestamp"])
    return _ts(window[0]) <= t <= _ts(window[1])


def dump(evtx, out_dir):
    """chainsaw dump of one .evtx to JSONL; -> the JSONL path."""
    out = Path(out_dir) / (re.sub(r"[^\w.-]", "_", evtx.stem) + ".jsonl")
    r = subprocess.run(["chainsaw", "dump", str(evtx), "--jsonl", "-q",
                        "-o", str(out)], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"chainsaw dump failed on {evtx.name}: exit {r.returncode}")
    return out


def convert(evidence=EVIDENCE, window=WINDOW, case=CASE):
    """-> (documents in time order, per-file counts)."""
    docs, per_file = [], {}
    with tempfile.TemporaryDirectory(prefix="det-demo-") as tmp:
        for evtx in sorted((Path(evidence) / "logs").glob("*.evtx")):
            n_all = n_in = 0
            with open(dump(evtx, tmp), encoding="utf-8") as f:
                for line in f:
                    n_all += 1
                    d = to_ecs(json.loads(line), case)
                    if in_window(d, window):
                        n_in += 1
                        docs.append(d)
            per_file[evtx.name] = {"records": n_all, "in_window": n_in}
    docs.sort(key=lambda d: _ts(d["@timestamp"]))
    return docs, per_file


def convert_jsonl(path, window, case):
    """A recording kept as JSONL in the same evtx-as-JSON form (the lab's
    Elastic exports, DFIR's elastic2chainsaw) -> (documents, counts)."""
    docs, n_all = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            n_all += 1
            d = to_ecs(json.loads(line), case)
            if in_window(d, window):
                docs.append(d)
    docs.sort(key=lambda d: _ts(d["@timestamp"]))
    return docs, {Path(path).name: {"records": n_all, "in_window": len(docs)}}


SCENARIOS_FILE = DEMO / "scenarios.json"


def load_scenarios(path=SCENARIOS_FILE):
    """{id: scenario} in the table's order (demo/scenarios.json)."""
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if d.get("format") != "secops-demo-scenarios/1":
        raise ValueError("not a scenarios table")
    return {s["id"]: s for s in d["scenarios"]}


def scenario_docs(sc):
    """A scenario's recording, converted: -> (documents, counts). A scenario
    that names derived fields (derive) gets them on each document."""
    src, window = LAB / sc["source"]["path"], tuple(sc["window"])
    if sc["source"]["kind"] == "evtx":
        docs, counts = convert(src, window, sc["case"])
    elif sc["source"]["kind"] == "jsonl":
        docs, counts = convert_jsonl(src, window, sc["case"])
    else:
        raise ValueError(f"a source kind I do not read: {sc['source']['kind']}")
    derive = sc.get("derive") or []
    return ([demo_derive.derive_fields(d, derive) for d in docs] if derive else docs), counts


def read_docs(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def _sigma(live=False, path=None):
    """(the Sigma rule, its query): the lab's pipeline, and for the live
    rule the lab's own field names ahead of it (LIVE_FIELDS)."""
    from sigma.collection import SigmaCollection
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation

    from .convert import LabLuceneBackend
    from .pipeline import lab_windows
    rule = SigmaCollection.from_yaml(
        Path(path or SIGMA_FILE).read_text(encoding="utf-8")).rules[0]
    pipe = lab_windows()
    if live:
        pipe = ProcessingPipeline(name="the lab's own field names (live rule)", priority=5,
                                  items=[ProcessingItem(
                                      identifier="live_parent_field",
                                      transformation=FieldMappingTransformation(
                                          dict(LIVE_FIELDS)))]) + pipe
    (query,) = LabLuceneBackend(pipe).convert_rule(rule)
    return rule, query


def kibana_rule_live(index):
    """The live track's rule on INDEX (the approved profile's index, read
    from the stored file or the profile, never written here)."""
    rule, query = _sigma(live=True)
    base = kibana_rule()
    tags = [t for t in base["tags"] if t != "lab-replay"]
    return dict(base, rule_id=LIVE_RULE_ID, name=f"Lab live: {rule.title}",
                description=(
                    f"Public SigmaHQ rule {SIGMA_ID} ({rule.title}), converted by "
                    "Detection-Agent's Lucene backend with the environment's own field "
                    "names. It runs on the environment's own logs for the live track. "
                    "The Sigma rule's own description: "
                    f"{rule.description.strip()}"),
                index=list(index), query=query, **{"from": f"now-{LIVE_LOOKBACK_S}s"},
                tags=[*tags[:2], "lab-live", *tags[2:]])


def kibana_rule_scenario(sc):
    """An added scenario's rule: its public SigmaHQ rule
    converted with the lab's own field names (as the live rule), on the
    replay index, every minute on event.ingested. A scenario whose rule is
    the one that fired in the lab (fired_file) gets that rule."""
    if sc["rule"].get("fired_file"):
        return kibana_rule_fired(sc)
    rule, query = _sigma(live=True, path=DEMO / sc["rule"]["sigma_file"])
    tags = [f"sigma-author-tag:{t.namespace}.{t.name}" for t in rule.tags]
    sid = sc["rule"]["sigma_id"]
    return {
        "rule_id": sc["rule"]["id"],
        "name": f"Lab replay ({sc['id']}): {rule.title}",
        "description": (
            f"Public SigmaHQ rule {sid} ({rule.title}), converted by Detection-Agent's "
            f"lab Lucene backend with the lab's own field names. It runs on the lab "
            f"replay index ({PATTERN}) for the recorded scenario {sc['id']} "
            f"({sc['case']}), a recorded lab attack replayed with its own times. Lab "
            f"data only. The Sigma rule's own description: {rule.description.strip()}"),
        "type": "query", "language": "lucene", "index": [PATTERN], "query": query,
        "interval": INTERVAL, "from": f"now-{LOOKBACK_S}s",
        "timestamp_override": "event.ingested", "to": "now",
        "severity": str(rule.level).lower(), "risk_score": RISK.get(str(rule.level).lower(), 47),
        "max_signals": 100, "enabled": True,
        "author": [rule.author, "Detection-Agent (conversion)"], "license": "DRL-1.1",
        "references": [str(r) for r in rule.references],
        "false_positives": [str(f) for f in rule.falsepositives],
        "tags": ["detection-agent", "demo", "lab-replay", f"scenario:{sc['id']}", *tags,
                 f"sigma:{sid}"],
    }


RISK = {"low": 21, "medium": 47, "high": 73, "critical": 99}


def kibana_rule_fired(sc):
    """The rule that fired on the scenario's window in the lab,
    as the stored record of it holds it (demo/<fired_file>): its query,
    language and type unchanged, its own rule_id, on the replay index,
    every minute on event.ingested. The description names the source and
    the fields the replay derives for it."""
    fired = json.loads((DEMO / sc["rule"]["fired_file"]).read_text(encoding="utf-8"))["rule"]
    if (fired["rule_id"], fired["version"]) != (sc["rule"]["prebuilt_id"],
                                                 sc["rule"]["prebuilt_version"]):
        raise ValueError("the fired rule's record is not the one the table names")
    derived = ", ".join(sc.get("derive") or []) or "none"
    keep = ("type", "language", "query", "severity", "risk_score", "author", "license",
            "references", "false_positives", "threat", "max_signals")
    return {
        **{k: fired[k] for k in keep},
        "rule_id": sc["rule"]["id"],
        "name": f"Lab replay ({sc['id']}): {fired['name']}",
        "description": (
            f"Elastic prebuilt rule {fired['rule_id']} version {fired['version']} "
            f"({fired['name']}), as the lab Kibana held it when it fired on the window of "
            f"{sc['id']} ({sc['case']}), copied with its query unchanged. It runs on the lab "
            f"replay index ({PATTERN}) for that recorded window, replayed with its own times. "
            f"The replay's documents carry the fields Elastic's Windows integration gave the "
            f"logs it fired on, derived by code: {derived}. Lab data only. The rule's own "
            f"description: {fired['description'].strip()}"),
        "index": [PATTERN], "interval": INTERVAL, "from": f"now-{LOOKBACK_S}s",
        "timestamp_override": "event.ingested", "to": "now", "enabled": True,
        "tags": ["detection-agent", "demo", "lab-replay", f"scenario:{sc['id']}",
                 f"prebuilt:{fired['rule_id']}", *fired["tags"]],
    }


def kibana_rule():
    """The Kibana custom query rule, built from the stored Sigma rule."""
    rule, query = _sigma()
    tags = [f"sigma-author-tag:{t.namespace}.{t.name}" for t in rule.tags]
    return {
        "rule_id": RULE_ID,
        "name": f"Lab replay: {rule.title}",
        "description": (
            f"Public SigmaHQ rule {SIGMA_ID} ({rule.title}), converted by "
            "Detection-Agent's Lucene backend. It runs on the replay "
            f"index ({PATTERN}): a recorded attack, replayed with its times "
            "shifted to now. The Sigma "
            f"rule's own description: {rule.description.strip()}"),
        "type": "query",
        "language": "lucene",
        "index": [PATTERN],
        "query": query,
        "interval": INTERVAL,
        "from": f"now-{LOOKBACK_S}s",
        "timestamp_override": "event.ingested",
        "to": "now",
        "severity": str(rule.level).lower(),
        "risk_score": 73,
        "max_signals": 100,
        "enabled": True,
        "author": [rule.author, "Detection-Agent (conversion)"],
        "license": "DRL-1.1",
        "references": [str(r) for r in rule.references],
        "false_positives": [str(f) for f in rule.falsepositives],
        "tags": ["detection-agent", "demo", "lab-replay", *tags, f"sigma:{SIGMA_ID}"],
    }


def query_fields(q):
    """The field names a Lucene query string filters on."""
    return sorted(set(re.findall(r"(?:^|[\s(])([\w.@]+):", q)))


def mapped_type(props, field):
    """A dotted field's type in a mapping's properties (multi-fields too)."""
    parts, node = field.split("."), {"properties": props}
    for i, p in enumerate(parts):
        if p in node.get("properties", {}):
            node = node["properties"][p]
        elif p in node.get("fields", {}) and i == len(parts) - 1:
            node = node["fields"][p]
        else:
            return None
    return node.get("type")


def intake_info():
    """What the IncidentLead intake polls: the alert of this rule, by
    the time the replay was written. No request."""
    return {
        "rule_name": kibana_rule()["name"], "rule_id": RULE_ID,
        "alerts_index": ALERTS_INDEX,
        "replay_index_pattern": PATTERN, "kept_index_pattern": KEPT + "*",
        "search": {
            "size": 1, "sort": [{"@timestamp": "asc"}],
            "query": {"bool": {"filter": [
                {"term": {"kibana.alert.rule.rule_id": RULE_ID}},
                {"range": {"@timestamp": {"gte": "<replay start, ISO-Z>"}}}]}},
            "_source": ["@timestamp", "kibana.alert.uuid", "kibana.alert.rule.name",
                        "kibana.alert.rule.rule_id", "kibana.alert.rule.uuid",
                        "kibana.alert.severity", "kibana.alert.original_time",
                        "kibana.alert.ancestors.index", "kibana.alert.ancestors.id",
                        "host.name"]},
        "plan_b": "the same search with kibana.alert.ancestors.index a "
                  f"{KEPT}<stamp> name and no time filter",
    }


LAB_FIELDS = ("host.name", "event.code", "event.provider", "event.category", "event.type",
              "winlog.channel", "winlog.event_id", "winlog.computer_name",
              "winlog.record_id", "winlog.provider_name", "process.executable",
              "process.executable.caseless", "process.name", "process.pid",
              "process.command_line", "process.entity_id", "process.working_directory",
              "process.parent.executable", "process.parent.executable.caseless",
              "process.parent.name", "process.parent.command_line", "process.parent.pid",
              "process.hash.sha256", "user.name", "user.domain", "file.path",
              "registry.path", "registry.data.strings", "source.ip", "destination.ip",
              "destination.port", "network.transport", "winlog.logon.type",
              "powershell.file.script_block_text")


def _source(hunt):
    """Detection's own read-only source, its rights checked first."""
    from secops_agent_core.elastic import ElasticSource

    from . import config
    src = ElasticSource(None, hunt, agent=config.AGENT, profile=config.approved())
    ok, detail = src.read_only()
    if not ok:
        raise SystemExit(f"the key is not read-only: {detail['can_change']}")
    return src, config


def lab_parity(window=WINDOW):
    """The rule's query on the profile's index over the default recording's own
    window, as it was ingested live: hits by dataset and code.
    Read-only."""
    src, config = _source("demo-parity")
    body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
        {"range": {"@timestamp": {"gte": window[0], "lte": window[1]}}},
        {"query_string": {"query": kibana_rule()["query"]}}]}},
        "aggs": {"k": {"multi_terms": {"terms": [{"field": "data_stream.dataset"},
                                                 {"field": "event.code"}]}}}}
    r = src.c.call("POST", f"/{src.index}/_search", body, f"{config.AGENT}/demo-parity/rule")
    return {"hits": r["hits"]["total"]["value"],
            "by_dataset_code": {"/".join(map(str, b["key"])): b["doc_count"]
                                for b in r["aggregations"]["k"]["buckets"]}}


def lab_fields(docs, days=7):
    """Per (dataset, code) in docs: lab events and how many carry each field."""
    src, config = _source("demo-fields")
    pairs = sorted(Counter((flat(d, "data_stream.dataset"), flat(d, "event.code"))
                           for d in docs))
    now = datetime.now(timezone.utc).replace(microsecond=0)
    lo = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = []
    for ds, code in pairs:
        body = {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": lo, "lte": now.strftime("%Y-%m-%dT%H:%M:%SZ")}}},
            {"term": {"data_stream.dataset": ds}}, {"term": {"event.code": code}}]}},
            "aggs": {f: {"filter": {"exists": {"field": f}}} for f in LAB_FIELDS}}
        r = src.c.call("POST", f"/{src.index}/_search", body,
                       f"{config.AGENT}/demo-fields/{ds}-{code}")
        ours = {f for f in LAB_FIELDS if any(flat(d, f) is not None for d in docs
                                             if flat(d, "data_stream.dataset") == ds
                                             and flat(d, "event.code") == code)}
        out.append({"dataset": ds, "code": code, "lab_events": r["hits"]["total"]["value"],
                    "lab": {f: r["aggregations"][f]["doc_count"] for f in LAB_FIELDS
                            if r["aggregations"][f]["doc_count"]},
                    "ours": sorted(ours)})
    return out


def _counts(docs):
    return dict(sorted(Counter(f"{flat(d, 'data_stream.dataset')}/{flat(d, 'event.code')}"
                               for d in docs).items()))


def main(argv=None):
    ap = argparse.ArgumentParser(prog="demo_replay")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("convert")
    c.add_argument("--evidence", default=str(EVIDENCE))
    c.add_argument("--out", required=True)
    d = sub.add_parser("dry-run")
    d.add_argument("--docs", required=True)
    d.add_argument("--out", required=True)
    d.add_argument("--keep", action="store_true",
                   help="plan B: a demo-replay-kept- index, never cleaned up")
    r = sub.add_parser("rule")
    r.add_argument("--write", action="store_true")
    r.add_argument("--live", action="store_true",
                   help="the live track's rule, on the approved profile's index")
    r.add_argument("--scenario", default=None, help="an added scenario's rule, by id")
    f = sub.add_parser("lab-fields")
    f.add_argument("--docs", required=True)
    sub.add_parser("lab-parity")
    sub.add_parser("intake")
    a = ap.parse_args(argv)
    if a.cmd == "convert":
        docs, per_file = convert(a.evidence)
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            for doc in docs:
                out.write(json.dumps(doc, sort_keys=True) + "\n")
        print(json.dumps({"window": WINDOW, "files": per_file, "documents": len(docs),
                          "by_dataset_code": _counts(docs)}, indent=1))
    elif a.cmd == "dry-run":
        now = datetime.now(timezone.utc)
        name = index_name(now, kept=a.keep)
        docs = shift(read_docs(a.docs), now)
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(bulk_body(docs, name))
        print(json.dumps({"index": name, "documents": len(docs),
                          "first": docs[0]["@timestamp"] if docs else None,
                          "last": docs[-1]["@timestamp"] if docs else None,
                          "sent": 0}))
    elif a.cmd == "rule":
        if a.scenario:
            sc = load_scenarios()[a.scenario]
            stem = DEMO / Path(sc["rule"]["file"]).stem
            rule, files = kibana_rule_scenario(sc), (stem.with_suffix(".json"),
                                                     stem.with_suffix(".ndjson"))
        elif a.live:
            from . import config
            rule, files = kibana_rule_live([config.approved().index]), (LIVE_RULE_FILE,
                                                                       LIVE_RULE_NDJSON)
        else:
            rule, files = kibana_rule(), (RULE_FILE, RULE_NDJSON)
        if a.write:
            files[0].write_text(json.dumps(rule, indent=1, sort_keys=True) + "\n",
                                encoding="utf-8")
            files[1].write_text(json.dumps(rule, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps({k: rule[k] for k in ("name", "rule_id", "index", "interval",
                                               "from", "severity")}))
    elif a.cmd == "lab-fields":
        for row in lab_fields(read_docs(a.docs)):
            print(json.dumps(row, sort_keys=True))
    elif a.cmd == "lab-parity":
        print(json.dumps(lab_parity()))
    elif a.cmd == "intake":
        print(json.dumps(intake_info(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
