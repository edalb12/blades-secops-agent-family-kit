#!/usr/bin/env python3
"""Convert OTRF/Mordor flat JSON-lines (NXLog) to
Chainsaw-readable JSONL, one file per host.

Each output line is shaped like Chainsaw's own EVTX
JSON, so triage.py reads both the same way:
  {"Event": {"System": {...}, "EventData": {...}}}

Hunt it with the JSONL mapping and rules made by
setup/chainsaw_jsonl.py (triage.py picks them
automatically when the evidence holds *.jsonl).

Usage: otrf2chainsaw.py <in.json> <out_dir>
"""
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

DROP = {
    "@timestamp", "@version", "tags", "port", "host",
    "EventTime", "EventReceivedTime", "Message",
    "SourceModuleName", "SourceModuleType",
    "SeverityValue", "Severity", "EventType",
    "OpcodeValue", "Opcode", "Keywords", "Task",
    "Category", "Version", "ThreadID",
    "ExecutionProcessID", "ProviderGuid", "RecordNumber",
    "Hostname", "Channel", "EventID", "SourceName",
    "AccountName", "AccountType", "Domain", "UserID",
}

FMT = "%Y-%m-%d %H:%M:%S"


def stamp(e):
    """The collector's time: NXLog's EventTime (local), or the later
    sets' @timestamp or TimeCreated (ISO). The offset to UTC is learned from records
    that carry both it and Sysmon's UtcTime, so each is placed as the
    data says."""
    return e.get("EventTime") or e.get("@timestamp") or e.get("TimeCreated")


def parse(s):
    try:
        return datetime.strptime(s[:19].replace("T", " "), FMT)
    except (TypeError, ValueError):
        return None


def local_offset(path):
    """EventTime is collector-local time. Learn its
    offset to UTC from records that also carry the
    Sysmon UtcTime field (nearest 15 minutes)."""
    seen = Counter()
    with open(path) as f:
        for i, line in enumerate(f):
            if i > 50000:
                break
            e = json.loads(line)
            a, b = parse(e.get("UtcTime")), parse(stamp(e))
            if a and b:
                secs = (a - b).total_seconds()
                seen[round(secs / 900) * 15] += 1
    if not seen:
        sys.exit("No UtcTime records: cannot learn the offset.")
    return timedelta(minutes=seen.most_common(1)[0][0])


def utc(e, off):
    """Sysmon UtcTime if present, else EventTime+off."""
    t = e.get("UtcTime")
    if t:
        return t.replace(" ", "T") + "Z"
    b = parse(stamp(e))
    if b:
        return (b + off).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return None


def channel(c):
    return "Security" if (c or "").lower() == "security" else c


def convert(e, off):
    data = {k: v for k, v in e.items() if k not in DROP}
    user = None
    if e.get("AccountName"):
        user = f'{e.get("Domain", "")}\\{e["AccountName"]}'
    src = e.get("SourceName")
    system = {
        "Provider": src,
        "Provider_attributes": {"Name": src},
        "EventID": e.get("EventID"),
        "EventRecordID": e.get("RecordNumber"),
        "Channel": channel(e.get("Channel")),
        "Computer": e.get("Hostname"),
        "TimeCreated_attributes": {"SystemTime": utc(e, off)},
        "User": user,
        "UserID": e.get("UserID"),
    }
    return {"Event": {"System": system, "EventData": data}}


def main(src, out):
    off = local_offset(src)
    print(f"EventTime offset to UTC: {off}")
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    files, n = {}, defaultdict(int)
    with open(src) as f:
        for line in f:
            e = json.loads(line)
            r = convert(e, off)
            if not r["Event"]["System"]["TimeCreated_attributes"][
                "SystemTime"
            ]:
                n["skipped (no time)"] += 1
                continue
            host = (e.get("Hostname") or "unknown").split(".")[0].upper()
            if host not in files:
                files[host] = open(out / f"{host}.jsonl", "w")
            files[host].write(json.dumps(r) + "\n")
            n[host] += 1
    for fh in files.values():
        fh.close()
    for k, v in sorted(n.items()):
        print(f"{k}: {v}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
