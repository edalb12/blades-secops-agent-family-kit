#!/usr/bin/env python3
"""Convert Windows event XML (one <Event> after another,
as in the XmlWinEventLog .log files of splunk/attack_data)
to Chainsaw-readable JSONL, one file per host.

Each output line has the shape setup/otrf2chainsaw.py
writes, with the fields an EVTX parse would give:
  {"Event": {"System": {...}, "EventData": {...}}}
Numbers in the XML that EVTX stores as numbers (event
ID, process ID, logon type and the like) become numbers,
so rules and summaries read them the same way.

Hunt it with the JSONL mapping and rules made by
setup/chainsaw_jsonl.py (triage.py picks them
automatically when the evidence holds *.jsonl).

Usage: xml2chainsaw.py <out_dir> <in.log> [<in.log>...]
"""
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

EVENT = re.compile(r"<Event[\s>].*?</Event>", re.S)
NS = re.compile(r"^\{[^}]*\}")
FRAC = re.compile(r"(\.\d{6})\d*(Z?)$")
NUMBERS = {
    "ProcessId", "ParentProcessId", "ProcessID", "ThreadID",
    "TerminalSessionId", "LogonType", "SourcePort",
    "DestinationPort", "KeyLength", "ImpersonationLevel",
    "MessageNumber", "MessageTotal", "EventType",
    "SourceProcessId", "TargetProcessId", "SourceThreadId",
    "NewThreadId", "ID", "QueryStatus",
}
DIGITS = re.compile(r"^\d{1,18}$")


def _tag(el):
    return NS.sub("", el.tag)


def _num(name, v):
    if v is not None and name in NUMBERS and DIGITS.match(v):
        return int(v)
    return v


def _time(t):
    return FRAC.sub(r"\1\2", t) if t else t


def _system(el):
    s = {}
    for c in el:
        t = _tag(c)
        if t == "Provider":
            name = c.get("Name") or c.get("EventSourceName")
            s["Provider"] = name
            s["Provider_attributes"] = dict(c.attrib)
        elif t == "TimeCreated":
            s["TimeCreated_attributes"] = {
                "SystemTime": _time(c.get("SystemTime"))}
        elif t == "Execution":
            s["Execution_attributes"] = {
                k: _num(k, v) for k, v in c.attrib.items()}
        elif t == "Security":
            if c.get("UserID"):
                s["UserID"] = c.get("UserID")
                s["Security_attributes"] = dict(c.attrib)
        elif t == "Correlation":
            if c.attrib:
                s["Correlation_attributes"] = dict(c.attrib)
        elif t == "EventID":
            v = (c.text or "").strip()
            s["EventID"] = int(v) if v.isdigit() else v
        elif t == "EventRecordID":
            v = (c.text or "").strip()
            s["EventRecordID"] = int(v) if v.isdigit() else v
        else:
            s[t] = c.text
    return s


def _data(el):
    """EventData as {Name: value}; unnamed Data the way
    an EVTX parse shows it, {"Data": {"#text": [...]}}."""
    named, plain = {}, []
    for c in el:
        t, v = _tag(c), c.text
        if t == "Data" and c.get("Name"):
            named[c.get("Name")] = _num(c.get("Name"), v)
        elif t == "Data":
            plain.append(v)
        else:
            named[t] = v
    if plain:
        named["Data"] = {"#text": plain if len(plain) > 1
                         else plain[0]}
    return named


def _user(el):
    """UserData's one child, e.g. LogFileCleared."""
    out = {}
    for c in el:
        out[_tag(c)] = {_tag(x): x.text for x in c}
    return out


def convert(xml):
    """One event's XML as Chainsaw-shaped JSON, or None."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    event = {}
    for c in root:
        t = _tag(c)
        if t == "System":
            event["System"] = _system(c)
        elif t == "EventData":
            event["EventData"] = _data(c)
        elif t == "UserData":
            event["UserData"] = _user(c)
    s = event.get("System") or {}
    if not s.get("TimeCreated_attributes", {}).get("SystemTime"):
        return None
    event.setdefault("EventData", {})
    return {"Event": event}


def main(out, srcs):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    rows, n = defaultdict(list), Counter()
    for src in srcs:
        text = Path(src).read_text(errors="replace")
        for m in EVENT.finditer(text):
            ev = convert(m.group(0))
            if ev is None:
                n["skipped (unreadable or no time)"] += 1
                continue
            s = ev["Event"]["System"]
            host = (s.get("Computer") or "unknown")
            host = host.split(".")[0].upper()
            t = s["TimeCreated_attributes"]["SystemTime"]
            rows[host].append((t, json.dumps(ev)))
            n[f"{host} {s.get('Channel')}"] += 1
    for host, xs in rows.items():
        xs.sort(key=lambda r: r[0])
        with open(out / f"{host}.jsonl", "w") as f:
            f.writelines(line + "\n" for _, line in xs)
    for k, v in sorted(n.items()):
        print(f"{k}: {v}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2:])
