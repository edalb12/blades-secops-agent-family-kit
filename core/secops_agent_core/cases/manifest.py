"""What an agent under test may read of a case."""
import json
import re
from pathlib import Path

from .labels import capture_check, leak_check

RUN_LOG = re.compile(r"(^|/)(run\.log|[^/]*-run\.log)$")
BASIS = re.compile(r"(^|/)[^/]*basis[^/]*$", re.I)
CONTEXT = ("change-calendar", "known-good")
GROUND = "ground truth, never shown"

PRODUCT_PREFIXES = ("kibana.alert.rule.", "kibana.alert.reason", "rule.name", "signal.rule.")
DEFENDER_FIELDS = {"verdict", "LastVerdict", "Verdict", "AttackTechniques", "mitreTechniques",
                   "description", "recommendedActions", "Categories", "AdditionalFields",
                   "title", "Title", "category", "Category"}
SYSMON_TAG = re.compile(r"technique_id=T[0-9.]+,technique_name=[^\r\n\"|]*")
SYSMON_RULENAME = re.compile(r"RuleName: [^\r\n]*")
CONTEXT_IDS = re.compile(r"(?<![A-Za-z0-9])(?:chg-[0-9]+|kg-[0-9h]+)(?![A-Za-z0-9])", re.I)


def role_of(path):
    if RUN_LOG.search(path) or BASIS.search(path):
        return GROUND
    if any(c in path for c in CONTEXT):
        return "context"
    return "evidence"


def annotate(m):
    """Set each extract file's role and the manifest's agent_sees."""
    sees = []
    for f in m.get("extract", {}).get("files", []):
        f["role"] = role_of(f["path"])
        if f["role"] != GROUND:
            sees.append(f["path"])
    m["agent_sees"] = sees
    return m


def _records(path):
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line:
            continue
        try:
            yield json.loads(line)
        except ValueError:
            yield {"_text": line}


def _strings(x, p=""):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _strings(v, p + ("." if p else "") + k)
    elif isinstance(x, list):
        for v in x:
            yield from _strings(v, p)
    elif isinstance(x, str):
        yield p, x


def label_scan(path, role, allow=()):
    """Hits in one file an agent would read, as strings
    '<file> <field> <found> (record <id>)'."""
    hits, mde = [], Path(path).name.startswith("mde-")
    for rec in _records(path):
        rid = rec.get("_id") or rec.get("ReportId") or rec.get("id")
        src = rec.get("_source", rec) if isinstance(rec, dict) else rec
        for p, v in _strings(src):
            if p.startswith(PRODUCT_PREFIXES) or (mde and p.split(".")[-1] in DEFENDER_FIELDS):
                continue
            v = SYSMON_TAG.sub("", v)
            if p == "message":
                v = SYSMON_RULENAME.sub("", v)
            if role == "context":
                v = CONTEXT_IDS.sub("", v)
            for w in leak_check(v, allow):
                hits.append(f"{Path(path).name} {p} {w!r} (record {rid})")
    return hits


def scan_case(m, base):
    """Errors for a manifest's agent_sees files, and the allowed
    strings (value, why) it relies on. `base` is the extract dir."""
    errs = []
    allow = [a["value"] for a in m.get("label_allow", [])]
    roles = {f["path"]: f.get("role") or role_of(f["path"]) for f in m.get("extract", {}).get("files", [])}
    for name in m.get("agent_sees", []):
        if roles.get(name, role_of(name)) == GROUND:
            errs.append(f"agent_sees lists {name}, a ground-truth file")
            continue
        p = Path(name).expanduser()
        p = p if p.is_absolute() else Path(base).expanduser() / p
        if not p.exists():
            errs.append(f"agent_sees file missing: {p}")
            continue
        errs += ["label leak: " + h for h in label_scan(p, roles.get(name, role_of(name)), allow)]
    return errs, [(a["value"], a["why"]) for a in m.get("label_allow", [])]


def capture_case(m, base):
    """Names and command lines in what an agent will be
    shown, read by labels.capture_check, as error strings
    '<file> <where> <code> <found>'. A file it cannot read is an
    error. The manifest's label_allow applies."""
    errs = []
    allow = [a["value"] for a in m.get("label_allow", [])]
    roles = {f["path"]: f.get("role") or role_of(f["path"]) for f in m.get("extract", {}).get("files", [])}
    for name in m.get("agent_sees", []):
        if roles.get(name, role_of(name)) == GROUND:
            continue
        p = Path(name).expanduser()
        p = p if p.is_absolute() else Path(base).expanduser() / p
        if not p.exists():
            errs.append(f"agent_sees file missing: {p}")
            continue
        recs = [r.get("_source", r) for r in _records(p) if isinstance(r, dict)]
        errs += [f"label in capture: {Path(name).name} {x['where']} {x['code']} {x['found']}"
                 for x in capture_check(recs, allow)]
    return errs
