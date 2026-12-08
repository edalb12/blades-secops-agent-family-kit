"""A hunt_ioc/1 request (secops-request/1, as it is) to the indicator
hunt's args, by code (the hunt hand-off)."""
import hashlib
import json
import os
import re
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

import yaml

from . import config
from . import indicators as I
from .errors import ToolError
from .reply import AGENT, KIND, BadRequest, RuleRefused, request_body_sha256

TEMPLATE = "hunt_ioc/1"
QUESTION = ("Which hosts show the attached indicators and the account "
            "{account} between {start} and {end}?")
QUESTION_NO_ACCOUNT = ("Which hosts show the attached indicators between "
                       "{start} and {end}?")
_UTC = r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z"
Q_RE = re.compile(
    r"Which hosts show the attached indicators and the account "
    r"(?P<account>[A-Za-z0-9][A-Za-z0-9._-]{0,62}) between "
    rf"(?P<start>{_UTC}) and (?P<end>{_UTC})\?")
Q_NO_ACCOUNT = re.compile(
    rf"Which hosts show the attached indicators between (?P<start>{_UTC}) "
    rf"and (?P<end>{_UTC})\?")
REGISTRY = config.REPO / "tests" / "cases" / "windows.yaml"
EVIDENCE_CAP = 1024 * 1024
BY = {"event.ingested": "ingested", "@timestamp": "event"}
ID = re.compile(r"^[A-Z]{2,6}-[0-9]{8}T[0-9]{6}Z(-[a-z0-9]+){0,6}$")
SWEEP = "monitored-hosts"
LIVE = "demo-live"
LIVE_BEFORE = timedelta(minutes=30)


def _utc(s):
    if not isinstance(s, str) or not re.fullmatch(_UTC, s):
        raise ToolError("a registry time not in the UTC form")
    try:
        t = datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ToolError("a time not in the UTC form") from None
    return t.replace(tzinfo=timezone.utc)


def _evidence(root, ev):
    """The one evidence file's bytes, under root, with its hash."""
    if not (isinstance(ev, list) and len(ev) == 1 and isinstance(ev[0], dict)
            and ev[0].get("kind") == "file"):
        raise BadRequest("the evidence is exactly one file of indicators")
    rel, sha = ev[0].get("ref"), ev[0].get("sha256")
    if not (isinstance(rel, str) and rel and isinstance(sha, str)):
        raise BadRequest("the evidence file has no ref or sha256")
    p = PurePosixPath(rel)
    if p.is_absolute() or ".." in p.parts or "\\" in rel:
        raise BadRequest("the evidence ref leaves its root")
    base = Path(root).resolve()
    f = (base / rel).resolve()
    if base not in f.parents:
        raise BadRequest("the evidence ref leaves its root")
    try:
        data = f.read_bytes()
    except OSError:
        raise BadRequest("the evidence file is not there") from None
    if len(data) > EVIDENCE_CAP:
        raise BadRequest("the evidence file is over 1 MiB")
    if hashlib.sha256(data).hexdigest() != sha:
        raise BadRequest("the evidence file's hash is not the request's")
    return data


def _registry(path, start, end):
    """(hosts, time field) of the registered windows that hold the
    whole of [start, end]."""
    d = yaml.safe_load(Path(path).read_text())
    hits = [w for w in d["windows"]
            if _utc(w["from"]) <= start and end <= _utc(w["to"])]
    if not hits:
        raise BadRequest("the window is in no registered case window")
    fields = {w["field"] for w in hits}
    if len(fields) != 1 or next(iter(fields)) not in BY:
        raise BadRequest("the registered windows disagree on the time field")
    return sorted({h.lower() for w in hits for h in w["hosts"]}), fields.pop()


def parse(req, evidence_root, registry=REGISTRY):
    """The args thunt.run takes for an indicator hunt, or BadRequest."""
    if (req.get("to"), req.get("kind"), req.get("question_template")) != (
            AGENT, KIND, TEMPLATE):
        raise BadRequest(f"not a {TEMPLATE} hunt request to the hunter")
    m = (Q_RE.fullmatch(req.get("question") or "")
         or Q_NO_ACCOUNT.fullmatch(req.get("question") or ""))
    if not m:
        raise BadRequest(f"the question is not {TEMPLATE}'s sentence in "
                         "its strict forms")
    try:
        start, end = _utc(m["start"]), _utc(m["end"])
    except ToolError:
        raise BadRequest("a window time is not a real UTC time") from None
    if not start < end:
        raise BadRequest("the window ends before it starts")
    data = _evidence(evidence_root, req.get("evidence"))
    inds, left_out, dropped = _indicators(data, m.groupdict().get("account"))
    hosts, field = _registry(registry, start, end)
    if not inds:
        raise RuleRefused(left_out, dropped)
    topic = (req["question"] + " Indicators: " + "; ".join(
        f"{i['kind']} {I.shown(i)}" for i in inds) + ".")
    return {"mode": "indicator", "topic": topic, "hosts": ",".join(hosts),
            "start": m["start"], "end": m["end"], "by": BY[field],
            "technique": [], "slug": "indicators", "indicators": inds,
            "dropped": dropped, "not_indicators": left_out}


def _indicators(data, account):
    """(indicators, left out by the class rule, dropped by form) from
    DFIR's iocs.json bytes and the question's account. No indicator
    left is an empty list here; anything off its form is BadRequest."""
    try:
        inds, dropped = I.from_dfir(json.loads(data))
        inds, left_out = I.class_rule(inds)
        inds += [{"id": f"i{len(inds) + 1}", "kind": "account",
                  "value": account}] if account else []
        return (I.check_all(inds) if inds else []), left_out, dropped
    except (ValueError, ToolError) as x:
        raise BadRequest(f"the indicators: {type(x).__name__}") from None


@contextmanager
def demo_live(alert_at, end, folder, base=REGISTRY):
    """The registry with one demo-live entry, as a file in the run's
    folder, for one live run; the file is removed when the run leaves
    this block. The repo's registry is never written."""
    a, e = _utc(alert_at), _utc(end)
    if not a < e:
        raise ToolError("the investigation ends before the alert")
    spec = yaml.safe_load(Path(base).read_text())
    lab = [w for w in spec["windows"] if w["case"] == SWEEP]
    if len(lab) != 1:
        raise ToolError(f"the registry has no single {SWEEP} entry")
    spec["windows"].append({
        "case": LIVE, "hosts": sorted(lab[0]["hosts"]),
        "field": "event.ingested",
        "from": (a - LIVE_BEFORE).strftime("%Y-%m-%dT%H:%M:%SZ"), "to": end,
        "look_back_days": 0,
        "added": "made by code for one live run; removed with it"})
    path = Path(folder) / "windows-demo-live.yaml"
    path.write_text(yaml.safe_dump(spec, sort_keys=False))
    try:
        yield path
    finally:
        path.unlink(missing_ok=True)


def attach_iocs_file(request_path, run_dir, evidence_root):
    """thunt --iocs-from: a request filed with no evidence gets its one
    evidence file from a DFIR run folder: a byte copy of the run's own
    iocs.json at requests/<incident>/dfir-iocs.json under the evidence
    root, named with its sha256, and the body hash made again. The
    request file is rewritten in place (atomically); its caller reads
    it back. Anything else is BadRequest, and nothing is changed. The
    indicators are checked when the request is answered (parse)."""
    p = Path(request_path)
    try:
        req = json.loads(p.read_bytes())
    except (OSError, ValueError):
        raise BadRequest("the request file is not JSON") from None
    if not isinstance(req, dict) or req.get("evidence") != []:
        raise BadRequest("--iocs-from fills a request that has no evidence yet")
    inc = req.get("incident")
    if not (isinstance(inc, str) and ID.match(inc)):
        raise BadRequest("the request's incident is not an ID")
    src = Path(run_dir) / "iocs.json"
    if src.is_symlink() or not src.is_file():
        raise BadRequest("the DFIR run folder has no iocs.json of its own")
    data = src.read_bytes()
    if len(data) > EVIDENCE_CAP:
        raise BadRequest("the DFIR run's iocs.json is over 1 MiB")
    try:
        rows = json.loads(data)
    except ValueError:
        raise BadRequest("the DFIR run's iocs.json is not JSON") from None
    if not isinstance(rows, list):
        raise BadRequest("the DFIR run's iocs.json is not a list")
    ref = f"requests/{inc}/dfir-iocs.json"
    dst = Path(evidence_root) / ref
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    req["evidence"] = [{"kind": "file", "ref": ref,
                        "sha256": hashlib.sha256(data).hexdigest()}]
    req["body_sha256"] = request_body_sha256(req)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps(req, indent=1))
    os.replace(tmp, p)
    return req


HOST = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def dfir_host(run_dir):
    """The host the incident is on, as DFIR's run names it: its own
    gaps.json's "host" (the host it investigated), lower case, by form;
    None when the file is not the run's own, not JSON, or the field is
    off its form. Only that field is read."""
    src = Path(run_dir) / "gaps.json"
    if src.is_symlink() or not src.is_file() or src.stat().st_size > EVIDENCE_CAP:
        return None
    try:
        doc = json.loads(src.read_bytes())
    except ValueError:
        return None
    host = doc.get("host") if isinstance(doc, dict) else None
    if not isinstance(host, str) or not HOST.match(host.lower()):
        return None
    return host.lower()
