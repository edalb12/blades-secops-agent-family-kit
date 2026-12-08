"""The tape to findings, and findings to secops-exposure/1."""
import re
from datetime import datetime

from .. import schemas
from ..request import utc
from . import query, rank

VULN_COLS = {"DeviceName", "SoftwareVendor", "SoftwareName", "SoftwareVersion", "CveId",
             "VulnerabilitySeverityLevel", "CvssScore", "IsExploitAvailable", "PublishedDate"}
DEVICE_COLS = {"DeviceName", "OSPlatform", "OnboardingStatus", "last_seen"}
CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,7}$")
TEXT = re.compile(r"^[A-Za-z0-9 ._+()/:,-]{0,120}$")


class Refused(ValueError):
    def __init__(self, why):
        self.why = why
        super().__init__(why)


def host_key(name):
    return str(name).split(".", 1)[0].strip().lower()


def _text(v, what):
    if v is None:
        return None
    if not isinstance(v, str) or not TEXT.match(v):
        raise Refused(f"{what}: a value not in its form")
    return v


def _bool(v):
    if v in (True, 1, "1", "true", "True"):
        return True
    if v in (False, 0, "0", "false", "False"):
        return False
    return None


def _cvss(v):
    if v is None or v == "":
        return None
    x = float(v)
    if not 0 <= x <= 10:
        raise Refused("CvssScore out of 0 to 10")
    return round(x, 1)


def _time(v):
    if v in (None, "", {}):
        return None
    t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    return utc(t)


def check_tape(tape):
    if not isinstance(tape, dict) or tape.get("format") != "incidentlead-exposure-tape/1":
        raise Refused("not an exposure tape")
    want = query.sha(query.build())
    if tape.get("query_sha256") != want:
        raise Refused("the tape was not taken with this query")
    allowed = set(query.ALLOWED)
    for part, cols in (("vulns", VULN_COLS), ("devices", DEVICE_COLS)):
        rows = tape.get("rows", {}).get(part)
        if not isinstance(rows, list):
            raise Refused(f"{part}: no rows list")
        for r in rows:
            if not isinstance(r, dict) or set(r) - cols:
                raise Refused(f"{part}: a column not on the list")
            if host_key(r.get("DeviceName", "")) not in allowed:
                raise Refused(f"{part}: a row for a device the allowed list does not name")
    return tape


def path_state(path_doc):
    """host key -> observed / reachable; None when there is no record."""
    if path_doc is None:
        return None
    nodes = {n["id"]: n for n in path_doc["nodes"]}
    edges = {e["id"]: e for e in path_doc["edges"]}
    out = {}
    for eid in path_doc["reachable"]:
        e = edges[eid]
        if e["kind"] == "admin_on" and nodes[e["to"]]["kind"] == "host":
            out[host_key(nodes[e["to"]]["key"])] = "reachable"
    for eid in path_doc["path"]:
        for end in (edges[eid]["from"], edges[eid]["to"]):
            out[host_key(nodes[end]["key"])] = "observed"
    return out


def findings(tape, states):
    qsha = tape["query_sha256"]["vulns"]
    out = []
    for i, r in enumerate(tape["rows"]["vulns"]):
        cve = r.get("CveId")
        if not isinstance(cve, str) or not CVE.match(cve):
            raise Refused("a CveId not in its form")
        h = host_key(r["DeviceName"])
        out.append({
            "host": h, "software": _text(r.get("SoftwareName"), "SoftwareName") or "",
            "vendor": _text(r.get("SoftwareVendor"), "SoftwareVendor"),
            "version": _text(r.get("SoftwareVersion"), "SoftwareVersion"), "cve": cve,
            "severity": _text(r.get("VulnerabilitySeverityLevel"), "severity"),
            "cvss": _cvss(r.get("CvssScore")), "exploit_known": _bool(r.get("IsExploitAvailable")),
            "published": _time(r.get("PublishedDate")),
            "on_path": "unknown" if states is None else states.get(h, "no"),
            "evidence": {"table": "DeviceTvmSoftwareVulnerabilities", "query_sha256": qsha,
                         "row": i}})
    return out


def build(*, eid, incident, request, as_of, tape, tape_ref, path_doc, path_ref, asked):
    """secops-exposure/1. asked: the hosts the run asks about (the
    inventory's list); those not in the tenant are not_covered."""
    try:
        check_tape(tape)
        states = path_state(path_doc)
        ranked = rank.rank(findings(tape, states))
    except (KeyError, TypeError, ValueError) as x:
        raise x if isinstance(x, Refused) else Refused("a row is not in its form") from None
    seen = {host_key(r["DeviceName"]) for r in tape["rows"]["devices"]}
    hosts = []
    for h in sorted({host_key(a) for a in asked}):
        n = [f for f in ranked if f["host"] == h]
        hosts.append({"host": h, "covered": h in seen, "findings": len(n),
                      "on_path": "unknown" if states is None else states.get(h, "no")})
    doc = {"format": "secops-exposure/1", "id": eid, "incident": incident, "request": request,
           "as_of": utc(as_of), "source": {"tape": tape_ref, "path": path_ref,
                                           "taken_at": tape["taken_at"]},
           "rank_rule": list(rank.RULE), "findings": ranked, "hosts": hosts,
           "not_covered": [{"host": x["host"], "note": query.RULING["not_covered_note"]}
                           for x in hosts if not x["covered"]]}
    return schemas.check(doc)
