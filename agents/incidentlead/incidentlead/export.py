"""The IR-tracker export: one incident record as the tracker's eight tabs.

  python3 -I -m incidentlead.export --run RUN --records RECORDS [--csv-only]"""
import argparse
import csv
import io
import json
import os
import re
import sys
from pathlib import Path

from . import schemas
from .canon import file_sha

EXPORT_ROOT = Path.home() / "lab" / "incidentlead" / "exports"
CLASSES = ("lab", "public")
TABS = (("timeline", "Timeline"), ("systems", "Systems"), ("accounts", "Accounts"),
        ("host_indicators", "Host Indicators"), ("network_indicators", "Network Indicators"),
        ("request_and_task_tracker", "Request & Task Tracker"),
        ("evidence_tracker", "Evidence Tracker"),
        ("investigative_queries", "Investigative Queries"))
INDICATOR_NOTE = "Empty until secops-indicator/1 exists."
SID = re.compile(r"^S-1-[0-9-]+$", re.I)
H_TIMELINE = ("Submitted By", "Date Added", "Status/Tag", "System Name", "Date/Time (UTC)",
              "Timestamp Type", "Activity", "Evidence Source", "Details/Comments",
              "ATT&CK Alignment", "Size (bytes)", "Hash", "Owner/Account", "Notes")
H_SYSTEMS = ("Submitted By", "Date Added", "System Name", "Domain", "IP Address",
             "System Role", "Operating System", "Initial Lead", "Significant Findings",
             "Status", "Earliest Evidence (UTC)", "Latest Evidence (UTC)", "Notes")
H_ACCOUNTS = ("Submitted By", "Date Added", "Account ID", "Account Name", "Domain", "SID",
              "Account Role", "Significant Findings", "Status", "Earliest Evidence (UTC)",
              "Latest Evidence (UTC)", "Source", "Notes")
H_RT = ("Date Added", "Priority", "ID", "Work Stream", "Request / Task",
        "Significant Updates", "Assigned To", "Status", "Date Updated", "Date Completed",
        "Notes")
H_EVIDENCE = ("Evidence ID", "Evidence Type", "Evidence Source", "Date Received",
              "Data Received", "Evidence Date (or Date Range)", "Evidence Location", "Notes")
H_QUERIES = ("Query ID", "Added By", "Platform", "Purpose", "Query", "Notes")


class Refused(ValueError):
    """The export will not run on this input; nothing was written."""


def cell(v):
    """A cell's text: empty for no value, quoted when a sheet would run it."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def _json(p):
    return json.loads(Path(p).read_text())


def _checked_file(base, ref, want):
    p = Path(base) / ref
    if not p.is_file() or file_sha(p) != want:
        raise Refused(f"{ref}: not its sha256 in the record")
    return p


def _body(run, env):
    b = env.get("body")
    if isinstance(b, dict) and set(b) == {"format", "path", "sha256", "size"}:
        return _json(_checked_file(run, b["path"], b["sha256"])), b["size"]
    return b, None


def load(run_dir, records_dir):
    """The incident, its requests and their replies, each checked; or Refused."""
    run, records = Path(run_dir), Path(records_dir)
    inc = _json(run / "incident.json")
    if inc.get("data_class") not in CLASSES:
        raise Refused(f"data_class {inc.get('data_class')!r}: only lab or public is exported")
    try:
        schemas.check(inc)
        reqs = [schemas.check(_json(p))
                for p in sorted((records / "requests" / inc["id"]).glob("*.json"))]
    except schemas.RecordError as x:
        raise Refused(f"{x.format}: {x.problems[:3]}") from None
    reqs.sort(key=lambda r: (r["created"], r["id"]))
    hops = {e["hop"]["request"]: e for e in inc["entries"]
            if e["kind"] == "hop" and e["hop"]["request"]}
    replies = {}
    for r in reqs:
        if r["reply"]:
            replies[r["id"]] = _reply(run, r, hops.get(r["id"]))
    return {"incident": inc, "requests": reqs, "hops": hops, "replies": replies}


def _reply(run, req, hop_entry):
    ref = req["reply"]
    h = (hop_entry or {}).get("hop", {}).get("reply_sha256")
    if h is not None and h != ref["sha256"]:
        raise Refused(f"{req['id']}: the hop's reply sha256 is not the request's")
    env = _json(_checked_file(run, ref["path"], ref["sha256"]))
    body, size = _body(run, env)
    return {"env": env, "path": ref["path"], "sha256": ref["sha256"], "body": body,
            "size": size, "format": env.get("body_format")}


def _bodies(b, fmt):
    return [(rid, x["body"]) for rid, x in b["replies"].items()
            if x["format"] == fmt and x["body"]]


def _notes(e):
    parts = [f"seq {e['seq']}", f"learned {e['learned']}"]
    if e["supersedes"] is not None:
        parts.append(f"supersedes {e['supersedes']}")
    if "hop" in e:
        h = e["hop"]
        parts.append(" ".join(x for x in ("hop", h["agent"], h["state"], h["reason"]) if x))
    return "; ".join(parts)


def timeline(b):
    rows = []
    for e in b["incident"]["entries"]:
        src = e["source"]
        rows.append((f"{src['kind']}:{src['name']}", e["recorded"], e["status"],
                     e.get("host", {}).get("name"), e["occurred"],
                     "occurred" if e["occurred"] else None, e["kind"],
                     "; ".join(f"{r['kind']}:{r['ref']}" for r in e["refs"]), e["text"],
                     None, None, None, e["reported_by"], _notes(e)))
    return H_TIMELINE, rows


def _graph(ap):
    """Per node: its status (on path, reachable or none) and the first_seen
    times of the observed edges it is an end or the account of."""
    edges = {e["id"]: e for e in ap["edges"]}
    ends = {}
    for key in ("path", "reachable"):
        for eid in ap[key]:
            e = edges[eid]
            for n in (e["from"], e["to"], e.get("via")):
                ends.setdefault(n, "on path" if key == "path" else "reachable")
    seen = {}
    for e in edges.values():
        if e["state"] == "observed" and e.get("first_seen"):
            for n in {e["from"], e["to"], e.get("via")} - {None}:
                seen.setdefault(n, []).append(e["first_seen"])
    return ends, seen


def _domain(key):
    return key.split("\\", 1)[0] if "\\" in key else None


def _findings(xh, top):
    if not xh["covered"]:
        return "not covered"
    n = xh["findings"]
    s = f"{n} finding" + ("" if n == 1 else "s")
    return f"{s}; top {top}" if top else s


def systems(b):
    ap = next((x for _, x in _bodies(b, "secops-attack-path/1")), None)
    xp = next((x for _, x in _bodies(b, "secops-exposure/1")), None)
    xh = {h["host"]: h for h in (xp or {}).get("hosts", [])}
    top = {}
    for f in (xp or {}).get("findings", []):
        top.setdefault(f["host"], f["cve"])
    ends, seen = _graph(ap) if ap else ({}, {})
    rows, done = [], set()
    for n in (ap or {}).get("nodes", []):
        if n["kind"] == "host":
            done.add(n["key"])
            rows.append(_system(ap, xp, n["key"], n, xh, top, ends, seen))
    for key in xh:
        if key not in done:
            rows.append(_system(None, xp, key, None, xh, top, ends, seen))
    return H_SYSTEMS, rows


def _system(ap, xp, key, n, xh, top, ends, seen):
    nid = n["id"] if n else None
    t = sorted(seen.get(nid, []))
    notes = [f"AP {ap['id']}" if ap else None, f"X {xp['id']}" if xp else None,
             (f"covered {'yes' if xh[key]['covered'] else 'no'}" if key in xh else None)]
    return ("incidentlead-agent", (ap or xp)["as_of"], n["name"] if n else key,
            _domain(n["key"]) if n else None, None, None, None,
            "yes" if ap and nid in ap["seed"]["nodes"] else None,
            _findings(xh[key], top.get(key)) if key in xh else None, ends.get(nid),
            t[0] if t else None, t[-1] if t else None, "; ".join(x for x in notes if x))


def accounts(b):
    rows = []
    for _, ap in _bodies(b, "secops-attack-path/1"):
        ends, seen = _graph(ap)
        for n in (x for x in ap["nodes"] if x["kind"] == "account"):
            t = sorted(seen.get(n["id"], []))
            rows.append(("incidentlead-agent", ap["as_of"], f"AI-{len(rows) + 1}", n["name"],
                         _domain(n["key"]), n["key"] if SID.match(n["key"]) else None,
                         None, None, ends.get(n["id"]), t[0] if t else None,
                         t[-1] if t else None, "attack-path", f"AP {ap['id']}"))
    return H_ACCOUNTS, rows


def indicators(_b):
    return ("Note",), [(INDICATOR_NOTE,)]


def _updates(rp, hop_entry):
    parts = []
    if rp:
        env = rp["env"]
        parts.append(f"reply {env['status']}" + (f" ({env['reason']})" if env["reason"] else ""))
    else:
        parts.append("no reply")
    if hop_entry:
        h = hop_entry["hop"]
        parts.append(f"hop {h['state']}" + (f" ({h['reason']})" if h["reason"] else ""))
    return "; ".join(parts)


def request_tracker(b):
    rows = []
    for r in b["requests"]:
        rp = b["replies"].get(r["id"])
        notes = f"request {r['id']}"
        if rp and rp["format"] == "secops-rule-draft/1" and rp["body"]:
            notes += f"; draft {rp['body']['id']} at {rp['path']}"
        done = rp["env"]["created"] if rp and r["status"] == "done" else None
        rows.append((r["created"], None, f"RT-{len(rows) + 1:03d}", r["to"],
                     f"{r['kind']} ({r['question_template']})",
                     _updates(rp, b["hops"].get(r["id"])), r["to"], r["status"],
                     r["status_at"], done, notes))
    for e in (x for x in b["incident"]["entries"] if x["kind"] == "task"):
        rows.append((e["recorded"], None, f"RT-{len(rows) + 1:03d}", "task", e["text"], None,
                     e["reported_by"], e["status"], None, None, f"seq {e['seq']}"))
    return H_RT, rows


class _Register:
    def __init__(self):
        self.rows, self.seen = [], set()

    def add(self, ref, sha, kind, source, received, size=None, date=None):
        if (ref, sha) in self.seen:
            return
        self.seen.add((ref, sha))
        self.rows.append((f"E-{len(self.rows) + 1:03d}", kind, source, received, size, date,
                          ref, f"sha256 {sha}" if sha else None))


def _reply_sources(reg, rp, at):
    body, fmt, agent = rp["body"] or {}, rp["format"], rp["env"]["agent"]
    if fmt == "secops-attack-path/1":
        w = body["window"]
        span = f"{w['start']}/{w['end']}"
        src = body["sources"]
        for f in [src["directory"]] + src["events"]:
            reg.add(f["path"], f["sha256"], "file", agent, at, date=span)
    elif fmt == "secops-exposure/1":
        for f in (body["source"]["tape"], body["source"]["path"]):
            reg.add(f["path"], f["sha256"], "file", agent, at, date=body["as_of"])


def evidence(b):
    reg = _Register()
    for e in b["incident"]["entries"]:
        for r in e["refs"]:
            if r["kind"] not in ("request", "entry"):
                reg.add(r["ref"], r.get("sha256"), r["kind"], e["source"]["name"], e["recorded"])
        rp = b["replies"].get(e.get("hop", {}).get("request"))
        if rp:
            reg.add(rp["path"], rp["sha256"], "record", rp["env"]["agent"], e["recorded"],
                    size=rp["size"])
            _reply_sources(reg, rp, e["recorded"])
    return H_EVIDENCE, reg.rows


def queries(b):
    rows = []
    for _, rp in ((k, v) for k, v in b["replies"].items() if v["body"]):
        body, agent = rp["body"], rp["env"]["agent"]
        if rp["format"] == "secops-verdict/1":
            for qid in dict.fromkeys(d["query_id"] for d in body["deciding_evidence"]):
                rows.append((agent, body["alert_ref"]["source"], body["rule"]["name"], None,
                             f"verdict {body['id']}; query {qid}"))
        elif rp["format"] == "secops-exposure/1":
            for h in dict.fromkeys(f["evidence"]["query_sha256"] for f in body["findings"]):
                rows.append((agent, "defender", "exposure", f"sha256 {h}",
                             f"exposure {body['id']}"))
    return H_QUERIES, [(f"Q-{i}", *r) for i, r in enumerate(rows, 1)]


MAKERS = {"timeline": timeline, "systems": systems, "accounts": accounts,
          "host_indicators": indicators, "network_indicators": indicators,
          "request_and_task_tracker": request_tracker, "evidence_tracker": evidence,
          "investigative_queries": queries}


def tabs(b):
    return {name: MAKERS[name](b) for name, _ in TABS}


def to_csv(head, rows):
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow([cell(h) for h in head])
    w.writerows([cell(v) for v in r] for r in rows)
    return buf.getvalue().encode("utf-8")


def _open600(p):
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    os.fchmod(fd, 0o600)
    return os.fdopen(fd, "wb")


def _xlsx(t, path, opened):
    import mimetypes
    from datetime import datetime
    mimetypes.inited = True

    import openpyxl
    from openpyxl.styles import Font
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    for name, title in TABS:
        head, rows = t[name]
        ws = wb.create_sheet(title)
        ws.append([cell(h) for h in head])
        for c in ws[1]:
            c.font = Font(bold=True)
        for r in rows:
            ws.append([cell(v) for v in r])
    when = datetime.fromisoformat(opened.replace("Z", "+00:00")).replace(tzinfo=None)
    wb.properties.creator, wb.properties.created, wb.properties.modified = (
        "incidentlead-agent", when, when)
    with _open600(path) as f:
        wb.save(f)


def _out_dir(root, iid):
    root = Path(root).resolve()
    out = (root / iid).resolve()
    if out.parent != root:
        raise Refused("the output is not a folder of its own under the exports root")
    return out


def export(run_dir, records_dir, *, root=EXPORT_ROOT, xlsx=True):
    """Writes the eight CSVs (and the xlsx) and returns their folder."""
    b = load(run_dir, records_dir)
    t = tabs(b)
    iid = b["incident"]["id"]
    out = _out_dir(root, iid)
    out.mkdir(parents=True, exist_ok=True)
    os.chmod(out, 0o700)
    for name, _ in TABS:
        with _open600(out / f"{name}.csv") as f:
            f.write(to_csv(*t[name]))
    if xlsx:
        _xlsx(t, out / f"{iid}.xlsx", b["incident"]["opened"])
    return out


def _inside(p, root):
    p, root = Path(p).resolve(), Path(root).resolve()
    return p == root or root in p.parents


def main(argv=None):
    ap = argparse.ArgumentParser(prog="incidentlead.export", description=__doc__.split("\n")[0])
    ap.add_argument("--run", required=True, help="the run folder (incident.json, replies/)")
    ap.add_argument("--records", required=True, help="the records folder (requests/)")
    ap.add_argument("--out", default=str(EXPORT_ROOT), help="under ~/lab/incidentlead/exports")
    ap.add_argument("--csv-only", action="store_true", help="no xlsx")
    a = ap.parse_args(argv)
    try:
        if not _inside(a.out, EXPORT_ROOT):
            raise Refused(f"--out must be under {EXPORT_ROOT}")
        out = export(a.run, a.records, root=a.out, xlsx=not a.csv_only)
    except Refused as x:
        print(f"refused: {x}", file=sys.stderr)
        return 2
    print(f"export: {out.name}: {len(TABS)} tabs written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
