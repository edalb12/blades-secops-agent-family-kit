"""The chain over a recording, offline: every hop of the hops config.
No model, no VM, no network. A hop the config does not wire stays
not_run with its recorded reason. Prints IDs, states, reasons, counts
and file names with sizes; nothing of any content.

  python3 -I -m incidentlead.rehearsal HOPS_JSON WRAPPER_CHECKOUT RECORDS_ROOT \\
      WRAPPER_PYTHON OUT_DIR

Where the opening request comes from, one flag:
  --alert new --intake INTAKE_JSON   the first new alert of the
      intake's rule in Elastic, polled read-only on a timer
  --alert kept:INDEX --intake INTAKE_JSON   the rule's first alert on
      a kept replay index (or --alert ALERT_ID: one alert by ID)
  --since UTC   poll from the replay's own start
  --alert recorded (or no --alert)   the recorded request, offline
With an Elastic alert the run's clock starts at the alert's raised time and
steps one second a call, so two runs from one kept alert give the same
records. --pir REPORT_MD also writes the post-incident report (pir.html,
and pir.pdf where the PDF writer is installed) from the run's records and
DFIR's report.md, checked against the sha256 in DFIR's reply."""
import argparse
import csv
import hashlib
import json
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from incidentlead import demohops, export, hops, intake, replyhop, schemas
from incidentlead import request as rq
from incidentlead import runner
from incidentlead.canon import dump

T0 = datetime(2026, 11, 20, 0, 0, 0, tzinfo=UTC)
CHAIN = {"hops": [
    {"name": "hunt", "agent": "threathunter-agent", "template": "hunt/1",
     "reply_format": "secops-reply/1"},
    {"name": "dfir", "agent": "dfir-agent", "template": "deep_dive/1",
     "reply_format": "secops-reply/1"},
    {"name": "path", "agent": "incidentlead-agent", "template": "path/1", "needs": ["dfir"],
     "reply_format": "secops-attack-path/1"},
    {"name": "exposure", "agent": "incidentlead-agent", "template": "exposure/1",
     "needs": ["dfir"], "reply_format": "secops-exposure/1"},
    {"name": "rule", "agent": "detection-agent", "template": "rule/1", "needs": ["dfir"],
     "reply_format": "secops-reply/1"},
]}


class Clock:
    def __init__(self, t0=T0):
        self.t = t0

    def __call__(self):
        self.t += timedelta(seconds=1)
        return self.t


def records_check(root, out, inc_id, run):
    """Counts from the pinned records checker over a root holding the whole
    incident folder: every request, each with the reply it names."""
    d = out / "check-root"
    for sub in ("formats", "ci"):
        shutil.copytree(root / sub, d / sub)
    n_req = n_rep = 0
    for rp in sorted((out / "records" / "requests" / inc_id).glob("*.json")):
        req = json.loads(rp.read_text())
        one = d / "requests" / inc_id / rp.stem
        one.mkdir(parents=True)
        (one / "request.json").write_bytes(rp.read_bytes())
        n_req += 1
        if req.get("reply"):
            shutil.copy(run / req["reply"]["path"], one / "reply.json")
            n_rep += 1
    code, text = hops.run_checker(sys.executable, d / "ci" / "check_records.py", d, 300)
    last = [ln for ln in text.splitlines() if "problems" in ln][-1:]
    fails = sum(1 for ln in text.splitlines() if ln.startswith("FAIL"))
    return n_req, n_rep, code, fails, last


def export_summary(root, run, records, *, allowed=None):
    """The IR-tracker export of the run's incident, CSV only, written under
    ROOT (which must be under the export folder, or ALLOWED for tests); [(file, rows, columns,
    sha256 prefix)]: counts and hashes, never a cell."""
    allowed = allowed or export.EXPORT_ROOT
    if not export._inside(root, allowed):
        raise SystemExit(f"--export-root must be under {allowed}")
    out = export.export(run, records, root=root, xlsx=False)
    rows = []
    for name, _ in export.TABS:
        p = out / f"{name}.csv"
        with p.open(newline="", encoding="utf-8") as f:
            table = list(csv.reader(f))
        rows.append((p.name, len(table) - 1, len(table[0]),
                     hashlib.sha256(p.read_bytes()).hexdigest()[:12]))
    return out, rows


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for name in ("hops", "wrapper", "records", "python", "out"):
        ap.add_argument(name)
    ap.add_argument("--export-root", help="also write the IR-tracker CSVs under this folder "
                    "(under ~/lab/incidentlead/exports)")
    ap.add_argument("--alert", default="recorded",
                    help="new (plan A), kept:INDEX or an alert ID (plan B), or recorded "
                    "(plan C, the default)")
    ap.add_argument("--since", help="plan A: the replay's start (UTC, YYYY-MM-DDTHH:MM:SSZ); "
                    "default: now less the config's lookback_s")
    ap.add_argument("--intake", help="the intake config, for plans A and B")
    ap.add_argument("--pir", help="DFIR's report.md for the replayed run: also write the PIR")
    ap.add_argument("--chromium", help="headless Chromium, for the PIR's PDF")
    a = ap.parse_args(argv)
    if a.alert != "recorded" and not a.intake:
        raise SystemExit("--alert new or an alert ID needs --intake")
    wrap, records, py, out = Path(a.wrapper), Path(a.records), Path(a.python), Path(a.out)
    cfg = demohops.load(Path(a.hops))
    refs = demohops.case_refs(cfg, Path.home() / "lab")
    start, end = (None, None) if cfg.doc["window"] is None else cfg.window()
    out.mkdir(parents=True)
    run, recs = out / "run", out / "records"
    if a.alert == "recorded":
        seed, t0, hosts = offline_seed(start, end), T0, ["lab-ws1"]
    else:
        since = rq.parse_utc(a.since) if a.since else None
        seed, t0, hosts = elastic_seed(a.alert, intake.load_conf(a.intake), (start, end), out,
                                       since=since)
    (out / "seed.json").write_text(dump(seed))
    cmds = cfg.commands({"DfirHop": lambda: replyhop.DfirHop(
        wrap / "agent" / "dfir_wrap.py", python=py, timeout_s=600)})
    r = runner.Runner(CHAIN, cmds, run, recs, clock=Clock(t0), records_root=records,
                      case_refs=refs, not_run_notes=cfg.notes())
    inc, results, digest = r.go(out / "seed.json", (hosts, start, end))
    print("incident", inc.doc["id"], inc.doc["format"])
    for x in results:
        o = x["outcome"]
        rep = json.loads(o.reply.read_text()) if o.reply else {}
        print(f"hop {x['spec'].name}: {o.state} {o.reason} request={x['request']} "
              f"reply_status={rep.get('status')} reply_bytes="
              f"{o.reply.stat().st_size if o.reply else 0} why={(o.why or '')[:100]}")
    schemas.check(json.loads((run / "incident.json").read_text()))
    print(f"incident record: valid {inc.doc['format']}, {len(inc.entries)} entries")
    n_req, n_rep, code, fails, last = records_check(records, out, inc.doc["id"], run)
    print(f"records checker: requests {n_req}, replies {n_rep}, exit {code}, FAIL lines {fails}")
    print("records checker summary:", last)
    print("drafts: none (no model step in this run)")
    if a.export_root:
        folder, rows = export_summary(a.export_root, run, recs)
        print("export folder", folder.name)
        for f, n, c, h in rows:
            print(f"export {f}: {n} data rows, {c} columns, sha256 {h}")
    if a.pir:
        pir_summary(out, Path(a.pir), Path(a.hops), folder if a.export_root else None,
                    a.chromium)
    for p in sorted(out.rglob("*")):
        if p.is_file() and "check-root" not in p.parts:
            print(f"file {p.relative_to(out)} {p.stat().st_size}")
    print("report sha256", digest[:12])


def pir_summary(out, report_md, hops_json, export_dir, chromium=None):
    """The PIR beside the run's report: names, sizes and hash prefixes only.
    Scan each file before anyone opens it (demo/scan_pir.py)."""
    from incidentlead import pir, pirfront
    try:
        paths = pir.write(out, report_md, hops_json, export_dir=export_dir,
                          pdf=bool(chromium), chromium=chromium,
                          tactics_of=pirfront.core_tactics())
    except pir.PirError as x:
        print(f"pir: not written ({x.code})")
        return
    for p in paths:
        print(f"pir {p.name}: {p.stat().st_size} bytes, sha256 {hashlib.sha256(p.read_bytes()).hexdigest()[:12]}")
    if len(paths) == 1:
        print("pir pdf: not written (no --chromium)")
    print(f"pir layout: {pir.unparsed(out, report_md, hops_json)} lines of DFIR's "
          "auto-generated sections did not parse; each kept as a list item")


def offline_seed(start, end):
    """Plan C: the recorded request, byte for byte."""
    return rq.make(rid="REQ-20261120T000000Z-alert", incident="INC-20261120T000000Z",
                   parent=None, frm="triage-agent", to="incidentlead-agent",
                   template="investigate/1", hosts=["lab-ws1"], start=start, end=end,
                   evidence=[{"kind": "alert", "ref": "alert:0c1d2e3f-0000-4000-8000-000000000001"}],
                   now=T0 - timedelta(minutes=1), as_of=T0 - timedelta(minutes=1), due_s=1200)


def elastic_seed(how, conf, window, out, search=None, sleep=None, since=None):
    """Plans A and B: (request, t0, hosts) from one Elastic alert, written to
    OUT/alert.json. Prints IDs and counts, never an alert field's text."""
    search = search or intake.elastic_search(conf)
    if how == "new":
        since = since or (datetime.now(UTC).replace(microsecond=0)
                          - timedelta(seconds=conf.lookback_s))
        print(f"intake: plan A, polling every {conf.poll_s} s for up to {conf.timeout_s} s "
              f"from {rq.utc(since)}")
        kw = {"sleep": sleep} if sleep else {}
        alert, _ = intake.poll(search, conf, since, **kw)
    elif how.startswith("kept:"):
        print("intake: plan B, the first alert on the kept replay index")
        alert = intake.by_kept(search, conf, how[len("kept:"):])
    else:
        print("intake: plan B, the kept alert by ID")
        alert = intake.by_id(search, conf, how)
    intake.write(alert, out)
    t0 = intake.alert_t0(alert)
    print(f"intake: alert {alert['id']} index {alert['index']} at {alert['time']}; "
          "from Elastic, over a replay of the recording, times shifted")
    return intake.to_request(alert, window=window, t0=t0), t0, [alert["host"]]


if __name__ == "__main__":
    main(sys.argv[1:])
