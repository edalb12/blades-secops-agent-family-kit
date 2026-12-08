"""The post-incident report (PIR), as HTML and PDF.

  python3 -I -m incidentlead.pir OUT_DIR REPORT_MD HOPS_JSON [--export DIR] [--chromium PATH]"""
import argparse
import html
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path

from . import (attackchain, demohops, export, mdview, pirfront, pirgaps, pirhops, pirlayout,
               pirlive,
               pirlinks, pirreply, pirtech, pirtiles, schemas, walk)
from .pirscenario import scenario_name
from .runner import DECLINED
from .pirtiles import VERDICT_WORDS, facts  # noqa: F401
from .canon import file_sha
from .record import Incident
from .report import REASON, STATE

E = html.escape
NONE = "None given."
STORED_RUN = re.compile(r"^eval-[a-z0-9_-]+-(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)-r\d+$")
SLOTS = (("scope", re.compile(r"(?i)^(\d+[.)]\s*)?scope")),
         ("summary", re.compile(r"(?i)^(\d+[.)]\s*)?summary")),
         ("findings", re.compile(r"(?i)^(\d+[.)]\s*)?(key )?findings")),
         ("attack", re.compile(r"(?i)^(\d+[.)]\s*)?att&ck(?!.*auto-generated)")),
         ("gaps", re.compile(r"(?i)^(\d+[.)]\s*)?gaps")),
         ("next", re.compile(r"(?i)^(\d+[.)]\s*)?((recommended )?next steps|recommendations)")))
TIMELINE_COLS = (("#", "#"), ("Timestamp", "Time (UTC, the recording's own)"),
                 ("Host", "Host"), ("Rule / artefact", "Source (DFIR's cell)"))
class PirError(Exception):
    """The PIR cannot be written. `code` is what control flow reads."""

    def __init__(self, code, words):
        super().__init__(words)
        self.code = code


def _json(p):
    return json.loads(Path(p).read_text())


def load(out, report_md, hops_json, export_dir=None, tactics_of=None, describe_of=None):
    """Every input, checked: the incident record (schema and hash chain),
    the requests, DFIR's reply against the hash the incident holds, and
    report.md against the hash DFIR's reply names."""
    out = Path(out)
    inc = Incident.load(out / "run" / "incident.json")
    cfg = demohops.load(hops_json) if hops_json is not None else None
    req_dir = out / "records" / "requests" / inc.doc["id"]
    reqs = {p.stem: schemas.check(_json(p)) for p in sorted(req_dir.glob("*.json"))}
    seed = _json(out / "seed.json")
    alert_p = out / "alert.json"
    alert = _json(alert_p) if alert_p.is_file() else None
    dfir = _dfir_reply(out, inc, reqs)
    md = _report_md(report_md, dfir)
    try:
        links = pirlinks.load(out, alert is not None)
        gaps = pirgaps.load(out)
        rule_gate = pirhops.load_gate(out)
    except (pirlinks.LinksError, pirgaps.GapsError, pirhops.RuleGateError) as x:
        raise PirError(x.code, str(x)) from None
    return {"out": out, "inc": inc, "cfg": cfg, "reqs": reqs, "seed": seed, "alert": alert,
            "alert_path": alert_p if alert else None, "dfir": dfir, "md": md,
            "export": Path(export_dir) if export_dir else None, "tactics_of": tactics_of,
            "describe_of": describe_of,
            "live": pirlive.live_facts(out),
            "links": links, "gaps": gaps, "rule_gate": rule_gate,
            "hunt": _reply(out, inc, reqs, "threathunter-agent"),
            "rule": _reply(out, inc, reqs, "detection-agent"),
            "window": _window(cfg, gaps),
            "walk_times": walk.finding_times(walk.path_for(out)),
            "walk_source": walk.source_of(walk.path_for(out))}


GAPS_WINDOW = "The window DFIR read"


def _window(cfg, gaps):
    """(from, to, label): the window DFIR read, as its gaps.json measured
    it and the walk-through shows it; with no gaps.json, the
    hops config's recording window under its own label; neither stops the
    PIR."""
    if gaps is None and cfg is not None:
        w0, w1 = cfg.window()
        return w0, w1, "The recording's window"
    if gaps is None:
        raise PirError("no_window", "no hops config and no gaps.json: the window is not known")
    w = gaps["window"]
    try:
        return (datetime.strptime(w["from"][:19], "%Y-%m-%dT%H:%M:%S"),
                datetime.strptime(w["to"][:19], "%Y-%m-%dT%H:%M:%S"), GAPS_WINDOW)
    except ValueError:
        raise PirError("no_window", "gaps.json's window is not a time") from None


def _dfir_reply(out, inc, reqs):
    """(reply doc, path, sha256) of the DFIR step that finished, or None."""
    return _reply(out, inc, reqs, "dfir-agent")


def _reply(out, inc, reqs, agent):
    """{doc, path, sha256, rel} of AGENT's step that finished, or whose
    reply its own rule declined (runner.DECLINED: the hunt's PIR section
    says why), by the sha256 the incident holds, or None."""
    for e in inc.hops():
        h = e["hop"]
        declined = (h["reason"] == "reply_refused" and h.get("reply_reason") in DECLINED)
        if h["agent"] == agent and (h["state"] == "done" or declined) and h.get("reply_sha256"):
            ref = (reqs.get(h["request"]) or {}).get("reply") or {}
            p = out / "run" / ref.get("path", "")
            if not p.is_file() or file_sha(p) != h["reply_sha256"]:
                raise PirError("reply_changed", "a reply is not the one the incident holds")
            return {"doc": _json(p), "path": p, "sha256": h["reply_sha256"],
                    "rel": ref["path"]}
    return None


def _report_md(path, dfir):
    """report.md's text, its sha256 and the reference DFIR's reply names."""
    if path is None:
        return None
    if dfir is None:
        raise PirError("no_reply", "report.md is given but no DFIR step finished")
    want = [r for r in dfir["doc"].get("references", [])
            if r.get("kind") == "file" and r.get("ref", "").endswith("/report.md")]
    if len(want) != 1:
        raise PirError("no_reference", "DFIR's reply names no single report.md")
    got = file_sha(path)
    if got != want[0]["sha256"]:
        raise PirError("report_md_hash", "report.md is not the one DFIR's reply names")
    return {"text": Path(path).read_bytes().decode("utf-8"), "sha256": got,
            "ref": want[0]["ref"]}


def stored_run(md):
    """(folder, 'YYYY-MM-DD HH:MM UTC' or None) from the reference DFIR's
    reply names: DFIR's runner names a run's folder eval-<case>-<UTC stamp>-r<n>."""
    folder = md["ref"].split("/")[0]
    m = STORED_RUN.match(folder)
    return folder, (f"{m[1]}-{m[2]}-{m[3]} {m[4]}:{m[5]} UTC" if m else None)


def slots(md):
    """{slot: (heading, lines)} for DFIR's six sections, first of each, and
    [(heading, lines)] for every other block, in report order."""
    got, rest = {}, []
    for name, lines in mdview.sections(md["text"]):
        slot = next((s for s, rx in SLOTS if name and rx.search(name) and s not in got), None)
        if slot:
            got[slot] = (name, lines)
        else:
            rest.append((name, lines))
    return got, rest


def routine_cell(cell):
    """DFIR's ATT&CK cell marks a routine row: empty, "-", or DFIR's
    routine marker "- (...)". A field test, never a reading of prose."""
    c = cell.strip()
    return c in ("", "-") or c.startswith("- (")


def moved_rows(find):
    """({row positions} to move to Informational events, note, rows kept,
    rows in all) from DFIR's findings table's ATT&CK column."""
    t = mdview.first_table(find[1]) if find else None
    if t is None:
        return set(), "DFIR's report has no findings table; none moved.", 0, 0
    _, head, rows, _ = t
    col = [i for i, h in enumerate(head) if h.startswith("ATT&CK")]
    if len(col) != 1:
        return set(), "DFIR's findings table has no ATT&CK column; none moved.", \
            len(rows), len(rows)
    i = col[0]
    move = {k for k, r in enumerate(rows, 1) if routine_cell(r[i] if i < len(r) else "")}
    note = ("Findings whose ATT&CK cell in DFIR's table is empty, \"-\" or DFIR's routine "
            "marker \"- (...)\", moved as written to the appendix (Informational events): "
            f"{len(move)} of {len(rows)}.")
    return move, note, len(rows) - len(move), len(rows)


def quote(d, heading, lines, *, drop_rows=None, extra=None, fill=None):
    """A block of DFIR's report.md, word for word. Its source is said once,
    in the provenance line under the section's heading.
    extra: IncidentLead's own column on its first table (mdview.render)."""
    return (f"<div class=\"dfir\">{mdview.render(lines, drop_rows=drop_rows, extra=extra, fill=fill)}"
            "</div>")


def prov(d, what):
    """The one small provenance line under a section's heading."""
    if d.get("md"):
        folder, when = stored_run(d["md"])
        run = f"DFIR-Agent's stored run {folder}" + (f" of {when}" if when else "")
        what = what.replace("DFIR-Agent", run, 1)
    return f"<p class=\"prov\">Source: {E(what)}</p>"


def verdict_kind(verdict):
    """The console's colour class from DFIR's own verdict class (its enum),
    never from words: compromise, benign (clean) or other."""
    return {"compromise": "compromise", "clean": "benign"}.get(verdict, "other")


def page_style(incident, data_class, foot=None):
    """The PIR's whole style: fonts, the page and its margin boxes, the look."""
    return pirfront.fonts_css() + pirfront.page_css(incident, data_class, foot) + pirfront.CSS


def _v(x):
    return NONE if x in (None, "", []) else str(x)


def _rows(pairs):
    return "".join(f"<tr><th width=\"30%\">{E(k)}</th><td>{E(_v(v))}</td></tr>"
                   for k, v in pairs)


def _head(*cols):
    """A table's head row with each column's share of the width."""
    return "<thead><tr>" + "".join(f"<th width=\"{w}%\">{E(c)}</th>" for c, w in cols) + \
        "</tr></thead>"


def title_page(d, as_of):
    reply = d["dfir"]
    run = reply["doc"]["body"]["run"] if reply else None
    when = stored_run(d["md"])[1] if d["md"] else None
    findings = ((f"Findings: DFIR-Agent, stored run of {when}, model {run['model']}." if when
                 else f"Findings: DFIR-Agent, model {run['model']}.") if run
                else "Findings: no DFIR step finished.")
    got = slots(d["md"])[0] if d["md"] else {}
    sentence = pirfront.first_sentence(got["summary"][1]) if "summary" in got else None
    return pirfront.cover(d, findings, _cover_facts(d, as_of), _cover_verdict(d), sentence)


def record_rows(d, as_of):
    """The record table (incident, data class, as of, opened, commander),
    on the last page."""
    inc = d["inc"].doc
    named = inc["commander"] not in (None, "", "commander")
    return _rows([("Incident", inc["id"]), ("Data class", inc["data_class"]), ("As of", as_of),
                  ("Opened", inc["opened"]),
                  ("Commander", inc["commander"] if named else "Not assigned")])


def _words_time(s):
    """'2 December 2026, 00:41:07 UTC' from a record's UTC time."""
    t = datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
    return f"{t.day} {t.strftime('%B %Y, %H:%M:%S')} UTC"


def _cells(d, chain, total):
    """The four key facts as (label, value), in the console's words
    (pirtiles.page_tiles): the page and the console agree."""
    return tuple((label, value) for value, label in pirtiles.page_tiles(d))


def _cover_verdict(d):
    """(words, colour class) from DFIR's own verdict class."""
    b = d["dfir"]["doc"]["body"] if d["dfir"] else None
    return ((f"Verdict: {b['verdict']}", verdict_kind(b["verdict"])) if b else
            ("Verdict: none (no DFIR step finished)", "other"))


def _cover_facts(d, as_of):
    """The cover's four facts: the host, the rule that raised the alert,
    when it was raised, and when the report was written (the record's
    report entry; the record's last entry when it has none)."""
    b, a = (d["dfir"]["doc"]["body"] if d["dfir"] else None), d["alert"]
    host = a["host"] if a else (b["hosts"][0] if b and b["hosts"] else "No host named")
    rpt = [e["recorded"] for e in d["inc"].entries if e["kind"] == "report"]
    lv = d.get("live")
    if lv and lv.get("writing"):
        rpt = [lv["writing"]]
    return (("Host", host),
            ("Rule that raised it", (a["rule_name"] or "No rule named") if a
             else "No Elastic alert (plan C)"),
            ("Raised", _words_time(a["start"] or a["time"]) if a else
             "Not raised: the offline path"),
            ("Report written" if rpt else "Record as of", _words_time(rpt[-1] if rpt else as_of)))


def glance(d, chain, total):
    """The summary box of the four key facts."""
    return ("<table class=\"glance\"><tr>"
            + "".join(f"<td width=\"25%\"><b>{E(v)}</b><span class=\"mute\">{E(k)}</span>"
                      "</td>" for k, v in _cells(d, chain, total)) + "</tr></table>")


def summary(d, got, chain=0, total=0, note=""):
    return pirfront.summary_page(d, got, chain, total, quote, glance, mdview.first_table,
                                 d.get("tactics_of"), prov, note=note)


def gaps_section(d):
    """Section 4: what Elastic did not hold, and what to collect next."""
    head = "4. What was not there, and what to collect next"
    if not d.get("gaps"):
        return (f"<h2>{E(head)}</h2>" + prov(d, "DFIR-Agent's run.")
                + "<p>DFIR wrote no gaps record in this run.</p>")
    return pirgaps.section(d["gaps"], head=head,
                           prov=prov(d, "DFIR-Agent's gaps record, counted by code in Elastic."))


def detection(d, head="E. The alert that started it"):
    a = d["alert"]
    out = [f"<h3>{E(head)}</h3>",
           prov(d, "the lab Elastic's alert, as the watcher read it." if d["alert"] else
                "the incident record; plan C reads no alert.")]
    if a is None:
        out.append("<p>This run started from the recorded request (plan C, offline). No "
                   "Elastic alert was read in this run.</p>")
        return "\n".join(out)
    tags = ", ".join(a["rule_author_techniques"])
    out += ["<p><b>Elastic was the first signal.</b></p>",
            ((f"<p>Elastic raised this alert on the live operation "
              f"{E(d['live']['operation'])} on {E(d['live']['host'])}: its real events, at their "
              "own times. The attack was live.</p>" if d["live"].get("operation") else
              f"<p>Elastic raised this alert on {E(a['host'])}'s own events, at their own "
              "times. Nothing was replayed.</p>") if d.get("live") else
             f"<p>The lab Elastic raised this alert on a replay of "
             f"{E(scenario_name(d['cfg'].recording, d['cfg'].case))} into a lab index, with the "
             "events' times shifted to the replay's time. The attack is not live.</p>"
             if d["cfg"] is not None else
             "<p>The lab Elastic raised this alert. The attack is not live.</p>"),
            "<table>" + _rows([
                ("Rule name", a["rule_name"]), ("Rule ID", a["rule_id"]),
                ("Alert ID", a["id"]), ("Index", a["index"]), ("Host", a["host"]),
                ("Alert time", a["time"]), ("Raised", a["start"]),
                ("Original event time" if d.get("live") else
                 "Original event time (replayed, shifted)", a["original_time"]),
                ("Severity", a["severity"]), ("Risk score", a["risk_score"]),
                ("ATT&CK tags (the rule author's, not a finding)", tags)]) + "</table>"]
    if a["invalid"]:
        out.append("<p class=\"mute\">Fields of the alert not in their form, left out: "
                   f"{E(', '.join(a['invalid']))}.</p>")
    return "\n".join(out)


def timeline(d, got, head="I. Timeline"):
    out = [f"<h3>{E(head)}</h3>",
           prov(d, "the incident record, and DFIR-Agent's findings table as written."),
           f"<p class=\"mute\">{pirlive.clock_note(bool(d.get('live')))}</p>",
           "<h3>The incident's own entries</h3>",
           "<table repeat=\"1\">" + _head(("Recorded (UTC)", 12), ("Kind", 7), ("Status", 8),
                                            ("Source", 12), ("What", 46), ("Elastic", 15))
           + "<tbody>"]
    lk, dt = d["links"], pirlinks.day_time
    if d["alert"]:
        a = d["alert"]
        out.append(f"<tr><td>{E(dt(a['start'] or a['time']))}</td><td>alert</td><td>confirmed</td>"
                   f"<td>lab Elastic</td><td>{E('Alert ' + a['id'] + ' of rule ' + a['rule_id'] + ' raised.')}</td>"
                   f"<td>{lk.alert_cell()}</td></tr>")
    s = d["seed"]
    out.append(f"<tr><td>{E(dt(s['created']))}</td><td>request</td><td>{E(s['status'])}</td>"
               f"<td>{E(s['from'])}</td><td>{E('Opening request ' + s['id'] + ' (' + s['question_template'] + ').')}</td>"
               f"<td>{lk.record_cell()}</td></tr>")
    for e in d["inc"].entries:
        out.append(f"<tr><td>{E(dt(e['recorded']))}</td><td>{E(e['kind'])}</td>"
                   f"<td>{E(e['status'])}</td><td>{E(e['source']['name'])}</td>"
                   f"<td>{E(e['text'])}</td><td>{lk.record_cell()}</td></tr>")
    out.append("</tbody></table>")
    out.append("<h3>DFIR's dated events</h3>")
    out.append(_dfir_events(d, got.get("findings")))
    return "\n".join(out)


def _dfir_events(d, find):
    if not d["md"] or find is None:
        return "<p>DFIR's report has no findings table in this run.</p>"
    t = mdview.first_table(find[1])
    if t is None:
        return "<p>DFIR's findings section holds no table.</p>"
    _, head, rows, _ = t
    idx = []
    for want, _label in TIMELINE_COLS:
        hit = [i for i, h in enumerate(head) if h.startswith(want)]
        if len(hit) != 1:
            return ("<p>DFIR's findings table is not in the columns this view expects; "
                    "its rows are shown whole in section 6.</p>")
        idx.append(hit[0])
    folder, when = stored_run(d["md"])
    body = "".join("<tr>" + "".join(f"<td>{_event_cell(r, i, k)}</td>"
                                    for k, i in enumerate(idx))
                   + f"<td>{d['links'].event(_at(r, idx[1]), _at(r, idx[2]))}</td></tr>"
                   for r in rows)
    th = _head(*zip([label for _, label in TIMELINE_COLS] + ["Elastic"], (5, 15, 13, 50, 17),
                    strict=True))
    return (f"<p class=\"mute\">DFIR's findings table, four of its columns, in DFIR's order, "
            f"cells as written, times shown as day, month and second (stored run "
            f"{E(folder)}). Each row's full evidence is in section 6.</p>"
            f"<table class=\"md\" repeat=\"1\">{th}<tbody>{body}</tbody></table>")


def _at(r, i):
    return r[i] if i < len(r) else ""


def _event_cell(r, i, k):
    """One cell of a DFIR event row: the time column (k 1) in the short form
    when it is a strict time; every other cell as written."""
    short = pirlinks.day_time_cell(_at(r, i)) if k == 1 else None
    return E(short) if short else mdview.inline(_at(r, i))


def scope(d, got, head="F. Scope and affected assets"):
    out = [f"<h3>{E(head)}</h3>",
           prov(d, "DFIR-Agent's reply and report, word for word.")]
    b = d["dfir"]["doc"]["body"] if d["dfir"] else None
    out.append(f"<p>Hosts DFIR's reply names: {E(', '.join(b['hosts']) if b else NONE)}</p>")
    if "scope" in got:
        out.append(quote(d, *got["scope"]))
    else:
        out.append("<p>DFIR's report has no scope section in this run.</p>")
    return "\n".join(out)


def findings_table(d):
    """Section 3: DFIR's findings, one row per finding of its reply, with
    their times and their documents in Elastic."""
    out = ["<h2>3. Findings, with their times and documents in Elastic</h2>",
           prov(d, "DFIR-Agent's reply; each row's documents from its own Elastic queries.")]
    if not d["dfir"]:
        return "\n".join(out) + "<p>No DFIR step finished: there are no findings.</p>"
    fs = d["dfir"]["doc"]["body"]["findings"]
    cites = [c for f in fs for c in f["cites"]]
    res = sum(c["resolved"] for c in cites)
    out.append(f"<p>Findings in DFIR's reply: {len(fs)}. Evidence cells resolved by DFIR's "
               f"code against the run's tool output: {res} of {len(cites)}. Unresolved, so "
               f"DFIR's own words and not checked evidence: {len(cites) - res}. Techniques "
               "are DFIR's; the alert rule's tags are in the appendix, marked as the rule "
               "author's. Every event behind a row is a document in Elastic.</p>")
    out.append(pirreply.table(d))
    return "\n".join(out)


def findings(d, got, move, note="", head="G. DFIR's findings and ATT&CK, as its report writes them"):
    out = [f"<h3>{E(head)}</h3>",
           prov(d, "DFIR-Agent's report, word for word.")]
    if not d["dfir"]:
        return "\n".join(out) + "<p>No DFIR step finished: there are no findings.</p>"
    if move:
        out.append(f"<p class=\"mute\">{E(note)}</p>")
    for slot, none in (("findings", "DFIR's report has no findings section in this run."),
                       ("attack", "DFIR's report has no ATT&CK section in this run.")):
        if slot in got:
            out.append(quote(d, *got[slot], drop_rows=move if slot == "findings" else None,
                             extra=("Elastic", d["links"].finding) if slot == "findings" else None,
                             fill=pirtech.filler(d["describe_of"]) if d.get("describe_of") else None))
        else:
            out.append(f"<p>{E(none)}</p>")
    return "\n".join(out)


def not_checked(d, got, head="J. What was not checked, and why"):
    out = [f"<h3>{E(head)}</h3>",
           prov(d, "the incident record, and DFIR-Agent's reply and report."), "<ul>"]
    for e in d["inc"].hops():
        h = e["hop"]
        if h["state"] != "done":
            why = REASON.get(h.get("reason"), h.get("reason") or "")
            out.append(f"<li>{E(h['agent'])}: {E(STATE[h['state']])}; {E(why)}. "
                       f"<span class=\"mute\">{E(e['text'])}</span></li>")
    out.append("<li>Event references inside replies are not reopened by this report; each "
               "agent's own verifier holds them.</li></ul>")
    if d["dfir"]:
        nc = d["dfir"]["doc"]["body"]["not_checked"]
        out.append("<p>DFIR's own design limits, from its reply:</p><ul>"
                   + "".join(f"<li>{E(x)}</li>" for x in nc) + "</ul>")
    if "gaps" in got:
        out.append(quote(d, *got["gaps"]))
    return "\n".join(out)


def register(d):
    rows = []
    if d["alert"]:
        rows.append(("Elastic alert (extract)", "alert.json", file_sha(d["alert_path"])))
    rows.append(("Opening request", "seed.json", file_sha(d["out"] / "seed.json")))
    req_dir = d["out"] / "records" / "requests" / d["inc"].doc["id"]
    for p in sorted(req_dir.glob("*.json")):
        rows.append(("Request", f"records/requests/{d['inc'].doc['id']}/{p.name}", file_sha(p)))
    rows.append(("Incident record", "run/incident.json", file_sha(d["inc"].path)))
    rpt = d["out"] / "run" / "report.html"
    if rpt.is_file():
        rows.append(("Incident report", "run/report.html", file_sha(rpt)))
    if d["dfir"]:
        rows.append(("DFIR reply", f"run/{d['dfir']['rel']}", d["dfir"]["sha256"]))
        for r in d["dfir"]["doc"]["references"]:
            rows.append(("DFIR's reference (named in its reply)", r["ref"], r.get("sha256")))
    if d["md"]:
        rows.append(("DFIR's report.md, as read for this report", d["md"]["ref"],
                     d["md"]["sha256"]))
    body = "".join(f"<tr><td>{E(a)}</td><td><code>{E(b)}</code></td>"
                   f"<td><code>{E(_v(c))}</code></td></tr>" for a, b, c in rows)
    return ("<h3>A. Evidence register</h3><table repeat=\"1\">"
            + _head(("Item", 20), ("Reference", 42), ("sha256", 38))
            + f"<tbody>{body}</tbody></table>")


def tabs(d):
    ex = d["export"]
    rows = []
    for name, title in export.TABS:
        p = ex / f"{name}.csv" if ex else None
        rows.append((title, f"{name}.csv",
                     file_sha(p) if p and p.is_file() else "not exported in this run"))
    body = "".join(f"<tr><td>{E(a)}</td><td><code>{E(b)}</code></td><td><code>{E(c)}</code>"
                   "</td></tr>" for a, b, c in rows)
    return ("<h3>B. The IR-tracker export's eight tabs</h3><table repeat=\"1\">"
            + _head(("Tab", 22), ("File", 40), ("sha256", 38))
            + f"<tbody>{body}</tbody></table>")


def informational(d, got, move, note):
    out = ["<h3>C. Informational events</h3>",
           f"<p>{E(note)}</p>" if move else "<p>None moved here in this run.</p>"]
    if move:
        _, head, rows, _ = mdview.first_table(got["findings"][1])
        folder, when = stored_run(d["md"])
        keep = [r for k, r in enumerate(rows, 1) if k in move]
        cells = [d["links"].finding(k) for k in sorted(move)]
        out.append("<div class=\"dfir\"><div class=\"wrap\">"
                   f"{mdview.table_html(head, keep, extra=('Elastic', cells))}</div></div>")
    return "\n".join(out)


def others(d, rest):
    if not d["md"]:
        return "<h3>D. DFIR's other sections</h3><p>No DFIR report.md was given.</p>"
    if not rest:
        return "<h3>D. DFIR's other sections</h3><p>DFIR's report has no other sections.</p>"
    return "<h3>D. DFIR's other sections</h3>" + "\n".join(_other(d, n, ls) for n, ls in rest)


def _other(d, name, lines):
    """One of DFIR's other sections: a table for the five auto-generated
    ones (pirlayout), word for word as a block otherwise."""
    got = pirlayout.render(name, lines,
                           elastic_only=walk.source_only(walk.path_for(d["out"])) is True)
    if got is None:
        return quote(d, name, lines)
    body, left = got
    d["layout_left"] = d.get("layout_left", 0) + left
    return f"<div class=\"dfir\">{body}</div>"


def render(d):
    """The PIR's HTML: the same records give the same bytes."""
    inc = d["inc"]
    as_of = inc.entries[-1]["recorded"] if inc.entries else inc.doc["opened"]
    got, rest = slots(d["md"]) if d["md"] else ({}, [])
    move, note, _, _ = moved_rows(got.get("findings"))
    chain, total = attackchain.counts(d["dfir"]["doc"]["body"]["findings"] if d["dfir"] else [])
    outbound = pirgaps.outbound_note(d.get("gaps"))
    d["layout_left"] = 0
    d["links"].begin()
    css = page_style(inc.doc["id"], inc.doc["data_class"],
                     pirlinks.FOOT if d["links"].mode == "given" and not d["links"].withheld
                     else None)
    body = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"{CSP}\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        f"<title>PIR {E(inc.doc['id'])}</title><style>{css}</style></head><body>",
        title_page(d, as_of), summary(d, got, chain, total, note=outbound),
        findings_table(d), gaps_section(d),
        pirfront.next_steps_section(d, got, quote, prov,
                                    "5. Next steps, for a named person to decide"),
        pirhops.hunt(d["hunt"], prov(d, pirhops.source(d["hunt"])), note=outbound,
                     live=bool(d.get("live"))),
        pirhops.rule(d["rule"], d["rule_gate"],
                     prov(d, "Detection-Agent's reply (secops-rule-draft/1), by the sha256 the "
                             "incident holds; the gate's words from the run's rule-gate file.")),
        "<h2>8. Appendix</h2>",
        prov(d, "the records, by sha256; DFIR-Agent's other sections, word for word."),
        register(d), tabs(d), informational(d, got, move, note),
        others(d, rest), detection(d), scope(d, got), findings(d, got, move, note),
        pirfront.stages_section(d, got, mdview.first_table, d.get("tactics_of"),
                                "H. DFIR's techniques by ATT&CK tactic"),
        timeline(d, got), not_checked(d, got),
        "<h3>K. The incident's state</h3>", pirfront.status_line(d),
        pirfront.report_steps(d, got, quote, "L"),
        pirfront.about(record_rows(d, as_of), d["links"],
                       prov(d, "the incident record, and the links file the watcher wrote.")),
        "<p class=\"mute\">End of the draft. Every action above is for a named person to "
        "decide.</p></body></html>"]
    return "\n".join(body) + "\n"


CSP = "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self'"
FONT_DIR = Path(__file__).resolve().parent / "pirfonts"
CHROMIUM = Path(os.environ.get("IL_CHROMIUM")
                or Path.home() / ".cache" / "ms-playwright" / "chromium_headless_shell-1255"
                / "chrome-headless-shell-linux64" / "chrome-headless-shell")
CHROME_TIMEOUT_S = 120
CHROME_FLAGS = ("--no-sandbox", "--disable-gpu", "--no-first-run", "--disable-sync",
                "--disable-background-networking", "--disable-component-update",
                "--host-resolver-rules=MAP * ~NOTFOUND", "--no-pdf-header-footer")


def chrome_argv(chromium, profile, html_path, what):
    """The renderer's whole argv: the constant binary, the fixed flags, a
    profile folder inside the run folder, and only run/pir.html, which this
    code wrote; what is "pdf" (run/pir.pdf) or "png" (run/pir-page1.png)."""
    html_path, profile = Path(html_path), Path(profile)
    run = html_path.parent
    if html_path.name != "pir.html" or run.name != "run" or profile.parent != run:
        raise PirError("pdf", "the renderer reads only the run's own pir.html")
    out = ([f"--print-to-pdf={run / 'pir.pdf'}"] if what == "pdf" else
           ["--window-size=1123,794", "--hide-scrollbars", f"--screenshot={run / 'pir-page1.png'}"])
    return [str(chromium), *CHROME_FLAGS, f"--user-data-dir={profile}", *out, html_path.as_uri()]


def _chrome(argv, folder):
    """This module's one process start: no shell, no stdin,
    a timeout; argv from chrome_argv only."""
    import subprocess
    try:
        return subprocess.run(argv, capture_output=True, timeout=CHROME_TIMEOUT_S,
                              stdin=subprocess.DEVNULL, cwd=folder).returncode
    except (OSError, subprocess.TimeoutExpired):
        raise PirError("pdf", "headless Chromium did not run") from None


def write_pdf(html_path, chromium=CHROMIUM):
    """pir.pdf and pir-page1.png beside the HTML, by headless Chromium: A4
    landscape, the DRAFT head and page numbers from the page's margin
    boxes, the vendored fonts. Its profile is a folder made inside the run
    folder for the one render. The PDF may differ run to run only in its
    creation date."""
    import tempfile
    html_path = Path(html_path)
    run = html_path.parent
    pdf, png = run / "pir.pdf", run / "pir-page1.png"
    before = {p: p.stat().st_mtime_ns if p.exists() else None for p in (pdf, png)}
    for what in ("pdf", "png"):
        with tempfile.TemporaryDirectory(prefix="chrome-profile-", dir=run) as prof:
            _chrome(chrome_argv(chromium, prof, html_path, what), run)
    for p in (pdf, png):
        if not p.is_file() or p.stat().st_mtime_ns == before[p]:
            raise PirError("pdf", "headless Chromium wrote no PDF or no page image")
        p.chmod(0o600)
    return pdf, png


def scan_layers(html_path, pdf_path, folder):
    """The report scan's four readable layers of the PDF, written as files
    under FOLDER for the value scan (demo/watch_run.py): html/ (the
    HTML it is rendered from), text/ (pypdf's text of every page), meta/
    (the info dictionary and the XMP packet), streams/ (every stream object
    decoded: page contents, form XObjects, ToUnicode maps, fonts, embedded
    files). Returns the streams that cannot be decoded, named "<object>
    <filter>": never counted clean. Starts no process."""
    import pypdf
    r = pypdf.PdfReader(str(pdf_path))
    root = Path(folder)
    for layer in ("html", "text", "meta", "streams"):
        (root / layer).mkdir(parents=True)
    (root / "html" / "pir.html").write_bytes(Path(html_path).read_bytes())
    (root / "text" / "pir.txt").write_text(
        "\n".join(p.extract_text() or "" for p in r.pages), encoding="utf-8")
    meta = {str(k): str(v) for k, v in (r.metadata or {}).items()}
    (root / "meta" / "info.json").write_text(json.dumps(meta, sort_keys=True), encoding="utf-8")
    xmp = r.trailer["/Root"].get("/Metadata")
    if xmp is not None:
        (root / "meta" / "xmp.xml").write_bytes(xmp.get_object().get_data())
    undecoded = []
    for n in range(1, int(r.trailer.get("/Size", 0))):
        try:
            o = r.get_object(n)
        except Exception:
            continue
        if isinstance(o, pypdf.generic.StreamObject):
            data = _decoded(o)
            if data is None:
                undecoded.append(f"{n} {o.get('/Filter')}")
            else:
                (root / "streams" / f"obj-{n:05d}.bin").write_bytes(data)
    return undecoded


def _decoded(o):
    """A stream's decoded bytes, or None when they cannot be had for sure.
    pypdf hands back the stored bytes when a filter fails, so a Flate stream
    is first decompressed strictly here (zlib to its end), and any other
    filter that gives back exactly the stored bytes counts as not decoded."""
    import zlib
    f = o.get("/Filter")
    filters = [] if f is None else [str(x) for x in (f if isinstance(f, list) else [f])]
    raw = getattr(o, "_data", b"")
    try:
        if filters == ["/FlateDecode"]:
            z = zlib.decompressobj()
            z.decompress(raw)
            if not z.eof:
                return None
        data = o.get_data()
    except Exception:
        return None
    return None if filters and data == raw else data


def unparsed(out, report_md, hops_json):
    """How many lines of DFIR's auto-generated sections did not parse into
    their tables (each kept as a list item, as written)."""
    d = load(out, report_md, hops_json)
    render(d)
    return d.get("layout_left", 0)


def write(out, report_md, hops_json, *, export_dir=None, pdf=False, chromium=None,
          tactics_of=None, describe_of=None):
    """run/pir.html, with its fonts in run/fonts/; with pdf, also pir.pdf and
    pir-page1.png by headless Chromium. tactics_of: the ATT&CK lookup for the
    Summary's stages (pirfront.core_tactics() in the lab). Returns paths."""
    d = load(out, report_md, hops_json, export_dir, tactics_of, describe_of)
    p = Path(out) / "run" / "pir.html"
    p.write_text(render(d), encoding="utf-8")
    p.chmod(0o600)
    fonts = p.parent / "fonts"
    fonts.mkdir(exist_ok=True)
    for n in [f for _, _, f in pirfront.FONT_FILES] + ["LICENSE-inter.txt",
                                                       "LICENSE-space-grotesk.txt"]:
        (fonts / n).write_bytes((FONT_DIR / n).read_bytes())
    if not pdf:
        return [p]
    chromium = CHROMIUM if chromium is None else chromium
    if not Path(chromium).is_file():
        raise PirError("pdf", "headless Chromium is not installed")
    return [p, *write_pdf(p, chromium)]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    for n in ("out", "report_md", "hops"):
        ap.add_argument(n, help="- for none: the window then comes from gaps.json" if n == "hops"
                        else None)
    ap.add_argument("--export", help="the run's IR-tracker export folder")
    ap.add_argument("--chromium", help="headless Chromium: also write pir.pdf and page 1 as PNG")
    a = ap.parse_args(argv)
    try:
        paths = write(a.out, a.report_md, None if a.hops == "-" else a.hops,
                      export_dir=a.export, pdf=bool(a.chromium),
                      chromium=a.chromium, tactics_of=pirfront.core_tactics(),
                      describe_of=pirtech.core_describe())
    except PirError as x:
        print(f"pir: not written ({x.code})")
        return 2
    for p in paths:
        print(f"pir {p.name} {p.stat().st_size} bytes sha256 {file_sha(p)[:12]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
