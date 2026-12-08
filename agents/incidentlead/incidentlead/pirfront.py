"""The PIR's look, its cover and its Summary page."""
import html
import re

from . import mdview, pirgaps, pirlinks

E = html.escape
NONE = "Not stated in the record."
FONT_FILES = (("Inter", 400, "inter-latin-400-normal.woff2"),
              ("Inter", 500, "inter-latin-500-normal.woff2"),
              ("Inter", 600, "inter-latin-600-normal.woff2"),
              ("Space Grotesk", 600, "space-grotesk-latin-600-normal.woff2"),
              ("Space Grotesk", 700, "space-grotesk-latin-700-normal.woff2"))
TACTICS = ("reconnaissance", "resource-development", "initial-access", "execution",
           "persistence", "privilege-escalation", "defense-evasion", "credential-access",
           "discovery", "lateral-movement", "collection", "command-and-control",
           "exfiltration", "impact")
SMALL = {"and"}
STAMP = re.compile(r"(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)")
SENTENCE = re.compile(r"(.+?[.!?](?:\*\*|\*|`|[\"')\]])*)(?=\s|$)")
SENTENCE_MAX = 400
REPLY_LINKS = "DFIR's findings from its reply with a link"
PANEL_TOP = "SecOps-Agent Family"
PANEL_FOOT = {True: "Simulation: a recorded lab attack, replayed",
              False: "Simulation: a recorded lab attack, offline (plan C)"}
LIVE_FOOT = "Live run: a real alert on real logs"


def fonts_css():
    return "".join(f"@font-face {{ font-family: \"{f}\"; font-weight: {w}; "
                   f"src: url(\"fonts/{n}\") format(\"woff2\"); }}\n" for f, w, n in FONT_FILES)


def page_css(incident, data_class, foot=None):
    """The page and its margin boxes. foot: one fixed line for the foot of
    every page (what a link to Elastic opens), or none."""
    head = (f"DRAFT. Post-incident report {incident}, data class {data_class}. "
            "AI-generated draft: verify before relying on it.")
    left = (f"  @bottom-left {{ content: \"{foot}\"; font: 8pt Inter, system-ui, sans-serif;"
            " color: #5b6275; }\n") if foot else ""
    return (f"@page {{ size: A4 landscape; margin: 16mm 14mm 14mm 14mm;\n"
            f"  @top-left {{ content: \"{head}\"; font: 600 8pt Inter, system-ui, sans-serif;"
            " color: #b3261e; }\n" + left +
            "  @bottom-right { content: \"DRAFT. Page \" counter(page) \" of \" counter(pages);"
            " font: 8pt Inter, system-ui, sans-serif; color: #5b6275; } }\n")


CSS = """
:root { --ink: #0b0d14; --accent: #1240e0; --pale: #eef2ff; --line: #d5dcf5;
  --mute: #5b6275; --done: #0b7a4b; --failed: #b3261e; }
html { background: #fff; print-color-adjust: exact; -webkit-print-color-adjust: exact; }
body { font-family: Inter, system-ui, sans-serif; font-size: 9pt; color: var(--ink);
  line-height: 1.4; margin: 0; }
h1, h2, h3, .figure { font-family: "Space Grotesk", system-ui, sans-serif; }
h1 { font-size: 30pt; font-weight: 700; margin: 0 0 4mm 0; letter-spacing: -0.01em; }
h2 { font-size: 14pt; font-weight: 700; color: var(--accent); border-bottom: 1.5px solid
  var(--accent); padding-bottom: 1mm; margin: 6mm 0 3mm 0; break-after: avoid; }
h3 { font-size: 11pt; font-weight: 600; margin: 4mm 0 2mm 0; break-after: avoid; }
h4, h5, h6 { font-size: 9.5pt; margin: 3mm 0 1.5mm 0; break-after: avoid; }
table { border-collapse: collapse; width: 100%; margin: 2mm 0 4mm 0; table-layout: fixed; }
th, td { border: 0.5px solid var(--line); padding: 1.2mm 1.6mm; text-align: left;
  vertical-align: top; font-size: 9pt; }
th { background: var(--pale); font-weight: 600; }
thead th { background: #dde4fb; }
tbody tr:nth-child(even) td { background: #f6f8fe; }
a.el { color: var(--accent); font-weight: 600; text-decoration: underline; }
tr { break-inside: avoid; }
td.ev { overflow-wrap: anywhere; word-break: break-word; }
td.mono, code { font-family: ui-monospace, "DejaVu Sans Mono", monospace; font-size: 9pt; }
p.prov { font-size: 8pt; color: var(--mute); margin: -1.5mm 0 3mm 0; }
.cover .words { font: 600 15pt "Space Grotesk", system-ui, sans-serif; margin: 2mm 0 4mm 0; }
.cover .words.compromise { color: var(--failed); }
.cover .words.benign { color: var(--done); }
.mute { color: var(--mute); }
b.none { color: var(--failed); }
div.gapsec { break-inside: avoid; }
pre.rule { font-family: ui-monospace, "DejaVu Sans Mono", monospace; font-size: 9pt;
  background: var(--pale); border-left: 2px solid var(--accent); padding: 2mm 3mm;
  white-space: pre-wrap; overflow-wrap: anywhere; }
p.outcome { font: 600 12pt "Space Grotesk", system-ui, sans-serif; }
p.outcome.failed { color: var(--failed); }
p.outcome.passed { color: var(--done); }
.draft { color: var(--failed); font-weight: 600; }
.dfir { border-left: 2px solid var(--accent); padding-left: 3mm; margin: 2mm 0 4mm 0; }
ul.md { margin: 1mm 0 2mm 0; padding-left: 5mm; }
ol.md { list-style: none; margin: 1mm 0 2mm 0; padding-left: 6mm; }
ol.md li { text-indent: -6mm; margin: 0 0 1mm 0; }
ol.md .n { display: inline-block; width: 6mm; text-indent: 0; font-weight: 600;
  color: var(--accent); }
section.cover { break-after: page; height: 178mm; display: grid;
  grid-template-columns: 1fr 2fr; }
.cover .panel { background: var(--accent); color: #fff; display: flex; flex-direction: column;
  justify-content: space-between; padding: 10mm 9mm; }
.cover .panel p { margin: 0; }
.cover .panel .top { font: 700 16pt "Space Grotesk", system-ui, sans-serif;
  letter-spacing: 0.01em; }
.cover .panel .foot { font: 500 11pt Inter, system-ui, sans-serif; }
.cover .main { padding: 6mm 0 0 12mm; display: flex; flex-direction: column; }
.cover h1 { font-size: 34pt; margin: 0 0 1mm 0; }
.cover .id { font: 600 13pt "Space Grotesk", system-ui, sans-serif; color: var(--mute);
  margin: 0 0 5mm 0; }
.cover .verdict { font: 700 17pt "Space Grotesk", system-ui, sans-serif; margin: 0 0 1.5mm 0;
  color: var(--mute); }
.cover .verdict.compromise { color: var(--failed); }
.cover .verdict.benign { color: var(--done); }
.cover .sentence { font-size: 11.5pt; margin: 0; border-left: 3px solid var(--line);
  padding-left: 3mm; }
.cover .src { font-size: 8pt; color: var(--mute); margin: 1mm 0 0 3mm; }
.cover .facts { display: grid; grid-template-columns: 1fr 1fr; gap: 4mm 8mm;
  margin: 6mm 0 5mm 0; }
.cover .fact span { display: block; }
.cover .fact .k { font-size: 8.5pt; color: var(--mute); text-transform: uppercase;
  letter-spacing: 0.06em; }
.cover .fact .v { font: 600 12.5pt "Space Grotesk", system-ui, sans-serif; }
.cover .notice { border: 1.5px solid var(--failed); padding: 2.5mm 4mm; margin: 0 0 4mm 0; }
.cover .notice p { margin: 0; }
.cover .line { font-size: 9.5pt; color: var(--mute); margin: 0.8mm 0; }
section.about { break-before: page; }
.source { border-left: 3px solid var(--accent); padding: 4px 10px; margin: 8px 0; }
.note { border-left: 3px solid #b26b00; padding: 4px 10px; margin: 8px 0; }
.banner { background: #5b6275; color: #fff; padding: 4mm 6mm; margin: 2mm 0 4mm 0;
  font: 700 22pt "Space Grotesk", system-ui, sans-serif; }
.banner.compromise { background: #b3261e; }
.banner.benign { background: #0b7a4b; }
.banner.other { background: #5b6275; }
.banner span { display: block; font: 500 11pt Inter, system-ui, sans-serif; opacity: 0.9; }
table.glance td { background: var(--pale); border: 0; border-left: 3px solid var(--accent);
  font-size: 11pt; }
table.glance b { display: block; font: 700 12pt "Space Grotesk", system-ui, sans-serif; }
section.summary { break-after: page; font-size: 11pt; }
@media screen { body { max-width: 1120px; margin: 0 auto; padding: 16px; font-size: 15px; }
  section.cover { height: 760px; } .cover h1 { font-size: 45px; } th, td { font-size: 13px; } }
"""


def tactic_name(phase):
    return " ".join(w if w in SMALL else w.capitalize() for w in phase.split("-"))


def first_sentence(lines):
    """DFIR's first summary sentence, as written (Markdown kept): the first
    line of text after the heading, up to its first stop followed by a
    space or the end; cut at SENTENCE_MAX and marked "[cut]". None when the
    section holds no text."""
    for ln in lines[1:]:
        t = ln.strip()
        if not t or mdview.RULE.match(t) or mdview.heading(t):
            continue
        m = SENTENCE.match(t)
        got = m.group(1) if m else t
        if len(got) > SENTENCE_MAX:
            got = got[:SENTENCE_MAX].rsplit(" ", 1)[0] + " [cut]"
        return got
    return None


def cover(d, findings_line, facts, verdict, sentence):
    """Page 1. facts: four (label, value) pairs; verdict: (words, kind);
    sentence: DFIR's first summary sentence (Markdown) or None."""
    inc, a = d["inc"].doc, d["alert"]
    lv = d.get("live")
    attack = ((f"Live run. Attack: operation {lv['operation']} on {lv['host']}, started "
               f"{(lv['launched'] or '')[:10]}." if lv.get("operation") else
               f"Live run. Elastic raised this alert on {a['host']}'s own events on "
               f"{(a['start'] or a['time'])[:10]}. Nothing was replayed.")
              if lv and a else
              f"Simulation. Attack: a recorded lab attack, replayed into the lab Elastic on "
              f"{(a['start'] or a['time'])[:10]}." if a else
              "Recorded lab attack. Plan C, the offline recorded path: this run started from "
              "the recorded request, and no Elastic alert was read.")
    said = ([f"<p class=\"sentence\">{mdview.inline(sentence)}</p>",
             "<p class=\"src\">DFIR-Agent's summary, its first sentence, as written.</p>"]
            if sentence else ["<p class=\"sentence\">DFIR's report has no summary in this "
                              "run.</p>"])
    grid = "".join(f"<div class=\"fact\"><span class=\"k\">{E(k)}</span>"
                   f"<span class=\"v\">{E(v)}</span></div>" for k, v in facts)
    return "\n".join([
        "<section class=\"cover\">",
        f"<div class=\"panel\"><p class=\"top\">{E(PANEL_TOP)}</p>"
        f"<p class=\"foot\">{E(LIVE_FOOT if lv and a else PANEL_FOOT[bool(a)])}</p></div>",
        "<div class=\"main\">",
        f"<h1>Post-incident report</h1><p class=\"id\">{E(inc['id'])}</p>",
        f"<p class=\"verdict {E(verdict[1])}\">{E(verdict[0])}</p>", *said,
        f"<div class=\"facts\">{grid}</div>",
        "<div class=\"notice\"><p class=\"draft\">DRAFT for a named person</p>"
        "<p>AI-generated draft: verify before relying on it.</p></div>",
        f"<p class=\"line\">{E(attack)}</p>", f"<p class=\"line\">{E(findings_line)}</p>",
        "</div>", "</section>"])


def about(rows, links, prov_line):
    """The last page: the record table, how the report was made, and what
    its links to Elastic open."""
    out = ["<section class=\"about\">", "<h2>About this report</h2>", prov_line,
           f"<table>{rows}</table>", "<h3>The links to Elastic</h3>"]
    if links.mode == "given":
        rows_linked, o = links.tally()
        (tl, tn), (fl, fn) = rows_linked["timeline"], rows_linked["findings"]
        said = (f"{E(pirlinks.WITHHELD_WHY)} The documents are in "
                if links.withheld else f"{E(pirlinks.COPY)}, in Kibana's Discover, from ")
        out += [f"<p>{said}<code>{E(links.index)}</code>. {E(pirlinks.PRODUCTION)}</p>",
                f"<p>Rows with a link: timeline {tl} of {tn}, findings {fl} of {fn}. "
                f"Not in this replay: {o['not_in_replay']}. Not looked up: "
                f"{o['not_looked_up']}. Refused: {o['refused']}.</p>"]
        extra = [(o["not_cited"], "No document cited"), (o["no_document"], "No document"),
                 (o["no_link"], "Documents cited with no link"),
                 (links.withheld_rows(), "Rows with the address withheld")]
        if any(n for n, _ in extra):
            out.append("<p>" + " ".join(f"{w}: {n}." for n, w in extra if n) + "</p>")
        if links.stand_in:
            out.append(f"<p>{E(pirlinks.STAND_IN)}</p>")
        rl, rn = links.tally()[0]["reply"]
        if rn:
            out.append(f"<p>{E(REPLY_LINKS)}: {rl} of {rn}.</p>")
        if links.bad_events:
            out.append(f"<p>Entries in the links file with no strict time or host, not used: "
                       f"{links.bad_events}.</p>")
    elif links.mode == "absent":
        out.append("<p>The watcher wrote no links file for this run, so no row carries a "
                   f"link. {E(pirlinks.PRODUCTION)}</p>")
    else:
        out.append("<p>This run read no Elastic, so no row carries a link. "
                   f"{E(pirlinks.PRODUCTION)}</p>")
    out += ["<h3>How this report was made</h3>",
            "<p>No model was called to write this report. DFIR-Agent's findings were written "
            "by its model when the stored run was made; IncidentLead adds the frame only. "
            "Nothing here was sent or done.</p>", "</section>"]
    return "\n".join(out)


def core_tactics():
    """The core's ATT&CK lookup (the pinned bundle), or None where the
    bundle is not installed. The caller passes it in: rendering reads no
    file of its own."""
    try:
        from pathlib import Path

        from secops_agent_core import attack, settings
    except ImportError:
        return None
    return attack.tactics if Path(settings.ATTACK_FILE).is_file() else None


def _times(fs, got_findings, first_table):
    """{finding n: 'YYYY-MM-DD HH:MM:SS'} from the findings table's
    Timestamp cell of the same row (by position), in strict form only."""
    t = first_table(got_findings[1]) if got_findings else None
    if not t or len(t[2]) != len(fs):
        return {}
    col = [i for i, h in enumerate(t[1]) if h.startswith("Timestamp")]
    if len(col) != 1:
        return {}
    out = {}
    for k, r in enumerate(t[2], 1):
        m = STAMP.search(r[col[0]]) if col[0] < len(r) else None
        if m:
            out[k] = f"{m[1]} {m[2]}"
    return out


def _finding_times(d, fs):
    """{finding n: time} as walk.json shows them, the
    findings table's too; {} when the run has no walk.json."""
    wt = d.get("walk_times") or {}
    return {f["n"]: wt[f["n"]] for f in fs if f["n"] in wt}


def stages(d, got_findings, first_table, tactics_of):
    """([(tactic, first time, count of findings)] in time order, or None and
    why): each of DFIR's findings' techniques (its reply) through the ATT&CK
    lookup given; times from the findings table."""
    if not d["dfir"]:
        return None, "No DFIR step finished: there are no techniques."
    if tactics_of is None:
        return None, "The tactics were not looked up in this run: no ATT&CK bundle was given."
    fs = d["dfir"]["doc"]["body"]["findings"]
    times = _finding_times(d, fs) or _times(fs, got_findings, first_table)
    seen = {}
    for f in fs:
        phases = {p for tid in f["techniques"] for p in tactics_of(tid).split(",") if p in TACTICS}
        for ph in phases:
            firsts, n = seen.get(ph, ([], 0))
            seen[ph] = (firsts + ([times[f["n"]]] if f["n"] in times else []), n + 1)
    rows = sorted(((p, min(fl) if fl else None, n) for p, (fl, n) in seen.items()),
                  key=lambda x: (x[1] or "9999", TACTICS.index(x[0])))
    return [(tactic_name(p), first or "time not stated", n) for p, first, n in rows], None


def source_block(src):
    """Where the data came from, under the verdict: walk.json's source, as
    DFIR's own run recorded it."""
    if not isinstance(src, dict):
        return ("<div class=\"source\"><p>The run's source is not recorded: this run has no "
                "walk-through file.</p></div>")
    w = src.get("window") or {}
    host = src.get("host")
    host = ", ".join(host) if isinstance(host, list) else host
    events = src.get("events")
    parts = [f"index <code>{E(str(src.get('index') or 'not named'))}</code>",
             f"host {E(str(host or 'not named'))}"]
    if w.get("from") and w.get("to"):
        parts.append(f"{E(pirlinks.day_time(w['from']))} to {E(pirlinks.day_time(w['to']))} UTC")
    if isinstance(events, int):
        parts.append(f"{events:,} events")
    only = src.get("only")
    head = "Read from Elastic only" if only is True else "Read from Elastic"
    tail = ("Nothing was read from the host itself: DFIR's own check of the run confirms "
            "it." if only is True else
            "DFIR's own check found a source other than Elastic in this run." if only is False
            else "DFIR's own Elastic-only check did not run for this run.")
    return (f"<div class=\"source\"><p><b>{head}:</b> {'; '.join(parts)}. {E(tail)}</p>"
            "</div>")


def summary_page(d, got, chain, total, quote, glance, first_table, tactics_of=None, prov=None,
                 note=""):
    """Page 2: the verdict, where the data came from, the key facts, what
    happened (DFIR's words), and the outbound note when the count calls for
    it."""
    out = ["<section class=\"summary\">", "<h2>2. Summary</h2>",
           prov(d, "DFIR-Agent's report, word for word, and the incident record"
                + ("; the window from DFIR's gaps.json (no hops config for this run)."
                   if d.get("cfg") is None else
                   "; the window from DFIR's gaps.json: the one it read." if d.get("gaps")
                   else "."))]
    b = d["dfir"]["doc"]["body"] if d["dfir"] else None
    if b:
        by_code = " (set by DFIR's code: its downgrade note is present)" if \
            b["verdict_set_by_code"] else ""
        kind = {"compromise": "compromise", "clean": "benign"}.get(b["verdict"], "other")
        out.append(f"<div class=\"banner {kind}\">Verdict: {E(b['verdict'])}"
                   f"<span>DFIR-Agent's own word{E(by_code)}.</span></div>")
    else:
        out.append("<div class=\"banner other\">No verdict<span>No DFIR step finished in this run."
                   "</span></div>")
    out.append(source_block(d.get("walk_source")))
    out.append(glance(d, chain, total))
    out.append("<h3>What happened</h3>")
    if "summary" in got and d["md"]:
        out.append(quote(d, *got["summary"]))
    else:
        out.append("<p>DFIR's report has no summary section in this run.</p>")
    out.append(note)
    out.append("</section>")
    return "\n".join(out)


NO_CONFIDENCE = "DFIR-Agent's reply states no overall confidence."


def status_line(d):
    """The incident's state, for the appendix,
    and that DFIR's reply states no overall confidence."""
    hops = d["inc"].hops()
    done = sum(e["hop"]["state"] == "done" for e in hops)
    conf = (f"<p class=\"mute\">{E(NO_CONFIDENCE)}</p>" if d["dfir"] else "")
    return (f"<p class=\"mute\">Status: open. {done} of {len(hops)} steps done. The incident "
            "is not closed: closing it is a named person's decision. No containment is "
            "recorded.</p>" + conf)


def stages_section(d, got, first_table, tactics_of, head):
    """DFIR's techniques by ATT&CK tactic, for the appendix: not a chain."""
    out = [f"<h3>{E(head)}</h3>"]
    rows, why = stages(d, got.get("findings"), first_table, tactics_of)
    if rows:
        body = "".join(f"<tr><td>{E(t)}</td><td>{E(pirlinks.day_time(w))}</td><td>{n}</td></tr>"
                       for t, w, n in rows)
        out.append("<p class=\"mute\">The ATT&amp;CK tactics of DFIR's techniques, from the "
                   "core's ATT&amp;CK lookup, in the order they were first seen (the "
                   "findings' own times). A technique is not a link between an attacker "
                   "action and a finding.</p><table><thead><tr><th width=\"40%\">Tactic</th>"
                   "<th width=\"35%\">First seen (UTC)</th><th width=\"25%\">Findings</th></tr>"
                   f"</thead><tbody>{body}</tbody></table>")
    else:
        out.append(f"<p>{E(why or 'No technique in DFIR' + chr(39) + 's reply.')}</p>")
    return "\n".join(out)


REPORT_STEPS = "DFIR's report's next steps, word for word"


def next_steps_section(d, got, quote, prov, head):
    """The next steps, for a named person to decide, once:
    the agent's own with the findings each cites (gaps.json), else DFIR's
    report's as written. With a gaps record, DFIR's list goes word for word
    to the appendix (report_steps)."""
    out = [f"<h2>{E(head)}</h2>"]
    if d.get("gaps"):
        out += [prov(d, "DFIR-Agent's gaps record; DFIR's report's own list is in the "
                        "appendix, word for word."),
                pirgaps.recommends(d["gaps"], heading=pirgaps.RECOMMENDS
                                   + ", from DFIR's gaps record")]
    elif "next" in got and d["md"]:
        out += [prov(d, "DFIR-Agent's report, word for word."),
                "<p class=\"mute\">DFIR's next steps, as written. Nothing is added; nothing "
                "here was done.</p>", quote(d, *got["next"])]
    else:
        out += [prov(d, "DFIR-Agent's run."),
                "<p>DFIR's report holds no next steps in this run, so none are given here.</p>"]
    return "\n".join(out)


def report_steps(d, got, quote, letter):
    """The appendix's copy of DFIR's report's next steps, word for word,
    when the body gives the gaps record's; else ""."""
    if not (d.get("gaps") and "next" in got and d["md"]):
        return ""
    return "\n".join([f"<h3>{E(letter + '. ' + REPORT_STEPS)}</h3>",
                      "<p class=\"mute\">DFIR's next steps, as written. Nothing is added; "
                      "nothing here was done.</p>", quote(d, *got["next"])])
