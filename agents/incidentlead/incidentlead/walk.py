"""The walk through the investigation and
the documents behind each dated row (docs.json)."""
import json
import re
from datetime import datetime, timedelta
from pathlib import Path

from . import attackchain, events, mdview, pirlayout, stepcount, walkfinds, walkrows, watch
from .walkfinds import clip, rule_from  # noqa: F401

FORMAT = "secops-demo-walk/1"
GAPS_FORMAT = "dfir-gaps/1"
GAPS_TITLE = "What was not there, and what to collect next"
GAPS_KEYS = ("host", "window", "measured_at", "index", "needs", "missing", "next_steps",
             "less_confident")
DOCS_FORMAT = "incidentlead-pir-docs/1"
SAID_MAX = walkfinds.SAID_MAX
ROW_MAX = 300
ROWS = 5
ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
URL = re.compile(r"^https?://[^\s\"'@<>\\]+$")
STAMP = re.compile(r"(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)")
VERIFY = {
    "validate": "Checked the ATT&CK IDs the draft cites",
    "evtx_repaired": "Repaired an event log file before reading it",
    "swap_ids": "Replaced retired ATT&CK IDs with their successors",
    "add_ids": "Added the ATT&CK IDs the code knows for marked lines",
    "coverage": "Checked which log channels the evidence lacks",
    "unmapped_only": "Noted findings that carry no ATT&CK ID",
    "iocs": "Listed the indicators in the report",
}


class WalkError(Exception):
    def __init__(self, code, words):
        super().__init__(words)
        self.code = code


def _said(text):
    if not isinstance(text, str) or not text:
        return None
    return {"text": text[:SAID_MAX], "cut": len(text) > SAID_MAX}


def _t(s):
    return datetime.fromisoformat(str(s).replace("Z", "+00:00"))


def _count(v):
    return len(v) if isinstance(v, (list, dict)) else (v if isinstance(v, int) else 0)


def _verify(kind, d):
    if kind == "validate":
        got = (f"{_count(d.get('claims'))} claims, {_count(d.get('unmapped'))} unmapped, "
               f"{_count(d.get('bad_ids'))} not valid")
    else:
        key = {"evtx_repaired": "logs", "swap_ids": "ids", "add_ids": "ids",
               "coverage": "missing", "unmapped_only": "unmapped", "iocs": "count"}[kind]
        got = f"{_count(d.get(key))}"
    return {"kind": "verify", "title": VERIFY[kind], "got": {"count": got, "rows": []}}


TITLES = {
    "chainsaw_hunt": ("Ran Chainsaw's Sigma rules over the {events} events read from Elastic "
                      "in step {n}", "Ran Chainsaw's Sigma rules over the case's event logs"),
    "auth_summary": ("Summarised the logons in the events read from Elastic",
                     "Summarised the logons in the case's event logs"),
    "decode_powershell": ("Decoded the encoded PowerShell in the events read from Elastic",
                          "Decoded the encoded PowerShell in the case's event logs"),
    "coverage_digest": ("Listed the rule hits the model did not open",) * 2,
    "network_triage": ("Triaged the network capture",) * 2,
    "elastic_search": ("Searched Elastic",) * 2,
}
NAME_MAX = 80


class Ctx:
    """What the run read from Elastic, from its own log's elastic_export:
    the export's record (export-meta.json), its hosts, its event count, and
    DFIR's docs sidecar beside it (walkrows.Docs). All None for a run that
    read no export."""

    def __init__(self, export=None, meta=None, docs=None):
        self.export, self.meta, self.docs, self.export_n = export, meta, docs, None
        ev = (export or {}).get("events")
        self.hosts = [h for h in ev if isinstance(h, str)] if isinstance(ev, dict) else []
        self.events = sum(n for n in ev.values() if type(n) is int) if isinstance(ev, dict) \
            else 0
        self.host = self.hosts[0] if len(self.hosts) == 1 else None


def context(log_path):
    """The run's Ctx from its last elastic_export (the export folder it names
    and the sidecar beside it); an empty Ctx when it has none."""
    ex = None
    for line in Path(log_path).read_text(encoding="utf-8").splitlines():
        d = json.loads(line)
        if d.get("kind") == "elastic_export":
            ex = d
    if ex is None or not isinstance(ex.get("out"), str) or not Path(ex["out"]).is_absolute():
        return Ctx(ex)
    out = Path(ex["out"])
    try:
        meta = json.loads((out / "export-meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        meta = None
    c = Ctx(ex, meta if isinstance(meta, dict) else None)
    c.docs = walkrows.Docs.load(out, c.hosts)
    return c


def _title(tool, args, ctx):
    q = args.get("query")
    if tool == "attack_lookup":
        if isinstance(q, str) and watch.TID.match(q):
            return f"Looked up ATT&CK technique {q}"
        return (f"Looked up ATT&CK techniques for “{q[:NAME_MAX]}”"
                if isinstance(q, str) and q else "Looked up ATT&CK techniques")
    if tool == "get_detections":
        r = args.get("rule_name")
        return (f"Read the events behind the rule “{r[:NAME_MAX]}”"
                if isinstance(r, str) and r else "Read the events behind one rule's detections")
    if tool in TITLES:
        on_export, on_case = TITLES[tool]
        if ctx.export_n is not None:
            return on_export.format(events=f"{ctx.events:,}", n=ctx.export_n)
        return on_case
    return f"Ran DFIR's {tool.replace('_', ' ')} tool"


def _tool(d, ctx):
    args = d.get("args") if isinstance(d.get("args"), dict) else {}
    r = d.get("result") if isinstance(d.get("result"), str) else ""
    got = walkrows.read(d["tool"], r, ctx)
    rows = got[1] if got else [x[:ROW_MAX] for x in r.splitlines() if x.strip()][:ROWS]
    return {"kind": "tool", "title": _title(d["tool"], args, ctx),
            "asked": {"tool": d["tool"], "args": args},
            "got": {"count": stepcount.of_tool(d), "rows": rows}}


def elastic_query(ctx):
    """(the query Elastic was sent, as lines a person reads, None) from the
    export's own record: the index pattern over its documents (the sidecar),
    the host filter, the time field and the range; (None, reason) without
    that record."""
    m = ctx.meta or {}
    hosts, frm, to, by = m.get("hosts"), m.get("from"), m.get("to"), m.get("by")
    if not (isinstance(hosts, list) and all(isinstance(h, str) for h in hosts) and hosts
            and all(isinstance(x, str) for x in (frm, to, by))):
        return None, "no_export_meta"
    index = (ctx.docs.pattern() if ctx.docs else None) or "not recorded"
    return (f"index:  {index}\nfilter: host.name: {', '.join(hosts)}\n"
            f"time:   {by} from {frm} to {to}"), None


def _export(d, ctx):
    """The run's one read of Elastic (DFIR's elastic_run): the query it sent,
    its spec and counts."""
    q, why = elastic_query(ctx)
    asked = {"tool": "elastic", "query": q, "spec": d.get("spec")}
    if why:
        asked["query_reason"] = why
    return {"kind": "tool", "title": "Read the host's logs from Elastic", "asked": asked,
            "got": {"count": stepcount.of_export(d) or "0 events", "rows": []}}


def _step(d, ctx):
    """One log entry as a step, or None for an entry that is not one."""
    k = d.get("kind")
    if k == "usage" and type(d.get("prompt")) is int and type(d.get("output")) is int:
        return {"kind": "model", "title": watch.STEP_WORDS["model"].format(n=d.get("step")),
                "tokens_in": d["prompt"], "tokens_out": d["output"], "said": None}
    if k == "tool_call" and isinstance(d.get("tool"), str):
        return _tool(d, ctx)
    if k == "elastic_export":
        return _export(d, ctx)
    if k == "report":
        return {"kind": "report", "title": watch.STEP_WORDS["report"],
                "said": _said(d.get("content"))}
    if k in VERIFY:
        return _verify(k, d)
    return None


def _called(s):
    a = s["asked"]["args"]
    args = ", ".join(f"{k} = {v if isinstance(v, str) else json.dumps(v)}" for k, v in a.items())
    return f"{s['asked']['tool']} ({args})" if args else s["asked"]["tool"]


def add_called(out):
    """A model step with no words of its own says which tools it asked for:
    the tool steps after it, before the next model step."""
    for i, s in enumerate(out):
        if s["kind"] != "model" or s["said"] is not None:
            continue
        asked = []
        for t in out[i + 1:]:
            if t["kind"] == "model":
                break
            if t["kind"] == "tool" and t["asked"]["tool"] != "elastic":
                asked.append(_called(t))
        if asked:
            s["called"] = "; ".join(asked)


def steps(log_path, ctx=None):
    """The stored run's steps, in its order, from its agent-log. A draft's
    words go to the model step before it."""
    ctx = ctx or Ctx()
    out, prev, last_model = [], None, None
    for line in Path(log_path).read_text(encoding="utf-8").splitlines():
        d = json.loads(line)
        t = _t(d["time"]) if d.get("time") else None
        took = round((t - prev).total_seconds(), 1) if t and prev else None
        prev = t or prev
        if d.get("kind") == "draft":
            if last_model is not None and last_model["said"] is None:
                last_model["said"] = _said(d.get("content"))
            continue
        s = _step(d, ctx)
        if s is None:
            continue
        if s["kind"] == "model":
            last_model = s
        s["n"], s["took_s"] = len(out) + 1, took
        if d.get("kind") == "elastic_export":
            ctx.export_n = s["n"]
        out.append(s)
    add_called(out)
    return out


def _section(md_text, rx):
    for name, lines in mdview.sections(md_text):
        if name and re.match(rx, name):
            return lines
    return None


_BOLD_HEAD = re.compile(r"^\*\*[^*\n]+\*\*\s*$")
_ITEM = re.compile(r"^(\d+)\.\s+(.*)$")
_LABEL = re.compile(r"^\s+[-*]\s+\*\*([^*:]+?):?\*\*:?\s*(.*)$")
_FULL = re.compile(r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d{1,9})?Z?")
_HOST = re.compile(r"(?<![\w-])([A-Za-z][A-Za-z0-9]*-[A-Za-z]{1,8}\d{1,3})(?![\w-])")


def list_findings(md_text):
    """[(n, {label: cell})] for findings written as a numbered list, as
    DFIR's own dfir_reply.list_rows reads them: each item's title under
    "finding", each labelled sub-bullet under its label, a deeper line
    joining the bullet above it; an item with no labelled bullet is not a
    row. Only the Findings section is read; a bold heading after its items
    ends the list."""
    lines = next((ls for name, ls in mdview.sections(md_text)
                  if name and re.match(r"(?i)^(\d+[.)]\s*)?(key )?findings", name)
                  and any(_ITEM.match(x) for x in ls)), [])
    out, cur = [], None
    for ln in lines[1:]:
        it = _ITEM.match(ln)
        if it:
            cur = (int(it.group(1)), {"finding": re.sub(r"\*\*", "", it.group(2)).strip()})
            out.append(cur)
            continue
        if out and _BOLD_HEAD.match(ln):
            break
        lb = _LABEL.match(ln)
        if cur is not None and lb:
            cur[1][lb.group(1).strip().lower()] = lb.group(2).strip()
        elif cur is not None and ln.strip() and len(cur[1]) > 1 and ln[:1].isspace():
            k = list(cur[1])[-1]
            cur[1][k] = (cur[1][k] + " " + ln.strip()).strip()
    return [(n, row) for n, row in out if len(row) > 1]


def _list_rows(md_text, times, host):
    """Findings rows from the numbered list: time the first full time the
    item writes, else DFIR's own first time for it (its docs.json); host
    one it names, else the alert's."""
    out = []
    for n, row in list_findings(md_text):
        cells = " | ".join(row.values())
        t = _FULL.search(cells)
        named = _HOST.search(cells)
        out.append({"n": n, "time": t.group() if t else ((times or {}).get(n) or [None])[0],
                     "host": named.group(1) if named else host, "what": row["finding"],
                     "evidence": row.get("evidence"), "technique": row.get("att&ck")})
    return out


def reply_rows(body, times):
    """One row per finding of DFIR's reply (secops-dfir-report/2), as the
    PIR's reply table takes them: n, observed, techniques and cites from
    the reply; the time DFIR's own first time for it (docs.json); the host
    when the reply names one host. Nothing is read from prose."""
    hosts = body.get("hosts") or []
    host = hosts[0] if len(hosts) == 1 and isinstance(hosts[0], str) else None
    out = []
    for f in body.get("findings") or []:
        if not (isinstance(f, dict) and isinstance(f.get("n"), int)):
            continue
        ts = sorted((times or {}).get(f["n"]) or [])
        refs = [c.get("ref") for c in f.get("cites") or []
                if isinstance(c, dict) and isinstance(c.get("ref"), str)]
        tech = [t for t in f.get("techniques") or [] if isinstance(t, str)]
        out.append({"n": f["n"], "time": ts[0] if ts else None, "host": host,
                    "what": f.get("observed"), "technique": ", ".join(tech) or None,
                    "evidence": "; ".join(refs) or None})
    return out


def rows(md_text, times=None, host=None, reply=None):
    """The dated rows: DFIR's findings, from its reply when it is given
    (reply_rows; report.md is then quoted only), else its findings table or
    numbered list as written; and the timeline rows of its auto-generated
    host-activity and change sections (time, host)."""
    out = {"findings": [], "events": []}
    find = _section(md_text, r"(?i)^(\d+[.)]\s*)?(key )?findings")
    t = mdview.first_table(find) if find else None
    if t:
        _, head, body, _ = t
        col = {}
        for key, want in (("time", "Timestamp"), ("host", "Host"), ("what", "Rule / artefact"),
                          ("evidence", "Evidence"), ("technique", "ATT&CK")):
            hit = [i for i, h in enumerate(head) if h.startswith(want)]
            col[key] = hit[0] if len(hit) == 1 else None
        for n, r in enumerate(body, 1):
            out["findings"].append({"n": n, **{k: (r[i] if i is not None and i < len(r) else None)
                                               for k, i in col.items()}})
    else:
        out["findings"] = _list_rows(md_text, times, host)
    if isinstance(reply, dict) and isinstance(reply.get("findings"), list):
        out["findings"] = reply_rows(reply, times)
    for name, lines in mdview.sections(md_text):
        if name and re.search(r"(?i)disk activity leads|changes to confirm", name):
            for ln in lines:
                m = pirlayout.DISK.match(ln) or pirlayout.CHANGE.match(ln)
                if m and STAMP.search(m.group(1)):
                    s = STAMP.search(m.group(1))
                    out["events"].append({"t": f"{s[1]}T{s[2]}Z", "host": m.group(2)})
    return out


def _pct(s):
    return "".join(c if re.match(r"[A-Za-z0-9_.~-]", c) else "%{:02X}".format(ord(c))
                   for c in s)


def doc_url(kibana, view, index, ids, span=None):
    """Kibana Discover: one document by its ID, or the documents filtered on
    their IDs, in the time range span (from, to) when given: without one
    Kibana shows the viewer's default range. Built from strict-form parts."""
    if len(ids) == 1:
        u = f"{kibana}/app/discover#/doc/{view}/{index}?id={ids[0]}"
    else:
        q = _pct("'_id:(" + " or ".join(ids) + ")'")
        g = (f"_g=(time:(from:{_pct(repr(span[0]))},to:{_pct(repr(span[1]))}))&"
             if span else "")
        u = (f"{kibana}/app/discover#/?{g}_a=(dataSource:(dataViewId:{view},type:dataView),"
             f"query:(language:kuery,query:{q}))")
    return u if URL.match(u) else None


def _row(base, doc, why):
    return {**base, "doc": doc} if doc else {**base, "doc": None, "reason": why}


LOGS_VIEW = "secops-demo-logs"
SHOWN = 20
INDEX_FORM = re.compile(r"^\.?[a-z0-9][a-z0-9._-]{0,200}$")
DFIR_DOCS = "dfir-docs/1"


def cited_from(path):
    """{finding n: [{_index, _id}, ...]} from DFIR's own docs.json (dfir-docs/1):
    the documents its Elastic queries returned for each finding. A finding
    with none is left out; a file not in its format gives {}."""
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not (isinstance(d, dict) and d.get("format") == DFIR_DOCS):
        return {}
    out = {}
    for f in d.get("findings") or []:
        docs_ = [x for x in (f.get("docs") or []) if isinstance(x, dict)
                 and isinstance(x.get("_id"), str) and ID.match(x["_id"])
                 and isinstance(x.get("_index"), str) and INDEX_FORM.match(x["_index"])]
        if isinstance(f.get("n"), int) and docs_:
            out[f["n"]] = [{"_index": x["_index"], "_id": x["_id"]} for x in docs_]
    return out


SECOND = re.compile(r"^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(?:\.\d{1,9})?(?: ?Z| UTC)?$")
ROW_TIME = re.compile(r"^(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(?:\.\d{1,9})?(?: ?Z| UTC)?"
                      r"(?: \u2192 \S.*)?$")


def cited_pattern(cited):
    """The pattern over DFIR's cited documents' indices, from the documents
    themselves: their data stream type and "-*" (a backing index .ds-<type>-...
    or a <type>-... index). None when they hold none or more than one type."""
    types = {x["_index"].removeprefix(".ds-").split("-", 1)[0]
             for c in (cited or {}).values() for x in _pairs(c)
             if isinstance(x.get("_index"), str) and INDEX_FORM.match(x["_index"])}
    return f"{types.pop()}-*" if len(types) == 1 else None


def times_from(path):
    """{finding n: [time, ...]} from DFIR's own docs.json: the seconds its
    documents were read at, as DFIR wrote them. {} when not in its format."""
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not (isinstance(d, dict) and d.get("format") == DFIR_DOCS):
        return {}
    return {f["n"]: f["times"] for f in d.get("findings") or []
            if isinstance(f, dict) and isinstance(f.get("n"), int)
            and isinstance(f.get("times"), list) and f["times"]
            and all(isinstance(t, str) and SECOND.match(t) for t in f["times"])}


def _span(times):
    """(first, last + 1 s) as Kibana's ISO times, or None with no times."""
    ts = sorted(datetime.strptime(f"{m[1]} {m[2]}", "%Y-%m-%d %H:%M:%S")
                for m in (SECOND.match(t) for t in times or ()) if m)
    if not ts:
        return None
    f = "%Y-%m-%dT%H:%M:%S.000Z"
    return ts[0].strftime(f), (ts[-1] + timedelta(seconds=1)).strftime(f)


def _pairs(c):
    """[{_index, _id}] from DFIR's list or an {index, ids} cite."""
    return (c if isinstance(c, list) else
            [{"_index": c.get("index"), "_id": i} for i in c.get("ids", [])])


def _cited(c, kibana, view, times=None):
    """A finding's doc from the documents DFIR cited: a list of {_index, _id}
    (DFIR's docs.json), or {index, ids}. Every ID stays; the link shows one
    document, or the first SHOWN of several and says so; with no Kibana or
    no data view the IDs stay and the link is null with its reason."""
    pairs = [x for x in _pairs(c) if isinstance(x.get("_id"), str) and ID.match(x["_id"])
             and isinstance(x.get("_index"), str) and INDEX_FORM.match(x["_index"])]
    if not pairs:
        return None, "cite_not_in_form"
    ids = [x["_id"] for x in pairs]
    idx = {x["_index"] for x in pairs}
    doc = {"index": pairs[0]["_index"] if len(idx) == 1 else None, "ids": ids}
    if len(ids) > SHOWN:
        doc["shown"] = f"first {SHOWN} of {len(ids)}"
    url = (doc_url(kibana, view, pairs[0]["_index"], ids[:SHOWN], _span(times))
           if kibana and view else None)
    doc["url"] = url
    if url is None:
        doc["url_reason"] = "no_kibana_link"
    return doc, None


def _host(cell):
    h = (cell or "").strip().strip("`*").strip()
    return h if h and not re.search(r"[\s\"'<>\\`]", h) else None


def _timeline(rows, cited, times, kibana, view):
    """One entry per (second, host, case-insensitive): every finding with a
    strict time, then each other dated row. An entry takes the documents of
    the findings at that second and host (all of them, in order), else doc
    null, reason not_cited. A row with no strict time has no entry."""
    keys, at = {}, {}
    for f in rows["findings"]:
        m, h = ROW_TIME.match((f.get("time") or "").strip()), _host(f.get("host"))
        if m and h:
            k = (f"{m[1]}T{m[2]}Z", h.lower())
            keys.setdefault(k, h)
            at.setdefault(k, []).append(f["n"])
    for e in rows["events"]:
        keys.setdefault((e["t"], e["host"].lower()), e["host"])
    out = []
    for k, host in keys.items():
        ns = [n for n in at.get(k, []) if cited and n in cited]
        pairs = [p for n in ns for p in _pairs(cited[n])]
        ts = [t for n in ns for t in (times or {}).get(n, [])]
        d, why = (_cited(pairs, kibana, view, ts) if pairs else (None, "not_cited"))
        out.append(_row({"t": k[0], "host": host}, d, why))
    return out


def docs(*, rows, index, kibana, view, alert, cited=None, cited_view=None, times=None):
    """docs.json, shared by the PIR and the walk: a finding
    takes only the documents DFIR's own queries returned and its cites name
    ({n: {index, ids}}, from the export's sidecar), its Discover link in the
    range of DFIR's times for it ({n: [time]}); a timeline row takes its
    finding's, by second and host; any other row has doc null with reason
    not_cited. Nothing is looked up in the replay index."""
    found = []
    for f in rows["findings"]:
        d, why = (_cited(cited[f["n"]], kibana, cited_view, (times or {}).get(f["n"]))
                  if cited and f["n"] in cited else (None, "not_cited"))
        found.append(_row({"n": f["n"]}, d, why))
    evs = _timeline(rows, cited, times, kibana, cited_view)
    url = watch.alert_link(kibana, alert) if alert and kibana else None
    return {"format": DOCS_FORMAT, "kibana": kibana, "index": index,
            "alert": {"url": url} if url else None, "findings": found, "events": evs}


def _strings(x, path=()):
    """Every string in x with its path."""
    if isinstance(x, str):
        yield path, x
    elif isinstance(x, dict):
        for k, v in x.items():
            yield from _strings(v, (*path, k))
    elif isinstance(x, list):
        for i, v in enumerate(x):
            yield from _strings(v, (*path, i))


def _drop(x, path):
    for p in path[:-1]:
        x = x[p]
    x[path[-1]] = None


def sweep_docs(d, sweep):
    """docs.json swept: a link the sweep dropped says so (url_reason
    swept); a dropped alert link leaves no alert entry. Returns the count."""
    n = sweep_all(d, sweep)
    for x in d["findings"] + d["events"]:
        doc = x.get("doc")
        if doc and doc.get("url") is None and "url_reason" not in doc:
            doc["url_reason"] = "swept"
    if d.get("alert") is not None and d["alert"].get("url") is None:
        d["alert"] = None
    return n


def sweep_all(doc, sweep):
    """Sweep every string; a hit is set to null and counted. Returns the count."""
    texts = {"/".join(map(str, p)): (p, s) for p, s in _strings(doc)}
    try:
        hit = sweep.look({k: s for k, (_, s) in texts.items()})
    except events.SweepError:
        raise WalkError("unswept", "the never-list sweep could not run") from None
    for k in hit:
        _drop(doc, texts[k][0])
    return len(hit)


def gaps_part(gaps):
    """walk.json's gaps: DFIR's own gaps record as it wrote it, in
    its format (dfir-gaps/1), under a fixed title; None otherwise."""
    if not (isinstance(gaps, dict) and gaps.get("format") == GAPS_FORMAT):
        return None
    return {"title": GAPS_TITLE, **{k: gaps.get(k) for k in GAPS_KEYS}}


def source(ctx, only):
    """What the agent was given: the index pattern, host,
    window and event count of the run's Elastic export, and only, DFIR's
    own elastic_only check of the run (None when it did not run)."""
    if ctx.export is None:
        return None
    m = ctx.meta or {}
    hosts = m.get("hosts") if isinstance(m.get("hosts"), list) else ctx.hosts
    return {"index": ctx.docs.pattern() if ctx.docs else None,
            "host": hosts[0] if len(hosts) == 1 else hosts,
            "window": {"from": m.get("from"), "to": m.get("to")},
            "events": ctx.events, "only": only}


def _event_rows(w):
    for s in w["steps"]:
        for r in (s.get("got") or {}).get("rows") or []:
            if isinstance(r, dict) and "url" in r:
                yield r


def _row_links(w, kibana):
    """Each event row's Discover link to its one document, or why not."""
    for r in _event_rows(w):
        if r["_id"] and kibana:
            r["url"] = doc_url(kibana, LOGS_VIEW, r["_index"], [r["_id"]])
        if r["url"] is None:
            r["url_reason"] = "no_kibana_link" if r["_id"] else "no_document"


RESOLVED_MEANS = ("DFIR's code found a full time or a distinctive token of this finding's "
                  "evidence in what its tools read. It does not say the finding is true; "
                  "false is shown as unresolved, never as evidence.")


def _findings(md, r, reply, docs, whole=False):
    """DFIR's findings as rows, each with its doc or a reason, its evidence
    whole and cut near 400, and a short title."""
    resolved = {f["n"]: any(c.get("resolved") for c in f.get("cites", []))
                for f in (reply or {}).get("findings", [])}
    agent_n = {f["n"]: f.get("agent_n") for f in (reply or {}).get("findings", [])
               if isinstance(f, dict) and isinstance(f.get("n"), int)}
    cells = walkfinds.evidence_cells(md, list_findings(md))
    doc_by_n = {x["n"]: x for x in (docs or {}).get("findings", [])}
    out = []
    for f in r["findings"]:
        d = doc_by_n.get(f["n"], {"doc": None, "reason": "not_cited"})
        f = {**f, "resolved": resolved.get(f["n"]),
             **({"doc": d["doc"]} if d.get("doc") else {"doc": None, "reason": d.get("reason")})}
        walkfinds.evidence(f, cells, agent_n.get(f["n"]) if reply else None)
        walkfinds.titled(f, whole)
        out.append(f)
    return out


def _next_steps(md):
    nxt = _section(md, r"(?i)^(\d+[.)]\s*)?((recommended )?next steps|recommendations)")
    out = []
    for ln in (nxt or [])[1:]:
        m = mdview.ITEM.match(ln)
        if m:
            out.append(m.group(3) if m.group(2) in "-*+" else f"{m.group(2)} {m.group(3)}")
    return out


def _alert(a, rule):
    """The alert's rule, its query (the alert's own, else the rule's own
    file's, saying which), and the one event that matched."""
    query, query_from = a.get("rule_query"), "the alert" if a.get("rule_query") else None
    if query is None and (rule or {}).get("query"):
        query, query_from = rule["query"], "the rule's own file"
    return {"rule": a.get("rule_name"), "query": query, "query_from": query_from,
            "event": {"time": a.get("original_time"), "host": a.get("host"),
                      "user": a.get("user"), "process": a.get("process"),
                      "parent": a.get("parent"), "command_line": a.get("command_line")}}


def _sweep(w, sweep):
    """Every string swept; a row link the sweep dropped says so."""
    w["dropped"] = sweep_all(w, sweep)
    for r in _event_rows(w):
        if r.get("url") is None and "url_reason" not in r:
            r["url_reason"] = "swept"


def build(*, log, report_md, alert, docs, sweep, reply=None, gaps=None, times=None,
          kibana=None, elastic_only=None, rule=None, rows=None, whole_titles=False):
    """walk.json's content, swept. times: DFIR's own per finding (rows);
    kibana: the base for each event row's link (withheld by the sweep when
    the list holds it); elastic_only: DFIR's own check of the run; rule:
    the rule's own file, read (rule_from), for an alert with no query;
    rows: the dated rows docs.json was made from (side_files), so both
    files take a finding's time from one computation."""
    md = Path(report_md).read_text(encoding="utf-8")
    r = rows if rows is not None else _dated(md, times, (alert or {}).get("host"), reply)
    links, note = attackchain.chain()
    ctx = context(log)
    first = Path(log).read_text(encoding="utf-8").splitlines()[:1]
    start = json.loads(first[0]) if first else {}
    w = {"format": FORMAT,
         "source": source(ctx, elastic_only),
         "alert": _alert(alert or {}, rule),
         "evidence": [{"source": start.get("evidence"),
                       "what": "the evidence the stored run was given, as its log names it"}]
         if start.get("kind") == "start" else [],
         "steps": steps(log, ctx), "findings": _findings(md, r, reply, docs, whole_titles),
         "resolved_means": RESOLVED_MEANS, "chain": links, "chain_note": note,
         "next_steps": _next_steps(md), "gaps": gaps_part(gaps)}
    from_gaps = bool((w["gaps"] or {}).get("next_steps"))
    if from_gaps:
        w["next_steps"] = []
    if w["gaps"] is not None:
        w["steps"].append({"n": len(w["steps"]) + 1, "kind": "gaps", "title": GAPS_TITLE,
                           "took_s": None})
    elif gaps is not None:
        w["gaps_note"] = "DFIR wrote no gaps record in its format."
    _row_links(w, kibana)
    _sweep(w, sweep)
    if from_gaps:
        w["next_steps"] = [s.get("text") for s in w["gaps"]["next_steps"]]
    return w


def path_for(out):
    """Where a run's walk.json sits: beside its out folder (side_files
    writes it there; the PIR reads each finding's time from it)."""
    return Path(out).parent / "walk.json"


def source_only(path):
    """walk.json's source.only: True or False as DFIR's own elastic_only
    check of the run said it, else None (no walk.json, not
    in its format, or the check did not say). Read through source_of, the
    one reader of walk.json's source."""
    only = (source_of(path) or {}).get("only")
    return only if type(only) is bool else None


def finding_times(path):
    """{finding n: time} as walk.json shows them, or {} when there is no
    walk.json or it is not in its format. Strict times only."""
    try:
        w = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return {}
    if not isinstance(w, dict) or w.get("format") != FORMAT:
        return {}
    return {f["n"]: f["time"] for f in w.get("findings") or []
            if isinstance(f, dict) and isinstance(f.get("n"), int)
            and isinstance(f.get("time"), str) and STAMP.match(f["time"])}


def source_of(path):
    """walk.json's source ({index, host, window, events, only}), or None
    when there is no walk.json or it is not in its format. The one reader
    of it: the PIR's page 2 and its Elastic-only flag."""
    try:
        w = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    s = w.get("source") if isinstance(w, dict) and w.get("format") == FORMAT else None
    return s if isinstance(s, dict) else None


def _dated(md, times, host, reply):
    """rows(), under a name build's own rows argument does not hide."""
    return rows(md, times, host, reply=reply)
