"""A finding's evidence and title, and the rule's own query, for walk.json:
evidence whole where DFIR's report holds the cell its cite was cut from, cut at
a word's end near 400 with any code or bold mark closed and "…" added; a short
title from DFIR's own words; the query from Detection's own rule file. No model
call; nothing prints."""
import json
import re
from pathlib import Path

from . import mdview

SAID_MAX = 400


def clip(text, near=SAID_MAX, cut=False):
    """(text, cut): cut at a word's end at most near characters in, any code
    or bold mark left open closed, and "…" added. cut: the
    text was already cut before its end (DFIR's 200-character cite), so its
    last, partial word goes."""
    t = " ".join(str(text).split())
    if len(t) <= near and not cut:
        return t, False
    part = t[:near]
    sp = part.rfind(" ")
    if sp > len(part) // 2:
        part = part[:sp]
    part = part.rstrip(" ,;:-")
    if part.count("`") % 2:
        part += "`"
    if part.count("**") % 2:
        part += "**"
    return part + "…", True


_FIND_HEAD = re.compile(r"^#+ .*findings.*$", re.M | re.I)
_RULE_ROW = re.compile(r"\|[\s:|-]+\|?\s*")


def _cells(line):
    return mdview.cells(line)


def evidence_cells(md_text, listed):
    """{row n: its whole Evidence cell} as DFIR's reply reads rows
    (dfir_reply.finding_rows and list rows): the numbered list's evidence
    bullets, then numbered rows of a table with an Evidence (or Event ID)
    column, in the Findings section or, with none, the whole report.
    listed: the report's numbered findings (walk.list_findings)."""
    out = {n: row["evidence"] for n, row in listed if row.get("evidence")}
    m = _FIND_HEAD.search(md_text)
    text = re.split(r"\n#+ ", md_text[m.end():])[0] if m else md_text
    head, lines = None, text.splitlines()
    for i, ln in enumerate(lines):
        if not ln.startswith("|"):
            head = None
            continue
        if _RULE_ROW.fullmatch(lines[i + 1] if i + 1 < len(lines) else ""):
            h = [c.lower() for c in _cells(ln)]
            head = h if any("evidence" in c or "event id" in c for c in h) else None
            continue
        cs = mdview.row_cells(ln, len(head) if head else 0)
        num = cs[0].strip("*").strip()
        if head is not None and num.isdigit():
            cell = next((c for hh, c in zip(head, cs) if "evidence" in hh or "event id" in hh),
                        None)
            if cell:
                out.setdefault(int(num), cell)
    return out


REF_MAX = 200


def evidence(f, cells, agent_n):
    """A finding's evidence, whole where DFIR's report holds the cell its
    cite was cut from (by the cite's own words), then cut near 400."""
    ev = f.get("evidence")
    if not isinstance(ev, str) or not ev:
        return
    whole = cells.get(agent_n) if agent_n is not None else None
    upstream = False
    if agent_n is not None:
        if whole and " ".join(whole.split()).startswith(ev):
            ev = whole
        else:
            upstream = len(ev) >= REF_MAX
    f["evidence"], cut = clip(ev, cut=upstream)
    if cut:
        f["evidence_cut"] = True


TITLE_MAX = 80
_SENTENCE = re.compile(r"^(.+?[.!?])(?=\s|$)")
_BREAKS = (" - ", " — ", " – ", "; ", ": ", ", ", " (")


def short_title(text, whole=False):
    """A finding's title from DFIR's words: its first sentence when short;
    else up to its first break (a dash, a semicolon, a colon, a comma, a
    bracket) within TITLE_MAX; else cut at a word's end with "…". whole (a
    live run): the first sentence, never cut."""
    t = " ".join(re.sub(r"\*\*|`", "", text).split())
    m = _SENTENCE.match(t)
    first = m.group(1) if m else t
    if len(first) <= TITLE_MAX or whole:
        return first
    for brk in _BREAKS:
        i = first.find(brk, 20)
        if 0 < i <= TITLE_MAX:
            return first[:i]
    return clip(first, TITLE_MAX - 1, cut=True)[0]


def titled(f, whole=False):
    w = f.get("what")
    if isinstance(w, str) and w:
        t = short_title(w, whole)
        if t != w:
            f["what"], f["observed"] = t, w


def rule_from(path, rule_id):
    """{query, language, file} from Detection's own rule file (a Kibana rule
    export: .json, or .ndjson's first line) when it is the rule rule_id
    names; None otherwise."""
    try:
        text = Path(path).read_text(encoding="utf-8")
        d = json.loads(text.splitlines()[0] if str(path).endswith(".ndjson") else text)
    except (OSError, ValueError, IndexError):
        return None
    if not (isinstance(d, dict) and rule_id and d.get("rule_id") == rule_id
            and isinstance(d.get("query"), str)):
        return None
    return {"query": d["query"], "language": d.get("language"), "file": Path(path).name}
