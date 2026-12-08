"""The DFIR reply's pieces (body format secops-dfir-report). This
module holds the cite: the report's Evidence cell as text, with a
`resolved` flag that code alone sets."""
import json
import re
from pathlib import Path

REF_MAX = 200
_TIME = re.compile(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?Z?")
_SPLIT = re.compile(r"[\s,;|()\[\]{}\"'`*<>]+")
_PLAIN = re.compile(r"\d{4}-\d\d-\d\d|\d\d:\d\d(?::\d\d)?|T\d{4}(?:\.\d{3})?")


def _times(s):
    """Every full time in s, as 'YYYY-MM-DD HH:MM:SS' (T or space, a
    fraction and a trailing Z ignored)."""
    return {m.group()[:10] + " " + m.group()[11:19] for m in _TIME.finditer(s)}


def _tokens(cell):
    out = set()
    for t in _SPLIT.split(cell):
        t = t.strip(".,;:!?-")
        if len(t) < 6 or _PLAIN.fullmatch(t) or _TIME.fullmatch(t):
            continue
        if re.search(r"[0-9\\/_=:.]", t):
            out.add(t)
    return out


def resolved(cell, tools):
    """True when a full time or a distinctive token of the cell is in
    the tool output. A token must stand alone there: not inside a
    longer word."""
    if not cell or not tools:
        return False
    if _times(cell) & _times(tools):
        return True
    return any(re.search(r"(?<!\w)" + re.escape(t) + r"(?!\w)", tools)
               for t in _tokens(cell))


def cite(cell, tools):
    """One cite from one Evidence cell."""
    ref = re.sub(r"\s+", " ", cell).strip()[:REF_MAX]
    return {"kind": "text", "ref": ref, "resolved": resolved(cell, tools)}


_TICKS = re.compile(r"`+")


def _splits(s):
    """Positions of the | that end a cell: not escaped and not inside a
    code span (a piped command line written as code). A
    run of backticks opens a span closed by the next run of the same
    length; one with no such run is a plain character. The same rule as
    IncidentLead's mdview.cells (demo/findings-pipe)."""
    out, i = [], 0
    while i < len(s):
        ch = s[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            run = _TICKS.match(s, i).group()
            close = next((m for m in _TICKS.finditer(s, i + len(run))
                          if m.group() == run), None)
            i = close.end() if close else i + len(run)
            continue
        if ch == "|":
            out.append(i)
        i += 1
    return out


def _cells(line):
    """A table row's cells, split on a | that is not escaped and not
    inside a code span; each cell word for word, stripped."""
    s = line.strip()
    cuts = _splits(s)
    if cuts and cuts[0] == 0:
        s, cuts = s[1:], [c - 1 for c in cuts[1:]]
    if cuts and cuts[-1] == len(s) - 1:
        s, cuts = s[:-1], cuts[:-1]
    edges = [-1, *cuts, len(s)]
    return [s[a + 1:b].strip() for a, b in zip(edges, edges[1:])]


def _row_cells(line, width):
    """A body row's cells (_cells). Where the code-span split leaves the
    row short of its header and the plain split fits it exactly, the
    plain split: a lone backtick in one cell ("it`s") would otherwise
    pair with a later code span and take the | between them (the replay
    of 16658 stored reports)."""
    cs = _cells(line)
    if width and len(cs) < width:
        plain = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(plain) == width:
            return plain
    return cs


def finding_rows(report):
    """[(n, [(header, cell)])] for each numbered row of a table that
    has an Evidence column (or an Event ID one): the Findings section
    when the report has one, else the whole report. Headers are
    lower-cased; a cell short of its header is left out."""
    m = re.search(r"^#+ .*findings.*$", report, re.M | re.I)
    text = re.split(r"\n#+ ", report[m.end():])[0] if m else report
    out, head, lines = [], None, text.splitlines()
    for i, ln in enumerate(lines):
        if not ln.startswith("|"):
            head = None
            continue
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if re.fullmatch(r"\|[\s:|-]+\|?\s*", nxt):
            h = [c.lower() for c in _cells(ln)]
            head = h if _findings_head(h) else None
            continue
        cs = _row_cells(ln, len(head) if head else 0)
        num = re.fullmatch(r"\*{0,2}\s*(\d+)\s*\*{0,2}", cs[0])
        if head is not None and num:
            out.append((int(num.group(1)), list(zip(head, cs))))
    return out or list_rows(report)


_LIST_HEAD = re.compile(r"^(?:#+\s*|\*\*)\s*findings\b.*$", re.M | re.I)
_NEXT_HEAD = re.compile(r"^(?:#+\s|\*\*[^*\n]+\*\*\s*$)", re.M)
_ITEM = re.compile(r"^(\d+)\.\s+(.*)$")
_LABEL = re.compile(r"^\s+[-*]\s+\*\*([^*:]+?):?\*\*:?\s*(.*)$")


def list_rows(report):
    """[(n, [(header, cell)])] for findings written as a numbered list:
    each item, its title as the `finding` column and each labelled
    sub-bullet (**Evidence:**, **Confidence:**, **ATT&CK:** ...) as a
    column, an unlabelled deeper line joining the bullet above it.
    Only the Findings section (a '#' or bold heading) is read; an item
    with no labelled bullet is not a row."""
    m = _LIST_HEAD.search(report)
    if not m:
        return []
    text = report[m.end():]
    end = _NEXT_HEAD.search(text)
    text = text[:end.start()] if end else text
    out, cur = [], None
    for ln in text.splitlines():
        it = _ITEM.match(ln)
        if it:
            cur = (int(it.group(1)), [("finding", _bare(it.group(2)))])
            out.append(cur)
            continue
        lb = _LABEL.match(ln)
        if cur is not None and lb:
            cur[1].append((lb.group(1).strip().lower(), lb.group(2).strip()))
        elif cur is not None and ln.strip() and len(cur[1]) > 1 and ln[:1].isspace():
            h, c = cur[1][-1]
            cur[1][-1] = (h, (c + " " + ln.strip()).strip())
    return [(n, row) for n, row in out if len(row) > 1]


def _bare(title):
    """An item's title without its bold marks and trailing spaces."""
    return re.sub(r"\*\*", "", title).strip()


def _findings_head(h):
    """A findings table's header: an Evidence or Event ID column."""
    return any("evidence" in c or "event id" in c for c in h)


def cite_cell(row):
    """The cell a row's cite is made from: its first Evidence (or Event
    ID) cell; None when it has none."""
    return next((c for h, c in row if "evidence" in h or "event id" in h), None)


def evidence_cells(report):
    """[(n, cell)]: each such row's cite cell (cite_cell)."""
    out = []
    for n, row in finding_rows(report):
        cell = cite_cell(row)
        if cell is not None:
            out.append((n, cell))
    return out


def finding_cites(report, tools):
    """[(n, [cite])]: one cite per row with a non-empty cell; a row
    with an empty cell is kept with [], never dropped."""
    return [(n, [cite(c, tools)] if c.strip() else [])
            for n, c in evidence_cells(report)]


def tool_text(run_dir):
    """The tool output of the run folder's latest run, as one text."""
    es = [json.loads(ln) for ln in
          (Path(run_dir) / "agent-log.jsonl").read_text().splitlines() if ln.strip()]
    start = max(i for i, e in enumerate(es) if e["kind"] == "start")
    return "\n".join(str(e.get("result", "")) for e in es[start:]
                     if e["kind"] == "tool_call")
