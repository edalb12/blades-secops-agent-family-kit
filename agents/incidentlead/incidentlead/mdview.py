"""DFIR's report.md, quoted word for word in HTML."""
import html
import re

E = html.escape
SECTIONS = (r"scope|summary|(?:key )?findings|att&ck[\w \-()]*"
            r"|gaps[\w &,\-]*|(?:recommended )?next steps"
            r"|recommendations[\w ()\-]*")
BOLD_HEAD = re.compile(rf"(?i)^\s*\*\*\s*((?:\d+[.)]\s*)?(?:{SECTIONS}))\s*:?\s*\*\*\s*:?\s*$")
HASH_HEAD = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
SEP = re.compile(r"^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$")
RULE = re.compile(r"^\s{0,3}([-*_])(\s*\1){2,}\s*$")
ITEM = re.compile(r"^(\s*)([-*+]|\d+[.)])\s+(.*)$")
CODE = re.compile(r"`([^`]+)`")
BOLD = re.compile(r"\*\*(?=\S)(.+?)(?<=\S)\*\*")
ITAL = re.compile(r"(?<![\w*])\*(?=[^\s*])(.+?)(?<=[^\s*])\*(?![\w*])")
ESC = re.compile(r"\\([\\`*_{}\[\]()#+\-.!|<>])")
ITAL_U = re.compile(r"(?<![\w\\])_(?=[^\s_])(.+?)(?<=[^\s_])_(?![\w])")
FENCE = re.compile("[\u00ab\u00bb]")
SLOT = re.compile("\x00(\\d+)\x00")


def heading(line):
    """(level, name) for a heading line, else None. DFIR's bold section
    line counts as level 2, as DFIR's export.py reads it."""
    m = BOLD_HEAD.match(line)
    if m:
        return 2, m.group(1).strip()
    m = HASH_HEAD.match(line)
    if m:
        return len(m.group(1)), m.group(2)
    return None


def sections(text):
    """[(name or None, [lines])]: the text cut where each heading starts.
    The heading line is the block's first line. Text before the first
    heading is a block named None. Every line is in exactly one block."""
    out = [(None, [])]
    for line in text.replace("\r\n", "\n").split("\n"):
        h = heading(line)
        if h and h[0] <= 2:
            out.append((h[1], [line]))
        else:
            out[-1][1].append(line)
    return [b for b in out if b[0] is not None or any(x.strip() for x in b[1])]


class Raw(str):
    """A cell IncidentLead made as HTML already (marked "il"): drawn as it is,
    never escaped again and never read as DFIR's Markdown."""


def inline(s):
    """One line's text, escaped, with code, bold and italic marked up. Bold
    and italic may run across a code span;
    the fences « » DFIR puts around evidence values are not drawn."""
    s = FENCE.sub("", s)
    codes = []

    def keep(m):
        codes.append(m.group(1))
        return f"\x00{len(codes) - 1}\x00"
    t = _marks(CODE.sub(keep, s))
    return SLOT.sub(lambda m: f"<code>{E(codes[int(m.group(1))])}</code>", t)


def _marks(s):
    t = E(s, quote=False)
    t = BOLD.sub(r"<b>\1</b>", t)
    t = ITAL.sub(r"<i>\1</i>", t)
    t = ITAL_U.sub(r"<i>\1</i>", t)
    return ESC.sub(r"\1", t)


TICKS = re.compile(r"`+")


def _splits(s):
    """Positions of the | that end a cell: not escaped and not inside a
    code span (a piped command line DFIR writes as code).
    A run of backticks opens a span closed by the next run of the same
    length; one with no such run is a literal backtick."""
    out, i = [], 0
    while i < len(s):
        ch = s[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            run = TICKS.match(s, i).group()
            close = next((m for m in TICKS.finditer(s, i + len(run))
                          if m.group() == run), None)
            i = close.end() if close else i + len(run)
            continue
        if ch == "|":
            out.append(i)
        i += 1
    return out


def cells(line):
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


def row_cells(line, width):
    """A body row's cells (cells). Where the code-span split leaves the
    row short of its header's width and the plain split fits it exactly,
    the plain split: a lone backtick in one cell ("it`s") would otherwise
    pair with a later code span and take the | between them. The same
    rule as DFIR's dfir_reply._row_cells, so the two
    readers of one table agree."""
    cs = cells(line)
    if width and len(cs) < width:
        plain = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(plain) == width:
            return plain
    return cs


def is_table_start(lines, i):
    return (lines[i].lstrip().startswith("|") and i + 1 < len(lines)
            and SEP.match(lines[i + 1]) is not None)


def table_rows(lines, i):
    """(header cells, [row cells], index after the table) for a table
    starting at line i. A row with more cells than the header (an
    unescaped | inside a cell) is fitted back to the header's width."""
    head, j, rows = cells(lines[i]), i + 2, []
    while j < len(lines) and lines[j].lstrip().startswith("|"):
        rows.append(row_cells(lines[j], len(head)))
        j += 1
    return head, fit(head, rows), j


def fit(head, rows):
    """Rows with extra cells, rejoined with " | " into the table's one
    long column (the column whose well-formed rows hold the longest token
    over LONG: a command line or a path), the cells before and after it
    kept in place. Measured, never read; nothing is dropped. With no such
    column a row is left as it is."""
    n = len(head)
    if all(len(r) <= n for r in rows):
        return rows
    good = [r for r in rows if len(r) == n]
    longest = [max([len(t) for r in good for t in r[c].split()] or [0]) for c in range(n)]
    into = longest.index(max(longest)) if longest and max(longest) > LONG else None
    if into is None:
        return rows
    out = []
    for r in rows:
        extra = len(r) - n
        out.append(r if extra <= 0 else
                   r[:into] + [" | ".join(r[into:into + extra + 1])] + r[into + extra + 1:])
    return out


def widths(head, rows):
    """Each column's share of the width in whole percent, from its longest
    cell (capped), so a page lays the table out the same way every time."""
    n = len(head)
    longest = [max([len(head[i])] + [len(r[i]) for r in rows if i < len(r)]) for i in range(n)]
    w = [min(x, 60) + 4 for x in longest]
    out = [max(4, 100 * x // sum(w)) for x in w]
    while sum(out) > 100:
        out[out.index(max(out))] -= 1
    return out


LONG = 30


def long_columns(head, rows):
    """{column} whose cells hold a token over LONG characters (a command
    line, a path, a hash): measured, never read."""
    return {i for i in range(len(head))
            if any(len(t) > LONG for r in rows if i < len(r) for t in r[i].split())}


EXTRA_W = 13


def unfilled(head, rows):
    """The positions of header columns that no row fills (no cell there, or
    only empty ones), when there are rows; measured, never read."""
    if not rows:
        return []
    return [i for i in range(len(head))
            if not any(i < len(r) and r[i].strip() for r in rows)]


def table_html(head, rows, cls="md", extra=None, fill=None):
    """DFIR's table, cells as written. extra: (label, [cell HTML per row]),
    an IncidentLead column at the right, marked "il" (not DFIR's words).
    A column no row fills is not drawn; its header word stays, in a note
    under the table. fill(head, rows) ->
    (head, rows): IncidentLead's cells for empty ones (pirtech), as Raw."""
    if fill:
        head, rows = fill(head, rows)
    gone = unfilled(head, rows)
    note = ""
    if gone:
        note = ("<p class=\"mute\"><span class=\"il\">A column no row fills, not drawn:"
                "</span> " + ", ".join(inline(head[i]) for i in gone) + "</p>")
        head = [c for i, c in enumerate(head) if i not in gone]
        rows = [[c for i, c in enumerate(r) if i not in gone] for r in rows]
    ws = widths(head, rows)
    if extra:
        ws = [max(3, w * (100 - EXTRA_W) // 100) for w in ws]
    th = "".join(f"<th width=\"{w}%\">{inline(c)}</th>" for c, w in zip(head, ws, strict=True))
    if extra:
        th += f"<th class=\"il\" width=\"{EXTRA_W}%\">{E(extra[0])}</th>"
    wide = long_columns(head, rows)
    body = "".join("<tr>" + "".join(
        f"<td class=\"{'ev mono' if i in wide else 'cell'}\""
        f"{f' width=\"{ws[i]}%\"' if i < len(ws) else ''}>{_cell(c)}</td>"
        for i, c in enumerate(r))
        + (f"<td class=\"il\" width=\"{EXTRA_W}%\">{extra[1][k]}</td>" if extra else "")
        + "</tr>" for k, r in enumerate(rows))
    return (f"<table class=\"{cls}\" repeat=\"1\"><thead><tr>{th}</tr></thead>"
            f"<tbody>{body}</tbody></table>{note}")


def _cell(c):
    return c if isinstance(c, Raw) else inline(c)


def first_table(lines):
    """(start, header, rows, end) of the block's first table, or None."""
    for i in range(len(lines)):
        if is_table_start(lines, i):
            head, rows, j = table_rows(lines, i)
            return i, head, rows, j
    return None


def lists(items):
    """Runs of list items: numbered items in an <ol> that shows DFIR's own
    number as written and no bullet; the others in a <ul>."""
    out, k = [], 0
    while k < len(items):
        j = k
        while j < len(items) and items[j][0] == items[k][0]:
            j += 1
        tag = "ol" if items[k][0] else "ul"
        out.append(f"<{tag} class=\"md\">" + "".join(h for _, h in items[k:j]) + f"</{tag}>")
        k = j
    return "".join(out)


def render(lines, *, drop_rows=None, level_base=3, extra=None, fill=None):
    """The lines as HTML. drop_rows: {row position (1-based)} of the
    block's first table to leave out (shown elsewhere by the caller).
    extra: (label, fn(row position) -> cell HTML), an IncidentLead column
    on the block's first table."""
    out, para, items = [], [], []
    first = first_table(lines)

    def flush():
        if para:
            out.append("<p>" + "<br>".join(inline(x.strip()) for x in para) + "</p>")
            para.clear()
        if items:
            out.append(lists(items))
            items.clear()

    i = 0
    while i < len(lines):
        line = lines[i]
        h = heading(line)
        if is_table_start(lines, i):
            flush()
            head, rows, j = table_rows(lines, i)
            pos = list(range(1, len(rows) + 1))
            is_first = first and i == first[0]
            if is_first and drop_rows:
                pos = [k for k in pos if k not in drop_rows]
                rows = [rows[k - 1] for k in pos]
            col = (extra[0], [extra[1](k) for k in pos]) if is_first and extra else None
            out.append(f"<div class=\"wrap\">{table_html(head, rows, extra=col, fill=fill)}</div>")
            i = j
            continue
        if h:
            flush()
            lvl = min(6, level_base + h[0] - 1)
            out.append(f"<h{lvl} class=\"md\">{inline(h[1])}</h{lvl}>")
        elif not line.strip():
            flush()
        elif RULE.match(line):
            flush()
            out.append("<hr>")
        elif ITEM.match(line):
            if para:
                out.append("<p>" + "<br>".join(inline(x.strip()) for x in para) + "</p>")
                para.clear()
            ind, mark, text = ITEM.match(line).groups()
            num = "" if mark in "-*+" else f"<span class=\"n\">{E(mark)}</span> "
            depth = min(3, len(ind.expandtabs(4)) // 2)
            items.append((bool(num), f"<li class=\"d{depth}\">{num}{inline(text)}</li>"))
        else:
            if items:
                flush()
            para.append(line)
        i += 1
    flush()
    return "\n".join(out)
