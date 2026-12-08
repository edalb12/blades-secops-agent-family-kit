"""Rows, not text."""
import json
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from string import Formatter
from typing import NamedTuple

FENCE = True

TIME = re.compile(r"(?:\d{4}-\d{2}-\d{2})?(?:[T ]?\d{2}:\d{2}(?::\d{2}"
                  r"(?:\.\d+)?)?)?(?:Z|[+-]\d{2}:?\d{2})?")
INT = re.compile(r"-?\d+|0x[0-9a-fA-F]+")
IPV4 = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")
LOGON_TYPE = re.compile(r"3|10")
ANY = None

CODE_MADE = {
    "*": {
        "time": ("a time as code read it; bare only in time format", TIME),
        "time_last": ("the last time; bare only in time format", TIME),
        "event_id": ("the event's numeric ID", INT),
        "count": ("a count code made", INT),
        "index": ("a number code gave the line", INT),
    },
    "Accounts not made": {}, "Aimed text": {}, "Authentication": {},
    "Coverage digest": {}, "Decoded PowerShell": {}, "Defense evasion": {},
    "Detections": {}, "Elastic search": {}, "Hives": {}, "Hunt": {},
    "IP reputation": {}, "Implant commands": {}, "Log clearing": {},
    "PCA": {}, "Ransomware": {}, "Repaired logs": {}, "Run keys": {},
    "Services": {}, "Staging": {}, "Typed": {}, "Case context": {},
    "Outbound RDP": {}, "Proxy execution": {}, "Task actions": {}, "Remote commands": {},
    "Audit policy": {"gone": ("success/failure: code's words", ANY)},
    "Defender": {"what": ("DEF_IDS: code's name for the event ID", ANY)},
    "DNS lookups": {"day": ("the date part code cut", TIME),
                    "fails": ("DNS_STATUS: code's words", ANY)},
    "Elastic alerts": {"bb": ("code's building-block word", ANY)},
    "Evidence coverage": {},
    "Firewall": {"verb": ("added/changed: code's word", ANY),
                 "way": ("the direction from code's table", ANY),
                 "on": ("enabled/disabled: code's word", ANY)},
    "Proxy DLL": {"bin": ("mark_proxy.PROXIES: code's closed set", ANY)},
    "Memory": {"role": ("the role from code's table", ANY),
               "boot": ("a time code formatted", TIME),
               "pid": ("a process ID", INT)},
    "Scheduled tasks": {"then": ("code's words for what followed", ANY)},
    "UAC bypass": {"bin": ("uac_bypass.AUTO_ELEVATE: code's closed set", ANY),
                   "levels": ("uac_bypass.NAMES: code's words", ANY),
                   "removed": ("code's words, or empty", ANY)},
    "Remote logons": {"lt": ("the logon type, a closed set", LOGON_TYPE),
                      "lt_name": ("LOGON_TYPES: code's name", ANY),
                      "ip": ("an address, IPv4 format", IPV4)},
    "Routine": {"what": ("AGENTS: code's description", ANY),
                "why": ("code's reason", ANY)},
    "ATT&CK": {"*": ("the pinned ATT&CK file, not evidence", ANY)},
}


CAPS = {
    "Detections": {"event_data": (400, "triage._brief")},
    "Decoded PowerShell": {"text": (350, "psdecode._ps_lines")},
}


def _capped(x, caps):
    """x with its capped columns fenced at their own caps, at any
    depth (a Data block's list of dicts)."""
    from secops_agent_core import guard
    if isinstance(x, dict):
        return {k: (guard.fence(v, caps[k][0]) if k in caps and isinstance(v, str)
                    else _capped(v, caps)) for k, v in x.items()}
    if isinstance(x, list):
        return [_capped(v, caps) for v in x]
    return x


def code_made(section, cols=None):
    """The code-made column names for section; with cols, only
    those whose value holds the column's format."""
    spec = {**CODE_MADE.get("*", {}), **CODE_MADE.get(section, {})}
    if cols is None:
        return set(spec)
    out = set()
    for k, v in cols.items():
        if k in spec:
            fmt = spec[k][1]
            if fmt is None or (not isinstance(v, str) or fmt.fullmatch(v)):
                out.add(k)
    return out


def _fields(form):
    return [f for _, f, _, _ in Formatter().parse(form) if f]


@dataclass(frozen=True)
class Mark:
    kind: str
    form: str
    cols: dict = field(default_factory=dict)
    need: tuple = ()

    def __post_init__(self):
        _check(self.form, self.cols, f"mark {self.kind}")


@dataclass(frozen=True)
class Row:
    section: str
    form: str
    cols: dict = field(default_factory=dict)
    marks: tuple = ()

    def __post_init__(self):
        _check(self.form, self.cols, f"row in {self.section}")
        if not all(isinstance(m, Mark) for m in self.marks):
            raise TypeError("a row's marks are Mark objects, made by code")


def _check(form, cols, what):
    missing = set(_fields(form)) - set(cols)
    if missing:
        raise ValueError(f"{what}: form names {sorted(missing)}, "
                         "not in its cols")


def _values(cols, section, fence, swap):
    out = {}
    for k, v in cols.items():
        if swap is not None and isinstance(v, str):
            v = swap(v)
        out[k] = v
    if fence:
        from secops_agent_core import guard
        made, caps = code_made(section, out), CAPS.get(section, {})
        caps = {k: v for k, v in caps.items() if k not in made}
        out = guard.fence_row(_capped(out, caps), form="all",
                              code_made=made | set(caps))
    return out


def render_row(row, fence=False, swap=None):
    """One row's text: its form over its (swapped, fenced) values,
    then each mark, code text, after two spaces."""
    text = row.form.format(**_values(row.cols, row.section, fence, swap))
    for m in row.marks:
        text += "  " + m.form.format(
            **_values(m.cols, row.section, fence, swap))
    return text


def _hash(self):
    return hash((type(self).__name__, render_row(self) if isinstance(
        self, Row) else self.form.format(**self.cols)))


def _lt(self, other):
    """Rows sort by their unfenced text, as the lines they were."""
    return render_row(self) < render_row(other)


Row.__hash__ = Mark.__hash__ = _hash
Row.__lt__ = _lt


@dataclass(frozen=True)
class HuntSection:
    """A mark module's section of the hunt (listed in
    agent/marks.py): head, code text; rows(src), its rows from the
    hunt's sources (src.events(*channels), src.fields, src.cut,
    src.scan()); cap, the most it shows; follows, the hunt section
    it comes after (chainsaw_hunt's part, without its "_");
    heads, when given, the head for the rows found (a
    heading that names a technique only when its rows are there)."""
    head: str
    rows: object
    cap: int
    follows: str = "admin_share"
    heads: object = None

    def text(self, attach, rows_of):
        """The section's text: its rows (rows_of(self)) attached
        under the head for them (attach(head, rows, cap))."""
        rows = rows_of(self)
        return attach(self.heads(rows) if self.heads else self.head,
                      rows, self.cap)


class Hit(NamedTuple):
    """One detection of the hunt, as a listed section reads it."""
    host: object
    channel: object
    record: object
    rule: object
    level: object


class HuntHits(NamedTuple):
    """The hunt's state and its detections, for the
    listed sections (src.hits()). state: "not run", "ran", or
    "failed" (Chainsaw failed on a source or the path was not there,
    so no row is "no rule hit"); hits: Hit rows in the hunt's order.
    A section may leave a row out or annotate it by them; it never
    ranks, weighs or gates on them."""
    state: str
    hits: tuple

    @classmethod
    def of(cls, state, dets):
        """From the hunt's detections as Chainsaw gives them; a
        source's hit with no Windows System block has its source
        as its channel."""
        out = []
        for d in dets:
            s = d
            for k in ("document", "data", "Event", "System"):
                s = s.get(k) if isinstance(s, dict) else None
            s = s if isinstance(s, dict) else {}
            out.append(Hit(s.get("Computer"),
                           s.get("Channel") or d.get("source"),
                           s.get("EventRecordID"), d.get("name"),
                           d.get("level")))
        return cls(state, tuple(out))


def uniq_sorted(rows):
    """Rows by their unfenced text, once each, sorted as the
    builders sorted their lines (sorted(set(lines)))."""
    by = {}
    for r in rows:
        by.setdefault(render_row(r), r)
    return [by[k] for k in sorted(by)]


def unmarkable(v):
    """A value as the checks read it: '<-' in evidence can never
    read as a mark's arrow."""
    return v.replace("<-", "< -") if isinstance(v, str) else v


def render_for_checks(row, swap=None):
    """A marked row as the mark checks read it: the model's text
    (swapped as the door swaps), every value unmarkable."""
    def vals(cols):
        out = _values(cols, row.section, False, swap)
        return {k: unmarkable(v) for k, v in out.items()}
    text = row.form.format(**vals(row.cols))
    for m in row.marks:
        text += "  " + m.form.format(**vals(m.cols))
    return text


def render(rows, fence=False, swap=None, no_marks=False):
    """The model's text for rows, one line each. no_marks: the
    no-marks control (rows rendered without their marks)."""
    out = []
    for r in rows:
        if no_marks and r.marks:
            r = Row(r.section, r.form, r.cols, ())
        out.append(render_row(r, fence=fence, swap=swap))
    return "\n".join(out)


@dataclass(frozen=True)
class TextBlock:
    """Text from a builder not yet on rows (the core's readers,
    disk.py, memory.py): kept whole; its marks are still read
    from text."""
    text: str


NO_MARKS = False
ARROW = re.compile(r"\s<- \S")
DROPPED = "\0B.7 no-marks: a row of code's findings\0"

_shown = []


@contextmanager
def collecting():
    """What builders show while this is open: Rows (by show) and
    TextBlocks (by note_text), in order."""
    got = []
    _shown.append(got)
    try:
        yield got
    finally:
        _shown.pop()


def show(rows, cap=None, how=""):
    """The lines the model is shown for rows: each rendered (fence
    off), at most cap of them and the core's left-out line
    when the cap cut any (cuts.capped). The rows shown, and only
    those, are noted for the ledger."""
    rows = list(rows)
    keep = rows if cap is None else rows[:cap]
    def dropped(r):
        return NO_MARKS and bool(r.marks or ARROW.search(r.form))
    if _shown:
        _shown[-1].extend(r for r in keep if not dropped(r))
    import door
    lines = [DROPPED if dropped(r) else
             render_row(r, fence=FENCE, swap=door.swap) for r in keep]
    if cap is not None:
        from secops_agent_core.cuts import left_out
        note = left_out(min(cap, len(rows)), len(rows), how)
        if note:
            lines.append(note)
    return lines


@dataclass(frozen=True)
class Data:
    """A JSON value a tool shows (get_detections, attack_lookup):
    no marks; fenced as a whole row (fence_row)."""
    section: str
    data: object

    __hash__ = object.__hash__


def unfenced(x):
    """A tool argument the model copied from fenced text, without
    the fence's marks (strings at any depth)."""
    if isinstance(x, str):
        return x.replace("«", "").replace("»", "")
    if isinstance(x, (list, tuple)):
        return type(x)(unfenced(v) for v in x)
    if isinstance(x, dict):
        return {k: unfenced(v) for k, v in x.items()}
    return x


def fence_data(d):
    """A Data block's value as the model is shown it: the door's
    swap, then fence_row on every string not code-made."""
    import door
    from secops_agent_core import guard
    if "*" in CODE_MADE.get(d.section, {}):
        return d.data
    caps = CAPS.get(d.section, {})
    return guard.fence_row({"v": _capped(door.swap(d.data), caps)}, form="all",
                           code_made=set(CODE_MADE.get(d.section, {})) | set(caps))["v"]


def show_data(section, obj):
    """obj as the model is shown it, in a tool's JSON: fenced
    (fence_data); noted for the ledger."""
    d = Data(section, obj)
    if _shown:
        _shown[-1].append(d)
    return fence_data(d) if FENCE else obj


def note_text(text):
    """A text block a builder shows that is not on rows yet."""
    if _shown and text:
        _shown[-1].append(TextBlock(text))
    return text


@dataclass(frozen=True)
class Call:
    call_id: object
    tool: str
    rows: tuple
    texts: tuple = ()
    output: object = None


class Ledger:
    """Every tool call's rows, in call order."""

    def __init__(self):
        self.calls = []

    def add(self, call_id, tool, rows, texts=(), output=None):
        rows = tuple(rows)
        if not all(isinstance(r, Row) for r in rows):
            raise TypeError("a ledger holds Row objects")
        self.calls.append(Call(call_id, tool, rows, tuple(texts), output))
        return rows

    def rows(self, tool=None):
        for c in self.calls:
            if tool is None or c.tool == tool:
                yield from c.rows

    def marks(self, kind=None):
        """(row, mark) for every mark, or only those of kind."""
        for r in self.rows():
            for m in r.marks:
                if kind is None or m.kind == kind:
                    yield r, m

    def write(self, path, swap=None):
        """ledger.jsonl: one line a row, and one a text block, their
        values through swap (the door's real to lab), never fenced
        (the fence is for the model)."""
        def lab(cols, section):
            return _values(cols, section, False, swap)
        with open(Path(path), "w") as f:
            for c in self.calls:
                for r in c.rows:
                    f.write(json.dumps({
                        "call": c.call_id, "tool": c.tool,
                        "section": r.section, "form": r.form,
                        "cols": lab(r.cols, r.section),
                        "marks": [{"kind": m.kind, "form": m.form,
                                   "cols": lab(m.cols, r.section),
                                   "need": list(m.need)}
                                  for m in r.marks]},
                        ensure_ascii=False, default=str) + "\n")
                for x in c.texts:
                    f.write(json.dumps({
                        "call": c.call_id, "tool": c.tool,
                        "text": swap(x) if swap else x},
                        ensure_ascii=False, default=str) + "\n")
