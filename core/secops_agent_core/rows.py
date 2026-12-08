"""Rows, not text.

A reader that returns Rows keeps the values apart from the words
code adds. Data and rendering only: what a model is shown (the
fence, the swap, the ledger) is the agent's, through the values
hook of render_row.

  Row(section, form, cols, marks)
  Mark(kind, form, cols, need, sep)

- form: the line's shape as code writes it, a str.format template
  over cols. Code text.
- cols: the values by column, as the reader made them.
- marks: made only by code, from the record. A Mark renders after
  its row as sep + its form; sep is two spaces unless the reader
  joins it to the mark before ("; "), or the mark shows nothing
  (sep "", form ""). need: what a report must name for it.
  No code path makes a Mark from text.
- section: the heading the row sits under, code-made."""
from dataclasses import dataclass, field
from string import Formatter

from .cuts import left_out

__all__ = ["Row", "Mark", "render_row", "render", "uniq_sorted",
           "capped", "fields"]


def fields(form):
    """The column names a form uses, in order."""
    return [f for _, f, _, _ in Formatter().parse(form) if f]


def _check(form, cols, what):
    missing = set(fields(form)) - set(cols)
    if missing:
        raise ValueError(f"{what}: form names {sorted(missing)}, "
                         "not in its cols")


@dataclass(frozen=True)
class Mark:
    kind: str
    form: str
    cols: dict = field(default_factory=dict)
    need: tuple = ()
    sep: str = "  "

    def __post_init__(self):
        if not isinstance(self.sep, str):
            raise TypeError("a mark's sep is text code wrote")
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


def _as_given(cols, section):
    return cols


def render_row(row, values=None):
    """One row's text: its form over its values, then each mark's
    sep and form. values(cols, section) gives the values shown
    (the agent's swap and fence); None shows them as given."""
    vals = values or _as_given
    text = row.form.format(**vals(row.cols, row.section))
    for m in row.marks:
        text += m.sep + m.form.format(**vals(m.cols, row.section))
    return text


def render(rows, values=None):
    """The text of rows, one line each."""
    return "\n".join(render_row(r, values) for r in rows)


def _hash(self):
    if isinstance(self, Row):
        return hash(("Row", render_row(self)))
    return hash(("Mark", self.form.format(**self.cols)))


def _lt(self, other):
    """Rows sort by their text, as the lines they replace did."""
    return render_row(self) < render_row(other)


Row.__hash__ = _hash
Mark.__hash__ = _hash
Row.__lt__ = _lt


def uniq_sorted(rows):
    """Rows by their text, once each, sorted (sorted(set(lines)))."""
    by = {}
    for r in rows:
        by.setdefault(render_row(r), r)
    return [by[k] for k in sorted(by)]


def capped(rows, cap, how="", section=None):
    """cuts.capped for rows: rows[:cap], and the left-out line as a
    row of code text when it cut any. Its section is the first
    row's, unless one is given."""
    rows = list(rows)
    note = left_out(min(cap, len(rows)), len(rows), how)
    if not note:
        return rows[:cap]
    sec = section if section is not None else rows[0].section
    form = note.replace("{", "{{").replace("}", "}}")
    return rows[:cap] + [Row(sec, form)]
