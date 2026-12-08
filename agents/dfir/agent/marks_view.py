"""The text the mark checks read: marks
from the run's ledger, never marks found in text a row shows."""
import door
import mark_need
import rows as R

NEEDS = {}
SHOWN = {}
KINDS = {}


def shown(line):
    """The fenced text of a view line, for a prompt; the line itself
    when it is a text block's."""
    return SHOWN.get(line, line)


def _cut(line):
    """The form the Clean ask cuts a marked line to (_marked_lines)."""
    return " ".join(line.split())[:220]


def call_marks(c, need=None, short=None):
    """One ledger call's lines for the mark checks, in the order the
    tool showed them: its rows with a mark (render_for_checks), and
    the lines of its text blocks (tools not yet on rows, read as
    text: named known failures). Nothing else of its output."""
    out, pos, lines = str(c.output or ""), 0, []
    spans = []
    for x in c.texts:
        x = door.swap(x)
        i = out.find(x)
        if i >= 0:
            spans.append((i, i + len(x)))

    def text_lines(a, b):
        for lo, hi in spans:
            lo, hi = max(a, lo), min(b, hi)
            if lo < hi:
                lines.extend(x for x in out[lo:hi].split("\n") if x)
    for r in c.rows:
        shown = R.render_row(r, fence=R.FENCE, swap=door.swap)
        i = out.find(shown, pos)
        if i < 0:
            continue
        text_lines(pos, i)
        if r.marks:
            line = R.render_for_checks(r, swap=door.swap)
            lines.append(line)
            KINDS[line] = tuple(m.kind for m in r.marks)
            SHOWN[line], SHOWN[_cut(line)] = shown, _cut(shown)
            if short is not None:
                SHOWN[short(line)] = short(shown)
            if need is not None:
                got = need(r, r.marks[0])
                NEEDS[line] = got
                if short is not None:
                    NEEDS[short(line)] = got
        pos = i + len(shown)
    text_lines(pos, len(out))
    return lines


def view(messages, led, T=None):
    """What the mark checks read: for each tool result in
    messages, the marks the ledger holds for the call that made it,
    never marks found in text a row shows. A result no call made
    gives nothing."""
    by_out = {str(c.output): c for c in led.calls}
    lines = []
    for m in messages:
        if isinstance(m, dict) and m.get("role") == "tool":
            c = by_out.get(str(m.get("content", "")))
            if c is not None:
                lines += call_marks(
                    c, (lambda r, m: mark_need.need(r, m, T)) if T else None,
                    T._short if T else None)
    return "\n".join(lines)
