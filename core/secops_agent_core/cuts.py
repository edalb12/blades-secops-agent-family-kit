"""What a capped list left out, in one form for every tool."""


__all__ = ["left_out", "capped", "note_lines"]


def left_out(shown, total, how=""):
    """'(showing 40 of 213; 173 more not shown: <how>)', or ''
    when nothing was cut. `how` names the tool call or filter
    that shows the rest, where one exists."""
    shown, total = int(shown), int(total)
    if total <= shown:
        return ""
    tail = f": {how}" if how else ""
    return (f"(showing {shown} of {total}; {total - shown} more "
            f"not shown{tail})")


def note_lines(shown, total, how=""):
    """The left-out line as a list: [] when nothing was cut, so
    a caller adds it with no branch of its own."""
    note = left_out(shown, total, how)
    return [note] if note else []


def capped(rows, cap, how=""):
    """rows[:cap], plus the left-out line when it cut any."""
    rows = list(rows)
    note = left_out(min(cap, len(rows)), len(rows), how)
    return rows[:cap] + ([note] if note else [])
