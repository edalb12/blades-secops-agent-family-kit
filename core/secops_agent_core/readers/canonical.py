"""What every reader's canonical event builder shares."""
import hashlib
import json
import re
import sys

from ..event import Identity, Problem
from ..event.event import build_own

_CLOCK = re.compile(r"\d\d:\d\d:\d\d(?:\.(\d+))?")
_PRECISION = {0: "second", 3: "millisecond", 6: "microsecond", 7: "100ns"}


def collapse(text):
    """White space collapsed, as every old `cmd` is (the event keeps the
    text as spelled)."""
    return " ".join(text.split())


def precision_of(text):
    """The precision a source's own time text carries, by its digits
    (second, millisecond, microsecond, 100ns), or None."""
    m = _CLOCK.search(text) if isinstance(text, str) else None
    return _PRECISION.get(len(m.group(1) or "") if m else -1)


def account_text(ident):
    if ident is None:
        return ""
    return f"{ident.realm}\\{ident.name}" if ident.realm else ident.name or ""


def content_ref(prefix, record):
    """A reference for a record that carries no identity of its own:
    its content's digest."""
    blob = json.dumps(record, sort_keys=True, default=str,
                      separators=(",", ":"))
    return f"{prefix}:sha256:{hashlib.sha256(blob.encode()).hexdigest()}"


class Tally:
    """What one mapping's events came to (the coverage count): events,
    problem records, events that are `other` and how many of those
    because the action was missing, and the fields left out by field
    and code."""

    def __init__(self):
        self.events = self.problems = self.other = 0
        self.counts = {}
        self.invalid = {}

    @property
    def missing_action(self):
        return self.counts.get("missing_action", 0)

    def note(self, ev):
        if isinstance(ev, Problem):
            self.problems += 1
        else:
            self.events += 1
            self.other += ev.get("secops.action") == "other"
        for field, code in ev.invalid:
            k = f"{field}:{code}"
            self.invalid[k] = self.invalid.get(k, 0) + 1

    def row(self, name):
        return {"mapping": name, "events": self.events,
                "problems": self.problems, "other": self.other,
                "other_missing_action": self.missing_action,
                "invalid": dict(sorted(self.invalid.items()))}


class Coverage:
    """The coverage count of a read: one Tally per mapping. Hand
    `coverage.mapping(name)` to a reader's canonical(), or the
    Coverage to its canonical_events(). A mapping that forgot an action
    shows as `other_missing_action` above zero."""

    def __init__(self):
        self._by = {}

    def mapping(self, name):
        return self._by.setdefault(name, Tally())

    def rows(self):
        return [t.row(n) for n, t in sorted(self._by.items())]

    def lines(self):
        out = []
        for r in self.rows():
            line = (f"{r['mapping']}: {r['events']} events, "
                    f"{r['problems']} problems, {r['other']} other "
                    f"({r['other_missing_action']} for a missing action)")
            if r["invalid"]:
                line += ", left out " + ", ".join(
                    f"{k} x{n}" for k, n in r["invalid"].items())
            out.append(line)
        return out


class Builder:
    """Collects canonical values and the fields a reader would not set.
    With a Tally, finish() counts the event into it."""

    def __init__(self, tally=None):
        self.vals, self.bad = {}, []
        self.tally = tally

    def put(self, name, value):
        if value not in (None, "", ()):
            self.vals[name] = value

    def identity(self, slot, name, realm=None):
        """An account in a slot. A name no Identity can hold (blank)
        is not set, and said."""
        if not name:
            return
        try:
            self.vals[slot] = Identity(name=name, realm=realm)
        except ValueError:
            self.refuse(slot)

    def account(self, slot, text):
        """`DOMAIN\\name` as a realm and a name, or a name alone;
        account_text() gives the text back."""
        realm, sep, name = (text or "").partition("\\")
        if sep and realm and name:
            self.identity(slot, name, realm)
        else:
            self.identity(slot, text)

    def refuse(self, name, code="bad_form"):
        """The field is not set: its value has no exact canonical form."""
        self.bad.append((name, code))

    def finish(self, raw):
        self.vals["raw"] = raw
        t = self.tally
        ev = build_own(self.vals, self.bad, t.counts if t else None)
        if t:
            t.note(ev)
        return ev


def is_problem(ev):
    return isinstance(ev, Problem)


def jsonl(f, problems, reader):
    """One JSONL file's records. A line that is not JSON is
    counted (problems, or a count on stderr), not fatal and not silent;
    a blank line is skipped."""
    bad = 0
    with open(f) as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except ValueError as x:
                bad += 1
                if problems is not None:
                    problems.append({"kind": "bad_line", "file": str(f),
                                     "line": n, "why": str(x)[:200]})
    if bad and problems is None:
        print(f"{reader} reader: {f}: {bad} line(s) not JSON, skipped",
              file=sys.stderr)


def unreadable(f, why, problems, reader):
    """A file that could not be read at all: counted, never silent."""
    if problems is not None:
        problems.append({"kind": "unreadable_file", "file": str(f),
                         "why": str(why)[:200]})
    else:
        print(f"{reader} reader: {f}: not read: {why}", file=sys.stderr)
