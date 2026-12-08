"""The canonical event. The readers' `Event` (readers/events.py) is
the shape in use today; this one is not read yet.

An event needs a reference (secops.ref) and a time (@timestamp). A
record with no usable time is a Problem that keeps its reference and
`raw`, so it can still be cited as undated. Any other value that
fails its type or its form costs the field: it is left out, named in
secops.invalid as a field and a code, and kept in `raw`. A name that
is not in the table, or an action outside the closed list, is a
mapping's error and raises EventError (a mapping is checked when it
loads, so this is never a surprise on one record).

The event holds each value as spelled. `ev.get("process.pid")` reads
a field by its dotted name; `ev.key(name)` gives the form two values
compare by."""
import ipaddress
import re

from .fields import ACTIONS, BY_NAME, FIELDS, INVALID_CODES, SCHEMA_FORMAT
from .identity import Identity
from .keys import FORMS
from .times import parse_time, time_text

BAD_TYPE, BAD_FORM, NOT_IN_SET, NO_TIME, BAD_TIME = INVALID_CODES
_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")


_INDEX = {f.name: i for i, f in enumerate(FIELDS)}
_PLAIN = frozenset(f.name for f in FIELDS if f.type == "keyword" and not f.list)


class EventError(ValueError):
    """An error record: where it applies, a code, the
    words. Control flow reads `code` and `field`, never the text."""

    def __init__(self, code, field, words):
        super().__init__(words)
        self.code, self.field, self.words = code, field, words


class _Bad(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _keyword(f, v):
    if not isinstance(v, str):
        raise _Bad(BAD_TYPE)
    return v


def _integer(f, v):
    if isinstance(v, bool):
        raise _Bad(BAD_TYPE)
    if isinstance(v, str):
        s = v.strip()
        if not (s.isascii() and s.isdigit()):
            raise _Bad(BAD_FORM)
        v = int(s)
    if not isinstance(v, int):
        raise _Bad(BAD_TYPE)
    lo, hi = f.bounds
    if v < lo or (hi is not None and v > hi):
        raise _Bad(BAD_FORM)
    return v


def _ip(f, v):
    if not isinstance(v, str):
        raise _Bad(BAD_TYPE)
    try:
        ipaddress.ip_address(v)
    except ValueError:
        raise _Bad(BAD_FORM) from None
    return v


def _sha256(f, v):
    if not isinstance(v, str):
        raise _Bad(BAD_TYPE)
    if not _SHA256.match(v):
        raise _Bad(BAD_FORM)
    return v


def _datetime(f, v):
    d = parse_time(v)
    if d is None:
        raise _Bad(BAD_TIME if f.name == "@timestamp" else BAD_FORM)
    return d


def _enum(f, v):
    if not isinstance(v, str):
        raise _Bad(BAD_TYPE)
    if v not in f.values:
        raise _Bad(NOT_IN_SET)
    return v


def _identity(f, v):
    try:
        return v if isinstance(v, Identity) else Identity.from_dict(v)
    except ValueError:
        raise _Bad(BAD_FORM) from None


def _object(f, v):
    if not isinstance(v, dict):
        raise _Bad(BAD_TYPE)
    return dict(v)


_CHECK = {"keyword": _keyword, "integer": _integer, "ip": _ip,
          "sha256": _sha256, "datetime": _datetime, "enum": _enum,
          "identity": _identity, "object": _object}


def _absent(v):
    return v is None or (isinstance(v, str) and not v.strip())


def _check(f, v):
    """The value to store, or _Bad. A list field takes a list or tuple
    of values that each pass; one bad item costs the field."""
    if not f.list:
        return _CHECK[f.type](f, v)
    if not isinstance(v, (list, tuple)):
        raise _Bad(BAD_TYPE)
    return tuple(_CHECK[f.type](f, i) for i in v)


class Event:
    """A validated event: made by build(), never by hand. Read-only."""
    __slots__ = ("_v",)

    def __init__(self, values):
        object.__setattr__(self, "_v", values)

    def __setattr__(self, k, v):
        raise AttributeError("an Event is read-only")

    ref = property(lambda s: s._v["secops.ref"])
    time = property(lambda s: s._v["@timestamp"])
    raw = property(lambda s: s._v.get("raw", {}))
    invalid = property(lambda s: s._v.get("secops.invalid", ()))

    def get(self, name, default=None):
        """A field by its dotted name; `default` when it is not set.
        A name that is not in the table is an error, never None."""
        try:
            return self._v[name]
        except KeyError:
            if name not in BY_NAME:
                raise _unknown(name) from None
            return default

    def key(self, name):
        """The comparison form of a field's value (the table's key
        form), or None when the field is not set."""
        return key(name, self.get(name))

    def fields(self):
        """(name, value) in the table's order."""
        return [(f.name, self._v[f.name]) for f in FIELDS if f.name in self._v]

    def to_dict(self):
        out = {"format": SCHEMA_FORMAT}
        for name, v in self.fields():
            out[name] = _render(BY_NAME[name], v)
        return out

    def __eq__(self, other):
        return isinstance(other, Event) and self._v == other._v

    __hash__ = None

    def __repr__(self):
        return f"Event({self.ref!r}, {time_text(self.time)})"


class Problem:
    """A record with no usable time: it keeps its reference and `raw`
    and says why. Never sorted among events, because it has no time."""
    __slots__ = ("ref", "raw", "invalid")

    def __init__(self, ref, raw, invalid):
        self.ref, self.raw, self.invalid = ref, raw, invalid

    def to_dict(self):
        out = {"format": SCHEMA_FORMAT, "secops.ref": self.ref,
               "secops.invalid": _render(BY_NAME["secops.invalid"],
                                         self.invalid)}
        if self.raw:
            out["raw"] = self.raw
        return out

    def __eq__(self, other):
        return (isinstance(other, Problem) and self.ref == other.ref
                and self.raw == other.raw and self.invalid == other.invalid)

    __hash__ = None

    def __repr__(self):
        return f"Problem({self.ref!r}, {self.invalid!r})"


def _unknown(name):
    return EventError("unknown_field", name,
                      f"no field {name!r} in {SCHEMA_FORMAT}")


def _render(f, v):
    if f.type == "datetime":
        return time_text(v)
    if f.type == "identity":
        return v.to_dict()
    if f.type == "invalid":
        return [{"field": a, "code": b} for a, b in v]
    if f.list:
        return list(v)
    return v


def key(name, value):
    """The comparison form of `value` as the field `name` holds it:
    None for an unset value. A field the table gives no key form
    (secops.invalid, raw) cannot be compared."""
    f = BY_NAME.get(name)
    if f is None:
        raise _unknown(name)
    if f.key is None:
        raise EventError("no_key_form", name, f"{name} has no key form")
    if value is None:
        return None
    fn = FORMS[f.key]
    if f.list:
        return tuple(fn(i) for i in value)
    return fn(value)


def _ref(values):
    ref = values.get("secops.ref")
    if not isinstance(ref, str) or not ref.strip():
        raise EventError("no_ref", "secops.ref",
                         "an event needs a reference (secops.ref)")
    return ref


def _action(values):
    a = values.get("secops.action")
    if _absent(a):
        return "other"
    if a not in ACTIONS:
        raise EventError("unknown_action", "secops.action",
                         f"{a!r} is not in the closed list of actions")
    return a


def build(values, invalid=(), counts=None):
    """An Event, or a Problem when the record has no usable time.
    `values` maps dotted names to values, `raw` among them. `invalid`
    is what an earlier step already named (from_dict). A missing
    action is `other`; an action outside the list is an error. `counts`
    (a dict) gets `missing_action` raised by one for an Event that
    became `other` that way, so a mapping that forgot an action shows."""
    return build_own(dict(values), invalid, counts)


def build_own(values, invalid=(), counts=None):
    """build() for a dict the caller made for this one event and will
    not use again: it is changed in place (the action is set), not
    copied (a reader builds one per record)."""
    if "secops.invalid" in values:
        raise EventError("reserved_field", "secops.invalid",
                         "secops.invalid is made by code, not given")
    ref = _ref(values)
    missing = _absent(values.get("secops.action"))
    values["secops.action"] = _action(values)
    try:
        names = sorted(values, key=_INDEX.__getitem__)
    except KeyError as x:
        raise _unknown(x.args[0]) from None
    out, bad = {}, list(invalid)
    for k in names:
        v = values[k]
        if v is None:
            continue
        if v.__class__ is str:
            if not v or v.isspace():
                continue
            if k in _PLAIN:
                out[k] = v
                continue
        f = BY_NAME[k]
        try:
            out[k] = _CHECK[f.type](f, v) if not f.list else _check(f, v)
        except _Bad as x:
            bad.append((k, x.code))
    if "@timestamp" not in out:
        if not any(b[0] == "@timestamp" for b in bad):
            bad.append(("@timestamp", NO_TIME))
        return Problem(ref, out.get("raw", {}), tuple(bad))
    if bad:
        out["secops.invalid"] = tuple(bad)
    if missing and counts is not None:
        counts["missing_action"] = counts.get("missing_action", 0) + 1
    return Event(out)


def from_dict(d):
    """build() the other way round: an Event or Problem from what
    to_dict() wrote."""
    if not isinstance(d, dict) or d.get("format") != SCHEMA_FORMAT:
        raise EventError("bad_format", "format",
                         f"not a {SCHEMA_FORMAT} record")
    d = dict(d)
    del d["format"]
    invalid = [(i["field"], i["code"]) for i in d.pop("secops.invalid", [])]
    for field, code in invalid:
        if field not in BY_NAME or code not in INVALID_CODES:
            raise EventError("bad_invalid", "secops.invalid",
                             "a field or code the table does not know")
    return build(d, invalid)
