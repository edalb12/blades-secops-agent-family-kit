"""The time parse: once, at the boundary, to an
aware UTC datetime. Extra digits are floored, never rounded."""
import re
from datetime import datetime, timezone

_TIME = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?"
    r"(Z|z|[+-]\d{2}(?::?\d{2})?)?$")


def parse_time(value):
    """An aware UTC datetime, or None when the value is not a usable
    time. A string needs a date and a time of day; a zone is read
    where given, and none means UTC. A fraction is cut at the
    microsecond (a Windows time has seven digits: the seventh is
    dropped, not rounded into the sixth). A naive datetime is UTC.
    A number is not a time here: seconds or milliseconds is the
    mapping's to say."""
    if isinstance(value, datetime):
        return _utc(value)
    if not isinstance(value, str):
        return None
    m = _TIME.match(value.strip())
    if not m:
        return None
    day, clock, frac, zone = m.groups()
    zone = "+00:00" if zone in (None, "Z", "z") else zone
    try:
        d = datetime.fromisoformat(f"{day}T{clock}{zone}")
        return _utc(d.replace(microsecond=int(((frac or "") + "000000")[:6])))
    except (ValueError, OverflowError):
        return None


def _utc(d):
    try:
        if d.tzinfo is None:
            return d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def time_text(d):
    """The one text form of a stored time: UTC, to the microsecond,
    with a Z (the schema's pattern)."""
    return d.isoformat(timespec="microseconds")[:-6] + "Z"
