"""One time form: parsed once, at the boundary, to UTC."""
import re
from datetime import datetime, timedelta, timezone

_ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$")


def parse(s):
    if not isinstance(s, str) or not _ISO.match(s):
        return None
    head, _, frac = s[:-1].partition(".")
    try:
        t = datetime.strptime(head, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    if frac:
        t += timedelta(microseconds=int(frac[:6].ljust(6, "0")))
    return t


def show(t):
    """The one fixed form: UTC, milliseconds, Z."""
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"
