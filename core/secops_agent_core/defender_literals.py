"""The literal builder for Defender KQL."""
from datetime import datetime, timezone


def kdt(t):
    """datetime(...) at full precision, always with 7 digits."""
    if isinstance(t, str):
        t = datetime.fromisoformat(t.replace("Z", "+00:00"))
    t = t.astimezone(timezone.utc)
    return "datetime(" + t.strftime("%Y-%m-%dT%H:%M:%S") + \
        f".{t.microsecond:06d}0Z)"


def kstr(s):
    s = str(s)
    if "\x00" in s:
        raise ValueError("NUL refused")
    out = []
    for ch in s:
        if ch == "\\":
            out.append("\\\\")
        elif ch == '"':
            out.append('\\"')
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7f:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def klist(xs):
    return "dynamic([" + ", ".join(
        kstr(x) if isinstance(x, str) else str(int(x)) for x in xs
    ) + "])"
