"""Helpers the network readers share: reading a number or a time from
tshark's or Suricata's text, and the file extensions worth a mark.
network.py re-exports them."""
import datetime
import re

FILE_EXT = re.compile(
    r"\.(exe|dll|ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|"
    r"msi|scr|jar|zip|rar|7z|iso|img|lnk|sh|elf|bin)"
    r"(\?|$)", re.I)


TS_FORM = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC|\?")


def _iso(s):
    """Suricata's local time with offset, as UTC."""
    try:
        return datetime.datetime.strptime(
            s, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(
                datetime.timezone.utc)
    except (TypeError, ValueError):
        return None


def _ts(t):
    return t.strftime("%Y-%m-%d %H:%M:%S UTC") if t else "?"


def _int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return None
