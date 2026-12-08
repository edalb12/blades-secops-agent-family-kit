"""The count that matters for one step of DFIR's stored run: what the step
found, for the console's step line, read by code from the stored agent-log
entry."""
import json
import re

HUNT = re.compile(r"^(\d+) detections across (\d+) rules\b")
NO_HUNT = re.compile(r"^0 detections\.")
DECODED = re.compile(r"^(\d+) encoded PowerShell payload\(s\) decoded")
NO_DECODE = "No base64-encoded PowerShell found"
NO_AUTH = "No authentication events"
NO_RULE = "No detections named "


def _n(k, one, many=None):
    return f"{k} {one if k == 1 else (many or one + 's')}"


SHOWING = re.compile(r"\(showing (\d+) of (\d+)\b")


def _list(r):
    """(length of the JSON list a result starts with, the text after it),
    or (None, "")."""
    try:
        v, end = json.JSONDecoder().raw_decode(r.lstrip())
    except ValueError:
        return None, ""
    return (len(v), r.lstrip()[end:]) if isinstance(v, list) else (None, "")


def _list_len(r):
    return _list(r)[0]


def _hunt(r):
    m = HUNT.match(r)
    return (f"{_n(int(m[1]), 'detection')} across {_n(int(m[2]), 'rule')}" if m
            else "0 detections" if NO_HUNT.match(r) else "")


def _examples(r):
    if r.startswith(NO_RULE):
        return "no rule of that name"
    k, rest = _list(r)
    m = SHOWING.search(rest)
    if k is not None and m:
        return f"{_n(int(m[2]), 'event')}, the first {m[1]} shown"
    return _n(k, "event") if k is not None else ""


def _decoded(r):
    m = DECODED.match(r)
    return (_n(int(m[1]), "encoded command") + " decoded" if m
            else "none found" if r.startswith(NO_DECODE) else "")


def _techniques(r):
    k = _list_len(r)
    return "" if k is None else "none found" if k == 0 else _n(k, "technique")


def _coverage(d):
    k = (d.get("args") or {}).get("rules") if isinstance(d.get("args"), dict) else None
    return _n(k, "rule") if type(k) is int else ""


BY_TOOL = {
    "chainsaw_hunt": _hunt,
    "get_detections": _examples,
    "auth_summary": lambda r: "none in these events" if r.startswith(NO_AUTH) else "",
    "decode_powershell": _decoded,
    "attack_lookup": _techniques,
}


def of_tool(d):
    """The count for one tool_call entry, or ""."""
    if d.get("tool") == "coverage_digest":
        return _coverage(d)
    r, f = d.get("result"), BY_TOOL.get(d.get("tool"))
    return f(r) if f and isinstance(r, str) else ""


def of_export(d):
    """The count for DFIR's one read of Elastic (elastic_export): its events
    per host and its alerts, as the entry counts them."""
    ev = d.get("events") if isinstance(d.get("events"), dict) else {}
    per = [f"{n:,} events ({h})" for h, n in ev.items() if type(n) is int and isinstance(h, str)]
    al = d.get("alerts")
    parts = per + ([_n(al, "alert")] if type(al) is int else [])
    return ", ".join(parts)
