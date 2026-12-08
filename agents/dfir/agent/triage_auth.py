"""Parts of triage.auth_summary: one
authentication event's source and row, and its result code translated.
Behaviour unchanged; triage imports every name back. Every triage name
they read goes through _T, so a patch on triage reaches them.
"""

_T = None


def _auth_meaning(eid, d):
    """An authentication event's result code, translated: a 4625's
    sub-status when it has one, else its status."""
    status, sub = (
        str(d.get("Status") or "").lower(),
        str(d.get("SubStatus") or "").lower(),
    )
    code = sub if eid == 4625 and sub not in ("", "0x0") else status
    meaning = (_T.NT if eid in (4625, 4776) else _T.KRB).get(
        code, code or ("failure" if eid == 4625 else "?")
    )
    return meaning


def _auth_event(e):
    """An authentication event's source and its (time, ID, account,
    result, host); None for an event auth_summary leaves out: no ID,
    another ID, another log."""
    s = (e.get("Event") or {}).get("System") or {}
    try:
        eid = int(s.get("EventID"))
    except (TypeError, ValueError):
        return None
    if eid not in _T.AUTH_IDS:
        return None
    ch = str(s.get("Channel") or "security").lower()
    if ch != "security":
        return None
    d = e["Event"].get("EventData") or {}
    src = str(
        d.get("IpAddress")
        or d.get("Workstation")
        or d.get("WorkstationName")
        or "unknown"
    ).replace("::ffff:", "")
    meaning = _auth_meaning(eid, d)
    t = (s.get("TimeCreated_attributes") or {}).get("SystemTime", "")
    return src, (
        t,
        eid,
        str(d.get("TargetUserName") or "?"),
        meaning,
        s.get("Computer"),
    )
