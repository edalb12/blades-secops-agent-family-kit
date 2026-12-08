"""Part of triage._digest: an event's key fields.
Behaviour unchanged; triage imports the name back. Every triage name it
reads goes through _T, so a patch on triage reaches it.
"""

_T = None

def _digest_fields(s, d, flat):
    """_digest's key fields of an event, to about 200 characters;
    the first three of an unknown event type."""
    parts, size = [], 0
    logon = str(s.get("EventID")) in _T.LOGON_EVENTS
    for k in _T.DIGEST_FIELDS:
        v = d.get(k)
        if v in (None, "", "-") or size > 200:
            continue
        if logon and k == "SubjectUserName" \
                and str(v).endswith("$"):
            continue
        v = flat(v)
        if k in _T.PARENTS:
            v = v.split("\\")[-1]
        cap = 220 if k in _T.CMD_FIELDS else 100
        parts.append(f"{k}={v[:cap]}")
        size += len(parts[-1])
    if not parts:
        parts = [f"{k}={flat(v)[:60]}" for k, v in d.items()
                 if v not in (None, "", "-")][:3]
    return parts
