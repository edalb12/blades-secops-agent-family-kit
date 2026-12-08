"""Defender's own rows: detections, real-time protection off, and an
exclusion added (an item on one of Defender's Exclusions lists). The
rows take the channel's events and the field reader as arguments;
triage's _defender_rows() passes its own.
"""
import re
import rows as R


DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
DEF_IDS = {1006: "malware found", 1015: "suspicious behaviour",
           1116: "malware detected", 1117: "action taken",
           1118: "action failed", 1119: "action failed"}


EXCL_ITEM = re.compile(r"\\exclusions\\[^\\]+\\.", re.I)


def _defender_rows(events, fields):
    """Defender's own detections, by event ID: a detection
    names the malware and where it was."""
    rows = []
    for e in events:
        eid, t, host, d = fields(e)
        if eid in DEF_IDS:
            g = lambda k: str(d.get(k) or "").strip()
            act = g("Action Name")
            rows.append(R.Row(
                "Defender",
                "{time}  {host}  Event {event_id} ({what}): {threat} | "
                "{path} | user {user} | process {process}"
                + (" | action {action}" if act else ""),
                {"time": t, "host": host, "event_id": eid,
                 "what": DEF_IDS[eid], "threat": g("Threat Name") or "?",
                 "path": g("Path")[:250],
                 "user": g("Detection User") or "?",
                 "process": g("Process Name") or "?",
                 **({"action": act} if act else {})},
                (R.Mark("DEFENDER_DETECTION", "<- Defender detection"),)))
        elif eid == 5001:
            rows.append(R.Row(
                "Defender", "{time}  {host}  Event 5001",
                {"time": t, "host": host},
                (R.Mark("DEFENDER_OFF",
                        "<- Defender real-time protection off"),)))
        elif eid == 5007 and EXCL_ITEM.search(
                str(d.get("New Value") or "").split(" = ", 1)[0]):
            rows.append(R.Row(
                "Defender", "{time}  {host}  Event 5007: {new}",
                {"time": t, "host": host,
                 "new": str(d.get("New Value") or "")[:200]},
                (R.Mark("DEFENDER_EXCLUSION",
                        "<- Defender exclusion added"),)))
    return R.uniq_sorted(rows)
