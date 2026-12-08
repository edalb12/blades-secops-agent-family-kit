"""Hosts in the evidence: which hosts the events come from, and how
many each. A row with no verdict weight: no mark, no need, no
must-name."""
from collections import Counter, defaultdict

import rows as R

CAP = 50
CHANNELS = 4
SECTION = "Hosts"
FORM = "{host}: {count} events; {channels}"
HEAD = ("\n\nHosts in the evidence (auto-attached: every host name the "
        "events carry, with its event count and its busiest channels, "
        "most events first; a host with no rule hit is listed too):\n")


def _channel(e):
    return str(((e.get("Event") or {}).get("System") or {})
               .get("Channel") or "-")


def rows(events, fields):
    """One row (no mark) per host name, most events first."""
    n = defaultdict(Counter)
    for e in events:
        host = fields(e)[2]
        if host and host != "?":
            n[str(host)][_channel(e)] += 1
    out = []
    for host, chans in n.items():
        got = chans.most_common()
        text = ", ".join(f"{ch} {k}" for ch, k in got[:CHANNELS])
        if len(got) > CHANNELS:
            text += f", {len(got) - CHANNELS} more channels"
        out.append(R.Row(SECTION, FORM, {
            "host": host, "count": sum(chans.values()), "channels": text}))
    return sorted(out, key=lambda r: (-r.cols["count"], r.cols["host"]))


def _hunt_rows(src):
    """Every host name in the evidence."""
    return rows(src.all_events(), src.fields)


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, CAP, "repaired_note")
