"""DFIR's findings as its reply holds them, each with its document in
Elastic: one row per finding of the reply,
whatever form DFIR's report.md takes, so every finding gets its link."""
from html import escape as E

from . import pirlinks

NOT_STATED = "not stated"
NO_HOST = "not stated per finding"
TITLE = "DFIR's findings, as its reply holds them"


def host_of(body):
    hosts = body.get("hosts") or []
    return hosts[0] if len(hosts) == 1 else NO_HOST


def _time_of(d, n):
    """The finding's time as the walk-through shows it (walk.json), else DFIR's
    own times when a docs file carries them, else not stated."""
    one = (d.get("walk_times") or {}).get(n)
    return pirlinks.day_time(one) if one else _time(d["links"].times_of(n))


def _time(times):
    if not times:
        return NOT_STATED
    first = pirlinks.day_time(min(times))
    return first + (f" (+{len(times) - 1} more)" if len(times) > 1 else "")


def table(d):
    """The table, or "" when no DFIR step finished."""
    if not d["dfir"]:
        return ""
    body, links = d["dfir"]["doc"]["body"], d["links"]
    host = host_of(body)
    rows = "".join(
        f"<tr><td>{f['n']}</td><td>{E(_time_of(d, f['n']))}</td><td>{E(host)}</td>"
        f"<td>{E(f['observed'])}</td><td>{E(', '.join(f['techniques']) or 'none named')}</td>"
        f"<td>{links.reply_cell(f['n'])}</td></tr>" for f in body["findings"])
    return (f"<h3>{E(TITLE)}</h3><p class=\"mute\">One row per finding of DFIR's reply, each "
            "with the documents its own Elastic queries returned. The time is from the "
            "documents DFIR exported; the host is named when the reply names one.</p>"
            f"<table class=\"reply-findings\" repeat=\"1\"><thead><tr><th width=\"4%\">#</th>"
            "<th width=\"14%\">Time (UTC)</th><th width=\"10%\">Host</th>"
            "<th width=\"44%\">What was observed</th><th width=\"12%\">Technique</th>"
            f"<th width=\"16%\">Elastic</th></tr></thead><tbody>{rows}</tbody></table>")
