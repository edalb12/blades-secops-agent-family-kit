"""The report's four tiles on the console's ready event, as [value, label]
pairs, each from a record. The PIR's page 2 takes the same words (page_tiles).
"""
from datetime import timedelta


VERDICT_WORDS = {"compromise": "Compromise found", "attempted": "Attempted compromise",
                 "suspicious": "Suspicious, not confirmed", "clean": "No compromise found"}


def facts(d):
    """The report's four tiles for the console's ready event, as [value,
    label] pairs: the verdict in words (DFIR's own
    four words, each with fixed words), the host, the findings with their
    events in Elastic (docs.json), the kinds of evidence missing (DFIR's
    gaps record). Each from a record; none reads "Not stated in the
    record." The PIR keeps its own key facts (pir._cells)."""
    b = d["dfir"]["doc"]["body"] if d["dfir"] else None
    verdict = (VERDICT_WORDS.get(b["verdict"], b["verdict"]) if b
               else "No verdict: DFIR's step did not finish")
    return [[verdict, "Verdict"], [_host_tile(d, b), "Host"], _findings_tile(d, b),
            _missing_tile(d["gaps"])]


def _host_tile(d, b):
    """The alert's host, as DFIR's reply spells it when it names it, then
    "+N more" for the other hosts the reply names."""
    hosts = list(b["hosts"]) if b else []
    first = d["alert"]["host"] if d["alert"] else (hosts[0] if hosts else None)
    if first is None:
        return "No host named"
    rest = [h for h in hosts if h.lower() != first.lower()]
    first = next((h for h in hosts if h.lower() == first.lower()), first)
    return first + (f" +{len(rest)} more" if rest else "")


def _findings_tile(d, b):
    n = len(b["findings"]) if b else 0
    if not n:
        return ["No findings", "DFIR-Agent named none"]
    links = d.get("links")
    k = sum(1 for _, doc in (links.findings.values() if links else []) if doc)
    return [f"{n} finding{'' if n == 1 else 's'}", f"{k} with their events in Elastic"]


def _missing_tile(g):
    if g is None:
        return ["Not counted", "Kinds of evidence missing (DFIR wrote no gaps record)"]
    return [f"{len(g['missing'])} of {len(g['needs'])} kinds", "Kinds of evidence missing"]


def window_words(w0, w1):
    """"16 Nov, 00:09 to 00:18 UTC": the window in words, by its outer
    minutes, so the span shown holds the whole window."""
    a = w0.replace(second=0, microsecond=0)
    b = w1.replace(second=0, microsecond=0)
    if b < w1:
        b += timedelta(minutes=1)

    def day(x):
        return f"{x.day} {x.strftime('%b')}"
    if a.date() == b.date():
        return f"{day(a)}, {a:%H:%M} to {b:%H:%M} UTC"
    return f"{day(a)}, {a:%H:%M} to {day(b)}, {b:%H:%M} UTC"


def page_tiles(d):
    """Page 2's four tiles: the console's verdict, host and findings, then
    the window in words with its source as the label."""
    w0, w1, label = d["window"]
    return facts(d)[:3] + [[window_words(w0, w1), label]]
