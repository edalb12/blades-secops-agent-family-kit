"""What was not there, and what to collect next: the Summary
page's section from OUT/gaps.json (dfir-gaps/1). DFIR's run writes the
file; the watcher copies it into the run folder beside docs.json. The PIR
reads it as data."""
import json
from html import escape as E

from . import mdview, pirlinks

FORMAT = "dfir-gaps/1"
NAME = "gaps.json"
TOP = {"format", "host", "window", "measured_at", "index", "needs", "missing", "next_steps",
       "less_confident"}
NEED = {"need", "what", "question", "source_kind", "count", "missing", "providers", "table"}
QUERY = {"id", "kind", "note", "params"}
SCOPES = ("host", "window")
STEP = {"n", "text", "cites", "by"}
LESS = {"finding", "need", "said"}
HEAD = "What was not there, and what to collect next"
RECOMMENDS = "What the agent recommends next"


class GapsError(Exception):
    """gaps.json is not in its form. `code` is what control flow reads."""

    def __init__(self, words):
        super().__init__(words)
        self.code = "gaps"


def _str(*xs):
    return all(isinstance(x, str) and x for x in xs)


def _int(x, low=0):
    return isinstance(x, int) and not isinstance(x, bool) and x >= low


def _need_ok(n):
    return (isinstance(n, dict) and set(n) - {"scope"} == NEED
            and n.get("scope", "host") in SCOPES
            and _str(n["need"], n["what"], n["question"], n["source_kind"])
            and _int(n["count"]) and n["missing"] is (n["count"] == 0)
            and n["table"] in ("core", "dfir") and isinstance(n["providers"], list))


def _queries_ok(q):
    return isinstance(q, list) and all(
        isinstance(x, dict) and set(x) == QUERY and _str(x["id"], x["kind"])
        and isinstance(x["note"], str) and isinstance(x["params"], dict) for x in q)


def _step_ok(s):
    return (isinstance(s, dict) and set(s) == STEP and _int(s["n"], 1) and _str(s["text"])
            and s["by"] == "agent" and isinstance(s["cites"], list)
            and all(_int(c, 1) for c in s["cites"]))


def check(g):
    """The file, or GapsError. The needs agree with the missing list, the
    core's needs come first, and a less-confident finding names a need that
    is missing."""
    if not isinstance(g, dict) or set(g) - {"queries"} != TOP or g["format"] != FORMAT \
            or not _queries_ok(g.get("queries", [])):
        raise GapsError("gaps.json is not in its format")
    _check_needs(g)
    if not (isinstance(g["next_steps"], list) and all(_step_ok(s) for s in g["next_steps"])):
        raise GapsError("a next step is not in its form")
    _check_less(g["less_confident"], g["missing"])
    return g


def _check_needs(g):
    w = g["window"]
    if not (_str(g["host"], g["measured_at"], g["index"]) and isinstance(w, dict)
            and set(w) == {"from", "to", "field"} and _str(*w.values())
            and isinstance(g["needs"], list) and g["needs"]
            and all(_need_ok(n) for n in g["needs"])):
        raise GapsError("a need is not in its form")
    tables = [n["table"] for n in g["needs"]]
    missing = [n["need"] for n in g["needs"] if n["missing"]]
    if tables != sorted(tables, key=("core", "dfir").index) or g["missing"] != missing:
        raise GapsError("the needs do not agree with the missing list or their order")


def _check_less(less, missing):
    if not (isinstance(less, list) and all(
            isinstance(x, dict) and set(x) == LESS and _int(x["finding"], 1)
            and x["need"] in missing and _str(x["said"]) for x in less)):
        raise GapsError("a less-confident line is not in its form")


def load(out):
    """OUT/gaps.json checked, or None when the run has none."""
    p = out / NAME
    if not p.is_file():
        return None
    try:
        return check(json.loads(p.read_text(encoding="utf-8")))
    except (ValueError, UnicodeDecodeError):
        raise GapsError("gaps.json is not JSON") from None


def _when(g):
    w = g["window"]
    return (f"{pirlinks.day_time(w['from'])} to {pirlinks.day_time(w['to'])} UTC, "
            f"by {w['field']}")


def section(g, head=None, prov=""):
    """The measured half: the needs table, the count missing, and the
    less-confident line when DFIR said so. head: the PIR's numbered section
    heading (an h2), else HEAD as an h3."""
    n_miss = len(g["missing"])
    rows = "".join(
        f"<tr><td>{E(n['what'])}</td><td>{E(n['question'])}</td><td>{E(n['source_kind'])}</td>"
        + (f"<td>{n['count']}{_scope(n)}</td>" if n["count"] else
           f'<td><b class="none">none</b>{_scope(n)}</td>')
        + "</tr>" for n in g["needs"])
    out = [f"<div class=\"gapsec\"><h2>{E(head)}</h2>{prov}" if head else
           f"<div class=\"gapsec\"><h3>{E(HEAD)}</h3>",
           f"<p class=\"mute\">Measured by code: what the lab Elastic ({E(g['index'])}) held for "
           f"each data need on {E(g['host'])}, {E(_when(g))}. A need is missing only when its "
           "count is 0; no gap is guessed.</p>",
           "<table class=\"gaps\"><thead><tr><th width=\"24%\">Data need</th>"
           "<th width=\"36%\">The question it answers</th><th width=\"24%\">Where it comes from"
           f"</th><th width=\"16%\">In Elastic ({E(g['index'])})</th></tr></thead>"
           f"<tbody>{rows}</tbody></table>",
           f"<p>Missing for {E(g['host'])} in this window: {n_miss} of {len(g['needs'])} data "
           "needs.</p></div>"]
    what = {n["need"]: n["what"] for n in g["needs"]}
    for x in g["less_confident"]:
        out.append("<p>Held with less confidence because a data need was missing, as DFIR "
                   f"wrote it: finding {x['finding']} ({E(what[x['need']])}): {E(x['said'])}</p>")
    return "\n".join(out)


def _scope(n):
    """' on the host' or ' across the window', when the need says which."""
    s = n.get("scope")
    return f' <span class="mute">{"on the host" if s == "host" else "across the window"}</span>' \
        if s else ""


def recommends(g, heading=RECOMMENDS):
    """The agent's next steps as its model wrote them, each with the
    findings it cites. heading: the h3 (the PIR's names its source)."""
    items = "".join(
        f"<li><span class=\"n\">{s['n']}.</span> {mdview.inline(s['text'])} "
        f"<span class=\"mute\">{_cites(s['cites'])}</span></li>" for s in g["next_steps"])
    body = (f"<ol class=\"md\">{items}</ol>" if items else
            "<p>DFIR's run gave no next steps.</p>")
    return (f"<h3>{E(heading)}</h3><p class=\"mute\">The agent's recommendation, as its model "
            "wrote it, with the findings each step cites. For a named person to decide; "
            f"nothing here was done.</p>{body}")


def _cites(cs):
    if not cs:
        return "Cites no finding."
    return ("Cites finding " if len(cs) == 1 else "Cites findings ") + \
        ", ".join(str(c) for c in cs) + "."


OUTBOUND = "network_connection"


def outbound_note(g):
    """A fixed note when the gaps record counts no outbound connection for
    the host in the window, else "". Driven by
    the count alone: no word of any agent is read."""
    need = next((n for n in (g or {}).get("needs") or [] if n.get("need") == OUTBOUND), None)
    if need is None or need.get("count") != 0:
        return ""
    return (f"<p class=\"note\">Elastic held no connection events for {E(g['host'])} in the "
            f"window ({E(_when(g))}), so any “connection” or “upload” above "
            "rests on a command line.</p>")
