"""Links from the PIR's dated rows to their events in Elastic."""
import json
import re
from fnmatch import fnmatchcase
from collections import Counter
from datetime import datetime
from html import escape as E

FORMAT = "incidentlead-pir-docs/1"
NAME = "docs.json"
TOP = {"format", "kibana", "index", "alert", "findings", "events"}
CODE = re.compile(r"^[a-z_]{1,40}$")
INDEX = re.compile(r"^\.?[a-z0-9][a-z0-9._*-]{0,254}$")
DOC_INDEX = re.compile(r"^\.?[a-z0-9][a-z0-9._-]{0,254}$")
SHOWN = re.compile(r"^first (\d+) of (\d+)$")
DOC_KEYS = {"index", "ids", "url", "shown", "url_reason"}
DOC_ID = re.compile(r"^[A-Za-z0-9_.:=+-]{1,512}$")
BAD = re.compile(r"[\s\"'<>\\`^{}|\x00-\x1f\x7f]")
BASE = re.compile(r"^(https?)://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:\d{1,5})?/?$")
ISO = re.compile(r"^(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(?:\.\d{1,9})?(?:Z|\+00:00)$")
CELL = r"(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)(?:\.\d{1,9})?(?: ?Z| UTC)?"
ROW_TIME = re.compile(rf"^{CELL}(?: \u2192 {CELL})?$")
OPEN, OPEN_ALERT = "Open the event in Elastic", "Open the alert in Kibana"
WORDS = {"not_in_replay": "Not in this replay", "not_looked_up": "Not looked up in this run",
         "offline": "No Elastic in this run (offline)", "refused": "Link refused: not in its form",
         "record": "IncidentLead's record, not an Elastic event",
         "not_cited": "No document cited by the agent", "no_document": "No document",
         "no_link": "Documents cited; no link made",
         "withheld": "No link made (address withheld)"}
WITHHELD_WHY = ("Links are withheld: the Kibana address is on the never-send list, so no link "
                "is made. Each row gives the count of documents the agent's query returned.")
NULL_STATES = {"not_in_replay": "not_in_replay", "not_cited": "not_cited"}
COPY = ("Each \u201cOpen the event in Elastic\u201d link opens the document the agent\u2019s "
        "query returned")
FOOT = "\u201cOpen the event in Elastic\u201d opens the document the agent\u2019s query returned."
STAND_IN = ("The Kibana address here is a stand-in (.invalid): each link shows its form and "
            "opens nothing.")
PRODUCTION = "In production the agent reads Elastic itself, so the cite is the document."


class LinksError(Exception):
    """docs.json is not in its format. `code` is what control flow reads."""

    def __init__(self, code, words):
        super().__init__(words)
        self.code = code


def row_second(cell):
    """'YYYY-MM-DDTHH:MM:SS' from a row's time cell in strict form (a time,
    or a range's start), else None. Never a near or partial time."""
    m = ROW_TIME.match(cell.strip())
    return f"{m[1]}T{m[2]}" if m else None


def day_time(s):
    """'16 Nov 00:09:37' for a strict time (UTC is said in the column head);
    any other text as it is."""
    m = ISO.match(s) or re.match(rf"^{CELL}$", s.strip())
    if not m:
        return s
    t = datetime.strptime(f"{m[1]} {m[2]}", "%Y-%m-%d %H:%M:%S")
    return f"{t.day} {t.strftime('%b %H:%M:%S')}"


def day_time_cell(cell):
    """A DFIR time cell in the timeline view: a strict time or range in the
    short form; any other cell as written."""
    if not ROW_TIME.match(cell.strip()):
        return None
    return " \u2192 ".join(day_time(p) for p in cell.strip().split(" \u2192 "))


def _base(u):
    """The Kibana base address, checked; None when out of its form."""
    if not isinstance(u, str) or not BASE.match(u):
        return None
    return u.rstrip("/")


def _url_ok(u, base):
    """Under the base address (so the same scheme, host and port, and no
    account), with no space, quote, bracket or control character."""
    return isinstance(u, str) and u.startswith(base + "/") and not BAD.search(u)


def _under(doc_index, index):
    """A doc's index is the file's own, or, when the file's is a pattern, a
    concrete index or a data stream's backing index (.ds-<stream>-...)
    whose name the pattern matches. None: the documents span indices."""
    if doc_index is None or doc_index == index:
        return True
    if "*" not in index or not isinstance(doc_index, str) or not DOC_INDEX.match(doc_index):
        return False
    name = doc_index[4:] if doc_index.startswith(".ds-") else doc_index
    return fnmatchcase(name, index)


def _doc_ok(d, index):
    if not (isinstance(d, dict) and {"ids", "url"} <= set(d) <= DOC_KEYS
            and _under(d.get("index"), index) and isinstance(d["ids"], list) and d["ids"]
            and all(isinstance(i, str) and DOC_ID.match(i) for i in d["ids"])):
        return False
    if "shown" in d:
        m = SHOWN.match(d["shown"]) if isinstance(d["shown"], str) else None
        if not (m and int(m[2]) == len(d["ids"]) and 0 < int(m[1]) < len(d["ids"])):
            return False
    return True


def _entry(x, base, index):
    """(state, doc): ('linked', doc), ('no_link', doc) for cited documents
    with no url and its reason, a null doc's state by its reason code
    (not_in_replay, not_cited, else no_document), or ('refused', None)."""
    d = x.get("doc")
    if d is None:
        r = x.get("reason")
        return (NULL_STATES.get(r, "no_document"), None) if isinstance(r, str) and \
            CODE.match(r) else ("refused", None)
    if not _doc_ok(d, index):
        return "refused", None
    if d["url"] is None:
        r = d.get("url_reason")
        if r == "swept":
            return "withheld", d
        return ("no_link", d) if isinstance(r, str) and CODE.match(r) else ("refused", None)
    return ("linked", d) if base is not None and _url_ok(d["url"], base) \
        and "url_reason" not in d else ("refused", None)


def _top(doc):
    """(Kibana base or None when the sweep withheld it, index) of a file in
    its format, or LinksError."""
    if not isinstance(doc, dict) or set(doc) != TOP or doc["format"] != FORMAT:
        raise LinksError("links", "docs.json is not in its format")
    base, index = _base(doc["kibana"]), doc["index"]
    if (base is None and doc["kibana"] is not None) or not isinstance(index, str) \
            or not INDEX.match(index) \
            or not isinstance(doc["findings"], list) or not isinstance(doc["events"], list) \
            or not (doc["alert"] is None or isinstance(doc["alert"], dict)):
        raise LinksError("links", "docs.json is not in its format")
    return base, index


def _event_key(x):
    """(second, host case-folded) of a timeline entry, or None when its time
    is not strict or its host is out of form. Not a dict: LinksError."""
    if not isinstance(x, dict):
        raise LinksError("links", "an event entry is not in its form")
    t, host = x.get("t"), x.get("host")
    m = ISO.match(t) if isinstance(t, str) else None
    if not m or not isinstance(host, str) or not host or BAD.search(host):
        return None
    return f"{m[1]}T{m[2]}", host.lower()


class Links:
    """Each dated row's link cell, and the counts the last page gives."""

    def __init__(self, mode, doc=None):
        self.mode, self.counts, self.bad_events, self.stand_in = mode, Counter(), 0, False
        self.withheld = False
        self.findings, self.events, self.alert, self.index = {}, {}, None, None
        self.times = {}
        if doc is not None:
            self._read(doc)

    def _read(self, doc):
        base, self.index = _top(doc)
        self.withheld = base is None
        self.stand_in = base is not None and \
            base.split("://", 1)[1].split(":")[0].split("/")[0].endswith(".invalid")
        if doc["alert"] is not None:
            u = doc["alert"].get("url")
            self.alert = u if set(doc["alert"]) == {"url"} and base is not None \
                and _url_ok(u, base) else False
        for x in doc["findings"]:
            if not isinstance(x, dict) or not isinstance(x.get("n"), int) or x["n"] in self.findings:
                raise LinksError("links", "a finding entry is not in its form")
            self.findings[x["n"]] = _entry(x, base, self.index)
            t = x.get("times")
            if isinstance(t, list):
                self.times[x["n"]] = sorted(s for s in t if isinstance(s, str)
                                            and ROW_TIME.match(s) and " \u2192 " not in s)
        self._read_events(doc["events"], base)

    def _read_events(self, entries, base):
        """Timeline entries by (second, host). Identical entries for one key
        count as one; entries that differ are refused, never one picked. An
        entry with no strict time or host is counted and not used."""
        seen = {}
        for x in entries:
            key = _event_key(x)
            if key is None:
                self.bad_events += 1
                continue
            sig = json.dumps([x.get("doc"), x.get("reason")], sort_keys=True)
            if key not in seen:
                seen[key] = sig
                self.events[key] = _entry(x, base, self.index)
            elif seen[key] != sig:
                self.events[key] = ("refused", None)

    def begin(self):
        """Start one render's counts (a load may be rendered more than once)."""
        self.counts = Counter()

    def _cell(self, state, url=None, n=1, words=OPEN, table=None, shown=None, more=None):
        if table:
            self.counts[(table, state)] += 1
        if state == "linked":
            what = f"{shown} documents" if shown else f"{n} documents"
            more = f"<span class=\"mute\"> &middot; {E(what)}</span>" if n > 1 else ""
            return f"<a class=\"el\" href=\"{E(url)}\">{E(words)}</a>{more}"
        tail = f" &middot; {E(more)}" if more else ""
        return f"<span class=\"mute\">{E(WORDS[state])}{tail}</span>"

    def _doc_cell(self, got, table):
        state, d = got
        if state == "withheld":
            n = len(d["ids"])
            return self._cell(state, table=table,
                              more=f"{n} document" + ("s" if n > 1 else ""))
        if state != "linked":
            return self._cell(state, table=table)
        return self._cell(state, d["url"], len(d["ids"]), table=table, shown=d.get("shown"))

    def _none(self):
        return ("offline" if self.mode == "offline" else "not_looked_up"), None

    def finding(self, n):
        got = self.findings.get(n, self._none()) if self.mode == "given" else self._none()
        return self._doc_cell(got, "findings")

    def times_of(self, n):
        return self.times.get(n, []) if self.mode == "given" else []

    def reply_cell(self, n):
        """A finding's link in the table built from DFIR's reply."""
        got = self.findings.get(n, self._none()) if self.mode == "given" else self._none()
        return self._doc_cell(got, "reply")

    def event(self, time_cell, host_cell):
        key, got = row_second(time_cell), self._none()
        if self.mode == "given" and key:
            host = host_cell.strip().strip("`*").strip().lower()
            got = self.events.get((key, host), self._none())
        return self._doc_cell(got, "timeline")

    def alert_cell(self):
        if self.mode == "given" and self.withheld:
            return self._cell("withheld")
        if self.mode != "given" or self.alert is None:
            return self._cell(self._none()[0])
        if self.alert is False:
            return self._cell("refused")
        return self._cell("linked", self.alert, words=OPEN_ALERT)

    def record_cell(self):
        return self._cell("record")

    def withheld_rows(self):
        """Rows of every table (timeline, findings, reply) with the address withheld."""
        return sum(v for (_, s), v in self.counts.items() if s == "withheld")

    def tally(self):
        """({table: (rows linked, rows)}, {state: rows}) of this render."""
        c = self.counts
        rows = {t: (c[(t, "linked")], sum(v for (tt, _), v in c.items() if tt == t))
                for t in ("timeline", "findings", "reply")}
        other = {s: c[("timeline", s)] + c[("findings", s)]
                 for s in ("not_in_replay", "not_looked_up", "refused", "not_cited",
                           "no_document", "no_link")}
        return rows, other


def load(out, alert_present):
    """The run's Links: 'given' when OUT/docs.json exists, 'absent' when
    the run read an alert but no file was written, 'offline' for plan C."""
    p = out / NAME
    if p.is_file():
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise LinksError("links", "docs.json is not JSON") from None
        return Links("given", doc)
    return Links("absent" if alert_present else "offline")
