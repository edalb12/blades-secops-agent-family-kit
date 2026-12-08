"""A tool step's rows as events, for walk.json."""
import json
import re
from datetime import UTC, datetime
from pathlib import Path

ROWS = 5
TEXT_MAX = 300
HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
INDEX_FORM = re.compile(r"^\.?[a-z0-9][a-z0-9._-]{0,200}$")
ID = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
FENCE = re.compile("[\u00ab\u00bb]")
ISO = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)$")


def unfence(s):
    return FENCE.sub("", s) if isinstance(s, str) else s


def when(s):
    """(UTC datetime, has milliseconds) from an ISO time with a zone, or None."""
    m = ISO.match(unfence(s or "").strip())
    if not m:
        return None
    zone = "+00:00" if m[3] == "Z" else m[3]
    frac = (m[2] or "")[:7]
    t = datetime.fromisoformat(m[1] + frac + zone).astimezone(UTC)
    return t, bool(m[2])


def stamp(t, ms):
    """The row's time: to the millisecond when the tool printed one."""
    return (t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z" if ms
            else t.strftime("%Y-%m-%dT%H:%M:%SZ"))


def _key(host, t, ms):
    return (host.lower(), stamp(t, ms))


class Docs:
    """The export's sidecar, keyed by host and time (millisecond and second)."""

    def __init__(self, entries):
        self.by = {}
        for e in entries:
            for ms in (True, False):
                self.by.setdefault(_key(e["host"], e["t"], ms), []).append(e)
        self.indices = {e["_index"] for e in entries}

    @classmethod
    def load(cls, out, hosts):
        """From the export folder OUT and its sidecar beside it, for each
        host the export names (in its strict form); None when no host has a
        sidecar."""
        out = Path(out)
        side_dir = out.with_name(out.name + ".docs")
        entries, any_side = [], False
        for h in hosts:
            side = side_dir / f"{h}.docs.jsonl"
            if not (isinstance(h, str) and HOST.match(h) and side.is_file()):
                continue
            any_side = True
            eids = _event_ids(out / f"{h}.jsonl")
            entries += _entries(side, h, eids)
        return cls(entries) if any_side else None

    def _one(self, host, t, ms, event_id):
        got = self.by.get(_key(host, t, ms), [])
        if event_id is not None:
            got = [e for e in got if e["event_id"] == event_id]
        return got

    def find(self, host, t, ms, event_id=None):
        """({_index, _id}, None) for the one document, or (None, reason)."""
        if host is None or t is None:
            return None, "no_time" if t is None else "no_host"
        got = self._one(host, t, ms, event_id)
        if len(got) != 1:
            return None, "no_document" if not got else "several_documents"
        return {"_index": got[0]["_index"], "_id": got[0]["_id"]}, None

    def whole(self, host, t, ms, event_id=None):
        """The one document's WHOLE fields from the export, or {}."""
        got = self._one(host, t, ms, event_id) if host and t else []
        return dict(got[0].get("whole") or {}) if len(got) == 1 else {}

    def pattern(self):
        """The pattern over the documents' indices: their data stream type and
        "-*"; None when they hold none or more than one type."""
        types = {i.removeprefix(".ds-").split("-", 1)[0] for i in self.indices}
        return f"{types.pop()}-*" if len(types) == 1 else None


WHOLE = ("Image", "ParentImage", "CommandLine")


def _event_ids(export_file):
    """{line number: (EventID, {field: value})} from the export's own lines:
    the System block's EventID and, of EventData, the WHOLE fields."""
    out = {}
    try:
        lines = export_file.read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for n, line in enumerate(lines, 1):
        try:
            ev = json.loads(line)["Event"]
            eid = ev["System"]["EventID"]
        except (ValueError, KeyError, TypeError):
            continue
        data = ev.get("EventData") if isinstance(ev, dict) else None
        whole = {k: data[k] for k in WHOLE
                 if isinstance(data, dict) and isinstance(data.get(k), str) and data[k]}
        if type(eid) is int:
            out[n] = (eid, whole)
    return out


def _entries(side, host, eids):
    out = []
    for line in side.read_text(encoding="utf-8").splitlines():
        try:
            x = json.loads(line)
        except ValueError:
            continue
        w = when(x.get("time")) if isinstance(x, dict) else None
        if not (w and isinstance(x.get("_index"), str) and INDEX_FORM.match(x["_index"])
                and isinstance(x.get("_id"), str) and ID.match(x["_id"])):
            continue
        eid, whole = eids.get(x.get("line"), (None, {}))
        out.append({"host": host, "t": w[0], "event_id": eid, "whole": whole,
                    "_index": x["_index"], "_id": x["_id"]})
    return out


_ACT = ((re.compile(r"^powershell(\.exe)?\s+(-\w+\s+\w+\s+)*-c(ommand)?\s+", re.I | re.A), ""),
        (re.compile(r"^cmd(\.exe)?\s+/c\s+", re.I | re.A), ""),
        (re.compile(r'^"(.*)"$', re.A), r"\1"))


def action(cmd):
    """The command's own action: the command with its interpreter's words off."""
    c = str(cmd or "")
    for rx, rep in _ACT:
        c = rx.sub(rep, c, count=1)
    return c


HIDDEN = "(hidden)"
_SECRET = (
    re.compile(r"(?i)((?:^|(?<=\s))[/-]{1,2}(?:pass(?:word)?|pwd|p)[:=])([^\s\"']+)"),
    re.compile(r"(?i)((?:^|(?<=\s))-(?:password|pass|pwd|securepassword|accountpassword)\s+)"
               r"(['\"]?[^\s'\"]+['\"]?)"),
    re.compile(r"(?i)(convertto-securestring\s+(?:-string\s+)?)('[^']*'|\"[^\"]*\"|\S+)"),
    re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s/:@]+:)([^\s/@]+)(?=@)"),
    re.compile(r"(?i)(\b(?:pass(?:word)?|pwd)\s*=\s*)(['\"]?[^\s'\"]+['\"]?)"),
)


def hide(text):
    """text with every credential-shaped value replaced by (hidden)."""
    for rx in _SECRET:
        text = rx.sub(lambda m: m.group(1) + HIDDEN, text)
    return text


def clip(text, n=TEXT_MAX):
    """One line, at most n characters, cut at a word's end with "…"."""
    t = " ".join(unfence(text).split())
    if len(t) <= n:
        return t
    cut = t[:n]
    sp = cut.rfind(" ")
    return (cut[:sp] if sp > n // 2 else cut).rstrip(" ,;:") + "\u2026"


def row(time_s, text, host, docs, event_id=None):
    """One event row; the document from the sidecar, or null and why."""
    w = when(time_s) if time_s else None
    r = {"time": stamp(*w) if w else None, "text": clip(hide(unfence(text))), "_index": None,
         "_id": None,
         "url": None}
    if w is None:
        r["id_reason"] = "not_an_event" if time_s is None else "no_time"
    elif docs is None:
        r["id_reason"] = "no_sidecar"
    else:
        d, why = docs.find(host, w[0], w[1], event_id)
        if d:
            r.update(d)
        else:
            r["id_reason"] = why
    return r


def _plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"


CHAINSAW_HEAD = re.compile(r"^(\d+) detections? across (\d+) rules?\b")
CHAINSAW_LINE = re.compile(r"^- (\[PRIORITY\] )?\[([^\]]+)\] (.+?): (\d+) hits?, (\S+) to (\S+)")


def chainsaw_hunt(result, ctx):
    head = CHAINSAW_HEAD.match(result)
    if not head:
        return None
    rows = []
    for ln in result.splitlines()[1:]:
        m = CHAINSAW_LINE.match(ln)
        if m:
            sev = unfence(m[2]).strip().capitalize() + (", priority" if m[1] else "")
            text = f"{sev}: {unfence(m[3]).strip()}, {_plural(int(m[4]), 'hit')}"
            rows.append(row(m[5], text, ctx.host, ctx.docs))
    return f"{head[1]} detections across {head[2]} rules", rows


SHOWING = re.compile(r"\(showing (\d+) of (\d+)\b")
SAYS = ("CommandLine", "ScriptBlockText", "TargetFilename", "TargetObject", "TaskName",
        "ServiceName", "QueryName", "DestinationIp")


def _leaf(path):
    return re.split(r"[\\/]", path)[-1] if isinstance(path, str) else path


def _field(raw, name):
    """A field's string value from the event_data DFIR printed, which may be
    cut before its end (so not whole JSON): the value as far as it goes."""
    m = re.search(r'"' + name + r'": "((?:[^"\\]|\\.)*)', raw)
    if not m:
        return None
    try:
        return json.loads('"' + m[1].rstrip("\\") + '"')
    except ValueError:
        return m[1]


def says(event_data, whole=None):
    """One line from an event's fields: who started what, then the command's
    own action, else the field a person reads first. whole: the document's
    own fields from the export, which win over a printed copy cut short."""
    raw = unfence(event_data) if isinstance(event_data, str) else json.dumps(event_data)
    w = whole or {}
    image = w.get("Image") or _field(raw, "Image")
    parent = w.get("ParentImage") or _field(raw, "ParentImage")
    cmd = w.get("CommandLine") or _field(raw, "CommandLine")
    parts = []
    if image:
        parts.append(f"{_leaf(parent)} started {_leaf(image)}" if parent else _leaf(image))
    first = action(cmd) if cmd else next(
        (v for v in (_field(raw, k) for k in SAYS[1:]) if v), None)
    if first:
        parts.append(first)
    return ": ".join(parts) or raw


def get_detections(result, ctx):
    try:
        items, end = json.JSONDecoder().raw_decode(result)
    except ValueError:
        return None
    if not isinstance(items, list):
        return None
    rows = []
    for it in items:
        if not isinstance(it, dict):
            continue
        eid = unfence(str(it.get("event_id", "")))
        eid = int(eid) if eid.isdigit() else None
        host, w = unfence(it.get("computer")), when(it.get("timestamp"))
        whole = ctx.docs.whole(host, *w, eid) if ctx.docs and w else {}
        said = says(it.get("event_data"), whole)
        text = f"Event {eid}: {said}" if eid is not None else said
        rows.append(row(it.get("timestamp"), text, unfence(it.get("computer")), ctx.docs, eid))
    m = SHOWING.search(result[end:])
    count = (f"{m[2]} events, the first {m[1]} shown" if m else _plural(len(rows), "event"))
    return count, rows


DECODE_HEAD = re.compile(r"^(\d+) encoded PowerShell payload\(s\) decoded")
DECODE_LINE = re.compile(r"^- (\S+) (\S+) event (\d+) field (\S+); layers: [^;]+; (\d+) chars")
DECODED = re.compile(r"^\s+decoded \([a-z]+\): (.*)$")


def decode_powershell(result, ctx):
    head = DECODE_HEAD.match(result)
    if not head:
        return None
    rows, lines = [], result.splitlines()
    for i, ln in enumerate(lines):
        m = DECODE_LINE.match(ln)
        if not m:
            continue
        nxt = DECODED.match(lines[i + 1]) if i + 1 < len(lines) else None
        said = nxt[1] if nxt else f"{m[5]} characters, not shown"
        text = f"Event {m[3]}, {unfence(m[4])}: {said}"
        rows.append(row(m[1], text, unfence(m[2]), ctx.docs, int(m[3])))
    return f"{head[1]} encoded PowerShell payloads decoded", rows


DIGEST_LINE = re.compile(r"^- \[([^\]]+)\] (.+?): (\d+) hits?, (\S+?)(?: to \S+?)?; (.+)$")


def coverage_digest(result, ctx):
    rows = []
    for ln in result.splitlines():
        m = DIGEST_LINE.match(ln)
        if m:
            text = (f"{unfence(m[1]).strip().capitalize()}: {unfence(m[2]).strip()}, "
                    f"{_plural(int(m[3]), 'hit')}")
            rows.append(row(m[4], text, unfence(m[5]).strip(), ctx.docs))
    return (f"{_plural(len(rows), 'rule')} the model did not open", rows) if rows else None


def _tactics(x):
    """A lookup item's tactics as a list: they may come as one string,
    comma-joined."""
    t = x.get("tactics")
    if isinstance(t, str):
        return [v.strip() for v in t.split(",") if v.strip()]
    return [str(v) for v in t or []]


def attack_lookup(result, ctx):
    try:
        items = json.loads(result)
    except ValueError:
        return None
    if not (isinstance(items, list) and all(isinstance(x, dict) for x in items)):
        return None
    rows = [row(None, f"{x.get('id')} {x.get('name')} ({', '.join(_tactics(x))})", None, None)
            for x in items]
    return _plural(len(rows), "technique"), rows


def auth_summary(result, ctx):
    lines = [x for x in result.splitlines() if x.strip()]
    return (lines[0], []) if len(lines) == 1 else None


READERS = {"chainsaw_hunt": chainsaw_hunt, "get_detections": get_detections,
           "decode_powershell": decode_powershell, "coverage_digest": coverage_digest,
           "attack_lookup": attack_lookup, "auth_summary": auth_summary}


def read(tool, result, ctx):
    """(count, rows) for a tool's result in its own form, or None."""
    f = READERS.get(tool)
    got = f(result, ctx) if f and isinstance(result, str) and result else None
    if got is None:
        return None
    count, rows = got
    return count, rows[:ROWS]
