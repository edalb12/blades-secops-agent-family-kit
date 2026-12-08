"""Windows event logs: EVTX through `chainsaw dump`, or JSONL in
the same shape (setup/otrf2chainsaw.py, xml2chainsaw.py,
elastic2chainsaw.py)."""
import json
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path

from ...errors import ReaderError
from ...event import Problem, time_text
from ..canonical import Builder, account_text, collapse, content_ref, precision_of
from ..events import Event

NAME = "windows"
SYSMON = "microsoft-windows-sysmon/operational"
TEXT_FIELDS = ("CommandLine", "ProcessCommandLine",
               "ScriptBlockText", "Payload")


def _is_win_jsonl(f):
    """A JSONL of Windows events: its first record has
    Event.System (our converters' shape). Okta's System Log is
    JSONL too, and isn't."""
    try:
        with open(f) as fh:
            line = fh.readline()
        e = json.loads(line)
    except (OSError, ValueError, UnicodeDecodeError):
        return False
    return isinstance(e, dict) and isinstance(
        (e.get("Event") or {}).get("System"), dict)


def jsonl_files(p):
    p = Path(p)
    fs = [p] if p.is_file() else sorted(p.rglob("*.jsonl"))
    return [f for f in fs if f.suffix == ".jsonl" and _is_win_jsonl(f)]


def is_jsonl(p):
    """True if the evidence is Windows JSONL (setup/otrf2chainsaw.py)."""
    return bool(jsonl_files(p))


def has_logs(p):
    p = Path(p)
    if p.is_file():
        return p.suffix == ".evtx" or is_jsonl(p)
    return any(p.rglob("*.evtx")) or is_jsonl(p)


def evtx_for(name, channels):
    """Is this EVTX file one of these channels' logs? Windows
    names a full log's archive Archive-<channel>-<time>.evtx
    (on one host, the only copy of the DNS Client log)."""
    n = name.lower()
    for c in channels:
        c = c.replace("/", "%4").lower()
        if n == c + ".evtx" or (n.startswith(f"archive-{c}-")
                                and n.endswith(".evtx")):
            return True
    return False


_CHUNK = 1 << 18
_DEC = json.JSONDecoder()
_WS = " \t\n\r"


class _Feed:
    """A text file read in chunks, with a cursor. `more()` appends the next
    chunk and drops what the cursor passed, so the buffer stays about one
    chunk and one record long."""

    def __init__(self, fh, chunk):
        self.fh, self.chunk = fh, chunk
        self.buf, self.at, self.gone, self.eof = "", 0, 0, False

    def more(self):
        if self.eof:
            return False
        text = self.fh.read(self.chunk)
        self.gone += self.at
        self.buf = self.buf[self.at:] + text
        self.at = 0
        self.eof = not text
        return bool(text)

    def peek(self):
        """The next character that is not white space, or "" at the end."""
        while True:
            while self.at < len(self.buf) and self.buf[self.at] in _WS:
                self.at += 1
            if self.at < len(self.buf):
                return self.buf[self.at]
            if not self.more():
                return ""

    def value(self):
        """The next JSON value, from the next character that is not white
        space. A number or literal that ends at the buffer's end, or is not
        followed by a delimiter, may run on, so it is read again with more
        text."""
        self.peek()
        while True:
            try:
                v, end = _DEC.raw_decode(self.buf, self.at)
            except json.JSONDecodeError as x:
                if self.eof:
                    raise ValueError(f"{x.msg} at char {self.gone + x.pos}") from None
                self.more()
                continue
            if not self.eof and (end == len(self.buf) or (
                    not isinstance(v, (dict, list, str))
                    and self.buf[end] not in ",] \t\n\r")):
                self.more()
                continue
            self.at = end
            return v

    def fail(self, what):
        raise ValueError(f"{what} at char {self.gone + self.at}")


def _stream_array(fh, chunk=_CHUNK):
    """The elements of the JSON array in text file `fh`, one at a time,
    as json.loads would give them. A value that is not an array is
    yielded whole; an empty file gives none. A cut or malformed text is a
    ValueError, raised after the elements before the fault."""
    feed = _Feed(fh, chunk)
    first = feed.peek()
    if first == "":
        return
    if first != "[":
        yield feed.value()
    else:
        feed.at += 1
        if feed.peek() == "]":
            feed.at += 1
        else:
            while True:
                yield feed.value()
                sep = feed.peek()
                feed.at += 1
                if sep == "]":
                    break
                if sep != ",":
                    feed.at -= 1
                    feed.fail("Expecting ',' delimiter")
    if feed.peek() != "":
        feed.fail("Extra data")


def _dump(f, problems=None):
    """One EVTX file's records, by `chainsaw dump`, one at a time (the dump is
    spooled to an anonymous temporary file and read in chunks, so memory
    follows a record and not the log). A dump that fails (exit code or output
    that is not JSON) is a problem appended to problems, or with none given a
    ReaderError; never an empty list. A dump that exits non-zero gives no
    record. One that exits 0 and is cut off or malformed partway gives the
    records before the fault, then the problem."""
    with tempfile.TemporaryFile("w+", encoding="utf-8") as spool:
        r = subprocess.run(["chainsaw", "dump", str(f), "--json"],
                           stdout=spool, stderr=subprocess.PIPE, text=True)
        why = None
        if r.returncode != 0:
            why = f"chainsaw exit {r.returncode}"
        else:
            spool.seek(0)
            try:
                yield from _stream_array(spool)
            except ValueError as x:
                why = f"chainsaw output is not JSON: {x}"
        if why:
            err = " ".join(str(r.stderr or "").split())[:300]
            p = {"kind": "dump_failed", "file": str(f), "why": why,
                 "stderr": err}
            if problems is None:
                raise ReaderError(f"{f}: {why}: {err}")
            problems.append(p)


def _jsonl(f, problems=None):
    """One JSONL file's records. A line that is not JSON
    is counted (problems, or a count on stderr), not fatal; a
    blank line is skipped."""
    bad = 0
    with open(f) as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except ValueError as x:
                bad += 1
                if problems is not None:
                    problems.append({"kind": "bad_line", "file": str(f),
                                     "line": n, "why": str(x)[:200]})
    if bad and problems is None:
        print(f"windows reader: {f}: {bad} line(s) not JSON, skipped",
              file=sys.stderr)


def records(ev, problems=None):
    """Yield every record in the evidence (EVTX or JSONL).
    problems: a list to collect what could not be read."""
    ev = Path(ev)
    if is_jsonl(ev):
        for f in jsonl_files(ev):
            yield from _jsonl(f, problems)
        return
    for f in [ev] if ev.is_file() else sorted(ev.rglob("*.evtx")):
        yield from _dump(f, problems)


def channel_records(ev, channels, problems=None):
    """Records from these channels only. For EVTX, only the
    files named for them (and their archives) are read, so it
    stays quick on a big triage collection."""
    ev = Path(ev)
    want = {c.lower() for c in channels}
    if is_jsonl(ev):
        for e in records(ev, problems):
            s = (e.get("Event") or {}).get("System") or {}
            if str(s.get("Channel") or "").lower() in want:
                yield e
        return
    files = [ev] if ev.is_file() else sorted(ev.rglob("*.evtx"))
    for f in files:
        if evtx_for(f.name, channels):
            yield from _dump(f, problems)


def fields(e):
    """(event ID, UTC time, computer, EventData) of one record."""
    ev = e.get("Event") or {}
    s = ev.get("System") or {}
    try:
        eid = int(s.get("EventID"))
    except (TypeError, ValueError):
        eid = None
    t = (s.get("TimeCreated_attributes") or {}).get(
        "SystemTime", "?")
    d = ev.get("EventData") or {}
    if not isinstance(d, dict):
        d = {}
    return eid, str(t), s.get("Computer") or "?", d


def _s(d, *keys):
    """The first of keys with a value. Windows writes "-"
    for an empty field; it is empty."""
    for k in keys:
        v = d.get(k)
        if v not in (None, "", "-"):
            return str(v)
    return ""


def _s1(d, key):
    """_s for one key (the canonical path reads about eight a record)."""
    v = d.get(key)
    if v is None or v == "" or v == "-":
        return ""
    return str(v)


def _who(d):
    """Sysmon's User, or Security's subject as DOMAIN\\name."""
    who = _s(d, "User")
    if who:
        return who
    name = _s(d, "SubjectUserName")
    dom = _s(d, "SubjectDomainName")
    return f"{dom}\\{name}" if name and dom and dom != "-" else name


def _target(d):
    name = _s(d, "TargetUserName")
    dom = _s(d, "TargetDomainName")
    return f"{dom}\\{name}" if name and dom and dom != "-" else name


SYSMON_ACTIONS = {1: "process_start", 3: "conn",
                  10: "process_access",
                  11: "file_write", 12: "registry_create",
                  13: "registry_set", 14: "registry_set",
                  22: "dns_query", 23: "file_delete",
                  26: "file_delete"}
SECURITY_ACTIONS = {4688: "process_start", 4624: "logon",
                    4625: "logon_failed", 4648: "explicit_creds",
                    4720: "account_create", 4728: "group_add",
                    4732: "group_add", 4756: "group_add",
                    4697: "service_install", 1102: "log_clear",
                    4698: "task_create", 4702: "task_create"}
OTHER_ACTIONS = {(7045, "system"): "service_install",
                 (104, "system"): "log_clear",
                 (4104, "microsoft-windows-powershell/operational"):
                     "script_block"}


def action(eid, channel):
    ch = channel.lower()
    if not ch:
        return (SYSMON_ACTIONS.get(eid)
                or SECURITY_ACTIONS.get(eid) or "other")
    if ch == SYSMON:
        return SYSMON_ACTIONS.get(eid, "other")
    if ch == "security":
        return SECURITY_ACTIONS.get(eid, "other")
    return OTHER_ACTIONS.get((eid, ch), "other")


def legacy_event(e):
    """One record as an Event, in the older shape (the canonical
    event is built beside it, and as_old falls back to this for what
    the canonical event could not hold)."""
    eid, t, host, d = fields(e)
    s = (e.get("Event") or {}).get("System") or {}
    ch = str(s.get("Channel") or "")
    act = action(eid, ch)
    if act == "registry_create" and _s(d, "EventType") == "DeleteKey":
        act = "registry_delete"
    ev = Event(time=t, host=str(host), source=NAME, action=act,
               ref=f"event {eid}", channel=ch, raw=d)
    ev.texts = tuple((k, d[k]) for k in TEXT_FIELDS
                     if isinstance(d.get(k), str) and d[k])
    if act == "explicit_creds":
        ev.user = _who(d)
        ev.effective_user = _target(d)
        ev.dst_host = _s(d, "TargetServerName")
        ev.src_ip = _s(d, "IpAddress")
        ev.process = _s(d, "ProcessName")
        return ev
    if act == "process_access":
        ev.user = _s(d, "SourceUser")
        ev.process = _s(d, "SourceImage")
        ev.resource = _s(d, "TargetImage")
        return ev
    if act in ("logon", "logon_failed"):
        ev.user = _target(d)
        ev.src_ip = _s(d, "IpAddress")
        ev.src_host = _s(d, "WorkstationName")
        ev.logon_type = _s(d, "LogonType")
        ev.auth_method = _s(d, "AuthenticationPackageName")
        ev.process = _s(d, "ProcessName")
        return ev
    ev.user = _who(d)
    ev.process = _s(d, "Image", "NewProcessName")
    ev.cmd = " ".join(_s(d, "CommandLine").split())
    ev.parent = _s(d, "ParentImage", "ParentProcessName")
    ev.parent_cmd = " ".join(_s(d, "ParentCommandLine").split())
    if act in ("file_write", "file_delete"):
        ev.file = _s(d, "TargetFilename")
    elif act in ("registry_set", "registry_create", "registry_delete"):
        ev.reg_key = _s(d, "TargetObject")
        ev.reg_data = _s(d, "Details")
    elif act == "conn":
        ev.src_ip = _s(d, "SourceIp")
        ev.dst_ip = _s(d, "DestinationIp")
        ev.dst_port = _s(d, "DestinationPort")
        ev.domain = _s(d, "DestinationHostname")
    elif act == "dns_query":
        ev.domain = _s(d, "QueryName")
    elif act == "task_create":
        ev.user = _s(d, "SubjectUserName")
        ev.resource = _s(d, "TaskName")
        ev.cmd = " ".join(_s(d, "TaskContent").split())[:2000]
    elif act == "service_install":
        ev.process = _s(d, "ImagePath", "ServiceFileName")
        ev.resource = _s(d, "ServiceName")
    elif act == "script_block":
        ev.cmd = " ".join(_s(d, "ScriptBlockText").split())
    return ev


_DATASETS = {SYSMON: "windows.sysmon_operational",
             "security": "system.security", "system": "system.system",
             "application": "system.application",
             "microsoft-windows-powershell/operational":
                 "windows.powershell_operational"}
LOGON_TYPES = {"2": "Interactive", "3": "Network", "4": "Batch",
               "5": "Service", "7": "Unlock", "8": "NetworkCleartext",
               "9": "NewCredentials", "10": "RemoteInteractive",
               "11": "CachedInteractive"}
_LOGON_NUMBERS = {v: k for k, v in LOGON_TYPES.items()}
_EXTRA = {"4702": "task_update"}


@lru_cache(maxsize=256)
def _dataset(ch):
    low = ch.lower()
    if low in _DATASETS:
        return _DATASETS[low]
    slug = "".join(c if c.isalnum() else "_" for c in low).strip("_")
    return f"windows.{slug or 'unknown'}"


def _canonical_action(eid, act, d):
    """The 27-action name for today's action, and the outcome a failed
    logon says. 4702 is task_update (it was task_create); a deleted
    registry value is registry_delete (it was registry_create)."""
    if act == "logon_failed":
        return "logon", "failure"
    if act == "task_create" and eid == 4702:
        return "task_update", None
    if act == "registry_create" and _s1(d, "EventType") == "DeleteValue":
        return "registry_delete", None
    return act, None


def _who_account(b, slot, d):
    who = _s1(d, "User")
    if who:
        b.account(slot, who)
        return
    name, dom = _s1(d, "SubjectUserName"), _s1(d, "SubjectDomainName")
    b.identity(slot, name, dom if name and dom else None)


def _target_account(b, slot, d):
    name, dom = _s1(d, "TargetUserName"), _s1(d, "TargetDomainName")
    b.identity(slot, name, dom if name and dom else None)


def _port(b, name, value):
    if not value:
        return
    if value.isascii() and value.isdigit() and str(int(value)) == value \
            and int(value) <= 65535:
        b.put(name, int(value))
    else:
        b.refuse(name)


def _acts(b, act, d):
    """The fields each action reads (today's to_event, by action)."""
    if act == "explicit_creds":
        _who_account(b, "user", d)
        _target_account(b, "user.effective", d)
        b.put("destination.domain", _s1(d, "TargetServerName"))
        b.put("source.ip", _s1(d, "IpAddress"))
        b.put("process.executable", _s1(d, "ProcessName"))
    elif act == "process_access":
        b.account("user", _s1(d, "SourceUser"))
        b.put("process.executable", _s1(d, "SourceImage"))
        b.put("secops.process.target.executable", _s1(d, "TargetImage"))
    elif act in ("logon", "logon_failed"):
        _target_account(b, "user", d)
        b.put("source.ip", _s1(d, "IpAddress"))
        b.put("source.domain", _s1(d, "WorkstationName"))
        lt = _s1(d, "LogonType")
        if lt in LOGON_TYPES:
            b.put("secops.logon.type", LOGON_TYPES[lt])
        elif lt:
            b.refuse("secops.logon.type", "not_in_set")
        b.put("secops.auth.method", _s1(d, "AuthenticationPackageName"))
        b.put("process.executable", _s1(d, "ProcessName"))
    else:
        _plain(b, act, d)


def _plain(b, act, d):
    _who_account(b, "user", d)
    b.put("process.executable", _s(d, "Image", "NewProcessName"))
    b.put("process.command_line", _s1(d, "CommandLine"))
    b.put("process.parent.executable", _s(d, "ParentImage", "ParentProcessName"))
    b.put("process.parent.command_line", _s1(d, "ParentCommandLine"))
    if act in ("file_write", "file_delete"):
        b.put("file.path", _s1(d, "TargetFilename"))
    elif act in ("registry_set", "registry_create", "registry_delete"):
        b.put("registry.path", _s1(d, "TargetObject"))
        b.put("registry.data.strings", (_s1(d, "Details"),) if _s1(d, "Details") else ())
        b.put("event.action", _s1(d, "EventType"))
    elif act == "conn":
        b.put("source.ip", _s1(d, "SourceIp"))
        b.put("destination.ip", _s1(d, "DestinationIp"))
        _port(b, "destination.port", _s1(d, "DestinationPort"))
        b.put("destination.domain", _s1(d, "DestinationHostname"))
    elif act == "dns_query":
        b.put("dns.question.name", _s1(d, "QueryName"))
    elif act == "task_create":
        b.put("secops.task.name", _s1(d, "TaskName"))
        b.put("secops.task.content", _s1(d, "TaskContent"))
        if _s1(d, "User"):
            b.refuse("user")
    elif act == "service_install":
        b.put("secops.service.image", _s(d, "ImagePath", "ServiceFileName"))
        b.put("service.name", _s1(d, "ServiceName"))
    elif act == "script_block":
        b.put("secops.script.text", _s1(d, "ScriptBlockText"))


def _ref(s, eid, host, t):
    rid = s.get("EventRecordID")
    if rid in (None, ""):
        return None
    return f"windows:{host}/{s.get('Channel') or ''}/{rid}/{t}"


def canonical(e, tally=None):
    """One record as a canonical event (or a Problem when its time is
    not one). raw is the whole record, System and EventData."""
    eid, t, host, d = fields(e)
    s = (e.get("Event") or {}).get("System") or {}
    ch = str(s.get("Channel") or "")
    act = action(eid, ch)
    if act == "registry_create" and _s1(d, "EventType") == "DeleteKey":
        act = "registry_delete"
    cact, outcome = _canonical_action(eid, act, d)
    b = Builder(tally)
    v = b.vals
    v["secops.ref"] = _ref(s, eid, host, t) or content_ref("windows", e)
    v["@timestamp"], v["secops.action"] = t, cact
    p = precision_of(t)
    if p:
        v["secops.time.precision"] = p
    if host != "?":
        b.put("host.name", host)
    if ch:
        v["secops.channel"] = ch
    v["event.dataset"] = _dataset(ch)
    if eid is not None:
        v["event.code"] = str(eid)
    rid = s.get("EventRecordID")
    if isinstance(rid, (int, str)) and not isinstance(rid, bool):
        b.put("secops.record_id", rid)
    if outcome:
        v["event.outcome"] = outcome
    _acts(b, act, d)
    return b.finish(e)


def as_old(ev):
    """Today's Event from a canonical one: what `to_event` has always
    given. A Problem, or an event that left a field out (its raw holds
    the record), takes the old extraction for the whole event."""
    if isinstance(ev, Problem) or ev.invalid:
        return legacy_event(ev.raw)
    g = ev._v.get
    d = (ev.raw.get("Event") or {}).get("EventData") or {}
    if not isinstance(d, dict):
        d = {}
    act = g("secops.action")
    if act == "task_update":
        act = "task_create"
    elif act == "registry_delete" and g("event.action") == "DeleteValue":
        act = "registry_create"
    elif act == "logon" and g("event.outcome") == "failure":
        act = "logon_failed"
    out = Event(time=time_text(ev.time), host=g("host.name") or "?",
                source=NAME, action=act, ref=f"event {g('event.code')}",
                channel=g("secops.channel", ""), raw=d)
    out.texts = tuple((k, d[k]) for k in TEXT_FIELDS
                      if isinstance(d.get(k), str) and d[k])
    _old_fields(out, ev, act)
    return out


def _old_fields(out, ev, act):
    g = ev._v.get
    name = lambda n: account_text(g(n))          # noqa: E731
    if act == "explicit_creds":
        out.user, out.effective_user = name("user"), name("user.effective")
        out.dst_host = g("destination.domain", "")
        out.src_ip, out.process = g("source.ip", ""), g("process.executable", "")
    elif act == "process_access":
        out.user, out.process = name("user"), g("process.executable", "")
        out.resource = g("secops.process.target.executable", "")
    elif act in ("logon", "logon_failed"):
        out.user, out.src_ip = name("user"), g("source.ip", "")
        out.src_host = g("source.domain", "")
        lt = g("secops.logon.type")
        out.logon_type = _LOGON_NUMBERS[lt] if lt else ""
        out.auth_method = g("secops.auth.method", "")
        out.process = g("process.executable", "")
    else:
        _old_plain(out, ev, act, name)


def _old_plain(out, ev, act, name):
    g = ev._v.get
    out.user = name("user")
    out.process = g("process.executable", "")
    out.cmd = collapse(g("process.command_line", ""))
    out.parent = g("process.parent.executable", "")
    out.parent_cmd = collapse(g("process.parent.command_line", ""))
    if act in ("file_write", "file_delete"):
        out.file = g("file.path", "")
    elif act in ("registry_set", "registry_create", "registry_delete"):
        out.reg_key = g("registry.path", "")
        out.reg_data = (g("registry.data.strings") or ("",))[0]
    elif act == "conn":
        out.src_ip, out.dst_ip = g("source.ip", ""), g("destination.ip", "")
        p = g("destination.port")
        out.dst_port = str(p) if p is not None else ""
        out.domain = g("destination.domain", "")
    elif act == "dns_query":
        out.domain = g("dns.question.name", "")
    elif act == "task_create":
        ident = g("user")
        out.user = ident.name or "" if ident else ""
        out.resource = g("secops.task.name", "")
        out.cmd = collapse(g("secops.task.content", ""))[:2000]
    elif act == "service_install":
        out.process = g("secops.service.image", "")
        out.resource = g("service.name", "")
    elif act == "script_block":
        out.cmd = collapse(g("secops.script.text", ""))


def to_event(e):
    """One record as an Event: the canonical event, rendered back."""
    return as_old(canonical(e))


def canonical_events(p, problems=None, coverage=None):
    """Every record of the evidence as a canonical event. A Coverage
    gets each event counted under "windows"."""
    tally = coverage.mapping("windows") if coverage else None
    for r in records(p, problems):
        yield canonical(r, tally)
