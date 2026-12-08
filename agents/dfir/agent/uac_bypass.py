"""UAC bypass by a user-hive handler hijack (T1548.002)."""
import re
from datetime import datetime, timezone

from secops_agent_core.readers.sources import windows as win

import rows as R

AUTO_ELEVATE = frozenset({
    "fodhelper.exe", "computerdefaults.exe", "eventvwr.exe",
    "compmgmtlauncher.exe", "sdclt.exe", "slui.exe", "changepk.exe",
    "wsreset.exe"})
USER_CLASSES = re.compile(
    r"^(?:hkcu|hkey_current_user)\\software\\classes\\"
    r"|^(?:hku|hkey_users|\\registry\\user)\\[^\\]+"
    r"(?:_classes\\|\\software\\classes\\)", re.I)
HANDLER = re.compile(
    r"\\shell\\[^\\]+\\command"
    r"(?:\\(?:\(default\)|delegateexecute|isolatedcommand))?$", re.I)
WINDOW = 300
SLACK = 2
LEVELS = {"untrusted": 0, "low": 1, "appcontainer": 1, "medium": 2,
          "mediumplus": 2, "high": 3, "system": 4,
          "s-1-16-0": 0, "s-1-16-4096": 1, "s-1-16-8192": 2,
          "s-1-16-8448": 2, "s-1-16-12288": 3, "s-1-16-16384": 4}
NAMES = {0: "Untrusted", 1: "Low", 2: "Medium", 3: "High", 4: "System"}
SYSMON = "microsoft-windows-sysmon/operational"
SOURCES = ("Sysmon 12", "Sysmon 13", "Sysmon 1", "Security 4688")


def _base(path):
    return (str(path or "").replace("/", "\\").rsplit("\\", 1)[-1]
            .lower())


def _pid(v):
    try:
        return int(str(v).strip(), 0)
    except (TypeError, ValueError):
        return None


def _when(t):
    """A record's time, in UTC when it names no zone; None if not a
    time."""
    try:
        w = datetime.fromisoformat(
            str(t).replace("Z", "+00:00").replace(" ", "T"))
    except ValueError:
        return None
    return w if w.tzinfo else w.replace(tzinfo=timezone.utc)


def _channel(r):
    return str(((r.get("Event") or {}).get("System") or {})
               .get("Channel") or "").lower()


def _s(d, *keys):
    for k in keys:
        v = d.get(k)
        if v not in (None, "", "-"):
            return str(v)
    return ""


class Proc:
    """A process as a record names it: host, guid, pid, image."""

    def __init__(self, host, guid, pid, image):
        self.host, self.guid = str(host).lower(), str(guid or "")
        self.pid, self.image = _pid(pid), _base(image)

    def same(self, o):
        if self.host != o.host:
            return False
        if self.guid and o.guid:
            return self.guid.lower() == o.guid.lower()
        return (self.pid is not None and self.pid == o.pid
                and (not self.image or not o.image
                     or self.image == o.image))


def _start(r, eid, t, host, d):
    """A process start: its Proc, its parent's, level, image, cmd,
    who, time, seen; or None."""
    ch = _channel(r)
    if eid == 1 and ch == SYSMON:
        me = Proc(host, d.get("ProcessGuid"), d.get("ProcessId"),
                  d.get("Image"))
        up = Proc(host, d.get("ParentProcessGuid"),
                  d.get("ParentProcessId"), d.get("ParentImage"))
        level, seen = d.get("IntegrityLevel"), "Sysmon 1"
        who = _s(d, "User")
    elif eid == 4688 and ch == "security":
        me = Proc(host, "", d.get("NewProcessId"), d.get("NewProcessName"))
        up = Proc(host, "", d.get("ProcessId"), d.get("ParentProcessName"))
        level, seen = d.get("MandatoryLabel"), "Security 4688"
        who = "\\".join(x for x in (_s(d, "SubjectDomainName"),
                                    _s(d, "SubjectUserName")) if x)
    else:
        return None
    return {"me": me, "up": up, "time": t, "when": _when(t), "seen": seen,
            "level": LEVELS.get(str(level or "").strip().lower()),
            "image": me.image, "cmd": " ".join(_s(d, "CommandLine").split()),
            "who": who, "host": str(host)}


def _handler(r, eid, t, host, d):
    """A write (or removal) of a user handler: (Proc, key, removed,
    time, seen), or None."""
    if eid not in (12, 13) or _channel(r) != SYSMON:
        return None
    key = _s(d, "TargetObject")
    if not USER_CLASSES.search(key) or not HANDLER.search(key):
        return None
    removed = _s(d, "EventType").lower() in ("deletekey", "deletevalue")
    me = Proc(host, d.get("ProcessGuid"), d.get("ProcessId"), d.get("Image"))
    return me, key, removed, t, "Sysmon %d" % eid


def _within(times, b):
    """b is from a write at one of times to WINDOW seconds after
    (an unknown time is not held against it)."""
    for a in times:
        if a is None or b is None:
            return True
        if -SLACK <= (b - a).total_seconds() <= WINDOW:
            return True
    return False


def _command_key(key):
    """The handler's shell\\<verb>\\command key, without a value."""
    m = re.search(r"^.*?\\shell\\[^\\]+\\command", key, re.I)
    return (m.group(0) if m else key).lower()


class _Index:
    """Process starts by their own and their parent's guid and pid."""

    def __init__(self, starts):
        self.me, self.up = {}, {}
        for s in starts:
            for k in self._keys(s["me"]):
                self.me.setdefault(k, []).append(s)
            for k in self._keys(s["up"]):
                self.up.setdefault(k, []).append(s)

    @staticmethod
    def _keys(p):
        out = []
        if p.guid:
            out.append(("g", p.host, p.guid.lower()))
        if p.pid is not None:
            out.append(("p", p.host, p.pid))
        return out

    def _get(self, table, p, side):
        seen, out = set(), []
        for k in self._keys(p):
            for s in table.get(k, ()):
                if id(s) not in seen and s[side].same(p):
                    seen.add(id(s))
                    out.append(s)
        return out

    def own(self, p):
        """The starts of p itself."""
        return self._get(self.me, p, "me")

    def children(self, p):
        """The starts whose parent is p."""
        return self._get(self.up, p, "up")


def _read(records):
    """The handler writes by writer, the removals, the starts."""
    writes, removals, starts = {}, [], []
    for r in records:
        eid, t, host, d = win.fields(r)
        h = _handler(r, eid, t, host, d)
        if h and h[2]:
            removals.append(h)
        elif h:
            k = (h[0].host, h[0].guid.lower(), h[0].pid, h[0].image)
            writes.setdefault(k, []).append(h)
        else:
            s = _start(r, eid, t, host, d)
            if s:
                starts.append(s)
    return writes, removals, starts


def _bypasses(ix, hs):
    """(launch, child, launcher's level) for one writer's handler
    writes hs: the writer or its parent starts an auto-elevating
    binary at High or above, whose child runs higher than the
    launcher, both within WINDOW of a write."""
    proc, times = hs[0][0], [_when(h[3]) for h in hs]
    by = [proc] + [s["up"] for s in ix.own(proc)]
    known = [s["level"] for p in by for s in ix.own(p) + ix.children(p)
             if s["level"] is not None]
    if not known:
        return
    base = min(known)
    for e in (e for p in by for e in ix.children(p)):
        if (e["image"] in AUTO_ELEVATE and (e["level"] or 0) >= 3
                and _within(times, e["when"])):
            for c in ix.children(e["me"]):
                if ((c["level"] or 0) >= 3 and c["level"] > base
                        and _within(times, c["when"])):
                    yield e, c, base


def found(records):
    """[dict] one per host, launcher and binary, in time order."""
    writes, removals, starts = _read(records)
    ix, best = _Index(starts), {}
    for hs in writes.values():
        for e, c, base in _bypasses(ix, hs):
            _add(best, hs, e, c, base)
    for proc, key, _, _, _ in removals:
        for k, v in best.items():
            if k[0] == proc.host and _command_key(key) == _command_key(
                    v["key"]):
                v["removed"] = "key removed"
    return sorted(best.values(), key=lambda d: (str(d["time"]), d["host"]))


def _add(best, hs, e, c, base):
    proc = hs[0][0]
    first = min(hs, key=lambda h: str(h[3]))
    k = (proc.host, e["up"].image or proc.image, e["image"])
    if k not in best:
        best[k] = {"time": first[3], "host": e["host"],
                   "who": c["who"] or e["who"] or "?",
                   "writer": proc.image, "launcher": k[1],
                   "key": first[1], "bin": e["image"], "child": c["image"],
                   "cmd": c["cmd"],
                   "levels": NAMES[base] + " -> " + NAMES[c["level"]],
                   "removed": "", "seen": {h[4] for h in hs}}
    best[k]["seen"] |= {e["seen"], c["seen"]}


MARK = "<- a UAC bypass: an auto-elevating binary ran a user-set handler"
HEAD = ("\n\nUAC bypass by a user-hive handler (auto-attached, Sysmon "
        "12 or 13 on a shell verb's command under the user's Classes, "
        "then the writer or its parent starts an auto-elevating binary "
        "whose child runs at higher integrity, Sysmon 1 or Security "
        "4688; T1548.002; each line is a numbered finding: name the "
        "binary, its child, the key, the account, host and time):\n")


def _hunt_rows(src):
    """UAC bypasses by a user-hive handler (T1548.002)."""
    return [R.Row("UAC bypass",
                  "{time}  {host}  {who}  {writer} set {key}; {launcher} "
                  "started {bin}, whose child {child} ran {levels}: {cmd}"
                  "{removed}  ({seen})",
                  {"time": d["time"], "host": d["host"], "who": d["who"],
                   "writer": d["writer"], "key": d["key"],
                   "launcher": d["launcher"], "bin": d["bin"],
                   "child": d["child"], "levels": d["levels"],
                   "cmd": src.cut(d["cmd"]),
                   "removed": "; " + d["removed"] if d["removed"] else "",
                   "seen": ", ".join(x for x in SOURCES if x in d["seen"])},
                  (R.Mark("UAC_BYPASS", MARK, {"bin": d["bin"]}),))
            for d in found(src.events(SYSMON, "Security"))]


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 20)
