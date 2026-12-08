"""A shell or script host started by rundll32 (T1218.011): a process
start whose parent is rundll32.exe and whose own image is cmd,
PowerShell, pwsh, wscript, cscript or mshta. Code run through a DLL's
entry point (a planted DLL, or a Windows DLL's export that hands its
argument to the shell) handed off to an interpreter.
"""
import re

from secops_agent_core.readers.sources import windows as win

import rows as R

SHELLS = ("cmd", "powershell", "pwsh", "wscript", "cscript", "mshta")
ENTRY = re.compile(
    r"rundll32(?:\.exe)?\"?\s+\"?([^\",]+?)\"?\s*,\s*\"?([^\s,\"]+)",
    re.I)


def _base(path):
    return (str(path or "").replace("/", "\\").rsplit("\\", 1)[-1]
            .lower())


def _pid(v):
    """A process ID as Sysmon (decimal) or 4688 (hex) writes it."""
    s = str(v or "").strip().lower()
    try:
        return int(s, 16) if s.startswith("0x") else int(s)
    except ValueError:
        return None


def entry(cmd):
    """(DLL file name, entry point) rundll32's command ran, or
    ("", "") when the command names none."""
    m = ENTRY.search(str(cmd or ""))
    if not m:
        return "", ""
    return _base(m.group(1).strip()), m.group(2)


def _own_pid(e):
    raw = e.raw or {}
    return _pid(raw.get("NewProcessId") or raw.get("ProcessId"))


def _parent_pid(e):
    raw = e.raw or {}
    if "NewProcessId" in raw:
        return _pid(raw.get("ProcessId"))
    return _pid(raw.get("ParentProcessId"))


def _starts(records):
    """Process starts, read by the core (as_old), each with the
    host and time its record wrote."""
    out = []
    for r in records:
        e = win.as_old(win.canonical(r))
        if e.action == "process_start":
            _, e.time, e.host, _ = win.fields(r)
            out.append(e)
    return out


def _rundll_cmds(starts):
    """{(host, pid): command} of every rundll32 start."""
    out = {}
    for e in starts:
        if _base(e.process) == "rundll32.exe" and e.cmd:
            pid = _own_pid(e)
            if pid is not None:
                out.setdefault((e.host, pid), e.cmd)
    return out


def _is_launch(e):
    return (_base(e.parent) == "rundll32.exe"
            and _base(e.process).removesuffix(".exe") in SHELLS)


def _one(e, cmds):
    """The finding for one child: its rundll32 command from the
    child's own record, else from rundll32's start by ID."""
    parent_cmd = e.parent_cmd or cmds.get((e.host, _parent_pid(e)), "")
    dll, point = entry(parent_cmd)
    return {"time": e.time, "host": e.host, "who": e.user or "?",
            "parent_cmd": parent_cmd or "-", "dll": dll, "entry": point,
            "child": _base(e.process),
            "cmd": e.cmd or _base(e.process)}


def launches(records):
    """[dict] one per shell or script host rundll32 started, in
    time order; Sysmon and 4688 of one process (host, second,
    command) are one, the one that knows rundll32's DLL kept."""
    starts = _starts(records)
    cmds = _rundll_cmds(starts)
    best = {}
    for e in starts:
        if not _is_launch(e):
            continue
        got = _one(e, cmds)
        k = (got["host"], str(got["time"])[:19], got["cmd"])
        if k not in best or (got["dll"] and not best[k]["dll"]):
            best[k] = got
    return sorted(best.values(), key=lambda d: (str(d["time"]), d["host"]))


MARK = "<- a shell or script host started by rundll32"
HEAD = ("\n\nShells and script hosts started by rundll32 "
        "(auto-attached, Sysmon 1 or Security 4688; each line "
        "is a numbered finding: name the DLL and entry point "
        "rundll32 ran, the child's command, the account, host "
        "and time):\n")
SYSMON = "microsoft-windows-sysmon/operational"


def _hunt_rows(src):
    """Shells and script hosts started by rundll32 (T1218.011)."""
    return [R.Row("Proxy execution",
                  "{time}  {host}  {who}  {parent_cmd} -> {cmd}",
                  {"time": d["time"], "host": d["host"], "who": d["who"],
                   "parent_cmd": src.cut(d["parent_cmd"]),
                   "cmd": src.cut(d["cmd"])},
                  (R.Mark("PROXY_SHELL", MARK,
                          {"dll": d["dll"], "child": d["child"]}),))
            for d in launches(src.events(SYSMON, "Security"))]


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 20)
