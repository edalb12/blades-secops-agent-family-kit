"""A PsExec-style remote command client (T1569.002 Service
Execution; T1021.002 as well when the computer is another host): a
process start whose command line names a bare \\\\computer (a name
or address, no share path) and, after it, a program to run there.
PsExec and its kin take that form whatever the binary is called: the
client asks a service on that computer to run the program."""
import ipaddress
import re

from secops_agent_core.readers.sources import windows as win

import rows as R

WRAPPERS = ("cmd", "powershell", "pwsh", "wscript", "cscript", "mshta")
NOT_RUN = ("sc", "pskill", "pssuspend", "pslist", "psservice", "psinfo",
           "psloggedon", "psfile", "psgetsid", "pspasswd",
           "psshutdown", "psloglist",
           "schtasks", "at")
WORD = re.compile(r'"[^"]*"|\S+')
COMPUTER = re.compile(r"\\\\([\w.:,*\[\]-]+)")
PROGRAM_EXT = (".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js",
               ".hta")
SHELL_WORDS = ("cmd", "powershell", "pwsh")


def _base(path):
    return (str(path or "").replace("/", "\\").rsplit("\\", 1)[-1]
            .lower())


def _stem(path):
    """A binary's name without .exe or a 64 suffix: pskill64 is
    pskill."""
    s = _base(path).removesuffix(".exe")
    return s.removesuffix("64")


def _is_program(word):
    w = _base(word)
    return w.endswith(PROGRAM_EXT) or w in SHELL_WORDS


def target(cmd):
    """(computer, program) a client's command line names: the first
    bare \\\\computer, before any program word, and the first
    program word after it; None when the line has no such pair."""
    words = [w.strip('"') for w in WORD.findall(str(cmd or ""))][1:]
    for i, w in enumerate(words):
        if _is_program(w):
            return None
        m = COMPUTER.fullmatch(w)
        if m:
            prog = next((x for x in words[i + 1:] if _is_program(x)), None)
            return (m.group(1), _base(prog)) if prog else None
    return None


def _loopback(name):
    try:
        return ipaddress.ip_address(name.strip("[]")).is_loopback
    except ValueError:
        return False


def this_host(computer, host):
    """Whether \\\\computer is the host the record came from:
    loopback, localhost, '.', or the host's own name."""
    c = computer.lower().rstrip(".") or "."
    short = str(host or "").lower().split(".", 1)[0]
    return (c in (".", "localhost") or _loopback(c)
            or c.split(".", 1)[0] == short)


def _starts(records):
    out = []
    for r in records:
        e = win.as_old(win.canonical(r))
        if e.action == "process_start":
            _, e.time, e.host, _ = win.fields(r)
            out.append(e)
    return out


def _one(e):
    """The finding for one start, or None outside the class."""
    if _stem(e.process) in WRAPPERS + NOT_RUN:
        return None
    got = target(e.cmd)
    if not got:
        return None
    computer, program = got
    return {"time": e.time, "host": e.host, "who": e.user or "?",
            "parent": _base(e.parent) or "-", "client": _base(e.process),
            "computer": computer, "program": program,
            "here": this_host(computer, e.host), "cmd": e.cmd}


def launches(records):
    """[dict] one per client start, in time order; Sysmon and 4688
    of one start (host, second, command) are one."""
    best = {}
    for e in _starts(records):
        got = _one(e)
        if got:
            k = (got["host"], str(got["time"])[:19], got["cmd"])
            best.setdefault(k, got)
    return sorted(best.values(), key=lambda d: (str(d["time"]), d["host"]))


MARK = ("<- a remote command client: a service on that "
        "computer runs the program")
FORM = ("{time}  {host}  {who}  {parent} -> {client}: a "
        "remote command client runs {program} on "
        "\\\\{computer} (%s); {cmd}")
HEAD = ("\n\nPsExec-style remote command clients "
        "(auto-attached, Sysmon 1 or Security 4688; each line "
        "is a numbered finding: name the client, the program, "
        "the computer it ran on, the account, host and "
        "time):\n")
SYSMON = "microsoft-windows-sysmon/operational"


def _hunt_rows(src):
    """PsExec-style remote command clients (T1569.002; T1021.002
    for another host). The loopback form (the computer is this
    host) is a row with no mark: scripted tests
    start commands that way; an attacker after SYSTEM here names
    no computer at all."""
    return [R.Row("Remote commands",
                  FORM % ("this host" if d["here"] else "another host"),
                  {"time": d["time"], "host": d["host"], "who": d["who"],
                   "parent": d["parent"], "client": d["client"],
                   "program": d["program"], "computer": d["computer"],
                   "cmd": src.cut(d["cmd"])},
                  () if d["here"] else
                  (R.Mark("REMOTE_EXEC", MARK, {"client": d["client"]}),))
            for d in launches(src.events(SYSMON, "Security"))]


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 20)
