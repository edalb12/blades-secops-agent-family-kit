"""A scheduled task whose action runs hidden code (T1053.005): a task
is made or changed and its action runs PowerShell on code the task's
own record does not show as written, an encoded command, a Base64
decode or a string run as code; or mshta on an inline javascript: or
vbscript: script. A task that runs a script file, a program, or a
command written out in full is not this class."""
import html
import re

from secops_agent_core.readers.sources import windows as win

import rows as R

ENC_FLAGS = sorted({"e", "ec"} | {"encodedcommand"[:n]
                                  for n in range(2, 15)},
                   key=len, reverse=True)
ENCODED = re.compile(
    r"(?:^|[\s\"'])[-/–—](?:" + "|".join(ENC_FLAGS)
    + r")\s+[\"']?[A-Za-z0-9+/]{16,}={0,2}", re.I)
DECODED = re.compile(r"\bfrombase64string\b", re.I)
EVALUATED = re.compile(
    r"\biex\b|\binvoke-expression\b|\[scriptblock\]::create\b", re.I)
POWERSHELL = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b", re.I)
MSHTA_INLINE = re.compile(
    r"\bmshta(?:\.exe)?[\"']?\s+[\"']?(?:javascript|vbscript):", re.I)

TASK_NAME = re.compile(r"(?:^|\s)[/-]tn\s+(?:\"([^\"]*)\"|(\S+))", re.I)
TASK_RUN = re.compile(r"(?:^|\s)[/-]tr\s+(.+)$", re.I | re.S)
VERB = re.compile(r"(?:^|\s)[/-](?:create|change)\b", re.I)
EXEC = re.compile(r"<Exec>(.*?)</Exec>", re.I | re.S)
COMMAND = re.compile(r"<Command>(.*?)</Command>", re.I | re.S)
ARGUMENTS = re.compile(r"<Arguments>(.*?)</Arguments>", re.I | re.S)
TASK_EVENTS = ("4698", "4702")


def _base(path):
    return (str(path or "").replace("/", "\\").rsplit("\\", 1)[-1]
            .lower())


def hides(action):
    """How the action hides its code, as code's words joined by
    ', ', or '' when it does not."""
    a = str(action or "")
    if MSHTA_INLINE.search(a):
        return "inline script"
    if not POWERSHELL.search(a):
        return ""
    how = [w for w, rx in (("encoded command", ENCODED),
                           ("base64 decode", DECODED),
                           ("string run as code", EVALUATED))
           if rx.search(a)]
    return ", ".join(how)


def _schtasks(r):
    """(task, action, who) of a schtasks /create or /change with
    /tr, or None."""
    e = win.as_old(win.canonical(r))
    if e.action != "process_start" or _base(e.process) != "schtasks.exe":
        return None
    cmd = str(e.cmd or "")
    run = TASK_RUN.search(cmd)
    if not VERB.search(cmd) or not run:
        return None
    m = TASK_NAME.search(cmd)
    name = (m.group(1) or m.group(2)) if m else "?"
    return name, run.group(1).strip(), e.user or "?"


def _task_actions(content):
    """The Exec actions of a 4698's TaskContent, each as its command
    and arguments, unescaped (the export escapes the XML once more)."""
    xml = html.unescape(str(content or ""))
    out = []
    for x in EXEC.findall(xml):
        parts = (COMMAND.search(x), ARGUMENTS.search(x))
        out.append(" ".join(html.unescape(m.group(1)).strip()
                            for m in parts if m))
    return out


def _who(d):
    dom = str(d.get("SubjectDomainName") or "")
    user = str(d.get("SubjectUserName") or "")
    return (dom + "\\" + user if dom and user else user) or "?"


def _channel(r):
    return str(((r.get("Event") or {}).get("System") or {})
               .get("Channel") or "").lower()


def _seen(r):
    """[(task, action, who, seen)] one record shows: a 4698 or 4702
    on the Security channel, or a schtasks start."""
    eid, _, _, d = win.fields(r)
    if str(eid) in TASK_EVENTS:
        if _channel(r) != "security":
            return []
        return [(str(d.get("TaskName") or "?"), a, _who(d),
                 "Security " + str(eid))
                for a in _task_actions(d.get("TaskContent"))]
    got = _schtasks(r)
    return [got + ("schtasks",)] if got else []


def _key(host, task):
    return str(host or "").lower(), str(task).strip("\\").lower()


def found(records):
    """[dict] one per host and task whose action hides its code, in
    time order."""
    best = {}
    for r in records:
        _, time, host, _ = win.fields(r)
        for task, action, who, seen in _seen(r):
            how = hides(action)
            if not how:
                continue
            k = _key(host, task)
            if k not in best:
                best[k] = {"time": time, "host": host, "who": who,
                           "task": task, "action": action, "how": how,
                           "seen": []}
            best[k]["time"] = min(str(best[k]["time"]), str(time))
            if seen not in best[k]["seen"]:
                best[k]["seen"].append(seen)
    return sorted(best.values(), key=lambda d: (str(d["time"]), d["host"]))


MARK = "<- a scheduled task's action runs hidden code"
HEAD = ("\n\nScheduled tasks whose action runs hidden code "
        "(auto-attached, schtasks /create or /change in Sysmon 1 "
        "or Security 4688, Security 4698 or 4702; T1053.005; "
        "each line is a numbered finding: name the task, what "
        "its action runs, the account, host and time):\n")
SYSMON = "microsoft-windows-sysmon/operational"


def _hunt_rows(src):
    """Scheduled tasks whose action runs hidden code (T1053.005)."""
    return [R.Row("Task actions",
                  "{time}  {host}  {who}  task {task}  {how}: {action}"
                  "  ({seen})",
                  {"time": d["time"], "host": d["host"], "who": d["who"],
                   "task": d["task"], "how": d["how"],
                   "action": src.cut(d["action"]),
                   "seen": ", ".join(d["seen"])},
                  (R.Mark("TASK_CODE", MARK, {"name": d["task"]}),))
            for d in found(src.events(SYSMON, "Security"))]


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 20)
