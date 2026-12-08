"""Hunt: persistence census."""
import re
from collections import defaultdict

from .common import (Lead, Result, SCRIPT_HOSTS,
                     SHELL_CMD, USER_APPS, WRITABLE, asks, base,
                     clean_path, cut, exe_of, row, ts)

NAME = "persistence"
TITLE = "Persistence census: services, tasks, Run keys"
ATTACK = ["T1543.003", "T1053.005", "T1547.001", "T1546.012",
          "T1547.004"]
HYPOTHESIS = ("Something set itself, or a command, to start "
              "again: a service, task, Run key or Startup file "
              "that isn't an installed program's.")
NEEDS = ["service_install (7045, 4697)",
         "registry_set (Sysmon 13)",
         "file_write (Sysmon 11)",
         "task created (4698)",
         "process_start command lines (sc, schtasks, reg)"]
BENIGN = ("Installers and Windows: services pointing into "
          "Program Files or System32, made by services.exe or "
          "msiexec; per-user service copies (name_1a2b3); "
          "Defender's and OneDrive's own Run keys; an admin's "
          "script in Program Files run at logon.")
ESCALATE = ("It runs a shell command or a binary from a "
            "user-writable folder, it was made by a process "
            "that is itself a lead, it was made on another "
            "host, or it was removed again soon after.")
KQL = """union
 (DeviceRegistryEvents | where RegistryKey has_any
    (@"\\CurrentVersion\\Run", @"\\Services\\", @"\\Winlogon",
     "Image File Execution Options")),
 (DeviceEvents | where ActionType in
    ("ServiceInstalled", "ScheduledTaskCreated")),
 (DeviceFileEvents | where FolderPath has @"\\Start Menu\\Programs\\Startup\\")
| summarize hosts=dcount(DeviceName), n=count()
    by RegistryValueName, RegistryValueData, FileName,
       InitiatingProcessFolderPath
| order by hosts asc"""
SIGMA = """title: Service or task that runs a shell command
logsource: {product: windows, service: system}
detection:
  sel: {EventID: 7045}
  shell:
    ImagePath|contains: ['cmd.exe /c', 'cmd /c', 'powershell',
      '\\\\Users\\\\Public\\\\', '\\\\Windows\\\\Temp\\\\']
  condition: sel and shell
level: high"""

RUN = re.compile(r"\\currentversion\\(?:run|runonce|runonceex|"
                 r"policies\\explorer\\run)\\([^\\]+)$", re.I)
SVC = re.compile(r"\\services\\([^\\]+)\\(?:imagepath|"
                 r"parameters\\servicedll)$", re.I)
HIJACK = re.compile(
    r"winlogon\\(shell|userinit|notify)$|image file execution "
    r"options\\([^\\]+)\\debugger$|silentprocessexit\\([^\\]+)\\"
    r"monitorprocess$|\\windows\\appinit_dlls$|\\environment\\"
    r"(userinitmprlogonscript)$|command processor\\(autorun)$",
    re.I)
STARTUP = re.compile(r"\\start menu\\programs\\startup\\([^\\]+)$",
                     re.I)
TASKFILE = re.compile(r"\\windows\\system32\\tasks\\(.+)$", re.I)
SC = re.compile(r"\bsc(?:\.exe)?\s+(\\\\\S+\s+)?(create|config)\s+"
                r"(\S+)(.*?binpath=\s*(\"[^\"]*\"|\\\"[^\"]*?\\\"|\S+))?",
                re.I)
SCHT = re.compile(r"\bschtasks(?:\.exe)?\s.*?/create\b(.*)", re.I)
REGRUN = re.compile(r"\breg(?:\.exe)?\s+add\s+\"?([^\"]*\\run(?:once)?)"
                    r"\"?.*?/v\s+\"?([^\"/]+?)\"?\s+.*?/d\s+"
                    r"(\"[^\"]*\"|\S+)", re.I)
PER_USER = re.compile(r"_[0-9a-f]{4,8}$", re.I)
CLEANUP = 3600
PIVOT = {
    "service": 'DeviceRegistryEvents | where RegistryKey has '
               '@"\\Services\\{n}"',
    "run key": 'DeviceRegistryEvents | where RegistryValueName '
               '=~ "{n}"',
    "hijack": 'DeviceRegistryEvents | where RegistryKey has "{n}"',
    "startup folder": 'DeviceFileEvents | where FileName =~ "{n}"',
    "task": 'DeviceEvents | where ActionType startswith '
            '"ScheduledTask" and AdditionalFields has "{n}"',
}


def _arg(s, flag):
    m = re.search(rf"{flag}\s+(\\?\"[^\"]*?\\?\"|\S+)", s, re.I)
    return m.group(1).strip('\\"') if m else ""


def _registry_items(e):
    """The first of run key, service or hijack that the key names."""
    k = e.reg_key
    m = RUN.search(k)
    if m:
        return [("run key", e.host, m.group(1), e.reg_data, e, "")]
    m = SVC.search(k)
    if m:
        return [("service", e.host, m.group(1), e.reg_data, e, "")]
    m = HIJACK.search(k)
    if m:
        name = next(g for g in m.groups() if g)
        return [("hijack", e.host, name, e.reg_data, e, "")]
    return []


def _file_items(e):
    """A Startup-folder file, else a task file."""
    m = STARTUP.search(e.file)
    if m:
        return [("startup folder", e.host, m.group(1), e.file, e, "")]
    m = TASKFILE.search(e.file)
    if m:
        return [("task", e.host, m.group(1), "", e, "")]
    return []


def _task_event_items(e):
    """A scheduled-task creation (event 4698)."""
    name = str(e.raw.get("TaskName") or "").lstrip("\\")
    x = str(e.raw.get("TaskContent") or "")
    cmd = " ".join(re.findall(
        r"<(?:Command|Arguments)>(.*?)</", x, re.S))
    return [("task", e.host, name, cmd, e, "")]


def _command_items(e):
    """Service, task and run-key sightings in a command line."""
    out = []
    c = e.cmd
    for m in SC.finditer(c):
        rest = re.split(r"[;&|\n]", c[m.end(3):])[0]
        tgt = (m.group(5) or "").strip('\\"') or (
            f"{m.group(2)}: {rest.strip()}" if rest.strip()
            else m.group(2))
        out.append(("service", e.host, m.group(3).strip('\\"'),
                    tgt, e, (m.group(1) or "").strip()
                    .lstrip("\\")))
    m = SCHT.search(c)
    if m:
        rest = m.group(1)
        out.append(("task", e.host, _arg(rest, "/tn"),
                    _arg(rest, "/tr"), e, _arg(rest, "/s")))
    m = REGRUN.search(c)
    if m:
        out.append(("run key", e.host, m.group(2),
                    m.group(3).strip('"'), e, ""))
    return out


def _items(estate):
    """(kind, host, name, target, event, remote) per sighting."""
    out = []
    for e in estate.events:
        a = e.action
        if a == "service_install":
            out.append(("service", e.host, e.resource, e.process,
                        e, ""))
        elif a == "registry_set" and e.reg_data:
            out.extend(_registry_items(e))
        elif a == "file_write" and e.file:
            out.extend(_file_items(e))
        elif e.ref == "event 4698":
            out.extend(_task_event_items(e))
        elif a == "process_start" and e.cmd:
            out.extend(_command_items(e))
    return [x for x in out if x[2]]


def _target_points(kind, target):
    t = clean_path(target)
    if kind == "startup folder":
        if WRITABLE.search(t):
            return 3, "a Startup file in a user-writable folder"
        return 1, "a file in a Startup folder runs at each logon"
    exe = clean_path(exe_of(target))
    if base(exe) in SCRIPT_HOSTS and (
            SHELL_CMD.search(f" {target}") or base(exe) not in
            ("powershell", "pwsh")):
        if base(exe) in ("cmd", "powershell", "pwsh"):
            return 3, "it runs a shell command, not a program"
        return 3, f"it runs {base(exe)}, a script host"
    if base(exe) in SCRIPT_HOSTS:
        hidden = re.search(r"-w(?:indowstyle)?\s+hidden", t)
        return 1, ("it runs a PowerShell script" +
                   (" with its window hidden" if hidden else ""))
    if WRITABLE.search(exe):
        return 3, "it runs a binary in a user-writable folder"
    if USER_APPS.search(exe) and kind != "run key":
        return 1, "it runs a binary from a user's AppData"
    return 0, ""


def _maker(estate, e):
    """(points, words, chain) for the process that made it,
    read up its ancestry (Sysmon GUIDs) as far as it goes."""
    if e.action == "service_install":
        return 0, "", []
    if e.action == "process_start":
        up = estate.chain(e.raw.get("ParentProcessGuid"))
        procs = [(e.process, e.cmd)]
    else:
        up = estate.chain(e.raw.get("ProcessGuid"))
        procs = [] if up else [(e.process, "")]
    procs += [(c.process, c.cmd) for c in up]
    last = up[-1].parent if up else (
        e.parent if e.action == "process_start" else "")
    if last:
        procs.append((last, ""))
    names = [p for p, _ in procs]
    for i, (p, _) in enumerate(procs):
        cp = clean_path(p)
        if WRITABLE.search(cp):
            return 3, (f"made by a chain from {cp}, a user-"
                       "writable folder"), names
        if i and USER_APPS.search(cp) and asks(*procs[i - 1]):
            return 3, (f"made through {base(procs[i - 1][0])} "
                       f"started by {cp}, a per-user app"), names
    return 0, "", names


def run(estate):
    res = Result()
    items = _items(estate)
    res.read = len(items)
    if not items:
        res.notes.append("No service, task, Run key or Startup "
                         "events: nothing to census.")
    merged = {}
    for kind, host, name, target, e, remote in items:
        where_ = estate.host_of(remote) or remote or host
        nm = PER_USER.sub("", name) if kind == "service" else name
        k = (where_.lower(), kind, nm.lower())
        x = merged.setdefault(k, {
            "kind": kind, "host": where_, "name": nm,
            "targets": [], "events": [], "remote_from": set()})
        if target and target not in x["targets"]:
            x["targets"].append(target)
        x["events"].append(e)
        if remote:
            x["remote_from"].add(host)
    for k in list(merged):
        x = merged.get(k)
        if not x or not x["remote_from"]:
            continue
        for k2, y in list(merged.items()):
            if (k2 != k and k2[1:] == k[1:]
                    and not y["remote_from"]):
                y["events"] += x["events"]
                y["remote_from"] |= x["remote_from"]
                y["targets"] += [t for t in x["targets"]
                                 if t not in y["targets"]]
                del merged[k]
                break
    deletes = [e for e in estate.events
               if e.action == "process_start" and re.search(
                   r"\b(?:delete|/delete)\b", e.cmd or "", re.I)]
    names_on = defaultdict(set)
    for x in merged.values():
        names_on[(x["kind"], x["name"].lower())].add(x["host"])
    nh = len(estate.hosts)
    quiet = 0
    for x in merged.values():
        pts, why = 0, []
        for t in x["targets"] or [""]:
            p, w = _target_points(x["kind"], t)
            if p > pts:
                pts, why = p, [w]
        best = (0, "", [])
        for e in x["events"]:
            m = _maker(estate, e)
            if m[0] > best[0]:
                best = m
        maker = set()
        if best[0]:
            pts += best[0]
            why.append(best[1])
            maker = {base(n) for n in best[2]
                     if WRITABLE.search(clean_path(n))
                     or USER_APPS.search(clean_path(n))}
        if x["remote_from"]:
            pts += 2
            why.append("made from another host: "
                       + ", ".join(sorted(x["remote_from"])))
        first = min(x["events"], key=lambda e: str(e.time))
        t0 = ts(first.time)
        for d in deletes:
            td = ts(d.time)
            if (all(d is not y for y in x["events"])
                    and x["name"].lower() in d.cmd.lower() and t0 and td
                    and 0 <= (td - t0).total_seconds() <= CLEANUP):
                pts += 1
                why.append(f"removed again {int((td - t0).total_seconds())}"
                           f"s later ({base(d.process)})")
                x["events"].append(d)
                break
        if pts and nh >= 5 and len(names_on[(x["kind"],
                                             x["name"].lower())]) == 1:
            pts += 1
            why.append(f"its name is on 1 of {nh} hosts")
        tgt = cut(x["targets"][0], 140) if x["targets"] else "?"
        if pts >= 4:
            evs = sorted(x["events"], key=lambda e: str(e.time))
            ev = []
            for e in evs:
                what = (cut(e.cmd, 200) if e.action == "process_start"
                        else f"{x['kind']} {x['name']} -> "
                        f"{cut(e.reg_data or e.process or e.file, 150)}")
                r = row(e, what)
                if r not in ev:
                    ev.append(r)
            res.leads.append(Lead(
                hunt=NAME, title=f"{x['kind']} {x['name']} on "
                f"{x['host']}: {tgt}", score=pts, reasons=why,
                evidence=ev, hosts={x["host"]} | x["remote_from"],
                users={e.user for e in evs if e.user},
                names={x["name"]} | maker, first=str(evs[0].time),
                last=str(evs[-1].time),
                pivot=PIVOT[x["kind"]].format(n=x["name"])))
        elif pts:
            res.benign.append(
                f"{x['kind']} {x['name']} on {x['host']} -> {tgt}: "
                + "; ".join(why) + "; nothing else points at it "
                "(made by an installed program, on this host)")
        else:
            quiet += 1
    res.notes.append(
        f"{len(merged)} autostarts seen; {quiet} point at "
        "installed programs and were made by Windows or an "
        "installer (not listed).")
    return res
