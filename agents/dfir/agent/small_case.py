"""Every process start and scheduled-task event of a small case, so
a case with no rule hit still reaches the model. A row each, with no
verdict weight: no mark, no need, no must-name."""
import rows as R
import task_code

FEW = 20
SYSMON = "microsoft-windows-sysmon/operational"
SECTION = "Small case"
TASKS = {4698: "made", 4702: "changed", 4699: "removed"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "powershell_ise.exe",
          "wscript.exe", "cscript.exe"}
PROXY = {"regsvr32.exe": ("Regsvr32", "T1218.010"),
         "rundll32.exe": ("Rundll32", "T1218.011"),
         "mshta.exe": ("Mshta", "T1218.005"),
         "msiexec.exe": ("Msiexec", "T1218.007"),
         "cmstp.exe": ("CMSTP", "T1218.003"),
         "installutil.exe": ("InstallUtil", "T1218.004"),
         "regasm.exe": ("Regsvcs/Regasm", "T1218.009"),
         "regsvcs.exe": ("Regsvcs/Regasm", "T1218.009"),
         "odbcconf.exe": ("Odbcconf", "T1218.008"),
         "control.exe": ("Control Panel", "T1218.002")}
ACCESS = {"sethc.exe", "utilman.exe", "osk.exe", "magnify.exe",
          "narrator.exe", "displayswitch.exe", "atbroker.exe"}
OWN = {"conhost.exe", "werfault.exe"}
START_FORM = "{time}  {host}  {who}  {parent} started {image}: {cmd}"
TASK_FORM = ("{time}  {host}  {who}  task {task} {what} "
             "(Security {event_id}): {action}")


def _base(path):
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _channel(e):
    return str(((e.get("Event") or {}).get("System") or {})
               .get("Channel") or "").lower()


def note(parent, image):
    """Code's words for a start whose parent and image are a class
    named above, or ''."""
    par, img = _base(parent), _base(image)
    if par in PROXY and img in SHELLS:
        name, tid = PROXY[par]
        return (f"a proxy-execution binary started a shell: System "
                f"Binary Proxy Execution: {name}, {tid}")
    if par in ACCESS and img not in ACCESS | OWN:
        return ("an accessibility binary started another program: "
                "Accessibility Features, T1546.008")
    return ""


def _start(eid, d):
    """(parent, image, account, command) of a process start."""
    if eid == 1:
        return (d.get("ParentImage"), d.get("Image"),
                str(d.get("User") or "-"), d.get("CommandLine"))
    return (d.get("ParentProcessName"), d.get("NewProcessName"),
            task_code._who(d), d.get("CommandLine"))


def _read(events, fields):
    """(starts, one source per host; task events), as tuples."""
    starts, tasks = {}, []
    for e in events:
        eid, t, host, d = fields(e)
        ch = _channel(e)
        if (eid == 1 and ch == SYSMON) or (eid == 4688 and ch == "security"):
            starts.setdefault((host, eid), []).append((t, host) + _start(eid, d))
        elif eid in TASKS and ch == "security":
            tasks.append((t, host, eid, d))
    one = [x for (host, eid), xs in starts.items()
           if eid == 1 or (host, 1) not in starts for x in xs]
    return one, tasks


def _start_row(x, cut):
    t, host, parent, image, who, cmd = x
    why = note(parent, image)
    return R.Row(
        SECTION, START_FORM + ("  ({note})" if why else ""),
        {"time": t, "host": host, "who": who, "parent": _base(parent) or "-",
         "image": str(image or "-"), "cmd": cut(str(cmd or "-")),
         **({"note": why} if why else {})})


def _task_row(x, cut):
    t, host, eid, d = x
    acts = task_code._task_actions(d.get("TaskContent"))
    return R.Row(
        SECTION, TASK_FORM,
        {"time": t, "host": host, "who": task_code._who(d),
         "task": str(d.get("TaskName") or "?"), "what": TASKS[eid],
         "event_id": eid,
         "action": cut("; ".join(acts)) if acts else "no Exec action shown",
         "hides": str(eid) in task_code.TASK_EVENTS
         and any(task_code.hides(a) for a in acts)})


def rows(events, fields, cut):
    """Every start and task event, in time order, when FEW or fewer;
    otherwise none."""
    starts, tasks = _read(events, fields)
    if len(starts) + len(tasks) > FEW:
        return []
    out = ([_start_row(x, cut) for x in starts]
           + [_task_row(x, cut) for x in tasks])
    return sorted(out, key=lambda r: (str(r.cols["time"]), str(r.cols["host"]),
                                      R.render_row(r)))


def heads(found):
    """The head for the rows found: their count, and the task
    technique only beside a task row whose action task_code would
    list (a task made or changed whose Exec action
    hides its code, read from the whole action, not the cut text)."""
    task = any(r.form == TASK_FORM and r.cols.get("hides") for r in found)
    return (f"\n\nEvery process start and scheduled-task event in the "
            f"case, {len(found)} in all (auto-attached because the case "
            f"holds {FEW} or fewer of them, so events no rule hit are "
            "shown too: Sysmon 1 or Security 4688, Security 4698, 4699 "
            "and 4702"
            + ("; a task made or changed to run hidden code is "
               "Scheduled Task/Job: Scheduled Task, T1053.005"
               if task else "")
            + "; each line is evidence to weigh, not a finding by "
            "itself):\n")


def _hunt_rows(src):
    """Every process start and task event of a small case."""
    return rows(src.events(SYSMON, "Security"), src.fields, src.cut)


HUNT_SECTION = R.HuntSection(heads(()), _hunt_rows, FEW, heads=heads)
