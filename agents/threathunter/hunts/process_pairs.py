"""Hunt: rare parent -> child process pairs (stacking)."""
from collections import Counter, defaultdict

from .common import (Lead, Result, RECON, SHELL_CMD, SHELLS,
                     USER_APPS, WRITABLE, asks, base, clean_path,
                     cut, norm_path, row)

NAME = "process_pairs"
TITLE = "Rare parent -> child process pairs"
ATTACK = ["T1059", "T1204", "T1569.002", "T1047"]
HYPOTHESIS = ("A dropped implant or a hijacked program is "
              "starting shells and recon tools that the "
              "estate's normal programs don't.")
NEEDS = ["process_start with parent (Sysmon 1, 4688, "
         "MDE DeviceProcessEvents)"]
BENIGN = ("Windows and installed software: services.exe -> "
          "svchost, svchost -> taskhostw, an updater -> "
          "itself. Admins' own shells (explorer -> "
          "powershell). Per-user apps in AppData opening a "
          "terminal with no command (VS Code, Teams).")
ESCALATE = ("The parent is not a known program (hash, signer, "
            "how it arrived), or its children ran recon, "
            "made accounts, services or tasks, or reached "
            "other hosts.")
KQL = """DeviceProcessEvents
| summarize n=count(), hosts=dcount(DeviceName),
    first=min(Timestamp)
    by InitiatingProcessFolderPath, FileName
| where hosts <= 2 and n <= 20
| order by hosts asc, n asc"""
SIGMA = """title: Shell or recon tool started from a user-writable folder
logsource: {category: process_creation, product: windows}
detection:
  parent:
    ParentImage|contains: ['\\\\Users\\\\Public\\\\', '\\\\Windows\\\\Temp\\\\',
      '\\\\AppData\\\\Local\\\\Temp\\\\', '\\\\Downloads\\\\', '\\\\PerfLogs\\\\']
  child:
    Image|endswith: ['\\\\cmd.exe', '\\\\powershell.exe', '\\\\whoami.exe',
      '\\\\net.exe', '\\\\sc.exe', '\\\\schtasks.exe', '\\\\reg.exe']
  condition: parent and child
level: high"""

SERVERS = {"services", "wmiprvse", "winword", "excel",
           "powerpnt", "outlook", "onenote", "msaccess",
           "acrord32", "acrobat", "w3wp", "sqlservr", "httpd",
           "nginx", "tomcat", "java", "chrome", "msedge",
           "firefox", "iexplore", "mshta", "wscript",
           "cscript"}
RARE = 3
WIDE = 5
TOOLS = 3


def _pair_points(par, img, cmd, n, nhosts, estate_hosts):
    pts, why = 0, []
    p = clean_path(par)
    kid = base(img)
    if kid not in RECON:
        return 0, []
    if WRITABLE.search(p):
        pts += 3
        why.append("the parent lives in a user-writable folder")
    elif USER_APPS.search(p) and asks(img, cmd):
        pts += 3
        why.append("the parent is a per-user app in AppData "
                   "running a recon tool or a shell with a "
                   "command (apps open bare terminals)")
    if base(par) in SERVERS and kid in SHELLS | {"whoami", "net",
                                                 "net1", "sc"}:
        pts += 2
        why.append(f"{base(par)} (a service, WMI or document "
                   "app) started a shell or admin tool")
    if not pts:
        return 0, []
    pts += 1
    why.append(f"{kid} is a shell or recon tool")
    if kid in SHELLS and SHELL_CMD.search(f" {cmd}"):
        pts += 1
        why.append("the shell was handed a command")
    if n <= RARE:
        pts += 1
        why.append(f"the pair is rare: {n} time(s) in the estate")
    if estate_hosts >= WIDE and nhosts == 1:
        pts += 1
        why.append(f"on 1 of {estate_hosts} hosts")
    return pts, why


def run(estate):
    res = Result()
    starts = [e for e in estate.events
              if e.action == "process_start" and e.parent
              and e.parent not in ("-", "?")]
    res.read = len(starts)
    if not starts:
        res.notes.append("No process starts with a parent: "
                         "this hunt could not run.")
        return res
    nh = len(estate.proc_hosts)
    if nh < WIDE:
        res.notes.append(
            f"{nh} host(s) logged process starts: too few to "
            "stack by host count, so rarity is by event count "
            "and the parent's folder.")
    key = lambda e: (norm_path(e.parent), base(e.process))
    count = Counter(key(e) for e in starts)
    hosts = defaultdict(set)
    for e in starts:
        hosts[key(e)].add(e.host)
    res.notes.append(f"{len(count)} distinct pairs stacked.")

    groups = defaultdict(list)
    low = {}
    for e in starts:
        k = key(e)
        pts, why = _pair_points(e.parent, e.process, e.cmd,
                                count[k], len(hosts[k]), nh)
        if pts >= 4:
            groups[(e.host, clean_path(e.parent))].append(
                (e, pts, why))
        elif count[k] <= RARE and k not in low:
            low[k] = e
    in_lead = set()
    for (host, par), items in groups.items():
        top = max(items, key=lambda x: x[1])
        score, why = top[1], list(top[2])
        ev = []
        for e, _, _ in items:
            r = row(e, f"{base(e.parent)} -> {cut(e.cmd or e.process)}")
            if r not in ev:
                ev.append(r)
        guids = {str(e.raw.get("ProcessGuid") or "")
                 for e, _, _ in items} - {""}
        later = estate.descendants(guids)
        for d in later:
            ev.append(row(d, f"  (grandchild) {base(d.parent)} -> "
                             f"{cut(d.cmd or d.process, 120)}"))
        if later:
            why.append(f"its children started {len(later)} more "
                       "process(es)")
        tools = {base(e.process) for e, _, _ in items} | {
            base(d.process) for d in later}
        tools &= RECON
        if len(tools) >= TOOLS:
            score += 1
            why.append(f"it and its children ran {len(tools)} "
                       "different tools: " + ", ".join(sorted(tools)))
        es = [e for e, _, _ in items] + later
        in_lead.update(id(e) for e in es)
        name = par.rsplit("\\", 1)[-1]
        res.leads.append(Lead(
            hunt=NAME, title=f"{name} on {host} started "
            f"{len(items)} shell or recon process(es)",
            score=score, reasons=why, evidence=ev,
            hosts={host}, users={e.user for e in es if e.user},
            names={name}, first=min(str(e.time) for e in es),
            last=max(str(e.time) for e in es),
            pivot=(f'DeviceProcessEvents | where DeviceName =~ '
                   f'"{host}" and InitiatingProcessFileName =~ '
                   f'"{name}"')))
    for k, e in sorted(low.items(), key=lambda kv: count[kv[0]]):
        if base(e.process) in RECON and id(e) not in in_lead:
            res.benign.append(
                f"{base(e.parent)} -> {base(e.process)} "
                f"({count[k]}x, {', '.join(sorted(hosts[k]))}): "
                "rare, but the parent is an installed program "
                "and not a service or document app")
    res.benign = res.benign[:15]
    return res
