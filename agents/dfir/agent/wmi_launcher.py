"""WMI as a launcher. A row with no verdict weight: no mark, no
need, no must-name."""
import rows as R

PARENT = "wmiprvse.exe"
EMBEDDING = "-embedding"
OWN = {"wmiprvse.exe": "another provider host",
       "wmiadap.exe": "the performance adapter",
       "dismhost.exe": "the servicing provider's host",
       "werfault.exe": "a crash report",
       "conhost.exe": "a console host"}
KINDS = {**dict.fromkeys(("cmd.exe", "powershell.exe", "pwsh.exe",
                          "powershell_ise.exe"), "a shell"),
         **dict.fromkeys(("wscript.exe", "cscript.exe", "mshta.exe"),
                         "a script host"),
         **dict.fromkeys(("rundll32.exe", "regsvr32.exe", "msiexec.exe",
                          "msbuild.exe", "installutil.exe", "regasm.exe",
                          "regsvcs.exe", "cmstp.exe", "odbcconf.exe"),
                         "a code-loading binary")}
SYSMON = "microsoft-windows-sysmon/operational"
SECTION = "WMI launches"
HEAD = ("\n\nProcesses started by the WMI provider host (Sysmon 1 or "
        "Security 4688 under wmiprvse.exe, a DCOM -Embedding launch, "
        "auto-attached; each is a numbered finding: the host, what was "
        "started, the accounts, the times and the count; Windows "
        "Management Instrumentation, T1047):\n")


def _base(path):
    return str(path or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _who_4688(d):
    user = str(d.get("SubjectUserName") or "-")
    dom = str(d.get("SubjectDomainName") or "")
    return f"{dom}\\{user}" if dom else user


def start(eid, d):
    """(child, account) when this event is a process the WMI
    provider host started, the provider's own children left out;
    None otherwise."""
    if eid == 1:
        par, img, who = (d.get("ParentImage"), d.get("Image"),
                         str(d.get("User") or "-"))
        pcmd = d.get("ParentCommandLine")
        if pcmd and EMBEDDING not in str(pcmd).lower():
            return None
    elif eid == 4688:
        par, img, who = (d.get("ParentProcessName"),
                         d.get("NewProcessName"), _who_4688(d))
    else:
        return None
    img = _base(img)
    if _base(par) != PARENT or not img or img in OWN:
        return None
    return img, who


def _read(events, fields):
    """Starts by (host, event ID), as (time, child, account)."""
    starts = {}
    for e in events:
        eid, t, host, d = fields(e)
        got = start(eid, d)
        if got:
            starts.setdefault((host, eid), []).append((t,) + got)
    return starts


def _one_source(starts):
    """Per host, Sysmon's starts when it shows any, else 4688's:
    the same start in both is counted once."""
    out = {}
    for (host, eid), xs in starts.items():
        if eid == 1 or (host, 1) not in starts:
            out.setdefault(host, []).extend(xs)
    return out


def _groups(per_host):
    """(host, child) -> [first, last, count, accounts]."""
    g = {}
    for host, xs in per_host.items():
        for t, img, who in xs:
            x = g.setdefault((host, img), [t, t, 0, set()])
            x[0], x[1] = min(x[0], t), max(x[1], t)
            x[2] += 1
            x[3].add(who)
    return g


def rows(events, fields):
    """One row (no mark) per host, parent and child the WMI
    provider host started, in order of the first start."""
    out = []
    for (host, img), (first, last, n, who) in sorted(
            _groups(_one_source(_read(events, fields))).items(),
            key=lambda kv: (kv[1][0], kv[0])):
        out.append(R.Row(
            SECTION,
            "{time} to {time_last}  {host}  {parent} (WMI provider "
            "host) started {child} ({kind}) as {who}, process starts: "
            "{count}",
            {"time": first, "time_last": last, "host": host,
             "parent": PARENT, "child": img,
             "kind": KINDS.get(img, "a program"),
             "who": ", ".join(sorted(who)), "count": n},
            ()))
    return out


def _hunt_rows(src):
    """Processes the WMI provider host started (Sysmon 1 or
    Security 4688): T1047."""
    return rows(src.events(SYSMON, "Security"), src.fields)


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 10)
