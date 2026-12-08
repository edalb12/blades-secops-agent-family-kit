"""A new service whose binary is in a user-writable place. A row with
no verdict weight: no mark, no need, no must-name."""
import re

import rows as R

SECTION = "Service paths"
HEAD = ("\n\nServices whose binary is in a user-writable place (System "
        "7045 or Security 4697, auto-attached; each is a numbered "
        "finding: the host, the service, the binary and its folder "
        "kind, who installed it, the account it runs as, the times and "
        "the count; Create or Modify System Process: Windows Service, "
        "T1543.003):\n")
KINDS = {**dict.fromkeys(("cmd.exe", "powershell.exe", "pwsh.exe",
                          "powershell_ise.exe"), "a shell"),
         **dict.fromkeys(("wscript.exe", "cscript.exe", "mshta.exe"),
                         "a script host")}
ENV = {"%comspec%": "c:\\windows\\system32\\cmd.exe",
       "%systemroot%": "c:\\windows", "%windir%": "c:\\windows",
       "\\systemroot": "c:\\windows",
       "%temp%": "c:\\users\\%u\\appdata\\local\\temp",
       "%tmp%": "c:\\users\\%u\\appdata\\local\\temp",
       "%appdata%": "c:\\users\\%u\\appdata\\roaming",
       "%localappdata%": "c:\\users\\%u\\appdata\\local",
       "%userprofile%": "c:\\users\\%u",
       "%public%": "c:\\users\\public",
       "%programdata%": "c:\\programdata",
       "%allusersprofile%": "c:\\programdata"}
ADMIN_ONLY = re.compile(r"^[a-z]:\\(windows|program files)")
WINDOWS_TEMP = re.compile(r"^[a-z]:\\windows\\temp\\")
FOLDERS = (("a Temp folder", re.compile(r"\\te?mp\\")),
           ("the Public folder", re.compile(r"^[a-z]:\\users\\public\\")),
           ("a user profile", re.compile(r"^[a-z]:\\users\\")),
           ("ProgramData", re.compile(r"^[a-z]:\\programdata\\")),
           ("PerfLogs", re.compile(r"^[a-z]:\\perflogs\\")),
           ("the Recycle Bin", re.compile(r"^[a-z]:\\\$recycle\.bin\\")))
ARG_PATHS = re.compile(r"\\\\[^\s\"']+|[a-z]:\\[^\"']+?\.[a-z0-9]{2,4}\b"
                       r"|%[a-z]+%\\[^\s\"']+", re.I)


def _norm(p):
    """A path as compared: lower case, backslashes, the native
    prefixes dropped and the known variables spelt out."""
    p = str(p or "").strip().strip('"').lower().replace("/", "\\")
    unc = p.startswith("\\\\") and not p.lstrip("\\").startswith(("?", "."))
    p = re.sub(r"\\+", r"\\", p)
    for pre in ("\\??\\", "\\?\\", "\\.\\"):
        if p.startswith(pre):
            p = p[len(pre):]
    if p.startswith("unc\\"):
        unc, p = True, p[4:]
    if unc:
        p = "\\\\" + p.lstrip("\\")
    for var, real in ENV.items():
        if p.startswith(var):
            p = real + p[len(var):]
            break
    if p.startswith("system32\\"):
        p = "c:\\windows\\" + p
    return p


def binary(image):
    """(the binary's path as compared, the rest of the line): a
    quoted first word, else up to the first .exe, else the first
    word."""
    s = str(image or "").strip()
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 0:
            return _norm(s[1:end]), s[end + 1:]
    m = re.search(r"\.exe\b", s, re.I)
    cut = m.end() if m else (s.find(" ") if " " in s else len(s))
    return _norm(s[:cut]), s[cut:]


def folder(path):
    """The folder kind of a compared path; None when it is not one
    users can write to."""
    if path.startswith("\\\\"):
        return "a share"
    if ADMIN_ONLY.search(path) and not WINDOWS_TEMP.search(path):
        return None
    return next((kind for kind, rx in FOLDERS if rx.search(path)), None)


def classify(image):
    """(folder kind, binary's kind, binary's name) of a service's
    image path; None when it gets no row."""
    path, rest = binary(image)
    name = path.rsplit("\\", 1)[-1]
    where = folder(path)
    if where is None and name in KINDS:
        where = next((f for f in (folder(_norm(x))
                                  for x in ARG_PATHS.findall(rest)) if f),
                     None)
    if where is None:
        return None
    return where, KINDS.get(name, "a program"), name


def install(e, fields):
    """(host, service, time, installer, runs as, image) of a 7045 or
    4697; None for any other event."""
    eid, t, host, d = fields(e)
    if eid == 7045:
        s = (e.get("Event") or {}).get("System") or {}
        sec = s.get("Security_attributes")
        who = str(sec.get("UserID") or "") if isinstance(sec, dict) else ""
        image, acct = d.get("ImagePath"), d.get("AccountName")
    elif eid == 4697:
        user = str(d.get("SubjectUserName") or "")
        dom = str(d.get("SubjectDomainName") or "")
        who = f"{dom}\\{user}" if dom and user else user
        image, acct = d.get("ServiceFileName"), d.get("ServiceAccount")
    else:
        return None
    return (host, str(d.get("ServiceName") or "?"), t, who,
            str(acct or ""), str(image or ""))


def _groups(events, fields):
    """(host, service lower) -> the row's values, from every install
    whose image path gets a row."""
    g = {}
    for e in events:
        got = install(e, fields)
        if not got:
            continue
        host, name, t, who, acct, image = got
        c = classify(image)
        if c is None:
            continue
        x = g.setdefault((host, name.lower()), {
            "host": host, "service": name, "image": image, "c": c,
            "times": [], "by": set(), "acct": set()})
        x["times"].append(t)
        x["by"].update([who] if who else [])
        x["acct"].update([acct] if acct else [])
    return g


def rows(events, fields):
    """One row (no mark) per host and service whose binary is in a
    user-writable place, in order of the first install."""
    out = []
    for key, x in sorted(_groups(events, fields).items(),
                         key=lambda kv: (min(kv[1]["times"]), kv[0])):
        ts = sorted(x["times"])
        where, kind, name = x["c"]
        out.append(R.Row(
            SECTION,
            "{time} to {time_last}  {host}  service {service}: {binary} "
            "({kind}) in {folder} | image: {image} | installed by: {by} "
            "| runs as: {acct} | installs: {count}",
            {"time": ts[0], "time_last": ts[-1], "host": x["host"],
             "service": x["service"], "binary": name, "kind": kind,
             "folder": where, "image": x["image"][:160],
             "by": ", ".join(sorted(x["by"])) or "not shown",
             "acct": ", ".join(sorted(x["acct"])) or "not shown",
             "count": len(ts)},
            ()))
    return out


def _hunt_rows(src):
    """Services whose binary is in a user-writable place (System
    7045 or Security 4697): T1543.003."""
    return rows(src.events("System", "Security"), src.fields)


HUNT_SECTION = R.HuntSection(HEAD, _hunt_rows, 10)
