"""Persistence that points at an odd place, the anchor times and first
runs, and the anti-forensic tool list. disk.py imports every name back.
"""
import re
from disk_util import _base
from disk_util import _dt
from disk_util import _norm
RESPONDER = re.compile(
    r"\\(g?kape|velociraptor|winpmem\w*|dumpit|ftk ?imager|"
    r"magnet\w*|ramcapture\w*|cylr|thor\w*|kansa|"
    r"surge\w*|belkasoft\w*|redline\w*)\.exe$", re.I)

ODD = re.compile(
    r"\\(users|temp|tmp|programdata|appdata|perflogs"
    r"|\$recycle\.bin|public|downloads)\\"
    r"|^[a-z]:\\[^\\]+$")


SAFE = ("\\programdata\\microsoft\\windows defender\\",)


def _odd(p):
    p = _norm(p)
    if any(s in p for s in SAFE):
        return False
    return bool(ODD.search(p))


LAUNCH = re.compile(r"[a-z]:\\[^\"<>|*?\r\n]*?\.(exe|dll|scr|bat|cmd"
                    r"|ps1|vbs|js|hta|com)(?=$|[\s\",])")
VENDOR = re.compile(r"\\appdata\\local\\(microsoft|githubdesktop|"
                    r"programs)\\|\\(update|squirrel)\.exe$", re.I)
ANTI = re.compile(r"\beraser\b|ccleaner|ccsetup|sdelete|"
                  r"bleachbit|privazer|file ?shredder", re.I)
TOOLS = [
    (re.compile(r"network scanner|port scanner|ip scanner|"
                r"softperfect|angry ?ip|\bnmap\b|masscan|"
                r"netscan", re.I),
     "<- a network scanner (T1046)"),
    (re.compile(r"anydesk|teamviewer|screenconnect|"
                r"connectwise|splashtop|rustdesk|atera|"
                r"netsupport|ammyy|remote utilities", re.I),
     "<- remote access software (T1219)"),
    (re.compile(r"winscp|filezilla|rclone|megasync|"
                r"\bpscp\b|cyberduck|restic", re.I),
     "<- a file transfer tool"),
    (re.compile(r"mimikatz|lazagne|procdump|nanodump|"
                r"pwdump|secretsdump", re.I),
     "<- a credential dumping tool (T1003)"),
    (ANTI, "<- an anti-forensics tool"),
]


def _exe_path(cmd):
    """The program's path in a command line, spaces and
    all: dissect splits an unquoted path at its first space
    (C:\\Program, ...\\Some), which named nothing."""
    m = LAUNCH.search(_norm(cmd))
    return m.group(0) if m else None


def _persisted(tk, rk, svc):
    """File names that a task, Run key or service starts
    from a user-writable folder, not a vendor's updater."""
    cmds = [f"{t['cmd']} {t.get('args', '')}" for t in tk]
    for r in rk:
        c = r.get("command") or {}
        if isinstance(c, dict):
            c = " ".join([str(c.get("executable") or "")]
                         + [str(a) for a in c.get("args") or []])
        cmds.append(c)
    cmds += [f"{r.get('imagepath') or ''} "
             f"{r.get('imagepath_args') or ''}" for r in svc]
    out = set()
    for c in cmds:
        n = _exe_path(c)
        if n and _odd(n) and not VENDOR.search(n) \
                and not RESPONDER.search(n):
            out.add(_base(n))
    return out


def _anchor_times(run, mine, impact):
    """Times to anchor Tier 2 on, the strongest kind
    found. First the first run of a binary that a task,
    Run key or service starts from a user-writable folder
    (a Windows-folder hit two months early once hid a
    whole download trail). Then a hit in a Windows
    folder: a suspicious service (with its binary's
    Amcache hits) before other Amcache hits, since a
    service's key is written when it is installed, while
    an old-format Amcache entry can't say whether a
    binary is part of Windows and may carry no version
    info (VMware Tools' vm3dservice.exe set a DC's anchor
    five hours before the attacker's service). Then
    anything flagged, unbranded first (VMware Tools'
    setup files in a temp folder, days early). Last, the
    first ransom note or encryption, so the hours before
    it are in view (a host whose only flagged binary was
    the responder's KAPE). mine: flagged rows, responder
    tools left out."""
    if run:
        return [run]
    win = [f for f in mine
           if f["path"].startswith("c:\\windows\\")]
    svc = {_base(f["path"]) for f in win if f.get("service")}
    for group in ([f for f in win
                   if _base(f["path"]) in svc],
                  win,
                  [f for f in mine if not f.get("pub")],
                  mine):
        ts = [t for t in (_dt(f["seen"]) for f in group)
              if t]
        if ts:
            return ts
    return [impact] if impact else []


def _first_run(names, pf, sc, bam, am):
    """Earliest execution evidence for any of these file
    names, from Prefetch, Shimcache, BAM or Amcache."""
    ts = []
    for rows, key, pk in ((pf, "ts", "path"),
                          (sc, "last_modified", "path"),
                          (bam, "ts", "path"),
                          (am, "mtime_regf", "path")):
        for r in rows:
            b = _base(r.get(pk) or r.get("name"))
            if b in names:
                t = _dt(r.get(key))
                if t:
                    ts.append(t)
    return min(ts, default=None)
