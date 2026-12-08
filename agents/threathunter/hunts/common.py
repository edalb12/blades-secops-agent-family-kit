"""What every hunt shares: the Lead a hunt returns, scoring
bands, and path and time helpers. The readers and the Event
shape come from secops-agent-core."""
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from secops_agent_core.readers.events import Event  # noqa: F401

HIGH, MEDIUM, LOW = 6, 4, 2


def band(score):
    if score >= HIGH:
        return "high"
    if score >= MEDIUM:
        return "medium"
    if score >= LOW:
        return "low"
    return ""


@dataclass
class Lead:
    hunt: str
    title: str
    score: int
    reasons: list
    evidence: list
    hosts: set = field(default_factory=set)
    users: set = field(default_factory=set)
    ips: set = field(default_factory=set)
    names: set = field(default_factory=set)
    first: str = ""
    last: str = ""
    pivot: str = ""

    @property
    def confidence(self):
        return band(self.score)


@dataclass
class Result:
    leads: list = field(default_factory=list)
    benign: list = field(default_factory=list)
    read: int = 0
    notes: list = field(default_factory=list)


WRITABLE = re.compile(
    r"\\(?:users\\public|windows\\temp|appdata\\local\\temp"
    r"|downloads|desktop|perflogs|\$recycle\.bin)\\"
    r"|\\programdata\\[^\\]+$", re.I)
USER_APPS = re.compile(r"\\appdata\\(?:local|roaming)\\", re.I)
SHELLS = {"cmd", "powershell", "pwsh"}
SHELL_CMD = re.compile(
    r"\s[-/](?:c|k|command|e|ec|enc|encodedcommand)\s+\S", re.I)
APP_SHELL = re.compile(r"\s/d\s+/s\s+/c\s|shellintegration", re.I)
RECON = {"cmd", "powershell", "pwsh", "wscript", "cscript",
         "mshta", "rundll32", "regsvr32", "whoami", "net",
         "net1", "nltest", "wmic", "gpresult", "tasklist",
         "systeminfo", "ipconfig", "netstat", "arp", "route",
         "quser", "qwinsta", "query", "nslookup", "ping",
         "schtasks", "reg", "sc", "dsquery", "klist", "cmdkey",
         "vssadmin", "bcdedit", "wevtutil", "fsutil", "netsh",
         "certutil", "bitsadmin", "curl", "icacls", "attrib",
         "hostname", "findstr", "adfind"}
SCRIPT_HOSTS = SHELLS | {"wscript", "cscript", "mshta",
                         "rundll32", "regsvr32"}
INSTALLED = re.compile(
    r"^(?:c:\\program files(?: \(x86\))?\\|c:\\windows\\"
    r"(?!temp\\))", re.I)


def base(path):
    p = str(path or "").strip().strip('"').replace("/", "\\")
    return p.rsplit("\\", 1)[-1].lower().removesuffix(".exe")


def clean_path(path):
    """A path as Windows would resolve it, lower case."""
    p = str(path or "").strip().strip('"').replace("/", "\\")
    p = re.sub(r"^\\\?\?\\", "", p)
    p = re.sub(r"^(?:%systemroot%|\\systemroot)\\", r"c:\\windows\\",
               p, flags=re.I)
    p = re.sub(r"^%%?programfiles%%?\\", r"c:\\program files\\",
               p, flags=re.I)
    return p.lower()


def norm_path(path):
    """A path to stack on: user names and version numbers
    folded, so one program on many hosts is one row."""
    p = clean_path(path)
    p = re.sub(r"\\users\\[^\\]+\\", r"\\users\\*\\", p)
    head, _, tail = p.rpartition("\\")
    return re.sub(r"\d+", "#", head) + "\\" + tail if head else p


def exe_of(cmdline):
    """The program a command line starts."""
    c = str(cmdline or "").strip()
    if c.startswith('"'):
        return c[1:].split('"', 1)[0]
    m = re.match(r"(.+?\.(?:exe|com|bat|cmd|ps1|vbs|js|dll|sys))"
                 r"(?:\s|$)", c, re.I)
    return m.group(1) if m else c.split(" ", 1)[0]


def asks(img, cmd):
    """A child of a per-user app that is an implant's kind of
    work: a recon tool, or a shell given a command an app's
    own terminal wouldn't carry (the DFIR agent's _asks)."""
    if base(img) not in SHELLS:
        return True
    return bool(SHELL_CMD.search(f" {cmd}")
                and not APP_SHELL.search(f" {cmd} "))


def where(path):
    """(points, words) for where a binary lives."""
    p = clean_path(path)
    if WRITABLE.search(p):
        return 3, "lives in a user-writable folder"
    if USER_APPS.search(p):
        return 1, "lives in a user's AppData (per-user apps do too)"
    return 0, ""


def ts(t):
    """An ISO time as an aware datetime, or None."""
    s = str(t or "").strip()
    if not s or s == "?":
        return None
    s = s.replace(" ", "T").replace("Z", "+00:00")
    m = re.match(r"(.*?\.\d{1,6})\d*(.*)$", s)
    if m:
        s = m.group(1) + m.group(2)
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def short(t):
    """A time for a report row: to the second, UTC."""
    d = ts(t)
    return d.strftime("%Y-%m-%d %H:%M:%SZ") if d else str(t)


def cut(s, n=160):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[:n - 3] + "..."


def row(e, what):
    """One evidence line: time host who what (ref)."""
    who = e.user or "?"
    return f"{short(e.time)}  {e.host}  {who}  {what}  ({e.ref})"
