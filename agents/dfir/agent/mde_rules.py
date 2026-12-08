"""DFIR-Agent's own explanation of a Defender row, passed to the
core's Defender summary as summary(p, explain=service_own_lsass): the
core carries no agent's rule."""
import re

SECURITY_SERVICES = (
    re.compile(r"^c:\\windows\\sysmon(64)?\.exe$"),
    re.compile(r"^c:\\programdata\\microsoft\\windows defender\\platform"
               r"\\[0-9.\-]+\\(msmpeng|nissrv)\.exe$"),
    re.compile(r"^c:\\program files\\windows defender\\(msmpeng|nissrv)\.exe$"),
    re.compile(r"^c:\\program files\\windows defender advanced threat "
               r"protection\\(mssense|sensecncproxy)\.exe$"),
    re.compile(r"^c:\\program files\\elastic\\(agent\\elastic-agent|"
               r"endpoint\\elastic-endpoint)\.exe$"),
)
LSASS_API = {"OpenProcessApiCall", "ReadProcessMemoryApiCall"}


def service_own_lsass(r):
    """The explanation for a security service's own lsass
    access, or ''. Path, SYSTEM and services.exe as parent,
    all three."""
    if (r.get("ActionType") not in LSASS_API
            or str(r.get("FileName") or "").lower() != "lsass.exe"):
        return ""
    path = str(r.get("InitiatingProcessFolderPath") or "").lower()
    sid = str(r.get("InitiatingProcessAccountSid") or "")
    parent = str(r.get("InitiatingProcessParentFileName") or "")
    parent = parent.lower().replace("/", "\\").rsplit("\\", 1)[-1]
    if (any(rx.match(path) for rx in SECURITY_SERVICES)
            and sid == "S-1-5-18" and parent == "services.exe"):
        return (f"  (explained: {path} is a security service's own "
                "process, SYSTEM, started by services.exe; its lsass "
                "access is its own monitoring, not credential "
                "dumping, unless the binary at that path is shown "
                "to be replaced)")
    return ""
