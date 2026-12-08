"""The common event shape every source reader yields. Field names follow Elastic's ECS where
one exists; `raw` keeps the source's own record, so nothing a
reader doesn't name is lost."""
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

ACTIONS = {
    "process_start", "process_access", "conn", "dns_query",
    "http_request", "file_write", "file_delete", "registry_set",
    "registry_create", "registry_delete",
    "logon", "logon_failed", "explicit_creds",
    "account_create", "group_add", "service_install", "task_create",
    "log_clear", "script_block", "api_call", "other",
}


_FRAC = re.compile(r"^(.*?T\d\d:\d\d:\d\d)(?:\.(\d+))?(.*)$")
_OWN = re.compile(r"[1-9]\d{3}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z")


def utc(t):
    """t as YYYY-MM-DDTHH:MM:SS.ffffffZ in UTC: a fraction past
    microseconds is cut, an offset applied, no zone read as
    UTC. A value that does not parse is returned as given."""
    s = str(t or "").strip()
    if _OWN.fullmatch(s):
        return s
    m = _FRAC.match(s.replace(" ", "T", 1))
    if not m:
        return s
    head, frac, zone = m.groups()
    zone = "+00:00" if zone in ("", "Z", "z") else zone
    try:
        d = datetime.fromisoformat(head + zone)
    except ValueError:
        return s
    us = int(((frac or "") + "000000")[:6])
    d = d.astimezone(timezone.utc).replace(microsecond=us)
    return d.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def host_form(h):
    """A host name for comparing and grouping: lower case, no
    trailing dot, no surrounding space."""
    return str(h or "").strip().rstrip(".").lower()


@dataclass(slots=True)
class Event:
    time: str
    host: str
    source: str
    action: str = "other"
    ref: str = ""
    channel: str = ""
    user: str = ""
    effective_user: str = ""
    dst_host: str = ""
    process: str = ""
    cmd: str = ""
    parent: str = ""
    parent_cmd: str = ""
    file: str = ""
    reg_key: str = ""
    reg_data: str = ""
    src_ip: str = ""
    src_host: str = ""
    dst_ip: str = ""
    dst_port: str = ""
    domain: str = ""
    url: str = ""
    outcome: str = ""
    logon_type: str = ""
    auth_method: str = ""
    cloud_account: str = ""
    region: str = ""
    api: str = ""
    resource: str = ""
    texts: tuple = ()
    raw: dict = field(default_factory=dict, repr=False)

    def __post_init__(self):
        self.time = utc(self.time)
        self.host = host_form(self.host)
