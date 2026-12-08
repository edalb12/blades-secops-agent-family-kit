"""The field table of secops-event/1 ("The field
table"). One table, the source of truth: the
schema (schema.py), the event's validation (event.py) and key()
(keys.py) all read it, and nothing else in the core names a field's
type, trust or key form."""
from dataclasses import dataclass

SCHEMA_FORMAT = "secops-event/1"

ACTIONS = (
    "process_start", "process_access",
    "conn", "dns_query", "http_request",
    "file_write", "file_delete",
    "registry_set", "registry_create", "registry_delete",
    "logon", "logoff", "explicit_creds",
    "mfa_challenge", "mfa_response", "mfa_enroll", "mfa_remove",
    "account_create", "group_add",
    "service_install", "task_create", "task_update", "task_delete",
    "log_clear", "script_block", "api_call", "other",
)
OUTCOMES = ("success", "failure", "unknown")
LOGON_TYPES = ("Interactive", "Network", "Batch", "Service", "Unlock",
               "NetworkCleartext", "NewCredentials", "RemoteInteractive",
               "CachedInteractive")
IDENTITY_KINDS = ("user", "service", "machine")
PRECISIONS = ("second", "millisecond", "microsecond", "100ns")
DIRECTIONS = ("inbound", "outbound", "ingress", "egress", "internal",
              "external", "unknown")

INVALID_CODES = ("bad_type", "bad_form", "not_in_set", "no_time", "bad_time")

TYPES = ("keyword", "integer", "ip", "sha256", "datetime", "enum",
         "identity", "object", "invalid")
TRUST = ("made", "checked", "evidence")
KEY_FORMS = ("spelled", "fold", "winpath", "regpath", "address",
             "domain", "host", "hash", "identity")


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    type: str
    list: bool = False
    ecs: bool = True
    trust: str = "evidence"
    key: str | None = "spelled"
    values: tuple = ()
    bounds: tuple = ()
    what: str = ""


def _f(name, type="keyword", *, trust=None, key="spelled", **kw):
    ecs = not (name.startswith("secops.") or name == "raw")
    if trust is None:
        trust = ("checked" if type in ("integer", "ip", "sha256",
                                       "datetime", "enum")
                 else "evidence")
    return Field(name, type, ecs=ecs, trust=trust, key=key, **kw)


def _process(p, parent=False):
    out = [
        _f(f"{p}.executable", key="winpath"),
        _f(f"{p}.command_line"),
        _f(f"{p}.pid", "integer", bounds=(0, None)),
        _f(f"{p}.entity_id"),
        _f(f"{p}.hash.sha256", "sha256", key="hash"),
        _f(f"{p}.pe.company"),
    ]
    if not parent:
        out.append(_f(f"{p}.pe.original_file_name"))
    return out


_PORT = (0, 65535)

FIELDS = tuple([
    _f("secops.action", "enum", values=ACTIONS),
    _f("event.action"),
    _f("event.code"),
    _f("event.outcome", "enum", values=OUTCOMES),
    _f("event.reason"),
    _f("event.provider"),
    _f("event.dataset"),
    _f("@timestamp", "datetime", key="spelled"),
    _f("event.ingested", "datetime"),
    _f("secops.time.precision", "enum", trust="made", values=PRECISIONS),
    _f("host.name", key="host"),
    _f("host.domain", key="domain"),
    _f("host.id"),
    _f("cloud.account.id"),
    _f("cloud.region"),
    _f("user", "identity", key="identity"),
    _f("user.effective", "identity", key="identity"),
    _f("user.target", "identity", key="identity"),
] + _process("process") + _process("process.parent", parent=True) + [
    _f("source.ip", "ip", key="address"),
    _f("source.port", "integer", bounds=_PORT),
    _f("source.domain", key="domain"),
    _f("source.as.organization.name"),
    _f("destination.ip", "ip", key="address"),
    _f("destination.port", "integer", bounds=_PORT),
    _f("destination.domain", key="domain"),
    _f("network.direction", "enum", values=DIRECTIONS),
    _f("dns.question.name", key="domain"),
    _f("url.full"),
    _f("file.path", key="winpath"),
    _f("group.name"),
    _f("registry.path", key="regpath"),
    _f("registry.data.strings", list=True),
    _f("service.name"),
    _f("secops.service.image", key="winpath"),
    _f("secops.task.name"),
    _f("secops.task.content"),
    _f("secops.script.text"),
    _f("secops.process.target.executable", key="winpath"),
    _f("secops.resource.name"),
    _f("secops.channel"),
    _f("secops.record_id", "integer", bounds=(0, None)),
    _f("secops.logon.type", "enum", values=LOGON_TYPES),
    _f("secops.logon.process"),
    _f("secops.logon.id"),
    _f("secops.logon.effective_id"),
    _f("secops.auth.method"),
    _f("secops.ref", trust="made"),
    _f("secops.invalid", "invalid", list=True, trust="made", key=None),
    _f("raw", "object", key=None),
])

BY_NAME = {f.name: f for f in FIELDS}
assert len(BY_NAME) == len(FIELDS), "a field name is in the table twice"
