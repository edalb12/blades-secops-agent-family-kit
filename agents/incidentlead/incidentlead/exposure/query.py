"""The one query the tape is taken with.

Defender's vulnerability tables for the allowed devices, by name, in
the query: never another device of the tenant, never `externaldata`
or `evaluate`, never KQL a model wrote. DeviceName is the device's
FQDN, so the filter compares its first label, case-folded, with the
names.

A name enters the query only in its strict form (letters, digits and
hyphens, case-folded; nothing to escape), checked here. The text is
fixed, so its sha256 pins what was asked."""
import hashlib
import json
import re
from importlib import resources

NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
RULING = json.loads(resources.files(__package__).joinpath("ruling.json").read_text())
ALLOWED = tuple(RULING["devices"])
FORBIDDEN = ("externaldata", "evaluate")

VULNS = """let names = dynamic([{names}]);
DeviceTvmSoftwareVulnerabilities
| where tolower(tostring(split(DeviceName, ".")[0])) in (names)
| join kind=leftouter (DeviceTvmSoftwareVulnerabilitiesKB
    | project CveId, CvssScore, IsExploitAvailable, PublishedDate) on CveId
| project DeviceName, SoftwareVendor, SoftwareName, SoftwareVersion, CveId,
    VulnerabilitySeverityLevel, CvssScore, IsExploitAvailable, PublishedDate
| order by DeviceName asc, CveId asc, SoftwareName asc"""

DEVICES = """let names = dynamic([{names}]);
DeviceInfo
| where tolower(tostring(split(DeviceName, ".")[0])) in (names)
| summarize arg_max(Timestamp, OSPlatform, OnboardingStatus) by DeviceName
| project DeviceName, OSPlatform, OnboardingStatus, last_seen = Timestamp"""


def names_literal(names):
    """The names as a KQL list body, after the strict-form check."""
    names = list(names)
    if not names or len(names) > 8:
        raise ValueError("one to eight device names")
    for n in names:
        if not isinstance(n, str) or not NAME.match(n):
            raise ValueError("a device name not in its strict form")
    return ", ".join(f'"{n}"' for n in names)


def build(names=ALLOWED):
    """{"vulns": text, "devices": text}; refused if a name is not one of
    the allowed devices (ruling.json)."""
    if set(names) - set(ALLOWED):
        raise ValueError("only the devices ruling.json names may be asked for")
    lit = names_literal(names)
    q = {"vulns": VULNS.format(names=lit), "devices": DEVICES.format(names=lit)}
    for text in q.values():
        low = text.lower()
        if any(w in low for w in FORBIDDEN):
            raise ValueError("a forbidden operator in a query")
    return q


def sha(q):
    return {k: hashlib.sha256(v.encode()).hexdigest() for k, v in sorted(q.items())}
