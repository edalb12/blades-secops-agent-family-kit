"""The directory snapshot's reader: the script's output to secops-directory/1."""
import hashlib
import json
import re
from pathlib import Path

from .. import schemas

ALLOW = ("sAMAccountName", "objectSid", "objectClass", "distinguishedName", "member",
         "dNSHostName", "operatingSystem")
TOP = {"format", "taken_at", "host", "base", "users", "disabled", "groups", "computers",
       "disabled_computers"}
KEYS = {"users": {"sAMAccountName", "objectSid", "distinguishedName"},
        "disabled": {"distinguishedName"},
        "groups": {"sAMAccountName", "objectSid", "distinguishedName", "member"},
        "computers": {"sAMAccountName", "objectSid", "distinguishedName", "dNSHostName",
                      "operatingSystem"},
        "disabled_computers": {"distinguishedName"}}
SECRET = re.compile(r"pwd|passw|laps|dpapi|backupkey|secret|credential|recovery|"
                    r"unicodepwd|supplemental|keycredential|managedpassword|hash", re.I)
SID = re.compile(r"^S-1-5(-[0-9]{1,10}){1,7}$")
DN = re.compile(r"^((CN|OU|DC)=[A-Za-z0-9 ._$-]+,?)+$")
DOMAIN_WIDE = {"512": "admin", "519": "admin"}
ON_DCS = {"S-1-5-32-544": "admin", "S-1-5-32-555": "rdp", "S-1-5-32-580": "remote_mgmt"}
NOT_READ = ["local group membership on each host (not in the directory)",
            "primary group membership (primaryGroupID is not on the allowlist)",
            "rights granted by group policy (restricted groups are not read)"]


class Refused(ValueError):
    """The snapshot holds something the allowlist does not: .why says what
    kind of thing, never its value."""

    def __init__(self, why):
        self.why = why
        super().__init__(why)


def _check_keys(raw):
    if not isinstance(raw, dict) or raw.get("format") != "incidentlead-directory-raw/1":
        raise Refused("not the script's output")
    for k in raw:
        if k not in TOP:
            raise Refused("an unknown top-level field" + (" named like a secret"
                                                          if SECRET.search(k) else ""))
    for part, allowed in KEYS.items():
        rows = raw.get(part)
        if not isinstance(rows, list):
            raise Refused(f"{part}: not a list")
        for row in rows:
            if not isinstance(row, dict):
                raise Refused(f"{part}: a row is not an object")
            for k in row:
                if SECRET.search(k):
                    raise Refused(f"{part}: an attribute named like a secret")
                if k not in allowed:
                    raise Refused(f"{part}: an attribute not on the allowlist")


def _dn(v):
    if not isinstance(v, str) or not DN.match(v):
        raise Refused("a distinguishedName not in its form")
    return v


def _sid(v):
    if not isinstance(v, str) or not SID.match(v):
        raise Refused("an objectSid not in its form")
    return v


def _ou(dn):
    return dn.split(",", 1)[1] if "," in dn else ""


def _realm(base):
    parts = [p[3:] for p in _dn(base).split(",") if p.upper().startswith("DC=")]
    return ".".join(parts).lower()


def _role(ou, os_name):
    if "OU=Domain Controllers" in ou:
        return "dc"
    if not os_name:
        return "unknown"
    return "server" if "server" in os_name.lower() else "workstation"


def read(raw_bytes, *, script_sha256, script="path/directory.ps1"):
    """secops-directory/1 from the script's output, or Refused."""
    try:
        raw = json.loads(raw_bytes)
    except (ValueError, UnicodeDecodeError):
        raise Refused("not JSON") from None
    _check_keys(raw)
    try:
        return _build(raw, raw_bytes, script_sha256, script)
    except (KeyError, TypeError, AttributeError):
        raise Refused("a required field is missing or of the wrong kind") from None


def _build(raw, raw_bytes, script_sha256, script):
    realm = _realm(raw["base"])
    off = {_dn(r["distinguishedName"]) for r in raw["disabled"] + raw["disabled_computers"]}
    users = [{"name": r["sAMAccountName"], "sid": _sid(r["objectSid"]),
              "enabled": _dn(r["distinguishedName"]) not in off,
              "ou": _ou(r["distinguishedName"])} for r in raw["users"]]
    by_dn = {r["distinguishedName"]: _sid(r["objectSid"])
             for part in ("users", "groups", "computers") for r in raw[part]}
    groups, unresolved = [], 0
    for r in raw["groups"]:
        members = []
        for m in r.get("member") or []:
            if _dn(m) in by_dn:
                members.append(by_dn[m])
            else:
                unresolved += 1
        groups.append({"name": r["sAMAccountName"], "sid": _sid(r["objectSid"]),
                       "members": sorted(set(members))})
    hosts = []
    for r in raw["computers"]:
        name = r.get("dNSHostName") or r["sAMAccountName"].rstrip("$")
        ou = _ou(_dn(r["distinguishedName"]))
        hosts.append({"name": name, "sid": _sid(r["objectSid"]),
                      "enabled": r["distinguishedName"] not in off, "ou": ou,
                      "os": r.get("operatingSystem"),
                      "role": _role(ou, r.get("operatingSystem"))})
    dcs = sorted(h["name"] for h in hosts if h["role"] == "dc")
    rights = []
    for g in groups:
        rid = g["sid"].rsplit("-", 1)[1]
        if g["sid"].startswith("S-1-5-21-") and rid in DOMAIN_WIDE:
            rights.append({"group": g["sid"], "right": DOMAIN_WIDE[rid], "on": ["*"],
                           "basis": "well_known_group"})
        elif g["sid"] in ON_DCS and dcs:
            rights.append({"group": g["sid"], "right": ON_DCS[g["sid"]], "on": dcs,
                           "basis": "well_known_group"})
    not_read = list(NOT_READ)
    if unresolved:
        not_read.append(f"{unresolved} group members outside the objects read "
                        "(foreign or builtin principals)")
    doc = {"format": "secops-directory/1", "realm": realm, "taken_at": raw["taken_at"],
           "source": {"host": raw["host"].lower(), "script": script,
                      "script_sha256": script_sha256,
                      "raw_sha256": hashlib.sha256(raw_bytes).hexdigest()},
           "attributes": list(ALLOW), "users": users, "groups": groups, "hosts": hosts,
           "admin_rights": rights, "not_read": not_read}
    try:
        return schemas.check(doc)
    except schemas.RecordError as e:
        raise Refused(f"the snapshot does not hold secops-directory/1 ({len(e.problems)} "
                      "problems)") from None


def script_sha256():
    p = Path(__file__).with_name("directory.ps1")
    return hashlib.sha256(p.read_bytes()).hexdigest()
