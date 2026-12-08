"""Indicators a hunt request carries: each in a strict form, and the
exact searches that find it."""
import ipaddress
import re
from urllib.parse import urlsplit

from .errors import ToolError

MAX = 12

LOOKALIKE = re.compile("[‐-―−‘’"
                       "“” ]")
WINPATH = re.compile(r'^[A-Za-z]:\\[^*?"<>|\x00-\x1f]{1,256}$')
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
DOMAIN = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                    r"[a-z]{2,63}$")
HASH = {"sha256": 64, "sha1": 40, "md5": 32}
HEX = re.compile(r"^[0-9a-f]+$")

FIELDS = {
    "file": [["process.executable"], ["process.parent.executable"],
             ["file.path"]],
    "ip": [["destination.ip"], ["source.ip"]],
    "address": [["destination.ip", "destination.port"]],
    "domain": [["destination.domain"], ["dns.question.name"],
               ["url.domain"]],
    "account": [["user.name"], ["winlog.event_data.TargetUserName"]],
    **{h: [[f"process.hash.{h}"], [f"file.hash.{h}"]] for h in HASH},
}
NOT_TEXT = {"destination.ip", "source.ip", "destination.port"}
KINDS = set(FIELDS)
BUILT_IN = {"system", "localservice", "networkservice", "local service",
            "network service", "anonymous logon"}
DFIR_KINDS = {"file", "ip", "url", "domain", *HASH}

OS_DIR = re.compile(r"^[a-z]:\\(?:windows|program files(?: \(x86\))?"
                    r"|programdata\\microsoft)\\", re.I)
OS_SCRATCH = re.compile(r"^[a-z]:\\windows\\(?:temp|systemtemp|serviceprofiles"
                        r"|(?:system32|syswow64)\\config\\systemprofile)\\", re.I)
TEMP_DIR = re.compile(r"\\(?:windows\\temp|windows\\systemtemp"
                      r"|appdata\\local\\temp)\\", re.I)
TEMP_NAME = re.compile(
    r"^(?:tmp(?=[0-9a-f]*[0-9])[0-9a-f]{2,8}"
    r"|tmp(?=[a-z]*[0-9_])[a-z0-9_]{8}"
    r"|~[a-z]{2}[0-9a-f]{2,}"
    r"|\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?"
    r"|(?:[^\\]*_)?[a-z0-9]{8}\.[a-z0-9]{3})"
    r"\.[a-z0-9]{1,4}$", re.I)
NOT_AN_INDICATOR = {
    "os_folder": "in the OS's own folders: every host has its files there, "
                 "so the path identifies nothing (a hash would)",
    "temp_name": "a temp file's name, made fresh each time: no other host "
                 "will have it",
    "not_one_host": "a multicast, broadcast, loopback or link-local address: "
                    "no one machine's, so it picks no attacker out",
    "own_host": "the address of the host the incident is on: its own events "
                "hold it, so it picks no attacker out on another machine",
}
BROADCAST = ipaddress.ip_address("255.255.255.255")
ADDRESS_KINDS = {"ip", "address"}


def _addr(v):
    a = ipaddress.ip_address(v)
    return getattr(a, "ipv4_mapped", None) or a


def not_one_host(value):
    """True when an address is no one machine's (multicast, the
    limited broadcast, loopback, link-local)."""
    a = _addr(value)
    return a.is_multicast or a.is_loopback or a.is_link_local or a == BROADCAST


def why_not(ind, own=()):
    """None when a checked indicator can identify the attack on
    another host; else the reason, a key of NOT_AN_INDICATOR. own:
    the incident host's own addresses, as the hunter read them."""
    if ind["kind"] in ADDRESS_KINDS:
        if not_one_host(ind["value"]):
            return "not_one_host"
        if _addr(ind["value"]) in {_addr(x) for x in own}:
            return "own_host"
        return None
    if ind["kind"] != "file":
        return None
    v = ind["value"]
    if OS_DIR.match(v) and not OS_SCRATCH.match(v):
        return "os_folder"
    folder, _, name = v.rpartition("\\")
    if TEMP_DIR.search(folder + "\\") and TEMP_NAME.match(name):
        return "temp_name"
    return None


def class_rule(inds, own=()):
    """(kept, not_indicators): the indicators the class rule keeps,
    numbered again from i1 in their order, and each one it leaves out
    as {kind, value[, port], why} (why: a key of NOT_AN_INDICATOR).
    own: the incident host's own addresses, when the hunter knows them."""
    kept, out = [], []
    for ind in inds:
        why = why_not(ind, own)
        if why:
            x = {"kind": ind["kind"], "value": ind["value"], "why": why}
            if "port" in ind:
                x["port"] = ind["port"]
            out.append(x)
        else:
            kept.append({**ind, "id": f"i{len(kept) + 1}"})
    return kept, out


file_rule = class_rule


def _ip(v):
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        raise ToolError("an ip not in its strict form") from None


def _form(kind, value, port=None):
    """(value, port) in strict form, or ToolError. The value itself
    is never put in the error: it is evidence, not a message."""
    if not isinstance(value, str) or LOOKALIKE.search(value):
        raise ToolError(f"a {kind} not in its strict form")
    if kind == "file" and WINPATH.match(value):
        return value, None
    if kind == "ip":
        return _ip(value), None
    if kind == "address":
        if not (isinstance(port, int) and not isinstance(port, bool)
                and 1 <= port <= 65535):
            raise ToolError("an address needs a port 1-65535")
        return _ip(value), port
    if kind == "domain" and DOMAIN.match(value.lower()):
        return value.lower(), None
    if kind == "account" and NAME.match(value) and value.lower() not in BUILT_IN:
        return value, None
    if kind in HASH and len(value) == HASH[kind] and HEX.match(value.lower()):
        return value.lower(), None
    raise ToolError(f"a {kind} not in its strict form")


def check(ind):
    """One indicator, checked: a copy with only its own keys."""
    if not isinstance(ind, dict) or ind.get("kind") not in KINDS:
        raise ToolError("an indicator is {id, kind, value}; kind one of "
                        + ", ".join(sorted(KINDS)))
    if not (isinstance(ind.get("id"), str) and re.match(r"^i[0-9]{1,2}$", ind["id"])):
        raise ToolError("an indicator's id is i1 to i99")
    value, port = _form(ind["kind"], ind.get("value"), ind.get("port"))
    out = {"id": ind["id"], "kind": ind["kind"], "value": value}
    if port is not None:
        out["port"] = port
    return out


def check_all(inds):
    if not isinstance(inds, list) or not 1 <= len(inds) <= MAX:
        raise ToolError(f"a hunt takes 1 to {MAX} indicators")
    out = [check(i) for i in inds]
    if len({i["id"] for i in out}) != len(out):
        raise ToolError("two indicators share an id")
    return out


def _from_url(value):
    """A URL's host: an address when it names an IP and a port, an ip
    when it names an IP alone, else a domain."""
    u = urlsplit(value)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ToolError("a url not in its strict form")
    try:
        port = u.port
    except ValueError:
        raise ToolError("a url not in its strict form") from None
    try:
        ip = _ip(u.hostname)
    except ToolError:
        return "domain", u.hostname, None
    return ("address", ip, port) if port else ("ip", ip, None)


def from_dfir(items):
    """(indicators, dropped) from DFIR's iocs.json: each row's type
    and value only. A row not in a strict form, or of a kind not
    searched, is dropped and counted; a repeat is kept once."""
    if not isinstance(items, list):
        raise ToolError("DFIR's indicators are a list")
    out, seen, dropped = [], set(), 0
    for row in items:
        try:
            kind = row.get("type") if isinstance(row, dict) else None
            if kind not in DFIR_KINDS:
                raise ToolError("a kind not searched")
            value, port = row.get("value"), None
            if kind == "url":
                if not isinstance(value, str) or LOOKALIKE.search(value):
                    raise ToolError("a url not in its strict form")
                kind, value, port = _from_url(value)
            value, port = _form(kind, value, port)
        except ToolError:
            dropped += 1
            continue
        key = (kind, value.lower(), port)
        if key in seen:
            continue
        seen.add(key)
        ind = {"id": f"i{len(out) + 1}", "kind": kind, "value": value}
        if port is not None:
            ind["port"] = port
        out.append(ind)
    return out, dropped


def shown(ind):
    """How an indicator reads on a page or in a prompt."""
    return (f"{ind['value']}:{ind['port']}" if ind["kind"] == "address"
            else ind["value"])


def clauses(ind, schema):
    """(Elasticsearch clauses, fields searched) for one checked
    indicator: one term per field, any clause a hit. A clause with a
    field the source's mapping lacks is left out; none left is a
    ToolError (the indicator cannot be searched here)."""
    vals = {"destination.port": ind.get("port")}
    out, used = [], []
    for clause in FIELDS[ind["kind"]]:
        if not all(f in schema for f in clause):
            continue
        terms = []
        for f in clause:
            v = vals.get(f) if f in vals else ind["value"]
            terms.append({"term": {f: {"value": v}} if f in NOT_TEXT else
                          {f: {"value": v, "case_insensitive": True}}})
        out.append(terms[0] if len(terms) == 1 else {"bool": {"filter": terms}})
        used.append("+".join(clause))
    if not out:
        raise ToolError(f"no field a {ind['kind']} is searched on is in "
                        "the source's mapping")
    return out, used


def _hosts(xs):
    return f"{len(xs)} host{'' if len(xs) == 1 else 's'} ({', '.join(xs)})"


def where_seen(hosts):
    """An indicator hunt's answer in words, from code_findings' hosts:
    where the indicators were seen, where they were searched and not
    seen, and where nothing could be searched. It says nothing about
    whether the incident is malicious: that is DFIR's verdict."""
    s, ns, nd = hosts["seen"], hosts["not_seen"], hosts["no_data"]
    out = [f"Seen on {_hosts(s)}." if s else "Seen on no host."]
    if ns:
        out.append(f"Searched clean on {_hosts(ns)}: no indicator in "
                   "their events.")
    if nd:
        out.append(f"No logs in the window from {_hosts(nd)}: not known "
                   "there, not clean.")
    return " ".join(out)


def where_counts(hosts):
    """where_seen as one count line, for a step's detail."""
    return (f"seen on {len(hosts['seen'])}, searched clean on "
            f"{len(hosts['not_seen'])}, no logs from {len(hosts['no_data'])}")
