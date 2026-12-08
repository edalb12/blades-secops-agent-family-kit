"""Attacker actions in a recording."""
import json
import re
from datetime import timedelta
from pathlib import Path

from . import demo_replay as dr

REPORT = dr.EVIDENCE / f"{dr.CASE}_event-logs.json"


def _ts(s):
    return dr._ts(s)


FINISHED = (0, 1, 124)


def _status(v):
    """A link's status when it is a finished result, else None."""
    return v if type(v) is int and v in FINISHED else None


def caldera_links(report):
    """The links of Caldera's operation report: pid, ability name, the
    ability's own tactic (attack_metadata.tactic, or None), the link's own
    command (plaintext_command; empty for a clean-up link), its status (a
    finished result's code, or None) and the link's time, a second wider
    each side. Reads only those fields; the command is compared in code and
    never printed."""
    out = []
    for a in report or []:
        name = (a.get("ability_metadata") or {}).get("ability_name")
        lo, hi = a.get("delegated_timestamp"), a.get("finished_timestamp")
        if a.get("pid") is None or not name or not lo or not hi:
            continue
        out.append({"pid": str(a["pid"]), "name": name,
                    "tactic": (a.get("attack_metadata") or {}).get("tactic") or None,
                    "command": a.get("plaintext_command") or "",
                    "status": _status(a.get("status")),
                    "lo": _ts(lo) - timedelta(seconds=1),
                    "hi": _ts(hi) + timedelta(seconds=1)})
    return out


def load_report(path=REPORT):
    p = Path(path)
    return caldera_links(json.loads(p.read_text(encoding="utf-8"))) if p.exists() else []


def scenario_links(sc):
    """A scenario's Caldera links, or [] when it has no report."""
    return load_report(dr.LAB / sc["report"]) if sc.get("report") else []


def _starts(docs):
    return [(i, d) for i, d in enumerate(docs)
            if dr.flat(d, "data_stream.dataset") == "windows.sysmon_operational"
            and dr.flat(d, "event.code") == "1"]


def _link(d, links):
    """The report's link this process start is, by pid and time, or None."""
    pid, t = str(dr.flat(d, "process.pid")), _ts(d["@timestamp"])
    for lk in links:
        if lk["pid"] == pid and lk["lo"] <= t <= lk["hi"]:
            return lk
    return None


_INTERP = re.compile(r"(?is)^\s*\S*?(?:powershell|pwsh)(?:\.exe)?\b.*?\s-c(?:ommand)?\s+(.*)$"
                     r"|^\s*\S*?cmd(?:\.exe)?\s+/c\s+(.*)$")


def _alnum(s):
    return re.sub(r"[^a-z0-9]", "", str(s or "").lower())


def same_command(link_cmd, process_cmd):
    """True when a link's own command is the process's command: the text after
    the interpreter's -C or /c (the whole line if none), compared on its
    letters and digits, since the shell's quoting is not the command. A link
    with no command is never the same."""
    if not _alnum(link_cmd):
        return False
    m = _INTERP.match(process_cmd or "")
    body = next((g for g in m.groups() if g is not None), "") if m else (process_cmd or "")
    return _alnum(body) == _alnum(link_cmd)


def _named_link(d, links):
    """The link whose ability names this process: matched by pid and time,
    and its own command is the process's command. Else None."""
    lk = _link(d, links)
    if lk and same_command(lk["command"], dr.flat(d, "process.command_line")):
        return lk
    return None


DEFAULT_ROOT = {"parent_dir": "\\users\\public\\"}


def _under_root(d, root):
    parent = (dr.flat(d, "process.parent.executable") or "").lower()
    if "parent_dir" in root:
        return root["parent_dir"].lower() in parent
    if "parent_name" in root:
        return re.split(r"[\\/]", parent)[-1] == root["parent_name"].lower()
    raise ValueError("an actions root names parent_dir or parent_name")


def _root(d, links, root=None):
    if links:
        if _link(d, links) is None:
            return None
        lk = _named_link(d, links)
        return (lk["name"], "ability") if lk else (dr.flat(d, "process.name"), "process")
    if _under_root(d, root or DEFAULT_ROOT):
        return (dr.flat(d, "process.name"), "process")
    return None


def actions(docs, links, root=None):
    """{position in docs: (short name, name_source)} for the attacker's
    process starts. docs in time order. root: where the commands ran from
    when there is no report (default: a Users\\Public folder)."""
    out, tree = {}, set()
    for i, d in _starts(docs):
        r = _root(d, links, root)
        if r is None and dr.flat(d, "process.parent.entity_id") in tree:
            r = (dr.flat(d, "process.name"), "process")
        if r is not None:
            out[i] = r
            tree.add(dr.flat(d, "process.entity_id"))
    return out


def tactics(docs, links):
    """{position: tactic} for the ability actions whose link holds its
    own tactic: never a guess, never a process-named one."""
    out = {}
    for i, d in _starts(docs):
        lk = _named_link(d, links) if links else None
        if lk and lk["tactic"]:
            out[i] = lk["tactic"]
    return out


def statuses(docs, links):
    """{position: status} for the actions whose own process start is a link
    of the report (pid and time, as actions() matches it) with a finished
    status: the ability-named and the clean-up link's process-named alike.
    A process the link started is not a link and has none; nor has any
    action without a report."""
    out = {}
    for i, d in _starts(docs):
        lk = _link(d, links) if links else None
        if lk and lk.get("status") is not None:
            out[i] = lk["status"]
    return out


def one_line(s):
    """The whole command on one line; the console cuts it."""
    return " ".join(str(s or "").split())
