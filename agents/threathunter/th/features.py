"""Scores per result row, computed in code. Each point has a
reason in plain words. The first slice's rules are reused,
not copied: hunts/common.py (WRITABLE, RECON, where) and
hunts/process_pairs.py (_pair_points)."""
import re

from hunts.common import (INSTALLED, LOW, RECON, SHELLS, base,
                          clean_path, where)
from hunts.process_pairs import _pair_points

DISCOVERY = re.compile(
    r"\bwhoami\b|\$env:username|\bnet1?(?:\.exe)?\s+(?:user|"
    r"localgroup|group|view|share|accounts|session)\b"
    r"|get-local(?:user|group(?:member)?)\b|get-ad(?:user|group|"
    r"computer)\b|win32_(?:useraccount|group|process|"
    r"computersystem|operatingsystem)\b|\bget-process\b"
    r"|\btasklist\b|antivirusproduct|securitycenter2|\bsysteminfo\b"
    r"|get-computerinfo|\bipconfig\b|\barp\s+-a\b|\broute\s+print\b"
    r"|\bnetstat\b|get-netipconfiguration|\bnltest\b|\bdsquery\b"
    r"|\badfind\b|\bquser\b|\bqwinsta\b|query\s+user|"
    r"test-netconnection|get-wmiobject\s+-class\s+win32_|"
    r"\bgwmi\s+win32_", re.I)

FLAG = LOW


def discovery_hits(texts):
    """The distinct discovery terms in some command lines."""
    out = []
    for t in texts:
        for m in DISCOVERY.finditer(str(t or "")):
            k = " ".join(m.group(0).lower().split())
            if k not in out:
                out.append(k)
    return out


def _cmds(row):
    return [s.get("command_line", "") for s in row.get("samples", [])]


def score(template, row, scope_hosts):
    """(points, reasons) for one row."""
    pts, why = 0, []
    n = int(row.get("count") or 0)
    if template == "process_pairs":
        cmds = _cmds(row)
        best = (0, [])
        for c in cmds or [""]:
            got = _pair_points(row.get("parent") or "",
                               row.get("process") or "", c, n,
                               int(row.get("hosts") or 1),
                               len(scope_hosts))
            if got[0] > best[0]:
                best = got
        pts, why = best[0], list(best[1])
        hits = discovery_hits(cmds)
        if hits and pts:
            pts += 1
            why.append("its sampled command lines run discovery: "
                       + ", ".join(hits[:6]))
        elif hits:
            why.append("discovery terms in its command lines ("
                       + ", ".join(hits[:4]) + "), but the parent "
                       "is an installed program: context only")
    elif template in ("process_counts", "outbound_by_process"):
        p, w = where(row.get("process"))
        if p:
            pts += p
            why.append(f"the process {w}")
        if p and n <= 3:
            pts += 1
            why.append(f"rare: {n} event(s) in the window")
    elif template == "autostarts":
        for col in ("image", "actor"):
            p, w = where(row.get(col))
            if p:
                pts += p
                why.append(f"the {col} {w}")
        for v in [s.get("value") for s in row.get("samples", [])]:
            vals = v if isinstance(v, list) else [v]
            for x in vals:
                p, w = where(x)
                if p and not any("value" in y for y in why):
                    pts += p
                    why.append(f"the value it sets {w}")
        if base(row.get("actor")) in SHELLS:
            pts += 1
            why.append("made by a shell (a person or script, not an "
                       "installer)")
    elif template == "logons_by_source":
        lt = str(row.get("logon_type") or "")
        if lt in ("Network", "RemoteInteractive", "3", "10") and \
                row.get("source_ip") not in (None, "-", "::1",
                                             "127.0.0.1"):
            pts += 1
            why.append(f"a {lt} logon from {row.get('source_ip')}")
    return pts, why


def annotate(template, rows, scope_hosts):
    """{row_id: {points, reasons, flagged}}. Kept beside the
    stored rows, never written into them (their hash is in
    the query log)."""
    out = {}
    for r in rows:
        p, w = score(template, r, scope_hosts)
        out[r["row_id"]] = {"points": p, "reasons": w,
                            "flagged": p >= FLAG}
    return out


def entities(row):
    """Programs a row names (lower-case paths)."""
    out = set()
    for k in ("parent", "process", "actor", "image"):
        v = row.get(k)
        if v and "\\" in str(v):
            out.add(clean_path(v))
    return out


def installed(path):
    return bool(INSTALLED.search(clean_path(path)))


def installed_tests(programs):
    """The benign test "installed folder", per program: one row
    each, the path a value the core fences, never a key; "keyed" is
    the form before (config.TESTS_FORM), for tapes that ran it."""
    from . import config
    if config.TESTS_FORM == "rows":
        return [{"program": p, "installed": installed(p)} for p in programs]
    return {p: installed(p) for p in programs}


def recon_tool(path):
    return base(path) in RECON
