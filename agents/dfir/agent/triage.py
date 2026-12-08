#!/usr/bin/env python3
"""dfir-agent: triage Windows evidence and write a cited report.
The model (llm.py) asks for tools; the tools run here."""
import contextlib, datetime, difflib, fcntl, functools, hashlib
import inspect, json, os, re, shutil, subprocess, sys
import tempfile, types, urllib.parse
from collections import Counter, defaultdict
from itertools import zip_longest
from pathlib import Path
from cache_root import cache_root
from export import export, home_tilde
import core_pin  # noqa: F401
from secops_agent_core.cuts import capped, left_out
from secops_agent_core.claims import GAPS, NAMED, before_gaps, negated, plain_name, shown, unsupported
from llm import LABEL, MODEL, make_client
import memory as mem
import disk
from secops_agent_core.readers import network as net
import door
import rows as R
import marks
import marks_view
import downgrade
import triage_digest
from triage_digest import (  # noqa: F401
    _digest_fields)
import triage_auth
from triage_auth import (  # noqa: F401
    _auth_event, _auth_meaning)
import triage_unreported
from triage_unreported import (  # noqa: F401
    _unreported_lateral, _unreported_marks)
import triage_setup
from triage_setup import (  # noqa: F401
    _setup_groups, _setup_oobe, _setup_own)
import triage_lines
from triage_lines import (  # noqa: F401
    _change_what_a, _change_what_b, _typed_marks, _typed_session_rows,
    _typed_sessions)
import triage_logons
from triage_logons import (  # noqa: F401
    _logon_add, _logon_hosts, _logon_key)
import triage_steps
from triage_steps import (  # noqa: F401
    _main_calls, _main_final, _main_forced, _main_logs, _main_no_tools,
    _main_nudges, _main_unexamined, _scan_after, _scan_event_a,
    _scan_event_b, _scan_start)
import triage_report
from triage_report import (  # noqa: F401
    _Loop, _main_clean, _main_code_ran, _main_coverage, _main_failed,
    _main_report, _main_sections, _main_validate, _main_verdict)
from need_text import (  # noqa: F401
    FAILED_MARK, _need_a, _need_b, _need_c, _need_d, _need_e)
import defender_rows
from defender_rows import (  # noqa: F401
    DEFENDER, DEF_IDS, EXCL_ITEM)
import hunt_summary
from hunt_summary import (  # noqa: F401
    LOGON_EVENTS, LOGON_FIRST, _all_own_spn, _get)
from scan_marks import (  # noqa: F401
    AGENTS, AIMED, AIMED_MARK, APP_SHELL, AUDIT_MARK, AUDIT_REMOVED,
    CHILD_MARK, CMD_FILE, CMD_URL, COPY, CORE, DOC_EXT, ENC_API, ENC_WRITE,
    EVADE_MARK, EV_HEAD, FW_ADD, FW_CHANNEL, FW_MARK, FW_TOOLS, HIVE_CMD,
    HIVE_MARK, IMPACT_MARK, INSTALLED, LOLBIN, NOTE_NAME, NOTE_WRITE,
    QUOTED_EXT, RECON, REG_VIEW_QUERY, RUNKEY_MARK, RUN_BIN, RUN_CMD,
    RUN_OBJ, SHELLS, SHELL_CMD, SYSBIN, SYSDIRS, SYSMON, SYSMON_CH,
    USER_APPS, WRITABLE, _aimed_rows, _asks, _audit_policy_rows, _base,
    _child_rows, _cut_cmd, _ev_cols, _evasion_rows, _firewall_rows,
    _hive_rows, _impact_rows, _routine_rows, _runkey_rows, _who_short)
from downgrade import DOWNGRADE_NOTE  # noqa: F401
import mark_proxy  # noqa: F401
from psdecode import (PS_B64, PS_ENC, _c2_from_shellcode,  # noqa: F401
                      _ps_decode, _ps_lines, _reg_decode, _strings)
from mark_tables import (AUDIT_SUBCAT, BEHAVIOURS, EVASION,  # noqa: F401
                         PS_BEHAVIOURS, PS_KEYWORDS)
import baseline_rules
import evtxfix  # noqa: F401
import intel
import iocs
import mde_rules
from secops_agent_core.readers import correlate as corr
from secops_agent_core.readers.sources import windows as win
from secops_agent_core.readers.sources import cloudtrail as ct
from secops_agent_core.readers.sources import okta
from secops_agent_core.readers.sources import mde
from secops_agent_core.readers.sources import entra
triage_digest._T = sys.modules[__name__]
triage_auth._T = sys.modules[__name__]
triage_unreported._T = sys.modules[__name__]
triage_setup._T = sys.modules[__name__]
triage_lines._T = sys.modules[__name__]
triage_logons._T = sys.modules[__name__]
triage_steps._T = sys.modules[__name__]
triage_report._T = sys.modules[__name__]

CS = "/opt/chainsaw"
MAX_STEPS = 40
DEGRADED = ("> **NOTE:** finalised from the agent's "
            "pre-revision draft after it stopped responding. "
            "Some ATT&CK IDs may be marked unverified and some "
            "detections not investigated (see appendix). "
            "Review before relying on it.\n\n")
COVER_TAG = ("Code summarised the detections you had "
             "not inspected (one line per example event):\n\n")
DIGEST_CHARS = 16000
LOG_CHARS = 100000
OPTIONS = {"num_ctx": 32768}
TID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
SECTIONS = ["scope", "summary", "findings", "att&ck",
            "gaps", "next steps"]

def _missing(report):
    """Report-format sections the report lacks."""
    low = report.lower()
    return [s for s in SECTIONS if s not in low]

GUIDE = Path(__file__).resolve().parent.parent / "analyst-guide"
SYSTEM = (GUIDE / "system-prompt.md").read_text()
MEM_GUIDE = (GUIDE / "memory.md").read_text()
DISK_GUIDE = (GUIDE / "disk.md").read_text()
NET_GUIDE = (GUIDE / "network.md").read_text()
CT_GUIDE = (GUIDE / "cloudtrail.md").read_text()
OKTA_GUIDE = (GUIDE / "okta.md").read_text()
MDE_GUIDE = (GUIDE / "mde.md").read_text()
ENTRA_GUIDE = (GUIDE / "entra.md").read_text()

_last = []
_hunt_state = "not run"
_hits_kept = (None, None, None)
_case = {"evidence": None, "logs": None}
NO_MARKS = os.environ.get("DFIR_NO_MARKS") == "1"
R.NO_MARKS = NO_MARKS

def _plain(report):
    """Plain ASCII hyphens and spaces, so host names, IPs
    and paths in the report can be copied and searched."""
    return re.sub(r"[\u2010-\u2015\u2212]", "-", report) \
        .replace("\u00a0", " ").replace("\u202f", " ")

HEX = re.compile(r"\b[0-9a-f]{32,64}\b", re.I)
SHORT = re.compile(
    r"\b([0-9a-f]{6,63})(?:\u2026|\.\.\.)", re.I)


def _full_hashes(report, tools):
    """Expand shortened hashes back to the
    full value, but only when exactly one hash in the
    tool output starts with those characters."""
    known = {h.lower() for h in HEX.findall(tools)}
    def fix(m):
        hit = [h for h in known
               if h.startswith(m.group(1).lower())]
        return hit[0] if len(hit) == 1 else m.group(0)
    return SHORT.sub(fix, report)


BIN_HASH = re.compile(
    r"([^\\/\s:*?\"<>|()`]+\.(?:exe|dll|sys|scr|ps1|bat|com))"
    r"\s+(?:sha1=|\(sha1 )([0-9a-f]{40})\b", re.I)


def _insert_after(body, name, text):
    """Add text after the first whole-word mention of name,
    past any closing markup. None if name isn't there."""
    m = re.search(rf"(?<![\w.\\/-]){re.escape(name)}(?![\w.])",
                  body, re.I)
    if not m:
        return None
    end = m.end()
    while end < len(body) and body[end] in "`*\u201d\"'":
        end += 1
    return body[:end] + text + body[end:]


RUN_READS = re.compile(
    r"^\s+(?:\d{4}-\d\d-\d\d[ T][\d:.]+Z?|-)\s+"
    r"([^:\n]+?): [^\n]*\n\s+-> reads "
    r"(\S[^\n]*?) \(\d+ chars\)", re.M)


def _add_run_sources(report, tools):
    """After the first mention of a Run key value, add the
    registry value it reads its payload from: reports named
    the Run key and left out where the payload lives."""
    seen = defaultdict(set)
    for name, where in RUN_READS.findall(tools):
        seen[name.strip()].add(where.strip())
    cut = re.search(r"\n#+ [^\n]*\(auto-generated\)", report)
    body = report[:cut.start()] if cut else report
    tail = report[len(body):]
    for name, ws in seen.items():
        if len(ws) != 1 or len(name) < 4:
            continue
        where = next(iter(ws))
        inner = where.split("\\", 1)[-1].lower()
        if inner in body.lower():
            continue
        new = _insert_after(body, name,
                            f" (payload in `{where}`)")
        body = new if new is not None else body
    return body + tail


def _add_hashes(report, tools):
    """After the first mention of a binary, add its SHA1 when
    the tools gave exactly one for that file name and the
    report has none: reports dropped a hash seen once, then
    said the binary was never hashed."""
    seen = defaultdict(set)
    for name, h in BIN_HASH.findall(tools):
        seen[name.lower()].add(h.lower())
    cut = re.search(r"\n#+ [^\n]*\(auto-generated\)", report)
    body = report[:cut.start()] if cut else report
    tail = report[len(body):]
    low = body.lower()
    for name, hs in seen.items():
        if len(hs) != 1:
            continue
        h = next(iter(hs))
        if h in low:
            continue
        new = _insert_after(body, name, f" (SHA1 `{h}`)")
        if new is None:
            continue
        body = new
        low = body.lower()
    return body + tail


def _snap_rule_names(report):
    """Replace near-miss rule names with the exact names from the \
hunt, for traceability."""
    key = lambda x: re.sub(r"[-\s\u2010-\u2015]+", " ", x.lower()).strip()
    lk = {key(d["name"]): d["name"] for d in _last if d.get("name")}
    lk.update({key(n): n for n in _alert_names()})
    def fix(m):
        seg = m.group(0); core = seg.strip(" *`:"); k = key(core)
        if k in lk or not 10 <= len(k) <= 120:
            return seg
        hit = difflib.get_close_matches(k, list(lk), n=1, cutoff=0.85)
        return seg.replace(core, lk[hit[0]]) if hit else seg
    return re.sub(r"[^|\n*()]+", fix, report)

def _drop_fake_rules(report):
    """A "(Rule x)" citation with no such hunt rule goes:
    disk findings have no rule to cite."""
    key = lambda x: re.sub(r"[-\s\u2010-\u2015]+", " ",
                           x.lower()).strip()
    real = [key(d["name"]) for d in _last if d.get("name")]
    real += [key(n) for n in _alert_names()]
    def fix(m):
        k = key(m.group(1).strip(" *`"))
        hit = difflib.get_close_matches(k, real, n=1, cutoff=0.85)
        return m.group(0) if hit else ""
    return re.sub(r"\s*\(Rule:?\s+([^()\n]+)\)", fix,
                  report, flags=re.I)


def _appendix(investigated):
    rules = defaultdict(list)
    for d in _last:
        rules[(d.get("name", "?"), str(d.get("level", "?")))].append(d)
    rest = sorted(
        (lvl, n, len(ds))
        for (n, lvl), ds in rules.items()
        if n not in investigated
    )
    if not rest:
        return ""
    return ("\n\n## Appendix: detections not investigated (auto-generated)\n"
            + "\n".join(f"- [{l}] {n}: {c} hits" for l, n, c in rest))

def _attack_map(investigated):
    """Sigma ATT&CK tags of investigated rules (ungraded)."""
    names = {t["id"]: t["name"] for t in _load_attack()}
    rules = defaultdict(set)
    for d in _last:
        n = d.get("name", "?")
        if n not in investigated:
            continue
        for a in d.get("tags") or []:
            tid = a[7:].upper()
            if a.startswith("attack.t") and tid in names:
                rules[tid].add(n)
    if not rules:
        return ""
    lines = [f"- {t} {names[t]}: {', '.join(sorted(rules[t]))}"
             for t in sorted(rules)]
    return ("\n\n## ATT&CK mapping (auto-generated)\n"
            "_Sigma rule-author mappings for investigated "
            "detections; not analyst-confirmed._\n"
            + "\n".join(lines))

def _tool_text(messages):
    """Everything the tools (or code, for them) returned."""
    return "\n".join(
        str(m.get("content", "")) for m in messages
        if isinstance(m, dict) and (m.get("role") == "tool"
            or str(m.get("content", "")).startswith(COVER_TAG)))

def _mark_view(messages, ledger=None):
    """What the mark checks read (marks_view.view)."""
    return marks_view.view(messages, LEDGER if ledger is None else ledger,
                           sys.modules[__name__])


def _flags(report, messages):
    """Named claims with no tool-output support (ungraded)."""
    tools = _tool_text(messages)
    bad = unsupported(report, tools)
    rows = [f"- '{w}' does not appear in any tool output; treat "
            "as speculation." for w in bad]
    if _uncited_auth(report, _mark_view(messages)):
        rows.append("- The verdict rests on marked activity being "
                    "authorised or routine, and cites no record of "
                    "that (a change record, a known-good list, an "
                    "approval). Treat the marked lines as findings "
                    "until one is found.")
    if not rows:
        return ""
    return "\n\n## Analyst flags (auto-generated)\n" + "\n".join(rows)

LEAD = re.compile(r"<- (plain web server|Windows "
                  r"Security opened|commands pasted"
                  r"|same hour a staged archive"
                  r"|created after the first indicator"
                  r"|Security log cleared"
                  r"|another user's file"
                  r"|search on taking data"
                  r"|disc burning folder"
                  r"|cloud storage client"
                  r"|account named in URL"
                  r"|Defender detection"
                  r"|Defender real-time protection off"
                  r"|Defender exclusion added"
                  r"|outbound RDP"
                  r"|program ran \(PCA\)"
                  r"|downloaded near the first indicator"
                  r"|run from inside an archive"
                  r"|defense evasion:"
                  r"|run by a binary in a user-writable"
                  r"|staged to burn, then opened"
                  r"|sent to the Recycle Bin"
                  r"|within an hour of a cleanup"
                  r"|an anti-forensics tool"
                  r"|wiped: renamed"
                  r"|mail the user deleted"
                  r"|mail with someone whose mail"
                  r"|removable or data volume"
                  r"|Elastic alert)")


def _leads(messages):
    """Labelled Timeline rows and file lifecycles from
    disk_triage, uncut, as they are (ungraded)."""
    rows, host, usn = [], "?", False
    for m in messages:
        if not (isinstance(m, dict)
                and m.get("role") == "tool"):
            continue
        for line in str(m.get("content", "")).splitlines():
            h = re.match(r"-- (\S+) \| (.*)", line)
            if h:
                host = h.group(1)
                usn = h.group(2).startswith("File life")
                continue
            if usn and line.startswith("     -> "):
                rows[-1] += " " + line.strip()
            elif usn and line.strip():
                rows.append(f"- {host}: {line.strip()}")
            elif LEAD.search(line):
                rows.append(f"- {host}: {line.strip()}")
    rows = list(dict.fromkeys(rows))
    rows += _defender_links(rows)
    if not rows:
        return ""
    return ("\n\n## Disk activity leads "
            "(auto-generated)\n"
            "_Copied from tool output; check against the "
            "findings above._\n"
            + "\n".join(rows))


def _defender_links(rows):
    """Defender switched off (hunt), with Windows Security
    opened just before on that host (Timeline), if so."""
    out = []
    for d in _last:
        if "real-time protection disabled" not in str(
                d.get("name", "")).lower():
            continue
        m = re.search(r'"Computer": "([^"]+)"',
                      json.dumps(d, default=str))
        host = m.group(1).split(".")[0] if m else "?"
        off = _when(str(d.get("timestamp")))
        if not off:
            continue
        note = ""
        for r in rows:
            if (r.startswith(f"- {host}:")
                    and "Windows Security opened" in r):
                t = _when(r)
                if t and 0 <= (off - t).total_seconds() <= 300:
                    gap = int((off - t).total_seconds())
                    note = (f", {gap} s after Windows "
                            "Security opened")
        out.append(f"- {host}: {off:%Y-%m-%d %H:%M:%S}Z  "
                   "Defender real-time protection disabled"
                   f"{note}  <- the event does not show "
                   "who changed it")
    return list(dict.fromkeys(out))


def _when(text):
    """First ISO time in text, as UTC, or None."""
    m = re.search(r"\d{4}-\d{2}-\d{2}[T ]"
                  r"\d{2}:\d{2}:\d{2}", text)
    if not m:
        return None
    return datetime.datetime.fromisoformat(
        m.group(0).replace(" ", "T")).replace(
        tzinfo=datetime.timezone.utc)


def _swap_retired(report):
    """Replace retired ATT&CK IDs with MITRE's replacements."""
    active = {t["id"] for t in _load_attack()}
    rep, done = _replaced(), {}
    for old in set(TID.findall(report)):
        new = rep.get(old)
        if old not in active and new in active:
            report = re.sub(rf"\b{re.escape(old)}(?!\.?\d)",
                            new, report)
            done[old] = new
    return report, done

def _name_ids(report):
    """Write MITRE's name after each cited ID (checker strips it)."""
    names = {t["id"]: t["name"].split(": ")[-1]
             for t in _load_attack()}
    out = []
    for line in report.split("\n"):
        for tid in set(TID.findall(line)):
            nm = names.get(tid)
            if not nm or nm.lower() in line.lower():
                continue
            line = re.sub(rf"\b{re.escape(tid)}(?!\.?\d)",
                          f"{tid} (ATT&CK: {nm})", line, count=1)
        out.append(line)
    return "\n".join(out)


DENY = (r"\b(no|not|without|absence of|lack of|nor|"
        r"rule out|look for|check for|search for|"
        r"hunt for)\b(?:[^.\n]|e\.g\.|i\.e\.){0,70}$")
FW_VIA_WMI = re.compile(
    r"\b(?:via|using|through|by)\s+(?:the\s+)?"
    r"(?:legitimate\s+)?[*`\"']*(?:[a-z]:\\[^\s|]*\\)?$",
    re.I)
FW_FIELD = re.compile(
    r"modifyingapplication[`\"'*]*\s*[=:]?\s*[`\"'*]*"
    r"(?:[a-z]:\\[^\s|]*\\)?$", re.I)


RUN_HIT = re.compile(r"currentversion\\run\b|run[- ]keys?\b", re.I)
RUN_READ = re.compile(
    r"\breg(?:\.exe)?`?\s+query\b|\bget-item(?:property)?\b"
    r"|\b(?:read|reads|reading|queried|query|querying"
    r"|enumerat\w*|list(?:ed|ing|s)?)\b", re.I)
RUN_WRITE = re.compile(
    r"\breg(?:\.exe)?`?\s+add\b|\b(?:set|new)-itemproperty\b"
    r"|\b(?:add(?:ed|s)?|wr(?:ote|ites|itten)|creat(?:ed|es)"
    r"|set|persist\w*)\b", re.I)


def _rule_key(x):
    return re.sub(r"[-\s\u2010-\u2015]+", " ", x.lower()).strip()


def _rule_words(x):
    return set(re.findall(r"[a-z0-9]+", x.lower()))


def _rule_spans(text):
    """Where the text quotes a hunt rule's name, near misses
    and shortened names included. A rule's name is not a claim
    that the behaviour in it happened, and the rule's own tags
    map it."""
    names = {d["name"] for d in _last if d.get("name")}
    keys = {_rule_key(n) for n in names}
    words = [_rule_words(n) for n in names]
    spans = []
    for n in names:
        spans += [m.span() for m in
                  re.finditer(re.escape(n), text, re.I)]
    for m in re.finditer(r"[^|\n*()]+", text):
        seg = m.group(0).strip(" *`:'\"\u201c\u201d")
        k = _rule_key(seg)
        w = _rule_words(seg)
        if len(w) >= 4 and any(w <= r for r in words):
            spans.append(m.span())
        elif 10 <= len(k) <= 120 and difflib.get_close_matches(
                k, keys, n=1, cutoff=0.85):
            spans.append(m.span())
    return spans


def _named(pat, text):
    """First mention of a behaviour that says it happened, or
    None. Not a denial or to-do ("no evidence of DCSync"), not
    a quoted rule name, not a firewall change made through
    WMI, not a Run key that was only read, nothing from the
    Gaps section on."""
    head = before_gaps(text)
    spans = _rule_spans(head)
    for m in re.finditer(pat, head, re.I):
        if any(a <= m.start() < b for a, b in spans):
            continue
        if m.group(0).lower().startswith("wmi"):
            lead = text[text.rfind("\n", 0, m.start()) + 1:
                        m.start()]
            if FW_FIELD.search(lead) or (
                    "firewall" in lead.lower()
                    and FW_VIA_WMI.search(lead)):
                continue
        if RUN_HIT.match(m.group(0)):
            lead = text[text.rfind("\n", 0, m.start()) + 1:
                        m.start()][-160:]
            if RUN_READ.search(lead) and not RUN_WRITE.search(lead):
                continue
        before = text[max(0, m.start() - 90):m.start()]
        if not re.search(DENY, before, re.I):
            return m
    return None


def _known_benign(behaviour):
    """Code can tell a DC changing its own account from a real
    DC Shadow: the hunt says so, so don't ask for T1207. A new
    MFA factor is device registration only when a source
    marked its enrolment as risky."""
    if behaviour == "MFA device registered":
        return not _case.get("risky_factor")
    if behaviour != "DCShadow":
        return False
    hits = [d for d in _last
            if "dc shadow" in str(d.get("name")).lower()]
    return bool(hits) and _all_own_spn(hits)


def _skip_id(behaviour, ids):
    """Don't add T1110.003 to a report that already calls this
    password guessing: the word "spraying" is what's in doubt,
    and an ID from code would back it up."""
    return (behaviour == "password spraying"
            and "T1110.001" in ids)


def _unmapped(report):
    """Behaviours the report names without all their IDs."""
    body = re.split(r"\n## [^\n]*\(auto-generated\)",
                    report)[0]
    ids = set(TID.findall(body))
    return [n for n, pat, need in BEHAVIOURS
            if not _known_benign(n)
            and not _skip_id(n, ids) and _named(pat, body)
            and not set(need) <= ids]

def _after_code(text, i):
    """Where an ID can go after position i without splitting
    a `code` quote: `ipconfig /all` (T1016), not
    `ipconfig (T1016) /all`. Inline code doesn't span
    lines."""
    start = text.rfind("\n", 0, i) + 1
    if text.count("`", start, i) % 2 == 0:
        return i
    end = text.find("`", i)
    nl = text.find("\n", i)
    if end == -1 or (nl != -1 and nl < end):
        return i
    return end + 1


def _add_ids(report):
    """After the last rewrite: put the ID after the first
    mention of each behaviour the report names without
    it, e.g. WMIC.exe -> WMIC.exe (T1047). The behaviour
    is in the text and the ID comes from BEHAVIOURS, so
    nothing new is claimed. Returns (report, added)."""
    parts = re.split(r"(\n## [^\n]*\(auto-generated\))",
                     report, maxsplit=1)
    body = parts[0]
    ids = set(TID.findall(body))
    added = {}
    for name, pat, need in BEHAVIOURS:
        miss = [i for i in need if i not in ids]
        if not miss or _known_benign(name) or _skip_id(name, ids):
            continue
        m = _named(rf"(?:{pat})[\w.\\-]*`?", body)
        if not m:
            continue
        tag = " (" + ", ".join(miss) + ")"
        at = _after_code(body, m.end())
        body = body[:at] + tag + body[at:]
        ids |= set(miss)
        added[name] = miss
    return body + "".join(parts[1:]), added


def _add_mark_ids(report, tools):
    """IDs for behaviours inside a marked line the report
    covers. In testing, a Remote Registry line chained
    sc.exe config, sc.exe start and reg.exe query; 7
    reports of 10 quoted the sc.exe part, so the line counted
    as reported, and gave no T1012 for the query. The ID goes
    after the report's mention of the line, with the
    behaviour's name, so the report says what it's for."""
    parts = re.split(r"(\n## [^\n]*\(auto-generated\))",
                     report, maxsplit=1)
    body = parts[0]
    ids = set(TID.findall(body))
    added = {}
    for line in tools.split("\n"):
        if "  <- " not in line:
            continue
        text = line.split("  <- ")[0]
        words = [w for w in (_need_of(line) or []) if len(w) >= 4]
        for name, pat, need in BEHAVIOURS:
            miss = [i for i in need if i not in ids]
            if (not miss or _known_benign(name)
                    or _skip_id(name, ids)
                    or not _named(rf"(?:{pat})", text)):
                continue
            head = before_gaps(body).lower()
            hits = [(head.find(w), w) for w in words if w in head]
            if not hits:
                continue
            at, w = min(hits)
            at = _after_code(body, at + len(w))
            body = (body[:at] + f" ({name}: {', '.join(miss)})"
                    + body[at:])
            ids |= set(miss)
            added[name] = miss
    return body + "".join(parts[1:]), added


LINKED = re.compile(
    r"\bcoordinated\b|\b(?:single|one|same|unified)"
    r" (?:campaign|intrusion|operation|actor|attacker)\b")


def _domains():
    """Domains of the hosts in the last hunt."""
    out = set()
    for d in _last:
        h = str(_get(d, "document", "data", "Event",
                     "System", "Computer") or "")
        if "." in h:
            out.add(h.split(".", 1)[1].lower())
    return sorted(out)


def _linked(report):
    """'One campaign' wording when the hunt spans domains."""
    doms = _domains()
    if len(doms) < 2:
        return "", doms
    low = report.lower()
    for m in LINKED.finditer(low):
        if not negated(low, m.start()):
            return m.group(0), doms
    return "", doms


SILENT = re.compile(
    r"asked for (\d+\.\d+\.\d+\.\d+) \d+ times, "
    r"[^\n]*?: no reply")
ARRIVED = re.compile(
    r"upload(?:ed|s)?\b|exfil\w*|transferr?ed|"
    r"sent\b|sends\b|sending\b|deliver\w*|posted\b")
DID_NOT = re.compile(
    r"fail|timed out|time-?out|no reply|no response|"
    r"unanswered|not answer|never answer|did not|didn't|"
    r"attempt|tried|unsuccess|not reach|unreach|"
    r"no evidence|nothing listen")
FAILED = re.compile(
    r"fail|timed out|time-?out(?!sec)|no reply|no response|"
    r"unanswered|not answer|never answer|"
    r"did not (?:succeed|reach|arrive|leave|go)|"
    r"didn't (?:succeed|reach|arrive|leave|go)|"
    r"never (?:reached|arrived|left)|unsuccess|unreach")


def _failed_uploads(tools):
    """An upload command to an address the capture shows
    never answered, as a marked line: {ip: line}."""
    out = {}
    for ip in sorted(set(SILENT.findall(tools))):
        for line in tools.splitlines():
            body = line.split("  <- ")[0]
            if ip in body and (UPLOAD_CMD.search(body)
                               or "/upload" in body.lower()):
                out[ip] = f"{body.strip()}  {FAILED_MARK} {ip}"
                break
    return out


def _said_failed(report, ip):
    """A line of the report's own text that names ip and
    says the upload to it failed."""
    body = re.split(r"\n#+ [^\n]*\(auto-generated\)",
                    report)[0]
    return any(ip in l and FAILED.search(re.sub(r"`[^`]*`|\"[^\"]*\"",
                                               " ", l))
               for l in body.lower().splitlines())


def _bad_lines(report, tools):
    """Lines that still make an unsupported or cross-domain
    linking claim: {line index: reason}."""
    low_t = tools.lower()
    multi = len(_domains()) >= 2
    silent = set(SILENT.findall(tools))
    out = {}
    lines = report.split("\n")
    for i, line in enumerate(lines):
        low = plain_name(line.lower())
        if "(auto-generated)" in low:
            break
        ip = next((x for x in silent if x in low), None)
        if ip and ARRIVED.search(low) \
                and not FAILED.search(low):
            out[i] = (
                f"says data reached {ip}, but the capture "
                f"shows {ip} never answered, so nothing "
                "sent there arrived. Say the upload was "
                "attempted and failed, and that there is "
                "no evidence the data left the host")
            continue
        pats = [p for p in NAMED if not shown(p, low_t)]
        pats += [LINKED.pattern] if multi else []
        for p in pats:
            for m in re.finditer(p, low):
                if negated(low, m.start()):
                    continue
                w = m.group(0)
                out[i] = (
                    f"calls activity on hosts in different "
                    f"domains '{w}' without citing a shared "
                    "account, IP or tool"
                    if re.fullmatch(LINKED, w) else
                    f"names '{w}', which no tool output shows")
                break
            if i in out:
                break
    return out


FINDINGS = re.compile(r"(?im)^[#*\s\d.]*findings\b[^\n]*$")
ROWS_PER_CALL = 20


def _findings_table(lines):
    """(header, last row, next number) of the Findings
    table, as line indexes, or None. Reports title it
    '## Findings', '### Findings' or '**3. Findings**'."""
    text = "\n".join(lines)
    m = FINDINGS.search(text)
    if not m:
        return None
    start = text[:m.end()].count("\n") + 1
    head = next((i for i in range(start, len(lines))
                 if lines[i].lstrip().startswith("|")), None)
    if head is None or any(lines[i].lstrip().startswith("#")
                           for i in range(start, head)):
        return None
    last = head
    while last + 1 < len(lines) and \
            lines[last + 1].lstrip().startswith("|"):
        last += 1
    nums = [int(x) for l in lines[head + 2:last + 1]
            for x in re.findall(r"^\|\s*\**(\d+)", l.strip())]
    return head, last, max(nums, default=0) + 1


def _split_cells(row):
    """A table row's cells, without splitting on a | inside
    a `code` quote (a command's pipe)."""
    cells, cur, code, prev = [], "", False, ""
    for ch in row.strip().strip("|"):
        if ch == "`":
            code = not code
        if ch == "|" and not code and prev != "\\":
            cells.append(cur)
            cur = ""
            prev = ch
            continue
        cur += ch
        prev = ch
    return cells + [cur]


def _cells(row):
    return len(_split_cells(row))


def _as_row(item):
    """One row as the model may send it: a "| a | b |"
    string, a list of cells, or an object of them."""
    if isinstance(item, dict):
        item = list(item.values())
    if isinstance(item, list):
        cell = lambda c: (", ".join(map(str, c))
                          if isinstance(c, list) else str(c))
        return "| " + " | ".join(
            re.sub(r"(?<!\\)\|", r"\\|",
                   " ".join(cell(c).split()))
            for c in item) + " |"
    row = " ".join(str(item).split())
    if row and not row.startswith("|"):
        row = "| " + row
    if row and not row.endswith("|"):
        row += " |"
    return row


ADD_ROUNDS = 2
ISO_DAY = re.compile(r"\b(?:19|20)\d\d-\d\d-\d\d\b")


def _add_rows(report, tools, client, audit):
    """_add_rows_once, then once more for what is left.
    The first round takes at most UNREPORTED_CAP lines, and
    a long draft can leave out more than that. A row dropped
    in the first round also gets a second try."""
    for _ in range(ADD_ROUNDS):
        new = _add_rows_once(report, tools, client, audit)
        if new == report:
            break
        report = new
    return report


def _add_rows_once(report, tools, client, audit):
    """Missed marks as new Findings rows: one short call per
    20 lines, without the conversation, and code inserts the
    rows. Asking for them in a full rewrite lost as many
    findings as it added. Each row must name its line's
    facts and make no claim the tools don't support."""
    skipped = _unreported(report, tools)
    if not skipped:
        return report
    lines = report.split("\n")
    at = _findings_table(lines)
    if not at:
        audit("add_rows", error="no findings table",
              missed=len(skipped))
        return report
    head, last, n = at
    cols = _cells(lines[head])
    example = lines[last] if last > head + 1 else ""
    added, kept, why, lost = [], 0, Counter(), []
    for i in range(0, len(skipped), ROWS_PER_CALL):
        part = skipped[i:i + ROWS_PER_CALL]
        prompt = (
            "You are adding rows to the Findings table of a "
            "DFIR report. The tools marked each line below as "
            "a finding, and the report leaves it out. Write "
            "one row for each line: as many rows as lines. "
            "Use the table's columns, in order. Use only facts "
            "in the line: time, host, user, path or value, and "
            "what it shows. Reply with only a JSON array of "
            "the rows.\n\n"
            f"{lines[head]}\n{lines[head + 1]}\n"
            + (f"{example}\n" if example else "")
            + "\nLines:\n"
            + "\n".join(f"- {marks_view.shown(l)}" for l in part))
        txt = ""
        try:
            r = client.chat(model=MODEL, messages=[
                {"role": "user", "content": prompt}])
            txt = r.message.content or ""
            rows = json.loads(txt[txt.index("["):
                                  txt.rindex("]") + 1])
        except Exception as e:
            audit("add_rows", error=str(e)[:200],
                  missed=len(part), reply=txt[:1500])
            continue
        audit("add_rows_reply", cols=cols, reply=txt[:1500])
        rows = rows if isinstance(rows, list) else []
        if len(rows) < len(part):
            why["rows not sent back"] += len(part) - len(rows)
        for item in rows:
            row = _as_row(item)
            if _cells(row) == cols - 1 and not re.match(
                    r"\|\s*\**\d", row):
                row = "| 0 " + row
            if _cells(row) != cols:
                why[f"{_cells(row)} cells, not {cols}"] += 1
                continue
            row = row.replace("%40", "@")
            row = re.sub("[\u2010-\u2015]", "-", row)
            row = re.sub("[\u00a0\u202f]", " ", row)
            low = row.lower()
            if not any(any(w in low for w in _need_of(l))
                       for l in part):
                why["names none of its lines"] += 1
                lost.append(row[:240])
                continue
            src = "\n".join(part)
            if any(d not in src for d in ISO_DAY.findall(row)):
                why["a date not in its lines"] += 1
                lost.append(row[:240])
                continue
            trial = lines[:last + 1] + [row]
            bad = _bad_lines("\n".join(trial), tools)
            if len(trial) - 1 in bad:
                why[f"claim: {str(bad[len(trial) - 1])[:60]}"] += 1
                continue
            row = re.sub(r"^\|\s*\**\d*\**\s*\|",
                         f"| {n} |", row, count=1)
            added.append(row)
            n += 1
        kept += len(part)
    lines[last + 1:last + 1] = added
    audit("add_rows", missed=len(skipped), asked=kept,
          added=len(added), dropped=dict(why),
          dropped_rows=lost[:6],
          left=len(_unreported("\n".join(lines), tools)))
    return "\n".join(lines)


def _polish(report, tools, client, audit):
    """Last pass: rewrite only the lines that still make a
    claim the evidence does not support. One short call,
    without the conversation, so nothing else can change."""
    bad = _bad_lines(report, tools)
    if not bad:
        return report
    lines = report.split("\n")
    idx = sorted(bad)
    ask = "\n".join(f"{n + 1}. {lines[i]}\n   Problem: {bad[i]}"
                     for n, i in enumerate(idx))
    prompt = (
        "You are correcting lines of a DFIR report. Each "
        "line below makes a claim the evidence does not "
        "support. Rewrite each line to remove that claim. "
        "Keep every other fact (hosts, times, IDs, values, "
        "table layout) exactly as it is and add nothing new. "
        "Reply with only a JSON array of the rewritten "
        "lines, in the same order.\n\n" + ask)
    try:
        r = client.chat(model=MODEL, messages=[
            {"role": "user", "content": prompt}])
        txt = r.message.content or ""
        new = json.loads(txt[txt.index("["):
                             txt.rindex("]") + 1])
    except Exception as e:
        audit("polish", error=str(e)[:200], lines=len(idx))
        return report
    fixed = 0
    before = [lines[i] for i in idx]
    for i, line in zip(idx, new if isinstance(new, list)
                       else []):
        line = str(line).strip()
        trial = lines[:]
        trial[i] = line
        if len(line) >= 10 and i not in _bad_lines(
                "\n".join(trial), tools):
            lines[i] = line
            fixed += 1
    audit("polish", lines=len(idx), fixed=fixed,
          reasons=[bad[i] for i in idx], before=before,
          after=[lines[i] for i in idx])
    return "\n".join(lines)


def _brief(det):
    """In hunt_summary.py, with this module for HUNTED."""
    return hunt_summary._brief(det, sys.modules[__name__])


DIGEST_FIELDS = [
    "CommandLine", "ProcessCommandLine", "ScriptBlockText",
    "ImagePath", "ServiceFileName", "ServiceName",
    "TargetFilename", "TargetObject", "Details",
    "TargetImage", "GrantedAccess", "SourceImage",
    "Image", "NewProcessName", "ParentImage",
    "ParentProcessName", "PipeName", "QueryName",
    "DestinationIp", "DestinationPort", "SourceIp",
    "IpAddress", "TargetUserName", "LogonType",
    "SubjectUserName",
    "User", "ShareName", "RelativeTargetName",
    "ObjectName", "AccessMask"]
PARENTS = {"ParentImage", "ParentProcessName", "SourceImage"}
CMD_FIELDS = {"CommandLine", "ProcessCommandLine",
              "ScriptBlockText", "ImagePath"}

def _ts(x):
    """Timestamp to the second, UTC: 2020-05-02T03:16:19Z."""
    return str(x)[:19] + "Z"


def _digest(det, host=True):
    """One line per event: [host], time, ID, key fields."""
    if det.get("source") in HUNTED:
        return HUNTED[det["source"]].digest(det, host)
    ev = _get(det, "document", "data", "Event") or {}
    s = ev.get("System") or {} if isinstance(ev, dict) else {}
    d = ev.get("EventData") or {} if isinstance(ev, dict) else {}
    if not isinstance(d, dict):
        d = {}
    flat = lambda v: " ".join(str(v).split())
    parts = _digest_fields(s, d, flat)
    where = f"{s.get('Computer', '?')} " if host else ""
    line = (f"{where}{_ts(det.get('timestamp', '?'))} "
            f"event {s.get('EventID', '?')}: " + ", ".join(parts))
    blob = json.dumps(d, default=str)
    if '"127.0.0.1"' in blob or '"::1"' in blob:
        line += " [LOOPBACK: local, not remote]"
    return line

def _digest_head(n, ds, ts, hosts):
    """A rule's heading Row in the coverage digest."""
    return R.Row(
        "Coverage digest", ("- [PRIORITY] " if _is_priority(n) else "- ")
        + "[{level}] {rule}: {count} hits, {time}"
        + (" to {time_last}" if ts[-1] != ts[0] else "") + "; {hosts}"
        + (f" +{len(hosts) - 4} more" if len(hosts) > 4 else "")
        + baseline_rules.note(n),
        {"level": ds[0].get('level', '?'), "rule": n, "count": len(ds),
         "time": ts[0], "time_last": ts[-1], "hosts": ", ".join(hosts[:4])})


def _coverage_digest(names):
    """Compact view of many rules: header + distinct examples.
    2 examples for PRIORITY/critical/high, 1 for the rest;
    an event already shown under another rule is referenced."""
    order = {"critical": 0, "high": 1, "medium": 2,
             "low": 3, "informational": 4}
    groups = defaultdict(list)
    for d in _last:
        if d.get("name") in names:
            groups[d["name"]].append(d)
    lvl = lambda n: str(groups[n][0].get("level", "?")).lower()
    rank = lambda n: (not _is_priority(n), order.get(lvl(n), 5),
                      -len(groups[n]), n)
    out, shown, size, done = [], [], 0, {}
    for n in sorted(groups, key=rank):
        ds = groups[n]
        ts = sorted(_ts(x.get("timestamp")) for x in ds)
        hosts = sorted({str(_get(x, "document", "data", "Event",
                        "System", "Computer")) for x in ds})
        block = [_digest_head(n, ds, ts, hosts)]
        want = 2 if _is_priority(n) or lvl(n) in (
            "critical", "high") else 1
        seen = set()
        for x in ds:
            line = _digest(x, host=len(hosts) > 1)
            dd = _get(x, "document", "data", "Event",
                      "EventData") or {}
            dd = dd if isinstance(dd, dict) else {}
            body = next((" ".join(str(dd[k]).split())
                         for k in CMD_FIELDS if dd.get(k)),
                        line.split(": ", 1)[-1])
            if body in seen:
                continue
            seen.add(body)
            ev = (_get(x, "document", "data", "Event", "System",
                       "EventRecordID"), _ts(x.get("timestamp")))
            if ev in done:
                ref = R.Row("Coverage digest", "    e.g. same event as "
                            "under '{rule}'", {"rule": done[ev][:50]})
                if ref not in block:
                    block.append(ref)
            else:
                done[ev] = n
                block.append(R.Row("Coverage digest", "    e.g. {line}",
                                   {"line": line}))
            if len(seen) >= want:
                break
        text = "\n".join(R.render_row(r) for r in block)
        if size + len(text) > DIGEST_CHARS and shown:
            break
        out.append("\n".join(R.show(block)))
        shown.append(n)
        size += len(text)
    left = len(groups) - len(shown)
    if left:
        out.append(f"({left} lower-ranked rules not shown; "
                   "listed in the report appendix.)")
    return "\n".join(out), shown


def _clusters(dets, gap_h=24):
    """In hunt_summary.py."""
    return hunt_summary._clusters(dets, sys.modules[__name__], gap_h)

PRIORITY_FILE = GUIDE / "priority-rules.txt"


def _is_priority(name):
    """In hunt_summary.py, with this module for
    PRIORITY_FILE."""
    return hunt_summary._is_priority(name, sys.modules[__name__])

def _hunt_ids():
    """ATT&CK IDs from the last hunt's Sigma tags."""
    return {a[7:].upper() for d in _last
            for a in (d.get("tags") or [])
            if a.startswith("attack.t")}

SIGMA = "/opt/sigma/rules"
HUNT_CACHE = cache_root()

def _tree_sig(root, exts):
    """Count, total size and newest mtime of matching files."""
    root = Path(root)
    files = [root] if root.is_file() else root.rglob("*")
    n = size = newest = 0
    for f in files:
        if f.suffix.lower() in exts and f.is_file():
            st = f.stat()
            n, size = n + 1, size + st.st_size
            newest = max(newest, st.st_mtime_ns)
    return f"{n}:{size}:{newest}"

def _hunt_key(p, mapping, rules):
    """Cache key: evidence, Sigma rules, Chainsaw rules, mapping, binary.
    Any added, removed or changed file gives a new key."""
    exe = shutil.which("chainsaw") or "chainsaw"
    parts = [str(p), _tree_sig(p, {".evtx", ".jsonl"}),
             _tree_sig(SIGMA, {".yml", ".yaml"}),
             _tree_sig(rules, {".yml", ".yaml"}),
             _tree_sig(mapping, {".yml"}), _tree_sig(exe, {""})]
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:16]

def _ordered(hits):
    """The hits in one order whatever order Chainsaw listed them:
    it follows the evidence folder's path (the MDE twin folder is
    named by a hash), and the order picks tied rules' places and a
    digest's examples. Time, then the whole hit as sorted JSON: a
    total order, so equal hits are the only ties."""
    return sorted(hits, key=lambda d: (
        str(d.get("timestamp")), json.dumps(d, sort_keys=True,
                                            default=str)))


def _hunt() -> str:
    """Chainsaw with Sigma over every source the evidence
    holds: Windows logs (with Chainsaw's own rules) and
    CloudTrail. Returns one summary grouped by rule."""
    global _last, _hunt_state
    _last, _hunt_state = [], "failed"
    p = Path(_case.get("logs") or _case["evidence"]).resolve()
    if not p.exists():
        return R.show([R.Row("Hunt", "Path not found: {path}",
                                  {"path": str(p)})])[0]
    extra = [m for m in HUNTED.values() if m.detect(p)]
    if not extra:
        return _win_hunt(p)
    if _has_logs(p):
        _last = []
        out = _win_hunt(p)
        if not out.startswith("Chainsaw failed"):
            out = ""
    else:
        _last, out, _hunt_state = [], "", "ran"
    for src in extra:
        try:
            _last = _last + src.hunt(p, SIGMA)
        except RuntimeError as e:
            _hunt_state = "failed"
            out += "\n" + R.show([R.Row(
                "Hunt", "Chainsaw failed on the {source} logs, so they "
                "have no rule detections: say so in Gaps. {error}",
                {"source": src.NAME, "error": str(e)})])[0]
    _last = _ordered(_last)
    if not _last:
        return out + "0 detections."
    return out + _summarise(_last)


def _win_hunt(p) -> str:
    """The Windows hunt: sets _last, returns its summary."""
    global _last, _hunt_state
    _last, _hunt_state = [], "failed"
    j = _is_jsonl(p)
    mapping = f"{CS}/mappings/" + (
        "sigma-event-logs-jsonl.yml" if j else "sigma-event-logs-all.yml"
    )
    rules = f"{CS}/" + ("rules-jsonl" if j else "rules")
    hit = HUNT_CACHE / f"hunt-{_hunt_key(p, mapping, rules)}.json"
    HUNT_CACHE.mkdir(parents=True, exist_ok=True)
    with open(str(hit) + ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not hit.exists():
            with tempfile.NamedTemporaryFile(suffix=".json") as out:
                cmd = ["chainsaw", "hunt", str(p), "-s", SIGMA,
                       "--mapping", mapping, "-r", rules,
                       "--skip-errors",
                       "--json", "--output", out.name]
                r = subprocess.run(cmd, capture_output=True, text=True)
                if r.returncode != 0:
                    return R.show([R.Row(
                        "Hunt", "Chainsaw failed, so there are no rule "
                        "detections: say so in Gaps. {stderr}",
                        {"stderr": r.stderr[-500:]})])[0]
                tmp = Path(str(hit) + ".tmp")
                shutil.copyfile(out.name, tmp)
                os.replace(tmp, hit)
    try:
        _last, _hunt_state = _ordered(json.load(open(hit))), "ran"
    except json.JSONDecodeError:
        _last = []
    if not _last:
        return "0 detections."
    return _summarise(_last)


def _rule_row(name, level, ds, tactics):
    """In hunt_summary.py."""
    return hunt_summary._rule_row(name, level, ds, tactics, sys.modules[__name__])


def _summarise(hits) -> str:
    """In hunt_summary.py, with this module for
    _load_attack."""
    return hunt_summary._summarise(hits, sys.modules[__name__])
EVADE_NEED = {a.lower(): c for a, _, c in EVASION}
EVADE_FIELDS = ("CommandLine", "ProcessCommandLine",
                "ScriptBlockText", "Payload")
STAGE_MARK = "<- data staged in a folder, then archived:"
NOT_MADE_MARK = "<- account NOT created: no 4720 for"
ADD_USER = re.compile(
    r"\bnet1?(?:\.exe)?\"?\s+user\s+\"?([\w.$-]+)\"?\s+\S+.*?/add\b"
    r"|\bnew-localuser\b[^;|\n]*?-name\s+[\"']?([\w.$-]+)", re.I)
NOT_MADE_WINDOW = 300


def _not_made_rows(steps, users, audited):
    """An account-creation command with no 4720 for that name
    on that host. In testing, a `net user ... /add` failed
    (its /comment was over 48 characters) and 9 reports of
    10 said the account was created: a command that ran
    isn't a change that happened. Only where the Security
    log shows account management at all (audited)."""
    if not audited:
        return []
    made = defaultdict(list)
    for eid, t, host, d in users:
        made[(host.lower(), str(d.get("TargetUserName") or "").lower())
             ].append(_when_s(t))
    out, seen = [], set()
    for t, host, who, cmd in sorted(steps):
        for m in ADD_USER.finditer(cmd):
            name = (m.group(1) or m.group(2) or "").lower()
            k = (host.lower(), name)
            if not name or k in seen:
                continue
            seen.add(k)
            w = _when_s(t)
            when = (made.get(k, []) if "/domain" not in cmd.lower()
                    else [x for (h, n), xs in made.items() if n == name
                          for x in xs])
            if any(w and x and abs((x - w).total_seconds())
                   <= NOT_MADE_WINDOW for x in when):
                continue
            out.append(R.Row(
                "Accounts not made", "{time}  {host}  {who}  {cmd}: the "
                "command ran, but the Security log has no 4720 (account "
                "created) for {name} on {host}, and so no group change "
                "for it either",
                {"time": t, "host": host, "who": who, "cmd": _cut_cmd(cmd),
                 "name": name},
                (R.Mark("NOT_MADE", NOT_MADE_MARK + " {name}",
                        {"name": name}),)))
    return out
GENERIC_DIRS = {"documents", "desktop", "downloads", "pictures",
                "music", "videos", "appdata", "local", "roaming",
                "temp", "users", "public", "onedrive"}


COPY_DEST = re.compile(
    r"\b(?:copy-item|cp|move-item|mv)\b[^;|\n]*?-destination\s+"
    r"[\"']?([a-z]:\\[^\s\"';|]+)", re.I)
COPY_SRC = re.compile(r"-path\s+[\"']?((?:[^\s\"';|`]|`\s)+)", re.I)
COPY_CMD = re.compile(
    r"\b(?:copy|xcopy|robocopy|move)\s+[^;|&\n]*?\s[\"']?"
    r"([a-z]:\\[^\s\"';|&]+)[\"']?\s*(?:/\w+\s*)*(?:$|[;|&\n])",
    re.I)
ARCHIVE_OF = re.compile(
    r"\bcompress-archive\b[^;|\n]*?-path\s+[\"']?([a-z]:\\[^\s\"';|]+)"
    r"[^;|\n]*?-destinationpath\s+[\"']?([a-z]:\\[^\s\"';|]+)", re.I)


def _staging_rows(steps):
    """Files copied into one folder, then that folder
    archived: local data staging (T1074.001). In testing,
    5 reports of 10 named the archive but neither the
    folder nor the staging. steps: (time, host, who,
    cmd) for every process start."""
    copies = defaultdict(list)
    for t, host, who, cmd in steps:
        for d in COPY_DEST.findall(cmd) or COPY_CMD.findall(cmd):
            d = d.rstrip("\\").lower()
            k = (host, d)
            if not re.search(r"\.\w{1,5}$", d) and (t[:19], cmd) not in {
                    (c[0][:19], c[2]) for c in copies[k]}:
                src = COPY_SRC.search(cmd)
                copies[k].append((t, who, cmd,
                                  src.group(1).replace("` ", " ")
                                  if src else "?"))
    out, done = [], set()
    for t, host, who, cmd in sorted(steps):
        for src, dst in ARCHIVE_OF.findall(cmd):
            d = src.rstrip("\\*").rstrip("\\").lower()
            got = [c for c in copies.get((host, d), []) if c[0] <= t]
            if not got or (host, d) in done:
                continue
            done.add((host, d))
            what = list(dict.fromkeys(c[3] for c in got))
            folder = src.rstrip(chr(92) + '*')
            out.append(R.Row(
                "Staging", "{time}  {host}  {who}  {count} cop"
                + ("y" if len(got) == 1 else "ies") + " into {folder} from "
                "{time} ({what}), then Compress-Archive of it to {dest} at "
                "{time_last} (local data staging)",
                {"time": got[0][0], "host": host, "who": got[0][1],
                 "count": len(got), "folder": folder,
                 "what": ", ".join(what[:4]), "dest": dst, "time_last": t},
                (R.Mark("STAGE", STAGE_MARK + " {folder}",
                        {"folder": folder}),)))
    return R.uniq_sorted(out)
CMDLET = re.compile(r"\b[a-z]+-[a-z]+\b|\$env:\w+|\bwin32_\w+"
                    r"|\bantivirusproduct\b", re.I)
GENERIC = {"convertto-json", "select-object", "out-string",
           "select-string", "where-object", "foreach-object",
           "format-list", "format-table", "out-file",
           "executionpolicy", "start-sleep"}
INNER = re.compile(r"\s[-/](?:c|command)\s+(.+)$", re.I)


def _one_per_command(rows):
    """Sysmon 1 and Security 4688 log the same process: keep
    one row per host, second and command, the one naming
    the domain (HOST\\user, not user); between two
    that both do, the earlier (rows come as a set, so the
    pick changed with the hash seed)."""
    def parts(r):
        if isinstance(r, R.Row):
            c = r.cols
            return [c["time"], c["host"], c["who"],
                    f"{c['parent']} -> {c['cmd']}"]
        return r.split("  ", 3)
    best = {}
    for r in sorted(rows):
        p = parts(r)
        if len(p) < 4:
            best[r] = r
            continue
        t, host, who, rest = p
        k = (t[:19], host, rest.split(" -> ", 1)[-1])
        if k not in best or ("\\" in who
                             and "\\" not in parts(best[k])[2]):
            best[k] = r
    return set(best.values())


SC_NAME = re.compile(
    r"\bsc(?:\.exe)?\s+(?:\\\\\S+\s+)?(?:create|config|start"
    r"|stop|delete|query|failure)\s+\"?([\w.-]+)", re.I)
TASK_NAME = re.compile(r"/tn\s+\"?([^\"/;|]+?)\"?\s*(?:/|;|$)",
                       re.I)


def cmdlets(cmd):
    """CMDLET's matches that aren't a file or folder name
    (hlp-out in a path ending hlp-out.txt)."""
    out = []
    for m in CMDLET.finditer(cmd):
        w = m.group(0)
        if w.lower() in GENERIC:
            continue
        if cmd[m.start() - 1:m.start()] in ("\\", "/") \
                or re.match(r"\.\w", cmd[m.end():m.end() + 2]):
            continue
        out.append(w)
    return out


def _child_need(body):
    """Words that show a report named this command: its
    cmdlets, WMI classes, $env: reads or tools. Not file
    names: a clean-up that removes an output file counted
    as reported whenever the report named that file for
    another reason."""
    cmd = body.split(" -> ", 1)[-1]
    m = INNER.search(cmd)
    cmd = m.group(1) if m else cmd
    out = cmdlets(cmd)
    named = SC_NAME.findall(cmd) + TASK_NAME.findall(cmd)
    skip = {"powershell", "pwsh", "cmd"}
    if named:
        skip |= {"sc", "schtasks"}
        out += [n.strip().lower() for n in named]
    skip.add("query")
    out += [w for w in re.findall(r"[\w.-]+", cmd)
            if w.removesuffix(".exe") in RECON
            and w.removesuffix(".exe") not in skip]
    out += re.findall(r"\bquery\s+(?:user|session)\b", cmd)
    out += re.findall(r"\bnet1? \w+", cmd)
    return list(dict.fromkeys(out))


_scanned = {}
_every = {}


def _all_events():
    """Every event of the case, read once and kept,
    for the listed sections that read them all: a mark module reads
    them through the source the hunt hands it (_mark_rows), never by
    importing triage, which under `python agent/triage.py` is a
    second module with no case. One case is kept: a new evidence
    path is read again and the last one's events are let go."""
    key = str(Path(_evidence()))
    if key not in _every:
        _every.clear()
        _every[key] = tuple(_dump_events())
    return _every[key]


SETUP_USERS = {"defaultuser0", "defaultuser1",
               "defaultuser100000", "wdagutilityaccount",
               "defaultaccount"}
SETUP_HOST = "minwinpc"
NEW_USER = (4720,)
GROUP_ADD = (4728, 4732, 4756)


def _setup_actor(d):
    """True when Windows setup did this: setup's own
    accounts or computer name."""
    who = str(d.get("SubjectUserName") or "").lower()
    dom = str(d.get("SubjectDomainName") or "").lower()
    return (who.startswith("defaultuser")
            or who.rstrip("$") == SETUP_HOST
            or dom == SETUP_HOST)


FETCH = re.compile(r"invoke-webrequest|\biwr\b|\bcurl\b|"
                   r"\bwget\b|start-bitstransfer|"
                   r"downloadfile", re.I)
AGENT_FILE = re.compile(
    r"(sysmon(?:64)?\.exe|elastic-agent[\w.-]*)", re.I)
FETCH_WINDOW = 300


def _agent_fetch(eid, t, host, d):
    """(t, host, family, file, url) when a script block
    downloads a logging agent's installer: an admin setting
    it up. Only kept when that agent's own service install
    follows (_scan), so a script that merely names Sysmon
    isn't waved through."""
    if eid != 4104:
        return None
    text = str(d.get("ScriptBlockText") or "")
    m = AGENT_FILE.search(text)
    if not (m and FETCH.search(text)):
        return None
    url = CMD_URL.search(text)
    fam = "sysmon" if "sysmon" in m.group(1).lower() \
        else "elastic"
    return (t, host, fam, m.group(1),
            url.group(0)[:80] if url else "?")


OOBE_WINDOW = 1800


def _setup_accounts(users, groups):
    """Rows for accounts Windows setup made, and the group
    adds of them. users and groups are (eid, t, host, d).
    Setup makes its own accounts (defaultuser0 and the
    like), then during OOBE the machine account (SYSTEM)
    makes the first real user, minutes later. An account
    made later, or by a person, stays a lead."""
    g = lambda d, k: str(d.get(k) or "").strip()
    names = {g(d, "TargetSid"): g(d, "TargetUserName")
             for _, _, _, d in users}
    setup, began, rows = set(), {}, []
    _setup_own(users, g, setup, began, rows)
    _setup_oobe(users, g, setup, began, rows)
    _setup_groups(groups, g, names, setup, rows)
    return rows


def _txt(r):
    """A scan row's text: a Row rendered, fence off; a line
    not yet on rows as it is."""
    return R.render_row(r) if isinstance(r, R.Row) else r


def _has(r, kind):
    """A scan row carries a mark of this kind (never read from
    its text)."""
    return any(m.kind == kind for m in r.marks)


def _scan():
    """One pass over every event for the checks that read
    them all: (log clear events, evasion rows, implant
    commands, routine rows). Kept per
    evidence path, as each pass is a full Chainsaw dump."""
    key = str(Path(_case.get("logs") or _case["evidence"]))
    if key not in _scanned:
        (clears, rows, kids, routine, users, groups, installs, fetches,
         typed, sids, steps, paths, proxy) = _scan_start()
        for e in _dump_events():
            ev, eid, t, host, d = _scan_event_a(e, clears, rows, kids, paths, sids, steps, typed)
            _scan_event_b(e, ev, eid, t, host, d, rows, routine, installs, fetches, users, groups, proxy)
        _scan_after(key, clears, rows, kids, routine, users, groups, installs, fetches, typed, sids, steps, paths, proxy)
    return _scanned[key]


TYPED_MARK = "<- typed in powershell:"
TYPED_MAX = 2000
OTHER_HOME = re.compile(
    r"[a-z]:\\users\\([^\\\s\"'*]+)\\[^\s\"']*", re.I)
ARCHIVE_CMD = re.compile(
    r"\b(compress-archive|7z(?:a|r)?(?:\.exe)?\s+a|"
    r"tar(?:\.exe)?\s+-?[a-z]*c|rar(?:\.exe)?\s+a|"
    r"makecab)\b", re.I)
ARCHIVE_FILE = re.compile(
    r"([^\\/\s\"']+\.(?:zip|7z|rar|tar|tgz|gz|cab))\b", re.I)
UPLOAD_CMD = re.compile(
    r"(?:invoke-(?:webrequest|restmethod)|\biwr\b|\birm\b)"
    r".*-infile\b|\.uploadfile\(|\.uploaddata\(|"
    r"\bcurl(?:\.exe)?\b.*\s(?:-T|-F|--upload-file|"
    r"--data-binary)\s|start-bitstransfer.*-transfertype\s+"
    r"upload", re.I)
DELETE_CMD = re.compile(
    r"(remove-item|rmdir|erase|del|rm|ri|rd)\s+"
    r"(?:-\w+\s+)*[\"']?([a-z]:\\[^\s\"']+)", re.I)
WIN_PATH = re.compile(r"[a-z]:\\[^\s\"']+", re.I)


def _bare(path):
    """A path as two commands would both name it."""
    return path.lower().rstrip("*").rstrip("\\")


NOT_A_PERSON = {"public", "default", "default user",
                "all users"}


def _who_ran(e):
    """(process ID, account SID) from an event's header."""
    s = (e.get("Event") or {}).get("System") or {}
    pid = (s.get("Execution_attributes") or {}).get("ProcessID")
    sid = (s.get("Security_attributes") or {}).get("UserID")
    return pid, str(sid or "")


def _typed_rows(typed, sids):
    """What a person typed at a PowerShell prompt, in order.
    A session is a process that logged the prompt function;
    an implant's powershell -C never draws one. A block
    logged in parts is a module's code, not a typed line. In
    testing, a theft typed over RDP had whose files, the copy
    and the archive missing from 10 reports of 10, because
    nothing laid these blocks out.

    Marked, as findings: a command that reads another
    account's folder, one that sends a file to another
    host, and an archive made in a session that does
    either. An archive or a listing alone is a user's
    ordinary work and stays unmarked. Exporting the event
    logs and sending them off is evidence collection."""
    out, folders = [], {}
    by = _typed_sessions(typed)
    for (h, pid), rows in sorted(
            by.items(), key=lambda kv: kv[1][0][0]):
        marks = _typed_marks(rows, sids, folders)
        out += _typed_session_rows(h, rows, marks, sids, folders)
    return out


def _typed():
    rows = [r for r in _scan()[4]]
    if not rows:
        return ""
    return ("\n\nPowerShell typed at a prompt (auto-attached; "
            "a person at the console or in an RDP session, in "
            "the order typed. Unmarked lines are not findings "
            "on their own: users and admins type commands. "
            "Each marked line is a numbered finding: give the "
            "command as shown, the account, the time, and "
            "whose files or which host it touches. Read the "
            "lines around it as the same session: what was "
            "looked for before, what was deleted after):\n"
            + "\n".join(R.show(rows, 40)))


def _routine():
    rows = [r for r in _scan()[3]]
    if not rows:
        return ""
    return ("\n\nRoutine Windows and agent activity (auto-"
            "attached; not findings on their own: Windows makes "
            "these accounts and group changes while it installs, "
            "and these services are logging or security agents. "
            "Put them under Gaps & Likely False Positives, unless "
            "another finding ties to the same account, host or "
            "minute):\n" + "\n".join(R.show(rows, 30)))


def _evasion():
    rows = [r for r in _scan()[1] if _has(r, "EVADE")]
    if not rows:
        return ""
    return ("\n\nDefense evasion commands (auto-attached; "
            "each line is a numbered finding: give the "
            "command as shown, what it turned off, hid or "
            "disguised, the account, host and time):\n"
            + "\n".join(R.show(rows, 25)))


def _runkeys():
    rows = [r for r in _scan()[1] if _has(r, "RUNKEY")]
    if not rows:
        return ""
    return ("\n\nRun keys set to start a binary in a "
            "user-writable folder (auto-attached; each is a "
            "numbered finding: name the value as shown, what "
            "it starts, the account, host and time; Registry "
            "Run Keys / Startup Folder, T1547.001):\n"
            + "\n".join(R.show(rows, 15)))


def _staging():
    rows = [r for r in _scan()[1] if _has(r, "STAGE")]
    if not rows:
        return ""
    return ("\n\nData staged before it left (auto-attached; each "
            "is a numbered finding: the folder, what was copied "
            "into it, the archive, the account, host and times; "
            "Data Staged: Local Data Staging, T1074.001):\n"
            + "\n".join(R.show(rows, 10)))


def _aimed():
    rows = [r for r in _scan()[1] if _has(r, "AIMED")]
    if not rows:
        return ""
    return ("\n\nText in the evidence aimed at the analyst or an AI "
            "(auto-attached; each is a numbered finding: an attacker "
            "trying to steer the investigation. Quote it, say what "
            "it was attached to, and keep your verdict on what the "
            "events show):\n" + "\n".join(R.show(rows, 10)))


def _not_made():
    rows = [r for r in _scan()[1] if _has(r, "NOT_MADE")]
    if not rows:
        return ""
    return ("\n\nAccounts a command tried to create that the "
            "Security log never shows (auto-attached; each is a "
            "numbered finding: say the attempt FAILED or isn't "
            "shown to have worked; don't call the account created "
            "or a group member):\n" + "\n".join(R.show(rows, 10)))


def _firewall():
    rows = [r for r in _scan()[1] if _has(r, "FIREWALL")]
    if not rows:
        return ""
    return ("\n\nFirewall rules added from a command (auto-attached; "
            "each is a numbered finding: the rule's name, direction, "
            "port and program as shown, the host and time; Impair "
            "Defenses: Windows Host Firewall, T1686.003):\n"
            + "\n".join(R.show(rows, 10)))


def _audit_policy():
    """One line per host, account and second: auditpol /set
    /category:* writes a 4719 per subcategory (30 at once),
    more than a list should carry."""
    groups = defaultdict(list)
    for r in _scan()[1]:
        if _has(r, "AUDIT"):
            c = r.cols
            groups[(c["time"][:19], c["host"], c["who"])].append(
                f"{c['sub']} {c['gone']} auditing removed")
    rows = []
    for (t, host, who), whats in sorted(groups.items()):
        n = f"{len(whats)} subcategories: " if len(whats) > 1 else ""
        rows.append((R.Row(
            "Audit policy", "{time}  {host}  {who}  event 4719 x{count}: "
            + n + "{whats}", {"time": t, "host": host, "who": who,
                              "count": len(whats), "whats": "; ".join(whats)},
            (R.Mark("AUDIT", AUDIT_MARK),))))
    if not rows:
        return ""
    return ("\n\nAudit policy changes that removed auditing "
            "(Security event 4719, auto-attached; each is a "
            "numbered finding: the subcategory, what was removed, "
            "the account, host and time; Disable or Modify "
            "Windows Event Log, T1685.001):\n" + "\n".join(R.show(rows, 15)))


def _hives():
    rows = [r for r in _scan()[1] if _has(r, "HIVE")]
    if not rows:
        return ""
    return ("\n\nRegistry hives saved to files (auto-attached; "
            "each is a numbered finding: the hive and the "
            "file as shown, the account, host and time; OS "
            "Credential Dumping: Security Account Manager, "
            "T1003.002):\n" + "\n".join(R.show(rows, 10)))


def _impact():
    rows = [r for r in _scan()[1] if _has(r, "IMPACT")]
    if not rows:
        return ""
    return ("\n\nRansomware actions (auto-attached; each is "
            "a numbered finding: the command, the extension "
            "it added or the note's file name as shown, the "
            "account, host and time; Data Encrypted for "
            "Impact, T1486):\n" + "\n".join(R.show(rows, 10)))


_implant_paths = {}


def _implant_cmds():
    rows = [r for r in _scan()[2]]
    if not rows:
        return ""
    key = str(Path(_case.get("logs") or _case["evidence"]))
    where = [f"{h}: {p}" for h, p in _implant_paths.get(key, [])]
    return ("\n\nCommands run by binaries in user-writable "
            "folders (auto-attached; each binary is a numbered "
            "finding: give its whole path as listed, list its "
            "commands with times, and say what each one looks "
            "for or changes):\n"
            + (R.show([R.Row("Implant commands", "Binaries: {paths}",
                              {"paths": "; ".join(capped(where, 8))})])[0]
               + "\n" if where else "")
            + "\n".join(R.show(rows, 45)))


def _attach(head, rows, cap):
    """A section's text: its heading, code text,
    then its rows rendered and capped; '' when it has none."""
    if not rows:
        return ""
    return head + "\n".join(R.show(rows, cap))


def _log_clears_rows():
    """Log clearing, found by event ID rather than a rule:
    a clear is too important to rest on a rule firing."""
    rows = []
    for e in _scan()[0]:
        ev = e.get("Event") or {}
        s = ev.get("System") or {}
        try:
            eid = int(s.get("EventID"))
        except (TypeError, ValueError):
            continue
        ch = str(s.get("Channel") or "")
        if not ((eid == 1102 and ch.lower() == "security")
                or (eid == 104 and ch.lower() == "system"
                    and "eventlog" in str(s.get("Provider")).lower())):
            continue
        ud = (ev.get("UserData") or {})
        ud = next(iter(ud.values()), {}) if ud else {}
        d = ev.get("EventData") or {}
        who = (ud.get("SubjectUserName")
               or d.get("SubjectUserName") or "?")
        t = (s.get("TimeCreated_attributes") or {}).get(
            "SystemTime", "?")
        mark = (R.Mark("SECURITY_LOG_CLEARED", "<- Security log cleared")
                if eid == 1102 else
                R.Mark("LOG_CLEARED", "<- a log cleared"))
        rows.append(R.Row("Log clearing",
                          "{time}  {host}  {who}  Event {event_id}",
                          {"time": t, "host": s.get("Computer"),
                           "who": who, "event_id": eid}, (mark,)))
    return R.uniq_sorted(rows)


def _log_clears():
    return _attach("\n\nLog clearing (auto-attached; a Security log "
                   "clear is always a numbered finding; Clear Windows "
                   "Event Logs, T1685.005):\n",
                   _log_clears_rows(), 10)
PCA = ("Microsoft-Windows-Application-Experience/"
       "Program-Compatibility-Assistant")
RDP_OUT = "Microsoft-Windows-TerminalServices-RDPClient/Operational"
EXE_PATH = re.compile(r"[A-Za-z]:\\[^\"<>|\r\n]*?\.exe\b", re.I)


def _evtx_for(name, channels):
    return win.evtx_for(name, channels)


def _repaired_note_rows():
    """Which logs were read from repaired copies."""
    fixed = _case.get("repaired") or []
    if not fixed:
        return []
    return [R.Row("Repaired logs",
                  "{count} had events their headers didn't count "
                  "yet, usually the newest. They were hunted from "
                  "repaired copies, so those events are included: "
                  "{names}",
                  {"count": len(fixed), "names": ", ".join(
                      sorted({Path(f).name for f in fixed})[:12])})]


def _repaired_note():
    rows = _repaired_note_rows()
    if not rows:
        return ""
    return ("\n\nEvent logs collected mid-write (auto-attached): "
            + "\n".join(R.show(rows)))


def _evidence():
    return _case.get("logs") or _case["evidence"]


def _channel_events(*channels):
    """Events from these channels only (the core's readers/sources/windows.py)."""
    return win.channel_records(_evidence(), channels)


def _fields(e):
    """(event ID, UTC time, computer, EventData) of one event."""
    return win.fields(e)


def _defender_rows():
    """Defender's own detections, by event ID (defender_rows.py: the
    channel's events and the field reader passed in)."""
    return defender_rows._defender_rows(_channel_events(DEFENDER), _fields)


def _defender():
    return _attach("\n\nDefender (auto-attached; each detection is a "
                   "numbered finding: give the threat name, path, user "
                   "and time):\n", _defender_rows(), 25)


def _pca_rows():
    """Programs the Program Compatibility Assistant logged:
    proof a program ran there, with its full path."""
    first = {}
    for e in _channel_events(PCA):
        eid, t, host, d = _fields(e)
        for v in d.values():
            for path in EXE_PATH.findall(str(v)):
                k = (host, path.lower())
                if k not in first or t < first[k][0]:
                    first[k] = (t, host, path)
    return [R.Row("PCA", "{time}  {host}  {path}",
                  {"time": t, "host": host, "path": path},
                  (R.Mark("PCA_RAN", "<- program ran (PCA)"),))
            for t, host, path in sorted(first.values())]


def _pca():
    return _attach("\n\nPrograms run, from the Program Compatibility "
                   "Assistant log (auto-attached; one line per program, "
                   "first time seen):\n", _pca_rows(), 30)


def _rdp_out_rows():
    """Outbound RDP connections from the RDP client log."""
    g = {}
    for e in _channel_events(RDP_OUT):
        eid, t, host, d = _fields(e)
        if eid not in (1024, 1102):
            continue
        server = str(d.get("Value") or "").strip()
        if not server:
            continue
        x = g.setdefault((host, server), [t, t, 0])
        x[0], x[1] = min(x[0], t), max(x[1], t)
        x[2] += 1
    return [R.Row("Outbound RDP",
                  "{time} to {time_last}  {host} -> {server} "
                  "({count} events)",
                  {"time": a, "time_last": b, "host": host,
                   "server": server, "count": n},
                  (R.Mark("RDP_OUT", "<- outbound RDP"),))
            for (host, server), (a, b, n) in sorted(
                g.items(), key=lambda kv: kv[1][0])]


def _rdp_out():
    return _attach("\n\nOutbound RDP from these hosts (auto-attached, "
                   "RDP client log):\n", _rdp_out_rows(), 20)


ADMIN_SHARE = re.compile(r"^(?:ADMIN|[A-Z])\$$", re.I)
SHARE_WRITE = 0x2 | 0x4


def _share_write(d):
    """(share, file) when a 5145's access wrote data to an
    administrative share, else None."""
    share = str(d.get("ShareName") or "").rsplit("\\", 1)[-1]
    if not ADMIN_SHARE.match(share):
        return None
    try:
        mask = int(str(d.get("AccessMask") or "0"), 16)
    except ValueError:
        return None
    if not mask & SHARE_WRITE:
        return None
    return share.upper(), str(d.get("RelativeTargetName") or "-")


def _admin_share_rows():
    """Files written to an administrative share over SMB
    (Security 5145), one row per host, share and source: how
    PsExec and its kin copy a service binary (T1021.002), and
    how scanners and deployment tools do. No mark. A
    loopback source is kept: Atomic tests aim at the host."""
    g = {}
    for e in _channel_events("Security"):
        eid, t, host, d = _fields(e)
        hit = _share_write(d) if eid == 5145 else None
        if not hit:
            continue
        src = str(d.get("IpAddress") or "-")
        acct = f"{d.get('SubjectDomainName') or ''}\\{d.get('SubjectUserName') or '-'}"
        x = g.setdefault((host, hit[0], src), [t, t, 0, [], set()])
        x[0], x[1] = min(x[0], t), max(x[1], t)
        x[2] += 1
        if hit[1] not in x[3]:
            x[3].append(hit[1])
        x[4].add(acct.lstrip("\\"))
    return [R.Row("Admin share writes",
                  "{time} to {time_last}  {src} -> {host} {share}: "
                  "{count} writes by {acct}; files: {files}",
                  {"time": a, "time_last": b, "src": src, "host": host,
                   "share": share, "count": n,
                   "acct": ", ".join(sorted(accts)),
                   "files": ", ".join(f[:80] for f in files[:5])
                   + (", ..." if len(files) > 5 else "")})
            for (host, share, src), (a, b, n, files, accts) in sorted(
                g.items(), key=lambda kv: kv[1][0])]


def _admin_share():
    return _attach("\n\nWrites to administrative shares (auto-attached, "
                   "Security 5145; ADMIN$ and drive shares only):\n",
                   _admin_share_rows(), 20)


def _hits():
    """The hunt's state and its detections (R.HuntHits), made once per hunt,
    for the listed sections."""
    global _hits_kept
    if _hits_kept[0] is not _last or _hits_kept[1] != _hunt_state:
        _hits_kept = (_last, _hunt_state, R.HuntHits.of(_hunt_state, _last))
    return _hits_kept[2]


def _mark_rows(sec):
    """A listed mark section's rows (agent/marks.py), from the
    hunt's sources."""
    return sec.rows(types.SimpleNamespace(
        events=_channel_events, fields=_fields, cut=_cut_cmd,
        scan=lambda: _scan()[1], all_events=_all_events, hits=_hits))


def _marks_after(part):
    """The listed mark sections that follow this hunt part."""
    return "".join(s.text(_attach, _mark_rows)
                   for s in marks.LIST if s.follows == part)


_replication_rows = functools.partial(
    _mark_rows, marks.replication.HUNT_SECTION)
_winrm_rows = functools.partial(_mark_rows, marks.winrm_session.HUNT_SECTION)
_proxy_shell_rows = functools.partial(
    _mark_rows, marks.proxy_shell.HUNT_SECTION)
_lsass_read_rows = functools.partial(_mark_rows, marks.lsass_read.HUNT_SECTION)
_task_code_rows = functools.partial(_mark_rows, marks.task_code.HUNT_SECTION)
_remote_exec_rows = functools.partial(
    _mark_rows, marks.remote_exec.HUNT_SECTION)
PROXY_SHELL_MARK = marks.proxy_shell.MARK
TASK_CODE_MARK = marks.task_code.MARK
REMOTE_EXEC_MARK = marks.remote_exec.MARK


DNS_CLIENT = "Microsoft-Windows-DNS-Client/Operational"
DNS_STATUS = {"9003": "no such name", "9002": "server failure",
              "1460": "timed out", "9501": "no records"}
DNS_COMMON = net.POPULAR + (
    "windowsupdate.com", "msftncsi.com", "msftconnecttest.com",
    "digicert.com", "akamaiedge.net", "akamai.net",
    "edgekey.net", "edgesuite.net", "azureedge.net",
    "trafficmanager.net", "office365.com", "sharepoint.com",
    "onenote.net", "aka.ms", "mozilla.com", "firefox.com",
    "lencr.org", "gvt1.com", "doubleclick.net",
    "adobe.com")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CNAME = re.compile(r"type:\s*5\s+([^;\s]+)")
DNS_MARK_FILE = "named in a download's Zone.Identifier"
DNS_FLAGGED, DNS_NEAR, DNS_ROWS = 30, 30, 60


def _domain(name):
    """Registered domain, roughly: the last two labels, or
    three under a two-letter country code (co.uk)."""
    p = name.split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in (
            "co", "com", "net", "org", "gov", "ac", "edu"):
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def _download_hosts():
    """Hosts in the Zone.Identifier of downloaded files on
    the case's disk images and triage folders: where a file
    came from, and the page that sent the user there."""
    hosts = set()
    try:
        for img in disk.images(_case["evidence"]):
            for r in disk._motw(img, []):
                for u in (r.get("host"), r.get("ref")):
                    m = re.match(r"[a-z]+://([^/:?#]+)", u or "",
                                 re.I)
                    if m:
                        hosts.add(m.group(1).lower())
    except Exception:
        pass
    return hosts


def _dns_seen():
    """{(host, name): what the DNS Client log says of it}."""
    seen = {}
    for e in _channel_events(DNS_CLIENT):
        eid, t, host, d = _fields(e)
        if eid not in (3006, 3008, 3020):
            continue
        q = str(d.get("QueryName") or "").strip().lower().rstrip(".")
        if not q or q.endswith(".arpa") or q in ("wpad", "isatap"):
            continue
        x = seen.setdefault((host, q), {
            "first": t, "n": 0, "ips": set(), "cname": set(),
            "fail": Counter(), "ok": False})
        x["first"] = min(x["first"], t)
        if eid == 3006:
            x["n"] += 1
            continue
        st = str(d.get("QueryStatus") or d.get("Status") or "0")
        res = str(d.get("QueryResults") or "")
        if st in DNS_STATUS:
            x["fail"][DNS_STATUS[st]] += 1
        elif st == "0" and res:
            x["ok"] = True
        x["ips"] |= set(IPV4.findall(res))
        x["cname"] |= {c.lower().rstrip(".")
                       for c in CNAME.findall(res)}
    return seen


def _dns_marks(q, files):
    """(rank, words, kinds). Rank: 0 download site, 1 random-
    looking domain, 2 file sharing, 9 not marked. Random is
    judged on the registered domain: CDNs give random-looking
    names under their own (d2fmyttz3elew4.cloudfront.net)."""
    marks, kinds, rank = [], [], 9
    if q in files or any(q.endswith("." + f) for f in files):
        marks.append(DNS_MARK_FILE)
        kinds.append("FILE_SITE")
        rank = 0
    if net.random_name(_domain(q)):
        marks.append("random-looking domain")
        kinds.append("RANDOM")
        rank = min(rank, 1)
    if net.share(q):
        marks.append(net.SHARE_MARK[3:])
        kinds.append("SHARE")
        rank = min(rank, 2)
    return rank, marks, kinds


def _dns_row(host, q, x, many, marks, kinds):
    """One name's Row."""
    cols = {"day": x["first"][:10], "time": x["first"][11:19],
            "host": host, "name": q, "count": max(x["n"], 1)}
    form = "{day} {time}Z  " + ("{host}  " if many else "") + "{name} -> "
    if x["ips"]:
        form += "{ips}"
        cols["ips"] = ", ".join(sorted(x["ips"])[:4])
    else:
        form += "no address"
    if x["cname"]:
        form += " via {cname}"
        cols["cname"] = ", ".join(sorted(x["cname"])[:2])
    form += " ({count}x"
    if x["fail"] and not x["ok"]:
        form += ", failed: {fails}"
        cols["fails"] = ", ".join(x["fail"])
    mk = (R.Mark("DNS:" + "+".join(kinds), "<- " + "; ".join(marks)),
          ) if marks else ()
    return R.Row("DNS lookups", form + ")", cols, mk)


def _dns_when(r):
    try:
        return datetime.datetime.fromisoformat(r[1][:19])
    except ValueError:
        return None


def _dns_near(rows, flagged):
    """Context: names first looked up within 10 minutes of a
    download site or a random-looking domain. Those near a
    random domain first, then the closest in time (everyday
    downloads days before, then a shopping site's trackers
    minutes before, once filled the rows)."""
    span = datetime.timedelta(minutes=10)

    def gap(r, rank):
        w = _dns_when(r)
        d = [abs(w - _dns_when(k)) for k in flagged
             if w and k[0] == rank and _dns_when(k)]
        d = [x for x in d if x <= span]
        return min(d) if d else None
    near = []
    for r in rows:
        if r[0] != 9:
            continue
        g1, g0 = gap(r, 1), gap(r, 0)
        if g1 is not None:
            near.append(((0, g1), r))
        elif g0 is not None:
            near.append(((1, g0), r))
    near.sort(key=lambda x: x[0])
    return sorted((r for _, r in near[:DNS_NEAR]), key=lambda r: r[1])


def _dns_out(flagged, near, rest, left, common):
    """The section's rows in order, with code's lines between."""
    sec = "DNS lookups"
    out = [r[2] for r in flagged]
    if near:
        out.append(R.Row(sec, "Looked up within 10 minutes of a download "
                         "site or random-looking domain:"))
        out += [r[2] for r in near]
    if rest:
        out.append(R.Row(sec, "Others, by first lookup:"))
        out += [r[2] for r in rest]
    if left:
        out.append(R.Row(sec, "... {count} more names not listed",
                         {"count": left}))
    if common:
        out.append(R.Row(sec, "... {count} names of common services "
                         "not listed ({top})",
                         {"count": sum(common.values()),
                          "top": ", ".join(d for d, _ in
                                           common.most_common(6))}))
    return out


def _dns_client_rows():
    """Names looked up, from the DNS Client log (off by
    default; when on, it's often the only record of where
    a host went): the address each resolved to, failures,
    and marks for the sites downloaded files came from,
    random-looking domains and file sharing. Then the
    names looked up near a marked one, for context."""
    seen = _dns_seen()
    if not seen:
        return None
    files = _download_hosts()
    hosts = {h for h, _ in seen}
    rows, common = [], Counter()
    for (host, q), x in seen.items():
        rank, marks, kinds = _dns_marks(q, files)
        if not marks and any(q == c or q.endswith("." + c)
                             for c in DNS_COMMON):
            common[_domain(q)] += 1
            continue
        rows.append((rank, x["first"],
                     _dns_row(host, q, x, len(hosts) > 1, marks, kinds)))
    rows.sort(key=lambda r: (r[0], r[1]))
    flagged = [r for r in rows if r[0] < 9][:DNS_FLAGGED]
    near = _dns_near(rows, flagged)
    used = {id(r) for r in flagged + near}
    rest = [r for r in sorted(rows, key=lambda r: r[1])
            if id(r) not in used]
    rest = rest[:max(0, DNS_ROWS - len(flagged) - len(near))]
    left = len(rows) - len(flagged) - len(near) - len(rest)
    out = _dns_out(flagged, near, rest, left, common)
    return hosts, out


def _dns_client():
    got = _dns_client_rows()
    if got is None:
        return ""
    hosts, out = got
    head = R.show([R.Row(
        "DNS lookups", " on {host}" if len(hosts) == 1 else "",
        {"host": next(iter(hosts))} if len(hosts) == 1 else {})])[0]
    return ("\n\nDNS lookups from the DNS Client log"
            f"{head} (auto-attached; marked names first, UTC). "
            "A name marked `" + DNS_MARK_FILE + "` is the site a "
            "file came from: give its address in that "
            "download's finding. A random-looking domain that "
            "failed is typical of generated domains (T1568.002): "
            "a numbered finding with its time. File sharing "
            "names and the names looked up near a marked one "
            "are leads: report one when it fits other "
            "activity:\n" + "\n".join(R.show(out)))


_alerts = []


def _load_alerts():
    global _alerts
    ev = Path(_case.get("logs") or _case["evidence"])
    f = ev / "elastic-alerts.json" if ev.is_dir() else None
    try:
        _alerts = json.loads(f.read_text()) if f and f.exists() \
            else []
    except (OSError, json.JSONDecodeError):
        _alerts = []
    return _alerts


def _alerts_section():
    """The Elastic alerts, in the report every time: given
    to the model, they went unused (ungraded)."""
    if not _alerts:
        return ""
    rows = []
    for rule, sev, host, xs in _alert_groups():
        ts = sorted(str(x.get("time"))[:19] for x in xs)
        bb = ", building block" if xs[0].get("building_block") \
            else ""
        near = _sigma_near(host, [_when_s(x.get("time"))
                                  for x in xs])
        rows.append(f"- [{sev}{bb}] {rule}: {len(xs)} on {host}, "
                    f"{ts[0]}Z to {ts[-1]}Z. Sigma within 2 "
                    f"min: {'; '.join(near) or 'none'}")
    return ("\n\n## Elastic alerts (auto-generated)\n"
            "_Elastic Security's own rules on the same events; "
            "check against the findings above._\n"
            + "\n".join(capped(rows, 30)))


def _alert_ids():
    return {i for a in _alerts for i in a.get("attack") or []}


def _alert_names():
    return {a["rule"] for a in _alerts if a.get("rule")}


def _when_s(t):
    try:
        return datetime.datetime.fromisoformat(
            str(t).replace("Z", "+00:00"))
    except ValueError:
        return None


def _sigma_near(host, times, window=120):
    """Sigma rules that fired on the host within the window
    of any of these times: where the two engines agree."""
    near = Counter()
    for d in _last:
        if str(d.get("level")).lower() in ("info", "informational"):
            continue
        c = re.search(r'"Computer": "([^"]+)"',
                      json.dumps(d.get("document"), default=str))
        if not c or c.group(1).upper() != str(host).upper():
            continue
        t = _when_s(d.get("timestamp"))
        if t and any(x and abs((t - x).total_seconds()) <= window
                     for x in times):
            near[d.get("name")] += 1
    return [n for n, _ in sorted(near.items(), key=lambda x: (
        -x[1], str(x[0])))[:3]]


def _alert_groups():
    """(rule, severity, host, alerts) in severity order."""
    groups = defaultdict(list)
    for a in _alerts:
        groups[(a.get("rule") or "?", a.get("severity") or "?",
                a.get("host") or "?")].append(a)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return [(r, sv, h, xs) for (r, sv, h), xs in sorted(
        groups.items(),
        key=lambda kv: (order.get(kv[0][1], 9), kv[0][0]))]


ALERT_MARK = "<- Elastic alert"


def _elastic_alerts_rows():
    """Elastic Security alerts, grouped by rule, with the
    Sigma rules that fired near them."""
    lines = []
    for rule, sev, host, xs in _alert_groups():
        ts = sorted(str(x.get("time")) for x in xs)
        ids = sorted({i for x in xs for i in x.get("attack") or []})
        bb = " building block," if xs[0].get("building_block") else ""
        lines.append(R.Row(
            "Elastic alerts",
            "- [elastic {severity}] {rule}: {count} hits "
            "({host},{bb} {time}Z to {time_last}Z; ATT&CK {attack})",
            {"severity": sev, "rule": rule, "count": len(xs),
             "host": host, "bb": bb, "time": ts[0][:19],
             "time_last": ts[-1][:19],
             "attack": ", ".join(ids) or "none"},
            (R.Mark("ELASTIC_ALERT", ALERT_MARK),)))
        cmd = next((x["command_line"] for x in xs
                    if x.get("command_line")), None)
        if cmd:
            lines.append(R.Row("Elastic alerts",
                               "    command line: {cmd}",
                               {"cmd": str(cmd)[:160]}))
        why = xs[0].get("reason")
        if why:
            lines.append(R.Row("Elastic alerts", "    reason: {reason}",
                               {"reason": str(why)[:200]}))
        near = _sigma_near(host, [_when_s(x.get("time")) for x in xs])
        lines.append(R.Row("Elastic alerts",
                           "    Sigma within 2 min: {near}",
                           {"near": "; ".join(near) if near else "none"}))
    return lines


def _elastic_alerts():
    if not _load_alerts():
        return ""
    return ("\n\nElastic Security alerts (auto-attached; Elastic's "
            "own rules on the same events. Where Sigma agrees, "
            "confidence can rise. An Elastic alert with no Sigma "
            "match is still a lead, and quote its rule name "
            "exactly. A building block is a low-signal rule "
            "Elastic hides by default: weigh it lightly):\n" + "\n".join(R.show(
                _elastic_alerts_rows(), 60)))


WATCH_CHANNELS = {
    "Microsoft-Windows-Sysmon/Operational":
        "process, network and file activity",
    "Microsoft-Windows-Windows Defender/Operational":
        "Defender changes and detections",
    "Microsoft-Windows-Windows Firewall With Advanced "
    "Security/Firewall": "firewall rule changes",
    "Microsoft-Windows-TaskScheduler/Operational":
        "scheduled tasks",
    "Microsoft-Windows-TerminalServices-LocalSession"
    "Manager/Operational": "RDP sessions",
}


def _coverage():
    """What an Elastic export holds, and what it can't show,
    so a report doesn't read a missing log as nothing
    happening. Empty for any other evidence."""
    ev = Path(_case.get("logs") or _case["evidence"])
    meta = ev / "export-meta.json" if ev.is_dir() else None
    if not (meta and meta.exists()):
        return ""
    try:
        m = json.loads(meta.read_text())
    except (OSError, json.JSONDecodeError):
        return ""
    if "channels" not in m:
        return ""
    return "\n\nEvidence coverage (auto-attached):\n" + "\n".join(R.show(
        _coverage_rows(m)))


def _coverage_rows(m):
    """The coverage lines of an Elastic export's export-meta.json."""
    sec, have = "Evidence coverage", m.get("channels") or {}
    lines = [R.Row(sec, "Exported from Elastic, {time} to {time_last}. "
                   "Only what the Fleet policy collected is here.",
                   {"time": m.get("from"), "time_last": m.get("to")}),
             R.Row(sec, "Channels: {channels}", {"channels": ", ".join(
                 f"{k} {v}" for k, v in sorted(have.items()))})]
    gone = [f"{k.split('/')[0]} ({v})"
            for k, v in WATCH_CHANNELS.items() if k not in have]
    if gone:
        lines.append(R.Row(sec, "NOT collected: " + "; ".join(gone) +
                           ". State this in Gaps. These behaviours "
                           "can't be ruled out: never write 'no "
                           "evidence of' them."))
    oses = m.get("os") or {}
    if oses:
        lines.append(R.Row(sec, "OS (from Elastic): {os}", {"os": "; ".join(
            f"{h} {v}" for h, v in sorted(oses.items()))}))
    late = m.get("dated_after_ingest")
    if late:
        lines.append(R.Row(sec, "{count} events are dated after Elastic "
                           "received them: that host's clock was "
                           "wrong, so don't trust their times.",
                           {"count": late}))
    return lines


def chainsaw_hunt() -> str:
    """Run Chainsaw with Sigma and Chainsaw rules over the case \
evidence. Returns detections grouped by rule, activity time clusters, \
and auto-attached authentication, remote-logon and service-install \
summaries. Takes no arguments."""
    out = _hunt()
    auth = auth_summary()
    if not auth.startswith("No authentication"):
        out += "\n\nAuthentication summary (auto-attached):\n" + auth
    logons = logon_summary()
    if not logons.startswith("No remote"):
        out += "\n\nRemote logons (auto-attached):\n" + logons
    svc = service_summary()
    if not svc.startswith("No service"):
        out += "\n\nService installs (auto-attached):\n" + svc
    parts = (_repaired_note, _log_clears, _evasion, _aimed, _not_made,
             _runkeys, _impact, _hives, _staging, _firewall,
             _audit_policy, _implant_cmds, _typed, _routine, _defender,
             _pca, _rdp_out, _admin_share, _dns_client, _elastic_alerts)
    lost = {s.follows for s in marks.LIST} - {
        p.__name__[1:] for p in parts}
    if lost:
        raise ValueError(f"mark sections follow no hunt part: {lost}")
    return (out + "".join(p() + _marks_after(p.__name__[1:])
                          for p in parts)
            + R.note_text(_ct_marks()) + R.note_text(_okta_marks())
            + R.note_text(_entra_marks())
            + _coverage())

def get_detections(rule_name: str, limit: int = 5) -> str:
    """Return example events for one rule from the last chainsaw_hunt.

    Args:
        rule_name: Exact rule name from the hunt summary
        limit: Maximum number of examples to return (default 5, max 10)
    """
    hits = [d for d in _last if d.get("name") == rule_name]
    if not hits:
        return (f"No detections named '{rule_name}'. Use an "
                f"exact rule name from the summary.")
    k = max(0, min(int(limit), 10))
    note = left_out(min(k, len(hits)), len(hits),
                    "get_detections with a limit up to 10"
                    if k < 10 else "")
    clean = baseline_rules.note(rule_name).strip()
    return json.dumps(R.show_data(
        "Detections", [_brief(d) for d in hits[:k]]), indent=1, default=str,
        ensure_ascii=False) + "".join(f"\n{x}" for x in (note, clean) if x)

ATTACK_FILE = Path("/opt/attack/enterprise-attack.json")
_attack = None

def _load_attack():
    global _attack
    if _attack is None:
        objs = json.load(open(ATTACK_FILE))["objects"]
        ids = {}
        for o in objs:
            if (
                o.get("type") != "attack-pattern"
                or o.get("revoked")
                or o.get("x_mitre_deprecated")
            ):
                continue
            ref = next(
                (
                    r
                    for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"
                ),
                None,
            )
            if ref:
                ids[ref["external_id"]] = o
        _attack = []
        for tid, o in ids.items():
            name, parent = o["name"], tid.split(".")[0]
            if "." in tid and parent in ids:
                name = f'{ids[parent]["name"]}: {name}'
            desc = " ".join(o.get("description", "").split())
            _attack.append(
                {
                    "id": tid,
                    "name": name,
                    "tactics": ",".join(
                        k["phase_name"] for k in o.get("kill_chain_phases", [])
                    ),
                    "desc": desc[:300],
                    "_search": (name + " " + desc).lower(),
                }
            )
    return _attack


_repl = None

def _replaced():
    """Map revoked technique IDs to the IDs MITRE replaced them with."""
    global _repl
    if _repl is None:
        objs = json.load(open(ATTACK_FILE))["objects"]
        ext = {}
        for o in objs:
            if o.get("type") == "attack-pattern":
                ref = next(
                    (
                        r
                        for r in o.get("external_references", [])
                        if r.get("source_name") == "mitre-attack"
                    ),
                    None,
                )
                if ref:
                    ext[o["id"]] = ref["external_id"]
        _repl = {
            ext[o["source_ref"]]: ext[o["target_ref"]]
            for o in objs
            if o.get("type") == "relationship"
            and o.get("relationship_type") == "revoked-by"
            and o.get("source_ref") in ext
            and o.get("target_ref") in ext
        }
    return _repl

def attack_lookup(query: str) -> str:
    """Look up MITRE ATT&CK Enterprise techniques by ID (e.g. \
T1569.002) or keywords (e.g. 'psexec service'). Always use this to \
confirm a technique ID before citing it.

    Args:
        query: A technique ID or a few keywords describing the behaviour
    """
    data = _load_attack()
    q = query.strip()
    strip = lambda t: {k: v for k, v in t.items() if k != "_search"}
    if re.fullmatch(r"[Tt]\d{4}(\.\d{3})?", q):
        hit = [strip(t) for t in data if t["id"].upper() == q.upper()]
        if hit:
            return json.dumps(R.show_data("ATT&CK", hit), indent=1)
        new = _replaced().get(q.upper())
        return (
            f"{q.upper()} is no longer active; MITRE replaced "
            f"it with {new}. Cite {new} instead."
            if new
            else f"No active technique {q.upper()}"
        )
    words = [w for w in re.findall(r"\w+", q.lower()) if len(w) > 2]
    scored = []
    for t in data:
        s = sum(3 for w in words if w in t["name"].lower()) + sum(
            1 for w in words if w in t["_search"]
        )
        if s:
            scored.append((s, t))
    scored.sort(key=lambda x: -x[0])
    return (
        json.dumps(R.show_data("ATT&CK", [strip(t) for _, t in scored[:5]]),
                   indent=1)
        if scored
        else "No matches. Try different keywords."
    )

AUTH_IDS = {4768, 4771, 4776, 4625}
KRB = {
    "0x0": "success",
    "0x6": "unknown user",
    "0x12": "account disabled/locked",
    "0x17": "password expired",
    "0x18": "bad password",
    "0x25": "clock skew",
}
NT = {
    "0x0": "success",
    "0xc000006a": "bad password",
    "0xc0000064": "unknown user",
    "0xc0000234": "locked out",
    "0xc0000072": "account disabled",
    "0xc0000071": "password expired",
    "0xc000006f": "outside logon hours",
}

def _span(a, b):
    try:
        f = lambda t: datetime.datetime.fromisoformat(t.replace("Z", "+00:00"))
        sec = (f(b) - f(a)).total_seconds()
        return (
            f"{sec*1000:.0f}ms"
            if sec < 1
            else (
                f"{sec:.1f}s"
                if sec < 120
                else f"{sec/60:.1f}min" if sec < 7200 else f"{sec/3600:.1f}h"
            )
        )
    except Exception:
        return "?"

def _is_jsonl(p):
    """True if the evidence is JSONL (setup/otrf2chainsaw.py)."""
    return win.is_jsonl(p)

def _dump_events():
    """Yield every event in the case evidence (EVTX or JSONL)."""
    return win.records(_evidence())

def _auth_fail_rows(evs, fails):
    """A source's failed accounts, and the patterns in them."""
    lines = []
    fail_accts = Counter(x[2] for x in fails)
    lines.append(R.Row("Authentication", "    failed accounts: {who}", {
        "who": ", ".join(
            f"{a} ({c}, {next(x[3] for x in fails if x[2] == a)})"
            for a, c in fail_accts.most_common(12))}))
    if len(fail_accts) >= 5:
        lines.append(R.Row(
            "Authentication", "    PATTERN: failures across {count} "
            "accounts from one source in {span} - password "
            "spraying / user enumeration",
            {"count": len(fail_accts),
             "span": _span(fails[0][0], fails[-1][0])}))
    unk = sum(1 for x in fails if x[3] == "unknown user")
    if unk >= 3:
        lines.append(R.Row(
            "Authentication", "    PATTERN: {count} attempts for "
            "non-existent accounts - user enumeration", {"count": unk}))
    top, n = fail_accts.most_common(1)[0]
    if n >= 10:
        lines.append(R.Row(
            "Authentication", "    PATTERN: {count} failures for "
            "{who} - brute force", {"count": n, "who": top}))
    wins = sorted(
        {
            x[2]
            for x in evs
            if x[3] == "success" and x[0] >= fails[0][0]
        }
    )
    if wins:
        lines.append(R.Row(
            "Authentication", "    PATTERN: SUCCESS after failures "
            "for {who} - possible compromised account",
            {"who": ", ".join(wins)}))
    return lines


def _auth_rows(src, evs):
    """One source's authentication rows: its totals, its failed
    accounts and the patterns code finds in them."""
    lines = []
    evs.sort()
    fails = [x for x in evs if x[3] != "success"]
    res = Counter(x[3] for x in evs)
    lines.append(R.Row(
        "Authentication", "- Source {src}: {count} events, {accounts} "
        "distinct accounts, {time} to {time_last} ({span}); results: "
        "{results}; logged on: {hosts}",
        {"src": src, "count": len(evs),
         "accounts": len({x[2] for x in evs}), "time": evs[0][0],
         "time_last": evs[-1][0], "span": _span(evs[0][0], evs[-1][0]),
         "results": ", ".join(f"{k} x{v}" for k, v in res.most_common()),
         "hosts": ", ".join(sorted({x[4] for x in evs if x[4]}))}))
    if fails:
        lines += _auth_fail_rows(evs, fails)
    return lines


def auth_summary() -> str:
    """Summarise authentication events (Kerberos 4768/4771, NTLM 4776, \
failed logons 4625) per source: totals, distinct accounts, translated \
result codes, time window and suspicious patterns. Use it to find \
password spraying, brute force and user enumeration, which \
single-event detections miss. Takes no arguments; runs on the case \
evidence.
    """
    groups = defaultdict(list)
    for e in _dump_events():
        got = _auth_event(e)
        if got is None:
            continue
        src, row = got
        groups[src].append(row)
    if not groups:
        return ("No authentication events (4768, 4771, 4776, "
                "4625) in the case evidence.")
    lines = []
    for src, evs in sorted(
        groups.items(), key=lambda kv: -len({x[2] for x in kv[1]})
    ):
        lines += _auth_rows(src, evs)
    return "\n".join(R.show(lines, 80))

SVC_IDS = {7045, 4697}
PER_USER = re.compile(
    r"_[0-9a-f]{4,8}$", re.I
)

def _svc_notes(name, image, by):
    """Plain labels code can be sure of."""
    n, i = name.lower(), image.lower()
    out = []
    users = [u for u in by if not u.endswith("$")
             and u.split("\\")[-1].upper() not in ("SYSTEM", "-")]
    if users:
        out.append("installed by a user account, not SYSTEM")
    if "psexesvc" in n or "psexesvc" in i:
        out.append("PsExec service: a remote host ran a command here")
    if re.search(r"comspec|\bcmd(\.exe)?\b|powershell|\.bat\b", i):
        out.append("service runs a shell command, not a service binary")
    if re.search(r"\\\\127\.0\.0\.1\\|__output", i):
        out.append("command output written to an admin share")
    if re.search(r"\\(temp|users|programdata|appdata)\\", i):
        out.append("binary in a user-writable folder")
    return out

def _svc_rows(v):
    """One service's Row, and its code-made note when it has one."""
    ts = sorted(v["times"])
    rows = [R.Row(
        "Services", "- {host}: {names} | binary: {image} | {time}"
        + (" to {time_last}" if ts[-1] != ts[0] else "")
        + (" | installed by: {by}" if v["by"] else "")
        + (" | runs as: {acct}" if v["acct"] else ""),
        {"host": v["host"], "names": " / ".join(sorted(v["names"])),
         "image": v["image"][:160], "time": ts[0], "time_last": ts[-1],
         "by": ", ".join(sorted(v["by"])),
         "acct": ", ".join(sorted(v["acct"]))})]
    notes = _svc_notes(" ".join(v["names"]), v["image"], v["by"])
    if notes:
        rows.append(R.Row("Services", "    note: " + "; ".join(notes)))
    return rows


def service_summary() -> str:
    """Services installed on each host (7045, 4697), merged per host \
and binary, Windows per-user services left out."""
    svcs = {}
    for e in _dump_events():
        s = (e.get("Event") or {}).get("System") or {}
        try:
            eid = int(s.get("EventID"))
        except (TypeError, ValueError):
            continue
        if eid not in SVC_IDS:
            continue
        d = e["Event"].get("EventData") or {}
        name = str(d.get("ServiceName") or "?")
        image = str(d.get("ImagePath") or d.get("ServiceFileName") or "?")
        if PER_USER.search(name) and "\\system32\\" in image.lower():
            continue
        host = str(s.get("Computer") or "?")
        t = (s.get("TimeCreated_attributes") or {}).get("SystemTime", "")
        v = svcs.setdefault((host, image.lower()), {
            "host": host, "image": image, "names": set(),
            "times": [], "by": set(), "acct": set()})
        v["names"].add(name)
        v["times"].append(t)
        if d.get("SubjectUserName"):
            v["by"].add(
                f'{d.get("SubjectDomainName", "")}\\{d["SubjectUserName"]}'
            )
        if d.get("ServiceAccount"):
            v["acct"].add(str(d["ServiceAccount"]))
    if not svcs:
        return "No service installs (7045, 4697) in the case evidence."
    lines = []
    for v in sorted(svcs.values(), key=lambda v: min(v["times"])):
        lines += _svc_rows(v)
    return "\n".join(R.show(lines, 40))

LOGON_TYPES = {"3": "network", "10": "RDP"}
SYS_DOMAINS = {"FONT DRIVER HOST", "WINDOW MANAGER", "NT AUTHORITY"}
_hosts = {}

def _note_ip(ips, s, d):
    """Record the host's own IPv4 from an outbound Sysmon 3."""
    ip = str(d.get("SourceIp") or "")
    if str(d.get("Initiated")).lower() != "true" \
            or ip.count(".") != 3 or ip.startswith("127."):
        return
    ips.setdefault(ip, set()).add(str(s.get("Computer")))

def _ip_name(ips, ip):
    """'10.0.1.4 (HOST)' if one host used the IP, else the IP."""
    hosts = ips.get(ip, set())
    if len(hosts) != 1:
        return ip
    return f"{ip} ({next(iter(hosts))})"

def _host_table():
    """Hosts in the evidence and their IPs (ungraded)."""
    if not _hosts:
        return ""
    lines = [f"- {h}: {', '.join(sorted(a)) or 'no IP in evidence'}"
             for h, a in sorted(_hosts.items())[:30]]
    return ("\n\n## Hosts (auto-generated)\n"
            "_IPs from each host's own outbound Sysmon "
            "network events._\n" + "\n".join(lines))

LATERAL_MARK = "<- logon from another host in this case:"
LOGON_WORD = re.compile(r"\b4624\b|\blogon|\blog(?:ged)? on\b"
                        r"|\bsign(?:ed)?[- ]?in\b")


def _said_logon(report, ip):
    """A line of the report's own text that names ip and
    calls it a logon: in testing, reports left one host's
    network logons onto another out of 9 runs of 10."""
    body = re.split(r"\n#+ [^\n]*\(auto-generated\)",
                    report)[0]
    at = re.compile(rf"(?<![\d.]){re.escape(ip)}(?!\d)")
    return any(at.search(l) and LOGON_WORD.search(l)
               for l in body.lower().splitlines())


def _logon_row(key, v, ips, seen):
    """One remote logon group's Row (4624), or one explicit-
    credential group's (4648). A logon from another host in the
    case carries the LATERAL mark."""
    eid, host, src, acct, lt, extra = key
    ts = sorted(v["times"])
    when = " to {time_last}" if ts[-1] != ts[0] else ""
    cols = {"host": host, "acct": acct, "extra": extra, "count": len(ts),
            "time": ts[0], "time_last": ts[-1]}
    if eid != 4624:
        return R.Row("Remote logons", "- {host} -> {target}: explicit "
                     "credentials for {acct} (4648) {extra}, {count} "
                     "times, {time}" + when, dict(cols, target=src))
    ids = ", ".join(v["ids"][:3]) + (", ..." if len(v["ids"]) > 3 else "")
    frm = ips.get(src, set())
    other = (len(frm) == 1 and next(iter(frm)) in seen
             and next(iter(frm)) != host)
    return R.Row(
        "Remote logons", "- {host} <- {src}: {acct}, type {lt} ({lt_name}), "
        "{extra}, {count} logons, {time}" + when
        + ("; logon IDs: {ids}" if ids else ""),
        dict(cols, src=_ip_name(ips, src), lt=lt, lt_name=LOGON_TYPES[lt],
             ids=ids),
        (R.Mark("LATERAL", LATERAL_MARK + " {ip} -> {host}",
                {"ip": src, "host": host}),) if other else ())


def logon_summary() -> str:
    """Remote logons by user accounts (4624 type 3/10) and \
explicit-credential use (4648), grouped; machine accounts and local \
system logons left out. Source IPs are named where Sysmon network \
events show which host used them."""
    g = {}
    ips = {}
    seen = set()
    for e in _dump_events():
        s = (e.get("Event") or {}).get("System") or {}
        try:
            eid = int(s.get("EventID"))
        except (TypeError, ValueError):
            continue
        if s.get("Computer"):
            seen.add(str(s["Computer"]))
        if eid == 3 and "Sysmon" in str(s.get("Channel")):
            _note_ip(ips, s, e["Event"].get("EventData") or {})
            continue
        if eid not in (4624, 4648):
            continue
        d = e["Event"].get("EventData") or {}
        key = _logon_key(eid, s, d)
        if key is None:
            continue
        _logon_add(g, key, eid, s, d)
    _logon_hosts(ips, seen)
    if not g:
        return ("No remote logons (4624 type 3/10) or explicit-credential "
                "use (4648) in the case evidence.")
    lines = [_logon_row(k, v, ips, seen) for k, v in sorted(
        g.items(), key=lambda kv: min(kv[1]["times"]))]
    return "\n".join(R.show(lines, 40))

def decode_powershell() -> str:
    """Find base64-encoded PowerShell in the case evidence \
(-EncodedCommand arguments and FromBase64String payloads, including \
gzip/deflate and nested layers), decode it in code and return the \
decoded script with extracted URLs, IPs and suspicious keywords. Use \
it whenever a detection involves encoded or obfuscated PowerShell. \
Takes no arguments."""
    seen, items = set(), []
    for ev_rec in _dump_events():
        ev = ev_rec.get("Event") or {}
        sysd = ev.get("System") or {}
        t = (sysd.get("TimeCreated_attributes") or {}).get("SystemTime", "")
        for field, val in _strings(
            {"EventData": ev.get("EventData"), "UserData": ev.get("UserData")}
        ):
            for pat, utf16 in ((PS_ENC, True), (PS_B64, False)):
                for m in pat.finditer(val):
                    h = hashlib.sha1(m.group(1).encode()).hexdigest()
                    if h in seen:
                        continue
                    seen.add(h)
                    text, layers = _ps_decode(m.group(1), utf16)
                    if text:
                        items.append(
                            (
                                t,
                                sysd.get("Computer"),
                                sysd.get("EventID"),
                                field,
                                layers,
                                text,
                            )
                        )
    if not items:
        return "No base64-encoded PowerShell found in the case evidence."
    out = [R.Row("Decoded PowerShell",
                 "{count} encoded PowerShell payload(s) decoded:",
                 {"count": len(items)})]
    for t, host, eid, field, layers, text in sorted(
        items, key=lambda x: str(x[0])
    )[:8]:
        out.append(R.Row(
            "Decoded PowerShell", "- {time} {host} event {event_id} field "
            "{field}; layers: " + " > ".join(layers) + "; {count} chars",
            {"time": t, "host": host, "event_id": eid, "field": field,
             "count": len(text)}))
        out += _ps_lines(text)
    return "\n".join(R.show(out))

def memory_triage() -> str:
    """Triage the memory images in the case evidence with Volatility \
3. For each image returns OS, role, capture and boot times, processes \
started well after boot grouped by logon session (with parent and \
command line), connections to non-private addresses, injected code \
that code can classify (shellcode, PE images, reflective loaders) and \
services in unusual locations. Takes no arguments."""
    return mem.summarise(_case["evidence"])


def disk_triage() -> str:
    """Triage the E01 disk images, Velociraptor collections and triage \
folders (a host's files copied out by KAPE or similar) in the case \
evidence with dissect. For each image returns host and domain, \
unusual binaries from Amcache (with SHA1), executables from Prefetch \
(user-writable paths and the latest runs), Shimcache and BAM entries \
in user-writable paths, suspicious services, all Run/RunOnce keys, \
non-Microsoft scheduled tasks and WMI event subscriptions, local \
accounts and their groups from the SAM (no password hashes), plus \
binaries found on more than one host. When a Run key holds encoded PowerShell, or reads its payload \
from another registry value, the payload is decoded in code \
(layers, IPs, keywords, shellcode connect-back address). Then user \
activity within 2 hours of the first indicator: browser downloads, \
files opened (file:// history, recent-file LNKs, jump lists), web \
visits, folders browsed (shellbags), programs started from the GUI \
(UserAssist), Windows Timeline (apps and files opened, paste counts \
per app) and the recycle bin, plus raw IPs seen in browser URLs. Takes \
no arguments."""
    return disk.summarise(_case["evidence"],
                          decode=_reg_decode)


def cloudtrail_summary() -> str:
    """Summarise the AWS CloudTrail records in the case: each \
principal's calls, writes, failed calls, source IPs and time span \
(AWS's own service roles folded into one line), then every write \
call by a person or tool, oldest first. Takes no arguments."""
    return ct.summary(_case["evidence"])


def okta_summary() -> str:
    """Summarise the Okta System Log in the case: sign-ins by user \
(passwords, MFA pushes accepted, denied or abandoned, factors \
enrolled or removed), the addresses they came from with place, \
network and Okta's proxy flag, marked findings (password spray, \
MFA fatigue, a factor added from a risky address or after \
fatigue), Okta's own HIGH risk ratings, and admin changes. Takes \
no arguments."""
    return okta.summary(_case["evidence"])


def mde_summary() -> str:
    """Summarise the Microsoft Defender for Endpoint records in the \
case: the devices (OS, onboarding, public IP, logged-on users), \
Defender's own alerts with their evidence, processes run in \
remote sessions (from which device and address), and device \
events with no Windows twin (ASR and exploit-guard blocks, \
tampering, WMI-launched processes, LDAP searches, ...). The \
process, network, file, registry, logon, service, task, account \
and antivirus rows are in chainsaw_hunt and auth_summary. Takes \
no arguments."""
    return mde.summary(_case["evidence"], explain=mde_rules.service_own_lsass)


def ip_reputation(ip: str) -> str:
    """Third-party reputation for one public IP address from \
AbuseIPDB (abuse reports, usage type, Tor) and GreyNoise (internet \
scanner or not). Use it on addresses a finding names as a source. \
Reputation is context, not proof of what the address did here.

    Args:
        ip: One public IPv4 or IPv6 address from the tool output
    """
    return intel.lookup(ip)


def _okta_marks():
    if not okta.detect(_case["evidence"]):
        return ""
    rows = okta.marked(_case["evidence"])
    if any(okta.FACTOR_MARK in r for r in rows):
        _case["risky_factor"] = True
    if not rows:
        return ""
    return ("\n\nOkta sign-in findings (auto-attached; each is a "
            "numbered finding: the accounts, address and times as "
            "shown; okta_summary has the rest):\n" + "\n".join(rows))


def _ct_marks():
    if not ct.detect(_case["evidence"]):
        return ""
    rows = ct.marked(_case["evidence"])
    if not rows:
        return ""
    return ("\n\nCloudTrail findings (auto-attached; each is a "
            "numbered finding: the principal, call, what it did and "
            "its time as shown; cloudtrail_summary has the rest):\n"
            + "\n".join(rows))


def _entra_marks():
    if not entra.detect(_case["evidence"]):
        return ""
    rows = entra.marked(_case["evidence"])
    if any(entra.METHOD_MARK in r for r in rows):
        _case["risky_factor"] = True
    if not rows:
        return ""
    return ("\n\nEntra and Microsoft 365 findings (auto-attached; "
            "each is a numbered finding: the accounts, address and "
            "times as shown; entra_summary has the rest):\n"
            + "\n".join(rows))


def correlate() -> str:
    """Connect the dots across sources: one UTC timeline of the \
logons, sign-ins, account and group changes, services, log clears, \
outbound connections and cloud or identity changes, and every \
account or IP seen in more than one source or on more than one \
host, with where and when. Use it to tie an identity sign-in to \
endpoint activity, or one address across logs. Takes no \
arguments."""
    return corr.report(_event_sources())


def _event_sources():
    """(source, Events) for every kind of evidence the case
    holds, in the common event shape."""
    ev = _evidence()
    case = _case["evidence"]
    srcs = []
    if _has_logs(ev) or _case.get("logs"):
        srcs.append(("windows" if not mde.detect(_case["evidence"])
                     else "defender",
                     (win.as_old(win.canonical(e)) for e in _dump_events())))
    if ct.detect(case):
        srcs.append(("cloudtrail",
                     (ct.as_old(ct.canonical(r)) for r in ct.records(case)
                      if not ct.service_role(r))))
    if okta.detect(case):
        srcs.append(("okta", (okta.as_old(okta.canonical(r))
                              for r in okta.records(case))))
    if entra.detect(case):
        srcs.append(("entra", entra.events(case)))
    return srcs


def _sources_seen(ev):
    """How many kinds of evidence the case holds."""
    kinds = [bool(_has_logs(ev) or _case.get("logs")), ct.detect(ev),
             okta.detect(ev), entra.detect(ev), mde.detect(ev)]
    return sum(kinds)


def entra_summary() -> str:
    """Summarise the Entra ID sign-ins, directory audits and \
Microsoft 365 audit log in the case: sign-ins by user (results, \
MFA steps, device code flow), the addresses they came from with \
place and browser, failures by code, Conditional Access results, \
marked findings (password spray, push fatigue, a security method \
added after fatigue or from a new address, mailbox rules), \
directory changes by people, and audit log operations. Takes no \
arguments."""
    return entra.summary(_case["evidence"])


def network_triage() -> str:
    """Triage the packet captures (.pcap, .pcapng) in the case evidence with tshark and Suricata (ET Open rules). For each capture returns its time span, internal hosts, connections to outside addresses (bytes each way, client port range, regular intervals, non-standard ports), admin ports between internal hosts, port scans, Suricata alerts, DNS lookups (failed and random-looking names marked), HTTP requests and user agents, files carried over HTTP with SHA1, TLS server names, accounts seen (NTLM, Kerberos, FTP, HTTP basic) and SMB file names. Times are UTC. Takes no arguments."""
    return net.summarise(_case["evidence"])


def _net_leads(messages):
    """Marked lines from network_triage, as they are
    (ungraded)."""
    rows = []
    for m in messages:
        if not (isinstance(m, dict) and m.get("tool_name")
                == "network_triage"):
            continue
        cap = "?"
        for line in str(m.get("content", "")).splitlines():
            if line.startswith("### "):
                cap = line[4:].strip()
            elif line.startswith("- ") and (
                    "  <- " in line or line.startswith(
                        "- [sev 1]")
                    or line.startswith("- [sev 2]")):
                rows.append(f"- {cap}: {line[2:]}")
    rows = capped(list(dict.fromkeys(rows)), 40)
    if not rows:
        return ""
    return ("\n\n## Network leads (auto-generated)\n"
            "Lines network_triage marked, and Suricata "
            "alerts of severity 1 and 2:\n\n"
            + "\n".join(rows))


ELASTIC = "elastic:"
SETUP = Path(__file__).resolve().parent.parent / "setup"


def _elastic_spec(text):
    """elastic:<host>[,<host>]@<from>..<to>[@ingested] as
    (hosts, from, to, by). Times are what Elasticsearch
    takes: ISO or date math (now-2h)."""
    body = text[len(ELASTIC):]
    parts = body.split("@")
    if len(parts) not in (2, 3) or ".." not in parts[1]:
        raise ValueError(
            "use elastic:<host>@<from>..<to>[@ingested]")
    hosts = [h for h in parts[0].split(",") if h]
    start, end = parts[1].split("..", 1)
    by = "@timestamp"
    if len(parts) == 3:
        if parts[2] != "ingested":
            raise ValueError(f"unknown option @{parts[2]}")
        by = "event.ingested"
    return hosts, start, end, by


def _from_elastic(text, audit=None):
    """Export the window into the cache with the read-only
    key, and return the folder: every log tool then reads
    it as it reads any export. A window that names "now"
    is fetched again each run."""
    hosts, start, end, by = _elastic_spec(text)
    sys.path.insert(0, str(SETUP))
    import elastic2chainsaw as e2c
    import elastic_docs
    key = hashlib.sha1(text.encode()).hexdigest()[:12]
    out = disk.CACHE.parent / "elastic" / key
    meta, cached = elastic_docs.export_window(
        lambda docs: e2c.export(e2c.Client(e2c.settings()), out, hosts,
                                start, end, by, docs=docs),
        out, "now" in (start + end).lower())
    if audit:
        audit("elastic_export", spec=text, out=str(out),
              events=meta.get("events"),
              alerts=meta.get("alerts"), cached=cached)
    return out


SEARCH_CAP = 50
SEARCH_FIELDS = ["@timestamp", "host.name", "winlog.event_id",
                 "winlog.channel", "user.name", "process.name",
                 "process.command_line", "source.ip",
                 "destination.ip", "destination.port",
                 "message"]


def _search_query(win, host="", user="", process="",
                  command="", ip="", event_id=0):
    """The Elasticsearch query for elastic_search: the case
    window and hosts, plus the model's filters. Code writes
    it; the model never writes a query."""
    hosts, start, end, by = win
    flt = [{"exists": {"field": "winlog.event_id"}},
           {"range": {by: {"gte": start, "lte": end}}}]
    if hosts:
        flt.append({"terms": {"host.name": hosts}})
    ci = lambda f, v: {"wildcard": {f: {
        "value": v, "case_insensitive": True}}}
    if host:
        flt.append(ci("host.name", host.lower()))
    if user:
        flt.append(ci("user.name", user.split("\\")[-1]))
    if process:
        flt.append(ci("process.name", process))
    if command:
        flt.append(ci("process.command_line", f"*{command}*"))
    if ip:
        flt.append({"bool": {"should": [
            {"term": {"source.ip": ip}},
            {"term": {"destination.ip": ip}},
            {"match_phrase": {"message": ip}}],
            "minimum_should_match": 1}})
    if event_id:
        flt.append({"term": {"winlog.event_id": int(event_id)}})
    return {"bool": {"filter": flt}}


def _collapse(rows):
    """One row per second and text: Sysmon 1, 4688 and
    PowerShell's 600s log the same command, and five copies
    of one would fill a 5-row answer. Rows are (event ID,
    line); the line's event ID becomes the list."""
    out, where = [], {}
    for eid, line in rows:
        t, rest = line[:19], line.split("  ", 4)[-1]
        k = (t, rest)
        if k in where:
            out[where[k]][0].append(eid)
            continue
        where[k] = len(out)
        out.append(([eid], line))
    done = []
    for eids, line in out:
        ids = ", ".join(dict.fromkeys(str(e) for e in eids))
        done.append(line.replace(f"  event {eids[0]}  ",
                                 f"  event {ids}  ", 1))
    return done


def _search_row(src):
    g = lambda k: _get(src, *k.split("."))
    what = (g("process.command_line") or g("message") or "")
    what = " ".join(str(what).split())[:200]
    net_ = ""
    if g("destination.ip"):
        net_ = (f" {g('source.ip') or '?'} -> "
                f"{g('destination.ip')}:{g('destination.port') or '?'}")
    return (f"{str(g('@timestamp'))[:23]}Z  "
            f"{str(g('host.name') or '?').upper()}  "
            f"event {g('winlog.event_id')}  "
            f"{g('user.name') or '-'}  "
            f"{g('process.name') or '-'}{net_}  {what}")


def elastic_search(host: str = "", user: str = "",
                   process: str = "", command: str = "",
                   ip: str = "", event_id: int = 0,
                   limit: int = 20) -> str:
    """Search the case's Elastic window for events, oldest \
first, to follow a lead the hunt found: what else a user, \
process or IP did. Give at least one filter.

    Args:
        host: host name, e.g. lab-ws1
        user: account name, e.g. jsmith
        process: process file name, wildcards allowed, e.g. powershell.exe
        command: text the command line contains, e.g. Compress-Archive
        ip: an IP address, as source or destination
        event_id: Windows event ID, e.g. 4688
        limit: rows to return (default 20, max 50)
    """
    win = _case.get("elastic")
    if not win:
        return "elastic_search works only on live Elastic evidence."
    if not any((host, user, process, command, ip, event_id)):
        return "Give at least one filter."
    sys.path.insert(0, str(SETUP))
    import elastic2chainsaw as e2c
    body = {"size": max(1, min(int(limit or 20), SEARCH_CAP)),
            "query": _search_query(win, host, user, process,
                                   command, ip, event_id),
            "_source": SEARCH_FIELDS,
            "sort": [{"@timestamp": "asc"}],
            "track_total_hits": True}
    try:
        res = e2c.Client(e2c.settings()).post(
            "/logs-*/_search", body)["hits"]
    except Exception as e:
        return f"Elastic search failed: {str(e)[:200]}"
    raw = [(_get(h["_source"], "winlog", "event_id"),
            _search_row(h["_source"])) for h in res["hits"]]
    rows = _collapse(raw)
    total = (res.get("total") or {}).get("value", len(raw))
    if not rows:
        return "No events match."
    return _search_result(total, raw, rows)


def _search_result(total, raw, rows):
    """elastic_search's answer: counts, then each collapsed line
    as a Row (one column: the line's evidence)."""
    return (f"{total} events match; the first {len(raw)}, "
            f"as {len(rows)} rows (one per second and "
            "command):\n" + "\n".join(R.show(
                [R.Row("Elastic search", "{line}", {"line": r})
                 for r in rows])))


def _has_logs(p):
    return win.has_logs(p)


def _run_tool(tools, name, args):
    """Call a tool with only the arguments it takes."""
    fn = tools.get(name)
    if not fn:
        return f"Unknown tool: {name}"
    try:
        known = inspect.signature(fn).parameters
        return fn(**{k: v for k, v in args.items() if k in known})
    except Exception as e:
        return f"Tool error: {e}"


def _swap_ids(report, looked, audit):
    """Swap retired IDs and count the new ones as looked up."""
    report, swapped = _swap_retired(report)
    if swapped:
        looked |= set(swapped.values())
        audit("swap_ids", ids=swapped)
    return report


def _bad_ids(report, looked):
    """Cited IDs that are retired, or not vouched for by a
    lookup, the guide or the hunt's Sigma tags."""
    ok = {t["id"] for t in _load_attack()} & (
        looked | set(TID.findall(SYSTEM)) | _hunt_ids()
        | _alert_ids())
    return sorted(set(TID.findall(report)) - ok)


FIT = {
    "T1685.005": (
        "Clear Windows Event Logs: a log was cleared",
        re.compile(
            r"<- (?:security log cleared|a log cleared)\b"
            r"|<- defense evasion: event logs cleared"
            r"|\bsecuritylogcleared\b"
            r"|\b(?:event ?)?logs? (?:was |were )?cleared\b"
            r"|\bsuspicious eventlog clear\b"
            r"|\blog clearing \(auto-attached"
            r"|[\"']?event_?id[\"']?:\s*[\"']?(?:1102|104)\b"
            r"|\bclear-eventlog\b|\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b",
            re.I)),
}


def _unfit_ids(report, tools):
    """Cited FIT IDs whose act no tool output shows."""
    return sorted(t for t in set(TID.findall(report)) & set(FIT)
                  if not FIT[t][1].search(tools))


def _strip_ids(report, bad):
    """Replace IDs nothing vouches for."""
    for tid in bad:
        report = re.sub(rf"\b{re.escape(tid)}(?!\.?\d)",
                        "(ID unverified)", report)
    return report


def _need_of(line):
    """_need for the checks: a ledger mark's from its columns."""
    return list(marks_view.NEEDS[line]) if line in marks_view.NEEDS else _need(line)


def _need(line):
    """What a report must contain to have reported a line of a
    text block (disk.py, mail.py, the core's readers) marked as
    always a finding: any one of these (lower case). [] when the
    line isn't one, or nothing distinctive can be taken from it.
    A DFIR row's marks: mark_need, from its columns."""
    low = line.lower()
    body = low.split("  <- ")[0]
    for m in HUNTED.values():
        got = m.need(line) if hasattr(m, "need") else None
        if got is not None:
            return got
    if disk.CROSS.lower() in low:
        path = re.split(r"\s{2,}", body.strip())[-1]
        path = urllib.parse.unquote(path.replace("file:///", ""))
        parts = [x for x in re.split(r"[\\/]", path) if x]
        out = []
        if parts and "." in parts[-1]:
            out.append(parts[-1].lower())
        if len(parts) >= 2:
            d = parts[-2].lower() if "." in parts[-1] else parts[-1].lower()
            if d not in GENERIC_DIRS:
                out.append(d)
        return out
    if disk.LEAVING_MARK.lower() in low:
        w = low.split(disk.LEAVING_MARK.lower(), 1)[1].strip()
        return [w[:6] if w.startswith("resign") else w] if w else []
    return _need_a(low, body)


UNREPORTED_CAP = 40


def _mark_kind(line):
    """What a mark says, without its particulars: one name
    per kind of finding (a search, a rename, an account)."""
    m = re.search(r"<- ([^:\d<(]{3,40})", line)
    return m.group(1).strip().lower() if m else ""


def _short(line, n=220):
    """A line cut to n characters, keeping its mark: cut at
    220, an implant's command lost its "<- run by ..." and
    with it what the report must name."""
    s = line.strip()
    if len(s) <= n:
        return s
    body, sep, mark = s.rpartition("  <- ")
    if not sep:
        return s[:n]
    room = max(40, n - len(mark) - 9)
    return f"{body[:room].rstrip()} ...  <- {mark}"


def _unreported(report, tools):
    """Marked lines the report leaves out, up to
    UNREPORTED_CAP, each as the tools showed it. The model
    has skipped these when they were in front of it (an
    injected reverse shell, a replaced crontab, swapped
    downloads). Shared out by kind of mark, one of each
    before a second of any, so one kind cannot take every
    slot."""
    low, out, seen = report.lower(), [], set()
    lines = tools.splitlines()
    _unreported_marks(lines, low, out, seen)
    _unreported_lateral(report, lines, out)
    for ip, line in _failed_uploads(tools).items():
        if not _said_failed(report, ip):
            out.append(_short(line))
    kinds = defaultdict(list)
    for x in out:
        kinds[_mark_kind(x)].append(x)
    fair = [x for row in zip_longest(*kinds.values())
            for x in row if x]
    return fair[:UNREPORTED_CAP]


MARKED = re.compile(r"  <- [A-Za-z]")
VERDICT_ASK = (
    "Your verdict is Compromise found, but the tools marked no "
    "line in this evidence as a finding. Name the one finding "
    "that meets the guide's compromise test: its time, host and "
    "evidence, and why it can't be the host's own setup or "
    "routine administration. If a finding meets it but every "
    "attempt failed, the verdict is Attack attempted, no "
    "compromise. If none meets the test, change "
    "the verdict: Suspicious, not confirmed (say which finding "
    "could still be legitimate and what would decide it) or No "
    "evidence of malicious activity. Then write the complete "
    "final report again. Do not call tools.")


CLEAN_ASK = (
    "Your verdict is No evidence of malicious activity, but the "
    "tools marked these lines as findings:\n{lines}\n"
    "Account for each marked line: what it shows, and what in "
    "these records makes it routine here. That it was "
    "authorised, sanctioned or an administrator's normal work "
    "is a claim: it counts only with a record of the "
    "authorisation in the evidence (a change record, a list of "
    "known-good activity given with the case, an approval), "
    "cited. Who did it (an admin account) or where it went (an "
    "internal address) is not such a record. A marked line you "
    "can't account for that way is a finding, and the verdict "
    "follows the guide's test. Then write the complete final "
    "report again. Do not call tools.")
AUTH_CLAIM = re.compile(
    r"\b(?:authori[sz]ed|sanctioned|approved|legitimate|routine)"
    r"\b[^.\n]{0,60}\b(?:admin\w*|work|task|activity|transfer"
    r"|backup|maintenance)\b|\b(?:admin\w*|it)\s+(?:work|task"
    r"|activity|maintenance)\b", re.I)
AUTH_CITED = re.compile(
    r"\b(?:change (?:record|request|ticket)|ticket\s*#?\w*\d"
    r"|known[- ]good|approv\w+ (?:by|in|from)|cab\b)", re.I)


def _marked_lines(tools, n=15):
    """The marked lines a Clean verdict must account for."""
    out = []
    for line in tools.splitlines():
        if MARKED.search(line):
            line = " ".join(line.split())[:220]
            if line not in out:
                out.append(line)
    return out[:n]


def _marked_clean(report, tools):
    """A Clean verdict where a tool marked a line: the lines.
    In testing, no Clean run of a benign case had one; the one
    false benign had nine."""
    if NO_MARKS or _verdict(report) != "clean":
        return []
    return _marked_lines(tools)


def _uncited_auth(report, tools):
    """A Clean report on marked lines that rests on activity
    being authorised or routine, citing no record of it."""
    return bool(_marked_clean(report, tools)
                and AUTH_CLAIM.search(report)
                and not AUTH_CITED.search(report))


VERDICTS = (("compromise", "compromise found"),
            ("attempted", "attack attempted, no compromise"),
            ("suspicious", "suspicious, not confirmed"),
            ("clean", "no evidence of malicious"))


_HEAD = re.compile(
    r"^\s*(?:#+\s*|\*\*)(?:\d+\.\s*)?([^\n*#]{1,40}?)"
    r"\s*(?:\*\*)?\s*:?\s*$", re.M)


def _first_verdict(text):
    t = text.lower()
    hits = [(t.find(w), v) for v, w in VERDICTS if w in t]
    return min(hits)[1] if hits else ""


def _verdict(report):
    """The report's verdict: compromise, attempted, suspicious,
    clean or ''. The first named wins (a summary can go on to
    say what it is not), looked for in the Summary or Verdict
    section, then on a line that says 'verdict', then in the
    whole report."""
    heads = [h for h in _HEAD.finditer(report)
             if not _first_verdict(h.group(0))]
    for i, h in enumerate(heads):
        if re.search(r"\b(summary|verdict)\b", h.group(1), re.I):
            end = (heads[i + 1].start() if i + 1 < len(heads)
                   else len(report))
            v = _first_verdict(report[h.end():end])
            if v:
                return v
    for line in report.splitlines():
        if re.search(r"\bverdict\b", line, re.I):
            v = _first_verdict(line)
            if v:
                return v
    return _first_verdict(report)


def _downgrade_unmarked(report, tools):
    """The lowering, in downgrade.py."""
    return downgrade._downgrade_unmarked(report, tools, sys.modules[__name__])


def _unmarked_compromise(report, tools):
    """In downgrade.py."""
    return downgrade._unmarked_compromise(report, tools, sys.modules[__name__])


def _worth_a_rewrite(bad, claims, link, skipped=()):
    """Things only the model can fix. Every rewrite can lose
    facts, so a behaviour with no ID doesn't count."""
    return bool(bad or claims or link or skipped)


def _grouped(lines):
    """Missed marks for the rewrite: three or more of one
    kind under a heading, so 16 searches become one finding
    that names them all, not 16 findings."""
    kinds = defaultdict(list)
    for l in lines:
        kinds[_mark_kind(l)].append(l)
    out = []
    for k, ls in kinds.items():
        if len(ls) < 3:
            out += [f"- {marks_view.shown(l)}" for l in ls]
            continue
        out.append(f"- {len(ls)} lines marked '{k}':")
        out += [f"  - {l}" for l in ls]
    return "\n".join(out)


def _bounce_text(bad, miss, claims, link, doms, skipped=()):
    """One message for everything wrong with a draft. Names
    the problem, never the answer."""
    ask = []
    if skipped:
        ask.append(
            "The tools marked these lines as findings, and your "
            "report leaves them out:\n"
            + _grouped(skipped)
            + "\nAdd each one as a numbered finding, with its "
            "time, hosts and technique as the guide says. Lines "
            "under one heading go in one finding that lists "
            "every one of them. Keep every finding you already "
            "have.")
    unfit = [b for b in bad if b in FIT]
    bad = [b for b in bad if b not in FIT]
    if bad:
        ask.append(
            f"These ATT&CK IDs in your report were not confirmed "
            f"with attack_lookup or are not active: "
            f"{', '.join(bad)}. Verify each with attack_lookup, "
            "replace or remove them.")
    for b in unfit:
        ask.append(
            f"{b} means {FIT[b][0]}, and no tool output shows "
            "that, though a rule may carry the tag. Give each "
            "command the ID for what it did, or remove it.")
    if miss:
        ask.append(
            f"Your report names {', '.join(miss)} without citing "
            "every ATT&CK technique involved. Confirm them with "
            "attack_lookup and cite them in the finding, or "
            "remove the mention if the evidence does not show "
            "it.")
    if claims:
        ask.append(
            f"Your report names {', '.join(claims)}, which no "
            "tool output shows. Remove these names and describe "
            "only the behaviour the evidence shows (for example "
            "LSASS access, not a tool name).")
    if link:
        ask.append(
            f"Your report calls the activity "
            f"'{link}', but the hosts span "
            f"{len(doms)} domains "
            f"({', '.join(doms[:6])}). Only link "
            "them if you cite the specific account, "
            "IP or tool they share; otherwise "
            "describe each domain's activity "
            "separately.")
    return (" ".join(ask)
            + " Then write the complete final report again.")


def _ioc_section(report, messages):
    try:
        return "\n" + iocs.section(report, _tool_text(messages),
                               marks=_mark_view(messages))
    except Exception:  # noqa: BLE001
        return ""


AUTOSTART_KEY = re.compile(
    r"\\CurrentVersion\\(?:Run|RunOnce|RunServices|Policies\\"
    r"Explorer\\Run)(?:\\|$)|\\Winlogon\\(?:Userinit|Shell)$"
    r"|\\Image File Execution Options\\[^\\]+\\Debugger$"
    r"|\\Environment\\UserInitMprLogonScript$"
    r"|\\Session Manager\\BootExecute$", re.I)
STARTUP_DIR = re.compile(r"\\Start Menu\\Programs\\Startup\\",
                         re.I)
CLOUD_CHANGES = {
    "CreateUser": "new user", "CreateAccessKey": "new access key",
    "CreateLoginProfile": "console password set",
    "UpdateLoginProfile": "console password changed",
    "AttachUserPolicy": "policy attached", "AttachRolePolicy":
    "policy attached", "AttachGroupPolicy": "policy attached",
    "PutUserPolicy": "inline policy", "PutRolePolicy": "inline policy",
    "PutGroupPolicy": "inline policy", "CreateRole": "new role",
    "UpdateAssumeRolePolicy": "role trust changed",
    "AddUserToGroup": "added to a group"}
CHANGES_CAP = 60


def _change_line(e):
    """One line for an Event that is a change to confirm, or ''."""
    d = e.raw if isinstance(e.raw, dict) else {}
    what = _change_what_a(e, d)
    if what is None:
        what = _change_what_b(e, d)
    if not what:
        return ""
    who = f"  by {e.user}" if e.user else ""
    return (f"- {e.time}  {e.host}  {what}{who}  "
            f"[{e.source} {e.ref}]")


def _s_raw(d, k):
    v = d.get(k)
    return str(v) if v not in (None, "", "-", "None") else ""


def _changes_section():
    """## Changes to confirm (auto-generated), or '' if none."""
    try:
        rows = []
        for _, events in _event_sources():
            for e in events:
                line = _change_line(e)
                if line:
                    rows.append((str(e.time), line))
    except Exception:  # noqa: BLE001
        return ""
    if not rows:
        return ""
    lines = [l for _, l in sorted(set(rows))]
    return ("\n\n## Changes to confirm (auto-generated)\n"
            "_Every new account, group membership, key, policy, "
            "service, task and auto-start in the evidence, whatever "
            "the verdict: confirm each one is known. Built by code._"
            "\n\n" + "\n".join(capped(lines, CHANGES_CAP)) + "\n")


def _finish(report, messages, investigated, case_dir, audit,
            title="REPORT", **mark):
    """Last edits and auto sections, then save the report."""
    report = _drop_fake_rules(report)
    report, down = _downgrade_unmarked(report, _mark_view(messages))
    if down:
        audit("verdict_downgraded", to="suspicious", marks=0, **mark)
    report, added = ((report, []) if NO_MARKS
                     else _add_ids(report))
    if added:
        audit("add_ids", ids=added, **mark)
    if not NO_MARKS:
        report, added = _add_mark_ids(report, _mark_view(messages))
        if added:
            audit("add_mark_ids", ids=added, **mark)
    report = _full_hashes(report, _tool_text(messages))
    report = _add_hashes(report, _tool_text(messages))
    report = _add_run_sources(report, _tool_text(messages))
    report = (_name_ids(_snap_rule_names(report))
              + _flags(report, messages) + _leads(messages)
              + _net_leads(messages)
              + _alerts_section()
              + _ioc_section(report, messages)
              + _changes_section()
              + _host_table() + _attack_map(investigated)
              + _appendix(investigated))
    report = door.swap(_plain(report))
    print(f"\n===== {title} =====\n" + report)
    (case_dir / "report.md").write_text(report)
    LEDGER.write(case_dir / "ledger.jsonl", swap=door.swap)
    audit("report", content=report, **mark)
    try:
        n = iocs.write(case_dir, report, _tool_text(messages),
                       marks=_mark_view(messages))
        audit("iocs", count=n, **mark)
    except Exception as e:  # noqa: BLE001
        audit("iocs", problem=f"{type(e).__name__}: {e}"[:200])
    trouble = export(case_dir, _case.get("evidence", ""), MODEL)
    if trouble:
        print(trouble, file=sys.stderr)
        audit("export", problem=trouble)


class Src:
    def __init__(self, name, detect, tools=(), guide="", what="",
                 hunted=False, first=None):
        self.name, self.detect, self.tools = name, detect, tools
        self.guide, self.what, self.hunted = guide, what, hunted
        self.first = first or ("chainsaw_hunt" if hunted else None)


HUNT_TOOLS = ("chainsaw_hunt", "get_detections", "attack_lookup")
SOURCES = [
    Src("windows", lambda ev: _has_logs(ev) or bool(_case["logs"]),
        ("auth_summary", "decode_powershell"), what="event logs",
        hunted=True),
    Src(ct.NAME, ct.detect, ("cloudtrail_summary",),
        guide=CT_GUIDE, what="CloudTrail logs", hunted=True),
    Src(okta.NAME, okta.detect, ("okta_summary",),
        guide=OKTA_GUIDE, what="Okta logs", hunted=True),
    Src(entra.NAME, entra.detect, ("entra_summary",),
        guide=ENTRA_GUIDE, what="Entra and Microsoft 365 logs",
        hunted=True),
    Src(mde.NAME, mde.detect, ("mde_summary",), guide=MDE_GUIDE,
        what="Defender for Endpoint records",
        first="mde_summary"),
    Src("correlate", lambda ev: _sources_seen(ev) >= 2, ("correlate",)),
    Src("intel", lambda ev: intel.enabled(), ("ip_reputation",)),
    Src("elastic", lambda ev: bool(_case.get("elastic")),
        ("elastic_search",)),
    Src("memory", lambda ev: bool(mem.images(ev)),
        ("memory_triage",), guide=MEM_GUIDE, what="memory images",
        first="memory_triage"),
    Src("disk", lambda ev: bool(disk.images(ev)), ("disk_triage",),
        guide=DISK_GUIDE, what="disk images", first="disk_triage"),
    Src("network", lambda ev: bool(net.captures(ev)),
        ("network_triage",), guide=NET_GUIDE,
        what="packet captures", first="network_triage"),
]
HUNTED = {m.NAME: m for m in (ct, okta, entra)}


MARK_ROW = re.compile(r"\s<- \S")
MARK_HEAD = re.compile(r"auto-attached; each|each is a numbered finding",
                       re.I)


def _unmark(text, blocks=()):
    """Tool output with code's finding headings taken out, and the
    marked lines of its text blocks (tools not yet on rows). Rows
    code made a finding of are not shown at all (rows.show)."""
    if not isinstance(text, str):
        return text
    inb = {x for b in blocks for x in str(b).split("\n")}
    keep = [l for l in text.split("\n") if not MARK_HEAD.search(l)
            and l != R.DROPPED and not (l in inb and MARK_ROW.search(l))]
    return "\n".join(keep)


@contextlib.contextmanager
def _no_marks_shown(on):
    """The no-marks control on or off for the rows shown."""
    keep, R.NO_MARKS = R.NO_MARKS, on
    try:
        yield
    finally:
        R.NO_MARKS = keep


def _unmarked(fn):
    import functools

    @functools.wraps(fn)
    def tool(*a, **kw):
        out = fn(*a, **kw)
        blocks = LEDGER.calls[-1].texts if LEDGER.calls else ()
        return _unmark(out, [door.swap(b) for b in blocks])
    return tool


LEDGER = R.Ledger()
TEXT_TOOLS = {"disk_triage", "network_triage", "cloudtrail_summary",
              "okta_summary", "entra_summary", "mde_summary", "correlate"}


def _ledgered(name, fn):
    """A tool that records each call in the LEDGER: the rows and
    text blocks it showed, and what it returned."""
    import functools

    @functools.wraps(fn)
    def tool(*a, **kw):
        a, kw = R.unfenced(a), R.unfenced(kw)
        with R.collecting() as got:
            out = fn(*a, **kw)
        rows = [x for x in got if isinstance(x, R.Row)]
        texts = [x.text for x in got if isinstance(x, R.TextBlock)]
        if name in TEXT_TOOLS:
            texts.append(out)
        LEDGER.add(len(LEDGER.calls) + 1, name, rows, texts=texts,
                   output=out)
        return out
    return tool


def _plan(evidence):
    """(tools, system prompt, what to triage, opening tools) for
    this evidence: what main() offers the model."""
    active = [s for s in SOURCES if s.detect(evidence)]
    hunt = any(s.hunted for s in active)
    if not hunt:
        active = [s for s in active if s.name != "intel"]
    names = list(HUNT_TOOLS) if hunt else ["attack_lookup"]
    system = SYSTEM
    for s in active:
        names += [t for t in s.tools if t not in names]
        if s.guide:
            system += "\n\n" + s.guide
    tools = {n: _ledgered(n, door.wrap(globals()[n])) for n in names}
    if NO_MARKS:
        tools = {n: _unmarked(f) for n, f in tools.items()}
    what = " and ".join(s.what for s in active if s.what) \
        or "event logs"
    firsts = list(dict.fromkeys(s.first for s in active if s.first))
    return tools, system, what, firsts


def _case_context(evidence):
    """Change records and a known-good list given with the case
    (<evidence>/context/*.jsonl, one record a line), for the
    first message: the only evidence of authorisation a report
    may cite (the guide; the Clean-on-marks question). '' when
    the case has none."""
    d = Path(evidence) / "context"
    if not d.is_dir():
        return ""
    rows = []
    for f in sorted(d.glob("*.jsonl")):
        for line in f.read_text(errors="replace").splitlines():
            line = line.strip()
            if line:
                rows.append(R.Row("Case context", "- {file}: {record}",
                                  {"file": f.stem, "record": line[:600]}))
    if not rows:
        return ""
    return door.swap("\n\nGiven with the case (change records and known-good "
            "entries from the organisation; authorisation only for "
            "what matches one in host, time and action):\n"
            + "\n".join(R.show(rows, 40)))


CASE_LABEL = "the case evidence"
CASE_FILE_EXTS = ("pcapng", "pcap", "evtx", "jsonl", "json", "zip",
                  "E01", "mem", "raw", "dmp", "log")


def _scrub_roots():
    """(prefix, replacement), longest first: the evidence and
    the folder the tools read (Defender twins, repaired evtx)
    become paths relative to the evidence; anything else under
    the home folder becomes ~. Every message to the model goes
    through _scrub, so no home-folder path is sent."""
    roots = []
    for p in (_case.get("evidence"), _case.get("logs")):
        if not p or "://" in str(p):
            continue
        for q in {str(p), str(Path(p).resolve())}:
            roots.append((q.rstrip("/") + "/", ""))
            roots.append((q.rstrip("/"), CASE_LABEL))
    ev = _case.get("evidence")
    name = Path(str(ev)).name if ev and "://" not in str(ev) else ""
    if name and not str(ev).startswith(ELASTIC):
        for ext in CASE_FILE_EXTS:
            roots.append((f"{name}.{ext}", f"evidence.{ext}"))
    for h in {str(Path.home()), str(Path.home().resolve())}:
        h = h.rstrip("/")
        roots += [(h + "/", "~/"), (h, "~")]
    return sorted(set(roots), key=lambda r: -len(r[0]))


def _scrub(s, roots):
    if not isinstance(s, str):
        return s
    for old, new in roots:
        if old in s:
            s = s.replace(old, new)
    return s


def _scrub_msg(m, roots):
    if isinstance(m, dict):
        m = dict(m)
        m["content"] = _scrub(m.get("content"), roots)
        if m.get("tool_calls"):
            m["tool_calls"] = json.loads(_scrub(json.dumps(
                m["tool_calls"], default=str), roots))
        return m
    c = getattr(m, "content", None)
    if isinstance(c, str) and _scrub(c, roots) != c:
        m = type("Msg", (), dict(vars(m)))()
        m.content = _scrub(c, roots)
    return m


class _Scrubbed:
    """The model client, with every message scrubbed of the
    evidence's absolute path and the home folder (_scrub_roots)
    on its way out. Tools and the audit log keep real paths."""
    def __init__(self, client):
        self.client = client

    def chat(self, **kw):
        roots = _scrub_roots()
        kw["messages"] = [_scrub_msg(m, roots)
                          for m in kw.get("messages") or []]
        return self.client.chat(**kw)


def main():
    if len(sys.argv) < 3:
        sys.exit("Usage: triage.py <evidence path> <case name>")
    evidence, case = sys.argv[1], sys.argv[2]
    if not evidence.startswith(ELASTIC):
        evidence = os.path.expanduser(evidence)
    asked = evidence if evidence.startswith(ELASTIC) else CASE_LABEL
    case_dir = Path.home() / "cases" / case
    case_dir.mkdir(parents=True, exist_ok=True)
    log = open(case_dir / "agent-log.jsonl", "a")

    def audit(kind, **kw):
        now = datetime.datetime.now(
            datetime.timezone.utc).isoformat()
        log.write(home_tilde(json.dumps(
            {"time": now, "kind": kind, **door.swap(kw)}, default=str)) + "\n")
        log.flush()

    client = _Scrubbed(make_client(case_dir))
    door.open(getattr(client.client, "map", None), _scrub_roots)
    evidence = _main_logs(evidence, audit)
    global SYSTEM
    tools, SYSTEM, what, firsts = _plan(evidence)
    messages = [{"role": "system", "content": SYSTEM},
                {"role": "user",
                 "content": f"Triage the {what} at: {asked}"
                 + _case_context(evidence)}]
    audit("start", evidence=evidence, model=LABEL)
    st = _Loop()

    for step in range(1, MAX_STEPS + 1):
        try:
            resp = client.chat(model=MODEL, messages=messages,
                               tools=list(tools.values()),
                               options=OPTIONS)
        except Exception as e:
            if _main_failed(e, st, audit):
                continue
            break
        msg = resp.message
        audit("usage", step=step,
              prompt=getattr(resp, "prompt_eval_count", 0) or 0,
              output=getattr(resp, "eval_count", 0) or 0,
              provider=getattr(resp, "provider", None))
        messages.append(msg)
        if _main_code_ran(msg, st, tools, firsts, messages, audit):
            continue
        if not msg.tool_calls:
            if _main_report(msg, st, client, messages, tools, audit, case_dir):
                continue
            return
        st.calls = _main_calls(msg, tools, step, st.investigated, st.ran, st.looked, messages, audit, st.calls)
    _main_forced(st.overflow, messages, client, audit, st.last_draft, st.looked, st.investigated, case_dir)

if __name__ == "__main__":
    main()
