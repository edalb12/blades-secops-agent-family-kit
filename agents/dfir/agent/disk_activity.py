"""User activity on a disk: web searches, shellbags, USB and network
drives, Windows activities and SRUM. disk.py imports every name back.
"""
import datetime
import json
import re
import urllib.parse
from disk_usn import _user
from disk_util import _base
from disk_util import _dt
from disk_util import _ts
from secops_agent_core.cuts import left_out

_T = None
SHELLS = ("cmd.exe", "powershell.exe", "pwsh.exe")
STAGED_MARK = ("<- same hour a staged archive was deleted: "
               "exfiltration lead, SRUM does not show what "
               "was sent")


SEARCH_MARK = "<- search on taking data or hiding it"
SEARCH_LEAD = re.compile(
    r"leak|confidential|secret|intellectual property"
    r"|\btheft\b|steal|exfil|\bdlp\b|forensic|investigat"
    r"|event log|artifact|artefact|delet|wip(e|ing)\b"
    r"|eraser|ccleaner|cleaner|recover|\bburn|\bcd-r\b"
    r"|external device|checkpoint|cloud storage"
    r"|google drive|icloud|dropbox|onedrive"
    r"|file sharing|tether", re.I)


BURN_MARK = "<- disc burning folder opened"


def _shellbags(sb, impact=None):
    """One row per folder and time; CD burn views marked,
    and folders browsed just before ransom notes."""
    rows = list(dict.fromkeys(
        (_ts(t.isoformat()), _user(r), str(r.get("path")),
         _near_impact(t, impact))
        for t, r in sb))
    out = [f"\n-- Shellbags: folders browsed "
           f"({len(rows)}; time = key last written)"]
    for ts, who, path, near in rows:
        mark = (f"  {BURN_MARK}"
                if "<cdburn>" in path.lower() else
                f"  {IMPACT_MARK}" if near else "")
        out.append(f"   {ts}  {who}  {path}{mark}")
    return out


def _search_term(url):
    """The search in a search engine's URL, or None."""
    try:
        u = urllib.parse.urlsplit(str(url or ""))
        q = urllib.parse.parse_qs(u.query)
    except ValueError:
        return None
    host = u.netloc.lower()
    if not re.search(r"(^|\.)(google|bing|yahoo|duckduckgo"
                     r"|baidu|ask)\.", host):
        return None
    try:
        frag = urllib.parse.parse_qs(u.fragment)
    except ValueError:
        frag = {}
    for params in (frag, q):
        for key in ("q", "p", "query", "wd"):
            if params.get(key) and params[key][0].strip():
                return params[key][0].strip()
    return None


def _searches(rows):
    """Search terms from browser history, earliest first."""
    seen = {}
    for r in rows:
        term = _search_term(r.get("url"))
        t = _dt(r.get("ts"))
        if not term or not t:
            continue
        who = _user(r, r.get("source"))
        key = (who, term.lower())
        if key not in seen or t < seen[key][0]:
            seen[key] = (t, who, term)
    rows = sorted(seen.values(), key=lambda x: x[0])
    if not rows:
        return []
    marked = [x for x in rows if SEARCH_LEAD.search(x[2])]
    other = [x for x in rows if x not in marked]
    keep = sorted((marked + other)[:_T.SEARCH_CAP],
                  key=lambda x: x[0])
    cut = len(rows) - len(keep)
    note = f"; {cut} ordinary ones left out" if cut else ""
    out = [f"\n-- Web searches ({len(rows)}; terms from "
           f"browser history, whole history{note})"]
    for t, who, term in keep:
        mark = (f"  {SEARCH_MARK}"
                if SEARCH_LEAD.search(term) else "")
        out.append(f"   {_ts(t.isoformat())}  {who}  "
                   f"{term}{mark}")
    return out


def _usb(rows):
    """Storage devices connected, one row per serial."""
    by = {}
    for r in rows:
        key = str(r.get("serial") or "?").split("&")[0]
        hit = by.setdefault(key, dict(r, serial=key))
        for f, pick in (("first_insert", min),
                        ("last_insert", max),
                        ("last_removal", max)):
            vals = [v for v in (hit.get(f), r.get(f)) if v]
            hit[f] = pick(vals) if vals else None
        for f in ("volumes", "mounts", "users"):
            hit[f] = sorted(set(hit.get(f) or [])
                            | set(r.get(f) or []))
    if not by:
        return []
    out = [f"\n-- USB storage devices ever connected "
           f"({len(by)}, whole history)"]
    for k, r in sorted(by.items(),
                       key=lambda x: str(x[1]["first_insert"])):
        names = " ".join(str(r.get(f) or "")
                         for f in ("vendor", "product"))
        row = f"   serial {k}  {names.strip()}"
        for label, f in (("first", "first_insert"),
                         ("last", "last_insert"),
                         ("removed", "last_removal")):
            if r.get(f):
                row += f"  {label} {_ts(r[f])}"
        for f in ("volumes", "mounts", "users"):
            if r.get(f):
                row += f"  {f} {r[f]}"
        out.append(row)
    return out


def _net_drives(rows):
    """Network shares a user mapped to a drive letter."""
    seen = {}
    for r in rows:
        who = _user(r, r.get("regf_hive_path"))
        seen.setdefault((who, str(r.get("value"))), r)
    if not seen:
        return []
    out = [f"\n-- Mapped network drives ({len(seen)}; time = "
           "key last written)"]
    for (who, share), r in sorted(seen.items()):
        out.append(f"   {_ts(r.get('regf_mtime'))}  {who}  "
                   f"{share}")
    return out


def _near_impact(t, impact):
    return bool(impact and t and impact - datetime.timedelta(
        minutes=10) <= t <= impact)
IMPACT_MARK = "<- in the 10 minutes before the ransom notes"


def _app(r):
    """Short app name from an ActivitiesCache app_id."""
    try:
        apps = json.loads(r.get("app_id") or "[]")
    except json.JSONDecodeError:
        return "?"
    a = next((x.get("application") for x in apps
              if x.get("application")), "?")
    return a.split("\\")[-1]


def _payload(r):
    """Type 5 payload: JSON text, or {} if binary."""
    p = r.get("payload")
    if not isinstance(p, str) or not p.startswith("{"):
        return {}
    try:
        return json.loads(p)
    except json.JSONDecodeError:
        return {}


def _activities(img, notes, lo, hi):
    """Windows Timeline (ActivitiesCache) in the window:
    what a user opened (type 5) and how often they
    pasted into each app (type 16)."""
    opened, pastes = [], {}
    for r in _T._try(img, "activitiescache", notes):
        t = _dt(r.get("start_time"))
        if not t or not lo <= t <= hi:
            continue
        kind = r.get("activity_type")
        user, app = _user(r), _app(r)
        if kind == 5:
            p = _payload(r)
            name = p.get("appDisplayName") or app
            what = p.get("displayText") or ""
            if what == name:
                what = ""
            if what.lower().startswith("directory listing"):
                what += "  <- plain web server"
            if "sechealthui" in app.lower():
                what = (what + "  <- Windows "
                        "Security opened").strip()
            opened.append((t, user, name, what))
        elif kind == 16:
            a, b, n = pastes.get((user, app), (t, t, 0))
            pastes[(user, app)] = (min(a, t), max(b, t),
                                   n + 1)
    lines = [f"\n-- Timeline: apps and files opened "
             f"({len(opened)}; ActivitiesCache, start time)"]
    for t, user, name, what in sorted(opened)[:_T.CAP]:
        lines.append(f"   {_ts(t.isoformat())}  {user}  "
                     f"{name}  {what}".rstrip())
    _cut = left_out(min(_T.CAP, len(opened)), len(opened))
    if _cut:
        lines.append(_cut)
    n = sum(v[2] for v in pastes.values())
    lines.append(f"\n-- Timeline: copy/paste ({n}; "
                 "ActivitiesCache, content not kept)")
    for (user, app), (a, b, k) in sorted(
            pastes.items(), key=lambda x: x[1][0]):
        shell = app.lower() in SHELLS
        tag = "  <- commands pasted" if shell else ""
        lines.append(f"   {_ts(a.isoformat())} to "
                     f"{_ts(b.isoformat())}  {user}  "
                     f"{k} x into {app}{tag}")
    return lines


def _same_hour(end, staged):
    """Was an archive deleted in the hour ending at end?"""
    end = _dt(end)
    if not end:
        return False
    end = end.replace(tzinfo=None)
    hour = datetime.timedelta(hours=1)
    return any(end - hour < t.replace(tzinfo=None) <= end
               for t in staged)


def _srum(img, notes, names, staged=()):
    """SRUM network use per flagged binary, per hour."""
    if not names:
        return []
    rows = []
    for r in _T._try(img, "sru.network_data", notes):
        app = _base(r.get("app"))
        if app in names:
            rows.append(r)
    rows.sort(key=lambda r: str(r.get("ts")))
    lines = [f"\n-- Network use by flagged binaries (SRUM, "
             f"{len(rows)} hourly rows; ts = end of the hour)"]
    for r in rows[:_T.CAP]:
        sent = int(r.get("bytes_sent") or 0)
        lines.append(
            f"   {_ts(r.get('ts'))}  {_base(r.get('app'))}  "
            f"sent {sent:,} B  "
            f"received {int(r.get('bytes_recvd') or 0):,} B  "
            f"(user {r.get('user')})"
            + (f"  {STAGED_MARK}" if sent
               and _same_hour(r.get("ts"), staged) else ""))
    _cut = left_out(min(_T.CAP, len(rows)), len(rows))
    if _cut:
        lines.append(_cut)
    return lines
