"""Tier 2, user activity around the first Tier 1 indicator. disk.py
imports every name back.
"""
import datetime
import os
import re
import urllib.parse
from disk_activity import IMPACT_MARK
from disk_activity import _activities
from disk_activity import _near_impact
from disk_activity import _searches
from disk_activity import _shellbags
from disk_activity import _srum
from disk_usn import ARCHIVE
from disk_usn import _tool_mark
from disk_usn import _user
from disk_usn import _usn
from disk_util import _dt
from disk_util import _norm
from disk_util import _ts
from secops_agent_core.cuts import left_out

_T = None
WINDOW = datetime.timedelta(hours=int(
    os.environ.get("DFIR_DISK_WINDOW_H", "2")))

RDP = re.compile(r"mstsc|remotedesktop", re.I)


def _cross(user, target):
    """Mark a file in another user's profile."""
    m = re.search(r"[\\/]users[\\/]([^\\/]+)[\\/]",
                  str(target or ""), re.I)
    if not m or not user or user == "?":
        return ""
    owner = m.group(1).lower()
    if owner == user.lower() or owner in _T.NOT_USERS:
        return ""
    return f"  {CROSS}"


def _file_key(target):
    """One spelling of a path, from a URL or a Windows path."""
    p = urllib.parse.unquote(str(target or ""))
    p = re.sub(r"^file:/+", "", p, flags=re.I)
    return p.replace("/", "\\").rstrip("\\").lower()


def _arc(p):
    return "  <- archive" if ARCHIVE.search(
        str(p or "").rstrip("/\\")) else ""

NOISE = ("microsoft.com", "msn.com", "live.com",
         "bing.com", "office.com", "windows.com",
         "skype.com", "msftconnecttest.com")
RAW_IP = re.compile(
    r"^[a-z]+://(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?[/?]?",
    re.I)


NEAR_MARK = "<- downloaded near the first indicator"
ZONES = {"0": "local", "1": "intranet", "2": "trusted",
         "3": "internet", "4": "restricted"}
CROSS = "<- another user's file"
LEAVING_MARK = "<- the user may be leaving:"
LEAVING = re.compile(
    r"resign(?:ation|ed|ing)?|r[ée]sum[ée]|curriculum[ _-]?vitae|\bcv\b|"
    r"job[ _-]?offer|offer[ _-]?letter|notice[ _-]?of[ _-]?"
    r"(?:termination|resignation|leaving)|exit[ _-]?interview|"
    r"two[ _-]?weeks?[ _-]?notice", re.I)


def _account(url):
    """A sign-in address named in a URL, as a row mark."""
    m = re.search(r"[?&]Email=([^&#]+)", str(url), re.I)
    who = urllib.parse.unquote(m.group(1)) if m else ""
    if "@" not in who:
        return ""
    return f"  <- account named in URL: {who}"


CLEAN_MARK = "<- within an hour of a cleanup step"


def _near_cleanup(t, cleanup):
    """Within an hour either side of a cleanup step: what
    else the user did around it (for example Word and the XPS
    viewer opened minutes after the bin was emptied)."""
    hour = datetime.timedelta(hours=1)
    return bool(t and any(abs(t - c) <= hour
                          for c in cleanup or ()))


def _t2_downloads(img, notes, ip_of):
    """_tier2's Browser downloads section."""
    lines = []
    dl = _T._try(img, "browser.downloads", notes)
    lines.append(f"\n-- Browser downloads ({len(dl)})")
    for r in sorted(dl, key=lambda r: str(
            r.get("ts_end") or r.get("ts_start") or "")):
        url = r.get("url") or ""
        mark = "  <- raw IP" if ip_of(url) else ""
        t = r.get("ts_end") or r.get("ts_start")
        lines.append(f"   {_ts(t)}  {_user(r)}  "
                     f"{url} -> {r.get('path')}  "
                     f"[{r.get('browser')}]{mark}")
    return lines


def _t2_motw(img, notes, ip_of, lo, hi):
    """_tier2's Mark of the Web section."""
    lines = []
    mw = [dict(r, path=re.sub(r"^c:(?![\\/])", r"c:\\",
                              r.get("path") or ""))
          for r in _T._motw(img, notes)
          if r.get("host") or r.get("ref")]
    lines.append(f"\n-- Downloads marked by Windows "
                 f"(Zone.Identifier in $MFT, {len(mw)}; "
                 "time = file created)")
    for r in sorted(mw, key=lambda r: r.get("born") or "")[-40:]:
        url = r.get("host") or ""
        mark = "  <- raw IP" if ip_of(url) else ""
        born = _dt(r.get("born"))
        if lo and born and lo <= born <= hi:
            mark += f"  {NEAR_MARK}"
        ref = f"  from page {r['ref']}" if r.get("ref") else ""
        zone = ZONES.get(r.get("zone"), r.get("zone"))
        lines.append(f"   {_ts(r.get('born'))}  "
                     f"{_user(r, r.get('path'))}  {url or '?'}"
                     f" -> {r.get('path')}{ref}  "
                     f"[zone {zone}]{mark}")
    return lines


def _t2_history(img, notes, near, cross, ip_of):
    """_tier2's browser history sections: searches, files opened, web visits."""
    lines = []
    whole = _T._try(img, "browser.history", notes)
    lines += _searches(whole)
    hist = near(whole, "ts")
    files, web, dup = [], [], set()
    for t, r in hist:
        url = r.get("url") or ""
        if (t, url) in dup:
            continue
        dup.add((t, url))
        if url.lower().startswith("file:"):
            files.append((t, r))
        elif not any(n in url.lower() for n in NOISE):
            web.append((t, r))
    lines.append(f"\n-- Files opened (browser history "
                 f"file:// entries, {len(files)})")
    for t, r in files:
        who = _user(r, r.get("source"))
        lines.append(f"   {_ts(t.isoformat())}  {who}  "
                     f"{r.get('url')}{_arc(r.get('url'))}"
                     f"{cross(who, r.get('url'))}")
    lines.append(f"\n-- Web visits ({len(web)}, Microsoft"
                 " first-run pages left out)")
    for t, r in web:
        url = r.get("url") or ""
        mark = "  <- raw IP" if ip_of(url) else ""
        mark += _account(url)
        lines.append(f"   {_ts(t.isoformat())}  "
                     f"{_user(r, r.get('source'))}  "
                     f"{url}{mark}")
    return lines


def _t2_recent(img, notes, near, cross):
    """_tier2's Recent files section."""
    lines = []
    lnk = [r for r in _T._try(img, "lnk", notes)
           if "\\recent\\" in _norm(r.get("lnk_path"))]
    rec = near(lnk, "lnk_mtime")
    lines.append(f"\n-- Recent files (LNK in Recent, "
                 f"{len(rec)} of {len(lnk)}; time = "
                 "LNK last written, about last open)")
    for t, r in rec:
        tgt = (r.get("lnk_full_path")
               or r.get("local_base_path")
               or r.get("lnk_name"))
        who = _user(r, r.get("lnk_path"))
        lines.append(f"   {_ts(t.isoformat())}  {who}  "
                     f"{tgt}{_arc(tgt)}{cross(who, tgt)}")
    return lines


def _t2_jumplists(img, notes, near, cross, ev):
    """_tier2's Jump lists section (RDP rows into ev)."""
    lines = []
    jl = near(_T._try(img, "jumplist", notes), "lnk_mtime")
    seen = set()
    rows = []
    for t, r in jl:
        k = (r.get("application_name"),
             r.get("lnk_full_path"))
        if k in seen or not k[1]:
            continue
        seen.add(k)
        rows.append((t, r))
    lines.append(f"\n-- Jump lists ({len(rows)}; time = "
                 "jump list file last written)")
    for t, r in rows:
        who = _user(r, r.get("lnk_path"))
        lines.append(f"   {_ts(t.isoformat())}  {who}  "
                     f"{r.get('application_name')}: "
                     f"{r.get('lnk_full_path')}"
                     f"{cross(who, r.get('lnk_full_path'))}")
        if RDP.search(str(r.get("lnk_full_path"))):
            ev["rdp"].append(
                (t, _user(r, r.get("lnk_path")), "jump list"))
    return lines


def _t2_userassist(img, notes, near, ev, impact, cleanup):
    """_tier2's UserAssist section (RDP rows into ev)."""
    lines = []
    ua = [r for r in _T._try(img, "userassist", notes)
          if (r.get("number_of_executions") or 0) > 0]
    ua = near(ua, "ts")
    lines.append(f"\n-- UserAssist: programs started "
                 f"from the GUI ({len(ua)}; time = last run)")
    for t, r in ua:
        lines.append(f"   {_ts(t.isoformat())}  "
                     f"{_user(r)}  {r.get('path')}  "
                     f"x{r.get('number_of_executions')}"
                     + (f"  {IMPACT_MARK}"
                        if _near_impact(t, impact) else
                        _tool_mark(r.get("path"))
                        or (f"  {CLEAN_MARK}"
                            if _near_cleanup(t, cleanup)
                            else "")))
        if RDP.search(str(r.get("path"))):
            ev["rdp"].append((t, _user(r), "UserAssist"))
    return lines


def _t2_profiles(img, notes, lo, hi, ev):
    """_tier2's Profiles created section (profiles into ev)."""
    lines = []
    prof = sorted(_T._profiles(img, notes),
                  key=lambda p: p["born"])
    lines.append(f"\n-- Profiles created ({len(prof)}; "
                 "NTUSER.DAT birth time = the account's "
                 "first interactive logon on this host)")
    for p in prof:
        t = _dt(p["born"])
        mark = ("  <- in window" if t and lo
                and lo <= t <= hi else "")
        lines.append(f"   {_ts(p['born'])}  "
                     f"{p['user']}{mark}")
        if t:
            ev["profiles"].append((t, p["user"]))
    return lines


def _t2_recyclebin(img, notes):
    """_tier2's Recycle bin section."""
    lines = []
    rb = _T._try(img, "recyclebin", notes)
    lines.append(f"\n-- Recycle bin ({len(rb)})")
    for r in rb[:_T.CAP]:
        p = (r.get("deleted_path") or r.get("path")
             or r.get("filename"))
        lines.append(f"   {_ts(r.get('ts'))}  "
                     f"{_user(r, str(r.get('path')))}  {p}")
    _cut = left_out(min(_T.CAP, len(rb)), len(rb))
    if _cut:
        lines.append(_cut)
    return lines


def _tier2(img, notes, anchor, names=(), impact=None,
           cleanup=()):
    """User activity near the first indicator.
    Returns (lines, raw IPs seen in URLs)."""
    lines, ips = [], set()
    ev = {"rdp": [], "profiles": []}
    crossed = set()

    def cross(who, target):
        """The mark, on the first row for each account and
        path. History, LNKs and jump lists repeat a file, and
        too many marks hide the other rows."""
        mark = _cross(who, target)
        key = (who.lower(), _file_key(target))
        name = re.split(r"[\\/]", _file_key(target))[-1]
        m = LEAVING.search(name)
        leave = ""
        if m and ("leave",) + key not in crossed:
            crossed.add(("leave",) + key)
            leave = f"  {LEAVING_MARK} {m.group(0).lower()}"
        if not mark or key in crossed:
            return leave
        crossed.add(key)
        return mark + leave

    if anchor:
        lo, hi = anchor - WINDOW, anchor + WINDOW
        lines.append(
            f"\n-- User activity {_ts(lo.isoformat())} "
            f"to {_ts(hi.isoformat())} (first "
            f"indicator {_ts(anchor.isoformat())} "
            f"+/- {WINDOW.seconds // 3600}h)")
    else:
        lo = hi = None
        lines.append("\n-- User activity (no Tier 1 "
                     "indicator to anchor on: latest "
                     f"{_T.NO_ANCHOR_CAP} per artefact)")

    def near(rows, key):
        """Rows inside the window, oldest first."""
        out = []
        for r in rows:
            t = _dt(r.get(key))
            if t and (lo is None or lo <= t <= hi):
                out.append((t, r))
        out.sort(key=lambda x: x[0])
        return out[-_T.NO_ANCHOR_CAP:] if lo is None else out[:_T.CAP]

    def ip_of(url):
        m = RAW_IP.match(url or "")
        if m:
            ips.add(m.group(1))
            return m.group(1)
        return None

    lines += _t2_downloads(img, notes, ip_of)

    lines += _t2_motw(img, notes, ip_of, lo, hi)

    lines += _t2_history(img, notes, near, cross, ip_of)

    lines += _t2_recent(img, notes, near, cross)

    lines += _t2_jumplists(img, notes, near, cross, ev)

    sb = near(_T._try(img, "shellbags", notes), "regf_mtime")
    lines += _shellbags(sb, impact)

    lines += _t2_userassist(img, notes, near, ev, impact, cleanup)

    lines += _t2_profiles(img, notes, lo, hi, ev)

    lines += _t2_recyclebin(img, notes)
    staged = []
    if lo is not None:
        usn, staged = _usn(img, notes, lo, hi)
        lines += usn
        lines += _activities(img, notes, lo, hi)
    lines += _srum(img, notes, names, staged)
    return lines, ips, ev
