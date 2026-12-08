"""USN file lifecycles, renames, wipes, the recycle bin and bulk changes
(ransomware's shape). disk.py imports every name back.
"""
import datetime
import re
from collections import Counter
from collections import defaultdict
from disk_persist import ANTI
from disk_persist import TOOLS
from disk_util import _dt
from disk_util import _norm
from disk_util import _ts
from secops_agent_core.cuts import left_out

_T = None

TMPFILE = re.compile(r"~rf[0-9a-f]+\.tmp$", re.I)

ARCHIVE = re.compile(r"\.(zip|7z|rar|tar|gz|tgz|cab)$", re.I)
NOTE_MIN = 10
RENAME_MIN = 50
EXE = re.compile(r"\.(exe|dll|ps1|bat|cmd|vbs|hta|scr|msi)$",
                 re.I)
NOT_NOTE = re.compile(r"(license|licence|readme|copying|notice|"
                      r"changelog|authors|eula|third.?party|"
                      r"credits|history|version|robots)"
                      r"|^(index|default|home|main|desktop)\.",
                      re.I)
NOTE_EXT = re.compile(r"[^.]{3,}\.(txt|html?|hta|rtf|url)$", re.I)
COMMON_EXT = set("""
dll exe sys drv ocx cpl msi msp mst cab cat inf mui manifest
old bak tmp temp log etl evtx dat db sqlite json xml txt ini
cfg conf js css html htm png jpg jpeg gif ico svg webp bmp
zip 7z rar gz tar pf lnk pdf doc docx xls xlsx ppt pptx
mp3 mp4 wav ttf otf woff woff2 pak bin data map node lock
crx bdic jar class py pyc ps1 psm1 bat cmd vbs hta wer
""".split())
APPENDED = re.compile(
    r"\.(docx?|xlsx?|xlsm|pptx?|pdf|txt|csv|rtf|odt|ods|jpe?g"
    r"|png|gif|zip|rar|7z|sql|bak|mdb|accdb|vmdk|vhdx?|pst|ost"
    r"|psd|dwg|mp4|mp3|eml|msg|json|xml|html?)\.([a-z0-9]{2,16})$",
    re.I)
SYSTEM_DIRS = re.compile(r"\\(windows|program files[^\\]*|"
                         r"programdata\\microsoft|windowsapps)\\")
APPDIRS = re.compile(r"\\(appdata|inetcache|package cache)\\"
                     r"|<broken_reference", re.I)
ORDINARY = re.compile(
    r"^(desktop\.ini|thumbs\.db|.*\.(tmp|log|etl|pf|dat|"
    r"lnk|db|cab|xml|json|mui|manifest|cat|evtx|regtrans-ms|"
    r"blf|edb|jfm|chk|sqm|cdf-ms|ini))$", re.I)


def _user(r, path=""):
    """Username from the record, or from a Users path."""
    u = r.get("username")
    if u:
        return u
    p = str(path or "").replace("/", "\\") + "\\"
    m = re.search(r"\\users\\([^\\]+)\\", p, re.I)
    return m.group(1) if m else "?"


def _cleanup_times(img, notes, pf):
    """When cleanup happened: the Recycle Bin emptied (3+
    bin copies deleted in a minute) and anti-forensics
    tools' last runs (Prefetch)."""
    out = []
    gone = Counter()
    for _, _, _, g in _binned(_T._usn_rows(img, notes)):
        if g:
            gone[g.replace(second=0, microsecond=0)] += 1
    out += [m for m, n in gone.items() if n >= 3]
    for e in pf:
        t = _dt(e.get("ts"))
        if t and ANTI.search(f"{e.get('name')} {e.get('path')}"):
            out.append(t)
    return sorted(out)


def _usn_steps(rows):
    """One file's USN rows, in order, as its (time, act, path) steps:
    create, rename, delete; a repeat of the step before is dropped."""
    rows.sort(key=lambda x: (x[0], x[1].get("usn") or 0))
    steps, last = [], None
    for t, r in rows:
        why = r.get("reason") or ""
        path = str(r.get("path") or "")
        if "FILE_CREATE" in why:
            step = ("created", path)
        elif "RENAME_NEW_NAME" in why:
            step = ("renamed to", path)
        elif "FILE_DELETE" in why:
            step = ("deleted", path)
        else:
            continue
        if step != last:
            steps.append((t, *step))
            last = step
    return steps


def _usn_keep(steps):
    """(steps, users, arc) for a chain _usn keeps: two steps or more
    that make an archive or cross profiles, not Explorer's scratch copy
    and not under Windows or ProgramData. None otherwise."""
    paths = [p for _, _, p in steps]
    users = {_user({}, p) for p in paths} - {"?"}
    arc = any(ARCHIVE.search(p) for p in paths)
    if len(steps) < 2 or not (arc or len(users) > 1):
        return None
    if any(TMPFILE.search(p) for p in paths):
        return None
    if any(x in _norm(p) for p in paths
           for x in ("\\windows\\", "\\programdata\\")):
        return None
    return (steps, users, arc)


def _usn_line(steps, users, arc):
    """One kept chain's line: its steps and its tags."""
    what = []
    for t, act, p in steps:
        what.append(f"{_ts(t.isoformat())} {act} {p}")
    tags = []
    names = list(dict.fromkeys(
        p.replace("/", "\\").rsplit("\\", 1)[-1]
        for _, _, p in steps if ARCHIVE.search(p)))
    if len(names) > 1:
        tags.append(f"archive, first named {names[0]}")
    elif arc:
        tags.append("archive")
    if len(users) > 1:
        tags.append("crosses profiles " +
                    " -> ".join(sorted(users)))
    if steps[-1][1] == "deleted":
        gap = steps[-1][0] - steps[0][0]
        tags.append(f"deleted {int(gap.total_seconds())}"
                    " s after first step")
    return ("   " + "\n     -> ".join(what)
            + f"  <- {'; '.join(tags)}")


def _usn(img, notes, lo, hi):
    """USN journal in the window: follow each file through
    create, rename and delete, and keep the chains that
    make an archive or cross into another user's profile.
    Returns (lines, when each archive chain was deleted)."""
    chains = defaultdict(list)
    for r in _T._usn_rows(img, notes):
        t = _dt(r.get("ts"))
        if t and lo <= t <= hi and r.get("segment_id"):
            chains[r["segment_id"]].append((t, r))
    out = []
    for seg, rows in chains.items():
        kept = _usn_keep(_usn_steps(rows))
        if kept:
            out.append(kept)
    out.sort(key=lambda c: c[0][0][0])
    lines = [f"\n-- File lifecycles (USN journal, "
             f"{len(out)}; files that became an archive or "
             "moved between user profiles: create, rename, "
             "delete in order)"]
    for steps, users, arc in out[:_T.CAP]:
        lines.append(_usn_line(steps, users, arc))
    _cut = left_out(min(_T.CAP, len(out)), len(out))
    if _cut:
        lines.append(_cut)
    staged = [s[-1][0] for s, _, arc in out
              if arc and s[-1][1] == "deleted"]
    return lines, staged


KINDS = {
    "document": "doc docx docm dot dotx xls xlsx xlsm xlsb csv "
                "ppt pptx pptm pps ppsx pdf txt rtf odt ods odp "
                "pst ost mdb accdb sql db sqlite key",
    "media": "jpg jpeg png gif bmp svg tif tiff ico webp mp3 "
             "mp4 m4a avi wav wmv mov mkv flac",
    "archive": "zip 7z rar tar gz tgz cab iso",
    "program": "exe dll scr sys ps1 bat cmd vbs js hta msi "
               "jar"}
KIND = {e: k for k, es in KINDS.items() for e in es.split()}
TYPE_MARK = "<- renamed to another file type (T1036.008)"
BURN = "\\appdata\\local\\microsoft\\windows\\burn\\"


def _kind(path):
    name = str(path).replace("/", "\\").rsplit("\\", 1)[-1]
    return KIND.get(name.rsplit(".", 1)[-1].lower()) \
        if "." in name else None


def _retyped(rows):
    """(time, old path, new path) for each rename, whole
    journal, that swaps a document, media, archive or
    program extension for one of another kind. Office's
    save dance (.tmp names) is no kind, so it's left out."""
    old, out = {}, []
    for r in sorted(rows, key=lambda r: r.get("usn") or 0):
        why = r.get("reason") or ""
        seg, path = r.get("segment_id"), str(r.get("path") or "")
        if not seg or not path:
            continue
        if "RENAME_OLD_NAME" in why:
            old[seg] = path
        elif "RENAME_NEW_NAME" in why and seg in old:
            a, b = _kind(old[seg]), _kind(path)
            t = _dt(r.get("ts"))
            if a and b and a != b and t \
                    and not SYSTEM_DIRS.search(_norm(path)):
                out.append((t, old.pop(seg), path))
    return sorted(set(out))


def _staged_burn(rows):
    """(time, path) of files created in Windows' disc
    burning folder: what a user set up to burn to a CD
    or DVD from Explorer."""
    out = {}
    for r in rows:
        path = str(r.get("path") or "")
        t = _dt(r.get("ts"))
        if (t and "FILE_CREATE" in (r.get("reason") or "")
                and BURN in _norm(path).replace("/", "\\")
                and _kind(path)):
            out.setdefault(_norm(path), (t, path))
    return sorted(out.values())


BIN_MARK = "<- sent to the Recycle Bin"
RBIN = re.compile(r"\\\$recycle\.bin\\[^\\]+\\\$r", re.I)


def _binned(rows):
    """(time, original path, bin path, emptied time or None)
    for each file moved to the Recycle Bin, whole journal.
    Deleting to the bin is a rename to $R<random> under
    $Recycle.Bin; the journal keeps the old name, so this
    holds after the bin is emptied."""
    old, out, gone = {}, {}, {}
    for r in sorted(rows, key=lambda r: r.get("usn") or 0):
        why = r.get("reason") or ""
        seg, path = r.get("segment_id"), str(r.get("path") or "")
        if not seg or not path:
            continue
        t = _dt(r.get("ts"))
        if "RENAME_OLD_NAME" in why:
            old[seg] = path
        elif "RENAME_NEW_NAME" in why and seg in old \
                and RBIN.search(path) \
                and not RBIN.search(old[seg]) and t:
            out[seg] = (t, old.pop(seg), path)
        elif "FILE_DELETE" in why and seg in out and t:
            gone.setdefault(seg, t)
    return sorted((t, a, b, gone.get(seg))
                  for seg, (t, a, b) in out.items())


WIPE_MARK = "<- wiped: renamed to random names, then deleted"


def _wiped_burst(first, names, t0, t):
    """(time, original path, renames) when a delete at t ends a wipe:
    three renames or more, all to names as long as the first, within
    10 s; None otherwise."""
    orig = first.replace("/", "\\") \
        .rsplit("\\", 1)[-1]
    fast = (t - t0).total_seconds() <= 10
    same = all(len(n) == len(orig) for n in names)
    if len(names) >= 3 and fast and same:
        return (t0, first, len(names))
    return None


def _wiped_seg(rs, out):
    """_wiped's pass over one file's rows, in journal order: each
    burst of three renames or more to names of the same length,
    then a delete within 10 s, onto out as (time, original path,
    renames)."""
    first, names, t0 = None, [], None
    for r in rs:
        why = r.get("reason") or ""
        path = str(r.get("path") or "")
        t = _dt(r.get("ts"))
        base = path.replace("/", "\\").rsplit("\\", 1)[-1]
        if t and t0 and (t - t0).total_seconds() > 10:
            first, names, t0 = None, [], None
        if "RENAME_OLD_NAME" in why and first is None:
            first, t0 = path, t
        elif "RENAME_NEW_NAME" in why and first:
            if not names or names[-1] != base:
                names.append(base)
        elif "FILE_DELETE" in why and first and t and t0:
            burst = _wiped_burst(first, names, t0, t)
            if burst:
                out.append(burst)
            first, names = None, []


def _wiped(rows):
    """(time, original path, renames) for each file or
    folder wiped, whole journal. Eraser and SDelete rename
    a file several times to junk of the same length before
    deleting it, so the name is gone from the MFT; the
    journal keeps the first old name (for example Desktop\\temp
    renamed 8 times in a second after Eraser ran)."""
    segs = defaultdict(list)
    for r in sorted(rows, key=lambda r: r.get("usn") or 0):
        if r.get("segment_id"):
            segs[r["segment_id"]].append(r)
    out = []
    for rs in segs.values():
        _wiped_seg(rs, out)
    return sorted(out)


def _retyped_lines(ren):
    """_renames' lines for the files renamed to another type: a head,
    a line each to CAP and what was left out."""
    lines = []
    lines.append(f"\n-- Files renamed to another type "
                 f"(USN journal, whole journal, {len(ren)};"
                 " old path -> new name)")
    for t, a, b in ren[:_T.CAP]:
        ad, bd = (x.replace("/", "\\").rsplit("\\", 1)
                  for x in (a, b))
        moved = f" in {bd[0]}" if len(bd) > 1 and (
            len(ad) < 2 or ad[0].lower() != bd[0].lower()) \
            else ""
        lines.append(f"   {_ts(t.isoformat())}  {a}  ->  "
                     f"{bd[-1]}{moved}  {TYPE_MARK}")
    _cut = left_out(min(_T.CAP, len(ren)), len(ren))
    if _cut:
        lines.append(_cut)
    return lines


def _wiped_lines(wiped):
    """_renames' lines for the files wiped: a head, a line each to
    CAP and what was left out."""
    lines = []
    lines.append(f"\n-- Files wiped (USN journal, whole "
                 f"journal, {len(wiped)}; renamed to random "
                 "names of the same length, then deleted: "
                 "secure deletion; original path)")
    for t, a, n in wiped[:_T.CAP]:
        lines.append(f"   {_ts(t.isoformat())}  {a}  "
                     f"({n} renames)  {WIPE_MARK}")
    _cut = left_out(min(_T.CAP, len(wiped)), len(wiped))
    if _cut:
        lines.append(_cut)
    return lines


def _binned_lines(binned):
    """_renames' lines for the files sent to the Recycle Bin and the
    bin's emptying: a head, a line each to CAP and what was left out."""
    lines = []
    lines.append(f"\n-- Files sent to the Recycle Bin "
                 f"(USN journal, whole journal, "
                 f"{len(binned)}; original path; programs, "
                 "archives and burn-folder files marked)")
    empt = Counter(g.replace(second=0, microsecond=0)
                   for _, _, _, g in binned if g)
    for m, n in sorted(empt.items()):
        if n >= 3:
            first = min(g for _, _, _, g in binned
                        if g and g.replace(
                            second=0, microsecond=0) == m)
            lines.append(f"   {_ts(first.isoformat())}  "
                         f"Recycle Bin emptied: {n} files")
    for t, a, b, gone in binned[:_T.CAP]:
        when = (f"  (bin copy deleted "
                f"{_ts(gone.isoformat())})" if gone else
                "  (still in the bin at collection)")
        mark = (f"  {BIN_MARK}" if _kind(a) in
                ("program", "archive")
                or BURN in _norm(a).replace("/", "\\")
                else "")
        lines.append(f"   {_ts(t.isoformat())}  {a}"
                     f"{when}{mark}")
    _cut = left_out(min(_T.CAP, len(binned)), len(binned))
    if _cut:
        lines.append(_cut)
    return lines


def _burn_lines(burn):
    """_renames' lines for the files staged for burning to a disc: a
    head, a line each to CAP and what was left out."""
    lines = []
    lines.append(f"\n-- Files staged for burning to a "
                 f"disc (USN journal, Windows' burn folder,"
                 f" {len(burn)}; time = created)")
    for t, p in burn[:_T.CAP]:
        lines.append(f"   {_ts(t.isoformat())}  {p}")
    _cut = left_out(min(_T.CAP, len(burn)), len(burn))
    if _cut:
        lines.append(_cut)
    return lines


def _renames(img, notes):
    """Whole-journal file-type renames and disc staging."""
    rows = _T._usn_rows(img, notes)
    if not rows:
        return []
    lines = []
    ren = _retyped(rows)
    if ren:
        lines += _retyped_lines(ren)
    wiped = _wiped(rows)
    if wiped:
        lines += _wiped_lines(wiped)
    binned = _binned(rows)
    if binned:
        lines += _binned_lines(binned)
    burn = _staged_burn(rows)
    if burn:
        lines += _burn_lines(burn)
    return lines


def _bulk_collect(rows):
    """_bulk's first pass over the USN rows: file names made (with their
    folders and some full paths), added extensions, new executables."""
    made = defaultdict(list)
    where = defaultdict(list)
    ext = defaultdict(list)
    exes = {}
    for r in rows:
        why = r.get("reason") or ""
        path = str(r.get("path") or "")
        t = _dt(r.get("ts"))
        if not t or not path:
            continue
        name = path.replace("/", "\\").rsplit("\\", 1)[-1]
        if "FILE_CREATE" in why and EXE.search(name):
            n = _norm(path)
            if not any(s in n for s in (
                    "\\windows\\", "\\program files",
                    "\\programdata\\microsoft\\",
                    "\\windowsapps\\")):
                exes.setdefault(n, (t, path))
        if "FILE_CREATE" in why and NOTE_EXT.match(name) \
                and not ORDINARY.match(name) \
                and not NOT_NOTE.match(name) \
                and not SYSTEM_DIRS.search(_norm(path)):
            made[name.lower()].append(
                (t, path.rsplit("\\", 1)[0].lower()))
            if len(where[name.lower()]) < 40:
                where[name.lower()].append(path)
        m = APPENDED.search(name)
        if "RENAME_NEW_NAME" in why and m \
                and not SYSTEM_DIRS.search(_norm(path)):
            e = m.group(2).lower()
            if e not in COMMON_EXT and not e.isdigit():
                ext[e].append((t, path))
    return made, where, ext, exes


def _bulk_notes(img, notes, made, where):
    """_bulk's ransom-note rows: one file name made in many folders within
    an hour. Returns the rows so far and the first such time."""
    out = []
    hour = datetime.timedelta(hours=1)
    notes_ = []
    for name, xs in made.items():
        xs.sort()
        best, start, j, held = 0, None, 0, Counter()
        for i in range(len(xs)):
            while j < len(xs) and xs[j][0] - xs[i][0] <= hour:
                held[xs[j][1]] += 1
                j += 1
            if len(held) > best:
                best, start = len(held), xs[i][0]
            held[xs[i][1]] -= 1
            if not held[xs[i][1]]:
                del held[xs[i][1]]
        if best >= NOTE_MIN:
            notes_.append((best, name, start))
    first = min((t for _, _, t in notes_), default=None)
    for k, (n, name, t) in enumerate(
            sorted(notes_, key=lambda x: -x[0])[:5]):
        out.append(f"   {_ts(t.isoformat())}  {name} created in "
                   f"{n} folders within an hour  <- the same "
                   "file in many folders: possible ransom note")
        if k == 0:
            out += _note_text(img, name, where[name], notes)
    _cut = left_out(min(5, len(notes_)), len(notes_))
    if _cut:
        out.append(_cut)
    return out, first


def _bulk_renames(ext, out, first):
    """_bulk's encryption rows: many renames to one added extension within
    an hour, added to out. Returns the first time, updated."""
    for e, xs in sorted(ext.items(), key=lambda kv: -len(kv[1])):
        xs.sort()
        best = 0
        for i in range(len(xs)):
            j = i
            while j < len(xs) and \
                    xs[j][0] - xs[i][0] <= datetime.timedelta(
                        hours=1):
                j += 1
            best = max(best, j - i)
        if best < RENAME_MIN:
            continue
        first = min(first or xs[0][0], xs[0][0])
        dirs = Counter(p.rsplit("\\", 1)[0] for _, p in xs)
        top = "; ".join(d for d, _ in dirs.most_common(3))
        out.append(f"   {_ts(xs[0][0].isoformat())} to "
                   f"{_ts(xs[-1][0].isoformat())}  {len(xs)} files "
                   f"renamed with .{e} added, up to {best} in an "
                   "hour, "
                   f"in {len(dirs)} folders (most: {top})  <- "
                   "documents renamed with one added extension: "
                   "possible ransomware encryption")
        if len(out) >= 8:
            break
    return first


def _bulk_exes(out, exes, first):
    """_bulk's section: the rows above, then new executables outside
    Windows and Program Files. Returns (lines, first time), or ([], None)."""
    new = sorted(exes.values(),
                 key=lambda x: (bool(APPDIRS.search(x[1])), x[0]))
    plain = sum(1 for _, p in new if not APPDIRS.search(p))
    if not out and not new:
        return [], None
    lines = [f"\n-- USN journal: bulk patterns ({len(out)}) and "
             f"new executables outside Windows and Program "
             f"Files ({len(new)}; {plain} outside AppData and "
             f"caches, listed first; first {_T.CAP})"]
    lines += out
    hour = datetime.timedelta(hours=1)
    near = [x for x in new
            if first and first - hour <= x[0] <= first
            and "<broken_reference" not in x[1]]
    for t, path in (near + [x for x in new
                            if x not in near])[:_T.CAP]:
        mark = (f"  {BEFORE_MARK}" if (t, path) in near
                else _tool_mark(path))
        lines.append(f"   {_ts(t.isoformat())}  created "
                     f"{path}{mark}")
    _all = near + [x for x in new if x not in near]
    _cut = left_out(min(_T.CAP, len(_all)), len(_all))
    if _cut:
        lines.append(_cut)
    return lines, first


def _bulk(img, notes):
    """Whole-journal patterns ransomware leaves: one file
    name created in many folders (a note), many renames to
    one new extension within an hour (encryption), and new
    executables outside Windows and Program Files."""
    rows = _T._usn_rows(img, notes)
    if not rows:
        return [], None
    made, where, ext, exes = _bulk_collect(rows)
    out, first = _bulk_notes(img, notes, made, where)
    first = _bulk_renames(ext, out, first)
    return _bulk_exes(out, exes, first)


def _note_text(img, name, paths, notes):
    """The first lines of a ransom note, from a copy in
    the image or triage folder: notes name their ransomware
    (often the only place the family is named)."""
    data = None
    try:
        if img.is_dir():
            want = name.lower()
            data = next((f.read_bytes() for f in img.rglob("*")
                         if f.name.lower() == want
                         and f.is_file()), None)
        else:
            from dissect.target import Target
            t = Target.open(str(img))
            for p in paths[:20]:
                q = t.fs.path(p.replace("\\", "/"))
                if q.exists():
                    data = q.read_bytes()
                    break
    except Exception as e:
        notes.append(f"ransom note: {type(e).__name__}")
    if not data:
        return [f"     (no copy of {name} in the collection to "
                "read)"]
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", "replace")
    else:
        text = data.decode("utf-8", "replace")
    keep = [l.strip() for l in text.splitlines() if l.strip()]
    out = ["     its text (first lines of a copy):"]
    out += [f"     | {l[:160]}" for l in keep[:8]]
    return out
BEFORE_MARK = "<- created in the hour before the ransom notes"


def _tool_mark(*texts):
    """The tool-type mark for a binary, or ""."""
    t = " ".join(str(x or "") for x in texts)
    return next((f"  {m}" for r, m in TOOLS if r.search(t)), "")
