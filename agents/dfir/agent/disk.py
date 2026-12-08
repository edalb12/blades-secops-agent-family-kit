"""Disk triage: dissect plugins, summarised in code."""
import datetime, hashlib, json, os, re, subprocess, sys
import fcntl, urllib.parse, zipfile

from collections import defaultdict
from pathlib import Path
from cache_root import cache_root

import disk_host
from disk_host import (  # noqa: F401
    ARCHIVE_MARK, BUILTIN_TASKS, CLOUD, CLOUD_MARK, DISC_MARK, LABEL_MARK,
    LOG_CLEARED, LOG_MARK, LOST_4720, NEW_ACCOUNT, OTHER_DRIVE,
    PERSIST_MARK, PF_NAME, PS_ENC, RECENT, REG_READ, RESPONDER_MARK,
    ROW_TIME, _account_lines, _accounts, _builtin_wmi, _cloud, _disc,
    _host, _label, _log_start, _mail, _mark_disc, _media, _parse_7z,
    _pf_row, _prefetch, _reg_value, _row_time, _security_start, _stamp,
    _system, _target_value, _tasks, _wmi)
import disk_mail
from disk_mail import (  # noqa: F401
    MAIL_DIRS, MAIL_MAX, NOTE_MARK, STICKY, _mail_stores, _sticky_lines,
    _sticky_notes)
import disk_amcache
from disk_amcache import (  # noqa: F401
    AMCACHE, FROM_ARCHIVE, _amcache_file, _amcache_more, _amcache_shown,
    _ci, _regipy_row, _seq)
import disk_tier2
from disk_tier2 import (  # noqa: F401
    CLEAN_MARK, CROSS, LEAVING, LEAVING_MARK, NEAR_MARK, NOISE, RAW_IP,
    RDP, WINDOW, ZONES, _account, _arc, _cross, _file_key, _near_cleanup,
    _tier2)
import disk_activity
from disk_activity import (  # noqa: F401
    BURN_MARK, IMPACT_MARK, SEARCH_LEAD, SEARCH_MARK, SHELLS, STAGED_MARK,
    _activities, _app, _near_impact, _net_drives, _payload, _same_hour,
    _search_term, _searches, _shellbags, _srum, _usb)
import disk_usn
from disk_usn import (  # noqa: F401
    APPDIRS, APPENDED, ARCHIVE, BEFORE_MARK, BIN_MARK, BURN, COMMON_EXT,
    EXE, KIND, KINDS, NOTE_EXT, NOTE_MIN, NOT_NOTE, ORDINARY, RBIN,
    RENAME_MIN, SYSTEM_DIRS, TMPFILE, TYPE_MARK, WIPE_MARK, _binned, _bulk,
    _cleanup_times, _kind, _note_text, _renames, _retyped, _staged_burn,
    _tool_mark, _user, _usn, _wiped)
from disk_persist import (  # noqa: F401
    ANTI, LAUNCH, ODD, RESPONDER, SAFE, TOOLS, VENDOR, _anchor_times,
    _exe_path, _first_run, _odd, _persisted)
from disk_sam import (  # noqa: F401
    ACB_DISABLED, SAM, _filetime, _read_sam, _sam_group, _sam_user)
from disk_media import (  # noqa: F401
    EVF, VOLUME_MARK, _dstring, _ewf_hashes, _exfat_label, _fat_label,
    _hash_row, _label_row, _udf_label, _volume_label)
from disk_util import (  # noqa: F401
    _base, _dt, _norm, _ts)
disk_activity._T = sys.modules[__name__]
disk_amcache._T = sys.modules[__name__]
disk_host._T = sys.modules[__name__]
disk_mail._T = sys.modules[__name__]
disk_tier2._T = sys.modules[__name__]
disk_usn._T = sys.modules[__name__]

TQ = os.environ.get("DFIR_TARGET_QUERY", "target-query")
RDUMP = os.environ.get("DFIR_RDUMP", "rdump")
CACHE = cache_root() / "disk"
TIMEOUT = int(os.environ.get("DFIR_DISK_TIMEOUT", "1800"))
CAP = 25
NO_ANCHOR_CAP = 75
MEDIA_CAP = 80
SEARCH_CAP = 40
NOT_USERS = ("default", "default user", "public")
PIVOT = datetime.timedelta(minutes=10)


def images(path):
    """First segment of each E01, each Velociraptor
    collection zip, and each triage folder (a host's files
    copied out by KAPE or similar), at or under path."""
    p = Path(path)
    if p.is_file():
        return [p] if _usable(p) else []
    found = [f for f in p.rglob("*")
             if _usable(f) and f.is_file()]
    roots = []
    dirs = sorted((d for d in [p, *p.rglob("*")]
                   if d.is_dir()), key=lambda d: len(d.parts))
    for d in dirs:
        if any(r == d or r in d.parents for r in roots):
            continue
        if _triage_root(d):
            roots.append(d)
    return sorted(found + roots)


def _triage_root(d):
    """A folder holding a drive-letter folder (C) with
    Windows or Users in it: dissect opens it as the host."""
    try:
        for c in d.iterdir():
            if not (c.is_dir() and len(c.name) == 1
                    and c.name.isalpha()):
                continue
            names = {x.name.lower() for x in c.iterdir()}
            if names & {"windows", "users"}:
                return True
    except OSError:
        pass
    return False


def _usable(f):
    """E01, or a Velociraptor Collection-*.zip."""
    if f.suffix.lower() == ".e01":
        return True
    return (f.suffix.lower() == ".zip"
            and f.name.lower().startswith("collection-"))


def collection_logs(path):
    """Copy the event logs out of any collections under
    path, into a cache folder per host, so Chainsaw can
    read them. Returns that folder, or None."""
    zips = [i for i in images(path)
            if i.suffix.lower() == ".zip"]
    if not zips:
        return None
    sig = "|".join(f"{z}:{z.stat().st_size}:"
                   f"{z.stat().st_mtime_ns}" for z in zips)
    name = hashlib.sha1(sig.encode()).hexdigest()[:16]
    root = CACHE.parent / "collection-logs" / name
    root.mkdir(parents=True, exist_ok=True)
    with open(root.with_suffix(".lock"), "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if not (root / ".done").exists():
            for z in zips:
                _extract_logs(z, root)
            (root / ".done").touch()
    return root if any(root.rglob("*.evtx")) else None


def _safe(name):
    """A file name from a zip: keep it inside our folder."""
    clean = re.sub(r"[^\w.% -]", "_", name).strip(". ")
    return clean or "unnamed"


def _extract_logs(z, root):
    """One zip's .evtx files, named by code, not by the zip."""
    host = _safe(z.stem.split("-", 1)[-1])
    with zipfile.ZipFile(z) as f:
        for i in f.namelist():
            if "/winevt/logs/" not in i.lower():
                continue
            base = urllib.parse.unquote(i.rsplit("/", 1)[-1])
            base = base.replace("\\", "/").rsplit("/", 1)[-1]
            if not base.lower().endswith(".evtx"):
                continue
            d = root / host
            d.mkdir(exist_ok=True)
            with f.open(i) as src, open(
                    d / _safe(base), "wb") as out:
                while chunk := src.read(1 << 20):
                    out.write(chunk)


def _collection_births(img):
    """NTUSER.DAT birth times from a Velociraptor zip. A
    zip entry has no creation time, so use the Created
    time the collector recorded in its results."""
    meta = ("results/Generic.Collectors.File%2F"
            "All Matches Metadata.json")
    rows = []
    with zipfile.ZipFile(img) as z:
        text = z.read(meta).decode()
    for line in text.splitlines():
        r = json.loads(line)
        m = re.search(r"\\Users\\([^\\]+)\\NTUSER\.DAT$",
                      r.get("SourceFile", ""), re.I)
        if not m or m.group(1).lower() in NOT_USERS:
            continue
        rows.append({"user": m.group(1),
                     "home": "C:\\Users\\" + m.group(1),
                     "born": r["Created"][:19] + "+00:00"})
    return rows


def _key(img):
    """Cache folder for one image."""
    st = img.stat()
    return CACHE / hashlib.sha1(
        f"{img}|{st.st_size}|{st.st_mtime_ns}".encode()
    ).hexdigest()[:16]


def _profiles(img, notes):
    """Each user profile's creation time: the birth time
    of its NTUSER.DAT, i.e. the account's first
    interactive logon on this host. Cached per image."""
    out = _key(img) / "profiles.json"
    if out.exists():
        return json.loads(out.read_text())
    rows = []
    try:
        if img.suffix.lower() == ".zip":
            rows = _collection_births(img)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(rows))
            return rows
        from dissect.target import Target
        t = Target.open(str(img))
        for u in t.users():
            home = str(u.home or "")
            if "\\users\\" not in home.lower():
                continue
            st = (t.fs.path(home) / "NTUSER.DAT").stat()
            b = getattr(st, "st_birthtime", None)
            if b:
                rows.append({"user": u.name, "home": home,
                    "born": datetime.datetime.fromtimestamp(
                        b, datetime.timezone.utc).isoformat()})
    except Exception as e:
        notes.append(f"profiles: {e}")
        return rows
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows))
    return rows


def _motw(img, notes):
    """Mark of the Web: the Zone.Identifier stream a
    browser or Windows adds to a downloaded file, with the
    URL it came from. Read from $MFT, where small streams
    live, so a triage folder that lost its streams still
    has it, and so does a host whose browser history is
    missing (Firefox with no places.sqlite). Cached
    per image."""
    try:
        out = _key(img) / "motw.json"
    except OSError as e:
        notes.append(f"motw: {e}")
        return []
    if out.exists():
        return json.loads(out.read_text())
    rows = []
    if img.suffix.lower() == ".zip":
        return rows
    try:
        from dissect.target import Target
        t = Target.open(str(img))
        for fs in t.filesystems:
            if getattr(fs, "__type__", "") != "ntfs":
                continue
            for rec in fs.ntfs.mft.segments():
                try:
                    if not rec.has_stream("Zone.Identifier"):
                        continue
                    a = next(x for x in rec.attributes.DATA
                             if (x.name or "").lower()
                             == "zone.identifier")
                    text = a.data().decode("utf-8", "replace")
                    kv = dict(re.findall(r"(?m)^(\w+)=(.*?)\s*$",
                                         text))
                    si = rec.attributes.STANDARD_INFORMATION
                    born = si[0].creation_time if si else None
                    rows.append({
                        "path": "c:\\" + (rec.full_path() or "")
                        .lstrip("\\/"),
                        "zone": kv.get("ZoneId", ""),
                        "host": kv.get("HostUrl", ""),
                        "ref": kv.get("ReferrerUrl", ""),
                        "born": born.isoformat() if born
                        else None})
                except Exception:
                    continue
    except Exception as e:
        notes.append(f"motw: {e}")
        return rows
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows))
    return rows


def _run(img, plugin):
    """One plugin's records, cached per image."""
    out = _key(img) / f"{plugin}.jsonl"
    if not out.exists():
        out.parent.mkdir(parents=True, exist_ok=True)
        tq = subprocess.Popen(
            [TQ, "-f", plugin, str(img)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL)
        try:
            r = subprocess.run(
                [RDUMP, "-J"], stdin=tq.stdout,
                capture_output=True, text=True,
                timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            tq.kill()
            raise TimeoutError(
                f"{plugin} ran over {TIMEOUT}s")
        tq.wait()
        tmp = out.with_suffix(".tmp")
        tmp.write_text(r.stdout)
        os.replace(tmp, out)
    rows = []
    for line in out.read_text().splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return rows


def _try(img, plugin, notes):
    """Records, or [] plus a note when it fails."""
    try:
        return _run(img, plugin)
    except (OSError, TimeoutError) as e:
        notes.append(f"{plugin}: unavailable ({e})")
        return []


BROKEN = re.compile(r"^(?:[a-z]:)?\\?<(?:broken|unavailable)"
                    r"_reference_0x([0-9a-f]+)#(\d+)>", re.I)


def _usn_rows(img, notes):
    """The USN journal's rows. dissect names a file's
    folder from the current MFT, so a folder deleted since
    shows as <broken_reference_0x115eb#6>; the journal
    still holds that folder's own records from when it
    existed (segment_id 71147#6), and its path is taken
    from the latest of them."""
    rows = _try(img, "usnjrnl", notes)
    known = {}
    for r in sorted(rows, key=lambda r: r.get("usn") or 0):
        p = str(r.get("path") or "")
        seg = str(r.get("segment_id") or "")
        if ("#" in seg and "_reference_0x" not in p
                and "RENAME_OLD_NAME" not in (r.get("reason")
                                               or "")):
            known[tuple(seg.split("#", 1))] = p
    for r in rows:
        p = str(r.get("path") or "")
        for _ in range(8):
            m = BROKEN.match(p)
            k = m and (str(int(m.group(1), 16)), m.group(2))
            if not m or k not in known:
                break
            p = known[k] + p[m.end():]
        if p != str(r.get("path") or ""):
            r["path"] = p
    return rows


def _across_names(seen, sha):
    """summarise's lines for an unusual binary name on more than one
    host, with its sha1 where known; [] when none."""
    out = []
    multi = {k: v for k, v in seen.items()
             if len({h for h, _ in v}) > 1}
    if multi:
        out.append("-- Across hosts: same unusual "
                   "binary name")
        for k, v in multi.items():
            where = ", ".join(f"{h} {p}"
                              for h, p in sorted(v))
            s1 = f" (sha1 {sha[k]})" if k in sha else ""
            out.append(f"   {k}{s1}: {where}")
    return out


def _across_rdp(evs):
    """summarise's lines for a Remote Desktop client on one host, then
    a new profile on another within PIVOT; [] when none."""
    out = []
    pairs = set()
    for a, ea in evs.items():
        for t, u, src in ea["rdp"]:
            for b, eb in evs.items():
                for born, pu in eb["profiles"]:
                    gap = born - t
                    if a != b and abs(gap) <= PIVOT:
                        pairs.add((t, a, u, src, born, b,
                                   pu, gap))
    if pairs:
        out.append("-- Across hosts: Remote Desktop client "
                   "on one host, then a new profile "
                   "(first logon) on another within "
                   f"{PIVOT.seconds // 60} min")
        for t, a, u, src, born, b, pu, gap in sorted(pairs):
            sec = int(gap.total_seconds())
            out.append(
                f"   {a} {u} RDP client {_ts(t.isoformat())}"
                f" ({src}) -> {b} {pu} profile created "
                f"{_ts(born.isoformat())} ({sec:+d} s)")
    return out


def summarise(path, decode=None):
    """Disk triage for every image under path."""
    imgs = images(path)
    if not imgs:
        return ("No E01 images, Velociraptor collections or "
                "triage folders found.")
    out, notes, seen = [], [], defaultdict(set)
    sha, net, evs = {}, defaultdict(set), {}
    for img in imgs:
        lines, flags, ips, ev = _host(img, notes, decode)
        out += lines + [""]
        host = lines[0][3:].split(" (")[0]
        evs[host] = ev
        for ip in ips:
            net[ip].add(host)
        for f in flags:
            seen[f["name"]].add((host, f["path"]))
            if f["sha1"]:
                sha[f["name"]] = f["sha1"]
    out += _across_names(seen, sha)
    out += _across_rdp(evs)
    if net:
        out.append("-- Network indicators: raw IPs in "
                   "browser URLs")
        for ip, hosts in sorted(net.items()):
            out.append(f"   {ip}: {', '.join(sorted(hosts))}")
    if notes:
        out.append("\n-- Notes")
        out += [f"   {n}" for n in notes]
    return "\n".join(out)


if __name__ == "__main__":
    print(summarise(sys.argv[1]))