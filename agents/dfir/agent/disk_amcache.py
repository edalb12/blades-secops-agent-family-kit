"""Amcache, read by dissect and by regipy, and the rows shown. disk.py
imports every name back.
"""
import datetime
import hashlib
import re
from disk_usn import APPDIRS
from disk_util import _norm

_T = None
FROM_ARCHIVE = re.compile(r"\\temp\\(temp\d+_[^\\]+|rar\$[^\\]+"
                          r"|7z[a-z0-9]+)\\", re.I)


def _ci(root, *parts):
    """root/parts, matching each part regardless of case
    (triage copies keep Windows' mixed case), or None."""
    p = root
    for part in parts:
        try:
            p = next(c for c in p.iterdir()
                     if c.name.lower() == part.lower())
        except (StopIteration, OSError):
            return None
    return p


def _seq(f):
    """A hive's or log's base block sequence numbers."""
    with open(f, "rb") as fh:
        b = fh.read(12)
    if len(b) < 12 or b[:4] != b"regf":
        return None
    return (int.from_bytes(b[4:8], "little"),
            int.from_bytes(b[8:12], "little"))


AMCACHE = "sysvol/windows/appcompat/programs/amcache.hve"


def _amcache_file(img):
    """A local Amcache.hve, with its logs beside it: in
    place in a triage folder, copied out of an image into
    its cache otherwise."""
    if img.is_dir():
        for d in sorted(img.iterdir()):
            if d.is_dir() and len(d.name) == 1:
                hv = _ci(d, "Windows", "AppCompat", "Programs",
                         "Amcache.hve")
                if hv:
                    return hv
        return None
    if img.suffix.lower() == ".zip":
        return None
    out = _T._key(img) / "amcache"
    hv = out / "Amcache.hve"
    if hv.exists():
        return hv
    from dissect.target import Target
    t = Target.open(str(img))
    if not t.fs.path(AMCACHE).exists():
        return None
    out.mkdir(parents=True, exist_ok=True)
    for suf in (".LOG1", ".LOG2", ""):
        src = t.fs.path(AMCACHE + suf)
        if src.exists():
            tmp = out / f"part{suf}"
            tmp.write_bytes(src.read_bytes())
            tmp.rename(out / f"Amcache.hve{suf}")
    return hv


def _regipy_row(e, log=False):
    """One regipy Amcache entry in dissect's fields, or
    None. Two formats: InventoryApplicationFile (Windows
    10 on) names its values (Publisher, LinkDate as
    MM/DD/YYYY text); the older File key (Windows 8.1,
    Server 2012 R2) numbers them, and regipy calls the
    vendor company_name and LinkDate linker_compile_time
    (seconds since 1970). Reading only the new names left
    every old-format binary unbranded, so a DC's VMware
    Tools helper became the "first indicator", five hours
    early. regipy also returns some bare keys: skipped."""
    if not isinstance(e, dict):
        return None
    p = _norm(e.get("lower_case_long_path")
              or e.get("full_path"))
    if not p:
        return None
    ld = e.get("link_date")
    m = re.match(r"(\d\d)/(\d\d)/(\d{4}) (\S+)$",
                 str(ld or ""))
    ld = f"{m[3]}-{m[1]}-{m[2]}T{m[4]}" if m else ""
    ct = e.get("linker_compile_time")
    if not ld and isinstance(ct, int) and 0 < ct < 2**32:
        ld = datetime.datetime.fromtimestamp(
            ct, datetime.timezone.utc).isoformat()
    return {
        "path": p,
        "name": e.get("name") or p.split("\\")[-1],
        "digest": {"sha1": (e.get("sha1") or "").lower()
                   or None},
        "publisher": (e.get("publisher")
                      or e.get("company_name") or ""),
        "product_name": e.get("product_name") or "",
        "mtime_regf": e.get("timestamp"),
        "link_date": ld,
        "is_oscomponent": e.get("is_os_component"),
        "log": log}


def _amcache_more(img, have, notes):
    """Amcache entries dissect didn't return, read with
    regipy. dissect's plugin stops at the first entry it
    can't parse (Server 2025: a version string where it
    expects LinkDate; one test host gave 38 of 229 entries,
    and a renamed scanner was past them).
    And when the hive is mid-transaction, Windows' newest
    entries are only in Amcache.hve.LOG1/LOG2, which
    dissect doesn't replay: those are replayed into the
    cache, older log first, and marked. have: (paths,
    sha1s) dissect returned. Same fields as dissect's
    amcache.application_files."""
    try:
        import logging
        from regipy.registry import RegistryHive
        from regipy.recovery import apply_transaction_logs
        from regipy.plugins.amcache.amcache import AmCachePlugin
        logging.getLogger("regipy").setLevel(logging.CRITICAL)
    except ImportError:
        notes.append("amcache: regipy not installed, so only "
                     "dissect's entries are listed")
        return []
    try:
        hv = _amcache_file(img)
    except Exception as e:
        notes.append(f"amcache copy: {type(e).__name__}: "
                     f"{str(e)[:80]}")
        return []
    if not hv:
        return []

    def read(path):
        plug = AmCachePlugin(RegistryHive(str(path)),
                             as_json=True)
        plug.run()
        return plug.entries
    paths, sha1s = have
    rows, seen = [], set(paths)

    def add(entries, log):
        for e in entries:
            r = _regipy_row(e, log)
            if not r or r["path"] in seen:
                continue
            sha1 = r["digest"]["sha1"]
            if sha1 and sha1 in sha1s:
                continue
            seen.add(r["path"])
            rows.append(r)
    try:
        add(read(hv), False)
    except Exception as e:
        notes.append(f"amcache (regipy): {type(e).__name__}: "
                     f"{str(e)[:80]}")
    logs = [x for x in (hv.with_name(hv.name + ".LOG1"),
                        hv.with_name(hv.name + ".LOG2"))
            if x.exists() and x.stat().st_size > 512]
    seq = _seq(hv)
    if not (logs and seq and seq[0] != seq[1]):
        return rows
    st = hv.stat()
    key = hashlib.sha1(f"{hv}:{st.st_size}:{st.st_mtime_ns}"
                       .encode()).hexdigest()[:16]
    out = _T.CACHE / f"amcache-{key}.hve"
    try:
        if not out.exists():
            _T.CACHE.mkdir(parents=True, exist_ok=True)
            logs.sort(key=lambda x: (_seq(x) or (0, 0))[0])
            tmp = out.with_suffix(".tmp")
            apply_transaction_logs(
                str(hv), str(logs[-1]),
                secondary_log_path=(str(logs[0])
                                    if len(logs) > 1 else None),
                restored_hive_path=str(tmp))
            tmp.rename(out)
        add(read(out), True)
    except Exception as e:
        notes.append(f"amcache logs: {type(e).__name__}: "
                     f"{str(e)[:80]}")
    return rows


def _amcache_shown(flags):
    """The flagged Amcache rows to list, and how many are
    outside AppData. Those come first, as for the USN
    journal: app installs fill AppData, and the latest 25
    hid a dropped setup's SHA1. Anything run
    from inside an archive counts as outside; responder
    tools go with AppData."""
    def later(f):
        return bool((APPDIRS.search(f["path"])
                     and not FROM_ARCHIVE.search(f["path"]))
                    or f.get("responder"))
    plain = [f for f in flags if not later(f)]
    apps = [f for f in flags if later(f)]
    show = plain[-_T.CAP:]
    if len(show) < _T.CAP:
        show += apps[max(0, len(apps) - (_T.CAP - len(show))):]
    return show, len(plain)
