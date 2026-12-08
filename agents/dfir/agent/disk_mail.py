"""Mail stores and Sticky Notes on a disk. disk.py imports every name
back.
"""
import datetime
import json
import mail
import notes as sticky
import os
from disk_util import _ts
from secops_agent_core.cuts import left_out

_T = None


MAIL_DIRS = (("AppData", "Local", "Microsoft", "Outlook"),
             ("AppData", "Roaming", "Microsoft", "Outlook"),
             ("Documents", "Outlook Files"),
             ("My Documents", "Outlook Files"))
MAIL_MAX = 2 * 1024 ** 3


def _mail_stores(img, notes):
    """Each profile's Outlook stores, read by mail.py from
    a copy that is deleted after. Cached per image."""
    try:
        out = _T._key(img) / "mail.json"
    except OSError as e:
        notes.append(f"mail: {e}")
        return []
    if out.exists():
        return json.loads(out.read_text())
    if img.suffix.lower() == ".zip":
        return []
    import shutil
    stores, tmp = [], _T._key(img) / "mail"
    try:
        from dissect.target import Target
        t = Target.open(str(img))
        homes = [str(u.home or "") for u in t.users()]
        for home in dict.fromkeys(homes):
            if "\\users\\" not in home.lower():
                continue
            for parts in MAIL_DIRS:
                d = t.fs.path(home).joinpath(*parts)
                if not d.exists():
                    continue
                for f in d.iterdir():
                    if f.suffix.lower() not in (".pst", ".ost"):
                        continue
                    st = f.stat()
                    row = {"path": "\\".join(
                               [home.rstrip("\\"), *parts, f.name]),
                           "size": st.st_size,
                           "mtime": datetime.datetime.fromtimestamp(
                               st.st_mtime, datetime.timezone.utc
                           ).isoformat()}
                    if st.st_size > MAIL_MAX:
                        row["error"] = "over 2 GB, not read here"
                        stores.append(row)
                        continue
                    tmp.mkdir(parents=True, exist_ok=True)
                    copy = tmp / f"{os.getpid()}-{len(stores)}"
                    with f.open() as src, open(copy, "wb") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
                    try:
                        row.update(mail.read_store(copy, f.name))
                    finally:
                        copy.unlink(missing_ok=True)
                    stores.append(row)
    except Exception as e:
        notes.append(f"mail: {type(e).__name__}: {str(e)[:80]}")
        return stores
    out.parent.mkdir(parents=True, exist_ok=True)
    part = out.with_suffix(f".{os.getpid()}")
    part.write_text(json.dumps(stores))
    os.replace(part, out)
    return stores


STICKY = (("AppData", "Roaming", "Microsoft", "Sticky Notes",
           "StickyNotes.snt"),
          ("AppData", "Local", "Packages",
           "Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe",
           "LocalState", "plum.sqlite"))


def _sticky_notes(img, notes):
    """Each user's Sticky Notes, text and file times, read
    from a copy deleted after. Cached per image."""
    try:
        out = _T._key(img) / "sticky.json"
    except OSError as e:
        notes.append(f"sticky notes: {e}")
        return []
    if out.exists():
        return json.loads(out.read_text())
    if img.suffix.lower() == ".zip":
        return []
    import shutil
    found, tmp = [], _T._key(img) / "sticky"
    try:
        from dissect.target import Target
        t = Target.open(str(img))
        homes = [str(u.home or "") for u in t.users()]
        for home in dict.fromkeys(homes):
            if "\\users\\" not in home.lower():
                continue
            for parts in STICKY:
                f = t.fs.path(home).joinpath(*parts)
                if not f.exists():
                    continue
                st = f.stat()
                tmp.mkdir(parents=True, exist_ok=True)
                copy = tmp / f"{os.getpid()}-{f.name}"
                try:
                    for src in (f, f.with_name(f.name + "-wal")):
                        if src.exists():
                            dst = copy.with_name(
                                copy.name + src.name[len(f.name):])
                            with src.open() as a, \
                                    open(dst, "wb") as b:
                                shutil.copyfileobj(a, b, 1 << 20)
                    texts = (sticky.read_snt(copy)
                             if f.suffix == ".snt"
                             else sticky.read_plum(copy))
                finally:
                    for x in tmp.glob(f"{os.getpid()}-*"):
                        x.unlink(missing_ok=True)
                found.append({
                    "path": "\\".join([home.rstrip("\\"),
                                        *parts]),
                    "user": home.rstrip("\\").rsplit("\\", 1)[-1],
                    "born": datetime.datetime.fromtimestamp(
                        getattr(st, "st_birthtime", st.st_ctime),
                        datetime.timezone.utc).isoformat(),
                    "mtime": datetime.datetime.fromtimestamp(
                        st.st_mtime, datetime.timezone.utc
                    ).isoformat(),
                    "texts": texts})
    except Exception as e:
        notes.append(f"sticky notes: {type(e).__name__}: "
                     f"{str(e)[:80]}")
        return found
    out.parent.mkdir(parents=True, exist_ok=True)
    part = out.with_suffix(f".{os.getpid()}")
    part.write_text(json.dumps(found))
    os.replace(part, out)
    return found


def _sticky_lines(found):
    """The notes as the model sees them: the user's own
    words, quoted, with when the notes file was written."""
    rows = [(f, x) for f in found for x in f["texts"]]
    if not found:
        return []
    out = [f"\n-- Sticky Notes ({len(rows)} note"
           f"{'' if len(rows) == 1 else 's'}; StikyNot.exe; "
           "the user's own words; time = notes file last "
           "written)"]
    for f, x in rows[:_T.CAP]:
        text = " / ".join(x.splitlines())[:300]
        out.append(f"   {_ts(f['mtime'])}  {f['user']}  "
                   f"\"{text}\"  {NOTE_MARK} {text[:80]}")
    _cut = left_out(min(_T.CAP, len(rows)), len(rows))
    if _cut:
        out.append(_cut)
    if found and not rows:
        out += [f"   {_ts(f['mtime'])}  {f['user']}  "
                f"{f['path']} (no text read)" for f in found]
    return out
NOTE_MARK = "<- the user's own note:"
