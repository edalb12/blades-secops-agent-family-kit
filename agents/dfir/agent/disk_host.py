"""One host's disk triage (Tier 1: execution, persistence, accounts; then
Tier 2 and 3). disk.py imports every name back.
"""
import json
import mail
import re
import subprocess
import tempfile
from collections import defaultdict
from disk_activity import _net_drives
from disk_activity import _usb
from disk_amcache import FROM_ARCHIVE
from disk_amcache import _amcache_more
from disk_amcache import _amcache_shown
from disk_mail import _mail_stores
from disk_mail import _sticky_lines
from disk_mail import _sticky_notes
from disk_media import _hash_row
from disk_media import _label_row
from disk_persist import RESPONDER
from disk_persist import _anchor_times
from disk_persist import _exe_path
from disk_persist import _first_run
from disk_persist import _odd
from disk_persist import _persisted
from disk_sam import _read_sam
from disk_tier2 import _arc
from disk_tier2 import _tier2
from disk_usn import EXE
from disk_usn import _bulk
from disk_usn import _cleanup_times
from disk_usn import _renames
from disk_usn import _tool_mark
from disk_util import _base
from disk_util import _dt
from disk_util import _norm
from disk_util import _ts
from pathlib import Path
from secops_agent_core.cuts import left_out

_T = None
RECENT = 30
RESPONDER_MARK = "<- a responder's collection tool"


BUILTIN_TASKS = {"createexplorershellunelevatedtask"}


def _target_value(text):
    """A plain target-query answer, with its prefix gone."""
    line = (text or "").strip().splitlines()
    return re.sub(r"^<Target .*?>\s*", "",
                  line[0]).strip() if line else ""


def _system(img, notes):
    """OS and IPs, as a row for the host's header."""
    try:
        out = _T._key(img) / "system.json"
        if out.exists():
            got = json.loads(out.read_text())
        else:
            got = {}
            for name in ("version", "ips"):
                r = subprocess.run(
                    [_T.TQ, "-q", "-f", name, str(img)],
                    capture_output=True, text=True,
                    timeout=_T.TIMEOUT)
                got[name] = _target_value(r.stdout)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(got))
    except Exception as e:
        notes.append(f"system details: unavailable ({e})")
        return []
    ips = re.findall(r"[0-9a-fA-F:.]{3,}", got.get("ips") or "")
    bits = []
    if got.get("version") and got["version"] != "None":
        bits.append(f"OS {got['version']}")
    if ips:
        bits.append("IP in registry " + ", ".join(ips))
    return [f"   system: {'; '.join(bits)}"] if bits else []


def _mail(img, notes):
    stores = _mail_stores(img, notes)
    if not stores:
        return []
    return ([f"\n-- Outlook mail ({len(stores)} store"
             f"{'s' if len(stores) > 1 else ''}; whole history; "
             "time = received or sent; no message bodies)"]
            + mail.lines(stores))


REG_READ = re.compile(
    r"Get-Item(?:Property)?\s+['\"]?(HK\w+):\\?"
    r"([^'\")]+)['\"]?\)?\.GetValue\(['\"]([^'\"]+)",
    re.I)


def _reg_value(img, hive, path, name, notes):
    """Data of one registry value in the image."""
    try:
        from dissect.target import Target
        t = Target.open(str(img))
        for k in t.registry.keys(f"{hive}\\{path}"):
            try:
                return str(k.value(name).value)
            except Exception:
                continue
    except Exception as e:
        notes.append(f"registry {hive}\\{path}: {e}")
    return None


PS_ENC = re.compile(
    r"\s-e(?:nc|ncodedcommand)?\s+([A-Za-z0-9+/=]{16,})", re.I)

NEW_ACCOUNT = "<- created after the first indicator"
LOG_CLEARED = "<- Security log cleared"
LOST_4720 = "<- its creation event went with the Security log"


def _accounts(img, notes):
    """Local accounts and groups, cached per image. Read
    from the registry, not dissect's sam plugin, so hashes
    are never decrypted or cached."""
    try:
        out = _T._key(img) / "accounts.json"
        if out.exists():
            return json.loads(out.read_text())
        from dissect.target import Target
        sam = _read_sam(Target.open(str(img)))
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(sam))
        return sam
    except Exception as e:
        notes.append(f"local accounts: unavailable ({e})")
        return {"users": [], "groups": []}


def _log_start(events):
    """(time, event ID) of a log's oldest event, or None."""
    rows = []
    for e in events:
        s = (e.get("Event") or {}).get("System") or {}
        t = (s.get("TimeCreated_attributes") or {}).get(
            "SystemTime")
        i = s.get("EventID")
        if isinstance(i, dict):
            i = i.get("#text")
        if t is not None and i is not None:
            rows.append((str(t), int(i)))
    return min(rows) if rows else None


def _security_start(img, notes):
    """Oldest event in a collection's Security log, cached
    per image. E01 logs aren't read, so None for those."""
    if img.suffix.lower() != ".zip":
        return None
    try:
        out = _T._key(img) / "security-start.json"
        if out.exists():
            return json.loads(out.read_text())
        root = _T.collection_logs(img)
        logs = list(root.rglob("Security.evtx")) if root else []
        start = None
        if logs:
            r = subprocess.run(
                ["chainsaw", "dump", str(logs[0]), "--json"],
                capture_output=True, text=True,
                timeout=_T.TIMEOUT)
            data = json.loads(r.stdout)
            start = _log_start(
                data if isinstance(data, list) else [data])
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(start))
        return start
    except Exception as e:
        notes.append(f"Security log start: unavailable ({e})")
        return None


def _account_mark(u, anchor, start):
    """An account line's tail: disabled, made after the first
    indicator, and made before a cleared Security log's start."""
    off = "  disabled" if u["disabled"] else ""
    made = _dt(u["created"])
    if anchor and made and (made.replace(tzinfo=None)
                            > anchor.replace(tzinfo=None)):
        off += f"  {NEW_ACCOUNT}"
        when = _dt(start[0]) if start else None
        if (when and int(start[1]) == 1102
                and made.replace(tzinfo=None)
                < when.replace(tzinfo=None)):
            off += f"  {LOST_4720}"
    return off


def _group_lines(sam):
    """_account_lines' local groups with accounts in them, to CAP."""
    lines = []
    lines.append("\n-- Local groups with accounts in them "
                 "(SAM; changed = when the group's key was last "
                 "written)")
    for g in sam["groups"][:_T.CAP]:
        lines.append(f"   {_ts(g['changed'])}  {g['name']}: "
                     f"{', '.join(g['members'])}")
    _cut = left_out(min(_T.CAP, len(sam["groups"])), len(sam["groups"]))
    if _cut:
        lines.append(_cut)
    return lines


def _account_lines(sam, anchor=None, start=None):
    """The SAM survives a cleared Security log. Marks an
    account made after the first indicator, and says so when
    the log's oldest event is the clear (Event 1102)."""
    users = sam["users"]
    show = [u for u in users
            if u["rid"] >= 1000 or not u["disabled"]]
    show.sort(key=lambda u: u["created"])
    member = defaultdict(list)
    for g in sam["groups"]:
        for name in g["members"]:
            member[name].append(g["name"])
    lines = [f"\n-- Local accounts (SAM, {len(show)} of "
             f"{len(users)}; created = when the account's name "
             "key was last written; built-in disabled accounts "
             "left out)"]
    for u in show[:_T.CAP]:
        logon = _ts(u["logon"]) or "never"
        off = _account_mark(u, anchor, start)
        lines.append(
            f"   {_ts(u['created'])}  {u['name']}  "
            f"rid {u['rid']}  last logon {logon}  "
            f"logons {u['logons']}  "
            f"groups {', '.join(member[u['name']]) or 'none'}"
            f"{off}")
    _cut = left_out(min(_T.CAP, len(show)), len(show))
    if _cut:
        lines.append(_cut)
    lines += _group_lines(sam)
    if start and int(start[1]) == 1102:
        lines.append(
            f"   {_ts(start[0])}  Security log starts here, with "
            "Event 1102: older events are gone, including account "
            "creation (4720) and group changes (4732) for the "
            f"accounts above  {LOG_CLEARED}")
    return lines


PF_NAME = 29
ARCHIVE_MARK = "<- run from inside an archive"


def _prefetch(img, notes):
    """One row per executable: path, last run and the .pf
    file's name (an answer in itself: NAME-HASH.pf). A name
    of 29 characters was cut short: the path comes from
    the loaded file that starts with it."""
    rows = _T._try(img, "prefetch", notes)
    exe = {}
    for r in rows:
        pf = r.get("prefetch")
        name = (r.get("filename") or "").lower()
        e = exe.setdefault(pf, {"name": name,
                                "ts": r.get("ts"),
                                "path": "",
                                "pf": str(pf or "").replace(
                                    "/", "\\").split("\\")[-1]})
        lf = _norm(r.get("linkedfile"))
        b = lf.rsplit("\\", 1)[-1]
        if name and b == name:
            e["path"] = lf
        elif (len(name) >= PF_NAME and not e["path"]
              and b.startswith(name) and EXE.search(b)):
            e["path"] = lf
    return sorted(exe.values(),
                  key=lambda e: e["ts"] or "")


LOG_MARK = "<- only in Amcache's transaction log"


def _pf_row(e):
    p = e["path"] or e["name"]
    m = f"  {ARCHIVE_MARK}" if FROM_ARCHIVE.search(p) else ""
    return (f"   {_ts(e['ts'])}  {p}  [{e.get('pf') or '?'}]"
            f"{_cloud(p)}{m}")


def _tasks(img, notes):
    """Scheduled tasks with the command parsed out."""
    out = []
    for r in _T._try(img, "tasks", notes):
        xml = r.get("raw_data") or ""
        cmd = re.search(r"<Command>(.*?)</Command>", xml)
        arg = re.search(r"<Arguments>(.*?)</Arguments>",
                        xml)
        if not cmd:
            continue
        out.append({
            "uri": r.get("uri") or r.get("task_path") or "",
            "author": r.get("author") or "",
            "user": r.get("user_id") or "",
            "cmd": cmd.group(1),
            "args": arg.group(1) if arg else "",
            "hidden": r.get("hidden")})
    return out
CLOUD_MARK = "<- cloud storage client"
CLOUD = re.compile(r"googledrive|google\\drive|icloud|dropbox"
                   r"|megasync|nextcloud", re.I)
LABEL_MARK = "<- empty root entry, may be the volume label"


def _cloud(path):
    return f"  {CLOUD_MARK}" if CLOUD.search(str(path)) else ""


def _label(path, size):
    """A FAT volume label can list as an empty root file."""
    root = str(path).count("/") <= 1
    return (f"  {LABEL_MARK}"
            if root and str(size) == "0" else "")


def _parse_7z(text):
    """Rows from `7z l -slt`, shaped like walkfs records."""
    rows = []
    for block in text.split("\n\n"):
        kv = dict(line.split(" = ", 1)
                  for line in block.splitlines()
                  if " = " in line)
        if "Path" in kv and "Folder" in kv:
            rows.append({
                "path": "/" + kv["Path"].replace("\\", "/"),
                "type": "dir" if kv["Folder"] == "+" else "file",
                "size": kv.get("Size"),
                "mtime": kv.get("Modified"),
                "btime": kv.get("Created")})
    return rows


def _disc(img, notes):
    """Files on a disc image: dissect can't read ISO 9660 or
    UDF, so 7-Zip lists them from a temporary raw copy."""
    try:
        out = _T._key(img) / "disc.json"
        if out.exists():
            return json.loads(out.read_text())
        from dissect.target import container
        c = container.open(str(img))
        c.seek(32768)
        head = c.read(2048 * 4)
        marks = [head[i + 1:i + 6] for i in range(0, 8192, 2048)]
        rows = []
        if any(m[:4] == b"NSR0" or m == b"CD001" for m in marks):
            with tempfile.TemporaryDirectory() as tmp:
                raw = Path(tmp) / "disc.iso"
                c.seek(0)
                with open(raw, "wb") as f:
                    while chunk := c.read(1 << 24):
                        f.write(chunk)
                r = subprocess.run(
                    ["7z", "l", "-slt", str(raw)],
                    capture_output=True, text=True,
                    timeout=_T.TIMEOUT)
            rows = _parse_7z(r.stdout)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(rows))
        return rows
    except Exception as e:
        notes.append(f"disc listing: unavailable ({e})")
        return []


def _stamp(v):
    """A record's UTC time, or a disc's time as 7-Zip gives it,
    with no time zone claimed."""
    v = str(v or "")
    return _ts(v) if "T" in v else (v or "-")


def _media(img, notes):
    """A volume with no Windows install, such as a USB stick or
    a disc: Windows artefacts can't exist, so list its files."""
    found = _T._try(img, "walkfs", notes) or _disc(img, notes)
    rows = [r for r in found
            if r.get("type") != "dir" and "$" not in str(
                r.get("path")).split("/")[-1][:1]
            and "system volume information"
            not in str(r.get("path")).lower()]
    rows.sort(key=lambda r: str(r.get("path")))
    lines = [f"== {img.name} (domain None)",
             f"   image: {img}", *_hash_row(img),
             *_label_row(img, notes),
             f"\n-- {img.name} | Removable or data volume: no "
             "Windows install, so no Windows artefacts. Files "
             f"({min(len(rows), _T.MEDIA_CAP)} of {len(rows)}; "
             "modified, created, size, path)"]
    for r in rows[:_T.MEDIA_CAP]:
        p = r.get("path")
        lines.append(f"   {_stamp(r.get('mtime'))}  "
                     f"{_stamp(r.get('btime'))}  "
                     f"{r.get('size')}  {p}{_arc(p)}"
                     f"{_label(p, r.get('size'))}")
    if not rows:
        lines.append("   no files read: the volume may use a "
                     "format this tool can't read, so this is "
                     "not evidence that it's empty")
    return lines, [], set(), {"rdp": [], "profiles": []}


DISC_MARK = ("<- staged to burn, then opened from another "
             "drive")
OTHER_DRIVE = re.compile(
    r"(?:file:///)?\b([d-z]):[\\/](?:[^\s|]*[\\/])?"
    r"([^\\/\s|]+\.\w{2,5})\b", re.I)


ROW_TIME = re.compile(r"(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d:\d\d)")


def _row_time(x):
    m = ROW_TIME.search(x)
    return f"{m.group(1)} {m.group(2)}" if m else None


def _mark_disc(lines):
    """A file staged in the burn folder, then opened from
    another drive letter under the same name: the disc (or
    a copy) was written and read back. Marks those rows;
    only an open after the staging counts (a same-named installer on
    another drive from days before is not one)."""
    staged = {}
    for x in lines:
        m = re.search(r"\\burn\\burn\\([^\\\s]+)", x, re.I)
        t = _row_time(x)
        if m and t:
            k = m.group(1).lower()
            staged[k] = min(staged.get(k, t), t)
    if not staged:
        return lines
    out = []
    for x in lines:
        t = _row_time(x)
        hit = t and any(
            m.group(2).lower() in staged
            and t > staged[m.group(2).lower()]
            for m in OTHER_DRIVE.finditer(x))
        out.append(f"{x}  {DISC_MARK}" if hit
                   and DISC_MARK not in x else x)
    return out
PERSIST_MARK = ("<- starts a binary from a user-writable "
                "folder: persistence")


def _builtin_wmi(row):
    text = str(row).lower()
    return "kerncap.vbs" in text and "loadpercentage" in text


def _wmi(img, notes):
    """WMI event subscriptions (persistence)."""
    rows = _T._try(img, "cim.consumerbindings", notes)
    real = [r for r in rows if not _builtin_wmi(r)]
    off = len(rows) - len(real)
    left = (f"; {off} built-in Windows subscription left out: "
            "BVTFilter, KernCap.vbs") if off else ""
    rows = real
    lines = [f"\n-- WMI event subscriptions "
             f"({len(rows)}; T1546.003 if not built-in{left})"]
    skip = ("hostname", "domain")
    for r in rows[:_T.CAP]:
        keep = {k: v for k, v in r.items() if v
                and not k.startswith("_")
                and k not in skip}
        lines.append(f"   {keep}")
    _cut = left_out(min(_T.CAP, len(rows)), len(rows))
    if _cut:
        lines.append(_cut)
    return lines


def _host_amcache(am):
    """_host's Amcache section: its lines and its flags, sorted."""
    lines, flags = [], []
    for r in am:
        p = _norm(r.get("path"))
        win = p.startswith("c:\\windows\\")
        if (win and not r.get("is_oscomponent")
                and not r.get("publisher")) or _odd(p):
            flags.append({
                "path": p,
                "name": (r.get("name") or "").lower(),
                "sha1": (r.get("digest") or {}).get("sha1"),
                "seen": r.get("mtime_regf"),
                "linked": r.get("link_date"),
                "made": " | ".join(x for x in (
                    r.get("product_name"), r.get("publisher"))
                    if x),
                "pub": (r.get("publisher") or "").strip(),
                "log": r.get("log"),
                "responder": bool(RESPONDER.search(p))})
    flags.sort(key=lambda f: f["seen"] or "")
    show, plain = _amcache_shown(flags)
    lines.append(f"\n-- Amcache: unusual binaries "
                 f"({len(flags)} of {len(am)}; {plain} "
                 f"outside AppData, caches and responder tools,"
                 f" listed first; "
                 f"{len(show)} shown)")
    lines.append("   (non-OS, no publisher, in Windows "
                 "folder or a user-writable path; [product | "
                 "publisher] from the file's version info)")
    for f in show:
        lines.append(f"   {_ts(f['seen'])}  {f['path']}  "
                     f"sha1={f['sha1']}  "
                     f"pe-date={_ts(f['linked'])[:10]}"
                     + (f"  [{f['made']}]" if f.get("made")
                        else "")
                     + _tool_mark(f.get("made"), f["path"])
                     + (f"  {LOG_MARK}" if f.get("log") else "")
                     + (f"  {RESPONDER_MARK}"
                        if f.get("responder") else "")
                     + (f"  {ARCHIVE_MARK}"
                        if FROM_ARCHIVE.search(f["path"])
                        else ""))
    return lines, flags


def _host_prefetch(pf):
    """_host's Prefetch section."""
    lines = []
    odd = [e for e in pf if _odd(e["path"])]
    lines.append(f"\n-- Prefetch: {len(pf)} executables "
                 "(time = last run; [the .pf file])")
    lines.append(f"   in user-writable paths "
                 f"({len(odd)}):")
    for e in odd[-_T.CAP:]:
        lines.append(_pf_row(e))
    lines.append(f"   latest {RECENT} runs:")
    for e in pf[-RECENT:]:
        lines.append(_pf_row(e))
    return lines


def _host_writable(sc, bam):
    """_host's Shimcache and BAM sections."""
    lines = []
    for label, rows, tkey in (
            ("Shimcache", sc, "last_modified"),
            ("BAM", bam, "ts")):
        best = {}
        for r in rows:
            p = _norm(r.get("path"))
            t = r.get(tkey) or ""
            if _odd(p) and t >= (best.get(p) or ("",))[0]:
                best[p] = (t, r)
        hit = sorted((r for _, r in best.values()),
                     key=lambda r: r.get(tkey) or "")
        lines.append(f"\n-- {label}: user-writable paths "
                     f"({len(hit)} of {len(rows)})")
        for r in hit[-_T.CAP:]:
            lines.append(f"   {_ts(r.get(tkey))}  "
                         f"{_norm(r.get('path'))}"
                         f"{_cloud(r.get('path'))}")
    return lines


def _host_services(svc):
    """_host's Services section: its lines and the services' flags."""
    lines, flags = [], []
    hit = []
    for r in svc:
        own = "own process" in (r.get("type") or "").lower()
        bare = not r.get("displayname")
        if (own and bare) or _odd(r.get("imagepath")):
            hit.append(r)
    hit.sort(key=lambda r: r.get("ts") or "")
    lines.append(f"\n-- Services: suspicious "
                 f"({len(hit)} of {len(svc)})")
    lines.append("   (own-process with no display name, "
                 "or binary in a user-writable path)")
    for r in hit:
        flags.append({
            "path": _norm(r.get("imagepath")),
            "name": _base(r.get("imagepath")),
            "sha1": None, "seen": r.get("ts"),
            "linked": None, "service": True})
    for r in hit[-_T.CAP:]:
        lines.append(
            f"   {_ts(r.get('ts'))}  {r.get('name')}  "
            f"{r.get('imagepath')} {r.get('imagepath_args')}"
            f"  start={r.get('start')}  "
            f"as={r.get('objectname')}")
    return lines, flags


def _host_runkeys(img, rk, notes, decode):
    """_host's Run keys section."""
    lines = []
    lines.append(f"\n-- Run keys ({len(rk)})")
    lines.append("   (time = key last written, shared by "
                 "every value in that key)")
    for r in sorted(rk, key=lambda r: r.get("ts") or ""):
        c = r.get("command") or {}
        exe = c.get("executable") if isinstance(c, dict) \
            else c
        args = " ".join(c.get("args") or []) \
            if isinstance(c, dict) else ""
        mark = "  <- user-writable" if _odd(exe) else ""
        lines.append(f"   {_ts(r.get('ts'))}  "
                     f"{r.get('name')}: {exe} {args}"
                     f"  [{r.get('key')}]{mark}")
        m = REG_READ.search(f"{exe} {args}")
        if not m:
            enc = PS_ENC.search(f" {exe} {args}")
            if enc and decode:
                lines.append(f"     -> value {r.get('name')} "
                             "holds encoded PowerShell, decoded:")
                lines += ["  " + x for x in decode(enc.group(1))]
            continue
        hive, path, name = m.groups()
        data = _reg_value(img, hive, path, name, notes)
        where = f"{hive}\\{path}\\{name}"
        if not data:
            lines.append(f"     -> reads {where}: "
                         "value not found in image")
            continue
        lines.append(f"     -> reads {where} "
                     f"({len(data)} chars), decoded:")
        if decode:
            lines += ["  " + x for x in decode(data)]
        else:
            lines.append(f"       {data[:120]}...")
    return lines


def _host_tasks(tk, rk, svc):
    """_host's Scheduled tasks section: its lines and the persisted
    binaries (held)."""
    lines = []
    def _ms(t):
        a = t["author"].lower()
        u = t["uri"].lower().lstrip("\\")
        return (u.startswith("microsoft\\")
                or u in BUILTIN_TASKS
                or a.startswith("$(@")
                or "microsoft" in a)
    hit = [t for t in tk
           if _odd(t["cmd"]) or not _ms(t)]
    held = _persisted(tk, rk, svc)
    lines.append(f"\n-- Scheduled tasks: non-Microsoft "
                 f"or user-writable ({len(hit)} of "
                 f"{len(tk)})")
    for t in hit[:_T.CAP]:
        h = "  hidden" if t["hidden"] else ""
        e = _exe_path(f"{t['cmd']} {t.get('args', '')}")
        m = (f"  {PERSIST_MARK}" if e and _base(e) in held
             else "")
        lines.append(f"   {t['uri']}: {t['cmd']} "
                     f"{t['args']}  author={t['author']}"
                     f"  user={t['user']}{h}{m}")
    _cut = left_out(min(_T.CAP, len(hit)), len(hit))
    if _cut:
        lines.append(_cut)
    return lines, held


def _host_named(lines, more, first, img):
    """_host's last step: the disc marks, then the host named on
    every section."""
    host = first.get("hostname") or img.name
    both = _mark_disc(lines + more)
    lines, more = both[:len(lines)], both[len(lines):]
    out = lines[:2] + [
        f"\n-- {host} | " + x[4:]
        if x.startswith("\n-- ") else x
        for x in lines[2:] + more]
    return out


def _host(img, notes, decode=None):
    """Triage one image. Returns (lines, flags, ips)."""
    lines, flags = [], []

    pf = _prefetch(img, notes)
    am = _T._try(img, "amcache.application_files", notes)
    have = ({_norm(r.get("path")) for r in am},
            {((r.get("digest") or {}).get("sha1") or "").lower()
             for r in am} - {""})
    am += _amcache_more(img, have, notes)
    sc = _T._try(img, "shimcache", notes)
    bam = _T._try(img, "bam", notes)
    svc = _T._try(img, "services", notes)
    rk = _T._try(img, "runkeys", notes)
    tk = _tasks(img, notes)
    if not (pf or am or sc or bam or svc or rk or tk) and (
            img.suffix.lower() == ".e01"):
        return _media(img, notes)

    first = next((r for r in svc + am + rk if
                  r.get("hostname")), {})
    lines.append(f"== {first.get('hostname', img.name)}"
                 f" (domain {first.get('domain')})")
    lines.append(f"   image: {img}")
    lines += _hash_row(img)
    lines += _system(img, notes)

    part, flags = _host_amcache(am)
    lines += part
    lines += _host_prefetch(pf)
    lines += _host_writable(sc, bam)
    part, served = _host_services(svc)
    lines += part
    flags += served
    lines += _host_runkeys(img, rk, notes, decode)
    part, held = _host_tasks(tk, rk, svc)
    lines += part
    lines += _wmi(img, notes)

    bulk, impact = _bulk(img, notes)
    lines += bulk

    mine = [f for f in flags if not f.get("responder")]
    run = _first_run(held, pf, sc, bam, am)
    core = _anchor_times(run, mine, impact)
    lines += _account_lines(_accounts(img, notes),
                            min(core, default=None),
                            _security_start(img, notes))
    lines += _usb(_T._try(img, "usb", notes))
    lines += _net_drives(_T._try(img, "mru.networkdrive", notes))
    lines += _mail(img, notes)
    lines += _sticky_lines(_sticky_notes(img, notes))
    lines += _renames(img, notes)
    more, ips, ev = _tier2(img, notes,
                           min(core, default=None),
                           {f["name"] for f in flags
                            if f["path"].startswith(
                                "c:\\windows\\")},
                           impact,
                           _cleanup_times(img, notes, pf))
    return _host_named(lines, more, first, img), flags, ips, ev
