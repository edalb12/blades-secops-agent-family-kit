"""What network.py writes about the files tshark carried over HTTP and
the alerts Suricata raised."""
import hashlib
import json
import re
import shutil
import subprocess

from .. import rows as R
from .network_base import FILE_EXT, TS_FORM, _iso, _ts
from .network_rows import _N, _code_row, _size

FILES_SECTION = "Files carried over HTTP"
ALERTS_SECTION = "Suricata alerts (ET Open)"
CODE_MADE = {
    FILES_SECTION: {
        "size": ("a size code formatted", None),
        "kind": ("the type code named from the first bytes", None),
        "sha": ("a SHA1 code computed", re.compile(r"[0-9a-f]{40}")),
        "n": _N, "nbytes": ("a size in bytes code read", None)},
    ALERTS_SECTION: {
        "n": _N, "t": ("a time code formatted (_ts)", TS_FORM)},
}

C2_MARK = "<- the rule names C2 traffic: possible C2"

MAGIC = [(b"MZ", "Windows executable"),
         (b"\x7fELF", "Linux executable"),
         (b"PK\x03\x04", "zip archive"),
         (b"Rar!", "rar archive"),
         (b"7z\xbc\xaf", "7z archive"),
         (b"%PDF", "PDF"), (b"\x1f\x8b", "gzip"),
         (b"!<arch>", "Debian package or ar archive"),
         (b"\xd0\xcf\x11\xe0", "Office or MSI (OLE) file"),
         (b"#!", "script")]
EXE_NAMES = re.compile(
    r"\.(exe|dll|scr|sys|com|cpl|ocx|bin|elf|so|out|run)$|"
    r"^[^.]+$", re.I)


TEXT_NAMES = re.compile(
    r"^[^.]+$|^\.\w+$|\.(sh|bash|py|pl|ps1|bat|cmd|vbs|txt|"
    r"conf|cfg|ini|service|timer|cron|rc|profile)$", re.I)
CRON_LINE = re.compile(r"^\s*(@\w+|([\d*/,-]+\s+){5})\S")
TEXT_LINES = 8


def _text(b):
    """b as text, or None if it isn't (or is huge)."""
    if len(b) > 1 << 20 or not b.strip():
        return None
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    bad = sum(1 for c in s if not (c.isprintable()
                                   or c in "\r\n\t"))
    return s if bad <= len(s) * 0.02 else None


def _lines(s, n=TEXT_LINES):
    """The lines that do something: no blanks or comments
    (a #! line stays), each cut short, cron lines marked."""
    keep = [l.strip() for l in s.splitlines() if l.strip()
            and (not l.lstrip().startswith("#")
                 or l.lstrip().startswith("#!"))]
    out = [R.Row(FILES_SECTION, "    | {line}", {"line": l[:160]},
                 (R.Mark("CRON", "<- runs on a schedule (cron)"),)
                 if CRON_LINE.match(l) else ())
           for l in keep[:n]]
    if len(keep) > n:
        out.append(R.Row(FILES_SECTION, "    | ... {n} more lines",
                         {"n": len(keep) - n}))
    return out


B64 = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _decoded(s, depth=2):
    """Text hidden in s as base64, gzip'd or zlib'd or not
    (msfvenom's Python stagers, PowerShell's
    FromBase64String): each piece that decodes to text,
    and what that hides in turn."""
    import base64
    import gzip
    import zlib
    out = []
    for m in B64.findall(s)[:5]:
        try:
            b = base64.b64decode(m + "=" * (-len(m) % 4))
            if b[:2] == b"\x1f\x8b":
                b = gzip.decompress(b)
            elif b[:1] == b"\x78":
                b = zlib.decompress(b)
        except Exception:
            continue
        t = _text(b)
        if t is None:
            continue
        out.append(_code_row(FILES_SECTION, "    decoded from base64:"))
        out += _lines(t)
        if depth > 1:
            out += _decoded(t, depth - 1)
    return out


def _tar(name, body):
    """A package member as a tarfile, or None."""
    import io
    import tarfile
    if name.endswith(".zst"):
        exe = shutil.which("zstd")
        if not exe:
            return None
        try:
            body = subprocess.run(
                [exe, "-dc"], input=body,
                capture_output=True, timeout=60).stdout
        except subprocess.TimeoutExpired:
            return None
    try:
        return tarfile.open(fileobj=io.BytesIO(body))
    except (tarfile.TarError, OSError, EOFError):
        return None


def _deb_member(part, n, m, tf):
    """The rows for one member of a package's control or data."""
    if part == "control":
        if n.split("/")[-1] not in ("preinst", "postinst", "prerm",
                                    "postrm"):
            return []
        head = R.Row(FILES_SECTION, "    {member} (runs as root on install "
                     "or removal):", {"member": n})
    else:
        head = R.Row(FILES_SECTION, "    installs /{member} ({nbytes} B)",
                     {"member": n, "nbytes": m.size})
    out = [head]
    if m.size > 1 << 20:
        return out
    t = _text(tf.extractfile(m).read())
    if t is not None:
        out += _lines(t) + _decoded(t)
    return out


def _deb_part(part, name, body):
    """The rows for a package's control or data archive."""
    import tarfile
    tf = _tar(name, body)
    if tf is None:
        return [_code_row(FILES_SECTION, f"    {part} files: can't be read"
                          + (" (zstd isn't installed)"
                             if name.endswith(".zst")
                             and not shutil.which("zstd") else ""))]
    out = []
    try:
        for m in tf.getmembers():
            if m.isfile():
                out += _deb_member(part, m.name.lstrip("./"), m, tf)
    except (tarfile.TarError, OSError, EOFError):
        out.append(_code_row(FILES_SECTION, f"    {part} files: can't be read"))
    return out


def _deb_rows(b):
    """What a Debian package does when installed: its
    install scripts (postinst and the like, run as root)
    and the files it installs, text ones shown and any
    base64 inside them decoded. A trojanised package works
    from one or the other (a Python stager in /usr/bin
    hiding a .bashrc edit and a call home in base64)."""
    if not b.startswith(b"!<arch>\n"):
        return []
    i, out = 8, []
    while i + 60 <= len(b):
        name = b[i:i + 16].decode("ascii", "replace").strip()
        name = name.rstrip("/")
        try:
            size = int(b[i + 48:i + 58].decode().strip())
        except ValueError:
            break
        body = b[i + 60:i + 60 + size]
        i += 60 + size + (size % 2)
        part = name.split(".")[0]
        if part not in ("control", "data") or \
                not name.startswith(part + ".tar"):
            continue
        out += _deb_part(part, name, body)
    return out


def _deb_scripts(b):
    """_deb_rows as text lines."""
    return [R.render_row(r) for r in _deb_rows(b)]


FORM_NAME = re.compile(rb'filename=("?)([^";\r\n]+)\1', re.I)


def _form_files(b):
    """(file name, content) for each file in a form upload
    (multipart/form-data body). [] when b isn't one."""
    if not b.startswith(b"--"):
        return []
    mark = b.split(b"\r\n", 1)[0]
    if len(mark) < 4 or len(mark) > 200:
        return []
    out = []
    for part in b.split(mark)[1:]:
        head, sep, body = part.partition(b"\r\n\r\n")
        m = FORM_NAME.search(head)
        if not (sep and m):
            continue
        if body.endswith(b"\r\n"):
            body = body[:-2]
        name = m.group(2).decode("utf-8", "replace")
        out.append((name.replace("\\", "/")
                    .rsplit("/", 1)[-1] or "unnamed", body))
    return out


def _zip_rows(b, n=12):
    """What a zip holds, as rows under its row."""
    import io
    import zipfile
    try:
        z = zipfile.ZipFile(io.BytesIO(b))
        info = z.infolist()
    except Exception:
        return []
    out = [R.Row(FILES_SECTION, "    | holds {name} ({size})",
                 {"name": i.filename[:80], "size": _size(i.file_size)})
           for i in info[:n]]
    if len(info) > n:
        out.append(R.Row(FILES_SECTION, "    | ... {n} more files",
                         {"n": len(info) - n}))
    return out


def _zip_names(b, n=12):
    """_zip_rows as text lines."""
    return [R.render_row(r) for r in _zip_rows(b, n)]


def _exported(d):
    """[(name, content, form)] for every object tshark exported to d,
    a form upload's files listed under their own names, uploads first
    (beacons can fill the rows below)."""
    found = []
    for f in sorted(d.iterdir()):
        b = f.read_bytes()
        name = re.sub(r"\(\d+\)(?=\.|$)", "", f.name)
        up = _form_files(b)
        found += [(n, c, name) for n, c in up] or [
            (name, b, None)]
    found.sort(key=lambda x: x[2] is None)
    return found


def _kind_text(name, b):
    """(kind, text) of a file: its magic, and its text when it's a
    script or config worth reading."""
    kind = next((k for m, k in MAGIC if b.startswith(m)), None)
    page = b.lstrip()[:1] == b"<"
    text = (None if kind or page
            or not TEXT_NAMES.search(name) else _text(b))
    if text is not None:
        kind = "text"
    return kind, page, text


def _by_content(found):
    """(sha1 -> [names, size, kind, copies...], sha1 -> (bytes, text),
    sha1 -> the request it went up in)."""
    same, body, sent = {}, {}, {}
    for name, b, form in found:
        kind, page, text = _kind_text(name, b)
        if not kind and not form and (
                page or not FILE_EXT.search(name)):
            continue
        sha = hashlib.sha1(b).hexdigest()
        if form:
            sent[sha] = form
        x = same.setdefault(sha, [[], len(b), kind])
        body.setdefault(sha, (b, text))
        if name not in x[0]:
            x[0].append(name)
        x.append(None)
    return same, body, sent


def _file_row(sha, names, size, kind, copies, sent):
    form = "- {names}: {size}, {kind}, SHA1 {sha}"
    cols = {"names": ", ".join(n[:60] for n in names[:4]),
            "size": _size(size), "kind": kind or "unknown type", "sha": sha}
    if len(copies) > 1:
        form += ", {n} copies"
        cols["n"] = len(copies)
    marks = []
    if kind and "executable" in kind and any(
            not EXE_NAMES.search(n) for n in names):
        marks.append(R.Mark("DISGUISE", "<- executable content under "
                            "another file name"))
    if sha in sent:
        marks.append(R.Mark("FORMUP", "<- sent from the client in a form "
                            "upload (POST .../{req})",
                            {"req": sent[sha][:40]}))
    return R.Row(FILES_SECTION, form, cols, tuple(marks))


def _file_more(sha, b, text, kind, sent):
    """The rows under a file's row: what a zip holds, a script's
    lines, a package's install scripts."""
    more = []
    if sha in sent and kind == "zip archive":
        more = _zip_rows(b)
    if kind == "text" or kind == "script":
        t = (text if text is not None
             else b.decode("utf-8", "replace"))
        more = _lines(t) + _decoded(t)
    elif kind and kind.startswith("Debian"):
        more = _deb_rows(b)
    return more


def object_rows(d):
    """Files carried over HTTP, from the folder d tshark exported
    them into. A file sent up in a form is listed under its own name
    and marked; a zip sent that way shows what it holds."""
    same, body, sent = _by_content(_exported(d))
    out, shown = [], 0
    for sha, (names, size, kind, *copies) in same.items():
        out.append(_file_row(sha, names, size, kind, copies, sent))
        b, text = body[sha]
        more = _file_more(sha, b, text, kind, sent)
        if shown < 60:
            out += more
            shown += len(more)
    return R.capped(out, 90)


def _eve_groups(text):
    """({signature: record}, protocol-anomaly count) from eve.json."""
    g, noise = {}, 0
    for line in text.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("event_type") != "alert":
            continue
        a = e.get("alert", {})
        sig = a.get("signature", "")
        if sig.startswith("SURICATA "):
            noise += 1
            continue
        t = _iso(e.get("timestamp"))
        x = g.setdefault(sig, {"n": 0, "sev": a.get(
            "severity", 3), "first": t, "pairs": set()})
        if t and (not x["first"] or t < x["first"]):
            x["first"] = t
        x["n"] += 1
        x["pairs"].add(f"{e.get('src_ip')} -> "
                       f"{e.get('dest_ip')}:"
                       f"{e.get('dest_port')}")
    return g, noise


def _alert_row(sig, x):
    marks = ()
    if re.search(r"\b(cnc|c2)\b", sig, re.I):
        marks = (R.Mark("C2", C2_MARK),)
    return R.Row(ALERTS_SECTION, "- [sev {sev}] {sig}: {n} hits, first {t}, "
                 "{pairs}", {"sev": x["sev"], "sig": sig, "n": x["n"],
                             "t": _ts(x["first"]),
                             "pairs": "; ".join(sorted(x["pairs"])[:3])},
                 marks)


def eve_rows(text):
    """Suricata alerts, from the text of its eve.json, as Rows."""
    g, noise = _eve_groups(text)
    out = [_alert_row(sig, x) for sig, x in sorted(
        g.items(), key=lambda kv: (kv[1]["sev"], -kv[1]["n"]))[:25]]
    if noise:
        out.append(R.Row(ALERTS_SECTION, "- {n} Suricata protocol-anomaly "
                         "events not listed", {"n": noise}))
    return out
