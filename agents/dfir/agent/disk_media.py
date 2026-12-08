"""Removable and data volumes: an image's own EWF hashes and a volume's
label read from its UDF, exFAT or FAT header, with their rows. disk.py
imports every name back.
"""
import struct


EVF = b"EVF\x09\r\n\xff\x00"


def _ewf_hashes(img):
    """The MD5 and SHA1 an E01 stored when it was made
    (its hash and digest sections, in the last segment),
    or {}. Read, not re-computed: hashing the image on
    every run would take minutes."""
    if not img.suffix.lower().startswith(".e"):
        return {}
    try:
        from dissect.evidence.ewf.ewf import find_files
        segs = find_files(img) or [img]
    except Exception:
        segs = [img]
    got = {}
    for seg in reversed(segs):
        try:
            with open(seg, "rb") as f:
                if f.read(8) != EVF:
                    return {}
                off, seen = 13, set()
                while off not in seen:
                    seen.add(off)
                    f.seek(off)
                    d = f.read(76)
                    if len(d) < 76:
                        break
                    kind = d[:16].rstrip(b"\0")
                    nxt = struct.unpack_from("<Q", d, 16)[0]
                    if kind == b"digest":
                        b = f.read(36)
                        got["md5"], got["sha1"] = b[:16], b[16:]
                    elif kind == b"hash":
                        got.setdefault("md5", f.read(16))
                    if kind == b"done" or nxt in (0, off):
                        break
                    off = nxt
        except OSError:
            return {}
        if got:
            break
    return {k: v.hex().upper() for k, v in got.items()
            if len(v) in (16, 20) and any(v)}


def _hash_row(img):
    h = _ewf_hashes(img)
    if not h:
        return []
    return ["   hashes stored in the image at acquisition "
            "(not re-computed): "
            + ", ".join(f"{k.upper()} {v}" for k, v in h.items())]


def _dstring(b):
    """A UDF dstring: compression ID, text, length byte."""
    n = b[-1] if b else 0
    if n < 2:
        return ""
    if b[0] == 8:
        return b[1:n].decode("latin-1").strip()
    if b[0] == 16:
        return b[1:n].decode("utf-16-be", "replace").strip()
    return ""


def _udf_label(fh):
    """A UDF disc's logical volume name, what Windows shows
    as its label, from the anchor at sector 256 (2048-byte
    sectors), or ''. dissect has no UDF reader."""
    def at(n):
        fh.seek(n * 2048)
        return fh.read(2048)
    a = at(256)
    if len(a) < 24 or struct.unpack_from("<H", a)[0] != 2:
        return ""
    length, loc = struct.unpack_from("<II", a, 16)
    pvd = ""
    for i in range(min(length // 2048, 64)):
        d = at(loc + i)
        tag = struct.unpack_from("<H", d)[0] if len(d) > 2 else 8
        if tag == 6:
            return _dstring(d[84:212]) or pvd
        if tag == 1 and not pvd:
            pvd = _dstring(d[24:56])
        if tag == 8:
            break
    return pvd


def _exfat_label(ex):
    """exFAT's label entry: its length byte counts the
    characters, and a label longer than the 11-character
    field runs on into the 8 bytes after it (dissect reads
    only the 11: 'Authorized USB' came out 'Authorized')."""
    try:
        ve = ex.root_directory.volume_entry
        raw = ve.dumps()[2:32].decode("utf-16-le", "replace")
        return raw[:ve.label_length].strip("\x00 ")
    except Exception:
        return (getattr(ex, "volume_label", "") or "").strip()


def _fat_label(ff):
    """FAT's root label entry, as its 11 raw bytes (dissect
    names it like an 8.3 file, with a dot added), else the
    boot sector's copy unless it's NO NAME."""
    for e in ff.root.iterdir():
        if e.is_volume_id() and not e.is_directory():
            raw = bytes(e.dirent.DIR_Name).decode(
                getattr(ff, "encoding", "ibm437"), "replace")
            if raw.strip():
                return raw.strip()
    lab = (ff.volume_label or "").strip()
    return lab if lab.upper() != "NO NAME" else ""


def _volume_label(img, notes):
    """(label, file system) of a removable or data volume:
    exFAT's label entry, FAT's root label entry (the boot
    sector's copy is often NO NAME), or a UDF disc's."""
    try:
        from dissect.target import Target, container
        t = Target.open(str(img))
        for fs in t.filesystems:
            ex = getattr(fs, "exfat", None)
            if ex is not None and _exfat_label(ex):
                return _exfat_label(ex), "exFAT"
            ff = getattr(fs, "fatfs", None)
            if ff is not None and _fat_label(ff):
                return _fat_label(ff), "FAT"
        lab = _udf_label(container.open(str(img)))
        if lab:
            return lab, "UDF"
    except Exception as e:
        notes.append(f"volume label: {type(e).__name__}: "
                     f"{str(e)[:60]}")
    return "", ""


VOLUME_MARK = "<- removable or data volume"


def _label_row(img, notes):
    lab, fs = _volume_label(img, notes)
    return ([f"   volume label: {lab} ({fs})  {VOLUME_MARK}"]
            if lab else [])
