"""Event logs collected while Windows was still writing them."""
import hashlib
import json
import os
import shutil
import struct
import zlib
from pathlib import Path

CHUNK = 0x10000
HEAD = 0x1000
SIG = 0x2A2A
VERSION = 2


def _records(x, c):
    """(offset in chunk, record ID, size) of each whole
    record in the chunk at c, in order."""
    out, off = [], 512
    while off + 28 <= CHUNK:
        sig, size = struct.unpack_from("<II", x, c + off)
        if sig != SIG or size < 28 or off + size > CHUNK:
            break
        if struct.unpack_from("<I", x, c + off + size - 4)[0] != size:
            break
        rid = struct.unpack_from("<Q", x, c + off + 8)[0]
        out.append((off, rid, size))
        off += size
    return out


def _live(recs, free, prev):
    """The records a chunk holds for real: those its header counts (up
    to the free offset), then those past it while each ID follows the
    one before. A log collected mid-write has its newest records there,
    in order; a filtered or reused log has stale records in the slack,
    whose IDs do not follow, and they are not records of this log.
    prev: the last ID before this
    chunk, or None."""
    out = [r for r in recs if r[0] + r[2] <= free]
    last = out[-1][1] if out else prev
    for r in recs[len(out):]:
        if last is not None and r[1] != last + 1:
            break
        out.append(r)
        last = r[1]
    return out


def repair(b):
    """The log with its headers matching its records, or
    None if they already do (or it isn't an .evtx)."""
    if b[:8] != b"ElfFile\0" or len(b) < HEAD + CHUNK:
        return None
    hbs = struct.unpack_from("<H", b, 40)[0] or HEAD
    x = bytearray(b)
    changed, real, top = False, 0, 0
    for i in range((len(x) - hbs) // CHUNK):
        c = hbs + i * CHUNK
        if x[c:c + 8] != b"ElfChnk\0":
            break
        real = i + 1
        free = struct.unpack_from("<I", x, c + 48)[0]
        recs = _live(_records(x, c), free, top or None)
        if not recs:
            continue
        ids = [r[1] for r in recs]
        top = max(top, max(ids))
        last_off, _, last_size = recs[-1]
        end = last_off + last_size
        last_id = struct.unpack_from("<Q", x, c + 32)[0]
        if end <= free and max(ids) <= last_id:
            continue
        first_nr, _, first_id = struct.unpack_from("<3Q", x, c + 8)
        if not first_id or first_id > ids[0]:
            first_id = ids[0]
        if not first_nr:
            first_nr = first_id
        struct.pack_into("<4Q", x, c + 8, first_nr,
                         first_nr + len(recs) - 1,
                         first_id, max(ids))
        struct.pack_into("<3I", x, c + 44, last_off, end,
                         zlib.crc32(bytes(x[c + 512:c + end])))
        struct.pack_into("<I", x, c + 124, zlib.crc32(
            bytes(x[c:c + 120] + x[c + 128:c + 512])))
        changed = True
    said = struct.unpack_from("<H", x, 42)[0]
    first_chunk = struct.unpack_from("<Q", x, 8)[0]
    if real > said and first_chunk == 0:
        struct.pack_into("<H", x, 42, real)
        struct.pack_into("<Q", x, 16, real - 1)
        changed = True
    if not changed:
        return None
    nxt = struct.unpack_from("<Q", x, 24)[0]
    struct.pack_into("<Q", x, 24, max(nxt, top + 1))
    flags = struct.unpack_from("<I", x, 120)[0]
    struct.pack_into("<I", x, 120, flags & ~1)
    struct.pack_into("<I", x, 124, zlib.crc32(bytes(x[:120])))
    return bytes(x)


def mirror(root, cache):
    """(folder, repaired) where folder holds every .evtx
    under root, at the same relative paths, the ones
    collected mid-write repaired; (None, []) when none
    needed it, so Chainsaw reads root itself. Clean
    logs are hard links where possible. Cached by the
    logs' sizes and times and the repair's VERSION."""
    root = Path(root)
    if root.is_file():
        files, base = ([root] if root.suffix.lower() == ".evtx"
                       else []), root.parent
    else:
        files, base = sorted(root.rglob("*.evtx")), root
    if not files:
        return None, []
    sig = f"repair v{VERSION}|" + "|".join(
        f"{f}:{f.stat().st_size}:{f.stat().st_mtime_ns}" for f in files)
    out = Path(cache) / hashlib.sha1(sig.encode()).hexdigest()[:16]
    done = out / ".repaired.json"
    if done.exists():
        fixed = json.loads(done.read_text())
        return (out if fixed else None), fixed
    fixed, new = [], {}
    for f in files:
        try:
            r = repair(f.read_bytes())
        except OSError:
            continue
        if r:
            new[f] = r
            fixed.append(str(f.relative_to(base)))
    out.mkdir(parents=True, exist_ok=True)
    if fixed:
        for f in files:
            dst = out / f.relative_to(base)
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.exists():
                dst.unlink()
            if f in new:
                dst.write_bytes(new[f])
                continue
            try:
                os.link(f, dst)
            except OSError:
                shutil.copy2(f, dst)
    done.write_text(json.dumps(fixed))
    return (out if fixed else None), fixed
