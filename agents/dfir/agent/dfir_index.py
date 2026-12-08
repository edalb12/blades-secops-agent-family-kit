"""The evidence index writer: one file that names every file of a
case's evidence by path, size and sha256, so a request can reference
the evidence as one file.

  python3 -I -m dfir_index CASE [--lab DIR]"""
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

CASE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
INDEX_DIR = "indexes"
FORMAT = "dfir-evidence-index/1"
CHUNK = 1024 * 1024
_NOATIME = getattr(os, "O_NOATIME", 0)


class Refused(Exception):
    """A plain reason, no value in it."""


def _open_ro(path):
    """A read-only descriptor on a regular file: no follow, no
    access-time update when the system allows it. None when the entry
    is not a regular file."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags | _NOATIME)
    except PermissionError:
        fd = os.open(path, flags)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        return None
    return fd


def _sha256(fd):
    h, size = hashlib.sha256(), 0
    while True:
        b = os.read(fd, CHUNK)
        if not b:
            return h.hexdigest(), size
        h.update(b)
        size += len(b)


def walk(evidence):
    """([{path, sha256, size}] sorted by path, skipped count)."""
    files, skipped = [], 0
    for dirpath, dirs, names in os.walk(evidence, followlinks=False):
        dirs.sort()
        for name in sorted(names):
            full = os.path.join(dirpath, name)
            if not stat.S_ISREG(os.lstat(full).st_mode):
                skipped += 1
                continue
            fd = _open_ro(full)
            if fd is None:
                skipped += 1
                continue
            try:
                digest, size = _sha256(fd)
            finally:
                os.close(fd)
            files.append({"path": Path(full).relative_to(evidence).as_posix(),
                          "sha256": digest, "size": size})
        skipped += sum(1 for d in dirs if os.path.islink(os.path.join(dirpath, d)))
    files.sort(key=lambda f: f["path"])
    return files, skipped


def index_bytes(case, files):
    doc = {"format": FORMAT, "case": case, "files": files}
    return (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def _inside(child, parent):
    return child == parent or parent in child.parents


def write_index(case, lab):
    """Write <lab>/indexes/<case>.json. Returns {files, bytes, skipped,
    sha256, wrote, out}. Refused (a plain reason) for a bad case name,
    a missing evidence folder, or an output that would land inside the
    evidence."""
    if not (isinstance(case, str) and CASE_RE.match(case)) or case == INDEX_DIR:
        raise Refused("the case name is not a plain slug, or is the index folder")
    lab = Path(lab)
    evidence = lab / case
    if evidence.is_symlink() or not evidence.is_dir():
        raise Refused("the case has no evidence folder under the lab folder")
    out_dir = lab / INDEX_DIR
    if out_dir.is_symlink():
        raise Refused("the index folder is a symlink")
    out = out_dir / (case + ".json")
    ev_real = evidence.resolve()
    if _inside(out_dir.resolve(), ev_real) or _inside(out.resolve(), ev_real):
        raise Refused("the index would land inside an evidence folder")
    files, skipped = walk(evidence)
    data = index_bytes(case, files)
    wrote = not (out.is_file() and out.read_bytes() == data)
    if wrote:
        out_dir.mkdir(exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=out_dir, prefix=".index-")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(tmp, out)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
    return {"files": len(files), "bytes": sum(f["size"] for f in files),
            "skipped": skipped, "sha256": hashlib.sha256(data).hexdigest(),
            "wrote": wrote, "out": out}


def main(argv):
    import argparse
    ap = argparse.ArgumentParser(description="DFIR evidence index writer")
    ap.add_argument("case")
    ap.add_argument("--lab", default=str(Path.home() / "lab"))
    a = ap.parse_args(argv)
    try:
        r = write_index(a.case, a.lab)
    except Refused as x:
        print(f"refused: {x}", file=sys.stderr)
        return 2
    print(f"{a.case} files {r['files']} bytes {r['bytes']} skipped {r['skipped']} "
          f"sha256 {r['sha256']} {'wrote' if r['wrote'] else 'unchanged'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
