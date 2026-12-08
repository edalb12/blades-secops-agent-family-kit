"""The core pin's own record of its files.

  python3 -I th/corepin.py CORE_REPO COMMIT
"""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

FORMAT = "secops-core-pin/1"
PIN = Path(__file__).resolve().with_name("core_pin.json")
PACKAGE = "secops_agent_core"


def _git(repo, *args, text=True):
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          capture_output=True, text=text).stdout


def record(repo, commit):
    """The package's files at COMMIT, from git's objects: version,
    the full commit, and {path inside the package: sha256}."""
    commit = _git(repo, "rev-parse", "--verify",
                  f"{commit}^{{commit}}").strip()
    files = {}
    listing = _git(repo, "ls-tree", "-r", "-z", commit, "--", PACKAGE)
    for entry in filter(None, listing.split("\0")):
        meta, path = entry.split("\t", 1)
        _mode, kind, obj = meta.split()
        if kind != "blob" or "__pycache__" in path.split("/"):
            continue
        data = _git(repo, "cat-file", "blob", obj, text=False)
        files[path[len(PACKAGE) + 1:]] = hashlib.sha256(data).hexdigest()
    init = _git(repo, "show", f"{commit}:{PACKAGE}/__init__.py")
    m = re.search(r'^__version__ = "([^"]+)"', init, re.M)
    return {"format": FORMAT, "version": m.group(1) if m else "",
            "commit": commit, "files": dict(sorted(files.items()))}


def load(path=PIN):
    return json.loads(Path(path).read_text())


def installed(pkg):
    """{path inside the package: file} for an installed package,
    cache folders left out."""
    pkg = Path(pkg)
    return {f.relative_to(pkg).as_posix(): f for f in pkg.rglob("*")
            if f.is_file() and "__pycache__" not in f.relative_to(pkg).parts}


def match(pkg, rec):
    """The installed package against a record, both ways: counts of
    files the record names and the package lacks, files the package
    has and the record does not name, and files whose hash differs."""
    have, want = installed(pkg), rec["files"]
    changed = sum(hashlib.sha256(have[k].read_bytes()).hexdigest() != want[k]
                  for k in have.keys() & want.keys())
    missing = len(want.keys() - have.keys())
    extra = len(have.keys() - want.keys())
    return {"same": not (missing or extra or changed), "missing": missing,
            "extra": extra, "changed": changed}


def main(argv):
    if len(argv) != 2:
        sys.exit("usage: python3 -I th/corepin.py CORE_REPO COMMIT")
    rec = record(Path(argv[0]), argv[1])
    PIN.write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
    print(f"{PIN.name}: core {rec['version']} at {rec['commit'][:7]},"
          f" {len(rec['files'])} files")


if __name__ == "__main__":
    main(sys.argv[1:])
