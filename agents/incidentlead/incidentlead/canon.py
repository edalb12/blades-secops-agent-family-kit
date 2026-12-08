"""Canonical JSON and its sha256: the one form every hash here is of."""
import hashlib
import json


def canon(doc):
    return json.dumps(doc, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def sha(doc):
    return hashlib.sha256(canon(doc)).hexdigest()


def file_sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def dump(doc):
    """The form a record is written to disk in (stable, readable)."""
    return json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
