"""secops-incident/4 (/1, /2 and /3 records load too): the append-only incident record."""
import json
import os
from pathlib import Path

from . import schemas
from .canon import dump, sha
from .request import utc

ZERO = "0" * 64


class Incident:
    def __init__(self, path, doc):
        self.path, self.doc = Path(path), doc

    @classmethod
    def open(cls, path, *, iid, opened, commander, roles=(), playbook=None, data_class):
        p = Path(path)
        if p.exists():
            raise FileExistsError("an incident record is opened once")
        doc = {"format": "secops-incident/4", "id": iid, "opened": utc(opened),
               "data_class": data_class, "commander": commander,
               "roles": [{"role": r, "holder": h} for r, h in roles],
               "playbook": playbook, "entries": []}
        inc = cls(p, schemas.check(doc))
        inc._write()
        return inc

    @classmethod
    def load(cls, path):
        doc = json.loads(Path(path).read_text())
        return cls(path, schemas.check(doc))

    @property
    def entries(self):
        return self.doc["entries"]

    def add(self, *, kind, text, at, source=("runner", "incidentlead-agent"),
            reported_by="incidentlead-agent", status="confirmed", occurred=None,
            learned=None, refs=(), supersedes=None, hop=None):
        """Append one entry, chained to the last; the whole record is
        checked before it is written, and nothing is written if it fails."""
        prev = sha(self.entries[-1]) if self.entries else ZERO
        e = {"seq": len(self.entries) + 1, "prev_sha256": prev, "recorded": utc(at),
             "occurred": utc(occurred) if occurred else None,
             "learned": utc(learned or at),
             "source": {"kind": source[0], "name": source[1]}, "reported_by": reported_by,
             "kind": kind, "status": status, "text": text, "refs": list(refs),
             "supersedes": supersedes}
        if hop is not None:
            e["hop"] = hop
        new = dict(self.doc, entries=[*self.entries, e])
        schemas.check(new)
        self.doc = new
        self._write()
        return e

    def _write(self):
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(dump(self.doc))
        os.replace(tmp, self.path)

    def hops(self):
        """The latest hop entry per request, in the order first seen."""
        out = {}
        for e in self.entries:
            if e["kind"] == "hop":
                out[e["hop"]["request"] or f"seq-{e['seq']}"] = e
        return list(out.values())
