"""The lab pseudonym map, applied to everything a source reader
returns."""
import hashlib
import json
import re
from pathlib import Path


GROUP_MAP = "/etc/secops-map/pseudonyms.json"


class Map:
    def __init__(self, strings=(), ips=None, digest=None):
        self.strings = [(str(r), str(l)) for r, l in strings if str(r)]
        self.ips = {str(k): str(v) for k, v in (ips or {}).items()}
        self.digest = digest
        pairs = self.strings + list(self.ips.items())
        self._fwd = [(re.compile(re.escape(r), re.I), l) for r, l in pairs]
        self._back = [(re.compile(re.escape(l), re.I), r) for r, l in pairs
                      if l]
        self._ip_back = {v: k for k, v in self.ips.items()}

    @classmethod
    def empty(cls):
        return cls()

    @classmethod
    def load(cls, path, group=None):
        """The map at path. Once the shared group copy exists, the
        agents' map at any other path must be a link to it, or the load
        stops (a stale plain file and the group copy could
        drift apart). The group copy may be read by its group (640);
        any other map must be mode 600. group: the group copy's path,
        GROUP_MAP (read at call time) when not given."""
        p = Path(path) if path else None
        if p is None or not p.exists():
            return cls.empty()
        g = Path(group or GROUP_MAP)
        shared = g.exists() and p.resolve() == g.resolve()
        if g.exists() and not shared:
            raise SystemExit(f"{group} exists but {p} is not a link to it: "
                             "which map is the map?")
        if p.stat().st_mode & (0o037 if shared else 0o077):
            raise SystemExit(f"{p} must be mode 600 (the group copy: 640)")
        raw = p.read_bytes()
        m = json.loads(raw)
        return cls(m.get("strings") or [], m.get("ips") or {},
                   hashlib.sha256(raw).hexdigest())

    def __repr__(self):
        return (f"Map({len(self.strings)} strings, {len(self.ips)} "
                f"addresses)")

    def __bool__(self):
        return bool(self._fwd)

    def _walk(self, x, f):
        if isinstance(x, dict):
            return {(f(k) if isinstance(k, str) else k): self._walk(v, f)
                    for k, v in x.items()}
        if isinstance(x, list):
            return [self._walk(v, f) for v in x]
        if isinstance(x, str):
            return f(x)
        return x

    def _fwd_str(self, s):
        if s in self.ips:
            return self.ips[s]
        for rx, lab in self._fwd:
            s = rx.sub(lambda _m, lab=lab: lab, s)
        return s

    def _back_str(self, s):
        if s in self._ip_back:
            return self._ip_back[s]
        for rx, real in self._back:
            s = rx.sub(lambda _m, real=real: real, s)
        return s

    def swap(self, x):
        return self._walk(x, self._fwd_str) if self else x

    def unswap(self, x):
        return self._walk(x, self._back_str) if self else x
