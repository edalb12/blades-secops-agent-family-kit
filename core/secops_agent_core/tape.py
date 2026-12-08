"""Record and replay: every model call, every Elastic request
and the few local reads a hunt depends on, in call order."""
import hashlib
import json
import threading
import time
from pathlib import Path

FORMAT = "threathunter-tape/1"


class ReplayError(BaseException):
    """Replay can't go on. A BaseException so no step's
    error handling (except ToolError / Exception) can turn
    it into a hunt result."""


def canon(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)


def _line(d):
    """A stored line keeps key order: a local value replayed goes back into a
    prompt, where order is content (sorted keys in past_hunts changed the
    research prompt). Only the hash uses canon()."""
    return json.dumps(d, ensure_ascii=False, default=str)


def request_hash(kind, request):
    return hashlib.sha256(canon({"kind": kind, "request": request})
                          .encode()).hexdigest()


def file_hash(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


class Ticket:
    def __init__(self, seq, kind, request, entry=None):
        self.seq, self.kind, self.request = seq, kind, request
        self.hash = request_hash(kind, request)
        self.entry = entry


class Recorder:
    replaying = False

    def __init__(self, header):
        from . import settings
        self.header = {"event": "header", "format": FORMAT,
                       "fence_form": settings.FENCE_FORM, **header}
        self.seq = 0
        self.lock = threading.Lock()
        self.path = None
        self._buf = []

    def attach(self, path):
        """Start writing to path (the hunt folder is known only
        after the hunt opens); the header first."""
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.lock:
            self.path = Path(path)
            with open(self.path, "w") as f:
                for d in [self.header] + self._buf:
                    f.write(_line(d) + "\n")
            self._buf = []

    def _write(self, d):
        with self.lock:
            if self.path is None:
                self._buf.append(d)
            else:
                with open(self.path, "a") as f:
                    f.write(_line(d) + "\n")

    def begin(self, kind, request):
        with self.lock:
            self.seq += 1
            seq = self.seq
        return Ticket(seq, kind, request)

    def end(self, t, outcome, status=None, reply=None, error=None,
            ms=None, meta=None, etype=None, provider=None,
            retry_after=None, slot_wait_s=None):
        d = {"event": "call", "seq": t.seq, "kind": t.kind,
             "hash": t.hash, "request": t.request,
             "meta": meta, "outcome": outcome,
             "status": status, "reply": reply,
             "error": error, "etype": etype, "ms": ms,
             "at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                 time.gmtime())}
        if t.kind == "model":
            d["provider"] = provider
            d["retry_after"] = retry_after
            d["slot_wait_s"] = slot_wait_s
        self._write(d)

    def note(self, d):
        self._write(d)

    def local(self, name, args, fn):
        t = self.begin("local", {"name": name, "args": args})
        val = json.loads(json.dumps(fn(), default=str))
        self.end(t, "ok", reply=val)
        return val


class Player:
    replaying = True

    def __init__(self, path):
        self.path = Path(path)
        self.header, self.calls = None, {}
        for n, line in enumerate(open(self.path), 1):
            if not line.strip():
                continue
            d = json.loads(line)
            if d.get("event") == "header":
                self.header = d
            elif d.get("event") == "call":
                if d["seq"] in self.calls:
                    raise ReplayError(f"{self.path}:{n}: call "
                                      f"{d['seq']} recorded twice")
                self.calls[d["seq"]] = d
        if not self.header or self.header.get("format") != FORMAT:
            raise ReplayError(f"{self.path}: no {FORMAT} header")
        self.fence_form = self.header.get("fence_form") or "listed"
        self.seq = 0
        self.used = set()

    def begin(self, kind, request):
        self.seq += 1
        t = Ticket(self.seq, kind, request)
        e = self.calls.get(t.seq)
        if e is None:
            raise ReplayError(f"call {t.seq} ({kind}) has no recording")
        if request_hash(e["kind"], e["request"]) != e["hash"]:
            raise ReplayError(f"call {t.seq}: the recorded request "
                              "doesn't hash to its recorded hash")
        if e["kind"] != kind or e["hash"] != t.hash:
            raise ReplayError(
                f"call {t.seq}: the hunt sent a {kind} request "
                f"hashing {t.hash[:12]}, the recording holds a "
                f"{e['kind']} request hashing {e['hash'][:12]}"
                + _first_diff(e["request"], request))
        self.used.add(t.seq)
        t.entry = e
        return t

    def end(self, t, *a, **kw):
        pass

    def note(self, d):
        pass

    def local(self, name, args, fn):
        return self.begin("local", {"name": name, "args": args}
                          ).entry["reply"]

    def finish(self):
        left = sorted(set(self.calls) - self.used)
        if left:
            raise ReplayError(f"{len(left)} recorded calls never "
                              f"made, from call {left[0]}")


def _first_diff(a, b, path=""):
    """Where two requests first differ, for the error."""
    if type(a) is not type(b):
        return f"; first difference at {path or '/'}"
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                return f"; first difference at {path}/{k}"
            d = _first_diff(a[k], b[k], f"{path}/{k}")
            if d:
                return d
        return ""
    if isinstance(a, list):
        for i, (x, y) in enumerate(zip(a, b)):
            d = _first_diff(x, y, f"{path}/{i}")
            if d:
                return d
        return (f"; first difference at {path} (lengths "
                f"{len(a)}, {len(b)})" if len(a) != len(b) else "")
    return "" if a == b else f"; first difference at {path or '/'}"


VOLATILE = {"_dir", "created", "at", "duration_ms", "wall_s",
            "model_s", "cost_usd", "late_cost_usd", "late_calls",
            "recording", "replay_of"}


def stable(x):
    if isinstance(x, dict):
        return {k: stable(v) for k, v in x.items()
                if k not in VOLATILE}
    if isinstance(x, list):
        return [stable(v) for v in x]
    return x


def differences(a, b, path="", out=None, cap=20):
    """Paths where two records (stable() applied) differ."""
    out = [] if out is None else out
    if len(out) >= cap:
        return out
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b), key=str):
            if k not in a or k not in b:
                out.append(f"{path}/{k}: only in "
                           f"{'the replay' if k in b else 'the recording'}")
            else:
                differences(a[k], b[k], f"{path}/{k}", out, cap)
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append(f"{path}: {len(a)} items, {len(b)} replayed")
        for i, (x, y) in enumerate(zip(a, b)):
            differences(x, y, f"{path}/{i}", out, cap)
    elif a != b:
        out.append(f"{path}: {str(a)[:80]!r} != {str(b)[:80]!r}")
    return out
