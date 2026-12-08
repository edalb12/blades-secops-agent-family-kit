"""The family's model client: an OpenAI-compatible chat
completions endpoint over urllib, one HTTP request per call,
so every request is logged, recorded and replayable
(tape.py). The agent's settings are passed in, not read from
a module."""
import fcntl
import ipaddress
import json
import os
import queue
import random
import re
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from . import runclass


class ModelError(Exception):
    """The endpoint refused or kept failing: the step stops."""


class DeadlineError(Exception):
    """A request passed its deadline twice."""


class Refused(Exception):
    """The guard stopped a request before it was sent."""


@dataclass
class Settings:
    url: str
    key_file: Path
    model: str
    provider: str = ""
    reasoning: str = ""
    timeout_s: float = 180
    deadline_s: float = 300
    waits: tuple = (10, 30)
    waits_429: tuple = (30, 60, 120, 240)
    retry_after_max_s: float = 300
    jitter: float = 0.2
    max_tokens: dict = None
    parallel: int = 2
    lock_dir: Path = field(default_factory=lambda: Path.home()
                           / ".cache" / "secops")
    slot_wait_s: float = 900
    late_wait_s: float = 60
    never_file: Path = None
    data_class: str = None
    endpoint: dict = None
    home: str = field(default_factory=lambda: str(Path.home()))


def usage(reply):
    """(tokens in, tokens out, cost, cached prompt tokens)."""
    u = (reply or {}).get("usage") or {}
    d = u.get("prompt_tokens_details") or {}
    return (int(u.get("prompt_tokens") or 0),
            int(u.get("completion_tokens") or 0),
            float(u.get("cost") or 0.0),
            int(d.get("cached_tokens") or 0))


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _category(v):
    try:
        ipaddress.ip_address(v)
        return "ip address"
    except ValueError:
        pass
    if "@" in v:
        return "email"
    if v.isdigit():
        return "number"
    if re.fullmatch(r"[\w-]+(\.[\w-]+)+", v):
        return "domain"
    if " " in v.strip():
        return "phrase"
    return "word"


def never_rx(v):
    """How a never-send value is matched: a number only
    on digit boundaries (4321 is not in 43216), a value under 6
    characters only on word boundaries (a name is not in a
    longer word); anything longer anywhere. Case folded."""
    e = re.escape(v)
    if v.isdigit():
        return re.compile(rf"(?<!\d){e}(?!\d)")
    if len(v) < 6:
        return re.compile(rf"(?<!\w){e}(?!\w)", re.I)
    return re.compile(e, re.I)


def _strings(x, path=""):
    """(path, text) for every string in a request body, keys
    included, so one rule covers messages, response_format and
    any field added later."""
    if isinstance(x, dict):
        for k, v in x.items():
            yield f"{path}/{k}#key", str(k)
            yield from _strings(v, f"{path}/{k}")
    elif isinstance(x, (list, tuple)):
        for i, v in enumerate(x):
            yield from _strings(v, f"{path}/{i}")
    elif isinstance(x, str):
        yield path or "/", x


class Guard:
    """Refuses the agent host's own home folder and never-send
    values anywhere in a request body. Other people's home
    folders are evidence (a Linux victim's /home/<user>/...):
    they pass; a path that must never leave goes on the never
    list. The never list is read once and kept here only;
    nothing prints or logs a value."""

    def __init__(self, home, never_file=None):
        self.home = str(home).rstrip("/")
        self.home_rx = re.compile(
            rf"(?<![\w.-]){re.escape(self.home)}(?![\w.-])")
        self.never = []
        if never_file and Path(never_file).exists():
            d = json.loads(Path(never_file).read_text())
            self.never = [str(x).lower() for x in d.get("never") or []
                          if str(x).strip()]
        self.never_rx = [never_rx(v) for v in self.never]

    def __repr__(self):
        return f"Guard({len(self.never)} never-send values)"

    def check(self, body):
        """[] or [{rule, where, length, category}]: where is the
        JSON path of the string in the request body."""
        out = []
        for where, text in _strings(body):
            for x in self.home_rx.finditer(text):
                out.append({"rule": "home_path", "where": where,
                            "length": len(x.group(0)),
                            "category": "path"})
            for v, rx in zip(self.never, self.never_rx):
                if rx.search(text):
                    out.append({"rule": "never_list", "where": where,
                                "length": len(v),
                                "category": _category(v)})
        return out


class _NoTape:
    """No recording: calls numbered, nothing kept."""
    replaying = False

    def __init__(self):
        from .tape import Ticket
        self.Ticket, self.seq = Ticket, 0

    def begin(self, kind, request):
        self.seq += 1
        return self.Ticket(self.seq, kind, request)

    def end(self, *a, **kw):
        pass

    def note(self, d):
        pass


class Client:
    """complete(messages, response_format, meta) -> (seq,
    reply dict). Counters: http, timeouts, errors,
    late_calls, late_cost, refused."""

    def __init__(self, settings, log_path, tape=None, on_late=None):
        self.s = settings
        self.log_path = log_path
        self.tape = tape or _NoTape()
        self.guard = Guard(settings.home, settings.never_file)
        self.on_late = on_late
        self._key = None
        self.lock = threading.Lock()
        self.pending = []
        self.http = self.timeouts = self.errors = 0
        self.late_calls, self.late_cost, self.refused = 0, 0.0, 0

    @property
    def label(self):
        return (f"{self.s.model}@{self.s.provider}" if self.s.provider
                else self.s.model)

    def body(self, messages, response_format, step=None):
        """The body DFIR's llm.py sent: model, messages, response_format,
        reasoning, the pinned provider; and max_tokens when the step has a cap.
        """
        b = {"model": self.s.model, "messages": messages,
             "response_format": response_format}
        cap = (self.s.max_tokens or {}).get(step)
        if cap:
            b["max_tokens"] = int(cap)
        if self.s.reasoning:
            b["reasoning"] = {"effort": self.s.reasoning}
        if self.s.provider:
            b["provider"] = {"order": [self.s.provider],
                             "allow_fallbacks": False,
                             "require_parameters": True}
        return b

    def _found(self, body):
        """Why this request is not sent: the run's class first,
        then the guard's findings."""
        why = runclass.refusal(self.s.data_class, self.s.endpoint)
        if why:
            return [{"rule": "data-class", "where": "$", "length": 0,
                     "category": why}]
        return self.guard.check(body)

    def complete(self, messages, response_format, meta):
        body = self.body(messages, response_format, meta.get("step"))
        found = self._found(body)
        if found:
            self.refused += 1
            self.event({"event": "refused", **meta, "found": found,
                        "at": _now()})
            raise Refused(
                "request not sent: " + "; ".join(
                    f"{f['rule']} at {f['where']} "
                    f"({f['category']}, {f['length']} chars)"
                    for f in found))
        timeouts, waits, n = 0, list(self.s.waits), 0
        waits_429 = list(self.s.waits_429)
        while True:
            n += 1
            m = {**meta, "try": n}
            t = self.tape.begin("model", body)
            self.event({"event": "start", "seq": t.seq, "hash": t.hash,
                        **m, "at": _now()})
            if t.entry is not None:
                res = {k: t.entry.get(k) for k in
                       ("outcome", "status", "reply", "error", "ms",
                        "retry_after", "slot_wait_s")}
            else:
                res = self._live(body, t.seq)
                self.tape.end(t, meta=m, provider=self._provider(res),
                              **res)
            reply, outcome, detail = None, res["outcome"], res["error"]
            if outcome == "ok":
                try:
                    reply = json.loads(res["reply"])
                    if not reply.get("choices"):
                        raise ValueError(str(reply.get("error"))[:200])
                    reply["choices"][0]["message"]
                except (ValueError, KeyError, TypeError,
                        IndexError, AttributeError) as x:
                    reply, outcome = None, "error"
                    detail = f"no choices in the reply: {x}"
            tin, tout, cost, cached = usage(reply)
            self.event({"event": "outcome", "seq": t.seq,
                        "outcome": outcome, "status": res["status"],
                        "ms": res["ms"], "tokens_in": tin,
                        "tokens_out": tout, "cached_tokens": cached,
                        "cost_usd": cost, "error": detail,
                        "slot_wait_s": res.get("slot_wait_s"),
                        "at": _now()})
            self.http += 1
            if reply is not None:
                return t.seq, reply
            if outcome == "timeout":
                self.timeouts += 1
                timeouts += 1
                if timeouts >= 2:
                    raise DeadlineError(
                        f"model call passed its {self.s.deadline_s:g} s "
                        "deadline twice")
                continue
            self.errors += 1
            st = res["status"]
            if st == 429:
                if not waits_429:
                    raise ModelError(
                        f"model call failed: HTTP 429 after "
                        f"{len(self.s.waits_429)} waits: "
                        f"{str(detail or res['reply'])[:300]}")
                w = self._wait_429(waits_429.pop(0),
                                   res.get("retry_after"))
            else:
                again = st is None or st in (408, 409) or st >= 500 \
                    or outcome == "error"
                if not again or not waits:
                    raise ModelError(
                        f"model call failed: HTTP {st}: "
                        f"{str(detail or res['reply'])[:300]}")
                w = waits.pop(0)
            self.event({"event": "wait", "seq": t.seq, "status": st,
                        "seconds": round(w, 1), "at": _now()})
            if not self.tape.replaying:
                time.sleep(w)

    def _wait_429(self, planned, retry_after):
        """Retry-After (seconds) when the reply sent one, capped;
        else the planned wait with jitter."""
        try:
            ra = float(retry_after)
            if ra >= 0:
                return min(ra, self.s.retry_after_max_s)
        except (TypeError, ValueError):
            pass
        j = self.s.jitter
        return planned * (1 + random.uniform(-j, j)) \
            if not self.tape.replaying else planned

    def _provider(self, res):
        """The provider asked for and the one that answered (the
        reply's own provider field), for the tape entry."""
        got = None
        if res.get("reply"):
            try:
                got = json.loads(res["reply"]).get("provider")
            except (ValueError, AttributeError):
                pass
        return {"asked": self.s.provider or None, "answered": got}

    def _slot(self):
        """One of `parallel` slots for this provider, shared by
        every process on the host: an flock on one of N files,
        held for the request. Returns (file, seconds waited);
        file is None after slot_wait_s with no slot."""
        d = Path(self.s.lock_dir)
        d.mkdir(parents=True, exist_ok=True)
        name = re.sub(r"[^\w.-]", "_", self.s.provider or "any")
        t0 = time.monotonic()
        first = True
        while True:
            for i in range(max(1, int(self.s.parallel))):
                f = open(d / f"{name}.{i}.lock", "a")
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    f.close()
                    continue
                waited = time.monotonic() - t0
                if not first and waited > self.s.slot_wait_s:
                    fcntl.flock(f, fcntl.LOCK_UN)
                    f.close()
                    return None, waited
                return f, waited
            first = False
            if time.monotonic() - t0 >= self.s.slot_wait_s:
                return None, time.monotonic() - t0
            time.sleep(min(0.5, max(0.05, self.s.slot_wait_s / 10)))

    def _live(self, body, seq):
        """One request with a total deadline (urllib's timeout is
        per read, and a pending request can send keepalive
        bytes). The slot is taken first, by the
        caller, and the deadline clock starts then: time queued
        behind other requests is not model time. The worker
        sends only if the caller has not been answered; past
        the deadline the request is abandoned, and the provider
        still bills it, so a late reply is logged with its cost.
        Every result carries slot_wait_s."""
        slot, waited = self._slot()
        waited = round(waited, 3)
        if waited >= 1:
            self.event({"event": "slot_wait", "seq": seq,
                        "seconds": round(waited, 1),
                        "parallel": self.s.parallel,
                        "pid": os.getpid(), "at": _now()})
        if slot is None:
            return {"outcome": "timeout", "status": None, "reply": None,
                    "error": f"no slot in {self.s.slot_wait_s:g} s; "
                             "not sent",
                    "ms": 0, "slot_wait_s": waited}
        state, box = {"abandoned": False, "sent": False}, \
            queue.Queue(maxsize=1)
        lock = threading.Lock()
        t0 = time.monotonic()

        def work():
            try:
                with lock:
                    go = not state["abandoned"]
                    state["sent"] = go
                if not go:
                    self.event({"event": "not_sent", "of": seq,
                                "why": "the caller was answered "
                                       "before the request left",
                                "at": _now()})
                    return
                res = self._post(body)
            finally:
                fcntl.flock(slot, fcntl.LOCK_UN)
                slot.close()
            res["ms"] = round((time.monotonic() - t0) * 1000)
            res["slot_wait_s"] = waited
            with lock:
                if not state["abandoned"]:
                    box.put(res)
                    return
            self._late(seq, res)
        th = threading.Thread(target=work, daemon=True)
        th.start()
        try:
            return box.get(timeout=self.s.deadline_s)
        except queue.Empty:
            with lock:
                if not box.empty():
                    return box.get_nowait()
                state["abandoned"] = True
                sent = state["sent"]
            if sent:
                self.pending.append((seq, th))
            return {"outcome": "timeout", "status": None, "reply": None,
                    "error": f"no reply in {self.s.deadline_s:g} s",
                    "ms": round((time.monotonic() - t0) * 1000),
                    "slot_wait_s": waited}

    def _post(self, body):
        """{outcome, status, reply, error}: never raises."""
        try:
            if self._key is None:
                self._key = Path(self.s.key_file).read_text().strip()
            req = urllib.request.Request(
                self.s.url.rstrip("/") + "/chat/completions",
                method="POST", data=json.dumps(body).encode(),
                headers={"Authorization": f"Bearer {self._key}",
                         "Content-Type": "application/json"})
            with urllib.request.urlopen(req,
                                        timeout=self.s.timeout_s) as r:
                return {"outcome": "ok", "status": r.status,
                        "reply": r.read().decode("utf-8", "replace"),
                        "error": None}
        except urllib.error.HTTPError as e:
            return {"outcome": "http_error", "status": e.code,
                    "reply": e.read().decode("utf-8", "replace"),
                    "error": f"HTTP {e.code}",
                    "retry_after": (e.headers or {}).get("Retry-After")}
        except Exception as x:
            return {"outcome": "error", "status": None, "reply": None,
                    "error": f"{type(x).__name__}: {str(x)[:300]}"}

    def _late(self, seq, res):
        reply = None
        if res["outcome"] == "ok":
            try:
                reply = json.loads(res["reply"])
            except ValueError:
                pass
        tin, tout, cost, cached = usage(reply)
        with self.lock:
            self.late_calls += 1
            self.late_cost += cost
        if self.on_late:
            self.on_late(tin, tout, cost)
        d = {"event": "late", "of": seq, "outcome": res["outcome"],
             "status": res["status"], "ms": res["ms"],
             "tokens_in": tin, "tokens_out": tout,
             "cached_tokens": cached, "cost_usd": cost,
             "used": False, "at": _now()}
        self.event(d)
        self.tape.note({**d, "reply_chars": len(res["reply"] or "")})

    def drain(self, wait=None):
        """Wait a while for abandoned requests' replies; log the
        ones that never came."""
        wait = self.s.late_wait_s if wait is None else wait
        end = time.monotonic() + wait
        for seq, th in self.pending:
            th.join(max(0.0, end - time.monotonic()))
            if th.is_alive():
                self.event({"event": "late_unseen", "of": seq,
                            "waited_s": wait, "at": _now(),
                            "note": "billed but not logged: see the "
                                    "key's usage delta"})
        self.pending = [p for p in self.pending if p[1].is_alive()]

    def event(self, d):
        with self.lock:
            with open(self.log_path, "a") as f:
                f.write(json.dumps(d) + "\n")
