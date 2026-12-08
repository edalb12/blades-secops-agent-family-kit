r"""The replay's launch: a recording paced into Elastic in about
60-90 s, with an event line per attacker action on the shared event
stream.

  DEMO_EVENTS=<run folder>/events.jsonl \
    python -I -m detection_agent.demo_launch launch [--keep] [--fake-elastic URL]
  DEMO_EVENTS=... python -I -m detection_agent.demo_launch reset [--fake-elastic URL]
  python -I -m detection_agent.demo_launch cleanup [--fake-elastic URL]
  python -I -m detection_agent.demo_launch check [--key-file F] [--read-key-file F]
  python -I -m detection_agent.demo_launch check-rule [--scenario ID] [--read-key-file F]"""
import argparse
import copy
import fcntl
import json
import os
import re
import signal
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import demo_replay as dr
from .demo_actions import (REPORT, actions, caldera_links, load_report,  # noqa: F401
                           one_line, same_command, scenario_links, statuses, tactics)
from .demo_check import rule_seen

SRC = "detection.demo_replay"
TARGET_S = 75
HOME = Path.home()
WRITE_ENV = HOME / ".config" / "detection-agent" / "elastic-write.env"
DFIR = HOME / "lab" / "dfir-agent"
SWEEP_PY = DFIR / ".venv" / "bin" / "python"
SWEEP = DFIR / "tests" / "sweep_sent.py"
TFMT = dr.TFMT
STOP = threading.Event()

REASONS = {
    "sweep": "The never-list sweep could not run, so nothing was sent to Elastic.",
    "sweep_hit": "The never-list sweep found a value in the documents, so nothing "
                 "was sent to Elastic.",
    "no_key": "The lab write key is not in place, so nothing was sent to Elastic.",
    "down": "The lab Elastic could not be reached.",
    "create": "Elastic refused to create the replay index (HTTP {code}).",
    "exists": "Elastic already held each replay index name tried (3 tries, a second apart), "
              "so nothing was sent.",
    "bulk": "Elastic refused a batch of documents (HTTP {code}).",
    "stopped": "Stopped by reset.",
}


class SweepUnavailable(RuntimeError):
    """The never-list sweep could not run: cannot see is never clean."""


class ElasticDown(RuntimeError):
    pass


def _ts(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _now():
    return datetime.now(timezone.utc)


def _ms(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def factor_for(span_s, target_s=TARGET_S):
    """One compression factor: the recording's span over the target, to
    one decimal, never below 1 (a replay is never slowed)."""
    return max(1.0, round(span_s / target_s, 1))


def pace(docs, start, factor):
    """[(offset s, copy)] in time order: each copy keeps its own @timestamp
    and gets event.ingested = start plus its recorded offset over the
    factor; the original time and the factor go in labels."""
    order = sorted(docs, key=lambda d: _ts(d["@timestamp"]))
    if not order:
        return []
    t0 = _ts(order[0]["@timestamp"])
    out = []
    for d in order:
        off = (_ts(d["@timestamp"]) - t0).total_seconds() / factor
        c = copy.deepcopy(d)
        c.setdefault("labels", {}).update(replay_original_time=d["@timestamp"],
                                          replay_pace_factor=factor)
        c.setdefault("event", {})["ingested"] = (start + timedelta(seconds=off)).strftime(TFMT)
        out.append((off, c))
    return out


def _run_sweep(paths):
    """DFIR's sweep CLI over paths: (exit code, its stdout) or (None, '')."""
    if not SWEEP.exists() or not SWEEP_PY.exists():
        return None, ""
    try:
        r = subprocess.run([str(SWEEP_PY), "-I", str(SWEEP), *map(str, paths)],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None, ""
    return r.returncode, r.stdout


def sweep_file(path):
    """True: 0 never-list or map values; False: a hit; None: cannot run."""
    code, _ = _run_sweep([path])
    return {0: True, 1: False}.get(code)


def _write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


class DfirSweep:
    """vals {field: text} -> the fields the sweep finds, or None if it
    cannot run. Each value is its own file, and the whole set one more."""

    def __call__(self, vals):
        with tempfile.TemporaryDirectory(prefix="det-sweep-") as tmp:
            names = {}
            for n, (k, v) in enumerate(sorted(vals.items())):
                p = Path(tmp) / f"f{n:03d}.txt"
                _write_private(p, v)
                names[str(p)] = k
            whole = Path(tmp) / "all.txt"
            _write_private(whole, json.dumps(vals, sort_keys=True))
            code, out = _run_sweep([*names, whole])
            if code not in (0, 1):
                return None
            hit = set()
            for line in out.splitlines():
                path, _, found = line.strip().rpartition(": ")
                if found and found != "0":
                    hit |= set(vals) if path == str(whole) else {names.get(path)}
            return {k for k in hit if k is not None}


class Events:
    """The shared event stream: one JSON line per event, appended, each
    field swept first."""

    def __init__(self, path, sweeper, src=SRC):
        self.path, self.sweeper, self.src = Path(path), sweeper, src
        self.seq = self.dropped = 0

    def write(self, stage, kind, state, fields, fixed=False):
        """fixed: only fixed template text and code-made values (a failure
        while the sweep itself is down); not swept."""
        fields = dict(fields)
        hit = set() if fixed else self.sweeper({k: str(v) for k, v in fields.items()})
        if hit is None:
            raise SweepUnavailable("the never-list sweep could not run")
        for k in hit:
            fields.pop(k, None)
        if hit:
            fields["dropped"] = len(hit)
            self.dropped += len(hit)
        self.seq += 1
        line = {"at": _ms(_now()), "seq": self.seq, "stage": stage, "kind": kind,
                "state": state, "src": self.src, "f": fields}
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(line) + "\n")
            f.flush()
        return line


_IX = r"demo-replay-(?:kept-)?\d{8}t\d{6}z"
ALLOWED = [
    ("PUT", re.compile(rf"^/{_IX}$")),
    ("POST", re.compile(rf"^/{_IX}/_bulk$")),
    ("DELETE", re.compile(r"^/demo-replay-\d{8}t\d{6}z$")),
    ("GET", re.compile(r"^/_cat/indices/demo-replay-\*\?format=json&h=index$")),
    ("POST", re.compile(r"^/_security/user/_has_privileges$")),
]
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class WriteClient:
    """The replay's only way to Elasticsearch: its own paths, nothing
    else (refused before sending). The key is never shown."""

    def __init__(self, url, key=None, ctx=None):
        self.url, self._key, self.ctx = url.rstrip("/"), key, ctx

    def __repr__(self):
        return f"WriteClient({self.url})"

    @classmethod
    def from_env(cls, path=WRITE_ENV):
        cfg = {}
        for line in Path(path).read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
        for k in ("ELASTIC_URL", "ELASTIC_API_KEY", "ELASTIC_CA"):
            if not cfg.get(k):
                raise ValueError(f"{k} missing from the write key file")
        if not cfg["ELASTIC_URL"].startswith("https://"):
            raise ValueError("the lab Elastic is reached over https only")
        return cls(cfg["ELASTIC_URL"], cfg["ELASTIC_API_KEY"],
                   ssl.create_default_context(cafile=cfg["ELASTIC_CA"]))

    @classmethod
    def fake(cls, url):
        u = urllib.parse.urlsplit(url)
        if u.scheme != "http" or u.hostname not in LOOPBACK:
            raise ValueError("a fake Elastic is loopback http only")
        return cls(url)

    def allowed(self, method, path):
        return any(m == method and rx.match(path) for m, rx in ALLOWED)

    def call(self, method, path, body=None, ndjson=None):
        """-> (HTTP status, parsed reply or None)."""
        if not self.allowed(method, path):
            raise ValueError(f"{method} {path} is not a path the replay may use")
        data, ctype = None, "application/json"
        if ndjson is not None:
            data, ctype = ndjson.encode("utf-8"), "application/x-ndjson"
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
        headers = {"Content-Type": ctype, "X-Opaque-Id": "detection-agent/demo-replay"}
        if self._key:
            headers["Authorization"] = f"ApiKey {self._key}"
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers=headers)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
                status, text = r.status, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as e:
            raise ElasticDown(type(e).__name__) from None
        try:
            return status, json.loads(text)
        except ValueError:
            return status, None


def _state(run):
    p = Path(run) / "replay.json"
    return json.loads(p.read_text()) if p.exists() else None


def _save_state(run, st):
    p = Path(run) / "replay.json"
    tmp = p.with_suffix(".tmp")
    _write_private(tmp, json.dumps(st, sort_keys=True))
    os.replace(tmp, p)


def _lock(run):
    fd = os.open(Path(run) / "replay.lock", os.O_WRONLY | os.O_CREAT, 0o600)
    f = os.fdopen(fd, "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        f.close()
        return None
    return f


class _Run:
    def __init__(self, events, client, run, keep):
        self.ev, self.client, self.run, self.keep = events, client, run, keep
        self.st = {"state": "running", "pid": os.getpid(), "kept": keep, "created": False}

    def save(self, **kw):
        self.st.update(kw)
        _save_state(self.run, self.st)

    def fail(self, reason, fixed=False, **fmt):
        """kind "failed" on the attack stage, a fixed reason (schema v2)."""
        text = REASONS[reason].format(**fmt)
        try:
            self.ev.write("attack", "failed", "failed", {"reason": text}, fixed=fixed)
        except SweepUnavailable:
            self.ev.write("attack", "failed", "failed", {"reason": text}, fixed=True)
        self.save(state="failed", reason=reason)
        return {"state": "failed", "reason": reason, "index": self.st.get("index")}


def _docs_clean(docs, sweep_docs):
    with tempfile.TemporaryDirectory(prefix="det-docs-") as tmp:
        p = Path(tmp) / "docs.jsonl"
        _write_private(p, "".join(json.dumps(d, sort_keys=True) + "\n" for d in docs))
        return sweep_docs(p)


def _prepare(r, docs, sweep_docs):
    """The documents swept and the index created; a failure result or None."""
    clean = _docs_clean(docs, sweep_docs)
    if clean is not True:
        return r.fail("sweep" if clean is None else "sweep_hit")
    if r.client is None:
        return r.fail("no_key")
    for attempt in range(CREATE_TRIES):
        if attempt:
            time.sleep(1)
            r.save(index=dr.index_name(_stamp_now(), kept=r.keep))
        try:
            status, res = r.client.call("PUT", f"/{r.st['index']}",
                                        {"settings": dr.SETTINGS, "mappings": dr.MAPPING})
        except ElasticDown:
            return r.fail("down")
        if not _exists(status, res):
            break
    else:
        return r.fail("exists")
    if status >= 300:
        return r.fail("create", code=status)
    r.save(created=True)
    return None


CREATE_TRIES = 3


def _exists(status, res):
    err = (res or {}).get("error") if isinstance(res, dict) else None
    return status == 400 and isinstance(err, dict) and \
        err.get("type") == "resource_already_exists_exception"


def _stamp_now():
    """The time a replay index is named for (its own name for tests)."""
    return _now()


def _launched_fields(r, docs, acts, factor):
    """launched, in the names the console reference reads:
    host and recorded (a date) from the recording, factor."""
    first = _ts(docs[0]["@timestamp"])
    host = next((dr.flat(docs[i], "host.name") for i in sorted(acts)), None) \
        or dr.flat(docs[0], "host.name") or ""
    return {"by": "the operator", "index": r.st["index"], "docs_total": len(docs),
            "factor": factor, "host": host.upper(),
            "recorded": f"{first.day} {first:%b %Y}", "recorded_at": first.strftime(TFMT)}


def _action_fields(doc, name, source, tactic=None, status=None):
    f = {"replayed_t": doc["@timestamp"], "name": name, "name_source": source,
         "cmd": one_line(dr.flat(doc, "process.command_line")),
         "host": dr.flat(doc, "host.name")}
    if tactic and source == "ability":
        f["tactic"] = tactic
    if status is not None:
        f["status"] = status
    return f


def _batch(paced, i, elapsed):
    j = i
    while j < len(paced) and paced[j][0] <= elapsed:
        j += 1
    return j


def _write_paced(r, paced, acts, tacs=None, stats=None):
    """The documents at their offsets; -> (documents written, failure)."""
    name, t0, i, written = r.st["index"], time.monotonic(), 0, 0
    while i < len(paced):
        if STOP.is_set():
            return written, ("stopped", {})
        j = _batch(paced, i, time.monotonic() - t0)
        if j == i:
            time.sleep(min(0.25, max(0.0, paced[i][0] - (time.monotonic() - t0))))
            continue
        try:
            status, res = r.client.call("POST", f"/{name}/_bulk",
                                        ndjson=dr.bulk_body([d for _, d in paced[i:j]], name))
        except ElasticDown:
            return written, ("down", {})
        if status >= 300 or not isinstance(res, dict) or res.get("errors"):
            return written, ("bulk", {"code": status})
        written += j - i
        for k in range(i, j):
            if k in acts:
                r.ev.write("attack", "action", "running",
                           _action_fields(paced[k][1], *acts[k], (tacs or {}).get(k),
                                          (stats or {}).get(k)))
        i = j
    return written, None


def launch(events_path, client, *, keep=False, docs=None, links=None,
           target_s=TARGET_S, sweeper=None, sweep_docs=None,
           evidence=dr.EVIDENCE, report=REPORT, scenario=None):
    """The console's launch. -> a summary: done, failed, busy or noop."""
    events_path = Path(events_path)
    run = events_path.parent
    lk = _lock(run)
    if lk is None:
        return {"busy": True}
    try:
        st = _state(run)
        if st and st.get("state") != "failed":
            return {"noop": True, "state": st.get("state"), "index": st.get("index")}
        sc = dr.load_scenarios()[scenario] if scenario else None
        return _launch(events_path, client, run, keep, docs, links, target_s,
                       sweeper or DfirSweep(), sweep_docs or sweep_file, evidence, report,
                       sc)
    finally:
        lk.close()


def _scenario_inputs(sc, docs, links, evidence, report):
    """(documents, links, actions root) for a scenario of the table, or
    for the default recording when sc is None."""
    if sc is None:
        return (dr.convert(evidence)[0] if docs is None else docs,
                load_report(report) if links is None else links, None)
    return (dr.scenario_docs(sc)[0] if docs is None else docs,
            scenario_links(sc) if links is None else links, sc.get("actions_root"))


def _launch(events_path, client, run, keep, docs, links, target_s, sweeper,
            sweep_docs, evidence, report, sc=None):
    ev = Events(events_path, sweeper)
    r = _Run(ev, client, run, keep)
    docs, links, root = _scenario_inputs(sc, docs, links, evidence, report)
    docs = sorted(docs, key=lambda d: _ts(d["@timestamp"]))
    if sc:
        r.st["scenario"] = sc["id"]
    span = (_ts(docs[-1]["@timestamp"]) - _ts(docs[0]["@timestamp"])).total_seconds()
    factor = factor_for(span, target_s)
    r.save(index=dr.index_name(_stamp_now(), kept=keep), started=_ms(_now()),
           pace_factor=factor)
    try:
        bad = _prepare(r, docs, sweep_docs)
        if bad:
            return bad
        acts = actions(docs, links, root)
        fields = _launched_fields(r, docs, acts, factor)
        if sc:
            fields["scenario"] = sc["id"]
        if sc and sc.get("benign") is True:
            fields["benign"] = True
        ev.write("attack", "launched", "running", fields)
        t0 = time.monotonic()
        written, failed = _write_paced(r, pace(docs, _now(), factor), acts,
                                       tactics(docs, links), statuses(docs, links))
        took = round(time.monotonic() - t0, 2)
        if failed:
            r.st.update(docs_written=written)
            return r.fail(failed[0], **failed[1])
        ev.write("attack", "done", "done", {"events": written, "duration_s": took})
        r.save(state="done", docs_written=written, duration_s=took, dropped=ev.dropped)
        return {"state": "done", "index": r.st["index"], "docs_written": written,
                "duration_s": took, "pace_factor": factor, "dropped": ev.dropped}
    except SweepUnavailable:
        return r.fail("sweep", fixed=True)


def _ours(pid):
    try:
        return b"detection_agent.demo_launch" in Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False


def _stop_running(run, st, wait_s):
    pid = st.get("pid")
    if st.get("state") != "running" or not pid or pid == os.getpid() or not _ours(pid):
        return False
    os.kill(pid, signal.SIGTERM)
    end = time.monotonic() + wait_s
    while time.monotonic() < end:
        lk = _lock(run)
        if lk is not None:
            lk.close()
            break
        time.sleep(0.2)
    return True


def reset(run, client, wait_s=10):
    """Stop this run's replay and delete its own fresh index; a kept index
    is never deleted. -> {deleted, kept, stopped, gone}."""
    run = Path(run)
    out = {"deleted": [], "kept": [], "stopped": False, "gone": []}
    st = _state(run)
    if not st:
        return out
    out["stopped"] = _stop_running(run, st, wait_s)
    st = _state(run) or st
    name = st.get("index") or ""
    if st.get("kept") or dr.KEPT_RE.match(name):
        out["kept"].append(name)
    elif dr.FRESH_RE.match(name) and st.get("created"):
        status, _ = client.call("DELETE", f"/{name}")
        if status < 300:
            out["deleted"].append(name)
        elif status == 404:
            out["gone"].append(name)
        else:
            out["refused"] = status
    st["state"] = "reset"
    _save_state(run, st)
    return out


def cleanup(client):
    """Delete every fresh replay index this tool made; -> names deleted."""
    status, res = client.call("GET", "/_cat/indices/demo-replay-*?format=json&h=index")
    if status >= 300 or not isinstance(res, list):
        raise ElasticDown(f"listing answered HTTP {status}")
    done = []
    for name in dr.cleanup_targets(r.get("index", "") for r in res):
        st, _ = client.call("DELETE", f"/{name}")
        if st < 300:
            done.append(name)
    return done


KEY1_CHECKS = (
    "demo-replay-x:create_index:true demo-replay-x:create_doc:true "
    "demo-replay-x:write:true demo-replay-x:delete_index:true demo-replay-x:read:true "
    "demo-replay-x:view_index_metadata:true "
    "logs-x:write:false logs-x:create_doc:false logs-x:create_index:false "
    "logs-x:delete_index:false logs-x:read:false "
    ".alerts-security.alerts-default:write:false .alerts-security.alerts-default:read:false "
    "cluster:all:false cluster:monitor:false cluster:manage:false "
    "cluster:manage_security:false").split()
KEY2_CHECKS = (
    ".alerts-security.alerts-default:read:true demo-replay-x:read:true "
    ".alerts-security.alerts-default:write:false .alerts-security.alerts-default:create_doc:false "
    ".alerts-security.alerts-default:delete_index:false "
    ".alerts-security.alerts-default:manage:false "
    "demo-replay-x:write:false demo-replay-x:create_doc:false demo-replay-x:create_index:false "
    "demo-replay-x:delete_index:false logs-x:write:false logs-x:read:false "
    "cluster:all:false cluster:monitor:false cluster:manage:false "
    "cluster:manage_security:false").split()
READ_ENV = HOME / ".config" / "incidentlead-agent" / "elastic-read.env"


def _spec(items):
    for s in items:
        ix, p, want = s.rsplit(":", 2)
        yield ix, p, want == "true"


def check_body(spec):
    by = {}
    for ix, p, _ in _spec(spec):
        if ix != "cluster":
            by.setdefault(ix, []).append(p)
    return {"cluster": [p for ix, p, _ in _spec(spec) if ix == "cluster"],
            "index": [{"names": [ix], "privileges": ps} for ix, ps in by.items()]}


def check_lines(reply, label, spec):
    """The setup script's PASS/FAIL lines for a _has_privileges reply."""
    out = []
    for ix, p, want in _spec(spec):
        got = ((reply.get("cluster") or {}) if ix == "cluster"
               else (reply.get("index") or {}).get(ix) or {}).get(p)
        ok = bool(got) == want
        where = "the cluster" if ix == "cluster" else ix.replace("-x", "-*").replace(
            "-default", "-*")
        out.append(f"{'PASS' if ok else 'FAIL'} {label}: {p} on {where} "
                   f"{'allowed' if want else 'refused'}{'' if ok else ' (it is not)'}")
    return out


def check(path, label, spec):
    """A key file, by path, checked with its own key: lines and ok. The
    key is read by the client in code and never shown."""
    path = Path(path)
    if not path.is_file():
        return [f"FAIL {label}: no key file at {path}"], False
    try:
        status, res = WriteClient.from_env(path).call(
            "POST", "/_security/user/_has_privileges", check_body(spec))
    except (ValueError, OSError, ElasticDown):
        return [f"FAIL {label}: Elastic could not be asked with {path}"], False
    if status >= 300 or not isinstance(res, dict):
        return [f"FAIL {label}: the privilege check answered HTTP {status}"], False
    lines = check_lines(res, label, spec)
    return lines, all(x.startswith("PASS ") for x in lines)


def _client(a):
    if a.fake_elastic:
        return WriteClient.fake(a.fake_elastic)
    key = Path(a.key_file)
    return WriteClient.from_env(key) if key.exists() else None


def _events_path():
    p = os.environ.get("DEMO_EVENTS", "")
    if not p or not os.path.isabs(p) or not Path(p).parent.is_dir():
        raise SystemExit("DEMO_EVENTS must be the absolute path of events.jsonl "
                         "in an existing run folder")
    return Path(p)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="demo_launch")
    sub = ap.add_subparsers(dest="cmd", required=True)
    cr = sub.add_parser("check-rule")
    cr.add_argument("--scenario", default=None, choices=list(dr.load_scenarios()),
                    help="a scenario's replay rule (default: the live rule)")
    cr.add_argument("--read-key-file", default=str(READ_ENV),
                    help="key 2's file (default: its fixed path)")
    for name in ("launch", "reset", "cleanup", "check"):
        s = sub.add_parser(name)
        s.add_argument("--key-file", default=str(WRITE_ENV),
                       help="key 1's file (default: its fixed path)")
        if name == "check":
            s.add_argument("--read-key-file", default=str(READ_ENV),
                           help="key 2's file (default: its fixed path)")
            continue
        s.add_argument("--fake-elastic", default=None, help="loopback http only")
        if name == "launch":
            s.add_argument("--keep", action="store_true",
                           help="plan B: a demo-replay-kept- index, never deleted")
            s.add_argument("--scenario", default=None, choices=list(dr.load_scenarios()),
                           help="a scenario of demo/scenarios.json (default: A)")
    a = ap.parse_args(argv)
    if a.cmd == "check-rule":
        if a.scenario:
            sc = dr.load_scenarios()[a.scenario]
            ok, line = rule_seen(a.read_key_file, sc["rule"]["id"],
                                 label=f"scenario rule {sc['rule']['id']} ({sc['id']})")
        else:
            ok, line = rule_seen(a.read_key_file)
        print(line)
        return {True: 0, None: 3, False: 1}[ok]
    if a.cmd == "check":
        ok = True
        for path, label, spec in ((a.key_file, "key 1", KEY1_CHECKS),
                                  (a.read_key_file, "key 2", KEY2_CHECKS)):
            lines, good = check(path, label, spec)
            print("\n".join(lines))
            ok = ok and good
        return 0 if ok else 1
    if a.cmd == "launch":
        signal.signal(signal.SIGTERM, lambda *_: STOP.set())
        out = launch(_events_path(), _client(a), keep=a.keep,
                     scenario=a.scenario if a.scenario != "A" else None)
        print(json.dumps(out))
        return 1 if out.get("state") == "failed" else 0
    client = _client(a)
    if client is None:
        print(json.dumps({"error": "the lab write key is not in place"}))
        return 1
    if a.cmd == "reset":
        print(json.dumps(reset(_events_path().parent, client)))
    else:
        print(json.dumps({"deleted": cleanup(client)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
