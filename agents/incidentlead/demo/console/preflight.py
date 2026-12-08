"""The demo's own preflight checks, for `demo check`.

  preflight.py files PIN_JSON GROUP      files by sha256 (recording, analysis)
  preflight.py chromium PATH             the report writer runs: its version
  preflight.py elastic INTAKE_JSON       the watcher's key, read only
  preflight.py rule INTAKE_JSON RULE_ID  the demo rule is enabled
  preflight.py provider DFIR_PY DFIR_DIR the model's provider, by DFIR's probe"""
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

PIN_FORMAT = "incidentlead-demo-preflight/1"
RULE_ID = "d45fe660-df30-5507-8062-d3f6661d019d"
REPLAY = "demo-replay-*"
VERSION = re.compile(r"^(?:Google Chrome for Testing|Chromium|HeadlessChrome|Google Chrome)"
                     r" (\d+(?:\.\d+){1,3})\s*$")
WRITE_RIGHTS = ("write", "index", "delete", "manage", "create_index", "delete_index")


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def files(pin_json, group):
    try:
        d = json.loads(Path(pin_json).read_text(encoding="utf-8"))
        assert d.get("format") == PIN_FORMAT and isinstance(d.get("groups"), dict)
    except (OSError, ValueError, AssertionError):
        return False, "pin file refused"
    entries = d["groups"].get(group)
    if not entries:
        return False, "no such group"
    missing = changed = 0
    for e in entries:
        p = Path(str(e.get("path", ""))).expanduser()
        if not p.is_file():
            missing += 1
        elif sha256(p) != e.get("sha256"):
            changed += 1
    if missing or changed:
        return False, ", ".join(x for x in (f"{missing} missing" if missing else "",
                                            f"{changed} changed" if changed else "") if x)
    return True, f"{len(entries)} files match"


def chromium(path):
    p = Path(path).expanduser()
    if not p.is_file():
        return False, "not installed"
    try:
        r = subprocess.run([str(p), "--version"], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return False, "does not run"
    if r.returncode != 0:
        return False, f"exit {r.returncode}"
    m = VERSION.match(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "")
    return (True, m.group(1)) if m else (False, "no version")


PROBE_TIMEOUT_S = 60
PROBE_ENV_KEEP = ("PATH", "HOME", "LANG", "TZ")


def provider(python, checkout, scratch=None):
    """(ok, words) from DFIR's probe, run as DFIR runs it:
    `TMPDIR=<scratch dir> DFIR_PY -I DFIR_DIR/agent/llm.py probe <probe dir>`
    with the DFIR hop's own model settings (replyhop.REPLAY_ENV), a new
    probe folder and TMPDIR under scratch for each check, removed after:
    True "answers N ms", "warn" "limiting", False "fails" (a timeout too).
    Its output is never read or printed."""
    import tempfile
    import time
    from incidentlead.replyhop import REPLAY_ENV, SCRATCH
    probe = Path(checkout) / "agent" / "llm.py"
    if not probe.is_file():
        return False, "fails"
    base = Path(scratch or os.environ.get("IL_PROBE_SCRATCH") or SCRATCH)
    with tempfile.TemporaryDirectory(prefix="il-probe-", dir=base) as pd, \
            tempfile.TemporaryDirectory(prefix="il-probe-tmp-", dir=base) as tmp:
        env = {k: os.environ[k] for k in PROBE_ENV_KEEP if k in os.environ}
        env.update(REPLAY_ENV, TMPDIR=tmp)
        t0 = time.monotonic()
        try:
            r = subprocess.run([str(python), "-I", str(probe), "probe", pd], cwd=str(checkout),
                               env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, timeout=PROBE_TIMEOUT_S)
        except (OSError, subprocess.TimeoutExpired):
            return False, "fails"
    ms = round((time.monotonic() - t0) * 1000)
    return {0: (True, f"answers {ms} ms"), 3: ("warn", "limiting")}.get(
        r.returncode, (False, "fails"))


def judge(reply):
    """(ok, detail) from a _has_privileges reply: read on every index asked
    for, and no right that changes anything, on any index or the cluster."""
    idx = reply.get("index") if isinstance(reply, dict) else None
    if not isinstance(idx, dict) or not idx:
        return False, "no read"
    if any(v is True for v in (reply.get("cluster") or {}).values()) or any(
            r.get(w) is True for r in idx.values() for w in WRITE_RIGHTS):
        return False, "can change"
    if not all(r.get("read") is True for r in idx.values()):
        return False, "no read"
    return True, "read only"


RIGHTS_FILE = Path(__file__).resolve().parent / "key2-rights.json"
KEY2_CHECKS = " ".join(json.loads(RIGHTS_FILE.read_text(encoding="utf-8"))["checks"])


def spec(checks):
    for s in checks.split():
        ix, p, want = s.rsplit(":", 2)
        yield ix, p, want == "true"


def rights_body(checks):
    cl = [p for ix, p, _ in spec(checks) if ix == "cluster"]
    by = {}
    for ix, p, _ in spec(checks):
        if ix != "cluster":
            by.setdefault(ix, []).append(p)
    return {"cluster": cl, "index": [{"names": [ix], "privileges": ps} for ix, ps in by.items()]}


def rights(reply, checks, label):
    """(all as set, the setup script's PASS/FAIL line per right), booleans only."""
    lines, bad = [], 0
    for ix, p, want in spec(checks):
        got = ((reply.get("cluster") or {}) if ix == "cluster"
               else (reply.get("index") or {}).get(ix) or {}).get(p)
        ok = bool(got) == want
        bad += not ok
        where = "the cluster" if ix == "cluster" else ix.replace("-x", "-*").replace(
            "-default", "-*")
        lines.append(f"{'PASS' if ok else 'FAIL'} {label}: {p} on {where} "
                     f"{'allowed' if want else 'refused'}{'' if ok else ' (it is not)'}")
    return not bad, lines


def key_path(home=None):
    """Key 2's fixed path: the watcher's own read key."""
    return Path(home or Path.home()) / ".config" / "incidentlead-agent" / "elastic-read.env"


def privileges_body(index):
    return {"cluster": ["monitor", "manage", "all"],
            "index": [{"names": [index, REPLAY],
                       "privileges": ["read", "view_index_metadata", *WRITE_RIGHTS]}]}


def _conf(intake_json):
    """The intake config (profile, profile root, map) and key 2's path."""
    try:
        conf = json.loads(Path(intake_json).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, None
    return conf, key_path()


def connect(intake_json):
    """(client, index, None) through the core's client and approved profile
    with key 2, or (None, None, reason)."""
    conf, key = _conf(intake_json)
    if conf is None:
        return None, None, "intake config refused"
    if not key.is_file():
        return None, None, "no read key yet"
    try:
        from secops_agent_core import elastic as es
        from secops_agent_core import profile, settings
    except ImportError:
        return None, None, "core not installed"
    expand = (lambda p: str(Path(p).expanduser()) if p else None)
    try:
        settings.use(SimpleNamespace(ROOT=expand(conf.get("profile_root")), ELASTIC_ENV=key,
                                     PSEUDONYM_FILE=expand(conf.get("map_file"))))
        approved = profile.load_for_run(conf.get("profile"))
        client = es.Client(index=approved.index)
        profile.check_run(approved, client.pseudonyms)
    except Exception:  # noqa: BLE001
        return None, None, "profile or key refused"
    return client, approved.index, None


def call(client, *args):
    """(reply, None) or (None, a fixed reason); a reply's text is never shown."""
    try:
        return client.call(*args), None
    except OSError:
        return None, "Elastic not reachable"
    except Exception:  # noqa: BLE001
        return None, "Elastic refused the call"


def elastic(intake_json):
    client, index, why = connect(intake_json)
    if client is None:
        return False, why
    reply, why = call(client, "POST", "/_security/user/_has_privileges",
                      rights_body(KEY2_CHECKS), "demo-preflight")
    if reply is None:
        return False, why
    ok, lines = rights(reply, KEY2_CHECKS, "key 2")
    for ln in lines:
        print(ln)
    bad = sum(ln.startswith("FAIL") for ln in lines)
    return ok, "all rights as set" if ok else f"{bad} rights wrong"


def rule_query(rule_id):
    return {"size": 1, "_source": ["@timestamp"], "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": [
                {"term": {"kibana.alert.rule.rule_id": rule_id}},
                {"range": {"@timestamp": {"gte": "now-24h"}}}]}}}


DISPLAY_ZONE = os.environ.get("DEMO_DISPLAY_ZONE", "UTC")


def display_zone(name=DISPLAY_ZONE):
    """The zone the rule's time is named in, or UTC when its data is
    missing here."""
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001
        return timezone.utc


def rule_seen(client, index, rule_id, tz=None):
    """(True, "Rule fired <weekday time zone>") when the alerts index holds
    an alert of the rule from the last 24 hours, (None, "Rule not seen
    firing yet") when it holds none. An incomplete reply
    (timed out, a failed shard) or an alert with no time is (False, reason):
    never taken as an answer."""
    reply, why = call(client, "POST", f"/{index}/_search", rule_query(rule_id), "demo-preflight")
    if reply is None:
        return False, why
    if not isinstance(reply, dict) or reply.get("timed_out") or (
            reply.get("_shards") or {}).get("failed"):
        return False, "Elastic reply incomplete"
    hits = (reply.get("hits") or {}).get("hits") or []
    if not hits:
        return None, "Rule not seen firing yet"
    try:
        at = datetime.fromisoformat(str(hits[0]["_source"]["@timestamp"]).replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError):
        return False, "alert has no time"
    return True, "Rule fired " + at.astimezone(tz or display_zone()).strftime("%a %H:%M %Z")


def rule(intake_json, rule_id):
    conf, _ = _conf(intake_json)
    if conf is not None and rule_id != conf.get("rule_id"):
        return False, "not the intake's rule"
    client, index, why = connect(intake_json)
    if client is None:
        return False, why
    return rule_seen(client, index, rule_id)


CHECKS = {"files": (files, 2, False), "chromium": (chromium, 1, False),
          "elastic": (elastic, 1, False), "rule": (rule, 2, True),
          "provider": (provider, 2, False)}
EXIT = {True: 0, False: 1, None: 3, "warn": 3}


def main(argv):
    if not argv or argv[0] not in CHECKS or len(argv) - 1 != CHECKS[argv[0]][1]:
        print("preflight: files|chromium|elastic|rule|provider, with their arguments",
              file=sys.stderr)
        return 2
    fn, _, names = CHECKS[argv[0]]
    ok, text = fn(*argv[1:])
    res = os.environ.get("DEMO_CHECK_RESULT")
    if res:
        out = {"name": text, "detail": ""} if names and ok is not False else {"detail": text}
        if ok == "warn":
            out["warn"] = True
        Path(res).write_text(json.dumps(out), encoding="utf-8")
    return EXIT[ok]


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
