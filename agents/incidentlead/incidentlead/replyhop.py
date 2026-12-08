"""A hop answered in process with a secops-reply/1 envelope (records
formats/). The first is Triage: its own
`triage_agent.reply.answer_file` writes the envelope; this side only
calls it and checks what it wrote."""
import hashlib
import importlib
import json
import os
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from . import hops
from . import request as rq

REPLY_FORMAT = "secops-reply/1"
RECORDS_COMMIT = "3ea42d9c253991de9db6bb3a12c56320f604db7c"
PINS = {
    "ci/check_records.py":
        "120bf25a6fbb12d6eeeaa2f8733c9c2596e5f5cbd5809a919a5d37fa38ada248",
    "formats/secops-attack-path-1.schema.json":
        "69e0c7d6120d4c554bca4688370e7a07c29cd2bdee14c93bdf878a3d22121e00",
    "formats/secops-dfir-report-1.schema.json":
        "81d556a8303a8d95fd0e84fecdd4d382d240ca704f7d5e2618ae7fc3a9927761",
    "formats/secops-dfir-report-2.schema.json":
        "5bce8af47d594117e3d5fb5f5d869106185654d7585b1de0cef0e3996b405025",
    "formats/secops-directory-1.schema.json":
        "782df3014e5099fba7115b39bfc03af0fd13d7200a4a6518aed58794f2b466d1",
    "formats/secops-exposure-1.schema.json":
        "3fac0bdff86838d5c2621c269b0a39a51c35e96c8ade5e0954f25dc5cc991b07",
    "formats/secops-hunt-query-1.schema.json":
        "19d4f33b817edb3176799b99f380bc4f257a8ab27ff20f156bc3e1dcffc1657f",
    "formats/secops-hunt-record-1.schema.json":
        "093cd4f52650d426d747250757f0f56ee9e1fbaa692ca6d5f5a1d8a9458da423",
    "formats/secops-hunt-record-2.schema.json":
        "6e831b01547f9bacf857c97eadccf896bd5989d3efe4f71e3cf5f58e3f0c68fd",
    "formats/secops-incident-1.schema.json":
        "9d8c7db84ee85348069858e69266c4a8472744734a71b79c289894a66fd5f4a9",
    "formats/secops-incident-2.schema.json":
        "65edca9acb55ea0b03d27eb975a95da7bd5402b9b704a97fd9d56aacd87ffc01",
    "formats/secops-incident-3.schema.json":
        "5e5589e1ca545316cc52ec2b02c7f2ea8fc229f2d1c03a65c4a1ada955529ec5",
    "formats/secops-reply-1.schema.json":
        "0eb36a04d9c9dc23496cb8f525f35f95672395bd62953b8c62492d3df4236f19",
    "formats/secops-request-1.schema.json":
        "d1ffa8a4700ff2e5cb814b3f99acbedb711ab09527c38cb0e68f6001ff1fa5b9",
    "formats/secops-rule-draft-1.schema.json":
        "e589d4cba907688f2a0e0a088bfa27630a7aaf6c43bf12c1e1fd3ee6f67f1526",
    "formats/secops-verdict-1.schema.json":
        "309cfda603501d96013298186fc2b8d43a976f25ce54c811002d0c3846759017",
}


DFIR_WRAPPER_COMMIT = "baf698579d1dcd3ead75fbd29d1ead68db00e8d0"
DFIR_PINS = {
    "agent/dfir_wrap.py": "614103c8561b6163990317ceef9da8782a3513babd399d8f11ae886ea2b9ea94",
    "agent/dfir_reply.py": "86dc941dc755bb1f36fae9eafb75042a80b39db158730940a6e6bd8ea2def884",
    "pyproject.toml": "b3b24147ec7e62d6d4e9f2fc1fdd253c2bcb9b7ec306554b24aee55f9b60dd5c",
}
UTC_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def latest_run(cases_dir, case):
    """The case's latest stored run folder, eval-<case>-<stamp>-r<n>: the
    newest stamp, then the highest n (the wrapper's own rule), or None."""
    pat = re.compile(r"eval-" + re.escape(case) + r"-(\d{8}-\d{4})-r(\d+)")
    best = None
    try:
        names = list(Path(cases_dir).iterdir())
    except OSError:
        return None
    for p in names:
        m = pat.fullmatch(p.name)
        if m and p.is_dir():
            k = (m.group(1), int(m.group(2)))
            if best is None or k > best[0]:
                best = (k, p)
    return best[1] if best else None


STATUSES = ("ok", "not_covered", "refused", "error")


class RecordsError(Exception):
    """The records checkout is missing, or off its pins."""


class Unanswerable(Exception):
    """The agent wrote no envelope: there is nothing to file."""


class WrapperFailed(Exception):
    """The wrapper exited nonzero or ran out of time: no answer."""


@dataclass(frozen=True)
class Answer:
    sha256: str
    status: str
    reason: str = None
    onward: dict = None
    note: str = None


HUNTER_SRC = "threathunter"


def reply_answer(events_path, sha256):
    """The hunter's own words for a reply (`answer` on its hunt/reply event),
    from the event whose sha256 is the reply's; None when there is no such
    event or its answer is not a string. Reads the stream's structured fields
    only."""
    try:
        lines = Path(events_path).read_text(encoding="utf-8").splitlines()
    except (OSError, TypeError):
        return None
    for ln in reversed(lines):
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        f = e.get("f") if isinstance(e, dict) else None
        if (e.get("src") == HUNTER_SRC and e.get("stage") == "hunt" and e.get("kind") == "reply"
                and isinstance(f, dict) and f.get("sha256") == sha256):
            return f.get("answer") if isinstance(f.get("answer"), str) else None
    return None


def with_answer(ans, events_path):
    """A refused reply's Answer with the hunter's own words as its note."""
    if ans.status != "refused":
        return ans
    return Answer(ans.sha256, ans.status, ans.reason, ans.onward,
                  reply_answer(events_path, ans.sha256))


class RecordsChecker:
    """The records repo's own checker, at its pins, run as itself.

    It is never imported, and its process is started by
    hops.run_checker (only hops.py starts one): each check copies the pinned
    formats/ and ci/ beside a requests/ folder holding only the records
    asked about, and runs `python -I ci/check_records.py ROOT` on it.
    What it prints as FAIL is what comes back."""

    def __init__(self, root, *, python=sys.executable, timeout_s=120):
        self.root, self.python, self.timeout_s = Path(root), python, timeout_s
        for rel, pin in PINS.items():
            try:
                b = (self.root / rel).read_bytes()
            except OSError:
                raise RecordsError(f"{rel}: not in the records checkout") from None
            if hashlib.sha256(b).hexdigest() != pin:
                raise RecordsError(f"{rel}: not the pinned one")

    def check(self, files):
        """FAIL lines for files {name: bytes} put in one requests/ folder
        (the pinned examples are checked too, and are clean at the pin)."""
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for sub in ("formats", "ci"):
                shutil.copytree(self.root / sub, d / sub)
            if hashlib.sha256((d / "ci" / "check_records.py").read_bytes()).hexdigest() \
                    != PINS["ci/check_records.py"]:
                raise RecordsError("the checker changed while it was copied")
            req = d / "requests" / "one"
            req.mkdir(parents=True)
            for name, raw in files.items():
                (req / name).write_bytes(raw)
            code, out = hops.run_checker(self.python, d / "ci" / "check_records.py", d,
                                         self.timeout_s)
        fails = [ln[6:] for ln in out.splitlines() if ln.startswith("FAIL  ")]
        if code not in (0, 1) or not (fails or "; 0 problems" in out):
            raise RecordsError(f"the records checker did not run (exit {code})")
        return fails

    def request_problems(self, req):
        return self.check({"request.json": dump_bytes(req)})

    def reply_problems(self, raw, req, run_dir):
        """Problems with a reply file's bytes beside its settled request."""
        try:
            doc = json.loads(raw)
        except ValueError:
            return ["reply: not JSON"]
        if not isinstance(doc, dict) or doc.get("format") != REPLY_FORMAT:
            return ["reply: not a secops-reply/1 envelope"]
        out = self.check({"request.json": dump_bytes(req), "reply.json": raw})
        return out + self.body_file_problems(doc, run_dir)

    def body_file_problems(self, doc, run_dir):
        """A body over 1 MiB is a file in the run's folder.
        It must be in that folder; then body_file (records' own check,
        copied) reads the real bytes: the length is
        the stated size and over 1 MiB, and the sha256 is the stated one.
        Its schema check waits for the first agent that writes one."""
        body = doc.get("body")
        if not (isinstance(body, dict) and {"format", "path", "sha256"} <= set(body)):
            return []
        run_dir = Path(run_dir).resolve()
        p = (run_dir / str(body["path"])).resolve()
        if not p.is_relative_to(run_dir) or not p.is_file():
            return ["body file: not in the run's folder"]
        return body_file(body, p.read_bytes())


BODY_CAP = 1024 * 1024


def body_file(body, data):
    """records ci/check_records.py's body_file at RECORDS_COMMIT, copied: the
    real length is the stated size and over 1 MiB, and the sha256 is
    the stated one."""
    out = []
    if len(data) != body.get("size"):
        out.append(f"body file: {len(data)} bytes, the reply says {body.get('size')!r}")
    if len(data) <= BODY_CAP:
        out.append("body file: 1 MiB or under; it must be embedded")
    if hashlib.sha256(data).hexdigest() != body.get("sha256"):
        out.append("body file: sha256 is not the reply's")
    return out


def dump_bytes(doc):
    return (json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


class TriageHop:
    """Triage's hop. triage(alert_id, incident) -> (verdict, onward) is
    the callable from `run.reply_triager(...)`. module is
    triage_agent.reply, or a stand-in in tests."""

    def __init__(self, triage, records_root, *, module=None):
        self.triage, self.records_root = triage, Path(records_root)
        self.module = module

    def __call__(self, request_path, reply_path, created):
        mod = self.module or importlib.import_module("triage_agent.reply")
        box = []

        def triage(aid, incident):
            v, onward = self.triage(aid, incident)
            box.append(onward)
            return v, onward

        try:
            rep = mod.answer_file(request_path, reply_path, records_root=self.records_root,
                                  triage=triage, created=created)
        except mod.Unanswerable as x:
            raise Unanswerable(str(x)) from None
        status = rep.doc.get("status")
        onward = box[-1] if box and status == "ok" else None
        return Answer(rep.sha256, status, rep.doc.get("reason"), onward)


class DetectionHop:
    """Detection's hop (its rule draft comes in the
    envelope). draft(request) -> detection_agent.reply.DraftInput is
    the callable the caller built. Detection's own
    `detection_agent.reply.answer_file` writes the envelope; this side
    reads only the envelope's status, reason and sha256 back. It never
    opens the draft body and makes no onward request: the draft is a
    record in the reply, shown by the report, not a step the runner
    takes. module is detection_agent.reply, or a stand-in in tests."""

    def __init__(self, draft, records_root, *, module=None):
        self.draft, self.records_root = draft, Path(records_root)
        self.module = module

    def __call__(self, request_path, reply_path, created):
        mod = self.module or importlib.import_module("detection_agent.reply")
        try:
            rep = mod.answer_file(request_path, reply_path, records_root=self.records_root,
                                  draft=self.draft, created=created)
        except mod.Unanswerable as x:
            raise Unanswerable(str(x)) from None
        return Answer(rep.sha256, rep.doc.get("status"), rep.doc.get("reason"), None)


class HunterHop:
    """The hunter's hop. hunt(request) -> the finished hunt's folder is
    the callable the hunter's own entry builds. module is th.reply, or a
    stand-in in tests. The hunter has no onward request, and a hunt
    reply is never not_covered."""

    def __init__(self, hunt, records_root, *, module=None):
        self.hunt, self.records_root = hunt, Path(records_root)
        self.module = module

    def __call__(self, request_path, reply_path, created):
        mod = self.module or importlib.import_module("th.reply")
        try:
            rep = mod.answer_file(request_path, reply_path, records_root=self.records_root,
                                  hunt=self.hunt, created=created)
        except mod.Unanswerable as x:
            raise Unanswerable(str(x)) from None
        return Answer(rep.sha256, rep.doc.get("status"), rep.doc.get("reason"), None)


class DfirHop:
    """DFIR's hop. wrapper is the path of agent/dfir_wrap.py from a
    checkout of DFIR_WRAPPER_COMMIT; python is the venv python whose
    editable install is that checkout. The three pinned files must be the
    pinned bytes, and `python -I` must import dfir_wrap from this
    checkout's file, or the hop is refused whole (like the records
    checkout). The wrapper reads the case's latest
    stored run and writes a secops-reply/1 whose body is its report; this
    side reads the envelope's status and reason, and the file's sha256,
    never the body, and makes no onward request. The runner's clock is
    passed as --created, so the same inputs give the same reply bytes. pins,
    runner and module_check are for tests."""

    def __init__(self, wrapper, *, python=sys.executable, timeout_s=300,
                 pins=None, runner=None, module_check=True, cases_dir=None,
                 as_of_source=None):
        self.wrapper, self.python = Path(wrapper), python
        self.timeout_s, self.runner = timeout_s, runner
        self.cases_dir = Path(cases_dir) if cases_dir else Path.home() / "cases"
        self._as_of_source = as_of_source
        for name, pin in (pins or DFIR_PINS).items():
            try:
                b = (self.wrapper.parent.parent / name).read_bytes()
            except OSError:
                raise RecordsError(f"{name}: not in the wrapper's checkout") from None
            if hashlib.sha256(b).hexdigest() != pin:
                raise RecordsError(f"{name}: not the pinned one")
        if module_check:
            got = hops.module_origin(self.python, "dfir_wrap")
            if not got or Path(got).resolve() != self.wrapper.resolve():
                raise RecordsError("the python's dfir_wrap is not this checkout's")

    def replay_as_of(self, case):
        """(as_of, None) or (None, reason): the time the wrapper names for
        the case's latest stored run, never the clock. The
        wrapper is asked, `python -I -m dfir_wrap --as-of CASE RUN_DIR`;
        its exit 2 and stderr are the reason."""
        if self._as_of_source:
            return self._as_of_source(case)
        run = latest_run(self.cases_dir, case)
        if run is None:
            return None, "no stored run of the case"
        code, out, err = hops.run_as_of(self.python, case, run)
        t = out.strip()
        if code == 0 and UTC_RE.match(t):
            return t, None
        why = " ".join(err.split())[:200] or f"the as_of source exited {code}"
        return None, why

    def _check_as_of(self, request_path):
        """A replay request whose as_of is not its recording's is refused
        before the wrapper runs."""
        try:
            req = json.loads(Path(request_path).read_text())
            ref = req["evidence"][0]["ref"]
        except (OSError, ValueError, KeyError, IndexError, TypeError):
            return
        case = ref[len("indexes/"):-len(".json")] if (
            isinstance(ref, str) and ref.startswith("indexes/") and ref.endswith(".json")) else None
        if case is None:
            return
        want, why = self.replay_as_of(case)
        if want is None or want != req.get("as_of"):
            raise Unanswerable("the request's as_of is not its recording's")

    def __call__(self, request_path, reply_path, created):
        self._check_as_of(request_path)
        try:
            kw = {"runner": self.runner} if self.runner else {}
            code = hops.run_wrapper(self.python, self.wrapper, request_path, reply_path,
                                    self.timeout_s, created=created, **kw)
        except hops.WrapperTimeout:
            raise WrapperFailed("timeout") from None
        except OSError:
            raise WrapperFailed("did not start") from None
        if code != 0:
            raise WrapperFailed(f"exit {code}")
        try:
            raw = Path(reply_path).read_bytes()
            doc = json.loads(raw)
        except (OSError, ValueError):
            raise Unanswerable("no readable reply") from None
        if not (isinstance(doc, dict) and doc.get("format") == REPLY_FORMAT
                and doc.get("status") in STATUSES):
            raise Unanswerable("not a secops-reply/1 envelope")
        return Answer(hashlib.sha256(raw).hexdigest(), doc["status"], doc.get("reason"), None)


ELASTIC_SPEC = re.compile(r"^elastic:([a-z0-9][a-z0-9.-]{0,62})@(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)"
                          r"\.\.(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)$")


def elastic_window(agent_log):
    """(host, from, to) of a recorded Elastic-only run (DFIR's elastic_run),
    from its own elastic_export line's spec; None when it holds none in form.
    The replay must ask exactly this: the tape stops on any other request."""
    try:
        lines = Path(agent_log).read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for ln in lines:
        try:
            d = json.loads(ln)
        except ValueError:
            continue
        if isinstance(d, dict) and d.get("kind") == "elastic_export":
            m = ELASTIC_SPEC.match(str(d.get("spec", "")))
            return (m[1], m[2], m[3]) if m else None
    return None


def window_fits(window, host, original_time):
    """None when the alert's host is the recorded run's and its original time
    falls in the recorded window; else the reason, in fixed words."""
    if not original_time or not UTC_RE.match(str(original_time)[:19] + "Z"):
        return "the alert holds no original time"
    if host.lower() != window[0]:
        return "the alert's host is not the recorded run's host"
    t = str(original_time)[:19] + "Z"
    if not (window[1] <= t < window[2]):
        return "the alert's time is outside the recorded run's window"
    return None


REPLAY_ENV = {"DFIR_BACKEND": "openai",
              "DFIR_OPENAI_URL": os.environ.get("IL_DFIR_OPENAI_URL",
                                                "https://openrouter.ai/api/v1"),
              "DFIR_MODEL": os.environ.get("IL_DFIR_MODEL", "openai/gpt-oss-120b"),
              "DFIR_PROVIDER": os.environ.get("IL_DFIR_PROVIDER", "near-ai"),
              "DFIR_REASONING": os.environ.get("IL_DFIR_REASONING", "medium"),
              **({"DFIR_KEY_FILE": os.environ["IL_DFIR_KEY_FILE"]}
                 if os.environ.get("IL_DFIR_KEY_FILE") else {})}
SCRATCH = Path(os.environ.get("IL_SCRATCH") or Path.home() / "lab" / "scratch")
LIVE_ROLE = "live-demo"
STORED_RUN = re.compile(r"^eval-([a-z0-9][a-z0-9_-]*)-\d{8}-\d{4}-r\d+$")


class ElasticDfirHop:
    """DFIR's hop from Elastic: DFIR's elastic_run re-runs
    the recorded Elastic-only investigation with the model's recorded
    answers and live queries, for the recorded run's own host and window
    (the tape stops on any other request); then dfir_wrap builds the
    secops-reply/1 from that run's folder. No model call. Exit 2 from
    elastic_run is a replay that did not hold; any other non-zero is a run
    that did not finish Elastic-only. Either is a failed step, never a reply."""

    def __init__(self, *, python, checkout, recorded, case, cases_dir=None, timeout_s=900,
                 runner=None, scratch=SCRATCH):
        self.python, self.checkout, self.recorded = python, checkout, Path(recorded)
        self.case, self.timeout_s, self.runner = case, timeout_s, runner
        self.cases_dir = Path(cases_dir) if cases_dir else Path.home() / "cases"
        self.scratch = Path(scratch)

    def replay_as_of(self, _label):
        """(as_of, None) or (None, why): DFIR's own time for the recorded run,
        `dfir_wrap --as-of CASE RUN_DIR`, its case from the folder's name.
        Never the clock (the reply's as_of must not be before the request's)."""
        m = STORED_RUN.match(self.recorded.name)
        if not m:
            return None, "the recorded run's folder is not a stored run"
        kw = {"runner": self.runner} if self.runner else {}
        code, out, err = hops.run_as_of(self.python, m[1], self.recorded, **kw)
        t = out.strip()
        if code == 0 and UTC_RE.fullmatch(t):
            return t, None
        return None, (err.strip()[:200] or f"the as_of source gave no time (exit {code})")

    def env(self):
        """DFIR's run settings, and a fresh DFIR_CACHE and TMPDIR under the
        scratch disk for this run (never the root disk)."""
        cache = tempfile.mkdtemp(prefix="il-dfir-cache-", dir=self.scratch)
        tmp = tempfile.mkdtemp(prefix="il-dfir-tmp-", dir=self.scratch)
        return {**REPLAY_ENV, "DFIR_CACHE": cache, "TMPDIR": tmp}

    def __call__(self, request_path, reply_path, created):
        w = elastic_window(self.recorded / "agent-log.jsonl")
        if w is None:
            raise Unanswerable("the recorded run names no Elastic window")
        kw = {"runner": self.runner} if self.runner else {}
        kw["extra_env"] = self.env()
        run = hops.elastic_run_argv(self.python, recording=self.recorded / "recording.jsonl",
                                    host=w[0], start=w[1], end=w[2], case=self.case)
        try:
            code = hops.run_argv(run, cwd=self.checkout, timeout_s=self.timeout_s, **kw)
            if code == 2:
                raise WrapperFailed("the replay did not hold: Elastic answered differently")
            if code != 0:
                raise WrapperFailed("the Elastic run did not finish Elastic-only")
            code = hops.run_argv(hops.elastic_reply_argv(
                self.python, request_path, reply_path, self.cases_dir / self.case, created),
                cwd=self.checkout, timeout_s=300, **kw)
        except hops.WrapperTimeout:
            raise WrapperFailed("timeout") from None
        except OSError:
            raise WrapperFailed("did not start") from None
        if code != 0:
            raise WrapperFailed(f"exit {code}")
        try:
            raw = Path(reply_path).read_bytes()
            doc = json.loads(raw)
        except (OSError, ValueError):
            raise Unanswerable("no readable reply") from None
        if not (isinstance(doc, dict) and doc.get("format") == REPLY_FORMAT
                and doc.get("status") in STATUSES):
            raise Unanswerable("not a secops-reply/1 envelope")
        return Answer(hashlib.sha256(raw).hexdigest(), doc["status"], doc.get("reason"), None)


class HuntHop:
    """ThreatHunter's indicator hunt, replayed: the request's question and
    evidence are the recorded request's; its as_of is DFIR's evidence time (the
    hunt's own is later); the hunter's replay answers with no model and no key,
    appends its own hunt/* events to DEMO_EVENTS (swept), and writes a
    secops-reply/1. A non-zero exit is a failed step, never a reply."""

    def __init__(self, *, python, checkout, evidence_root, records_root, replay, run_dir,
                 events_path, timeout_s=600, runner=None):
        self.python, self.checkout = python, Path(checkout)
        self.evidence_root, self.records_root = Path(evidence_root), Path(records_root)
        self.replay, self.run_dir = Path(replay), Path(run_dir)
        self.events_path, self.timeout_s, self.runner = events_path, timeout_s, runner

    def replay_as_of(self, _label):
        """(DFIR's reply's as_of, None), or (None, why): never the clock."""
        return dfir_as_of(self.run_dir)

    def __call__(self, request_path, reply_path, created):
        out = tempfile.mkdtemp(prefix="hunt-out-", dir=self.run_dir)
        argv = hops.hunt_replay_argv(self.python, request=request_path, reply=reply_path,
                                     evidence_root=self.evidence_root,
                                     records_root=self.records_root, replay=self.replay, out=out)
        kw = {"runner": self.runner} if self.runner else {}
        if self.events_path:
            kw["extra_env"] = {"DEMO_EVENTS": str(self.events_path)}
        try:
            code = hops.run_argv(argv, cwd=self.checkout, timeout_s=self.timeout_s, **kw)
        except hops.WrapperTimeout:
            raise WrapperFailed("timeout") from None
        except OSError:
            raise WrapperFailed("did not start") from None
        if code != 0:
            raise WrapperFailed(f"exit {code}")
        try:
            raw = Path(reply_path).read_bytes()
            doc = json.loads(raw)
        except (OSError, ValueError):
            raise Unanswerable("no readable reply") from None
        if not (isinstance(doc, dict) and doc.get("format") == REPLY_FORMAT
                and doc.get("status") in STATUSES):
            raise Unanswerable("not a secops-reply/1 envelope")
        return with_answer(Answer(hashlib.sha256(raw).hexdigest(), doc["status"],
                                  doc.get("reason"), None), self.events_path)


class DfirLiveHop:
    """DFIR's hop on the live track: elastic_run live (no
    --replay) over the live window on event.ingested, then dfir_wrap
    --elastic-run builds the reply. Runs only after the spend check passed
    (chainrun.live_parts). The request is as of the window's end: DFIR's
    own as_of for an Elastic run is its export window's `to`. A non-zero
    exit is a failed step, never a reply."""

    def __init__(self, *, python, checkout, host, start, end, case, cases_dir,
                 window_field="event.ingested", timeout_s=1800, runner=None, scratch=SCRATCH,
                 now=None):
        self.python, self.checkout, self.case = python, checkout, case
        self.host, self.start, self.end, self.window_field = host, start, end, window_field
        self.cases_dir, self.timeout_s, self.runner = Path(cases_dir), timeout_s, runner
        self.scratch = Path(scratch)
        self.now = now or (lambda: datetime.now(UTC))

    def reply_created(self, given):
        """The live reply's created: the real time it is made, after DFIR's
        live run, and never before the window's end (its as_of) nor the
        request's own created (a reply cannot know the
        future). The recorded track keeps its recorded times."""
        times = [rq.parse_utc(given), rq.parse_utc(self.end), self.now()]
        return rq.utc(max(times))

    @property
    def spec(self):
        """The live export's own spec, on this hop's window field: the
        request's ref is exactly it."""
        return hops.elastic_spec(self.host, self.start, self.end, self.window_field)

    def replay_as_of(self, _label):
        return self.end, None

    def __call__(self, request_path, reply_path, created):
        kw = {"runner": self.runner} if self.runner else {}
        cache = tempfile.mkdtemp(prefix="il-dfir-cache-", dir=self.scratch)
        tmp = tempfile.mkdtemp(prefix="il-dfir-tmp-", dir=self.scratch)
        kw["extra_env"] = {**REPLAY_ENV, "DFIR_CACHE": cache, "TMPDIR": tmp,
                           "CASE_ROLE": LIVE_ROLE}
        run = hops.elastic_live_argv(self.python, host=self.host, start=self.start,
                                     end=self.end, case=self.case,
                                     window_field=self.window_field)
        try:
            if hops.run_argv(run, cwd=self.checkout, timeout_s=self.timeout_s, **kw) != 0:
                raise WrapperFailed("the live Elastic run did not finish Elastic-only")
            code = hops.run_argv(hops.elastic_reply_argv(
                self.python, request_path, reply_path, self.cases_dir / self.case,
                self.reply_created(created)), cwd=self.checkout, timeout_s=300, **kw)
        except hops.WrapperTimeout:
            raise WrapperFailed("timeout") from None
        except OSError:
            raise WrapperFailed("did not start") from None
        if code != 0:
            raise WrapperFailed(f"exit {code}")
        return read_envelope(reply_path)


def read_envelope(reply_path):
    """Answer from a secops-reply/1 file's status and reason, or Unanswerable."""
    try:
        raw = Path(reply_path).read_bytes()
        doc = json.loads(raw)
    except (OSError, ValueError):
        raise Unanswerable("no readable reply") from None
    if not (isinstance(doc, dict) and doc.get("format") == REPLY_FORMAT
            and doc.get("status") in STATUSES):
        raise Unanswerable("not a secops-reply/1 envelope")
    return Answer(hashlib.sha256(raw).hexdigest(), doc["status"], doc.get("reason"), None)


def dfir_as_of(run_dir):
    """(DFIR's reply's as_of in this run, None), or (None, why): never the clock."""
    try:
        got = json.loads((Path(run_dir) / "replies" / "dfir" / "reply.json").read_text())
    except (OSError, ValueError):
        got = {}
    t = got.get("as_of") if isinstance(got, dict) else None
    return (t, None) if isinstance(t, str) and UTC_RE.match(t) else (
        None, "DFIR's reply holds no as_of")


class HuntLiveHop:
    """The hunter's hop on the live track: run only after the
    hunter's spend check passed (chainrun.live_parts). The hunter copies
    DFIR's iocs.json under the evidence root and rewrites the request in
    place (rewrites_request: the runner reads it back). As of DFIR's
    evidence time. A non-zero exit is a failed step, never a reply."""
    rewrites_request = True

    def __init__(self, *, python, checkout, evidence_root, records_root, alert_at, end,
                 cases_dir, case, run_dir, events_path, timeout_s=1800, runner=None):
        self.python, self.checkout = python, Path(checkout)
        self.evidence_root, self.records_root = Path(evidence_root), Path(records_root)
        self.alert_at, self.end = alert_at, end
        self.cases_dir = Path(cases_dir)
        self.iocs_from = self.cases_dir / case
        self.run_dir, self.events_path = Path(run_dir), events_path
        self.timeout_s, self.runner = timeout_s, runner

    def replay_as_of(self, _label):
        return dfir_as_of(self.run_dir)

    def __call__(self, request_path, reply_path, created):
        argv = hops.hunt_live_argv(self.python, request=request_path, reply=reply_path,
                                   evidence_root=self.evidence_root,
                                   records_root=self.records_root, alert_at=self.alert_at,
                                   end=self.end, iocs_from=self.iocs_from)
        kw = {"runner": self.runner} if self.runner else {}
        if self.events_path:
            kw["extra_env"] = {"DEMO_EVENTS": str(self.events_path)}
        try:
            code = hops.run_argv(argv, cwd=self.checkout, timeout_s=self.timeout_s, **kw)
        except hops.WrapperTimeout:
            raise WrapperFailed("timeout") from None
        except OSError:
            raise WrapperFailed("did not start") from None
        if code not in (0, 1):
            raise WrapperFailed(f"exit {code}")
        return with_answer(read_envelope(reply_path), self.events_path)


class RuleHop:
    """Detection's rule hop, its own process from its frozen venv:
    `rule_hop_run answer` on the recorded draft's run folder, DEMO_EVENTS set
    so Detection writes its rule/* lines itself. IL reads back only the
    envelope's status and reason. Exit 3 is no draft, and its reply says
    why; any other non-zero exit is a failed step."""

    def __init__(self, *, python, run, run_dir, records=None, events_path, timeout_s=600,
                 runner=None):
        self.python, self.run, self.run_dir = python, Path(run), Path(run_dir)
        self.records = Path(records) if records else None
        self.events_path, self.timeout_s, self.runner = events_path, timeout_s, runner

    def replay_as_of(self, _label):
        return dfir_as_of(self.run_dir)

    def __call__(self, request_path, reply_path, created):
        argv = hops.rule_answer_argv(self.python, request=request_path, reply=reply_path,
                                     run=self.run, records=self.records)
        kw = {"runner": self.runner} if self.runner else {}
        if self.events_path:
            kw["extra_env"] = {"DEMO_EVENTS": str(self.events_path)}
        try:
            code = hops.run_argv(argv, cwd="/", timeout_s=self.timeout_s, **kw)
        except hops.WrapperTimeout:
            raise WrapperFailed("timeout") from None
        except OSError:
            raise WrapperFailed("did not start") from None
        if code not in (0, 3):
            raise WrapperFailed(f"exit {code}")
        return read_envelope(reply_path)
