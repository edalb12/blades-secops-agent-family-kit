"""The run's event stream: one shared file per run (events.jsonl), one
JSON object per line with `at`, `seq`, `agent`, `kind` and its fields
`f`; a failure is a line of kind "failed". The console and the agent
feed read it.

One line per event, appended: open, write one full line, flush, close;
never rewrite or truncate. Each writer keeps its own seq from 1. Every
string field is swept before the line is written, with DFIR's
tests/sweep_sent.py run as a command on a folder of the line's string
fields (one file each): a field it flags is dropped and counted in
`f.dropped`; no value is printed. A sweep that cannot run (exit 2, or
output it cannot read) lets nothing through: no line is written.

The sweep is this module's one process start: no shell; argv[0] and
the script from the constants below; its one argument a folder this
code makes under the run folder. A field is a flat short value, or
(`facts`) a short list of pairs of short strings ([value, label] for
the console).

The file's path comes from DEMO_EVENTS only; nothing guesses it."""
import json
import os
import re
import tempfile
from datetime import UTC, datetime
from pathlib import Path

STAGES = ("attack", "detection", "investigation", "hunt", "rule", "report", "system")
STATES = ("waiting", "running", "done", "failed")
MAX_TEXT = 2000
SWEEP_PYTHON = Path.home() / "lab" / "dfir-agent" / ".venv" / "bin" / "python3"
SWEEP_SCRIPT = Path.home() / "lab" / "dfir-agent" / "tests" / "sweep_sent.py"
SWEEP_TIMEOUT_S = 60
LINE = re.compile(r"^\s+(\S.*): (.+)$")


class EventsError(Exception):
    def __init__(self, code, words):
        super().__init__(words)
        self.code = code


class SweepError(Exception):
    """The sweep could not run; what was asked is not known to be clean."""


def path_from_env(env=None):
    env = os.environ if env is None else env
    p = env.get("DEMO_EVENTS")
    if not p:
        raise EventsError("no_path", "DEMO_EVENTS is not set")
    if not os.path.isabs(p):
        raise EventsError("not_absolute", "DEMO_EVENTS is not an absolute path")
    return Path(p)


class Sweeper:
    """DFIR's never-list sweep, as a command: look({name: text}) -> the
    names it flags. Prints nothing of what it reads. python and script
    default to the constants; the hermetic tests pass a stand-in."""

    def __init__(self, python=SWEEP_PYTHON, script=SWEEP_SCRIPT, extra_args=(), workdir=None):
        self.python, self.script = Path(python), Path(script)
        self.extra, self.workdir = tuple(extra_args), workdir

    def argv(self, folder):
        return [str(self.python), "-I", str(self.script), *self.extra, str(folder)]

    def _run(self, argv):
        import subprocess
        try:
            return subprocess.run(argv, capture_output=True, text=True,
                                  timeout=SWEEP_TIMEOUT_S, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            raise SweepError("the sweep did not run") from None

    def look(self, texts):
        if not texts:
            return set()
        with tempfile.TemporaryDirectory(prefix="sweep-", dir=self.workdir) as d:
            names = {}
            for i, (k, v) in enumerate(sorted(texts.items())):
                f = Path(d) / f"f{i:03d}.txt"
                f.write_text(v, encoding="utf-8")
                names[f.name] = k
            r = self._run(self.argv(d))
            if r.returncode not in (0, 1):
                raise SweepError(f"the sweep exited {r.returncode}")
            seen, hit = set(), set()
            for ln in r.stdout.splitlines():
                m = LINE.match(ln)
                if m and Path(m.group(1)).name in names:
                    n = Path(m.group(1)).name
                    seen.add(n)
                    if m.group(2).strip() != "0":
                        hit.add(names[n])
            if seen != set(names) or (r.returncode == 1) != bool(hit):
                raise SweepError("the sweep's output does not cover every field")
            return hit


def _short(v):
    return isinstance(v, str) and len(v) <= MAX_TEXT


def _pairs(v):
    return (isinstance(v, list) and len(v) <= 10 and all(
        isinstance(p, list) and len(p) == 2 and all(_short(x) for x in p) for p in v))


def _utc_ms(t):
    t = t.astimezone(UTC)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


class Writer:
    def __init__(self, path, src, *, sweep, clock=None):
        self.path, self.src, self.sweep = Path(path), src, sweep
        self.clock = clock or (lambda: datetime.now(UTC))
        self.seq = self.dropped = self.unswept = 0

    def fail(self, stage, reason, /):
        """A failed step on its stage: kind "failed", a fixed reason."""
        return self.emit(stage, "failed", "failed", reason=reason)

    def emit(self, stage, kind, state, /, **fields):
        """Append one event; returns the line as written, or None when the
        sweep could not run and nothing was written."""
        if stage not in STAGES or state not in STATES or not re.fullmatch(r"[a-z_]{1,40}", kind):
            raise ValueError("an event's stage, kind or state is not on its list")
        for k, v in fields.items():
            if not (v is None or isinstance(v, (bool, int, float)) or _short(v) or _pairs(v)):
                raise ValueError(f"field {k!r} is not a flat, short value")
        texts = {k: (v if isinstance(v, str) else "\n".join(x for p in v for x in p))
                 for k, v in fields.items() if isinstance(v, (str, list))}
        try:
            hit = self.sweep.look(texts)
        except SweepError:
            self.unswept += 1
            return None
        stage_state = state
        if hit:
            fields = {k: v for k, v in fields.items() if k not in hit}
            fields["dropped"] = len(hit)
            self.dropped += len(hit)
        self.seq += 1
        line = {"at": _utc_ms(self.clock()), "seq": self.seq, "stage": stage, "kind": kind,
                "state": stage_state, "src": self.src, "f": fields}
        with open(self.path, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False, separators=(", ", ": ")) + "\n")
            f.flush()
        return line
