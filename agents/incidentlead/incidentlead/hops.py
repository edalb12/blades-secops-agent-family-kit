"""One hop: run an agent's own entry point on a request, check its reply."""
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import jsonschema

from . import schemas
from .canon import file_sha

PLACEHOLDERS = ("{request}", "{reply}")
FORMAT = r"^secops-[a-z-]+/[0-9]+$"


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class HopSpec:
    """From the chain (data): which agent, which template, what it needs."""
    name: str
    agent: str
    template: str
    needs: tuple = ()
    due_s: int = 1800
    reply_format: str = ""


@dataclass(frozen=True)
class HopCommand:
    """From the hop config (environment data): how to call the agent."""
    argv: tuple
    schema: Path
    schema_sha256: str
    timeout_s: int = 1800
    cwd: Path = None
    env_names: tuple = field(default=())
    format_field: str = "format"


def spec_of(d):
    """A chain entry. Its reply format must be a family record format
    (secops-<name>/<n>), since the request record names it."""
    if not re.match(FORMAT, str(d.get("reply_format", ""))):
        raise ConfigError(f"hop {d.get('name')!r}: its reply format is not a "
                          "secops-<name>/<n> record format")
    return HopSpec(name=d["name"], agent=d["agent"], template=d["template"],
                   needs=tuple(d.get("needs", ())), due_s=int(d.get("due_s", 1800)),
                   reply_format=d["reply_format"])


def command_of(d, base):
    argv = tuple(d["argv"])
    if not argv or not all(isinstance(a, str) for a in argv):
        raise ConfigError("argv is a list of strings")
    for a in argv:
        if "{" in a and a not in PLACEHOLDERS:
            raise ConfigError("a placeholder must be a whole argument")
    schema = (Path(base) / d["schema"]).resolve()
    return HopCommand(argv=argv, schema=schema, schema_sha256=d["schema_sha256"],
                      timeout_s=int(d.get("timeout_s", 1800)),
                      cwd=Path(d["cwd"]) if d.get("cwd") else None,
                      env_names=tuple(d.get("env_names", ())),
                      format_field=d.get("format_field", "format"))


@dataclass
class Outcome:
    state: str
    reason: str = None
    reply: Path = None
    reply_sha256: str = None
    exit_code: int = None
    reply_reason: str = None
    why: str = None


def _env(names):
    keep = ("PATH", "HOME", "LANG", "TZ", *names)
    return {k: os.environ[k] for k in keep if k in os.environ}


def run(spec, cmd, request_path, reply_path, timeout_s, runner=subprocess.run):
    """The hop's outcome. timeout_s is what is left before the request
    is due (or the command's own limit, if less)."""
    if not reply_path.parent.is_dir():
        reply_path.parent.mkdir(parents=True)
    argv = [str(request_path) if a == "{request}" else str(reply_path) if a == "{reply}"
            else a for a in cmd.argv]
    try:
        r = runner(argv, cwd=cmd.cwd, env=_env(cmd.env_names), timeout=timeout_s,
                   stdin=subprocess.DEVNULL, capture_output=True, check=False)
    except subprocess.TimeoutExpired:
        return Outcome("failed", "timeout")
    except OSError:
        return Outcome("failed", "exit_nonzero")
    if r.returncode != 0:
        return Outcome("failed", "exit_nonzero", exit_code=r.returncode)
    return check_reply(spec, cmd, reply_path)


def check_reply(spec, cmd, reply_path):
    if not reply_path.is_file():
        return Outcome("failed", "no_reply", exit_code=0)
    got = file_sha(reply_path)
    try:
        doc = json.loads(reply_path.read_text())
    except (ValueError, UnicodeDecodeError):
        return Outcome("failed", "reply_invalid", reply_path, got, 0)
    if not isinstance(doc, dict) or doc.get(cmd.format_field) != spec.reply_format:
        return Outcome("failed", "reply_invalid", reply_path, got, 0)
    if not cmd.schema.is_file() or file_sha(cmd.schema) != cmd.schema_sha256:
        return Outcome("failed", "refused", reply_path, got, 0)
    v = jsonschema.Draft202012Validator(json.loads(cmd.schema.read_text()))
    if any(True for _ in v.iter_errors(doc)):
        return Outcome("failed", "reply_invalid", reply_path, got, 0)
    if spec.reply_format in schemas.FORMATS and schemas.problems(doc):
        return Outcome("failed", "reply_invalid", reply_path, got, 0)
    if file_sha(reply_path) != got:
        return Outcome("failed", "reply_hash_mismatch", reply_path, got, 0)
    return Outcome("done", None, reply_path, got, 0)


def run_checker(python, script, root, timeout_s, runner=subprocess.run):
    """(exit code, stdout) of the records repo's checker on ROOT, run as
    itself with no shell and a bare environment (replyhop.RecordsChecker)."""
    r = runner([str(python), "-I", str(script), str(root)], cwd=root, env=_env(()),
               timeout=timeout_s, stdin=subprocess.DEVNULL, capture_output=True,
               text=True, check=False)
    return r.returncode, r.stdout


def elastic_only(python, run_dir, runner=subprocess.run, timeout_s=120):
    """DFIR's own check that a stored run read the lab's Elastic and nothing
    else (agent/elastic_only.py), run as itself:
    `python -I -m elastic_only RUN_DIR`, no shell, a bare environment, no
    stdin. True on exit 0, False on exit 1, None when it did not run or
    said neither. Its output is not read."""
    if not python or not run_dir:
        return None
    try:
        r = runner([str(python), "-I", "-m", "elastic_only", str(run_dir)], env=_env(()),
                   timeout=timeout_s, stdin=subprocess.DEVNULL, capture_output=True,
                   text=True, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return {0: True, 1: False}.get(r.returncode)


def module_origin(python, name, runner=subprocess.run):
    """The file `python -I` imports module NAME from, or ''."""
    r = runner([str(python), "-I", "-c",
                "import importlib.util as u,sys;s=u.find_spec(sys.argv[1]);"
                "print(s.origin if s and s.origin else '')", name],
               env=_env(()), timeout=60, stdin=subprocess.DEVNULL, capture_output=True,
               text=True, check=False)
    return r.stdout.strip() if r.returncode == 0 else ""


def run_as_of(python, case, run_dir, timeout_s=60, runner=None):
    """(exit code, stdout, stderr) of `python -I -m dfir_wrap --as-of CASE
    RUN_DIR`: the replay's as_of and nothing else, or exit 2 and a plain
    reason on stderr; exit 127 when DFIR's interpreter cannot
    be started. No shell, a bare environment."""
    runner = runner or subprocess.run
    try:
        r = runner([str(python), "-I", "-m", "dfir_wrap", "--as-of", case, str(run_dir)],
                   env=_env(()), timeout=timeout_s, stdin=subprocess.DEVNULL,
                   capture_output=True, text=True, check=False)
    except subprocess.TimeoutExpired:
        return 124, "", "the as_of source timed out"
    except OSError:
        return 127, "", "DFIR's install could not be started"
    return r.returncode, r.stdout, r.stderr


class WrapperTimeout(Exception):
    """A reply wrapper ran out of time."""


def run_wrapper(python, script, request_path, reply_path, timeout_s, runner=subprocess.run,
                created=None):
    """The exit code of an agent's reply wrapper run as a script:
    `python -I -m dfir_wrap REQUEST REPLY --created T` (the wrapper is
    an installed module, so -I finds it), no shell, a bare environment, no stdin
    (replyhop.DfirHop). SCRIPT only gives the working folder. A timeout raises
    WrapperTimeout."""
    script = Path(script)
    try:
        extra = ["--created", str(created)] if created else []
        r = runner([str(python), "-I", "-m", "dfir_wrap", str(request_path), str(reply_path),
                *extra],
                   cwd=script.parent, env=_env(()), timeout=timeout_s,
                   stdin=subprocess.DEVNULL, capture_output=True, check=False)
    except subprocess.TimeoutExpired:
        raise WrapperTimeout from None
    return r.returncode


ELASTIC_HOST = re.compile(r"^[a-z0-9][a-z0-9.-]{0,62}$")
ELASTIC_TIME = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
ELASTIC_CASE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,80}$")


def elastic_run_argv(python, *, recording, host, start, end, case):
    """DFIR's Elastic-only run with the model's recorded answers
    (agent/elastic_run.py): `python -I -m elastic_run --replay REC --host H
    --from T0 --to T1 CASE`. Every value in its strict form, or a ConfigError
    before anything runs."""
    if not (ELASTIC_HOST.match(host or "") and ELASTIC_TIME.match(start or "")
            and ELASTIC_TIME.match(end or "") and ELASTIC_CASE.match(case or "")):
        raise ConfigError("an Elastic run's host, window or case is not in its form")
    return [str(python), "-I", "-m", "elastic_run", "--replay", str(recording),
            "--host", host, "--from", start, "--to", end, case]


def elastic_reply_argv(python, request_path, reply_path, run_dir, created):
    """DFIR's reply from an Elastic run: `python -I -m dfir_wrap REQUEST REPLY
    --elastic-run DIR --created T`."""
    return [str(python), "-I", "-m", "dfir_wrap", str(request_path), str(reply_path),
            "--elastic-run", str(run_dir), "--created", str(created)]


def run_argv(argv, *, cwd, timeout_s, runner=subprocess.run, extra_env=None):
    """The exit code of one fixed argv (elastic_run, dfir_wrap): no shell, a
    bare environment with only extra_env added, no stdin. A timeout raises
    WrapperTimeout."""
    try:
        r = runner(list(argv), cwd=cwd, env={**_env(()), **(extra_env or {})},
                   timeout=timeout_s,
                   stdin=subprocess.DEVNULL, capture_output=True, check=False)
    except subprocess.TimeoutExpired:
        raise WrapperTimeout from None
    return r.returncode


def hunt_replay_argv(python, *, request, reply, evidence_root, records_root, replay, out,
                     mode="replay"):
    """The hunter's replay (threathunter main, a script run from its checkout):
    `python -I thunt.py --request R --reply O --evidence-root E --records-root
    C --replay H --out D --mode replay`."""
    return [str(python), "-I", "thunt.py", "--request", str(request), "--reply", str(reply),
            "--evidence-root", str(evidence_root), "--records-root", str(records_root),
            "--replay", str(replay), "--out", str(out), "--mode", mode]


def rule_answer_argv(python, *, request, reply, run, records=None):
    """Detection's rule hop from its frozen venv:
    `python -I -m detection_agent.rule_hop_run answer REQUEST REPLY --run
    RUN_DIR [--records DIR]`, the recorded draft's run folder; with no
    records, Detection archives the records at its own pin.
    No model, no socket."""
    return [str(python), "-I", "-m", "detection_agent.rule_hop_run", "answer",
            str(request), str(reply), "--run", str(run),
            *(["--records", str(records)] if records else [])]

WINDOW_SUFFIX = {"@timestamp": "", "event.ingested": "@ingested"}


def elastic_spec(host, start, end, window_field="@timestamp"):
    """DFIR's elastic: spec for one host and window, on the window's field:
    `elastic:HOST@FROM..TO`, with "@ingested" when the window is on
    event.ingested (DFIR's elastic_run.spec). The live request's ref must be
    exactly the live export's spec. ConfigError otherwise."""
    if not (ELASTIC_HOST.match(host or "") and ELASTIC_TIME.match(start or "")
            and ELASTIC_TIME.match(end or "") and window_field in WINDOW_SUFFIX):
        raise ConfigError("an Elastic spec's host, window or field is not in its form")
    return f"elastic:{host}@{start}..{end}{WINDOW_SUFFIX[window_field]}"


def elastic_live_argv(python, *, host, start, end, case, window_field):
    """DFIR's Elastic-only run, live (the live track): no --replay,
    the window on window_field (event.ingested). Every value in its strict
    form, or a ConfigError before anything runs."""
    if not (ELASTIC_HOST.match(host or "") and ELASTIC_TIME.match(start or "")
            and ELASTIC_TIME.match(end or "") and ELASTIC_CASE.match(case or "")
            and window_field in ("@timestamp", "event.ingested")):
        raise ConfigError("a live Elastic run's host, window, field or case is not in its form")
    return [str(python), "-I", "-m", "elastic_run", "--host", host, "--from", start,
            "--to", end, "--window-field", window_field, case]


SPEND = Path.home() / "lab" / "bin" / "spend"


def spend_ok(key, usd, *, runner=subprocess.run, timeout_s=30):
    """The operator's spend window, asked before any live run: `spend --key
    KEY --check USD`, exit 0 when the window holds it. Anything else, a
    timeout or a start that fails is no."""
    try:
        r = runner([str(SPEND), "--key", key, "--check", f"{usd:.2f}"], env=_env(()),
                   timeout=timeout_s, stdin=subprocess.DEVNULL, capture_output=True,
                   check=False)
    except (subprocess.TimeoutExpired, OSError):
        return False
    return r.returncode == 0


def hunt_live_argv(python, *, request, reply, evidence_root, records_root, alert_at, end,
                   iocs_from):
    """The hunter's live hunt: inside the run's own
    demo-live registry entry, the request first given DFIR's IOCs file:
    `python -I thunt.py --request R --reply O --evidence-root E --records-root
    C --mode live --live-window ALERT_AT END --iocs-from DFIR_RUN_DIR`."""
    return [str(python), "-I", "thunt.py", "--request", str(request), "--reply", str(reply),
            "--evidence-root", str(evidence_root), "--records-root", str(records_root),
            "--mode", "live", "--live-window", alert_at, end, "--iocs-from", str(iocs_from)]

