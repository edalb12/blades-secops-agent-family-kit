"""The demo's run folders, its state folder and its processes."""
import json
import os
import re
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import commands

RUN_ID = re.compile(r"\d{8}T\d{6}Z")
SRC = "demo.ctl"


KEY_FILES = (Path.home() / ".config" / "detection-agent" / "elastic-write.env",
             Path.home() / ".config" / "incidentlead-agent" / "elastic-read.env")


@dataclass(frozen=True)
class Settings:
    state: Path
    runs: Path
    commands: Path
    python: str
    track: str = "recorded"
    kibana: Path | None = None
    key_files: tuple = ()


def settings(env=None, track="recorded"):
    """The recorded track keeps the folders it always had; another track has
    its own, the same names with -<track> added."""
    env = os.environ if env is None else env
    home = Path(os.path.expanduser("~"))
    state = str(env.get("DEMO_STATE") or home / ".local/state/incidentlead-demo")
    runs_ = str(env.get("DEMO_RUNS") or home / "lab/demo-runs")
    tail = "" if track == "recorded" else f"-{track}"
    return Settings(state=Path(state + tail), runs=Path(runs_ + tail),
                    commands=Path(env.get("DEMO_COMMANDS") or commands.HERE / "commands.json"),
                    python=sys.executable, track=track,
                    kibana=Path(env["DEMO_KIBANA_ENV"]) if env.get("DEMO_KIBANA_ENV") else None,
                    key_files=tuple(Path(p) for p in env["DEMO_KEY_FILES"].split(os.pathsep)
                                    if p) if env.get("DEMO_KEY_FILES") else KEY_FILES)


def current(s):
    """The current run's folder, or None. Only a run id, under the runs root."""
    try:
        rid = (s.state / "current").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not RUN_ID.fullmatch(rid):
        return None
    d = s.runs / rid
    return d if d.is_dir() and not d.is_symlink() else None


def new_run(s):
    """A new run folder with an empty events.jsonl, made current."""
    s.runs.mkdir(parents=True, exist_ok=True)
    s.state.mkdir(parents=True, exist_ok=True)
    while True:
        rid = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        try:
            (s.runs / rid).mkdir()
            break
        except FileExistsError:
            time.sleep(0.25)
    d = s.runs / rid
    (d / "events.jsonl").touch()
    tmp = s.state / "current.tmp"
    tmp.write_text(rid + "\n", encoding="utf-8")
    os.replace(tmp, s.state / "current")
    return d


def read_events(run_dir):
    """The run's events, parsed; a line that is not an object is left out."""
    try:
        text = (Path(run_dir) / "events.jsonl").read_text(encoding="utf-8")
    except OSError:
        return []
    out = []
    for ln in text.splitlines():
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if isinstance(e, dict) and isinstance(e.get("f", {}), dict):
            out.append(e)
    return out


FINISHED = ("ready", "closed")


def finished(evs, kinds=FINISHED):
    """The run's report lines of those kinds (report/ready, report/closed)."""
    return [e for e in evs if e.get("stage") == "report" and e.get("kind") in kinds]


def find(evs, stage, kind):
    return [e for e in evs if e.get("stage") == stage and e.get("kind") == kind]


def going(run_dir):
    """Whether the run is going: launched (its launch asked, or its
    `launched` line written) and not yet at report ready or closed, and
    with no failed line."""
    evs = read_events(run_dir)
    launched = bool(find(evs, "attack", "launched")) or (
        Path(run_dir) / "launch.requested").exists()
    return launched and not finished(evs) and not [e for e in evs if e.get("kind") == "failed"]


def launched_index(run_dir):
    """This run's own replay index, from its replay's `launched` event, checked."""
    for e in find(read_events(run_dir), "attack", "launched"):
        return commands.check_index(e.get("f", {}).get("index"))
    return None


def kept_run(s, index):
    """The run folder whose own replay wrote the kept index, or None."""
    if index is None or not s.runs.is_dir():
        return None
    for d in sorted(s.runs.iterdir(), reverse=True):
        if RUN_ID.fullmatch(d.name) and d.is_dir() and launched_index(d) == index:
            return d
    return None


def shown(s):
    """The ID of the finished run `demo show` serves read only (STATE/shown,
    the current run's ID), or None."""
    try:
        rid = (s.state / "shown").read_text(encoding="utf-8").strip()
    except OSError:
        return None
    cur = current(s)
    return rid if RUN_ID.fullmatch(rid) and cur is not None and cur.name == rid else None


def mode(run_dir):
    for e in find(read_events(run_dir), "system", "run_started"):
        return e.get("f", {}).get("mode")
    return None


def kept_file(s, sid=None, default=None):
    """A scenario's kept index file: kept_index for the default scenario,
    kept_index-<ID> for any other."""
    return s.state / ("kept_index" if not sid or sid == default else f"kept_index-{sid}")


def kept_index(s, sid=None, default=None):
    try:
        return commands.check_index(kept_file(s, sid, default).read_text().strip())
    except OSError:
        return None


def all_kept(s):
    """Every scenario's kept index: reset never passes any of them."""
    out = set()
    for f in s.state.glob("kept_index*"):
        try:
            i = commands.check_index(f.read_text().strip())
        except OSError:
            continue
        if i:
            out.add(i)
    return out


def scenario_of(run_dir):
    """The scenario a run launched (written by the server at launch), or None."""
    try:
        sid = (Path(run_dir) / "scenario").read_text().strip()
    except OSError:
        return None
    return sid if commands.SCENARIO_ID.fullmatch(sid) else None


def writer(s, cmds, run_dir, src=SRC):
    """IncidentLead's one event writer, for this run, with the sweep the
    commands file names; its seq goes on from this writer's last line."""
    from incidentlead import events
    sw = cmds["sweep"]
    w = events.Writer(Path(run_dir) / "events.jsonl", src,
                      sweep=events.Sweeper(sw["python"], sw["script"], tuple(sw["args"])))
    w.seq = sum(1 for e in read_events(run_dir) if e.get("src") == src)
    return w


def env_for(run_dir):
    e = dict(os.environ)
    if run_dir is not None:
        e.update({"DEMO_EVENTS": str(Path(run_dir) / "events.jsonl"),
                  "DEMO_RUN_DIR": str(run_dir), "DEMO_RUN_ID": Path(run_dir).name})
    return e


def _start_time(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    return stat.rsplit(")", 1)[1].split()[19]


def pidfile(s, name):
    return s.state / f"{name}.pid"


def write_pid(s, name, pid):
    t = _start_time(pid)
    pidfile(s, name).write_text(f"{pid} {t}\n" if t else f"{pid}\n")


def running(s, name):
    """The pid in the pid file when that process is still the one started, else None."""
    try:
        parts = pidfile(s, name).read_text().split()
    except OSError:
        return None
    if len(parts) != 2 or not parts[0].isdigit():
        return None
    pid = int(parts[0])
    return pid if _start_time(pid) == parts[1] and not _zombie(pid) else None


def start(s, name, argv, *, env, log, cwd=None):
    """Start argv in its own session, output to log; writes the pid file."""
    with open(log, "ab") as out:
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=out, env=env,
                             cwd=cwd, start_new_session=True)
    write_pid(s, name, p.pid)
    return p


def stop(s, name, timeout=8.0):
    """Stop the process in the pid file: 'stopped', 'not running' or 'stale'.
    The pid file goes first, so a watcher of it never takes a stop for a crash."""
    pid = running(s, name)
    had = pidfile(s, name).exists()
    pidfile(s, name).unlink(missing_ok=True)
    if pid is None:
        return "stale" if had else "not running"
    for sig, wait in ((signal.SIGTERM, timeout), (signal.SIGKILL, 3.0)):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            return "stopped"
        end = time.monotonic() + wait
        while time.monotonic() < end:
            if _start_time(pid) is None or _zombie(pid):
                return "stopped"
            time.sleep(0.1)
    return "stopped"


def _zombie(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z"
    except OSError:
        return True
