"""The `demo` command: one entry point for the operator.

  demo check          read-only preflight; PASS or FAIL per line; exit 1
                      on any FAIL, 2 when the commands file is refused
  demo up [--kept]    check, start the console's server and the watcher,
                      print the console's URL (plan B: --kept, the kept
                      replay index in STATE/kept_index)
  demo keep           before the launch: launch this run's replay to be
                      kept; after it: its index is plan B's (never
                      deleted by reset)
  demo down           stop the replay, the watcher and the server
  demo reset          stop a running replay, delete this run's own replay
                      index (Detection's reset; never the kept index), a
                      new run folder, the watcher started again
  demo status         what runs, and the URL
  demo server         the console's server alone, on the current run, after
                      it died mid-run; watcher, run and token left as they
                      are
  demo show RUN_ID    a finished run opened again, read only: the server on
                      it and nothing else; no launch, no reset
  demo links ADDRESS  the address the links to Elastic are made from, on its
                      own line of kibana.env; refused, with
                      no value printed, when it is a key file's value or on
                      the never-send list
  demo token --new    a new token (the old URL stops working); restarts the
                      console's server if it runs, and prints the new URL
  demo attack         the live attack started by hand: what the console's
                      Start button does (its own launch), then each step
                      printed as it happens, swept; the
                      live track unless --track says otherwise"""
import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

import commands
import runs

HERE = Path(__file__).resolve().parent
WIDTH = 64
DETAIL = re.compile(r"[A-Za-z0-9 ,.()_:/%-]{1,28}")
OWN_NAME = re.compile(r"[A-Za-z][A-Za-z0-9 ,.:()-]{0,39}")
RIGHT = re.compile(r"(PASS|FAIL) [a-z0-9 ]{1,20}: [a-z_]{1,30} on [A-Za-z0-9.*_ -]{1,40}"
                   r"( (allowed|refused)( \(it is not\))?)?")
WATCH_WAIT_S = 10.0
KEPT = "demo-replay-kept-"


def say(quiet, *lines):
    if not quiet:
        for ln in lines:
            print(ln[:WIDTH])


def line(ok, name, detail=""):
    word = "WARN" if ok == "warn" else "----" if ok is None else "PASS" if ok else "FAIL"
    return f"{word}  {name:<26} {detail}".rstrip()


def event_ok(ok):
    """A check's ok as the page reads it: a warning is grey (null)."""
    return None if ok == "warn" else ok


def builtin_checks(s, cmds):
    import consoleserver
    out = []
    try:
        consoleserver.choose_bind(None)
        out.append(("Console address", True, "LAN"))
    except consoleserver.BindRefused as x:
        out.append(("Console address", False, x.code))
    try:
        from incidentlead import events
        sw = cmds["sweep"]
        events.Sweeper(sw["python"], sw["script"], tuple(sw["args"])).look(
            {"probe": "demo console sweep probe"})
        out.append(("Never-list sweep", True, "runs"))
    except ImportError:
        out.append(("Never-list sweep", False, "no event writer"))
    except Exception:  # noqa: BLE001
        out.append(("Never-list sweep", False, "cannot run"))
    try:
        s.runs.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=s.runs):
            pass
        out.append(("Run folder", True, "writable"))
    except OSError:
        out.append(("Run folder", False, "not writable"))
    return out


LINKS = "Links to Elastic"
LINKS_WHY = {"swept": "the Kibana address is on the never-send list",
             "missing": "no Kibana address is set",
             "bad": "the Kibana address is not in its form",
             "key": "the Kibana address is a value in a key file",
             "unread": "a key file cannot be read"}
REFUSED = {"bad": "the address is not in its form (https://host[:port])",
           "swept": "the address is on the never-send list",
           "key": "the address is a value in a key file",
           "unread": "a key file cannot be read",
           "sweep": "the never-list sweep cannot run"}


def links_check(s, cmds):
    """(name, ok, detail, shown) before a launch: whether
    the run's links to Elastic will be made. Decided by code the way the
    walk and the PIR withhold a link (url_reason "swept"): the configured
    Kibana address, read by path with the watcher's own parse, looked up
    in the never-list by the commands file's sweep. The address is never
    printed; only the fixed words above."""
    try:
        from incidentlead import events, watch
    except ImportError:
        return LINKS, False, "links: no event writer", []
    state, base = watch.kibana_state(s.kibana or watch.KIBANA_ENV)
    if base is None:
        return LINKS, None, "links withheld", [LINKS_WHY[state]]
    why = address_refused(s, cmds, base, events)
    if why == "sweep":
        return LINKS, False, "links: sweep cannot run", []
    if why:
        return LINKS, None, "links withheld", [LINKS_WHY[why]]
    return LINKS, True, "links will be made", []


def address_refused(s, cmds, addr, events):
    """None, or why addr may not be the links' address (a REFUSED key):
    a key file's value, or on the never-send list."""
    import links
    try:
        if links.is_key_value(addr, links.key_files(s, cmds)):
            return "key"
    except links.KeyFileUnread:
        return "unread"
    sw = cmds["sweep"]
    try:
        hit = events.Sweeper(sw["python"], sw["script"], tuple(sw["args"]),
                             workdir=s.runs if s.runs.is_dir() else None).look({"kibana": addr})
    except events.SweepError:
        return "sweep"
    return "swept" if hit else None


def set_links(s, cmds, addr):
    """`demo links ADDRESS`: the links' address on its own line of kibana.env,
    or refused in fixed words; no value is printed. 0 written, 1 refused."""
    import links
    from incidentlead import events, watch
    addr = addr.strip().rstrip("/")
    why = None if watch.KIBANA.match(addr) else "bad"
    why = why or address_refused(s, cmds, addr, events)
    if why:
        say(False, f"Refused: {REFUSED[why]}.", "Nothing was written.")
        return 1
    api = links.write(s.kibana or watch.KIBANA_ENV, addr)
    say(False, "Links address written to kibana.env, on its own line,",
        f"{links.LINE}, which the console reads for links.",
        "The setup script's KIBANA_URL line is left as it is." if api
        else "No other line was changed.")
    name, ok, detail, shown = links_check(s, cmds)
    say(False, line(ok, name, detail), *[f"  {x}" for x in shown])
    return 0


def run_check(s, c):
    """(name, ok, detail). Exit 0 ok, 3 unknown (ok None),
    anything else a FAIL. A check may give its own name in its result file
    ("Rule fired <time>"), checked as a plain short name."""
    vals = commands.base_values(s.python)
    with tempfile.TemporaryDirectory(prefix="democheck-") as d:
        res = Path(d) / "result.json"
        env = dict(os.environ, DEMO_CHECK_RESULT=str(res))
        try:
            r = subprocess.run(commands.fill(c["argv"], vals), stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                               errors="replace", env=env, timeout=c["timeout_s"])
        except commands.CommandsError:
            return c["name"], False, "not configured", []
        except FileNotFoundError:
            return c["name"], False, "no such program", []
        except subprocess.TimeoutExpired:
            return c["name"], False, "timed out", []
        except OSError:
            return c["name"], False, "cannot start", []
        got = {}
        try:
            got = json.loads(res.read_text())
        except (OSError, ValueError):
            pass
    got = got if isinstance(got, dict) else {}
    ok = {0: True, 3: None}.get(r.returncode, False)
    if ok is None and got.get("warn") is True:
        ok = "warn"
    name = got.get("name") if OWN_NAME.fullmatch(str(got.get("name", ""))) else c["name"]
    detail = got["detail"] if DETAIL.fullmatch(str(got.get("detail", ""))) else ""
    shown = [ln for ln in r.stdout.splitlines() if RIGHT.fullmatch(ln)]
    return name, ok, detail or ("" if ok is not False else f"exit {r.returncode}"), shown


def checks(s, cmds, run_dir=None, quiet=False):
    """Every check, printed and (with a run) written as events. True when all pass."""
    results = [(*b, []) for b in builtin_checks(s, cmds)]
    results.append(links_check(s, cmds))
    import pathcheck
    results.append(pathcheck.check(s, cmds))
    results += [run_check(s, c) for c in cmds["checks"]]
    for sc in cmds["scenarios"]:
        for c in sc["checks"]:
            name, ok, detail, shown = run_check(s, c)
            results.append((f"{sc['id']}: {name}", ok, detail, shown))
    w = runs.writer(s, cmds, run_dir) if run_dir is not None else None
    for name, ok, detail, shown in results:
        say(quiet, line(ok, name, detail))
        for ln in shown:
            say(quiet, *textwrap.wrap(ln, WIDTH, initial_indent="  ",
                                      subsequent_indent="      "))
        if w is not None:
            w.emit("system", "check", "done", name=name, ok=event_ok(ok),
                   **({"detail": detail} if detail else {}))
    bad = [r[0] for r in results if r[1] is False]
    grey = sum(1 for r in results if r[1] is None)
    warn = sum(1 for r in results if r[1] == "warn")
    say(quiet, f"{len(results) - len(bad) - grey - warn} PASS, {len(bad)} FAIL"
        + (f", {warn} WARN" if warn else "") + (f", {grey} unknown" if grey else ""))
    if bad and w is not None:
        w.fail("system", f"A preflight check failed: {bad[0]}.")
    return not bad


def start_watcher(s, cmds, run_dir, kept, sid=None):
    """The watcher for a scenario (its own, else the file's), plan A or B; the
    scenario it watches for is kept in STATE/watcher_scenario."""
    sid = sid or cmds["default_scenario"]
    step = commands.step(cmds, sid, "watcher_kept" if kept else "watcher")
    vals = {**commands.base_values(s.python), "run_dir": str(run_dir),
            "events": str(run_dir / "events.jsonl"), "kept_index": kept}
    runs.start(s, "watcher", commands.fill(step["argv"], vals), env=runs.env_for(run_dir),
               log=run_dir / "watcher.log", cwd=commands.REPO)
    if sid:
        (s.state / "watcher_scenario").write_text(sid + "\n")


def watcher_scenario(s):
    try:
        return (s.state / "watcher_scenario").read_text().strip() or None
    except OSError:
        return None


def watching(s, cmds, run_dir, quiet):
    """Wait for the watcher's own `watching` event; write the check."""
    end = time.monotonic() + WATCH_WAIT_S
    ok = False
    while time.monotonic() < end:
        evs = runs.read_events(run_dir)
        if runs.find(evs, "investigation", "watching"):
            ok = runs.running(s, "watcher") is not None
            break
        if runs.running(s, "watcher") is None or [e for e in evs if e.get("kind") == "failed"]:
            break
        time.sleep(0.2)
    detail = "" if ok else "not watching"
    say(quiet, line(ok, "Agent watching", detail))
    w = runs.writer(s, cmds, run_dir)
    w.emit("system", "check", "done", name="Agent watching", ok=ok)
    return ok


def kept_event(s, cmds, run_dir, kept):
    """Plan B: the kept rehearsal's attack, as one `attack` `kept` event in
    the new run, its fields read from that rehearsal's own events."""
    src = runs.kept_run(s, kept)
    if src is None:
        return False
    evs = runs.read_events(src)
    la = runs.find(evs, "attack", "launched")[0]
    f = la.get("f", {})
    done = runs.find(evs, "attack", "done")
    fields = {"run_id": src.name, "index": kept, "launched_at": la.get("at")}
    fields.update({k: f[k] for k in ("host", "recorded", "factor") if k in f})
    if done and "events" in done[0].get("f", {}):
        fields["events"] = done[0]["f"]["events"]
    runs.writer(s, cmds, run_dir).emit("attack", "kept", "done", **fields)
    return True


def keep(s, cmds, quiet=False):
    """Before the launch: this run's replay is launched to be kept (the
    commands file's replay_keep). After it: its kept index is the plan B
    index (state kept_index), which reset never deletes."""
    cur = runs.current(s)
    if cur is None:
        say(quiet, "FAIL  no current run")
        return 1
    index = runs.launched_index(cur)
    if index is None:
        if "replay_keep" not in cmds:
            say(quiet, "FAIL  the commands file has no replay_keep")
            return 1
        (cur / "keep.requested").touch()
        say(quiet, f"keep     run {cur.name}: its replay will be kept")
        return 0
    if not index.startswith(KEPT) and not (cur / "keep.requested").exists():
        say(quiet, "FAIL  this run's replay was not launched to be kept")
        return 1
    s.state.mkdir(parents=True, exist_ok=True)
    sid = runs.scenario_of(cur) or cmds["default_scenario"]
    runs.kept_file(s, sid, cmds["default_scenario"]).write_text(index + "\n")
    say(quiet, f"kept     run {cur.name}" + (f" ({sid})" if sid else ""),
        "         its index is never deleted")
    return 0


def new_run(s, cmds, mode, scenario=None):
    """A new run; its run_started names the scenario it is armed for, when
    there is one."""
    d = runs.new_run(s)
    extra = {"scenario": scenario} if scenario else {}
    runs.writer(s, cmds, d).emit("system", "run_started", "done", run_id=d.name, mode=mode,
                                 track=s.track, **extra)
    return d


def mode_of(s):
    try:
        m = (s.state / "mode").read_text().strip()
    except OSError:
        return "A"
    return m if m in ("A", "B") else "A"


def url(s):
    try:
        d = json.loads((s.state / "server.json").read_text())
    except (OSError, ValueError):
        return None
    return f"http://{d['addr']}:{d['port']}/?t={d['token']}"


def start_server(s, cmds):
    (s.state / "server.json").unlink(missing_ok=True)
    argv = [s.python, "-E", "-s", str(HERE / "consoleserver.py"), "--state", str(s.state),
            "--runs", str(s.runs), "--commands", str(s.commands), "--track", s.track]
    runs.start(s, "server", argv, env=dict(os.environ), log=s.state / "server.log")
    end = time.monotonic() + 10
    while time.monotonic() < end:
        if url(s):
            return True
        if runs.running(s, "server") is None:
            return False
        time.sleep(0.1)
    return False


def rearm(s, cmds, sid, quiet=True):
    """A new run armed for scenario sid (the server, when a launch names a
    scenario that is not the one armed): the watcher stopped, a new run with
    its checks, the scenario's own watcher and its watching event. The new
    run's folder and None, or None and which of the two stopped it."""
    runs.stop(s, "watcher")
    run_dir = new_run(s, cmds, "A", scenario=sid)
    (run_dir / "scenario").write_text(sid + "\n")
    if not checks(s, cmds, run_dir, quiet):
        return None, "check"
    start_watcher(s, cmds, run_dir, None, sid)
    return (run_dir, None) if watching(s, cmds, run_dir, quiet) else (None, "watcher")


def plan_b(s, cmds, kept_flag):
    """(scenario, kept index, None) for up; a reason instead when plan B
    cannot start. kept_flag: False, True (the default scenario) or an ID."""
    sid = kept_flag if isinstance(kept_flag, str) else cmds["default_scenario"]
    if not kept_flag:
        return sid, None, None
    if cmds["scenarios"] and commands.scenario(cmds, sid) is None:
        return sid, None, "no such scenario"
    kept = runs.kept_index(s, sid, cmds["default_scenario"])
    return sid, kept, None if kept else "no kept replay index for this scenario"


def up(s, cmds, kept_flag=False, quiet=False):
    """kept_flag: False, True (the default scenario) or a scenario's ID."""
    if runs.running(s, "server") and url(s):
        say(quiet, "The console is already up.", url(s) or "")
        if not runs.running(s, "watcher"):
            say(quiet, "The watcher is not running: demo reset")
        return 0
    s.state.mkdir(parents=True, exist_ok=True)
    for name in ("replay", "watcher"):
        if runs.running(s, name):
            say(quiet, f"{name:<8} {runs.stop(s, name)} (left from before)")
    sid, kept, why = plan_b(s, cmds, kept_flag)
    if why:
        say(quiet, f"FAIL  {why}")
        return 1
    mode = "B" if kept_flag else "A"
    (s.state / "mode").write_text(mode + "\n")
    (s.state / "kept_scenario").write_text((sid or "") + "\n")
    run_dir = new_run(s, cmds, mode, scenario=sid)
    if kept and sid:
        (run_dir / "scenario").write_text(sid + "\n")
    say(quiet, f"demo up  run {run_dir.name}  plan {mode}")
    if kept and not kept_event(s, cmds, run_dir, kept):
        runs.writer(s, cmds, run_dir).fail("attack", "The kept rehearsal's events are not here.")
        say(quiet, "FAIL  the kept rehearsal's events are not here")
        return 1
    if not checks(s, cmds, run_dir, quiet):
        say(quiet, "Not started: a check failed.")
        return 1
    if not start_server(s, cmds):
        runs.writer(s, cmds, run_dir).fail("system", "The console's server did not start.")
        say(quiet, "FAIL  the console's server did not start")
        runs.stop(s, "server")
        return 1
    start_watcher(s, cmds, run_dir, kept, sid)
    ok = watching(s, cmds, run_dir, quiet)
    say(quiet, "", "Open the console:", url(s))
    if not ok:
        say(quiet, "The watcher is not watching: see the page.")
        return 1
    return 0


def down(s, quiet=False):
    for name in ("replay", "watcher", "server"):
        say(quiet, f"{name:<8} {runs.stop(s, name)}")
    (s.state / "server.json").unlink(missing_ok=True)
    (s.state / "shown").unlink(missing_ok=True)
    return 0


def server_alone(s, cmds, quiet=False):
    """`demo server`: the console's server alone, on the current run, after it
    died mid-run. The watcher, the replay and the run are left as they are, the
    token is kept (STATE/token), and the URL is printed; the open page picks
    the run up again by itself."""
    if runs.running(s, "server") and url(s):
        say(quiet, "The console is already up.", url(s) or "")
        return 0
    cur = runs.current(s)
    if cur is None:
        say(quiet, "FAIL  there is no current run: demo up")
        return 1
    if not start_server(s, cmds):
        say(quiet, "FAIL  the console's server did not start")
        runs.stop(s, "server")
        return 1
    watcher = "running" if runs.running(s, "watcher") else "not running: see the page"
    say(quiet, f"demo server  the same run, {cur.name}", f"watcher  {watcher}",
        "The open page carries on by itself.", "", "Open the console:", url(s))
    return 0


def show(s, cmds, rid, quiet=False):
    """`demo show RUN_ID`: a finished run opened again,
    read only: the console's server on that run and nothing else (no
    watcher, no checks written into it); launch and reset are refused.
    Only a run of this track's runs root that reached report/ready, or
    report/closed (a benign verdict)."""
    if runs.running(s, "server"):
        say(quiet, "The console is already up: demo down first.")
        return 1
    if any(runs.running(s, n) for n in ("replay", "watcher")):
        say(quiet, "A replay or watcher still runs: demo down first.")
        return 1
    d = s.runs / rid if runs.RUN_ID.fullmatch(rid or "") else None
    if d is None or not d.is_dir() or d.is_symlink():
        say(quiet, "FAIL  no such run")
        return 1
    ready = runs.finished(runs.read_events(d))
    if not ready:
        say(quiet, "FAIL  that run did not reach its report")
        return 1
    s.state.mkdir(parents=True, exist_ok=True)
    (s.state / "current").write_text(rid + "\n")
    (s.state / "shown").write_text(rid + "\n")
    if not start_server(s, cmds):
        (s.state / "shown").unlink(missing_ok=True)
        say(quiet, "FAIL  the console's server did not start")
        return 1
    how = "closed" if ready[-1].get("kind") == "closed" else "report ready"
    say(quiet, f"demo show  run {rid}, {how} {str(ready[-1].get('at'))[:16]}Z",
        "A finished run, shown as it was kept. Nothing is launched;",
        "demo down ends it.", "", "Open the console:", url(s))
    return 0


def delete_index(s, cmds, cur, index, quiet):
    """Detection's reset for this run's own index; True when it is done.
    The kept plan B index (state kept_index, or a demo-replay-kept- name)
    is never passed: nothing is deleted for it."""
    launched = bool(runs.find(runs.read_events(cur), "attack", "launched")) or (
        cur / "launch.requested").exists()
    if not launched:
        return True
    if index is not None and (index in runs.all_kept(s) or index.startswith(KEPT)):
        say(quiet, "index    kept for plan B; not deleted")
        return True
    step = cmds["replay_reset"]
    if step is None:
        say(quiet, "index    none on this track")
        return True
    vals = {**commands.base_values(s.python), "run_dir": str(cur),
            "events": str(cur / "events.jsonl"), "index": index}
    try:
        r = subprocess.run(commands.fill(step["argv"], vals), stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           env=runs.env_for(cur), timeout=step["timeout_s"])
        ok = r.returncode == 0
    except (OSError, subprocess.TimeoutExpired, commands.CommandsError):
        ok = False
    if not ok:
        runs.writer(s, cmds, cur).fail("system", "The run's replay index was not deleted.")
        say(quiet, "FAIL  the replay index was not deleted.",
            "      Nothing else changed. Try demo reset again.")
        return False
    say(quiet, "index    deleted (this run's own)")
    return True


def reset(s, cmds=None, quiet=False):
    """Stop the replay, delete this run's own index, new run, watcher again."""
    if runs.shown(s):
        say(quiet, "This console shows a kept run: demo down, then demo up.")
        return 1
    cmds = cmds or commands.load(s.commands, s.track)
    cur = runs.current(s)
    try:
        ksid = (s.state / "kept_scenario").read_text().strip() or cmds["default_scenario"]
    except OSError:
        ksid = cmds["default_scenario"]
    kept = runs.kept_index(s, ksid, cmds["default_scenario"])
    say(quiet, f"replay   {runs.stop(s, 'replay')}")
    if cur is not None and not delete_index(s, cmds, cur, runs.launched_index(cur), quiet):
        return 1
    say(quiet, f"watcher  {runs.stop(s, 'watcher')}")
    mode = mode_of(s)
    run_dir = new_run(s, cmds, mode,
                      scenario=ksid if mode == "B" else cmds["default_scenario"])
    say(quiet, f"new run  {run_dir.name}  plan {mode}")
    if mode == "B" and ksid:
        (run_dir / "scenario").write_text(ksid + "\n")
    if mode == "B" and not kept_event(s, cmds, run_dir, kept):
        runs.writer(s, cmds, run_dir).fail("attack", "The kept rehearsal's events are not here.")
        say(quiet, "FAIL  the kept rehearsal's events are not here")
        return 1
    if not checks(s, cmds, run_dir, quiet):
        say(quiet, "Not re-armed: a check failed.")
        return 1
    start_watcher(s, cmds, run_dir, kept if mode == "B" else None,
                  ksid if mode == "B" else None)
    return 0 if watching(s, cmds, run_dir, quiet) else 1


def token(s, cmds, new):
    """Print the URL; with new, rotate the kept token first (reset keeps it)."""
    if not new:
        say(False, url(s) if runs.running(s, "server") and url(s) else "The console is not up.")
        return 0
    (s.state / "token").unlink(missing_ok=True)
    if runs.running(s, "server") is None:
        import consoleserver
        consoleserver.state_token(s.state)
        say(False, "New token made. demo up prints the new URL.")
        return 0
    say(False, f"server   {runs.stop(s, 'server')}")
    if not start_server(s, cmds):
        say(False, "FAIL  the console's server did not start")
        return 1
    say(False, "New token. Open the console:", url(s))
    return 0


def status(s):
    for name in ("server", "watcher", "replay"):
        print(f"{name:<8} {'running' if runs.running(s, name) else 'not running'}")
    cur = runs.current(s)
    print(f"run      {cur.name if cur else 'none'}")
    if runs.running(s, "server") and url(s):
        print(url(s))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="demo", description="The demo console's commands.")
    tr = argparse.ArgumentParser(add_help=False)
    tr.add_argument("--track", default="recorded",
                    help="recorded (the default) or live: each has its own console")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", parents=[tr])
    u = sub.add_parser("up", parents=[tr])
    u.add_argument("--kept", nargs="?", const=True, default=False, metavar="SCENARIO",
                   help="plan B: the kept run of the default scenario, or of SCENARIO")
    for name in ("down", "reset", "status", "keep"):
        sub.add_parser(name, parents=[tr])
    sub.add_parser("server", parents=[tr],
                   help="start the console's server alone on the current run")
    sh = sub.add_parser("show", parents=[tr],
                        help="open a finished run again, read only (no launch)")
    sh.add_argument("run_id")
    lk = sub.add_parser("links", parents=[tr],
                        help="set the address the links to Elastic are made from")
    lk.add_argument("address")
    tk = sub.add_parser("token", parents=[tr])
    tk.add_argument("--new", action="store_true")
    at = sub.add_parser("attack", help="start the attack as the console's Start button does")
    at.add_argument("--track", default="live", help="live (the default) or recorded")
    a = ap.parse_args(argv)
    if a.track not in commands.TRACKS:
        print("demo: no such track"[:WIDTH], file=sys.stderr)
        return 2
    s = runs.settings(track=a.track)
    if a.cmd == "down":
        return down(s)
    if a.cmd == "status":
        return status(s)
    try:
        cmds = commands.load(s.commands, s.track)
    except commands.CommandsError as x:
        print(f"demo: {x.words}"[:WIDTH], file=sys.stderr)
        return 2
    if a.cmd == "check":
        return 0 if checks(s, cmds, runs.current(s)) else 1
    if a.cmd == "up":
        return up(s, cmds, a.kept)
    if a.cmd == "keep":
        return keep(s, cmds)
    if a.cmd == "token":
        return token(s, cmds, a.new)
    if a.cmd == "links":
        return set_links(s, cmds, a.address)
    if a.cmd == "show":
        return show(s, cmds, a.run_id)
    if a.cmd == "server":
        return server_alone(s, cmds)
    if a.cmd == "attack":
        import attackfeed
        try:
            return attackfeed.attack(s, cmds)
        except KeyboardInterrupt:
            print("Stopped following. The attack goes on: the console shows it.")
            return 130
    return reset(s, cmds)


if __name__ == "__main__":
    sys.exit(main())
