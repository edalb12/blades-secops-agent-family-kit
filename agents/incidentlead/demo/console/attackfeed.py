"""`demo attack`: the console's launch, started by hand from a terminal."""
import json
import os
import textwrap
import time
import urllib.request

import runs

WIDTH = 64
IND = " " * 10
FOLLOW_S = 3600
POLL_S = 0.5
WITHHELD = "(a line withheld: the never-list sweep matched it)"
NO_SWEEP = "(a line withheld: the never-list sweep could not run)"
WORDS = {
    "not_up": "The console is not up: demo up --track {track} first.",
    "started": "This run's attack was already started: one launch per run.",
    "no_answer": "The console did not answer the launch.",
    "refused": "The console refused the launch: {why}",
    "head": "demo attack  run {run}  {track} track",
    "launched": "Launched, as the console's Start button does.",
    "timeout": "Still running after {m} min: the console shows the rest.",
}


def post_launch(s):
    """(ok, reason): the console's own launch, as the Start button posts it
    (no body, no scenario on a track with none). The token is read here and
    goes nowhere but the request."""
    d = json.loads((s.state / "server.json").read_text(encoding="utf-8"))
    req = urllib.request.Request(f"http://{d['addr']}:{d['port']}/launch?t={d['token']}",
                                 data=b"", method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:   # noqa: S310
        ans = json.loads(r.read())
    return bool(ans.get("ok")), str(ans.get("reason") or "")


def complete_lines(run):
    """The run's whole event lines; a line still being written is left."""
    try:
        text = (run / "events.jsonl").read_text(encoding="utf-8")
    except OSError:
        return []
    lines = text.split("\n")
    lines.pop()
    return lines


def _wrap(first, rest=IND):
    return textwrap.wrap(first, WIDTH, subsequent_indent=rest, break_on_hyphens=False) or [""]


def _when(e):
    f = e.get("f") or {}
    return str(f.get("started") or f.get("at_kit") or str(e.get("at", ""))[11:19])


def _dur(sec):
    m, s = divmod(int(sec or 0), 60)
    return f"{m} m {s} s" if m else f"{s} s"


def _step(t, f):
    out = _wrap(f"{t}  {f.get('name') or 'a step'}")
    cmd = f.get("cmd")
    if cmd:
        out += textwrap.wrap(str(cmd), WIDTH, initial_indent=IND + "$ ",
                             subsequent_indent=IND + "  ", break_on_hyphens=False,
                             drop_whitespace=True)
    st = f.get("status")
    if isinstance(st, int):
        out.append(IND + ("succeeded" if st == 0 else f"did not succeed (status {st})"))
    return out


def render(e):
    """(printed lines, exit code or None) for one event line."""
    st, kind, f = e.get("stage"), e.get("kind"), e.get("f") or {}
    t = _when(e)
    if st == "system" and kind == "check" and f.get("name"):
        left = f"{t}  check  {str(f['name']).replace('_', ' ')}"
        return [f"{left[:WIDTH - 6]:<{WIDTH - 6}}{'PASS' if f.get('ok') else 'FAIL'}"], None
    if st != "attack":
        return [], None
    if kind == "launched":
        return _wrap(f"{t}  snapshot {f.get('pre_snapshot')} of {f.get('host')} taken"), None
    if kind == "action" and f.get("name_source") == "kit":
        return _wrap(f"{t}  {f.get('name')}"), None
    if kind == "action":
        return _step(t, f), None
    if kind == "done":
        return _wrap(f"Attack finished: {f.get('steps')} steps, {f.get('failed')} failed, "
                     f"{_dur(f.get('duration_s'))}.", ""), 0
    if kind == "failed":
        return _wrap(f"Attack failed: {f.get('reason')}", ""), 1
    return [], None


def swept(lines, sweeper):
    """Each line, or the fixed words in its place when the sweep matches
    it or cannot run."""
    if not lines:
        return []
    texts = {f"l{i:04d}": x for i, x in enumerate(lines)}
    try:
        hit = sweeper.look(texts)
    except Exception:  # noqa: BLE001
        return [NO_SWEEP]
    out, last = [], None
    for k, x in texts.items():
        y = WITHHELD if k in hit else x
        if not (y == WITHHELD and last == WITHHELD):
            out.append(y)
        last = y
    return out


def follow(run, start, sweeper, out=print, follow_s=None, poll_s=POLL_S, sleep=time.sleep):
    """Print the run's attack as it comes, from line `start`; the exit code:
    0 the attack finished, 1 it failed, 3 still running at the limit."""
    follow_s = float(os.environ.get("DEMO_ATTACK_FOLLOW_S") or FOLLOW_S) \
        if follow_s is None else follow_s
    end, seen = time.monotonic() + follow_s, start
    while time.monotonic() < end:
        lines = complete_lines(run)
        batch, code = [], None
        for raw in lines[seen:]:
            seen += 1
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            got, code = render(e)
            batch += got
            if code is not None:
                break
        for x in swept(batch, sweeper):
            out(x)
        if code is not None:
            return code
        sleep(poll_s)
    out(WORDS["timeout"].format(m=int(follow_s // 60)))
    return 3


def attack(s, cmds, out=print):
    """`demo attack`: the console's launch, then the run followed. 0 the
    attack finished, 1 refused or failed, 3 still running at the limit."""
    from incidentlead import events
    run = runs.current(s)
    if run is None or runs.running(s, "server") is None or not (s.state / "server.json").is_file():
        out(WORDS["not_up"].format(track=s.track))
        return 1
    if (run / "launch.requested").exists():
        out(WORDS["started"])
        return 1
    n0 = len(complete_lines(run))
    try:
        ok, why = post_launch(s)
    except (OSError, ValueError, KeyError):
        out(WORDS["no_answer"])
        return 1
    if not ok:
        out(WORDS["refused"].format(why=why)[:WIDTH])
        return 1
    now = runs.current(s) or run
    out(WORDS["head"].format(run=now.name, track=s.track))
    out(WORDS["launched"])
    sw = cmds["sweep"]
    sweeper = events.Sweeper(sw["python"], sw["script"], tuple(sw["args"]),
                             workdir=s.runs if s.runs.is_dir() else None)
    return follow(now, n0 if now == run else 0, sweeper, out=out)
