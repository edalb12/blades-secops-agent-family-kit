"""The demo's commands file (incidentlead-demo-commands/1): which program
each step starts, with fixed arguments."""
import json
import os
import re
from pathlib import Path

FORMAT = "incidentlead-demo-commands/1"
HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
KEYS = {"format", "sweep", "watcher", "watcher_kept", "replay", "replay_keep", "replay_reset",
        "scenarios", "default_scenario", "tracks", "paths",
        "checks",
        "pir", "port"}
STEPS = ("watcher", "watcher_kept", "replay", "replay_reset")
PIR = ("html", "pdf", "png")
PIR_OPTIONAL = ("walk",)
TRACKS = ("recorded", "live")
TRACK_KEYS = {"port", "replay", "replay_keep", "replay_reset", "watcher", "watcher_kept",
              "checks", "scenarios", "default_scenario", "pir"}
SCENARIO_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,23}")
SCENARIO_TEXT = ("title", "line", "host", "recorded")
SCENARIO_STEPS = ("replay", "replay_keep", "watcher", "watcher_kept")
HOLE = re.compile(r"\{([a-z0-9_]*)\}")
PATH_NAME = re.compile(r"[a-z][a-z0-9_]{0,15}")
FILLS = {"python", "console", "repo", "home", "run_dir", "events", "index", "kept_index"}
INDEX = re.compile(r"demo-replay-[a-z0-9][a-z0-9._-]{0,80}")
NAME = re.compile(r"[A-Za-z][A-Za-z0-9 ,.()'-]{0,40}")
REL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*")


class CommandsError(Exception):
    def __init__(self, code, words):
        super().__init__(words)
        self.code, self.words = code, words


def _argv(name, d):
    if not isinstance(d, dict) or not isinstance(d.get("argv"), list) or not d["argv"]:
        raise CommandsError("bad_step", f"{name}: argv is not a list")
    for a in d["argv"]:
        if not isinstance(a, str):
            raise CommandsError("bad_step", f"{name}: an argument is not a string")
        for h in HOLE.findall(a):
            if h not in FILLS:
                raise CommandsError("bad_hole", f"{name}: unknown placeholder {{{h}}}")
    t = d.get("timeout_s", 60)
    if not isinstance(t, (int, float)) or not 0 < t <= 3600:
        raise CommandsError("bad_step", f"{name}: timeout_s out of range")
    return {"argv": list(d["argv"]), "timeout_s": t}


def _sweep(sw):
    if not (isinstance(sw, dict) and isinstance(sw.get("python"), str)
            and isinstance(sw.get("script"), str)
            and all(isinstance(a, str) for a in sw.get("args", []))):
        raise CommandsError("sweep", "sweep needs python, script and args")
    return {"python": os.path.expanduser(sw["python"]), "script": os.path.expanduser(sw["script"]),
            "args": list(sw.get("args", []))}


def _checks(cs):
    if not isinstance(cs, list):
        raise CommandsError("checks", "checks is not a list")
    out = []
    for c in cs:
        if not isinstance(c, dict) or not NAME.fullmatch(str(c.get("name", ""))):
            raise CommandsError("checks", "a check has no plain name")
        out.append({"name": c["name"], **_argv(c["name"], c)})
    return out


def _pir(pir):
    if not (isinstance(pir, dict) and set(PIR) <= set(pir) <= set(PIR + PIR_OPTIONAL)
            and all(isinstance(v, str) and REL.fullmatch(v) and ".." not in v.split("/")
                    for v in pir.values())):
        raise CommandsError("pir", "pir needs html, pdf and png (walk may come), relative "
                                   "to the run")
    return dict(pir)


def _scenario(d):
    """One scenario: an ID, four short texts for the page, and
    any of its own replay, watcher and checks (else the file's own). A
    false positive carries benign: true, and only true."""
    if not isinstance(d, dict) or not SCENARIO_ID.fullmatch(str(d.get("id", ""))):
        raise CommandsError("scenarios", "a scenario has no plain ID (letters, digits, -)")
    if set(d) - {"id", "checks", "benign", *SCENARIO_TEXT, *SCENARIO_STEPS}:
        raise CommandsError("scenarios", f"scenario {d['id']}: keys not on the list")
    if "benign" in d and d["benign"] is not True:
        raise CommandsError("scenarios", f"scenario {d['id']}: benign is true, or left out")
    out = {"id": d["id"]}
    if "benign" in d:
        out["benign"] = True
    for k in SCENARIO_TEXT:
        if not (isinstance(d.get(k), str) and 0 < len(d[k]) <= 200):
            raise CommandsError("scenarios", f"scenario {d['id']}: {k} is not a short text")
        out[k] = d[k]
    for k in SCENARIO_STEPS:
        if k in d:
            out[k] = _argv(f"{d['id']} {k}", d[k])
    out["checks"] = _checks(d.get("checks", []))
    return out


def _scenarios(d):
    scs = [_scenario(x) for x in d.get("scenarios", [])] if isinstance(
        d.get("scenarios", []), list) else None
    if scs is None or len({x["id"] for x in scs}) != len(scs):
        raise CommandsError("scenarios", "scenarios is not a list of distinct IDs")
    default = d.get("default_scenario", scs[0]["id"] if scs else None)
    if scs and default not in {x["id"] for x in scs}:
        raise CommandsError("scenarios", "the default scenario is not on the list")
    return scs, default


def scenario(cmds, sid):
    """The scenario with that ID, or None. The ID is only ever a key."""
    return next((x for x in cmds["scenarios"] if x["id"] == sid), None)


def step(cmds, sid, name):
    """A scenario's own step, else the file's own."""
    sc = scenario(cmds, sid) if sid else None
    return (sc or {}).get(name) or cmds.get(name)


def public(cmds):
    """What GET scenarios shows: the IDs and their four texts, and benign
    for a scenario that carries it; nothing else."""
    return {"scenarios": [{k: x[k] for k in ("id", *SCENARIO_TEXT, "benign") if k in x}
                          for x in cmds["scenarios"]],
            "default": cmds["default_scenario"], "launch": cmds.get("replay") is not None}


def _track(d, track):
    """The file as one track sees it: the recorded track is the file itself;
    another track is the file with its tracks.<name> keys put
    over it. A key set to null there is not run on that track (a reset with
    no index to delete, no kept replay)."""
    if track not in TRACKS:
        raise CommandsError("track", f"no such track: {track}")
    tracks = d.pop("tracks", {})
    if not isinstance(tracks, dict) or set(tracks) - set(TRACKS[1:]):
        raise CommandsError("track", "tracks names a track not on the list")
    if track == "recorded":
        return d
    ov = tracks.get(track)
    if not isinstance(ov, dict) or set(ov) - TRACK_KEYS:
        raise CommandsError("track", f"the commands file has no usable track {track}")
    out = {**d, **ov}
    for k in ("replay", "replay_keep", "watcher_kept", "replay_reset"):
        if out.get(k) is None:
            out.pop(k, None)
    return out


def _paths(d):
    """paths: {name: absolute path}, each named once and used by {name} in
    any argv, so a venv switches with one edit. Filled in at load."""
    paths = d.pop("paths", {})
    if not isinstance(paths, dict):
        raise CommandsError("paths", "paths is not a table")
    for k, v in paths.items():
        if not PATH_NAME.fullmatch(k) or k in FILLS or not (
                isinstance(v, str) and v.startswith("/") and "{" not in v):
            raise CommandsError("paths", "a path's name or value is off its form")
    return paths


def _fill_paths(x, paths):
    if isinstance(x, dict):
        return {k: (_fill_paths(v, paths) if k != "argv" else [
            HOLE.sub(lambda m: paths.get(m.group(1), m.group(0)), a) if isinstance(a, str)
            else a for a in v] if isinstance(v, list) else v) for k, v in x.items()}
    if isinstance(x, list):
        return [_fill_paths(v, paths) for v in x]
    return x


def load(path, track="recorded"):
    """The commands file for one track, checked; a CommandsError names what is wrong."""
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise CommandsError("unreadable", "the commands file cannot be read") from None
    if not isinstance(d, dict) or d.get("format") != FORMAT:
        raise CommandsError("format", f"the commands file is not {FORMAT}")
    d = _track(d, track)
    d = _fill_paths(d, _paths(d))
    optional = {"port", "replay_keep", "scenarios", "default_scenario", "tracks", "paths",
                "replay_reset", "watcher_kept"} | ({"replay"} if track != "recorded" else set())
    if set(d) - KEYS or KEYS - optional - set(d):
        raise CommandsError("keys", "the commands file's keys are not the list")
    out = {s: _argv(s, d[s]) if s in d else None for s in STEPS}
    if "replay_keep" in d:
        out["replay_keep"] = _argv("replay_keep", d["replay_keep"])
    out.update(sweep=_sweep(d["sweep"]), checks=_checks(d["checks"]), pir=_pir(d["pir"]))
    out["scenarios"], out["default_scenario"] = _scenarios(d)
    port = d.get("port", 8765)
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        raise CommandsError("port", "port out of range")
    out["port"] = port
    return out


def fill(argv, values):
    """argv with each placeholder replaced; a placeholder with no value is an error."""
    def one(m):
        k = m.group(1)
        if k not in values or values[k] is None:
            raise CommandsError("no_value", f"no value for {{{k}}}")
        return str(values[k])
    return [HOLE.sub(one, a) for a in argv]


def base_values(python):
    return {"python": python, "console": str(HERE), "repo": str(REPO),
            "home": os.path.expanduser("~")}


def check_index(name):
    """A replay index name as Detection's replay writes it, or None."""
    return name if isinstance(name, str) and INDEX.fullmatch(name) else None
