# The console

A small web page and the command that runs it. The page shows one run as
it happens: the checks, the activity, the alert, the investigation, the
hand-offs and the report, then a walk-through of what the agent did. It
reads the run's `events.jsonl` and `walk.json` and nothing else.

- `democtl.py`: the `demo` command (run `demo --help`).
- `consoleserver.py`: the server. It binds one private (RFC 1918) address
  of this machine and serves only to a URL that carries its token.
- `commands.py`, `commands.json`: which program each step starts. The
  file here starts the stubs below, so the console runs with no Elastic
  and no model: a sample run with made-up data.
- `preflight.py`: the checks `demo check` runs.
- `runs.py`: run folders, the state folder, the processes.
- `attackfeed.py`: `demo attack`, a launch from the terminal.
- `stub_*.py`, `stubkit.py`: the sample run's watcher, launch and checks.
- `static/`: the page and its fonts.

## Tracks

- recorded (the default): a launch replays a recorded scenario into
  Elastic; the watcher takes the rule's first alert on it.
- live (`--track live`): the watcher takes the rule's first alert on the
  monitored host's own logs, waits for the alerts to go quiet, and runs
  the agents live. A commands file whose live track has `"replay": null`
  has nothing to launch: the page then says it is watching.

Each track has its own port, state folder and run folders (`-live` added
to the names).

## What the server answers

All under `/?t=TOKEN`:

- `GET events?run=ID&since=N`: the run's event lines from line N.
- `GET scenarios`: the scenarios, the default one, and whether this track
  has a launch.
- `GET walk.json`: the run's walk-through, once its report is ready.
- `GET report.pdf`: the run's report.
- `POST launch[?scenario=ID]`, `POST reset`: `{"ok": true}`, or
  `{"ok": false, "reason": ...}` in plain words.

The page carries no data of its own when it is served. Opened from a
file, or with `?sample`, it shows built-in sample data and a state
switcher, for looking at the design.

## Settings

`DEMO_COMMANDS` (the commands file), `DEMO_STATE`, `DEMO_RUNS`,
`DEMO_KIBANA_ENV`, `DEMO_KEY_FILES`, `DEMO_DISPLAY_ZONE`. See
docs/CONFIGURATION.md in the repository's root.
