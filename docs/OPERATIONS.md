# Running it

Every command here is typed on the machine the kit is installed on, as
the user who installed it, with `~/lab/bin` on the PATH.

## The console

    demo check [--track live]     read-only checks; PASS or FAIL per line
    demo up [--track live]        check, start the server and the watcher,
                                  print the console's address
    demo status [--track live]    what runs, and the address
    demo reset [--track live]     a new run: the watcher armed again
    demo down [--track live]      stop the watcher and the server
    demo server [--track live]    the server alone, after it died mid-run
    demo show RUN_ID              a finished run opened again, read only
    demo links ADDRESS            the Kibana address the report's links use
    demo token --new              a new token; the old address stops working
    demo attack                   press the console's Launch from a terminal
    demo --help                   the whole list

Two tracks, each with its own port, state and run folders:

- **recorded** (no flag, port 8765). As shipped this is the sample run:
  made-up data, no Elastic, no model. Use it to see the console work.
- **live** (`--track live`, port 8766). The watch on your own Elastic.

The address `demo up` prints carries a token: anyone who has the address
can see the run. It serves on this machine's private address only. Make
a new token with `demo token --new` (add `--track live` for that
track's) whenever the address has been shown somewhere it should not
stay.

### What the page shows

Six panels, left to right: the activity, the detection (the alert), the
investigation (DFIR's steps as they happen, then its verdict), the
threat hunt, the new rule, and the report. Above them, the checks
before a run and a timeline during one. When the report is ready:

- **Open report** opens the PDF.
- **Walk through what the agent did** shows the same run step by step:
  the alert, each tool call with what was asked and what came back,
  each finding with its events and links to the documents in Kibana,
  what the logs could not show, and the next steps.

### Watching for an alert

    demo up --track live
    agent-feed --track live        (in another terminal, if you want it)

The console says "Ready. The agent is watching Elastic for the rule's
alerts." Then, when the rule fires on the watched host:

1. the alert appears, and the agent picks it up within seconds;
2. it waits for the alerts to go quiet (three minutes by default, at
   most fifteen), so the whole burst is one incident;
3. DFIR-Agent investigates: its steps appear as they happen. In the
   lab, alert to report took ten to twenty minutes, most of it the
   model's time;
4. the hunt runs;
5. the report is written and scanned, and the panel turns to Ready.

One watch handles one alert: one run, one incident. After the report it
idles. To arm it again:

    demo reset --track live

The watcher waits at most an hour for a first alert (`timeout_s` in
`~/lab/config/watch-live.json`), then stops and says so. `demo reset`
arms it again. A run that is going cannot be reset: it is left to
finish.

`demo check --track live` runs three checks beyond the console's own:
Elastic is reachable with the watcher's key and the key is read-only;
the report writer's browser runs; and the model's provider answers (one
request of a few tokens).

### After a run

    demo show 20261208T034934Z --track live

opens a finished run again, read only. Runs are kept under
`~/lab/demo-runs-live/<run id>/` (the report is in
`incident/run/pir.pdf`) and DFIR's own run under `~/cases/live-<stamp>/`.

## Money

A live run asks the spend window before it calls a model, and does not
run on any answer but yes.

    spend --show
    spend --set dfir 5.00 --until 2027-01-31T00:00:00Z
    spend --set hunter 2.00 --until 2027-01-31T00:00:00Z
    spend --close dfir

Each run reserves its estimate (`spend_usd` in the watch configuration:
0.60 for DFIR, 0.40 for the hunt). What a run really cost is in its own
`model-log.jsonl` (`cost_usd` on each outcome line), as the provider
reported it. Cost depends on the model and on how much the window
holds: read the first runs' logs before you open a larger window.

The one thing that calls the model outside a window is the "Model
provider" check of `demo check --track live` and `demo up --track
live`: one request of a few tokens each time.

## Stopping DFIR-Agent

    cd ~/lab/dfir-agent && .venv/bin/python3 -I agent/llm.py stop --set "why"

writes `~/.local/state/dfir-agent/STOP`. While that file is there,
DFIR-Agent runs nothing and sends nothing, and says why. Remove the file
to lift it.

## Running an agent by hand

Each agent's own page under docs/agents/ has its commands. The ones
used most:

**Investigate a host's window from Elastic** (what the chain does):

    cd ~/lab/dfir-agent
    export DFIR_OPENAI_URL=https://openrouter.ai/api/v1 DFIR_MODEL=openai/gpt-oss-120b
    .venv/bin/python3 -I -m elastic_run --host lab-ws1 \
        --from 2026-12-08T03:40:00Z --to 2026-12-08T03:55:00Z my-case
    less ~/cases/my-case/report.md

**Investigate a folder of evidence** (EVTX, a memory image, a disk
image, a capture, exports):

    cd ~/lab/dfir-agent
    . .venv/bin/activate
    python3 agent/triage.py ~/lab/my-evidence my-case

**Run a hypothesis hunt:**

    cd ~/lab/threathunter-agent
    ~/.venvs/threathunter/bin/python -I thunt.py \
        --topic "a program in a user-writable folder runs discovery" \
        --hosts lab-ws1 --from 2026-12-08T03:00:00Z --to 2026-12-08T04:00:00Z \
        --by ingested --technique T1033 --slug discovery

**Hunt evidence files with the code analytics, no model:**

    ~/.venvs/threathunter/bin/python -I hunt.py ~/lab/my-evidence

**Check a rule package through Detection's gate:**

    cd ~/lab/detection-agent
    .venv/bin/python -I -m detection_agent.gate PACKAGE_DIR

## The terminal feed

    agent-feed --track live [--utc] [--checks] [--no-color]
    agent-feed --run RUN_ID --track live

Read-only: it follows the current run's events and prints one line per
event, with the agent's name. It follows a new run when the console
moves to one.

## Scanning something yourself

    tree-scan FOLDER@HEAD

scans a git repository at a commit against your whole pseudonym map and
never-send list, and prints the files that hold a value (never the
value). Use it on anything you mean to send out of the environment.
`cd ~/lab/dfir-agent && .venv/bin/python3 -I tests/sweep_sent.py FILE_OR_FOLDER`
does the same for plain files.

## Keeping it healthy

- **Keys.** The Elastic keys do not expire by themselves. Remove one in
  Kibana and run the setup script again to make a new one.
- **The token.** `demo token --new`.
- **Profiles.** Approve again after any change to a profile, and after
  updating the core (a changed mapping makes an approval stale).
- **Disk.** Runs accumulate under `~/cases`, `~/hunts`, `~/lab/demo-runs*`
  and `~/lab/scratch`. Nothing removes them; remove old ones yourself.
- **Sigma rules and ATT&CK.** They are pinned on purpose: the agents
  were scored on those versions. Changing them is a change to test, not
  an update to take.
