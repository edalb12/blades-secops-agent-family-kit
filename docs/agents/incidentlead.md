# IncidentLead-Agent

One incident, one record. It takes an alert, runs the other agents as a
chain, keeps the incident's append-only record, and writes the
post-incident report. It drafts; it never sends, contains or acts.

## The watcher and the chain

    demo up --track live            (docs/OPERATIONS.md)

or directly:

    cd ~/lab/incidentlead-agent
    DEMO_EVENTS=/path/to/events.jsonl .venv/bin/python3 -I demo/watch_run.py \
        ~/lab/config/watch-live.json [--once] [--fake-alerts FILE]

`--fake-alerts FILE` takes the alert from a file (one Elastic hit per
line) instead of Elastic, to try the watcher with no key. docs/
ARCHITECTURE.md walks through a run.

- `incidentlead/watch.py`: waits for the alert, runs the gate.
- `incidentlead/intake.py`: reads an alert into a record: its ID, rule,
  host, user, times, the rule author's ATT&CK tags, and the index of
  the document it was raised on.
- `incidentlead/live.py`: when to start, and the window.
- `incidentlead/chainrun.py`, `runner.py`, `hops.py`, `replyhop.py`:
  the chain. For each hop the runner writes a request, starts the
  agent's own program with a bare environment, checks the reply against
  the record formats, and appends a hop entry. A hop that fails or is
  not run says why; the next hop that needed it is not run either.
- `incidentlead/record.py`: the incident record, appended and chained.
- `incidentlead/events.py`: the event stream, every line swept.

## The report

    .venv/bin/python3 -I -m incidentlead.pir OUT_DIR REPORT_MD HOPS_JSON \
        [--export DIR] [--chromium PATH]

The post-incident report (`pir.html`, and `pir.pdf` with `--chromium`),
written by code from the incident record, the agents' replies and DFIR's
report. No model writes any of it. Its parts:

1. a cover page: the verdict, DFIR's first summary sentence as written,
   and the run's key facts;
2. a summary, and how the alert was raised;
3. the findings, with their times and their documents in Elastic;
4. the ATT&CK techniques and tactics the findings map to;
5. the threat hunt: the indicators it was given and where they were
   seen;
6. the rule drafted from a finding, with its gate's result, when that
   hop ran;
7. what the logs could not show, measured, and the next steps;
8. appendices: the evidence register, the incident's own entries and
   state, DFIR's dated events and other sections, the links to Elastic,
   and how the report was made.

Every statement carries its provenance: which agent's record it is
from. `incidentlead/walk.py` writes `walk.json`, the same run as steps
for the console.

    .venv/bin/python3 -I demo/watch_run.py --scan RUN/incident/run   scan a written report
    .venv/bin/python3 -I -m incidentlead.export --run RUN --records RECORDS [--csv-only]
                                     the incident as an IR tracker's tabs (xlsx or CSV)

## The attack path and the exposure step

First slices, run by hand as hops (`--request REQ --reply OUT --base RUN`):

- `incidentlead.path.cli`: from a directory snapshot
  (`path/directory.ps1`, read-only, an allowlist of seven LDAP
  attributes, nothing password-related) and logon events, the path an
  attacker was observed to take and what they could reach from there.
  An observed edge and a possible edge are kept apart: a possible edge
  is labelled, and never counted as found.
- `incidentlead.exposure.cli`: Defender's vulnerability findings for the
  devices named in `exposure/ruling.json`, ranked by the path (observed
  before reachable before none), then known exploitation, CVSS and age.
  A host outside the tenant is listed as not covered, never as clean.

Neither is in the live chain.

## The console

`demo/console/`: its own README, and docs/OPERATIONS.md.

## Settings

`~/lab/config/*.json` and `~/.config/secops-agent/kit.env`; see
docs/CONFIGURATION.md.
