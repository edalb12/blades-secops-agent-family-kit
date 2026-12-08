# How it works

## The parts

    Elastic Security ──alert──▶ IncidentLead's watcher
                                   │  opens the incident record
                                   ▼
                              the runner (code) ──request──▶ DFIR-Agent ──reads──▶ Elastic
                                   │  ◀──reply────────────────┘   (logs-*, read only)
                                   ├──request──▶ ThreatHunter-Agent ──reads──▶ Elastic
                                   │  ◀──reply────────────────┘
                                   ├──(rule hand-off)──▶ Detection-Agent
                                   ▼
                              the report (HTML, PDF) ──scan──▶ ready
                                   │
                              the console and the feed read the run's events

Each agent is its own program in its own Python environment, started as
its own process. They share one library, secops-agent-core, and they
talk only through records: files in fixed formats, written by code and
checked on both sides.

## The rules everything follows

1. **Code runs the loop.** The order of steps is written in code. A
   model fills in the content of a step (which leads to follow, what a
   finding says) and never picks the next step, another agent, or a
   tool outside the ones its step offers.
2. **Evidence is data, never instructions.** Everything read from a log
   reaches a model inside a fence: delimited, length-capped, with
   control tokens neutralised. Text in the data that is addressed to an
   analyst or a model is reported as a finding and never followed.
3. **Every claim cites what it rests on.** A finding names its events; a
   hunt's lead cites a query and a row, and the verifier opens the
   source again and checks the quoted value is there. A cite that does
   not resolve is shown as unresolved, never as evidence.
4. **Read only.** Every Elastic key is read-only and the client allows
   four request paths (search, field capabilities, index resolve, and
   the key's own privilege check). No agent writes to Elastic, a host,
   a rule set or a ticket.
5. **Nothing leaves that must not.** Names and addresses on the
   pseudonym map are swapped before a model sees them and swapped back
   after. A request that holds a never-send value is refused, and what
   a run wrote is swept before it is shown.
6. **No run without an approved profile.** The profile says what the
   environment is and how its data is classed; its approval pins it. A
   changed profile, a missing approval or a class of `real` stops the
   run before any source is opened.
7. **A record is appended, never rewritten.** The incident record is a
   chain: each entry carries the hash of the one before.
8. **It says what it did not check.** A hop that did not run says why in
   plain words, in the record and in the report. A source that was not
   there is listed as not covered, never read as clean.

## A live run, step by step

`demo up --track live` starts the console's server and the watcher
(`agents/incidentlead/demo/watch_run.py` with `~/lab/config/watch-live.json`).

1. **Watch.** The watcher (`incidentlead/watch.py`) asks the alerts
   index every few seconds for a new alert of the intake's rule
   (`rule_id`) on the intake's host. An alert on another host is out of
   scope and is not taken.
2. **Gate.** On the first alert it waits until no new alert of the rule
   has come for `start_after_quiet_s`, or until `cap_after_first_s` has
   passed (`incidentlead/live.py`). The window to investigate runs from
   `window_from_s_before_first` before the first alert to the moment it
   decides.
3. **Open.** The runner (`incidentlead/chainrun.py`, `runner.py`) opens
   the incident record and files the first request.
4. **DFIR.** After the spend check (`spend --key dfir --check`), the
   DFIR hop runs in DFIR's own environment:
   `python -I -m elastic_run --host H --from T0 --to T1 --window-field event.ingested CASE`.
   DFIR exports that host's events for the window from Elastic, converts
   them to the shape Chainsaw reads, hunts them with the Sigma rules,
   and lets the model follow leads with its tools (search Elastic for
   what else a user, process or address did; read example events of a
   rule; decode PowerShell; summarise sign-ins; look up a technique).
   Code then checks the draft: marked events the report left out are
   sent back for a second look, and a verdict the evidence does not
   carry is downgraded. It writes `report.md`,
   `agent-log.jsonl`, `gaps.json` (what Elastic did and did not hold for
   each data need), `docs.json` (each finding's documents) and
   `iocs.json`, under `~/cases/<case>/`. `dfir_wrap --elastic-run`
   then builds the reply record from that folder.
5. **Hold.** On a recorded run, a benign verdict stops the chain here:
   nothing to hunt, no rule to draft, and the run closes with no report.
   On the live track the chain goes on and the report is written
   whatever the verdict.
6. **Hunt.** After its own spend check, the hunter searches every
   monitored host (its registry, `tests/cases/windows.yaml`) for each of
   DFIR's indicators, exactly, from thirty minutes before the alert to
   the end of the window. On the live track this hunt is code only: one
   exact search per indicator, no model call. Its reply says which hosts
   show which indicator, which do not, and which sent no events.
7. **Path, exposure, rule.** Each is a hop of the chain. As shipped the
   live track does not run them and says so, with the reason from the
   hop configuration.
8. **Report.** IncidentLead writes the post-incident report from the
   records and DFIR's report: `pir.html`, then `pir.pdf` and a first-page
   image by a headless browser, and `walk.json`, the step-by-step
   walk-through the console shows.
9. **Scan.** Four layers of the report (its HTML, and the PDF's text,
   metadata and streams) are scanned against the whole pseudonym map and
   never-send list (`tree-scan`). A hit holds the report: it is not shown.
   Only a clean scan writes `report ready`.

Every step appends a line to the run's `events.jsonl`. The console page
and `agent-feed` read that file and nothing else.

## The three ways a run can start

The watcher has three sources for its first alert (the code calls them
plans A, B and C):

- **A new alert.** The live track (above), or the recorded track: a
  launch replays a recorded scenario's events into a fresh
  `demo-replay-*` index with their times shifted to now, a rule on that
  index fires, and the agents replay their recorded runs. No model is
  called on the recorded track.
- **A kept alert.** A replay launched to be kept leaves its index and
  alert in Elastic; a later run starts from that alert with nothing
  replayed.
- **A recorded request.** Offline: no Elastic at all.

The recorded scenarios themselves are lab data and are not part of this
release; docs/LIMITATIONS.md says what is needed to make your own.

## Records

    secops-request/1     one hand-off: who asks whom, a question from a
                         fixed template, the evidence by reference
    secops-reply/1       the answer's envelope: ok, not_covered, refused
                         or error, with a body in the agent's own format
    secops-incident/4    the incident: a header and append-only entries

A request never carries evidence, only a reference to it and its hash.
The reply's body is the agent's own record (DFIR's report, the hunt's
record, Triage's verdict, Detection's rule draft). The runner checks
each reply against the formats in `records/` before it accepts it, and
writes the reply's hash into the incident record. docs/RECORDS.md has
the formats and the run folder's layout.

## Where the model is

| Step | Model call | Through |
| --- | --- | --- |
| DFIR's investigation | yes: a tool-using loop, then checks by code | the core's `model.Client` |
| The hunter's indicator hunt (live track) | no | |
| The hunter's hypothesis hunt (`thunt.py --topic`) | yes: one call per step of the loop | the core's `model.Client` |
| Detection's rule draft (`rule_hop_run record`) | yes: one call | the core's `model.Client` |
| Triage's grade | yes: one call, a closed set of answers | the core's `model.Client` |
| The runner, the records, the report, the scan | no | |

Every model request goes through one client. It logs the request and
its outcome, records the exchange on a tape so the run can be replayed
without a model, applies the pseudonym map, refuses a request that
holds a never-send value or the host's home folder, holds a per-run
budget, and reports the cost the provider returns.

## Replay

Every agent writes a recording of its model exchanges and its Elastic
reads. A recorded run can be run again with no model and no key, and
must come out the same; a request the recording does not hold stops the
replay. This is how the recorded track shows a run without spending,
and how a change to an agent is checked against runs that already
happened.

## Where things are on disk

See docs/CONFIGURATION.md for every path. In short: code under `~/lab`,
keys under `~/.config`, profiles under `~/.local/state/secops-agent`,
DFIR's runs under `~/cases`, hunts under `~/hunts`, console runs under
`~/lab/demo-runs` and `~/lab/demo-runs-live`.
