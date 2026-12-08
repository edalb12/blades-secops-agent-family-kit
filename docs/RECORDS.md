# Records, run folders and the event stream

## The record formats

The schemas are in `records/formats/`, and `records/formats/README.md`
lists each format and the rules its checker adds. The agents apply those
rules themselves: a request or a reply that fails them is refused where
it is read. To check a whole tree of records by hand (its `formats/`,
and any `hunts/` and `requests/` beside them):

    cd ~/lab/secops-agent-records
    ~/lab/incidentlead-agent/.venv/bin/python3 -I ci/check_records.py [ROOT]

With no `ROOT` it checks its own folder: every schema is valid. Example
records for each format (`formats/examples/<format>/ok-*.json` and
`bad-*.json`) are checked too when that folder exists; none ship with
this release.

### A request (`secops-request/1`)

One hand-off. Its main fields:

| Field | Meaning |
| --- | --- |
| `id`, `incident`, `parent` | `REQ-<UTC stamp>-<name>`, `INC-<UTC stamp>`, and the request this one follows from |
| `from`, `to`, `kind` | who asks whom, and for what: `investigate`, `deep_dive`, `hunt`, `path`, `exposure`, `rule` |
| `question_template`, `question` | the question, from a fixed template filled by code; the hosts and the window are in its words |
| `evidence` | references only: `{kind, ref, sha256}`; never the evidence itself |
| `created`, `as_of` | when it was filed, and the time the evidence is as of |
| `due` | when the answer is no longer wanted |
| `body_sha256` | the hash of everything above, so a changed question is noticed |
| `status`, `status_at`, `reply` | `open`, `done`, `failed` or `expired`; filled in when it is answered |

### A reply (`secops-reply/1`)

| Field | Meaning |
| --- | --- |
| `request` | which request it answers: its ID and its body's hash |
| `agent`, `incident`, `created`, `as_of` | who answers, in which incident, when, and as of when |
| `references` | what the answer rests on, by reference |
| `status` | `ok`, `not_covered` (it ran and says what it could not see), `refused`, `error` |
| `reason` | null for `ok`; else a code from a closed list, never free text |
| `body_format`, `body` | the agent's own record: `secops-dfir-report/2`, `secops-hunt-record/2`, `secops-verdict/1`, `secops-rule-draft/1` |

### The incident (`secops-incident/4`)

A header (`id`, `opened`, `data_class`, `commander`, `roles`,
`playbook`) and `entries`. Each entry has `seq`, `prev_sha256` (the hash
of the entry before it), `kind` (`open`, `hop`, `note`, ...), three
times (`occurred`, `learned`, `recorded`), its `source`, a `status`
(confirmed, suspected, unknown), its `text` and its `refs`. A hop entry
names the agent, the request and reply by hash, and how it ended:
`done`, `not_run` with a reason, `failed`, or `budget_reached`.

## A console run's folder

`~/lab/demo-runs-live/<run id>/` (the run ID is its start time, UTC):

    events.jsonl                      the event stream (below)
    watcher.log                       the watcher's own output
    walk.json                         the walk-through the console shows
    incident/
      alert.json                      the alert, as the watcher read it
      docs.json                       each finding's documents in Elastic
      seed.json                       the request the run started from
      records/requests/<incident>/    each request and reply, as records
        report.sha256                 the report's hash
      run/
        incident.json                 the incident record
        report.html                   the record as a page
        pir.html, pir.pdf             the post-incident report
        pir-page1.png                 its first page, for the console
        rule-gate.json                Detection's gate result, when a rule was drafted

DFIR's own run is under `~/cases/<case>/` (the case is `live-<stamp>` on
the live track):

    report.md                the report as DFIR wrote it
    agent-log.jsonl          every step: tool calls, results, the checks on the draft
    model-log.jsonl          every model request: start, outcome, tokens, cost
    recording.jsonl          every exchange, for replay; holds what was sent
    gaps.json                what Elastic held for each data need, and next steps
    docs.json                each finding's documents
    iocs.json, iocs.csv      indicators the report named and a tool's output showed
    case-window.json         the window the run read

A hunt's folder is `~/hunts/<hunt id>/`:

    hunt.yaml                the hunt record (the agent's memory, re-read each step)
    hunt.md, report.md       the record and the report, rendered for a person
    queries.jsonl            every query, with its ID
    results/*.parquet        each query's rows
    results/recording.jsonl  every exchange, for replay
    model-log.jsonl          every model request and its outcome
    verification.json        the verifier's result: every citation re-opened
    lead-package.json        when the hunt escalated

## The event stream

`events.jsonl`: one JSON object per line, appended as things happen. The
console page and `agent-feed` read nothing else.

    {"at": "2026-12-08T03:49:34.281Z", "seq": 1, "stage": "system",
     "kind": "run_started", "state": "done", "src": "demo.ctl",
     "f": {"run_id": "20261208T034934Z", "mode": "A", "track": "live"}}

| Field | Meaning |
| --- | --- |
| `at` | when, UTC |
| `seq` | the writer's own count, from 1 |
| `stage` | `system`, `attack`, `detection`, `investigation`, `hunt`, `rule`, `report` |
| `kind` | what happened (below) |
| `state` | `waiting`, `running`, `done`, `failed` |
| `src` | which program wrote it |
| `f` | the event's own fields; short values only |

The kinds you will see on a live run, in order:

| Stage | Kind | Says |
| --- | --- | --- |
| system | `run_started`, `check` | the run, and each check's result |
| detection | `watching`, `alert`, `related` | the rule being watched; the alert taken; how many more of the rule's alerts came |
| investigation | `watching`, `pickup`, `decided`, `request`, `hop`, `mode`, `step`, `verdict`, `failed` | the agent's side: it took the alert, the gate decided, each hop began and ended, DFIR's steps, its verdict |
| hunt | `hop`, `request`, `step`, `reply` | the indicator hunt |
| rule | `hop`, `request`, `step`, `reply` | the rule hand-off, when it runs |
| report | `writing`, `ready`, `closed`, `failed` | the report; `ready` only after a clean scan |

A failure is always a line of kind `failed` with a reason in plain
words. Every string field is swept before its line is written: a field
that holds a map or never-send value is dropped, and counted in
`f.dropped`.
