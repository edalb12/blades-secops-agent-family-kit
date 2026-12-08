# ThreatHunter-Agent

Hypothesis-driven hunts over Elastic, and exact searches for an
investigation's indicators. Every claim cites a query and an event, and
a verifier opens the source again to check it.

## The hunt loop

    cd ~/lab/threathunter-agent
    ~/.venvs/threathunter/bin/python -I thunt.py \
        --topic "an implant in a user-writable folder runs discovery" \
        --hosts lab-ws1 --from 2026-12-08T03:00:00Z --to 2026-12-08T04:00:00Z \
        --by ingested --technique T1033 --technique T1059.001 --slug implant

Nine steps, in an order code enforces:

    select -> research -> hypothesise -> data check
    data check -> plan, or stop: a visibility gap
    plan -> execute -> triage
    triage -> decide, or execute once more for more evidence
    decide -> act (closed), or escalated (a lead package)

- **Data check** is code only: does Elastic hold, for these hosts and
  this window, the kinds of event the hypothesis needs? If not, the hunt
  stops and says what is missing, rather than report nothing found.
- **Plan and execute** use tested query templates (`th/templates.py`),
  bounded in time, rows and count. The model fills in a template's
  values; it never writes a query.
- **Triage** grades each lead, and no lead leaves triage without a
  skeptic pass: a second look for the benign explanation. A grade above
  suspicious needs a second source.
- **The record** (`hunt.yaml`) is re-read from disk at every step: it is
  the agent's memory, not a long conversation.
- **Verification** re-opens every cited query and event at the source
  and checks the quoted value is there. A hunt that fails it is not
  final.

`--verify HUNT_DIR` verifies a finished hunt again; `--replay HUNT_DIR
--out NEW_DIR` runs it again from its recording, with no model and no
key, and compares the records (exit 0 same, 1 different, 2 stopped).

A hunt's plan is approved automatically only when `TH_ENVIRONMENT` is
`lab`. Any other value stops the hunt at its plan: approval by a person
is not built.

## The indicator hunt (what the chain uses)

    ~/.venvs/threathunter/bin/python -I thunt.py --request REQ.json --reply REPLY.json \
        --evidence-root DIR --records-root ~/lab/secops-agent-records \
        --mode live --live-window ALERT_AT END --iocs-from DFIR_RUN_DIR

After DFIR's verdict, a request names DFIR's indicators (addresses,
files, hashes, accounts). The hunter searches for each one, exactly, on
every host in its registry (`tests/cases/windows.yaml`, the entry
`monitored-hosts`), from thirty minutes before the alert to the end of
the window. Code only on the live track: one exact search per
indicator, no model call. The incident host's own addresses, and
indicators of a class that would match ordinary activity, are left out
by rule and listed as left out. The reply names, per indicator, the
hosts that show it with their event counts, the hosts that do not, and
the hosts that sent no events at all.

## Code analytics on evidence files

    ~/.venvs/threathunter/bin/python -I hunt.py EVIDENCE_PATH [-o OUT_DIR] [--only a,b]

No model, no network: each package in `hunts/` scores the evidence and
writes leads with reasons: beaconing, logons from unusual sources per
account, a persistence census, and rare parent-to-child process pairs.
Leads from different hunts that meet on the same program or account are
raised together.

## What it writes

`~/hunts/<hunt id>/`: `hunt.yaml`, `hunt.md`, `report.md`,
`queries.jsonl`, `results/`, `model-log.jsonl`, `verification.json`,
and `lead-package.json` when it escalated. A finished hunt's record is
also committed to the records repository (`TH_RECORDS`), after a check
that no file holds a key or a never-send value.

## The known-good register

`kb/known_good.yaml`: entries you approve, each narrow and with an end
date. The agent proposes entries in a hunt's outputs and never edits
the file.

## Settings

`TH_MODEL`, `TH_OPENROUTER_URL`, `TH_PROVIDER`, `TH_OPENROUTER_KEY`,
`TH_PROFILE`, `TH_ENVIRONMENT`, and the limits in `th/config.py` (40
queries, 500 rows a query, 31 days, 30 model calls, 30 minutes a hunt).
See docs/CONFIGURATION.md.
