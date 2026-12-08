# Detection-Agent

Tested detection rules. A rule is a package: the Sigma rule, its
converted query, the cases it must fire on and stay quiet on, and the
results of running them. Nothing leaves its gate untested, and the
agent never deploys, enables or edits a rule in Elastic.

## A rule package

A folder with `package.json` (its metadata, checked against
`schemas/rule-package.schema.json`), `rule.yml` (Sigma), `note.md` (what
it detects, and its blind spots), `backends/` (the converted query), and
`results/`.

    cd ~/lab/detection-agent
    P=.venv/bin/python

    $P -I -m detection_agent.package PACKAGE_DIR        check the package's files
    $P -I -m detection_agent.convert PACKAGE_DIR        validate the Sigma rule, convert it for Elastic
    $P -I -m detection_agent.run_rule PACKAGE_DIR CASE.json ...   run the query on cases
    $P -I -m detection_agent.fire_quiet PACKAGE_DIR     the fire and quiet cases, scored
    $P -I -m detection_agent.dropmut PACKAGE_DIR        mutation: every part of the rule must be tested
    $P -I -m detection_agent.parity PACKAGE_DIR CANDIDATES [FROM] [TO]
                                                        the converted query selects what the Sigma rule means
    $P -I -m detection_agent.backtest PACKAGE_DIR [FROM] [TO]
                                                        alert volume over the logs Elastic holds
    $P -I -m detection_agent.gate PACKAGE_DIR           every step above, as one verdict

Conversion (`convert.py`, `pipeline.py`) turns Sigma into a Lucene query
with Sigma's case-insensitive matching, using the field names the
profile's mapping gives. The backend's name comes from the profile
(`sigma.backend`).

The gate passes a package only when: its files hold; the committed
query is what conversion gives now; every fire case fires and every
quiet case stays quiet; every mutant of the rule fails a test; the
query matches the Sigma reading on real events; and the backtest was
run on the current query. A step that was not run is not passed.

A **case** is a manifest (`evals/cases/NAME.json`) over an extract of
events (`~/lab/evals/NAME/events.jsonl`), with a key: which events the
rule must hit, may hit, and must not. Each fact is pinned by event ID
and exact count, and `evals/tools/checkkey.py` re-checks a key against
its extract. `evals/tools/pull.py` pulls a window's events from Elastic
read-only; `evals/tools/detkit.py` builds a manifest from a spec.

The backtest takes out the windows listed in
`~/lab/evals/backtest-exclude.tsv` (host, start, end: your own test
runs), and stops if that file is not the one pinned in `config.py`.

## The rule hop: a rule drafted from a finding

    $P -I -m detection_agent.rule_hop_run record REQUEST.json
    $P -I -m detection_agent.rule_hop_run replay RUN_DIR
    $P -I -m detection_agent.rule_hop_run answer REQUEST REPLY --run RUN_DIR --records ~/lab/secops-agent-records

Given a request that names one finding's event in Elastic, `record`
runs seven steps: read the event; find the public Sigma rules that
already match it; have the model write a Sigma rule and its note (one
call); validate and convert it; run it on the finding's own event; run
it on windows of ordinary activity (`demo/rule-hop/twins.json`); and
backtest it. Then the gate decides. A draft that fails is reported as
"drafted, failed its gate, not proposed", with the reason. `answer`
replies to a request from a recorded draft, with no model.

To use it you supply, for the finding: a fire case and a quiet case
(`detection_agent.demo_cases pull|fire|quiet`, listed in
`demo/rule-hop/cases.json`), and the ordinary windows. With
`DET_NEVER` unset the write step sends nothing.

## The replay

`demo_replay.py`, `demo_launch.py`: copy a recorded scenario's events
into a fresh `demo-replay-<stamp>` index with times shifted to now, so
a rule on that index raises an alert, with an event line per attacker
action for the console. `demo_replay rule --live --write` writes the
live rule's files from the Sigma rule in `demo/sigma/`.
`demo_fake_elastic.py` is a local stand-in for Elastic and Kibana, for
testing the replay and the setup script with no cluster. No scenario
ships (docs/LIMITATIONS.md).

## The setup script

`demo/operator-setup.sh`: INSTALL.md, step 5.

## Settings

`DET_MODEL`, `DET_OPENROUTER_URL`, `DET_PROVIDER`, `DET_NEVER`,
`DET_PROFILE`; its Elastic key is `~/.config/detection-agent/elastic.env`
and its model key `~/.config/detection-agent/openrouter-key`. See
docs/CONFIGURATION.md.
