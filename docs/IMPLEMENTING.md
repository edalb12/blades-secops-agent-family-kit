# Adopting it, and maintaining it

For the team that takes this on. INSTALL.md gets it running; this is
what to decide and what to change.

## 1. Start in a lab

Build or pick a small test environment: one or two Windows hosts with
Elastic Agent (System and Windows integrations, Sysmon with process
creation and command lines, PowerShell script block logging), shipping
to an Elastic you control. Run the kit there first, on activity you
make yourselves. That is the environment it was proven in, and the only
kind it will run on as shipped (docs/SECURITY.md).

What the agents need in Elastic, by what they look for:

| Need | Comes from |
| --- | --- |
| process starts with command lines and parents | Sysmon event 1, or Security 4688 with command-line auditing |
| network connections by process | Sysmon event 3 |
| file creation, registry changes | Sysmon events 11, 12, 13 |
| logons, account and group changes | the Security log |
| PowerShell script blocks | PowerShell/Operational 4104 |
| service installs, scheduled tasks | System 7045, Security 4698 or TaskScheduler/Operational |

DFIR-Agent measures this for every run and writes it to `gaps.json`;
the report's "what was not there" section is that file. If a source is
missing, the report says so; it does not guess.

The field names the agents read are Elastic Agent's (ECS, with the
`winlog` fields). The mapping is one file,
`core/secops_agent_core/mappings/windows-on-elastic.yml`. Logs shipped
another way (Winlogbeat with other pipelines, a custom shipper) need
that mapping checked against them first.

## 2. Choose what to watch

The watcher takes the alerts of **one rule** on **one host**
(`rule_id` and `host` in `~/lab/config/intake-live.json`).

- To watch another host: change `host`, and add it to the hunter's
  registry (`~/lab/threathunter-agent/tests/cases/windows.yaml`).
- To watch another rule: put its `rule_id` in the intake (Kibana shows
  it on the rule's page, as "Rule ID" in the rule's details or its
  exported JSON), its name in `rule_name` and its interval in
  `interval_s` in the watch configuration, and export the rule to a
  file for `rule_file`. Any Elastic Security rule works, a prebuilt one
  included: the investigation does not depend on which rule fired.
- To watch several rules or hosts at once: run one watcher per pair.
  The code has no fan-out; see "What to build next".

## 3. Choose the model

Any OpenAI-compatible chat completions endpoint that supports tool
calls. The agents were built and scored on `gpt-oss-120b`; another
model will behave differently and should be judged on your own cases
before its reports are trusted. Set it in
`~/.config/secops-agent/kit.env` for the chain, and in the `DFIR_*`,
`TH_*` and `DET_*` settings for runs by hand (docs/CONFIGURATION.md).

A model on your own hardware (served by vLLM, llama.cpp or Ollama behind
`/v1`) is configured the same way. It does not by itself make real data
allowed: see below.

## 4. Running on real data

As shipped this is refused, and the refusal is the design. To lift it
properly:

1. Decide which endpoint may hold real data: a model you run, on a
   machine you control, reachable only from the machine the kit runs on.
2. Build the check `core/secops_agent_core/runclass.py` leaves open:
   `local_and_pinned(endpoint)` must prove, at run time, that the
   endpoint in use is that machine and no other (for example a pinned
   TLS certificate or key, checked on every connection, plus an address
   that cannot route off the host or segment). A configuration value
   that merely says "local" must keep proving nothing.
3. Review it as you would any control that guards evidence, and test
   that a `real` run is still refused for every other endpoint.
4. Build the map from your directory and DNS, and the never-send list
   from what must never be written down, before the first run.
5. Decide who approves profiles, and keep it to named people.

Until then, a lab that mirrors production is the honest way to use it.

## 5. Day to day

docs/OPERATIONS.md. In short: `demo up --track live`, read the report,
`demo reset --track live`.

## 6. Maintaining it

### Where to change what

| To change | Look in |
| --- | --- |
| what DFIR-Agent is told | `agents/dfir/analyst-guide/` (the system prompt and one guide per evidence kind) |
| what DFIR-Agent marks as notable in events | `agents/dfir/agent/scan_marks.py`, `mark_tables.py`, and the one-behaviour modules beside them (`lsass_read.py`, `task_code.py`, ...) |
| the checks on DFIR's draft report | `agents/dfir/agent/triage_report.py`, `downgrade.py`, `triage_unreported.py` |
| DFIR's tools | the fifteen functions docs/agents/dfir.md names, in `agents/dfir/agent/triage.py`: the model reads their docstrings, so a word changed there is a prompt changed |
| the hunt loop's steps and limits | `agents/threathunter/th/loop.py`, `th/config.py` |
| the hunter's query templates | `agents/threathunter/th/templates.py` |
| Sigma conversion for Elastic | `agents/detection/detection_agent/convert.py`, `pipeline.py` |
| the chain's order | `agents/incidentlead/incidentlead/rehearsal.py` (`CHAIN`), `chainrun.py` (`CHAIN_ELASTIC`) |
| the report | `agents/incidentlead/incidentlead/pir*.py` |
| the console page | `agents/incidentlead/demo/console/static/index.html` |
| a record format | `records/formats/`, then the pins below |
| field names for another log source | `core/secops_agent_core/mappings/` |

The console page carries sample data of its own, for working on the
page. Open `index.html` from its folder in a browser: a strip at the
foot of the page steps through every state it can show (ready, attack,
alert, investigating, hunt, rule, done, the walk-through, failed, live)
with no server behind it.

### The pins, and what to redo after a change

The agents check each other's files by hash, on purpose: a change is
noticed. After you change a file that is pinned, make the pin again.

| You changed | Then |
| --- | --- |
| a file in `records/formats/` or `records/ci/check_records.py` | put its new sha256 in `PINS` in `agents/incidentlead/incidentlead/replyhop.py`, and in `PINS` in the `reply.py` of the hunter, Triage and Detection |
| `agents/dfir/agent/dfir_wrap.py`, `dfir_reply.py` or DFIR's `pyproject.toml` | put its new sha256 in `DFIR_PINS` in `replyhop.py` |
| anything in the core | bump its version in `core/pyproject.toml` and `secops_agent_core/__init__.py`; build the wheel; tag the core's repository `v<version>`; change the pin in each agent (`requirements-core.txt`, `pyproject.toml`, `th/__init__.py`); run `th/corepin.py` for the hunter; reinstall; approve the profiles again if a mapping changed |
| a profile, or an integration's version | `approve-profile` again |
| Detection's exclusion list (`~/lab/evals/backtest-exclude.tsv`) | put its new sha256 in `BACKTEST_EXCLUDE_SHA256` in `detection_agent/config.py` |

`sha256sum FILE` gives the hash. The installed copies under `~/lab` are
git repositories: commit your changes there, and keep this repository as
the source you install from.

### Testing a change

The evaluation sets the agents were scored on are not in this release,
so you start without a regression suite. Before trusting a change:

1. Keep the run folders of investigations you have read and agreed
   with. Each holds a recording of its model exchanges.
2. After a change to code that is not the prompt, replay them:
   `elastic_run ... --replay RECORDING CASE` for DFIR,
   `thunt.py --replay HUNT_DIR --out NEW_DIR` for the hunter. Same
   inputs must give the same record.
3. After a change to a prompt, a tool's docstring or the model, run
   fresh on the same windows and read the reports side by side.
4. Build cases of your own with known answers: an activity you ran, the
   window, and what a correct report must name. Score new versions
   against them. Keep some cases unseen by whoever tunes the agents.

### What to build next

In rough order of value:

1. The local-endpoint check (section 4), if real data is the aim.
2. A regression suite of your own cases (above).
3. A watcher that stays armed and takes alerts from several rules and
   hosts, queueing one investigation at a time.
4. The rule hand-off on the live track: Detection drafting a rule from
   a live finding, with fire and quiet cases made from your own logs.
5. The attack-path and exposure steps wired into the chain for your
   directory and your vulnerability data.
6. Readers and mappings for the sources you hold beyond Windows logs.

## 7. What it is not

Not a SOAR, not a SIEM, not a replacement for an analyst. It is a way
to get a first, cited read of an alert in minutes, with its gaps
stated, for a person to check.
