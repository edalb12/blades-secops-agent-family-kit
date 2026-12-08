# Configuration

Where everything is, and every setting. The layout under your home
folder is fixed: the code names these paths. To move something, use the
setting named beside it; where none is named, the path is a constant in
the file given.

## Folders

| Path | What | Set by |
| --- | --- | --- |
| `~/lab/secops-agent-core` | the core, a git repository tagged `v0.4.10` | `SECOPS_CORE_REPO` (DFIR's sweep, `tree-scan`) |
| `~/lab/dfir-agent` | DFIR-Agent; its environment in `.venv` | the watch configuration; `events.py`, `demo_events.py` (the sweep) |
| `~/lab/threathunter-agent` | ThreatHunter-Agent | the watch configuration |
| `~/.venvs/threathunter` | its environment | the watch configuration |
| `~/lab/detection-agent` | Detection-Agent; `.venv` | |
| `~/lab/incidentlead-agent` | IncidentLead-Agent and the console; `.venv` | the `demo` command |
| `~/lab/triage-agent` | Triage-Agent; `.venv` | |
| `~/lab/secops-agent-records` | the record formats and their checker | the watch configuration; `TH_RECORDS`; `DET_RECORDS_GIT` |
| `~/lab/bin` | `demo`, `spend`, `tree-scan`, `approve-profile`, `agent-feed` | `hops.py` (`SPEND`), `watch_run.py` (`SCANNER`) |
| `~/lab/config` | the console's and the watcher's configuration | `DEMO_COMMANDS` |
| `~/lab/wheels` | the core's wheel | |
| `~/lab/scratch` | the hops' scratch files | `IL_SCRATCH` |
| `~/lab/demo-runs`, `~/lab/demo-runs-live` | the console's run folders | `DEMO_RUNS` |
| `~/lab/incidentlead/exports` | incident exports | the watch configuration (`export_root`) |
| `~/lab/hunt-data/evidence` | the indicator files a hunt request names | the watch configuration |
| `~/lab/evals` | Detection's case extracts and its backtest exclusion list | `detection_agent/config.py` |
| `~/lab/<case>` | a case's evidence folder, for DFIR's stored-case replies | `--lab` |
| `~/cases/<case>` | each DFIR run: report, logs, recording | the watch configuration (`cases`) |
| `~/hunts/<hunt id>` | each hunt: record, queries, results, recording | `TH_HUNTS` |
| `~/.local/state/secops-agent/profiles` | profiles and approvals (mode 600) | `DFIR_ROOT`, `TH_ROOT`, `DET_ROOT`; the intake's `profile_root` |
| `~/.local/state/incidentlead-demo[-live]` | the console's state: token, current run, pids | `DEMO_STATE` |
| `~/.local/state/dfir-agent/STOP` | DFIR's stop file | |
| `~/.cache/dfir-agent` | DFIR's caches | `DFIR_CACHE` |
| `/opt/chainsaw`, `/opt/sigma` | Chainsaw's mappings, the Sigma rules | `triage.py` (`CS`, `SIGMA`); `DET_PUBLIC_SIGMA` |
| `/opt/attack/enterprise-attack.json` | ATT&CK Enterprise 20.0, pinned by sha256 | `TH_ATTACK` (the hunter); `triage.py`, the core's `settings.py` |
| `/dev/shm` | the report scan's temporary repository | `watch_run.py`, `scan_pir.py` |

## Keys and secrets

All mode 600, in folders of mode 700. No tool prints one.

| File | What | Read by |
| --- | --- | --- |
| `~/.config/dfir-agent/elastic.env` | the agents' read-only Elastic key: `ELASTIC_URL`, `ELASTIC_API_KEY`, `ELASTIC_CA` | DFIR, the hunter (`TH_ELASTIC_ENV`) |
| `~/.config/detection-agent/elastic.env` | the same key, Detection's copy | Detection |
| `~/.config/incidentlead-agent/elastic-read.env` | the watcher's read-only key (alerts) | the watcher, the console's checks |
| `~/.config/detection-agent/elastic-write.env` | the replay writer (`demo-replay-*` only); made only by `operator-setup.sh --replay` | the recorded track's replay |
| `~/.config/incidentlead-agent/kibana.env` | `KIBANA_URL`, and `KIBANA_LINKS_URL` from `demo links` | the report's and the console's links |
| `~/.openrouter-key` | DFIR's model key | DFIR (`DFIR_KEY_FILE`; in the chain, `IL_DFIR_KEY_FILE`) |
| `~/.config/threathunter/openrouter-key` | the hunter's model key | the hunter (`TH_OPENROUTER_KEY`) |
| `~/.config/detection-agent/openrouter-key` | Detection's model key | Detection's rule draft |
| `~/.config/dfir-agent/pseudonyms.json` | the pseudonym map and the never-send list | every agent, the sweep, the scan (`TH_NEVER`, `DET_NEVER`) |
| `~/.config/dfir-agent/intel.env` | `ABUSEIPDB_KEY`, `GREYNOISE_KEY`; used only with `DFIR_INTEL=1` | DFIR's `ip_reputation` |
| `~/.config/secops-agent/spend.json` | the spend windows | `spend` |
| `~/.config/secops-agent/kit.env` | settings the `demo` command exports | `demo` |

The key file names include "openrouter" whatever endpoint you use: any
OpenAI-compatible chat completions endpoint works.

## The pseudonym map

`~/.config/dfir-agent/pseudonyms.json`:

    {
     "strings": [["real.example.com", "corp.lab"], ["REALHOST01", "LAB-WS1"]],
     "ips": {"203.0.113.10": "198.51.100.10"},
     "geo": {},
     "never": ["a value that must never be sent or shown"]
    }

- `strings`: pairs, real then stand-in, matched without regard to case,
  in the file's order (put a longer name before a shorter one it
  holds). Everything read from Elastic is swapped real to
  stand-in before an agent parses, stores or shows it; a filter is
  swapped back only as it is sent to Elastic.
- `ips`: the same, for whole addresses.
- `never`: values that stop a run if they would be sent to a model, and
  hold a report if they appear in it.
- No other section is allowed: the scanner refuses a map it does not
  fully understand.

## Profiles

`~/.local/state/secops-agent/profiles/<name>.yml`, with
`<name>.approval.yml` written by `approve-profile`.

    format: secops-profile/1
    id: lab-elastic
    data_class: lab            # lab, public or real; real is refused
    mappings:
      - name: windows-on-elastic
    source:
      kind: elastic
      scope:
        index: "logs-*"        # the only index the client will read
      host_form: lower
      endpoint:
        - value: https://elastic.example:9200
          lab_made:
            reason: why this name is safe to show a model
    sigma:
      backend: elasticsearch

`realms`, `tenant_ids`, `host_suffixes` and `source.endpoint` are
sensitive lists: each value must be on the pseudonym map, or carry
`lab_made` with a reason, or the run is refused. `installed_versions`
(optional) records your integrations' versions; the approval pins it.

Two profiles are used: `lab-elastic` (the logs: DFIR, the hunter,
Detection; `DFIR_PROFILE`, `TH_PROFILE`, `DET_PROFILE`) and `lab-alerts`
(the alerts index: the watcher and Triage; the intake's `profile`).

## The watcher: `~/lab/config/watch-live.json`

| Key | Meaning |
| --- | --- |
| `intake`, `hops` | the two files below, beside this one |
| `records` | the records repository the replies are checked against |
| `cases` | where DFIR's runs are (`~/cases`) |
| `export_root` | where incident exports go |
| `rule_name` | the rule's name, for the page |
| `interval_s` | the rule's interval, for the page |
| `poll_s` | how often the alerts index is asked (1 to 5) |
| `timeout_s` | how long to wait for a first alert (up to 3600) |
| `live.start_after_quiet_s` | start when no new alert has come for this long |
| `live.cap_after_first_s` | start no later than this after the first alert |
| `live.window_from_s_before_first` | the window starts this long before the first alert |
| `dfir_live` | DFIR's `python`, `checkout`, the case name's prefix, and `spend_usd` (above 0, at most 5) |
| `hunt_live` | the hunter's `python`, `checkout`, `evidence_root`, `records_root`, `spend_usd`; null for no hunt |
| `wrapper`, `wrapper_python`, `report_md`, `dfir_elastic`, `hunt_replay`, `rule_replay`, `replay_prefix`, `step_pace_s`, `no_alert_after_done_s` | the recorded track's; null or as given on the live track |

DFIR's export window may not be longer than two hours.

## The intake: `~/lab/config/intake-live.json`

| Key | Meaning |
| --- | --- |
| `host` | the one host whose alerts are taken, lower case |
| `rule_id` | the rule's `rule_id` (not Kibana's internal ID) |
| `profile`, `profile_root` | the approved alerts profile |
| `key_file` | the watcher's key |
| `time_field` | `event.ingested` (when Elastic received the events) or `@timestamp` |
| `rule_file` | the rule as a file, for the walk-through's first step |
| `recording`, `map_file`, `poll_s`, `timeout_s`, `lookback_s` | `live`, null, and the intake's own polling |

## The hops: `~/lab/config/hops-live.json`

For each hop (`hunt`, `dfir`, `path`, `exposure`, `rule`) either `wired`
or `replay` with what was read, or `not_run` with a `reason` in plain
words. The reason is shown in the record and the report, so write it for
a reader. On the live track DFIR is run by `dfir_live` and the hunt by
`hunt_live`; the file's `path`, `exposure` and `rule` reasons are what
the report says about them. `recording` and `case` must be on the list
in `incidentlead/recordings.json` (`live` is).

## The console: `~/lab/config/commands.json`

Which program each step starts, with fixed arguments. Placeholders:
`{python}`, `{console}`, `{repo}`, `{home}`, `{run_dir}`, `{events}`,
`{index}`, `{kept_index}`, and each name under `paths`.

- `sweep`: DFIR's Python and its sweep script; every event line is
  swept before it is written.
- `watcher`, `replay` and the rest at the top: the recorded track. As
  shipped they start the console's own stubs (the sample run).
- `tracks.live`: the live track's own `port`, `watcher`, `checks`, and
  `"replay": null` (nothing to launch). Give `replay` an `argv` to make
  the page's Launch start a program of your own.
- `checks`: extra lines for `demo check`.
- `paths.chromium`: the report writer's browser.

## The hunter's registry

`~/lab/threathunter-agent/tests/cases/windows.yaml`. The entry whose
`case` is `monitored-hosts` lists the hosts a live indicator hunt
searches. Add your hosts there (lower case) and commit the change.

## Settings in the environment

`~/.config/secops-agent/kit.env` is read by `demo`; set these there for
the chain, or in your shell for a command run by hand.

| Setting | Default | Meaning |
| --- | --- | --- |
| `IL_DFIR_OPENAI_URL`, `IL_DFIR_MODEL`, `IL_DFIR_PROVIDER`, `IL_DFIR_REASONING`, `IL_DFIR_KEY_FILE` | OpenRouter, `openai/gpt-oss-120b`, `near-ai`, `medium`, `~/.openrouter-key` | the model the chain's DFIR hop calls |
| `IL_SCRATCH` | `~/lab/scratch` | the hops' scratch folder |
| `IL_CHROMIUM` | Playwright's headless shell | the report writer's browser |
| `DEMO_COMMANDS`, `DEMO_STATE`, `DEMO_RUNS`, `DEMO_KIBANA_ENV`, `DEMO_KEY_FILES`, `DEMO_DISPLAY_ZONE` | as above | the console |
| `DFIR_OPENAI_URL`, `DFIR_MODEL`, `DFIR_PROVIDER`, `DFIR_REASONING`, `DFIR_KEY_FILE`, `DFIR_SLOTS` | `http://localhost:8000/v1`, `gpt-oss:120b`, none, none, `~/.openrouter-key`, 2 | DFIR run by hand |
| `DFIR_PROFILE`, `DFIR_ROOT` | `lab-elastic`, `~/.local/state/secops-agent` | DFIR's profile |
| `DFIR_CACHE`, `DFIR_INTEL`, `DFIR_VOL_SYMBOLS` | `~/.cache/dfir-agent`, off, `~/vol3-symbols` | DFIR's caches, IP reputation lookups, Volatility's symbols |
| `TH_OPENROUTER_URL`, `TH_MODEL`, `TH_PROVIDER`, `TH_REASONING`, `TH_OPENROUTER_KEY` | OpenRouter, `openai/gpt-oss-120b`, `near-ai`, `medium`, its key file | the hunter's model |
| `TH_PROFILE`, `TH_ROOT`, `TH_ELASTIC_ENV`, `TH_NEVER`, `TH_HUNTS`, `TH_RECORDS`, `TH_ATTACK` | as above | the hunter's files |
| `TH_ENVIRONMENT` | `lab` | a hunt's plan is approved automatically only in `lab`; anything else stops it |
| `DET_OPENROUTER_URL`, `DET_MODEL`, `DET_PROVIDER`, `DET_REASONING`, `DET_NEVER` | OpenRouter, `openai/gpt-oss-120b`, `near-ai`, `medium`, none | Detection's rule draft; with no `DET_NEVER` it sends nothing |
| `DET_PROFILE`, `DET_ROOT`, `DET_RECORDS_GIT`, `DET_PUBLIC_SIGMA`, `DET_RULE_REPO` | as above | Detection's files |
| `SECOPS_CORE_REPO` | `~/lab/secops-agent-core` | where the sweep and the scan read the scanner from |

### Less often needed

| Setting | Default | Meaning |
| --- | --- | --- |
| `DFIR_TSHARK`, `DFIR_SURICATA`, `DFIR_SURICATA_RULES` | `tshark`, `suricata`, `/var/lib/suricata/rules/suricata.rules` | the capture tools, and Suricata's rule file |
| `DFIR_VOL` | `vol` | Volatility's program, for memory images; found on the PATH, so run DFIR-Agent with its environment activated, or name the file here |
| `DFIR_RDUMP`, `DFIR_TARGET_QUERY` | `rdump`, `target-query` | dissect's programs, for disk images; found the same way |
| `DFIR_NET_TIMEOUT`, `DFIR_VOL_TIMEOUT`, `DFIR_DISK_TIMEOUT` | 900, 600, 1800 | seconds a capture, a memory or a disk step may take |
| `DFIR_DISK_WINDOW_H` | 2 | hours either side of the incident that the disk's closer reading covers |
| `DFIR_EXPORT` | on | `0`: no Word and PDF copies of a report |
| `DFIR_NO_MARKS` | off | `1`: run without the marks, to measure what they add; not for an investigation |
| `DFIR_BACKEND` | `openai` | the one value there is: an OpenAI-compatible endpoint |
| `TH_ELASTIC_URL` | none | the Elastic address, in place of the key file's |
| `TH_OPERATOR` | `~/.config/threathunter/operator.json` | a file `{"name": "..."}`: who a hunt's lead package is addressed to; "the operator" without it |
| `TH_PARALLEL`, `TH_LOCK_DIR` | 2, `~/.cache/secops` | model requests at once, and the lock files that hold the count |
| `TH_PAST_HUNTS` | `ordinal-scoped` | how earlier hunts are shown to the model; `none` shows none |
| `STUB_PACE_S` | 1.0 | seconds between the sample run's steps |
| `DEMO_ATTACK_FOLLOW_S` | 3600 | how long `demo attack` follows the feed |
| `IL_PROBE_SCRATCH` | `IL_SCRATCH` | the provider check's scratch folder |
| `SECOPS_SPEND_FILE` | `~/.config/secops-agent/spend.json` | the spend windows' file |
| `SECOPS_STATE`, `SECOPS_PUSH_WORDS` | `~/.local/state/secops`, none | the scanner's own state, and the words that accept a flagged push (its pre-push use) |
| `SECOPS_CORE_RELEASE_COMMIT` | the core's tag | the core commit DFIR's sweep reads the scanner from |
| `SECOPS_AGENT_CORE` | `~/lab/secops-agent-core` | where Detection's key tools find the core |
| `CHAINSAW_TAG`, `CHAINSAW_SHA256`, `CHAINSAW_REF`, `SIGMA_REF`, `ATTACK_VER`, `ATTACK_REF`, `ATTACK_SHA256` | the pins in `setup/install-tools.sh` | what the tools installer fetches; a change here is a change to test |
| `PLAYWRIGHT_BROWSERS_PATH` | none | where else the installer looks for the report writer's browser |

`CASE_ROLE`, `DEMO_RUN_DIR` and `DEMO_CHECK_RESULT` are set by the chain
and the console for the programs they start; they are not for you to
set.

Each agent pins the core's version (`0.4.10`) and refuses to start on
another.
