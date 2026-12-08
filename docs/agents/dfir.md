# DFIR-Agent

Case evidence in, a verdict with cited findings out.

A model works through the evidence with a fixed set of tools; code runs
the tools, marks the events that matter, checks the model's draft
against what the tools showed, and writes the report. The model never
sees raw files: it sees what the tools return, fenced.

## Two ways to run it

### From Elastic (what the chain uses)

    cd ~/lab/dfir-agent
    .venv/bin/python3 -I -m elastic_run --host H --from T0 --to T1 CASE
    .venv/bin/python3 -I -m elastic_run --host H --alert-time T [--before M] [--after M] CASE
    .venv/bin/python3 -I -m elastic_run ... --replay RECORDING CASE

One host, one window of at most two hours, times in UTC
(`2026-12-08T03:40:00Z`). `--window-field event.ingested` puts the
window on when Elastic received the events rather than the events' own
time. The run is given the host, the window and a read-only key, and
nothing else; afterwards it proves from its own record that it read
Elastic and nothing else. `--replay` runs it again from a recording:
no model, and it stops on any request the recording does not hold.

### From a folder of evidence

    . .venv/bin/activate
    python3 agent/triage.py EVIDENCE_FOLDER CASE

Activate the environment for this way of running. The memory and disk
tools are programs in it (`vol`, `target-query`, `rdump`), found on the
PATH; or name each with `DFIR_VOL`, `DFIR_TARGET_QUERY`, `DFIR_RDUMP`.

What it reads, by what is in the folder:

| Evidence | Read with |
| --- | --- |
| Windows event logs: `.evtx`, or JSONL in Chainsaw's shape | Chainsaw and the Sigma rules; its own summaries of sign-ins, PowerShell, services, tasks, WMI, WinRM, shares |
| a memory image | Volatility 3: processes, network, injected code, command lines |
| a disk image (the formats dissect opens: E01, raw, VMDK and others) | dissect: execution traces (Amcache, Prefetch), persistence, accounts (SAM), the USN journal (renames, wipes, the recycle bin, bulk changes), user activity (searches, shellbags, USB, SRUM), mail stores |
| packet captures | tshark and Suricata: flows, DNS, TLS names, files over HTTP, form posts, text typed on a connection |
| Defender for Endpoint, Entra, Okta, CloudTrail exports | its readers in the core |
| a Velociraptor collection | the same readers, on what it collected |

Converters for logs in other shapes are in `setup/`:
`elastic2chainsaw.py` (an Elastic window to JSONL, also used by the
Elastic run), `otrf2chainsaw.py` (OTRF/Mordor datasets),
`xml2chainsaw.py` (Windows event XML).

## The tools the model may call

Fifteen. A run is offered only the ones its evidence has a use for (the
table `SOURCES` in `agent/triage.py`):

| When the run has | It is offered |
| --- | --- |
| anything at all | `attack_lookup` |
| logs that are hunted (Windows, CloudTrail, Okta, Entra) | `chainsaw_hunt`, `get_detections` |
| Windows event logs | `auth_summary`, `decode_powershell` |
| a live Elastic window | `elastic_search` |
| a memory image | `memory_triage` |
| a disk image | `disk_triage` |
| packet captures | `network_triage` |
| Defender, Entra, Okta or CloudTrail exports | `mde_summary`, `entra_summary`, `okta_summary`, `cloudtrail_summary` |
| two sources or more | `correlate` |
| `DFIR_INTEL=1` | `ip_reputation` (it sends addresses to AbuseIPDB and GreyNoise) |

Each tool is a function of that name in `agent/triage.py`, and its
docstring is what the model is told about it. The analyst's guidance is
in `analyst-guide/`: the system prompt and a guide per evidence kind.

## What code does around the model

- **Marks.** Code reads every event and marks the ones a report must
  account for: a program run from a user-writable folder, an encoded or
  hidden command, a credential read from LSASS, a new service or task
  pointing somewhere odd, remote execution, replication by a non-machine
  account, and more (one module per behaviour in `agent/`).
- **Second looks.** Marked events the draft leaves out are sent back to
  the model, twice at most, as rows to add.
- **Downgrades.** A verdict of compromise that no mark supports is
  lowered to suspicious. A command that ran is not a change that
  happened: an account-creation command with no matching account event
  is reported as not made.
- **Technique IDs.** Checked against the pinned ATT&CK bundle; a
  revoked ID is replaced by its successor, an unknown one is dropped.
- **Indicators.** Kept only when the report's findings name them and a
  tool's output shows them (`iocs.json`, `iocs.csv`).

## What it writes

In `~/cases/CASE/`: `report.md` (the verdict, findings with evidence,
a timeline, gaps, next steps), `agent-log.jsonl`, `model-log.jsonl`,
`recording.jsonl`, `iocs.json`, and for an Elastic run `gaps.json`,
`docs.json` and `case-window.json`. docs/RECORDS.md describes each.

The verdict is one of: **Compromise found**; **Attack attempted, no
compromise**; **Suspicious, not confirmed**; **No evidence of malicious
activity**.

## Other commands

    .venv/bin/python3 -I -m dfir_wrap REQUEST.json REPLY.json --elastic-run RUN_DIR
                                   the reply record for a request, from an Elastic run
    .venv/bin/python3 -I -m dfir_wrap REQUEST.json REPLY.json [--cases DIR] [--lab DIR]
                                   the same, from a case's latest stored run
    .venv/bin/python3 -I -m dfir_index CASE [--lab DIR]
                                   the evidence index a request refers to
    .venv/bin/python3 -I -m elastic_only RUN_DIR
                                   is this run Elastic-only? (exit 0 yes)
    .venv/bin/python3 -I -m elastic_docs RUN_DIR
                                   each finding's documents in Elastic
    .venv/bin/python3 agent/export.py ~/cases/CASE
                                   Word and PDF copies of a report (pandoc, LibreOffice)
    .venv/bin/python3 -I agent/llm.py stop --set "reason"
                                   stop DFIR-Agent until the stop file is removed
    .venv/bin/python3 -I tests/sweep_sent.py FILE_OR_FOLDER
                                   sweep files for map and never-send values

`dfir_wrap` prints the reply's status and reason, and nothing of its
content:

- `ok`, or `not_covered source_missing` when the run says a log channel
  it needed was not collected;
- `refused` with `bad_request`, `not_in_scope` (a case it does not
  know) or `rule_refused` (the stop file is set, or a map or never-send
  value would have been in the reply);
- `error source_missing`: no evidence index, a changed hash, or no run;
- `error internal`: no report, no verdict, or a reply that cannot be
  built. The reason goes to stderr in plain words, with no value.

It needs `~/lab/dfir-agent` to be the git repository the installer made:
the reply names the core that was pinned at the run's commit.

## Settings

`DFIR_OPENAI_URL`, `DFIR_MODEL`, `DFIR_PROVIDER`, `DFIR_REASONING`,
`DFIR_KEY_FILE`, `DFIR_PROFILE`; see docs/CONFIGURATION.md. Its Elastic
key is `~/.config/dfir-agent/elastic.env`.

## Limits

- The Elastic path reads Windows event logs from one host.
- Memory and disk triage take minutes to hours on large images, and
  Volatility needs symbols for the image's build (`DFIR_VOL_SYMBOLS`).
- It reports what the evidence shows. Where a log source is missing it
  says so in `gaps.json` and the report; it does not infer.
