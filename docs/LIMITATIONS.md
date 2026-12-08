# Limitations

Said plainly, so nobody finds them the hard way.

## What it has and has not been proven on

- Proven in one lab: a few Windows workstations and a small domain
  range, Elastic 8 with Elastic Agent, Sysmon and the Windows
  integrations.
  Attacks were run on purpose (MITRE Caldera operations, Atomic Red Team
  tests) and benign look-alikes beside them.
- The live chain (alert, DFIR from Elastic, the indicator hunt, the
  report) ran end to end there many times, on one rule and one host.
- This release was prepared from that code: comments and internal notes
  removed, the lab's names and data taken out, a few fixed paths and
  wordings made general, and the installer and setup written. The code
  that does the work is unchanged; docs/RELEASE-NOTES.md lists what was
  checked on the release itself and what was not.
- It has not run in production, on Linux or macOS endpoint telemetry
  from Elastic, or at the scale of a real estate.

## What is not in this release

- **The evaluation sets.** The cases, answer keys and scorers the agents
  were measured on. You start without a regression suite
  (docs/IMPLEMENTING.md, "Testing a change").
- **Recorded scenarios.** The recorded track's scenarios are lab
  recordings. The replay code is here (`detection_agent/demo_replay.py`,
  `demo_launch.py`), and `demo/scenarios.json` is empty. A scenario of
  your own needs: the events of a window (an EVTX folder, or a JSONL
  export made with DFIR's `setup/elastic2chainsaw.py`), a rule file for
  it (`demo_replay rule --scenario ID --write`), a recorded DFIR run,
  and optionally a recorded hunt and rule draft, each named in the watch
  configuration. This path is not documented step by step.
- **Attack tooling.** Nothing here launches anything. The console's
  live track watches; `tracks.live.replay` in the commands file is where
  a launcher of your own would go.
- **Microsoft 365 and Okta case builders.** The readers for Defender,
  Entra, Okta and CloudTrail exports are here; the scripts that pulled
  and pseudonymised a tenant's data are not.

## By design

- **`real` data is refused** until a local, pinned model endpoint can be
  proven (docs/SECURITY.md).
- **One alert per watch.** The watcher takes the first alert of one rule
  on one host, runs once and idles. It waits at most an hour.
- **Windows.** The Elastic path reads Windows event logs. DFIR-Agent's
  evidence-folder mode reads more (memory, disk, captures, cloud
  exports); the chain does not use it.
- **A two-hour window.** DFIR's Elastic export refuses a longer one.
- **No action.** Nothing is contained, blocked or deployed.

## Built, but not in the chain

- **The rule hand-off.** Detection-Agent can draft a rule from a finding
  and run it through its gate (`rule_hop_run record`). It needs a fire
  case and a quiet case for the finding and windows of ordinary activity
  to stay quiet on, which you make from your own logs. On the live track
  the hop is not run.
- **The attack path and the exposure step.** First slices in
  IncidentLead (`incidentlead/path`, `incidentlead/exposure`): a
  directory snapshot by an attribute allowlist, logon edges from events,
  and Defender's vulnerability findings ranked by the path. Run by hand;
  the chain says "not run" for both.
- **Triage-Agent.** A first slice: one playbook (credential access) and
  a generic path, with no skeptic step, so it closes an alert as benign
  only on an exact known-good match. It is not in the chain.
- **The hunter's detection drafts.** A hunt can draft a Sigma rule; it
  is marked "not backtested, not promoted" and nothing takes it further.
- **The canonical event.** `core/secops_agent_core/event/` is a newer
  event shape with a mapping for Elastic; the readers still yield the
  older one.

## Known rough edges

- The names. `demo`, `demo-replay-*`, `incidentlead-demo-*` formats and
  `~/lab` are from its first use and are fixed in code and records.
- Fixed paths. The layout under the home folder is in the code
  (docs/CONFIGURATION.md lists each).
- The console needs the `ip` command and a private IPv4 address.
- Several of Detection-Agent's commands, and DFIR-Agent's
  `elastic_docs`, take their arguments by position and answer a missing
  or unknown one with a Python traceback, not a usage line
  (docs/agents/ has each command's arguments).
- The report writer needs Chromium's headless shell, not a full browser.
- A hop's model settings: the chain passes DFIR's from `kit.env`; the
  hunter's and Detection's are read from their own settings and are not
  passed through the chain (the live hunt calls no model).
- Costs are estimated before a run and reported after it; nothing
  meters a run while it goes beyond its own budget in code.
- The pseudonym map replaces a mapped address wherever its digits
  appear, also inside a longer address (`203.0.113.24` inside
  `203.0.113.240`). It errs towards hiding and the answer is put back
  the same way, but for the longer address the model sees one that does
  not exist.
- English only: prompts, reports, the console.
