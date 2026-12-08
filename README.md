# SecOps-Agent Family

A family of security-operations agents that takes an alert from Elastic
Security, investigates it, hunts for its indicators across the other
hosts, and writes a post-incident report with every finding tied to the
log events behind it. A person reads the report and decides what to do.
The agents read; they never contain, block, deploy or change anything.

| Agent | What it does |
| --- | --- |
| **DFIR-Agent** | Investigates one host or one case and writes a verdict with cited findings. Reads Windows event logs (from Elastic, or EVTX files), memory images, disk images, packet captures, mail stores, and Defender, Entra, Okta and CloudTrail exports. |
| **ThreatHunter-Agent** | Runs a hypothesis-driven hunt over Elastic through a nine-step loop, or searches every monitored host for the indicators DFIR found. Every claim cites a query and an event. |
| **Detection-Agent** | Validates and converts Sigma rules for Elastic, runs them on fire and quiet cases, backtests them, and drafts a new rule from a finding. Nothing leaves its gate untested, and it never deploys. |
| **IncidentLead-Agent** | Runs the others as a chain from one alert, keeps the incident's append-only record, and writes the post-incident report. It also holds the attack-path and exposure steps. |
| **Triage-Agent** | A first slice: one alert in, a verdict with evidence out, with a strict budget. |
| **secops-agent-core** | What they share: the read-only Elastic client, the model client and its guards, the environment profile and its gate, the pseudonym map, the evidence readers, ATT&CK validation, and the value scanner. |

A small web console shows a run as it happens, and a terminal feed shows
each agent's steps.

## What a run looks like

1. An Elastic Security rule raises an alert on a monitored Windows host.
2. IncidentLead's watcher picks it up, waits for the alerts to go quiet,
   opens an incident record and asks DFIR-Agent to investigate.
3. DFIR-Agent reads that host's events for the alert's window from
   Elastic, hunts them with the public Sigma rules, follows leads with
   its own tools, and writes a verdict (compromise, attempted,
   suspicious, or no evidence) with findings, each naming its evidence.
4. If something was found, ThreatHunter-Agent searches the other
   monitored hosts for DFIR's indicators.
5. IncidentLead writes the post-incident report (HTML and PDF): the
   verdict, the findings with links to the documents in Elastic, the
   ATT&CK techniques, what the logs could not show, and the next steps.
6. The report is scanned for values that must never be shown before
   anyone can open it.

Code runs the chain. A model never chooses the next step, never writes
a record's fields other than its own findings, and is never shown a
value on the never-send list.

## What is here

    core/                  secops-agent-core
    agents/dfir/           DFIR-Agent
    agents/threathunter/   ThreatHunter-Agent
    agents/detection/      Detection-Agent
    agents/incidentlead/   IncidentLead-Agent, with the console
    agents/triage/         Triage-Agent
    records/               the record formats and their checker
    setup/                 the installers
    tools/                 spend, tree-scan, approve-profile, agent-feed
    examples/              configuration to start from
    docs/                  how it works, how to run it, how to adopt it

## Start here

1. [INSTALL.md](INSTALL.md): install it and bring up the console.
2. [docs/OPERATIONS.md](docs/OPERATIONS.md): run it, day to day.
3. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how it works.
4. [docs/SECURITY.md](docs/SECURITY.md): what protects your data, and
   what it will refuse to do. Read this before pointing it at anything.
5. [docs/IMPLEMENTING.md](docs/IMPLEMENTING.md): adopting it in your own
   environment, and maintaining it.
6. [docs/CONFIGURATION.md](docs/CONFIGURATION.md): every file, setting
   and path.
7. [docs/agents/](docs/agents/): each agent's capabilities and commands.
8. [docs/RECORDS.md](docs/RECORDS.md): the records, the run folder and
   the event stream.
9. [docs/LIMITATIONS.md](docs/LIMITATIONS.md) and
   [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).
10. [docs/GLOSSARY.md](docs/GLOSSARY.md): the words used here.
11. [docs/RELEASE-NOTES.md](docs/RELEASE-NOTES.md): how this release was
    prepared, what was checked on it and what was not.

## What to know before you rely on it

- It was built and proven in a lab: a small Windows range shipping
  Sysmon and Windows logs to Elastic through Elastic Agent, with attacks
  run against it on purpose. It has not run in production.
- As shipped it runs on data classed `lab` or `public` only. A profile
  classed `real` is refused before anything starts, because no model
  endpoint can yet be shown to be local. See docs/SECURITY.md.
- A report is a draft for a person. The agents can be wrong, and the
  report says what they could not check.
- The evaluation sets the agents were scored on, the lab's attack
  tooling and its recorded scenarios are not part of this release.
  docs/LIMITATIONS.md lists what that means.

## Requirements

Linux (Debian or Ubuntu, x86_64), Python 3.12 or later, git, an Elastic
Stack 8 with Elastic Security and Windows hosts enrolled with Elastic
Agent (the System and Windows integrations, with Sysmon), and an
OpenAI-compatible chat completions endpoint for the model.

## Third-party material

- `agents/detection/demo/sigma/`: three rules from the SigmaHQ rule
  repository, under the Detection Rule License 1.1. Each file names its
  authors.
- The fonts Inter and Space Grotesk, in the console and the report,
  under the SIL Open Font License 1.1. The licence texts are beside the
  font files.
- `setup/install-tools.sh` downloads Chainsaw, the Sigma rules and the
  MITRE ATT&CK data from their own sources. None of them is in this
  repository, and each comes under its own terms.

No licence has been chosen for this repository itself yet.
