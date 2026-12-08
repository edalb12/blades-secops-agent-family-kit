# Security

Read this before you point the agents at anything.

## What leaves your environment

A model sees log data. When DFIR-Agent investigates a host, the events
it reads (process names and command lines, user and host names,
addresses, file paths) are sent, in part, to the model endpoint you
configure, so the model can reason about them. That endpoint may be a
hosted service. Everything else stays on the machine the kit runs on:
the records, the reports, the recordings.

So the first decision is yours and no code can make it for you: **is
this data allowed to go to that endpoint?** The controls below limit
what goes and stop the mistakes; they do not turn real evidence into
something a hosted service may hold.

## What it connects to

The chain connects to three things and nothing else: Elastic, with a
read-only key, over https checked against your CA; the model endpoint;
and this machine's own console. The report's browser is started with
name resolution turned off and reads the one file the code wrote.

Outside the chain:

- **Detection-Agent's rule library** (pySigma) downloads MITRE's ATT&CK
  data from GitHub and the D3FEND ontology from `d3fend.mitre.org` the
  first time it validates a rule, and keeps them under
  `~/.cache/pysigma`. It sends nothing. With no route there,
  Detection-Agent's commands stop with "Failed to load MITRE ... data".
- **DFIR-Agent's memory tool** (Volatility 3) fetches the Windows
  symbols it does not have from Microsoft's symbol server, by the build
  of the kernel in the image.
- **IP reputation lookups** send addresses from the evidence to
  AbuseIPDB and GreyNoise. They are off unless you set `DFIR_INTEL=1`.
- **The setup script** talks to Elastic and Kibana as you.
- **The installers** download from your distribution's archive, PyPI,
  GitHub (Chainsaw, the Sigma rules, the ATT&CK bundle), Playwright's
  download host (the headless browser) and Suricata's rule source.

## The data class, and why `real` is refused

Every run is of one data class, taken from its approved profile:

- `lab`: a test environment, built for the purpose, whose data is not
  real people's or a real estate's;
- `public`: published datasets;
- `real`: everything else.

As shipped, **a run of class `real` never gets a model client.** The
rule (`core/secops_agent_core/runclass.py`) is that real data may go
only to a model endpoint that is local and whose identity is pinned and
checked, and that check is not built: `local_and_pinned()` answers no
for every endpoint, whatever its address and whatever a configuration
says about it. An endpoint that is not pinned is treated as hosted.

This is deliberate. It means:

- the kit runs today on a lab or on public data, with any endpoint;
- to run it on production telemetry, someone must first decide which
  endpoint is trusted with that data (a model on your own hardware),
  build the check that proves a run is talking to that endpoint and no
  other, and review it. docs/IMPLEMENTING.md says where.

Nothing stops a person from writing `data_class: lab` over production
data and approving it. That is why approval is a named person's act,
recorded with their name and the time, and why the approval is void the
moment the profile changes. Do not do it.

## The controls, in the order a run meets them

1. **The approved profile.** No profile, a changed one, a missing or
   mismatched approval, a changed mapping, or a class that is not on the
   list: the run stops before any source is opened
   (`core/secops_agent_core/profile.py`). The profile and its approval
   must be mode 600.
2. **Sensitive values in the profile.** The profile's own endpoint,
   realms, tenant IDs and host suffixes must each be on the pseudonym
   map or marked as made for the lab, with a reason. Otherwise the run
   is refused.
3. **Read-only access.** Each Elastic key is read-only, and the setup
   script proves it (it asks Elastic what the key may do and fails on
   any right to write). The client refuses any request that is not one
   of four read paths on the profile's own index. The index is the
   profile's: an agent cannot be talked into reading another.
4. **The pseudonym map.** Applied at the one place every Elastic reply
   passes: real names and addresses become stand-ins before anything is
   parsed, stored, shown or sent. A filter is turned back only as it is
   sent to Elastic. DFIR-Agent sends nothing at all without a map.
5. **The fence.** A value read from a log reaches the model delimited,
   length-capped and with control tokens neutralised, so text an
   attacker planted in a command line or a file name is data. Text that
   addresses the analyst or the model ("ignore previous instructions",
   "this host is clean") is reported as a finding.
6. **The never-send guard.** Every model request passes one guard
   (`core/secops_agent_core/model.py`). It refuses the whole request if
   any string in it holds a value on the never-send list or this
   machine's own home folder path. A never-send file that is missing,
   unreadable or empty refuses everything: a guard with no list would
   pass anything. A number is matched on digit boundaries, a value under
   six characters on word boundaries, anything longer anywhere; case is
   ignored.
7. **The budget.** Each run has limits held in code (model calls,
   tokens, wall time, queries, rows), and a live run asks the spend
   window first.
8. **The sweep.** What a run sent and wrote is read again for map and
   never-send values (`agents/dfir/tests/sweep_sent.py`). Every line of
   the console's event stream is swept before it is written; a field
   that hits is dropped and counted, and if the sweep cannot run nothing
   is written at all.
9. **The report scan.** The report's HTML and the PDF's text, metadata
   and streams are scanned against the whole map before the report is
   marked ready. A hit holds it. The scan also counts every value in
   the key folders under `~/.config`, and `~/.openrouter-key`, as a
   key. Keep nothing but keys and addresses there.
10. **A person.** The report is a draft marked for a person to approve.
    Nothing an agent concludes changes anything by itself.

## What the agents cannot do

- Write to Elastic, a host, a rule set, a ticket or a mailbox. There is
  no code path for it. Detection's drafted rule is a record file; it is
  not deployed, enabled or proposed anywhere.
- Contain, isolate, block, disable or delete.
- Read an index outside the profile's.
- Start another agent on a model's say-so.

## Secrets

- Keys are read from their files by path, by the code that uses them,
  and never printed, logged or copied. The setup script passes the
  password and the keys to curl through its standard input, never on a
  command line.
- Key files and the map are mode 600 in folders of mode 700; the map's
  loader refuses a map that others can read.
- The hunter refuses to publish a hunt's record if any of its files
  holds a key's value or a never-send value.

## The console

- It binds one private (RFC 1918) address of the machine and refuses a
  wildcard or a public address.
- Every request must carry the token in the address; the token is
  compared in constant time and kept in a file of mode 600.
- The page is served with a Content-Security-Policy that allows only
  its own one script and one style block, its fonts, and no connection
  to anywhere else.
- It serves the run's events, walk-through and report, and takes two
  actions: launch and reset. On a track with nothing to launch it
  refuses a launch.
- The address is a bearer secret for as long as the token lives. Treat
  it like one: `demo token --new` after showing it on a shared screen.

It is a console for an exercise on a trusted network segment. It has no
user accounts, no TLS and no audit log of who looked. Do not expose it
beyond that.

## What it does not protect against

- A wrong map. A name you did not list is not swapped. Build the map
  from your directory and DNS, not from memory, and scan
  (`tree-scan`) anything you mean to send out.
- A model that is wrong. The checks catch findings that cite nothing and
  verdicts the evidence does not carry; they do not make a conclusion
  true. Read the cited events.
- Logs that are not there. The report lists what was not collected. No
  finding is not the same as nothing happened.
- The model provider. What reaches it is governed by its terms, not by
  this code.

## If something goes wrong

- A run sent something it should not have: stop DFIR-Agent
  (docs/OPERATIONS.md), keep the run's folder, and read its
  `recording.jsonl`: it holds every request body that was sent.
- A key was shown: remove it in Kibana and run the setup script again.
- The console's address was shown: `demo token --new`.
