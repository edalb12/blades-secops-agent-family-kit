# Release notes: 1.0.1

The first packaged release of the SecOps-Agent Family, with one fault
of 1.0.0 fixed.

## What 1.0.1 changes

1.0.0 kept two plain files, `kit.env` and `spend.json`, in
`~/.config/secops-agent`. The value scan reads every value in that
folder as a key. So the model's name, set in `kit.env`, became a value
that no report may show. A real run's report names its model on the
cover, and so it was held at its last step: "the report is held: a
check found a value that must not be shown". The sample run did not
show the fault. The tree scan of the kit's own repositories reported
`kit.env` values too.

1.0.1 moves both files to `~/lab/config`. No agent's code, prompt or
check changed, and the components' commits are the same as 1.0.0's.

- `setup/install.sh` places `kit.env` in `~/lab/config` and moves an
  old `kit.env` or `spend.json` there. `demo` reads the new place.
- `spend` keeps its windows in `~/lab/config/spend.json`.
- The pages name the new places and say what the scan counts as a
  value (docs/SECURITY.md, docs/TROUBLESHOOTING.md).

To update an install of 1.0.0: `git pull` in this repository's folder,
then `bash setup/install.sh`. It leaves the repositories, the
environments and your configuration as they are.

Checked on a fresh install and on an install of 1.0.0 updated in
place: the tree scan of each installed repository gives 0 hits, and a
report that names the model set in `kit.env` passes the report scan.

## The release

| Component | Version |
| --- | --- |
| secops-agent-core | 0.4.10 |
| DFIR-Agent | 0.1.0.dev0 |
| ThreatHunter-Agent | unversioned (run from its folder) |
| Detection-Agent | 0.1.0.dev0 |
| IncidentLead-Agent, with the console | 0.1.0.dev0 |
| Triage-Agent | 0.1.0.dev0 |
| Record formats | as pinned in `setup/commits.json` |

The agents' own version numbers were not raised for this release: the
release number is the repository's (`VERSION`).

## How this release was prepared

It was made from the working code of the lab the agents were built in,
by a build that can be run again. The build did these things and nothing
else.

1. **Chose the files.** The code each agent needs to run, its prompts,
   guides, schemas, mappings and knowledge files. Left out: the test
   suites, the evaluation cases and their keys, design notes, the lab's
   recordings, and its attack tooling.
2. **Removed comments and internal notes.** Every comment came out of
   the Python files and the configuration files. Docstrings were kept,
   cut back to what the code does, except the tools' descriptions, which
   a model reads and which were left as they are. A check then compared
   each Python file before and after as a stream of tokens with comments
   and docstrings left out: outside the changes listed below, the two
   are the same, so the code that runs is the code that was tested.
3. **Took the lab out.** Host names, addresses, accounts, a personal
   time zone and repository name, and the sample data the console's
   built-in preview shows were replaced with placeholders or made into
   settings.
4. **Made it installable on its own.** An installer, a tools installer,
   the Elastic setup script, example configuration and these documents
   were written for the release.
5. **Recomputed the pins.** The agents check each other's files and the
   record formats by hash and by commit. Those values were worked out
   again for the released files, and the installer makes each
   component's commit the same way on every machine so they hold.

## What changed in the code

Small, and all of one of these kinds.

- **What a model reads is what was tested.** The prompts, the analyst
  guides and the tool descriptions are byte for byte the tested ones,
  with two exceptions: the example names in one line of DFIR-Agent's
  system prompt and in `elastic_search`'s argument description are
  placeholders; and a few status lines the hunter writes into its record
  or passes to the model lost a reference to a build phase.
- **Fixed values became settings.** `DET_RULE_REPO`,
  `DEMO_DISPLAY_ZONE`, `IL_DFIR_OPENAI_URL`, `IL_DFIR_MODEL`,
  `IL_DFIR_PROVIDER`, `IL_DFIR_REASONING`, `IL_DFIR_KEY_FILE`,
  `IL_SCRATCH`, `IL_CHROMIUM` (docs/CONFIGURATION.md). Each keeps the
  value it had as its default, except the two that were personal: the
  rule repository (now empty) and the display zone (now UTC).
- **Paths.** `spend` and `tree-scan` are read from `~/lab/bin`, and
  Detection-Agent's key tools find the core in `~/lab/secops-agent-core`.
- **Messages were reworded** where they cited an internal note or a
  build step. One parser that read such a message was changed with it.
- **Two scans were given plain names.** The scan of a whole git tree is
  `tree-scan`, and the scan of a finished report is the report scan
  (`watch_run.py --scan`).
- **A missing `ip` command is a failed check.** `demo up` and
  `demo check` say `Console address  no_ip`, where they stopped with a
  Python error.
- **The console's live track can watch without launching anything.**
  When the commands file gives the live track no launcher
  (`"replay": null`), the page says it is watching, and the server
  refuses a launch with a plain reason. The report says that a live
  alert was raised by Elastic on the host's own events.
- **The watcher's configuration** may leave the stored-run paths empty
  when the live DFIR hop is configured.
- **The console's sample run** ends with a one-page PDF that says it is
  a sample, so its report link opens.
- **One export tool lost its evaluation half.** The functions of
  `setup/elastic2chainsaw.py` that cut matching quiet windows for the
  evaluation sets were removed; the export itself is unchanged.
- **The records checker** no longer counts a format as failing when no
  examples folder is there at all (the examples are not shipped).
- **IncidentLead's PDF reader** is one pinned requirement, `pypdf`. The
  larger pinned set it came from served a renderer the code no longer
  uses.
- **The ATT&CK bundle's address names a commit.** Upstream changed the
  20.0 file in place after its release; the agents pin the earlier
  bytes by checksum, so the address in the code and in
  `setup/install-tools.sh` now names the commit that holds them.
- **Data files that held lab data ship empty:** the recorded scenarios,
  the recordings list, the exposure step's allowed devices, the rule
  hand-off's cases, and the value scanner's site-specific masks.
- **The record formats' source** names one repository,
  `secops-agent-records`, at one commit.

New in the release: `setup/install.sh`, `setup/install-tools.sh`,
`tools/spend`, `tools/tree-scan`, `tools/approve_profile.py`, the general
form of `demo/operator-setup.sh` with a third read-only key for the
agents, the hunter's host registry (`tests/cases/windows.yaml`) and
known-good file as templates, `examples/`, and `docs/`.

## What was checked on this release

On a clean Linux machine (Ubuntu 24.04), as a new user, from this
repository alone. The installer, the commits, the imports, the example
configuration, the pins, the console's sample run and DFIR-Agent's hunt
with no model were run on Python 3.12 and again on 3.13; the rest on
3.13.

- the installer runs to the end, twice, and each component's commit is
  the one `setup/commits.json` records;
- every Python file compiles, and every module of every agent imports in
  that agent's environment (the core's result store only where its
  library is installed: the hunter's and Triage's);
- every pin holds on the installed files: the record formats, DFIR's
  wrapper, the records commit, and the hunter's record of its core;
- every command these documents name is there and starts (several
  answer a missing argument with a traceback: docs/LIMITATIONS.md);
- the example configuration loads through the console's and the
  watcher's own checks;
- DFIR-Agent's sweep finds a never-send value in a file and passes a
  clean one; `tree-scan` finds a map value in a repository and passes a
  clean one;
- `approve-profile` approves a profile; a profile changed after approval
  is refused, and so is a run on one classed `real`;
- the core loads the ATT&CK bundle the tools installer fetches, and its
  checksum is the pinned one;
- with the pinned tools in place and no model: DFIR-Agent's hunt of a
  public EVTX sample (Chainsaw with the Sigma rules, the detections'
  events, the ATT&CK lookup) and the hunter's code analytics over the
  same folder;
- the console comes up on the machine's LAN address, and its sample run
  goes from alert to report in the page, read on screen; with no `ip`
  command or no LAN address it says so as a failed check;
- the live track in watch mode picks up an alert (fed from a file),
  waits for quiet, opens the incident and reaches DFIR's step; with no
  spend window open the step is refused, as designed; a launch is
  refused with its reason;
- the Elastic setup script, against a stand-in for Elastic and Kibana:
  three runs (plain, again, `--replay`), every right checked, no
  password or key on the screen, key files at mode 600;
- `setup/install-tools.sh`, run whole as root: the packages, Chainsaw
  2.17.1 (the archive's checksum, and the binary's version), the
  mappings and the Sigma rules at their commits, the ATT&CK bundle at
  its checksum. One step could not be reached from the test machine:
  the download of Suricata's ET Open rules.

### The lab's own tests, on the released code

The test suites are not part of the release (they rest on the lab's
data). They were run once more with the released Python files in place
of the lab's, beside a run on the lab's own code on the same machine,
so that every difference could be traced to a change listed above.

| Component | Result on the released code |
| --- | --- |
| secops-agent-core | 618 of 626 passed. 2 failed: both look for the lab's one entry in a scanner list that ships empty. 5 skipped and 1 known failure, as in the lab. |
| DFIR-Agent | 1,232 of 1,279 passed. 25 failed on the evaluation half that was removed from the export tool, 1 on a shortened docstring; 2 fail on the lab's code on this machine too. 13 skipped and 6 known failures, as in the lab. |
| IncidentLead-Agent, with the console | 733 of 776 passed, with the report rendered by the headless browser and the console bound to a LAN address. 15 failed on something the release changed on purpose (a pin, a path that became a setting, a name, a wording, the field the watch mode adds, an example file that is not shipped); 2 fail on the lab's code on this machine too. 26 skipped: they need the other agents' lab checkouts. |
| ThreatHunter-Agent | 20 of 21 files passed, the live hunt's among them, once the tests' own registry used the release's entry name; the other fails on the lab's code here too. |
| Detection-Agent | 56 of 74 files passed, with MITRE's data given to the rule library from a local file. 16 need the lab's cases, its exclusion list or the records' examples, and fail on the lab's code here too; 2 differ as meant (the replay label, and the setup script importing one rule unless `--replay`). |
| Triage-Agent | 71 of 72 tests in its two main files passed; the other asks for the lab's records pin. |
| The records checker | its 2 files passed. |

Every failure that is not also a failure of the lab's own code on the
same machine traces to a change this document lists.

## What was not checked on this release

- **A live run with a model against a real Elastic.** The chain ran end
  to end many times on the code this release was made from. On the
  released tree it was checked up to the first model call, and past it
  only by the lab's tests above, which use stand-ins for the model and
  for Elastic.

Run it yourself before you rely on it: INSTALL.md, steps 5 to 10, on a
test host.

## Known issues

See docs/LIMITATIONS.md.
