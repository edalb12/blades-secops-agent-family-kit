# Troubleshooting

Start with the run's own words: the console's red line, `demo check`,
and `watcher.log` in the run's folder (`~/lab/demo-runs[-live]/<run id>/`).

## Installing

**`python3 has no venv module`**: `sudo apt-get install python3-venv`.

**A package fails to build (libpff, volatility)**: run
`sudo bash setup/install-tools.sh` first (it installs the compiler and
Python headers), then `bash setup/install.sh` again.

**"setup/commits.json records ..." beside a component**: the copied
files differ from the release's (an edit, or line endings changed by
git). The agents run. Clone again with `core.autocrlf false` if you did
not mean to change anything.

**The browser did not install**: INSTALL.md, step 2.

## `demo up` and `demo check`

**"Console address" fails**: with `no_ip`, the `ip` command cannot be
run: install it (`sudo apt-get install iproute2`). With `no_lan` ("no LAN
address on the default route's interface"), the machine has no private
IPv4 address (10/8, 172.16/12, 192.168/16) on the interface with the
default route: the console serves on a LAN address only.

**"Never-list sweep" fails**: the sweep could not run. Check, in order:
`~/lab/dfir-agent/.venv/bin/python3` exists; `~/lab/secops-agent-core`
is a git repository with the tag `v0.4.10`
(`git -C ~/lab/secops-agent-core tag`); the map
`~/.config/dfir-agent/pseudonyms.json` exists, is mode 600 and has only
the sections `strings`, `ips`, `geo`, `never`. Run it by hand to see its
own words:
`cd ~/lab/dfir-agent && .venv/bin/python3 -I tests/sweep_sent.py /etc/hostname`

**"Config paths" fails**: it names the file and the field whose path is
not there. A key file that is missing means the setup script has not
run.

**"Elastic reachable" fails**: the watcher's key file, the CA file it
names, the address. `curl --cacert CA https://name:9200` from this
machine must answer. A certificate is for a name: use the name, not the
IP.

**"Report writer ready" fails**: `paths.chromium` in
`~/lab/config/commands.json` and `IL_CHROMIUM` in
`~/lab/config/kit.env` must name Chromium's headless shell.

**"Model provider" fails or warns "limiting"**: the endpoint, the model
name and the key in `kit.env` and `~/.openrouter-key`; or the provider
is rate-limiting, and a run would wait.

**No address printed, "Not started: a check failed"**: fix the FAIL
lines above it. `demo check` alone shows them without starting anything.

## During a run

**The console says watching and nothing happens**: the rule has not
raised an alert on the watched host. In Kibana, check the rule is
enabled and look at its last runs; check the alert's `host.name` is the
intake's `host` (lower case). An alert on another host is not taken.

**"A step failed: investigation. DFIR's step gave no reply"**: the
console's headline whenever DFIR's step did not answer. The reason is in
the feed (`agent-feed --track live`) and in the run's `events.jsonl`, on
the `hop` line for `dfir`. The entries below are those reasons.

**"Live run not started: no spend window for dfir-agent."**: open one
(`spend --set dfir 5.00 --until ...`), then `demo reset --track live`.

**"no approved profile ... the profile changed since it was approved"**:
`approve-profile NAME --by "Your Name"`.

**"a real-data run is refused"**: the profile's class is `real`.
docs/SECURITY.md.

**"no pseudonym map ... nothing is sent without it"**: the map is
missing or has no pair in `strings` or `ips`.

**"the model is hosted and these profile values are not on the
pseudonym map nor marked lab-made"**: add the profile's endpoint (or the
value named) to the map, or mark it `lab_made` with a reason, and
approve again.

**"DFIR-Agent is stopped"**: the stop file exists; it says why. Remove
`~/.local/state/dfir-agent/STOP` when the reason is dealt with.

**DFIR's step gave no reply and the feed names no reason above**: read
DFIR's own run: `ls -t ~/cases | head -1`, then its `agent-log.jsonl`
(the last lines) and `model-log.jsonl`. Common causes: Elastic held no
events for the host in the window (is the host name right, and are its
logs arriving?); the model endpoint failed or timed out; Chainsaw, the
Sigma rules or the ATT&CK bundle are not installed
(`setup/install-tools.sh`).

**"the model's provider is limiting requests"**: the provider returned
HTTP 429 for too long. Wait, or use another provider or endpoint.

**"the report is held: a check found a value that must not be shown"**:
the report scan found one of three things in the report: a map value, a
never-send value, or a value from a file in a key folder. The run's
folder has the report; `python3 -I demo/watch_run.py --scan RUN/incident/run`
(from `~/lab/incidentlead-agent`, with its Python) prints which layer.
Usually a real name that is missing from the map: add it, and run again.

The scan reads every value in `~/.config/dfir-agent`,
`~/.config/detection-agent`, `~/.config/threathunter`,
`~/.config/triage-agent` and `~/.config/secops-agent` as a key, the
Elastic address among them. So keep only keys there. A plain settings
file in one of those folders turns each of its values into something no
report may show: 1.0.0 kept `kit.env` there, and a report that named its
model was held. `setup/install.sh` moves it to `~/lab/config`
(docs/RELEASE-NOTES.md).

**The hunt says a host "sent no events"**: that host has no events in
the window in Elastic, so nothing could be searched there. It is listed
as not covered, not as clean.

**DFIR-Agent on a memory or disk image stops with "No such file or
directory: 'vol'", or says a disk step is unavailable**: its memory and
disk programs are in its own environment. Activate it first
(`. ~/lab/dfir-agent/.venv/bin/activate`), as docs/agents/dfir.md shows.

**Detection-Agent stops with "Failed to load MITRE ... data"**: its rule
library downloads MITRE's ATT&CK and D3FEND data the first time it
validates a rule (docs/SECURITY.md, "What it connects to"). Let it reach
`github.com` and `d3fend.mitre.org` once; the data is then kept under
`~/.cache/pysigma`.

## After a change of your own

**"refused (core-not-pinned)"**, **"needs secops-agent-core 0.4.10"**:
an agent's environment has another core. Reinstall the pinned wheel.

**"... off its pin"**, **"the checker changed"**: a pinned file changed.
docs/IMPLEMENTING.md, "The pins".

**"the approval does not hold: a mapping changed since the approval"**:
approve the profiles again.

## Getting more detail

- `~/lab/demo-runs-live/<run id>/watcher.log`: the watcher.
- `~/lab/demo-runs-live/<run id>/events.jsonl`: everything the console
  showed.
- `~/cases/<case>/agent-log.jsonl`: every step DFIR took.
- `~/.local/state/incidentlead-demo-live/server.log`: the console's
  server.
- `agent-feed --track live --checks`: the same events, as they come.
