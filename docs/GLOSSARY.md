# Glossary

**agent feed** `agent-feed`: a terminal view of a run's events.

**approval** The file beside a profile that pins it: its hash, its
mappings' digests, who approved it and when. No approval, no run.

**as_of** The time a record's evidence is as of. A reply is never
staler than its request and never from the future.

**chain** The agents run in order from one alert: DFIR, the hunt, then
the path, exposure and rule hops. Code walks it.

**console** The web page that shows a run, and the `demo` command.

**core** `secops-agent-core`: the library every agent installs.

**data class** `lab`, `public` or `real`. From the profile. `real` is
refused as shipped.

**demo** The console's command. The name is from its first use; it is
the way to run the chain.

**fence** How a value from a log is shown to a model: delimited, capped,
neutralised. Evidence is data.

**gate** Two things by that name: the watcher's gate, which decides when
a burst of alerts has gone quiet; and Detection's gate, the tests a rule
must pass.

**hop** One step of the chain: one request to one agent and its reply.

**intake** The watcher's reading of an alert into a record.

**kept alert** An alert left in Elastic by an earlier replay, which a
later run starts from. The code's "plan B".

**lab** A test environment whose data may be shown to a model; also the
install's folder, `~/lab`, and the data class of that name.

**live track** `--track live`: real alerts on real logs, agents run now.

**map** The pseudonym map: real names and addresses, and their stand-ins.

**mark** A note code attaches to an event row that matters (a program
run from a user-writable folder, an encoded command), with what a report
must name for it. Made by code from the record, never from text.

**never-send list** The map's `never` section. A request that holds one
of its values is refused; a report that shows one is held.

**operator** The person who runs the kit: owns the keys, approves the
profiles, opens the spend windows, reads the reports.

**PIR** The post-incident report: `pir.html`, `pir.pdf`.

**plan A, B, C** How a run gets its first alert: a new alert (A), a kept
alert (B), a recorded request with no Elastic (C).

**profile** The file that says what environment an agent reads: the
index, the mapping, the data class.

**recorded track** The default track: a recorded scenario replayed into
Elastic. As shipped, the sample run.

**recording, tape** A run's stored model exchanges and Elastic reads,
from which it can be replayed with no model and no key.

**replay** Two things: copying a recorded scenario's events into a
fresh index so a rule fires on them; and running an agent again from
its recording.

**report scan** The scan of a finished report's four layers (its HTML;
the PDF's text, metadata and streams) against the map, the never-send
list and the values in the key folders, before the report is marked
ready.

**spend window** An amount and an end time, set with `spend`. A live run
asks it first.

**stop file** `~/.local/state/dfir-agent/STOP`. While it exists DFIR-Agent
runs nothing.

**sweep** Reading what a run sent or wrote for map and never-send
values: `agents/dfir/tests/sweep_sent.py`.

**tree scan** The scan of a whole git tree against the map, the
never-send list and the values in the key folders: `tree-scan`, the
core's `tools/prepush --tree`.

**twin** A window of ordinary activity that looks like an attack's, used
to test that a rule or an agent stays quiet on it.

**walk-through** `walk.json`: the run step by step, for the console.

**watcher** The program that waits for the rule's alert and runs the
chain on it.
