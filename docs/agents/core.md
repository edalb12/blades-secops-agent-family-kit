# secops-agent-core

What the agents share. Each installs it as a package, pinned to one
version, and refuses to start on another.

| Module | What |
| --- | --- |
| `profile.py`, `runclass.py`, `loader.py` | the environment profile, its approval, and the gate on a run's data class |
| `elastic.py` | the Elastic client: read paths only, bounded, logged, with the pseudonym map applied to every reply; tested query templates; coverage checks |
| `model.py` | the model client: an OpenAI-compatible chat completions endpoint, one request per call; logged, recorded, guarded; retries, deadlines, a per-run budget |
| `guard.py` | the fence around evidence shown to a model, and the test for text aimed at an analyst or a model |
| `pseudonym.py` | the pseudonym map |
| `tape.py` | recording and replay of model and Elastic exchanges |
| `store.py` | the query log and result store (DuckDB, Parquet); needs the `store` extra |
| `verify.py`, `citations.py`, `claims.py` | re-opening what a claim cites and checking its quote |
| `attack.py` | ATT&CK technique IDs against one pinned bundle: current, revoked (replaced by its successor), deprecated, unknown |
| `readers/` | evidence readers yielding one event shape: Windows logs (EVTX through Chainsaw, or JSONL), network captures, Defender, Entra, Okta, CloudTrail; a cross-source timeline |
| `rows.py`, `cuts.py` | rows a tool shows a model: values kept apart from the words code adds |
| `mappings/` | field mappings as data: `windows-on-elastic.yml` and the data needs a hunt or a rule may ask for (`needs.yml`) |
| `event/` | a newer canonical event shape; not yet what the readers yield |
| `cases/` | what an agent under test may read of a case; label checks |
| `schemas/` | the profile's and the mappings' schemas |

## The scanner

`tools/prepush`: the value scanner. It reads the pseudonym map and
never-send list and looks for any of their values, in several encodings,
in what it is given. Two uses here: DFIR's sweep (`tests/sweep_sent.py`)
loads it from the core's tagged commit, and `tree-scan` runs its tree
scan over a git repository at a commit:

    tree-scan FOLDER@REF

`tools/prepush_masks/` holds what is never a hit: published field names
(ECS and the Elastic integrations', built by `build_published.py`), and
contexts you accept by name (`contexts.json`; none is in force as
shipped). It can also scan a push before it leaves (`tools/prepush REPO
--to main`); that use is not set up by the installer.

## Changing the core

docs/IMPLEMENTING.md, "The pins".
