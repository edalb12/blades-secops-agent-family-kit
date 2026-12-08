# Record formats

Each file here is the JSON Schema for one record format, named
`<format with / as ->.schema.json`. `ci/check_records.py` checks a record
against the format it names: first its shape (the schema), then its
meaning (the rules below, which JSON Schema cannot say).

| Format | What it records | Written by |
| --- | --- | --- |
| `secops-request/1` | one hand-off from one agent to another: an ID, a question from a fixed template, evidence by reference, `as_of`, `body_sha256` | IncidentLead's runner |
| `secops-reply/1` | one agent's reply to one request: the envelope, with a body in the agent's own format | every agent |
| `secops-incident/1` to `/4` | an incident's append-only, hash-chained record | IncidentLead |
| `secops-dfir-report/1`, `/2` | DFIR's report on one case: the body of its reply to `deep_dive` | DFIR |
| `secops-hunt-record/1`, `/2` | a hunt's record: the body of the hunter's reply to `hunt` | ThreatHunter |
| `secops-hunt-query/1` | each line of a hunt's `queries.jsonl` | ThreatHunter |
| `secops-verdict/1` | Triage's verdict on one alert: the body of its reply to `investigate` | Triage |
| `secops-rule-draft/1` | Detection's drafted rule as a record: rule text, the package by hash, the gate step by step, the backtest | Detection |
| `secops-attack-path/1` | the observed path and the possible reach | IncidentLead |
| `secops-directory/1` | a directory snapshot, by an attribute allowlist | IncidentLead |
| `secops-exposure/1` | known vulnerabilities ranked by the attack path | IncidentLead |

A newer version of a format is the older one plus the additions its
description names; the older one is unchanged, so a record that names
`/1` is still checked as `/1`.

## What the checker adds to the schemas

- `secops-request/1`: `body_sha256` is recomputed. The body is the record
  as canonical JSON (keys sorted, separators `,` and `:`, UTF-8) without
  `body_sha256`, `status`, `status_at` and `reply`, so a question or a
  due time changed after it was sent fails, while status and reply move
  on. Its `reply` is always a `secops-reply/1` envelope.
- `secops-reply/1`: `as_of` is not after `created`. An embedded body is at
  most 1 MiB of canonical JSON, passes its `body_format`'s schema and
  meaning, and names no other format. Over 1 MiB the body is a file in
  the run's folder and `body` is exactly `{format, path, sha256, size}`;
  the runner re-checks the file's real length and hash. A `not_covered`
  reply's body has a non-empty `not_covered` list and an `ok` reply's has
  none. `body` and `body_format` are present exactly for `ok` and
  `not_covered`; `reason` is null exactly for `ok`. A reply capped by its
  budget is `refused`, `budget`, with no body. For a reply beside its
  request: the request's ID, body hash, `to`, incident and `as_of` agree,
  the request's `reply` names the reply file's hash, and the request's
  `kind` gives the `body_format`.
- `secops-incident/1` to `/4`: `seq` runs 1..n with no gap, and each
  `prev_sha256` is the previous entry's hash (64 zeros for the first), so
  a rewritten entry breaks the chain. `supersedes` names an earlier
  entry. An entry's optional `host` is filled by code from one of the
  entry's own event references, never by a model. `/2` adds the hop
  reason `window_unknown` (no `as_of` source, so no request was filed);
  `/3` adds `not_wired` (a hop the configuration does not run); `/4`
  adds `verdict_benign` (a hand-off the runner holds because DFIR's
  verdict was benign). Each of the three always has a null request and
  state `not_run`, and a null request is only ever one of them.
- `secops-dfir-report/1`, `/2`: the `id` is the hash of `[case.name,
  as_of, verdict, finding numbers]`; finding numbers run 1..n; a
  `compromise` has a finding; an `ok` reply's `problems` is empty. A
  finding's cite is `{kind: "text", ref, resolved}`: `ref` is the
  report's Evidence cell, the agent's own words; `resolved` is set by
  code, true when a time or a unique token in the cell is found in that
  run's tool output. It says the words match something the run read. It
  does not say the cell is true, and a cite with `resolved: false` must
  be shown as unresolved, never as evidence. `/2` adds confidence
  `unstated`, the agent's own row number as `agent_n`, and
  `run.provider`.
- `secops-hunt-record/2`: `not_covered` is non-empty exactly when `state`
  is `gap` and `verdict.kind` is `visibility_gap`. A hunt that stopped at
  its data check replies `not_covered`, reason `source_missing`, with a
  `/2` body.
- `secops-verdict/1`: the `id` is the hash of `[alert_id, as_of, verdict,
  deciding_evidence]`; `alert_id` is `alert_ref`'s; a known-good evidence
  item and `benign_explanation` name the same entry. A close is
  recommended exactly for `expected` or `benign`, with a named
  explanation. `not_covered` is only for a source Triage needed and
  could not read.
- `secops-rule-draft/1`: `rule_text`'s sha256 is the package's
  `rule_sha256`; the gate names its six steps once each and is `passed`
  exactly when every step passed; the twin window's start is before its
  end.
- `secops-attack-path/1`: an edge's state is in its ID (`observed:N`,
  `possible:N`); only `observed:` IDs may be in `path` and only
  `possible:` IDs in `reachable`; each ID names an edge in that state;
  the counts agree with the edges.
- `secops-exposure/1`: ranks run 1..n in list order, and a path state
  never ranks above a better one; each host's count and path state agree
  with its findings; `not_covered` is exactly the hosts not covered, so a
  host outside the tenant never reads as clean.

`as_of` everywhere: a reply is not staler than its request (its `as_of`
is not before the request's) and cannot know the future (its `as_of` is
not after its `created`).
