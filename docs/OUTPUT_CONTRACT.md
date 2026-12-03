# Output contract (0.x)

What a program that drives `imaplane` (a script, a panel) may rely on, and what it must not. The tool is a 0.x
technical preview: this document says which parts are meant to stay stable and which may change.

## Exit codes (stable)

| Code | Meaning |
| --- | --- |
| `0` | `migrate`/`verify`: the run is complete (every planned message confirmed, nothing uncertain, held, skipped or interrupted). `inspect` and `migrate --dry-run`: finished. |
| `2` | Work remains or needs a person: incomplete, interrupted, uncertain, mismatching or held. Also every successful `recover`, `resolve`, `skip`, `unskip` and every `status`. |
| `1` | The command could not do its job: bad arguments or configuration, storage, authentication, transport. The journal is intact. |

A driver should treat **only `0` from `migrate` or `verify` as "complete"**, and should not infer completeness from the
absence of an error. Exit `2` from `status` is normal.

## JSON reports (`--json`)

`migrate`, `verify`, `recover`, `resolve`, `skip` and `unskip` print one JSON report on standard output. Diagnostics and
warnings go to standard error; credentials never appear in either.

Top-level fields: `report_version` (currently `1`), `observed_at`, `scope` (a sentence saying what the run did and did
not establish), `complete`, `interrupted`, `halt_reason`, `entries`, and, when they apply, `warnings`, `verification`,
`history_check`, `discovery`, `added_folders`.

Rules that hold across 0.x:

- `complete` is the single yes/no answer, and it agrees with exit code `0`.
- Fields are only **added**, never renamed or given a different meaning, without bumping `report_version`. Ignore
  fields you do not know.
- An `entries[].result` you do not recognise must be treated as **not complete**. Known values include `confirmed`,
  `drift` (flags only; content intact), `uncertain`, `held`, `blocked_by_uncertain`, `skipped_by_operator`, `missing`,
  `mismatch`, `failed`, `rejected`, plus the transfer states `planned` and `accepted`.
- `verification.exact_for_every_message` is `true` only when the run is complete and every message was proven by a full
  SHA-256 read-back in this run. A complete default `--incremental` run can have it `false`. Do not present a message
  count as "verified" unless this is `true` or you quote `fully_verified_this_run`.
- `verification.operator_skipped` counts messages deliberately not migrated; they keep the job incomplete.
- Counts are the tool's own; do not recompute them from `entries` and relabel them.

## `status --json`

Reads the journal only (no IMAP connection) and exits `2`. Fields: `report_version`, `scope`, `planned`, `uncertain`,
`accepted`, `confirmed`, `skipped`, `held` (a subset of `planned`), `verification` (per-folder oldest/newest recorded
full verification) and `journal` (storage details). `confirmed` means "proven by a full read-back at some time", not "is
still there now"; `status` checks nothing live.

## Text output (not stable)

The human-readable text is for people. Wording and layout may change in any release. Programs must use `--json` and
the exit code.

## Files

The journal (`state_dir/journal.sqlite3`, schema versioned, upgrades keep a verified backup) is **not** an interface:
read it only through `status`. Configuration keys are validated strictly (unknown keys are an error), so a key added in
a later release is rejected by an older binary instead of being silently ignored.
