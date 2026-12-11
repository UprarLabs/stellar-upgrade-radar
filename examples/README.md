# Examples

Two small, illustrative (not compilable) example trees showing what
`stellar-upgrade-radar` reports on code carrying the patterns it checks for,
and on a tree where none of its six narrow patterns fire. "Ready" here means
only the latter — not Protocol 30 readiness in general (CAP-87 is essentially
uncovered, events/indexers and infrastructure are absent; see
`../docs/RULES.md`).

## How these reports were produced

Nothing here is hand-written output. Each `report.txt` / `report.json` was
regenerated on 2026-12-11 with the actual binary built from this tree
(`stellar-upgrade-radar 0.1.0` — the crate version has not been bumped for the
unreleased fixes, so the version string does not identify this build), from
the repository root, with the previously committed reports still in place:

```sh
cargo build --locked
./target/debug/stellar-upgrade-radar check examples/not-ready --format text > examples/not-ready/report.txt  # exit 1
./target/debug/stellar-upgrade-radar check examples/not-ready --format json > examples/not-ready/report.json # exit 1
./target/debug/stellar-upgrade-radar check examples/ready --format text > examples/ready/report.txt          # exit 0
./target/debug/stellar-upgrade-radar check examples/ready --format json > examples/ready/report.json         # exit 0
```

Both JSON reports are schema **1.2** and were validated against
`docs/report.schema.json` with Python `jsonschema` 4.10.3 (draft 2020-12) at
regeneration time. That validation is not a committed test: the test suite
validates fixture-corpus, `suppressed`, and error-bearing variants, not these
files, so they can drift again if rules change without regeneration.

Counts and contamination, stated plainly: `files_scanned` includes the two
report files themselves (not-ready: 6 = `Cargo.toml`, three Rust files,
`report.txt`, `report.json`; ready: 4 = `Cargo.toml`, one Rust file, and the
two reports). Code rules run only on source extensions, so the reports
quoting the findings produce no findings of their own. Verified at
regeneration: rerunning the not-ready text scan was byte-identical, with the
same counts and exit codes; JSON carries `target.scanned_at_epoch`.
Deleting the reports before scanning would lower `files_scanned` by two.

## Exit codes

- `1` — one or more findings at or above the severity threshold
  (`examples/not-ready`).
- `0` — no findings at or above the threshold (`examples/ready`); also an
  empty directory, or skipped files alongside at least one scanned file.
- `2` — bad input, incomplete scope, malformed/refused companion or manifest,
  root change, malformed config/baseline, refused baseline refresh, or
  nothing scannable while files were skipped. 2 beats 1.

## `not-ready/` — 6 files scanned, 6 findings, exit 1

| # | Rule | Severity / kind | Location | What it means |
|---|------|-----------------|----------|---------------|
| 1 | SUR-1002 | high / `static` | `Cargo.toml:9` | `stellar-xdr = "28.0.1"` predates major 30. If this copy decodes ledger data, it lacks the CAP-84/88 definitions. |
| 2 | SUR-1005 | low / `manualreview` | `src/contract.rs:13` | `transfer` takes a plain `Address`, which rejects a muxed contract (W) address. Whether it should accept one is a design decision. |
| 3 | SUR-1006 | medium / `static` | `src/contract.rs:20` | A `MuxedAddress` is used directly as a same-line Soroban storage key, which CAP-84 prohibits. |
| 4 | SUR-1003 | high / `static` | `src/ledger.rs:13` | The `StellarValue` match enumerates legacy arms without either CAP-88 `_MS` arm (one finding per anchor arm). |
| 5 | SUR-1003 | high / `static` | `src/ledger.rs:14` | Same block, second legacy arm. |
| 6 | SUR-1004 | low / `manualreview` | `src/ledger.rs:20` | `cur_close_time - prev_close_time >= 1` is a whole-second candidate: consecutive ledgers may share a whole second under CAP-88. |

**Known false negative, kept visible:** `src/lib.rs:8` holds a literal prefix
allowlist `['G','M','C','B','X','T']` omitting `W`, but its only Stellar
context is a comment and a generic `valid_prefix` name. SUR-1001 requires a
proven Stellar term (`strkey`/`muxed`/`scaddress`) in code, so it does not
fire here. The example source was not edited to hide that.

## `ready/` — 4 files scanned, 0 findings, exit 0

`stellar-xdr = "30.0.0"` and a trivial Rust file with none of the checked
patterns. The scanner reports `no findings at severity >= Low`. This is a
negative control for these six patterns, not evidence that a real project
shaped like this is Protocol 30-ready, and it does not replace an integration
test against a Protocol 30 node or SDK.
