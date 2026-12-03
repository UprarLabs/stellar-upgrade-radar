# Examples

Two small, committed example scans showing what `stellar-upgrade-radar`
reports on a project that is **not** ready for Protocol 30 (Bell) and on one
that is.

## How these reports were produced

Nothing here is hand-written output. Each `report.txt` / `report.json` was
produced by running the real binary built from this repo
(`stellar-upgrade-radar 0.1.0`, `cargo build`) against the example project
next to it, on 2026-12-03:

```sh
stellar-upgrade-radar check examples/not-ready --format text > examples/not-ready/report.txt
stellar-upgrade-radar check examples/not-ready --format json > examples/not-ready/report.json
stellar-upgrade-radar check examples/ready     --format text > examples/ready/report.txt
stellar-upgrade-radar check examples/ready     --format json > examples/ready/report.json
```

Both JSON reports validate against the published schema
(`docs/report.schema.json`, schema version `1.0`). Re-running the commands
above reproduces the same findings; only `target.scanned_at_epoch` (the scan
timestamp) changes.

## Exit codes

- `1` — one or more findings at or above the severity threshold
  (`examples/not-ready`).
- `0` — scan completed with no findings at or above the threshold
  (`examples/ready`).
- `2` — bad input, I/O error, or internal failure (see `check --help`).

## `not-ready/` — 7 findings, exit 1

A small Rust project written the way a pre-Protocol-30 codebase looks. Each
file carries a comment naming the rule it triggers.

| # | Rule | Severity | Location | What it means |
|---|------|----------|----------|---------------|
| 1 | SUR-1002 | high | `Cargo.toml:9` | `stellar-xdr = "28.0.1"` predates the first verified Protocol 30 release (`30.0.0`). An older SDK may fail to decode Protocol 30 ledgers (CAP-88) and lacks the CAP-84 W-address parser. Fix: bump to `30.0.0` or later. |
| 2 | SUR-1005 | low | `src/contract.rs:13` | `transfer` takes a plain `Address`, so a caller passing a muxed (W) address is rejected. Fix: accept `MuxedAddress` / handle the W variant. |
| 3 | SUR-1006 | medium | `src/contract.rs:20` | A muxed address is used directly as a Soroban storage key. CAP-84 requires converting it first. Fix: convert the muxed address before using it as a key. |
| 4 | SUR-1003 | high | `src/ledger.rs:13` | `StellarValue` decoding matches only the legacy variants; there is no arm for the Protocol 30 (CAP-88) ledger header. |
| 5 | SUR-1003 | high | `src/ledger.rs:14` | Same rule, second legacy arm in the same `match`. |
| 6 | SUR-1004 | low | `src/ledger.rs:20` | Assumes ledger close times are whole seconds (`cur - prev >= 1`). CAP-88 close times are millisecond-precise, so "one ledger later means at least one second" no longer holds. |
| 7 | SUR-1001 | high | `src/lib.rs:8` | Strkey prefix allowlist is `['G','M','C','B','X','T']` — it omits `W` (muxed contract address, CAP-84/SEP-23), so a valid W address is rejected. Fix: add `'W'` and handle the muxed form. |

## `ready/` — 0 findings, exit 0

The same shape of project after the fixes: `stellar-xdr = "30.0.0"` (the
first verified Protocol 30 release), no legacy address handling, no legacy
XDR header matching, and no close-time-in-seconds assumption. The scanner
reports `no findings at severity >= Low`.

A clean scan is static evidence only: it does not replace an integration
test against a Protocol 30 node or SDK (see the notices at the end of each
report).
