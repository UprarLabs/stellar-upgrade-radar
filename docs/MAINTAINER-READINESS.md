# Maintainer readiness

This document explains the project's goals, non-goals, and the state of its
readiness to accept external contributors.

## Goals

- Give Stellar application developers a **single, evidence-driven** report of
  structural readiness for network protocol upgrades, starting with Bell
  (Protocol 30).
- Keep every finding **traceable**: a stable rule id, a severity, a confidence,
  a source URL, and an explicit limitation.
- Be useful as a **CI gate** (documented exit codes) without over-claiming.
- Build a **contributor-friendly rule architecture** so the ecosystem can add
  checks for future protocol upgrades.

## Non-goals

- Not a Stellar node, wallet, indexer, or ledger-data service.
- Not a runtime or dynamic analyzer; it does not execute user code or connect to
  the network during a scan.
- Not a smart-contract security scanner. Soroban **security** analysis
  (reentrancy, access control, etc.) is out of scope; existing tools cover it.
- Not a compatibility *guarantee*. A clean scan is not proof of readiness.

## How findings are verified

See [`docs/RULES.md`](RULES.md) for the full process. In short:

- `static` findings fire only on deterministic structural evidence.
- `manual_review` findings flag candidates for human confirmation and are Low
  severity.
- Every finding carries authoritative sources; a regression test asserts that no
  finding is emitted without at least one source and a line number.

## Running tests locally

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```

## Known limitations and false-positive considerations

- Rules match **patterns**, not semantics. A rule can fire on code that is
  correct for reasons the scanner cannot see (e.g. an allowlist built elsewhere).
  Treat `static` findings as evidence to confirm, and `manual_review` findings as
  a prompt.
- `SUR-1002` compares Rust crate majors only where crates.io versioning maps to
  the protocol version. Other ecosystems are manual-review by design.
- The CAP-88 `MS_CLOSE_TIME` feature-flag nuance is **not** yet detected; see
  live issue #14.
- Binary files, generated bindings, and macro-driven decoders are not analyzed.

## Contribution path

- [`CONTRIBUTING.md`](../CONTRIBUTING.md) — workflow and policy.
- [`docs/RULES.md`](RULES.md) — rule architecture and how to add a rule.
- [`docs/contributor-issues.md`](contributor-issues.md) — the live GitHub issue
  queue mirrored as a readable index: 15 open issues (as of 2026-12-08), each
  with scope and acceptance criteria in its body, two labelled
  `good first issue` (#8, #9). Seven issues closed since the 2026-11-26
  rejection (#4, #6, #7, #10, #12, #15, #16) are listed there too.
  Complexity/points are set in the Drips app when an issue enters a Wave —
  they are not GitHub labels on this repo (maintainer decision, 2026-11-29).

## Drips Wave readiness (self-assessment)

**What is already in place**
- A public, MIT/Apache-2.0 dual-licensed repository with a working MVP.
- v0.1.0 released 2026-11-26
  (https://github.com/UprarLabs/stellar-upgrade-radar/releases/tag/v0.1.0).
- A passing local test suite: 135 unit + 56 integration tests (as of
  2026-12-08), including real CLI exit-code tests.
- CI green on the remote (fmt, clippy `-D warnings`, tests, CLI smoke test),
  verified on every commit since 2026-11-26.
- A versioned JSON report with a published JSON Schema (`docs/report.schema.json`,
  schema 1.1; #12, 2026-12-01).
- A reusable GitHub Action for upgrade-readiness checks
  (`.github/actions/upgrade-radar/`, dogfooded in CI; #15, 2026-12-04).
- Suppression and baseline mode via `.upgrade-radar.toml`
  (`docs/SUPPRESSION-BASELINE.md`; #16, 2026-12-07).
- Committed example scans for a not-ready and a ready project
  (`examples/`, 2026-12-03).
- Seven issues closed since the 2026-11-26 rejection (#4, #6, #7, #10, #12,
  #15, #16), each with tests and green CI.
- Contributor documentation: `CONTRIBUTING.md`, `docs/RULES.md`,
  `docs/PROTOCOL-SOURCES.md`, issue/PR templates, `CODEOWNERS`, `CHANGELOG.md`,
  and 15 open scoped issues with acceptance criteria.

**What still needs to happen before an application**
- Demonstrate the issue → PR → review → merge lifecycle with at least one
  external contributor.
- Accumulate a consistent commit cadence and, ideally, a second maintainer.
- Keep the queue stocked for the next Wave (remaining: #1, #2, #3, #5, #8,
  #9, #11, #13, #14, #17, #18–#22).

**Candidate tasks and acceptance-criteria status**

| # | Task | Acceptance criteria written | Implemented |
|---|------|------------------------------|-------------|
| 1 | Protocol source registry | Yes | No — live issue #11, scheduled 2026-12-14 |
| 2 | JSON report schema | Yes | Yes — #12, 2026-12-01 |
| 3 | SDK dependency detection | Yes | Yes |
| 4 | W-address rule + fixtures | Yes | No — live issue #13 |
| 5 | XDR / CAP-88 analysis | Yes | No — live issue #14 |
| 6 | GitHub Action integration | Yes | Yes — #15, 2026-12-04 |
| 7 | Baseline / suppression | Yes | Yes — #16, 2026-12-07 |
| 8 | Docs + regression corpus | Yes | No — live issue #17, scheduled 2026-12-11 |

All eight are live GitHub issues with acceptance criteria in their bodies.
Point estimates are internal engineering estimates, not approved Drips Wave
points.
