# Maintainer readiness

This document explains the project's goals, non-goals, and the state of its
readiness to accept external contributors.

## Goals

- Give Stellar application developers a **narrow, evidence-bounded** report on
  six specific Protocol 30 source/dependency patterns — not a general
  readiness verdict (CAP-87 essentially uncovered; events/indexers and
  infrastructure absent; see `docs/RULES.md`).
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

- `static` findings mean a structural text pattern matched; they can still be
  wrong in context and need confirmation.
- Manual-review findings (JSON wire `manualreview`) flag candidates for human
  confirmation; current such branches are Low severity.
- Findings carry source URLs; an integration test asserts at least one source
  and a line for every finding in the fixture-corpus report (that corpus, not
  all inputs).

## Running tests locally

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

## Known limitations and false-positive considerations

- Rules match **patterns**, not semantics. A rule can fire on code that is
  correct for reasons the scanner cannot see (e.g. an allowlist built elsewhere).
  Treat `static` findings as evidence to confirm, and manual-review findings
  (JSON `manualreview`) as a prompt.
- `SUR-1002` thresholds Rust majors at 30 and gives JS/Go verdicts only on the
  dated verified lines in `docs/PROTOCOL-SOURCES.md` (JS 16.4.0 is not Ready;
  16.4.1+/16.5+ unverified); Python/Elixir and everything unverified are
  manual-review. Infrastructure pins are not scanned.
- No `MS_CLOSE_TIME` consumer feature was found in the released crate in the
  2026-10 check (`docs/COMPETITORS.md`); live issue #14's feature-flag premise
  therefore needs re-checking before anyone works it.
- Binary/non-UTF-8/unreadable/symlinked files are reported in `skipped`, not
  analyzed. Generated *source* bindings **are** scanned like other source
  unless excluded/gitignored; macro-driven decoders are not understood.
- SARIF is structure-tested only, not externally meta-schema verified, and
  carries skipped/errors only as invocation notifications, and no
  suppressed findings.

## Contribution path

- [`CONTRIBUTING.md`](../CONTRIBUTING.md) — workflow and policy.
- [`docs/RULES.md`](RULES.md) — rule architecture and how to add a rule.
- [`docs/contributor-issues.md`](contributor-issues.md) — a dated historical
  snapshot of the issue queue with a stale-premise warning, not a current
  queue. Re-triage against the live issues before assigning anything.

## Current state

- A public repository with a working CLI; MIT/Apache-2.0 dual license,
  Copyright (c) 2026 UprarLabs.
- v0.1.0 was released 2026-11-26 and predates the current contracts; no
  breaking release, tag, or prebuilt binary has been published for them, and
  the Action examples pin a full commit SHA rather than a tag. See
  `MIGRATION.md`.
- Authored fixtures and regression tests run locally and in GitHub-hosted CI,
  which has run green on this stack including the Action self-checks; test
  count is not coverage and no recall claim is made. The nine-repository
  corpus was rerun with the stack before the 2026-12-12 P1 remediation
  (364 findings, 31 false positives, 0 High false positives) and has not
  been rerun after those fixes (`LIMITATIONS.md`).
- No external adoption, contributor lifecycle, or program-acceptance claim is
  made here.
