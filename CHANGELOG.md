# Changelog

All notable changes to stellar-upgrade-radar are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- Maintainer-readiness pack: issue templates (bug report, feature request),
  pull request template, CODEOWNERS, and this changelog.
- JSON Schema for the versioned report (`docs/report.schema.json`,
  `schema_version` 1.0) with a test that validates every generated report
  against it, plus versioning and breaking-change rules in
  `docs/REPORT-SCHEMA.md` and a schema link in the README (#12).
- SARIF `partialFingerprints` uniqueness pinned and documented: two findings
  sharing `(rule_id, file, line)` but with different snippets get distinct
  fingerprints, with the column limitation documented in `docs/SARIF.md`
  (#10).
- Reusable GitHub Action (`.github/actions/upgrade-radar/action.yml`) with
  `min-severity` + `path` inputs, a pinned Rust toolchain (1.100.0), a cached
  source build (no prebuilt binaries ship with v0.1.0 yet), and a dogfooding
  self-check workflow (clean fixture passes, findings fixture fails,
  `min-severity: high` passes on a medium-only fixture); example workflow and
  full documentation in the Action's README and the main README (#15).
- SUR-1002 JavaScript lockfile search bound documented and pinned: the
  search walks up at most 6 directories from the manifest and stops at a
  directory containing `.git`; the bound is stated in the JS findings'
  `limitations` text and in `docs/RULES.md`, with boundary tests (lockfile
  found 6 levels up, not found 7 levels up, `.git` stopping the walk) (#7).
- Suppression and baseline mode (`.upgrade-radar.toml` + `--baseline-write`):
  suppress findings by rule id and/or file path (glob `*`/`**`, directory
  prefix), or record current findings in `.upgrade-radar.baseline.json` so
  later runs fail only on new ones; hidden findings stay auditable in the
  report's `suppressed` array with their reason, and the scanner never
  scans its own config/baseline files. Report schema bumped 1.0 → 1.1
  (additive: optional `suppressed` array). New dependency `toml` 1.x for
  config parsing; full docs in `docs/SUPPRESSION-BASELINE.md` (#16).

## [0.1.0] — 2026-11-26

First public release: evidence-driven static analysis for Stellar protocol
upgrade compatibility and application readiness. Protocol 30 (Bell) activated
on mainnet on 2026-11-23.

### Added

- Six rules (SUR-1001 – SUR-1006) covering Protocol 30:
  - CAP-84 muxed contract addresses (`W` strkey variant): allowlists,
    entry points that reject muxed addresses, muxed addresses used as
    storage keys
  - CAP-88 millisecond ledger close times: XDR `StellarValue` decoder arm
    coverage
  - SDK dependency checks (SUR-1002) across Rust, JavaScript/TypeScript,
    Python, Go and Elixir manifests and lockfiles, with verified
    Protocol 30 release thresholds
- Three report formats: human-readable text, stable-schema JSON
  (`schema_version` 1.0), and SARIF 2.1.0 for code-scanning integrations
- CI-gate friendly: documented exit codes (0 clean, 1 findings at/above
  threshold, 2 input/internal error) and `--min-severity` filtering
- Every finding carries a stable rule ID, severity, confidence,
  authoritative source URLs, and explicit limitations
- Documentation: `docs/RULES.md`, `docs/PROTOCOL-SOURCES.md`,
  `docs/SARIF.md`, `docs/MAINTAINER-READINESS.md`,
  `docs/contributor-issues.md`, `CONTRIBUTING.md`, `SECURITY.md`

### Fixed

- Reduced false positives in upgrade readiness rules
- Improved rule precision and lockfile analysis
- Improved SARIF interoperability coverage

## [0.1.0] history — pre-release development

- 2026-10-23 — Initial Protocol 30 upgrade-readiness analyzer (MVP)
- 2026-10-23 — Full Apache-2.0 license text; canonical SPDX license texts
- 2026-10-24 — SUR-1002: JS/TS, Python, Go and Elixir SDK readiness checks
- 2026-10-24 — SARIF 2.1.0 output format
- 2026-11-03 — SUR-1005: flag contract entry points that reject muxed
  contract addresses; SUR-1006: flag muxed contract addresses used as
  storage keys
- 2026-11-26 — README updated for Protocol 30 mainnet activation; v0.1.0
  tagged and released

[Unreleased]: https://github.com/UprarLabs/stellar-upgrade-radar/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/UprarLabs/stellar-upgrade-radar/releases/tag/v0.1.0
