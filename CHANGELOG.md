# Changelog

All notable changes to stellar-upgrade-radar are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed (baseline integrity, breaking `--baseline-write` behaviour)

- `--baseline-write` now refuses a single file, a special file, an empty or
  generic-text-only root (README/LICENSE/notes/empty text is not source
  scope), an unscannable or incompletely scoped scan, and a root deleted or
  replaced during the operation (never recreated); the old baseline stays
  byte-identical and the exit code is 2. Refused/malformed/empty/wrong-shape
  structured companions and unsupported/unintelligible Stellar SDK declarations
  error and protect their manifest, and any error or protected file refuses the CLI
  refresh before any write (byte-identical, exit 2); only skipped-file
  warnings merge. Absent companions protect nothing. Baseline
  errors and incomplete scope are carried in the report itself (`ERROR:`
  notices in text/JSON, schema 1.2 unchanged; SARIF
  `executionSuccessful: false` plus invocation notifications) and exit 2,
  instead of looking like a clean empty run. Writes use an exclusively
  created temp file plus rename with Unix identity checks — narrowed races,
  not an atomicity or race-free claim.
- **Breaking exit code:** an incomplete/errored scan (unlistable directory
  or entry error, rejected `.gitignore`, malformed/wrong-shape validated structured
  manifest or consulted companion (refused text lockfiles included;
  unsupported/unintelligible Stellar SDK declarations included; garbage text without one may not error), root changed during the
  operation, baseline unavailable) now
  exits **2**, including without `--baseline-write`, and 2 beats 1
  (findings may also be present). 0 = completed without findings (empty/
  generic-text-only roots and known skipped files included, stated in the
  report), 1 = completed with findings. CI consumers scanning `.` can
  newly fail; migrate by distinguishing 1 from 2 as in the README, never
  `|| true`. No version bump is made here — this must ship as a breaking
  release: merging this is not a decision that it is safe to ship to
  consumers before a versioning/breaking-release decision (the Action
  examples pin the full commit SHA `445da22609c483210b29aa22735e433f7fd11f6e`). Library compatibility: `Report.errors` (never
  serialized) and `Report.skipped`, `ScanOptions`
  `root_kind`/`root_snapshot`, `FileCtx` construction, and changed API
  signatures (e.g. single-file context) can break external struct literals
  or callers at compile time; use `Report::new`, `FileCtx::from_source`,
  and `..Default::default()` where available. Also uninventoried until
  now: `ScanOptions.after_collection_hook` (public, `doc(hidden)` test
  seam; the CLI never sets it), `scan::context_for_single`'s current
  `Result<FileCtx, SkippedFile>` signature, and `FileCtx` is not `Sync`
  (interior `RefCell` companion state), so sharing contexts across
  threads will not compile.
- No version bump, tag, or release is made here: the crate is still `0.1.0`,
  Action examples pin a full commit SHA rather than a tag, and these contracts must ship as an
  explicit breaking release with `docs/MIGRATION.md`. Merging alone is not a
  consumer-release decision.
- Shape validation of `package.json`/`deno.lock` no longer hides findings
  from readable sections; it only protects the baseline and errors the
  report. Root identity (Unix device/inode) is verified before/after
  collection, after all rules/companion reads (mixed results discarded),
  and before refresh — narrowed, not race-free (swap-back, content or
  subdirectory changes, inode reuse, non-Unix same-kind). A refused or
  malformed/wrong-shape consulted companion errors the report (a refused
  text lockfile — yarn/pnpm/poetry/uv/mix — errors too)
  and is never resolution; Cargo wrong-type dependency sections error.
  A failed consulted companion cancels resolution with no fallback trusted;
  package-lock v1 is read and wrong-type entries error; evidence-only
  lockfiles do not establish scope. SUR-1001 requires proven Stellar context
  (multiline allowlists joined; comment-only context is missed), SUR-1003
  needs real panic tokens outside strings, and SUR-1006 detects one-argument
  `get`/`has`/`remove`. Action inputs pass through `env:`, never shell
  interpolation; findings fail the Action step by default
  (`fail-on-findings: true`, explicit `false` opt-out, errors always fail),
  and GitHub-hosted CI/Action self-checks have run green on this stack.
  JS npm constraints are evaluated whole (`17.3.0 || 12.0.0` is a finding,
  unbounded `>=17.3.0` alone is manual-review, unsupported/invalid Stellar
  constraints error), multiline Python dependency arrays are detected, and
  unintelligible Python/Go/Elixir Stellar declarations error;
  `peerDependencies` remains unread. Full API
  inventory: `docs/MIGRATION.md`.

### Fixed (safety and data integrity)

- Scan root fails closed: bare filenames bound to their own directory,
  companion files (lockfiles, workspace manifests, config, `.gitignore`)
  canonicalized before reading, symlinks and outside-root paths refused
  with a notice. `.gitignore`/config glob matching is bounded dynamic
  programming with pattern length/count limits. Baseline refresh refuses
  unscannable scans and preserves entries for skipped files; writes go
  through an exclusively created temp file renamed over the baseline and
  never follow a symlink (not race-free; see docs). Root-level skipped entries report
  `file: "."`, keeping JSON valid against schema 1.2.

### Fixed / corrected (detection and claim correction)

- Shared file classification: code rules run only on source extensions with
  comments blanked, test/mock/fixture findings are Low/manual-review,
  generated source is still scanned, lockfile search is scan-root bounded,
  and a bounded `.gitignore` subset is honoured. Prose and generated reports
  no longer produce code-rule findings.
- SUR-1001 per-unit context and unique prefixes (asset codes, duplicates,
  comments, and account/signer validation no longer fire); SUR-1002 real
  TOML/JSON parsing, per-package Cargo resolution, npm aliases/`bin`/Deno/
  `soroban-client`, and JS 16.4.0 no longer Ready (16.4.1+/16.5+ unverified
  manual-review); SUR-1003 both CAP-88 arms, numeric 3/4, wildcard handling;
  SUR-1004 same-line close-time comparison candidates; SUR-1005 entry-point
  parameters only; SUR-1006 plain-`Address` branch removed. Known false
  negatives remain documented in `docs/RULES.md`; no ecosystem precision
  claim is made.
- Baseline refresh no longer loses previously baselined findings. Report
  schema 1.1 → 1.2 (additive optional `skipped` array); nothing scannable
  plus skipped files exits 2. SARIF omits suppressed findings and is not
  externally meta-schema verified.
- Documentation repositioned as a narrow static linter: CAP-87 essentially
  uncovered, events/indexers/infrastructure absent, JSON wire kind
  `manualreview`, column and schema-testing claims corrected, examples
  regenerated with the actual binary.

### Added

- Maintainer-readiness pack: issue templates (bug report, feature request),
  pull request template, CODEOWNERS, and this changelog.
- JSON Schema for the versioned report (`docs/report.schema.json`,
  `schema_version` 1.0 at the time) with tests that validate specific
  generated report variants against it, plus versioning and breaking-change rules in
  `docs/REPORT-SCHEMA.md` and a schema link in the README (#12).
- SARIF `partialFingerprints` uniqueness pinned and documented: two findings
  sharing `(rule_id, file, line)` but with different snippets get distinct
  fingerprints, with the column limitation documented in `docs/SARIF.md`
  (#10).
- Reusable GitHub Action (`.github/actions/upgrade-radar/action.yml`) with
  `min-severity` + `path` + `fail-on-findings` inputs, a pinned Rust toolchain (1.100.0), a cached
  source build (no prebuilt binaries ship with v0.1.0 yet), and a dogfooding
  self-check workflow (clean, findings failing by default, findings outputs
  under the opt-out, an error fixture that must fail even with the opt-out,
  `min-severity: high` on a medium-only fixture; locally tested and
  GitHub-hosted green on this stack); example workflow and
  full documentation in the Action's README and the main README (#15).
- SUR-1002 JavaScript lockfile search bound documented and pinned: the
  search walks up at most 6 directories from the manifest, stops at a
  directory containing `.git`, and never leaves the scan root; the bound is stated in the JS findings'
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

First public release, as described at the time; the current docs narrow that
claim considerably (see Unreleased) and this release predates schema 1.1/1.2,
the Action, baseline mode, and the later fixes. Protocol 30 (Bell) activated
on mainnet on 2026-11-23.

### Added

- Six rules (SUR-1001 – SUR-1006) for selected Protocol 30 patterns:
  - CAP-84 muxed contract addresses (`W` strkey variant): allowlists,
    entry points that reject muxed addresses, muxed addresses used as
    storage keys
  - CAP-88 millisecond ledger close times: XDR `StellarValue` decoder arm
    coverage
  - SDK dependency checks (SUR-1002) across Rust, JavaScript/TypeScript,
    Python, Go and Elixir manifests and lockfiles, with the thresholds
    then recorded (JS 16.4 readiness has since been corrected)
- Three report formats: human-readable text, versioned-schema JSON
  (`schema_version` 1.0), and SARIF-2.1.0-shaped output (not externally
  meta-schema verified)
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
