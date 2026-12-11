# Migration guide (unreleased breaking contracts)

The crate is still `0.1.0` and no version bump, tag, or release contains the
contracts below. "Old" means the last committed tree before this work
(`87f1dff`); there is no external old-consumer compile fixture, so
**old-consumer compilation is NOT TESTED** — in-tree tests exercise the new
API only. Backward compatibility is not claimed.

## CLI and reports

- Exit `0`: completed scan without findings at/above the threshold (an
  empty/generic-only root, and skipped-file warnings beside scanned files,
  can still exit 0). Exit `1`: completed scan with findings. Exit `2`: bad
  input, incomplete/errored scan, root-integrity failure, config pre-report
  failure, baseline unavailable or refresh refused. **2 beats 1**, identical
  for text, JSON, and SARIF. Incomplete scans that once could exit 0 now
  exit 2; do not mask that with `|| true`.
- JSON is schema **1.2** (was 1.1): optional `skipped` array added, and
  deliberately **no `errors` field** — typed `Report.errors` appear as
  `ERROR:` notices. Schema validity alone does not mean the scan succeeded;
  check the exit status and notices, not only `findings`. The wire kind stays
  `manualreview`.
- SARIF always emits an invocation: `executionSuccessful` is `false` exactly
  when `report.errors` is non-empty, with error notifications per error and
  warning notifications per skipped file. Suppressed findings are omitted.
  External meta-schema and GitHub Code Scanning ingestion are NOT TESTED.
- Config failures are pre-report (stderr + exit 2, no report). Skipped is a
  warning about an enumerated entry; an error means scope or assessment could
  not be established. Neither is "clean".
- `--baseline-write` is directory-only and refuses before any write (existing
  baseline byte-identical, exit 2) on a single/special file, empty or
  no-source-scope root, incomplete scope, root change, any report error, or
  any protected file — including a protected-but-unerrored ununderstood SDK
  declaration. Only skipped-file warnings without errors/protection merge.
  See `SUPPRESSION-BASELINE.md`.
- Finding sets changed: rules were narrowed and corrected (see `RULES.md`), so
  exact findings, severities, and counts are not stable across this upgrade.
  Review the new report before re-baselining.

## GitHub Action

Inputs are only `path` and `min-severity`; outputs are `status` and
`exit-code`. Breaking: CLI exit 1 now sets `status=findings` and the step
**succeeds** — consumers must add an explicit gate step (example in the
README and the Action README), or findings will not fail the job. Exit 2 or an
unexpected code fails the step. No tag or approved immutable public pin
contains this contract; examples use the moving `@main`. GitHub-hosted runtime
is NOT TESTED.

## Public Rust API

| API | Old | New / migration |
|---|---|---|
| `Report` fields | No `skipped`/`errors`; no `Default` | Adds `skipped: Vec<SkippedFile>` and `#[serde(skip)] errors: Vec<String>`; still **no `Default`**, so exhaustive literals/destructuring break and `..Default::default()` is unavailable. Use `Report::new(...)` and mutate, or add both fields. |
| `Report::new` | Same signature, schema `"1.1"` | Same signature, schema `"1.2"`, empty `skipped`/`errors`. Wire-breaking for `"1.1"` consumers. |
| `SkippedFile`, `Report::push_error` | Did not exist | Additive. `push_error` keeps typed errors, `ERROR:` notices, and SARIF consistent; do not mutate `errors` directly. `SkippedFile.reason` is a `String`, not an enum. |
| `ScanOptions` | `config`, `baseline`; `Send + Sync` | Adds `root_kind`, `root_snapshot`, and a `#[doc(hidden)]` `after_collection_hook`. Exhaustive literals break (use `..Default::default()`); the hook makes it **neither `Send` nor `Sync`** — construct it on the scanning thread. |
| `FileCtx` | Four public fields; `Send + Sync` | Public `scan_root` plus private `RefCell` state: external struct literals are impossible and it is `Send` but **not `Sync`**. Use `FileCtx::from_source`, `context_for`, `context_for_single`, or `scan_tree`; do not share contexts across threads. |
| `scan::context_for_single` | `Option<FileCtx>`, followed symlinks | `Result<FileCtx, SkippedFile>`; symlinks, non-regular, and escaping paths refused. Handle the `Err`. |
| `context_for`, `collect_files` | Unvalidated / no `.gitignore` | Same signatures, behaviour-breaking and lossy (refusals, bounded `.gitignore`, dropped incompleteness). Use `analyze_with_metadata` for completeness decisions. |
| `scan_tree`, `RootKind`/`classify_root`, `RootSnapshot`, `ScanMetadata`/`analyze_with_metadata`, `CompanionStatus`/`CompanionOutcome`, `FileCtx::is_code`/`is_test_like`/`code_lines`/`is_scope_file` | Did not exist | Additive. Enums are not `#[non_exhaustive]`. `scan_tree` still drops scope-incompleteness; only metadata exposes it. Root snapshots narrow, not close, TOCTOU. |
| `analyze`, `analyze_with` | Missing roots/unscannable files could look empty | Same signatures; errors/skipped populated, test-like code findings downgraded before the severity floor. Empty `findings` no longer means clean. |
| `Baseline::merged_refresh` | Did not exist | Additive library merge; the CLI gate is stricter (above). Pass `metadata.source_files_scanned` for CLI-equivalent scope gating. |
| `Baseline::load` / `write` | Any read failure = absent; followed symlinks; created parents | Only `NotFound` is absent; symlink/non-regular refused; exclusive temp + rename; parent must exist. File format stays version 1. |
| `Config::load_from_root`, `validate`, `path_matches` | Read failures = absent; trailing-slash prefix bug; unbounded glob | Symlinked/non-regular/outside-root config errors; pattern count/length limits; directory-boundary matching; bounded glob. `load_from_directory` is new. |
| `sarif::to_sarif` | No invocations | Invocation + notifications as above. |
| Rules, sources, report primitives | — | No public signature/field/variant changes found; detection and report text changed. |

Known documentation hazards in the source itself, not fixed by this guide: a
`ScanMetadata` comment overstates lockfile scope (only `deno.lock` among
lockfiles establishes scope), and the comment above `ScanMetadata` is the old
`analyze_with` description. This guide and `RULES.md` state the actual
behaviour.
