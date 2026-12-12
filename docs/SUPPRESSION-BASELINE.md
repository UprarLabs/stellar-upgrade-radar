# Suppression and baseline mode

Adopting the tool as a CI gate should not force a team to fix every
historical finding at once. Two mechanisms acknowledge known findings:

- **Suppression** (`.upgrade-radar.toml`): hide findings by rule id and/or
  file path, permanently, until the config changes.
- **Baseline** (`.upgrade-radar.baseline.json` + `--baseline-write`): record
  the current findings; later runs fail only on *new* ones.

Both are explicit and auditable: a hidden finding is never silently
dropped. It stays in the report's `suppressed` array (JSON) with the
reason it was hidden, and the text output prints a suppressed count with
one line per hidden finding. Suppressed findings do not count toward
`summary.findings` and do not affect the exit code.

## Suppression: `.upgrade-radar.toml`

Place the file at the scan root (or, for a single-file scan, in that
file's parent directory). It is discovered automatically.

```toml
[suppress]
rules = ["SUR-1001"]            # hide every finding of this rule
paths = ["src/legacy/**"]       # hide findings in these files
```

Path patterns match the finding's repo-relative `file` value:

- `*` matches any run of characters except `/` (`src/*.rs` matches
  `src/a.rs`, not `src/deep/a.rs`)
- `**` matches any run including `/` (`src/**` matches everything under
  `src/`; `**/generated.rs` matches that file name at any depth, including
  the scan root)
- a pattern ending in `/` matches every file under that directory
  (`src/legacy/`)
- anything else must match the whole path exactly

Validation is strict, on purpose: an unknown rule id, an unknown field
(a typo like `[supress]`), a `..` in a path pattern, or malformed TOML
all fail the run with exit code 2 and a message naming the problem. A
typo must never silently widen a suppression. Unknown rule ids are
checked against the rule registry, so the error lists the valid ids.

## Baseline mode

```sh
# Record the current findings as the baseline (still exits 1 while
# findings exist — recording does not hide them from this run).
stellar-upgrade-radar check /path/to/project --baseline-write

# Later runs only fail on findings not in the baseline.
stellar-upgrade-radar check /path/to/project   # exit 0 while nothing is new
```

The baseline file (`.upgrade-radar.baseline.json`, next to the scan root)
stores one entry per finding. A finding's identity is the same four
fields the SARIF `partialFingerprints` are built from — `(rule_id, file,
line, snippet)` — so a finding keeps its identity exactly as long as the
code it points at does not move. If the flagged code moves to another
line, the finding legitimately re-appears as new: a baseline acknowledges
known findings, it does not bless a location forever.

Re-running with `--baseline-write` re-records the currently visible
findings (post-suppression, so config-suppressed findings never leak into
the baseline). A malformed baseline file, or a version this binary does
not understand, fails the run with exit code 2; delete the file and
re-record to recover.

A write goes through a temp file created exclusively (`create_new`) in the
baseline directory — a pre-existing temp path, symlink or not, is never
opened or truncated, the next candidate name is tried instead — then
renamed over the baseline. An existing destination must be a regular
file — symlinks and non-regular objects are refused, and a stat error is
an error, not an absence — and on Unix the temp file's device/inode is
re-checked just before the rename, aborting if the path was replaced
during the write. Any failure before the rename leaves the existing
baseline in place; a directory-sync failure after it reports that the
baseline was already replaced. Remaining limits: this is not race-free
and does not claim complete protection against concurrent directory
writers — the identity check, cleanup's check-then-unlink, and the rename
are separate operations with no conditional rename or unlink in std, so
rewriting the directory in the remaining windows (TOCTOU, including inode
reuse) is not excluded, only narrowed. Hard links are indistinguishable
from regular files by path, there is no inter-process lock, non-Unix
performs no identity validation, and crash durability is not claimed.
Only a genuinely absent baseline (`NotFound`) is treated as absent;
permission, not-a-directory, symlink, non-regular, and malformed
baselines are explicit errors.

The scanner never scans its own files: `.upgrade-radar.toml` and
`.upgrade-radar.baseline.json` are skipped during the walk, as are orphan
baseline temp files matching the exact reserved-name pattern (never
deleted; a name alone cannot prove ownership), so the baseline's
embedded snippets can never be re-flagged as new findings.

## Report shape

Suppressed findings appear in the JSON report as an optional `suppressed`
array (added in schema 1.1, still present in 1.2; see `docs/REPORT-SCHEMA.md` and
`docs/report.schema.json`):

```json
{
  "schema_version": "1.2",
  "findings": [],
  "suppressed": [
    {
      "rule_id": "SUR-1001",
      "file": "src/main.rs",
      "line": 2,
      "reason": "config: rule SUR-1001"
    }
  ]
}
```

`reason` is one of `config: rule <id>`, `config: path <pattern>`, or
`baseline`.

## What is out of scope

- Per-finding inline suppressions in source comments (config file only).
- Changing rule semantics: suppression and baselining hide findings, they
  never change what a rule detects.

## CLI contract (current; supersedes older schema/exit wording above)

Exit codes, identical for text/JSON/SARIF: `0` complete scan without
findings (an empty/generic-only root can still exit 0 — not proof of a
non-empty scan), `1` complete scan with findings, `2` bad input or an
incomplete/errored scan. **2 beats 1.** JSON stays schema 1.2 with no
`errors` field: typed errors appear as `ERROR:` notices, and SARIF
`executionSuccessful` is `false` when errors exist. Config failures are
pre-report (stderr + exit 2, no report).

`--baseline-write` requires a complete directory scan of the same root
snapshot: single-file, incomplete, root-changed, and no-source-scope
refreshes are refused with the existing baseline preserved byte-identical.
An errored scan or a protected manifest (malformed/refused companion,
malformed manifest, or an ununderstood SDK token) also refuses the refresh
before any write, so the existing baseline stays byte-identical, and the run
exits 2. Skipped-file warnings without errors still merge, preserving those
files' old entries. Only `NotFound` is an absent companion.

Public API changes since 0.1.0 (breaking for struct literals/callers;
use `Report::new`, `..Default::default()`): `Report.skipped` and typed
in-memory `Report.errors` (not serialized), `Report::push_error`,
`SkippedFile`; `ScanOptions.root_kind`/`root_snapshot` and a hidden test
hook; `RootKind`/`RootSnapshot`/`ScanMetadata`/`analyze_with_metadata`;
`scan::context_for_single` returns `Result<FileCtx, SkippedFile>`;
`FileCtx` is not `Sync`. No version bump has been made yet.
