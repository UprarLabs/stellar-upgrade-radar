# Suppression and baseline mode

Adopting the tool as a CI gate should not force a team to fix every
historical finding at once. Two mechanisms acknowledge known findings:

- **Suppression** (`.upgrade-radar.toml`): hide findings by rule id and/or
  file path, permanently, until the config changes.
- **Baseline** (`.upgrade-radar.baseline.json` + `--baseline-write`): record
  the current findings; later runs fail only on *new* ones.

Both are explicit and auditable within their scope: a finding at/above
`--min-severity` hidden by either mechanism stays in the report's
`suppressed` array (JSON) with the reason, and the text output prints a
suppressed count with one line per hidden finding. Findings below the
threshold are dropped before suppression is considered, and SARIF omits
suppressed findings entirely. Suppressed findings do not count toward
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

Validation of a *readable* config is strict: an unknown rule id, an unknown
field (a typo like `[supress]`), a `..` segment in a path pattern, an empty
pattern, or malformed TOML all fail the run with exit code 2 and a message
naming the problem. Unknown rule ids are checked against the rule registry,
so the error lists the valid ids. A symlinked, non-regular, unreadable, or
malformed config is likewise a hard error; the narrow exceptions are a root
that cannot be canonicalized and a config that cannot even be statted (for
example an unreadable root), which are treated as absent so the scan itself
can report the root. The baseline file is stricter: only a genuinely absent
file (`NotFound`) is absent. Permission, not-a-directory, malformed, and
other stat/read errors are explicit errors and nothing is written — but the
scan report is still printed first (without baseline suppression), so an
unreadable root still reports its skipped root in JSON before exiting 2.
Permission denied does not establish whether a baseline exists, so it is
never treated as absence.
A directory pattern respects the boundary: `src/legacy/` does not match
`src/legacy2/...`.

## Baseline mode

```sh
# Record the current findings as the baseline (still exits 1 while
# findings exist — recording does not hide them from this run).
stellar-upgrade-radar check /path/to/project --baseline-write

# Later runs only fail on findings not in the baseline.
stellar-upgrade-radar check /path/to/project   # exit 0 while nothing is new
```

The baseline file (`.upgrade-radar.baseline.json`, at the scan root or a
single file's parent) stores one entry per distinct identity. Identity is
exact `(rule_id, file, line, snippet)` — the fields the SARIF
`partialFingerprints` hash — with no column, severity, or line-shift
tolerance. Moving the flagged code to another line, or editing the trimmed
snippet text, makes it new again; identical duplicates collapse to one
entry; a severity/kind change at the same line and snippet stays baselined.
A baseline acknowledges known findings, it does not bless a location forever.

Re-running with `--baseline-write` re-records every finding currently
visible at/above `--min-severity` after config suppression, so previously
baselined findings still present are not lost on refresh and
config-suppressed findings never leak in. Refresh requires a valid
full directory scan: `--baseline-write` on a single file (including a bare
filename) is refused, as is any refresh where no source file was scanned
(empty root, only `.gitignore`, only ignored directories), the root itself
was unscannable, or scan scope could not be established completely (a
rejected/refused `.gitignore` or a directory-entry error) — exit code 2,
old baseline byte-identical. "Source file" is explicit: non-empty recognized code
(including `mix.exs` via `.exs`), or exactly `Cargo.toml`, `package.json`,
`deno.lock`, `pyproject.toml`, `requirements.txt`, or `go.mod`. Evidence-only
lockfiles (`Cargo.lock`, `package-lock.json`, yarn/pnpm/poetry/uv/
`Pipfile.lock`/`mix.lock`) neither establish scope alone nor are validated if
unconsulted. README, LICENSE, notes, reports, and empty or
generic text never establish scope alone. The CLI snapshots the root
(kind plus Unix device/inode) and verifies it unchanged before reading
config/baseline (and again after those loads), before and after file
collection, after all rules and companion reads, and before refresh: a
root replaced before collection is not scanned, one changed at any check
has the whole result — including companion reads — discarded as an error
(an initial verification failure is a visible error, never a silent
config-less scan), and a single-file or special-file
invocation cannot become a directory scan or refresh. Not race-free: a
swap-and-swap-back between checks, contents or subdirectories changing
under a concurrent writer, inode reuse, a single-file root's parent
directory (not snapshotted), and (off Unix, kind only) a same-kind
replacement are not detected. Only a directory is
ever walked: a special-file root (FIFO/socket/device) is never opened, a
missing root (NotFound only) exits 2 without a report, and an inaccessible
root still gets a skipped-`.` errored report. Before refresh the root must
still be the classified directory (Unix device/inode; kind only off Unix): a
deleted or replaced root is refused and never recreated; the replacement
is not written to (it may have been statted to detect the change). Report
errors (baseline unavailable, incomplete scope, malformed dispatched
manifest, root changed, nothing scannable beside skipped files) are in the report itself — `ERROR:` notices in text/JSON
(schema 1.2 unchanged, no extra field), SARIF `executionSuccessful: false`
plus notifications — and exit 2; config errors remain pre-report, because a
report under an unknown suppression config would be misleading. These are CLI
guarantees: direct library callers of `analyze`/`analyze_with_metadata`,
`scan::collect_files`/`scan_tree`, or `Baseline::write` can bypass root
snapshotting, refresh eligibility, and exit codes and must check themselves
(`Baseline::write` itself still refuses a missing/non-directory parent). The CLI refresh contract is stricter than the library merge: if the report
carries any error **or** any protected file, `--baseline-write` refuses
before any write — existing baseline byte-identical, exit 2. That includes
malformed/refused companions, malformed manifests, incomplete scope, and an
ununderstood SDK declaration that is protected without an error (an ordinary
scan of the last may look clean; protected state is not serialized). Only
skipped-file warnings without errors or protection still use merged refresh,
carrying over old entries for skipped files/directories (re-serialized, so
unknown fields and duplicate identities do not survive). Direct library
callers of `Baseline::merged_refresh` can still merge protected files; that
is a library capability, not the CLI contract. Companion outcomes are
structured, never parsed notices: only `NotFound` is absent; a refused or
malformed/wrong-shape consulted companion errors the report, protects its
manifest, and cancels companion resolution for that manifest with no fallback
trusted (subset shape checks, not full schemas; refused text lockfiles
included). Text-scan lockfiles (yarn/pnpm/poetry/uv/mix) have no parser here,
so unrecognized content is simply not a resolution and no structural
validation is claimed. Text manifests are narrow: invalid `pyproject.toml`
TOML, or a stellar SDK token the finder could not understand, protects the
manifest; no token protects nothing, and an understood-but-wrong declaration
is not guaranteed protection (see `RULES.md`). Deleted or now-gitignored files still drop. A write goes
through a temp file created exclusively (`create_new`) in the baseline
directory — a pre-existing temp path, symlink or not, is never opened or
truncated, the next candidate name is tried instead — then renamed over
the baseline. An existing destination must be a regular file — symlinks
and non-regular objects are refused, and a stat error is an error, not an
absence — and on Unix the temp file's device/inode is re-checked just
before the rename, aborting if the path was replaced during the write.
Any failure before the rename leaves the existing baseline in place; a
directory-sync failure after it reports that the baseline was already
replaced. Remaining limits: this is not race-free and does not claim
complete protection against concurrent directory writers — the identity
check, cleanup's check-then-unlink, and the rename are separate
operations with no conditional rename or unlink in std, so rewriting the
directory in the remaining windows (TOCTOU, including inode reuse) is not
excluded, only narrowed. The baseline directory and its ancestors are
trusted, there is no inter-process lock (concurrent legitimate writers
are last-rename-wins), only the permission mode of a replaced baseline is
kept (not ownership, ACLs, or xattrs), an orphan temp file may remain
after a failure or crash,
non-Unix performs no identity validation, and crash durability is not
claimed (the file is synced before rename and the directory after it on
Unix, unverified beyond that). The flip side: refreshing at a higher `--min-severity`, or
after adding config suppressions, records only that narrower set, and
findings that no longer fire are dropped. The recording run still exits 1
while findings exist. A malformed baseline file, or a version this binary
does not understand, fails the run with exit code 2 even for
`--baseline-write`; delete the file and re-record to recover.

In a directory walk the scanner excludes its own `.upgrade-radar.toml` and
`.upgrade-radar.baseline.json` by name, so embedded snippets are not
re-flagged; JSON/text data also never produces code-rule findings. Orphan
baseline temp files are excluded by exact reserved-name pattern only:
`.upgrade-radar.baseline.json.tmp` followed by digits only (the old
PID-only name) or `<pid digits>-<hex nonce>-<sequence digits>-<attempt
0-31>`. They are never deleted and symlinks are never followed. A name
alone cannot prove ownership, so a user file deliberately given exactly
such a name is also excluded; arbitrary `.tmp` files and near-misses stay
visible to the scanner. Exclusion applies to regular files at any depth,
although the tool only writes temps in the baseline directory; a directory
with such a name is still traversed, and a symlink or FIFO with such a name
is reported skipped rather than scanned. The matcher is a small superset of
the names the current generator emits (for example digit/hex lengths are
not fixed).

## Report shape

Suppressed findings appear in the JSON report as an optional `suppressed`
array (added in schema 1.1; current schema 1.2 — see `docs/REPORT-SCHEMA.md` and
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
- Line-shift-tolerant or fuzzy baseline identity, and carrying suppressed
  findings in SARIF (skipped/errors are invocation notifications only).
