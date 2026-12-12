# SARIF 2.1.0 emitter — design note

`--format sarif` emits a minimal, SARIF-2.1.0-**shaped** run built with the
existing `serde_json` (no new dependency). It has **not** been validated
against the external SARIF 2.1.0 meta-schema — see "Conformance limitation"
below; do not read this document as a conformance claim. `--format json`
is at `schema_version: 1.2`; SARIF carries neither the JSON `suppressed`
array (suppressed findings are omitted) nor a `skipped` array; skipped
files and report errors are standard invocation notifications (below), and
the default format is
`text`.

## Severity → level mapping

SARIF has four levels (`error`, `warning`, `note`, `none`); the scanner has five
severities, so the mapping is a **documented policy decision**, not automatic:

| Severity | SARIF `level` | Rationale |
|----------|---------------|-----------|
| Critical | `error` | highest scanner severity (no rule currently emits it) |
| High     | `error` | matched high-severity pattern (e.g. `stellar-xdr` below the Protocol 30 line) — evidence to confirm, not a proven break |
| Medium   | `warning` | evidence-backed risk, not proven |
| Low      | `note` | candidate for review |
| Info     | `none` | **policy decision**: the scanner treats Info as "informational, not a problem", and SARIF `none` means the result does not indicate a problem |

The original `severity`, `confidence` and `kind` are preserved in
`result.properties` (kind spelled `manual_review` here; the JSON wire value
is `manualreview`), so the coarser SARIF `level` loses no severity
information. Current manual-review branches are Low, hence `note`; the
mapping itself is by severity, not by kind.

## Column / location

- `runs[0].columnKind` = `unicodeCodePoints`.
- The internal `Finding.column` (currently set only by SUR-1001) is a
  **1-based byte offset** within the **trimmed** snippet line. It is converted
  to a **1-based Unicode code-point column** before emission
  (`byte_col_to_codepoint_col`), so the column matches the trimmed snippet —
  not necessarily the raw indented source line, which consumers should not
  assume. This is a conversion, not a relabelling.
- Exact for ASCII and tabs; a byte offset that lands inside a multibyte UTF-8
  character is mapped to that character's start (see `src/sarif.rs`).
- `artifactLocation.uri` is the **percent-encoded relative file URI** of the
  reported file (`encode_uri(&f.file)`, RFC 3986): unreserved characters and `/`
  are preserved, everything else — spaces, `[`/`]`, `#`, `?`, non-ASCII bytes —
  is percent-encoded. This is URI encoding, distinct from JSON string escaping.
  The JSON format keeps the **raw relative path** (`Finding.file`) unchanged, so
  the two formats intentionally differ.
- Results without a line (currently none) omit `locations`.

## Stability

- `partialFingerprints["stellarUpgradeRadarStableId"]` is a stable,
  **non-cryptographic** FNV-1a 64 hash of `(rule_id, file, line, snippet)`. It
  is a matching id for baselines/dedup — it is **not** a cryptographic hash.
- **Not unique (issue #10, corrected):** a 64-bit FNV-1a hash can collide,
  and `column` is not part of the input, so findings identical in
  `(rule_id, file, line, snippet)` at different columns share a fingerprint
  (possible in principle, e.g. two SUR-1001 strategies on one line). Tests
  prove only selected examples: same-line different-snippet findings differ,
  and column-only differences collide. Treat it as a deterministic matching
  id, not a unique identity.
- For the same tree and options, SARIF output carries no timestamp (unlike
  the JSON report's `scanned_at_epoch`); determinism is pinned by a test on
  a fixture, not proven for all inputs.

## Notices

`Report.notices` are emitted under `runs[0].properties.notices`.
`runs[0].invocations[0].executionSuccessful` is `false` whenever the report
carries an error (baseline unavailable, scan scope incomplete including
unlistable directories, malformed validated structured manifest or consulted companion (refused text lockfiles included), root changed,
nothing scannable beside skipped files, refused baseline refresh,
unsupported/unintelligible Stellar SDK declaration); protected state itself
is not serialized, but every current protection path is also an error; `toolExecutionNotifications` carries one `level: "error"`
notification per error and one `level: "warning"` per skipped file, with no
descriptor references. A consumer that ignores invocations can still misread
an errored run as empty — the CLI exit code is 2 either way.

- **Conformance limitation**

Conformance is **not** validated with an external SARIF validator (adding one
would be a new dependency). What is proven is limited to the structure and
invariants asserted in `src/sarif.rs` and `tests/integration.rs`:

- `version == "2.1.0"`, `$schema` present, one `runs[]` entry.
- `tool.driver` has `name`, `version`, `informationUri`, and a `rules[]` list
  whose ids are exactly the scanner's stable rule ids.
- every `result.ruleId` references `driver.rules` and `ruleIndex` matches.
- `message.text` present; `level ∈ {error, warning, note, none}`.
- `manual_review` results are preserved with `properties.kind`.
- locations carry `startLine`, and `startColumn` (when present) matches the
  trimmed snippet.
- repeatable output and stable fingerprints on the tested fixtures.

A full schema-conformance check against the SARIF 2.1.0 meta-schema remains
**not verified**.

## Tests

- Unit: severity mapping (all five), byte→code-point column conversion (ASCII,
  tab, multibyte), URI percent-encoding, fingerprint stability, fingerprint
  uniqueness for same-line/different-snippet findings (and the documented
  column limitation), top-level structure.
- Integration (real CLI): SARIF parseability/structure, `manual_review` preservation,
  JSON regression, determinism, fingerprint stability, location/column
  consistency, URI percent-encoding for paths with spaces/reserved characters,
  and code-point columns for non-ASCII lines.

## Using SARIF output in CI

Run the scanner and save the report as a CI artifact:

```bash
# Exit 1 = findings (report still valid); 2 = incomplete/errored, never
# upload it as a clean run. Do not use `|| true`.
set +e
stellar-upgrade-radar check . --format sarif > stellar-upgrade-radar.sarif
code=$?
set -e
[ "$code" -le 1 ] || { echo "incomplete/errored scan"; exit 2; }
```

Warning: `[ "$code" -le 1 ]` is **not** a findings gate — it deliberately
treats clean (0) and findings (1) alike so the report can be saved. If
findings must fail the job, branch on 0/1/2 explicitly as in the README.
Exit 2 is always error/incomplete and must never be uploaded or treated as
a clean run.

The file is SARIF-2.1.0-shaped output whose structure and invariants are
asserted in tests; full conformance against the SARIF 2.1.0 meta-schema
remains **not verified** (above), so a strict consumer may still reject it.
Two distinct concerns are often conflated:

1. **Producing SARIF-shaped output** — done by this tool; structure-tested,
   not externally meta-schema validated.
2. **Uploading SARIF to GitHub Code Scanning** — requires a GitHub Actions
   workflow with the `codeql-action/upload-sarif` action (or the
   `github/codeql-action/upload-sarif` step) and a token with
   `security-events: write` permission. **This repository does not add such a
   workflow, and does not add that permission**, because uploading was not
   requested and would need its own tests. Producing a `.sarif` file does not by
   itself make results appear in Code Scanning.

If you add an upload workflow later, note that GitHub requires
`artifactLocation.uri` values to be relative to the repository root — this tool
emits paths relative to the scanned root, so run the scan from the repository
root (`stellar-upgrade-radar check .`).
