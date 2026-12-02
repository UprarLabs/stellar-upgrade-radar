# SARIF 2.1.0 emitter — design note

`--format sarif` emits a minimal SARIF 2.1.0 run built with the existing
`serde_json` (no new dependency). `--format json` is unchanged
(`schema_version: 1.0`, same shape and semantics), and the default format is
still `text`.

## Severity → level mapping

SARIF has four levels (`error`, `warning`, `note`, `none`); the scanner has five
severities, so the mapping is a **documented policy decision**, not automatic:

| Severity | SARIF `level` | Rationale |
|----------|---------------|-----------|
| Critical | `error` | definite break |
| High     | `error` | definite break (e.g. `stellar-xdr` below the Protocol 30 line) |
| Medium   | `warning` | evidence-backed risk, not proven |
| Low      | `note` | candidate for review |
| Info     | `none` | **policy decision**: the scanner treats Info as "informational, not a problem", and SARIF `none` means the result does not indicate a problem |

The original `severity`, `confidence` and `kind` are preserved verbatim in
`result.properties`, so the coarser SARIF `level` loses no information and
`manual_review` findings are never silently promoted to an error.

## Column / location

- `runs[0].columnKind` = `unicodeCodePoints`.
- The internal `Finding.column` is a **1-based byte offset** within the
  (trimmed) snippet line. It is converted to a **1-based Unicode code-point
  column** before emission (`byte_col_to_codepoint_col`), so the column matches
  the snippet exactly. This is a conversion, not a relabelling.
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
- **Uniqueness (issue #10):** the fingerprint is unique per
  `(rule_id, file, line, snippet)` tuple — two findings that differ in any of
  those four fields get distinct fingerprints. In particular, two findings on
  the **same line** with **different snippets** (e.g. a rule later extended to
  report twice on one line) do **not** collide, so suppressing one does not
  suppress the other. This is pinned by the
  `stable_id_differs_for_same_line_different_snippet` unit test in
  `src/sarif.rs`.
- **Known limitation:** `column` is **not** part of the hash input, so two
  findings identical in `(rule_id, file, line, snippet)` but at different
  columns would share a fingerprint. No rule currently emits two such
  findings, and adding the column would change every existing fingerprint
  (invalidating baselines), so this is documented rather than changed. It is
  pinned by the `stable_id_collides_when_only_column_differs` unit test.
- SARIF output is deterministic across runs (unlike the JSON report, which
  carries `scanned_at_epoch`).

## Notices

`Report.notices` are emitted under `runs[0].properties.notices` (documented)
rather than as notification descriptors, to avoid referencing a
`reportingDescriptor` that is not defined in the run.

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
- locations carry `startLine`, and `startColumn` matches the snippet.
- deterministic output and stable fingerprints.

A full schema-conformance check against the SARIF 2.1.0 meta-schema remains
**not verified**.

## Tests

- Unit: severity mapping (all five), byte→code-point column conversion (ASCII,
  tab, multibyte), URI percent-encoding, fingerprint stability, fingerprint
  uniqueness for same-line/different-snippet findings (and the documented
  column limitation), top-level structure.
- Integration (real CLI): SARIF well-formedness, `manual_review` preservation,
  JSON regression, determinism, fingerprint stability, location/column
  consistency, URI percent-encoding for paths with spaces/reserved characters,
  and code-point columns for non-ASCII lines.

## Using SARIF output in CI

Run the scanner and save the report as a CI artifact:

```bash
stellar-upgrade-radar check . --format sarif > stellar-upgrade-radar.sarif
```

The file is a valid SARIF 2.1.0 document. Two distinct concerns are often
conflated:

1. **Producing SARIF** — done by this tool; validated against the SARIF 2.1.0
   schema in tests.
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
