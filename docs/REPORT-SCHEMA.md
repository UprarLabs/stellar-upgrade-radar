# JSON report schema: versioning and breaking-change rules

The machine-readable report (`stellar-upgrade-radar check --format json`)
is versioned by its `schema_version` field. The committed schema lives at
[`docs/report.schema.json`](report.schema.json) and documents exactly what
`src/report.rs` emits for the current version. Consumers should gate on
`schema_version` and refuse (or warn on) versions they do not understand.

Current version: **`1.2`**. 1.1 added the optional `suppressed` array for
config/baseline-hidden findings (#16); 1.2 added the optional `skipped` (root-level unscannable entries use `file: "."`, never an empty string)
array (`{file, reason}`, reason `binary` / `non-utf8` / `unreadable` /
`symlink`, omitted when empty) — both additive, non-breaking changes.
SARIF carries no such arrays, but skipped files and errors appear as
invocation notifications.

## Error semantics in 1.2 (`ERROR:` notices)

Schema 1.2 has no error field and forbids extra properties, so every
report error is a `notices` string beginning exactly `ERROR:` — baseline
unavailable, scan scope incomplete (unlistable directory, entry error,
rejected `.gitignore`), malformed/wrong-shape validated structured manifest or consulted companion (refused included, text lockfiles too; genuinely absent excluded; unsupported/unintelligible Stellar SDK declarations included; garbage text without one may not error), root
changed, refused refresh, or nothing scannable beside skipped files. This
prefix is the contract: a report carrying one is incomplete or
unsuppressed, an empty `findings` list beside it is **not** clean, and the
CLI exits 2 (beating 1). Consumers must check the exit status and these
notices, not only `findings`. `skipped` alone is a warning (an enumerated
entry that was binary/non-UTF-8/symlink/unreadable); errors mean scope or
assessment could not be established. The JSON Schema validates structure
only — it cannot and does not validate this error semantics. No schema
version change: shape is unchanged. A refused `--baseline-write` is such an `ERROR:`/exit-2 case; protected
state itself is not serialized, but every current protection path also
records a report error, so protection never presents as clean.

## What `schema_version` means

`schema_version` is `MAJOR.MINOR` for the report shape only — it is
independent of the crate version in `tool.version`:

- `MAJOR` bumps on a **breaking** change (below).
- `MINOR` bumps on a **non-breaking, additive** change.
- The schema file and `src/report.rs` are meant to change together. A report
  that fails the committed schema is a bug. Tests validate specific generated
  reports — the fixture corpus
  (`json_report_validates_against_published_schema`), a report with
  `suppressed`, a synthetic error-bearing report, and a CLI
  malformed-companion error report — plus negative missing/unknown-field
  cases. No explicit schema validation of a populated `skipped` report. That catches drift in those
  shapes; it is not validation of every possible report variant.

## Breaking changes (bump MAJOR)

- Renaming, removing, or moving a field.
- Narrowing a field's type or enum (e.g. removing a `severity` value).
- Making a previously optional field required, or a previously nullable
  field non-nullable.
- Changing the meaning of a field or of an enum value.
- Changing the meaning of a stable rule ID (`SUR-*` IDs never change
  meaning; a rule that changes scope gets a new ID).

Known quirk (documented, not fixed here): the JSON wire value for a
manual-review finding is `manualreview` — serde's `lowercase` rename of
the `ManualReview` variant in `src/report.rs` — while SARIF
`properties.kind` writes `manual_review`. JSON consumers must match
`manualreview`. Renaming the wire value would be a breaking (MAJOR) change
and belongs in a separate PR; the schema documents reality.

Column semantics (also reality, not the obvious reading): JSON `column`,
when present (currently only SUR-1001), is a 1-based **byte** offset within
the **trimmed snippet line** — not Unicode code points, and not an offset
in the raw indented source line. SARIF converts that byte offset to a
code-point column within the same trimmed snippet.

## Non-breaking changes (bump MINOR)

- Adding a new **optional** field (never required at first; `notices` was
  introduced this way).
- Adding a new rule ID to `rules` / `summary.by_rule` — rule IDs are data,
  not schema.
- Adding new enum values only where consumers are documented to treat
  unknown values as "unrecognized, keep scanning" — new `severity` or
  `kind` values are breaking unless that tolerance is documented first.

## Rules for changing the report

1. Update `src/report.rs` and `docs/report.schema.json` together.
2. Bump `schema_version` in `Report::new` (and the `const` in the schema)
   per the rules above; update the `report_schema_is_1_2` unit test (rename it
   with the version).
3. Update the README example and this document if the shape changed.
4. `cargo test --all-targets` must pass — schema tests validate the
   fixture-corpus, `suppressed`, and error-bearing reports named above, and the
   negative test proves the schema rejects missing and unknown top-level
   fields. Add a validated variant when you add a shape.
5. Never silently change the shape: a field rename is a MAJOR bump with a
   CHANGELOG entry, not a quiet edit.

## Validator choice

The tests validate those reports with the
[`jsonschema`](https://crates.io/crates/jsonschema) crate (draft 2020-12),
a **dev-dependency only** — the release binary never links it. No
hand-rolled structural check was used: a real validator fails on genuine
schema drift in the validated shapes instead of only on whatever fields the
test author remembered to assert.

## Validating a report by hand

```sh
cargo build --release
./target/release/stellar-upgrade-radar check tests/fixtures --format json > /tmp/report.json
cargo test --all-targets json_report_validates_against_published_schema
```

That test generates a fresh fixture-corpus report and validates it against
the committed schema; it does not validate `/tmp/report.json` or every
variant. Use any draft-2020-12 validator against
`docs/report.schema.json` to check a report of your own.
