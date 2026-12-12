# JSON report schema: versioning and breaking-change rules

The machine-readable report (`stellar-upgrade-radar check --format json`)
is versioned by its `schema_version` field. The committed schema lives at
[`docs/report.schema.json`](report.schema.json) and documents exactly what
`src/report.rs` emits for the current version. Consumers should gate on
`schema_version` and refuse (or warn on) versions they do not understand.

Current version: **`1.2`**. 1.1 added the optional `suppressed` array for
config/baseline-hidden findings (#16); 1.2 added the optional `skipped`
array (`{file, reason}`, reason `binary` / `non-utf8` / `unreadable` /
`symlink`, omitted when empty) — both additive, non-breaking changes.
1.2 also corrected the schema description of `findings[].column` (a 1-based
byte offset within the trimmed snippet line, not Unicode code points); the
emitted value itself did not change.

## Errors in 1.2 (typed in memory, `ERROR:` notices on the wire)

Schema 1.2 has no error field and forbids extra properties
(`additionalProperties: false`). The report model therefore keeps errors in
a typed in-memory field (`Report.errors`, never serialized) and mirrors each
one into `notices` as a string beginning exactly `ERROR:`; identical errors
are recorded once. A report carrying an `ERROR:` notice is incomplete or
unsuppressed — an empty `findings` list beside it is **not** a clean result,
and structural schema validity alone never proves a scan succeeded. In SARIF
the same state is standard invocation data, not ad-hoc properties:
`runs[0].invocations[0].executionSuccessful` is `false` whenever the report
carries an error, with one `level: "error"` tool-execution notification per
error and one `level: "warning"` notification per `skipped` entry.

This section documents the report contract only. Which scan and CLI
conditions populate `errors`/`skipped`, and the exit code they drive, are
wired up by the scanner and CLI slices that follow this one in the stack;
this slice does not by itself change what a real scan records.

## What `schema_version` means

`schema_version` is `MAJOR.MINOR` for the report shape only — it is
independent of the crate version in `tool.version`:

- `MAJOR` bumps on a **breaking** change (below).
- `MINOR` bumps on a **non-breaking, additive** change.
- The schema file and `src/report.rs` change in the same commit. A report
  that fails the committed schema is a bug, and
  `tests/integration.rs` (`json_report_validates_against_published_schema`)
  fails CI on any drift between the emitter and the schema.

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
the `ManualReview` variant in `src/report.rs` — while the SARIF output and
the human docs write `manual_review`. Renaming the wire value to
`manual_review` would be a breaking (MAJOR) change and belongs in a
separate PR; the schema documents reality, and the validation test is what
caught the difference.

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
   per the rules above; update the `report_schema_is_1_2` unit test.
3. Update the README example and this document if the shape changed.
4. `cargo test --all-targets` must pass — the schema-validation test
   generates a fresh report and validates it, and the negative test proves
   the schema rejects missing and unknown fields.
5. Never silently change the shape: a field rename is a MAJOR bump with a
   CHANGELOG entry, not a quiet edit.

## Validator choice

The test validates reports with the [`jsonschema`](https://crates.io/crates/jsonschema)
crate, the de-facto standard Rust JSON Schema validator: full draft
2020-12 support, actively maintained, and already the validator the
ecosystem's tooling converges on. It is a **dev-dependency only** — the
release binary never links it, so the shipped CLI stays dependency-lean.
No hand-rolled structural check was used: a real validator is what makes
the test fail on genuine schema drift instead of on whatever fields the
test author remembered to assert.

## Validating a report by hand

```sh
cargo build --release
./target/release/stellar-upgrade-radar check tests/fixtures --format json > /tmp/report.json
cargo test --all-targets json_report_validates_against_published_schema
```

The test above is the authoritative check: it generates a fresh report
from the fixture corpus and validates it against the committed schema.
