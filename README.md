stellar-upgrade-radar

A narrow, evidence-bounded static linter for a small set of Stellar
Protocol 30 source-code and dependency patterns. It is **not** a general
Protocol 30 compatibility or application-readiness verdict.

# Overview

`stellar-upgrade-radar` looks for six specific kinds of static evidence
(literal strkey allowlists, selected SDK/XDR dependency versions,
brace-delimited `StellarValue` arm enumeration, whole-second close-time
candidates, plain-`Address` contract parameters, and one same-line
`MuxedAddress` storage-key shape). Bell, **Protocol 30**, activated on
mainnet on 2026-11-23 following the validator vote (testnet 2026-11-03).
Protocol 30 bundles three CAPs; coverage of them here is uneven:

- **CAP-84 (partial)** — muxed contract addresses, surfaced as a new strkey
  prefix `W`. Only address surfaces that are meant to receive such an address
  need to accept it: account/signer validation and a plain Soroban `Address`
  legitimately reject `W`. The rules see literal allowlists and two narrow
  Rust contract shapes, not regex/`startsWith`/length checks, databases,
  display, routing, SAC destination flow, exhaustive `SCAddress` handling,
  `to_muxed_id`, events, or indexers.
- **CAP-87 (essentially not covered)** — ML-DSA host functions for Soroban
  smart contracts. No rule checks ML-DSA imports, key/signature lengths,
  traps, CLI use, or feature gating. The only mention is explanatory text on
  an old-`soroban-sdk` manual-review note; that is not CAP-87 coverage.
- **CAP-88 (partial)** — millisecond-resolution ledger close times, adding
  `STELLAR_VALUE_SIGNED_MS` / `STELLAR_VALUE_EMPTY_TX_SET_MS` arms to
  `StellarValue` and a `closeTimeMs` field. The rules check selected SDK/XDR
  versions, brace-delimited named/numeric arm enumeration, and same-line
  whole-second candidates — not units, truncation, signatures, sorting,
  persistence, SCP behavior, or infrastructure versions.

**Not scanned at all:** events/indexers as such, and infrastructure pins
(Stellar Core, Horizon, RPC, Galexie, CLI binaries, Docker/compose, apt,
Terraform). This tool performs **static analysis only**, has known false
positives and false negatives (see "Current limitations"), and a clean scan
proves only that none of these six patterns fired. It does **not** replace
integration testing against a Protocol 30 node or SDK, and no ecosystem-wide
precision/recall claim is made here.

# Install

```bash
cargo install --git https://github.com/UprarLabs/stellar-upgrade-radar
```

Note what that installs: the moving current `main`, unpinned and without
`--locked`; no MSRV is declared. The tagged v0.1.0 release predates later
features and fixes documented here (including report schema 1.2), and ships
no prebuilt binaries. For a reproducible build, check out a specific commit
and build with `--locked`.

For a local build from source:

```bash
git clone https://github.com/UprarLabs/stellar-upgrade-radar
cd stellar-upgrade-radar
cargo build --release --locked
./target/release/stellar-upgrade-radar --help
```

# Usage

```bash
# Text report (default)
stellar-upgrade-radar check /path/to/project

# Structured JSON report
stellar-upgrade-radar check /path/to/project --format json

# Report only Medium and above
stellar-upgrade-radar check /path/to/project --min-severity medium
```

The path may be a project directory or a single file. A single *text* file is
scanned on its own (`files_scanned` 1; lockfile lookup is bounded to its
parent directory). A single binary, non-UTF-8, or unreadable file is not a
clean scan: the report lists it under `skipped`, `files_scanned` is 0, and
the exit code is 2. In a directory scan, binary (NUL in the first 8 KiB),
non-UTF-8, unreadable, and symlinked entries are likewise listed in
`skipped` (text and JSON; SARIF carries them as invocation warning
notifications) — but if at least
one file was scanned, skipped files alone do not change the exit code, so a
CI gate must inspect `skipped` itself if that matters. An empty directory
scans 0 files and exits 0. `files_scanned` counts every readable text file
walked, including prose and data files that no code rule applies to.
VCS/build directories (`.git`, `target`, `node_modules`, `.venv`, `venv`,
`dist`, `build`, `.hermes`), the tool's own config/baseline, and paths matched
by a bounded `.gitignore` subset (see `docs/RULES.md`) are excluded by design
and are not listed as `skipped`. Companion files (lockfiles, workspace
manifests, config, `.gitignore`) are fail-closed: symlinks and anything
canonicalizing outside the canonical scan root are refused at validation
time; validation and the subsequent open are separate path operations, so a
residual TOCTOU window remains under a concurrent writer (not race-free),
and a symlinked, non-regular, or outside-root config is a hard pre-report
error, not a notice (an uncanonicalizable directory or a config that cannot
be statted is treated as absent so the scan itself can report the root). A single-file scan's root is exactly that file's directory, so
parent directories are never consulted. Root-level skipped entries are
reported as `"."`, never an empty path.

## Suppression and baseline mode

To adopt the check as a CI gate without fixing every historical finding at
once, acknowledge known findings instead of ignoring the gate:

```toml
# .upgrade-radar.toml at the project root (discovered automatically)
[suppress]
rules = ["SUR-1001"]       # hide every finding of this rule
paths = ["src/legacy/**"]  # hide findings in these files
```

```bash
# Record current findings; later runs fail only on new ones.
stellar-upgrade-radar check /path/to/project --baseline-write
stellar-upgrade-radar check /path/to/project   # exit 0 while nothing is new
```

Hidden findings at/above the severity threshold are not silently dropped:
they appear in the JSON report's `suppressed` array with the reason
(`config: rule SUR-1001`, `config: path src/legacy/**`, or `baseline`), and
the text output prints them; SARIF omits suppressed findings, and findings
below `--min-severity` are dropped before suppression is considered.
Refreshing with `--baseline-write` re-records every finding currently
visible at/above the threshold after config suppression. It fails closed
on incomplete scans: `--baseline-write` on a single file or special file
(FIFO/socket/device), an empty or generic-text-only root (README/LICENSE/
notes/empty text is not source scope), an unscannable root, or a scope that
could not be established completely is refused — old baseline byte-identical,
exit 2. Any report error or protected file (malformed/refused companion,
malformed manifest, or an unsupported/unintelligible Stellar SDK
declaration — itself a report error) likewise refuses the refresh
before any write: old baseline byte-identical, exit 2 on `--baseline-write`.
Only skipped-file warnings without errors or protection still merge, carrying
over old entries for the skipped files. When the baseline cannot be read, the scan report is still printed
(unsuppressed) with an `ERROR:` notice in text/JSON and
`executionSuccessful: false` in SARIF, nothing is written, and the exit code
is 2; config errors, by contrast, are pre-report. But a refresh
at a higher `--min-severity`, or with new config suppressions, records only
that narrower set. Baseline identity is exact `(rule_id, file, line,
snippet)`: moving or editing the flagged line makes it new again, and
identical duplicates collapse to one entry. Unknown rule ids, unknown
fields, and malformed config or baseline fail with exit code 2. Full details:
[`docs/SUPPRESSION-BASELINE.md`](docs/SUPPRESSION-BASELINE.md).

## Exit codes

| Code | Meaning |
|------|---------|
| 0    | Scan completed, no findings at/above the threshold. Also an empty/ignored-only/generic-text-only root (the report says no source-scope files were scanned), and known `skipped` files (binary/non-UTF-8/symlink/unreadable file — a warning: the entry was enumerated) beside scanned files. |
| 1    | Scan completed with one or more findings. |
| 2    | Bad input, or an incomplete/errored scan: scope could not be enumerated or established (unlistable directory, entry error, rejected `.gitignore`), a malformed/wrong-shape validated structured manifest or consulted companion (refused companions included — text lockfiles such as yarn/pnpm/poetry/uv/mix too, not only structured ones; genuinely absent ones are not errors; an unsupported or unintelligible Stellar SDK declaration errors too, while garbage text without a Stellar declaration may not — see `docs/RULES.md`), the root changed during the operation, baseline unavailable or refresh refused, malformed config, or nothing scannable while `skipped` is non-empty. **2 beats 1** — findings may also be present; the result is never clean. |

Breaking change: incomplete scans that once could exit 0 now exit 2, so a
CI gate scanning `.` fails on e.g. a symlinked/non-UTF-8 `.gitignore`, an
unlistable directory, or a malformed manifest instead of reporting success.
Do not paper over it with `|| true`; distinguish findings from errors:

```bash
set +e
stellar-upgrade-radar check . --format json > report.json
code=$?
set -e
case "$code" in
  0) ;;                                   # completed, no findings
  1) echo "findings"; exit 1 ;;           # completed, findings
  *) echo "incomplete/errored scan"; exit 2 ;;
esac
```

JSON consumers must likewise check the exit status and `ERROR:` notices,
not only `findings` (see `docs/REPORT-SCHEMA.md`). Exit 0 is not proof of
readiness, of a non-empty scan, or of zero skipped files.

# GitHub Action

A reusable Action (`.github/actions/upgrade-radar/`) runs the check on a Unix
runner with `rustup`. Findings fail the step by default
(`fail-on-findings: true`): CLI exit 1 sets `status=findings` and the step
fails, so an existing gate keeps gating with no extra gate step. Set
`fail-on-findings: false` only to read the `status`/`exit-code` outputs and
gate yourself. CLI exit 2 (or an unexpected code or invalid input) sets
`status=error` and always fails the step, opt-out or not; exit 0 is
`status=clean` (subject to the empty/skipped caveats above).

```yaml
jobs:
  upgrade-radar:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
      - name: Check six Protocol 30 patterns
        id: radar
        uses: UprarLabs/stellar-upgrade-radar/.github/actions/upgrade-radar@445da22609c483210b29aa22735e433f7fd11f6e
        with:
          path: .
          min-severity: medium
```

Inputs are `path` (default `.`), `min-severity` (exactly `info`, `low`,
`medium`, `high`, or `critical`; default `low`), and `fail-on-findings`
(exactly `true` or `false`; default `true`, anything else fails closed);
there are no config, format, baseline, or SARIF-upload inputs. Inputs pass
through `env:`, quoted, with `--` before the path, never shell interpolation.
The Action builds from source with a pinned Rust toolchain and a cached cargo
build; v0.1.0 ships no prebuilt binaries. No release tag contains this
contract yet, so the examples pin a full, immutable commit SHA (the
fail-on-findings fix itself), never a moving branch ref; local-path use is
not Marketplace availability. The Action script is tested locally against
the real binary, and GitHub-hosted CI and Action self-checks have run green
on this stack (clean, findings failing by default, findings outputs under
the opt-out, an errored scan failing even with the opt-out, and
`min-severity` filtering); outputs from a failed composite step are not
relied on. See `.github/actions/upgrade-radar/README.md`.

# Output

The default `--format text` output prints a header and summary line, one
block per finding, and finally the report's notices — the static-analysis
caveats that also appear in the JSON `notices` array and the SARIF report.

`--format json` emits a stable-schema report. The shape is versioned by
`schema_version` (currently `"1.2"`):

```jsonc
{
  "schema_version": "1.2",
  "tool": { "name": "stellar-upgrade-radar", "version": "0.1.0" },
  "target": { "path": ".", "protocol_version": 30, "protocol_name": "Bell", "scanned_at_epoch": 1728000000 },
  "summary": {
    "files_scanned": 3,
    "files_with_findings": 1,
    "findings": 2,
    "by_severity": { "high": 1, "medium": 1 },
    "by_rule": { "SUR-1001": 1, "SUR-1002": 1 }
  },
  "findings": [
    {
      "rule_id": "SUR-1001",
      "title": "Strkey allowlist omits W-address (CAP-84/SEP-23) variant",
      "severity": "high",
      "confidence": "high",
      "kind": "static",
      "file": "src/validate.rs",
      "line": 12,
      "snippet": "... ['G','M','C','B','X','T'] ...",
      "explanation": "...",
      "sources": ["https://github.com/stellar/stellar-protocol/blob/master/core/cap-0084.md"],
      "recommendation": "...",
      "limitations": "..."
    }
  ],
  "rules": [
    { "id": "SUR-1001", "title": "...", "description": "...", "severity": "high",
      "status": "implemented", "protocol": "30", "cap": "CAP-84", "limitations": "..." }
  ],
  "notices": [ "..." ]
}
```

Optional arrays, omitted when empty: `suppressed` (schema 1.1) and
`skipped` (schema 1.2, additive; entries are `{file, reason}` with reason
`binary`, `non-utf8`, `unreadable`, or `symlink`).

Every finding carries `sources` (authoritative URLs), a `severity`, a
`confidence`, and a `kind`. The JSON wire values are exactly `static` and
**`manualreview`** (no underscore — serde's lowercase rename; SARIF
`properties.kind` and prose use `manual_review`/manual-review, so JSON
consumers must match `manualreview`). `static` means the rule's structural
pattern matched, not that breakage is proven in context. `column`, when
present (currently only SUR-1001), is a 1-based **byte** offset within the
trimmed snippet line, not Unicode code points and not an offset in the raw
indented line. `SUR-*` IDs are intended to stay stable; a rule that changes
scope should get a new ID.

The report shape is machine-readable: the committed JSON Schema is
[`docs/report.schema.json`](docs/report.schema.json), and
[`docs/REPORT-SCHEMA.md`](docs/REPORT-SCHEMA.md) documents the
`schema_version` semantics and the breaking-change rules. `schema_version`
is `MAJOR.MINOR` for the report shape only (independent of the crate
version in `tool.version`): consumers should gate on it and refuse versions
they do not understand. A MAJOR bump means a breaking change (renamed or
removed field, narrowed type or enum, a field becoming required); a MINOR
bump means an additive change (a new optional field, a new rule ID). The
schema and the emitter are meant to change together. The test suite
validates specific generated reports against the schema — a fixture-corpus
report, a report with `suppressed`, a synthetic error-bearing report, and a
CLI malformed-companion error report, plus negative missing/unknown-field
cases — not every possible report variant (no explicit schema validation of a
populated `skipped` report).
A report that fails the schema is still a bug, not a consumer problem.
SARIF output is SARIF-2.1.0-shaped and structure-tested only; it has **not**
been validated against the external SARIF meta-schema (see `docs/SARIF.md`).

# Rules

Severity/confidence/kind below are what findings actually carry, not just the
rule-level default in the report's `rules` array. Code-rule findings
(SUR-1001/1003/1004/1005/1006) in test/mock/fixture-like paths are downgraded
to Low/manual-review; dependency findings keep their severity. All six rules
report status `implemented`.

| ID | CAP | Finding severity / confidence / kind | Narrow scope |
|----|-----|----------------------------------------|--------------|
| SUR-1001 | CAP-84 | High / High / `static` | Literal strkey prefix/version-byte allowlists in source code |
| SUR-1002 | CAP-84, CAP-88 | High, Medium, or Low / High or Low / `static` or manual-review | Selected Rust/JS/TS/Deno/Python/Go/Elixir SDK versions |
| SUR-1003 | CAP-88 | High / Medium / `static`, or Low / Low / manual-review | Brace-delimited `StellarValue` match/switch blocks |
| SUR-1004 | CAP-88 | Low / Low / manual-review | Same-line whole-second close-time candidates |
| SUR-1005 | CAP-84 | Low / Low / manual-review | Plain-`Address` parameters of Rust contract entry points |
| SUR-1006 | CAP-84 | Medium / High / `static` | Same-line bare `MuxedAddress` storage key, Rust |

Code rules run only on recognized source extensions; prose, Markdown,
JSON/text data, and generated reports never produce code-rule findings, and
comments are blanked before code shapes are read (SUR-1004's explicit-phrase
shape deliberately also reads raw source lines, including comments).
Generated *source* code is scanned like any other source unless it sits in an
excluded or gitignored path. SUR-1002 dispatches on exact manifest names
(plus `deno.lock`). See [`docs/RULES.md`](docs/RULES.md) for exact behavior
and limitations, [`docs/PROTOCOL-SOURCES.md`](docs/PROTOCOL-SOURCES.md) for
the dated source registry, and [`docs/SARIF.md`](docs/SARIF.md) for the
`--format sarif` emitter.

# Development

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md).

# Current limitations

- **Static only, narrow patterns.** No runtime, network, deployed-ledger,
  data-flow, or type checking. A clean scan does not prove readiness; a
  `static` finding is a matched pattern requiring confirmation, and a
  manual-review finding is only a prompt. Test counts are not coverage, and
  the dated corpus counts in `docs/LIMITATIONS.md` are not an ecosystem-wide
  precision figure, and recall is unmeasured.
- **CAP-87, events/indexers, infrastructure:** essentially/absent as stated
  in the Overview. No ML-DSA, `to_muxed_id`/event/Horizon/RPC indexer, SAC
  flow, exhaustive `SCAddress`, SCP/signature, or Core/Horizon/RPC/Galexie/
  CLI/Docker/apt/Terraform checks.
- **`SUR-1001`** sees literal allowlists with per-unit context only.
  Regex, `startsWith`, length, database/display/routing validation,
  dynamically built allowlists, string/packed shapes below its thresholds,
  and library-delegated validation are missed (the last is also not verified).
  Account/signer-named validation is excluded by name, which can both spare
  correct code and hide a misnamed surface. A char allowlist fires only when
  its code unit (the possibly multiline bracket array plus two preceding code
  lines, comments/strings blanked) contains a proven Stellar term (`strkey`,
  `muxed`, or `scaddress`) and at least three unique non-`W` prefixes; generic
  names, predicates, or matching chars alone never fire, so a real allowlist
  whose only context is a comment is missed — `examples/not-ready` is exactly
  that false negative. Version bytes require `strkey`/`muxed` specifically.
- **`SUR-1002`** reports SDK versions, not runtime or on-chain compatibility.
  Rust `Cargo.toml`/`Cargo.lock` are parsed as TOML (all declaration tables
  and forms, per-package lock edges where available, transitive-only old
  `stellar-xdr` as Low/manual-review, scan-root-bounded lockfile search);
  excluded workspace members and patch/replace are not modelled, and Rust
  prereleases are thresholded on major only. JS `package.json` and
  `package-lock.json`/`deno.lock` are parsed as JSON (dependencies,
  devDependencies, optionalDependencies — not peerDependencies; npm aliases
  and obsolete `soroban-client` handled), while yarn/pnpm and Python/Elixir
  lockfiles are heuristic text scans. JS is Ready only on 17.3+ within major
  17: **16.4.0 is not ready** (its notes say `Address`, `scValToNative`, and
  helpers throw on muxed contract addresses; reported Predates/Medium),
  16.4.1+/16.5+ and other majors are unverified Low/manual-review, never
  auto-Ready. Go is Ready only on 0.8+ within 0.x. Python/Elixir had no
  verified Protocol 30 release in the 2026-10 registry and stay
  manual-review; that registry has not been re-verified since. A manifest
  range is never the resolved version: a JS npm constraint is evaluated whole
  (every `||` alternative and AND comparator) and is Ready only when every
  alternative admits only the verified line, so `17.3.0 || 12.0.0` is a
  finding and an unbounded `>=17.3.0` alone is manual-review; dist-tags,
  URL/`file:`/`workspace:`/`catalog:` specifiers, and invalid/unsatisfiable
  Stellar constraints are errors (exit 2), as are unintelligible
  Python/Go/Elixir Stellar declarations (common multiline Python dependency
  arrays are detected; `peerDependencies` is still never read). Non-Rust
  prereleases are never auto-Ready.
- **`SUR-1003`** requires both CAP-88 arms per brace-delimited block, named
  or numeric 3/4 (numeric only when the header/signature identifies a
  `StellarValue`). A non-panicking wildcard/default or numeric-only evidence
  is Low/manual-review; a panicking wildcard can still yield High. Multiline
  arms, Python `match`, macros, opaque library decoders, helper-delegated
  handling, and raw-string/nested-comment edge cases in the comment/string
  blanker are out of scope or can mis-track. Panic detection blanks comments
  and strings and needs a real panic token (e.g. `panic!`/`panic(`;
  `panic_count` and `log("panic")` do not count), but the arm body window is
  the arm line plus two lines, so nearby code can be misattributed.
- **`SUR-1004`** is same-line only: an explicit one-second phrase next to a
  close-time reference, or two whole-second close-time identifiers compared
  on one code line. Aliases, multi-line expressions, units/truncation/
  sorting/persistence are missed.
- **`SUR-1005`** reads only entry-point parameter lists directly inside a
  Rust `#[contractimpl]` block (`pub fn`, or `fn` in a trait impl). Whether
  an entry point *should* accept `W` is a design decision; macro-expanded
  signatures, aliases, qualified paths, and generic wrappers are missed.
- **`SUR-1006`** is Rust, same-line, bare-identifier, function-scoped
  `MuxedAddress` keys only; a plain `Address` key is never flagged.
  One-argument `get(&who)`/`has`/`remove` and `set` are detected;
  `DataKey::Balance(who)`, multiline chains, tuples/vectors, helpers,
  `extend_ttl`, shadowing, and cross-function flow are missed.
- **Scanning/reporting.** `.gitignore` support is a bounded subset (no `?`,
  character classes, escapes, global/exclude files). Binary detection is a
  NUL in the first 8 KiB. SARIF omits suppressed findings, carries skipped
  files and errors only as invocation notifications, and is not externally
  meta-schema verified. Baseline identity
  includes exact line and snippet (above).
- **Protocol 30 activated on mainnet on 2026-11-23.** Findings describe
  structural risk relative to the live upgrade, within the narrow scopes
  above.

# Project status and evidence

The crate is still `0.1.0`. The tagged v0.1.0 release predates the contracts
documented here; no breaking release, tag, prebuilt binary, or Marketplace
listing has been published for them (the Action examples pin a full commit
SHA instead), and no external adoption or production-readiness claim is
made. GitHub-hosted CI has run green on this stack. The nine-repository
corpus, rescanned at the same SHAs with the stack as it stood before the
2026-12-12 P1 remediation and not rerun after those fixes, went from 393 to
364 findings, 142 to 31 false positives, and 114 to 0 High-severity false
positives, with recall unmeasured. Migration requirements are in
[`docs/MIGRATION.md`](docs/MIGRATION.md); residual risks and the full corpus
evidence and limits are in [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md).

# License

Dual licensed under MIT or Apache-2.0, at your option (`Cargo.toml`:
`MIT OR Apache-2.0`). Copyright (c) 2026 UprarLabs. See
[`LICENSE-MIT`](LICENSE-MIT) and [`LICENSE-APACHE`](LICENSE-APACHE).
