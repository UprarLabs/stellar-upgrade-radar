# Contributor issue queue — historical snapshot

> **Historical, not current.** This is a 2026-12-08 snapshot of the queue,
> kept for reference. Its premises predate later detection, baseline, and
> Action changes and report schema 1.2; several issues may be partly or
> wholly obsolete (Cargo multiple versions and lockfile bounds, braces in
> literals, peer/dev dependency handling, and the `MS_CLOSE_TIME` premise all
> changed). The live GitHub issues are the source of truth, and this file has
> not been re-triaged or re-verified against them. Re-triage before assigning
> anything; do not read counts, labels, or dates below as current. Product
> claims in `README.md` and `RULES.md` win over this file.

Each open issue carries one `area:*` label, and every body states scope +
acceptance criteria. Complexity labels are not used on GitHub issues in this repo. Issues labelled
`good first issue` are the best-scoped, self-contained starting points for
new contributors.

## Open queue (triaged 2026-11-29; re-synced 2026-11-30; Phase 1 wrap-up 2026-12-08)

| # | Title | Area | Good first issue |
|---|-------|------|------------------|
| 22 | Add a diff subcommand comparing two JSON scan reports | area:report | |
| 21 | Generate a protocol-readiness badge from a scan report | area:cli | |
| 20 | Add opt-in --fix auto-remediation for mechanical SUR-1001 findings | area:cli | |
| 19 | Multi-protocol packs: data-driven protocol definitions and a --protocol option | area:rules | |
| 18 | Publish an ecosystem readiness scan: radar results on well-known public Stellar projects | area:docs | |
| 17 | Build a structured regression corpus and a rule-author guide | area:docs | |
| 14 | Detect stellar-xdr feature-flag use and verify decoder arm coverage (SUR-1003) | area:rules | |
| 13 | Extend SUR-1001 to strkey-decoding call sites and prove M-address handling is not conflated | area:rules | |
| 11 | Formalize the protocol source registry as a versioned, testable data file | area:sources | |
| 9 | SUR-1002: Rust Cargo.lock search bound is undocumented and untested at the boundary | area:dependencies | ✅ |
| 8 | Tests: binary-file detection boundary (8 KiB NUL window) is untested | area:tests | ✅ |
| 5 | SUR-1002: JavaScript rule does not distinguish dependencies from devDependencies/peerDependencies | area:dependencies | |
| 3 | SUR-1003: ignore braces inside string/char literals when counting blocks | area:parser | |
| 2 | SUR-1003: detect multiline match arms where pattern and `=>` are on different lines | area:rules | |
| 1 | SUR-1002: degrade to manual_review when Cargo.lock lists multiple versions of the same crate | area:dependencies | |

Open issues: 15; `good first issue` 2 (#8, #9).

## Closed in that period (7, historical)

| # | Title | Closed | Commit |
|---|-------|--------|--------|
| 4 | CLI: scanning a single file path reports zero findings and exits 0 | 2026-11-27 | 27604e7 |
| 6 | CLI: static-analysis notices are omitted from the default text output | 2026-11-27 | ccf4fe9 |
| 12 | Version the JSON report and publish a JSON Schema | 2026-12-01 | 218aff4 |
| 10 | SARIF: partialFingerprints uniqueness for same-line findings is untested | 2026-12-02 | 18be2b0 |
| 15 | Publish a reusable GitHub Action for upgrade-readiness checks | 2026-12-04 | a8efcfa |
| 7 | SUR-1002: JavaScript lockfile search bound is undocumented and untested at the boundary | 2026-12-05 | dc7068e |
| 16 | Add `.upgrade-radar.toml` suppression and baseline mode | 2026-12-07 | ccb791f |

Each issue lists independent acceptance criteria so a contributor can take it
as a self-contained task.

---

## ISSUE 1 — Formalize the protocol source registry

**Live issue:** #11 · **Area:** area:sources

**Title:** Turn `docs/PROTOCOL-SOURCES.md` into a versioned, testable source registry

**Body:**
Move the source registry from a hand-written markdown file into a machine-readable
data file (e.g. `data/sources.yaml` or a Rust `static` table) that is loaded by
`src/sources.rs` and verified at test time. Each entry must include: `id`, `url`,
`claim`, and the CAP/SEP/protocol version it applies to.

Acceptance criteria:
- `src/sources.rs` loads entries from the data file (or an equivalent
  generated source) and returns the same public `SOURCES` list.
- A test asserts every entry's URL is reachable (HTTP 2xx/3xx) and that its
  `claim` string is non-empty.
- `docs/PROTOCOL-SOURCES.md` is regenerated or kept in sync.
- `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
  and `cargo test --all-targets` pass.

Internal estimate: Small (1-2 days).

---

## ISSUE 2 — Stabilize the JSON report schema and add a schema document — ✅ CLOSED 2026-12-01 (commit 218aff4)

**Live issue:** #12 · **Area:** area:report · **Good first issue** (closed)

**Title:** Version the JSON report and publish a JSON Schema

**Body:**
The CLI emits JSON with `schema_version`. Make that contract explicit by adding a
committed JSON Schema (`docs/report.schema.json`) and a test that validates a
freshly emitted report against it. Document breaking-change rules for the schema
in `docs/`.

Acceptance criteria:
- A JSON Schema file describes the report, including every field currently
  emitted by `src/report.rs`.
- A test generates a report (JSON) and validates it against the schema.
- `README.md` links to the schema and documents `schema_version` semantics.
- CI passes.

Internal estimate: Small-Medium.

---

## ISSUE 3 — Extend SDK dependency detection with verified minimums  — ✅ IMPLEMENTED

**Title:** Ground SUR-1002 for JS/Python/Go/Elixir SDKs with verified Protocol 30 minimums

**Status:** implemented in `src/rules/dependency_sdk.rs` (historical entry; behavior has since changed — see `docs/RULES.md`).

**Body:**
`SUR-1002` compares Rust crate majors (`stellar-xdr`, `soroban-sdk`) against
verified crates.io lines, and now also covers the JS (`@stellar/stellar-sdk`),
Python (`stellar-sdk`), Go (`github.com/stellar/go-stellar-sdk`) and Elixir
(`stellar_sdk`) SDKs from their release pages. Each ecosystem ships a
manifest+lockfile check with fixtures.

Acceptance criteria — all met:
- `docs/PROTOCOL-SOURCES.md` records each ecosystem's dated Protocol 30
  line with a citation URL (corrected: JS Ready only 17.3+ within major 17,
  16.4.0 not Ready and 16.4.1+/16.5+ unverified; Go 0.8+ within 0.x;
  Python and Elixir: none verified as of 2026-10).
- `SUR-1002` flags pre-Protocol-30 versions for JS and Go (Medium/Static), with
  negative fixtures proving current versions pass; Python and Elixir are
  manual-review because no verified Protocol 30 release exists.
- Sources are attached to each finding.
- Tests passed at the time (99 total then; not the current count).

Internal estimate: Medium (2-4 days). — closed.

---

## ISSUE 4 — Widen the W-address rule and add negative fixtures

**Live issue:** #13 · **Area:** area:rules

**Title:** Extend SUR-1001 to strkey-decoding call sites and prove M-address handling is not conflated

**Body:**
`SUR-1001` detects literal allowlists that omit `W`. Extend detection to call
sites of strkey decoding helpers (e.g. functions named `decode_strkey`,
`strkey::decode`, `Address::from_str`) and ensure a muxed **account** (`M`) path
that does not handle `W` is not silently treated as correct. Add fixtures that
must **not** trigger.

Acceptance criteria:
- New positive fixtures that trigger the rule.
- New negative fixtures (including M-only handling and already-W-aware code)
  that produce no finding.
- Assertions added to `tests/integration.rs`.
- Limitation text in `docs/RULES.md` updated to match the new coverage.

Internal estimate: Small (1-3 days).

---

## ISSUE 5 — XDR / CAP-88 analysis: feature-flag and arm coverage

**Live issue:** #14 · **Area:** area:rules

**Title:** Detect stellar-xdr feature-flag use and verify decoder arm coverage

**Body:**
[Premise needs re-checking: the 2026-10 check in `docs/COMPETITORS.md` found
no `MS_CLOSE_TIME` consumer feature in the released crate.] The issue as
written claims `stellar-xdr` gates the CAP-88 arms behind that flag.
Extend `SUR-1003` to (a) flag projects that enable `stellar-xdr` without the
millisecond feature, and (b) verify that decoder sites handle the two new arms.
Use fixtures and keep the false-positive rate auditable.

Acceptance criteria:
- A fixture where stellar-xdr is used without the ms feature produces a finding.
- A fixture where all four arms are handled produces no finding.
- Numeric-discriminant matches are manual-review (JSON `manualreview`), Low
  severity, in current code; named-arm and panicking-wildcard cases can be High.
- Tests pass; `docs/RULES.md` limitations updated.

Internal estimate: Medium-Large (3-6 days).

---

## ISSUE 6 — GitHub Action integration — ✅ CLOSED 2026-12-04 (commit a8efcfa)

**Live issue:** #15 · **Area:** area:ci

**Title:** Publish a reusable GitHub Action for upgrade-readiness checks

**Body:**
Add a composite/reusable GitHub Action (`.github/actions/upgrade-radar/action.yml`)
that runs the CLI on a repository and fails when findings meet a configurable
severity threshold. Include an example workflow and documentation.

Acceptance criteria:
- Action YAML runs the CLI via a prebuilt or cached binary and honors
  `min-severity` and `path` inputs.
- Exit-code semantics are preserved (1 on findings).
- Example workflow in `README.md`.
- Action is lintable (actionlint) or documented as such.

Internal estimate: Small (1-2 days).

---

## ISSUE 7 — Baseline and suppression support — ✅ CLOSED 2026-12-07 (commit ccb791f)

**Live issue:** #16 · **Area:** area:cli

**Title:** Add `.upgrade-radar.toml` suppression and baseline mode

**Body:**
Allow projects to acknowledge known findings without editing code, so the tool
can serve as a CI gate over time. Implement a config file that can suppress by
rule id and/or file path, plus a baseline mode that records current findings and
fails only on new ones.

Acceptance criteria:
- Config parsing with validation and helpful errors.
- Suppression and baseline behavior with regression tests.
- Documentation in `docs/` and `CONTRIBUTING.md`.
- Tests pass; clippy clean.

Internal estimate: Medium (2-4 days).

---

## ISSUE 8 — Documentation and regression corpus

**Live issue:** #17 · **Area:** area:docs

**Title:** Build a structured regression corpus and a rule-author guide

**Body:**
Turn the ad-hoc fixtures into a documented corpus with per-fixture expected
outcomes, and write a concise rule-author guide covering how to add a rule,
write fixtures, and bound confidence. This is the onboarding path for new
contributors.

Acceptance criteria:
- A corpus manifest mapping each fixture file to its expected rule results.
- A CI check that diffs actual vs. expected fixture results.
- `docs/RULES.md` gains an explicit "authoring a new rule" checklist.
- All tests pass.

Internal estimate: Medium (2-4 days).
