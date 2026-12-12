# Rule architecture

A **rule** is one narrow static-pattern check — not a readiness verdict. Each rule:

- Has a stable ID (`SUR-1001`, `SUR-1002`, ...). The `SUR-` prefix denotes
  *Stellar Upgrade Radar*. IDs never change meaning across releases; a finding
  is always attributable to the rule that produced it.
- Declares a default `severity` (Critical > High > Medium > Low > Info) and
  `kind` at definition time; individual findings carry their own severity,
  `confidence` (Low / Medium / High), and kind, which can differ (e.g.
  SUR-1002/1003 manual-review branches, test-path downgrades).
- Kind is `static` (the structural pattern matched — not proof of breakage
  in context) or manual-review. The JSON wire value is **`manualreview`**;
  SARIF `properties.kind` writes `manual_review`.
- Cites one or more `sources` — authoritative URLs (CAP, SEP, SDK release,
  upgrade guide). Every finding carries the sources the rule used for that
  specific detection.
- States its `limitations`. These are honest about what the rule cannot see.

## The `Rule` trait

```rust
pub trait Rule: Sync {
    fn id(&self) -> &'static str;
    fn title(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn severity(&self) -> Severity;
    fn kind(&self) -> Kind;
    fn protocol(&self) -> &'static str;
    fn cap(&self) -> &'static str;
    fn limitations(&self) -> Option<&'static str> { None }
    fn status(&self) -> &'static str { "implemented" }
    fn scan(&self, ctx: &FileCtx) -> Vec<Finding>;
}
```

`scan` receives a `FileCtx` (relative path, raw content, pre-split lines,
absolute path and scan root when known) and returns zero or more `Finding`s.
Shared classification lives on `FileCtx`: `is_code()` (recognized source
extensions only), `is_test_like()`, and comment-blanked `code_lines()`.
The orchestrator in `src/lib.rs` walks the tree excluding VCS/build
directories, tool-owned files, and a bounded `.gitignore` subset; binary,
non-UTF-8, unreadable, and symlinked entries are reported in `skipped`, not
handed to rules. Code-rule findings in test/mock/fixture-like paths are
downgraded to Low/manual-review there; SUR-1002 findings are not.

## How a finding is verified

1. **Source binding.** The rule attaches the authoritative source(s) the
   detection is derived from. A finding without a source is a bug; an
   integration test asserts `>= 1` source (and a line) for every finding in
   the fixture-corpus report — that corpus, not all possible inputs.
2. **Static, not speculative — as a policy, with known exceptions in
   practice.** `static` is reserved for a matched structural pattern (e.g. a
   literal allowlist omitting `W`; an old `stellar-xdr`), but text patterns
   can still match code that is correct in context, so `static` is evidence
   to confirm, never a proven break.
3. **Manual review when evidence is insufficient.** Manual-review findings
   flag a candidate for a human. Current manual-review branches are Low.
4. **Fixtures and unit tests.** Rules have authored fixtures under
   `tests/fixtures/` and/or in-module unit tests, plus `tests/scanner_integrity.rs`, `tests/companion_resolution.rs`,
   `tests/cli_contract.rs`, and `tests/action_runtime.rs` regressions. Authored fixtures are not ecosystem validation, and no
   precision/recall claim follows from them.

## How to add a rule

1. Create `src/rules/<slug>.rs` implementing `Rule`.
2. Register it in `rules::registry()` in `src/rules/mod.rs`.
3. Add it to the README's rules table (the report `RuleDef` list is built
   from the registry automatically).
4. Add `tests/fixtures/<slug>_{safe,unsafe}.*` fixtures and assertions in
   `tests/integration.rs`.
5. Document its source(s) in `docs/PROTOCOL-SOURCES.md`.

## Adding a finding without over-claiming

The project's hard policy: **no unsupported incompatibility claims.** Before a
`static` finding can ship, the maintainer must be able to point at a primary
source that supports the claim. If the only signal is a suspicious pattern
without a proven mechanism, the finding must be manual-review, Low severity.

## Confidence levels

- **High** — the pattern itself is unambiguous text (e.g. a literal allowlist
  missing `W`); whether it is a defect in context can still need confirmation.
- **Medium** — structural but possibly indirect: e.g. a named-arm enum match
  without the new arms.
- **Low** — heuristic candidate for human review.

## Known limitations

Coverage first: CAP-84 and CAP-88 are partial, **CAP-87 is essentially not
covered** (no ML-DSA imports/lengths/traps/CLI/gating; only explanatory text
on an old-`soroban-sdk` note), and events/indexers, `to_muxed_id`, SAC
destination flow, exhaustive `SCAddress` handling, SCP/signature semantics,
and infrastructure pins (Core/Horizon/RPC/Galexie/CLI, Docker/compose, apt,
Terraform) are absent.

- The scanner is not a compiler, type checker, data-flow analysis, or symbolic
  executor. It cannot prove the absence of a risk, and does not inspect
  compiled artifacts or Wasm.
- **Scan scope.** Code rules (SUR-1001/1003/1004/1005/1006) run only on
  recognized source extensions (`FileCtx::is_code`); prose, Markdown,
  JSON/text data, and generated reports produce no code-rule findings at all.
  SUR-1002 dispatches on exact manifest names plus `deno.lock`. Comments are
  blanked before code shapes are read, except SUR-1004's explicit-phrase shape,
  which deliberately reads raw source lines including comments. Generated
  *source* is scanned unless excluded/gitignored; test/mock/fixture-like code
  findings are Low/manual-review. The comment/string blanker does not model
  raw strings or nested block comments. `.gitignore` support is a bounded
  subset: comments, `!` negation (last match wins), directory-only and
  anchored patterns, `*`/`**`; not `?`, character classes, escapes,
  trailing-space rules, or global/exclude files (unsupported syntax is
  literal, never match-all). Matching is dynamic programming over exactly
  `(tokens + 1) * (path_len + 1)` cells — no backtracking — and a
  `.gitignore` with a pattern over 512 bytes or over 1000 patterns is
  rejected whole with a report notice. Symlinked `.gitignore` files are
  refused. Binary = NUL in the first
  8 KiB. Findings follow walk/rule order; JSON also carries
  `scanned_at_epoch`, so reports are not byte-identical across runs.
- `SUR-1001` (High/High/`static`): literal char/version-byte strkey
  allowlists omitting `W`. A char allowlist requires proven Stellar context
  in its code unit — the bracket array (multiline arrays are joined, though
  bracket counting is textual) plus two preceding code lines, comments and
  string contents blanked — containing `strkey`, `muxed`, or `scaddress`, and
  at least three unique non-`W` prefixes; generic names, validation
  predicates, or matching chars alone never fire. Version bytes require
  `strkey`/`muxed` specifically (not `SCAddress` alone) and at least two known
  bytes. Multi-character tokens such as `XLM` are excluded; an `account` or
  `signer` substring anywhere in the unit suppresses the finding, which can
  hide a misnamed surface. Regex, `startsWith`, length,
  database/display/routing validation, dynamic or below-threshold shapes,
  packed strings without the required naming/context, library-delegated
  validation, and a real allowlist whose only context is a comment (see
  `examples/not-ready`) are missed. Not compiler-grade, sound, or exhaustive.
- `SUR-1002` Rust: `Cargo.toml`/`Cargo.lock` parsed as TOML; every
  normal/dev/build/workspace/target declaration in string, inline-table,
  table, renamed, and workspace-field forms is read. A pin below 30 fires on
  the manifest (old `stellar-xdr` High/`static` unless dev/build, which is
  Low/manual-review; old `soroban-sdk` is always a Low manual-review note,
  not a contract break). A declaration at/above 30 is flagged stale only when
  every copy this package resolves is old. Range/unresolvable declarations
  use per-package lock edges where the package is in the lockfile; a mixture
  containing an old copy is ambiguous manual-review, never first-wins.
  Transitive-only old `stellar-xdr` is Low/manual-review. Lockfile search
  stays within the scan root (single-file scan: the parent directory), and a
  workspace-ancestor lockfile wins over a stale nested one. Excluded workspace
  members, patch/replace, and Rust prerelease semantics beyond major are not
  modelled.
- `SUR-1002` non-Rust: JS `package.json` is parsed as JSON and only
  `dependencies`/`devDependencies`/`optionalDependencies` are read (not
  `peerDependencies`, `bin`, or scripts); npm aliases resolve to the real
  package and obsolete `soroban-client` is Medium/`static`.
  `package-lock.json` and `deno.lock` are parsed as JSON; `yarn.lock`/
  `pnpm-lock.yaml` and Python (`poetry.lock`/`uv.lock`/`Pipfile.lock`, sibling
  only) / Elixir (`mix.lock`, sibling only) are heuristic text scans that an
  unusual layout can defeat. JS lockfile search checks the manifest directory
  and at most 6 directories above it, stops at a `.git` directory, and never
  leaves the scan root; multiple distinct resolutions are manual-review.
  A range is never the resolved version. A JS npm constraint is evaluated
  whole, as intervals across every `||` alternative and AND comparator
  (caret/tilde/wildcard/hyphen/partial versions), and is Ready only when
  every alternative admits only the verified line: `17.3.0 || 12.0.0` is a
  manual-review finding, and an unbounded `>=17.3.0` alone is manual-review
  because it admits unverified majors. Dist-tags, URL/`file:`/`workspace:`/
  `catalog:` specifiers, and invalid or unsatisfiable Stellar constraints
  are explicit errors (exit 2), never clean. **JS Ready = 17.3+ within major 17 only.**
  16.4.0 predates (Medium; its notes say `Address`/`scValToNative`/helpers
  throw on muxed contract addresses), 16.4.1+/16.5+ and other majors are
  unverified Low/manual-review. **Go Ready = 0.8+ within 0.x**; `replace` is
  honoured, pseudo-versions, other majors, and `github.com/stellar/go` are
  manual-review. Python matches dependency context only and Elixir git/path
  deps show no URL as a version; both had no verified Protocol 30 release in
  the 2026-10 registry (not re-verified since) and stay manual-review.
  Non-Rust prereleases are never auto-Ready. Findings report the SDK version,
  not runtime or on-chain compatibility.
  Shape validation never hides a finding from a readable section; a
  malformed/wrong-shape *validated structured* manifest (including a Cargo
  dependency section that is not a table) or a refused/malformed/wrong-shape
  consulted companion (`Cargo.lock`, Cargo ancestor, `package-lock.json`,
  `Pipfile.lock` — subset shape checks, not full schemas; a refused text
  lockfile errors too) errors the report (exit 2), and a wrong-shape
  structured companion is never trusted as resolution. Not every malformed
  manifest errors: garbage text without a Stellar declaration (or a
  valid-TOML pyproject with no Stellar dependency context) can exit 0, but a
  detected unsupported or unintelligible Stellar SDK declaration is an
  explicit error (exit 2) that also protects the baseline; non-Stellar
  declarations and mere mentions (description/keywords/comments) never
  error.  Companion contract: only `NotFound` is absent; a refused (symlink,
  non-regular, unreadable, outside-root) or malformed/wrong-shape consulted
  companion errors the report, protects its manifest, and cancels companion
  resolution for that manifest — no stale, ancestor, or other-format fallback
  is trusted. Structured subset-shape validation (never a full schema) covers
  Cargo TOML/lock, `package.json`, package-lock v1 (recursive `dependencies`,
  read when v2/v3 `packages` yields no version) through v3, `deno.lock`, and
  `Pipfile.lock`; wrong-type package-lock entries and Cargo
  `package.name`/entry/lock-dependency types error. Cargo ancestors get only
  package/workspace shape validation. Evidence-only lockfiles (`Cargo.lock`,
  `package-lock.json`, yarn/pnpm/poetry/uv/`Pipfile.lock`/`mix.lock`) neither
  establish source scope alone nor are validated if unconsulted; `deno.lock`
  is dispatched. Genuinely absent companions are not errors.
  Remaining false negatives and heuristic limits, stated plainly (no full
  parsers, no universal resolver or complete dependency graph):
  `peerDependencies` is shape-validated but never read, and dev/optional
  dependencies get production severity. JS constraint evaluation is interval
  logic over the modelled npm grammar, not a full semver/resolver
  implementation: npm prerelease admission is not modelled (a prerelease
  comparator never guarantees Ready), and "Ready" for a range means every
  alternative admits only the verified line, not a proven resolved version. Cargo same-name packages resolve by
  first matching lock name, ignoring source/version identity (transitive
  reachability starts from all same-name packages); excluded members,
  patch/replace, features, and prerelease semantics beyond major are not
  modelled. Python `pyproject.toml` is read from parsed TOML in dependency
  contexts (multiline arrays, optional/dependency-groups, build-system,
  Poetry tables/inline/array forms, Hatch/uv/PDM, PEP 503 spellings) and
  requirements handle extras, `#egg=`, and hash continuations, but only the
  first readable `stellar-sdk` declaration is reported, `-r`/`-c` includes
  are not followed, environment markers are not evaluated, and a form the
  reader cannot understand is an error rather than a finding. Go is
  directive-aware (`exclude`/`retract` are not dependencies; a bare/invalid
  Stellar `require`, a replace-only or major-suffix SDK module errors) and
  Elixir dependency tuples may span lines; unintelligible Stellar
  declarations in either are errors.
  Yarn/pnpm and poetry/uv/Pipfile text extraction are a marker plus a
  `version` within four lines; Mix tuples are read textually (possibly across
  lines) plus a textual sibling lock, with no Elixir evaluation; Go reads
  `go.mod` directives only (`go.sum` never consulted, no module graph or
  MVS resolution). Garbage text lockfiles have no
  malformed status unless refused/unreadable — they can simply not resolve,
  or be misread if they contain a recognized version shape. `deno.json` and
  `Pipfile` are not dispatched, and undispatched formats are not explicitly
  reported unsupported.
- `SUR-1003`: per brace-delimited `match`/`switch` block in source code,
  comments blanked and arm identity read from the pattern (string contents
  blanked for nesting/subject). Both CAP-88 arms are required, named or
  numeric 3/4 — numeric only when the block header/signature identifies a
  `StellarValue`. A non-panicking wildcard/default or numeric-only evidence
  is Low/manual-review; named pre-MS arms without both `_MS` arms, or one
  `_MS` arm plus a panicking wildcard, can be High/`static` (Medium
  confidence), one finding per anchor arm. A lone `_MS` filter is not flagged.
  Panic detection blanks comments/strings and requires a real panic token
  (`throw`/`raise`, or `panic`/`abort`/`fatal`/`todo`/`unimplemented`/
  `unreachable` followed by `!` or `(`; `panic_count` does not count), but
  the body window is the arm line plus two lines and arm identity is not
  string-blanked, so nearby or string code can mislead. Numeric arms can
  satisfy missing arms in a named block; the subject restriction mainly gates
  numeric-only blocks. Multiline arms, Python `match`, macros, nested blocks,
  opaque library decoders, helper-delegated handling, and blanker edge cases
  are out of scope.
- `SUR-1004`: same-line Low/manual-review candidates only — an explicit
  English one-second phrase next to a close-time reference (raw source line,
  comments included), or two whole-second close-time identifiers compared on
  one comment/string-blanked code line (millisecond identifiers excluded).
  Aliases, generically named copies, multi-line logic, units, truncation,
  sorting, and persistence are missed.
- `SUR-1005`: Rust only, entry-point parameter lists directly inside
  `#[contractimpl]` (`pub fn`/`pub unsafe fn`, or `fn` in a trait impl),
  bare `Address`/`&Address` parameters, Low/manual-review. Private functions,
  locals, and return types do not fire; macros, restricted visibility such as
  `pub(crate)`, aliases, qualified paths, and generic wrappers are missed. Accepting `W` may legitimately not be wanted.
- `SUR-1006`: Rust, same-line `storage().persistent()/temporary()/instance()`
  `set` and one-argument `get(&who)`/`has`/`remove` with a bare identifier explicitly typed
  `MuxedAddress` in the same function, Medium/`static`. Plain `Address` is
  never flagged. `DataKey::Balance(who)`, multiline chains, tuples/vectors,
  helpers, `extend_ttl`, shadowing, and cross-function flow are not modelled.

Unverified, stated plainly: non-Unix behaviour, crash durability, and real
race timing have not been verified. GitHub-hosted CI and Action self-checks
have run green on this stack; outputs from a failed composite step are not
asserted. Root
replacement after collection is proven only at library level through a hidden
test seam; CLI exit 2 for that exact mid-scan timing is NOT TESTED. The root
snapshot is checked at points, not held — residual TOCTOU, swap-and-swap-back,
content/subdirectory changes, inode reuse, hardlinks, and no inter-process
lock remain (see `LIMITATIONS.md`). Test counts are not coverage.
