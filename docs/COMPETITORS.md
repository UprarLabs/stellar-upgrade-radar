# Competitor & overlap audit

Scope: open-source or officially-supported tooling that addresses Stellar
protocol-upgrade compatibility for application developers. This is a focused
scan, not exhaustive, recorded 2026-10 and not re-run since; it supports at
most a dated, bounded differentiation claim.

## Tools found

| Tool | URL | Primary purpose | Upgrade-readiness coverage |
|------|-----|------------------|----------------------------|
| stellar-xdr (crate/repo) | https://github.com/stellar/stellar-xdr | XDR type definitions and codegen for Stellar | Provides the updated schema; does **not** scan consumer code to verify it handles the new arms. |
| js-stellar-sdk migration guides | https://stellar.github.io/js-stellar-sdk/migration/00-migration | SDK API migration (v16→v17 XDR/Uint8Array changes) | SDK-bound; covers API renames, not project-wide readiness. |
| stellar-galexie | https://github.com/stellar/stellar-galexie | Indexer that ingests ledger data | Consumes ledger data (must update XDR); is not a static analyzer for third-party consumers. |
| Soroban static security scanners (SARIF topic) | https://github.com/topics/sarif?l=rust | Static security analysis of Soroban contracts | Security, not protocol-upgrade compatibility. |
| Sanctifier | https://github.com/HyperSafeD/Sanctifier | Soroban security + formal verification | Security, not upgrade readiness. |
| Stellar Security Portal | https://github.com/inferara/soroban-security-portal | Audit findings & educational security resources | Security findings, not upgrade-readiness scanning. |

A web search ([1] "Stellar protocol upgrade readiness scanner", [2] "Stellar
XDR decoder compatibility tool", [3] "Soroban static analysis linter") returned
no dedicated protocol-upgrade-readiness scanner for the Stellar ecosystem as of
2026-10. The closest matches are SDK-specific migration guides and Soroban
**security** scanners; neither covers the cross-cutting structural checks this
project targets (narrow CAP-84 literal/contract patterns + CAP-88 arm
enumeration + selected SDK/XDR versions in one report; CAP-87, events/
indexers, and infrastructure are not covered).

## Differentiation (evidence-supported, not exclusive)

1. **Two CAPs, narrowly.** Existing tools found were scoped to a single
   concern (security, or one SDK's API migration). `stellar-upgrade-radar`
   puts partial CAP-84 and partial CAP-88 patterns in one report. That does
   not mean a consumer cannot miss either: most CAP-84/88 surfaces are out of
   scope (see `docs/RULES.md`), and CAP-87 is essentially not covered.
2. **Dependency-version grounding.** `SUR-1002` thresholds Rust crate majors
   at 30 (stellar-xdr 30.0.0; soroban-sdk 30.0.0-rc.1 as recorded 2026-10,
   current stable not re-verified) and JS/Go on the dated verified lines in
   `docs/PROTOCOL-SOURCES.md`, rather than guessing a minimum.
3. **Source-bounded findings.** Findings carry source URLs and an explicit
   confidence level; manual-review findings (JSON `manualreview`) are
   Low-severity candidates rather than asserted defects, and `static`
   findings are matched patterns, not proven breaks.

## Uncertainties / scope limits

- "No dedicated tool exists" is bounded to this search; undiscovered tools may
  exist.
- stellar-xdr 30.0.0: a docs.rs/crates.io features scan of the released crate
  shows **no** `MS_CLOSE_TIME` consumer feature — the `#ifdef MS_CLOSE_TIME`
  directives in stellar-protocol's `.x` files are a source-branch development
  concern (next/curr branch workflow, discussion #1896), not a published toggle.
  On that dated evidence the released Protocol 30 crate decodes the CAP-88
  millisecond arms by default. This does not prove SUR-1002's major-30 check
  free of false negatives (features, patches, and usage are not modelled).
  Detecting "compiles a non-default XDR feature" is not implemented; the
  live issue text should be checked before relying on its premise.

Caveat: a detected but unsupported or unintelligible Stellar SDK declaration
is a report error (exit 2) rather than a finding, and `static` findings can be contextually
wrong. No adoption or exclusivity claim is made.
