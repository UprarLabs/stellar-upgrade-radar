# Limitations, residual risk, and evidence

This is a narrow static linter for six named Protocol 30 patterns — not
compiler-grade, sound, complete, or exhaustive, and not a readiness verdict.
Per-rule and companion limits are in [`RULES.md`](RULES.md); baseline limits in
[`SUPPRESSION-BASELINE.md`](SUPPRESSION-BASELINE.md).

## Integrity and residual risk

- The CLI snapshots the root (kind plus Unix device/inode) and verifies it
  before config/baseline access, again after those loads, before and after
  collection, after all rules and companion reads, and before refresh.
  Identity is checked at points, not held: residual TOCTOU between
  validation/open/check/rename/unlink, swap-and-swap-back, content or
  subdirectory changes, inode reuse, hardlinks (indistinguishable by path),
  and a single-file root's unsnapshotted parent remain. Race conditions are
  narrowed, not eliminated.
- Root replacement after collection is proven only at library level through a
  hidden test seam (mixed results discarded, refresh refused, baseline
  byte-identical). CLI exit 2 for that exact mid-scan timing, and
  config-from-replacement through the binary, are **NOT TESTED**.
- No inter-process lock (concurrent legitimate baseline writers are
  last-rename-wins), trusted baseline directory/ancestors, non-Unix kind-only
  root identity with no temp identity validation, and unverified crash
  durability. Non-Unix behaviour generally is NOT TESTED.
- Glob pattern count/length and per-pattern matching are bounded, but there is
  no global per-scan glob work budget and no general file-size, tree-size,
  memory, CPU, or sandbox guarantee for adversarial trees.
- Protected baseline state is not serialized, but every current protection
  path (malformed/refused companion, malformed manifest, unsupported or
  unintelligible Stellar SDK declaration) also records a report error, so
  the scan exits 2 and `--baseline-write` refuses; protection is not a
  silent clean state.
- Action inputs pass through `env:`, quoted, with `--` before the path;
  hostile paths are tested locally. GitHub-hosted CI and Action runtime have
  run green on this stack, including the self-check jobs (clean, findings
  failing by default, findings outputs under `fail-on-findings: false`, an
  errored scan failing even with the opt-out, and `min-severity` filtering);
  see the checks on the relevant pull request for the current head. Outputs
  from a failed composite step are not asserted or relied on, and SARIF
  upload/Code Scanning and the external SARIF meta-schema are NOT TESTED.
  SARIF upload is not an Action capability.

## Evidence: historical versus current

Two dated measurements, **neither of them the current tool exactly**. A
2026-12-11 audit scanned nine public Stellar repositories with the
pre-remediation tool and manually adjudicated 393 findings — 37 true
outdated-dependency observations, 214 manual-review-plausible, 142 false
positives, and 114 of 114 High-severity findings false positives. The same
nine repositories at the same SHAs were then rescanned with the complete
stack **as it stood before the 2026-12-12 P1 remediation** (glob
segment-boundary matching, whole-constraint JS evaluation,
multiline/unintelligible SDK declarations, and the Action findings gate) and
every finding was manually adjudicated again: findings 393 -> 364; true
outdated-dependency observations 37 -> 94; manual-review-plausible
214 -> 239; false positives 142 -> 31; High-severity false positives
114 -> 0 (no High findings remained in that corpus). **The corpus has not
been rerun after the 2026-12-12 P1 fixes**, so those numbers are
pre-remediation evidence for the stack, not a measurement of the current
head, and no new precision or false-positive rate is claimed for it.

Limits of that corpus, stated plainly: recall/coverage are not measured (it
is a finding census, not complete ground truth, so missed problems are
mostly invisible); many true observations are workspace duplicates of a few
version resolutions, not independent problems; `stellar/js-stellar-base` was
still false-clean; all 8 Freighter npm-alias findings were false positives
(8/8); and a real SUR-1001 allowlist without proven Stellar terms in the
unit is missed, including `examples/not-ready`. The glob work budget and
residual TOCTOU limits above also remain.

Current verification is authored fixtures and regression tests (unit,
integration, scanner-integrity, companion-resolution, CLI-contract, and local
Action-runtime tests against the real binary), GitHub-hosted CI and Action
self-checks running green on this stack, plus the regenerated examples.
Test counts are not coverage, authored fixtures are not ecosystem validation,
and no adoption, external-user, production-readiness, public-release, or
program-acceptance claim is made. The crate is still `0.1.0`; the tagged
release predates the current contracts.
