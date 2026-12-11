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
- Protected baseline state is not serialized: an ordinary scan with a
  protected-but-unerrored manifest may look clean, while `--baseline-write`
  refuses with exit 2.
- Action inputs pass through `env:`, quoted, with `--` before the path;
  hostile paths are tested locally. GitHub-hosted runtime, composite output
  on failure, cache/toolchain behaviour, SARIF upload/Code Scanning, and the
  external SARIF meta-schema are NOT TESTED. SARIF upload is not an Action
  capability.

## Evidence: historical versus current

Historical baseline, **not current quality evidence**: a 2026-12-11 audit
scanned nine public Stellar repositories with the pre-remediation tool and
manually adjudicated 393 findings — 37 true outdated-dependency observations,
214 manual-review-plausible, 142 false positives, and 114 of 114
High-severity findings false positives. **The corpus has not been rerun after
remediation**, so no new precision, recall, false-positive rate, or coverage
figure is claimed, and those numbers must not be read as the current tool's
quality in either direction.

Current verification is authored fixtures and regression tests (unit,
integration, scanner-integrity, companion-resolution, CLI-contract, and local
Action-runtime tests against the real binary), plus the regenerated examples.
Test counts are not coverage, authored fixtures are not ecosystem validation,
and no adoption, external-user, production-readiness, public-release, or
program-acceptance claim is made. The crate is still `0.1.0`; the tagged
release predates the current contracts.
