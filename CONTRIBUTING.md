# Contributing to stellar-upgrade-radar

Thanks for your interest. This project is a narrow static linter for six
specific Stellar Protocol 30 patterns (see `docs/RULES.md` for what is and
is not covered). Note the stale-premise warning in
`docs/contributor-issues.md` before picking an issue.

## Development

```bash
git clone https://github.com/UprarLabs/stellar-upgrade-radar
cd stellar-upgrade-radar
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

`cargo fmt --check`, `cargo clippy -D warnings`, and `cargo test --all-targets`
must all pass before a pull request is merged. The configured CI runs the
same locked commands, and GitHub-hosted CI has run green on the current
stack (see the checks on the relevant pull request).

## How rules are designed

Every rule is **evidence-bounded** as a policy: it cites a source (CAP, SEP,
SDK release, or upgrade guide) and states a confidence level and limitations.
`static` means a structural text pattern matched, not that breakage is proven
in context — text rules have known false positives and negatives. Where
evidence is insufficient, emit a manual-review finding (JSON wire
`manualreview`) instead of claiming a defect.

See [`docs/RULES.md`](docs/RULES.md) for the rule-authoring process and
[`docs/PROTOCOL-SOURCES.md`](docs/PROTOCOL-SOURCES.md) for the source registry.

## Adding a fixture

Rules have authored fixtures under `tests/fixtures/` and/or in-module unit
tests. Add a fixture or focused test for any new behavior; a PR that changes
a rule must update the expected results and the limitations docs.

Behavior changes (CLI flags, config files, report shape) also need docs:
update the relevant file under `docs/` and the README section it belongs
to. Suppression and baseline behavior is documented in
[`docs/SUPPRESSION-BASELINE.md`](docs/SUPPRESSION-BASELINE.md).

## Pull requests

- Keep diffs focused; one rule or one behavior change per PR.
- Update `docs/RULES.md` when a rule's detection or limitations change.
- Do not commit generated output under `target/`.
- Update limitations docs for companion, baseline, or Action changes, and
  keep internal stage labels out of public documentation.
