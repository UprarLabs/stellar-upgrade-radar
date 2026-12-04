# Stellar Upgrade Radar — GitHub Action

Run `stellar-upgrade-radar` as a CI gate in any repository: the workflow
step fails when the scan finds anything at or above the configured severity
threshold, and passes on a clean scan.

## Usage

```yaml
jobs:
  upgrade-radar:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Check Protocol 30 upgrade readiness
        uses: UprarLabs/stellar-upgrade-radar/.github/actions/upgrade-radar@main
        with:
          path: .
          min-severity: medium
```

Until the v0.2.0 release ships (planned 2026-12-24), pin to `@main`; after
that, pin to the release tag (`@v0.2.0`) or a full commit SHA. Publishing to
the GitHub Marketplace is a separate decision and out of scope.

## Inputs

| Input          | Default | Description                                                                 |
|----------------|---------|-----------------------------------------------------------------------------|
| `min-severity` | `low`   | Minimum severity to report: `info`, `low`, `medium`, `high`, or `critical`. Lower-severity findings are dropped. An invalid value fails the step (exit code 2). |
| `path`         | `.`     | Project directory (or single file) to scan, relative to the checked-out repository. |

## Exit-code semantics

The Action preserves the CLI's exit codes, so the gate is the step itself:

| Code | Meaning |
|------|---------|
| 0    | Scan completed with no findings at/above the severity threshold. |
| 1    | One or more findings at/above the severity threshold — the step (and job) fails. |
| 2    | Bad input, IO error, or internal failure (e.g. path does not exist, invalid `min-severity`). |

## How the tool is obtained (prebuilt vs. cached build)

There is no prebuilt binary to download yet: the v0.1.0 GitHub Release ships
no binary assets. The Action therefore **builds from source** on every run,
with two reproducibility guardrails:

- **Pinned toolchain, no floating installs.** Rust `1.100.0` is installed via
  `rustup toolchain install 1.100.0` and invoked explicitly as `cargo +1.100.0`,
  so a runner toolchain update can never silently change the build. The build
  uses `--locked` against the committed `Cargo.lock`.
- **Cached build.** The cargo registry and the `target/` directory are cached
  with `actions/cache` (pinned by commit SHA), keyed on the OS, the toolchain
  version, and the `Cargo.lock` hash, so repeat runs reuse the compiled binary
  and only rebuild when the tool source changes.

Tradeoff, stated plainly: a cold-cache run pays a full release build
(roughly 2–4 minutes on a GitHub-hosted runner); a prebuilt binary would be
seconds. When release binaries ship, this Action should switch to downloading
a checksummed binary for the runner's platform and keep the source build only
as a fallback.

## Prerequisites

The runner must have `rustup` installed (true for all GitHub-hosted runners).
No other setup is needed; the Action checks out nothing itself — it builds
the tool source from the repository the Action ref points at.

## What a clean scan does (and does not) mean

A clean scan is **not** proof of upgrade readiness. This tool performs static
analysis only: it finds structural evidence of incomplete preparation and does
not replace integration testing against a Protocol 30 node or SDK. See the
project README's "Non-goals" section.

## Linting

The example workflow and the self-check workflow are linted with
[actionlint](https://github.com/rhysd/actionlint) (`v1.7.12`, clean):

```sh
actionlint .github/actions/upgrade-radar/example-workflow.yml \
  .github/workflows/upgrade-radar.yml
```

`action.yml` itself is a documented exemption from actionlint: actionlint
only parses workflow files, and passing it an Action definition makes it
demand `jobs`/`on` sections that an Action never has (verified with v1.7.12).
The Action definition is instead validated by YAML parsing plus the
self-check workflow below, which executes it end-to-end on every push.

The self-check workflow (`.github/workflows/upgrade-radar.yml`) dogfoods this
Action against the repo's own `examples/ready` (must pass), `examples/not-ready`
(must fail), and a medium-only fixture at `min-severity: high` (must pass).
