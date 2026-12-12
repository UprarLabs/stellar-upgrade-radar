# Stellar Upgrade Radar — GitHub Action

Run `stellar-upgrade-radar` — a narrow linter for six Protocol 30 patterns,
not a readiness verdict — on a Unix runner with `rustup`. Findings fail the
step by default (`fail-on-findings: true`); set `fail-on-findings: false`
only to read the `status`/`exit-code` outputs and gate yourself. An
incomplete or errored scan always fails the step, opt-out or not. Exit 0
also occurs for an empty scan and when some files were skipped but at least
one was scanned (see below).

## Usage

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
      # Findings fail this step by default; no extra gate step needed.
```

No release tag contains this Action yet, so the examples pin a full,
immutable commit SHA instead of a moving ref such as a branch name; update
the pin deliberately after reviewing the change. The pinned commit is the
fail-on-findings fix itself, i.e. the commit immediately before the one that
recorded this pin, so it contains the exact Action behaviour described here. Publishing to the GitHub
Marketplace is a separate decision and out of scope.

## Inputs

| Input          | Default | Description                                                                 |
|----------------|---------|-----------------------------------------------------------------------------|
| `min-severity` | `low`   | Minimum severity to report: `info`, `low`, `medium`, `high`, or `critical`. Lower-severity findings are dropped. An invalid value fails the step (exit code 2). |
| `path`         | `.`     | Project directory (or single file) to scan, relative to the checked-out repository. |
| `fail-on-findings` | `true` | Exactly `true` or `false`. `true`: findings (CLI 1) fail the step. `false`: the step succeeds and the outputs carry the result. An incomplete/errored scan (CLI 2) always fails; any other value fails closed (exit code 2). |

## Exit-code semantics

The CLI exit code is preserved in the `exit-code` output and mapped to a
`status` output (`clean` / `findings` / `error`). Findings fail the step by
default, so an existing gate keeps gating when this Action is adopted;
reporting without failing is the explicit `fail-on-findings: false` opt-out.
GitHub does not reliably surface outputs from a failed composite step, so
read the outputs only in the opt-out (or clean) case.

There are no `config`, `format`, `baseline`, or SARIF-upload inputs: the
Action runs the text check only, never writes a baseline, and uploads
nothing. SARIF generation exists in the CLI; wiring it into this Action
(and Code Scanning permissions) is separate, unapproved work.

| Code | Meaning |
|------|---------|
| 0    | No findings at/above the threshold — including an empty directory, and a scan where some files were skipped (binary/non-UTF-8/unreadable/symlink, listed in text output) but at least one was scanned. |
| 1    | One or more findings at/above the severity threshold — `status=findings`; the step fails unless `fail-on-findings: false` was set explicitly. |
| 2    | Bad input, or an incomplete/errored scan (unlistable directory, rejected `.gitignore`, malformed/refused consulted companion (including refused text lockfiles), root changed, malformed config/baseline, nothing scannable while files were skipped). 2 beats 1; never clean. Breaking: incomplete scans once able to exit 0 now fail the step — scanning `.` can newly fail. The `exit-code` output distinguishes 1 from 2; do not use `\|\| true`. |

Inputs are passed to the shell only through `env:` variables, quoted,
with `--` before the path; `min-severity` is validated against the five
supported values and `fail-on-findings` against exactly `true`/`false`.
They are never interpolated into the script.

Only with the explicit opt-out do you gate on the outputs yourself,
distinguishing findings from errors (exit 2 already failed the Action step;
do not mask it with a broad `continue-on-error`):

```yaml
      - id: radar
        uses: UprarLabs/stellar-upgrade-radar/.github/actions/upgrade-radar@445da22609c483210b29aa22735e433f7fd11f6e
        with:
          fail-on-findings: false
      - name: Gate on findings
        env:
          STATUS: ${{ steps.radar.outputs.status }}
          CODE: ${{ steps.radar.outputs.exit-code }}
        run: |
          case "$STATUS" in
            clean) test "$CODE" = "0" ;;
            findings) test "$CODE" = "1"; echo "findings"; exit 1 ;;
            *) echo "incomplete/errored scan"; exit 2 ;;
          esac
```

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
  version, and the `Cargo.lock` hash. The key does not encode the tool ref;
  cargo itself decides what to rebuild from the restored `target/`.

Tradeoff, stated plainly: a cold-cache run pays a full release build
(roughly 2–4 minutes on a GitHub-hosted runner); a prebuilt binary would be
seconds. When release binaries ship, this Action should switch to downloading
a checksummed binary for the runner's platform and keep the source build only
as a fallback.

## Prerequisites

A Unix runner with `rustup` and `bash` is assumed (the steps use both, plus
`sha256sum`). The Action checks out nothing itself — it builds the tool
source from the repository the Action ref points at.

## What a clean scan does (and does not) mean

A clean scan is **not** proof of upgrade readiness, of a non-empty scan, or
of zero skipped files. Six narrow static patterns are checked; CAP-87 is
essentially uncovered and events/indexers and infrastructure are absent. It
does not replace integration testing against a Protocol 30 node or SDK. See
the project README's "Current limitations" and `docs/RULES.md`.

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
Action against the repo's own `examples/ready` (clean), `examples/not-ready`
(the step must fail by default, and with `fail-on-findings: false` the
findings outputs are asserted), a malformed-companion fixture (the step must
fail even with the opt-out), and a medium-only fixture at
`min-severity: high` (clean).
