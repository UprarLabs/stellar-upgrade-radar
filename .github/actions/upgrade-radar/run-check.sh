#!/usr/bin/env bash
# Run stellar-upgrade-radar and map its exit code to Action outputs.
#
# Inputs arrive only through environment variables and are passed as
# quoted arguments after `--`; they are never interpolated into a shell
# command string, so spaces, leading dashes, and metacharacters stay
# literal.
#
# Contract: CLI 0 -> status=clean, step succeeds; CLI 1 ->
# status=findings, and the step fails with exit 1 by default
# (RADAR_FAIL_ON_FINDINGS=true, the Action default) unless the consumer
# explicitly opts out with fail-on-findings=false, in which case the
# step succeeds and the outputs carry the result; CLI 2 or any other
# code -> status=error, step always fails with exit 2, opt-out or not.
# Invalid input (including a fail-on-findings value other than exactly
# true/false) and a missing executable also fail closed with
# status=error.
set -u

binary="${RADAR_BINARY:-${TOOL_ROOT:-}/target/release/stellar-upgrade-radar}"

emit() {
  # $1 = exit-code output, $2 = status output
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf 'exit-code=%s\nstatus=%s\n' "$1" "$2" >> "$GITHUB_OUTPUT"
  fi
}

fail() {
  echo "::error::stellar-upgrade-radar: $1"
  emit 2 error
  exit 2
}

case "${RADAR_FAIL_ON_FINDINGS:-}" in
  true|false) ;;
  *) fail "unsupported fail-on-findings (expected exactly true or false)" ;;
esac

case "${RADAR_MIN_SEVERITY:-}" in
  info|low|medium|high|critical) ;;
  *) fail "unsupported min-severity (expected info, low, medium, high, or critical)" ;;
esac

# An empty or whitespace-only path is bad input, never a silent scan of
# some other root. A path that merely contains spaces is fine.
case "${RADAR_PATH:-}" in
  *[![:space:]]*) ;;
  *) fail "path must not be empty" ;;
esac

[ -x "$binary" ] || fail "stellar-upgrade-radar executable is missing"

set +e
"$binary" check --min-severity "$RADAR_MIN_SEVERITY" -- "$RADAR_PATH"
code=$?
set -e

case "$code" in
  0)
    emit 0 clean
    ;;
  1)
    emit 1 findings
    if [ "$RADAR_FAIL_ON_FINDINGS" = "true" ]; then
      echo "::error::stellar-upgrade-radar: findings at/above the threshold (set fail-on-findings: false to report without failing)"
      exit 1
    fi
    echo "::warning::stellar-upgrade-radar: findings at/above the threshold (fail-on-findings is false)"
    ;;
  *)
    echo "::error::stellar-upgrade-radar: incomplete or errored scan (not a clean result)"
    emit "$code" error
    exit 2
    ;;
esac
