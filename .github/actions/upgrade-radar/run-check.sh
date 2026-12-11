#!/usr/bin/env bash
# Run stellar-upgrade-radar and map its exit code to Action outputs.
#
# Inputs arrive only through environment variables and are passed as
# quoted arguments after `--`; they are never interpolated into a shell
# command string, so spaces, leading dashes, and metacharacters stay
# literal.
#
# Contract: CLI 0 -> status=clean, step succeeds; CLI 1 ->
# status=findings, step succeeds (findings are a valid result, not an
# infrastructure failure; consumers gate on the outputs); CLI 2 or any
# other code -> status=error, step fails with exit 2. Invalid input and
# a missing executable also fail closed with status=error.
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
    echo "::warning::stellar-upgrade-radar: findings at/above the threshold"
    emit 1 findings
    ;;
  *)
    echo "::error::stellar-upgrade-radar: incomplete or errored scan (not a clean result)"
    emit "$code" error
    exit 2
    ;;
esac
