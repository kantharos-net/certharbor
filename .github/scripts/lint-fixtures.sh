#!/usr/bin/env bash
# Asserts the depguard rules in backend/.golangci.yml actually deny. Run from
# the repository root or from backend/.
#
# Section 2 requires a committed negative fixture the lint run must reject,
# because a rule nobody tests is a rule that stops working the next time the
# config is refactored and nobody notices.
set -euo pipefail

cd "$(dirname "$0")/../../backend"

TARGETS=()
trap 'rm -f "${TARGETS[@]}"' EXIT

# check_fixture <fixture> <target file inside the package under test> <package>
check_fixture() {
  local fixture=$1 target=$2 pkg=$3
  TARGETS+=("$target")
  cp "$fixture" "$target"

  # The repository config is used as-is: passing --no-config alongside --config
  # silently disables the very rules being tested.
  #
  # The output is captured before grepping rather than piped into it.
  # golangci-lint exits non-zero whenever it reports anything, and under
  # `set -o pipefail` that makes the whole pipeline non-zero even when grep
  # matches, so a piped form reports "not rejected" for a fixture that was in
  # fact rejected.
  local output
  output=$(golangci-lint run "$pkg" 2>&1 || true)
  rm -f "$target"

  if grep -q "(depguard)" <<< "$output"; then
    echo "depguard rejected $fixture, as required"
    return 0
  fi

  echo "::error::depguard did NOT reject $fixture; the import rules are not working"
  return 1
}

check_fixture testdata/lintfixtures/api_imports_models.go.fixture api/zz_lint_fixture.go ./api/
check_fixture testdata/lintfixtures/handlers_imports_testutil.go.fixture handlers/zz_lint_fixture.go ./handlers/
