#!/usr/bin/env bash
# coverage-gate.sh, coverage gate for certharbor (backend and frontend).
#
# Usage:
#   ./.github/scripts/coverage-gate.sh backend|frontend|db-integration
#
# The floors live in one place, .github/coverage-floors.env (BACKEND_FLOOR,
# FRONTEND_FLOOR, DB_INTEGRATION_FLOOR). Raising a floor is a one-line edit to that file. The
# Makefile targets (coverage-backend, coverage-frontend, coverage) and CI both
# call this script, nothing else carries a number.
#
# Rules, identical for both sides:
#   - total coverage below the floor fails;
#   - while the floor is below 85, total coverage more than 5 points above the
#     floor also fails, so a wave that lifts coverage has to lift the floor in
#     the same PR. From a floor of 85 upwards only the lower bound applies;
#   - a missing floors file, a missing or non-numeric floor, a missing profile
#     or an unreadable total fails. The gate never passes on bad input.
#
# backend:  reads $COVERPROFILE (default backend/coverage.out), a unit-only
#           profile made by `go test -race -covermode=atomic -coverprofile`
#           with no build tags. Lines whose file path matches a regex in
#           .github/coverage-exclude.txt are dropped before anything is
#           computed. Prints per-package and total figures.
# frontend: reads $FRONTEND_SUMMARY (default frontend/coverage/
#           coverage-summary.json) written by Vitest's json-summary reporter.
#           Which files count is decided in frontend/vite.config.ts. Prints
#           per-directory and total figures.
#
# db-integration: reads $DB_INTEGRATION_PROFILE (default
#           backend/coverage-db-integration.out), made by `go test
#           -tags=integration -coverpkg=./db ./db` against Postgres. The db
#           package is excluded from the unit profile and gated here instead,
#           so no exclusions apply.
#
# Overrides, for proving the gate by hand: COVERAGE_FLOORS_FILE,
# COVERAGE_EXCLUDE_FILE.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FLOORS_FILE="${COVERAGE_FLOORS_FILE:-$ROOT/.github/coverage-floors.env}"
EXCLUDE_FILE="${COVERAGE_EXCLUDE_FILE:-$ROOT/.github/coverage-exclude.txt}"
CEILING_MARGIN=5
CEILING_UNTIL=85

fail() {
    echo "[coverage-gate] FAIL, $*" >&2
    exit 1
}

side="${1:-}"
case "$side" in
backend) key=BACKEND_FLOOR ;;
frontend) key=FRONTEND_FLOOR ;;
db-integration) key=DB_INTEGRATION_FLOOR ;;
*) fail "usage: coverage-gate.sh backend|frontend|db-integration" ;;
esac

[ -f "$FLOORS_FILE" ] || fail "floors file $FLOORS_FILE not found"

# Parsed, never sourced: the file is data.
floor="$(sed -n "s/^${key}=//p" "$FLOORS_FILE" | tail -n 1)"
[ -n "$floor" ] || fail "$key is not set in $FLOORS_FILE"
if ! printf '%s' "$floor" | grep -Eq '^[0-9]+(\.[0-9]+)?$'; then
    fail "$key='$floor' in $FLOORS_FILE is not a number"
fi
if ! awk -v f="$floor" 'BEGIN { exit !(f+0 <= 100) }'; then
    fail "$key=$floor in $FLOORS_FILE is above 100"
fi

report_backend() {
    local profile="${COVERPROFILE:-$ROOT/backend/coverage.out}"
    [ -f "$profile" ] || fail "profile $profile not found, run make coverage-backend"
    [ -f "$EXCLUDE_FILE" ] || fail "exclude file $EXCLUDE_FILE not found"

    local patterns filtered
    patterns="$(mktemp)"
    filtered="$(mktemp)"
    trap 'rm -f "$patterns" "$filtered"' RETURN
    sed -e 's/[[:space:]]*#.*$//' -e '/^[[:space:]]*$/d' "$EXCLUDE_FILE" >"$patterns"

    head -n 1 "$profile" >"$filtered"
    tail -n +2 "$profile" | grep -v -E -f "$patterns" >>"$filtered" || true

    echo "[coverage-gate] backend per-package statement coverage (unit profile, exclusions from ${EXCLUDE_FILE#"$ROOT"/}):"
    # Profile line: path:startLine.col,endLine.col numStmts count
    awk 'NR > 1 {
        split($1, a, ":"); pkg = a[1]
        sub("/[^/]*$", "", pkg)
        stmts[pkg] += $2; if ($3 > 0) cov[pkg] += $2
    }
    END { for (k in stmts) printf "  %-40s %6.1f%%  (%d/%d)\n", k, 100 * cov[k] / stmts[k], cov[k], stmts[k] }' \
        "$filtered" | sort

    total="$(cd "$ROOT/backend" && go tool cover -func="$filtered" | awk '/^total:/ { gsub(/%/, "", $3); print $3 }')"
    [ -n "$total" ] || fail "could not parse total coverage from $profile"
}

report_db_integration() {
    local profile="${DB_INTEGRATION_PROFILE:-$ROOT/backend/coverage-db-integration.out}"
    [ -f "$profile" ] || fail "profile $profile not found, run make coverage-db-integration"
    echo "[coverage-gate] db integration per-file statement coverage (certharbor/db, no exclusions):"
    awk 'NR > 1 {
        split($1, a, ":"); f = a[1]
        stmts[f] += $2; if ($3 > 0) cov[f] += $2
    }
    END { for (k in stmts) printf "  %-40s %6.1f%%  (%d/%d)\n", k, 100 * cov[k] / stmts[k], cov[k], stmts[k] }' \
        "$profile" | sort
    total="$(cd "$ROOT/backend" && go tool cover -func="$profile" | awk '/^total:/ { gsub(/%/, "", $3); print $3 }')"
    [ -n "$total" ] || fail "could not parse total coverage from $profile"
}

report_frontend() {
    local summary="${FRONTEND_SUMMARY:-$ROOT/frontend/coverage/coverage-summary.json}"
    [ -f "$summary" ] || fail "summary $summary not found, run make coverage-frontend"
    echo "[coverage-gate] frontend per-directory statement coverage:"
    total="$(node -e '
const fs = require("fs");
const path = require("path");
const s = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
const dirs = new Map();
for (const [file, m] of Object.entries(s)) {
  if (file === "total") continue;
  const rel = file.includes("/src/") ? file.slice(file.indexOf("/src/") + 1) : file;
  const dir = path.dirname(rel);
  const d = dirs.get(dir) ?? { covered: 0, total: 0 };
  d.covered += m.statements.covered;
  d.total += m.statements.total;
  dirs.set(dir, d);
}
for (const dir of [...dirs.keys()].sort()) {
  const d = dirs.get(dir);
  const pct = d.total === 0 ? 100 : (100 * d.covered) / d.total;
  console.error(`  ${dir.padEnd(40)} ${pct.toFixed(1).padStart(6)}%  (${d.covered}/${d.total})`);
}
const t = s.total && s.total.statements;
if (!t || typeof t.pct !== "number" || t.total === 0) process.exit(2);
console.log(t.pct);
' "$summary")" || fail "could not parse total statements coverage from $summary"
}

total=""
"report_${side//-/_}"
[ -n "$total" ] || fail "no total coverage computed"

echo "[coverage-gate] $side total coverage: ${total}%  (floor: ${floor}%)"

if ! awk -v t="$total" -v min="$floor" 'BEGIN { exit !(t+0 >= min+0) }'; then
    fail "$side coverage ${total}% is below the floor ${floor}%"
fi

if awk -v f="$floor" -v u="$CEILING_UNTIL" 'BEGIN { exit !(f+0 < u+0) }' &&
    awk -v t="$total" -v f="$floor" -v m="$CEILING_MARGIN" 'BEGIN { exit !(t+0 > f+m) }'; then
    fail "$side coverage ${total}% is more than ${CEILING_MARGIN} points above the floor ${floor}%; raise $key in .github/coverage-floors.env to floor(measured)-2"
fi

echo "[coverage-gate] PASS"
