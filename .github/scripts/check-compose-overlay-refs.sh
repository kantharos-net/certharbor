#!/usr/bin/env bash
# Fails when anything in the repo names a compose.e2e-<name>.yml overlay that
# has no file under test/e2e. Overlays are referenced by bare filename through
# E2E_COMPOSE_OVERRIDES, so a rename or delete otherwise breaks silently.
set -euo pipefail
cd "$(dirname "$0")/../.."

status=0
while IFS= read -r name; do
  if [[ ! -f "test/e2e/$name" ]]; then
    echo "compose overlay referenced but missing: test/e2e/$name" >&2
    git grep -n -F "$name" -- . ':!docs/plans/frontend-backend-split.md' >&2 || true
    status=1
  fi
done < <(git grep -hoE 'compose\.e2e-[a-z]+\.yml' -- . ':!docs/plans/frontend-backend-split.md' | sort -u)
exit "$status"
