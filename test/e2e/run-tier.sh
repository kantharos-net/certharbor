#!/usr/bin/env bash
# Runs one e2e tier through the harness image attached to the compose network,
# never host-side: the login/CSRF limiters key on client IP and the backend
# publishes no host port. Tiers are cumulative (pr contains smoke, nightly
# contains pr); bootstrap is its own disjoint tier.
#
#   test/e2e/run-tier.sh <smoke|pr|nightly|bootstrap>
#
# Env: E2E_USE_PREBUILT_IMAGE=1 composes the CI image override in and skips the
# harness build (CI has already loaded certharbor-harness:e2e). E2E_IMAGE_OVERRIDE
# swaps that override for another, e.g. test/e2e/compose.e2e-published.yml.
set -euo pipefail

tier="${1:-}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$repo_root"

case "$tier" in
  smoke)     grep_re='@smoke' ;;
  pr)        grep_re='@smoke|@pr' ;;
  nightly)   grep_re='@smoke|@pr|@nightly' ;;
  bootstrap) grep_re='@bootstrap' ;;
  *) echo "usage: $0 <smoke|pr|nightly|bootstrap>" >&2; exit 2 ;;
esac

if [[ "$tier" == "bootstrap" ]]; then
  # Every scenario runs even when an earlier one fails, so one broken scenario
  # cannot hide the rest; the tier still exits nonzero.
  failed=()
  for scenario in restore selfsigned provided ca-down fingerprint fatals config secrets restart renew shutdown use-https delivery upgrade; do
    E2E_ARTIFACT_DIR="$repo_root/test/e2e/artifacts/bootstrap/infra/$scenario" \
      ./test/e2e/scenario.sh "$scenario" || failed+=("$scenario")
  done
  if (( ${#failed[@]} )); then
    echo "bootstrap scenarios failed: ${failed[*]}" >&2
    exit 1
  fi
  exit 0
fi

compose=(docker compose -f docker-compose.yml)
if [[ "${E2E_USE_PREBUILT_IMAGE:-}" == "1" ]]; then
  compose+=(-f "${E2E_IMAGE_OVERRIDE:-test/e2e/compose.e2e-image.yml}")
else
  docker build -t certharbor-harness:e2e -f test/e2e/Dockerfile .
fi

# Optional overlays, comma separated: E2E_OVERLAYS=oidc,mail. Each one adds its
# compose file to the stack and the matching E2E_*_ENABLED flag to the harness,
# which is what un-skips the flagged specs. Unset runs the stock stack.
overrides=("${E2E_USE_PREBUILT_IMAGE:+${E2E_IMAGE_OVERRIDE:-test/e2e/compose.e2e-image.yml}}")
flag_env=()
IFS=',' read -r -a overlays <<< "${E2E_OVERLAYS:-}"
for overlay in "${overlays[@]}"; do
  case "$overlay" in
    "") ;;
    oidc) compose+=(-f test/e2e/compose.e2e-oidc.yml); overrides+=(test/e2e/compose.e2e-oidc.yml); flag_env+=(-e E2E_OIDC_ENABLED=1) ;;
    mail) compose+=(-f test/e2e/compose.e2e-mail.yml); overrides+=(test/e2e/compose.e2e-mail.yml); flag_env+=(-e E2E_MAIL_ENABLED=1) ;;
    *) echo "unknown overlay '$overlay' in E2E_OVERLAYS (want oidc, mail)" >&2; exit 2 ;;
  esac
done
overrides_joined="$(IFS=:; echo "${overrides[*]}")"
overrides_joined="${overrides_joined#:}"

# The only retry in the suite: stack bring-up, never a test.
if ! "${compose[@]}" up -d --wait; then
  echo "WARNING: compose up --wait failed, retrying bring-up once" >&2
  "${compose[@]}" up -d --wait
fi

project_name="${COMPOSE_PROJECT_NAME:-$(basename "$repo_root")}"
projects=(api ui)
# The smoke budget is Playwright wall time per run, enforced rather than hoped for.
extra_args=()
if [[ "$tier" == "smoke" ]]; then extra_args+=(--global-timeout=180000); fi
status=0
for project in "${projects[@]}"; do
  artifacts="/repo/test/e2e/artifacts/$tier/$project"
  # Clears both process-local rate limiters between projects.
  if [[ "$project" != "${projects[0]}" ]]; then
    "${compose[@]}" restart certharbor-control
    "${compose[@]}" up -d --wait certharbor-control
  fi
  docker run --rm \
    --network step-network \
    --network-alias e2e-harness \
    -v "$repo_root:/repo" -v /var/run/docker.sock:/var/run/docker.sock \
    -w /e2e \
    -e BASE_URL=https://certharbor-console:8443 \
    -e BACKEND_URL=https://certharbor-control:8443 \
    -e E2E_REPO_ROOT=/repo \
    -e "E2E_ARTIFACT_DIR=$artifacts" \
    -e "E2E_COMPOSE_OVERRIDES=$overrides_joined" \
    "${flag_env[@]}" \
    -e "COMPOSE_PROJECT_NAME=$project_name" \
    -e CI=true \
    certharbor-harness:e2e \
    npx playwright test --project="$project" --grep "$grep_re" --pass-with-no-tests "${extra_args[@]}" || status=$?
done

# The harness runs as root, so everything it wrote under test/e2e/artifacts is
# root-owned and the host-side bootstrap scenarios (run after this in the
# nightly tier) cannot mkdir beside it. Hand ownership back through the same
# image; the harness containers keep root and the docker socket mount.
docker run --rm -v "$repo_root:/repo" --entrypoint chown certharbor-harness:e2e \
  -R "$(id -u):$(id -g)" /repo/test/e2e/artifacts || true
exit "$status"
