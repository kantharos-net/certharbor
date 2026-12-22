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
# E2E_TEST_PATHS narrows the run to spec files or directories, space separated
# and relative to test/e2e, e.g. E2E_TEST_PATHS="tests/acme".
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
  for scenario in restore selfsigned provided ca-down fingerprint fatals config secrets restart; do
    E2E_ARTIFACT_DIR="$repo_root/test/e2e/artifacts/bootstrap/infra/$scenario" \
      ./test/e2e/scenario.sh "$scenario" || failed+=("$scenario")
  done
  if (( ${#failed[@]} )); then
    echo "bootstrap scenarios failed: ${failed[*]}" >&2
    exit 1
  fi
  exit 0
fi

test_paths=()
if [[ -n "${E2E_TEST_PATHS:-}" ]]; then read -r -a test_paths <<< "$E2E_TEST_PATHS"; fi

if [[ "${E2E_USE_PREBUILT_IMAGE:-}" != "1" ]]; then
  docker build -t certharbor-harness:e2e -f test/e2e/Dockerfile .
fi

# One leg is one compose stack plus the harness runs against it. Overlays are
# comma separated (oidc, mail, le): each adds its compose file to the stack and
# its E2E_*_ENABLED flag to the harness, which un-skips the flagged specs.
run_leg() {
  local leg_overlays="$1" leg_name="$2"
  local compose=(docker compose -f docker-compose.yml)
  local overrides=("${E2E_USE_PREBUILT_IMAGE:+${E2E_IMAGE_OVERRIDE:-test/e2e/compose.e2e-image.yml}}")
  local flag_env=()
  if [[ "${E2E_USE_PREBUILT_IMAGE:-}" == "1" ]]; then
    compose+=(-f "${E2E_IMAGE_OVERRIDE:-test/e2e/compose.e2e-image.yml}")
  fi
  local overlay overlays
  IFS=',' read -r -a overlays <<< "$leg_overlays"
  for overlay in "${overlays[@]}"; do
    case "$overlay" in
      "") ;;
      oidc) compose+=(-f test/e2e/compose.e2e-oidc.yml); overrides+=(test/e2e/compose.e2e-oidc.yml); flag_env+=(-e E2E_OIDC_ENABLED=1) ;;
      mail) compose+=(-f test/e2e/compose.e2e-mail.yml); overrides+=(test/e2e/compose.e2e-mail.yml); flag_env+=(-e E2E_MAIL_ENABLED=1) ;;
      le)
        if [[ ! -f test/e2e/fixtures/pebble/certs/minica.pem ]]; then
          echo "the le overlay needs pebble's TLS material: run make e2e-le-certs first" >&2
          return 2
        fi
        compose+=(-f test/e2e/compose.e2e-le.yml); overrides+=(test/e2e/compose.e2e-le.yml); flag_env+=(-e E2E_LE_ENABLED=1) ;;
      *) echo "unknown overlay '$overlay' in E2E_OVERLAYS (want oidc, mail, le)" >&2; return 2 ;;
    esac
  done
  local overrides_joined
  overrides_joined="$(IFS=:; echo "${overrides[*]}")"
  overrides_joined="${overrides_joined#:}"

  # The only retry in the suite: stack bring-up, never a test.
  if ! "${compose[@]}" up -d --wait; then
    echo "WARNING: compose up --wait failed, retrying bring-up once" >&2
    "${compose[@]}" up -d --wait
  fi

  local project_name project artifacts leg_status=0
  project_name="${COMPOSE_PROJECT_NAME:-$(basename "$repo_root")}"
  # The smoke budget is Playwright wall time per run, enforced rather than hoped for.
  local extra_args=()
  if [[ "$tier" == "smoke" ]]; then extra_args+=(--global-timeout=180000); fi
  for project in api ui; do
    artifacts="/repo/test/e2e/artifacts/$tier/$leg_name/$project"
    # Clears both process-local rate limiters between projects.
    if [[ "$project" != "api" ]]; then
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
      npx playwright test --project="$project" --grep "$grep_re" --pass-with-no-tests "${extra_args[@]}" "${test_paths[@]}" || leg_status=$?
  done
  return "$leg_status"
}

# Nightly adds a second leg with the le overlay (pebble), because the base stack
# must never issue against the production Let's Encrypt directory. Each leg
# runs even when the previous one failed.
base_overlays="${E2E_OVERLAYS:-}"
legs=("$base_overlays")
if [[ "$tier" == "nightly" && ",$base_overlays," != *,le,* ]]; then
  legs+=("${base_overlays:+$base_overlays,}le")
fi

status=0
for leg in "${legs[@]}"; do
  leg_name="${leg//,/+}"
  run_leg "$leg" "${leg_name:-base}" || status=$?
done
exit "$status"
