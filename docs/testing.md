# Testing strategy

This document is the single source of truth for how certharbor tests are classified, named, run and measured. Every test belongs to exactly one tier. Tiers are defined by runtime dependencies only. Subject matter (security, rbac, certs) is expressed with tags, never with a tier.

Targets: at least 85% statement coverage for the Go backend and for the SPA, each measured from unit tests that need no Docker and no database, and every application feature exercised against the real compose stack through the API and, where the feature has UI, through the browser.

## Tiers

| Tier | Needs at runtime | What belongs here |
| --- | --- | --- |
| unit | Nothing outside the process | Pure logic, handlers against fakes, SPA components and hooks, build tooling tests |
| integration | Postgres (and optionally other real services started by the test) | Code that is only meaningful against a real database or service |
| contract | Static files, the OpenAPI spec, a fixture nginx, git history | Checks that two artifacts agree: spec vs SDK, spec vs ledger, nginx vs Vite prefixes, docs vs config keys |
| smoke | A running compose stack, minutes at most | A handful of checks that the stack booted and the origin answers |
| live-api | Full compose stack, HTTP client only | Every backend feature through the public API |
| live-ui | Full compose stack, browser | Every feature that has UI, through Playwright chromium |
| live-infra | Full compose stack plus container control | Behaviors that need Docker access: restarts, volumes, logs, healthchecks |
| live-bootstrap | A fresh compose project per scenario | First boot variants: self-signed, provided cert, CA down, fingerprint, fatal config errors |

Security is a tag (see Tags), not a tier. `backend/security` is unit; `test/e2e/tests/security` is live-api.

### unit

Allowed: in-process code, loopback `httptest.Server` on an ephemeral port, `t.TempDir`, fakes and stubs, sleeps under 1s. Forbidden: Docker, Postgres, step-ca, any non-loopback network, fixed host ports, real sleeps over 1s, reading secrets from the environment.

Declaration: Go files with no build tag. Any Go test that violates the allowed list must move behind the `integration` tag. Frontend: Vitest `*.test.ts(x)` colocated with the source under `frontend/src`, `frontend/vite` and `frontend/scripts`.

Naming: Go `TestSubject_Behavior` (table subtests describe the case, not an index); Vitest `describe("<Component or module>")` with `it("<behavior in plain words>")`. Do not add tests that only assert shape; assert behavior and round trips.

### integration

Allowed: a real Postgres reached through `DATABASE_URL` or the test's own helper, other real services the test starts itself. Forbidden: the compose stack, a browser, shared state left behind between tests (each test owns its schema or truncates what it touched).

Declaration: `//go:build integration` on the first line, file named `*_integration_test.go`. Run with `-tags=integration -p 1` because packages share one database.

Prerequisites beyond Postgres: the SMTP tests (`backend/handlers/smtp_integration_test.go`) need a mailpit (`axllent/mailpit:v1.21`) with SMTP on `MAILPIT_SMTP_ADDR` (default `localhost:1025`) and its HTTP API on `MAILPIT_API_URL` (default `http://localhost:8025`). The step-ca tests (`backend/stepca/stepca_integration_test.go`) need a `smallstep/step-ca:0.31.0` container reachable at `STEPCA_URL` (default `https://localhost:9000`), the root certificate in the file named by `STEPCA_ROOT_CERT`, the provisioner password in the file named by `STEPCA_PASSWORD_FILE`, and optionally `STEPCA_PROVISIONER` (default `admin`). Without these services the tests skip locally; with `CERTHARBOR_INTEGRATION_REQUIRED=1` (set by `make integration` and so by CI) a missing service fails the run. The CI `integration` job starts mailpit as a service container and step-ca with `docker run`, because the root certificate has to be copied out of the container. LocalStack is not covered.

Known gap: CI job `db-integration` runs only `./db/...`. The integration files in `backend/api` (5) and `backend/handlers` (1) never run in CI today. The `make integration` card (t_6f141d6f) closes this by running `go test -tags=integration -p 1 ./...`.

### contract

Allowed: reading repo files, regenerating the OpenAPI spec, running a fixture nginx against a stub upstream, git history of the PR. Forbidden: the compose stack, Postgres, a browser.

Declaration: shell scripts under `.github/scripts/` and Make check targets, no per-test tag. Naming: Make targets end in `-check` or `-lint`.

The contract tier holds every check that guards the OpenAPI spec (`backend/openapi/openapi.json`) and the clients and SPA generated from it. None of it needs Docker, a database or a running backend.

Run it with `make contract` (fast set, used on every PR) or `make contract-full` (adds the Ruby and Java clients and the negative proof). `make contract CONTRACT_BASE=<rev>` picks the revision the breaking-change gate compares against, default `origin/main`. Each gate is also its own `contract-*` target, and the umbrella stops at the first failing gate with a non-zero exit. The breaking-change gate needs `oasdiff` on PATH (CI pins `go install github.com/oasdiff/oasdiff@v1.11.7`, see issue #119).

| Gate | Make target | What it protects | CI job |
| --- | --- | --- | --- |
| Spec regeneration, `git diff --exit-code` | `contract-spec` | The committed openapi.json equals what the Go handlers generate. | `contract`, `client` |
| `TestSpecGenerationIsDeterministic`, `TestSpecMatchesCommittedFile`, `TestSpecIsEnvironmentIndependent` | `contract-go` | Spec generation is deterministic and independent of the environment. | `contract`, `build-test-lint` |
| `TestRoleMatrix` | `contract-go` | Every operation declares a role and the declaration matches enforcement. | `contract`, `build-test-lint` |
| `TestNoSecretShapedPropertiesInSpec` | `contract-go` | No credential-shaped property can appear in a response schema. | `contract`, `build-test-lint` |
| `contract-gate.sh` against the base revision | `contract-breaking` | A breaking spec change needs a row in `docs/contract-changes.md`. | `contract`, `client` |
| TS client generate and build, then `check:sdk-surface` | `contract-ts` | The TS client builds from the spec and the SPA imports or allowlists every operation. | `contract`, `client`, `frontend` |
| Ruby client generate, build, smoke | `contract-ruby` | The Ruby client builds from the spec. Path-filtered job, a skip counts as a pass in `ci-gate`. | `contract-full`, `client-ruby` |
| Java client build and smoke | `contract-java` | The Java client builds from the spec. Path-filtered in its own workflow `client-java.yml`, so it is not a `ci-gate` need (issue #117). | `contract-full`, `client-java.yml` |
| Contract negative proof | `contract-negative` | The client provenance gate rejects a client without the commit sha (`docs/contract-proof.md`). Path-filtered, a skip counts as a pass. | `contract-full`, `contract-negative` |

The Go spec tests have no build tag, so they also run in the unit tier on every `go test ./...`. Their primary tier is contract, and `make contract-go` re-runs them by name so the tier is complete on its own.

In CI the `contract` job runs `make contract` on every push and PR. `contract-full` runs `make contract-full` on pushes to main, tags and manual dispatch. `ci-gate` needs `contract`, `client-ruby` and `contract-negative`, treating `skipped` as a pass.

#### Live response validation

`test/e2e/helpers/contract.ts` exports `assertMatchesSpec(method, path, status, body)`, an Ajv (2020-12) check of a live response body against the schema openapi.json declares for it. It is wired into three api tests as proof: the dashboard (`E2E-DASH-01`), the certificate list (`E2E-CERT-01`) and the admin about check list (`E2E-ADM-07`). The live run needs the compose stack and is verified by CI only.

#### Contract gaps

- Validate every e2e API response, errors and request bodies included, not just three tests: issue #116.
- Java client is not part of the required CI gate: issue #117.
- Ruby and Java clients are never exercised against the real stack: issue #118.
- `oasdiff` has no local bootstrap step: issue #119.

### smoke

Allowed: a running compose stack, a few API calls and one browser session, small state changes under the `smoke-` name prefix. Forbidden: stopping or restarting any container, anything that needs more than the 3 minute budget. Declaration: Playwright tests tagged `{ tag: "@smoke" }` in the `api` and `ui` projects (no separate project), plus the `preview` and `backend-port-check-running` Make targets. A smoke run is the first thing CI does after bringing the stack up so failures there stop the live tiers early.

#### Smoke tier

Smoke is the deploy verification tier: after a deploy, or on every PR before the full suite, it answers "did the stack boot and do its core paths work". Run it with `make smoke`, which is `make e2e TIER=smoke`: it brings the compose stack up if needed and runs `--grep @smoke` for the `api` project and then the `ui` project through the harness image. `E2E_USE_PREBUILT_IMAGE=1` skips the harness build, and `E2E_IMAGE_OVERRIDE=<overlay>` swaps the image overlay.

Coverage: `/health` through nginx and the backend (E2E-SMOKE-01), `/ready` (E2E-HLTH-02), local login (E2E-AUTH-01), one certificate issued through step-ca and revoked again (E2E-SMOKE-02), backup create (E2E-SMOKE-03), one mutation rejected without a CSRF token and accepted with one (E2E-SMOKE-04), nginx security headers on `/` and `/api` (E2E-SMOKE-05), and the SPA shell plus login, dashboard, certificates, provisioners, history and backup routes (E2E-SMOKE-06). Destructive specs such as E2E-HLTH-01, which stops step-ca and Postgres, are never tagged `@smoke`.

Budget: 3 minutes of Playwright wall time per project run, excluding image build and `compose up --wait`. `run-tier.sh` passes `--global-timeout=180000` for the smoke tier, so an overrun fails instead of drifting.

Because smoke creates a certificate, a backup and a viewer user, point it at a freshly deployed stack (staging or a new install), not a populated production instance. Its resources are named `smoke-*`, and the certificate is revoked by the spec.

CI: job `e2e-main` in `e2e.yml` runs `make smoke` as its first live step, on the stack that is already up. On `v*` tags `docker-build.yml` job `smoke-published` boots the stack from the published ghcr images (`test/e2e/compose.e2e-published.yml`, tag from `CERTHARBOR_IMAGE_TAG`) and runs `make smoke`. Run it without a release through workflow dispatch of `docker-build.yml` with the `image_tag` input set to an existing published tag. New live-infra specs reuse the same `@smoke` tag rather than a second mechanism.

### live-api

Allowed: the real backend behind nginx, Postgres, step-ca, driven by HTTP only. Declaration: Playwright project `api`, files named `<area>-<nn>.api.test.ts` or `<area>.api.test.ts` under `test/e2e/tests/<area>/`. Naming: test titles start with the stable id (`E2E-AUTH-01`) followed by the behavior. Tag with `@pr` (runs on every PR) or `@nightly` (slow or heavy).

### live-ui

Allowed: everything live-api allows plus a browser. Declaration: Playwright project `ui`, files named `*.ui.test.ts`. Prefer user-visible locators. Same id and tag rules as live-api. A feature with UI needs both a live-api and a live-ui test.

### live-infra

Allowed: Docker and compose control from the harness, restarting services, reading volumes and logs. Declaration: Playwright project `infra`, files named `*.infra.test.ts`. These tests may disturb shared state, so they run last and must restore what they change. They run on the host and reach the backend by container address.

### live-bootstrap

Allowed: a fresh compose project and fresh volumes per scenario, using a `test/e2e/compose.e2e-*.yml` overlay. Declaration: a scenario name accepted by `test/e2e/scenario.sh`, run through `make e2e-bootstrap SCENARIO=<name>`. Scenarios: selfsigned, provided, ca-down, fingerprint, fatals, secrets, restart, restore (E2E-BAK-03 restores a bundle into a second compose project with fresh volumes), renew, shutdown, use-https, upgrade (E2E-BOOT-13 seeds the previous release from ghcr via `compose.e2e-upgrade.yml`, then swaps to the current images without `-v`; `E2E_UPGRADE_FROM` overrides the version read from the latest `v*` tag). CI wiring overlays (image, noweb) are not features and have no matrix entry. The matching Playwright files are `test/e2e/tests/boot/boot-*.infra.test.ts` and are driven by the scenario script, not by the generic `infra` run.

### Live-test feature matrix

`test/e2e/features/<area>.json` maps every application feature to the live tests that cover it. `make e2e-matrix-check` (run `make client` first) fails when the matrix and the suite disagree. The same check runs in the `frontend` CI job.

Entries have three kinds of id. `op:<METHOD> <path>` is one row of `backend/testdata/roles.golden`, and the checker requires every row to appear. `route:<path>` is one path in `frontend/src/routes/routeList.ts`, plus `route:*` for the NotFound catch-all, and the checker requires every one to appear. `feat:<area>.<slug>` is a hand-curated feature (delivery service, notifications, OIDC, overlays and so on); the checker cannot prove these are complete, so review them in the PR that changes them.

Each entry has `tier` (`api`, `ui` or `infra`), `tests` (the `E2E-<AREA>-<NN>` ids carried in Playwright test titles, resolved with `npx playwright test --list --reporter=json`, so no stack is needed) and optionally `gap`, `note` and `exempt`. An `op` needs a test in the `api` project and a `route` needs one in the `ui` project. The `sweeps` array (rbac and csrf) lists tests that touch every route; they never count as coverage.

A feature with no live test must say so with `gap: true`. The checker fails when a gap entry has a test (remove the flag, so gaps only shrink), when an entry without a test is not marked, when an id in a test title is absent from the matrix, and when a matrix id has no test. `exempt` is allowed only for `/api/v1/_spike/` operations.

`make e2e-matrix-check MATRIX_ARGS=--strict` fails on any remaining gap and is the signoff gate. `node test/e2e/scripts/check-feature-matrix.mjs --report` prints the gap list grouped by area.

When you add a live test, put its id in the title, add it to the entries it covers and delete `gap: true` from them.

## Tags

Tags are Playwright grep tags in the title (`@smoke`, `@pr`, `@nightly`, `@security`) and, for Go, a `Security` token in the test name or a `t.Run("security/...")` subtest. A tag selects across tiers; a tier selects by runtime needs. Live tier selection uses the Playwright projects (`api`, `ui`, `infra`) combined with the `@smoke`, `@pr` and `@nightly` grep tags.

## Tier map

Every test location and check, assigned to exactly one tier, with its Make target and CI job.

| Location or check | Tier | Make target | CI job |
| --- | --- | --- | --- |
| `backend/**/*_test.go` without build tag | unit | `test-unit` (alias `test`), `coverage` (alias `cover`) | `build-test-lint` (ci.yml) |
| `frontend/src/**`, `frontend/vite`, `frontend/scripts` `*.test.ts(x)` | unit | `frontend-test`, called by `test-unit` | `frontend` (ci.yml) |
| `backend/db/*_integration_test.go` (4) | integration | `integration` | `db-integration` (ci.yml) |
| `backend/api/*_integration_test.go` (5), `backend/handlers/acme_renewer_integration_test.go` | integration | `integration` | `db-integration` once t_6f141d6f lands |
| `.github/scripts/contract-gate.sh`, `make openapi` drift check, `client` generation | contract | `contract` | `contract-negative`, `client`, `client-ruby` (ci.yml) |
| `frontend-sdk-surface` | contract | `contract` | `frontend` (ci.yml) |
| `nginx-lint`, `proxy-routes-check`, `config-keys-check`, `backend-port-check` | contract | `contract` | `origin` (ci.yml) |
| `version-check` | contract | `contract` | `version` (lint-meta.yml) |
| `.github/scripts/lint-fixtures.sh` | contract | `contract` | `style` (lint-meta.yml) |
| `preview`, `backend-port-check-running`, `@smoke` Playwright tests | smoke | `smoke` | `e2e-main` (e2e.yml), first step |
| `test/e2e/tests/**/*.api.test.ts` (admin, audit, auth, backup, certs, csrf, dashboard, health, history, provisioners, rbac, security) | live-api | `e2e-main` (`@pr`), `e2e-nightly` (all), `e2e-quick` is a developer subset of `e2e-main` | `e2e-main` (e2e.yml); nightly job added by t_5846a055 |
| `test/e2e/tests/**/*.ui.test.ts` (auth, certs, config, profile, spa) | live-ui | `e2e-main`, `e2e-nightly` | same as live-api |
| `test/e2e/tests/boot/*.infra.test.ts` (driven by `scenario.sh`), `test/e2e/scenario.sh`, `compose.e2e-*.yml` | live-bootstrap | `e2e-bootstrap` | bootstrap job added by t_03f778a7 |
| Future `*.infra.test.ts` outside `boot/` | live-infra | `e2e-nightly` | nightly job |

Support targets that are not tests: `e2e-install`, `e2e-fresh`, `e2e-restart-ui`, `e2e-reset-ssl`, `e2e-seed-history`, `e2e-le-certs` (harness helpers for the live tiers). Targets that are not tests at all: `help`, `setup`, `up`, `down`, `restart`, `logs`, `ps`, `update`, `backup`, `build`, `fmt`, `lint`, `delivery-*`, `version`, `client-version`, `openapi`, `hooks`, `client`, `frontend-install`, `frontend-build`, `frontend-lint`, `frontend-typecheck`, `dev`, `clean`. Lint and typecheck gates run in CI beside the tiers but carry no tier.

## Make target names

Names are fixed because sibling cards reference them: `test-unit` (keep `test` as alias), `coverage` (keep `cover` as alias), `integration`, `contract`, `smoke`, `e2e-main`, `e2e-nightly`, `e2e-bootstrap`. `frontend-test` stays the SPA unit target and `test-unit` calls it. This document states the names; the cards that own each target implement it.

## Coverage metric

Backend: statement-weighted total from `go tool cover -func` over the unit profile, which is produced by `go test -race -covermode=atomic -coverprofile=coverage.out ./...` with no build tags, after removing profile lines whose path matches a regex in the checked-in exclusion file `.github/coverage-exclude.txt`, with floors defined in `.github/coverage-floors.env`. Single backend command: `make coverage-backend` (`make coverage` runs backend and frontend). The gate looks at the total only; per-package numbers are printed for information and never gated.

Exclusions are limited to entry-point wiring and generated code: `backend/main.go`, `backend/cmd/*/main.go`, `backend/cmd/openapi/`. `backend/openapi/` and `backend/apitypes/` contain hand-written logic and are tested, not excluded. Every added exclusion needs a one-line reason in the exclusion file and review approval.

Frontend: Vitest with the v8 provider, statements metric, include `frontend/src/**`, exclude `**/*.test.*`, `**/*.d.ts`, `src/main.tsx`. `frontend/vite/**` and `frontend/scripts/**` are build tooling: their tests stay in the unit tier but do not count toward the 85%. Command: `make frontend-test` with coverage enabled.

### The db package

`backend/db` is excluded from the unit metric (`^certharbor/db/` in `.github/coverage-exclude.txt`) and measured in the integration tier with its own 85% gate. Almost every function in it is a SQL statement wrapped in a few lines of Go, so a unit test would either assert the SQL text against a mock, which proves nothing about behavior, or need a seam that changes every exported signature. Options considered: sqlmock style tests (rejected: they pin query strings, not outcomes, and break on harmless rewrites), a store interface seam (rejected here: interfaces belong to the testutil card and the handlers already consume them), moving pure logic out of the package (rejected: the pure logic is three small helpers, not worth a new package). The decision is to unit test the pure logic in place (`ValidRole`, `resolveAdminPassword`, `nullableTime`, in `backend/db/logic_test.go`) and cover the SQL against real Postgres.

The integration number comes from `make coverage-db-integration`, which runs `go test -tags=integration -p 1 -coverpkg=./db ./db` against the Postgres in `INTEGRATION_DB_DSN` and then `coverage-gate.sh db-integration`. The floor is `DB_INTEGRATION_FLOOR=85` in `.github/coverage-floors.env`; the ceiling rule does not apply because the floor starts at 85. The CI `db-integration` job runs it after `make integration`.

## Ratchet and floors

`.github/scripts/coverage-gate.sh` currently fails below the floor and also fails above floor plus 5, so a stale floor cannot hide progress. Baseline on main 167c9cf is 30.7% with floor 28. The upper check would punish a wave that gains more than 5 points and would fail at 90.1% once the floor is 85, so the policy is:

1. The floor ratchets per coverage wave: each coverage card raises it to the measured value minus 2 in the same PR.
2. The upper check stays while the floor is below 85 and is removed when the floor reaches 85. After that the floor stays at 85 and only drops with owner approval.
3. Floor values live in one file read by both the script and `ci.yml`, so the two cannot disagree. Implementing this belongs to t_84f5af17; this document states the policy only.
4. The frontend gets its own floor, starting at the first measured value minus 2 and following the same rule.

Wave floors are set by each card as it merges and recorded in the floors file. The end state for both backend and frontend is 85.

## Flake policy

Test-level retries are 0 in every tier. A test that passes on retry is indistinguishable from the intermittent regression the suite exists to catch. Infra setup steps (compose up, image pull, apt install) may retry, and each retry must log its reason. A flaky test is quarantined only with a linked issue: `test.fixme` for Playwright or `t.Skip` for Go, with the issue number in the message, for at most 14 days, after which it is fixed or deleted. Waits are bounded polls on a condition, never fixed sleeps.

## Test data rules

- Tests create the data they need and clean up or namespace it; no test depends on another test's leftovers or on execution order.
- Generated identifiers (users, hostnames, certificate names) carry a per-run random suffix so parallel and repeated runs do not collide.
- Fixtures live in `test/e2e/fixtures` and next to the Go package (`testdata/`). No real secrets, no real domains; use `example.test` style names.
- Secrets in tests are generated at run time or are obvious dummies, and never printed in logs.
- Integration tests own their schema or truncate what they touched; they never assume an empty database.
- Time-dependent logic takes an injected clock in unit tests.

## CI job summary

Per-PR: `build-test-lint`, `frontend`, `db-integration` (becoming `integration`), `origin`, `contract-negative`, `client`, `client-ruby`, `e2e-main`. Nightly: `e2e-nightly`. Bootstrap scenarios: dedicated job. Gate jobs (`ci-gate`, `e2e-gate`) aggregate results and are the required checks.
