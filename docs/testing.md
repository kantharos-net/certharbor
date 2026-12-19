# Testing

## Live-test feature matrix

`test/e2e/features/<area>.json` maps every application feature to the live tests that cover it. `make e2e-matrix-check` (run `make client` first) fails when the matrix and the suite disagree. The same check runs in the `frontend` CI job.

Entries have three kinds of id. `op:<METHOD> <path>` is one row of `backend/testdata/roles.golden`, and the checker requires every row to appear. `route:<path>` is one path in `frontend/src/routes/routeList.ts`, plus `route:*` for the NotFound catch-all, and the checker requires every one to appear. `feat:<area>.<slug>` is a hand-curated feature (delivery service, notifications, OIDC, overlays and so on); the checker cannot prove these are complete, so review them in the PR that changes them.

Each entry has `tier` (`api`, `ui` or `infra`), `tests` (the `E2E-<AREA>-<NN>` ids carried in Playwright test titles, resolved with `npx playwright test --list --reporter=json`, so no stack is needed) and optionally `gap`, `note` and `exempt`. An `op` needs a test in the `api` project and a `route` needs one in the `ui` project. The `sweeps` array (rbac and csrf) lists tests that touch every route; they never count as coverage.

A feature with no live test must say so with `gap: true`. The checker fails when a gap entry has a test (remove the flag, so gaps only shrink), when an entry without a test is not marked, when an id in a test title is absent from the matrix, and when a matrix id has no test. `exempt` is allowed only for `/api/v1/_spike/` operations.

`make e2e-matrix-check MATRIX_ARGS=--strict` fails on any remaining gap and is the signoff gate. `node test/e2e/scripts/check-feature-matrix.mjs --report` prints the gap list grouped by area.

When you add a live test, put its id in the title, add it to the entries it covers and delete `gap: true` from them.
