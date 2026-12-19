# Testing

This file is the map of certharbor's test tiers. The strategy card owns the overall layout; this revision adds the contract tier section only and expects an additive merge with the other tier sections.

## Contract tier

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

### Live response validation

`test/e2e/helpers/contract.ts` exports `assertMatchesSpec(method, path, status, body)`, an Ajv (2020-12) check of a live response body against the schema openapi.json declares for it. It is wired into three api tests as proof: the dashboard (`E2E-DASH-01`), the certificate list (`E2E-CERT-01`) and the admin about check list (`E2E-ADM-07`). The live run needs the compose stack and is verified by CI only.

### Contract gaps

- Validate every e2e API response, errors and request bodies included, not just three tests: issue #116.
- Java client is not part of the required CI gate: issue #117.
- Ruby and Java clients are never exercised against the real stack: issue #118.
- `oasdiff` has no local bootstrap step: issue #119.
