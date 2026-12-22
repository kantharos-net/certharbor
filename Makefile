.DEFAULT_GOAL := help

# ──────────────────────────────────────────────────────────────────────────────
# Configuration
# ──────────────────────────────────────────────────────────────────────────────
SECRETS_DIR  := secrets
GO_DIR       := backend
WEB_DIR      := frontend
CLIENT_DIR   := clients/ts
BACKUP_DIR   := backups
COMPOSE      := docker compose

# ──────────────────────────────────────────────────────────────────────────────
# Help, self-documenting via ## comments
# ──────────────────────────────────────────────────────────────────────────────
.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

# ──────────────────────────────────────────────────────────────────────────────
# Bootstrap
# ──────────────────────────────────────────────────────────────────────────────
.PHONY: setup
setup: ## Bootstrap a fresh install: copy .env.example and generate secrets/
	@# Copy .env if absent
	@if [ ! -f .env ]; then \
		cp .env.example .env; \
		echo "  created  .env (from .env.example, edit HOST_IP, WEB_HOSTNAME, UI_HTTPS_PORT, PROVISIONER, TZ, CERTHARBOR_ADMIN_PASSWORD)"; \
	else \
		echo "  skipped  .env already exists"; \
	fi
	@# Create secrets directory
	@mkdir -p $(SECRETS_DIR)
	@chmod 700 $(SECRETS_DIR)
	@# Secret files are 644, not 600: plain (non-Swarm) `docker compose`
	@# bind-mounts file-based secrets preserving the host file's own
	@# owner/mode, it does not remap them to root:root/0444 the way Swarm
	@# secrets do. certharbor-control's container runs as a non-root uid (10001), so a
	@# 600 file owned by the host user is unreadable inside the container;
	@# host-level protection against *other host users* still comes from
	@# $(SECRETS_DIR) itself being 700.
	@# Generate postgres_password
	@if [ ! -f $(SECRETS_DIR)/postgres_password ] || [ "$(FORCE)" = "1" ]; then \
		openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | head -c 32 > $(SECRETS_DIR)/postgres_password; \
		chmod 644 $(SECRETS_DIR)/postgres_password; \
		echo "  created  $(SECRETS_DIR)/postgres_password"; \
	else \
		echo "  skipped  $(SECRETS_DIR)/postgres_password already exists (FORCE=1 to regenerate)"; \
	fi
	@# Generate secret_key
	@if [ ! -f $(SECRETS_DIR)/secret_key ] || [ "$(FORCE)" = "1" ]; then \
		openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 48 > $(SECRETS_DIR)/secret_key; \
		chmod 644 $(SECRETS_DIR)/secret_key; \
		echo "  created  $(SECRETS_DIR)/secret_key"; \
	else \
		echo "  skipped  $(SECRETS_DIR)/secret_key already exists (FORCE=1 to regenerate)"; \
	fi
	@# Generate ca_password
	@if [ ! -f $(SECRETS_DIR)/ca_password ] || [ "$(FORCE)" = "1" ]; then \
		openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | head -c 32 > $(SECRETS_DIR)/ca_password; \
		chmod 644 $(SECRETS_DIR)/ca_password; \
		echo "  created  $(SECRETS_DIR)/ca_password"; \
	else \
		echo "  skipped  $(SECRETS_DIR)/ca_password already exists (FORCE=1 to regenerate)"; \
	fi
	@echo ""
	@echo "Next steps:"
	@echo "  1. Edit .env, set HOST_IP, WEB_HOSTNAME, UI_HTTPS_PORT, PROVISIONER, TZ, CERTHARBOR_ADMIN_PASSWORD"
	@echo "  2. make up"
	@echo ""
	@echo "To regenerate secrets (existing deployment): make setup FORCE=1"

# ──────────────────────────────────────────────────────────────────────────────
# Docker Compose lifecycle
# ──────────────────────────────────────────────────────────────────────────────
.PHONY: up
up: ## Build images and start all services in detached mode
	$(COMPOSE) up -d --build

.PHONY: down
down: ## Stop and remove containers (volumes are preserved)
	$(COMPOSE) down

.PHONY: restart
restart: down up ## Stop then start all services

.PHONY: logs
logs: ## Stream logs from all services (Ctrl-C to stop)
	$(COMPOSE) logs -f

.PHONY: ps
ps: ## Show container status
	$(COMPOSE) ps

.PHONY: update
update: ## Pull latest images and rebuild
	$(COMPOSE) pull
	$(COMPOSE) up -d --build

# ──────────────────────────────────────────────────────────────────────────────
# Backup
# ──────────────────────────────────────────────────────────────────────────────
.PHONY: backup
backup: ## Dump the database and named volumes into backups/<timestamp>/
	@TS=$$(date +%Y%m%d_%H%M%S); \
	DIR=$(BACKUP_DIR)/$$TS; \
	mkdir -p $$DIR/volumes; \
	echo "  backup dir: $$DIR"; \
	\
	echo "  dumping PostgreSQL …"; \
	$(COMPOSE) exec -T postgres \
		pg_dump -U certharbor certharbor > $$DIR/postgres-certharbor.sql || true; \
	\
	echo "  archiving named volumes …"; \
	for VOL in postgres-data step-ca-data certharbor-control-certs certharbor-control-ssl certharbor-console-ssl certharbor-control-data certharbor-control-uploads; do \
		MOUNT=$$(docker volume inspect certharbor_$$VOL \
			--format '{{.Mountpoint}}' 2>/dev/null || true); \
		if [ -n "$$MOUNT" ] && [ -d "$$MOUNT" ]; then \
			tar -czf $$DIR/volumes/$$VOL.tgz -C $$MOUNT . && \
			echo "    $$VOL.tgz"; \
		fi; \
	done; \
	\
	echo "  writing manifest …"; \
	( \
		printf '{\n'; \
		printf '  "format": "certharbor-makefile-backup-v1",\n'; \
		printf '  "created_at": "%s",\n' "$$(date -Is)"; \
		printf '  "components": [\n'; \
		FIRST=1; \
		for F in $$(find $$DIR -type f ! -name manifest.json | sort); do \
			REL=$${F#$$DIR/}; \
			SIZE=$$(wc -c < $$F | tr -d ' '); \
			SUM=$$(sha256sum $$F | awk '{print $$1}'); \
			if [ "$$FIRST" = "0" ]; then printf ',\n'; fi; \
			FIRST=0; \
			printf '    {"path": "%s", "size": %s, "sha256": "%s"}' "$$REL" "$$SIZE" "$$SUM"; \
		done; \
		printf '\n  ]\n}\n'; \
	) > $$DIR/manifest.json; \
	\
	echo "  done: $$DIR"

# ──────────────────────────────────────────────────────────────────────────────
# Go development
# ──────────────────────────────────────────────────────────────────────────────
.PHONY: test
test: ## Run Go tests with race detector
	cd $(GO_DIR) && go test -race ./...

# Integration tier: packages share one Postgres, so -p 1 serializes them.
# CERTHARBOR_INTEGRATION_REQUIRED=1 turns a missing database into a failure
# instead of a silent skip. Point INTEGRATION_DB_DSN at the database.
INTEGRATION_FLAGS := -tags=integration -p 1 -count=1 -race

.PHONY: integration
integration: ## Run integration tests (needs Postgres, see docs/testing.md)
	cd $(GO_DIR) && CERTHARBOR_INTEGRATION_REQUIRED=1 go test $(INTEGRATION_FLAGS) ./...

.PHONY: integration-shuffle
integration-shuffle: ## Run integration tests in random order to catch order dependence
	cd $(GO_DIR) && CERTHARBOR_INTEGRATION_REQUIRED=1 go test $(INTEGRATION_FLAGS) -shuffle=on ./...

.PHONY: build
build: ## Build the Go binary
	cd $(GO_DIR) && go build ./...

.PHONY: fmt
fmt: ## Format Go source with gofumpt
	cd $(GO_DIR) && gofumpt -w .

.PHONY: lint
lint: ## Run golangci-lint and check formatting
	cd $(GO_DIR) && golangci-lint run
	cd $(GO_DIR) && gofumpt -l .

.PHONY: delivery-build
delivery-build: ## Build the certharbor-delivery binary
	cd $(GO_DIR) && go build ./cmd/certharbor-delivery

.PHONY: delivery-run
delivery-run: ## Run certharbor-delivery's reconciler loop locally (needs DATABASE_URL/POSTGRES_* and AWS creds in env)
	cd $(GO_DIR) && go run ./cmd/certharbor-delivery run

.PHONY: delivery-export
delivery-export: ## Export the delivery registry to YAML: make delivery-export OUT=registry.yaml
	cd $(GO_DIR) && go run ./cmd/certharbor-delivery export -out ../$(if $(OUT),$(OUT),registry.yaml)

.PHONY: delivery-import
delivery-import: ## Import a delivery registry YAML: make delivery-import FILE=registry.yaml
	@test -n "$(FILE)" || { echo "usage: make delivery-import FILE=<path>"; exit 2; }
	cd $(GO_DIR) && go run ./cmd/certharbor-delivery import ../$(FILE)

.PHONY: coverage-backend
coverage-backend: ## Unit-only backend coverage (no build tags) checked against .github/coverage-floors.env
	cd $(GO_DIR) && go test -race -covermode=atomic -coverprofile=coverage.out ./... >/dev/null
	./.github/scripts/coverage-gate.sh backend

.PHONY: coverage-db-integration
coverage-db-integration: ## certharbor/db coverage in the integration tier (needs Postgres), gated by DB_INTEGRATION_FLOOR
	cd $(GO_DIR) && CERTHARBOR_INTEGRATION_REQUIRED=1 go test $(INTEGRATION_FLAGS) -covermode=atomic -coverpkg=./db -coverprofile=coverage-db-integration.out ./db >/dev/null
	./.github/scripts/coverage-gate.sh db-integration

.PHONY: coverage-frontend
coverage-frontend: ## Vitest v8 coverage checked against .github/coverage-floors.env (run make frontend-install first)
	cd $(WEB_DIR) && npm run coverage
	./.github/scripts/coverage-gate.sh frontend

.PHONY: coverage
coverage: coverage-backend coverage-frontend ## Print backend and frontend unit coverage totals and enforce both floors

.PHONY: cover
cover: coverage-backend ## Alias of coverage-backend

.PHONY: version
version: ## Write the VERSION file into every file that carries a version
	./scripts/sync-version.sh

.PHONY: version-check
version-check: ## Assert every version-carrying file already matches VERSION (no write)
	./scripts/sync-version.sh --check

.PHONY: client-version
client-version: ## Print the computed <VERSION>-sha.<short-sha> client version string
	@./scripts/client-version.sh

.PHONY: openapi
openapi: ## Regenerate backend/openapi/openapi.json from the huma-registered operations
	cd $(GO_DIR) && go run ./cmd/openapi -out openapi/openapi.json

.PHONY: hooks
hooks: ## Register the openapi.json merge driver in this clone's git config
	@git config merge.openapi-regen.name "regenerate openapi.json from the merged Go source"
	@git config merge.openapi-regen.driver 'cd backend && go run ./cmd/openapi -out openapi/openapi.json'
	@echo "merge driver registered. Note it fires only on a local git merge or rebase:"
	@echo "GitHub's merge button, squash and merge queue never run local git config (7.2)."

.PHONY: client
client: ## Generate, build and pack the TS client to clients/ts/dist/client.tgz
	cd $(CLIENT_DIR) && npm ci && npm pack --pack-destination dist
	mv $(CLIENT_DIR)/dist/kantharos-net-certharbor-client-*.tgz $(CLIENT_DIR)/dist/client.tgz

.PHONY: frontend-install
frontend-install: ## Install the SPA's deps, then the packed client (run make client first)
	cd $(WEB_DIR) && npm ci && npm install --no-save ../$(CLIENT_DIR)/dist/client.tgz

.PHONY: frontend-build
frontend-build: ## Typecheck and build the SPA
	cd $(WEB_DIR) && npm run build

.PHONY: frontend-lint
frontend-lint: ## ESLint and Prettier on the SPA
	cd $(WEB_DIR) && npm run lint

.PHONY: frontend-typecheck
frontend-typecheck: ## Typecheck the SPA
	cd $(WEB_DIR) && npm run typecheck

.PHONY: frontend-test
frontend-test: ## Run the SPA's Vitest suite
	cd $(WEB_DIR) && npm run test

.PHONY: frontend-sdk-surface
frontend-sdk-surface: ## Fail on spec operations the SPA neither imports nor allowlists
	cd $(WEB_DIR) && npm run check:sdk-surface

# ──────────────────────────────────────────────────────────────────────────────
# Contract tier (docs/testing.md, "Contract tier")
# ──────────────────────────────────────────────────────────────────────────────
CONTRACT_BASE ?= origin/main

# Each gate is its own target and the umbrellas chain them as prerequisites, so
# make stops at the first failing gate and exits non-zero.
.PHONY: contract-spec
contract-spec: ## Contract: regenerate openapi.json and fail on any drift from the committed file
	$(MAKE) openapi
	git diff --exit-code backend/openapi/openapi.json

.PHONY: contract-go
contract-go: ## Contract: TestRoleMatrix, TestNoSecretShapedPropertiesInSpec and the TestSpec* tests
	cd $(GO_DIR) && go test -count=1 -run 'TestRoleMatrix|TestNoSecretShapedPropertiesInSpec|TestSpec' ./api/...

.PHONY: contract-breaking
contract-breaking: ## Contract: breaking spec changes versus CONTRACT_BASE (default origin/main) need a docs/contract-changes.md row
	./.github/scripts/contract-gate.sh "$$(git rev-parse -q --verify $(CONTRACT_BASE) || echo 0)"

.PHONY: contract-ts
contract-ts: client frontend-install frontend-sdk-surface ## Contract: generate and build the TS client, then check the SPA's sdk surface

.PHONY: contract-ruby
contract-ruby: ## Contract: generate, build and smoke-test the Ruby client (needs Java and Bundler)
	cd clients/ruby && bundle install && bundle exec rake build spec_generated spec_smoke

.PHONY: contract-java
contract-java: ## Contract: generate, compile and smoke-test the Java client (needs a JDK)
	cd clients/java && ./gradlew build --no-daemon

.PHONY: contract-negative
contract-negative: ## Contract: prove the client provenance gate rejects a client without the commit sha
	./scripts/contract-negative.sh

.PHONY: contract
contract: contract-spec contract-go contract-breaking contract-ts ## Contract tier, fast set: spec drift, Go spec tests, breaking-change ledger, TS client, sdk-surface

.PHONY: contract-full
contract-full: contract contract-ruby contract-java contract-negative ## Contract tier, everything: contract plus Ruby, Java and the negative proof

# ──────────────────────────────────────────────────────────────────────────────
# End-to-end suite (docs/plans/e2e-tests.md)
# ──────────────────────────────────────────────────────────────────────────────
E2E_DIR     := test/e2e
E2E_PROJECT := $(if $(COMPOSE_PROJECT_NAME),$(COMPOSE_PROJECT_NAME),$(notdir $(CURDIR)))

.PHONY: e2e-install
e2e-install: ## Install the e2e harness deps (plus chromium for a host-side run)
	cd $(E2E_DIR) && npm ci
	cd $(E2E_DIR) && npx playwright install chromium

.PHONY: e2e-matrix-check
e2e-matrix-check: ## Check the feature matrix against roles.golden, routeList.ts and the live test ids (run make client first)
	cd $(E2E_DIR) && { test -d node_modules || npm ci; }
	cd $(E2E_DIR) && { test -d node_modules/@kantharos-net/certharbor-client || npm install --no-save ../../$(CLIENT_DIR)/dist/client.tgz; }
	cd $(E2E_DIR) && node scripts/check-feature-matrix.mjs $(MATRIX_ARGS)

.PHONY: e2e-fresh
e2e-fresh: ## Destroy every e2e volume and bring the stack back up healthy
	$(COMPOSE) down -v
	$(COMPOSE) up -d --wait

.PHONY: e2e
e2e: ## One tier via the harness image on the compose network: make e2e TIER=<smoke|pr|nightly|bootstrap>
	@test -n "$(TIER)" || { echo "usage: make e2e TIER=<smoke|pr|nightly|bootstrap>"; exit 2; }
	./$(E2E_DIR)/run-tier.sh $(TIER)
	@if [ "$(TIER)" = nightly ]; then ./$(E2E_DIR)/run-tier.sh bootstrap; fi

.PHONY: e2e-main
e2e-main: ## Alias for make e2e TIER=pr
	$(MAKE) e2e TIER=pr

.PHONY: e2e-quick
e2e-quick: ## Alias for make e2e TIER=smoke
	$(MAKE) e2e TIER=smoke

.PHONY: smoke
smoke: ## Smoke tier: @smoke Playwright tests, api then ui, 3 minute budget (E2E_USE_PREBUILT_IMAGE=1 skips the harness build)
	$(MAKE) e2e TIER=smoke

.PHONY: e2e-bootstrap
e2e-bootstrap: ## Run one bootstrap scenario: make e2e-bootstrap SCENARIO=fingerprint
	@test -n "$(SCENARIO)" || { echo "usage: make e2e-bootstrap SCENARIO=<selfsigned|provided|ca-down|fingerprint|fatals|secrets|restart|restore|renew|shutdown|use-https|upgrade>"; exit 2; }
	./$(E2E_DIR)/scenario.sh $(SCENARIO)

# Both rate limiters are process-local maps, so a restart clears them, turning
# a multi-minute real-time wait into ~20-30s back to healthy.
.PHONY: e2e-restart-ui
e2e-restart-ui: ## Restart certharbor-control, clearing both process-local rate limiters
	$(COMPOSE) restart certharbor-control
	$(COMPOSE) up -d --wait certharbor-control

# nginx mounts certharbor-console-ssl, so it must go before that volume can, and
# the final up brings it back once the backend has re-issued both leaves.
.PHONY: e2e-reset-ssl
e2e-reset-ssl: ## Remove both leaf volumes (backend and nginx), leaving users and CA state
	$(COMPOSE) rm -sf certharbor-console certharbor-control
	docker volume rm $(E2E_PROJECT)_certharbor-control-ssl $(E2E_PROJECT)_certharbor-console-ssl
	$(COMPOSE) up -d --wait

.PHONY: e2e-seed-history
e2e-seed-history: ## Insert N synthetic cert_history rows: make e2e-seed-history N=25
	@test -n "$(N)" || { echo "usage: make e2e-seed-history N=<count>"; exit 2; }
	$(COMPOSE) exec -T postgres psql -v ON_ERROR_STOP=1 -U certharbor -d certharbor -c \
		"INSERT INTO cert_history (action, cert_name, domain, details, username, role) \
		 SELECT 'issue', 'e2e-seed-' || g, 'seed' || g || '.e2e.invalid', 'synthetic row seeded by make e2e-seed-history', 'e2e-seed', 'admin' \
		 FROM generate_series(1, $(N)) AS g;"

.PHONY: e2e-le-certs
e2e-le-certs: ## Generate the local ACME server's TLS material for the LE leg
	./$(E2E_DIR)/fixtures/pebble/gen-certs.sh

# ──────────────────────────────────────────────────────────────────────────────
# Cleanup
# ──────────────────────────────────────────────────────────────────────────────
.PHONY: clean
clean: ## Remove build artifacts, the generated client, the SPA bundle and old backups (secrets/ and .env are untouched)
	cd $(GO_DIR) && go clean ./...
	rm -rf $(CLIENT_DIR)/src $(CLIENT_DIR)/dist $(WEB_DIR)/dist
	@if [ -d $(BACKUP_DIR) ]; then \
		echo "  removing $(BACKUP_DIR)/"; \
		rm -rf $(BACKUP_DIR); \
	fi

# ──────────────────────────────────────────────────────────────────────────────
# Web origin (nginx)
# ──────────────────────────────────────────────────────────────────────────────
.PHONY: nginx-lint
nginx-lint: ## Fixture nginx against a stub upstream: routing, headers, cache, failure documents (no compose)
	./frontend/nginx-lint/run.sh

.PHONY: proxy-routes-check
proxy-routes-check: ## Assert nginx and the Vite dev proxy both derive from frontend/proxy-prefixes.json
	./scripts/check-proxy-routes.sh

.PHONY: config-keys-check
config-keys-check: ## Assert every web-origin key has a docs/configuration.md row and an .env.example line
	./scripts/check-config-keys.sh

.PHONY: backend-port-check
backend-port-check: ## Assert no compose file, base or override, publishes a host port for certharbor-control
	./scripts/check-backend-port.sh

.PHONY: backend-port-check-running
backend-port-check-running: ## Assert the already-running certharbor-control container publishes no host port
	./scripts/check-backend-port.sh --running

.PHONY: preview
preview: backend-port-check ## Build both images, run all four containers healthy, smoke-test the origin (before pushing nginx, Vite, CSP or prefix changes)
	$(COMPOSE) up -d --build --wait
	$(MAKE) backend-port-check-running

# Never --build: that would rebuild the frontend image, Node stage included, to
# start a backend nobody loads the bundled SPA from. make up-backend rebuilds.
# Vite reaches the backend at its container address, since the backend
# publishes no host port, which needs a host that routes to bridge networks
# (Linux, not Docker Desktop). Plain HTTP on localhost, hence SESSION_SECURE
# off and no __Host- prefix in this mode.
.PHONY: dev
dev: ## Start postgres, step-ca and certharbor-control as already built (--wait, no --build), then Vite with hot reload on the host
	SESSION_SECURE=$${SESSION_SECURE:-false} $(COMPOSE) up -d --wait postgres step-ca certharbor-control
	cd $(WEB_DIR) && DEV_BACKEND_URL="https://$$(docker inspect -f '{{with index .NetworkSettings.Networks "step-network"}}{{.IPAddress}}{{end}}' certharbor-control):8443" npm run dev

.PHONY: up-backend
up-backend: ## Rebuild and start postgres, step-ca and certharbor-control only
	$(COMPOSE) up -d --build --wait postgres step-ca certharbor-control

.PHONY: up-web
up-web: ## Rebuild and restart certharbor-console alone against the running backend
	$(COMPOSE) up -d --build --wait --no-deps certharbor-console

.PHONY: logs-ui
logs-ui: ## Stream certharbor-control's logs (Ctrl-C to stop)
	$(COMPOSE) logs -f certharbor-control

.PHONY: logs-web
logs-web: ## Stream certharbor-console's logs (Ctrl-C to stop)
	$(COMPOSE) logs -f certharbor-console

.PHONY: nginx-test
nginx-test: ## Run nginx -t inside the running certharbor-console
	$(COMPOSE) exec certharbor-console nginx -t

.PHONY: web-reload
web-reload: ## Validate and reload nginx in the running certharbor-console, no restart
	$(COMPOSE) exec certharbor-console sh -c 'nginx -t && nginx -s reload'
