# Global ARG: must precede the first FROM to be usable in the pgclient stage.
ARG POSTGRES_IMAGE=postgres:16-alpine

# ── Stage 1: Build ───────────────────────────────────────────────────────────
FROM golang:1.27.5-alpine3.24 AS builder

WORKDIR /build

# hadolint ignore=DL3018
RUN apk add --no-cache git ca-certificates

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o certharbor .

# ── Stage 2: Postgres client tools ──────────────────────────────────────────
# Alpine 3.25 ships only postgresql17+ clients, and a pg_dump newer than the
# server emits SET transaction_timeout, which the compose Postgres 16 rejects
# on restore. Take pg_dump/pg_isready/libpq from the same image the compose
# postgres service runs. docker-compose.yml passes POSTGRES_IMAGE to both.
FROM ${POSTGRES_IMAGE} AS pgclient

# ── Stage 3: Runtime ──────────────────────────────────────────────────────────
FROM alpine:3.25

WORKDIR /opt/certharbor

# Create a non-root user for the runtime process.
# uid/gid 10001 is in the safe non-system range per container best-practice.
RUN addgroup -g 10001 -S certharbor && \
    adduser -u 10001 -S -G certharbor certharbor

# openssl stays here solely for admin_console.go's "openssl.version"
# diagnostic allowlist entry, TLS bootstrap no longer needs it (main.go
# does root fetch/leaf issuance/self-signed generation via crypto/x509).
# apk upgrade pulls the security fixes the published alpine tag has not
# rebuilt with yet (mirrors the rationale in frontend/Dockerfile): without
# it, CI's docker/build-push-action GHA layer cache pins this RUN's
# resolved package set indefinitely, so Alpine security advisories for
# postgresql-client/libpq/zlib etc. published after the layer was first
# cached never reach the image even though the upstream repo already
# serves the fix.
# hadolint ignore=DL3018
RUN apk upgrade --no-cache && \
    apk add --no-cache curl openssl ca-certificates netcat-openbsd tzdata \
        lz4-libs zstd-libs krb5-libs libldap

# The packages after tzdata are the runtime libraries the copied 16.x pg_dump
# and libpq link against (ldd on the postgres:16-alpine image); the postgresql
# client package itself is deliberately not installed.
COPY --from=pgclient /usr/local/bin/pg_dump /usr/local/bin/pg_isready /usr/local/bin/
COPY --from=pgclient /usr/local/lib/libpq.so.5* /usr/local/lib/

COPY --from=builder /build/certharbor .

RUN mkdir -p data certs uploads ssl web-ssl && \
    chown -R certharbor:certharbor /opt/certharbor

COPY entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /entrypoint.sh && \
    chmod +x /entrypoint.sh && \
    chown certharbor:certharbor /entrypoint.sh

EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsk https://localhost:8443/health || exit 1

USER certharbor

ENTRYPOINT ["/entrypoint.sh"]
