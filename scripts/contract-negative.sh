#!/usr/bin/env bash
# Negative proof for the client provenance gate: builds a real TS client from
# this commit, stamps a version that omits the commit sha, installs it and
# asserts the provenance check would reject it. See docs/contract-proof.md.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
SHORT_SHA=$(git rev-parse --short HEAD)

SCRATCH=$(mktemp -d)
# The version stamp rewrites clients/ts/package.json; restore it so a local run leaves the tree clean.
trap 'rm -rf "$SCRATCH"; git -C "$ROOT" checkout -- clients/ts/package.json clients/ts/package-lock.json 2>/dev/null || true' EXIT

( cd backend && go run ./cmd/openapi -out openapi/openapi.json )
cd clients/ts
npm ci
npm run generate
npm run build
npm version "0.1.0-sha.0000000" --no-git-tag-version --allow-same-version >/dev/null
rm -rf dist
npm pack --pack-destination dist

cd "$SCRATCH"
npm init -y >/dev/null
npm install --no-save "$ROOT"/clients/ts/dist/kantharos-net-certharbor-client-*.tgz
VERSION=$(node -p "require('@kantharos-net/certharbor-client/package.json').version")
case "$VERSION" in
  *"$SHORT_SHA") echo "::error::a client missing the commit sha was accepted ($VERSION)"; exit 1 ;;
  *) echo "correctly rejected: $VERSION does not contain $SHORT_SHA" ;;
esac
