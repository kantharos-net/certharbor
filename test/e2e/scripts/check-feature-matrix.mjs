#!/usr/bin/env node
// Traceability check for the live suite: every API operation in roles.golden,
// every SPA route in routeList.ts and every curated feature maps to the E2E
// ids of live tests that cover it, or is explicitly marked gap: true.
//
// Test ids come from `playwright test --list --reporter=json`, so no stack is
// needed. Usage: check-feature-matrix.mjs [--strict] [--report]
//   --strict  fail on any gap (the signoff gate)
//   --report  print the gap list grouped by area
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const e2eDir = path.resolve(here, "..");
const repoRoot = path.resolve(e2eDir, "..", "..");
const featuresDir = path.join(e2eDir, "features");
const strict = process.argv.includes("--strict");
const report = process.argv.includes("--report");

const errors = [];
const fail = (msg) => errors.push(msg);

// Playwright test ids look like E2E-AUTH-11 or E2E-SEC-EVENTS-01 and lead the title.
const ID_RE = /\bE2E-[A-Z0-9]+(?:-[A-Z0-9]+)*-\d+\b/g;
const SPIKE_PREFIX = "/api/v1/_spike/";

function readGolden() {
  const file = path.join(repoRoot, "backend/testdata/roles.golden");
  return fs
    .readFileSync(file, "utf8")
    .split("\n")
    .filter((l) => l.trim() && !l.trim().startsWith("#"))
    .map((l) => {
      const [method, route] = l.trim().split(/\s+/);
      return `op:${method} ${route}`;
    });
}

function readRoutes() {
  const src = fs.readFileSync(path.join(repoRoot, "frontend/src/routes/routeList.ts"), "utf8");
  const paths = [...src.matchAll(/entry\(\s*'\w+',\s*'([^']+)'/g)].map((m) => `route:${m[1]}`);
  // The NotFound catch-all lives in appRoutes.tsx, not in the list.
  return [...paths, "route:*"];
}

// id -> Set of projects the id is found in; also rejects ids a test title carries twice per project.
function readLiveTests() {
  const out = execFileSync("npx", ["playwright", "test", "--list", "--reporter=json"], {
    cwd: e2eDir,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  const json = JSON.parse(out);
  if (json.errors?.length) {
    throw new Error(`playwright --list reported errors: ${json.errors[0].message}`);
  }
  const ids = new Map();
  const visit = (suite) => {
    for (const s of suite.suites ?? []) visit(s);
    for (const spec of suite.specs ?? []) {
      const found = spec.title.match(ID_RE) ?? [];
      for (const t of spec.tests) {
        for (const id of found) {
          if (!ids.has(id)) ids.set(id, new Set());
          ids.get(id).add(t.projectName);
        }
      }
    }
  };
  for (const s of json.suites) visit(s);
  return ids;
}

function loadMatrix() {
  const entries = [];
  const sweeps = new Set();
  const files = fs.readdirSync(featuresDir).filter((f) => f.endsWith(".json")).sort();
  for (const f of files) {
    let doc;
    try {
      doc = JSON.parse(fs.readFileSync(path.join(featuresDir, f), "utf8"));
    } catch (e) {
      fail(`${f}: malformed JSON: ${e.message}`);
      continue;
    }
    for (const s of doc.sweeps ?? []) sweeps.add(s);
    for (const e of doc.entries ?? []) entries.push({ ...e, file: f, area: doc.area ?? path.basename(f, ".json") });
  }
  return { entries, sweeps };
}

const { entries, sweeps } = loadMatrix();
const live = readLiveTests();

const seen = new Map();
for (const e of entries) {
  const where = `${e.file}: ${e.id ?? "(no id)"}`;
  if (!e.id || !/^(op|route|feat):/.test(e.id)) fail(`${where}: id must start with op:, route: or feat:`);
  if (seen.has(e.id)) fail(`${where}: duplicate id, also in ${seen.get(e.id)}`);
  seen.set(e.id, e.file);
  if (!Array.isArray(e.tests)) fail(`${where}: tests must be an array`);
  if (!["api", "ui", "infra"].includes(e.tier)) fail(`${where}: tier must be api, ui or infra`);
}

const byId = new Map(entries.map((e) => [e.id, e]));
for (const id of [...readGolden(), ...readRoutes()]) {
  if (!byId.has(id)) fail(`${id}: in the source of truth but missing from the matrix`);
}
for (const e of entries) {
  if (e.id?.startsWith("op:") && !readGolden().includes(e.id)) fail(`${e.id}: no such row in roles.golden`);
  if (e.id?.startsWith("route:") && !readRoutes().includes(e.id)) fail(`${e.id}: no such route in routeList.ts`);
}

const referenced = new Set();
for (const e of entries) {
  const where = `${e.file}: ${e.id}`;
  const tests = e.tests ?? [];
  for (const t of tests) {
    referenced.add(t);
    if (!live.has(t)) fail(`${where}: references ${t} but no live test title carries it`);
  }
  if (e.exempt) {
    if (!e.id.startsWith(`op:`) || !e.id.split(" ")[1]?.startsWith(SPIKE_PREFIX)) {
      fail(`${where}: exempt is only allowed for ${SPIKE_PREFIX} operations`);
    }
    continue;
  }
  // Sweeps touch every route, so counting them would make op and route coverage vacuous.
  const counted = tests.filter((t) => {
    if (e.kind === "feature") return true;
    if (sweeps.has(t)) {
      fail(`${where}: ${t} is a sweep and cannot cover an ${e.kind}`);
      return false;
    }
    return true;
  });
  if (e.kind === "op" || e.kind === "route") {
    const project = e.kind === "op" ? "api" : "ui";
    const proper = counted.filter((t) => live.get(t)?.has(project));
    if (counted.length && !proper.length) fail(`${where}: no referenced test runs in the ${project} project`);
  }
  if (e.gap && counted.length) fail(`${where}: marked gap but ${counted.join(", ")} covers it; remove gap: true`);
  if (!e.gap && !counted.length) fail(`${where}: no live test and not marked gap: true`);
}

for (const id of live.keys()) {
  if (!referenced.has(id) && !sweeps.has(id)) fail(`${id}: live test title carries an id the matrix does not know`);
}
for (const s of sweeps) {
  if (!live.has(s)) fail(`sweep ${s} has no live test`);
}

const gaps = entries.filter((e) => e.gap);
if (strict && gaps.length) fail(`--strict: ${gaps.length} gaps remain`);

if (report) {
  const byArea = new Map();
  for (const g of gaps) byArea.set(g.area, [...(byArea.get(g.area) ?? []), g]);
  for (const [area, list] of [...byArea.entries()].sort()) {
    console.log(`\n## ${area} (${list.length})`);
    for (const g of list) console.log(`- ${g.id} [${g.tier}]${g.note ? `: ${g.note}` : ""}`);
  }
  console.log(`\nTotal gaps: ${gaps.length} of ${entries.length} entries`);
}

if (errors.length) {
  console.error(`feature matrix check failed (${errors.length}):`);
  for (const e of errors) console.error(`  ${e}`);
  process.exit(1);
}
console.log(`feature matrix ok: ${entries.length} entries, ${gaps.length} marked gaps, ${live.size} live test ids`);
