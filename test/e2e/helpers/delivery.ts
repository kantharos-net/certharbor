import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { expect } from "@playwright/test";
import { adminCredentials } from "../fixtures/test.js";
import { backendAddress, compose, composeOrThrow, exec, logs, psql, serviceStatus, upStack, waitForLogLine, waitHealthy } from "./compose.js";
import { pollUntil } from "./poll.js";
import { apiMutation, loginOrThrow, newJar } from "./session.js";

export const DELIVERY_SERVICE = "certharbor-delivery";
export const DELIVERY_BIN = "/opt/certharbor-delivery/certharbor-delivery";

/** One certificate and one ACM target shared by the five E2E-DLV specs, which run in file order on one stack. */
export const DLV_CERT = { name: "e2e-dlv-cert", domain: "e2e-dlv.example.com" };
export const DLV_TARGET = "e2e-acm";
export const DLV_ROUNDTRIP_TARGET = "e2e-roundtrip";

async function stackIsReady(): Promise<boolean> {
  try {
    if ((await serviceStatus(DELIVERY_SERVICE))?.State !== "running") return false;
    return (await psql(`SELECT count(*) FROM certificates WHERE name = '${DLV_CERT.name}'`)) === "1";
  } catch {
    return false;
  }
}

/**
 * The five specs share one stack, brought up by whichever runs first. Reusing it
 * keeps the scenario to a single cold boot; a spec run alone still works.
 */
export async function ensureDeliveryStack(): Promise<void> {
  if (await stackIsReady()) return;
  await bringUpDeliveryStack();
}

async function bringUpDeliveryStack(): Promise<void> {
  await composeOrThrow("down", "-v");
  await upStack();
  await waitHealthy("certharbor-control", 240_000);
  await pollUntil(
    `${DELIVERY_SERVICE} to run`,
    async () => (await serviceStatus(DELIVERY_SERVICE))?.State ?? "<no such container>",
    (state) => state === "running",
    { timeoutMs: 120_000, intervalMs: 3000 },
  );
  await waitForLogLine(DELIVERY_SERVICE, "certharbor-delivery starting", { timeoutMs: 120_000 });

  const jar = await newJar(`https://${await backendAddress()}`);
  try {
    await loginOrThrow(jar, adminCredentials());
    const issued = await apiMutation(jar, "POST", "/api/v1/certificates", {
      name: DLV_CERT.name,
      domain: DLV_CERT.domain,
      template: "server",
      keyType: "RSA:2048",
      duration: "720h",
    });
    expect(issued.status(), `issue ${DLV_CERT.name}: ${await issued.text()}`).toBe(201);
  } finally {
    await jar.dispose();
  }
}

export interface RegistryTarget {
  name: string;
  params: Record<string, unknown>;
}

export interface RegistryBinding {
  certificate: string;
  target: string;
  enabled: boolean;
  /** The ACM target reads `region` and `tags` from the binding's params, not the target's. */
  params?: Record<string, unknown>;
}

/**
 * The importer decodes `params` into a json.RawMessage, which is a []byte. The
 * YAML decoder refuses a string scalar and a nested mapping for it (both fail
 * with "cannot unmarshal ... into json.RawMessage"); the only shape it accepts
 * is a sequence of byte values, which is also what `export` writes. So params
 * are emitted as the UTF-8 bytes of their JSON.
 */
function paramsBytes(params: Record<string, unknown>): string {
  return `[${[...Buffer.from(JSON.stringify(params), "utf8")].join(", ")}]`;
}

export function registryYaml(targets: RegistryTarget[], bindings: RegistryBinding[]): string {
  const lines = ["targets:"];
  for (const t of targets) {
    lines.push(`  - name: ${t.name}`, "    type: aws-acm", `    params: ${paramsBytes(t.params)}`);
  }
  lines.push("bindings:");
  for (const b of bindings) {
    lines.push(`  - certificate: ${b.certificate}`, `    target: ${b.target}`, `    enabled: ${b.enabled}`, `    params: ${paramsBytes(b.params ?? {})}`);
  }
  return `${lines.join("\n")}\n`;
}

/** The worker image has no shell and no stdin path through `exec`, so the file goes in with `compose cp`. */
export async function importRegistry(yaml: string): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "e2e-dlv-"));
  try {
    const file = path.join(dir, "registry.yml");
    // docker cp keeps the host mode and writes the file as root, so 0600 would lock the worker's uid out.
    await fs.writeFile(file, yaml, { mode: 0o644 });
    const dest = `/tmp/registry-${Date.now().toString(36)}.yml`;
    const copied = await compose("cp", file, `${DELIVERY_SERVICE}:${dest}`);
    if (copied.code !== 0) throw new Error(`compose cp into ${DELIVERY_SERVICE} failed: ${copied.stderr || copied.stdout}`);
    const res = await exec(DELIVERY_SERVICE, DELIVERY_BIN, "import", dest);
    if (res.code !== 0) throw new Error(`certharbor-delivery import failed (${res.code}): ${res.stderr || res.stdout}`);
    return res.stdout;
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

export async function exportRegistry(): Promise<string> {
  const res = await exec(DELIVERY_SERVICE, DELIVERY_BIN, "export");
  if (res.code !== 0) throw new Error(`certharbor-delivery export failed (${res.code}): ${res.stderr || res.stdout}`);
  return res.stdout;
}

/**
 * Creates the shared ACM binding unless it already exists. Not a re-import: an
 * import overwrites the binding's target_params, which drops the ARN the worker
 * recorded, and the next tick then skips the push (same fingerprint, last run a
 * success), so the ARN never comes back.
 */
export async function ensureAcmBinding(): Promise<void> {
  const existing = await psql(
    `SELECT count(*) FROM delivery_bindings b JOIN delivery_targets t ON t.id = b.target_id WHERE t.name = '${DLV_TARGET}' AND b.certificate_name = '${DLV_CERT.name}'`,
  );
  if (existing !== "0") return;
  await importRegistry(
    registryYaml(
      [{ name: DLV_TARGET, params: { region: "us-east-1" } }],
      [{ certificate: DLV_CERT.name, target: DLV_TARGET, enabled: true, params: { region: "us-east-1", tags: { managedBy: "e2e" } } }],
    ),
  );
}

/** The ARN the worker recorded on the binding after its first successful push, once there is one. */
export async function recordedArn(target: string): Promise<string> {
  return psql(
    `SELECT COALESCE(b.target_params->>'arn','') FROM delivery_bindings b JOIN delivery_targets t ON t.id = b.target_id WHERE t.name = '${target}' AND b.certificate_name = '${DLV_CERT.name}'`,
  );
}

export async function workerLogs(): Promise<string> {
  return logs(DELIVERY_SERVICE);
}
