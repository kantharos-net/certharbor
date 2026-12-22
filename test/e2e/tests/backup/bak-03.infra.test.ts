import { existsSync } from "node:fs";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { expect, test } from "@playwright/test";
import { backendAddress, compose, logs, composeArgv, composeOrThrow, exec, projectName, psql, run, upFlags, upStack, waitHealthy } from "../../helpers/compose.js";
import { adminCredentials } from "../../fixtures/test.js";
import { apiMutation, loginOrThrow, newJar } from "../../helpers/session.js";

// Compose volume name -> the bundle component restored into it.
const VOLUME_COMPONENTS: Array<{ volume: string; bundle: string }> = [
  { volume: "step-ca-data", bundle: "step-ca-data.tgz" },
  { volume: "certharbor-control-data", bundle: "certharbor-data.tgz" },
  { volume: "certharbor-control-certs", bundle: "certharbor-certs.tgz" },
  { volume: "certharbor-control-uploads", bundle: "certharbor-uploads.tgz" },
];

async function adminSession() {
  const jar = await newJar(`https://${await backendAddress()}`);
  await loginOrThrow(jar, adminCredentials());
  return jar;
}

// The compose file pins container and network names, so two projects cannot be up
// at once. The source stack is torn down once its bundle is on the host, and the
// restore runs in a second compose project whose volumes do not exist yet.
test("E2E-BAK-03: a backup bundle restores onto fresh volumes", { tag: "@bootstrap" }, async () => {
  test.setTimeout(20 * 60_000);

  const sourceProject = projectName();
  const restoreProject = `${sourceProject}-restore`.toLowerCase().replace(/[^a-z0-9_-]/g, "-");
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "e2e-bak03-"));
  const extracted = path.join(dir, "x");
  let manifestWarnings: string[] = [];
  const seededName = `e2e-bak03-${Date.now().toString(36)}`;

  try {
    // Source stack: seed one issuance, then take the bundle exactly as E2E-BAK-01 does.
    await composeOrThrow("down", "-v");
    await upStack();
    await waitHealthy("certharbor-control", 180_000);

    const jar = await adminSession();
    try {
      const issued = await apiMutation(jar, "POST", "/api/v1/certificates", {
        name: seededName,
        domain: `${seededName}.example.com`,
        template: "server",
        keyType: "EC:P-256",
        duration: "8760h",
      });
      expect(issued.status(), `seed issuance: ${await issued.text()}`).toBe(201);

      const created = await apiMutation(jar, "POST", "/api/v1/admin/backups");
      expect(created.status()).toBe(201);
      const backup = (await created.json()) as { downloadUrl: string };
      const download = await jar.get(backup.downloadUrl);
      expect(download.status()).toBe(200);
      await fs.writeFile(path.join(dir, "bundle.tgz"), await download.body());
    } finally {
      await jar.dispose();
    }
    const certPath = await psql(`SELECT cert_path FROM certificates WHERE name = '${seededName}'`);
    expect(certPath, "the seeded certificate row has a file path").not.toBe("");

    await fs.mkdir(extracted);
    const untar = await run(["tar", "xzf", path.join(dir, "bundle.tgz"), "-C", extracted], { timeoutMs: 120_000 });
    expect(untar.code, `tar xzf: ${untar.stderr}`).toBe(0);
    await composeOrThrow("down", "-v");
    manifestWarnings = (JSON.parse(await fs.readFile(path.join(extracted, "manifest.json"), "utf8")) as { warnings?: string[] }).warnings ?? [];

    // Restore stack.
    process.env.COMPOSE_PROJECT_NAME = restoreProject;
    await compose("down", "-v");
    // Creating (not starting) makes compose create the named volumes to restore into.
    const made = await run(composeArgv("create", ...upFlags(), "postgres", "step-ca", "certharbor-control"), { timeoutMs: 5 * 60_000 });
    expect(made.code, `compose create: ${made.stderr}`).toBe(0);

    // Root in a throwaway container, so ownership from the tar headers is applied.
    for (const { volume, bundle } of VOLUME_COMPONENTS) {
      if (!existsSync(path.join(extracted, bundle))) {
        // Only step-ca-data may be absent, and the manifest must say why.
        expect(volume, `${bundle} is missing from the bundle`).toBe("step-ca-data");
        expect(manifestWarnings.join("\n"), "the manifest warns about the missing component").toContain("step-ca-data failed");
        continue;
      }
      const restored = await run([
        "docker", "run", "--rm",
        "-v", `${restoreProject}_${volume}:/restore`,
        "-v", `${extracted}:/bundle:ro`,
        "alpine", "tar", "xzf", `/bundle/${bundle}`, "-C", "/restore",
      ], { timeoutMs: 120_000 });
      expect(restored.code, `restoring ${bundle} into ${volume}: ${restored.stderr}`).toBe(0);
    }

    await composeOrThrow("up", "-d", "--wait", "postgres");
    await composeOrThrow("cp", path.join(extracted, "postgres-certharbor.sql"), "postgres:/tmp/restore.sql");
    const loaded = await exec("postgres", "psql", "-v", "ON_ERROR_STOP=1", "-U", "certharbor", "-d", "certharbor", "-q", "-f", "/tmp/restore.sql");
    expect(loaded.code, `psql restore: ${loaded.stderr}`).toBe(0);
    expect(await psql(`SELECT cert_path FROM certificates WHERE name = '${seededName}'`), "the dump carried the seeded row").toBe(certPath);

    await upStack();
    await waitHealthy("certharbor-control", 240_000);

    const restoredJar = await adminSession();
    try {
      const listed = await restoredJar.get(`/api/v1/certificates?q=${seededName}`);
      expect(listed.status()).toBe(200);
      const items = ((await listed.json()) as { items: Array<{ name: string }> }).items;
      expect(items.map((c) => c.name), "the restored stack lists the seeded certificate").toContain(seededName);
    } finally {
      await restoredJar.dispose();
    }

    const onDisk = await exec("certharbor-control", "test", "-s", certPath);
    expect(onDisk.code, `${certPath} exists in the restored certharbor-certs volume`).toBe(0);

    const ready = await run(["curl", "-sk", "--max-time", "10", "-w", "\n%{http_code}", `https://${await backendAddress()}/ready`]);
    const lines = ready.stdout.trim().split("\n");
    const code = lines.pop();
    expect(code, `/ready: ${lines.join("\n")}`).toBe("200");
    expect(JSON.parse(lines.join("\n"))).toMatchObject({ status: "ready" });
  } catch (err) {
    // The restore project is still up here: its logs and the bundle's warnings are the evidence.
    for (const service of ["step-ca", "certharbor-control", "postgres"]) {
      console.error(`--- ${service} logs (restore project) ---\n${await logs(service, { tail: 80 })}`);
    }
    console.error(`--- manifest warnings ---\n${manifestWarnings.join("\n") || "(none or manifest not read)"}`);
    throw err;
  } finally {
    process.env.COMPOSE_PROJECT_NAME = restoreProject;
    await compose("down", "-v");
    process.env.COMPOSE_PROJECT_NAME = sourceProject;
    await fs.rm(dir, { recursive: true, force: true });
  }
});
