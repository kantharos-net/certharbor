import { execFileSync } from "node:child_process";
import { expect, test } from "@playwright/test";
import { backendAddress, composeOrThrow, containerId, psql, run, upFlags, waitHealthy } from "../../helpers/compose.js";
import { setEnvKeys } from "../../helpers/envfile.js";
import { Credentials, apiMutation, loginOrThrow, newJar } from "../../helpers/session.js";
import { adminCredentials, disposableName } from "../../fixtures/test.js";

const UPGRADE_OVERLAY = "test/e2e/compose.e2e-upgrade.yml";
const IMAGE_OVERLAY = "test/e2e/compose.e2e-image.yml";
const SEEDED_EXPIRY_DAYS = 17;

/** The latest v* git tag without its prefix; empty when the checkout has no tags. */
function latestReleaseVersion(): string {
  const explicit = process.env.E2E_UPGRADE_FROM?.trim();
  if (explicit) return explicit.replace(/^v/, "");
  try {
    const out = execFileSync("git", ["tag", "--list", "v*", "--sort=-v:refname"], { encoding: "utf8" });
    return (out.split("\n")[0] ?? "").trim().replace(/^v/, "");
  } catch {
    return "";
  }
}

/** The driver's overrides with the pinned-release file swapped in or out. The prebuilt-image file is dropped in phase one because it pins the same services. */
function setOverrides(phase: "previous" | "current", base: string[]): void {
  const files = base.filter((f) => f !== IMAGE_OVERLAY && f !== UPGRADE_OVERLAY);
  if (phase === "previous") files.push(UPGRADE_OVERLAY);
  else if (base.includes(IMAGE_OVERLAY)) files.push(IMAGE_OVERLAY);
  process.env.E2E_COMPOSE_OVERRIDES = files.join(":");
}

async function backendJar() {
  return newJar(`https://${await backendAddress()}`);
}

test.describe.serial("bootstrap: upgrade scenario", { tag: "@bootstrap" }, () => {
  const version = latestReleaseVersion();
  const baseOverrides = (process.env.E2E_COMPOSE_OVERRIDES ?? "").split(":").filter(Boolean);
  const certName = disposableName("boot13-cert");
  const user: Credentials = { username: disposableName("boot13"), password: "Boot13-e2e-Pass1!" };
  let certSerial = "";

  test.afterAll(async () => {
    setOverrides("current", baseOverrides);
    await composeOrThrow("down", "-v");
  });

  test("E2E-BOOT-13: a stack seeded on the previous release migrates forward onto the current images", async () => {
    test.setTimeout(15 * 60_000);
    test.skip(version === "", "no v* git tag is visible (shallow checkout?) and E2E_UPGRADE_FROM is unset");

    process.env.E2E_UPGRADE_FROM = version;
    await composeOrThrow("down", "-v");
    setEnvKeys({ UI_TLS_MODE: "self-signed" });

    setOverrides("previous", baseOverrides);
    const pull = await run(["docker", "pull", `ghcr.io/kantharos-net/certharbor-control:${version}`], { timeoutMs: 5 * 60_000 });
    test.skip(pull.code !== 0, `previous release image ${version} cannot be pulled: ${pull.stderr.trim()}`);

    // The previous images are published, so this never builds.
    const up = await run(["docker", "compose", ...composeFlags(), "up", "-d", "certharbor-control"], { timeoutMs: 5 * 60_000 });
    expect(up.code, `previous release up: ${up.stderr || up.stdout}`).toBe(0);
    await waitHealthy("certharbor-control", 240_000);

    const oldImage = await run(["docker", "inspect", "--format", "{{.Config.Image}}", await containerId("certharbor-control")]);
    expect(oldImage.stdout.trim(), "phase one runs the pinned published image").toBe(`ghcr.io/kantharos-net/certharbor-control:${version}`);

    const jar = await backendJar();
    try {
      await loginOrThrow(jar, adminCredentials());
      const created = await apiMutation(jar, "POST", "/api/v1/users", { username: user.username, password: user.password, role: "viewer" });
      expect(created.status(), `create user: ${await created.text()}`).toBe(201);
      const issued = await apiMutation(jar, "POST", "/api/v1/certificates", {
        name: certName,
        domain: `${certName}.example.com`,
        template: "server",
        keyType: "EC:P-256",
        duration: "720h",
      });
      expect(issued.status(), `issue certificate: ${await issued.text()}`).toBe(201);
      const patched = await apiMutation(jar, "PATCH", "/api/v1/admin/notifications", { expiryDays: SEEDED_EXPIRY_DAYS });
      expect(patched.status(), `seed a setting: ${await patched.text()}`).toBe(200);
    } finally {
      await jar.dispose();
    }
    certSerial = await psql(`SELECT serial FROM certificates WHERE name = '${certName}'`);
    expect(certSerial, "the seeded certificate has a serial").not.toBe("");

    // Swap to the current images on the same volumes: no -v, delivery stays out.
    setOverrides("current", baseOverrides);
    const swap = await run(["docker", "compose", ...composeFlags(), "up", "-d", ...upFlags(), "--force-recreate", "certharbor-control"], { timeoutMs: 10 * 60_000 });
    expect(swap.code, `upgrade up: ${swap.stderr || swap.stdout}`).toBe(0);
    await waitHealthy("certharbor-control", 300_000);

    const newImage = await run(["docker", "inspect", "--format", "{{.Config.Image}}", await containerId("certharbor-control")]);
    expect(newImage.stdout.trim(), "phase two runs the current image").not.toContain(`:${version}`);

    const after = await backendJar();
    try {
      const ready = await after.get("/ready");
      expect(ready.status(), `/ready after upgrade: ${await ready.text()}`).toBe(200);
      await loginOrThrow(after, user);
      // Last, so the jar holds the admin session the settings read needs.
      await loginOrThrow(after, adminCredentials());
      const settings = await after.get("/api/v1/admin/notifications");
      expect(settings.status()).toBe(200);
      expect(((await settings.json()) as { expiryDays: number }).expiryDays, "the seeded setting survives the migration").toBe(SEEDED_EXPIRY_DAYS);
    } finally {
      await after.dispose();
    }
    expect(await psql(`SELECT serial FROM certificates WHERE name = '${certName}'`), "the seeded certificate survives the migration").toBe(certSerial);
  });
});

/** compose.ts builds its argv from the same env var; the project and env-file flags come along so a raw `up` targets the scenario's stack. */
function composeFlags(): string[] {
  const files = ["docker-compose.yml", ...(process.env.E2E_COMPOSE_OVERRIDES ?? "").split(":").filter(Boolean)].flatMap((f) => ["-f", f]);
  const envFile = process.env.E2E_ENV_FILE ? ["--env-file", process.env.E2E_ENV_FILE] : [];
  return [...files, ...envFile];
}
