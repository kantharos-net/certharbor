import { expect, test } from "@playwright/test";
import {
  backendAddress,
  composeOrThrow,
  logs,
  psql,
  upStack,
  waitHealthy,
} from "../../helpers/compose.js";
import { setEnvKeys } from "../../helpers/envfile.js";
import { probeTLS } from "../../helpers/openssl.js";
import { Credentials, apiMutation, loginOrThrow, newJar } from "../../helpers/session.js";
import { adminCredentials, disposableName } from "../../fixtures/test.js";

// Lines that only a first boot may write. A restart onto intact volumes that
// logs any of them has re-bootstrapped state it already owned.
const FIRST_BOOT_LINES = [
  "seeding admin user from CERTHARBOR_ADMIN_PASSWORD",
  "fetching root CA certificate via CA_FINGERPRINT",
  "generated self-signed TLS certificate",
];

async function backendJar() {
  return newJar(`https://${await backendAddress()}`);
}

async function loginAs(creds: Credentials): Promise<void> {
  const jar = await backendJar();
  try {
    await loginOrThrow(jar, creds);
  } finally {
    await jar.dispose();
  }
}

async function leafFingerprint(): Promise<string> {
  return (await probeTLS(await backendAddress())).sha256;
}

async function expectStatePersisted(
  label: string,
  state: { user: Credentials; certName: string; certSerial: string; fingerprint: string },
): Promise<void> {
  await waitHealthy("certharbor-control", 180_000);
  await loginAs(adminCredentials());
  await loginAs(state.user);

  const serial = await psql(`SELECT serial FROM certificates WHERE name = '${state.certName}'`);
  expect(serial, `${label}: the issued certificate row survives`).toBe(state.certSerial);

  expect(await leafFingerprint(), `${label}: the UI leaf is the one served before`).toBe(state.fingerprint);
}

test.describe.serial("bootstrap: restart scenario", { tag: "@bootstrap" }, () => {
  const user: Credentials = { username: disposableName("boot11"), password: "Boot11-e2e-Pass1!" };
  const certName = disposableName("boot11-cert");
  let certSerial = "";
  let fingerprint = "";

  test.beforeAll(async () => {
    await composeOrThrow("down", "-v");
    // UI_TLS_MODE=stepca re-issues the UI leaf on every boot (ensureUICert has
    // no still-valid check), so a fingerprint can only be compared across a
    // restart in self-signed mode, where the leaf on the volume is kept.
    setEnvKeys({ UI_TLS_MODE: "self-signed" });
  });

  test.afterAll(async () => {
    await composeOrThrow("down", "-v");
  });

  test("E2E-BOOT-11 setup: first boot, one user, one certificate", async () => {
    test.setTimeout(8 * 60_000);
    await upStack();
    await waitHealthy("certharbor-control", 240_000);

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
    } finally {
      await jar.dispose();
    }

    certSerial = await psql(`SELECT serial FROM certificates WHERE name = '${certName}'`);
    expect(certSerial, "the issued certificate has a serial").not.toBe("");
    fingerprint = await leafFingerprint();
    expect(fingerprint).toMatch(/^[0-9A-Fa-f:]{64,}$/);
  });

  test("E2E-BOOT-11: state survives a restart of certharbor-control", async () => {
    test.setTimeout(8 * 60_000);
    // restart keeps the container, so `logs` after it holds the pre-restart
    // lines too; the cut is made by marker time rather than by recreating it.
    const marker = new Date().toISOString();
    await composeOrThrow("restart", "certharbor-control");
    await waitHealthy("certharbor-control", 240_000);
    const after = await logs("certharbor-control", { since: marker });
    for (const line of FIRST_BOOT_LINES) {
      expect(after, `restart: unexpected first-boot line: ${line}`).not.toContain(line);
    }
    await expectStatePersisted("restart", { user, certName, certSerial, fingerprint });
  });

  test("E2E-BOOT-11: state survives stopping and starting the whole stack without -v", async () => {
    test.setTimeout(10 * 60_000);
    const marker = new Date().toISOString();
    await composeOrThrow("stop");
    await upStack();
    await waitHealthy("certharbor-control", 240_000);
    const after = await logs("certharbor-control", { since: marker });
    for (const line of FIRST_BOOT_LINES) {
      expect(after, `full stop/up: unexpected first-boot line: ${line}`).not.toContain(line);
    }
    await expectStatePersisted("full stop/up", { user, certName, certSerial, fingerprint });
  });
});
