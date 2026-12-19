import { expect, test } from "@playwright/test";
import { backendAddress, composeOrThrow, countExact, logs, upStack, waitHealthy } from "../../helpers/compose.js";
import { getEnvKey, setEnvKeys } from "../../helpers/envfile.js";
import { probeTLS, validityMs } from "../../helpers/openssl.js";

test("E2E-BOOT-04: UI_TLS_MODE=self-signed generates a self-signed leaf", { tag: "@bootstrap" }, async () => {
  test.setTimeout(3 * 60_000);

  await composeOrThrow("down", "-v");
  // Set explicitly: compose defaults an unset or empty UI_TLS_MODE to stepca,
  // so config.Load's own self-signed default is unreachable through compose.
  setEnvKeys({ UI_TLS_MODE: "self-signed" });
  await upStack();
  await waitHealthy("certharbor-control", 180_000);

  const cert = await probeTLS(await backendAddress());
  expect(cert.selfSigned, `issuer ${cert.issuer} should equal subject ${cert.subject}`).toBe(true);
  expect(cert.sans).toEqual(expect.arrayContaining([`IP Address:${getEnvKey("HOST_IP") ?? "127.0.0.1"}`, "DNS:localhost"]));

  const tenYearsMs = 10 * 365 * 24 * 60 * 60 * 1000;
  expect(Math.abs(validityMs(cert) - tenYearsMs)).toBeLessThan(24 * 60 * 60 * 1000);

  const log = await logs("certharbor-control");
  // Self-signed is also the terminal state of every failure path: without
  // these two counts this test would pass against a completely dead
  // bootstrap block.
  expect(countExact(log, "generated self-signed TLS certificate")).toBe(1);
  expect(countExact(log, "falling back to self-signed")).toBe(0);
});

test.afterAll(async () => {
  await composeOrThrow("down", "-v");
});
