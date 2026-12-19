import { expect, test } from "@playwright/test";
import { backendAddress, composeOrThrow, inspectState, logs, run, upStack, waitExited, waitForLogLine } from "../../helpers/compose.js";
import { setEnvKeys } from "../../helpers/envfile.js";
import { pollUntil } from "../../helpers/poll.js";

const SECRET_KEY_FATAL = "FATAL: SECRET_KEY is the default or shorter than 32 chars";

/**
 * SECRET_KEY_FILE and PROVISIONER_PASSWORD_FILE are hardcoded in the base
 * file, so test/e2e/compose.e2e-secrets.yml (applied for this whole scenario)
 * makes them overridable through the scenario's env copy.
 */
async function freshStack(): Promise<void> {
  await composeOrThrow("down", "-v");
  setEnvKeys({ E2E_SECRET_KEY_FILE: undefined, E2E_PROVISIONER_PASSWORD_FILE: undefined });
}

async function expectSecretKeyFatal(file: string): Promise<void> {
  setEnvKeys({ E2E_SECRET_KEY_FILE: file });
  await upStack("certharbor-control");
  const state = await waitExited("certharbor-control", 180_000);
  expect(state.ExitCode, `SECRET_KEY_FILE=${file} must exit non-zero, never boot on the built-in default key`).not.toBe(0);
  const log = await logs("certharbor-control");
  expect(log, `SECRET_KEY_FILE=${file} must name the weak key`).toContain(SECRET_KEY_FATAL);
  expect(log, "the server must never have started with the default key").not.toContain("starting Certharbor");
}

test.describe.serial("bootstrap: secrets scenario", { tag: "@bootstrap" }, () => {
  test.afterAll(async () => {
    await composeOrThrow("down", "-v");
  });

  test("E2E-BOOT-10 (a): SECRET_KEY_FILE pointing at a nonexistent path is fatal", async () => {
    test.setTimeout(5 * 60_000);
    await freshStack();
    await expectSecretKeyFatal("/run/secrets/does-not-exist");
  });

  test("E2E-BOOT-10 (b): an empty SECRET_KEY_FILE is fatal", async () => {
    test.setTimeout(5 * 60_000);
    await freshStack();
    // /dev/null reads as an empty value but is not a regular file, so
    // entrypoint.sh's `-f` guard skips it and the Go loader reads it.
    await expectSecretKeyFatal("/dev/null");
  });

  test("E2E-BOOT-10 (c): a missing PROVISIONER_PASSWORD_FILE degrades issuance and never reports ready", async () => {
    test.setTimeout(8 * 60_000);
    await freshStack();
    setEnvKeys({ E2E_PROVISIONER_PASSWORD_FILE: "/run/secrets/does-not-exist" });
    await upStack("certharbor-control");

    // No built-in default exists for this secret: the entrypoint reports the
    // gap and the app keeps running, but no leaf can ever be issued.
    await waitForLogLine("certharbor-control", "[!] Provisioner password file not found: /opt/certharbor/data/provisioner_password", { timeoutMs: 120_000 });
    await waitForLogLine("certharbor-control", "step-ca certificate issuance failed after retries, falling back to self-signed", { timeoutMs: 180_000 });

    const state = await inspectState("certharbor-control");
    expect(state.Status, "a missing provisioner password is degraded, not fatal").toBe("running");

    // The web leaf's own retry loop runs after the UI fallback and before the
    // listener starts, so the backend answers only some 30s later.
    const addr = await backendAddress();
    const ready = await pollUntil(
      "the backend to answer /ready",
      () => run(["curl", "-sk", "--max-time", "5", "-w", "\n%{http_code}", `https://${addr}/ready`]),
      (r) => r.stdout.trim().split("\n").pop() !== "000",
      { timeoutMs: 120_000, intervalMs: 2000 },
    );
    const lines = ready.stdout.trim().split("\n");
    expect(lines.pop(), "/ready must not report ready without an issued leaf").toBe("503");
    expect(JSON.parse(lines.join("\n")).backendCert).toContain("self-signed-fallback");
  });
});
