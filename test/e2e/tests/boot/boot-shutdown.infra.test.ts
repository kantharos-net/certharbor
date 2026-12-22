import { expect, test } from "@playwright/test";
import { backendAddress, compose, composeOrThrow, exec, run, upStack, waitExited, waitHealthy } from "../../helpers/compose.js";
import { setEnvKeys } from "../../helpers/envfile.js";
import { pollUntil, sleep } from "../../helpers/poll.js";
import { adminCredentials } from "../../fixtures/test.js";
import { apiMutation, loginOrThrow, newJar } from "../../helpers/session.js";

// CI measured 855ms for 300MB, so 1500MB gives roughly 4s of build time.
const BULK_MB = 1500;
const MIN_BUILD_MS = 2_000;

test.describe.serial("bootstrap: shutdown scenario", { tag: "@bootstrap" }, () => {
  test.afterAll(async () => {
    await composeOrThrow("down", "-v");
  });

  test("E2E-BOOT-08: SIGTERM lets an in-flight backup finish and refuses new connections", async () => {
    test.setTimeout(10 * 60_000);

    await composeOrThrow("down", "-v");
    // Self-signed keeps the boot fast: this test is about the signal, not the CA.
    setEnvKeys({ UI_TLS_MODE: "self-signed" });
    await upStack();
    await waitHealthy("certharbor-control", 240_000);

    // Incompressible bytes in the uploads volume make the bundle build take
    // seconds, so the signal can land while the request is demonstrably running.
    const seeded = await exec("certharbor-control", "dd", "if=/dev/urandom", "of=/opt/certharbor/uploads/e2e-bulk.bin", "bs=1M", `count=${BULK_MB}`);
    expect(seeded.code, `seeding bulk upload: ${seeded.stderr}`).toBe(0);

    const addr = await backendAddress();
    const jar = await newJar(`https://${addr}`);
    try {
      await loginOrThrow(jar, adminCredentials());

      const calStart = Date.now();
      const calibration = await apiMutation(jar, "POST", "/api/v1/admin/backups");
      expect(calibration.status(), `calibration backup: ${await calibration.text()}`).toBe(201);
      const calibrationMs = Date.now() - calStart;
      expect(calibrationMs, `an unsignalled backup took ${calibrationMs}ms; the seed is too small to straddle a signal`).toBeGreaterThanOrEqual(MIN_BUILD_MS);

      const inflight = apiMutation(jar, "POST", "/api/v1/admin/backups");
      // buildBackupBundle's temp dir exists for exactly the time the request is being served.
      await pollUntil(
        "the backup build to be in progress",
        async () => (await exec("certharbor-control", "sh", "-c", "ls -d /tmp/certharbor-backup-* 2>/dev/null | wc -l")).stdout.trim(),
        (n) => Number(n) > 0,
        { timeoutMs: calibrationMs, intervalMs: 200 },
      );

      const kill = await compose("kill", "-s", "SIGTERM", "certharbor-control");
      expect(kill.code, `kill: ${kill.stderr}`).toBe(0);

      // Fresh curl per attempt: a kept-alive connection could still be draining.
      await sleep(1_000);
      const late = await run(["curl", "-sk", "--max-time", "5", "-o", "/dev/null", "-w", "%{http_code}", `https://${addr}/health`]);
      expect(late.code, `a request after SIGTERM was served (http ${late.stdout})`).not.toBe(0);

      const response = await inflight;
      expect(response.status(), "the in-flight backup completes").toBe(201);
      const body = (await response.json()) as { sizeBytes: number };
      expect(body.sizeBytes, "the bundle is whole, not truncated").toBeGreaterThan(BULK_MB * 1024 * 1024 * 0.9);
    } finally {
      await jar.dispose();
    }

    const state = await waitExited("certharbor-control", 90_000);
    expect(state.ExitCode, "a drained exit is code 0").toBe(0);
  });
});
