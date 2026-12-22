import { expect, test } from "@playwright/test";
import { backendAddress, composeOrThrow, inspectState, logs, upStack, waitForLogLine } from "../../helpers/compose.js";
import { setEnvKeys } from "../../helpers/envfile.js";
import { probeTLS } from "../../helpers/openssl.js";
import { pollUntil } from "../../helpers/poll.js";

test.describe.serial("bootstrap: use-https scenario", { tag: "@bootstrap" }, () => {
  test.afterAll(async () => {
    await composeOrThrow("down", "-v");
  });

  // USE_HTTPS overrides the os.Stat auto-detection, so with provided mode (no
  // bootstrap writes a cert) and a fresh ssl volume the process binds a TLS
  // listener that has no certificate to hand out. The compose healthcheck
  // fails by design, so the container is waited on for `running`, not healthy.
  test("E2E-CFG-01 USE_HTTPS: true with no certificate on disk binds TLS, stays up and completes no handshake", async () => {
    test.setTimeout(5 * 60_000);

    await composeOrThrow("down", "-v");
    setEnvKeys({ UI_TLS_MODE: "provided", USE_HTTPS: "true" });
    await upStack("certharbor-control");

    await waitForLogLine("certharbor-control", "starting Certharbor (HTTPS)", { timeoutMs: 120_000 });
    const addr = await backendAddress();
    await pollUntil(
      "every handshake to fail",
      async () => probeTLS(addr).then(() => "served", (err: unknown) => String(err)),
      (v) => v.includes("no certificate served"),
      { timeoutMs: 60_000, intervalMs: 2_000 },
    );
    const state = await inspectState("certharbor-control");
    expect(state.Status, "the process stays up with no certificate").toBe("running");
    expect(await logs("certharbor-control")).not.toContain("starting Certharbor (HTTP)");
  });
});
