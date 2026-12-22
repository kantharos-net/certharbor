import { expect, test } from "@playwright/test";
import { backendAddress, composeOrThrow, logs, upStack, waitHealthy } from "../../helpers/compose.js";
import { setEnvKeys } from "../../helpers/envfile.js";
import { probeTLS, validityMs } from "../../helpers/openssl.js";
import { pollUntil } from "../../helpers/poll.js";

interface Probe { at: number; serial?: string; error?: string }

test.describe.serial("bootstrap: renew scenario", { tag: "@bootstrap" }, () => {
  test.afterAll(async () => {
    await composeOrThrow("down", "-v");
  });

  test("E2E-RENEW-01: the background renewer re-issues the UI leaf before expiry with no failed handshake", async () => {
    test.setTimeout(15 * 60_000);

    await composeOrThrow("down", "-v");
    // 6m is the shortest the CA accepts (its minimum TLS duration is 5m).
    setEnvKeys({ UI_TLS_MODE: "stepca", UI_CERT_DURATION: "6m", CA_FINGERPRINT: undefined, CA_ROOT_CERT_PEM: undefined });
    await upStack();
    await waitHealthy("certharbor-control", 240_000);

    const addr = await backendAddress();
    const first = await probeTLS(addr);
    expect(first.selfSigned, "stepca mode must have issued from the CA, not fallen back to self-signed").toBe(false);
    const window = validityMs(first);
    // The CA backdates notBefore by about a minute, so the window is 6m plus that.
    expect(window, "UI_CERT_DURATION reached the container").toBeGreaterThanOrEqual(6 * 60_000);
    expect(window).toBeLessThanOrEqual(8 * 60_000);

    const started = await logs("certharbor-control");
    expect(started, "the renewer goroutine started").toContain("TLS leaf auto-renewer started");

    // Every handshake in the trace is recorded rather than thrown away: one
    // failure while the leaf swaps is the finding this test exists to catch.
    const trace: Probe[] = [{ at: Date.now(), serial: first.serial }];
    await pollUntil(
      "the served leaf serial to change",
      async () => {
        try {
          const cert = await probeTLS(addr);
          trace.push({ at: Date.now(), serial: cert.serial });
          return cert;
        } catch (err) {
          trace.push({ at: Date.now(), error: String(err) });
          return undefined;
        }
      },
      (cert) => cert !== undefined && cert.serial !== first.serial,
      { timeoutMs: window + 60_000, intervalMs: 5_000 },
    );

    const renewedAt = trace[trace.length - 1]!.at;
    expect(renewedAt, "renewal happens before the original leaf expires").toBeLessThan(first.notAfter.getTime());
    expect(trace.filter((p) => p.error), "no handshake failed across the swap").toEqual([]);

    const after = await logs("certharbor-control");
    expect(after).not.toContain("leaf renewal failed, will retry");
    expect(after, "the backend leaf was renewed because it was due").toMatch(/leaf renewed.*server\.crt.*reason=due/);
  });
});
