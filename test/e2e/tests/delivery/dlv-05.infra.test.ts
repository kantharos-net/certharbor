import { expect, test } from "@playwright/test";
import { composeOrThrow, containerId, run } from "../../helpers/compose.js";
import { DELIVERY_SERVICE, ensureDeliveryStack } from "../../helpers/delivery.js";

// The harness image already ships in every e2e job, so it is the probe: it joins
// the worker's network namespace and reads the kernel's socket tables directly.
// The worker image has no shell, and /proc/net needs no extra package, unlike `ss`.
const HARNESS_IMAGE = process.env.E2E_HARNESS_IMAGE ?? "certharbor-harness:e2e";

// 127.0.0.11 (little-endian hex) is Docker's embedded DNS resolver, present in every
// container on a user-defined network. It is not the worker's own socket.
const DOCKER_DNS_ADDR = "0B00007F";
const TCP_LISTEN = "0A";

async function listeners(service: string): Promise<string[]> {
  const id = await containerId(service);
  const res = await run(
    ["docker", "run", "--rm", "--network", `container:${id}`, "--entrypoint", "cat", HARNESS_IMAGE, "/proc/net/tcp", "/proc/net/tcp6"],
    { timeoutMs: 60_000 },
  );
  if (res.code !== 0) throw new Error(`reading ${service}'s socket tables failed: ${res.stderr || res.stdout}`);
  return res.stdout
    .split("\n")
    .map((l) => l.trim().split(/\s+/))
    .filter((cols) => cols.length > 3 && cols[3] === TCP_LISTEN)
    .map((cols) => cols[1]!)
    .filter((local) => !local.startsWith(`${DOCKER_DNS_ADDR}:`));
}

test.describe.serial("bootstrap: delivery has no listener", { tag: "@bootstrap" }, () => {
  test.beforeAll(async () => {
    test.setTimeout(10 * 60_000);
    await ensureDeliveryStack();
  });

  test("E2E-DLV-05: the worker publishes no port and holds no listening socket", async () => {
    test.setTimeout(3 * 60_000);
    const config = await composeOrThrow("config", "--format", "json");
    const worker = (JSON.parse(config) as { services: Record<string, { ports?: unknown[] }> }).services[DELIVERY_SERVICE];
    expect(worker, "certharbor-delivery is in the composed project").toBeDefined();
    expect(worker!.ports ?? [], "the composed service declares no ports").toEqual([]);

    // Positive control: the same probe sees certharbor-control's listener, so an
    // empty answer for the worker is a fact about the worker and not a blind probe.
    expect((await listeners("certharbor-control")).length, "the probe sees the backend's listener").toBeGreaterThan(0);
    expect(await listeners(DELIVERY_SERVICE), "the worker has no listening TCP socket").toEqual([]);
  });
});
