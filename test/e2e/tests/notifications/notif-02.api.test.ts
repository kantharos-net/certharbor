import { createCertificate, patchNotifications } from "@kantharos-net/certharbor-client";
import { psql, restartUI } from "../../helpers/compose.js";
import { ApiSession, authedClient } from "../../helpers/apiClient.js";
import { pollUntil, sleep } from "../../helpers/poll.js";
import { startWebhookReceiver, WebhookReceiver } from "../../helpers/webhook.js";
import { adminCredentials, disposableName } from "../../fixtures/test.js";
import { expect, test } from "@playwright/test";

// The expiry worker runs once at backend start and then every 24h, so these
// tests restart certharbor-control to trigger it. Nightly only: a restart
// resets the rate limiters and costs a health wait.

let admin: ApiSession;
let receiver: WebhookReceiver;

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  admin = await authedClient(adminCredentials());
  receiver = await startWebhookReceiver();
});

test.afterAll(async () => {
  await admin.call(() => patchNotifications({ body: { webhookEnabled: false, notifyExpiry: false } }));
  await receiver.close();
});

test("E2E-NOTIF-02: an expiring certificate notifies once across restarts, and a failed issuance notifies", { tag: "@nightly" }, async () => {
  test.setTimeout(600_000);

  const name = disposableName("e2e-notif-exp");
  const issued = await admin.call(() =>
    createCertificate({ body: { name, domain: `${name}.example.com`, template: "server", keyType: "EC:P-256", duration: "720h" } }),
  );
  expect(issued.response?.status, "precondition issuance").toBe(201);
  const id = String(issued.data!.id);
  // Expiry inside a 1 day window, so no other fixture certificate qualifies.
  await psql(`UPDATE certificates SET expires_at = now() + interval '12 hours' WHERE id = ${id}`);

  const enabled = await admin.call(() =>
    patchNotifications({ body: { webhookEnabled: true, webhookUrl: receiver.url, notifyExpiry: true, expiryDays: 1, notifyFailures: true } }),
  );
  expect(enabled.response?.status, JSON.stringify(enabled.error)).toBe(200);

  const expiring = () => receiver.deliveries.filter((d) => d.event.type === "certificate.expiring" && d.event.meta?.id === id);

  await restartUI();
  await pollUntil("the certificate.expiring webhook after the startup check", () => expiring().length, (n) => n >= 1, { timeoutMs: 60_000, intervalMs: 1000 });
  expect(expiring()).toHaveLength(1);
  const event = expiring()[0]!.event;
  expect(event).toMatchObject({ severity: "warn", title: "Certificate expires soon", source: "certharbor" });
  expect(event.meta).toMatchObject({ id, name, domain: `${name}.example.com` });
  expect(event.message).toContain(name);

  // Same cert, same expiry date: the eventKey dedupe suppresses a repeat.
  await restartUI();
  await sleep(10_000); // The worker has no completion signal to poll; this wait is the absence window.
  expect(expiring(), "no repeat after a second restart").toHaveLength(1);

  // Failure event: an identifier the issuance path refuses fails inside issueCert
  // before any CA call, so step-ca stays up.
  const badName = disposableName("e2e-notif-fail");
  const failed = await admin.call(() =>
    createCertificate({ body: { name: badName, domain: "bad domain!", template: "server", keyType: "EC:P-256", duration: "720h" } }),
  );
  expect(failed.response?.status, "the issuance is refused").toBeGreaterThanOrEqual(400);
  await pollUntil(
    "the certificate.issue_failed webhook",
    () => receiver.deliveries.filter((d) => d.event.type === "certificate.issue_failed" && d.event.meta?.name === badName).length,
    (n) => n >= 1,
    { timeoutMs: 30_000, intervalMs: 500 },
  );
  const fail = receiver.deliveries.find((d) => d.event.type === "certificate.issue_failed" && d.event.meta?.name === badName)!.event;
  expect(fail).toMatchObject({ severity: "error", title: "Certificate issue failed" });
  expect(fail.meta).toMatchObject({ name: badName, domain: "bad domain!" });

  // With notifyFailures off the same failure sends nothing.
  await admin.call(() => patchNotifications({ body: { notifyFailures: false } }));
  const quietName = disposableName("e2e-notif-quiet");
  await admin.call(() =>
    createCertificate({ body: { name: quietName, domain: "bad domain!", template: "server", keyType: "EC:P-256", duration: "720h" } }),
  );
  await sleep(5_000); // Absence assertion: the async dispatch has no signal to poll for a non-event.
  expect(receiver.deliveries.filter((d) => d.event.meta?.name === quietName)).toHaveLength(0);
});
