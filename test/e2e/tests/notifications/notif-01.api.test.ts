import { getNotifications, patchNotifications, testNotifications } from "@kantharos-net/certharbor-client";
import { ApiSession, authedClient } from "../../helpers/apiClient.js";
import { pollUntil } from "../../helpers/poll.js";
import { startWebhookReceiver, WebhookReceiver } from "../../helpers/webhook.js";
import { adminCredentials, FIXTURE_USERS } from "../../fixtures/test.js";
import { expect, test } from "@playwright/test";

// GET and PATCH /api/v1/admin/notifications and POST .../test. Notifications
// are webhook-only, so a test send lands in the in-process receiver, not in
// mailpit; real mail delivery is E2E-AUTH-09's.

const CANARY_PASSWORD = "Smtp-canary-9f3a-Secret!";

let admin: ApiSession;
let manager: ApiSession;
let receiver: WebhookReceiver;

test.describe.configure({ mode: "serial" });

test.beforeAll(async () => {
  admin = await authedClient(adminCredentials());
  manager = await authedClient(FIXTURE_USERS.manager);
  receiver = await startWebhookReceiver();
});

test.afterAll(async () => {
  await admin.call(() => patchNotifications({ body: { webhookEnabled: false, smtpEnabled: false, smtpPassword: "" } }));
  await receiver.close();
});

test("E2E-NOTIF-01: settings round trip, secrets never returned, validation, test send reaches the webhook", { tag: "@pr" }, async () => {
  const patched = await admin.call(() =>
    patchNotifications({
      body: {
        webhookEnabled: true,
        webhookUrl: receiver.url,
        notifyExpiry: true,
        expiryDays: 21,
        notifyFailures: true,
        notifyAuthBurst: false,
        smtpEnabled: true,
        smtpHost: "smtp.example.test",
        smtpPort: 2525,
        smtpSecurity: "starttls",
        smtpUsername: "mailer",
        smtpFrom: "certharbor@example.test",
        smtpPassword: CANARY_PASSWORD,
      },
    }),
  );
  expect(patched.response?.status, JSON.stringify(patched.error)).toBe(200);
  expect(JSON.stringify(patched.data), "PATCH response never echoes the SMTP password").not.toContain(CANARY_PASSWORD);

  const got = await admin.call(() => getNotifications());
  expect(got.response?.status).toBe(200);
  expect(got.data).toMatchObject({
    webhookEnabled: true,
    webhookUrl: receiver.url,
    notifyExpiry: true,
    expiryDays: 21,
    notifyFailures: true,
    notifyAuthBurst: false,
    smtpEnabled: true,
    smtpHost: "smtp.example.test",
    smtpPort: 2525,
    smtpSecurity: "starttls",
    smtpUsername: "mailer",
    smtpFrom: "certharbor@example.test",
  });
  expect(JSON.stringify(got.data), "GET never contains the SMTP password").not.toContain(CANARY_PASSWORD);
  expect(Object.keys(got.data as object).filter((k) => /pass|secret/i.test(k))).toEqual([]);

  // Preserve-on-blank: a PATCH that omits smtpPassword keeps everything else it
  // did not mention, and the stored password is proven kept by the unit test
  // of the merge; here the visible fields must survive untouched.
  const second = await admin.call(() => patchNotifications({ body: { expiryDays: 14 } }));
  expect(second.response?.status).toBe(200);
  expect(second.data).toMatchObject({ expiryDays: 14, smtpHost: "smtp.example.test", smtpUsername: "mailer", webhookUrl: receiver.url });
  expect(JSON.stringify(second.data)).not.toContain(CANARY_PASSWORD);

  // Validation: 422 for rejected merges, huma's own 4xx for enum/range.
  const badSecurity = await admin.call(() => patchNotifications({ body: { smtpSecurity: "ssl" as never } }));
  expect(badSecurity.response?.status).toBe(422);
  const badDays = await admin.call(() => patchNotifications({ body: { expiryDays: 0 } }));
  expect(badDays.response?.status).toBe(422);
  const badWebhook = await admin.call(() => patchNotifications({ body: { webhookEnabled: true, webhookUrl: "not a url" } }));
  expect(badWebhook.response?.status).toBe(422);
  const afterBad = await admin.call(() => getNotifications());
  expect(afterBad.data?.webhookUrl, "a rejected PATCH leaves the stored URL alone").toBe(receiver.url);

  const noHost = await admin.call(() => patchNotifications({ body: { smtpHost: "" } }));
  expect(noHost.response?.status, "SMTP enabled without a host is rejected").toBe(422);
  const noFrom = await admin.call(() => patchNotifications({ body: { smtpFrom: "" } }));
  expect(noFrom.response?.status, "SMTP enabled without a From is rejected").toBe(422);

  // The manager role may not read or change admin settings.
  expect((await manager.call(() => getNotifications())).response?.status).toBe(403);
  expect((await manager.call(() => patchNotifications({ body: { expiryDays: 3 } }))).response?.status).toBe(403);
  expect((await manager.call(() => testNotifications())).response?.status).toBe(403);

  // Test send hits the receiver exactly once.
  const before = receiver.deliveries.length;
  const sent = await admin.call(() => testNotifications());
  expect(sent.response?.status, JSON.stringify(sent.error)).toBeLessThan(300);
  await pollUntil("the test notification to reach the receiver", () => receiver.deliveries.length, (n) => n > before, { timeoutMs: 20_000, intervalMs: 500 });
  const fresh = receiver.deliveries.slice(before);
  expect(fresh).toHaveLength(1);
  expect(fresh[0]).toMatchObject({ method: "POST", contentType: "application/json" });
  expect(fresh[0]!.userAgent).toMatch(/^certharbor\//);
  expect(fresh[0]!.event).toMatchObject({ type: "system.test", severity: "info", source: "certharbor" });

  // Nothing to test once the webhook is off: 422, not a server error.
  await admin.call(() => patchNotifications({ body: { webhookEnabled: false } }));
  const idle = await admin.call(() => testNotifications());
  expect(idle.response?.status).toBe(422);
});
