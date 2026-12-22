import { deleteAcmeCertificate, listAcmeCertificates, patchAcmeSettings } from "@kantharos-net/certharbor-client";
import { ApiSession, authedClient } from "../../helpers/apiClient.js";
import { BASE_URL } from "../../helpers/env.js";
import { pollUntil } from "../../helpers/poll.js";
import { signInViaUi } from "../../helpers/ui.js";
import { FIXTURE_USERS, requireFlag } from "../../fixtures/test.js";
import { expect, test } from "@playwright/test";

// The ACME pages against the le leg: the issue form drives a real issuance on
// pebble, the list reflects it, and delete and the event log follow.

requireFlag("le", "E2E-LE-06");

const DOMAIN = "le-ui.e2e.test";
const EMAIL = "le-ui-e2e@certharbor-e2e.test";

let manager: ApiSession;

test.beforeAll(async () => {
  manager = await authedClient(FIXTURE_USERS.manager);
  const reset = await manager.call(() => patchAcmeSettings({ body: { email: EMAIL, provider: "http01" } }));
  expect(reset.error, "reset ACME settings").toBeUndefined();
});

test.afterAll(async () => {
  const list = await manager.call(() => listAcmeCertificates({}));
  for (const c of list.data?.items ?? []) {
    if (c.domain === DOMAIN) await manager.call(() => deleteAcmeCertificate({ path: { id: c.id } }));
  }
});

test("E2E-LE-06: the ACME pages issue, list, log and delete a certificate", { tag: "@nightly" }, async ({ page }) => {
  test.setTimeout(180_000);
  await signInViaUi(page, FIXTURE_USERS.manager);

  await page.goto(`${BASE_URL}/acme/issue`);
  await expect(page.getByTestId("page-acme-issue")).toBeVisible();
  await page.getByLabel("Domain").fill(DOMAIN);
  await expect(page.getByLabel("Email"), "email is seeded from the saved settings").toHaveValue(EMAIL);
  await page.getByRole("button", { name: /HTTP/i }).first().click();
  await page.getByRole("button", { name: /Issue|Submit|Request/i }).last().click();

  await expect(page.getByTestId("page-acme"), "a successful submit lands on the list").toBeVisible();
  const row = page.getByRole("row").filter({ has: page.getByText(DOMAIN, { exact: true }) });
  await expect(row).toBeVisible();
  // The list does not poll, so a reload is how the page learns issuance finished.
  await pollUntil(
    "the row to turn active",
    async () => {
      await page.reload();
      // isVisible() does not wait, so let the table render before reading the badge.
      await expect(row).toBeVisible();
      return row.getByText("active", { exact: true }).isVisible();
    },
    (visible) => visible,
    { timeoutMs: 120_000, intervalMs: 3000 },
  );
  await expect(row.getByRole("button", { name: "CRT" })).toBeVisible();
  await expect(row.getByRole("button", { name: "KEY" })).toBeVisible();

  await page.goto(`${BASE_URL}/le/logs`);
  await expect(page.getByTestId("page-acme-logs")).toBeVisible();
  await page.getByLabel("Domain").fill(DOMAIN);
  await expect(page.getByText("Certificate issued successfully")).toBeVisible();

  await page.goto(`${BASE_URL}/le/settings`);
  await expect(page.getByTestId("page-acme-settings")).toBeVisible();
  await expect(page.getByTestId("acme-settings-form")).toBeVisible();

  await page.goto(`${BASE_URL}/acme`);
  page.once("dialog", (dialog) => void dialog.accept());
  // Responses in arrival order, so a list fetch that predates the DELETE cannot be mistaken for the refetch.
  const seen: { method: string; status: number; body: Promise<string> }[] = [];
  page.on("response", (r) => {
    if (!r.url().includes("/api/v1/acme/certificates")) return;
    seen.push({ method: r.request().method(), status: r.status(), body: r.text().catch(() => "") });
  });
  await page.getByRole("row").filter({ has: page.getByText(DOMAIN, { exact: true }) }).getByRole("button", { name: "Delete" }).click();
  await expect.poll(() => seen.some((s) => s.method === "DELETE"), "the DELETE request was sent").toBe(true);
  const deleteAt = seen.findIndex((s) => s.method === "DELETE");
  expect(seen[deleteAt]?.status, `DELETE response: ${await seen[deleteAt]?.body}`).toBeLessThan(300);
  await expect.poll(() => seen.slice(deleteAt + 1).some((s) => s.method === "GET"), "the list was refetched after the DELETE").toBe(true);
  const refetch = seen.slice(deleteAt + 1).find((s) => s.method === "GET");
  expect(await refetch?.body, "the refetched list no longer has the domain").not.toContain(DOMAIN);
  await expect(page.getByText(DOMAIN, { exact: true }), "the row disappears after delete").toHaveCount(0);
});
