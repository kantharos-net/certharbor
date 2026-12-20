import * as fs from "node:fs/promises";
import { BASE_URL } from "../../helpers/env.js";
import { psql } from "../../helpers/compose.js";
import { signInViaUi } from "../../helpers/ui.js";
import { adminCredentials, disposableName, expect, test } from "../../fixtures/test.js";

// feat:admin.ui-pages: behavior of each admin page beyond rendering. Route
// rendering per role belongs to the live-ui sweep; these specs drive the
// controls and check the effect through the API or the database.

test.beforeEach(async ({ page }) => {
  await signInViaUi(page, adminCredentials());
});

test("E2E-ADMUI-01: create, change role, disable and delete a user from /admin/users", { tag: "@pr" }, async ({ page }) => {
  const username = disposableName("e2e-admui").slice(0, 32);
  await page.goto(`${BASE_URL}/admin/users`);
  await expect(page.getByTestId("page-admin-users")).toBeVisible();

  await page.getByLabel("Username", { exact: true }).fill(username);
  await page.getByLabel("Password", { exact: true }).fill("Admui-e2e-Pass1!");
  await page.getByLabel("Role", { exact: true }).selectOption("viewer");
  await page.getByRole("button", { name: "Create user" }).click();
  await expect(page.getByText(`${username} created.`)).toBeVisible();
  expect(await psql(`SELECT role FROM users WHERE username = '${username}'`)).toBe("viewer");

  await page.getByLabel("Search").fill(username);
  const row = page.getByRole("row").filter({ hasText: username });
  await expect(row).toHaveCount(1);

  await row.getByLabel(`Role for ${username}`).selectOption("manager");
  await expect(page.getByText("Role updated.")).toBeVisible();
  expect(await psql(`SELECT role FROM users WHERE username = '${username}'`)).toBe("manager");

  await row.getByRole("button", { name: "Disable" }).click();
  await expect(page.getByText("User disabled.")).toBeVisible();
  await expect(row.getByText("disabled", { exact: true })).toBeVisible();
  expect(await psql(`SELECT is_active FROM users WHERE username = '${username}'`)).toBe("f");

  await row.getByRole("button", { name: "Enable" }).click();
  await expect(row.getByText("active", { exact: true })).toBeVisible();

  page.once("dialog", (d) => void d.accept());
  await row.getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText(`${username} deleted.`)).toBeVisible();
  expect(await psql(`SELECT count(*) FROM users WHERE username = '${username}'`)).toBe("0");
});

test("E2E-ADMUI-02: running a console command shows its real output", { tag: "@pr" }, async ({ page }) => {
  await page.goto(`${BASE_URL}/admin/console`);
  await expect(page.getByTestId("page-admin-console")).toBeVisible();
  await page.getByLabel("Command").selectOption({ label: "step-ca health" });
  await page.getByRole("button", { name: "Run" }).click();
  const result = page.getByTestId("console-result");
  await expect(result).toBeVisible();
  await expect(result.getByText("success", { exact: true })).toBeVisible();
  await expect(result.getByText("exit code 0")).toBeVisible();
  await expect(result.locator("pre")).toHaveText("ok");
});

test("E2E-ADMUI-03: creating a backup downloads a bundle and lists it for re-download", { tag: "@pr" }, async ({ page }) => {
  test.setTimeout(300_000);
  await page.goto(`${BASE_URL}/admin/backup`);
  await expect(page.getByTestId("page-admin-backup")).toBeVisible();

  const first = page.waitForEvent("download");
  await page.getByRole("button", { name: "Create backup" }).click();
  const created = await first;
  const id = created.suggestedFilename().replace(/\.tgz$/, "");
  expect(created.suggestedFilename()).toMatch(/^[A-Za-z0-9_-]+\.tgz$/);
  const createdPath = await created.path();
  expect((await fs.stat(createdPath)).size, "the downloaded bundle is not empty").toBeGreaterThan(0);

  await page.goto(`${BASE_URL}/admin/backup`);
  const row = page.getByRole("row").filter({ hasText: id });
  await expect(row).toHaveCount(1);
  const second = page.waitForEvent("download");
  await row.getByRole("link", { name: "Download" }).click();
  const again = await second;
  expect(again.suggestedFilename()).toBe(created.suggestedFilename());
  expect((await fs.stat(await again.path())).size).toBe((await fs.stat(createdPath)).size);
});

test("E2E-ADMUI-04: security log filters by outcome and search, and unblocks an IP", { tag: "@pr" }, async ({ page }) => {
  const failUser = disposableName("e2e-admui-fail");
  const okUser = disposableName("e2e-admui-ok");
  const ip = "198.51.100.77";
  await psql(
    `INSERT INTO auth_log (username, ip, success, reason) VALUES
     ('${failUser}', '${ip}', false, 'seeded for E2E-ADMUI-04'),
     ('${okUser}', '${ip}', true, 'seeded for E2E-ADMUI-04')`,
  );

  await page.goto(`${BASE_URL}/admin/security`);
  await expect(page.getByTestId("page-admin-security")).toBeVisible();
  await page.getByLabel("Search").fill("e2e-admui-");
  await expect(page.getByRole("row").filter({ hasText: failUser })).toHaveCount(1);
  await expect(page.getByRole("row").filter({ hasText: okUser })).toHaveCount(1);

  await page.getByLabel("Outcome").selectOption("failure");
  await expect(page.getByRole("row").filter({ hasText: okUser })).toHaveCount(0);
  const failRow = page.getByRole("row").filter({ hasText: failUser });
  await expect(failRow).toHaveCount(1);

  const unblock = page.waitForResponse(
    (r) => r.url().includes("/api/v1/security/ip-blocks/") && r.request().method() === "DELETE",
  );
  await failRow.getByRole("button", { name: "Unblock IP" }).click();
  expect((await unblock).status()).toBe(204);
  await expect(page.getByText(`${ip} unblocked.`)).toBeVisible();

  await page.getByLabel("Outcome").selectOption("success");
  await expect(page.getByRole("row").filter({ hasText: okUser })).toHaveCount(1);
  await expect(page.getByRole("row").filter({ hasText: failUser })).toHaveCount(0);
});

test("E2E-ADMUI-05: about and integrity pages show the values the API reports", { tag: "@pr" }, async ({ page, admin }) => {
  const about = (await (await admin.send(() => admin.ctx.get("/api/v1/admin/about"))).json()) as {
    system: { version: string; gitCommit: string; caUrl: string };
    checks?: { name: string; status: string }[];
  };
  const integrity = (await (await admin.send(() => admin.ctx.get("/api/v1/admin/integrity"))).json()) as {
    checks: { name: string; status: string }[];
  };
  expect(integrity.checks.length, "integrity reports at least one check").toBeGreaterThan(0);

  await page.goto(`${BASE_URL}/admin/about`);
  const system = page.getByTestId("about-system");
  await expect(system).toBeVisible();
  await expect(system).toContainText(about.system.version);
  await expect(system).toContainText(about.system.gitCommit);
  await expect(system).toContainText(about.system.caUrl);
  for (const c of about.checks ?? []) {
    await expect(page.getByRole("row").filter({ hasText: c.name }).first()).toContainText(c.status);
  }

  await page.goto(`${BASE_URL}/admin/integrity`);
  await expect(page.getByTestId("page-admin-integrity")).toBeVisible();
  for (const c of integrity.checks) {
    await expect(page.getByRole("row").filter({ hasText: c.name }).first()).toContainText(c.status);
  }
});

test("E2E-ADMUI-06: the notifications form saves without ever re-rendering the SMTP password", { tag: "@pr" }, async ({ page, admin }) => {
  const original = (await (await admin.send(() => admin.ctx.get("/api/v1/admin/notifications"))).json()) as Record<string, unknown>;
  const host = `smtp-${disposableName("admui")}.invalid`;
  const secret = `Smtp-${disposableName("pw")}`;
  try {
    await page.goto(`${BASE_URL}/admin/notifications`);
    await expect(page.getByTestId("notifications-form")).toBeVisible();
    await page.getByLabel("Host").fill(host);
    await page.getByLabel("From address").fill("certharbor-e2e@example.test");
    await page.getByLabel("Password", { exact: true }).fill(secret);
    await page.getByLabel("Expiry warning (days)").fill("21");
    await page.getByRole("button", { name: "Save settings" }).click();
    await expect(page.getByText("Notification settings saved.")).toBeVisible();
    await expect(page.getByLabel("Password", { exact: true })).toHaveValue("");

    await page.reload();
    await expect(page.getByLabel("Host")).toHaveValue(host);
    await expect(page.getByLabel("Expiry warning (days)")).toHaveValue("21");
    await expect(page.getByLabel("Password", { exact: true })).toHaveValue("");
    expect(await page.content(), "the secret is nowhere in the rendered page").not.toContain(secret);

    const api = await (await admin.send(() => admin.ctx.get("/api/v1/admin/notifications"))).text();
    expect(api, "GET never returns the stored password").not.toContain(secret);
  } finally {
    const { apiMutation } = await import("../../helpers/session.js");
    const restore: Record<string, unknown> = { ...original };
    delete restore.smtpPassword;
    await admin.send(() => apiMutation(admin.ctx, "PATCH", "/api/v1/admin/notifications", restore));
  }
});
