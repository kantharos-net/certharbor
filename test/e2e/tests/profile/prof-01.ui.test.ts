import { BASE_URL } from "../../helpers/env.js";
import { psql } from "../../helpers/compose.js";
import { signInViaUi } from "../../helpers/ui.js";
import { createUser, disposableName, expect, test } from "../../fixtures/test.js";

test("E2E-PROF-01: profile edits and theme persist across reload, and a password change takes effect at re-login", { tag: "@pr" }, async ({ page, admin }) => {
  const username = disposableName("e2e-prof").slice(0, 32);
  const oldPassword = "Prof-e2e-Old1!";
  const newPassword = "Prof-e2e-New2!";
  await createUser(admin, username, oldPassword, "viewer");

  await signInViaUi(page, { username, password: oldPassword });
  await page.goto(`${BASE_URL}/profile`);
  await expect(page.getByTestId("page-profile")).toBeVisible();

  await page.getByLabel("Display name").fill("E2E Profile User");
  await page.getByLabel("Email").fill(`${username}@example.test`);
  await page.getByRole("button", { name: "Save details" }).click();
  await expect(page.getByText("Profile saved.")).toBeVisible();

  const wantDark = (await psql(`SELECT coalesce(theme, '') FROM users WHERE username = '${username}'`)) !== "dark";
  const theme = page.getByLabel("Dark theme");
  // The checkbox is controlled by the fetched profile, so its state only flips
  // once the PATCH response refreshes the query; check()/uncheck() would fail
  // their immediate state assertion.
  await theme.click();
  await expect(page.getByText("Preferences saved.")).toBeVisible();
  if (wantDark) await expect(theme).toBeChecked();
  else await expect(theme).not.toBeChecked();

  await page.reload();
  await expect(page.getByLabel("Display name")).toHaveValue("E2E Profile User");
  await expect(page.getByLabel("Email")).toHaveValue(`${username}@example.test`);
  if (wantDark) await expect(theme).toBeChecked();
  else await expect(theme).not.toBeChecked();
  expect(await psql(`SELECT display_name FROM users WHERE username = '${username}'`)).toBe("E2E Profile User");

  const form = page.getByTestId("change-password-form");
  // A wrong current password is a 401 the form must show inline, not treat as
  // an expired session (api/authEndpoints.ts).
  await form.getByLabel("Current password").fill("Not-the-password-1!");
  await form.getByLabel("New password").fill(newPassword);
  await form.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByText("Current password is incorrect.")).toBeVisible();
  await expect(page.getByTestId("page-profile")).toBeVisible();
  await expect(page).toHaveURL(/\/profile$/);
  await form.getByLabel("Current password").fill(oldPassword);
  await form.getByLabel("New password").fill(newPassword);
  await form.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByText("Password changed.")).toBeVisible();

  await page.getByRole("button", { name: "Sign Out" }).click();
  await expect(page.getByTestId("page-login")).toBeVisible();

  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(oldPassword);
  const rejected = page.waitForResponse((r) => r.url().endsWith("/api/v1/session") && r.request().method() === "POST");
  await page.getByRole("button", { name: /Sign In/ }).click();
  expect((await rejected).status(), "the old password no longer signs in").toBe(401);
  await expect(page.getByTestId("page-login")).toBeVisible();

  await page.getByLabel("Password").fill(newPassword);
  await page.getByRole("button", { name: /Sign In/ }).click();
  // The SPA returns a signed-out user to the page they left, not the dashboard.
  await expect(page.getByTestId("page-profile")).toBeVisible();
});
