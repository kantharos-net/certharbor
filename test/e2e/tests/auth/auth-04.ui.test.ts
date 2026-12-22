import { expect, test } from "@playwright/test";
import { BASE_URL } from "../../helpers/env.js";
import { decodeQR, secretFromOtpauth } from "../../helpers/qr.js";
import { totpNow } from "../../helpers/totp.js";
import { adminCredentials, authed, createUser, disposableName } from "../../fixtures/test.js";

async function signIn(page: import("@playwright/test").Page, username: string, password: string): Promise<void> {
  await page.goto(`${BASE_URL}/login`);
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: /Sign In/ }).click();
  await expect(page.getByTestId("page-dashboard")).toBeVisible();
}

test("E2E-AUTH-04: the SPA QR image encodes its manual-entry secret", { tag: "@pr" }, async ({ page }) => {
  // No fixture creates a shared 2FA account, and enrollment state is sticky per
  // account, so the test owns a disposable user like every other MFA spec.
  const username = disposableName("auth04-ui");
  const password = "Auth04-ui-e2e-Pass1!";
  const admin = await authed(adminCredentials());
  try {
    await createUser(admin, username, password, "viewer");
  } finally {
    await admin.ctx.dispose();
  }
  await signIn(page, username, password);
  await page.goto(`${BASE_URL}/profile/2fa`);
  await expect(page.getByTestId("page-profile-mfa")).toBeVisible();

  const qrResponse = page.waitForResponse((response) =>
    response.url().endsWith("/api/v1/profile/mfa/enrollment/qr") && response.status() === 200,
  );
  await page.getByRole("button", { name: "Enable 2FA" }).click();
  const enrollment = page.getByTestId("mfa-enrollment");
  await expect(enrollment).toBeVisible();
  const rendered = await enrollment.getByTestId("mfa-manual-entry-key").textContent();
  expect(rendered, "the SPA renders the pending manual-entry key").toBeTruthy();
  await expect(enrollment.getByAltText("Scan this QR code with your authenticator app")).toBeVisible();

  const png = await qrResponse;
  const encoded = secretFromOtpauth(decodeQR(Buffer.from(await png.body())));
  expect(encoded, "the API QR encodes the secret the SPA renders").toBe(rendered);

  const code = await totpNow(rendered!);
  await enrollment.getByLabel("Code from your authenticator app").fill(code);
  await enrollment.getByRole("button", { name: "Confirm" }).click();
  // Confirming first shows the one-time recovery codes; the disable form only
  // renders once they are dismissed.
  await expect(page.getByTestId("mfa-recovery-codes")).toBeVisible();
  await page.getByRole("button", { name: "I've saved these codes" }).click();
  await expect(page.getByTestId("mfa-disable")).toBeVisible();
  await expect(page.getByText("Two-factor authentication is enabled on this account.")).toBeVisible();

  await page.getByLabel("Current password").fill(password);
  await page.getByLabel("Authenticator code").fill(await totpNow(rendered!));
  await page.getByRole("button", { name: "Disable 2FA" }).click();
  await expect(page.getByRole("button", { name: "Enable 2FA" })).toBeVisible();
});
