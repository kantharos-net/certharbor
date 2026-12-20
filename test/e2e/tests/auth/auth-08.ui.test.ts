import { expect, test } from "@playwright/test";
import { BASE_URL } from "../../helpers/env.js";

// The SPA maps a closed set of callback codes to fixed text (oidcErrors.ts).
// Nothing server-supplied is ever rendered from the query string. `expired` is
// mapped by the SPA but never emitted by backend/handlers/oidc.go.
const CASES: { code: string; text: string }[] = [
  { code: "denied", text: "Single sign-on was cancelled or refused." },
  { code: "expired", text: "The single sign-on attempt took too long. Please try again." },
  { code: "disabled", text: "This account is disabled. Please contact your administrator." },
  { code: "auth_failed", text: "Single sign-on failed. Please try again." },
];

for (const { code, text } of CASES) {
  test(`E2E-AUTH-08: /login?error=${code} shows its mapped message`, { tag: "@pr" }, async ({ page }) => {
    await page.goto(`${BASE_URL}/login?error=${code}`);
    await expect(page.getByTestId("page-login")).toBeVisible();
    await expect(page.locator(".error", { hasText: text })).toHaveText(text);
  });
}

test("E2E-AUTH-08: an unknown error code shows the generic message and never echoes the parameter", { tag: "@pr" }, async ({ page }) => {
  const raw = "totally-bogus-<b>x</b>";
  await page.goto(`${BASE_URL}/login?error=${encodeURIComponent(raw)}`);
  await expect(page.getByTestId("page-login")).toBeVisible();
  await expect(page.locator(".error", { hasText: "Single sign-on failed. Please try again." })).toBeVisible();
  const body = await page.locator("body").innerText();
  expect(body, "the raw parameter is never rendered").not.toContain("totally-bogus");
});
