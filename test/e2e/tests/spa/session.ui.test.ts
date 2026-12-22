import { Browser, BrowserContext, Page } from "@playwright/test";
import { BASE_URL, SPA_BASE } from "../../helpers/env.js";
import { apiMutation, apiLogin, newJar } from "../../helpers/session.js";
import { totpNow, totpWrong } from "../../helpers/totp.js";
import { createUser, disposableName, expect, test } from "../../fixtures/test.js";
import type { AuthedContext } from "../../fixtures/test.js";

// Session expiry and the 401 exceptions of frontend/src/api/authEndpoints.ts.
// Every test owns a disposable user: revoking, locking out or enrolling MFA on
// the shared fixture accounts would leak into every other spec. Each user signs
// in through the form at most once, which keeps this file far under the login
// limit of 5 per 5 minutes per IP.

const PASSWORD = "Session-e2e-Pass1!";

function spa(p: string): string {
  return `${BASE_URL}${SPA_BASE}${p}`;
}

async function freshUser(admin: AuthedContext, prefix: string): Promise<{ username: string; password: string }> {
  return createUser(admin, disposableName(prefix), PASSWORD, "viewer");
}

async function signIn(page: Page, username: string, password: string): Promise<void> {
  await page.goto(spa("/login"));
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: /Sign In/ }).click();
}

/** Enrolls TOTP through the API as the user and returns the secret and the one-time recovery codes. */
async function enrollMfa(username: string, password: string): Promise<{ secret: string; recoveryCodes: string[] }> {
  const jar = await newJar();
  try {
    const login = await apiLogin(jar, { username, password });
    expect(login.status(), "API login before enrollment").toBe(200);
    const started = await apiMutation(jar, "POST", "/api/v1/profile/mfa/enrollment");
    expect(started.status()).toBe(201);
    const { manualEntryKey } = (await started.json()) as { manualEntryKey: string };
    const confirmed = await apiMutation(jar, "POST", "/api/v1/profile/mfa/enrollment/confirm", {
      code: await totpNow(manualEntryKey),
    });
    expect(confirmed.status(), "enrollment confirm").toBe(200);
    const { recoveryCodes } = (await confirmed.json()) as { recoveryCodes: string[] };
    return { secret: manualEntryKey, recoveryCodes };
  } finally {
    await jar.dispose();
  }
}

/** Records every main-frame navigation so a test can prove nothing redirected. */
function trackNavigations(page: Page): string[] {
  const paths: string[] = [];
  page.on("framenavigated", (frame) => {
    if (frame === page.mainFrame()) paths.push(new URL(frame.url()).pathname);
  });
  return paths;
}

test("E2E-UI-05: a revoked session sends the next data fetch to /login, drops cached user data, and re-login returns to the page", { tag: "@pr" }, async ({
  page,
  admin,
}) => {
  const { username, password } = await freshUser(admin, "ui-expiry");
  await signIn(page, username, password);
  await expect(page.getByTestId("page-dashboard")).toBeVisible();
  await expect(page.getByText(username).first()).toBeVisible();

  // Revoke out of band with the browser's own cookies: the SPA is not told.
  const revoked = await apiMutation(page.context().request, "DELETE", `${BASE_URL}/api/v1/session`);
  expect(revoked.status(), "DELETE /api/v1/session").toBeLessThan(300);

  // A client side navigation that fetches data hits the 401 interceptor.
  await page.getByRole("link", { name: "All Certificates" }).click();
  await expect(page.getByTestId("page-login")).toBeVisible();
  expect(new URL(page.url()).pathname).toBe(`${SPA_BASE}/login`);
  await expect(page.getByText(username)).toHaveCount(0);

  // LoginPage navigates to location.state.from when the session is
  // authenticated, and both the interceptor and AuthGate set it.
  await signIn(page, username, password);
  await expect(page.getByTestId("page-certificates")).toBeVisible();
  expect(new URL(page.url()).pathname).toBe(`${SPA_BASE}/certificates`);
});

test("E2E-UI-06: a wrong password shows the inline login error and does not redirect", { tag: "@pr" }, async ({ page, admin }) => {
  const { username } = await freshUser(admin, "ui-wrongpw");
  const paths = trackNavigations(page);
  await page.goto(spa("/login"));
  await expect(page.getByTestId("page-login")).toBeVisible();
  paths.length = 0;

  const refused = page.waitForResponse((r) => r.url().endsWith("/api/v1/session") && r.request().method() === "POST");
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill("not-the-password");
  await page.getByRole("button", { name: /Sign In/ }).click();

  expect((await refused).status()).toBe(401);
  await expect(page.getByTestId("login-error")).toContainText("Invalid credentials");
  await expect(page.getByTestId("page-login")).toBeVisible();
  expect(new URL(page.url()).pathname).toBe(`${SPA_BASE}/login`);
  expect(paths, "no navigation after the refusal").toEqual([]);
});

test("E2E-UI-07: a wrong MFA code at the code step shows the inline error and stays on the code form", { tag: "@pr" }, async ({
  page,
  admin,
}) => {
  const { username, password } = await freshUser(admin, "ui-wrongmfa");
  const { secret } = await enrollMfa(username, password);

  await signIn(page, username, password);
  await expect(page.getByLabel("2FA Code")).toBeVisible();
  const paths = trackNavigations(page);

  const refused = page.waitForResponse((r) => r.url().endsWith("/api/v1/session/mfa") && r.request().method() === "POST");
  await page.getByLabel("2FA Code").fill(await totpWrong(secret));
  await page.getByRole("button", { name: /Confirm/ }).click();

  expect((await refused).status()).toBe(401);
  await expect(page.getByTestId("login-error")).toBeVisible();
  await expect(page.getByLabel("2FA Code")).toBeVisible();
  expect(new URL(page.url()).pathname).toBe(`${SPA_BASE}/login`);
  expect(paths, "no navigation after the refusal").toEqual([]);
});

test("E2E-UI-08: a bogus reset token shows the inline invalid-link error and does not redirect", { tag: "@pr" }, async ({ page }) => {
  const paths = trackNavigations(page);
  const validated = page.waitForResponse((r) => r.url().endsWith("/api/v1/password-reset/validate"));
  await page.goto(spa("/reset-password?token=x"));

  expect((await validated).status()).toBeGreaterThanOrEqual(400);
  const error = page.getByTestId("reset-password-token-error");
  await expect(error).toContainText("This reset link is invalid or has expired");
  expect(new URL(page.url()).pathname).toBe(`${SPA_BASE}/reset-password`);
  expect(page.url(), "the token is stripped from the address bar").not.toContain("token=");
  expect(paths.filter((p) => p.endsWith("/login"))).toEqual([]);
  await expect(page.getByRole("link", { name: "Request a new link" })).toBeVisible();
});

test("E2E-UI-09: a wrong current password on MFA disable shows the inline error and keeps the session", { tag: "@pr" }, async ({
  browser,
  admin,
}) => {
  const { username, password } = await freshUser(admin, "ui-wrongdisable");
  const { secret, recoveryCodes } = await enrollMfa(username, password);

  // A recovery code completes the API sign-in without replaying the TOTP code
  // that enrollment already consumed in this window.
  const jar = await newJar();
  let context: BrowserContext | undefined;
  try {
    expect((await apiLogin(jar, { username, password })).status()).toBe(200);
    const mfa = await apiMutation(jar, "POST", "/api/v1/session/mfa", { code: recoveryCodes[0], codeType: "recovery" });
    expect(mfa.status(), "recovery code sign-in").toBe(200);
    context = await (browser as Browser).newContext({ ignoreHTTPSErrors: true, storageState: await jar.storageState() });
  } finally {
    await jar.dispose();
  }

  try {
    const page = await context.newPage();
    await page.goto(spa("/profile/2fa"));
    await expect(page.getByTestId("mfa-disable")).toBeVisible();
    const paths = trackNavigations(page);

    await page.getByLabel("Current password").fill("not-the-password");
    await page.getByLabel("Authenticator code").fill(await totpNow(secret));
    await page.getByRole("button", { name: "Disable 2FA" }).click();

    await expect(page.getByTestId("mfa-disable-error")).toHaveText("Current password is incorrect.");
    await expect(page.getByTestId("mfa-disable")).toBeVisible();
    expect(new URL(page.url()).pathname).toBe(`${SPA_BASE}/profile/2fa`);
    expect(paths, "no navigation after the refusal").toEqual([]);
  } finally {
    await context.close();
  }
});

test("E2E-UI-10: forgot-password validates the field and shows the same neutral confirmation for a real and an unknown account", { tag: "@pr" }, async ({
  page,
  admin,
}) => {
  const { username } = await freshUser(admin, "ui-forgot");
  await page.goto(spa("/forgot-password"));
  await expect(page.getByTestId("page-forgot-password")).toBeVisible();

  await page.getByRole("button", { name: /Send reset link/ }).click();
  await expect(page.getByText("Email or username is required")).toBeVisible();

  const neutral: string[] = [];
  for (const who of [username, disposableName("no-such-account")]) {
    await page.goto(spa("/forgot-password"));
    await page.getByLabel("Email or username").fill(who);
    await page.getByRole("button", { name: /Send reset link/ }).click();
    const card = page.getByTestId("page-forgot-password");
    await expect(card.getByRole("heading", { name: "Check your email" })).toBeVisible();
    neutral.push((await card.innerText()).trim());
  }
  expect(neutral[0], "no account enumeration through the confirmation copy").toBe(neutral[1]);

  await page.getByRole("link", { name: "Back to sign in" }).click();
  await expect(page.getByTestId("page-login")).toBeVisible();
});

test("E2E-UI-11: reset-password without a token shows the invalid-link error and links to a new request", { tag: "@pr" }, async ({ page }) => {
  await page.goto(spa("/reset-password"));
  await expect(page.getByTestId("reset-password-token-error")).toBeVisible();
  await expect(page.getByLabel("New password")).toHaveCount(0);
  await page.getByRole("link", { name: "Request a new link" }).click();
  await expect(page.getByTestId("page-forgot-password")).toBeVisible();
});
