import { Page } from "@playwright/test";
import { BASE_URL } from "./env.js";
import { Credentials } from "./session.js";
import { expect } from "../fixtures/test.js";

/** Signs in through the login form and waits for the dashboard. */
export async function signInViaUi(page: Page, creds: Credentials): Promise<void> {
  await page.goto(`${BASE_URL}/login`);
  await page.getByLabel("Username").fill(creds.username);
  await page.getByLabel("Password").fill(creds.password);
  await page.getByRole("button", { name: /Sign In/ }).click();
  await expect(page.getByTestId("page-dashboard")).toBeVisible();
}
