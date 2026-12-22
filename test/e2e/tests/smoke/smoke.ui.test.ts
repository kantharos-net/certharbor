import { BASE_URL, SPA_BASE } from "../../helpers/env.js";
import { adminCredentials, expect, test } from "../../fixtures/test.js";

// Shell plus a few client-side routes, reached the way a browser does after a
// deploy. data-testid is page-<name> with the names from
// frontend/src/routes/routeList.ts.
const ROUTES: Array<{ path: string; testId: string }> = [
  { path: "/certificates", testId: "page-certificates" },
  { path: "/provisioners", testId: "page-provisioners" },
  { path: "/history", testId: "page-history" },
  { path: "/admin/backup", testId: "page-admin-backup" },
];

test("E2E-SMOKE-06: the SPA shell loads and key routes render after sign in", { tag: "@smoke" }, async ({ page }) => {
  const { username, password } = adminCredentials();

  await page.goto(`${BASE_URL}${SPA_BASE}/login`);
  await expect(page.getByTestId("page-login")).toBeVisible();

  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Password").fill(password);
  await page.getByRole("button", { name: /Sign In/ }).click();
  await expect(page.getByTestId("page-dashboard")).toBeVisible();

  for (const route of ROUTES) {
    await page.goto(`${BASE_URL}${SPA_BASE}${route.path}`);
    await expect(page.getByTestId(route.testId), route.path).toBeVisible();
  }
});
