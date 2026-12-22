import { Browser, BrowserContext, Page } from "@playwright/test";
import { BASE_URL, SPA_BASE } from "../../helpers/env.js";
import { psql } from "../../helpers/compose.js";
import { AuthedContext, expect, test } from "../../fixtures/test.js";

// Page behavior for the dashboard, history, provisioners and the read-only half
// of the profile page, against the real stack. Every figure the page shows is
// compared with the API's own answer to the same session, so a page that
// renders stale or invented numbers fails. Profile edits, preferences and the
// password change belong to the live-admin spec; they are not exercised here.
// Error states stub exactly one API response in the browser with a 500; the
// stack behind it stays real.

const contexts = {} as Record<"admin" | "viewer", BrowserContext>;

function spa(p: string): string {
  return `${BASE_URL}${SPA_BASE}${p}`;
}

async function fromFixture(browser: Browser, fixture: AuthedContext): Promise<BrowserContext> {
  return browser.newContext({ ignoreHTTPSErrors: true, storageState: await fixture.ctx.storageState() });
}

test.beforeAll(async ({ browser, admin, viewer }) => {
  contexts.admin = await fromFixture(browser, admin);
  contexts.viewer = await fromFixture(browser, viewer);
});

test.afterAll(async () => {
  for (const c of Object.values(contexts)) await c.close();
});

async function apiJson<T>(who: AuthedContext, path: string): Promise<T> {
  const res = await who.send(() => who.ctx.get(`${BASE_URL}${path}`));
  expect(res.status(), `GET ${path}`).toBe(200);
  return (await res.json()) as T;
}

interface DashboardBody {
  certificates: { total: number; expiringSoon: number; byStatus: Record<string, number> };
  ca: { reachable: boolean; subject: string };
}
interface ProfileBody {
  username: string;
  displayName?: string;
  email?: string;
  theme: string;
}
interface HistoryPageBody {
  items: Array<{ certName: string; action: string; domain: string; username: string }> | null;
  total: number;
  totalPages: number;
}

const PROBLEM_500 = {
  type: "about:blank",
  title: "Internal Server Error",
  status: 500,
  detail: "stubbed by the browser test",
};

/** Answers every call to `suffix` with a 500 problem+json until the returned function is called. */
async function stub500(page: Page, suffix: RegExp): Promise<() => Promise<void>> {
  const handler = (route: import("@playwright/test").Route) =>
    route.fulfill({ status: 500, contentType: "application/problem+json", body: JSON.stringify(PROBLEM_500) });
  await page.route(suffix, handler);
  return () => page.unroute(suffix, handler);
}

test.describe.serial("dashboard, history, provisioners and profile pages", { tag: "@pr" }, () => {
  test("E2E-UI-10: the dashboard widgets show the figures GET /api/v1/dashboard returns", async ({ admin }) => {
    const api = await apiJson<DashboardBody>(admin, "/api/v1/dashboard");
    const page = await contexts.admin.newPage();
    try {
      await page.goto(spa("/"));
      await expect(page.getByTestId("page-dashboard")).toBeVisible();
      await expect(page.getByRole("heading", { level: 1 })).toHaveText(`Welcome, ${admin.creds.username}`);

      const certs = page.getByTestId("dashboard-certificates");
      await expect(certs).toBeVisible();
      const stat = (label: string) => certs.locator(".stat-row", { hasText: label }).locator(".stat-value");
      await expect(stat("total")).toHaveText(String(api.certificates.total));
      await expect(stat("expiring soon")).toHaveText(String(api.certificates.expiringSoon));
      await expect(certs.locator(".badge.ok")).toHaveText(`${api.certificates.byStatus.ok ?? 0} ok`);
      await expect(certs.locator(".badge.warn")).toHaveText(`${api.certificates.byStatus.warning ?? 0} warning`);
      await expect(certs.locator(".badge.danger")).toHaveText(`${api.certificates.byStatus.expired ?? 0} expired`);

      const ca = page.getByTestId("dashboard-ca");
      await expect(ca.locator(".badge")).toHaveText(api.ca.reachable ? "reachable" : "unreachable");
      await expect(ca).toContainText(api.ca.subject);
    } finally {
      await page.close();
    }
  });

  test("E2E-UI-11: the profile page shows the stored account details and theme, read only", async ({ viewer }) => {
    const api = await apiJson<ProfileBody>(viewer, "/api/v1/profile");
    const page = await contexts.viewer.newPage();
    try {
      await page.goto(spa("/profile"));
      await expect(page.getByTestId("page-profile")).toBeVisible();
      await expect(page.getByRole("heading", { level: 1 })).toHaveText("Profile");
      await expect(page.getByLabel("Display name")).toHaveValue(api.displayName ?? "");
      await expect(page.getByLabel("Email")).toHaveValue(api.email ?? "");
      const dark = page.getByLabel("Dark theme");
      if (api.theme === "dark") await expect(dark).toBeChecked();
      else await expect(dark).not.toBeChecked();
      await expect(page.getByTestId("profile-details-form")).toBeVisible();
      await expect(page.getByTestId("change-password-form")).toBeVisible();
    } finally {
      await page.close();
    }
  });

  test("E2E-UI-12: the history table matches GET /api/v1/history and its filters narrow it", async ({ admin }) => {
    const tag = Date.now().toString(36);
    const cert = `e2e-ui-hist-${tag}`;
    await psql(
      `INSERT INTO cert_history (action, cert_name, domain, details, username, role)
       VALUES ('revoke', '${cert}', 'ui-hist.e2e.invalid', 'ui seed', 'e2e-ui-seed', 'admin')`,
    );
    const first = await apiJson<HistoryPageBody>(admin, "/api/v1/history?page=1&pageSize=25");
    const page = await contexts.admin.newPage();
    try {
      await page.goto(spa("/history"));
      await expect(page.getByTestId("page-history")).toBeVisible();
      const rows = page.locator("tbody tr");
      await expect(rows).toHaveCount(first.items?.length ?? 0);
      const top = first.items?.[0];
      expect(top, "the history has at least the seeded row").toBeTruthy();
      await expect(rows.first().locator("td[data-label='Certificate']")).toHaveText(top?.certName ?? "");
      await expect(rows.first().locator("td[data-label='User']")).toHaveText(top?.username ?? "");
      if (first.totalPages > 1) {
        await expect(page.getByText(`Page 1 of ${first.totalPages}`)).toBeVisible();
        await expect(page.getByRole("button", { name: "Previous" })).toBeDisabled();
        await expect(page.getByRole("button", { name: "Next" })).toBeEnabled();
      }

      // The certificate filter is an exact name match and narrows to the seeded row.
      await page.getByLabel("Certificate").fill(cert);
      await expect(rows).toHaveCount(1);
      await expect(rows.first()).toContainText(cert);
      await expect(rows.first().locator(".badge")).toHaveText("revoke");

      // The action filter is a toggle: a non-matching action empties the table, the matching one restores it.
      const group = page.getByRole("group", { name: "Action filter" });
      await group.getByRole("button", { name: "issue", exact: true }).click();
      await expect(group.getByRole("button", { name: "issue", exact: true })).toHaveAttribute("aria-pressed", "true");
      await expect(page.getByTestId("empty-state")).toBeVisible();
      await group.getByRole("button", { name: "issue", exact: true }).click();
      await group.getByRole("button", { name: "revoke", exact: true }).click();
      await expect(rows).toHaveCount(1);
      await group.getByRole("button", { name: "Reset" }).click();
      await expect(group.getByRole("button", { name: "issue", exact: true })).toHaveAttribute("aria-pressed", "false");
      await expect(rows).toHaveCount(1);
    } finally {
      await page.close();
    }
  });

  test("E2E-UI-13: the provisioners table lists what GET /api/v1/provisioners returns", async ({ viewer }) => {
    const api = await apiJson<Array<{ name: string; type: string }> | null>(viewer, "/api/v1/provisioners");
    expect(api?.length ?? 0, "the CA has provisioners").toBeGreaterThan(0);
    const page = await contexts.viewer.newPage();
    try {
      await page.goto(spa("/provisioners"));
      await expect(page.getByTestId("page-provisioners")).toBeVisible();
      const rows = page.locator("tbody tr");
      await expect(rows).toHaveCount(api!.length);
      for (const prov of api!) {
        const row = rows.filter({ has: page.locator("td[data-label='Name']", { hasText: prov.name }) });
        await expect(row.locator("td[data-label='Type']").first()).toHaveText(prov.type);
      }
    } finally {
      await page.close();
    }
  });

  test("E2E-UI-14: empty results render the empty state, not a blank table", async () => {
    const page = await contexts.admin.newPage();
    try {
      await page.goto(spa("/history"));
      await expect(page.getByTestId("page-history")).toBeVisible();
      await page.getByLabel("Certificate").fill(`no-such-cert-${Date.now().toString(36)}`);
      await expect(page.getByTestId("empty-state")).toContainText("No records");
      await expect(page.locator("table")).toHaveCount(0);
    } finally {
      await page.close();
    }

    // A CA that lists no provisioners is an empty array from the API; the page says so.
    const prov = await contexts.viewer.newPage();
    try {
      await prov.route(/\/api\/v1\/provisioners$/, (route) =>
        route.fulfill({ status: 200, contentType: "application/json", body: "[]" }),
      );
      await prov.goto(spa("/provisioners"));
      await expect(prov.getByTestId("page-provisioners")).toContainText("No provisioners or CA is unavailable");
      await expect(prov.locator("table")).toHaveCount(0);
    } finally {
      await prov.close();
    }
  });

  const failing: Array<{ name: string; path: string; api: RegExp; testid: string; who: "admin" | "viewer" }> = [
    { name: "dashboard", path: "/", api: /\/api\/v1\/dashboard$/, testid: "page-dashboard", who: "viewer" },
    { name: "history", path: "/history", api: /\/api\/v1\/history(\?.*)?$/, testid: "page-history", who: "admin" },
    { name: "provisioners", path: "/provisioners", api: /\/api\/v1\/provisioners$/, testid: "page-provisioners", who: "viewer" },
    { name: "profile", path: "/profile", api: /\/api\/v1\/profile$/, testid: "page-profile", who: "viewer" },
  ];

  for (const [i, f] of failing.entries()) {
    test(`E2E-UI-${15 + i}: a 500 from the ${f.name} API renders the error state and Try again recovers`, async () => {
      // The query client retries a 5xx twice with backoff before surfacing it.
      test.setTimeout(60_000);
      const page = await contexts[f.who].newPage();
      try {
        const unstub = await stub500(page, f.api);
        await page.goto(spa(f.path));
        await expect(page.getByTestId(f.testid)).toBeVisible();
        const error = page.getByTestId("error-state");
        await expect(error).toBeVisible({ timeout: 30_000 });
        await expect(error).toContainText("Something went wrong");
        await expect(page.locator("table")).toHaveCount(0);

        await unstub();
        await error.getByRole("button", { name: "Try again" }).click();
        await expect(page.getByTestId("error-state")).toHaveCount(0);
        await expect(page.getByTestId(f.testid)).toBeVisible();
      } finally {
        await page.close();
      }
    });
  }
});
