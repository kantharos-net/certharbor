import * as fs from "node:fs";
import * as path from "node:path";
import { Browser, BrowserContext, Page, TestInfo } from "@playwright/test";
import { BASE_URL, REPO_ROOT, SPA_BASE } from "../../helpers/env.js";
import { routeList, RouteRole, SpaRoute } from "../../helpers/routeList.js";
import { AuthedContext, expect, test } from "../../fixtures/test.js";

// Every SPA route under every role, through the origin. Each role signs in
// once: the API session the fixtures already hold is handed to a browser
// context, so this file spends no login against the 5 per 5 minutes limit.

const ROLES: RouteRole[] = ["viewer", "manager", "admin"];
const LEVEL: Record<RouteRole, number> = { viewer: 1, manager: 2, admin: 3 };

function spa(p: string): string {
  return `${BASE_URL}${SPA_BASE}${p}`;
}

function allowed(role: RouteRole, route: SpaRoute): boolean {
  return LEVEL[role] >= LEVEL[route.requiredRole ?? "viewer"];
}

// Known finding: these pages are wider than a 390px viewport (measured 482 to
// 750px). The test is not app code to fix here; E2E-UI-03 asserts they still
// overflow, so fixing the layout fails the test until the entry is removed.
const MOBILE_OVERFLOW = new Set(["/certificates", "/certificates/1", "/issue", "/acme/issue"]);

const contexts = {} as Record<RouteRole | "anonymous", BrowserContext>;

async function fromFixture(browser: Browser, fixture: AuthedContext): Promise<BrowserContext> {
  return browser.newContext({ ignoreHTTPSErrors: true, storageState: await fixture.ctx.storageState() });
}

test.beforeAll(async ({ browser, admin, manager, viewer }) => {
  contexts.admin = await fromFixture(browser, admin);
  contexts.manager = await fromFixture(browser, manager);
  contexts.viewer = await fromFixture(browser, viewer);
  contexts.anonymous = await browser.newContext({ ignoreHTTPSErrors: true });
});

test.afterAll(async () => {
  for (const c of Object.values(contexts)) await c.close();
});

interface Watched {
  page: Page;
  problems: string[];
}

/** A page that records failed same-origin assets, page errors and console errors from the moment it opens. */
async function watchedPage(context: BrowserContext): Promise<Watched> {
  const page = await context.newPage();
  const problems: string[] = [];
  page.on("pageerror", (err) => problems.push(`pageerror: ${err.message}`));
  page.on("console", (msg) => {
    // The browser words a failed fetch as a console error; failed assets are
    // judged from the response below, and an API 4xx is the page's own concern.
    if (msg.type() === "error" && !/Failed to load resource/i.test(msg.text())) problems.push(`console: ${msg.text()}`);
  });
  page.on("response", (res) => {
    const url = new URL(res.url());
    if (url.origin !== new URL(BASE_URL).origin || res.status() < 400) return;
    const type = res.request().resourceType();
    if (type === "script" || type === "stylesheet" || type === "font" || url.pathname.startsWith("/assets/")) {
      problems.push(`asset ${res.status()}: ${url.pathname}`);
    }
  });
  return { page, problems };
}

async function attachOnProblems(w: Watched, label: string, info: TestInfo): Promise<void> {
  if (w.problems.length === 0) return;
  await info.attach(`${label.replace(/\W+/g, "_")}.png`, { body: await w.page.screenshot(), contentType: "image/png" });
}

test.describe.serial("every route under every role", { tag: "@pr" }, () => {
  test("E2E-UI-01: each route renders its page, or Access denied, for viewer, manager and admin; anonymous lands on login", async ({}, info) => {
    test.setTimeout(10 * 60_000);
    const routes = routeList();
    for (const role of ROLES) {
      for (const route of routes.filter((r) => r.layout !== "auth")) {
        const label = `${role} ${route.smokePath}`;
        const w = await watchedPage(contexts[role]);
        try {
          await w.page.goto(spa(route.smokePath));
          const testid = w.page.getByTestId(`page-${route.name}`);
          if (allowed(role, route)) {
            await expect.soft(testid, `${label} renders page-${route.name}`).toBeVisible();
            await expect.soft(w.page.getByTestId("error-state"), `${label} shows no error`).toHaveCount(0);
          } else {
            await expect.soft(w.page.getByTestId("error-state"), `${label} is refused`).toBeVisible();
            await expect.soft(w.page.getByText("Access denied"), `${label} says Access denied`).toBeVisible();
            await expect.soft(testid, `${label} never mounts the page`).toHaveCount(0);
          }
          expect.soft(w.problems, `${label} loads cleanly`).toEqual([]);
          await attachOnProblems(w, label, info);
        } finally {
          await w.page.close();
        }
      }
    }

    for (const route of routes) {
      const label = `anonymous ${route.smokePath}`;
      const page = await contexts.anonymous.newPage();
      try {
        await page.goto(spa(route.smokePath));
        if (route.layout === "auth") {
          await expect.soft(page.getByTestId(`page-${route.name}`), `${label} renders`).toBeVisible();
        } else {
          await expect.soft(page.getByTestId("page-login"), `${label} lands on login`).toBeVisible();
          expect.soft(new URL(page.url()).pathname, label).toBe(`${SPA_BASE}/login`);
        }
      } finally {
        await page.close();
      }
    }
  });

  test("E2E-UI-02: an unknown path renders NotFound and /dashboard renders the dashboard", async () => {
    const page = await contexts.admin.newPage();
    try {
      await page.goto(spa("/no-such-page"));
      await expect(page.getByTestId("page-not-found")).toBeVisible();
      await expect(page.getByText("Page not found")).toBeVisible();
      await expect(page.getByTestId("page-dashboard")).toHaveCount(0);
      await page.getByRole("link", { name: "Back to the dashboard" }).click();
      await expect(page.getByTestId("page-dashboard")).toBeVisible();
      expect(new URL(page.url()).pathname).toBe(`${SPA_BASE}/`);

      await page.goto(spa("/dashboard"));
      await expect(page.getByTestId("page-dashboard")).toBeVisible();
      expect(new URL(page.url()).pathname).toBe(`${SPA_BASE}/dashboard`);

      // The same catch-all answers a deep unknown path, and a role-less visit
      // gets the login page rather than a 404 for it.
      await page.goto(spa("/certificates/1/no-such-child"));
      await expect(page.getByTestId("page-not-found")).toBeVisible();
    } finally {
      await page.close();
    }

    const anon = await contexts.anonymous.newPage();
    try {
      await anon.goto(spa("/no-such-page"));
      await expect(anon.getByTestId("page-login")).toBeVisible();
    } finally {
      await anon.close();
    }
  });

  test("E2E-UI-03: every route loads its stylesheet, fits 1280 and 390 widths, fetches no failed asset and shows its heading", async ({}, info) => {
    test.setTimeout(10 * 60_000);
    const widths = [
      { width: 1280, height: 800 },
      { width: 390, height: 844 },
    ];
    for (const route of routeList()) {
      const context = route.layout === "auth" ? contexts.anonymous : contexts.admin;
      for (const viewport of widths) {
        const label = `${route.smokePath} at ${viewport.width}`;
        const w = await watchedPage(context);
        try {
          await w.page.setViewportSize(viewport);
          await w.page.goto(spa(route.smokePath));
          const root = w.page.getByTestId(`page-${route.name}`);
          await expect.soft(root, `${label} renders`).toBeVisible();
          // Skeletons and fetches settle before the geometry is read.
          await w.page.waitForLoadState("networkidle");

          const heading = root.locator("h1").first();
          if (route.layout === "auth") {
            await expect.soft(root.locator("xpath=ancestor::*[contains(@class,'auth-shell')]").locator("h1").first(), `${label} brand heading`).toBeVisible();
          } else {
            await expect.soft(heading, `${label} has an h1`).toBeVisible();
            const text = ((await heading.textContent()) ?? "").trim();
            expect.soft(text.length, `${label} h1 is not empty`).toBeGreaterThan(0);
            // Built pages word their own heading; the route title is exact only on a placeholder.
            if (((await root.textContent()) ?? "").includes("This page has not been built.")) {
              expect.soft(text, `${label} placeholder h1 is the route title`).toBe(route.title);
            }
          }

          const style = await w.page.evaluate(() => {
            const pick = (sel: string) => {
              const el = document.querySelector(sel);
              return el ? getComputedStyle(el) : null;
            };
            return {
              sheets: document.styleSheets.length,
              authPosition: pick(".auth-shell")?.position ?? null,
              sidebarDisplay: pick(".sidebar")?.display ?? null,
              adminDisplay: pick(".admin-shell")?.display ?? null,
              scrollWidth: document.documentElement.scrollWidth,
              innerWidth: window.innerWidth,
            };
          });
          expect.soft(style.sheets, `${label} loaded a stylesheet`).toBeGreaterThan(0);
          if (route.layout === "auth") expect.soft(style.authPosition, `${label} .auth-shell is styled`).toBe("fixed");
          // The admin shell stacks (display block) under its mobile breakpoint.
          if (route.layout === "admin" && viewport.width === 1280) {
            expect.soft(style.adminDisplay, `${label} .admin-shell is styled`).toBe("flex");
          }
          if (route.layout === "app" && viewport.width === 1280) {
            expect.soft(style.sidebarDisplay, `${label} .sidebar is styled`).toBe("flex");
          }
          const overflows = style.scrollWidth > style.innerWidth;
          if (viewport.width === 390 && MOBILE_OVERFLOW.has(route.smokePath)) {
            expect.soft(overflows, `${label} no longer overflows: remove it from MOBILE_OVERFLOW`).toBe(true);
          } else {
            expect.soft(style.scrollWidth, `${label} has no horizontal overflow`).toBeLessThanOrEqual(style.innerWidth);
          }
          expect.soft(w.problems, `${label} loads cleanly`).toEqual([]);
          await attachOnProblems(w, label, info);
        } finally {
          await w.page.close();
        }
      }
    }
  });

  test("E2E-UI-04: sidebar and admin links per role lead to their page, show active, and hidden links are absent", async () => {
    test.setTimeout(5 * 60_000);
    const routes = routeList();
    const nameFor = (to: string) => routes.find((r) => r.path === to)?.name;
    const nav = readNavigation();

    const probe = await contexts.admin.request.get(`${BASE_URL}/api/v1/config`);
    expect(probe.status()).toBe(200);
    const acmeEnabled = ((await probe.json()) as { acmeEnabled?: boolean }).acmeEnabled === true;

    for (const role of ROLES) {
      const page = await contexts[role].newPage();
      try {
        await page.goto(spa("/"));
        await expect(page.getByTestId("page-dashboard")).toBeVisible();
        const sidebar = page.locator("aside.sidebar");
        await expect(sidebar.locator("nav.nav a").first()).toBeAttached();

        const visible = nav.app.filter((i) => LEVEL[role] >= LEVEL[i.role] && (!i.feature || acmeEnabled));
        const hidden = nav.app.filter((i) => !visible.includes(i));
        for (const item of hidden) {
          await expect(sidebar.locator(`a[href="${item.to}"]`), `${role} has no ${item.label} link`).toHaveCount(0);
        }

        for (const item of visible) {
          const link = sidebar.locator(`a[href="${item.to}"]`);
          await expect(link, `${role} has ${item.label}`).toHaveCount(1);
          if (!(await link.isVisible())) {
            // Grouped links sit in a collapsed group until its toggle opens it.
            await sidebar.locator(".nav-group-toggle", { has: page.locator(`xpath=following-sibling::*//a[@href="${item.to}"]`) }).click();
          }
          await link.click();
          const name = nameFor(item.to);
          expect(name, `${item.to} is a known route`).toBeTruthy();
          await expect(page.getByTestId(`page-${name}`), `${role} ${item.label} opens page-${name}`).toBeVisible();
          expect(new URL(page.url()).pathname).toBe(`${SPA_BASE}${item.to}`);
          if (item.to.startsWith("/admin")) {
            // The admin panel swaps the application sidebar for its own layout.
            await page.goto(spa("/"));
            await expect(page.getByTestId("page-dashboard")).toBeVisible();
            continue;
          }
          await expect(sidebar.locator(`a[href="${item.to}"]`), `${role} ${item.label} is active`).toHaveClass(/\bactive\b/);
        }
      } finally {
        await page.close();
      }
    }

    // The admin layout has its own navigation, reachable by admin only.
    const page = await contexts.admin.newPage();
    try {
      await page.goto(spa("/admin"));
      await expect(page.getByTestId("page-admin")).toBeVisible();
      const side = page.locator("nav.admin-nav");
      for (const item of nav.admin) {
        const link = side.locator(`a[href="${item.to}"]`);
        await expect(link, `admin has ${item.label}`).toHaveCount(1);
        await link.click();
        const name = nameFor(item.to);
        await expect(page.getByTestId(`page-${name}`), `${item.label} opens page-${name}`).toBeVisible();
        expect(new URL(page.url()).pathname).toBe(`${SPA_BASE}${item.to}`);
        await expect(side.locator(`a[href="${item.to}"]`), `${item.label} is active`).toHaveClass(/\bactive\b/);
      }
      await page.locator("aside.admin-side .admin-side-footer").getByRole("link", { name: "Back to Application" }).click();
      await expect(page.getByTestId("page-dashboard")).toBeVisible();
    } finally {
      await page.close();
    }
  });
});

interface NavItem {
  label: string;
  to: string;
  role: RouteRole;
  feature?: string;
}

/** frontend/src/navigation.ts, read as text for the same reason routeList.ts is. */
function readNavigation(): { app: NavItem[]; admin: NavItem[] } {
  const src = fs.readFileSync(path.join(REPO_ROOT, "frontend", "src", "navigation.ts"), "utf8");
  const split = src.indexOf("export const adminNavigation");
  expect(split, "navigation.ts declares adminNavigation").toBeGreaterThan(0);
  const items = (text: string): NavItem[] =>
    [...text.matchAll(/\{\s*label:\s*(?:'([^']*)'|"([^"]*)"),\s*to:\s*'([^']+)',\s*requiredRole:\s*'(\w+)'(?:,\s*feature:\s*'(\w+)')?/g)].map((m) => ({
      label: m[1] ?? m[2] ?? "",
      to: m[3] ?? "",
      role: m[4] as RouteRole,
      feature: m[5],
    }));
  const app = items(src.slice(0, split));
  const admin = items(src.slice(split));
  expect(app.length, "app navigation parsed").toBeGreaterThan(8);
  expect(admin.length, "admin navigation parsed").toBeGreaterThan(8);
  return { app, admin };
}
