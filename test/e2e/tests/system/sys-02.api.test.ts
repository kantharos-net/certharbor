import { assertMatchesSpec } from "../../helpers/contract.js";
import { newJar } from "../../helpers/session.js";
import { expect, test } from "../../fixtures/test.js";

// handlers.ExpiringSoonDays, also reported by GET /api/v1/config as expiringSoonDays.
const EXPIRING_SOON_DAYS = 30;

test("E2E-SYS-02: GET /api/v1/status matches the spec for a viewer and is 401 without a session", { tag: "@pr" }, async ({ viewer }) => {
  const res = await viewer.send(() => viewer.ctx.get("/api/v1/status"));
  expect(res.status()).toBe(200);
  const body = (await res.json()) as { total: number; expiringSoon: { name: string; domain: string; days: number }[] };
  assertMatchesSpec("get", "/api/v1/status", 200, body);

  expect(Number.isInteger(body.total), "total is an integer").toBe(true);
  expect(body.total, "total counts active certificates").toBeGreaterThanOrEqual(0);
  expect(Array.isArray(body.expiringSoon), "expiringSoon is a list, never null").toBe(true);
  expect(body.expiringSoon.length, "the expiring subset cannot exceed the active total").toBeLessThanOrEqual(body.total);
  for (const entry of body.expiringSoon) {
    expect(entry.days, `${entry.name} is listed only inside the expiring-soon window`).toBeLessThanOrEqual(EXPIRING_SOON_DAYS);
  }

  const anon = await newJar();
  try {
    const denied = await anon.get("/api/v1/status");
    expect(denied.status(), "no session means 401, not a redirect to login").toBe(401);
    expect(denied.headers()["content-type"] ?? "").toContain("application/problem+json");
  } finally {
    await anon.dispose();
  }
});
