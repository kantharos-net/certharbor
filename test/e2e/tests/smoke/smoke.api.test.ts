import { BACKEND_URL } from "../../helpers/env.js";
import { apiMutation, csrfToken, newJar } from "../../helpers/session.js";
import { createUser, disposableName, expect, test } from "../../fixtures/test.js";

// The deploy-verification tier (docs/testing.md, Smoke tier). Every resource
// carries the smoke- prefix so a run against a fresh deploy leaves nothing
// that looks like real data. None of these specs stops a container.

// E2E-HLTH-01 is not tagged @smoke: it stops step-ca and postgres, which no
// smoke spec may do. This is its non-destructive counterpart.
test("E2E-SMOKE-01: /health answers through nginx and straight from the backend", { tag: "@smoke" }, async () => {
  for (const base of [undefined, BACKEND_URL]) {
    const anon = await newJar(base);
    try {
      const res = await anon.get("/health");
      expect(res.status(), `GET /health via ${base ?? "nginx"}`).toBe(200);
      expect((await res.text()).trim()).toBe('{"status":"ok"}');
    } finally {
      await anon.dispose();
    }
  }
});

test("E2E-SMOKE-02: step-ca issues a certificate through the API", { tag: "@smoke" }, async ({ admin }) => {
  test.setTimeout(120_000);
  const name = disposableName("smoke-issue");
  const created = await admin.send(() =>
    apiMutation(admin.ctx, "POST", "/api/v1/certificates", {
      name,
      domain: `${name}.example.com`,
      template: "server",
      keyType: "EC:P-256",
      duration: "720h",
    }),
  );
  expect(created.status(), await created.text()).toBe(201);
  const cert = (await created.json()) as { id: number; name: string };
  expect(cert.name).toBe(name);

  const pem = await admin.send(() => admin.ctx.get(`/api/v1/certificates/${cert.id}/certificate`));
  expect(pem.status()).toBe(200);
  expect(await pem.text()).toContain("BEGIN CERTIFICATE");

  const revoked = await admin.send(() => apiMutation(admin.ctx, "POST", `/api/v1/certificates/${cert.id}/revoke`));
  expect(revoked.status(), "the smoke certificate is revoked again").toBe(200);
});

test("E2E-SMOKE-03: a backup can be created", { tag: "@smoke" }, async ({ admin }) => {
  test.setTimeout(120_000);
  const created = await admin.send(() => apiMutation(admin.ctx, "POST", "/api/v1/admin/backups"));
  expect(created.status(), await created.text()).toBe(201);
  const backup = (await created.json()) as { id: string; sizeBytes: number };
  expect(backup.id).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(backup.sizeBytes).toBeGreaterThan(0);
});

test("E2E-SMOKE-04: a mutation needs the CSRF token and succeeds with it", { tag: "@smoke" }, async ({ admin }) => {
  const username = disposableName("smoke-csrf");
  const password = "Smoke-e2e-Pass1!";
  await createUser(admin, username, password, "viewer");

  const jar = await newJar();
  try {
    expect((await jar.get("/api/v1/session")).status()).toBe(200);
    const token = await csrfToken(jar);
    const signIn = await jar.post("/api/v1/session", { data: { username, password }, headers: { "X-CSRF-Token": token } });
    expect(signIn.status()).toBe(200);

    const rejected = await jar.fetch("/api/v1/profile/preferences", { method: "PATCH", data: { theme: "dark" } });
    expect(rejected.status(), "no token").toBe(403);
    expect(rejected.headers()["content-type"] ?? "").toContain("application/problem+json");
    expect(((await rejected.json()) as { type: string }).type).toMatch(/\/csrf$/);

    const accepted = await apiMutation(jar, "PATCH", "/api/v1/profile/preferences", { theme: "dark" });
    expect(accepted.status(), "valid token").toBe(200);
  } finally {
    await jar.dispose();
  }
});

test("E2E-SMOKE-05: nginx sends its security headers on the SPA and the API", { tag: "@smoke" }, async () => {
  const anon = await newJar();
  try {
    const doc = await anon.get("/");
    expect(doc.status()).toBe(200);
    const h = doc.headers();
    expect(h["content-security-policy"]).toContain("default-src 'self'");
    expect(h["content-security-policy"]).toContain("frame-ancestors 'none'");
    expect(h["x-frame-options"]).toBe("DENY");
    expect(h["x-content-type-options"]).toBe("nosniff");
    expect(h["referrer-policy"]).toBe("strict-origin-when-cross-origin");

    const api = await anon.get("/api/v1/session");
    expect(api.status()).toBe(200);
    expect(api.headers()["x-content-type-options"], "one value, the backend's copy is hidden").toBe("nosniff");
  } finally {
    await anon.dispose();
  }
});
