import { psql } from "../../helpers/compose.js";
import { pollUntil } from "../../helpers/poll.js";
import { apiLogin, apiMutation, loginOrThrow, newJar } from "../../helpers/session.js";
import { AuthedContext, expect, test } from "../../fixtures/test.js";

interface TempUser {
  id: number;
  username: string;
  role: string;
  note?: string;
  status: string;
  expiresAt?: string;
  passphrase?: string;
}

function inMinutes(n: number): string {
  return new Date(Date.now() + n * 60_000).toISOString();
}

async function createTemp(admin: AuthedContext, role: string, note: string): Promise<TempUser> {
  const res = await apiMutation(admin.ctx, "POST", "/api/v1/temporary-users", { role, note, expiresAt: inMinutes(2) });
  expect(res.status()).toBe(201);
  return (await res.json()) as TempUser;
}

async function listTemp(admin: AuthedContext): Promise<TempUser[]> {
  const res = await admin.send(() => admin.ctx.get("/api/v1/temporary-users"));
  expect(res.status()).toBe(200);
  return (await res.json()) as TempUser[];
}

test("E2E-AUTH-17: a temporary user is created, listed, usable and deletable", { tag: "@pr" }, async ({ admin }) => {
  const tooSoon = await apiMutation(admin.ctx, "POST", "/api/v1/temporary-users", { role: "viewer", expiresAt: inMinutes(0.5) });
  expect(tooSoon.status(), "an expiry under a minute away is refused").toBe(422);

  const created = await createTemp(admin, "viewer", "auth-17 crud");
  expect(created.status).toBe("active");
  expect(created.role).toBe("viewer");
  expect(created.passphrase, "the credential is returned once").toBeTruthy();

  const listed = (await listTemp(admin)).find((u) => u.id === created.id);
  expect(listed, "the new user is listed").toBeDefined();
  expect(listed?.username).toBe(created.username);
  expect(listed?.note).toBe("auth-17 crud");
  expect(listed?.status).toBe("active");
  expect(listed?.passphrase, "the credential is not listed").toBeUndefined();

  const jar = await newJar();
  try {
    await loginOrThrow(jar, { username: created.username, password: created.passphrase! });
    expect((await jar.get("/api/v1/profile")).status()).toBe(200);

    const del = await apiMutation(admin.ctx, "DELETE", `/api/v1/temporary-users/${created.id}`);
    expect(del.status()).toBe(204);
    expect((await listTemp(admin)).some((u) => u.id === created.id), "gone from the list").toBe(false);
    expect((await jar.get("/api/v1/profile")).status(), "a live session of a deleted user is refused").toBe(401);

    const again = await apiMutation(admin.ctx, "DELETE", `/api/v1/temporary-users/${created.id}`);
    expect(again.status(), "deleting twice is a 404").toBe(404);
  } finally {
    await jar.dispose();
  }
});

test("E2E-AUTH-17: an overdue temporary user is expired by the cleanup job", { tag: "@nightly" }, async ({ admin }) => {
  test.setTimeout(180_000);
  const created = await createTemp(admin, "manager", "auth-17 expiry");
  const creds = { username: created.username, password: created.passphrase! };
  const jar = await newJar();
  try {
    await loginOrThrow(jar, creds);
    expect((await jar.get("/api/v1/profile")).status()).toBe(200);

    await psql(`UPDATE users SET expires_at = NOW() - interval '1 second' WHERE id = ${created.id} AND is_temporary = true`);

    // The ticker in main.go sweeps every 60s, so the first pass after the
    // backdate lands within a minute.
    const swept = await pollUntil(
      "the cleanup job to expire the temporary user",
      async () => (await listTemp(admin)).find((u) => u.id === created.id),
      (u) => u?.status === "expired",
      { timeoutMs: 90_000, intervalMs: 3000 },
    );
    expect(swept?.status).toBe("expired");

    expect((await jar.get("/api/v1/profile")).status(), "the epoch bump revokes the live session").toBe(401);

    const fresh = await newJar();
    try {
      const login = await apiLogin(fresh, creds);
      expect(login.status(), "an expired account cannot log in").toBe(401);
    } finally {
      await fresh.dispose();
    }
  } finally {
    await jar.dispose();
    await apiMutation(admin.ctx, "DELETE", `/api/v1/temporary-users/${created.id}`);
  }
});
