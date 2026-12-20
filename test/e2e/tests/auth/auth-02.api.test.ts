import { psql } from "../../helpers/compose.js";
import { apiLogin, apiMutation, loginOrThrow, newJar } from "../../helpers/session.js";
import { createUser, disposableName, expect, test } from "../../fixtures/test.js";

interface Problem {
  type?: string;
  status?: number;
  detail?: string;
  attemptsLeft?: number;
}

/**
 * These two specs poison the address the harness reaches the backend from, and
 * every later login shares it. They run serially in one describe, and the
 * unblock lives in afterAll so a failed assertion cannot leave the stack
 * locked for the rest of the run.
 */
test.describe.serial("E2E-AUTH-02/03: login lockout", { tag: "@pr" }, () => {
  const username = disposableName("lockout");
  const password = "Auth02-e2e-Pass1!";
  let blockedIp = "";

  test.beforeAll(async ({ admin }) => {
    await createUser(admin, username, password, "viewer");
  });

  test.afterAll(async ({ admin }) => {
    // The address is read back from the rows the attempts wrote: the backend
    // sees nginx, not the harness, so the harness cannot know it by itself.
    const ip = blockedIp || (await psql(`SELECT ip FROM auth_log WHERE username = '${username}' ORDER BY id DESC LIMIT 1`));
    if (ip) {
      await apiMutation(admin.ctx, "DELETE", `/api/v1/security/ip-blocks/${encodeURIComponent(ip)}`);
    }
  });

  test("E2E-AUTH-02: failed logins count down and then lock out", async ({ admin }) => {
    const jar = await newJar();
    try {
      for (const left of [4, 3, 2, 1]) {
        const res = await apiLogin(jar, { username, password: "wrong-password" });
        expect(res.status(), `attempt with ${left} remaining`).toBe(401);
        expect(((await res.json()) as Problem).detail).toBe(`Invalid credentials. Attempts remaining: ${left}`);
      }

      const fifth = await apiLogin(jar, { username, password: "wrong-password" });
      expect(fifth.status(), "the attempt that spends the last allowance is already refused").toBe(429);
      const problem = (await fifth.json()) as Problem;
      expect(problem.type).toBe("https://certharbor/errors/rate-limit");
      expect(problem.attemptsLeft).toBe(0);
      expect(problem.detail).toBe("Too many attempts. Please wait 5 minutes.");
      const retryAfter = Number(fifth.headers()["retry-after"]);
      expect(retryAfter, "Retry-After counts down the five minute window").toBeGreaterThan(0);
      expect(retryAfter).toBeLessThanOrEqual(300);

      const events = await admin.send(() => admin.ctx.get(`/api/v1/security/events?q=${username}&outcome=failure`));
      expect(events.status()).toBe(200);
      const body = (await events.json()) as { items: { username: string; ip: string; success: boolean; reason: string }[] };
      const mine = body.items.filter((e) => e.username === username);
      expect(mine, "five denied rows for this user").toHaveLength(5);
      expect(mine.every((e) => !e.success && e.ip !== "")).toBe(true);
      blockedIp = mine[0]!.ip;
      expect(mine.map((e) => e.reason)).toContain("Wrong password (0 attempts remaining)");
    } finally {
      await jar.dispose();
    }
  });

  test("E2E-AUTH-03: a correct password is refused while blocked, and unblocking restores login", async ({ admin }) => {
    expect(blockedIp, "E2E-AUTH-02 recorded the blocked address").not.toBe("");
    const jar = await newJar();
    try {
      const before = await psql(`SELECT count(*) FROM auth_log WHERE username = '${username}'`);
      const refused = await apiLogin(jar, { username, password });
      expect(refused.status(), "the correct password cannot pass a blocked address").toBe(429);
      expect(((await refused.json()) as Problem).type).toBe("https://certharbor/errors/rate-limit");
      expect(Number(refused.headers()["retry-after"])).toBeGreaterThan(0);
      expect(
        await psql(`SELECT count(*) FROM auth_log WHERE username = '${username}'`),
        "a blocked attempt writes no auth_log row",
      ).toBe(before);
      expect((await jar.get("/api/v1/profile")).status(), "no session was established").toBe(401);

      const unblock = await apiMutation(admin.ctx, "DELETE", `/api/v1/security/ip-blocks/${encodeURIComponent(blockedIp)}`);
      expect(unblock.status()).toBe(204);

      await loginOrThrow(jar, { username, password });
      expect((await jar.get("/api/v1/profile")).status()).toBe(200);

      // The security feed's q filter matches username or IP only, never the reason.
      expect(
        await psql(`SELECT count(*) FROM auth_log WHERE reason LIKE '%ip.unblock target=${blockedIp}'`),
        "the unblock is audited",
      ).toBe("1");
    } finally {
      await jar.dispose();
    }
  });
});
