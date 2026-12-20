import { FLAGS } from "../../helpers/env.js";
import {
  MAIL_SMTP_HOST,
  MAIL_SMTP_PORT,
  purgeMailbox,
  readMessage,
  resetTokenFrom,
  waitForMessages,
  listMessages,
} from "../../helpers/mail.js";
import { apiLogin, apiMutation, loginOrThrow, newJar } from "../../helpers/session.js";
import { createUser, disposableName, expect, test } from "../../fixtures/test.js";

const TOKEN_INVALID = /\/password-reset-token-invalid$/;

// Public operations: a fresh jar still needs the session-bound CSRF pair.
async function publicJar() {
  const jar = await newJar();
  expect((await jar.get("/api/v1/session")).status()).toBe(200);
  return jar;
}

test.describe("E2E-AUTH-09: password reset through the mail catcher", { tag: "@pr" }, () => {
  test.describe.configure({ mode: "serial" });
  test.skip(!FLAGS.mail, "E2E_MAIL_ENABLED is unset: no mail catcher on the network");

  test("E2E-AUTH-09: request, validate, confirm and revoke old sessions", async ({ admin }) => {
    const username = disposableName("auth09");
    const email = `${username}@example.com`;
    const oldPassword = "Auth09-e2e-Old1!";
    const newPassword = "Auth09-e2e-New1!";

    const before = (await (await admin.ctx.get("/api/v1/admin/notifications")).json()) as { smtpEnabled: boolean };
    const configured = await apiMutation(admin.ctx, "PATCH", "/api/v1/admin/notifications", {
      smtpEnabled: true,
      smtpHost: MAIL_SMTP_HOST,
      smtpPort: MAIL_SMTP_PORT,
      smtpSecurity: "none",
      smtpFrom: "certharbor@example.com",
    });
    expect(configured.status(), "SMTP points at the mail catcher").toBe(200);

    try {
      await createUser(admin, username, oldPassword, "viewer");
      const session = await newJar();
      const anon = await publicJar();
      try {
        await loginOrThrow(session, { username, password: oldPassword });
        const profile = await apiMutation(session, "PATCH", "/api/v1/profile", { email });
        expect(profile.status()).toBe(200);

        // An unknown account gets the identical answer and sends nothing.
        await purgeMailbox();
        const unknown = await apiMutation(anon, "POST", "/api/v1/password-reset/requests", { email: `nobody-${username}@example.com` });
        expect(unknown.status(), "no enumeration: unknown account answers 202").toBe(202);
        expect(await listMessages(), "no mail for an unknown account").toHaveLength(0);

        await purgeMailbox();
        const requested = await apiMutation(anon, "POST", "/api/v1/password-reset/requests", { email });
        expect(requested.status()).toBe(202);
        const messages = await waitForMessages(1);
        expect(messages, "exactly one message arrives").toHaveLength(1);
        expect(messages[0]?.To.map((t) => t.Address)).toEqual([email]);
        const token = resetTokenFrom((await readMessage(messages[0]!.ID)).Text);
        expect(token, "the mail carries a reset link").toBeTruthy();

        // Validate is read-only: a link scanner must not burn the token.
        for (let i = 0; i < 2; i++) {
          expect((await apiMutation(anon, "POST", "/api/v1/password-reset/validate", { token })).status()).toBe(204);
        }
        const bad = await apiMutation(anon, "POST", "/api/v1/password-reset/validate", { token: "not-a-real-token" });
        expect(bad.status()).toBe(422);
        expect(((await bad.json()) as { type: string }).type).toMatch(TOKEN_INVALID);

        // A weak password is refused without consuming the token.
        const weak = await apiMutation(anon, "POST", "/api/v1/password-reset/confirm", { token, newPassword: "short" });
        expect(weak.status()).toBeGreaterThanOrEqual(400);
        expect(weak.status()).toBeLessThan(500);
        expect((await apiMutation(anon, "POST", "/api/v1/password-reset/validate", { token })).status(), "token survives a refused confirm").toBe(204);

        const confirmed = await apiMutation(anon, "POST", "/api/v1/password-reset/confirm", { token, newPassword });
        expect(confirmed.status()).toBe(204);

        const reused = await apiMutation(anon, "POST", "/api/v1/password-reset/confirm", { token, newPassword: "Auth09-e2e-Other1!" });
        expect(reused.status(), "a used token is refused").toBe(422);
        expect(((await reused.json()) as { type: string }).type).toMatch(TOKEN_INVALID);
        expect((await apiMutation(anon, "POST", "/api/v1/password-reset/validate", { token })).status()).toBe(422);

        expect((await session.get("/api/v1/profile")).status(), "sessions predating the reset are revoked").toBe(401);

        const fresh = await newJar();
        try {
          expect((await apiLogin(fresh, { username, password: oldPassword })).status(), "the old password no longer works").toBe(401);
          expect((await apiLogin(fresh, { username, password: newPassword })).status(), "the new password works").toBe(200);
        } finally {
          await fresh.dispose();
        }
      } finally {
        await anon.dispose();
        await session.dispose();
      }
    } finally {
      await apiMutation(admin.ctx, "PATCH", "/api/v1/admin/notifications", { smtpEnabled: before.smtpEnabled });
    }
  });
});
