import { psql } from "../../helpers/compose.js";
import { createMfaSubject, pendingMfaJar, submitMfa } from "../../helpers/mfa.js";
import { expect, test } from "../../fixtures/test.js";

test("E2E-AUTH-06: a recovery code logs in exactly once", { tag: "@pr" }, async ({ admin }) => {
  const subject = await createMfaSubject(admin, "auth06");
  const [code, otherCode] = subject.recoveryCodes as [string, string];

  const jarA = await pendingMfaJar(subject);
  const jarB = await pendingMfaJar(subject);
  try {
    const accepted = await submitMfa(jarA, code, "recovery");
    expect(accepted.status()).toBe(200);
    expect(((await accepted.json()) as { state: string }).state).toBe("authenticated");
    expect((await jarA.get("/api/v1/profile")).status()).toBe(200);

    expect(
      await psql(
        `SELECT count(*) FROM auth_log WHERE username = '${subject.username}' AND success AND reason = 'Login with recovery code'`,
      ),
      "the login is audited as a recovery-code login",
    ).toBe("1");

    const reused = await submitMfa(jarB, code, "recovery");
    expect(reused.status(), "a used recovery code is refused").toBe(401);
    expect((await jarB.get("/api/v1/profile")).status()).toBe(401);

    // A recovery code is not a TOTP code and vice versa: the codeType selects the verifier.
    const crossed = await submitMfa(jarB, otherCode, "totp");
    expect(crossed.status()).toBe(401);
  } finally {
    await Promise.all([jarA.dispose(), jarB.dispose()]);
  }
});
