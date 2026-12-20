import { createMfaSubject, pendingMfaJar, submitMfa } from "../../helpers/mfa.js";
import { newJar } from "../../helpers/session.js";
import { totpNow, totpWrong } from "../../helpers/totp.js";
import { expect, test } from "../../fixtures/test.js";

test("E2E-AUTH-05: TOTP login completes the session and refuses a replayed code", { tag: "@pr" }, async ({ admin }) => {
  const subject = await createMfaSubject(admin, "auth05");

  const jarA = await pendingMfaJar(subject);
  const jarB = await pendingMfaJar(subject);
  const jarC = await pendingMfaJar(subject);
  const anon = await newJar();
  try {
    expect((await jarA.get("/api/v1/profile")).status(), "pendingMfa is not an authenticated session").toBe(401);

    const wrong = await submitMfa(jarC, await totpWrong(subject.secret), "totp");
    expect(wrong.status()).toBe(401);

    // totpNow keeps the code at least 5 s from its window edge, so the replay
    // below cannot be refused merely because the first code aged out.
    const code = await totpNow(subject.secret);
    const accepted = await submitMfa(jarA, code, "totp");
    expect(accepted.status()).toBe(200);
    const body = (await accepted.json()) as { state: string; user: { username: string } };
    expect(body.state).toBe("authenticated");
    expect(body.user.username).toBe(subject.username);
    expect((await jarA.get("/api/v1/profile")).status()).toBe(200);

    const replay = await submitMfa(jarB, code, "totp");
    expect(replay.status(), "the same code is refused on a second pending session").toBe(401);
    expect((await jarB.get("/api/v1/profile")).status(), "the replay created no session").toBe(401);

    await anon.get("/api/v1/session");
    const noPending = await submitMfa(anon, code, "totp");
    expect(noPending.status(), "no pending sign-in, no verification").toBe(401);
  } finally {
    await Promise.all([jarA.dispose(), jarB.dispose(), jarC.dispose(), anon.dispose()]);
  }
});
