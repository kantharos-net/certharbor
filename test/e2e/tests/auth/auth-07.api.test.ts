import { createMfaSubject, pendingMfaJar, submitMfa, waitForNextStep } from "../../helpers/mfa.js";
import { apiLogin, apiMutation, newJar } from "../../helpers/session.js";
import { totpNow } from "../../helpers/totp.js";
import { expect, test } from "../../fixtures/test.js";

// Needs a genuinely fresh code after the replay case, so it waits out one 30 s
// TOTP step (waitForNextStep); that is cheap enough for the pr tier.
test("E2E-AUTH-07: disabling MFA needs the password and a fresh code", { tag: "@pr" }, async ({ admin }) => {
  const subject = await createMfaSubject(admin, "auth07");
  const jar = await pendingMfaJar(subject);
  const plain = await newJar();
  const enabled = async () => ((await (await jar.get("/api/v1/profile/mfa")).json()) as { enabled: boolean }).enabled;

  try {
    // Consume this step's code through the login so that reusing it is a replay.
    const used = await totpNow(subject.secret);
    expect((await submitMfa(jar, used, "totp")).status()).toBe(200);
    expect(await enabled()).toBe(true);

    const wrongPassword = await apiMutation(jar, "POST", "/api/v1/profile/mfa/disable", {
      currentPassword: "Not-The-Password-1!",
      code: used,
    });
    expect(wrongPassword.status()).toBe(401);
    expect(await enabled(), "a wrong password leaves MFA on").toBe(true);

    const replayed = await apiMutation(jar, "POST", "/api/v1/profile/mfa/disable", {
      currentPassword: subject.password,
      code: used,
    });
    expect(replayed.status(), "a replayed code is refused even with the right password").toBe(422);
    expect(await enabled(), "a replayed code leaves MFA on").toBe(true);

    await waitForNextStep();
    const disabled = await apiMutation(jar, "POST", "/api/v1/profile/mfa/disable", {
      currentPassword: subject.password,
      code: await totpNow(subject.secret),
    });
    expect(disabled.status()).toBe(204);
    expect(await enabled()).toBe(false);

    const login = await apiLogin(plain, subject);
    expect(((await login.json()) as { state: string }).state, "with MFA off a password alone authenticates").toBe("authenticated");
  } finally {
    await Promise.all([jar.dispose(), plain.dispose()]);
  }
});
