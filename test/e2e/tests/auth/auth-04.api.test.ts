import { decodeQR, secretFromOtpauth } from "../../helpers/qr.js";
import { RECOVERY_CODE_RE } from "../../helpers/mfa.js";
import { apiMutation, loginOrThrow, newJar } from "../../helpers/session.js";
import { totpNow, totpWrong } from "../../helpers/totp.js";
import { createUser, disposableName, expect, test } from "../../fixtures/test.js";

test("E2E-AUTH-04: TOTP enrollment over the profile API", { tag: "@pr" }, async ({ admin }) => {
  const username = disposableName("auth04");
  const password = "Auth04-e2e-Pass1!";
  await createUser(admin, username, password, "viewer");

  const anon = await newJar();
  const jar = await newJar();
  try {
    expect((await anon.get("/api/v1/profile/mfa")).status(), "anonymous callers are refused").toBe(401);
    await loginOrThrow(jar, { username, password });

    const before = await jar.get("/api/v1/profile/mfa");
    expect(before.status()).toBe(200);
    expect(await before.json()).toEqual({ enabled: false, pendingEnrollment: false });
    expect((await jar.get("/api/v1/profile/mfa/enrollment/qr")).status(), "no QR without a pending enrollment").toBe(404);

    const started = await apiMutation(jar, "POST", "/api/v1/profile/mfa/enrollment");
    expect(started.status()).toBe(200);
    const secret = ((await started.json()) as { manualEntryKey: string }).manualEntryKey;
    expect(secret).toMatch(/^[A-Z2-7]{32}$/);
    expect(await (await jar.get("/api/v1/profile/mfa")).json()).toEqual({ enabled: false, pendingEnrollment: true });

    const qr = await jar.get("/api/v1/profile/mfa/enrollment/qr");
    expect(qr.status()).toBe(200);
    expect(qr.headers()["content-type"]).toContain("image/png");
    expect(secretFromOtpauth(decodeQR(await qr.body())), "the QR encodes the manual-entry key").toBe(secret);

    const wrong = await apiMutation(jar, "POST", "/api/v1/profile/mfa/enrollment/confirm", { code: await totpWrong(secret) });
    expect(wrong.status()).toBe(422);
    expect(await (await jar.get("/api/v1/profile/mfa")).json(), "a wrong code leaves enrollment pending").toEqual({
      enabled: false,
      pendingEnrollment: true,
    });

    const confirmed = await apiMutation(jar, "POST", "/api/v1/profile/mfa/enrollment/confirm", { code: await totpNow(secret) });
    expect(confirmed.status()).toBe(200);
    const codes = ((await confirmed.json()) as { recoveryCodes: string[] }).recoveryCodes;
    expect(codes).toHaveLength(8);
    expect(new Set(codes).size, "all 8 recovery codes are distinct").toBe(8);
    for (const code of codes) expect(code).toMatch(RECOVERY_CODE_RE);

    expect(await (await jar.get("/api/v1/profile/mfa")).json()).toEqual({ enabled: true, pendingEnrollment: false });
    expect((await jar.get("/api/v1/profile/mfa/enrollment/qr")).status(), "the QR is gone once enrolled").toBe(404);
    expect((await apiMutation(jar, "POST", "/api/v1/profile/mfa/enrollment")).status(), "cannot restart while enabled").toBe(422);
  } finally {
    await Promise.all([jar.dispose(), anon.dispose()]);
  }
});
