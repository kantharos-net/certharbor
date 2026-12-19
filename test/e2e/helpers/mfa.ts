import { APIRequestContext } from "@playwright/test";
import { apiLogin, apiMutation, Credentials, loginOrThrow, newJar } from "./session.js";
import { secondsIntoWindow, totpNow } from "./totp.js";
import { sleep } from "./poll.js";
import { AuthedContext, createUser, disposableName, expect } from "../fixtures/test.js";

export const RECOVERY_CODE_RE = /^[A-Z0-9]{6}-[A-Z0-9]{6}-[A-Z0-9]{6}$/;

export interface MfaSubject extends Credentials {
  secret: string;
  recoveryCodes: string[];
}

/** Creates a disposable viewer and enrolls TOTP through the profile API, as the SPA does. */
export async function createMfaSubject(admin: AuthedContext, prefix: string): Promise<MfaSubject> {
  const username = disposableName(prefix);
  const password = "Mfa-e2e-Api-Pass1!";
  await createUser(admin, username, password, "viewer");

  const jar = await newJar();
  try {
    await loginOrThrow(jar, { username, password });
    const started = await apiMutation(jar, "POST", "/api/v1/profile/mfa/enrollment");
    expect(started.status()).toBe(200);
    const secret = ((await started.json()) as { manualEntryKey: string }).manualEntryKey;
    const confirmed = await apiMutation(jar, "POST", "/api/v1/profile/mfa/enrollment/confirm", {
      code: await totpNow(secret),
    });
    expect(confirmed.status()).toBe(200);
    const recoveryCodes = ((await confirmed.json()) as { recoveryCodes: string[] }).recoveryCodes;
    return { username, password, secret, recoveryCodes };
  } finally {
    await jar.dispose();
  }
}

/** A fresh jar holding a pendingMfa session for the subject (password step only). */
export async function pendingMfaJar(subject: Credentials): Promise<APIRequestContext> {
  const jar = await newJar();
  const res = await apiLogin(jar, subject);
  expect(res.status()).toBe(200);
  expect(((await res.json()) as { state: string }).state, "a password alone stops at pendingMfa").toBe("pendingMfa");
  return jar;
}

export function submitMfa(jar: APIRequestContext, code: string, codeType: "totp" | "recovery") {
  return apiMutation(jar, "POST", "/api/v1/session/mfa", { code, codeType });
}

/**
 * The server rejects a second code in the same 30 s step (replay guard), so a
 * test that needs a second accepted code has to wait the step out.
 */
export async function waitForNextStep(): Promise<void> {
  await sleep((30 - secondsIntoWindow() + 1) * 1000);
}
