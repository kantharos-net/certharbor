import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { assertMatchesSpec } from "../../helpers/contract.js";
import { REPO_ROOT, FLAGS, secretCanaries } from "../../helpers/env.js";
import { getEnvKey } from "../../helpers/envfile.js";
import { newJar } from "../../helpers/session.js";
import { expect, test } from "../../fixtures/test.js";

const SECRET_SHAPED_KEY = /secret|password|passwd|token|credential|private|api[-_]?key|dsn|salt|hash/i;

function keysOf(value: unknown, prefix = ""): string[] {
  if (value === null || typeof value !== "object") return [];
  return Object.entries(value as Record<string, unknown>).flatMap(([k, v]) => [`${prefix}${k}`, ...keysOf(v, `${prefix}${k}.`)]);
}

test("E2E-SYS-01: GET /api/v1/config reflects the stack env and exposes no secrets", { tag: "@pr" }, async () => {
  // Public by design: the SPA reads it before any session exists.
  const anon = await newJar();
  try {
    const res = await anon.get("/api/v1/config");
    expect(res.status()).toBe(200);
    const body = (await res.json()) as Record<string, unknown>;
    assertMatchesSpec("get", "/api/v1/config", 200, body);

    const localLogin = (getEnvKey("LOCAL_LOGIN_ENABLED") ?? "true").toLowerCase() !== "false";
    expect(body.localLoginEnabled, "localLoginEnabled follows LOCAL_LOGIN_ENABLED").toBe(localLogin);
    expect(body.oidcEnabled, "oidcEnabled follows the leg's OIDC flag").toBe(FLAGS.oidc);
    expect(body.oidcButtonLabel !== "", "an SSO button label exists exactly when OIDC is enabled").toBe(FLAGS.oidc);

    // The hash the server reports is the one of the contract committed in this checkout.
    const spec = fs.readFileSync(path.join(REPO_ROOT, "backend", "openapi", "openapi.json"));
    expect(body.contractSha, "contractSha is the sha256 of backend/openapi/openapi.json").toBe(createHash("sha256").update(spec).digest("hex"));
    expect(String(body.appVersion), "appVersion is reported").not.toBe("");
    expect(body.roleLevels).toEqual({ viewer: 1, manager: 2, admin: 3 });
    expect(body.expiringSoonDays).toBe(30);
    expect(body.sessionIdleTimeoutSeconds).toBe(8 * 3600);

    const offending = keysOf(body).filter((k) => SECRET_SHAPED_KEY.test(k));
    expect(offending, "no key in the payload looks like a secret").toEqual([]);

    const serialized = JSON.stringify(body);
    for (const [name, value] of Object.entries(secretCanaries())) {
      expect(serialized.includes(value), `${name} does not appear in the payload`).toBe(false);
    }
  } finally {
    await anon.dispose();
  }
});
