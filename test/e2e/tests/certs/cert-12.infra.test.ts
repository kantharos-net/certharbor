import { createCertificate, getCertificateCertificate, renewCertificate } from "@kantharos-net/certharbor-client";
import { expect, test } from "@playwright/test";
import { adminCredentials } from "../../fixtures/test.js";
import { ApiSession, apiLoginOrThrow, blobText, newApiClient } from "../../helpers/apiClient.js";
import { backendAddress, composeOrThrow, countExact, logs, psql, upStack, waitHealthy } from "../../helpers/compose.js";
import { setEnvKeys } from "../../helpers/envfile.js";

// The `config` scenario runs without nginx, so the API is dialled at the
// backend's own address and the stock admin signs in (manager_user would need
// the origin to bootstrap). Admin outranks manager on every issue/renew route.

const POLICY = "ALLOWED_DOMAIN_SUFFIXES is unset: certificate issuance is unrestricted and any manager can have the CA sign any name";

async function adminSession(): Promise<ApiSession> {
  const api = newApiClient(`https://${await backendAddress()}`);
  await apiLoginOrThrow(api, adminCredentials());
  return api;
}

function issue(api: ApiSession, name: string, domain: string, template: "server" | "wildcard") {
  return api.call(() => createCertificate({ body: { name, domain, template, keyType: "EC:P-256", duration: "8760h" } }));
}

test("E2E-CERT-12: ALLOWED_DOMAIN_SUFFIXES is unrestricted by default and binds both issue and renew", { tag: "@bootstrap" }, async () => {
  test.setTimeout(8 * 60_000);
  const suffix = Date.now().toString(36);

  await composeOrThrow("down", "-v");
  setEnvKeys({ ALLOWED_DOMAIN_SUFFIXES: undefined });
  await upStack();
  await waitHealthy("certharbor-control", 180_000);

  // Phase 1: key unset. An upgrade changes no behaviour until an operator opts in.
  let api = await adminSession();
  const open = `e2e-open-${suffix}`;
  const openIssue = await issue(api, open, "login.microsoftonline.com", "server");
  expect(openIssue.response?.status, `unrestricted issue: ${JSON.stringify(openIssue.error)}`).toBe(201);
  expect(openIssue.data?.domain).toBe("login.microsoftonline.com");
  expect(countExact(await logs("certharbor-control"), POLICY), "an operator running without the key is told once").toBe(1);

  const openID = openIssue.data!.id;
  const certBefore = await blobText((await api.call(() => getCertificateCertificate({ path: { id: openID } }))).data);
  const rowsBefore = await psql(`SELECT id, serial, expires_at FROM certificates WHERE name = '${open}' ORDER BY id`);

  // Phase 2: the key set. Recreate so the edit reaches the container.
  setEnvKeys({ ALLOWED_DOMAIN_SUFFIXES: "example.com" });
  await upStack();
  await waitHealthy("certharbor-control", 180_000);
  api = await adminSession();

  const allowed: [string, string, "server" | "wildcard"][] = [
    ["exact", "example.com", "server"],
    ["deep subdomain", "a.b.example.com", "server"],
    ["wildcard", "*.example.com", "wildcard"],
  ];
  for (const [label, domain, template] of allowed) {
    const res = await issue(api, `e2e-allow-${label.replace(" ", "-")}-${suffix}`, domain, template);
    expect(res.response?.status, `${label} (${domain}) is inside the policy: ${JSON.stringify(res.error)}`).toBe(201);
  }

  // Row 4 is asserted on its own: a bare HasSuffix passes every other row and fails only here.
  const refused: [string, string][] = [
    ["lookalike", "evil-example.com"],
    ["foreign", "login.microsoftonline.com"],
  ];
  for (const [label, domain] of refused) {
    const name = `e2e-deny-${label}-${suffix}`;
    const res = await issue(api, name, domain, "server");
    expect(res.response?.status, `${label} (${domain}) is refused`).toBe(422);
    expect(JSON.stringify(res.error)).toContain("is not covered by ALLOWED_DOMAIN_SUFFIXES (example.com)");
    expect(await psql(`SELECT count(*) FROM certificates WHERE name = '${name}'`), "a refusal leaves no row").toBe("0");
  }

  // The assertion that matters most: renewal is the bypass a check in the wrong place would leave open.
  const renew = await api.call(() => renewCertificate({ path: { id: openID } }));
  expect(renew.response?.status, "renewing a name now outside the policy is refused").toBe(422);
  expect(JSON.stringify(renew.error)).toContain("is not covered by ALLOWED_DOMAIN_SUFFIXES (example.com)");
  expect(await psql(`SELECT id, serial, expires_at FROM certificates WHERE name = '${open}' ORDER BY id`), "row unchanged").toBe(rowsBefore);
  const certAfter = await blobText((await api.call(() => getCertificateCertificate({ path: { id: openID } }))).data);
  expect(certAfter, "certificate file unchanged").toBe(certBefore);
});

test.afterAll(async () => {
  setEnvKeys({ ALLOWED_DOMAIN_SUFFIXES: undefined });
  await composeOrThrow("down", "-v");
});
