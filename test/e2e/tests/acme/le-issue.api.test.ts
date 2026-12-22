import {
  createAcmeCertificate,
  deleteAcmeCertificate,
  getAcmeCertificateCertificate,
  getAcmeCertificateKey,
  listAcmeCertificates,
  listAcmeEvents,
  patchAcmeCertificate,
  patchAcmeSettings,
  renewAcmeCertificate,
} from "@kantharos-net/certharbor-client";
import { ApiSession, authedClient, blobText } from "../../helpers/apiClient.js";
import { exec } from "../../helpers/compose.js";
import { pollUntil } from "../../helpers/poll.js";
import { FIXTURE_USERS, requireFlag } from "../../fixtures/test.js";
import { expect, test } from "@playwright/test";

// The le leg: certharbor-control issues against pebble (compose.e2e-le.yml).
// Pebble reaches the HTTP-01 challenge on certharbor-control:80 through Docker's
// DNS, so every domain issued here is a network alias of that service.
// Serial: the cases share one certificate row through issue, renew, toggle, delete.

requireFlag("le", "E2E-LE-02, E2E-LE-03, E2E-LE-05");
test.describe.configure({ mode: "serial" });

const DOMAIN = "le-api.e2e.test";
const EMAIL = "le-e2e@certharbor-e2e.test";
const ISSUE_TIMEOUT_MS = 90_000;

let manager: ApiSession;
let viewer: ApiSession;
let certID: number;
let firstCertPem: string;

test.beforeAll(async () => {
  manager = await authedClient(FIXTURE_USERS.manager);
  viewer = await authedClient(FIXTURE_USERS.viewer);
  // LE-04 leaves a canary Cloudflare token behind on the shared stack; the dns01
  // failure paths below need it empty, and an explicit blank clears it.
  const reset = await manager.call(() => patchAcmeSettings({ body: { email: EMAIL, provider: "http01", cfToken: "" } }));
  expect(reset.error, "reset ACME settings").toBeUndefined();
});

async function eventMessages(domain: string): Promise<string[]> {
  const res = await manager.call(() => listAcmeEvents({ query: { domain, pageSize: 100 } }));
  return (res.data?.items ?? []).map((e: { message?: string }) => e.message ?? "");
}

test("E2E-LE-02: an http01 issuance completes against pebble and the files download", { tag: "@nightly" }, async () => {
  test.setTimeout(150_000);
  const created = await manager.call(() => createAcmeCertificate({ body: { domain: DOMAIN, email: EMAIL, provider: "http01", autoRenew: true } }));
  expect(created.response?.status, "POST /acme/certificates").toBe(201);
  expect(created.data?.status, "issuance is asynchronous").toBe("pending");
  certID = created.data!.id;

  const duplicate = await manager.call(() => createAcmeCertificate({ body: { domain: DOMAIN, email: EMAIL, provider: "http01", autoRenew: true } }));
  expect(duplicate.response?.status, "a second certificate for the same domain is refused").toBe(422);

  const issued = await pollUntil(
    "the certificate to leave pending",
    async () => (await manager.call(() => listAcmeCertificates({}))).data?.items.find((c: { id: number }) => c.id === certID),
    (c) => c !== undefined && c.status !== "pending",
    { timeoutMs: ISSUE_TIMEOUT_MS },
  );
  expect(issued?.status, `issuance outcome (lastError: ${issued?.lastError})`).toBe("active");
  expect(issued?.expiresAt, "expiry recorded").toBeTruthy();
  expect(issued?.expiryStatus).toBe("ok");

  const cert = await manager.call(() => getAcmeCertificateCertificate({ path: { id: certID } }));
  expect(cert.response?.status, "GET .../certificate").toBe(200);
  expect(cert.response?.headers.get("content-disposition")).toContain(`${DOMAIN}.crt`);
  firstCertPem = await blobText(cert.data);
  expect(firstCertPem).toContain("BEGIN CERTIFICATE");

  const key = await manager.call(() => getAcmeCertificateKey({ path: { id: certID } }));
  expect(key.response?.status, "GET .../key").toBe(200);
  expect(key.response?.headers.get("content-disposition")).toContain(`${DOMAIN}.key`);
  expect(await blobText(key.data)).toContain("PRIVATE KEY");

  const viewerKey = await viewer.call(() => getAcmeCertificateKey({ path: { id: certID } }));
  expect(viewerKey.response?.status, "a viewer cannot download the key").toBe(403);
  const missing = await manager.call(() => getAcmeCertificateCertificate({ path: { id: 999_999_999 } }));
  expect(missing.response?.status, "an unknown id is a 404").toBe(404);
});

test("E2E-LE-03: renewing replaces the certificate and the autorenew flag toggles", { tag: "@nightly" }, async () => {
  test.setTimeout(150_000);
  const renewed = await manager.call(() => renewAcmeCertificate({ path: { id: certID } }));
  expect(renewed.response?.status, "POST .../renew").toBe(200);

  const done = await pollUntil(
    "the renewal to finish",
    async () => (await manager.call(() => listAcmeCertificates({}))).data?.items.find((c: { id: number }) => c.id === certID),
    (c) => c !== undefined && c.status !== "pending",
    { timeoutMs: ISSUE_TIMEOUT_MS },
  );
  expect(done?.status, `renewal outcome (lastError: ${done?.lastError})`).toBe("active");

  const cert = await manager.call(() => getAcmeCertificateCertificate({ path: { id: certID } }));
  const secondCertPem = await blobText(cert.data);
  expect(secondCertPem, "a new certificate was written").not.toBe(firstCertPem);
  expect(await eventMessages(DOMAIN), "the renewal is in the event log").toContain("Certificate renewed successfully");

  const off = await manager.call(() => patchAcmeCertificate({ path: { id: certID }, body: { autoRenew: false } }));
  expect(off.data?.autoRenew, "PATCH autoRenew=false").toBe(false);
  const listed = await manager.call(() => listAcmeCertificates({}));
  expect(listed.data?.items.find((c: { id: number }) => c.id === certID)?.autoRenew, "persisted").toBe(false);
  const on = await manager.call(() => patchAcmeCertificate({ path: { id: certID }, body: { autoRenew: true } }));
  expect(on.data?.autoRenew, "PATCH autoRenew=true").toBe(true);

  const viewerRenew = await viewer.call(() => renewAcmeCertificate({ path: { id: certID } }));
  expect(viewerRenew.response?.status, "a viewer cannot renew").toBe(403);
  const unknown = await manager.call(() => renewAcmeCertificate({ path: { id: 999_999_999 } }));
  expect(unknown.response?.status, "renewing an unknown id is a 404").toBe(404);
});

test("E2E-LE-05: the event log records the lifecycle and dns01 failures are explained", { tag: "@nightly" }, async () => {
  test.setTimeout(120_000);
  const lifecycle = await eventMessages(DOMAIN);
  expect(lifecycle, "issuance start").toEqual(expect.arrayContaining([expect.stringContaining("Certificate issuance started")]));
  expect(lifecycle, "issuance success").toContain("Certificate issued successfully");

  // IssueCert supports http01 and cloudflare only; route53 is accepted by the
  // settings enum but reaches the unknown provider branch.
  const cases = [
    { domain: "le-cf-fail.e2e.test", provider: "cloudflare", expected: "Cloudflare API token is not set" },
    { domain: "le-r53-fail.e2e.test", provider: "route53", expected: "unknown provider: route53" },
  ];
  for (const c of cases) {
    const created = await manager.call(() => createAcmeCertificate({ body: { domain: c.domain, email: EMAIL, provider: c.provider, autoRenew: false } }));
    expect(created.response?.status, `POST for ${c.provider}`).toBe(201);
    const failed = await pollUntil(
      `${c.provider} certificate to fail`,
      async () => (await manager.call(() => listAcmeCertificates({}))).data?.items.find((x: { id: number }) => x.id === created.data!.id),
      (x) => x !== undefined && x.status !== "pending",
      { timeoutMs: 60_000 },
    );
    expect(failed?.status).toBe("error");
    expect(failed?.lastError, `${c.provider} lastError`).toContain(c.expected);
    const messages = await eventMessages(c.domain);
    expect(messages.some((m) => m.includes(c.expected)), `${c.provider} error is in GET /acme/events`).toBe(true);
  }
});

test("E2E-LE-02: deleting a certificate removes the row and its event access, and is idempotent", { tag: "@nightly" }, async () => {
  const del = await manager.call(() => deleteAcmeCertificate({ path: { id: certID } }));
  expect(del.response?.status, "DELETE").toBeLessThan(300);
  const listed = await manager.call(() => listAcmeCertificates({}));
  expect(listed.data?.items.find((c: { id: number }) => c.id === certID), "row is gone").toBeUndefined();
  const after = await manager.call(() => getAcmeCertificateCertificate({ path: { id: certID } }));
  expect(after.response?.status, "its download is gone").toBe(404);
  expect(await eventMessages(DOMAIN), "the delete is logged").toContain("Certificate removed from the system");
  const again = await manager.call(() => deleteAcmeCertificate({ path: { id: certID } }));
  expect(again.response?.status, "deleting an unknown id is a no-op or 404, never a 5xx").toBeLessThan(500);
});

// Suspected product bug: DeleteACMECertificate drops the row but never removes
// /opt/certharbor/le-certs/<domain>, so the private key stays on disk. The test
// asserts the correct behavior and is marked as an expected failure; remove
// test.fail() when the handler cleans up.
test("E2E-LE-02: deleting a certificate removes its files from the le-certs directory", { tag: "@nightly" }, async () => {
  test.fail(true, "known product bug: DeleteACMECertificate leaves /opt/certharbor/le-certs/<domain> behind");
  const ls = await exec("certharbor-control", "ls", "-A", `/opt/certharbor/le-certs/${DOMAIN}`);
  expect(ls.code, `the directory should be gone, ls said: ${ls.stdout}${ls.stderr}`).not.toBe(0);
});
