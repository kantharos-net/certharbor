import { getCertificate, getStatus, importCertificateUpload, listCertificates } from "@kantharos-net/certharbor-client";
import { expect, test } from "@playwright/test";
import { psql } from "../../helpers/compose.js";
import { ApiSession, authedClient } from "../../helpers/apiClient.js";
import { selfSignedPair } from "../../helpers/openssl.js";
import { FIXTURE_USERS } from "../../fixtures/test.js";

// CertExpiryStatus: warning inside ExpiringSoonDays (30), expired at or past
// NotAfter. The stack's CA cannot mint a 10-day leaf, so the cert is imported.

let manager: ApiSession;

test.beforeAll(async () => {
  manager = await authedClient(FIXTURE_USERS.manager);
});

async function importPair(name: string, days: number): Promise<number> {
  const { certPem, keyPem } = await selfSignedPair(`${name}.example.com`, days);
  const res = await manager.call(() =>
    importCertificateUpload({
      body: {
        name,
        domain: `${name}.example.com`,
        certFile: new File([certPem], "certificate.crt", { type: "application/octet-stream" }),
        keyFile: new File([keyPem], "private.key", { type: "application/octet-stream" }),
      },
    }),
  );
  expect(res.response?.status, `precondition import of ${name}: ${JSON.stringify(res.error)}`).toBe(201);
  return res.data!.id;
}

async function listedStatus(name: string): Promise<string | undefined> {
  const res = await manager.call(() => listCertificates({ query: { q: name, pageSize: 50 } }));
  expect(res.error, "GET /api/v1/certificates").toBeUndefined();
  return (res.data?.items ?? []).find((c: { name: string }) => c.name === name)?.expiryStatus;
}

test("E2E-CERT-15: expiry status moves ok, warning, expired as NotAfter approaches and passes", { tag: "@pr" }, async () => {
  const suffix = Date.now().toString(36);
  const soon = `e2e-expiry-soon-${suffix}`;
  const far = `e2e-expiry-far-${suffix}`;
  const soonID = await importPair(soon, 10);
  const farID = await importPair(far, 365);

  // Negative control: a certificate far from expiry is neither warned nor listed as expiring.
  expect(await listedStatus(far), "a 365 day certificate is ok").toBe("ok");
  const farDetail = await manager.call(() => getCertificate({ path: { id: farID } }));
  expect(farDetail.data?.expiryStatus).toBe("ok");

  expect(await listedStatus(soon), "a 10 day certificate is a warning in the list").toBe("warning");
  const detail = await manager.call(() => getCertificate({ path: { id: soonID } }));
  expect(detail.error, `GET /api/v1/certificates/${soonID}`).toBeUndefined();
  expect(detail.data?.expiryStatus, "and in the detail").toBe("warning");
  expect(detail.data?.daysLeft).toBeGreaterThanOrEqual(8);
  expect(detail.data?.daysLeft).toBeLessThanOrEqual(10);

  const status = await manager.call(() => getStatus({}));
  expect(status.error, "GET /api/v1/status").toBeUndefined();
  const expiring = (status.data?.expiringSoon ?? []).map((e: { name: string }) => e.name);
  expect(expiring, "status lists the 10 day certificate as expiring soon").toContain(soon);
  expect(expiring, "and not the 365 day one").not.toContain(far);

  await psql(`UPDATE certificates SET expires_at = now() - interval '1 day' WHERE id = ${soonID}`);

  expect(await listedStatus(soon), "a certificate past NotAfter is expired in the list").toBe("expired");
  const expired = await manager.call(() => getCertificate({ path: { id: soonID } }));
  expect(expired.data?.expiryStatus, "and in the detail").toBe("expired");
  expect(await listedStatus(far), "the control is unaffected").toBe("ok");
});
